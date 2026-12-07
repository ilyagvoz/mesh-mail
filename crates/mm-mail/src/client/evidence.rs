//! Evidence on the sender's device: "Rebuilding the Envelopes" (design
//! §11.3) and the evidence file a sender exports for one recipient (design
//! §11.7, `.mmevidence`).
//!
//! The sealing device keeps the Submission it sealed and the SubmissionReceipt
//! its node signed (mm-client's outbox record and receipts), so it can
//! rebuild every Envelope byte for byte and export the evidence of any
//! recipient: the statements it holds, the certificates of its directory,
//! the Envelope bodies it rebuilt (key 4), the content key and the
//! recipient's wrap secret from its self copy, each read capsule's key
//! (key 8), the list hashes (key 9) and the committed wrap hashes (key 10).
//!
//! The sender's other devices hold the Sent copy, and the key-9 list its
//! node sends with it. Neither is signed, so they first check both against
//! the Submit the sealing device signed ([`cnode::check_sent_copy`]), then
//! rebuild the Envelopes from them. A mismatch shows as "your server
//! changed this message", and their evidence then carries every rebuilt
//! Envelope and no key 9, from which the verifier names the server
//! (design v1.4 §11.3, §11.7, rows 5 and 21).

use std::collections::HashSet;

use mm_client::{StatementKind, StoredReceipt};
use mm_core::MessageId;
use mm_core::ids::{MailboxId, MeshId, Oid};
use mm_core::object::{ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{
    CommittedWraps, DisclosedCapsule, DisclosedWrap, EvidenceBundle, Sealed, SentCopy, Submission,
    SubmissionDest, SubmissionDests, SubmissionReceipt, Submit,
};
use mm_crypto::kem::KemPublic as _;
use mm_crypto::{node as cnode, receipt, seal, sig, wrap};

use super::crypto::DeviceSecrets;
use super::directory::ClientDirectory;
use crate::proto::Material;

/// The largest Submission a device keeps (the node's own bound).
const MAX_SUBMISSION: usize = 256 * 1024;

/// What a rebuild found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rebuild {
    /// The Envelope bodies, one per destination list, whose oids are the
    /// SubmissionReceipt's `eids` in order. Empty when the rebuild failed.
    pub bodies: Vec<Vec<u8>>,
    /// The device shows "your server changed this message": a rebuilt
    /// Envelope is not the one the node signed for.
    pub changed: bool,
}

/// A sent variant as the sealing device holds it, parsed.
struct Held {
    submission: Submission,
    submit: Submit,
    dests: Vec<SubmissionDest>,
    /// The SubmissionReceipt, once the node signed one.
    receipt: Option<(SignedObject, SubmissionReceipt)>,
}

fn held(
    msg_id: &MessageId,
    submission: &[u8],
    receipts: &[StoredReceipt],
    limits: &Limits,
) -> Result<Held, String> {
    let submission = Submission::decode(submission, MAX_SUBMISSION, limits)
        .map_err(|e| format!("the stored Submission: {e}"))?;
    let submit = submission
        .submit
        .parse::<Submit>(limits)
        .map_err(|e| format!("the stored Submit: {e}"))?
        .body;
    if submit.msg_id != *msg_id {
        return Err("the stored Submission is for another message".into());
    }
    let SubmissionDests::Inline(dests) = &submission.dests else {
        return Err("the Submission's lists are chunked, which this device does not keep".into());
    };
    let dests = dests.clone();
    let submit_oid = submission.submit.oid();
    let receipt = receipts
        .iter()
        .filter(|r| r.kind == StatementKind::Submission)
        .filter_map(|r| SignedObject::decode(&r.statement, limits).ok())
        .find_map(|obj| {
            let body = obj.parse::<SubmissionReceipt>(limits).ok()?.body;
            (body.submit == submit_oid && body.msg_id == *msg_id).then_some((obj, body))
        });
    Ok(Held {
        submission,
        submit,
        dests,
        receipt,
    })
}

impl Held {
    /// Design §11.3, "Rebuilding the Envelopes": `None` until the node has
    /// signed the SubmissionReceipt.
    fn rebuild(&self, mesh: &MeshId, limits: &Limits) -> Result<Option<Rebuild>, String> {
        let Some((obj, rcpt)) = &self.receipt else {
            return Ok(None);
        };
        let origin = obj
            .header(limits)
            .map_err(|e| format!("the SubmissionReceipt: {e}"))?
            .signer;
        let s = &self.submission;
        Ok(Some(
            match seal::rebuild_envelopes(
                mesh,
                &self.submit,
                &origin,
                rcpt.envelope_hlc,
                &s.body_salt,
                &s.key_commit,
                &s.sealed_body,
                &self.dests,
                &s.attachments,
                &rcpt.eids,
            ) {
                Ok(bodies) => Rebuild {
                    bodies,
                    changed: false,
                },
                Err(_) => Rebuild {
                    bodies: Vec::new(),
                    changed: true,
                },
            },
        ))
    }
}

/// Rebuilds the Envelopes of one sent variant on the device that sealed it,
/// from its Submission and the SubmissionReceipt among its `receipts`.
/// `None` until the node has signed for the Submission.
pub fn rebuild(
    mesh: &MeshId,
    limits: &Limits,
    msg_id: &MessageId,
    submission: &[u8],
    receipts: &[StoredReceipt],
) -> Result<Option<Rebuild>, String> {
    held(msg_id, submission, receipts, limits)?.rebuild(mesh, limits)
}

/// A Sent copy as one of the sender's other devices holds it, with the
/// statements it rests on.
struct HeldCopy {
    copy: SentCopy,
    submit_obj: SignedObject,
    submit: Submit,
    receipt: (SignedObject, SubmissionReceipt),
    /// Key 9 as the node sent it, parsed.
    dests: Vec<SubmissionDest>,
    /// Whether the Sent copy and key 9 agree with the Submit.
    agrees: bool,
}

/// Reads a Sent copy and its key-9 list on another of the sender's devices,
/// once it holds the SubmissionReceipt the copy names and the Submit that
/// receipt names, signed by the sealing device (one of its user's devices
/// in `dir`). `None` until then, or while the node has not sent the list.
fn held_copy(
    dir: &ClientDirectory,
    msg_id: &MessageId,
    copy: &mm_client::SentCopy,
    receipts: &[StoredReceipt],
) -> Result<Option<HeldCopy>, String> {
    let limits = *dir.limits();
    let v = mm_core::cbor::decode(&copy.entry, limits.max_envelope_bytes)
        .map_err(|e| format!("the Sent copy: {e}"))?;
    let sc = SentCopy::from_value(&v, &limits).map_err(|e| format!("the Sent copy: {e}"))?;
    if sc.msg_id != *msg_id {
        return Err("the Sent copy is for another message".into());
    }
    let statements = |kind: StatementKind| {
        receipts
            .iter()
            .filter(move |r| r.kind == kind)
            .filter_map(|r| SignedObject::decode(&r.statement, &limits).ok())
    };
    let Some(receipt) = statements(StatementKind::Submission).find_map(|obj| {
        let body = obj.parse::<SubmissionReceipt>(&limits).ok()?.body;
        (obj.oid() == sc.submission_receipt && body.msg_id == *msg_id).then_some((obj, body))
    }) else {
        return Ok(None);
    };
    // The Submit, signed by the device the receipt names: the one thing
    // here the server cannot write.
    let Some((_, device)) = dir.device(&receipt.1.device) else {
        return Ok(None);
    };
    let Some((submit_obj, submit)) = statements(StatementKind::Submit).find_map(|obj| {
        if obj.oid() != receipt.1.submit {
            return None;
        }
        let v = sig::verify::<Submit>(&obj, &device.key, &dir.mesh(), &limits).ok()?;
        let body = v.body().clone();
        (body.msg_id == *msg_id).then_some((obj, body))
    }) else {
        return Ok(None);
    };
    let Some(list) = &copy.dests else {
        return Ok(None);
    };
    let dests = mm_core::cbor::decode(list, MAX_SUBMISSION)
        .ok()
        .and_then(|v| SubmissionDest::list_from(&v, 9, &limits).ok());
    let (dests, agrees) = match dests {
        Some(d) => {
            let agrees = cnode::check_sent_copy(
                &submit,
                &sc.body_salt,
                &sc.key_commit,
                &sc.sealed_body,
                &sc.attachments,
                &d,
            )
            .is_ok();
            (d, agrees)
        }
        // A list that does not parse is the server's too.
        None => (Vec::new(), false),
    };
    Ok(Some(HeldCopy {
        copy: sc,
        submit_obj,
        submit,
        receipt,
        dests,
        agrees,
    }))
}

impl HeldCopy {
    /// The Envelopes rebuilt from the Sent copy and its key 9, as the
    /// receipt lists them; empty when they cannot be rebuilt.
    fn rebuild(&self, mesh: &MeshId, limits: &Limits) -> Rebuild {
        let built = self
            .receipt
            .0
            .header(limits)
            .ok()
            .filter(|_| !self.dests.is_empty())
            .and_then(|h| {
                let c = &self.copy;
                seal::rebuild_envelopes(
                    mesh,
                    &self.submit,
                    &h.signer,
                    self.receipt.1.envelope_hlc,
                    &c.body_salt,
                    &c.key_commit,
                    &c.sealed_body,
                    &self.dests,
                    &c.attachments,
                    &self.receipt.1.eids,
                )
                .ok()
            });
        match built {
            Some(bodies) => Rebuild {
                bodies,
                changed: !self.agrees,
            },
            None => Rebuild {
                bodies: Vec::new(),
                changed: true,
            },
        }
    }
}

/// Design §11.3, "Rebuilding the Envelopes", on one of the sender's other
/// devices: checks the Sent copy of variant `msg_id` and its key-9 list
/// against the Submit, and rebuilds the Envelopes from them. `changed` is
/// "your server changed this message": the copy or the list does not agree
/// with the Submit, or the Envelopes it gives are not those the server
/// signed for. `None` until the device holds the SubmissionReceipt, the
/// Submit and the list.
pub fn rebuild_sent_copy(
    dir: &ClientDirectory,
    msg_id: &MessageId,
    copy: &mm_client::SentCopy,
    receipts: &[StoredReceipt],
) -> Result<Option<Rebuild>, String> {
    let limits = *dir.limits();
    Ok(held_copy(dir, msg_id, copy, receipts)?.map(|h| h.rebuild(&dir.mesh(), &limits)))
}

/// The evidence file of one sent variant for one recipient mailbox, as one
/// of the sender's other devices exports it from the Sent copy (design
/// §11.7). Like [`export`], but when the Sent copy or its key 9 does not
/// agree with the Submit it carries no key 9 (and no committed wrap
/// hashes, which come from it): only every Envelope rebuilt, from which
/// the verifier's origin check names the server.
pub fn export_sent_copy(
    secrets: &DeviceSecrets,
    dir: &ClientDirectory,
    msg_id: &MessageId,
    copy: &mm_client::SentCopy,
    receipts: &[StoredReceipt],
    recipient: &MailboxId,
) -> Result<Vec<u8>, String> {
    let limits = *dir.limits();
    let h = held_copy(dir, msg_id, copy, receipts)?
        .ok_or("this device does not hold the Sent copy's statements and lists yet")?;
    let rebuilt = h.rebuild(&dir.mesh(), &limits);
    if rebuilt.bodies.is_empty() {
        return Err(
            "your server changed this message: its Envelopes cannot be rebuilt from the Sent copy"
                .into(),
        );
    }
    let lists = h.agrees.then_some((h.dests.as_slice(), &h.receipt.1));
    bundle(
        secrets,
        dir,
        msg_id,
        &h.submit_obj,
        (&h.copy.mek, &h.copy.sealed),
        receipts,
        recipient,
        rebuilt.bodies,
        lists,
    )
}

/// The certificates a directory record carries: UserCert, DeviceCerts and
/// KeyBundle. Also the KeyBundle's oid.
fn certificates(material: &[u8], limits: &Limits) -> Result<(Vec<SignedObject>, Oid), String> {
    let m = Material::decode(material).map_err(|e| e.to_string())?;
    let decode = |b: &[u8]| SignedObject::decode(b, limits).map_err(|e| e.to_string());
    let bundle = decode(&m.key_bundle)?;
    let bundle_oid = bundle.oid();
    let mut out = vec![decode(&m.user_cert)?];
    for c in &m.device_certs {
        out.push(decode(c)?);
    }
    out.push(bundle);
    Ok((out, bundle_oid))
}

/// The evidence file (design §11.7) of one sent variant for one recipient
/// mailbox, as the sealing device exports it. It discloses the content key
/// and that recipient's wrap secret, and carries every statement the device
/// holds that concerns the message as a whole or that recipient.
#[allow(clippy::too_many_arguments)]
pub fn export(
    secrets: &DeviceSecrets,
    dir: &ClientDirectory,
    msg_id: &MessageId,
    submission: &[u8],
    receipts: &[StoredReceipt],
    recipient: &MailboxId,
) -> Result<Vec<u8>, String> {
    let limits = *dir.limits();
    let mesh = dir.mesh();
    let h = held(msg_id, submission, receipts, &limits)?;
    let rebuilt = h
        .rebuild(&mesh, &limits)?
        .ok_or("the node has not signed for this message yet")?;
    if rebuilt.bodies.is_empty() {
        // A file without the Envelopes proves nothing: the verifier counts
        // none. The SubmissionReceipt this device keeps proves the change.
        return Err("your server changed this message: its Envelopes cannot be rebuilt".into());
    }
    let (_, rcpt) = h.receipt.as_ref().ok_or("no SubmissionReceipt")?;
    let sc = &h.submission.self_copy;
    bundle(
        secrets,
        dir,
        msg_id,
        &h.submission.submit,
        (&sc.mek, &sc.sealed),
        receipts,
        recipient,
        rebuilt.bodies,
        Some((h.dests.as_slice(), rcpt)),
    )
}

/// The evidence file itself: the Submit and the statements held about the
/// whole message or `recipient`, the certificates, the rebuilt Envelopes,
/// the content key and the recipient's wrap secret from the self copy
/// (`self_copy`: the MEK it is sealed to and the sealed secrets), each read
/// capsule's key, and, with `lists` (the Submission's lists, as the device
/// checked them, and the SubmissionReceipt), the list hashes (key 9) and
/// the committed wrap hashes (key 10).
#[allow(clippy::too_many_arguments)]
fn bundle(
    secrets: &DeviceSecrets,
    dir: &ClientDirectory,
    msg_id: &MessageId,
    submit: &SignedObject,
    self_copy: (&mm_core::ids::Kid, &Sealed),
    receipts: &[StoredReceipt],
    recipient: &MailboxId,
    envelopes: Vec<Vec<u8>>,
    lists: Option<(&[SubmissionDest], &SubmissionReceipt)>,
) -> Result<Vec<u8>, String> {
    let limits = *dir.limits();
    let mesh = dir.mesh();

    // The content key and the wrap seed, from the self copy.
    let (sc_mek, sc_sealed) = self_copy;
    let sender_secrets = secrets
        .meks
        .iter()
        .filter(|m| m.kid() == *sc_mek)
        .find_map(|m| {
            seal::open_self_copy(&m.secret, &mesh, &secrets.mailbox, msg_id, sc_sealed).ok()
        })
        .ok_or("the self copy does not open with this device's mailbox keys")?;

    let rec = dir
        .by_mailbox(recipient)
        .ok_or("the recipient's records are not held here")?;
    let own = dir
        .record(&secrets.address)
        .ok_or("this account's own records are not held here")?;
    let rs = sender_secrets.recipient_seed_in(rec.mek.suite(), msg_id, &rec.home, recipient);
    let (mut certs, key_bundle) = certificates(&rec.material, &limits)?;
    let (own_certs, _) = certificates(&own.material, &limits)?;
    certs.extend(own_certs);
    let mut seen_certs = HashSet::new();
    certs.retain(|c| seen_certs.insert(c.oid()));

    // Statements: the Submit, then what the device holds about the whole
    // message or this recipient, each with its Stamp.
    let mut statements = vec![submit.clone()];
    let mut capsules = Vec::new();
    for r in receipts {
        if r.mailbox.is_some_and(|m| m.0 != recipient.0) {
            continue;
        }
        if r.kind == StatementKind::Read {
            let opened = secrets.meks.iter().rev().find_map(|m| {
                receipt::open_capsule(
                    &m.secret,
                    &mesh,
                    &secrets.mailbox,
                    msg_id,
                    &r.statement,
                    &limits,
                )
                .ok()
            });
            if let Some((_, key)) = opened {
                capsules.push(DisclosedCapsule {
                    digest: receipt::digest(&r.statement),
                    capsule: r.statement.clone(),
                    key: key.key,
                    nonce: key.nonce,
                });
            }
        } else if let Ok(obj) = SignedObject::decode(&r.statement, &limits)
            && obj.t() != ObjectType::Message
        {
            statements.push(obj);
        }
        if let Some(stamp) = r.stamp.as_deref()
            && let Ok(obj) = SignedObject::decode(stamp, &limits)
        {
            statements.push(obj);
        }
    }
    let mut seen = HashSet::new();
    statements.retain(|s| seen.insert(s.oid()));

    let (list_hashes, committed) = match lists {
        Some((dests, rcpt)) => (
            Some(
                dests
                    .iter()
                    .map(wrap::dest_list_hash)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?,
            ),
            rcpt.eids
                .iter()
                .zip(dests)
                .map(|(eid, d)| CommittedWraps {
                    eid: *eid,
                    wrap_hashes: d.wrap_hashes.clone(),
                })
                .collect(),
        ),
        None => (None, Vec::new()),
    };
    let bundle = EvidenceBundle {
        statements,
        certificates: certs,
        revocations: Vec::new(),
        envelopes,
        sealed_body: Vec::new(),
        cek: Some(*sender_secrets.cek),
        wraps: vec![DisclosedWrap {
            mailbox: *recipient,
            rs: *rs,
            key_bundle,
        }],
        capsules,
        list_hashes,
        committed,
    };
    Ok(bundle.to_bytes())
}
