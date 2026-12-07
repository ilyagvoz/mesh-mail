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
//! The sender's other devices hold the Sent copy, whose key 9 is a chunked
//! blob they cannot fetch yet; they export nothing here.

use std::collections::HashSet;

use mm_client::{StatementKind, StoredReceipt};
use mm_core::MessageId;
use mm_core::ids::{MailboxId, MeshId, Oid};
use mm_core::object::{ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{
    CommittedWraps, DisclosedCapsule, DisclosedWrap, EvidenceBundle, Submission, SubmissionDest,
    SubmissionDests, SubmissionReceipt, Submit,
};
use mm_crypto::kem::KemPublic as _;
use mm_crypto::{receipt, seal, wrap};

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

    // The content key and the wrap seed, from the self copy.
    let sc = &h.submission.self_copy;
    let sender_secrets = secrets
        .meks
        .iter()
        .filter(|m| m.kid() == sc.mek)
        .find_map(|m| {
            seal::open_self_copy(&m.secret, &mesh, &secrets.mailbox, msg_id, &sc.sealed).ok()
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
    let mut statements = vec![h.submission.submit.clone()];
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

    let list_hashes = h
        .dests
        .iter()
        .map(wrap::dest_list_hash)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let committed = rcpt
        .eids
        .iter()
        .zip(&h.dests)
        .map(|(eid, d)| CommittedWraps {
            eid: *eid,
            wrap_hashes: d.wrap_hashes.clone(),
        })
        .collect();
    let bundle = EvidenceBundle {
        statements,
        certificates: certs,
        revocations: Vec::new(),
        envelopes: rebuilt.bodies,
        sealed_body: Vec::new(),
        cek: Some(*sender_secrets.cek),
        wraps: vec![DisclosedWrap {
            mailbox: *recipient,
            rs: *rs,
            key_bundle,
        }],
        capsules,
        list_hashes: Some(list_hashes),
        committed,
    };
    Ok(bundle.to_bytes())
}
