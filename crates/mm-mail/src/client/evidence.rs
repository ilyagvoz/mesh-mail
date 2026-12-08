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
//! node sends with it. Neither is signed, so they check both against the
//! Submit the sealing device signed as they rebuild the Envelopes from them
//! ([`seal::rebuild_from_sent_copy`], [`seal::check_sent_dests`]). A
//! mismatch shows as "your server changed this message", and their evidence then carries every rebuilt
//! Envelope and no key 9, from which the verifier names the server
//! (design v1.4 §11.3, §11.7, rows 5 and 21).
//!
//! A copy that comes without its list cannot be fully checked, and is never
//! shown as checked. What it says of its body and attachments is still
//! checked against the Submit ([`seal::check_sent_body`]); if that holds the
//! device shows [`Unchecked`], which names no culprit, since a node that
//! could not read the list from its own disk sends the copy the same way.
//! Only a list size that no list agreeing with the Submit can have
//! ([`SubmissionDest::max_list_bytes`]) is the server's change: an honest
//! node writes the list's true size, and that size alone decides whether
//! the list should have come inline.

use std::collections::HashSet;

use mm_client::{DirectoryRecord, StatementKind, StoredReceipt};
use mm_core::MessageId;
use mm_core::ids::{MailboxId, MeshId, NodeId, Oid};
use mm_core::object::{ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, CommittedWraps, DisclosedCapsule, DisclosedWrap, EvidenceBundle, Sealed,
    SentCopy, Submission, SubmissionDest, SubmissionDests, SubmissionReceipt, Submit,
};
use mm_crypto::kem::KemPublic as _;
use mm_crypto::wrap::Secret32;
use mm_crypto::{node, receipt, seal, sig, wrap};

use super::crypto::DeviceSecrets;
use super::directory::{ClientDirectory, Record};
use crate::proto::{self, Material};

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
    /// The device could not check the Sent copy, and shows so: neither "all
    /// fine" nor "your server changed this message". `bodies` is empty and
    /// `changed` false. Only on the sender's other devices.
    pub unchecked: Option<Unchecked>,
}

/// Why one of the sender's other devices could not check a Sent copy: its
/// node sent it without the key-9 list. Nobody signs the reason, so it
/// blames nobody; fetching the list's chunks (not built yet) settles it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unchecked {
    /// The copy names a list too large for a Pull to carry inline
    /// ([`proto::MAX_INLINE_DESTS`]), and no larger than a list that agrees
    /// with the Submit can be: the device must fetch it by its chunks.
    TooLarge {
        /// The list's size in bytes, as the copy's key 9 gives it.
        total: u64,
    },
    /// The list is small enough to come inline and did not: the node may
    /// have failed to read it from its own store, or withheld it. "Your
    /// server did not send this message's recipient lists".
    NotSent,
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
                    unchecked: None,
                },
                Err(_) => Rebuild {
                    bodies: Vec::new(),
                    changed: true,
                    unchecked: None,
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
    /// Key 9 as the node sent it.
    dests: CopyList,
}

/// A Sent copy's key-9 list, as the device received it.
enum CopyList {
    /// Sent with the copy, and parsed.
    Sent(Vec<SubmissionDest>),
    /// The server's doing: a list that does not parse, or a copy whose key 9
    /// names a list larger than any that agrees with the Submit.
    Bad,
    /// Not sent: the device cannot check the copy yet.
    Missing(Unchecked),
}

/// What a Sent copy without its key-9 list is, from the size its key 9
/// claims (`total`, which nobody signs) and the number of lists the Submit
/// signs.
fn missing_list(total: u64, lists: usize, limits: &Limits) -> CopyList {
    if total > SubmissionDest::max_list_bytes(lists, limits) {
        // No list that agrees with the Submit is this large, so an honest
        // node never wrote this size: claiming a size nobody signs is not a
        // way to keep the change from showing.
        CopyList::Bad
    } else if total > proto::MAX_INLINE_DESTS {
        CopyList::Missing(Unchecked::TooLarge { total })
    } else {
        // The origin stores the list before it files the Sent copy, so this
        // list should have come inline. A node that cannot read its own
        // store sends the copy without it too: unchecked, not changed.
        CopyList::Missing(Unchecked::NotSent)
    }
}

/// Reads a Sent copy and its key-9 list on another of the sender's devices,
/// once it holds the SubmissionReceipt the copy names and the Submit that
/// receipt names, signed by the sealing device: one of the devices of the
/// user (`home`, `own`), this device's own home node and mailbox, as `dir`
/// holds it. `None` until then.
fn held_copy(
    dir: &ClientDirectory,
    home: &NodeId,
    own: &MailboxId,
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
        (obj.oid() == sc.submission_receipt
            && body.msg_id == *msg_id
            && body.sender_mailbox == *own)
            .then_some((obj, body))
    }) else {
        return Ok(None);
    };
    // The receipt is this device's own home node's, signed by it, as the
    // client takes a SubmissionReceipt (it names the origin the Envelopes
    // are rebuilt for).
    let signed_by_home = receipt.0.header(&limits).is_ok_and(|h| h.signer == *home)
        && dir.node_key(home).is_some_and(|key| {
            sig::verify::<SubmissionReceipt>(&receipt.0, &key, &dir.mesh(), &limits).is_ok()
        });
    if !signed_by_home {
        return Ok(None);
    }
    // The Submit, signed by the device the receipt names, which must be one
    // of this user's own: the one thing here the server cannot write. The
    // key counts only if the record of this user (`home`, `own`) lists it
    // (design v1.4 row 38: another node's record may carry the same key and
    // mailbox id).
    let Ok((_, device)) = dir.user_device(home, own, &receipt.1.device) else {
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
    let dests = match &copy.dests {
        Some(list) => mm_core::cbor::decode(list, MAX_SUBMISSION)
            .ok()
            .and_then(|v| SubmissionDest::list_from(&v, 9, &limits).ok())
            .map_or(CopyList::Bad, CopyList::Sent),
        None => missing_list(sc.dests.total, submit.dests.len(), &limits),
    };
    Ok(Some(HeldCopy {
        copy: sc,
        submit_obj,
        submit,
        receipt,
        dests,
    }))
}

/// What a device makes of a held Sent copy.
struct CopyRebuild {
    rebuild: Rebuild,
    /// Key 9's list hashes, when the copy and its list agree with the
    /// Submit.
    list_hashes: Option<Vec<[u8; 32]>>,
}

impl HeldCopy {
    /// The Envelopes rebuilt from the Sent copy and its key 9, as the
    /// receipt lists them (empty when they cannot be rebuilt), and whether
    /// the copy and the list agree with the Submit (design v1.4 rows 5 and
    /// 21).
    fn rebuild(&self, mesh: &MeshId, limits: &Limits) -> CopyRebuild {
        let failed = CopyRebuild {
            rebuild: Rebuild {
                bodies: Vec::new(),
                changed: true,
                unchecked: None,
            },
            list_hashes: None,
        };
        let dests = match &self.dests {
            CopyList::Sent(dests) => dests,
            CopyList::Bad => return failed,
            // What the copy says of its body and attachments is checked
            // against the Submit without the list: a change there shows
            // whether or not the list came.
            CopyList::Missing(_)
                if seal::check_sent_body(
                    &self.submit,
                    &self.copy.body_salt,
                    &self.copy.key_commit,
                    &self.copy.sealed_body,
                    &self.copy.attachments,
                )
                .is_err() =>
            {
                return failed;
            }
            CopyList::Missing(why) => {
                return CopyRebuild {
                    rebuild: Rebuild {
                        bodies: Vec::new(),
                        changed: false,
                        unchecked: Some(*why),
                    },
                    list_hashes: None,
                };
            }
        };
        let Ok(h) = self.receipt.0.header(limits) else {
            return failed;
        };
        let c = &self.copy;
        let Ok(r) = seal::rebuild_from_sent_copy(
            mesh,
            &self.submit,
            &h.signer,
            self.receipt.1.envelope_hlc,
            &c.body_salt,
            &c.key_commit,
            &c.sealed_body,
            dests,
            &c.attachments,
            &self.receipt.1.eids,
        ) else {
            return failed;
        };
        let list_hashes = seal::check_sent_dests(&self.submit, dests)
            .ok()
            .filter(|_| r.changed.is_none());
        CopyRebuild {
            rebuild: Rebuild {
                bodies: r.bodies,
                changed: list_hashes.is_none(),
                unchecked: None,
            },
            list_hashes,
        }
    }
}

/// Design §11.3, "Rebuilding the Envelopes", on one of the sender's other
/// devices, whose own home node and mailbox are `home` and `own`: checks the Sent copy of variant
/// `msg_id` and its key-9 list against the Submit, and rebuilds the
/// Envelopes from them. `changed` is "your server changed this message":
/// the copy or the list does not agree with the Submit, the copy claims a
/// list size no such list has, or the Envelopes they give are not those the
/// server signed for. `unchecked` is set, and nothing else, when the node
/// sent the copy without its list: the device shows that it could not
/// check, blaming nobody. `None` until the device holds the
/// SubmissionReceipt and the Submit.
pub fn rebuild_sent_copy(
    dir: &ClientDirectory,
    home: &NodeId,
    own: &MailboxId,
    msg_id: &MessageId,
    copy: &mm_client::SentCopy,
    receipts: &[StoredReceipt],
) -> Result<Option<Rebuild>, String> {
    let limits = *dir.limits();
    Ok(held_copy(dir, home, own, msg_id, copy, receipts)?
        .map(|h| h.rebuild(&dir.mesh(), &limits).rebuild))
}

/// The evidence file of one sent variant for one recipient mailbox, as one
/// of the sender's other devices exports it from the Sent copy (design
/// §11.7). Like [`export`], but when the Sent copy or its key 9 does not
/// agree with the Submit it carries no key 9: only every Envelope rebuilt,
/// from which the verifier's origin check names the server. The committed
/// wrap hashes (key 10) come from the list the rebuilt Envelopes carry, so
/// they go in whenever the Envelopes rebuild. A copy its node sent without
/// the list makes no file: the error says the device cannot check it yet
/// ([`Unchecked`]).
///
/// This device did not seal the message, so it holds only the recipient's
/// current records: once the recipient has rotated its keys, the file
/// discloses no wrap secret (see [`export`]).
pub fn export_sent_copy(
    secrets: &DeviceSecrets,
    dir: &ClientDirectory,
    msg_id: &MessageId,
    copy: &mm_client::SentCopy,
    receipts: &[StoredReceipt],
    recipient: &MailboxId,
) -> Result<Vec<u8>, String> {
    let limits = *dir.limits();
    let h = held_copy(dir, &secrets.home, &secrets.mailbox, msg_id, copy, receipts)?
        .ok_or("this device does not hold the Sent copy's statements and lists yet")?;
    let rebuilt = h.rebuild(&dir.mesh(), &limits);
    let dests = match &h.dests {
        CopyList::Missing(why) => {
            return Err(format!(
                "this device cannot check the Sent copy yet: {}",
                match why {
                    Unchecked::TooLarge { .. } =>
                        "your server says its recipient lists are too large to come with it",
                    Unchecked::NotSent => "your server did not send its recipient lists",
                }
            ));
        }
        CopyList::Sent(dests) if !rebuilt.rebuild.bodies.is_empty() => dests,
        _ => {
            return Err(
                "your server changed this message: its Envelopes cannot be rebuilt from the Sent copy"
                    .into(),
            );
        }
    };
    bundle(
        secrets,
        dir,
        msg_id,
        &h.submit_obj,
        (&h.copy.mek, &h.copy.sealed),
        &[],
        receipts,
        recipient,
        rebuilt.rebuild.bodies,
        rebuilt.list_hashes,
        committed(&h.receipt.1, dests),
    )
}

/// The committed wrap hashes (evidence key 10): for each Envelope the
/// receipt lists, the sorted wrap hashes of its list.
fn committed(rcpt: &SubmissionReceipt, dests: &[SubmissionDest]) -> Vec<CommittedWraps> {
    rcpt.eids
        .iter()
        .zip(dests)
        .map(|(eid, d)| CommittedWraps {
            eid: *eid,
            wrap_hashes: d.wrap_hashes.clone(),
        })
        .collect()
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
///
/// The wrap secret names the recipient's KeyBundle the wrap was sealed to,
/// which the file carries (keys 7 and 2): `sealed_to` holds the recipients'
/// records as they were when this device sealed the variant
/// ([`mm_client::SentVariant::sealed_to`]), so a recipient that has since
/// rotated its keys is still judged by the ones it had. A record counts
/// only if re-sealing the wrap to its key gives a wrap hash the sender
/// filed, as the verifier's re-seal check will; when no record held here
/// does (a variant sealed before the device kept them, whose recipient has
/// rotated since), the file discloses no wrap secret, rather than one for
/// a key the sender never sealed to. The re-seal check then is not done,
/// so "could open" is not shown. That spares the file a failed check, not
/// the sender the blame: the verifier weighs a rejection by the recipient
/// the same way whether the re-seal check failed or was not done, and one
/// that only a passed re-seal could refute stands against the sender,
/// unless the commitment or origin check points to a server
/// ([`mm_crypto::evidence::weigh`], design §11.5).
#[allow(clippy::too_many_arguments)]
pub fn export(
    secrets: &DeviceSecrets,
    dir: &ClientDirectory,
    msg_id: &MessageId,
    submission: &[u8],
    sealed_to: &[DirectoryRecord],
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
        sealed_to,
        receipts,
        recipient,
        rebuilt.bodies,
        Some(
            h.dests
                .iter()
                .map(wrap::dest_list_hash)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?,
        ),
        committed(rcpt, &h.dests),
    )
}

/// The evidence file itself: the Submit and the statements held about the
/// whole message or `recipient`, the certificates, the rebuilt Envelopes,
/// the content key and the recipient's wrap secret from the self copy
/// (`self_copy`: the MEK it is sealed to and the sealed secrets), each read
/// capsule's key, the list hashes (key 9) when the device checked them
/// against the Submit, and the committed wrap hashes (key 10). The wrap
/// secret goes in only with the recipient's record it was sealed to
/// ([`sealed_record`]), from `sealed_to` or the directory.
#[allow(clippy::too_many_arguments)]
fn bundle(
    secrets: &DeviceSecrets,
    dir: &ClientDirectory,
    msg_id: &MessageId,
    submit: &SignedObject,
    self_copy: (&mm_core::ids::Kid, &Sealed),
    sealed_to: &[DirectoryRecord],
    receipts: &[StoredReceipt],
    recipient: &MailboxId,
    envelopes: Vec<Vec<u8>>,
    list_hashes: Option<Vec<[u8; 32]>>,
    committed: Vec<CommittedWraps>,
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

    let accepts = accepted(receipts, msg_id, recipient, &limits);
    let sealed = sealed_record(
        dir,
        sealed_to,
        &sender_secrets,
        msg_id,
        recipient,
        &accepts,
        &committed,
    );
    // The recipient's record as the directory holds it now, on the node
    // the wrap was sealed for or that accepted the message: its UserCert
    // and DeviceCerts go in too, so devices enrolled or renewed since the
    // sealing still count (a certificate added to the file only adds ways
    // for a device to be valid).
    let home = sealed
        .as_ref()
        .map(|(rec, _)| rec.home)
        .or_else(|| accepts.first().map(|(home, _)| *home));
    let current = match home {
        Some(home) => dir.by_home_mailbox(&home, recipient),
        None => dir.by_mailbox(recipient),
    };
    let mut certs = Vec::new();
    let mut wraps = Vec::new();
    if let Some((rec, rs)) = &sealed {
        let (sealed_certs, key_bundle) = certificates(&rec.material, &limits)?;
        certs.extend(sealed_certs);
        wraps.push(DisclosedWrap {
            mailbox: *recipient,
            rs: **rs,
            key_bundle,
        });
    }
    match &current {
        Some(rec) => certs.extend(certificates(&rec.material, &limits)?.0),
        None if sealed.is_none() => return Err("the recipient's records are not held here".into()),
        None => {}
    }
    let own = dir
        .record(&secrets.address)
        .ok_or("this account's own records are not held here")?;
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

    let bundle = EvidenceBundle {
        statements,
        certificates: certs,
        revocations: Vec::new(),
        envelopes,
        sealed_body: Vec::new(),
        cek: Some(*sender_secrets.cek),
        wraps,
        capsules,
        list_hashes,
        committed,
    };
    Ok(bundle.to_bytes())
}

/// The held AcceptReceipts for `recipient` of message `msg_id`: each one's
/// signer, the recipient's home node, and the wrap hash it filed.
fn accepted(
    receipts: &[StoredReceipt],
    msg_id: &MessageId,
    recipient: &MailboxId,
    limits: &Limits,
) -> Vec<(NodeId, [u8; 32])> {
    receipts
        .iter()
        .filter(|r| r.kind == StatementKind::Accept)
        .filter_map(|r| SignedObject::decode(&r.statement, limits).ok())
        .filter_map(|obj| {
            let signer = obj.header(limits).ok()?.signer;
            let body = obj.parse::<AcceptReceipt>(limits).ok()?.body;
            (body.msg_id == *msg_id && body.mailbox == *recipient)
                .then_some((signer, body.wrap_hash))
        })
        .collect()
}

/// The recipient's record whose KeyBundle its wrap was sealed to, with the
/// wrap secret `rs` for it: of the records held for `recipient`, those this
/// device sealed with (`sealed_to`) first, then those its directory holds
/// now, the first to which re-sealing the wrap, as the verifier's re-seal
/// check does (design §11.7, "Could open"), gives the wrap hash that the
/// recipient's node filed: that of a held AcceptReceipt the record's home
/// node signed (`accepts`), or, with none held, one the sender committed
/// to (key 10). Mailbox ids are unique only per node, and in suite 1 the
/// wrap does not bind the home node, so a namesake on another node that
/// publishes the same mailbox key would match the hash too: the home node
/// of the acceptance tells it apart. `None` when no held record gives one.
fn sealed_record(
    dir: &ClientDirectory,
    sealed_to: &[DirectoryRecord],
    sender: &seal::SenderSecrets,
    msg_id: &MessageId,
    recipient: &MailboxId,
    accepts: &[(NodeId, [u8; 32])],
    committed: &[CommittedWraps],
) -> Option<(Record, Secret32)> {
    let mesh = dir.mesh();
    let filed = |rec: &Record, hash: &[u8; 32]| {
        if accepts.is_empty() {
            committed.iter().any(|c| c.wrap_hashes.contains(hash))
        } else {
            accepts
                .iter()
                .any(|(home, h)| *home == rec.home && h == hash)
        }
    };
    let candidates = sealed_to
        .iter()
        .filter_map(|r| dir.check(&r.material).ok())
        .chain(dir.records())
        .filter(|r| r.mailbox == *recipient);
    for rec in candidates {
        let to = seal::Recipient {
            mailbox: *recipient,
            uik: rec.uik.kid(),
            home: rec.home,
            mek: rec.mek,
        };
        // The Message may or may not have asked for certified read, which
        // adds K3 to the wrap: one of the two is the wrap the sender made.
        let committed_to = [false, true].into_iter().any(|certified| {
            seal::recipient_entry(
                &sender.wrap_seed,
                &sender.cek,
                certified,
                &mesh,
                msg_id,
                &to,
            )
            .and_then(|entry| node::file_entry(&entry))
            .is_ok_and(|f| filed(&rec, &f.wrap_hash))
        });
        if committed_to {
            let rs = sender.recipient_seed_in(rec.mek.suite(), msg_id, &rec.home, recipient);
            return Some((rec, rs));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(total: u64, lists: usize) -> Result<Option<Unchecked>, ()> {
        match missing_list(total, lists, &Limits::default()) {
            CopyList::Missing(why) => Ok(Some(why)),
            CopyList::Bad => Err(()),
            CopyList::Sent(_) => Ok(None),
        }
    }

    /// A Sent copy without its key-9 list: unchecked when its claimed size
    /// may be true, the server's change when no list that agrees with the
    /// Submit is that large.
    #[test]
    fn a_missing_list_is_unchecked_unless_its_size_is_impossible() {
        let limits = Limits::default();
        assert_eq!(class(300, 1), Ok(Some(Unchecked::NotSent)));
        let one = SubmissionDest::max_list_bytes(1, &limits);
        assert_eq!(class(one, 1), Ok(Some(Unchecked::NotSent)));
        assert_eq!(class(one + 1, 1), Err(()));
        assert_eq!(
            class(proto::MAX_INLINE_DESTS, 1),
            Err(()),
            "one list never reaches the inline limit"
        );
        // Over the inline limit, with lists enough for it to be true.
        let lists = 16;
        let max = SubmissionDest::max_list_bytes(lists, &limits);
        assert!(max > proto::MAX_INLINE_DESTS);
        assert_eq!(
            class(proto::MAX_INLINE_DESTS, lists),
            Ok(Some(Unchecked::NotSent))
        );
        let total = proto::MAX_INLINE_DESTS + 1;
        assert_eq!(class(total, lists), Ok(Some(Unchecked::TooLarge { total })));
        assert_eq!(
            class(max, lists),
            Ok(Some(Unchecked::TooLarge { total: max }))
        );
        assert_eq!(class(max + 1, lists), Err(()));
        assert_eq!(class(u64::MAX, limits.max_submit_refs), Err(()));
    }

    mod namesakes {
        use mm_core::object::{Seq, Statement};
        use mm_core::types::{NodeKeys, UserCert, UserCertKind};
        use mm_crypto::keys::MailboxKey;
        use mm_crypto::{KemSecretKey, Signer as _, SigningKey};
        use zeroize::Zeroizing;

        use super::super::*;
        use crate::proto::{Material, NodeEntry};

        const NOW_MS: u64 = 1_780_000_000_000;

        fn key(label: &str) -> [u8; 32] {
            use sha2::{Digest, Sha256};
            Sha256::digest(format!("namesake {label}").as_bytes()).into()
        }

        fn node(name: &str) -> (SigningKey, NodeEntry) {
            let signing = SigningKey::from_seed(&key(&format!("node {name}")));
            let entry = NodeEntry {
                id: signing.kid().0,
                key: signing.public_key().to_bytes(),
                name: name.to_owned(),
            };
            (signing, entry)
        }

        fn signed<B: mm_core::object::Body>(key: &SigningKey, mesh: &MeshId, body: B) -> Vec<u8> {
            sig::sign(
                key,
                &Statement::new(*mesh, key.kid(), NOW_MS << 16, Seq::None, body),
            )
            .unwrap()
            .to_bytes()
        }

        /// `user`'s record as node `name` publishes it: the same mailbox
        /// id, identity key, device and mailbox key on every node, so only
        /// the UserCert's signer, the home node, differs.
        fn record(mesh: &MeshId, name: &str, user: &DeviceSecrets) -> Vec<u8> {
            let (signing, _) = node(name);
            let release = KemSecretKey::from_bytes(key(&format!("release {name}"))).public_key();
            let (device_cert, key_bundle) = user.enrolment(mesh, NOW_MS);
            Material {
                address: format!("z@{name}"),
                mailbox: user.mailbox,
                user_cert: signed(
                    &signing,
                    mesh,
                    UserCert {
                        local: "z".into(),
                        mailbox: user.mailbox,
                        uik_pk: user.uik.public_key().to_bytes(),
                        prev: None,
                        kind: UserCertKind::NewAccount,
                        rot_sig: None,
                        moved: None,
                    },
                ),
                device_certs: vec![device_cert.to_bytes()],
                key_bundle: key_bundle.to_bytes(),
                node_keys: signed(
                    &signing,
                    mesh,
                    NodeKeys {
                        epoch: 1,
                        suite: 1,
                        handshake_pk: signing.public_key().to_bytes().to_vec(),
                        release_pk: release.0.to_vec(),
                        not_before: NOW_MS - 1000,
                        not_after: NOW_MS + 3650 * 86_400_000,
                        bundle_pk: release.0.to_vec(),
                    },
                ),
            }
            .encode()
        }

        /// The wrap hash the home node files for the sender's wrap to `rec`.
        fn wrap_hash(
            mesh: &MeshId,
            sender: &seal::SenderSecrets,
            msg_id: &MessageId,
            rec: &Record,
        ) -> [u8; 32] {
            let to = seal::Recipient {
                mailbox: rec.mailbox,
                uik: rec.uik.kid(),
                home: rec.home,
                mek: rec.mek,
            };
            let entry =
                seal::recipient_entry(&sender.wrap_seed, &sender.cek, false, mesh, msg_id, &to)
                    .unwrap();
            node::file_entry(&entry).unwrap().wrap_hash
        }

        /// Mailbox ids are unique only per node, and in suite 1 the wrap
        /// does not bind the home node: a namesake of the recipient on
        /// another node that publishes the same identity and mailbox keys
        /// gives the same wrap hash. The record the file names is the one
        /// on the node that accepted the message, whichever of the two is
        /// held first.
        #[test]
        fn the_accepting_node_tells_a_namesake_apart() {
            let mesh = MeshId(key("mesh"));
            let (n1, e1) = node("n1");
            let (n2, e2) = node("n2");
            let dir = ClientDirectory::new(mesh);
            dir.set_nodes(&[e1, e2]);
            let user = DeviceSecrets {
                address: "z@n1".into(),
                mailbox: MailboxId(key("mailbox")[..16].try_into().unwrap()),
                home: n1.kid(),
                uik: SigningKey::from_seed(&key("uik")),
                device: SigningKey::from_seed(&key("device")),
                device_kem: KemSecretKey::from_bytes(key("device kem")),
                device_name: "Z".into(),
                primary: true,
                meks: vec![MailboxKey {
                    epoch: 1,
                    secret: KemSecretKey::from_bytes(key("mek")),
                }],
            };
            let on_n1 = dir.add(&record(&mesh, "n1", &user)).unwrap();
            let on_n2 = dir.add(&record(&mesh, "n2", &user)).unwrap();
            assert_eq!((on_n1.home, on_n2.home), (n1.kid(), n2.kid()));
            assert_eq!(on_n1.mailbox, on_n2.mailbox);

            let sender = seal::SenderSecrets {
                cek: Zeroizing::new(key("cek")),
                wrap_seed: Zeroizing::new(key("wrap seed")),
            };
            let msg_id = MessageId(key("message"));
            let hash = wrap_hash(&mesh, &sender, &msg_id, &on_n2);
            assert_eq!(
                hash,
                wrap_hash(&mesh, &sender, &msg_id, &on_n1),
                "the namesake's wrap hash is the same"
            );
            let kept = |rec: &Record| DirectoryRecord {
                address: rec.address.clone(),
                mailbox: mm_client::MailboxId(rec.mailbox.0),
                material: rec.material.clone(),
            };
            let pick = |sealed_to: &[DirectoryRecord], accepted_by: &NodeId| {
                sealed_record(
                    &dir,
                    sealed_to,
                    &sender,
                    &msg_id,
                    &user.mailbox,
                    &[(*accepted_by, hash)],
                    &[],
                )
                .map(|(rec, _)| rec.home)
            };
            for accepted_by in [n1.kid(), n2.kid()] {
                // From the directory, which holds both.
                assert_eq!(pick(&[], &accepted_by), Some(accepted_by));
                // From the records kept at sealing, in either order.
                let both = [kept(&on_n1), kept(&on_n2)];
                assert_eq!(pick(&both, &accepted_by), Some(accepted_by));
                let both = [kept(&on_n2), kept(&on_n1)];
                assert_eq!(pick(&both, &accepted_by), Some(accepted_by));
            }
            // An acceptance by a node that holds no such record names none.
            let other = SigningKey::from_seed(&key("node n3")).kid();
            assert!(pick(&[], &other).is_none());
        }
    }
}
