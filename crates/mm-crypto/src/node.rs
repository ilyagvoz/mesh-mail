//! The crypto a node does for mail (design v1.4 §11.3 origin checks,
//! §11.4 filing and release, §11.7 receipt envelopes, §20.1). Storage,
//! routing and signing policy live in the node; this module only computes
//! and checks.

use mm_core::MessageId;
use mm_core::cbor;
use mm_core::ids::{self, Eid, Kid, MeshId, NodeId, Oid};
use mm_core::object::{ObjectType, Seq, SignedObject, Statement};
use mm_core::params::Limits;
use mm_core::types::mail::recipient_list_from;
use mm_core::types::{
    AcceptReceipt, AttachmentInfo, Bounce, DeliveryReceipt, Envelope, ReceiptItem, ReceiptItemKind,
    RecipientEntry, ReleaseReceipt, Sealed, Submission, SubmissionDest, Submit, Which,
};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::grant;
use crate::hpke;
use crate::info;
use crate::kem::{KemPublicKey, KemSecretKey};
use crate::pad;
use crate::sig::{self, PublicKey, Verified};
use crate::wrap;

/// Origin check 3: `msg_id` recomputes from the body.
pub fn check_msg_id(
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    msg_id: &MessageId,
) -> Result<(), CryptoError> {
    if ids::msg_id(body_salt, key_commit, sealed_body) != *msg_id {
        return Err(CryptoError::Mismatch("msg_id"));
    }
    Ok(())
}

/// Origin checks 2 and 3 (§11.3 "On the origin node") on a Submission whose
/// Submit verified, with its destination list (inline, or fetched from its
/// chunked blob): lists and attachments within `max_submit_refs` and the
/// size within `max_message_bytes` (status 3); `msg_id` recomputes; the
/// Submission's `prio`, `ttl` and attachment roots are the Submit's; Submit
/// `dests` lists the node ids of `dests` in order; each entry's `wraps`
/// recomputes from its `wrap_hashes`; and Submit `lists` recomputes from
/// the entries (status 8). The clock (`ttl` ≤ now + `max_ttl`) and the
/// node's own rules (allied destinations, live epochs) are the node's.
pub fn check_submission(
    submission: &Submission,
    submit: &Submit,
    dests: &[SubmissionDest],
    limits: &Limits,
) -> Result<(), CryptoError> {
    if dests.is_empty() || dests.len() + submission.attachments.len() > limits.max_submit_refs {
        return Err(CryptoError::TooLarge(
            "sealed lists and attachments over max_submit_refs",
        ));
    }
    let size = submission
        .attachments
        .iter()
        .try_fold(submission.sealed_body.len() as u64, |sum, a| {
            sum.checked_add(a.total)
        });
    if size.is_none_or(|s| s > limits.max_message_bytes as u64) {
        return Err(CryptoError::TooLarge("message over max_message_bytes"));
    }
    check_msg_id(
        &submission.body_salt,
        &submission.key_commit,
        &submission.sealed_body,
        &submit.msg_id,
    )?;
    if submission.prio != submit.prio
        || submission.ttl != submit.ttl
        || size != Some(submit.size)
        || submission.attachments.len() != submit.attachments.len()
        || submission
            .attachments
            .iter()
            .zip(&submit.attachments)
            .any(|(a, r)| a.root != *r)
    {
        return Err(CryptoError::Mismatch(
            "the Submission's prio, ttl, size or attachments differ from the Submit",
        ));
    }
    if dests.len() != submit.dests.len()
        || dests.iter().zip(&submit.dests).any(|(d, n)| d.node != *n)
    {
        return Err(CryptoError::Mismatch(
            "Submit dests does not list the Submission's destinations in order",
        ));
    }
    let mut lhs = Vec::with_capacity(dests.len());
    for d in dests {
        if !wrap::is_sorted_strictly(&d.wrap_hashes)
            || !wrap::eq32(&wrap::wraps_commitment(&d.wrap_hashes), &d.wraps)
        {
            return Err(CryptoError::Mismatch(
                "a destination's wraps does not recompute from its wrap_hashes",
            ));
        }
        lhs.push(wrap::dest_list_hash(d)?);
    }
    if !wrap::eq32(&wrap::lists_hash(&lhs), &submit.lists) {
        return Err(CryptoError::Mismatch(
            "Submit lists does not recompute from the destinations",
        ));
    }
    Ok(())
}

/// The Envelopes of one Submission (§11.3 origin step 6), in the order of
/// Submission key 4, each from exactly that entry and the Submission's
/// other fields: the body through `msg_id`, `prio`, `ttl` and attachments
/// from the Submit and the Submission, the list, epoch, suite and `wraps`
/// from the entry.
pub fn envelopes(
    submit: &Submit,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    dests: &[SubmissionDest],
    attachments: &[AttachmentInfo],
) -> Vec<Envelope> {
    dests
        .iter()
        .map(|d| Envelope {
            msg_id: submit.msg_id,
            dest: d.node,
            ttl: submit.ttl,
            prio: submit.prio,
            body_salt: *body_salt,
            key_commit: *key_commit,
            body: sealed_body.to_vec(),
            release_epoch: d.release_epoch,
            suite: d.suite,
            rcpts_sealed: d.rcpts_sealed.clone(),
            attachments: attachments.to_vec(),
            wraps: d.wraps,
        })
        .collect()
}

/// The Envelope statements the origin signs: every one with the origin's
/// node id as `signer` and the same `hlc`, the one its SubmissionReceipt
/// states as `envelope_hlc`.
pub fn envelope_statements(
    mesh: &MeshId,
    origin: &NodeId,
    envelope_hlc: u64,
    envelopes: Vec<Envelope>,
) -> Vec<Statement<Envelope>> {
    envelopes
        .into_iter()
        .map(|e| Statement::new(*mesh, *origin, envelope_hlc, Seq::None, e))
        .collect()
}

/// The exact Envelope bodies the origin signs for a Submission, which the
/// sender's device rebuilds (§11.3 "Rebuilding the Envelopes"); each body's
/// `oid` is its `eid`.
#[allow(clippy::too_many_arguments)]
pub fn envelope_bodies(
    mesh: &MeshId,
    origin: &NodeId,
    envelope_hlc: u64,
    submit: &Submit,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    dests: &[SubmissionDest],
    attachments: &[AttachmentInfo],
) -> Result<Vec<Vec<u8>>, CryptoError> {
    let envs = envelopes(
        submit,
        body_salt,
        key_commit,
        sealed_body,
        dests,
        attachments,
    );
    envelope_statements(mesh, origin, envelope_hlc, envs)
        .iter()
        .map(|s| s.encode().map_err(CryptoError::from))
        .collect()
}

/// Opens a sealed recipient list with the release key of its epoch and
/// strips it strictly (§11.3 step 6, §11.4 step 2). Any failure is Bounce
/// reason 8. The decoded CBOR tree, which held the escrowed key halves, is
/// wiped before return.
pub fn open_recipient_list(
    release_sk: &KemSecretKey,
    mesh: &MeshId,
    dest: &NodeId,
    msg_id: &MessageId,
    release_epoch: u64,
    sealed: &Sealed,
    limits: &Limits,
) -> Result<Vec<RecipientEntry>, CryptoError> {
    if sealed.len() > limits.max_rcpts_sealed {
        return Err(CryptoError::TooLarge("sealed recipient list"));
    }
    let padded = hpke::open(
        release_sk,
        sealed,
        &info::rcpts(mesh, dest, msg_id, release_epoch)?,
        b"",
    )?;
    let list = pad::unpad(&padded)?;
    let mut value =
        cbor::decode(list, limits.max_rcpts_sealed).map_err(|e| CryptoError::Format(e.into()))?;
    let entries = recipient_list_from(&value, limits);
    value.wipe();
    Ok(entries?)
}

/// What the destination node stores and signs for one recipient entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filing {
    pub h2: [u8; 32],
    pub h3: Option<[u8; 32]>,
    pub wrap_hash: [u8; 32],
}

/// `h2`, `h3` and `wrap_hash = SHA-256(mek ‖ enc1 ‖ ct1 ‖ kw ‖ h2 [‖ h3])`
/// for an entry (§11.4 step 3).
pub fn file_entry(entry: &RecipientEntry) -> Result<Filing, CryptoError> {
    wrap::check_wrap_lengths(&entry.enc1, &entry.ct1)?;
    let h2 = wrap::h2(&entry.k2);
    let h3 = entry.k3.as_ref().map(wrap::h3);
    Ok(Filing {
        h2,
        h3,
        wrap_hash: wrap::wrap_hash(
            &entry.mek,
            &entry.enc1,
            &entry.ct1,
            &entry.kw,
            &h2,
            h3.as_ref(),
        ),
    })
}

/// Why the destination files nothing of an Envelope: the one Bounce that
/// is then its whole acceptance (§11.4 step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ListBounce {
    /// An entry's wrap cannot be hashed (wrong lengths): reason 8.
    CannotOpen = 8,
    /// The wrap hashes do not give the Envelope's `wraps`: reason 13.
    Commitment = 13,
}

impl ListBounce {
    pub fn reason(self) -> u64 {
        self as u64
    }
}

/// §11.4 step 2: every entry's filing values, if the list's wrap
/// commitment recomputes to the Envelope's `wraps`. Otherwise the node
/// files no entry of the Envelope and signs one Bounce (mailbox null), so
/// an honest node never signs an AcceptReceipt for a wrap the sender did
/// not commit to.
pub fn check_wraps(
    entries: &[RecipientEntry],
    wraps: &[u8; 32],
) -> Result<Vec<Filing>, ListBounce> {
    let filings = entries
        .iter()
        .map(file_entry)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ListBounce::CannotOpen)?;
    let hashes: Vec<[u8; 32]> = filings.iter().map(|f| f.wrap_hash).collect();
    if !wrap::eq32(&wrap::wraps_commitment(&hashes), wraps) {
        return Err(ListBounce::Commitment);
    }
    Ok(filings)
}

/// A release grant and its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub grant: Sealed,
    pub grant_hash: [u8; 32],
}

/// Seals the grant of an escrowed key to a device (§11.4 Release; §11.5
/// OpenRelease with `which` = 3 and the DeliveryReceipt's nonce).
/// `device_kem` is the KEM key of a DeviceCert of the device valid when K2
/// was first released against this DeliveryReceipt, for the K2 and the K3
/// grant alike (design v1.4 row 11).
pub fn release_grant(
    escrowed: &[u8; 32],
    which: Which,
    delivery: &DeliveryReceipt,
    device: &Kid,
    device_kem: &KemPublicKey,
    mesh: &MeshId,
) -> Result<Release, CryptoError> {
    let grant = grant::seal_grant(
        escrowed,
        &delivery.nonce,
        which,
        device,
        device_kem,
        mesh,
        &delivery.msg_id,
    )?;
    Ok(Release {
        grant_hash: grant::grant_hash(&grant),
        grant,
    })
}

/// The ReleaseReceipt body for a grant. `predecessor` is the DeliveryReceipt
/// for `which` = 2 and the status-2 ReadReceipt for `which` = 3.
pub fn release_receipt(
    predecessor: Oid,
    delivery: &DeliveryReceipt,
    device: Kid,
    which: Which,
    release: &Release,
) -> ReleaseReceipt {
    ReleaseReceipt {
        predecessor,
        msg_id: delivery.msg_id,
        mailbox: delivery.mailbox,
        device,
        wrap_hash: delivery.wrap_hash,
        grant_hash: release.grant_hash,
        which,
    }
}

/// Slack for a ReceiptEnvelope's header and clear fields around `sealed`,
/// so that a sealed batch that fits leaves the whole statement within
/// `max_envelope_bytes`.
pub const RECEIPT_ENVELOPE_OVERHEAD: usize = 256;

/// Seals the items of a ReceiptEnvelope to its destination node's release
/// key (design v1.4 §11.7): the CBOR array `I`, padded as recipient lists
/// are to `max(min_padded_receipts, Padmé(len(I) + 1))`, under
/// `"MM1-RCPTENV" ‖ mesh ‖ dest ‖ u32_be(release_epoch)`. 1 to 32 items.
#[allow(clippy::too_many_arguments)]
pub fn seal_receipt_items(
    rng: &mut impl crate::rng::SecureRng,
    mesh: &MeshId,
    dest: &NodeId,
    release_epoch: u64,
    release_pk: &KemPublicKey,
    items: &[ReceiptItem],
    limits: &Limits,
) -> Result<Sealed, CryptoError> {
    if items.is_empty() || items.len() > mm_core::types::receipts::MAX_RECEIPT_ITEMS {
        return Err(CryptoError::Invalid(
            "a receipt envelope holds 1 to 32 items",
        ));
    }
    let list = Zeroizing::new(cbor::encode(&ReceiptItem::list_value(items)));
    let padded = Zeroizing::new(pad::pad_padme(&list, limits.min_padded_receipts));
    let sealed = hpke::seal(
        rng,
        release_pk,
        &info::rcptenv(mesh, dest, release_epoch)?,
        b"",
        &padded,
    )?;
    if sealed.len() + RECEIPT_ENVELOPE_OVERHEAD > limits.max_envelope_bytes {
        return Err(CryptoError::TooLarge("receipt envelope items"));
    }
    Ok(sealed)
}

/// Opens a ReceiptEnvelope's items at the node it is addressed to, with the
/// release key of its `release_epoch`, and strips the padding strictly
/// (§11.7). The caller then drops each item whose statement does not
/// verify.
pub fn open_receipt_items(
    release_sk: &KemSecretKey,
    mesh: &MeshId,
    dest: &NodeId,
    release_epoch: u64,
    sealed: &Sealed,
    limits: &Limits,
) -> Result<Vec<ReceiptItem>, CryptoError> {
    if sealed.len() > limits.max_envelope_bytes {
        return Err(CryptoError::TooLarge("receipt envelope items"));
    }
    let padded = hpke::open(
        release_sk,
        sealed,
        &info::rcptenv(mesh, dest, release_epoch)?,
        b"",
    )?;
    let list = pad::unpad(&padded)?;
    let value =
        cbor::decode(list, limits.max_envelope_bytes).map_err(|e| CryptoError::Format(e.into()))?;
    Ok(ReceiptItem::list_from(&value, limits)?)
}

/// Whether a relay that holds an Envelope counts a ReceiptEnvelope's key 22
/// as its acceptance (§20.1): only when it is signed by that Envelope's
/// `dest`.
pub fn relay_counts_acceptance(receipt_envelope_signer: &NodeId, envelope_dest: &NodeId) -> bool {
    receipt_envelope_signer == envelope_dest
}

/// The acceptance of one filed Envelope as the origin counts it (§11.7,
/// §20.1): the AcceptReceipts and the Bounces made at filing (reasons 2–6
/// and 8–13) among the opened items, signed by the Envelope's `dest` and
/// naming its `eid` and `msg_id`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acceptance {
    pub accepts: Vec<Verified<AcceptReceipt>>,
    pub bounces: Vec<Verified<Bounce>>,
}

impl Acceptance {
    /// Whether anything inside answers the Envelope. A key 22 that nothing
    /// inside answers is the signer's misbehaviour, and counts as no
    /// acceptance.
    pub fn answered(&self) -> bool {
        !self.accepts.is_empty() || !self.bounces.is_empty()
    }
}

/// Counts the acceptance of the Envelope `eid` of `msg_id` from opened
/// items, keeping only statements that verify under `dest_key` (the
/// Envelope's `dest`). Items that do not verify, name another Envelope or
/// carry a Bounce reason not made at filing are dropped.
pub fn acceptance(
    items: &[ReceiptItem],
    eid: &Eid,
    msg_id: &MessageId,
    dest_key: &PublicKey,
    mesh: &MeshId,
    limits: &Limits,
) -> Acceptance {
    let mut out = Acceptance::default();
    for item in items.iter().filter(|i| i.msg_id == *msg_id) {
        let Ok(obj) = SignedObject::decode(&item.data, limits) else {
            continue;
        };
        match (item.kind, obj.t()) {
            (ReceiptItemKind::Statement, ObjectType::AcceptReceipt) => {
                if let Ok(a) = sig::verify::<AcceptReceipt>(&obj, dest_key, mesh, limits)
                    && a.body().eid == *eid
                    && a.body().msg_id == *msg_id
                    && !out.accepts.iter().any(|x| x.oid() == a.oid())
                {
                    out.accepts.push(a);
                }
            }
            (ReceiptItemKind::Bounce | ReceiptItemKind::Statement, ObjectType::Bounce) => {
                if let Ok(b) = sig::verify::<Bounce>(&obj, dest_key, mesh, limits)
                    && b.body().eid == *eid
                    && b.body().msg_id == *msg_id
                    && matches!(b.body().reason, 2..=6 | 8..=13)
                    && !out.bounces.iter().any(|x| x.oid() == b.oid())
                {
                    out.bounces.push(b);
                }
            }
            _ => {}
        }
    }
    out
}
