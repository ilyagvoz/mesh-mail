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
    AcceptReceipt, AttachmentInfo, Bounce, DeliveryReceipt, DeviceCert, Envelope, ReceiptItem,
    ReceiptItemKind, RecipientEntry, ReleaseReceipt, Sealed, Submission, SubmissionDest, Submit,
    Which,
};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::grant;
use crate::info;
use crate::kem::{AnyKemPublicKey, KemPublic, KemSecret};
use crate::pad;
use crate::sig::{self, PublicKey, Verified};
use crate::suite::Suite;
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
/// chunked blob): lists and attachments within `max_submit_refs`,
/// attachments within `max_attachments` (design v1.4 row 29) and the size
/// within `max_message_bytes` (status 3); `msg_id` recomputes; the
/// Submission's `prio`, `ttl` and attachment roots are the Submit's; Submit
/// `dests` lists the node ids of `dests` in order; each entry's `wraps`
/// recomputes from its `wrap_hashes`; and Submit `lists` recomputes from
/// the entries (status 8). The clock (`ttl` ≤ now + `max_ttl`) and the
/// node's own rules (allied destinations, live epochs) are the node's.
/// Every Envelope the Submission gives fits `max_envelope_bytes` (status 3,
/// [`check_envelope_sizes`]).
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
    // Design v1.4 row 29: at most `max_attachments` references, the body's
    // own `message/x-mm1-body` included (status 3, as for
    // `max_submit_refs`).
    if submission.attachments.len() > limits.max_attachments {
        return Err(CryptoError::TooLarge("attachments over max_attachments"));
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
    // Origin step 2's sizes come before step 3's matches (status 3, then 8).
    check_envelope_sizes(
        submit,
        &submission.body_salt,
        &submission.key_commit,
        &submission.sealed_body,
        dests,
        &submission.attachments,
        limits,
    )?;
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

/// The check a sender's other device makes on a Sent copy (§11.3
/// "Rebuilding the Envelopes", v1.4 rows 5 and 21) before rebuilding the
/// Envelopes from it. The origin writes the Sent copy and its key-9 list
/// (`dests`), and nobody signs them, so each must agree with the Submit the
/// sender's device signed: `msg_id` recomputes from the copy's
/// `body_salt`, `key_commit` and sealed body and is the Submit's; the
/// attachment roots in order are Submit key 21; the sealed body and
/// attachment totals sum to Submit key 20; the list's node ids in order are
/// Submit key 17; each entry's `wraps` recomputes from its sorted
/// `wrap_hashes`; and the list hashes give Submit key 24. A mismatch means
/// the device's server changed the message: the client shows so.
pub fn check_sent_copy(
    submit: &Submit,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    attachments: &[AttachmentInfo],
    dests: &[SubmissionDest],
) -> Result<(), CryptoError> {
    check_msg_id(body_salt, key_commit, sealed_body, &submit.msg_id)?;
    if attachments.len() != submit.attachments.len()
        || attachments
            .iter()
            .zip(&submit.attachments)
            .any(|(a, r)| a.root != *r)
    {
        return Err(CryptoError::Mismatch(
            "the Sent copy's attachment roots are not the Submit's",
        ));
    }
    let size = attachments
        .iter()
        .try_fold(sealed_body.len() as u64, |sum, a| sum.checked_add(a.total));
    if size != Some(submit.size) {
        return Err(CryptoError::Mismatch(
            "the Sent copy's sealed body and attachments do not sum to the Submit's size",
        ));
    }
    if dests.len() != submit.dests.len()
        || dests.iter().zip(&submit.dests).any(|(d, n)| d.node != *n)
    {
        return Err(CryptoError::Mismatch(
            "the Sent copy's lists are not for the Submit's destinations in order",
        ));
    }
    let mut lhs = Vec::with_capacity(dests.len());
    for d in dests {
        if !wrap::is_sorted_strictly(&d.wrap_hashes)
            || !wrap::eq32(&wrap::wraps_commitment(&d.wrap_hashes), &d.wraps)
        {
            return Err(CryptoError::Mismatch(
                "a Sent-copy list's wraps does not recompute from its wrap_hashes",
            ));
        }
        lhs.push(wrap::dest_list_hash(d)?);
    }
    if !wrap::eq32(&wrap::lists_hash(&lhs), &submit.lists) {
        return Err(CryptoError::Mismatch(
            "the Sent copy's lists do not give the Submit's lists",
        ));
    }
    Ok(())
}

/// The largest signed Envelope (§11.3 origin step 6) that these parts give,
/// in bytes: each Envelope's SignedObject with the largest `hlc` any origin
/// could state. Signer and mesh ids have fixed lengths, so the bound holds
/// for every origin and mesh.
pub fn envelope_size_bound(
    submit: &Submit,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    dests: &[SubmissionDest],
    attachments: &[AttachmentInfo],
) -> Result<usize, CryptoError> {
    let mesh = MeshId([0; 32]);
    let origin: NodeId = Kid([0; 32]);
    let bodies = envelope_bodies(
        &mesh,
        &origin,
        u64::MAX,
        submit,
        body_salt,
        key_commit,
        sealed_body,
        dests,
        attachments,
    )?;
    Ok(bodies
        .into_iter()
        .map(|b| {
            SignedObject::from_parts(ObjectType::Envelope, b, [0; 64])
                .to_bytes()
                .len()
        })
        .max()
        .unwrap_or(0))
}

/// Every Envelope of a Submission fits `max_envelope_bytes` (§11.3 step 6
/// and origin step 6), so it can cross any link (§0 item 13). The client
/// checks this before it submits and sends the body as `message/x-mm1-body`
/// (§11.6) when it does not fit; the origin refuses a Submission that
/// still does not (status 3), rather than sign an Envelope no peer accepts.
#[allow(clippy::too_many_arguments)]
pub fn check_envelope_sizes(
    submit: &Submit,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    dests: &[SubmissionDest],
    attachments: &[AttachmentInfo],
    limits: &Limits,
) -> Result<(), CryptoError> {
    let bound = envelope_size_bound(
        submit,
        body_salt,
        key_commit,
        sealed_body,
        dests,
        attachments,
    )?;
    if bound > limits.max_envelope_bytes {
        return Err(CryptoError::TooLarge(
            "an Envelope over max_envelope_bytes (send the body as message/x-mm1-body, or split the message)",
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

/// Opens a sealed recipient list with the release key of its epoch, of the
/// Envelope's suite, and strips it strictly (§11.3 step 6, §11.4 step 2).
/// Any failure is Bounce reason 8. The decoded CBOR tree, which held the
/// escrowed key halves, is wiped before return.
pub fn open_recipient_list(
    release_sk: &impl KemSecret,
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
    let padded = release_sk.open(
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
/// for an entry (§11.4 step 3). `enc1` and `ct1` must have the lengths of
/// a suite this build has (in a build without suite 2, suite 1's alone).
pub fn file_entry(entry: &RecipientEntry) -> Result<Filing, CryptoError> {
    wrap::check_wrap_lengths_any(&entry.enc1, &entry.ct1)?;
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

/// A release grant, its hash, and the DeviceCert it is sealed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub grant: Sealed,
    pub grant_hash: [u8; 32],
    /// The certificate whose KEM key the grant is sealed to: the
    /// ReleaseReceipt carries it (key 23, design v1.4 row 31).
    pub cert: SignedObject,
}

/// Seals the grant of an escrowed key to a device (§11.4 Release; §11.5
/// OpenRelease with `which` = 3 and the DeliveryReceipt's nonce), to the
/// KEM key of `cert`: the DeviceCert the node chose at the first release
/// against this DeliveryReceipt ("Which certificate a release uses",
/// design v1.4 rows 30 and 31), for the K2 and the K3 grant alike (row 11).
/// The choice is the node's; this checks only that the certificate is the
/// device's for the delivery's mailbox and of a suite this build seals to,
/// and takes the key from it, so that the grant and the receipt's key 23
/// cannot disagree.
pub fn release_grant(
    escrowed: &[u8; 32],
    which: Which,
    delivery: &DeliveryReceipt,
    device: &Kid,
    cert: &Verified<DeviceCert>,
    mesh: &MeshId,
) -> Result<Release, CryptoError> {
    let c = cert.body();
    if PublicKey::from_bytes(&c.device_pk)?.kid() != *device || c.mailbox != delivery.mailbox {
        return Err(CryptoError::Mismatch(
            "the DeviceCert is not this device's for the delivery's mailbox",
        ));
    }
    Suite::from_code(c.suite)?.require_usable()?;
    let device_kem = AnyKemPublicKey::from_suite_bytes(c.suite, &c.kem_pk)?;
    let grant = grant::seal_grant(
        escrowed,
        &delivery.nonce,
        which,
        device,
        &device_kem,
        mesh,
        &delivery.msg_id,
    )?;
    Ok(Release {
        grant_hash: grant::grant_hash(&grant),
        grant,
        cert: cert.object().clone(),
    })
}

/// The ReleaseReceipt body for a grant, carrying its certificate (key 23).
/// `predecessor` is the DeliveryReceipt for `which` = 2 and the status-2
/// ReadReceipt for `which` = 3.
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
        cert: release.cert.clone(),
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
    release_pk: &impl KemPublic,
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
    let sealed = release_pk.seal(
        rng,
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
    release_sk: &impl KemSecret,
    mesh: &MeshId,
    dest: &NodeId,
    release_epoch: u64,
    sealed: &Sealed,
    limits: &Limits,
) -> Result<Vec<ReceiptItem>, CryptoError> {
    if sealed.len() > limits.max_envelope_bytes {
        return Err(CryptoError::TooLarge("receipt envelope items"));
    }
    let padded = release_sk.open(sealed, &info::rcptenv(mesh, dest, release_epoch)?, b"")?;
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

/// The Envelope an acceptance answers, as its origin signed it: its `eid`
/// and `msg_id`, and the origin's node id and `hlc`, which every
/// AcceptReceipt for it restates (§11.4 step 3, keys 20 and 21).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeRef {
    pub eid: Eid,
    pub msg_id: MessageId,
    pub origin: NodeId,
    pub envelope_hlc: u64,
}

impl EnvelopeRef {
    /// From the Envelope SignedObject the origin signed.
    pub fn of(envelope: &SignedObject, limits: &Limits) -> Result<Self, CryptoError> {
        let st = envelope.parse::<Envelope>(limits)?;
        Ok(Self {
            eid: envelope.oid(),
            msg_id: st.body.msg_id,
            origin: st.header.signer,
            envelope_hlc: st.header.hlc,
        })
    }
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

/// Counts the acceptance of `envelope` from opened items, keeping only
/// statements that verify under `dest_key` (the Envelope's `dest`): an
/// AcceptReceipt in a statement item (kind 1) that names the Envelope's
/// `eid` and `msg_id` and restates its origin and `hlc` (§11.4 step 3), and
/// a Bounce made at filing in a bounce item (kind 3) that names its `eid`
/// and `msg_id`. Anything else is dropped. An AcceptReceipt that names the
/// Envelope but another origin or time would fail the sender's own check
/// (§11.7, "their server filed a different copy"), so it does not count as
/// the acceptance that ends the origin's re-sending.
pub fn acceptance(
    items: &[ReceiptItem],
    envelope: &EnvelopeRef,
    dest_key: &PublicKey,
    mesh: &MeshId,
    limits: &Limits,
) -> Acceptance {
    let mut out = Acceptance::default();
    for item in items.iter().filter(|i| i.msg_id == envelope.msg_id) {
        let Ok(obj) = SignedObject::decode(&item.data, limits) else {
            continue;
        };
        match (item.kind, obj.t()) {
            (ReceiptItemKind::Statement, ObjectType::AcceptReceipt) => {
                if let Ok(a) = sig::verify::<AcceptReceipt>(&obj, dest_key, mesh, limits)
                    && a.body().eid == envelope.eid
                    && a.body().msg_id == envelope.msg_id
                    && a.body().origin == envelope.origin
                    && a.body().envelope_hlc == envelope.envelope_hlc
                    && !out.accepts.iter().any(|x| x.oid() == a.oid())
                {
                    out.accepts.push(a);
                }
            }
            (ReceiptItemKind::Bounce, ObjectType::Bounce) => {
                if let Ok(b) = sig::verify::<Bounce>(&obj, dest_key, mesh, limits)
                    && b.body().eid == envelope.eid
                    && b.body().msg_id == envelope.msg_id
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
