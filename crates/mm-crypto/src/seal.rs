//! Sealing and submission on the sender's device (design v1.4 §11.3).
//!
//! [`seal_message`] runs steps 2–7 for one signed Message: body, per-
//! recipient wraps from a fresh wrap seed, recipient lists sealed to each
//! destination node (split when one would exceed `max_rcpts_sealed`), each
//! with its wrap commitment, and the self copy. [`submit_for`] and
//! [`submission`] build steps 9–10. [`rebuild_envelopes`] and
//! [`check_sent_dests`] are the device's side of "Rebuilding the
//! Envelopes". The pieces are public so that tests, and the fault-injecting
//! test senders of §19.3, can build a message step by step.
//!
//! A message is sealed in one suite (§4.4): every recipient's MEK, every
//! destination's release key and every sealed list are of it, which the
//! evidence checker's re-seal check relies on. Suite 2 needs the `suite2`
//! feature; the keys are then X-Wing keys, or
//! [`AnyKemPublicKey`](crate::kem::AnyKemPublicKey)s that hold them.
//! Suite 1 is sealed exactly as before, byte for byte.

use std::collections::BTreeMap;

use mm_core::cbor;
use mm_core::ids::Eid;
use mm_core::ids::{self, Kid, MailboxId, MeshId, NodeId};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::mail::recipient_list_value;
use mm_core::types::{
    AttachmentInfo, Message, RecipientEntry, Sealed, SelfCopy, Submission, SubmissionDest,
    SubmissionDests, Submit,
};
use mm_core::{FormatError, MessageId};
use zeroize::Zeroizing;

use crate::body::{self, SealedBody};
use crate::error::CryptoError;
use crate::info;
use crate::kem::{KemPublic, KemPublicKey, KemSecret};
use crate::node;
use crate::pad;
use crate::rng::SecureRng;
use crate::suite::Suite;
use crate::wrap::{self, Secret32};

/// One recipient, as the sender's directory resolves it (§11.1).
#[derive(Clone, Debug)]
pub struct Recipient<K = KemPublicKey> {
    pub mailbox: MailboxId,
    pub uik: Kid,
    /// The recipient's home node.
    pub home: NodeId,
    /// The MEK public key of the KeyBundle chosen in §11.1 step 3, of the
    /// bundle's suite. The entry names it by key id (`mek`).
    pub mek: K,
}

/// A destination node's current release key (from its NodeKeys), of the
/// record's suite.
#[derive(Clone, Debug)]
pub struct Destination<K = KemPublicKey> {
    pub node: NodeId,
    pub release_epoch: u64,
    pub release_pk: K,
}

/// The sender's own mailbox and current MEK, for the self copy (named by
/// key id in Submission key 5, design v1.4 row 8).
#[derive(Clone, Debug)]
pub struct OwnMailbox<K = KemPublicKey> {
    pub mailbox: MailboxId,
    pub mek: K,
}

/// Per-message choices.
#[derive(Clone, Copy, Debug, Default)]
pub struct SealOptions {
    /// Compress the body with zstd (the user may switch it off per message).
    pub compress: bool,
    /// Escrow K3 as well (certified read).
    pub certified: bool,
}

/// The CEK and wrap seed of one message. Kept only inside the self copy.
pub struct SenderSecrets {
    pub cek: Secret32,
    pub wrap_seed: Secret32,
}

impl std::fmt::Debug for SenderSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SenderSecrets(..)")
    }
}

impl SenderSecrets {
    /// `rs` for one recipient of a suite-1 message, as disclosed in
    /// evidence (§11.7).
    pub fn recipient_seed(&self, msg_id: &MessageId, mailbox: &MailboxId) -> Secret32 {
        wrap::recipient_seed(&self.wrap_seed, msg_id, mailbox)
    }

    /// `rs` for one recipient, of `mailbox` on home node `home`, of a
    /// message sealed in `suite`, as disclosed in evidence (§11.7): suite 2
    /// binds the home node (see [`wrap::recipient_seed_in`]).
    pub fn recipient_seed_in(
        &self,
        suite: Suite,
        msg_id: &MessageId,
        home: &NodeId,
        mailbox: &MailboxId,
    ) -> Secret32 {
        wrap::recipient_seed_in(suite, &self.wrap_seed, msg_id, home, mailbox)
    }
}

/// A sealed message, ready for a Submit.
#[derive(Debug)]
pub struct SealedMessage {
    pub body: SealedBody,
    /// One entry per sealed recipient list; a destination may have several.
    /// Each carries its wrap commitment and sorted wrap hashes.
    pub dests: Vec<SubmissionDest>,
    pub self_copy: SelfCopy,
    /// Every recipient mailbox, for `rcpt_count` and `rcpt_digest`.
    pub mailboxes: Vec<MailboxId>,
    /// Each recipient's wrap hash, computed as its destination will (§11.3
    /// step 5): the client keeps these with the outbox record and checks
    /// each returning AcceptReceipt against them.
    pub wrap_hashes: Vec<(NodeId, MailboxId, [u8; 32])>,
    pub secrets: SenderSecrets,
}

impl SealedMessage {
    pub fn msg_id(&self) -> MessageId {
        self.body.msg_id
    }

    /// Every sealed list's hash `lh_j`, in the order of Submission key 4
    /// (evidence key 9).
    pub fn list_hashes(&self) -> Result<Vec<[u8; 32]>, CryptoError> {
        self.dests.iter().map(wrap::dest_list_hash).collect()
    }

    /// The wrap hash the sealing device computed for `(home, mailbox)`.
    pub fn wrap_hash_for(&self, home: &NodeId, mailbox: &MailboxId) -> Option<[u8; 32]> {
        self.wrap_hashes
            .iter()
            .find(|(n, m, _)| n == home && m == mailbox)
            .map(|(_, _, h)| *h)
    }
}

/// The RecipientEntry of one recipient (§11.3 step 5), in the suite of its
/// MEK.
pub fn recipient_entry<K: KemPublic>(
    wrap_seed: &[u8; 32],
    cek: &[u8; 32],
    certified: bool,
    mesh: &MeshId,
    msg_id: &MessageId,
    r: &Recipient<K>,
) -> Result<RecipientEntry, CryptoError> {
    let rs = wrap::recipient_seed_in(r.mek.suite(), wrap_seed, msg_id, &r.home, &r.mailbox);
    let w = wrap::seal_wrap(&rs, certified, cek, mesh, &r.mailbox, msg_id, &r.mek)?;
    Ok(RecipientEntry {
        mailbox: r.mailbox,
        uik: r.uik,
        mek: w.mek,
        enc1: w.enc1.clone(),
        ct1: w.ct1.clone(),
        kw: w.kw,
        k2: *w.k2,
        k3: w.k3.as_ref().map(|k| **k),
    })
}

/// Pads and seals one recipient list to a destination (§11.3 step 6), in
/// the suite of its release key. The CBOR tree and encoding that held the
/// escrowed key halves are wiped.
pub fn seal_recipient_list<K: KemPublic>(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    dest: &Destination<K>,
    msg_id: &MessageId,
    entries: &[RecipientEntry],
    limits: &Limits,
) -> Result<Sealed, CryptoError> {
    let mut value = recipient_list_value(entries);
    // One allocation of exact size: a growing buffer would leave copies of
    // the escrowed key halves in freed memory.
    let list = Zeroizing::new(cbor::encode_exact(&value));
    value.wipe();
    let padded = Zeroizing::new(pad::pad_padme(&list, limits.min_padded_body));
    let info = info::rcpts(mesh, &dest.node, msg_id, dest.release_epoch)?;
    dest.release_pk.seal(rng, &info, b"", &padded)
}

/// One Submission destination entry: the sealed list with its sorted wrap
/// hashes and wrap commitment (§11.3 step 6). Its `suite` is the release
/// key's.
pub fn submission_dest<K: KemPublic>(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    dest: &Destination<K>,
    msg_id: &MessageId,
    entries: &[RecipientEntry],
    limits: &Limits,
) -> Result<SubmissionDest, CryptoError> {
    let mut wrap_hashes = Vec::with_capacity(entries.len());
    for e in entries {
        wrap_hashes.push(node::file_entry(e)?.wrap_hash);
    }
    wrap_hashes.sort_unstable();
    let sealed = seal_recipient_list(rng, mesh, dest, msg_id, entries, limits)?;
    Ok(SubmissionDest {
        node: dest.node,
        release_epoch: dest.release_epoch,
        suite: dest.release_pk.suite().code(),
        rcpts_sealed: sealed,
        wraps: wrap::wraps_commitment(&wrap_hashes),
        wrap_hashes,
    })
}

/// Seals a destination's recipients as one list, or as several when one
/// would exceed `max_rcpts_sealed`.
pub fn seal_recipient_lists<K: KemPublic>(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    dest: &Destination<K>,
    msg_id: &MessageId,
    entries: &[RecipientEntry],
    limits: &Limits,
) -> Result<Vec<SubmissionDest>, CryptoError> {
    let sealed = submission_dest(rng, mesh, dest, msg_id, entries, limits)?;
    if sealed.rcpts_sealed.len() <= limits.max_rcpts_sealed {
        return Ok(vec![sealed]);
    }
    if entries.len() < 2 {
        return Err(CryptoError::TooLarge("sealed recipient list"));
    }
    let (a, b) = entries.split_at(entries.len() / 2);
    let mut out = seal_recipient_lists(rng, mesh, dest, msg_id, a, limits)?;
    out.extend(seal_recipient_lists(rng, mesh, dest, msg_id, b, limits)?);
    Ok(out)
}

/// The self copy: `CEK ‖ wrap_seed` sealed to the sender's own MEK
/// (§11.3 step 7), in that key's suite.
pub fn seal_self_copy<K: KemPublic>(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    own: &OwnMailbox<K>,
    msg_id: &MessageId,
    secrets: &SenderSecrets,
) -> Result<SelfCopy, CryptoError> {
    let mut pt = Zeroizing::new([0u8; 64]);
    pt[..32].copy_from_slice(secrets.cek.as_ref());
    pt[32..].copy_from_slice(secrets.wrap_seed.as_ref());
    Ok(SelfCopy {
        mek: own.mek.kid(),
        sealed: own.mek.seal(
            rng,
            &info::wrap1(mesh, &own.mailbox, msg_id),
            b"",
            pt.as_ref(),
        )?,
    })
}

/// Opens a self copy on any of the sender's devices, with the MEK its
/// `mek` names, of either suite.
pub fn open_self_copy(
    mek: &impl KemSecret,
    mesh: &MeshId,
    own_mailbox: &MailboxId,
    msg_id: &MessageId,
    sealed: &Sealed,
) -> Result<SenderSecrets, CryptoError> {
    let pt = mek.open(sealed, &info::wrap1(mesh, own_mailbox, msg_id), b"")?;
    if pt.len() != 64 {
        return Err(CryptoError::DecryptFailed);
    }
    let mut cek = Zeroizing::new([0u8; 32]);
    let mut wrap_seed = Zeroizing::new([0u8; 32]);
    cek.copy_from_slice(&pt[..32]);
    wrap_seed.copy_from_slice(&pt[32..]);
    Ok(SenderSecrets { cek, wrap_seed })
}

/// Seals one signed Message `sm` to its recipients (§11.3 steps 2–7), in
/// the suite of their MEKs ([`message_suite`]).
#[allow(clippy::too_many_arguments)]
pub fn seal_message<R: KemPublic, D: KemPublic, O: KemPublic>(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    sm: &SignedObject,
    recipients: &[Recipient<R>],
    dests: &[Destination<D>],
    own: &OwnMailbox<O>,
    options: SealOptions,
    limits: &Limits,
) -> Result<SealedMessage, CryptoError> {
    if recipients.is_empty() {
        return Err(CryptoError::Invalid("no recipients"));
    }
    check_own_message(sm, mesh, limits)?;
    let mut named: Vec<(NodeId, MailboxId)> =
        recipients.iter().map(|r| (r.home, r.mailbox)).collect();
    named.sort();
    if named.windows(2).any(|w| w[0] == w[1]) {
        return Err(CryptoError::Invalid("a mailbox is named twice"));
    }
    let suite = message_suite(recipients, own)?;
    let mut mailboxes: Vec<MailboxId> = recipients.iter().map(|r| r.mailbox).collect();
    mailboxes.sort();
    // Mailbox ids are unique only per node (§12.7). In suite 1 two
    // namesakes on different nodes would share `rs` and so K1, K2, K3 and
    // the ephemeral key (§11.3 step 5's open item, kept so that suite-1
    // bytes do not move), so suite 1 refuses them. Suite 2's `rs` binds
    // the home node (that open item's fix), so there they are two recipients
    // like any others.
    if suite == Suite::One && mailboxes.windows(2).any(|w| w[0] == w[1]) {
        return Err(CryptoError::Invalid("a mailbox is named twice"));
    }
    let secrets = SenderSecrets {
        cek: Zeroizing::new(rng.bytes()),
        wrap_seed: Zeroizing::new(rng.bytes()),
    };
    let body_salt: [u8; 32] = rng.bytes();
    let body = body::seal_body(sm, &secrets.cek, &body_salt, options.compress, limits)?;
    let msg_id = body.msg_id;

    // Each destination's entry vector is sized before it is filled: a
    // vector that grows moves its entries, and the moved-from copies of the
    // escrowed key halves would stay in freed memory.
    let mut counts: BTreeMap<NodeId, usize> = BTreeMap::new();
    for r in recipients {
        *counts.entry(r.home).or_default() += 1;
    }
    let mut by_dest: BTreeMap<NodeId, Vec<RecipientEntry>> = counts
        .into_iter()
        .map(|(node, n)| (node, Vec::with_capacity(n)))
        .collect();
    let mut wrap_hashes = Vec::with_capacity(recipients.len());
    for r in recipients {
        let entry = recipient_entry(
            &secrets.wrap_seed,
            &secrets.cek,
            options.certified,
            mesh,
            &msg_id,
            r,
        )?;
        wrap_hashes.push((r.home, r.mailbox, node::file_entry(&entry)?.wrap_hash));
        let list = by_dest
            .get_mut(&r.home)
            .ok_or(CryptoError::Invalid("a recipient's home node"))?;
        debug_assert!(list.len() < list.capacity());
        list.push(entry);
    }
    let mut out = Vec::new();
    for (node, entries) in &by_dest {
        let dest = dests
            .iter()
            .find(|d| d.node == *node && d.release_pk.suite() == suite)
            .ok_or(if dests.iter().any(|d| d.node == *node) {
                CryptoError::Invalid(
                    "no release key of the message's suite for a recipient's home node",
                )
            } else {
                CryptoError::Invalid("no release key for a recipient's home node")
            })?;
        out.extend(seal_recipient_lists(
            rng, mesh, dest, &msg_id, entries, limits,
        )?);
    }
    // §11.3 step 9: at most max_submit_refs sealed lists and attachments;
    // the client asks the user to split a larger message.
    if out.len() > limits.max_submit_refs {
        return Err(CryptoError::TooLarge(
            "more sealed lists than max_submit_refs (split the message)",
        ));
    }
    let self_copy = seal_self_copy(rng, mesh, own, &msg_id, &secrets)?;
    Ok(SealedMessage {
        body,
        dests: out,
        self_copy,
        mailboxes,
        wrap_hashes,
        secrets,
    })
}

/// The one suite a message to `recipients` is sealed in (§4.4): their MEKs'
/// suite, which must be the same for all, since the evidence checker
/// re-seals each wrap in the suite of its sealed list and refuses a bundle
/// of another. The self copy may be of a stronger suite than the message,
/// never of a weaker one: a suite-1 self copy of a suite-2 message would
/// leave its CEK and wrap seed open to a future quantum computer.
pub fn message_suite<R: KemPublic, O: KemPublic>(
    recipients: &[Recipient<R>],
    own: &OwnMailbox<O>,
) -> Result<Suite, CryptoError> {
    let first = recipients
        .first()
        .ok_or(CryptoError::Invalid("no recipients"))?
        .mek
        .suite();
    if recipients.iter().any(|r| r.mek.suite() != first) {
        return Err(CryptoError::Invalid(
            "the recipients' MEKs are of different suites (seal the message in one suite)",
        ));
    }
    first.require_usable()?;
    if own.mek.suite().code() < first.code() {
        return Err(CryptoError::Invalid(
            "the self copy would be of a weaker suite than the message",
        ));
    }
    Ok(first)
}

/// §11.3 step 1 (design v1.4 row 19): decodes the device's own signed
/// Message `sm` under the mesh's limits, as every recipient's device will
/// after opening the body (§11.4 checks 3 and 4), and refuses what a
/// recipient would refuse with code 7. The origin bounds only ciphertext
/// (Submit key 20), so without this check an honest sender could seal a
/// Message, say with a compressed attachment whose plaintext `size` sums
/// above `max_message_bytes`, that every recipient rejects and that then
/// stands against the sender. A refusal over a size limit is
/// [`CryptoError::TooLarge`]: the client asks the user to split the message.
pub fn check_own_message(
    sm: &SignedObject,
    mesh: &MeshId,
    limits: &Limits,
) -> Result<(), CryptoError> {
    let bytes = Zeroizing::new(sm.to_bytes());
    if bytes.len() > limits.max_message_bytes {
        return Err(CryptoError::TooLarge(
            "message larger than max_message_bytes (split the message)",
        ));
    }
    let decoded = SignedObject::decode_message(&bytes, limits)?;
    let statement = decoded.parse::<Message>(limits).map_err(|e| match e {
        FormatError::Invalid { key: 26, why } if why.contains("max_message_bytes") => {
            CryptoError::TooLarge(
                "attachments larger than max_message_bytes in total (split the message)",
            )
        }
        e => CryptoError::Format(e),
    })?;
    if statement.header.mesh != *mesh {
        return Err(CryptoError::WrongMesh);
    }
    // Design v1.4 row 29: more than `max_attachments` references are
    // refused before sealing. [`submit_for`] counts the body's own
    // `message/x-mm1-body` attachment too, when the body goes that way.
    if statement.body.attachments.len() > limits.max_attachments {
        return Err(CryptoError::TooLarge(TOO_MANY_ATTACHMENTS));
    }
    Ok(())
}

/// The refusal of a message with more than `max_attachments` attachment
/// references (design v1.4 row 29): the client asks the user to split the
/// message, or to put the files in one archive.
pub const TOO_MANY_ATTACHMENTS: &str =
    "more attachments than max_attachments (split the message, or put the files in one archive)";

/// The Submit body for a sealed message (§11.3 step 9): `dests` names one
/// node per sealed list, in the order of Submission key 4 (a destination
/// whose list was split appears once per list), and `lists` commits to
/// every list. Refused over `max_submit_refs` lists and attachments
/// together, over `max_attachments` attachments (design v1.4 row 29), over
/// `max_message_bytes`, or, for an inline body, when an
/// Envelope the origin builds from it would exceed `max_envelope_bytes`
/// (§11.3 step 6): the client then sends the body as `message/x-mm1-body`
/// (§11.6), or asks the user to split the message.
pub fn submit_for(
    sealed: &SealedMessage,
    attachments: &[AttachmentInfo],
    prio: u8,
    ttl: u64,
    limits: &Limits,
) -> Result<Submit, CryptoError> {
    if sealed.dests.len() + attachments.len() > limits.max_submit_refs {
        return Err(CryptoError::TooLarge(
            "more sealed lists and attachments than max_submit_refs (split the message)",
        ));
    }
    // Design v1.4 row 29: within `max_attachments`, the body's own
    // `message/x-mm1-body` attachment included, every Envelope fits once
    // the body goes that way.
    if attachments.len() > limits.max_attachments {
        return Err(CryptoError::TooLarge(TOO_MANY_ATTACHMENTS));
    }
    let size = attachments
        .iter()
        .try_fold(sealed.body.sealed_body.len() as u64, |sum, a| {
            sum.checked_add(a.total)
        })
        .filter(|s| *s <= limits.max_message_bytes as u64)
        .ok_or(CryptoError::TooLarge("message over max_message_bytes"))?;
    let submit = Submit {
        msg_id: sealed.msg_id(),
        dests: sealed.dests.iter().map(|d| d.node).collect(),
        rcpt_count: sealed.mailboxes.len() as u64,
        rcpt_digest: ids::rcpt_digest(&sealed.mailboxes),
        size,
        attachments: attachments.iter().map(|a| a.root).collect(),
        prio,
        ttl,
        lists: wrap::lists_hash(&sealed.list_hashes()?),
    };
    if sealed.body.is_inline(limits) {
        node::check_envelope_sizes(
            &submit,
            &sealed.body.body_salt,
            &sealed.body.key_commit,
            &sealed.body.sealed_body,
            &sealed.dests,
            attachments,
            limits,
        )?;
    }
    Ok(submit)
}

/// The Submission payload (§11.3 step 10), with inline destinations. A body
/// longer than `inline_body_max` must go as a `message/x-mm1-body`
/// attachment (§11.6), which is the client's job: it is refused here.
pub fn submission(
    submit: SignedObject,
    sealed: &SealedMessage,
    attachments: Vec<AttachmentInfo>,
    prio: u8,
    ttl: u64,
    limits: &Limits,
) -> Result<Submission, CryptoError> {
    if !sealed.body.is_inline(limits) {
        return Err(CryptoError::TooLarge(
            "inline body (send it as message/x-mm1-body)",
        ));
    }
    Ok(Submission {
        submit,
        body_salt: sealed.body.body_salt,
        key_commit: sealed.body.key_commit,
        sealed_body: sealed.body.sealed_body.clone(),
        dests: SubmissionDests::Inline(sealed.dests.clone()),
        self_copy: sealed.self_copy.clone(),
        attachments,
        prio,
        ttl,
    })
}

/// "Rebuilding the Envelopes, on the sender's device" (§11.3): each
/// Envelope body, byte for byte, from the Submission's parts, the origin's
/// node id and the SubmissionReceipt's `envelope_hlc`, checked against the
/// receipt's `eids` in order. On a mismatch (or a count that differs) the
/// client shows "your server changed this message" and keeps the receipt,
/// which proves it. The rebuilt bodies are what evidence key 4 carries.
///
/// The sender's other devices rebuild from the Sent copy with
/// [`rebuild_from_sent_copy`], which adds the checks of design v1.4 row 21.
#[allow(clippy::too_many_arguments)]
pub fn rebuild_envelopes(
    mesh: &MeshId,
    submit: &Submit,
    origin: &NodeId,
    envelope_hlc: u64,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    dests: &[SubmissionDest],
    attachments: &[AttachmentInfo],
    eids: &[Eid],
) -> Result<Vec<Vec<u8>>, CryptoError> {
    let bodies = node::envelope_bodies(
        mesh,
        origin,
        envelope_hlc,
        submit,
        body_salt,
        key_commit,
        sealed_body,
        dests,
        attachments,
    )?;
    if bodies.len() != eids.len() || bodies.iter().zip(eids).any(|(b, e)| ids::oid(32, b) != *e) {
        return Err(CryptoError::Mismatch(
            "your server changed this message: a rebuilt Envelope is not the one it signed for",
        ));
    }
    Ok(bodies)
}

/// What the sender's other devices get from a rebuild from the Sent copy.
#[derive(Debug)]
pub struct SentCopyRebuild {
    /// The rebuilt Envelope bodies: those the origin signed for (their
    /// oids are the SubmissionReceipt's `eids`). Evidence key 4 carries
    /// them in every case, so a change the next field names stays proven.
    pub bodies: Vec<Vec<u8>>,
    /// `Some` when the Sent copy is not what the Submit commits to (design
    /// v1.4 row 21): the client shows "your server changed this message".
    pub changed: Option<CryptoError>,
}

/// "Rebuilding the Envelopes" on the sender's other devices, from the Sent
/// copy, which the origin writes and nobody signs (§11.3, design v1.4 row
/// 21). Besides [`rebuild_envelopes`]' check against the `eids`: `msg_id`
/// recomputes from the copy's `body_salt`, `key_commit` and sealed body and
/// is Submit key 16; its attachment roots, in order, are Submit key 21; and
/// the sealed body and attachment totals sum to Submit key 20. Otherwise an
/// origin that changed the body or an attachment in the Envelopes and the
/// Sent copy alike would pass the rebuild. A row-21 mismatch keeps the
/// rebuilt bodies, which the origin signed for and which prove the change;
/// an `eids` mismatch is an error, as in [`rebuild_envelopes`]. Key 9 is
/// checked by [`check_sent_dests`].
#[allow(clippy::too_many_arguments)]
pub fn rebuild_from_sent_copy(
    mesh: &MeshId,
    submit: &Submit,
    origin: &NodeId,
    envelope_hlc: u64,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    dests: &[SubmissionDest],
    attachments: &[AttachmentInfo],
    eids: &[Eid],
) -> Result<SentCopyRebuild, CryptoError> {
    let bodies = rebuild_envelopes(
        mesh,
        submit,
        origin,
        envelope_hlc,
        body_salt,
        key_commit,
        sealed_body,
        dests,
        attachments,
        eids,
    )?;
    let changed = check_sent_body(submit, body_salt, key_commit, sealed_body, attachments).err();
    Ok(SentCopyRebuild { bodies, changed })
}

/// Design v1.4 row 21: the Sent copy's body and attachment list are the
/// ones the Submit commits to (see [`rebuild_from_sent_copy`]).
pub fn check_sent_body(
    submit: &Submit,
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    attachments: &[AttachmentInfo],
) -> Result<(), CryptoError> {
    if node::check_msg_id(body_salt, key_commit, sealed_body, &submit.msg_id).is_err() {
        return Err(CryptoError::Mismatch(
            "your server changed this message: the Sent copy's body does not give the Submit's msg_id",
        ));
    }
    if attachments.len() != submit.attachments.len()
        || attachments
            .iter()
            .zip(&submit.attachments)
            .any(|(a, r)| a.root != *r)
    {
        return Err(CryptoError::Mismatch(
            "your server changed this message: the Sent copy's attachments are not the Submit's",
        ));
    }
    let size = attachments
        .iter()
        .try_fold(sealed_body.len() as u64, |sum, a| sum.checked_add(a.total));
    if size != Some(submit.size) {
        return Err(CryptoError::Mismatch(
            "your server changed this message: the Sent copy's sizes do not sum to the Submit's",
        ));
    }
    Ok(())
}

/// The check the sender's other devices make before they use Sent-copy key
/// 9, which the origin writes and nobody signs (§11.3, design v1.4 row 5):
/// its node ids in order are Submit key 17, each entry's `wraps`
/// recomputes from its `wrap_hashes`, and its list hashes give Submit key
/// 24. Returns the list hashes (evidence key 9). On a mismatch the device
/// shows "your server changed this message", and its evidence carries every
/// rebuilt Envelope and no key 9.
pub fn check_sent_dests(
    submit: &Submit,
    dests: &[SubmissionDest],
) -> Result<Vec<[u8; 32]>, CryptoError> {
    let changed = CryptoError::Mismatch("your server changed this message (Sent copy key 9)");
    if dests.len() != submit.dests.len()
        || dests.iter().zip(&submit.dests).any(|(d, n)| d.node != *n)
        || dests
            .iter()
            .any(|d| !wrap::eq32(&wrap::wraps_commitment(&d.wrap_hashes), &d.wraps))
    {
        return Err(changed);
    }
    let lhs = dests
        .iter()
        .map(wrap::dest_list_hash)
        .collect::<Result<Vec<_>, _>>()?;
    if !wrap::eq32(&wrap::lists_hash(&lhs), &submit.lists) {
        return Err(changed);
    }
    Ok(lhs)
}

/// Whether a returning AcceptReceipt carries the wrap hash this device
/// computed for the recipient and the SubmissionReceipt's `envelope_hlc`
/// (§11.7: "their server filed a different copy" otherwise).
pub fn accept_matches(
    sealed: &SealedMessage,
    home: &NodeId,
    accept: &mm_core::types::AcceptReceipt,
    envelope_hlc: u64,
) -> bool {
    sealed
        .wrap_hash_for(home, &accept.mailbox)
        .is_some_and(|h| wrap::eq32(&h, &accept.wrap_hash))
        && accept.envelope_hlc == envelope_hlc
}
