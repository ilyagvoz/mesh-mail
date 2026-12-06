//! Sealing and submission on the sender's device (design v1.2 §11.3).
//!
//! [`seal_message`] runs steps 2–7 for one signed Message: body, per-
//! recipient wraps from a fresh wrap seed, recipient lists sealed to each
//! destination node (split when one would exceed `max_rcpts_sealed`), and
//! the self copy. [`submit_for`] and [`submission`] build steps 9–10. The
//! pieces are public so that tests, and the fault-injecting test senders of
//! §19.3, can build a message step by step.

use std::collections::BTreeMap;

use mm_core::MessageId;
use mm_core::cbor;
use mm_core::ids::{self, Kid, MailboxId, MeshId, NodeId};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::mail::recipient_list_value;
use mm_core::types::{
    AttachmentInfo, RecipientEntry, Sealed, SelfCopy, Submission, SubmissionDest, SubmissionDests,
    Submit,
};
use zeroize::Zeroizing;

use crate::body::{self, SealedBody};
use crate::error::CryptoError;
use crate::hpke;
use crate::info;
use crate::kem::{KemPublicKey, KemSecretKey};
use crate::pad;
use crate::rng::SecureRng;
use crate::suite::Suite;
use crate::wrap::{self, Secret32};

/// One recipient, as the sender's directory resolves it (§11.1).
#[derive(Clone, Debug)]
pub struct Recipient {
    pub mailbox: MailboxId,
    pub uik: Kid,
    /// The recipient's home node.
    pub home: NodeId,
    /// The KeyBundle epoch and its MEK public key.
    pub mek_epoch: u64,
    pub mek: KemPublicKey,
}

/// A destination node's current release key (from its NodeKeys).
#[derive(Clone, Debug)]
pub struct Destination {
    pub node: NodeId,
    pub release_epoch: u64,
    pub release_pk: KemPublicKey,
}

/// The sender's own mailbox and current MEK, for the self copy.
#[derive(Clone, Debug)]
pub struct OwnMailbox {
    pub mailbox: MailboxId,
    pub mek_epoch: u64,
    pub mek: KemPublicKey,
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
    /// `rs` for one recipient, as disclosed in evidence (§11.7).
    pub fn recipient_seed(&self, msg_id: &MessageId, mailbox: &MailboxId) -> Secret32 {
        wrap::recipient_seed(&self.wrap_seed, msg_id, mailbox)
    }
}

/// A sealed message, ready for a Submit.
#[derive(Debug)]
pub struct SealedMessage {
    pub body: SealedBody,
    /// One entry per sealed recipient list; a destination may have several.
    pub dests: Vec<SubmissionDest>,
    pub self_copy: SelfCopy,
    /// Every recipient mailbox, for `rcpt_count` and `rcpt_digest`.
    pub mailboxes: Vec<MailboxId>,
    pub secrets: SenderSecrets,
}

impl SealedMessage {
    pub fn msg_id(&self) -> MessageId {
        self.body.msg_id
    }
}

/// The RecipientEntry of one recipient (§11.3 step 5).
pub fn recipient_entry(
    wrap_seed: &[u8; 32],
    cek: &[u8; 32],
    certified: bool,
    mesh: &MeshId,
    msg_id: &MessageId,
    r: &Recipient,
) -> Result<RecipientEntry, CryptoError> {
    let rs = wrap::recipient_seed(wrap_seed, msg_id, &r.mailbox);
    let w = wrap::seal_wrap(&rs, certified, cek, mesh, &r.mailbox, msg_id, &r.mek)?;
    Ok(RecipientEntry {
        mailbox: r.mailbox,
        uik: r.uik,
        mek_epoch: r.mek_epoch,
        enc1: w.enc1.clone(),
        ct1: w.ct1.clone(),
        kw: w.kw,
        k2: *w.k2,
        k3: w.k3.as_ref().map(|k| **k),
    })
}

/// Pads and seals one recipient list to a destination (§11.3 step 6).
pub fn seal_recipient_list(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    dest: &Destination,
    msg_id: &MessageId,
    entries: &[RecipientEntry],
    limits: &Limits,
) -> Result<Sealed, CryptoError> {
    let list = Zeroizing::new(cbor::encode(&recipient_list_value(entries)));
    let padded = Zeroizing::new(pad::pad_padme(&list, limits.min_padded_body));
    let info = info::rcpts(mesh, &dest.node, msg_id, dest.release_epoch)?;
    hpke::seal(rng, &dest.release_pk, &info, b"", &padded)
}

/// Seals a destination's recipients as one list, or as several when one
/// would exceed `max_rcpts_sealed`.
pub fn seal_recipient_lists(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    dest: &Destination,
    msg_id: &MessageId,
    entries: &[RecipientEntry],
    limits: &Limits,
) -> Result<Vec<Sealed>, CryptoError> {
    let sealed = seal_recipient_list(rng, mesh, dest, msg_id, entries, limits)?;
    if sealed.len() <= limits.max_rcpts_sealed {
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
/// (§11.3 step 7).
pub fn seal_self_copy(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    own: &OwnMailbox,
    msg_id: &MessageId,
    secrets: &SenderSecrets,
) -> Result<SelfCopy, CryptoError> {
    let mut pt = Zeroizing::new([0u8; 64]);
    pt[..32].copy_from_slice(secrets.cek.as_ref());
    pt[32..].copy_from_slice(secrets.wrap_seed.as_ref());
    Ok(SelfCopy {
        mek_epoch: own.mek_epoch,
        sealed: hpke::seal(
            rng,
            &own.mek,
            &info::wrap1(mesh, &own.mailbox, msg_id),
            b"",
            pt.as_ref(),
        )?,
    })
}

/// Opens a self copy on any of the sender's devices.
pub fn open_self_copy(
    mek: &KemSecretKey,
    mesh: &MeshId,
    own_mailbox: &MailboxId,
    msg_id: &MessageId,
    sealed: &Sealed,
) -> Result<SenderSecrets, CryptoError> {
    let pt = hpke::open(mek, sealed, &info::wrap1(mesh, own_mailbox, msg_id), b"")?;
    if pt.len() != 64 {
        return Err(CryptoError::DecryptFailed);
    }
    let mut cek = Zeroizing::new([0u8; 32]);
    let mut wrap_seed = Zeroizing::new([0u8; 32]);
    cek.copy_from_slice(&pt[..32]);
    wrap_seed.copy_from_slice(&pt[32..]);
    Ok(SenderSecrets { cek, wrap_seed })
}

/// Seals one signed Message `sm` to its recipients (§11.3 steps 2–7).
#[allow(clippy::too_many_arguments)]
pub fn seal_message(
    rng: &mut impl SecureRng,
    mesh: &MeshId,
    sm: &SignedObject,
    recipients: &[Recipient],
    dests: &[Destination],
    own: &OwnMailbox,
    options: SealOptions,
    limits: &Limits,
) -> Result<SealedMessage, CryptoError> {
    if recipients.is_empty() {
        return Err(CryptoError::Invalid("no recipients"));
    }
    let mut mailboxes: Vec<MailboxId> = recipients.iter().map(|r| r.mailbox).collect();
    mailboxes.sort();
    if mailboxes.windows(2).any(|w| w[0] == w[1]) {
        return Err(CryptoError::Invalid("a mailbox is named twice"));
    }
    let secrets = SenderSecrets {
        cek: Zeroizing::new(rng.bytes()),
        wrap_seed: Zeroizing::new(rng.bytes()),
    };
    let body_salt: [u8; 32] = rng.bytes();
    let body = body::seal_body(sm, &secrets.cek, &body_salt, options.compress, limits)?;
    let msg_id = body.msg_id;

    let mut by_dest: BTreeMap<NodeId, Vec<RecipientEntry>> = BTreeMap::new();
    for r in recipients {
        let entry = recipient_entry(
            &secrets.wrap_seed,
            &secrets.cek,
            options.certified,
            mesh,
            &msg_id,
            r,
        )?;
        by_dest.entry(r.home).or_default().push(entry);
    }
    let mut out = Vec::new();
    for (node, entries) in &by_dest {
        let dest = dests
            .iter()
            .find(|d| d.node == *node)
            .ok_or(CryptoError::Invalid(
                "no release key for a recipient's home node",
            ))?;
        for sealed in seal_recipient_lists(rng, mesh, dest, &msg_id, entries, limits)? {
            out.push(SubmissionDest {
                node: dest.node,
                release_epoch: dest.release_epoch,
                suite: Suite::One.code(),
                rcpts_sealed: sealed,
            });
        }
    }
    let self_copy = seal_self_copy(rng, mesh, own, &msg_id, &secrets)?;
    Ok(SealedMessage {
        body,
        dests: out,
        self_copy,
        mailboxes,
        secrets,
    })
}

/// The Submit body for a sealed message (§11.3 step 9).
pub fn submit_for(
    sealed: &SealedMessage,
    attachments: &[AttachmentInfo],
    prio: u8,
    ttl: u64,
) -> Submit {
    let mut dests: Vec<NodeId> = sealed.dests.iter().map(|d| d.node).collect();
    dests.dedup();
    let size =
        sealed.body.sealed_body.len() as u64 + attachments.iter().map(|a| a.total).sum::<u64>();
    Submit {
        msg_id: sealed.msg_id(),
        dests,
        rcpt_count: sealed.mailboxes.len() as u64,
        rcpt_digest: ids::rcpt_digest(&sealed.mailboxes),
        size,
        attachments: attachments.iter().map(|a| a.root).collect(),
        prio,
        ttl,
    }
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
