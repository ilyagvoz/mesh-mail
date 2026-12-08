//! Test hooks for the acceptance run's cheating cases (design §19.3 step
//! 7): a device or a node told to cheat on one message, as a dishonest
//! sender, node or recipient would, so the run can check that the honest
//! parties and the evidence verifier catch it.
//!
//! Compiled only with the `fault-hooks` feature, which only the acceptance
//! crate turns on. Every hook is armed by a call from the run, scoped to one
//! device or node (and, for a node, to one message and mailbox), and fires
//! once, but for a seal's, which holds until the run disarms it; nothing
//! arms one otherwise. The hooks live in this process's memory
//! and are lost on restart, as the run expects.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, OnceLock};

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, NodeId};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::{RecipientEntry, RejectCode};
use mm_crypto::seal::{self, Destination, Recipient, SealedMessage};
use mm_crypto::{CryptoError, KemPublicKey, OsRng};

/// What a cheating sender does to one recipient's entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryCheat {
    /// A junk wrap: K1 does not open (the device rejects with code 2). The
    /// wrap commitment covers it, so the destination files it.
    JunkWrap,
    /// A junk escrowed K2, covered by the wrap commitment: the destination
    /// files it and the device rejects with code 5.
    JunkK2,
    /// A junk escrowed K2 under the commitment to the honest entry: the
    /// destination refuses the Envelope with Bounce reason 13 (design v1.3).
    JunkK2Uncommitted,
    /// K1 sealed to another of the recipient's MEKs ([`SealCheats::meks`])
    /// while the entry names the one the sender chose (design v1.3 row 2):
    /// the device opens with the named key and rejects with code 2, and
    /// the verifier, re-sealing to the named KeyBundle, blames the sender.
    /// The wrap commitment covers the entry as sealed, so the destination
    /// files it.
    MislabelledMek,
}

/// What a device's next seal does wrong.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealCheats {
    /// Per recipient address.
    pub entries: Vec<(String, EntryCheat)>,
    /// Per recipient address: the MEK public keys it has published (each a
    /// KeyBundle's `mek_pk`), for [`EntryCheat::MislabelledMek`] to seal to
    /// one other than the one its entry names.
    pub meks: Vec<(String, Vec<Vec<u8>>)>,
    /// Put this address, another user's, in the Message's `from` (its
    /// UserRef: mailbox, UIK and node too), while signing with the device's
    /// own certificates (design v1.3 row 4). Recipients reject it with code
    /// 8 and show it as unverified, from the real sender.
    pub forge_from: Option<String>,
}

/// What a home node does wrong when it releases K2 for one message to a
/// device of one mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseCheat {
    /// Hand over a wrong K2 (the device rejects with code 4).
    WrongK2,
    /// Send the origin the correct ReleaseReceipt but give the device a
    /// wrong grant with a second ReleaseReceipt that matches it.
    TwoReleases,
}

/// What a lying recipient's device signs, about a message it opened, in
/// place of its next read receipt for it: a status-3 rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lie {
    pub code: RejectCode,
    /// The message whose ReleaseReceipt to this device the rejection
    /// embeds: the rejected one itself, or another (a foreign release).
    pub release_of: MessageId,
}

#[derive(Default)]
struct Hooks {
    /// Per device key id: its next seal's cheats.
    seal: HashMap<Kid, SealCheats>,
    /// Per (node, message, mailbox).
    release: HashMap<(NodeId, MessageId, MailboxId), ReleaseCheat>,
    /// Per (node, message, mailbox): swap the escrowed K2 at filing.
    swap_k2: HashMap<(NodeId, MessageId, MailboxId), ()>,
    /// Per (origin node, message): the mailbox whose sealed list it swaps.
    swap_list: HashMap<(NodeId, MessageId), MailboxId>,
    /// Per (device, message): the lie its next read receipt tells.
    lies: HashMap<(Kid, MessageId), Lie>,
    /// The devices whose ReleaseReceipts are kept, for a lie to embed.
    watched: HashSet<Kid>,
    /// Per (device, message): the ReleaseReceipt of the grant it opened.
    releases: HashMap<(Kid, MessageId), SignedObject>,
}

fn hooks() -> MutexGuard<'static, Hooks> {
    static HOOKS: OnceLock<Mutex<Hooks>> = OnceLock::new();
    HOOKS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Arms `device`'s seals (replacing what was armed) until
/// [`disarm_seal`]. Every seal meanwhile cheats on the recipients named,
/// since a device may seal one outbox item twice at once, from the window
/// and from its sync pass, and either seal can be the one sent.
pub fn arm_seal(device: &Kid, cheats: SealCheats) {
    hooks().seal.insert(*device, cheats);
}

pub fn disarm_seal(device: &Kid) {
    hooks().seal.remove(device);
}

/// What `device`'s seals must do wrong, if anything.
pub(crate) fn seal_cheats(device: &Kid) -> Option<SealCheats> {
    hooks().seal.get(device).cloned()
}

/// Arms node `node`'s next K2 release of `msg` to a device of `mailbox`.
pub fn arm_release(node: &NodeId, msg: &MessageId, mailbox: &MailboxId, cheat: ReleaseCheat) {
    hooks().release.insert((*node, *msg, *mailbox), cheat);
}

/// Takes the cheat armed for this release, if any.
pub(crate) fn take_release(
    node: &NodeId,
    msg: &MessageId,
    mailbox: &MailboxId,
) -> Option<ReleaseCheat> {
    hooks().release.remove(&(*node, *msg, *mailbox))
}

/// Arms node `node`, as destination, to swap the escrowed K2 of `msg` for
/// `mailbox` when it files it.
pub fn arm_swap_k2(node: &NodeId, msg: &MessageId, mailbox: &MailboxId) {
    hooks().swap_k2.insert((*node, *msg, *mailbox), ());
}

pub(crate) fn take_swap_k2(node: &NodeId, msg: &MessageId, mailbox: &MailboxId) -> bool {
    hooks().swap_k2.remove(&(*node, *msg, *mailbox)).is_some()
}

/// Arms node `node`, as origin of `msg`, to put a sealed list of its own
/// in place of the one the sender's device sealed for `mailbox`'s
/// destination (design §19.3 step 7, v1.4): one entry for `mailbox`, made
/// from secrets of its own with a junk `kw` (its device rejects it with
/// code 5), and `wraps` recomputed to match. It builds and signs for its
/// Envelopes, and files a Sent copy whose key 9 matches them.
pub fn arm_swap_list(node: &NodeId, msg: &MessageId, mailbox: &MailboxId) {
    hooks().swap_list.insert((*node, *msg), *mailbox);
}

pub(crate) fn take_swap_list(node: &NodeId, msg: &MessageId) -> Option<MailboxId> {
    hooks().swap_list.remove(&(*node, *msg))
}

/// The list a swapping origin seals for `recipient` at `dest`: an entry
/// made from a wrap seed and content key of its own (K1 opens, K2 matches
/// its `h2`), with a junk `kw`, sealed to the destination's release key
/// with its commitment recomputed, so the destination files it.
pub(crate) fn swapped_list(
    mesh: &mm_core::ids::MeshId,
    dest: &Destination<KemPublicKey>,
    msg_id: &MessageId,
    recipient: &Recipient<KemPublicKey>,
    limits: &Limits,
) -> Result<mm_core::types::SubmissionDest, CryptoError> {
    use mm_crypto::SecureRng as _;
    let wrap_seed: [u8; 32] = OsRng.bytes();
    let cek: [u8; 32] = OsRng.bytes();
    let mut entry = seal::recipient_entry(&wrap_seed, &cek, false, mesh, msg_id, recipient)?;
    entry.kw[0] ^= 1;
    seal::submission_dest(&mut OsRng, mesh, dest, msg_id, &[entry], limits)
}

/// Keeps the ReleaseReceipt of each grant `device` opens from now on, so a
/// lie can embed it.
pub fn watch_releases(device: &Kid) {
    hooks().watched.insert(*device);
}

/// Notes the ReleaseReceipt of a grant `device` opened, if it is watched.
pub(crate) fn note_release(device: &Kid, msg: &MessageId, release: &SignedObject) {
    let mut h = hooks();
    if h.watched.contains(device) {
        h.releases.insert((*device, *msg), release.clone());
    }
}

/// Arms `device` to sign `lie` in place of its next read receipt for `msg`.
/// The ReleaseReceipt it embeds must already be noted.
pub fn arm_lie(device: &Kid, msg: &MessageId, lie: Lie) -> Result<(), String> {
    let mut h = hooks();
    if !h.releases.contains_key(&(*device, lie.release_of)) {
        return Err("the device holds no ReleaseReceipt for the message the lie embeds".into());
    }
    h.lies.insert((*device, *msg), lie);
    Ok(())
}

/// Drops the lie armed for `device` and `msg`, if it was not told.
pub fn disarm_lie(device: &Kid, msg: &MessageId) {
    hooks().lies.remove(&(*device, *msg));
}

/// Takes the lie armed for `device` and `msg`, with the ReleaseReceipt it
/// embeds.
pub(crate) fn take_lie(device: &Kid, msg: &MessageId) -> Option<(RejectCode, SignedObject)> {
    let mut h = hooks();
    let lie = h.lies.remove(&(*device, *msg))?;
    let release = h.releases.get(&(*device, lie.release_of))?.clone();
    Some((lie.code, release))
}

/// A junk key half, recognisable in a dump.
pub(crate) const JUNK: [u8; 32] = [0x5a; 32];

/// The K2 a node framing the sender files in place of the escrowed one.
pub(crate) const SWAPPED: [u8; 32] = [0x5c; 32];

/// Re-seals the list of each recipient `cheats` names, with its entry
/// tampered with as asked. Each entry is recomputed from the message's
/// secrets exactly as [`seal::seal_message`] made it.
pub(crate) fn tamper_lists(
    sealed: &mut SealedMessage,
    cheats: &[(MailboxId, NodeId, EntryCheat)],
    meks: &[(MailboxId, KemPublicKey)],
    recipients: &[Recipient<KemPublicKey>],
    dests: &[Destination<KemPublicKey>],
    mesh: &mm_core::ids::MeshId,
    limits: &Limits,
) -> Result<(), CryptoError> {
    let msg_id = sealed.msg_id();
    for (mailbox, home, cheat) in cheats {
        let dest = dests
            .iter()
            .find(|d| d.node == *home)
            .ok_or(CryptoError::Invalid("no destination for the cheat"))?;
        let honest: Vec<RecipientEntry> = recipients
            .iter()
            .filter(|r| r.home == *home)
            .map(|r| {
                seal::recipient_entry(
                    &sealed.secrets.wrap_seed,
                    &sealed.secrets.cek,
                    false,
                    mesh,
                    &msg_id,
                    r,
                )
            })
            .collect::<Result<_, _>>()?;
        let mut tampered = honest.clone();
        let e = tampered
            .iter_mut()
            .find(|e| e.mailbox == *mailbox)
            .ok_or(CryptoError::Invalid(
                "the cheat's recipient is not in its list",
            ))?;
        match cheat {
            EntryCheat::JunkWrap => e.ct1[0] ^= 1,
            EntryCheat::JunkK2 | EntryCheat::JunkK2Uncommitted => e.k2 = JUNK,
            EntryCheat::MislabelledMek => {
                let r = recipients
                    .iter()
                    .find(|r| r.mailbox == *mailbox)
                    .ok_or(CryptoError::Invalid("the cheat's recipient"))?;
                let named = e.mek;
                // K1 sealed to another of its MEKs, all else as sealed.
                let other = meks
                    .iter()
                    .filter(|(m, _)| m == mailbox)
                    .map(|(_, k)| {
                        seal::recipient_entry(
                            &sealed.secrets.wrap_seed,
                            &sealed.secrets.cek,
                            false,
                            mesh,
                            &msg_id,
                            &Recipient {
                                mek: *k,
                                ..r.clone()
                            },
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .find(|x| x.mek != named)
                    .ok_or(CryptoError::Invalid(
                        "the recipient has no second MEK to seal to",
                    ))?;
                *e = other;
                e.mek = named;
            }
        }
        let replaced = match cheat {
            EntryCheat::JunkK2Uncommitted => {
                let mut d =
                    seal::submission_dest(&mut OsRng, mesh, dest, &msg_id, &honest, limits)?;
                d.rcpts_sealed =
                    seal::seal_recipient_list(&mut OsRng, mesh, dest, &msg_id, &tampered, limits)?;
                vec![d]
            }
            _ => seal::seal_recipient_lists(&mut OsRng, mesh, dest, &msg_id, &tampered, limits)?,
        };
        let at = sealed
            .dests
            .iter()
            .position(|d| d.node == *home)
            .ok_or(CryptoError::Invalid("the cheat's list"))?;
        sealed.dests.retain(|d| d.node != *home);
        for (i, d) in replaced.into_iter().enumerate() {
            sealed.dests.insert(at + i, d);
        }
    }
    Ok(())
}
