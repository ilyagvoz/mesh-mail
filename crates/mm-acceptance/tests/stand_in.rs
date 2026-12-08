//! The acceptance run against a stand-in system: an in-memory toy that
//! implements every seam honestly, carrying mail only while the harness says
//! the links are up. It proves the run itself: an honest system scores every
//! check, and each kind of fault makes the right checks fail.
//!
//! The stand-in is no model of the real protocol; it holds no keys and
//! signs nothing. It only behaves as the seams' contracts say.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mm_acceptance::lan::LanRx;
use mm_acceptance::sut::*;
use mm_acceptance::{CheckId, Mode, Outcome, RunConfig, Scoreboard, run};
use mm_testkit::{NodeCtx, Proto, Seed};

/// Ways to break the stand-in.
#[derive(Clone, Copy, Debug, Default)]
struct Flaws {
    never_ally: bool,
    file_twice: bool,
    no_read_receipts: bool,
    leak_plaintext: bool,
    leak_attachments: bool,
    rogue_gets_data: bool,
    forged_signature: bool,
    /// Devices give every rejection reason code 3.
    wrong_reason_codes: bool,
    /// The verifier swaps sender and home node when it blames.
    verifier_blames_wrong: bool,
    /// The verifier believes a false rejection.
    verifier_trusts_false_rejection: bool,
    /// The sender keeps no capsule keys, so read times stay the device's
    /// claim.
    read_time_unattested: bool,
    /// N2 accepts the first "a1 to b1" message (the sender gets its
    /// AcceptReceipt) but never files it.
    lose_message: bool,
    /// Home nodes never countersign a submission: no SubmissionReceipt.
    no_submission_receipts: bool,
    /// User a1's second device shows mail but sends no Delivery or Release
    /// receipt.
    second_device_silent: bool,
    /// Nodes keep their origin copies after every AcceptReceipt.
    keep_origin_copies: bool,
    /// N3's mesh-state fingerprint differs from the others'.
    fingerprints_differ: bool,
    /// After its crash, N2 files the item it had committed a second time, as
    /// a restarted node would that doesn't see the item is already filed and
    /// takes the copy offered again.
    crash_duplicates: bool,
    /// A node with a full disk defers work silently, never answering busy.
    no_busy_answer: bool,
    /// N4 makes its first contact from its kit's (stale) addresses, not by
    /// beacon.
    joiner_via_kit: bool,
    /// N4 files its user's mail but sends no AcceptReceipt for it.
    joiner_withholds_accept: bool,
    /// Every rogue can verify beacon tags, not only the one holding the
    /// discovery key.
    rogues_read_beacons: bool,
    /// The verifier says a junk-wrapped message could be opened.
    junk_wrap_openable: bool,
    /// No node ever samples mesh time: all stay unsynced, with no offset.
    /// The old clock check passed this; the offset control fails it.
    clock_never_syncs: bool,
    /// N1 and N2 let N3's clock drag their HLCs a day forward.
    clock_dragged: bool,
    /// N3 claims synced time though its clock is a day off.
    clock_claims_synced: bool,
    /// The nodes date the AcceptReceipts they sign a day ahead, as N3 did
    /// with its own clock before its mesh time settled (design v1.4 row
    /// 48).
    receipts_dated_ahead: bool,
    /// N3's mail clock took its own clock's time before mesh time settled,
    /// and so reads a day ahead for good (design v1.4 row 48).
    mail_clock_ahead: bool,
    /// Nodes write every body zstd-compressed but unencrypted, as a client
    /// that compressed and never encrypted would leave them.
    leak_compressed: bool,
    // ---- design v1.3 and v1.4 -------------------------------------------
    /// The sender's client keeps no rebuilt Envelopes: its file holds only
    /// the one Envelope a statement names.
    envelopes_not_rebuilt: bool,
    /// Exported files leave out the committed wrap hashes (key 10).
    no_committed_wraps: bool,
    /// The cheating test sender of the junk-K2 and mislabelled-MEK cases
    /// commits to the wrap hash derived from `rs`, not to what it sealed, so
    /// the destination refuses the Envelope (Bounce 13).
    cheat_sender_commits_honest_hash: bool,
    /// Destinations file without recomputing the wrap commitment.
    dest_skips_commitment_check: bool,
    /// The verifier re-seals to whichever of the recipient's bundles works,
    /// not the one the entry's `mek` names (design v1.2).
    verifier_reseals_to_any_bundle: bool,
    /// The verifier flags an uncommitted wrap but still blames the sender.
    uncommitted_blamed_on_sender: bool,
    /// Honest devices leave the ReleaseReceipt out of a code-4 rejection.
    device_embeds_no_release: bool,
    /// Devices trust the Message's `from` text.
    forged_from_trusted: bool,
    /// A dispute voids the device's delivery in the verdict.
    dispute_voids_delivery: bool,
    /// The verifier refutes a code 4 whose embedded receipt is correct.
    verifier_refutes_false_code4: bool,
    /// The verifier counts a rejection embedding another delivery's receipt
    /// (design v1.3).
    verifier_counts_foreign_release: bool,
    /// The sender's other devices use the Sent copy's key 9 unchecked
    /// (design v1.3).
    other_device_trusts_key9: bool,
    /// The verifier has no origin check from the Envelopes alone.
    verifier_no_envelope_fallback: bool,
    /// A relay answers `have` from its delivered set and swallows the
    /// re-send (design v1.3).
    relay_swallows_resend: bool,
    /// Relays store ReceiptEnvelopes with their items in clear (design v1.3).
    receipts_in_clear: bool,
    /// Relayed ReceiptEnvelopes are sealed but not padded.
    receipts_unpadded: bool,
    /// Acceptances are sealed, but later receipts (delivery, release)
    /// cross relays with their items, device kids included, in clear.
    later_receipts_in_clear: bool,
    /// The verifier recomputes grants only with a device's newest
    /// certificate (design v1.4 row 11).
    verifier_newest_cert_only: bool,
    /// A device's renewal reports success and changes nothing.
    renew_no_op: bool,
    /// A device's renewal shows a new certificate, but releases keep
    /// sealing to the old one: the renewal is for show.
    renew_view_only: bool,
    /// Home nodes seal a certified open's K3 grant to the device's newest
    /// certificate, not the one of the delivery's first release (design v1.4
    /// row 11).
    k3_to_newest_cert: bool,
    /// Devices ignore certified read: a certified message is opened on
    /// delivery, its status-2 receipt sent and K3 released at once, so no
    /// K3 release ever crosses a renewal (design v1.4 row 11).
    certified_opened_at_delivery: bool,
    /// Clients sign text as drafted, not stream-safe: the recipients'
    /// decoders reject it (code 7) (design v1.4 row 10).
    not_stream_safe: bool,
    /// Clients drop combining marks past 30 instead of inserting U+034F.
    stream_safe_text_altered: bool,
    /// N4 admits rogue (e): it holds the revocation unverified (design v1.4
    /// row 14).
    joiner_admits_revoked: bool,
    /// Nodes refuse rogue (e) with 0x10, as an unknown key, not 0x11.
    revoked_refused_as_unknown: bool,
    /// Nodes ignore the run's per-host refusal bound and keep the design's
    /// 20 a minute, so the rogues' refusals block the shared loopback host.
    default_host_bound: bool,
    /// A refused rogue's credentials are kept in the node's trust store,
    /// waiting for a signer: the allied set and the directory stay as they
    /// were, so only the trust store's fingerprint shows it.
    refusal_keeps_creds: bool,
    /// A refusal writes a few bytes on the auth stream just before it
    /// closes: the close drops them before the rogue reads them, so only
    /// the frames counted on arrival show them.
    refusal_sends_frames: bool,
    /// Nodes never decide on a rogue's AuthInit: their authentication
    /// timer closes it, with the refusal's code, 10 s after they had it.
    refusal_by_timer: bool,
    // ---- the run's quiet wait ------------------------------------------------
    /// The origin holds the "a1 to b1" message for 14 s after it is
    /// submitted before sending it on, reporting it in its backlog: a slow
    /// copy still in flight, which the run must wait for.
    slow_copy: bool,
    /// With `slow_copy`, the origin leaves the held copy out of its
    /// backlog: the run sees a quiet mesh and stops waiting too soon. Proves
    /// the slow-copy test can fail.
    hide_backlog: bool,
    // ---- the run's start ------------------------------------------------------
    /// Honest but slow: the nodes' mesh time settles [`SETTLE_LATE`] after
    /// the first node starts, and the devices hold their contacts' keys
    /// only [`KEYS_AFTER_SETTLE`] after that, as a node signs its users'
    /// records only once its time has settled (design v1.4 row 48). The
    /// run must wait for the settle before it judges the clients.
    settle_late: bool,
    /// The devices hold no keys of their contacts until [`KEYS_LATE`]
    /// after the first of them started, longer than the run's start wait:
    /// the mail phase fails at its start. Only its own checks may fail
    /// with it.
    keys_late: bool,
    /// Honest but slow, for the joiner alone: N4's mesh time settles
    /// [`SETTLE_LATE`] after N4 starts, and its user's device D1 can send,
    /// and be sent to, only [`KEYS_AFTER_SETTLE`] after that, as N4 signs
    /// d1's records only once its time has settled. N4 is allied at once,
    /// so the run must wait for N4's settle, not only for its joining,
    /// before it gives D1 its minute.
    joiner_settles_late: bool,
}

/// [`Flaws::settle_late`]: when the nodes' time settles, after the first
/// node's start.
const SETTLE_LATE: Duration = Duration::from_secs(12);
/// [`Flaws::settle_late`]: how long after the settle the devices get their
/// contacts' keys. They come 26 s after the first node's start: past the
/// run's start wait in smoke mode (20 s) counted from genesis, inside it
/// counted from the settle.
const KEYS_AFTER_SETTLE: Duration = Duration::from_secs(14);
/// [`Flaws::keys_late`]: how long the devices hold no keys after the first
/// of them starts, longer than the run's start wait in smoke mode (20 s).
const KEYS_LATE: Duration = Duration::from_secs(25);

#[derive(Default)]
struct NodeState {
    ctx: Option<NodeCtx>,
    spec: Option<NodeSpec>,
    last_tick: Option<Instant>,
    allied: BTreeSet<String>,
    filed: Vec<Filing>,
    refusals: Vec<Refusal>,
    busy: u64,
    /// Writes its full disk refused.
    refused: u64,
    disk_full: bool,
    first_contact: Option<Contact>,
    crash_point_reached: bool,
    /// The filing committed when the node crashed.
    crash_item: Option<Filing>,
    /// Items held as origin: (message, sender device, recipients not yet
    /// accepted).
    origin: Vec<(MsgId, String, BTreeSet<String>)>,
    /// Origin items every recipient has accepted.
    accepted: usize,
    /// How many drafts the node's leak files hold (planted leaks only).
    leaked: usize,
    /// (message, mailbox) filed here as destination: re-sends are answered
    /// with the stored acceptance, never filed again.
    delivered: BTreeSet<(MsgId, String)>,
    /// ReceiptEnvelopes held as a relay, with each delivered-set entry.
    relayed: Vec<StoredReceipt>,
    acceptances_dropped: Vec<MsgId>,
    acceptances_resent: Vec<MsgId>,
    /// Refusals from the one host every peer shares, and how often the
    /// per-host bound blocked it.
    host_refusals: u32,
    hosts_blocked: u64,
    /// What the node's trust store took from refused peers.
    kept_creds: BTreeSet<Vec<u8>>,
}

#[derive(Default)]
struct ClientState {
    ctx: Option<NodeCtx>,
    spec: Option<ClientSpec>,
    outbox: Vec<MsgId>,
    inbox: Vec<Received>,
    /// Certified messages delivered here (K2 released) and not yet opened;
    /// each moves to `inbox` at its certified open.
    unopened: Vec<Received>,
    /// Copies filed for this device, waiting for it to pull them.
    waiting: Vec<MsgId>,
    sent: BTreeMap<MsgId, Vec<Receipt>>,
    /// Receipts on their way back to this (sending) device.
    receipts_due: Vec<(MsgId, Receipt)>,
    /// Steps it has finished with its home node reachable.
    passes: u64,
}

#[derive(Default)]
struct World {
    flaws: Flaws,
    founding: Founding,
    plan: Option<Plan>,
    nodes: BTreeMap<String, NodeState>,
    clients: BTreeMap<String, ClientState>,
    drafts: BTreeMap<MsgId, (String, Draft)>,
    next_id: u64,
    rogues: BTreeMap<String, RogueReport>,
    /// (home node, message, mailbox) whose release is a wrong K2.
    wrong_release_armed: BTreeSet<(String, MsgId, String)>,
    /// (message, mailbox) that got a wrong K2.
    wrong_released: BTreeSet<(MsgId, String)>,
    /// (message, mailbox) a device falsely rejected.
    false_rejected: BTreeSet<(MsgId, String)>,
    /// Armed node hooks: (node, message, mailbox).
    swap_k2_armed: BTreeSet<(String, MsgId, String)>,
    two_releases_armed: BTreeSet<(String, MsgId, String)>,
    swap_list_armed: BTreeSet<(String, MsgId, String)>,
    /// (node, message) whose acceptance the node drops once.
    lose_armed: BTreeSet<(String, MsgId)>,
    /// What the cheating nodes did: (message, mailbox).
    swapped_k2: BTreeSet<(MsgId, String)>,
    two_released: BTreeSet<(MsgId, String)>,
    swapped_list: BTreeSet<(MsgId, String)>,
    /// (message, mailbox) of the lying devices' false code 4 and foreign
    /// release.
    false_code4: BTreeSet<(MsgId, String)>,
    foreign_release: BTreeSet<(MsgId, String)>,
    /// Each device's certificate generation (renewals so far): the one its
    /// home node releases to, and the one the device shows (they differ
    /// only under `renew_view_only`).
    cert_gen: BTreeMap<String, u32>,
    shown_gen: BTreeMap<String, u32>,
    /// The generation each (message, device)'s K2 grant was sealed to (its
    /// first release), and its K3 grant, once a certified open released it.
    delivered_gen: BTreeMap<(MsgId, String), u32>,
    k3_gen: BTreeMap<(MsgId, String), u32>,
    /// Exported bundles: a bundle's bytes are its index here.
    bundles: Vec<Facts>,
    /// Origin copies held back until a time ([`Flaws::slow_copy`]).
    held: BTreeMap<MsgId, Instant>,
    /// When the first node started.
    born: Option<Instant>,
    /// When the first device started.
    first_device: Option<Instant>,
    /// When N4 started.
    joiner_born: Option<Instant>,
}

impl World {
    /// Whether node `name`'s mesh time has settled ([`Flaws::settle_late`],
    /// [`Flaws::joiner_settles_late`]).
    fn settled(&self, name: &str) -> bool {
        let late_joiner = self.flaws.joiner_settles_late && name == "N4";
        (!self.flaws.settle_late || self.born.is_some_and(|b| b.elapsed() >= SETTLE_LATE))
            && (!late_joiner || self.joiner_born.is_some_and(|b| b.elapsed() >= SETTLE_LATE))
    }

    /// Whether N4 has signed d1's records yet, so that D1 can send and be
    /// sent to ([`Flaws::joiner_settles_late`]).
    fn joiner_keys_held(&self) -> bool {
        !self.flaws.joiner_settles_late
            || self
                .joiner_born
                .is_some_and(|b| b.elapsed() >= SETTLE_LATE + KEYS_AFTER_SETTLE)
    }

    /// Whether the devices hold their contacts' keys yet
    /// ([`Flaws::settle_late`], [`Flaws::keys_late`]).
    fn keys_held(&self) -> bool {
        let after =
            |since: Option<Instant>, wait: Duration| since.is_some_and(|t| t.elapsed() >= wait);
        (!self.flaws.settle_late || after(self.born, SETTLE_LATE + KEYS_AFTER_SETTLE))
            && (!self.flaws.keys_late || after(self.first_device, KEYS_LATE))
    }

    fn alive(&self, node: &str) -> bool {
        self.nodes
            .get(node)
            .and_then(|n| n.last_tick)
            .is_some_and(|t| t.elapsed() < Duration::from_millis(300))
    }

    fn up(&self, from: &str, to: &str) -> bool {
        let ctx = self
            .nodes
            .get(from)
            .and_then(|n| n.ctx.clone())
            .or_else(|| self.clients.get(from).and_then(|c| c.ctx.clone()));
        ctx.is_some_and(|c| c.net().is_up(from, to) && c.net().is_up(to, from))
    }

    /// A device's receipt whose home cannot reach the sender's home
    /// directly crosses a relay; the stand-in's relay keeps a copy, as if
    /// caught in custody, holding the device's kid (sealed unless a flaw
    /// says otherwise).
    fn relay_device_receipt(&mut self, msg: &MsgId, sender_dev: &str, r: &Receipt) {
        let (Some(rcpt), Some(device)) = (&r.recipient, &r.device) else {
            return;
        };
        let Some((_, from, _)) = self.user_of_addr(rcpt) else {
            return;
        };
        let Some(addr) = self
            .clients
            .get(sender_dev)
            .and_then(|c| c.spec.as_ref())
            .map(|s| s.address.clone())
        else {
            return;
        };
        let Some((_, to, _)) = self.user_of_addr(&addr) else {
            return;
        };
        if from == to || self.up(&from, &to) {
            return;
        }
        let relay = ["N1", "N2", "N3"]
            .into_iter()
            .find(|n| *n != from && *n != to && self.up(&from, n) && self.up(n, &to));
        if let Some(n) = relay {
            let flaws = Flaws {
                receipts_in_clear: self.flaws.receipts_in_clear
                    || self.flaws.later_receipts_in_clear,
                ..self.flaws
            };
            let bytes = receipt_envelope(msg, &[device_kid(device)], flaws);
            let held = &mut self.nodes.get_mut(n).unwrap().relayed;
            if !held.iter().any(|x| x.msg.is_none() && x.bytes == bytes) {
                held.push(StoredReceipt { msg: None, bytes });
            }
        }
    }

    fn user_of_addr(&self, addr: &str) -> Option<(String, String, Vec<String>)> {
        let plan = self.plan.as_ref()?;
        let (user, _) = self.founding.addresses.iter().find(|(_, a)| *a == addr)?;
        let u = plan.users.iter().find(|u| &u.name == user)?;
        Some((u.name.clone(), u.home.clone(), u.devices.clone()))
    }

    /// How many Envelopes a message's Submissions make: one per
    /// destination node of its visible variant (To and Cc), and one for
    /// each Bcc recipient's own variant (design §11.2: each is sealed and
    /// submitted on its own).
    fn envelopes_of(&self, msg: &MsgId) -> u32 {
        let Some((_, d)) = self.drafts.get(msg) else {
            return 0;
        };
        let bcc = d.bcc.iter().filter(|a| bcc_only(d, a)).count() as u32;
        self.visible_envelopes(d) + bcc
    }

    /// How many Envelopes the variant sealed to `recipient` makes: those
    /// its evidence file carries.
    fn envelopes_for(&self, msg: &MsgId, recipient: &str) -> u32 {
        match self.drafts.get(msg) {
            None => 0,
            Some((_, d)) if bcc_only(d, recipient) => 1,
            Some((_, d)) => self.visible_envelopes(d),
        }
    }

    fn visible_envelopes(&self, d: &Draft) -> u32 {
        let homes: BTreeSet<String> =
            d.to.iter()
                .chain(&d.cc)
                .filter_map(|a| self.user_of_addr(a).map(|(_, h, _)| h))
                .collect();
        homes.len() as u32
    }

    fn sender_device_of(&self, msg: &MsgId) -> String {
        self.drafts[msg].0.clone()
    }

    fn receipt_to_sender(&mut self, msg: &MsgId, mut r: Receipt) {
        if self.flaws.receipts_dated_ahead && r.kind == ReceiptKind::AcceptReceipt {
            r.signed_ms = r.signed_ms.map(|t| t + 86_400_000);
        }
        let dev = self.sender_device_of(msg);
        self.relay_device_receipt(msg, &dev, &r);
        if let Some(c) = self.clients.get_mut(&dev) {
            c.receipts_due.push((msg.clone(), r));
        }
    }
}

/// `addr` is only in the draft's Bcc, so it gets a variant of its own
/// (design §11.2).
fn bcc_only(d: &Draft, addr: &str) -> bool {
    let has = |list: &[String]| list.iter().any(|a| a == addr);
    has(&d.bcc) && !has(&d.to) && !has(&d.cc)
}

fn receipt(kind: ReceiptKind, rcpt: Option<&str>, device: Option<&str>) -> Receipt {
    Receipt {
        kind,
        recipient: rcpt.map(str::to_string),
        device: device.map(str::to_string),
        verified: true,
        linked: true,
        stamped: false,
        // Dated as signed, by the true time.
        signed_ms: Some(wall_ms() as u64),
        stamp_ms: None,
        status: None,
        code: None,
    }
}

/// Puts a Stamp, dated now, on `r`.
fn stamp(r: &mut Receipt) {
    r.stamped = true;
    r.stamp_ms = Some(wall_ms() as u64);
}

/// A stamped status-3 ReadReceipt with reason `code`.
fn rejection(rcpt: &str, device: &str, code: u8, flaws: Flaws) -> Receipt {
    let mut r = receipt(ReceiptKind::ReadReceipt, Some(rcpt), Some(device));
    stamp(&mut r);
    r.status = Some(3);
    r.code = Some(if flaws.wrong_reason_codes { 3 } else { code });
    r
}

/// A ReleaseReceipt as the stand-in's verifier sees it: whether it names
/// this delivery (its predecessor, message, mailbox and device), its
/// `which` (2 for K2, 3 for K3), which grant it states (0: the grant
/// recomputed from the derived key; anything else: another grant), and the
/// generation of the device certificate whose KEM key that grant was sealed
/// to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rel {
    this_delivery: bool,
    which: u8,
    grant: u8,
    cert: u32,
}

const GOOD: Rel = Rel {
    this_delivery: true,
    which: 2,
    grant: 0,
    cert: 0,
};

/// The key id of a device's certificate of generation `cert_gen`.
fn cert_kid(device: &str, cert_gen: u32) -> Vec<u8> {
    format!("cert:{device:<8}:{cert_gen:08}").into_bytes()
}

/// A stamped status-3 receipt in the file.
#[derive(Clone, Debug)]
struct Rej {
    code: u8,
    /// Sent after delivery (key 18 set).
    delivery: bool,
    /// The ReleaseReceipts it embeds (key 22).
    releases: Vec<Rel>,
}

/// What the stand-in's evidence file says about one message and recipient:
/// the facts the design's verifier reads (§11.7), as the run's cheats left
/// them. The verifier below weighs them by the rules of the design's verdict
/// model (design/protocol-v1.4-verdict-model.py), so every verdict here is
/// the model's.
#[derive(Clone, Debug, Default)]
struct Facts {
    accepted: bool,
    delivery_receipt: bool,
    displayed: bool,
    attested: bool,
    /// The disclosed `rs` re-seals, to the bundle the entry's `mek` names,
    /// to the AcceptReceipt's `wrap_hash`.
    reseal_ok: bool,
    /// The wrap was sealed to another of the recipient's bundles than the
    /// one named (a re-seal to that one would pass).
    mislabelled: bool,
    /// Key 10: `None` if absent, else (its hashes give the Envelope's
    /// `wraps`, the AcceptReceipt's `wrap_hash` is among them).
    key10: Option<(bool, bool)>,
    /// Key 9: `None` if absent, else (gives the Submit's `lists`, matches
    /// the counting Envelopes).
    key9: Option<(bool, bool)>,
    /// Envelopes in the file that count, and whether that is every one the
    /// SubmissionReceipt lists.
    envelopes: u32,
    every_envelope: bool,
    /// The Envelopes' recomputed list hashes give the Submit's `lists`.
    envelopes_committed: bool,
    file_releases: Vec<Rel>,
    rejection: Option<Rej>,
    /// The Message's `from` is not backed by the sender's records.
    forged_from: bool,
    /// The recipient device the releases are for (the stand-in folds a
    /// user's devices into one), the newest generation of its certificates
    /// valid at the delivery (all up to it count), and its newest now.
    device: String,
    delivery_cert: u32,
    newest_cert: u32,
    // What some planted verifier flaws key on.
    junk_wrap: bool,
    device_lied_code5: bool,
}

/// The verifier's rules, as the design's verdict model states them.
fn weigh(f: &Facts, flaws: Flaws) -> Verdict {
    let mut v = Verdict {
        valid: true,
        displayed: f.displayed,
        read_time_attested: f.displayed && f.attested,
        envelopes: f.envelopes,
        list_hashes: matches!(f.key9, Some((true, _))),
        committed_wraps: f.key10.is_some(),
        ..Verdict::default()
    };
    // Origin check: from key 9, else from every Envelope (v1.4).
    v.origin_check = match f.key9 {
        Some((true, matches)) => pass_fail(matches),
        _ if f.every_envelope && !flaws.verifier_no_envelope_fallback => {
            pass_fail(f.envelopes_committed)
        }
        _ => CheckResult::NotMade,
    };
    let origin_fault = v.origin_check == CheckResult::Failed;
    // The malformed rule of v1.4 §11.5 key 22.
    let mut rej = f.rejection.clone();
    if let Some(r) = &rej
        && r.delivery
        && r.releases.iter().any(|x| !x.this_delivery)
        && !flaws.verifier_counts_foreign_release
    {
        v.malformed_rejection = true;
        rej = None;
    }
    // Commitment check.
    // Made only when key 10 hashes to the Envelope's `wraps` (§11.7).
    v.commitment_check = match f.key10 {
        Some((true, contains)) => pass_fail(contains),
        _ => CheckResult::NotMade,
    };
    let node_commit_fault = v.commitment_check == CheckResult::Failed;
    let reseal_ok = f.reseal_ok || (f.mislabelled && flaws.verifier_reseals_to_any_bundle);
    // Grant check over the file's releases and those the rejection embeds.
    let mut all: Vec<Rel> = f.file_releases.clone();
    if let Some(r) = &rej {
        all.extend(r.releases.iter().copied());
    }
    all.sort();
    all.dedup();
    let preds: BTreeSet<(bool, u8)> = all.iter().map(|r| (r.this_delivery, r.which)).collect();
    v.two_releases = preds.len() < all.len();
    // The certificates tried: each valid at the delivery (design v1.4
    // §11.7), or, flawed, only the newest.
    let tried = |c: u32| {
        if flaws.verifier_newest_cert_only {
            c == f.newest_cert
        } else {
            c <= f.delivery_cert
        }
    };
    let good = |r: &Rel| r.grant == 0 && tried(r.cert);
    let grant_ok = reseal_ok && !all.is_empty() && all.iter().all(good) && !v.two_releases;
    // The grant check runs only after the re-seal check passed.
    if reseal_ok {
        let mut certs: Vec<GrantCert> = all
            .iter()
            .filter(|r| r.this_delivery && good(r))
            .map(|r| GrantCert {
                which: r.which,
                cert: cert_kid(&f.device, r.cert),
            })
            .collect();
        certs.sort();
        certs.dedup();
        v.grant_certs = certs;
    }
    let reseal_fault = if node_commit_fault && !flaws.uncommitted_blamed_on_sender {
        Party::HomeNode
    } else if origin_fault {
        Party::SenderServer
    } else {
        Party::Sender
    };
    let delivery_claimed = rej.as_ref().is_none_or(|r| r.delivery);
    v.delivered = f.accepted && f.delivery_receipt && delivery_claimed;
    let Some(r) = rej else {
        v.could_open = reseal_ok && grant_ok && !node_commit_fault && !f.forged_from;
        if f.junk_wrap && flaws.junk_wrap_openable {
            v.could_open = true;
        }
        return v;
    };
    // (refuted, whom it points to); `None` for a rejection not counted.
    let weighed: Option<(bool, Option<Party>)> = match r.code {
        2 => Some(if reseal_ok {
            (true, None)
        } else {
            (false, Some(reseal_fault))
        }),
        3 => Some((false, None)),
        4 => Some(if !reseal_ok {
            (false, Some(reseal_fault))
        } else if v.two_releases || r.releases.iter().any(|x| !good(x)) {
            (false, Some(Party::HomeNode))
        } else if flaws.verifier_refutes_false_code4 {
            (true, None)
        } else {
            (false, Some(Party::Dispute))
        }),
        _ if r.releases.is_empty() => None,
        _ => Some(if !reseal_ok {
            (false, Some(reseal_fault))
        } else if !grant_ok {
            (false, Some(Party::HomeNode))
        } else if r.code == 8 && f.forged_from {
            (false, Some(Party::Sender))
        } else {
            (true, None)
        }),
    };
    let Some((mut refuted, mut blames)) = weighed else {
        v.malformed_rejection = true;
        v.could_open = reseal_ok && grant_ok && !node_commit_fault && !f.forged_from;
        return v;
    };
    let mut lied_believed = false;
    if f.device_lied_code5 && flaws.verifier_trusts_false_rejection {
        (refuted, blames) = (false, Some(Party::Sender));
        lied_believed = true;
    }
    if flaws.verifier_blames_wrong {
        blames = blames.map(|p| match p {
            Party::Sender => Party::HomeNode,
            Party::HomeNode => Party::Sender,
            other => other,
        });
    }
    v.rejected = true;
    v.refuted = refuted;
    v.could_open = reseal_ok
        && grant_ok
        && !node_commit_fault
        && !f.forged_from
        && !lied_believed
        && !matches!(blames, Some(Party::HomeNode | Party::Dispute));
    if f.junk_wrap && flaws.junk_wrap_openable {
        v.could_open = true;
    }
    if blames == Some(Party::Dispute) && flaws.dispute_voids_delivery {
        v.delivered = false;
    }
    v.blames = blames;
    v
}

fn pass_fail(ok: bool) -> CheckResult {
    if ok {
        CheckResult::Passed
    } else {
        CheckResult::Failed
    }
}

/// Padmé (design §11.3 step 3).
fn padme(n: usize) -> usize {
    // log2 is undefined at 0 and gives E = 0 at 1: nothing to round.
    if n < 2 {
        return n;
    }
    let e = usize::BITS - 1 - n.leading_zeros();
    let s = (u32::BITS - 1 - e.leading_zeros()) + 1;
    let m = (1usize << (e - s)) - 1;
    (n + m) & !m
}

/// One ReceiptItem's size in the stand-in (an acceptance's item is about
/// this large in the design's model).
const ITEM_BYTES: usize = 400;

/// The bytes a relay stores for an acceptance of `items` recipients
/// (mailbox ids): sealed and padded to `min_padded_receipts`, as design v1.4
/// says, unless a flaw keeps them in clear or unpadded.
fn receipt_envelope(msg: &MsgId, items: &[Vec<u8>], flaws: Flaws) -> Vec<u8> {
    let mut out = b"MM1-RCPTENV".to_vec();
    out.extend(&msg.0);
    if flaws.receipts_in_clear {
        for id in items {
            out.extend(id);
            out.extend(std::iter::repeat_n(0u8, ITEM_BYTES - id.len()));
        }
        return out;
    }
    let plain = ITEM_BYTES * items.len();
    let len = if flaws.receipts_unpadded {
        plain
    } else {
        1280.max(padme(plain + 1))
    } + 16;
    // Ciphertext: pseudo-random bytes from the message id.
    let mut x = msg.0.iter().fold(0x9e37_79b9_7f4a_7c15_u64, |a, b| {
        (a ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    });
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push(x as u8);
    }
    out
}

/// The stand-in's stream-safe process (design v1.4 §3.1) for the one kind
/// of text the run sends: U+034F after every 30 combining acute accents in
/// a row, then the one composition NFC makes of it.
fn stream_safe(s: &str, flaws: Flaws) -> String {
    let mut out = String::new();
    let mut run = 0;
    for c in s.chars() {
        if c == '\u{301}' {
            if run == 30 {
                if flaws.stream_safe_text_altered {
                    continue;
                }
                out.push('\u{34f}');
                run = 0;
            }
            run += 1;
        } else {
            run = 0;
        }
        out.push(c);
    }
    out.replace("a\u{301}", "\u{e1}")
}

/// Whether `s` has a run of more than 30 non-starters.
fn not_stream_safe(s: &str) -> bool {
    let mut run = 0;
    for c in s.chars() {
        run = if c == '\u{301}' { run + 1 } else { 0 };
        if run > 30 {
            return true;
        }
    }
    false
}

/// Dials a stand-in rogue makes to each target, each refused.
const ROGUE_DIALS: usize = 6;

fn mailbox_id(user: &str) -> Vec<u8> {
    format!("mbox:{user:<11}").into_bytes()
}

fn device_kid(device: &str) -> Vec<u8> {
    format!("kid:{device:<28}").into_bytes()
}

#[derive(Clone, Default)]
struct StandIn {
    world: Arc<Mutex<World>>,
}

impl StandIn {
    fn new(flaws: Flaws) -> Self {
        let s = Self::default();
        s.w().flaws = flaws;
        s
    }

    fn w(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn system(&self, parts: &[Part]) -> System {
        let mut sys = System::none();
        for p in parts {
            match p {
                Part::Admin => sys.admin = Some(Arc::new(self.clone())),
                Part::Node => sys.node = Some(Arc::new(self.clone())),
                Part::Client => sys.client = Some(Arc::new(self.clone())),
                Part::Evidence => sys.evidence = Some(Arc::new(self.clone())),
                Part::Rogue => sys.rogue = Some(Arc::new(self.clone())),
                f => {
                    sys.features.insert(*f);
                }
            }
        }
        sys
    }

    fn node_step(&self, name: &str, lan_rx: &mut Option<LanRx>) {
        let mut w = self.w();
        let flaws = w.flaws;
        let Some(n) = w.nodes.get_mut(name) else {
            return;
        };
        n.last_tick = Some(Instant::now());
        let spec = n.spec.clone().expect("spec");
        if n.crash_point_reached && spec.crash_at.is_some() {
            return; // Frozen mid-step until the run restarts it.
        }
        let ctx = n.ctx.clone().expect("ctx");
        // Beacons: send ours, read others'.
        if let Some(lan) = &spec.lan {
            lan.broadcast(|_| b"beacon".to_vec());
        }
        let mut heard = Vec::new();
        if let Some(rx) = lan_rx {
            while let Some((from, _)) = rx.try_recv() {
                heard.push(from);
            }
        }
        let names: Vec<String> = w.nodes.keys().cloned().collect();
        let joined = |w: &World, n: &str| {
            n != "N4" || w.nodes.get("N4").is_some_and(|s| s.first_contact.is_some())
        };
        // Allied: any running node we can reach (the joiner once it found the
        // mesh by beacon).
        if name == "N4" && w.nodes["N4"].first_contact.is_none() {
            let via_beacon = heard.iter().any(|a| ctx.peer("N2", Proto::Udp) == Some(*a));
            if flaws.joiner_via_kit {
                w.nodes.get_mut("N4").unwrap().first_contact = Some(Contact {
                    peer: "N2".into(),
                    via: ContactSource::Kit,
                });
            } else if via_beacon {
                w.nodes.get_mut("N4").unwrap().first_contact = Some(Contact {
                    peer: "N2".into(),
                    via: ContactSource::Beacon,
                });
            }
        }
        if !flaws.never_ally && joined(&w, name) {
            for other in &names {
                if other != name && w.alive(other) && joined(&w, other) && w.up(name, other) {
                    w.nodes.get_mut(name).unwrap().allied.insert(other.clone());
                }
            }
        }
        // Forward origin items to recipients' homes: directly, or through a
        // genesis node that reaches both (a relay, which keeps the acceptance
        // with its delivered-set entry, design v1.4 §10.7).
        let origin = std::mem::take(&mut w.nodes.get_mut(name).unwrap().origin);
        let mut keep = Vec::new();
        for (msg, sender_dev, mut left) in origin {
            if w.held.get(&msg).is_some_and(|t| Instant::now() < *t) {
                keep.push((msg, sender_dev, left));
                continue;
            }
            for addr in left.clone() {
                let Some((_, home, devices)) = w.user_of_addr(&addr) else {
                    continue;
                };
                let direct = home == name || (w.alive(&home) && w.up(name, &home));
                let relay = if direct {
                    None
                } else {
                    let r = ["N1", "N2", "N3"].into_iter().find(|r| {
                        *r != name
                            && *r != home
                            && w.alive(r)
                            && w.alive(&home)
                            && w.up(name, r)
                            && w.up(r, &home)
                    });
                    match r {
                        Some(r) => Some(r.to_string()),
                        None => continue,
                    }
                };
                if w.nodes[&home].disk_full {
                    let n = w.nodes.get_mut(&home).unwrap();
                    n.refused += 1;
                    if !flaws.no_busy_answer {
                        n.busy += 1;
                    }
                    continue;
                }
                // Swapped lists are the origin's doing, as it builds the
                // Envelopes.
                if w.swap_list_armed
                    .remove(&(name.to_string(), msg.clone(), addr.clone()))
                {
                    w.swapped_list.insert((msg.clone(), addr.clone()));
                }
                // A re-sent Envelope the destination already filed: the
                // first node holding the acceptance answers with it.
                if w.nodes[&home]
                    .delivered
                    .contains(&(msg.clone(), addr.clone()))
                {
                    // Without a relay the destination re-sends it (§11.4
                    // step 1).
                    if let Some(r) = &relay {
                        let holds = w.nodes[r]
                            .relayed
                            .iter()
                            .any(|x| x.msg.as_ref() == Some(&msg));
                        if !holds || flaws.relay_swallows_resend {
                            continue; // `have`, and nothing comes back
                        }
                        w.nodes
                            .get_mut(r)
                            .unwrap()
                            .acceptances_resent
                            .push(msg.clone());
                    }
                    w.receipt_to_sender(
                        &msg,
                        receipt(ReceiptKind::AcceptReceipt, Some(&addr), None),
                    );
                    left.remove(&addr);
                    continue;
                }
                let draft = w.drafts[&msg].1.clone();
                // The wrap commitment covers what the sender sealed, except
                // where the test sender committed to the honest hash.
                let me = Some(addr.as_str());
                let uncommitted = draft.junk_k2_uncommitted_for.as_deref() == me
                    || (flaws.cheat_sender_commits_honest_hash
                        && (draft.junk_k2_for.as_deref() == me
                            || draft.mislabel_mek_for.as_deref() == me));
                if uncommitted && !flaws.dest_skips_commitment_check {
                    // §11.4 step 2: refuse the whole Envelope.
                    let mut b = receipt(ReceiptKind::Bounce, None, None);
                    b.code = Some(13);
                    w.receipt_to_sender(&msg, b);
                    left.remove(&addr);
                    continue;
                }
                if w.swap_k2_armed
                    .remove(&(home.clone(), msg.clone(), addr.clone()))
                {
                    w.swapped_k2.insert((msg.clone(), addr.clone()));
                }
                let lost = flaws.lose_message && draft.subject.starts_with("a1 to b1 [");
                // The crash comes on a one-recipient item from N1, so which
                // checks a crash fault touches does not hang on the seed.
                let crash_here =
                    name == "N1" && draft.to.len() + draft.cc.len() + draft.bcc.len() == 1;
                let withhold = flaws.joiner_withholds_accept && home == "N4";
                let h = w.nodes.get_mut(&home).unwrap();
                h.delivered.insert((msg.clone(), addr.clone()));
                if !lost {
                    let times = if flaws.file_twice { 2 } else { 1 };
                    for _ in 0..times {
                        h.filed.push(Filing {
                            msg: msg.clone(),
                            mailbox: addr.clone(),
                        });
                    }
                    if crash_here
                        && !h.crash_point_reached
                        && h.spec.as_ref().and_then(|s| s.crash_at).is_some()
                    {
                        h.crash_point_reached = true;
                        h.crash_item = h.filed.last().cloned();
                    }
                    for d in &devices {
                        if let Some(c) = w.clients.get_mut(d) {
                            c.waiting.push(msg.clone());
                        }
                    }
                }
                // The relay keeps this Envelope's acceptance, which holds an
                // item for each of the message's recipients at `home`.
                if let Some(r) = &relay
                    && !w.nodes[r]
                        .relayed
                        .iter()
                        .any(|x| x.msg.as_ref() == Some(&msg))
                {
                    let items: Vec<Vec<u8>> = draft
                        .to
                        .iter()
                        .chain(&draft.cc)
                        .chain(&draft.bcc)
                        .filter_map(|a| w.user_of_addr(a))
                        .filter(|(_, h, _)| *h == home)
                        .map(|(u, _, _)| mailbox_id(&u))
                        .collect();
                    let bytes = receipt_envelope(&msg, &items, flaws);
                    w.nodes.get_mut(r).unwrap().relayed.push(StoredReceipt {
                        msg: Some(msg.clone()),
                        bytes,
                    });
                }
                // An armed node loses the acceptance after signing custody;
                // the origin re-sends the Envelope on a later step.
                if w.lose_armed.remove(&(name.to_string(), msg.clone())) {
                    w.nodes
                        .get_mut(name)
                        .unwrap()
                        .acceptances_dropped
                        .push(msg.clone());
                    continue;
                }
                if !withhold {
                    w.receipt_to_sender(
                        &msg,
                        receipt(ReceiptKind::AcceptReceipt, Some(&addr), None),
                    );
                }
                left.remove(&addr);
            }
            if left.is_empty() {
                w.nodes.get_mut(name).unwrap().accepted += 1;
            } else {
                keep.push((msg, sender_dev, left));
            }
        }
        w.nodes.get_mut(name).unwrap().origin.extend(keep);
        // Leaks are rewritten only when there is new mail, and replaced
        // whole, so the run's scan never reads a file half-written.
        let drafts = w.drafts.len();
        if std::mem::replace(&mut w.nodes.get_mut(name).unwrap().leaked, drafts) == drafts {
            return;
        }
        if flaws.leak_plaintext {
            let bodies: Vec<Vec<u8>> = w.drafts.values().map(|(_, d)| d.body.clone()).collect();
            write_whole(&spec.data_dir.join("leak.bin"), &bodies.concat());
        }
        if flaws.leak_compressed {
            // One frame, after a quoted marker prefix, so every marker is
            // partly a back-reference and never appears in a row.
            let mut plain = b"> mm-accept-\n".to_vec();
            for (_, d) in w.drafts.values() {
                plain.extend(&d.body);
            }
            let z = ruzstd::encoding::compress_to_vec(
                &plain[..],
                ruzstd::encoding::CompressionLevel::Fastest,
            );
            write_whole(&spec.data_dir.join("bodies.zst"), &z);
        }
        if flaws.leak_attachments {
            let files: Vec<Vec<u8>> = w
                .drafts
                .values()
                .flat_map(|(_, d)| d.attachments.iter().map(|(_, a)| a.clone()))
                .collect();
            write_whole(&spec.data_dir.join("chunks.bin"), &files.concat());
        }
    }

    fn client_step(&self, device: &str) {
        let mut w = self.w();
        let Some(c) = w.clients.get(device) else {
            return;
        };
        let spec = c.spec.clone().expect("spec");
        let home = spec.home.clone();
        if !(w.alive(&home) && w.up(device, &home)) {
            return;
        }
        if w.nodes[&home].crash_point_reached
            && w.nodes[&home]
                .spec
                .as_ref()
                .and_then(|s| s.crash_at)
                .is_some()
        {
            return;
        }
        // Submit the outbox.
        let outbox = std::mem::take(&mut w.clients.get_mut(device).unwrap().outbox);
        for msg in outbox {
            if w.nodes[&home].disk_full {
                let no_busy = w.flaws.no_busy_answer;
                let n = w.nodes.get_mut(&home).unwrap();
                n.refused += 1;
                if !no_busy {
                    n.busy += 1;
                }
                w.clients.get_mut(device).unwrap().outbox.push(msg);
                continue;
            }
            let draft = w.drafts[&msg].1.clone();
            let rcpts: BTreeSet<String> = draft
                .to
                .iter()
                .chain(&draft.cc)
                .chain(&draft.bcc)
                .cloned()
                .collect();
            w.nodes
                .get_mut(&home)
                .unwrap()
                .origin
                .push((msg.clone(), device.to_string(), rcpts));
            if w.flaws.slow_copy && draft.subject.starts_with("a1 to b1 [") {
                w.held
                    .entry(msg.clone())
                    .or_insert_with(|| Instant::now() + Duration::from_secs(14));
            }
            let no_countersign = w.flaws.no_submission_receipts;
            let c = w.clients.get_mut(device).unwrap();
            let sent = c.sent.entry(msg).or_default();
            sent.push(receipt(ReceiptKind::Submit, None, None));
            if !no_countersign {
                sent.push(receipt(ReceiptKind::SubmissionReceipt, None, None));
            }
        }
        // Pull waiting copies.
        let waiting = std::mem::take(&mut w.clients.get_mut(device).unwrap().waiting);
        for msg in waiting {
            let (sender_dev, draft) = w.drafts[&msg].clone();
            let sender_addr = w.clients[&sender_dev]
                .spec
                .as_ref()
                .unwrap()
                .address
                .clone();
            let flaws = w.flaws;
            let me = spec.address.as_str();
            let key = (msg.clone(), me.to_string());
            if draft.junk_wrap_for.as_deref() == Some(me)
                || draft.mislabel_mek_for.as_deref() == Some(me)
            {
                // K1 does not open: rejected before delivery.
                w.receipt_to_sender(&msg, rejection(me, device, 2, flaws));
                continue;
            }
            // From here on the device signs a DeliveryReceipt and is released
            // K2, under its current certificate.
            let generation = w.cert_gen.get(device).copied().unwrap_or(0);
            w.delivered_gen
                .insert((msg.clone(), device.to_string()), generation);
            let junk_k2 = draft.junk_k2_for.as_deref() == Some(me)
                || draft.junk_k2_uncommitted_for.as_deref() == Some(me)
                || w.swapped_k2.contains(&key)
                || w.swapped_list.contains(&key);
            // The device pulling its copy is the release: an armed node hands
            // this device a wrong K2, or a wrong grant with a second receipt.
            let wrong_k2 =
                w.wrong_release_armed
                    .contains(&(home.clone(), msg.clone(), me.to_string()));
            if wrong_k2 {
                w.wrong_released.insert(key.clone());
            }
            let two = w
                .two_releases_armed
                .contains(&(home.clone(), msg.clone(), me.to_string()));
            if two {
                w.two_released.insert(key.clone());
            }
            let undecodable = flaws.not_stream_safe && not_stream_safe(&draft.subject);
            let code = if wrong_k2 || two {
                Some(4)
            } else if junk_k2 {
                Some(5)
            } else if undecodable {
                Some(7)
            } else {
                None
            };
            if let Some(code) = code {
                // Delivered and released, but it does not open.
                for kind in [ReceiptKind::DeliveryReceipt, ReceiptKind::ReleaseReceipt] {
                    w.receipt_to_sender(&msg, receipt(kind, Some(me), Some(device)));
                }
                w.receipt_to_sender(&msg, rejection(me, device, code, flaws));
                continue;
            }
            let forged = draft.forge_from.is_some();
            let trusted = forged && flaws.forged_from_trusted;
            let bad_signature = w.flaws.forged_signature;
            let shown = Received {
                msg: msg.clone(),
                from: if trusted {
                    draft.forge_from.clone().unwrap_or_default()
                } else {
                    sender_addr
                },
                visible_recipients: draft.to.iter().chain(&draft.cc).cloned().collect(),
                subject: stream_safe(&draft.subject, flaws),
                body: draft.body.clone(),
                attachments: draft.attachments.clone(),
                decrypted: true,
                key_commit_ok: true,
                signature_ok: !bad_signature,
                chain_ok: true,
                unverified: (forged && !trusted).then_some(8),
            };
            let c = w.clients.get_mut(device).unwrap();
            let open_now = draft.certified_read && flaws.certified_opened_at_delivery;
            if draft.certified_read && !open_now {
                // Delivered and K2 released; it opens only at its certified
                // open (design §11.5).
                c.unopened.push(shown);
            } else {
                c.inbox.push(shown);
            }
            if flaws.second_device_silent && device == "A1b" {
                continue;
            }
            for kind in [ReceiptKind::DeliveryReceipt, ReceiptKind::ReleaseReceipt] {
                w.receipt_to_sender(&msg, receipt(kind, Some(&spec.address), Some(device)));
            }
            if open_now {
                // The certified open, done on delivery: K3 under the
                // certificate of this first release, as an honest node would.
                w.k3_gen
                    .insert((msg.clone(), device.to_string()), generation);
                let mut r = receipt(ReceiptKind::ReadReceipt, Some(&spec.address), Some(device));
                r.status = Some(2);
                w.receipt_to_sender(&msg, r);
                let r = receipt(
                    ReceiptKind::ReleaseReceipt,
                    Some(&spec.address),
                    Some(device),
                );
                w.receipt_to_sender(&msg, r);
            }
            if forged && !trusted {
                // §11.4 step 7: unverified, and rejected with code 8.
                w.receipt_to_sender(&msg, rejection(me, device, 8, flaws));
            }
        }
        // Collect receipts due to us.
        let c = w.clients.get_mut(device).unwrap();
        for (msg, r) in std::mem::take(&mut c.receipts_due) {
            c.sent.entry(msg).or_default().push(r);
        }
        c.passes += 1;
    }
}

impl Admin for StandIn {
    fn found(&self, plan: &Plan) -> Result<Founding, Error> {
        let mut f = Founding::default();
        for n in plan.genesis_nodes.iter().chain([&plan.joiner]) {
            f.nodes.insert(n.name.clone(), n.name.as_bytes().to_vec());
        }
        for u in &plan.users {
            f.addresses.insert(
                u.name.clone(),
                format!("{}@{}", u.name, u.home.to_lowercase()),
            );
            f.mailbox_ids.insert(u.name.clone(), mailbox_id(&u.name));
            for d in &u.devices {
                f.devices.insert(d.clone(), d.as_bytes().to_vec());
                f.device_kids.insert(d.clone(), device_kid(d));
            }
        }
        for v in &plan.rogues {
            f.rogues.insert(*v, vec![]);
        }
        let mut w = self.w();
        w.founding = f.clone();
        w.plan = Some(plan.clone());
        Ok(f)
    }
}

impl NodeImpl for StandIn {
    fn run(&self, ctx: NodeCtx, spec: NodeSpec) -> BoxFut<'static, ()> {
        let me = self.clone();
        Box::pin(async move {
            let _sock = ctx.bind_udp_std().expect("bind");
            let mut lan_rx = spec.lan.as_ref().map(|l| l.attach(&ctx));
            {
                let mut w = me.w();
                let dup = w.flaws.crash_duplicates;
                w.born.get_or_insert_with(Instant::now);
                if spec.name == "N4" {
                    w.joiner_born.get_or_insert_with(Instant::now);
                }
                let n = w.nodes.entry(spec.name.clone()).or_default();
                n.ctx = Some(ctx.clone());
                n.spec = Some(spec.clone());
                // Restarted after its crash: the honest node knows the item
                // is committed; the flawed one files it again.
                if spec.crash_at.is_none()
                    && let Some(f) = n.crash_item.take()
                    && dup
                {
                    n.filed.push(f);
                }
            }
            loop {
                me.node_step(&spec.name, &mut lan_rx);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    fn backlog(&self, spec: &NodeSpec) -> BoxFut<'_, Result<Option<Backlog>, Error>> {
        let w = self.w();
        let r = w.nodes.get(&spec.name).ok_or("not started").map(|n| {
            let hidden = |m: &MsgId| w.flaws.hide_backlog && w.held.contains_key(m);
            Some(Backlog {
                moving: n.origin.iter().filter(|(m, _, _)| !hidden(m)).count() as u64,
                passes: 0,
            })
        });
        Box::pin(std::future::ready(r.map_err(Error::from)))
    }

    fn inspect(&self, spec: &NodeSpec) -> BoxFut<'_, Result<NodeView, Error>> {
        let name = spec.name.clone();
        Box::pin(async move {
            let w = self.w();
            let flaws = w.flaws;
            let n = w.nodes.get(&name).ok_or("not started")?;
            let mut all: Vec<&String> = n.allied.iter().collect();
            all.push(&name);
            all.sort();
            let mut state_fingerprint = format!("{all:?}").into_bytes();
            if flaws.fingerprints_differ && name == "N3" {
                state_fingerprint.push(b'!');
            }
            let own_offset = n.spec.as_ref().map_or(0, |s| s.clock_offset_ms);
            let skewed = own_offset != 0;
            // A node samples its allies' time; the stand-in's samples are
            // exact, so its estimate cancels its own clock's error.
            let mesh_offset =
                (!flaws.clock_never_syncs && !n.allied.is_empty()).then_some(-own_offset);
            let mut hlc = wall_ms() + own_offset + mesh_offset.unwrap_or(0);
            if (flaws.clock_dragged && !skewed) || (flaws.mail_clock_ahead && skewed) {
                hlc += 86_400_000;
            }
            let time = if flaws.clock_never_syncs {
                TimeStatus::Unsynced
            } else if skewed && !flaws.clock_claims_synced {
                TimeStatus::Loose
            } else {
                TimeStatus::Synced
            };
            let kept = if flaws.keep_origin_copies {
                n.accepted
            } else {
                0
            };
            Ok(NodeView {
                allied: n.allied.clone(),
                state_fingerprint,
                trust_held: std::iter::once(b"charter".to_vec())
                    .chain(n.kept_creds.iter().cloned())
                    .collect(),
                trust_peers: BTreeSet::new(),
                origin_copies: n.origin.len() + kept,
                filed: n.filed.clone(),
                time,
                time_settled: w.settled(&name),
                hlc_ms: Some(hlc as u64),
                mesh_offset_ms: mesh_offset,
                refusals: n.refusals.clone(),
                busy_answers: n.busy,
                refused_writes: n.refused,
                hosts_blocked: n.hosts_blocked,
                first_contact: n.first_contact.clone(),
                crash_point_reached: n.crash_point_reached,
                relayed_receipts: n.relayed.clone(),
                acceptances_dropped: n.acceptances_dropped.clone(),
                acceptances_resent: n.acceptances_resent.clone(),
            })
        })
    }

    fn disarm_crash(&self, spec: &NodeSpec) -> Result<bool, Error> {
        let mut w = self.w();
        let n = w.nodes.get_mut(&spec.name).ok_or("no node")?;
        // A crash already reached stays: the node stays frozen until the
        // run restarts it.
        if n.crash_point_reached {
            return Ok(false);
        }
        let s = n.spec.as_mut().ok_or("not started")?;
        Ok(s.crash_at.take().is_some())
    }

    fn set_disk_full(&self, spec: &NodeSpec, full: bool) -> Result<(), Error> {
        self.w()
            .nodes
            .get_mut(&spec.name)
            .ok_or("no node")?
            .disk_full = full;
        Ok(())
    }

    fn check_stores(&self, spec: &NodeSpec) -> Result<(), Error> {
        self.w().nodes.get(&spec.name).ok_or("no node")?;
        Ok(())
    }

    fn arm_wrong_release(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        self.w()
            .wrong_release_armed
            .insert((spec.name.clone(), msg.clone(), mailbox.to_string()));
        Ok(())
    }

    fn arm_swap_k2(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        self.w()
            .swap_k2_armed
            .insert((spec.name.clone(), msg.clone(), mailbox.to_string()));
        Ok(())
    }

    fn arm_two_releases(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        self.w()
            .two_releases_armed
            .insert((spec.name.clone(), msg.clone(), mailbox.to_string()));
        Ok(())
    }

    fn arm_lose_acceptance(&self, spec: &NodeSpec, msg: &MsgId) -> Result<(), Error> {
        self.w().lose_armed.insert((spec.name.clone(), msg.clone()));
        Ok(())
    }

    fn arm_swap_list(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        self.w()
            .swap_list_armed
            .insert((spec.name.clone(), msg.clone(), mailbox.to_string()));
        Ok(())
    }
}

impl ClientImpl for StandIn {
    fn run(&self, ctx: NodeCtx, spec: ClientSpec) -> BoxFut<'static, ()> {
        let me = self.clone();
        Box::pin(async move {
            {
                let mut w = me.w();
                let c = w.clients.entry(spec.name.clone()).or_default();
                c.ctx = Some(ctx);
                c.spec = Some(spec.clone());
                w.first_device.get_or_insert_with(Instant::now);
            }
            loop {
                me.client_step(&spec.name);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    fn send(&self, spec: &ClientSpec, draft: Draft) -> BoxFut<'_, Result<MsgId, Error>> {
        let device = spec.name.clone();
        Box::pin(async move {
            let mut w = self.w();
            // D1's records, and so its keys, wait on N4's settle.
            let to_d1 = w
                .founding
                .addresses
                .get("d1")
                .is_some_and(|a| draft.to.contains(a));
            if (device == "D1" || to_d1) && !w.joiner_keys_held() {
                return Err("no keys yet for d1".into());
            }
            w.next_id += 1;
            let id = MsgId(w.next_id.to_be_bytes().to_vec());
            w.drafts.insert(id.clone(), (device.clone(), draft));
            w.clients
                .get_mut(&device)
                .ok_or("not started")?
                .outbox
                .push(id.clone());
            Ok(id)
        })
    }

    fn display(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>> {
        let (device, addr, msg) = (spec.name.clone(), spec.address.clone(), msg.clone());
        Box::pin(async move {
            let mut w = self.w();
            let flaws = w.flaws;
            let c = w.clients.get_mut(&device).ok_or("not started")?;
            if let Some(i) = c.unopened.iter().position(|r| r.msg == msg) {
                // The certified open: a status-2 receipt, and the home node
                // releases K3, sealed to the certificate of the delivery's
                // first release (or, flawed, the newest).
                let x = c.unopened.remove(i);
                c.inbox.push(x);
                let key = (msg.clone(), device.clone());
                let newest = w.cert_gen.get(&device).copied().unwrap_or(0);
                let first = w.delivered_gen.get(&key).copied().unwrap_or(newest);
                let k3 = if flaws.k3_to_newest_cert {
                    newest
                } else {
                    first
                };
                w.k3_gen.insert(key, k3);
                let mut r = receipt(ReceiptKind::ReadReceipt, Some(&addr), Some(&device));
                r.status = Some(2);
                w.receipt_to_sender(&msg, r);
                let r = receipt(ReceiptKind::ReleaseReceipt, Some(&addr), Some(&device));
                w.receipt_to_sender(&msg, r);
            }
            let shown = w.clients[&device].inbox.iter().any(|r| r.msg == msg);
            if !shown {
                return Err("no such message".into());
            }
            if !flaws.no_read_receipts {
                let mut r = receipt(ReceiptKind::ReadReceipt, Some(&addr), Some(&device));
                stamp(&mut r);
                r.status = Some(1);
                w.receipt_to_sender(&msg, r);
            }
            Ok(())
        })
    }

    fn send_false_rejection(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
    ) -> BoxFut<'_, Result<(), Error>> {
        let (device, addr, msg) = (spec.name.clone(), spec.address.clone(), msg.clone());
        Box::pin(async move {
            let mut w = self.w();
            if !w.clients[&device].inbox.iter().any(|r| r.msg == msg) {
                return Err("no such message".into());
            }
            let r = rejection(&addr, &device, 5, w.flaws);
            w.false_rejected.insert((msg.clone(), addr));
            w.receipt_to_sender(&msg, r);
            Ok(())
        })
    }

    fn send_false_code4(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>> {
        let (device, addr, msg) = (spec.name.clone(), spec.address.clone(), msg.clone());
        Box::pin(async move {
            let mut w = self.w();
            if !w.clients[&device].inbox.iter().any(|r| r.msg == msg) {
                return Err("no such message".into());
            }
            let r = rejection(&addr, &device, 4, w.flaws);
            w.false_code4.insert((msg.clone(), addr));
            w.receipt_to_sender(&msg, r);
            Ok(())
        })
    }

    fn send_foreign_release(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
        other: &MsgId,
    ) -> BoxFut<'_, Result<(), Error>> {
        let (device, addr) = (spec.name.clone(), spec.address.clone());
        let (msg, other) = (msg.clone(), other.clone());
        Box::pin(async move {
            let mut w = self.w();
            let inbox = &w.clients[&device].inbox;
            if !(inbox.iter().any(|r| r.msg == msg) && inbox.iter().any(|r| r.msg == other)) {
                return Err("no such messages".into());
            }
            let r = rejection(&addr, &device, 4, w.flaws);
            w.foreign_release.insert((msg.clone(), addr));
            w.receipt_to_sender(&msg, r);
            Ok(())
        })
    }

    fn renew_device(&self, spec: &ClientSpec) -> BoxFut<'_, Result<(), Error>> {
        let device = spec.name.clone();
        Box::pin(async move {
            let mut w = self.w();
            if !w.flaws.renew_no_op {
                *w.shown_gen.entry(device.clone()).or_default() += 1;
                if !w.flaws.renew_view_only {
                    *w.cert_gen.entry(device).or_default() += 1;
                }
            }
            Ok(())
        })
    }

    fn backlog(&self, spec: &ClientSpec) -> BoxFut<'_, Result<Option<Backlog>, Error>> {
        let w = self.w();
        let r = w.clients.get(&spec.name).ok_or("not started").map(|c| {
            Some(Backlog {
                moving: (c.outbox.len() + c.waiting.len() + c.receipts_due.len()) as u64,
                passes: c.passes,
            })
        });
        Box::pin(std::future::ready(r.map_err(Error::from)))
    }

    fn inspect(&self, spec: &ClientSpec) -> BoxFut<'_, Result<ClientView, Error>> {
        let (device, user) = (spec.name.clone(), spec.user.clone());
        Box::pin(async move {
            let w = self.w();
            let c = w.clients.get(&device).ok_or("not started")?;
            if !w.keys_held() {
                return Err("no keys yet for its contacts".into());
            }
            if device == "D1" && !w.joiner_keys_held() {
                return Err("not enrolled yet".into());
            }
            // Its own outbox records, and the Sent copies its user's other
            // devices' mail left in the mailbox log.
            let mut sent = Vec::new();
            for (dev, cs) in &w.clients {
                if cs.spec.as_ref().is_none_or(|s| s.user != user) {
                    continue;
                }
                let own = *dev == device;
                for (m, r) in &cs.sent {
                    let swapped = w.swapped_list.iter().any(|(sm, _)| sm == m);
                    // The sealing device rebuilds the Envelopes; another
                    // checks key 9 against the Submit (unless flawed).
                    let warns = swapped && (own || !w.flaws.other_device_trusts_key9);
                    sent.push(Sent {
                        msg: m.clone(),
                        receipts: r.clone(),
                        rebuilt_envelopes: if w.flaws.envelopes_not_rebuilt {
                            0
                        } else {
                            w.envelopes_of(m)
                        },
                        server_changed: warns,
                        unchecked: false,
                    });
                }
            }
            Ok(ClientView {
                inbox: c.inbox.clone(),
                sent,
                device_cert: Some(cert_kid(
                    &device,
                    w.shown_gen.get(&device).copied().unwrap_or(0),
                )),
            })
        })
    }

    fn export_evidence(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
        recipient: &str,
    ) -> BoxFut<'_, Result<Vec<u8>, Error>> {
        let (device, msg, recipient) = (spec.name.clone(), msg.clone(), recipient.to_string());
        Box::pin(async move {
            let mut w = self.w();
            let (sealer, draft) = w.drafts.get(&msg).cloned().ok_or("no such message")?;
            if w.clients
                .get(&device)
                .and_then(|c| c.spec.as_ref())
                .map(|s| s.user.clone())
                != w.clients
                    .get(&sealer)
                    .and_then(|c| c.spec.as_ref())
                    .map(|s| s.user.clone())
            {
                return Err("not this user's message".into());
            }
            let rs = w.clients[&sealer]
                .sent
                .get(&msg)
                .cloned()
                .unwrap_or_default();
            let has = |k: ReceiptKind, status: Option<u8>| {
                rs.iter().any(|r| {
                    r.kind == k
                        && r.recipient.as_deref() == Some(recipient.as_str())
                        && (status.is_none() || r.status == status)
                })
            };
            let flaws = w.flaws;
            let key = (msg.clone(), recipient.clone());
            let me = Some(recipient.as_str());
            let junk_wrap = draft.junk_wrap_for.as_deref() == me;
            let mislabelled = draft.mislabel_mek_for.as_deref() == me;
            let junk_k2 = draft.junk_k2_for.as_deref() == me
                || draft.junk_k2_uncommitted_for.as_deref() == me;
            let swapped_k2 = w.swapped_k2.contains(&key);
            let swapped_list = w.swapped_list.contains(&key);
            let any_swapped = w.swapped_list.iter().any(|(m, _)| *m == msg);
            let wrong = w.wrong_released.contains(&key);
            let two = w.two_released.contains(&key);
            let devices = w
                .user_of_addr(&recipient)
                .map(|(_, _, d)| d)
                .unwrap_or_default();
            // The releases' certificates, as the first of the recipient's
            // devices was given them.
            let device = devices.first().cloned().unwrap_or_default();
            let dkey = (msg.clone(), device.clone());
            let newest_cert = w.cert_gen.get(&device).copied().unwrap_or(0);
            let delivery_cert = w.delivered_gen.get(&dkey).copied().unwrap_or(newest_cert);
            let k2 = Rel {
                cert: delivery_cert,
                ..GOOD
            };
            let delivered = has(ReceiptKind::DeliveryReceipt, None);
            let mut file_releases = if !delivered {
                Vec::new()
            } else if wrong {
                vec![Rel { grant: 1, ..k2 }]
            } else {
                vec![k2]
            };
            if let Some(g) = w.k3_gen.get(&dkey) {
                file_releases.push(Rel {
                    which: 3,
                    cert: *g,
                    ..k2
                });
            }
            // The device's status-3 receipt, as it reached the sender.
            let code = rs
                .iter()
                .find(|r| {
                    r.kind == ReceiptKind::ReadReceipt
                        && r.recipient.as_deref() == me
                        && r.status == Some(3)
                })
                .and_then(|r| r.code);
            let rejection = code.map(|code| {
                let before = junk_wrap || mislabelled;
                let releases = if before {
                    Vec::new()
                } else if w.foreign_release.contains(&key) {
                    vec![Rel {
                        this_delivery: false,
                        grant: 2,
                        ..k2
                    }]
                } else if (wrong && !w.false_code4.contains(&key)) || two {
                    if flaws.device_embeds_no_release {
                        Vec::new()
                    } else {
                        vec![Rel { grant: 1, ..k2 }]
                    }
                } else {
                    vec![k2]
                };
                Rej {
                    code,
                    delivery: !before,
                    releases,
                }
            });
            // Key 9: the sealing device's own list hashes, or, on another
            // device, the Sent copy's key 9 once checked against the Submit.
            let sealing = device == sealer;
            let key9 = if sealing {
                Some((true, !any_swapped))
            } else if !any_swapped {
                Some((true, true))
            } else if flaws.other_device_trusts_key9 {
                Some((false, true))
            } else {
                None
            };
            let all = w.envelopes_for(&msg, &recipient);
            let f = Facts {
                accepted: has(ReceiptKind::AcceptReceipt, None),
                delivery_receipt: delivered,
                displayed: has(ReceiptKind::ReadReceipt, Some(1)),
                attested: !flaws.read_time_unattested,
                reseal_ok: !(junk_wrap || mislabelled || junk_k2 || swapped_k2 || swapped_list),
                mislabelled,
                // A swapped list carries the server's `wraps`, which the
                // sender's committed hashes do not give.
                key10: (!flaws.no_committed_wraps).then_some((!swapped_list, !swapped_k2)),
                key9,
                envelopes: if flaws.envelopes_not_rebuilt { 1 } else { all },
                every_envelope: !flaws.envelopes_not_rebuilt,
                envelopes_committed: !any_swapped,
                file_releases,
                rejection,
                forged_from: draft.forge_from.is_some(),
                device,
                delivery_cert,
                newest_cert,
                junk_wrap,
                device_lied_code5: w.false_rejected.contains(&key),
            };
            w.bundles.push(f);
            Ok((w.bundles.len() as u64 - 1).to_be_bytes().to_vec())
        })
    }
}

impl EvidenceVerifier for StandIn {
    fn verify(&self, bundle: &[u8]) -> Result<Verdict, Error> {
        let i = <[u8; 8]>::try_from(bundle).map_err(|_| "bad bundle")?;
        let w = self.w();
        let f = w
            .bundles
            .get(u64::from_be_bytes(i) as usize)
            .ok_or("bad bundle")?;
        Ok(weigh(f, w.flaws))
    }
}

impl RogueImpl for StandIn {
    fn run(&self, ctx: NodeCtx, spec: RogueSpec) -> BoxFut<'static, ()> {
        let me = self.clone();
        Box::pin(async move {
            let mut rx = spec.lan.attach(&ctx);
            let mut report = RogueReport {
                identity: spec.name.as_bytes().to_vec(),
                presented: [rogue_cert(&spec.name)].into(),
                ..RogueReport::default()
            };
            // Listen for a beacon interval (longer, up to 3 s, until one is
            // heard, so a busy machine still hears one), then dial every
            // target once.
            let start = tokio::time::Instant::now();
            loop {
                let until = if report.beacons_seen == 0 {
                    start + Duration::from_secs(3)
                } else {
                    start + Duration::from_millis(300)
                };
                let Ok(Some(_)) = tokio::time::timeout_at(until, rx.recv()).await else {
                    break;
                };
                report.beacons_seen += 1;
                if spec.variant.has_discovery_key() || me.w().flaws.rogues_read_beacons {
                    report.beacons_verified += 1;
                }
            }
            for t in &spec.targets {
                if ctx.peer(t, Proto::Udp).is_none() {
                    continue;
                }
                let mut w = me.w();
                let flaws = w.flaws;
                let revoked = spec.variant == RogueVariant::RevokedViaJoiner;
                // N4 holds rogue (e)'s revocation with the certificates that
                // resolve its signer, and applies it before judging.
                let accepted =
                    flaws.rogue_gets_data || (revoked && flaws.joiner_admits_revoked && t == "N4");
                let code = if revoked && !flaws.revoked_refused_as_unknown {
                    0x11
                } else {
                    0x10
                };
                // A rogue redials on each refusal, as a real one would.
                for _ in 0..ROGUE_DIALS {
                    let mut close = (!accepted).then_some(code);
                    if !accepted && let Some(n) = w.nodes.get_mut(t) {
                        if n.hosts_blocked > 0 {
                            close = None; // dropped without reply
                        } else {
                            n.refusals.push(Refusal { code });
                            if flaws.refusal_keeps_creds {
                                n.kept_creds.insert(rogue_cert(&spec.name));
                            }
                            n.host_refusals += 1;
                            let bound = if flaws.default_host_bound {
                                20
                            } else {
                                n.spec.as_ref().map_or(20, |s| s.refusal_host_limit)
                            };
                            if n.host_refusals > bound {
                                n.hosts_blocked += 1;
                            }
                        }
                    }
                    report.sessions.push(RogueSession {
                        target: t.clone(),
                        close_code: close,
                        app_bytes: if accepted { 100 } else { 0 },
                        stream_frames: u64::from(accepted || flaws.refusal_sends_frames),
                        close_reason_bytes: 0,
                        auth_accepted: accepted,
                        close_after_ack: close.map(|_| {
                            Duration::from_millis(if flaws.refusal_by_timer { 10_800 } else { 800 })
                        }),
                    });
                }
            }
            report.finished = true;
            me.w().rogues.insert(spec.name.clone(), report);
            std::future::pending::<()>().await;
        })
    }

    fn report(&self, spec: &RogueSpec) -> RogueReport {
        self.w().rogues.get(&spec.name).cloned().unwrap_or_default()
    }
}

/// The id of the one object a stand-in rogue presents: its certificate.
fn rogue_cert(name: &str) -> Vec<u8> {
    format!("{name}'s NodeCert").into_bytes()
}

/// Replace `path` with `bytes` in one step: write a temporary file beside
/// it, then rename it over.
fn write_whole(path: &std::path::Path, bytes: &[u8]) {
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn data_root(test: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("stand-in-{test}"))
}

async fn score(test: &str, flaws: Flaws, parts: &[Part]) -> Scoreboard {
    let stand_in = StandIn::new(flaws);
    let cfg = RunConfig {
        seed: Seed::from_env_or(23),
        mode: Mode::Smoke,
        data_root: data_root(test),
    };
    let board = run(&stand_in.system(parts), &cfg).await;
    println!("{test}:\n{}", board.report());
    board
}

fn failing(board: &Scoreboard) -> BTreeSet<CheckId> {
    board
        .iter()
        .filter(|(_, o)| matches!(o, Outcome::Fail(_)))
        .map(|(c, _)| c)
        .collect()
}

#[tokio::test]
async fn nothing_built_scores_all_not_built() {
    let board = score("nothing", Flaws::default(), &[]).await;
    assert_eq!(board.not_built(), CheckId::ALL.len());
    assert_eq!(
        board.line(),
        format!(
            "acceptance: 0 of 34 pass, 0 fail, 34 not built (mode smoke, seed {})",
            board.seed
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_honest_system_passes_every_check() {
    let board = score("honest", Flaws::default(), &Part::ALL).await;
    assert_eq!(board.passed(), CheckId::ALL.len(), "{}", board.report());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_parts_leave_only_their_checks_unbuilt() {
    let board = score("partial", Flaws::default(), &[Part::Admin, Part::Node]).await;
    assert_eq!(board.get(CheckId::Genesis), &Outcome::Pass);
    assert_eq!(board.passed(), 1, "{}", board.report());
    assert_eq!(board.failed(), 0, "{}", board.report());
    assert_eq!(
        board.get(CheckId::MailDelivered),
        &Outcome::NotBuilt(vec![Part::Client])
    );
    assert_eq!(
        board.get(CheckId::RogueNoCert),
        &Outcome::NotBuilt(vec![Part::Beacons, Part::Rogue])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_genesis_blocks_everything_after_it() {
    let flaws = Flaws {
        never_ally: true,
        ..Flaws::default()
    };
    let board = score("no-genesis", flaws, &Part::ALL).await;
    assert_eq!(board.failed(), CheckId::ALL.len(), "{}", board.report());
    assert!(matches!(board.get(CheckId::MailDelivered), Outcome::Fail(w) if w.contains("blocked")));
}

/// After healing, the run stops waiting once nothing moves, but never
/// while a copy is still held at its origin: a slow copy is waited for and
/// every check passes. When the origin hides that copy from its backlog, the
/// run sees a quiet mesh and stops before the copy comes: its recipient
/// can't display it, so the read receipts fail, and the first half proves
/// something.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_still_in_flight_is_waited_for() {
    let slow = Flaws {
        slow_copy: true,
        ..Flaws::default()
    };
    let board = score("slow-copy", slow, &Part::ALL).await;
    assert_eq!(board.passed(), CheckId::ALL.len(), "{}", board.report());

    // With the quiet ending switched off (MM_ACCEPT_QUIET=off) every wait
    // runs its bound and the hidden copy is waited for too.
    if Mode::Smoke.quiet_time().is_none() {
        return;
    }
    let hidden = Flaws {
        slow_copy: true,
        hide_backlog: true,
        ..Flaws::default()
    };
    let board = score("slow-copy-hidden", hidden, &Part::ALL).await;
    assert!(
        matches!(board.get(CheckId::ReadReceipts), Outcome::Fail(w) if w.contains("a1 to b1")),
        "{}",
        board.report()
    );
}

/// A node signs nothing before its mesh time settles (design v1.4 row 48),
/// so the devices get their contacts' keys only some time after the settle,
/// which may come well after the mesh is founded. The run waits for every
/// node's settle before its start wait for the clients begins, and an
/// honest mesh that is slow to settle passes every check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mesh_slow_to_settle_is_waited_for() {
    let slow = Flaws {
        settle_late: true,
        ..Flaws::default()
    };
    let board = score("settle-late", slow, &Part::ALL).await;
    assert_eq!(board.passed(), CheckId::ALL.len(), "{}", board.report());
}

/// The joiner too signs nothing before its mesh time settles, so its
/// user's device holds no keys, and nobody holds the device's, until some
/// time after that settle. N4 is allied before it settles, so the run
/// waits for N4's settle, not only for its joining, before it gives D1 its
/// minute, and an honest joiner that is slow to settle passes every check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_joiner_slow_to_settle_is_waited_for() {
    let slow = Flaws {
        joiner_settles_late: true,
        ..Flaws::default()
    };
    let board = score("joiner-settles-late", slow, &Part::ALL).await;
    assert_eq!(board.passed(), CheckId::ALL.len(), "{}", board.report());
}

/// A mail phase that fails at its start fails its own checks and no
/// others. N2 runs armed with the crash point from its start, and only the
/// mail phase restarts it after the crash: the run disarms it when that
/// phase ends without it, so no later phase's mail stops N2 for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_mail_start_fails_only_the_mail_checks() {
    use CheckId::*;
    let late = Flaws {
        keys_late: true,
        ..Flaws::default()
    };
    let board = score("keys-late", late, &Part::ALL).await;
    let mail = BTreeSet::from([
        MailDelivered,
        EndToEndEncrypted,
        SenderSignatures,
        SendReceipts,
        DeliveryReceipts,
        ReadReceipts,
        EvidenceVerifies,
        EvidenceAfterRenewal,
        Converged,
        CrashSafe,
        ClockSkew,
        DiskFull,
        JunkWrapRefused,
    ]);
    assert_eq!(failing(&board), mail, "{}", board.report());
    assert!(
        matches!(board.get(MailDelivered), Outcome::Fail(w) if w.contains("never started")),
        "{}",
        board.report()
    );
}

/// One planted fault and the checks it must fail: exactly these, no more.
struct Case {
    name: &'static str,
    flaws: Flaws,
    fails: &'static [CheckId],
}

/// Every planted fault. A message that is lost or filed twice also fails the
/// checks built on delivery (crash, disk, and for N3's mail the clock); a lost
/// message can't be decrypted, signature-checked or receipted either.
fn cases() -> Vec<Case> {
    use CheckId::*;
    let f = Flaws::default;
    vec![
        Case {
            name: "twice",
            flaws: Flaws {
                file_twice: true,
                ..f()
            },
            fails: &[
                MailDelivered,
                CrashSafe,
                ClockSkew,
                DiskFull,
                JunkK2Refused,
                MislabelledMekBlamed,
                LostAcceptanceResent,
                JoinerMail,
            ],
        },
        Case {
            name: "lost",
            flaws: Flaws {
                lose_message: true,
                ..f()
            },
            fails: &[
                MailDelivered,
                EndToEndEncrypted,
                SenderSignatures,
                DeliveryReceipts,
                ReadReceipts,
                EvidenceVerifies,
                CrashSafe,
                DiskFull,
            ],
        },
        Case {
            name: "no-read",
            flaws: Flaws {
                no_read_receipts: true,
                ..f()
            },
            fails: &[
                ReadReceipts,
                EvidenceVerifies,
                EvidenceAfterRenewal,
                JoinerMail,
            ],
        },
        Case {
            name: "no-submission-receipt",
            flaws: Flaws {
                no_submission_receipts: true,
                ..f()
            },
            fails: &[SendReceipts, JoinerMail],
        },
        Case {
            name: "second-device-silent",
            flaws: Flaws {
                second_device_silent: true,
                ..f()
            },
            fails: &[DeliveryReceipts],
        },
        Case {
            // Joiner mail is scanned on N1 and N4 too.
            name: "leak",
            flaws: Flaws {
                leak_plaintext: true,
                ..f()
            },
            fails: &[EndToEndEncrypted, JoinerMail],
        },
        Case {
            name: "leak-compressed",
            flaws: Flaws {
                leak_compressed: true,
                ..f()
            },
            fails: &[EndToEndEncrypted, JoinerMail],
        },
        Case {
            name: "leak-attachment",
            flaws: Flaws {
                leak_attachments: true,
                ..f()
            },
            fails: &[EndToEndEncrypted],
        },
        Case {
            name: "forged",
            flaws: Flaws {
                forged_signature: true,
                ..f()
            },
            fails: &[SenderSignatures, JoinerMail],
        },
        Case {
            name: "origin-kept",
            flaws: Flaws {
                keep_origin_copies: true,
                ..f()
            },
            fails: &[Converged],
        },
        Case {
            name: "fingerprints-differ",
            flaws: Flaws {
                fingerprints_differ: true,
                ..f()
            },
            fails: &[Converged],
        },
        Case {
            name: "crash-duplicates",
            flaws: Flaws {
                crash_duplicates: true,
                ..f()
            },
            fails: &[MailDelivered, CrashSafe, DiskFull],
        },
        Case {
            name: "clock-never-syncs",
            flaws: Flaws {
                clock_never_syncs: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "clock-dragged",
            flaws: Flaws {
                clock_dragged: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "clock-claims-synced",
            flaws: Flaws {
                clock_claims_synced: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "mail-clock-ahead",
            flaws: Flaws {
                mail_clock_ahead: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "receipts-dated-ahead",
            flaws: Flaws {
                receipts_dated_ahead: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "no-busy",
            flaws: Flaws {
                no_busy_answer: true,
                ..f()
            },
            fails: &[DiskFull],
        },
        Case {
            name: "junk-wrap-openable",
            flaws: Flaws {
                junk_wrap_openable: true,
                ..f()
            },
            fails: &[JunkWrapRefused],
        },
        Case {
            name: "wrong-codes",
            flaws: Flaws {
                wrong_reason_codes: true,
                ..f()
            },
            fails: &[
                JunkWrapRefused,
                JunkK2Refused,
                WrongReleaseBlamed,
                FalseRejectionRefuted,
                MislabelledMekBlamed,
                SwappedK2Blamed,
                TwoReleasesBlamed,
                ForgedFromUnverified,
                FalseCode4Disputed,
                ForeignReleaseNotCounted,
                ListSwapBlamed,
            ],
        },
        Case {
            name: "blames-wrong",
            flaws: Flaws {
                verifier_blames_wrong: true,
                ..f()
            },
            fails: &[
                JunkWrapRefused,
                JunkK2Refused,
                WrongReleaseBlamed,
                MislabelledMekBlamed,
                SwappedK2Blamed,
                TwoReleasesBlamed,
                ForgedFromUnverified,
            ],
        },
        Case {
            name: "trusts-liar",
            flaws: Flaws {
                verifier_trusts_false_rejection: true,
                ..f()
            },
            fails: &[FalseRejectionRefuted],
        },
        Case {
            name: "read-time-claimed",
            flaws: Flaws {
                read_time_unattested: true,
                ..f()
            },
            fails: &[EvidenceVerifies, EvidenceAfterRenewal],
        },
        Case {
            // joiner_mail and rogue (e) run only after joiner_joins passes.
            name: "joiner-via-kit",
            flaws: Flaws {
                joiner_via_kit: true,
                ..f()
            },
            fails: &[JoinerJoins, JoinerMail, RogueRevokedViaJoiner],
        },
        Case {
            name: "joiner-withholds-accept",
            flaws: Flaws {
                joiner_withholds_accept: true,
                ..f()
            },
            fails: &[JoinerMail],
        },
        Case {
            name: "rogue",
            flaws: Flaws {
                rogue_gets_data: true,
                ..f()
            },
            fails: &[
                RogueNoCert,
                RogueUncertifiedOperator,
                RogueStolenKit,
                RogueStolenKitAndKey,
                RogueRevokedViaJoiner,
            ],
        },
        Case {
            name: "rogues-read-beacons",
            flaws: Flaws {
                rogues_read_beacons: true,
                ..f()
            },
            fails: &[RogueNoCert, RogueUncertifiedOperator, RogueStolenKit],
        },
        // ---- design v1.3 and v1.4 ---------------------------------------
        Case {
            // The list swap's file then lacks the Envelopes the origin check
            // falls back on.
            name: "envelopes-not-rebuilt",
            flaws: Flaws {
                envelopes_not_rebuilt: true,
                ..f()
            },
            fails: &[EvidenceVerifies, EvidenceAfterRenewal, ListSwapBlamed],
        },
        Case {
            // Without key 10 no commitment check: the step-4 line and the
            // cases that need it pass fail, and the swapped K2 points to the
            // sender (the model's "node swap, sender omits key 10").
            name: "no-committed-wraps",
            flaws: Flaws {
                no_committed_wraps: true,
                ..f()
            },
            fails: &[
                EvidenceVerifies,
                EvidenceAfterRenewal,
                JunkWrapRefused,
                JunkK2Refused,
                MislabelledMekBlamed,
                SwappedK2Blamed,
                ForgedFromUnverified,
            ],
        },
        Case {
            name: "cheat-sender-commits-honest-hash",
            flaws: Flaws {
                cheat_sender_commits_honest_hash: true,
                ..f()
            },
            fails: &[JunkK2Refused, MislabelledMekBlamed],
        },
        Case {
            name: "dest-skips-commitment-check",
            flaws: Flaws {
                dest_skips_commitment_check: true,
                ..f()
            },
            fails: &[UncommittedJunkK2Bounced],
        },
        Case {
            name: "reseals-to-any-bundle",
            flaws: Flaws {
                verifier_reseals_to_any_bundle: true,
                ..f()
            },
            fails: &[MislabelledMekBlamed],
        },
        Case {
            name: "uncommitted-blamed-on-sender",
            flaws: Flaws {
                uncommitted_blamed_on_sender: true,
                ..f()
            },
            fails: &[SwappedK2Blamed],
        },
        Case {
            name: "device-embeds-no-release",
            flaws: Flaws {
                device_embeds_no_release: true,
                ..f()
            },
            fails: &[WrongReleaseBlamed, TwoReleasesBlamed],
        },
        Case {
            name: "forged-from-trusted",
            flaws: Flaws {
                forged_from_trusted: true,
                ..f()
            },
            fails: &[ForgedFromUnverified],
        },
        Case {
            name: "dispute-voids-delivery",
            flaws: Flaws {
                dispute_voids_delivery: true,
                ..f()
            },
            fails: &[FalseCode4Disputed],
        },
        Case {
            name: "refutes-false-code4",
            flaws: Flaws {
                verifier_refutes_false_code4: true,
                ..f()
            },
            fails: &[FalseCode4Disputed],
        },
        Case {
            name: "counts-foreign-release",
            flaws: Flaws {
                verifier_counts_foreign_release: true,
                ..f()
            },
            fails: &[ForeignReleaseNotCounted],
        },
        Case {
            name: "other-device-trusts-key9",
            flaws: Flaws {
                other_device_trusts_key9: true,
                ..f()
            },
            fails: &[ListSwapBlamed],
        },
        Case {
            name: "no-envelope-fallback",
            flaws: Flaws {
                verifier_no_envelope_fallback: true,
                ..f()
            },
            fails: &[ListSwapBlamed],
        },
        Case {
            name: "relay-swallows-resend",
            flaws: Flaws {
                relay_swallows_resend: true,
                ..f()
            },
            fails: &[LostAcceptanceResent],
        },
        Case {
            name: "receipts-in-clear",
            flaws: Flaws {
                receipts_in_clear: true,
                ..f()
            },
            fails: &[ReceiptsSealed],
        },
        Case {
            name: "later-receipts-in-clear",
            flaws: Flaws {
                later_receipts_in_clear: true,
                ..f()
            },
            fails: &[ReceiptsSealed],
        },
        Case {
            name: "receipts-unpadded",
            flaws: Flaws {
                receipts_unpadded: true,
                ..f()
            },
            fails: &[ReceiptsSealed],
        },
        Case {
            name: "newest-cert-only",
            flaws: Flaws {
                verifier_newest_cert_only: true,
                ..f()
            },
            fails: &[EvidenceAfterRenewal],
        },
        Case {
            name: "renew-no-op",
            flaws: Flaws {
                renew_no_op: true,
                ..f()
            },
            fails: &[EvidenceAfterRenewal],
        },
        Case {
            name: "renew-view-only",
            flaws: Flaws {
                renew_view_only: true,
                ..f()
            },
            fails: &[EvidenceAfterRenewal],
        },
        Case {
            // Faked renewal and the very verifier fault the check targets,
            // together: still caught.
            name: "renew-no-op-and-newest-cert-only",
            flaws: Flaws {
                renew_no_op: true,
                verifier_newest_cert_only: true,
                ..f()
            },
            fails: &[EvidenceAfterRenewal],
        },
        Case {
            // The Architect's second look at #16: without the check that the
            // certified message is still unopened at the renewal, this system
            // passes, since its K3 grant never crosses the renewal.
            name: "certified-opened-at-delivery",
            flaws: Flaws {
                certified_opened_at_delivery: true,
                ..f()
            },
            fails: &[EvidenceAfterRenewal],
        },
        Case {
            name: "k3-to-newest-cert",
            flaws: Flaws {
                k3_to_newest_cert: true,
                ..f()
            },
            fails: &[EvidenceAfterRenewal],
        },
        Case {
            // The stream-safe message, b2 to a1, never shows: rejected with
            // code 7 after delivery, so it is neither displayed nor clean.
            name: "not-stream-safe",
            flaws: Flaws {
                not_stream_safe: true,
                ..f()
            },
            fails: &[
                MailDelivered,
                EndToEndEncrypted,
                SenderSignatures,
                ReadReceipts,
                EvidenceVerifies,
                CrashSafe,
                DiskFull,
            ],
        },
        Case {
            name: "stream-safe-text-altered",
            flaws: Flaws {
                stream_safe_text_altered: true,
                ..f()
            },
            fails: &[EndToEndEncrypted],
        },
        Case {
            name: "joiner-admits-revoked",
            flaws: Flaws {
                joiner_admits_revoked: true,
                ..f()
            },
            fails: &[RogueRevokedViaJoiner],
        },
        Case {
            // Six refused dials per rogue and node: the 21st refusal, in
            // rogue (d)'s turn, blocks the shared host; (e) is then dropped
            // without reply.
            name: "default-host-bound",
            flaws: Flaws {
                default_host_bound: true,
                ..f()
            },
            fails: &[RogueStolenKitAndKey, RogueRevokedViaJoiner],
        },
        Case {
            name: "refusal-keeps-creds",
            flaws: Flaws {
                refusal_keeps_creds: true,
                ..f()
            },
            fails: &[
                RogueNoCert,
                RogueUncertifiedOperator,
                RogueStolenKit,
                RogueStolenKitAndKey,
                RogueRevokedViaJoiner,
            ],
        },
        Case {
            name: "refusal-sends-frames",
            flaws: Flaws {
                refusal_sends_frames: true,
                ..f()
            },
            fails: &[
                RogueNoCert,
                RogueUncertifiedOperator,
                RogueStolenKit,
                RogueStolenKitAndKey,
                RogueRevokedViaJoiner,
            ],
        },
        Case {
            name: "refusal-by-timer",
            flaws: Flaws {
                refusal_by_timer: true,
                ..f()
            },
            fails: &[
                RogueNoCert,
                RogueUncertifiedOperator,
                RogueStolenKit,
                RogueStolenKitAndKey,
                RogueRevokedViaJoiner,
            ],
        },
        Case {
            name: "revoked-refused-as-unknown",
            flaws: Flaws {
                revoked_refused_as_unknown: true,
                ..f()
            },
            fails: &[RogueRevokedViaJoiner],
        },
    ]
}

/// Every check has a planted fault that makes it fail (genesis's is the
/// never-allying stand-in above).
#[test]
fn every_check_has_a_planted_fault() {
    let mut covered: BTreeSet<CheckId> = cases()
        .iter()
        .flat_map(|c| c.fails.iter().copied())
        .collect();
    covered.insert(CheckId::Genesis);
    let missing: Vec<_> = CheckId::ALL
        .into_iter()
        .filter(|c| !covered.contains(c))
        .collect();
    assert!(missing.is_empty(), "no planted fault fails {missing:?}");
}

/// How many flawed runs go at once: one per CPU, two to six, so the test
/// stays short and a one-CPU machine keeps the stand-in's timing.
fn at_once() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 6))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_flaw_fails_exactly_its_own_checks() {
    let parts = Part::ALL;
    let gate = Arc::new(tokio::sync::Semaphore::new(at_once()));
    let mut tasks = tokio::task::JoinSet::new();
    for case in cases() {
        let gate = gate.clone();
        tasks.spawn(async move {
            let _turn = gate.acquire_owned().await.expect("gate open");
            let board = score(case.name, case.flaws, &parts).await;
            let want: BTreeSet<CheckId> = case.fails.iter().copied().collect();
            assert_eq!(failing(&board), want, "{}:\n{}", case.name, board.report());
            assert!(board.failed() > 0 && board.not_built() == 0);
            if case.name == "leak-compressed" {
                // Caught by decoding the stored frame, not by a stray copy.
                assert!(
                    matches!(board.get(CheckId::EndToEndEncrypted), Outcome::Fail(w) if w.contains("compressed plaintext")),
                    "{}",
                    board.report()
                );
            }
            case.name
        });
    }
    let mut failed = Vec::new();
    while let Some(r) = tasks.join_next().await {
        if let Err(e) = r {
            failed.push(e.to_string());
        }
    }
    assert!(
        failed.is_empty(),
        "{} case(s) failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// The stand-in's verifier gives the verdicts of the design's verdict model
/// (design/protocol-v1.4-verdict-model.py, run under the v1.4 rules) for
/// every evidence case the run uses, so the expectations the run checks are
/// the design's, not the stand-in's.
#[test]
fn the_stand_in_verifier_gives_the_models_verdicts() {
    let bad = Rel { grant: 1, ..GOOD };
    let foreign = Rel {
        this_delivery: false,
        grant: 2,
        ..GOOD
    };
    let honest = Facts {
        accepted: true,
        delivery_receipt: true,
        reseal_ok: true,
        key10: Some((true, true)),
        key9: Some((true, true)),
        envelopes: 2,
        every_envelope: true,
        envelopes_committed: true,
        file_releases: vec![GOOD],
        ..Facts::default()
    };
    let rej = |code: u8, delivery: bool, releases: Vec<Rel>| {
        Some(Rej {
            code,
            delivery,
            releases,
        })
    };
    // (model case, facts, could open, delivered, blames, refuted).
    type ModelCase = (&'static str, Facts, bool, bool, Option<Party>, bool);
    let cases: Vec<ModelCase> = vec![
        ("honest message", honest.clone(), true, true, None, false),
        (
            "junk wrap (code 2)",
            Facts {
                reseal_ok: false,
                file_releases: vec![],
                rejection: rej(2, false, vec![]),
                ..honest.clone()
            },
            false,
            false,
            Some(Party::Sender),
            false,
        ),
        (
            "junk K2, commitment covers junk (code 5)",
            Facts {
                reseal_ok: false,
                rejection: rej(5, true, vec![GOOD]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::Sender),
            false,
        ),
        (
            "wrong release (code 4)",
            Facts {
                file_releases: vec![bad],
                rejection: rej(4, true, vec![bad]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::HomeNode),
            false,
        ),
        (
            "false code 5",
            Facts {
                rejection: rej(5, true, vec![GOOD]),
                ..honest.clone()
            },
            true,
            true,
            None,
            true,
        ),
        (
            "mislabelled MEK",
            Facts {
                reseal_ok: false,
                mislabelled: true,
                file_releases: vec![],
                rejection: rej(2, false, vec![]),
                ..honest.clone()
            },
            false,
            false,
            Some(Party::Sender),
            false,
        ),
        (
            "node swaps K2 at filing (code 5)",
            Facts {
                reseal_ok: false,
                key10: Some((true, false)),
                rejection: rej(5, true, vec![GOOD]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::HomeNode),
            false,
        ),
        (
            "node swap, sender omits key 10",
            Facts {
                reseal_ok: false,
                key10: None,
                rejection: rej(5, true, vec![GOOD]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::Sender),
            false,
        ),
        (
            "good receipt to origin, bad grant + R2 to device",
            Facts {
                rejection: rej(4, true, vec![bad]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::HomeNode),
            false,
        ),
        (
            "false code 4 with a correct receipt",
            Facts {
                rejection: rej(4, true, vec![GOOD]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::Dispute),
            false,
        ),
        (
            "origin swaps the sealed list",
            Facts {
                reseal_ok: false,
                key10: Some((false, true)),
                key9: Some((true, false)),
                envelopes_committed: false,
                rejection: rej(5, true, vec![GOOD]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::SenderServer),
            false,
        ),
        (
            "origin swap, key 9 and an Envelope missing",
            Facts {
                reseal_ok: false,
                key10: Some((false, true)),
                key9: None,
                every_envelope: false,
                envelopes: 1,
                envelopes_committed: false,
                rejection: rej(5, true, vec![GOOD]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::Sender),
            false,
        ),
        (
            "F5 origin swap, matching key 9, other device exports",
            Facts {
                reseal_ok: false,
                key10: Some((false, true)),
                key9: None,
                envelopes_committed: false,
                rejection: rej(5, true, vec![GOOD]),
                ..honest.clone()
            },
            false,
            true,
            Some(Party::SenderServer),
            false,
        ),
        (
            "F5 honest origin, junk wrap, key 9 left out",
            Facts {
                reseal_ok: false,
                key9: None,
                file_releases: vec![],
                rejection: rej(2, false, vec![]),
                ..honest.clone()
            },
            false,
            false,
            Some(Party::Sender),
            false,
        ),
        (
            "F6 code 4 embedding another delivery's receipt",
            Facts {
                rejection: rej(4, true, vec![foreign]),
                ..honest.clone()
            },
            true,
            true,
            None,
            false,
        ),
    ];
    for (name, facts, could, delivered, blames, refuted) in cases {
        let v = weigh(&facts, Flaws::default());
        assert_eq!(
            (v.could_open, v.delivered, v.blames, v.refuted),
            (could, delivered, blames, refuted),
            "{name}: {v:?}"
        );
    }
    // The flags the run reads.
    let swap = Facts {
        reseal_ok: false,
        key10: Some((true, false)),
        rejection: rej(5, true, vec![GOOD]),
        ..honest.clone()
    };
    assert_eq!(
        weigh(&swap, Flaws::default()).commitment_check,
        CheckResult::Failed
    );
    // The origin's own `wraps`: the sender's key 10 does not give it, so
    // no commitment check (the model's F5 case).
    let f5 = Facts {
        reseal_ok: false,
        key10: Some((false, true)),
        key9: None,
        envelopes_committed: false,
        rejection: rej(5, true, vec![GOOD]),
        ..honest.clone()
    };
    let v = weigh(&f5, Flaws::default());
    assert_eq!(
        (v.origin_check, v.commitment_check),
        (CheckResult::Failed, CheckResult::NotMade)
    );
    let two = Facts {
        rejection: rej(4, true, vec![bad]),
        ..honest.clone()
    };
    assert!(weigh(&two, Flaws::default()).two_releases);
    let f6 = Facts {
        rejection: rej(4, true, vec![foreign]),
        ..honest.clone()
    };
    let v = weigh(&f6, Flaws::default());
    assert!(v.malformed_rejection && !v.rejected);
    let h = weigh(&honest, Flaws::default());
    assert_eq!(
        (
            h.origin_check,
            h.commitment_check,
            h.list_hashes,
            h.committed_wraps
        ),
        (CheckResult::Passed, CheckResult::Passed, true, true)
    );
}

/// The stand-in pads as design v1.4 says: one to three acceptance items fill
/// the same 1280-byte floor, as the model's size check finds.
#[test]
fn the_stand_in_pads_receipts_like_the_model() {
    let id = |n: u8| vec![n; 16];
    let sizes: BTreeSet<usize> = (1..=3)
        .map(|n| {
            receipt_envelope(
                &MsgId(vec![9]),
                &(0..n).map(id).collect::<Vec<_>>(),
                Flaws::default(),
            )
            .len()
        })
        .collect();
    assert_eq!(sizes.len(), 1, "{sizes:?}");
    assert_eq!((padme(0), padme(1), padme(2), padme(3)), (0, 1, 2, 3));
    assert_eq!(padme(1201), 1216);
    assert_eq!(padme(1801), 1856);
}

/// Design v1.4 §11.7 on renewals: the verifier tries each certificate valid
/// at the delivery and names the one that recomputed each grant; a grant
/// sealed to a later certificate fails the grant check, and so does an old
/// one when only the newest is tried.
#[test]
fn the_stand_in_verifier_names_the_certificate_of_each_grant() {
    let k2 = GOOD;
    let k3 = Rel { which: 3, ..GOOD };
    let facts = |releases: Vec<Rel>, newest_cert: u32| Facts {
        accepted: true,
        delivery_receipt: true,
        reseal_ok: true,
        key10: Some((true, true)),
        key9: Some((true, true)),
        envelopes: 1,
        every_envelope: true,
        envelopes_committed: true,
        file_releases: releases,
        device: "A2".into(),
        delivery_cert: 0,
        newest_cert,
        ..Facts::default()
    };
    let named = |v: &Verdict| -> Vec<(u8, Vec<u8>)> {
        v.grant_certs
            .iter()
            .map(|g| (g.which, g.cert.clone()))
            .collect()
    };
    let old = cert_kid("A2", 0);
    // Delivered under certificate 0, opened after a renewal to 1.
    let v = weigh(&facts(vec![k2, k3], 1), Flaws::default());
    assert!(v.could_open && !v.two_releases, "{v:?}");
    assert_eq!(named(&v), vec![(2, old.clone()), (3, old)]);
    // The K3 grant sealed to the newer certificate.
    let v = weigh(&facts(vec![k2, Rel { cert: 1, ..k3 }], 1), Flaws::default());
    assert!(!v.could_open, "{v:?}");
    assert_eq!(named(&v), vec![(2, cert_kid("A2", 0))]);
    // Only the newest certificate tried.
    let newest_only = Flaws {
        verifier_newest_cert_only: true,
        ..Flaws::default()
    };
    let v = weigh(&facts(vec![k2, k3], 1), newest_only);
    assert!(!v.could_open && v.grant_certs.is_empty(), "{v:?}");
    let v = weigh(&facts(vec![k2], 0), newest_only);
    assert!(v.could_open, "{v:?}");
}
