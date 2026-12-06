//! The evidence checker (design v1.4 §11.5 weighing table, §11.7).
//!
//! [`verify`] takes one message's evidence file (format version 2) and
//! reports, from signed data only:
//!
//! - who sent it and when the origin attested it (the Submit and the
//!   SubmissionReceipt that names it);
//! - which Envelope bodies count: each in evidence key 4 whose `oid` the
//!   origin listed in a SubmissionReceipt for the file's Submit, with the
//!   receipt's signer and `envelope_hlc`;
//! - the *origin check* (key 9, or failing that every Envelope, against the
//!   Submit's `lists`), naming the sender's server when it swapped a list;
//! - for each AcceptReceipt that counts, the *commitment check* (key 10),
//!   naming the recipient's node when it filed a wrap the sender did not
//!   commit to, and the *re-seal check* (the disclosed `rs` and CEK
//!   recompute the wrap and the escrowed-key hashes to its `wrap_hash`);
//! - for each device, the delivery, the *grant check* (the derived K2, and
//!   K3 for a certified open, recompute every ReleaseReceipt's `grant_hash`,
//!   those in the file and those a rejection embeds, with the KEM key of
//!   the DeviceCert the receipt carries, design v1.4 row 31), the
//!   certificate each checked grant used, whether the device *could open*
//!   the message, and the read time;
//! - every status-3 rejection, weighed by its code against its own
//!   device's delivery;
//! - conflicting statements of one node (two AcceptReceipts or two
//!   ReleaseReceipts for one step, a release and an abort for one row, a
//!   Bounce that contradicts an acceptance), flagged as its misbehaviour.
//!
//! No verdict depends on the order of statements in the file. Signers are
//! judged through the [`Directory`] seam; certificates for the recipients'
//! UserCerts, DeviceCerts and KeyBundles come from the file.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use mm_core::MessageId;
use mm_core::ids::{self, Eid, Kid, MailboxId, MeshId, NodeId, Oid, base32};
use mm_core::object::{Body, ObjectType, SignedObject, Statement};
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, Bounce, DeliveryReceipt, Envelope, EvidenceBundle, KeyBundle, ReadReceipt,
    ReadStatus, RejectCode, ReleaseReceipt, Stamp, StampKind, SubmissionReceipt, Submit, Which,
};

use crate::body::{self, BodyError};
use crate::error::CryptoError;
use crate::grant;
use crate::kem::{AnyKemPublicKey, KemPublicKey};
use crate::receipt;
use crate::sig::{self, PublicKey, Verified};
use crate::suite::Suite;
use crate::trust::{self, DeviceIdentity, Directory, SenderFault, SenderInfo, UserIdentity};
use crate::wrap::{self, Wrap, eq32};

/// The outcome of one check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    Passed,
    Failed(&'static str),
    /// The file lacks what the check needs.
    NotChecked(&'static str),
}

impl Check {
    pub fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }

    pub fn failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// Whom a rejection that stands points to (§11.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blame {
    Sender,
    /// The sender's server: the origin check showed that an Envelope's
    /// sealed list is not the one the sender's device committed to.
    SenderServer,
    HomeNode,
    /// A dispute between the recipient and its home node (code 1, and a
    /// code 4 whose embedded release is right or absent).
    Dispute,
}

/// How a status-3 rejection is weighed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The checks the table names all passed.
    Refuted,
    Stands(Blame),
    /// Shown as reported, pointing to nobody (code 3).
    Reported,
    /// The file lacks a statement signed by someone other than the sender
    /// that the checks need (the device's DeliveryReceipt, a ReleaseReceipt,
    /// a certificate valid at the delivery): shown as a dispute between the
    /// parties it could point to, never as refuted and never as standing
    /// against a party whose statement is simply absent (§11.5).
    Unsettled(&'static str),
    /// Breaks the rules for a status-3 receipt, or is not counted (signed by
    /// a device not valid at its time, or a code 1–3 its own DeliveryReceipt
    /// contradicts): listed, not counted.
    Malformed(&'static str),
}

impl Verdict {
    /// Whether this rejection keeps the verifier from saying its device
    /// could open the message: it stands against the recipient's node or
    /// is in dispute (§11.7 "Could open").
    pub fn blocks_could_open(&self) -> bool {
        matches!(
            self,
            Self::Stands(Blame::HomeNode | Blame::Dispute) | Self::Unsettled(_)
        )
    }
}

/// One status-3 receipt in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub device: Kid,
    pub receipt: Oid,
    pub code: u64,
    /// `None` for a code this build does not know ("unspecified").
    pub known: Option<RejectCode>,
    /// The home node's Stamp time, if the file holds it.
    pub stamped_at: Option<u64>,
    pub verdict: Verdict,
}

/// When a device displayed the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadTime {
    /// The capsule was opened with its disclosed key, held exactly this
    /// device's status-1 receipt, and the home node stamped it.
    Attested {
        stamped_at: u64,
        by: NodeId,
        claimed: u64,
    },
    /// Only the device's own claim.
    Claimed { hlc: u64 },
}

/// One device's delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceReport {
    pub device: Kid,
    pub delivery: Oid,
    /// The first which-2 ReleaseReceipt's time (attested by the home node).
    pub delivered_at: Option<u64>,
    /// The K2 grant check.
    pub grant: Check,
    /// The K3 grant check, for a certified message.
    pub certified_grant: Option<Check>,
    /// For each grant check that passed, the certificate whose KEM key
    /// recomputed it: the one its ReleaseReceipts carry (key 23, design
    /// v1.4 §11.4 "Evidence", row 31). Information, not a verdict; the
    /// acceptance run reads it (`Verdict::grant_certs`). Empty when no
    /// grant checked.
    pub grant_certs: Vec<GrantCert>,
    /// When the device opened a certified message: the first which-3
    /// ReleaseReceipt's time, counted only when the K3 grant checked and
    /// the device was valid at that time.
    pub certified_open_at: Option<u64>,
    /// The device was valid at the delivery.
    pub signer_valid: bool,
    pub could_open: bool,
    pub read: Option<ReadTime>,
}

/// A grant the verifier recomputed, and the certificate it used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GrantCert {
    /// K2, or K3 for a certified open.
    pub which: Which,
    /// The `oid` of the DeviceCert the ReleaseReceipts carry (key 23).
    pub cert: Oid,
}

/// One AcceptReceipt that counts, for one recipient mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientReport {
    pub mailbox: MailboxId,
    pub home: NodeId,
    pub accept: Oid,
    /// The Envelope it answers.
    pub eid: Eid,
    pub accepted_at: u64,
    /// The origin check for this Envelope.
    pub origin: Check,
    /// The commitment check: the wrap hash is in the sender's committed
    /// list for this Envelope.
    pub commitment: Check,
    pub reseal: Check,
    /// The recipient is named in `to`, `cc` or `bcc`.
    pub addressed: Check,
    /// The node signed conflicting statements for this mailbox (two
    /// AcceptReceipts, or a Bounce that contradicts its acceptance or
    /// release); then no device is said to be able to open.
    pub node_conflict: bool,
    pub devices: Vec<DeviceReport>,
    pub rejections: Vec<Rejection>,
}

/// The sender's side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderReport {
    pub device: Kid,
    pub submit: Oid,
    pub submit_hlc: u64,
    /// The origin node and the SubmissionReceipt's time.
    pub accepted_by: Option<(NodeId, u64)>,
    /// The device was valid at the SubmissionReceipt's time (or at its own,
    /// without one).
    pub signer_valid: bool,
}

/// The content checks with the disclosed CEK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    Verified {
        message: Oid,
        sender_uik: Kid,
        sender_device: Kid,
        sender_mailbox: MailboxId,
        certified: bool,
    },
    NotDisclosed,
    /// The first stage that failed, as the code a device would send.
    Failed(RejectCode),
}

/// One Bounce in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BounceReport {
    pub eid: Eid,
    pub mailbox: Option<MailboxId>,
    pub reason: u64,
    pub signer: NodeId,
    /// It contradicts an acceptance or a release the same node signed.
    pub contradicted: bool,
}

/// Something in the file that did not verify or link, or a node's
/// conflicting statements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub oid: Option<Oid>,
    pub what: String,
}

/// The checker's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub msg_id: MessageId,
    /// The Envelopes that count, in the order of their SubmissionReceipt.
    pub envelopes: Vec<Oid>,
    /// The origin node: the signer of the counting Envelopes.
    pub origin: NodeId,
    /// The earliest counting Envelope's `hlc`.
    pub envelope_hlc: u64,
    pub content: Content,
    pub sender: Option<SenderReport>,
    /// Sorted by mailbox, home node and AcceptReceipt.
    pub recipients: Vec<RecipientReport>,
    pub bounces: Vec<BounceReport>,
    pub problems: Vec<Problem>,
}

impl Report {
    /// The first report for `mailbox` (on any node).
    pub fn recipient(&self, mailbox: &MailboxId) -> Option<&RecipientReport> {
        self.recipients.iter().find(|r| r.mailbox == *mailbox)
    }

    /// Every report for `mailbox`: one per AcceptReceipt that counts, and
    /// mailbox ids are unique only per node.
    pub fn recipients_for<'a>(
        &'a self,
        mailbox: &'a MailboxId,
    ) -> impl Iterator<Item = &'a RecipientReport> + 'a {
        self.recipients
            .iter()
            .filter(move |r| r.mailbox == *mailbox)
    }

    /// Whether the file shows that `device` of `mailbox` could open the
    /// message. Two conflicting AcceptReceipts make every report for the
    /// mailbox say no.
    pub fn could_open(&self, mailbox: &MailboxId, device: &Kid) -> bool {
        self.recipients_for(mailbox).any(|r| {
            r.devices
                .iter()
                .any(|d| d.device == *device && d.could_open)
        })
    }

    /// The verdicts of `device`'s rejections, over every report for
    /// `mailbox`.
    pub fn verdicts(&self, mailbox: &MailboxId, device: &Kid) -> Vec<Verdict> {
        self.recipients_for(mailbox)
            .flat_map(|r| r.rejections.iter())
            .filter(|x| x.device == *device)
            .map(|x| x.verdict.clone())
            .collect()
    }

    /// A plain statement of what the file proves (§11.7).
    pub fn summary(&self) -> String {
        let t = |hlc: u64| trust::hlc_ms(hlc);
        let id = |k: &[u8]| base32(&k[..5]);
        let mut s = String::new();
        let _ = writeln!(s, "Message {}:", id(&self.msg_id.0));
        match &self.content {
            Content::Verified {
                sender_device,
                sender_mailbox,
                ..
            } => {
                let _ = writeln!(
                    s,
                    "  written by mailbox {} (device {}), signature verified",
                    id(&sender_mailbox.0),
                    id(&sender_device.0)
                );
            }
            Content::NotDisclosed => s.push_str("  content not disclosed\n"),
            Content::Failed(code) => {
                let _ = writeln!(s, "  content checks FAILED at code {}", *code as u8);
            }
        }
        if let Some(sender) = &self.sender {
            match sender.accepted_by {
                Some((node, at)) => {
                    let _ = writeln!(
                        s,
                        "  sent at {} ms, attested by node {} at {} ms",
                        t(sender.submit_hlc),
                        id(&node.0),
                        t(at)
                    );
                }
                None => {
                    let _ = writeln!(
                        s,
                        "  sent at {} ms (the device's claim)",
                        t(sender.submit_hlc)
                    );
                }
            }
        }
        for r in &self.recipients {
            let _ = writeln!(
                s,
                "  accepted for mailbox {} by node {} at {} ms; re-seal check: {:?}",
                id(&r.mailbox.0),
                id(&r.home.0),
                t(r.accepted_at),
                r.reseal
            );
            for d in &r.devices {
                let when = d.delivered_at.map_or("not released".to_owned(), |h| {
                    format!("{} ms, attested by the home node", t(h))
                });
                let _ = writeln!(
                    s,
                    "    device {}: delivered {}; grant check: {:?}; could open: {}",
                    id(&d.device.0),
                    when,
                    d.grant,
                    if d.could_open { "yes" } else { "not shown" }
                );
                match &d.read {
                    Some(ReadTime::Attested { stamped_at, .. }) => {
                        let _ = writeln!(
                            s,
                            "      displayed, stamped by the home node at {} ms",
                            t(*stamped_at)
                        );
                    }
                    Some(ReadTime::Claimed { hlc }) => {
                        let _ = writeln!(
                            s,
                            "      displayed at {} ms (the device's claim, not attested)",
                            t(*hlc)
                        );
                    }
                    None => {}
                }
            }
            for x in &r.rejections {
                let _ = writeln!(
                    s,
                    "    device {} rejected it with code {}: {:?}",
                    id(&x.device.0),
                    x.code,
                    x.verdict
                );
            }
        }
        for p in &self.problems {
            let _ = writeln!(s, "  problem: {}", p.what);
        }
        s
    }
}

/// What a rejection is weighed against (§11.5 table).
#[derive(Clone, Debug)]
pub struct Evidence {
    /// The re-seal check.
    pub reseal: Check,
    /// Whom a failed re-seal check points to: the recipient's node when the
    /// commitment check failed, the sender's server when the origin check
    /// failed, else the sender.
    pub reseal_blame: Blame,
    /// The grant check over every ReleaseReceipt for the delivery, in the
    /// file and embedded by the device's rejections, K3 included for a
    /// certified message.
    pub grants: Check,
    /// For code 4: an embedded ReleaseReceipt fails the grant check (its
    /// grant is not the one to the certificate it carries, or that
    /// certificate is not the device's valid at the delivery or not the one
    /// the delivery's other receipts carry), or two different
    /// ReleaseReceipts for one step.
    pub node_proven_wrong: bool,
    /// The verifier's own content checks, for codes 6–10.
    pub stages: ContentStages,
}

/// The first content stage that failed, if any, and the addressing check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentStages {
    /// `None` when every check passed; the CEK not disclosed counts as a
    /// failure at code 6, since only the sender holds it.
    pub first_failure: Option<RejectCode>,
    pub addressed: bool,
}

/// Whether the verifier's own checks pass through `stage` (§11.5 codes
/// 6–10): no content check up to it failed, and for code 10 the recipient
/// is addressed.
pub fn content_through(stages: &ContentStages, stage: RejectCode) -> bool {
    stages
        .first_failure
        .is_none_or(|f| (f as u8) > (stage as u8))
        && (stage != RejectCode::NotAddressed || stages.addressed)
}

/// Weighs one well-formed, counted rejection (§11.5 table, design v1.4).
pub fn weigh(code: u64, before_delivery: bool, e: &Evidence) -> Verdict {
    let effective = RejectCode::from_code(code).unwrap_or(if before_delivery {
        RejectCode::K1DoesNotOpen
    } else {
        RejectCode::KwDoesNotOpen
    });
    // A failed re-seal points to `reseal_blame`. One this build could not
    // make, though the file holds what it needs, points to nobody: it is
    // left in dispute (unless the commitment or origin check already
    // points to a server).
    let reseal_fault = match &e.reseal {
        Check::NotChecked(why)
            if *why == RESEAL_NOT_IN_BUILD && e.reseal_blame == Blame::Sender =>
        {
            // Two different ReleaseReceipts for one step still prove the
            // home node wrong for code 4.
            if effective == RejectCode::GrantMismatch && e.node_proven_wrong {
                Verdict::Stands(Blame::HomeNode)
            } else {
                Verdict::Unsettled(why)
            }
        }
        _ => Verdict::Stands(e.reseal_blame),
    };
    match effective {
        RejectCode::EntryInvalid => Verdict::Stands(Blame::Dispute),
        RejectCode::MekNotHeld => Verdict::Reported,
        RejectCode::K1DoesNotOpen if e.reseal.passed() => Verdict::Refuted,
        RejectCode::K1DoesNotOpen => reseal_fault,
        // Code 4 is never refuted: the device may have been given bytes
        // that do not match a correct receipt.
        RejectCode::GrantMismatch if !e.reseal.passed() => reseal_fault,
        RejectCode::GrantMismatch if e.node_proven_wrong => Verdict::Stands(Blame::HomeNode),
        RejectCode::GrantMismatch => Verdict::Stands(Blame::Dispute),
        stage => {
            if !e.reseal.passed() {
                return reseal_fault;
            }
            match &e.grants {
                Check::Failed(_) => Verdict::Stands(Blame::HomeNode),
                Check::NotChecked(why) => Verdict::Unsettled(why),
                Check::Passed if stage == RejectCode::KwDoesNotOpen => Verdict::Refuted,
                Check::Passed if content_through(&e.stages, stage) => Verdict::Refuted,
                Check::Passed => Verdict::Stands(Blame::Sender),
            }
        }
    }
}

#[derive(Default)]
struct Statements {
    submits: Vec<Verified<Submit>>,
    sreceipts: Vec<Verified<SubmissionReceipt>>,
    accepts: Vec<Verified<AcceptReceipt>>,
    deliveries: Vec<Verified<DeliveryReceipt>>,
    releases: Vec<Verified<ReleaseReceipt>>,
    reads: Vec<Verified<ReadReceipt>>,
    stamps: Vec<Verified<Stamp>>,
    bounces: Vec<Verified<Bounce>>,
}

/// One counting Envelope.
struct CountedEnvelope {
    oid: Oid,
    body: Envelope,
    signer: NodeId,
    hlc: u64,
    /// Index of its (Submit, SubmissionReceipt) pair and its position in
    /// the receipt's `eids`.
    pair: usize,
    pos: usize,
}

/// A Submit and the SubmissionReceipt that names it.
struct Pair<'a> {
    submit: &'a Verified<Submit>,
    receipt: &'a Verified<SubmissionReceipt>,
}

/// A status-3 receipt with its structural checks done.
struct RejectionCandidate<'a> {
    read: &'a Verified<ReadReceipt>,
    device: Kid,
    code: u64,
    stamped_at: Option<u64>,
    /// `Err` when it is not counted.
    counted: Result<(), &'static str>,
    /// Its embedded ReleaseReceipts that count for this delivery.
    releases: Vec<Verified<ReleaseReceipt>>,
}

struct Checker<'a> {
    mesh: MeshId,
    dir: &'a dyn Directory,
    limits: &'a Limits,
    users: Vec<UserIdentity>,
    /// Every DeviceCert in the file that verifies, by device key, with the
    /// index of the UserCert whose UIK signed it. A device may hold several
    /// (an old one, one under the previous UIK, one with another KEM key):
    /// each is kept, so that a certificate added to the file can only add
    /// ways for a device to be valid, never take one away.
    devices: HashMap<Kid, Vec<(DeviceIdentity, usize)>>,
    /// KeyBundles that verify under a UIK of some UserCert in the file,
    /// with that UIK. Whether the UIK counts for a mailbox is decided per
    /// AcceptReceipt, by [`Checker::uik_counts`].
    bundles: HashMap<Oid, (Kid, Verified<KeyBundle>)>,
    problems: Vec<Problem>,
}

impl Checker<'_> {
    fn problem(&mut self, oid: Option<Oid>, what: impl Into<String>) {
        let p = Problem {
            oid,
            what: what.into(),
        };
        if !self.problems.contains(&p) {
            self.problems.push(p);
        }
    }

    fn add_user(&mut self, obj: &SignedObject) -> Option<usize> {
        match trust::verify_user_cert(obj, &self.mesh, self.dir, self.limits) {
            Ok(u) => {
                if let Some(i) = self.users.iter().position(|x| x.cert.oid() == u.cert.oid()) {
                    return Some(i);
                }
                self.users.push(u);
                Some(self.users.len() - 1)
            }
            Err(e) => {
                self.problem(Some(obj.oid()), format!("UserCert does not verify: {e}"));
                None
            }
        }
    }

    /// Whether `uik` counts for `mailbox` of home node `home` at `hlc`, the
    /// rule a device and the verifier share (§11.4 check 5, §11.7, §12.7):
    /// a UserCert signed by `home` names it for the mailbox, and the
    /// directory holds it current then for (home, mailbox), which covers
    /// the previous UIK within its overlap.
    fn uik_counts(&self, mailbox: &MailboxId, home: &NodeId, uik: &Kid, hlc: u64) -> bool {
        self.users
            .iter()
            .any(|u| u.mailbox() == *mailbox && u.home == *home && u.uik_kid() == *uik)
            && self.dir.uik_current(home, mailbox, uik, hlc)
    }

    /// The named KeyBundle, if it may be re-sealed to for (home, mailbox):
    /// signed by a UIK that counts for the mailbox at the envelope's time,
    /// with neither that UIK nor the bundle's key revoked before it. Its
    /// validity window is not required to cover that time, because a
    /// sender may use the newest bundle it holds when none is current
    /// (§11.1) and the devices may still hold its key.
    fn bundle_for(
        &self,
        oid: &Oid,
        mailbox: &MailboxId,
        home: &NodeId,
        hlc: u64,
    ) -> Result<&Verified<KeyBundle>, Check> {
        let Some((uik, kb)) = self.bundles.get(oid) else {
            return Err(Check::NotChecked(
                "the named KeyBundle is not in the file or does not verify",
            ));
        };
        if !self.uik_counts(mailbox, home, uik, hlc) {
            return Err(Check::Failed(
                "the named KeyBundle is not signed by an identity key that the accepting node certified for this mailbox and that was current at the envelope's time",
            ));
        }
        let mek_revoked = mek_kid(kb.body()).is_some_and(|k| self.dir.revoked_before(&k, hlc));
        if self.dir.revoked_before(uik, hlc) || mek_revoked {
            return Err(Check::Failed(
                "the named KeyBundle or its identity key was revoked before the envelope's time",
            ));
        }
        Ok(kb)
    }

    fn add_device(&mut self, obj: &SignedObject, user_hint: Option<usize>) {
        let Ok(h) = obj.header(self.limits) else {
            self.problem(Some(obj.oid()), "DeviceCert is malformed");
            return;
        };
        // The hinted UserCert first, then each one with the signing UIK:
        // the first under which the certificate verifies for its mailbox.
        let candidates: Vec<usize> = user_hint
            .into_iter()
            .chain((0..self.users.len()).filter(|&i| self.users[i].uik_kid() == h.signer))
            .collect();
        if candidates.is_empty() {
            self.problem(
                Some(obj.oid()),
                "DeviceCert signed by a UIK with no UserCert in the file",
            );
            return;
        }
        let mut last_err = None;
        for ui in candidates {
            match trust::verify_device_cert(obj, &self.users[ui], &self.mesh, self.limits) {
                Ok(d) => {
                    let certs = self.devices.entry(d.kid()).or_default();
                    if !certs
                        .iter()
                        .any(|(x, u)| x.cert.oid() == d.cert.oid() && *u == ui)
                    {
                        certs.push((d, ui));
                    }
                    return;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if let Some(e) = last_err {
            self.problem(Some(obj.oid()), format!("DeviceCert does not verify: {e}"));
        }
    }

    /// The device's certificates for (home, mailbox) that make it valid at
    /// `hlc` (§11.5, §12.7): each is valid then, under a UIK that counts
    /// for the mailbox then, with neither the device key nor the UIK
    /// revoked before then.
    fn valid_certs(
        &self,
        kid: &Kid,
        mailbox: &MailboxId,
        home: &NodeId,
        hlc: u64,
    ) -> Vec<&DeviceIdentity> {
        self.devices.get(kid).map_or_else(Vec::new, |certs| {
            certs
                .iter()
                .filter(|(d, ui)| {
                    let user = &self.users[*ui];
                    d.mailbox() == *mailbox
                        && user.home == *home
                        && self.uik_counts(mailbox, home, &user.uik_kid(), hlc)
                        && trust::device_valid_at(d, user, hlc, self.dir).is_ok()
                })
                .map(|(d, _)| d)
                .collect()
        })
    }

    fn device_valid(&self, kid: &Kid, mailbox: &MailboxId, home: &NodeId, hlc: u64) -> bool {
        !self.valid_certs(kid, mailbox, home, hlc).is_empty()
    }

    /// The device's signing key. Every certificate filed under a device
    /// key carries that same key.
    fn device_key(&self, kid: &Kid) -> Option<&PublicKey> {
        self.devices
            .get(kid)
            .and_then(|certs| certs.first())
            .map(|(d, _)| &d.key)
    }

    /// Whether the device holds a certificate for `mailbox` under a
    /// UserCert from `home`.
    fn device_of(&self, kid: &Kid, home: &NodeId, mailbox: &MailboxId) -> bool {
        self.devices.get(kid).is_some_and(|certs| {
            certs
                .iter()
                .any(|(d, ui)| d.mailbox() == *mailbox && self.users[*ui].home == *home)
        })
    }

    fn add_bundle(&mut self, obj: &SignedObject) {
        let Ok(h) = obj.header(self.limits) else {
            self.problem(Some(obj.oid()), "KeyBundle is malformed");
            return;
        };
        let users: Vec<usize> = (0..self.users.len())
            .filter(|&i| self.users[i].uik_kid() == h.signer)
            .collect();
        if users.is_empty() {
            self.problem(
                Some(obj.oid()),
                "KeyBundle signed by a UIK with no UserCert in the file",
            );
            return;
        }
        match trust::verify_key_bundle(obj, &self.users[users[0]], &self.mesh, self.limits) {
            Ok(b) => {
                self.bundles.insert(obj.oid(), (h.signer, b));
            }
            Err(e) => self.problem(Some(obj.oid()), format!("KeyBundle does not verify: {e}")),
        }
    }

    fn node_signed<B: Body>(&mut self, obj: &SignedObject) -> Option<Verified<B>> {
        let Ok(h) = obj.header(self.limits) else {
            self.problem(Some(obj.oid()), format!("{:?} is malformed", obj.t()));
            return None;
        };
        let Some(key) = self.dir.allied_node_key(&h.signer, h.hlc) else {
            self.problem(
                Some(obj.oid()),
                format!("{:?} signer is not an allied node at its time", obj.t()),
            );
            return None;
        };
        match sig::verify::<B>(obj, &key, &self.mesh, self.limits) {
            Ok(v) => Some(v),
            Err(e) => {
                self.problem(
                    Some(obj.oid()),
                    format!("{:?} does not verify: {e}", obj.t()),
                );
                None
            }
        }
    }

    fn device_signed<B: Body>(&mut self, obj: &SignedObject) -> Option<Verified<B>> {
        let Ok(h) = obj.header(self.limits) else {
            self.problem(Some(obj.oid()), format!("{:?} is malformed", obj.t()));
            return None;
        };
        let Some(key) = self.device_key(&h.signer) else {
            self.problem(
                Some(obj.oid()),
                format!(
                    "{:?} signed by a device with no DeviceCert in the file",
                    obj.t()
                ),
            );
            return None;
        };
        match sig::verify::<B>(obj, key, &self.mesh, self.limits) {
            Ok(v) => Some(v),
            Err(e) => {
                self.problem(
                    Some(obj.oid()),
                    format!("{:?} does not verify: {e}", obj.t()),
                );
                None
            }
        }
    }

    /// Every statement that verifies, de-duplicated by `oid` and sorted by
    /// it, so that nothing below depends on the file's order.
    fn statements(&mut self, objs: &[SignedObject]) -> Statements {
        let mut s = Statements::default();
        let mut sorted: Vec<&SignedObject> = objs.iter().collect();
        sorted.sort_by_key(|o| o.oid());
        sorted.dedup_by_key(|o| o.oid());
        for obj in sorted {
            match obj.t() {
                ObjectType::Submit => {
                    if let Some(v) = self.device_signed(obj) {
                        s.submits.push(v);
                    }
                }
                ObjectType::SubmissionReceipt => {
                    if let Some(v) = self.node_signed(obj) {
                        s.sreceipts.push(v);
                    }
                }
                ObjectType::AcceptReceipt => {
                    if let Some(v) = self.node_signed(obj) {
                        s.accepts.push(v);
                    }
                }
                ObjectType::DeliveryReceipt => {
                    if let Some(v) = self.device_signed(obj) {
                        s.deliveries.push(v);
                    }
                }
                ObjectType::ReleaseReceipt => {
                    if let Some(v) = self.node_signed(obj) {
                        s.releases.push(v);
                    }
                }
                ObjectType::ReadReceipt => {
                    if let Some(v) = self.device_signed(obj) {
                        s.reads.push(v);
                    }
                }
                ObjectType::Stamp => {
                    if let Some(v) = self.node_signed(obj) {
                        s.stamps.push(v);
                    }
                }
                ObjectType::Bounce => {
                    if let Some(v) = self.node_signed(obj) {
                        s.bounces.push(v);
                    }
                }
                other => self.problem(
                    Some(obj.oid()),
                    format!("unexpected statement type {other:?} (Envelopes go in key 4)"),
                ),
            }
        }
        s
    }
}

/// The message the file is about: the `msg_id` of its Submits, or of its
/// SubmissionReceipts when it holds no Submit. A file whose Submits (or
/// receipts) name more than one message proves nothing.
fn file_msg_id(st: &Statements) -> Result<MessageId, CryptoError> {
    let from_submits: BTreeSet<MessageId> = st.submits.iter().map(|v| v.body().msg_id).collect();
    let ids = if from_submits.is_empty() {
        st.sreceipts.iter().map(|v| v.body().msg_id).collect()
    } else {
        from_submits
    };
    let mut it = ids.into_iter();
    match (it.next(), it.next()) {
        (Some(m), None) => Ok(m),
        (None, _) => Err(CryptoError::Invalid(
            "the file holds no Submit or SubmissionReceipt that verifies",
        )),
        (Some(_), Some(_)) => Err(CryptoError::Invalid(
            "the file's Submits name more than one message",
        )),
    }
}

/// The key id of a KeyBundle's MEK, as a Revocation names it: with the alg
/// of the bundle's suite (§3.4: X25519 in suite 1, X-Wing in suite 2,
/// known whether or not this build has the suite). A key of a suite the
/// format does not know is read as an X25519 key if it has that length,
/// as before.
fn mek_kid(kb: &KeyBundle) -> Option<Kid> {
    match ids::KeyAlg::of_kem_suite(kb.suite) {
        Some(alg) if alg.public_key_len() == kb.mek_pk.len() => Some(ids::kid(alg, &kb.mek_pk)),
        _ => KemPublicKey::from_slice(&kb.mek_pk).ok().map(|k| k.kid()),
    }
}

/// Why a re-seal check was not made when the build cannot make it: the
/// Envelope and the KeyBundle it names are of a suite this build does not
/// seal to. The sender supplied what the check needs, so a rejection it
/// decides is left in dispute, not counted against the sender (§11.7,
/// design v1.4 "Open for the next revision"). A bundle of another suite
/// than the Envelope's fails the check instead.
pub const RESEAL_NOT_IN_BUILD: &str = "the KeyBundle's suite is not usable in this build";

/// The re-seal check for one mailbox against one named bundle: the passing
/// wrap, if any.
#[allow(clippy::too_many_arguments)]
fn reseal(
    cek: Option<&[u8; 32]>,
    rs: &[u8; 32],
    bundle: Result<&Verified<KeyBundle>, Check>,
    envelope_suite: u64,
    certified_hint: Option<bool>,
    mesh: &MeshId,
    mailbox: &MailboxId,
    msg_id: &MessageId,
    wrap_hash: &[u8; 32],
) -> (Check, Option<(bool, Wrap)>) {
    let Some(cek) = cek else {
        return (Check::NotChecked("no CEK disclosed"), None);
    };
    let kb = match bundle {
        Ok(kb) => kb.body(),
        Err(check) => return (check, None),
    };
    // A sender seals every wrap of a message in the suite of its sealed
    // lists (§4.4: suite 2 only when every recipient has a suite-2
    // bundle), so the bundle the file names must be of the Envelope's
    // suite. Naming another is the sender's own inconsistency: without
    // this, a sender whose wrap fails could name a recipient's bundle of a
    // suite this build cannot check and leave its fault in dispute.
    if kb.suite != envelope_suite {
        return (
            Check::Failed("the named KeyBundle is not of the Envelope's suite"),
            None,
        );
    }
    // A suite this build seals to is re-sealed in that suite: the disclosed
    // `rs` already binds what the suite binds (in suite 2 the home node,
    // §11.3 step 5's open item), so the check is the same in every suite.
    match Suite::from_code(kb.suite) {
        Ok(suite) if suite.require_usable().is_ok() && kb.mek_pk.len() == suite.kem_pk_len() => {}
        _ => return (Check::NotChecked(RESEAL_NOT_IN_BUILD), None),
    }
    let Ok(mek) = AnyKemPublicKey::from_suite_bytes(kb.suite, &kb.mek_pk) else {
        return (Check::Failed("the KeyBundle's key is malformed"), None);
    };
    let candidates: &[bool] = match certified_hint {
        Some(true) => &[true],
        Some(false) => &[false],
        None => &[false, true],
    };
    for &certified in candidates {
        if let Ok(w) = wrap::seal_wrap(rs, certified, cek, mesh, mailbox, msg_id, &mek)
            && eq32(&w.wrap_hash(), wrap_hash)
        {
            return (Check::Passed, Some((certified, w)));
        }
    }
    (
        Check::Failed("the re-sealed wrap does not match wrap_hash"),
        None,
    )
}

/// What the grant check of one delivery needs besides the releases.
struct GrantCtx<'a> {
    delivery: &'a DeliveryReceipt,
    device: Kid,
    mailbox: MailboxId,
    home: NodeId,
    /// The delivery's attested time (row 18).
    attested: u64,
    /// With no which-2 ReleaseReceipt of the delivery in the file (whatever
    /// its date) or in its device's rejections: the span its first release
    /// lies in, from the AcceptReceipt's `hlc` to the earliest which-3
    /// receipt's (design v1.4 row 32).
    undated: Option<(u64, u64)>,
    /// The certificates every ReleaseReceipt of the delivery carries, the
    /// file's and those its device's rejections embed, which 2 and 3.
    carried: BTreeSet<Oid>,
}

const CERTS_DIFFER: &str = "releases of one delivery carry different certificates";
const UNDATED: &str = "the which-2 ReleaseReceipt that dates the first release is not in the file";

impl Checker<'_> {
    /// Adds the DeviceCert a ReleaseReceipt carries (key 23) to the file's
    /// certificates, whatever the receipt's signature: a certificate is
    /// judged by its own UIK signature (§11.4 "Evidence", row 31). One
    /// whose UIK no UserCert in the file names is left for the grant check
    /// to report as not checked.
    fn add_carried(&mut self, obj: &SignedObject) {
        let Ok(r) = obj.parse::<ReleaseReceipt>(self.limits) else {
            return;
        };
        let Ok(h) = r.body.cert.header(self.limits) else {
            return;
        };
        if self.users.iter().any(|u| u.uik_kid() == h.signer) {
            self.add_device(&r.body.cert, None);
        }
    }

    /// The grant check for one step (§11.7, design v1.4 rows 11 and 31):
    /// the grant is recomputed with the KEM key of the DeviceCert the
    /// ReleaseReceipts carry, and that certificate alone. It fails on the
    /// node's own signed word: two different receipts for one step, receipts
    /// of the delivery that carry different certificates, a certificate
    /// that is not the device's (its key, its mailbox, a UIK that counts
    /// for the mailbox at the delivery, valid then, neither key revoked
    /// before then), or a `grant_hash` that is not the grant's to it. With
    /// no ReleaseReceipt, no derived key, or no UserCert in the file naming
    /// the certificate's UIK, it is not checked: a missing statement never
    /// counts against its signer (§11.5). With no which-2 receipt for the
    /// delivery (row 32), a certificate that fails a test of time at the
    /// DeliveryReceipt fails only when the node's own span rules it out, and
    /// a matching grant to it is not checked. A pass names the certificate.
    fn grant_check(
        &self,
        k: Option<&[u8; 32]>,
        which: Which,
        g: &GrantCtx<'_>,
        releases: &[&Verified<ReleaseReceipt>],
    ) -> (Check, Option<Oid>) {
        let Some(k) = k else {
            return (Check::NotChecked("the re-seal check did not pass"), None);
        };
        let Some(first) = releases.first() else {
            return (
                Check::NotChecked("no matching ReleaseReceipt in the file"),
                None,
            );
        };
        if equivocates(releases) {
            return (
                Check::Failed("the home node signed two different ReleaseReceipts for one step"),
                None,
            );
        }
        if g.carried.len() > 1 {
            return (Check::Failed(CERTS_DIFFER), None);
        }
        let carried = &first.body().cert;
        let oid = carried.oid();
        let Ok(h) = carried.header(self.limits) else {
            return (
                Check::Failed("the release carries a malformed certificate"),
                None,
            );
        };
        if !self.users.iter().any(|u| u.uik_kid() == h.signer) {
            return (
                Check::NotChecked("the UIK of the carried certificate is not in the file"),
                None,
            );
        }
        let filed_under = self
            .devices
            .iter()
            .find(|(_, certs)| certs.iter().any(|(d, _)| d.cert.oid() == oid))
            .map(|(kid, _)| *kid);
        match filed_under {
            None => {
                return (
                    Check::Failed(
                        "the release carries a certificate that does not verify under its identity key",
                    ),
                    None,
                );
            }
            Some(kid) if kid != g.device => {
                return (
                    Check::Failed(
                        "the release carries a certificate of another key than the DeliveryReceipt's signer",
                    ),
                    None,
                );
            }
            Some(_) => {}
        }
        let valid = self.valid_certs(&g.device, &g.mailbox, &g.home, g.attested);
        let mut undated = false;
        let cert = match valid.into_iter().find(|d| d.cert.oid() == oid) {
            Some(cert) => cert,
            // Design v1.4 row 32: with no which-2 receipt, the
            // DeliveryReceipt's time is not the first release's; a
            // certificate the span does not rule out is not checked.
            None => match g.undated.and_then(|span| self.undated_cert(g, &oid, span)) {
                Some(cert) => {
                    undated = true;
                    cert
                }
                None => {
                    return (
                        Check::Failed(
                            "the release carries a certificate not valid for this device",
                        ),
                        None,
                    );
                }
            },
        };
        let Some(kem) = cert.kem.as_ref() else {
            return (
                Check::NotChecked("the carried certificate's suite is not usable in this build"),
                None,
            );
        };
        let Ok(grant) = grant::seal_grant(
            k,
            &g.delivery.nonce,
            which,
            &g.device,
            kem,
            &self.mesh,
            &g.delivery.msg_id,
        ) else {
            return (Check::NotChecked("the grant could not be recomputed"), None);
        };
        let gh = grant::grant_hash(&grant);
        if releases.iter().all(|r| eq32(&gh, &r.body().grant_hash)) {
            if undated {
                (Check::NotChecked(UNDATED), None)
            } else {
                (Check::Passed, Some(oid))
            }
        } else {
            (
                Check::Failed(
                    "the home node signed a ReleaseReceipt whose grant_hash is not that of the grant to the certificate it carries",
                ),
                None,
            )
        }
    }
}

impl Checker<'_> {
    /// Design v1.4 row 32. The carried certificate when the node's own
    /// statements leave room for it at the first release: it is this
    /// device's, for this mailbox under a UserCert from this home node, and
    /// some time in `[from, to]` (the AcceptReceipt's `hlc` to the earliest
    /// which-3 receipt's: the node's HLC only grows, it files before it
    /// releases and K3 follows K2) is inside its window widened by the
    /// tolerance, its UIK counts for the mailbox at some time in the span,
    /// and neither key was revoked before `from`. `None` when the span
    /// rules it out, or the node dated a release before its own acceptance.
    fn undated_cert(
        &self,
        g: &GrantCtx<'_>,
        oid: &Oid,
        (from, to): (u64, u64),
    ) -> Option<&DeviceIdentity> {
        if to < from {
            return None;
        }
        let (lo, hi) = (trust::hlc_ms(from), trust::hlc_ms(to));
        self.devices.get(&g.device)?.iter().find_map(|(d, ui)| {
            let user = &self.users[*ui];
            let b = d.cert.body();
            let in_span = match self.dir.cert_tolerance_ms() {
                Some(tol) => {
                    hi.saturating_add(tol) >= b.not_before && lo <= b.not_after.saturating_add(tol)
                }
                // Unsynced: `not_after` is not enforced (§13.3), as in
                // `trust::device_valid_at`; only a `not_before` after the
                // span rules the certificate out.
                None => hi >= b.not_before,
            };
            (d.cert.oid() == *oid
                && d.mailbox() == g.mailbox
                && user.home == g.home
                && in_span
                && self
                    .dir
                    .uik_current_within(&g.home, &g.mailbox, &user.uik_kid(), from, to)
                && !self.dir.revoked_before(&d.kid(), from)
                && !self.dir.revoked_before(&user.uik_kid(), from))
            .then_some(d)
        })
    }
}

/// Two ReleaseReceipts for the same predecessor and `which` with different
/// grant hashes (§11.7).
fn equivocates(releases: &[&Verified<ReleaseReceipt>]) -> bool {
    let mut seen: HashMap<(Oid, u8), [u8; 32]> = HashMap::new();
    releases.iter().any(|r| {
        let b = r.body();
        let gh = *seen
            .entry((b.predecessor, b.which as u8))
            .or_insert(b.grant_hash);
        gh != b.grant_hash
    })
}

/// The grant result a rejection is weighed by: any failed step first (it
/// is evidence against the home node), then any step not checked.
fn combined_grants(k2: &Check, k3: Option<&Check>) -> Check {
    let steps = || std::iter::once(k2).chain(k3);
    steps()
        .find(|c| c.failed())
        .or_else(|| steps().find(|c| matches!(c, Check::NotChecked(_))))
        .cloned()
        .unwrap_or(Check::Passed)
}

fn content_of(fault: SenderFault) -> RejectCode {
    match fault {
        SenderFault::Format => RejectCode::BodyInvalid,
        SenderFault::Certificates => RejectCode::SenderCertInvalid,
        SenderFault::Signature => RejectCode::BadSignature,
    }
}

/// The origin check for one (Submit, SubmissionReceipt) pair (§11.7): the
/// result, and the counting Envelopes whose sealed list the sender's device
/// did not commit to.
fn origin_check(
    submit: &Submit,
    eids: &[Eid],
    envs: &[&CountedEnvelope],
    key9: Option<&[[u8; 32]]>,
) -> (Check, HashSet<Oid>) {
    let lh = |e: &CountedEnvelope| wrap::envelope_list_hash(&e.body).ok();
    if let Some(k9) = key9.filter(|k| eq32(&wrap::lists_hash(k), &submit.lists)) {
        let faulted: HashSet<Oid> = envs
            .iter()
            .filter(|e| lh(e).is_none_or(|h| k9.get(e.pos).is_none_or(|k| !eq32(k, &h))))
            .map(|e| e.oid)
            .collect();
        let check = if faulted.is_empty() {
            Check::Passed
        } else {
            Check::Failed(
                "the sender's server put in a sealed list or commitment that the sender's device did not submit",
            )
        };
        return (check, faulted);
    }
    let mut by_pos: BTreeMap<usize, &CountedEnvelope> = BTreeMap::new();
    for e in envs {
        by_pos.insert(e.pos, e);
    }
    if !eids.is_empty() && (0..eids.len()).all(|j| by_pos.contains_key(&j)) {
        let lhs: Option<Vec<[u8; 32]>> = by_pos.values().map(|e| lh(e)).collect();
        if lhs.is_some_and(|l| eq32(&wrap::lists_hash(&l), &submit.lists)) {
            return (Check::Passed, HashSet::new());
        }
        return (
            Check::Failed("the origin signed for Envelopes the sender's device never committed to"),
            envs.iter().map(|e| e.oid).collect(),
        );
    }
    (
        Check::NotChecked(
            "neither a key 9 that gives the Submit's lists nor every Envelope of the submission is in the file",
        ),
        HashSet::new(),
    )
}

/// The commitment check for one AcceptReceipt (§11.7): with a list for its
/// `eid` that is sorted and hashes to the Envelope's `wraps`, the wrap
/// hash must be in it.
fn commitment_check(
    bundle: &EvidenceBundle,
    eid: &Eid,
    wraps: &[u8; 32],
    wrap_hash: &[u8; 32],
) -> Check {
    let good = bundle.committed.iter().find(|c| {
        c.eid == *eid
            && wrap::is_sorted_strictly(&c.wrap_hashes)
            && eq32(&wrap::wraps_commitment(&c.wrap_hashes), wraps)
    });
    match good {
        None => Check::NotChecked("no committed list for this Envelope that hashes to its wraps"),
        Some(c) if c.wrap_hashes.iter().any(|h| eq32(h, wrap_hash)) => Check::Passed,
        Some(_) => Check::Failed("the recipient's node filed a wrap the sender did not commit to"),
    }
}

/// Checks an evidence file for one message.
pub fn verify(
    bundle: &EvidenceBundle,
    mesh: &MeshId,
    dir: &dyn Directory,
    limits: &Limits,
) -> Result<Report, CryptoError> {
    let mut c = Checker {
        mesh: *mesh,
        dir,
        limits,
        users: vec![],
        devices: HashMap::new(),
        bundles: HashMap::new(),
        problems: vec![],
    };

    // Certificates: UserCerts first, then what they certify.
    let mut certs: Vec<&SignedObject> = bundle.certificates.iter().collect();
    certs.sort_by_key(|o| o.oid());
    for obj in certs.iter().filter(|o| o.t() == ObjectType::UserCert) {
        c.add_user(obj);
    }
    for obj in certs.iter().filter(|o| o.t() == ObjectType::DeviceCert) {
        c.add_device(obj, None);
    }
    // The certificates ReleaseReceipts carry count as DeviceCerts of the
    // file (design v1.4 row 31), those a rejection embeds included.
    let mut carriers: Vec<SignedObject> = vec![];
    for obj in &bundle.statements {
        match obj.t() {
            ObjectType::ReleaseReceipt => carriers.push(obj.clone()),
            ObjectType::ReadReceipt => {
                if let Ok(r) = obj.parse::<ReadReceipt>(limits) {
                    carriers.extend(r.body.releases.into_iter().flatten());
                }
            }
            _ => {}
        }
    }
    carriers.sort_by_key(|o| o.oid());
    carriers.dedup_by_key(|o| o.oid());
    for obj in &carriers {
        c.add_carried(obj);
    }

    let mut st = c.statements(&bundle.statements);
    let msg_id = file_msg_id(&st)?;
    let other = |m: &MessageId| *m != msg_id;
    let mut foreign: Vec<Oid> = vec![];
    macro_rules! keep_msg {
        ($v:expr, $get:expr) => {
            $v.retain(|x| {
                let keep = !other(&$get(x));
                if !keep {
                    foreign.push(x.oid());
                }
                keep
            })
        };
    }
    keep_msg!(st.submits, |x: &Verified<Submit>| x.body().msg_id);
    keep_msg!(st.sreceipts, |x: &Verified<SubmissionReceipt>| x
        .body()
        .msg_id);
    keep_msg!(st.accepts, |x: &Verified<AcceptReceipt>| x.body().msg_id);
    keep_msg!(st.deliveries, |x: &Verified<DeliveryReceipt>| x
        .body()
        .msg_id);
    keep_msg!(st.releases, |x: &Verified<ReleaseReceipt>| x.body().msg_id);
    keep_msg!(st.reads, |x: &Verified<ReadReceipt>| x.body().msg_id);
    keep_msg!(st.bounces, |x: &Verified<Bounce>| x.body().msg_id);
    st.stamps.retain(|x| {
        let keep = x.body().msg_id.is_none_or(|m| m == msg_id);
        if !keep {
            foreign.push(x.oid());
        }
        keep
    });
    for oid in foreign {
        c.problem(Some(oid), "statement is for another message");
    }

    // The sender's side: every Submit with a SubmissionReceipt that names
    // it, for its device, from the node that then signs its Envelopes.
    let mut pairs: Vec<Pair<'_>> = vec![];
    for sr in &st.sreceipts {
        let b = sr.body();
        match st.submits.iter().find(|s| {
            s.oid() == b.submit && s.header().signer == b.device && s.body().msg_id == b.msg_id
        }) {
            Some(submit) => pairs.push(Pair {
                submit,
                receipt: sr,
            }),
            None => c.problem(
                Some(sr.oid()),
                "SubmissionReceipt names no Submit of its device in the file",
            ),
        }
    }
    let distinct_submits: BTreeSet<Oid> = st.submits.iter().map(|s| s.oid()).collect();
    if distinct_submits.len() > 1 {
        c.problem(
            None,
            "the file holds two different Submits for this message",
        );
    }

    // Envelope bodies (key 4): each counts only through a SubmissionReceipt
    // that lists it, signed by the body's signer, at its envelope_hlc.
    let mut counted: Vec<CountedEnvelope> = vec![];
    for raw in bundle.envelope_bodies(limits)? {
        let oid = ids::oid(ObjectType::Envelope.code(), &raw);
        if counted.iter().any(|e| e.oid == oid) {
            continue;
        }
        let Ok(stmt) = Statement::<Envelope>::decode(&raw, limits) else {
            c.problem(Some(oid), "an Envelope body in key 4 is malformed");
            continue;
        };
        let place = pairs.iter().enumerate().find_map(|(i, p)| {
            let rb = p.receipt.body();
            (p.receipt.header().signer == stmt.header.signer
                && rb.envelope_hlc == stmt.header.hlc
                && stmt.header.mesh == *mesh
                && stmt.body.msg_id == msg_id)
                .then(|| rb.eids.iter().position(|e| *e == oid).map(|j| (i, j)))
                .flatten()
        });
        match place {
            Some((pair, pos)) => counted.push(CountedEnvelope {
                oid,
                signer: stmt.header.signer,
                hlc: stmt.header.hlc,
                body: stmt.body,
                pair,
                pos,
            }),
            None => c.problem(
                Some(oid),
                "an Envelope body counts only if a SubmissionReceipt for the file's Submit lists it, signed by its signer at its hlc",
            ),
        }
    }
    counted.sort_by_key(|e| (e.hlc, e.pair, e.pos));
    let Some(first) = counted.first() else {
        return Err(CryptoError::Invalid(
            "no Envelope in the file counts (key 4 and the SubmissionReceipt)",
        ));
    };
    let (origin, envelope_hlc) = (first.signer, first.hlc);
    let (body_salt, key_commit, env_body) = (
        first.body.body_salt,
        first.body.key_commit,
        first.body.body.clone(),
    );
    if counted.iter().any(|e| {
        e.body.body_salt != body_salt || e.body.key_commit != key_commit || e.body.body != env_body
    }) {
        c.problem(None, "the counting Envelopes carry different bodies");
    }

    // The origin check, per submission.
    let key9 = bundle.list_hashes.as_deref();
    let mut origin_fault: HashMap<Oid, Check> = HashMap::new();
    for (i, p) in pairs.iter().enumerate() {
        let envs: Vec<&CountedEnvelope> = counted.iter().filter(|e| e.pair == i).collect();
        if envs.is_empty() {
            continue;
        }
        if key9.is_some_and(|k| !eq32(&wrap::lists_hash(k), &p.submit.body().lists)) {
            c.problem(
                Some(p.submit.oid()),
                "evidence key 9 does not give the Submit's lists",
            );
        }
        let (check, faulted) = origin_check(p.submit.body(), &p.receipt.body().eids, &envs, key9);
        if let Check::Failed(why) = &check {
            c.problem(Some(p.receipt.oid()), *why);
        }
        for e in envs {
            origin_fault.insert(
                e.oid,
                if faulted.contains(&e.oid) {
                    check.clone()
                } else if check.failed() {
                    Check::Passed
                } else {
                    check.clone()
                },
            );
        }
    }

    // Content, with the disclosed CEK, judged at the earliest counting
    // Envelope's time; per AcceptReceipt again at its own Envelope's time.
    let sealed_body: &[u8] = if bundle.sealed_body.is_empty() {
        &env_body
    } else {
        &bundle.sealed_body
    };
    let mut sender_info: Option<SenderInfo> = None;
    let mut opened: Option<SignedObject> = None;
    let content = match &bundle.cek {
        None => Content::NotDisclosed,
        Some(_)
            if crate::node::check_msg_id(&body_salt, &key_commit, sealed_body, &msg_id)
                .is_err() =>
        {
            c.problem(
                None,
                "the sealed body in the file is not the one msg_id commits to",
            );
            Content::Failed(RejectCode::BodyInvalid)
        }
        Some(cek) => match body::open_body(cek, &body_salt, &key_commit, sealed_body, limits) {
            Err(BodyError::KeyCommit) => Content::Failed(RejectCode::KeyCommitMismatch),
            Err(BodyError::Content(_)) => Content::Failed(RejectCode::BodyInvalid),
            Ok(sm) => {
                let res = trust::verify_sender(&sm, mesh, envelope_hlc, dir, limits);
                opened = Some(sm);
                match res {
                    Err(f) => Content::Failed(content_of(f)),
                    Ok(info) => {
                        let m = info.message.body();
                        let content = Content::Verified {
                            message: info.message.oid(),
                            sender_uik: info.user.uik_kid(),
                            sender_device: info.device.kid(),
                            sender_mailbox: info.user.mailbox(),
                            certified: m.receipts.certified_read,
                        };
                        let ui = c.add_user(&m.user_cert);
                        c.add_device(&m.device_cert, ui);
                        sender_info = Some(info);
                        content
                    }
                }
            }
        },
    };
    // The opened Message's certificates are in; now the bundles.
    for obj in certs.iter().filter(|o| o.t() == ObjectType::KeyBundle) {
        c.add_bundle(obj);
    }
    let certified_hint = match &content {
        Content::Verified { certified, .. } => Some(*certified),
        _ => None,
    };

    // The sender report: the earliest attested submission.
    let sender = pairs
        .iter()
        .min_by_key(|p| (p.receipt.header().hlc, p.receipt.oid()))
        .map(|p| {
            let kid = p.submit.header().signer;
            let at = p.receipt.header().hlc;
            let mailbox = p.receipt.body().sender_mailbox;
            let signer_valid = c.devices.get(&kid).is_some_and(|certs| {
                certs.iter().any(|(d, ui)| {
                    let u = &c.users[*ui];
                    d.mailbox() == mailbox && c.device_valid(&kid, &mailbox, &u.home, at)
                })
            });
            SenderReport {
                device: kid,
                submit: p.submit.oid(),
                submit_hlc: p.submit.header().hlc,
                accepted_by: Some((p.receipt.header().signer, at)),
                signer_valid,
            }
        })
        .or_else(|| {
            st.submits.first().map(|s| SenderReport {
                device: s.header().signer,
                submit: s.oid(),
                submit_hlc: s.header().hlc,
                accepted_by: None,
                signer_valid: false,
            })
        });
    if let (Some(s), Some(info)) = (&sender, &sender_info)
        && s.device != info.device.kid()
    {
        c.problem(
            Some(s.submit),
            "the Submit is signed by another device than the Message",
        );
    }
    if let Some(s) = &sender
        && !s.signer_valid
    {
        c.problem(
            Some(s.submit),
            "the Submit's device was not valid at the SubmissionReceipt's time",
        );
    }

    // AcceptReceipts that count: each names a counting Envelope, is signed
    // by its dest, and states its origin and hlc.
    let mut accepts: Vec<(&Verified<AcceptReceipt>, &CountedEnvelope)> = vec![];
    for a in &st.accepts {
        let ab = a.body();
        let Some(env) = counted.iter().find(|e| e.oid == ab.eid) else {
            c.problem(
                Some(a.oid()),
                "AcceptReceipt names no Envelope that counts in this file",
            );
            continue;
        };
        if ab.envelope_hlc != env.hlc || ab.origin != env.signer {
            c.problem(
                Some(a.oid()),
                "AcceptReceipt's envelope time or origin differs from the signed Envelope",
            );
            continue;
        }
        if a.header().signer != env.body.dest {
            c.problem(
                Some(a.oid()),
                "AcceptReceipt is not signed by its Envelope's destination",
            );
            continue;
        }
        accepts.push((a, env));
    }
    accepts.sort_by_key(|(a, _)| (a.body().mailbox, a.header().signer, a.oid()));
    // Two different AcceptReceipts from one node for one mailbox.
    let mut conflict: HashSet<(NodeId, MailboxId)> = HashSet::new();
    for w in accepts.windows(2) {
        let (x, y) = (w[0].0, w[1].0);
        if x.body().mailbox == y.body().mailbox && x.header().signer == y.header().signer {
            conflict.insert((x.header().signer, x.body().mailbox));
            c.problem(
                Some(y.oid()),
                "the node signed two different AcceptReceipts for one mailbox and message",
            );
        }
    }

    // Bounces, linked to the acceptances and releases they contradict.
    let mut bounces = vec![];
    for b in &st.bounces {
        let bb = b.body();
        let signer = b.header().signer;
        let contradicted = match (bb.reason, bb.mailbox) {
            // Not collected: the escrow row was aborted.
            (7, Some(m)) => st
                .releases
                .iter()
                .any(|r| r.header().signer == signer && r.body().mailbox == m),
            // The whole Envelope was refused.
            (3 | 8 | 13, None) => accepts
                .iter()
                .any(|(a, _)| a.header().signer == signer && a.body().eid == bb.eid),
            // One entry was refused at filing.
            (2..=6 | 8 | 12, Some(m)) => accepts.iter().any(|(a, _)| {
                a.header().signer == signer && a.body().eid == bb.eid && a.body().mailbox == m
            }),
            _ => false,
        };
        if contradicted {
            c.problem(
                Some(b.oid()),
                "the node signed a Bounce that contradicts its own acceptance or release",
            );
            match bb.mailbox {
                Some(m) => {
                    conflict.insert((signer, m));
                }
                None => {
                    for (a, _) in accepts
                        .iter()
                        .filter(|(a, _)| a.header().signer == signer && a.body().eid == bb.eid)
                    {
                        conflict.insert((signer, a.body().mailbox));
                    }
                }
            }
        }
        bounces.push(BounceReport {
            eid: bb.eid,
            mailbox: bb.mailbox,
            reason: bb.reason,
            signer,
            contradicted,
        });
    }
    bounces.sort_by_key(|b| (b.eid, b.mailbox, b.reason, b.signer));

    let mut recipients = Vec::new();
    for &(a, env) in &accepts {
        let ab = a.body();
        let mailbox = ab.mailbox;
        let home = a.header().signer;
        let ehlc = env.hlc;
        let node_conflict = conflict.contains(&(home, mailbox));

        // Content at this Envelope's time.
        let content_fail = match (&opened, &content) {
            (Some(sm), _) if ehlc != envelope_hlc => {
                trust::verify_sender(sm, mesh, ehlc, dir, limits)
                    .err()
                    .map(content_of)
            }
            (_, Content::Verified { .. }) => None,
            (_, Content::NotDisclosed) => Some(RejectCode::KeyCommitMismatch),
            (_, Content::Failed(code)) => Some(*code),
        };
        if !c
            .users
            .iter()
            .any(|u| u.mailbox() == mailbox && u.home == home)
        {
            c.problem(
                Some(a.oid()),
                "no UserCert from the accepting node for this mailbox",
            );
        }

        let origin_check = origin_fault
            .get(&env.oid)
            .cloned()
            .unwrap_or(Check::NotChecked("no submission for this Envelope"));
        let commitment = commitment_check(bundle, &env.oid, &env.body.wraps, &ab.wrap_hash);
        if commitment.failed() {
            c.problem(
                Some(a.oid()),
                "the recipient's node filed a wrap the sender did not commit to",
            );
        }
        let reseal_blame = if commitment.failed() {
            Blame::HomeNode
        } else if origin_check.failed() {
            Blame::SenderServer
        } else {
            Blame::Sender
        };

        // The re-seal check: any disclosed wrap secret for this mailbox
        // whose named bundle counts for (home, mailbox).
        let mut disclosed: Vec<_> = bundle
            .wraps
            .iter()
            .filter(|w| w.mailbox == mailbox)
            .collect();
        disclosed.sort_by_key(|w| (w.key_bundle, w.rs));
        let mut reseal_check = Check::NotChecked("no wrap secret disclosed for this mailbox");
        let mut passing = None;
        for w in disclosed {
            let named = c.bundle_for(&w.key_bundle, &mailbox, &home, ehlc);
            let (check, pass) = reseal(
                bundle.cek.as_ref(),
                &w.rs,
                named,
                env.body.suite,
                certified_hint,
                mesh,
                &mailbox,
                &msg_id,
                &ab.wrap_hash,
            );
            if check.passed() {
                reseal_check = check;
                passing = pass;
                break;
            }
            if check.failed() || !reseal_check.failed() {
                reseal_check = check;
            }
        }
        let certified_known = passing.as_ref().map(|(cert, _)| *cert).or(certified_hint);
        let certified = certified_known.unwrap_or(false);
        let addressed = match &sender_info {
            None => Check::NotChecked("content not verified"),
            Some(info) => {
                if info.message.body().all_recipients().any(|r| {
                    r.mailbox == mailbox
                        && r.node == home
                        && c.uik_counts(&mailbox, &home, &r.uik, ehlc)
                }) {
                    Check::Passed
                } else {
                    Check::Failed(
                        "no recipient in to, cc or bcc names this node, mailbox and an identity key that counts at the envelope's time",
                    )
                }
            }
        };
        let stages = ContentStages {
            first_failure: content_fail,
            addressed: addressed.passed(),
        };

        // Status-3 receipts by this mailbox's devices that name this
        // AcceptReceipt, with their structural checks.
        let mut candidates: Vec<RejectionCandidate<'_>> = vec![];
        for r in st
            .reads
            .iter()
            .filter(|r| r.body().status == ReadStatus::Rejected && r.body().accept == Some(a.oid()))
        {
            let kid = r.header().signer;
            if !c.device_of(&kid, &home, &mailbox) {
                continue;
            }
            let rb = r.body();
            let code = rb.reason.unwrap_or(0);
            let digest = receipt::digest(&r.object().to_bytes());
            let stamped_at = st
                .stamps
                .iter()
                .filter(|s| {
                    let sb = s.body();
                    sb.kind == StampKind::Receipt
                        && sb.digest == digest
                        && sb.msg_id == Some(msg_id)
                        && sb.mailbox == mailbox
                        && s.header().signer == home
                })
                .map(|s| s.header().hlc)
                .min();
            let mut releases = vec![];
            let counted = (|| {
                rb.well_formed(limits)?;
                // Weighed against this device's own delivery only.
                if let Some(dl) = rb.delivery
                    && st
                        .deliveries
                        .iter()
                        .any(|d| d.oid() == dl && d.header().signer != kid)
                {
                    return Err("names a DeliveryReceipt of another device");
                }
                // An embedded ReleaseReceipt is its home node's statement
                // when it verifies under the key of the node that signed
                // the AcceptReceipt, whatever `hlc` it claims: the device
                // checks only the signature (§11.4), and a receipt dated
                // outside the node's allied window still counts against
                // that node (design v1.4 row 18). It gives no time.
                let home_key = c.dir.allied_node_key(&home, a.header().hlc);
                for obj in rb.releases.iter().flatten() {
                    let rel = home_key
                        .as_ref()
                        .and_then(|k| sig::verify::<ReleaseReceipt>(obj, k, mesh, limits).ok())
                        .ok_or("embeds a ReleaseReceipt its home node did not sign")?;
                    let b = rel.body();
                    if b.mailbox != mailbox || b.device != kid || b.msg_id != msg_id {
                        return Err(
                            "embeds a ReleaseReceipt of another message, mailbox or device",
                        );
                    }
                    if b.which == Which::K3 {
                        // Counts for blame only with its status-2 receipt
                        // in the file, by this device, naming key 18.
                        let open_ok = st.reads.iter().any(|o| {
                            o.oid() == b.predecessor
                                && o.header().signer == kid
                                && o.body().status == ReadStatus::CertifiedOpen
                                && o.body().delivery == rb.delivery
                        });
                        if !open_ok {
                            continue;
                        }
                    }
                    releases.push(rel);
                }
                let known = RejectCode::from_code(code);
                if certified_known == Some(true)
                    && known.is_some_and(|k| (k as u8) >= RejectCode::KwDoesNotOpen as u8)
                    && !rb
                        .release_bodies(limits)
                        .is_ok_and(|v| v.iter().any(|x| x.which == Which::K3))
                {
                    return Err("lacks the which-3 ReleaseReceipt a certified message needs");
                }
                if !c.device_valid(&kid, &mailbox, &home, stamped_at.unwrap_or(r.header().hlc)) {
                    return Err("signed by a device that was not valid at that time");
                }
                if known.is_some_and(RejectCode::before_delivery)
                    && st.deliveries.iter().any(|d| d.header().signer == kid)
                {
                    return Err("a code 1-3 rejection by a device that signed a DeliveryReceipt");
                }
                Ok(())
            })();
            candidates.push(RejectionCandidate {
                read: r,
                device: kid,
                code,
                stamped_at,
                counted,
                releases,
            });
        }

        // The file's which-2 ReleaseReceipts that its home node signed but
        // dated outside its allied window. They do not count as the file's
        // statements (they give no time, row 18), but each is still that
        // node's word that a first release was made, as an embedded one is:
        // a delivery one of them names is dated by its DeliveryReceipt, never
        // by the span of row 32 (§11.7, design v1.4 row 32).
        let home_key = c.dir.allied_node_key(&home, a.header().hlc);
        let unwindowed2: Vec<Verified<ReleaseReceipt>> = bundle
            .statements
            .iter()
            .filter(|o| o.t() == ObjectType::ReleaseReceipt)
            .filter_map(|o| {
                let k = home_key.as_ref()?;
                sig::verify::<ReleaseReceipt>(o, k, mesh, limits).ok()
            })
            .filter(|r| {
                r.body().which == Which::K2
                    && c.dir.allied_node_key(&home, r.header().hlc).is_none()
            })
            .collect();

        // Deliveries.
        let mut devices = Vec::new();
        // Keyed by (delivery, device): a rejection is weighed only with
        // its own device's grant.
        let mut grant_by_delivery: HashMap<(Oid, Kid), (Check, bool)> = HashMap::new();
        for d in st.deliveries.iter().filter(|d| d.body().accept == a.oid()) {
            let db = d.body();
            let kid = d.header().signer;
            if !c.devices.contains_key(&kid) {
                continue;
            }
            if !c.device_of(&kid, &home, &mailbox)
                || db.mailbox != mailbox
                || !eq32(&db.wrap_hash, &ab.wrap_hash)
            {
                c.problem(
                    Some(d.oid()),
                    "DeliveryReceipt does not match its AcceptReceipt",
                );
                continue;
            }
            let matches = |r: &Verified<ReleaseReceipt>, which: Which| {
                let rb = r.body();
                rb.which == which
                    && rb.mailbox == mailbox
                    && rb.device == kid
                    && eq32(&rb.wrap_hash, &ab.wrap_hash)
                    && r.header().signer == home
            };
            // Embedded releases of this device's counted rejections that
            // name this delivery.
            let embedded: Vec<&Verified<ReleaseReceipt>> = candidates
                .iter()
                .filter(|x| {
                    x.device == kid && x.counted.is_ok() && x.read.body().delivery == Some(d.oid())
                })
                .flat_map(|x| x.releases.iter())
                .collect();
            let mut release2: Vec<&Verified<ReleaseReceipt>> = st
                .releases
                .iter()
                .filter(|r| matches(r, Which::K2) && r.body().predecessor == d.oid())
                .collect();
            for r in embedded
                .iter()
                .filter(|r| matches(r, Which::K2) && r.body().predecessor == d.oid())
            {
                if !release2.iter().any(|x| x.oid() == r.oid()) {
                    release2.push(r);
                }
            }
            // Only a receipt dated inside the node's allied window gives a
            // time (design v1.4 row 18): the earliest such which-2 receipt,
            // else the DeliveryReceipt's own.
            let in_window = |h: u64| c.dir.allied_node_key(&home, h).is_some();
            let delivered_at = release2
                .iter()
                .map(|r| r.header().hlc)
                .filter(|h| in_window(*h))
                .min();
            let attested = delivered_at.unwrap_or(d.header().hlc);
            // Any certificate valid at the delivery makes the device valid;
            // the grants are checked against the one their receipts carry
            // alone (design v1.4 rows 11 and 31).
            let signer_valid = c.device_valid(&kid, &mailbox, &home, attested);
            // Every status-2 receipt by this device naming this delivery,
            // and the which-3 releases that answer one.
            let opens: Vec<&Verified<ReadReceipt>> = st
                .reads
                .iter()
                .filter(|r| {
                    r.header().signer == kid
                        && r.body().status == ReadStatus::CertifiedOpen
                        && r.body().delivery == Some(d.oid())
                })
                .collect();
            let is_open = |p: &Oid| opens.iter().any(|o| o.oid() == *p);
            let mut release3: Vec<&Verified<ReleaseReceipt>> = if certified {
                st.releases
                    .iter()
                    .chain(embedded.iter().copied())
                    .filter(|r| matches(r, Which::K3) && is_open(&r.body().predecessor))
                    .collect()
            } else {
                vec![]
            };
            release3.sort_by_key(|r| r.oid());
            release3.dedup_by_key(|r| r.oid());
            // Row 32: no which-2 receipt at all, in the file (whatever its
            // date) or embedded, leaves only a span for the first release,
            // closed by the node's own statements.
            let no_which2 = release2.is_empty()
                && !unwindowed2
                    .iter()
                    .any(|r| matches(r, Which::K2) && r.body().predecessor == d.oid());
            let undated = if no_which2 {
                release3
                    .iter()
                    .map(|r| r.header().hlc)
                    .min()
                    .map(|u| (a.header().hlc, u))
            } else {
                None
            };
            let gctx = GrantCtx {
                delivery: db,
                device: kid,
                mailbox,
                home,
                attested,
                undated,
                carried: release2
                    .iter()
                    .chain(&release3)
                    .map(|r| r.body().cert.oid())
                    .collect(),
            };
            if gctx.carried.len() > 1 {
                c.problem(Some(d.oid()), CERTS_DIFFER);
            }
            let mut grant_certs = vec![];
            let k2 = passing.as_ref().map(|(_, w)| &*w.k2);
            let (grant, cert2) = c.grant_check(k2, Which::K2, &gctx, &release2);
            if let Some(cert) = cert2 {
                grant_certs.push(GrantCert {
                    which: Which::K2,
                    cert,
                });
            }
            let emb2: Vec<&Verified<ReleaseReceipt>> = embedded
                .iter()
                .copied()
                .filter(|r| r.body().which == Which::K2)
                .collect();
            let mut equivocal = equivocates(&release2);
            let mut node_wrong = c.grant_check(k2, Which::K2, &gctx, &emb2).0.failed() || equivocal;
            let (certified_grant, certified_open_at) = if certified {
                let k3 = passing.as_ref().and_then(|(_, w)| w.k3.as_deref());
                let check = if opens.is_empty() && k3.is_some() {
                    Check::NotChecked("no certified open in the file")
                } else {
                    let (check, cert3) = c.grant_check(k3, Which::K3, &gctx, &release3);
                    if let Some(cert) = cert3 {
                        grant_certs.push(GrantCert {
                            which: Which::K3,
                            cert,
                        });
                    }
                    check
                };
                let emb3: Vec<&Verified<ReleaseReceipt>> = embedded
                    .iter()
                    .copied()
                    .filter(|r| r.body().which == Which::K3)
                    .collect();
                equivocal |= equivocates(&release3);
                node_wrong |= c.grant_check(k3, Which::K3, &gctx, &emb3).0.failed() || equivocal;
                // The open counts once its grant checked, at the first
                // which-3 release, dated inside the node's allied window
                // (row 18), by which the device was still valid: the
                // status-2 signer is judged at that attested time.
                let at = check
                    .passed()
                    .then(|| {
                        release3
                            .iter()
                            .map(|r| r.header().hlc)
                            .filter(|h| in_window(*h))
                            .filter(|h| c.device_valid(&kid, &mailbox, &home, *h))
                            .min()
                    })
                    .flatten();
                if check.passed() && at.is_none() {
                    // Name the cause: a K3 release dated outside the node's
                    // allied window is the node's date, not the device's
                    // certificate.
                    let dated_in_window = release3.iter().any(|r| in_window(r.header().hlc));
                    c.problem(
                        Some(d.oid()),
                        if dated_in_window {
                            "the device was not valid when the home node released K3"
                        } else {
                            "the home node dated its K3 release outside its allied window, so it gives no open time"
                        },
                    );
                }
                (Some(check), at)
            } else {
                (None, None)
            };
            if equivocal {
                c.problem(
                    Some(d.oid()),
                    "the home node signed different ReleaseReceipts for one step",
                );
            }
            if !signer_valid {
                c.problem(
                    Some(d.oid()),
                    "the device was not valid at the attested time",
                );
            }
            let combined = combined_grants(&grant, certified_grant.as_ref());
            grant_by_delivery.insert((d.oid(), kid), (combined, node_wrong));
            let could_open = reseal_check.passed()
                && grant.passed()
                && certified_grant.as_ref().is_none_or(Check::passed)
                && (!certified || certified_open_at.is_some())
                && content_fail.is_none()
                && addressed.passed()
                && signer_valid
                && !commitment.failed()
                && !node_conflict;

            // Read time: a disclosed capsule first, then a clear claim.
            let mut read = None;
            let mut caps: Vec<_> = bundle.capsules.iter().collect();
            caps.sort_by_key(|cap| cap.digest);
            for cap in caps {
                if receipt::digest(&cap.capsule) != cap.digest {
                    continue;
                }
                let key = receipt::CapsuleKey {
                    key: cap.key,
                    nonce: cap.nonce,
                };
                let Ok(obj) = receipt::open_capsule_with_key(&key, &cap.capsule, limits) else {
                    continue;
                };
                let Some(dkey) = c.device_key(&kid) else {
                    continue;
                };
                let Ok(r) = sig::verify::<ReadReceipt>(&obj, dkey, mesh, limits) else {
                    continue;
                };
                let rb = r.body();
                let message_ok = match (&content, rb.message) {
                    (Content::Verified { message, .. }, Some(m)) => m == *message,
                    (_, m) => m.is_some(),
                };
                if rb.msg_id != msg_id
                    || rb.status != ReadStatus::Displayed
                    || rb.delivery != Some(d.oid())
                    || !message_ok
                {
                    continue;
                }
                let stamp = st
                    .stamps
                    .iter()
                    .filter(|s| {
                        let sb = s.body();
                        sb.kind == StampKind::Receipt
                            && sb.digest == cap.digest
                            && sb.msg_id == Some(msg_id)
                            && sb.mailbox == mailbox
                            && s.header().signer == home
                    })
                    .min_by_key(|s| s.header().hlc);
                read = Some(match stamp {
                    Some(s) => ReadTime::Attested {
                        stamped_at: s.header().hlc,
                        by: home,
                        claimed: r.header().hlc,
                    },
                    None => ReadTime::Claimed {
                        hlc: r.header().hlc,
                    },
                });
                break;
            }
            if read.is_none()
                && let Some(r) = st
                    .reads
                    .iter()
                    .filter(|r| {
                        r.header().signer == kid
                            && r.body().status == ReadStatus::Displayed
                            && r.body().delivery == Some(d.oid())
                    })
                    .min_by_key(|r| r.header().hlc)
            {
                read = Some(ReadTime::Claimed {
                    hlc: r.header().hlc,
                });
            }

            devices.push(DeviceReport {
                device: kid,
                delivery: d.oid(),
                delivered_at,
                grant,
                certified_grant,
                grant_certs,
                certified_open_at,
                signer_valid,
                could_open,
                read,
            });
        }

        // Weigh the rejections.
        let mut rejections = Vec::new();
        for x in &candidates {
            let rb = x.read.body();
            let verdict = match (&x.counted, rb.delivery) {
                (Err(why), _) => Verdict::Malformed(why),
                (Ok(()), None) => weigh(
                    x.code,
                    true,
                    &Evidence {
                        reseal: reseal_check.clone(),
                        reseal_blame,
                        grants: Check::NotChecked("before delivery"),
                        node_proven_wrong: false,
                        stages,
                    },
                ),
                (Ok(()), Some(dl)) => match grant_by_delivery.get(&(dl, x.device)) {
                    None => Verdict::Unsettled(
                        "names a DeliveryReceipt of this device that is not in the file",
                    ),
                    Some((grants, node_wrong)) => weigh(
                        x.code,
                        false,
                        &Evidence {
                            reseal: reseal_check.clone(),
                            reseal_blame,
                            grants: grants.clone(),
                            node_proven_wrong: *node_wrong,
                            stages,
                        },
                    ),
                },
            };
            rejections.push(Rejection {
                device: x.device,
                receipt: x.read.oid(),
                code: x.code,
                known: RejectCode::from_code(x.code),
                stamped_at: x.stamped_at,
                verdict,
            });
        }
        rejections.sort_by_key(|x| x.receipt);
        // A device whose rejection stands against the node or is in dispute
        // is not said to be able to open.
        for dr in &mut devices {
            if rejections
                .iter()
                .any(|x| x.device == dr.device && x.verdict.blocks_could_open())
            {
                dr.could_open = false;
            }
        }
        devices.sort_by_key(|d| (d.device, d.delivery));

        recipients.push(RecipientReport {
            mailbox,
            home,
            accept: a.oid(),
            eid: env.oid,
            accepted_at: a.header().hlc,
            origin: origin_check,
            commitment,
            reseal: reseal_check,
            addressed,
            node_conflict,
            devices,
            rejections,
        });
    }

    // Rejections that name no AcceptReceipt that counts.
    for r in st
        .reads
        .iter()
        .filter(|r| r.body().status == ReadStatus::Rejected)
    {
        if !recipients
            .iter()
            .any(|x| x.rejections.iter().any(|y| y.receipt == r.oid()))
        {
            c.problem(
                Some(r.oid()),
                "a rejection names no AcceptReceipt that counts in the file",
            );
        }
    }

    Ok(Report {
        msg_id,
        envelopes: counted.iter().map(|e| e.oid).collect(),
        origin,
        envelope_hlc,
        content,
        sender,
        recipients,
        bounces,
        problems: c.problems,
    })
}
