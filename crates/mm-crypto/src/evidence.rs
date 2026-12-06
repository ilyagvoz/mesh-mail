//! The evidence checker (design v1.2 §11.5 weighing table, §11.7).
//!
//! [`verify`] takes one message's evidence file and reports, from signed
//! data only: who sent it and when the origin attested it; for each
//! recipient mailbox, the AcceptReceipt, the *re-seal check* (the disclosed
//! `rs` and CEK recompute the wrap and the escrowed-key hashes to the
//! AcceptReceipt's `wrap_hash`); for each device, the delivery, the *grant
//! check* (the derived K2, and K3 for a certified open, recompute the
//! ReleaseReceipt's `grant_hash`), whether the device *could open* the
//! message (re-seal, grant and content checks all pass), and the read time
//! (attested only with a disclosed capsule key); and every status-3
//! rejection, weighed by its code.
//!
//! Signers are judged through the [`Directory`] seam; certificates for the
//! recipients' UserCerts, DeviceCerts and KeyBundles come from the file.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, Oid, base32};
use mm_core::object::{Body, ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, Bounce, DeliveryReceipt, Envelope, EvidenceBundle, KeyBundle, ReadReceipt,
    ReadStatus, RejectCode, ReleaseReceipt, Stamp, StampKind, SubmissionReceipt, Submit, Which,
};

use crate::body::{self, BodyError};
use crate::error::CryptoError;
use crate::grant;
use crate::kem::KemPublicKey;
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
}

/// Whom a rejection that stands points to (§11.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blame {
    Sender,
    HomeNode,
    /// A dispute between the recipient and its home node (code 1).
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
    /// The file lacks a statement the table needs (a ReleaseReceipt, or
    /// the certified open), so it shows neither that the rejection is false
    /// nor whom it points to: shown with the reason, counted against
    /// nobody.
    Unsettled(&'static str),
    /// Breaks the pairing rules, names nothing in the file, or is signed by
    /// a device that was not valid at its time: listed, not counted.
    Malformed(&'static str),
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
    /// The ReleaseReceipt's time (attested by the home node).
    pub delivered_at: Option<u64>,
    /// The K2 grant check.
    pub grant: Check,
    /// The K3 grant check, for a certified message.
    pub certified_grant: Option<Check>,
    /// When the device opened a certified message (its status-2 receipt,
    /// attested by the which-3 ReleaseReceipt).
    pub certified_open_at: Option<u64>,
    /// The device was valid at the attested time.
    pub signer_valid: bool,
    pub could_open: bool,
    pub read: Option<ReadTime>,
}

/// One recipient mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientReport {
    pub mailbox: MailboxId,
    pub home: NodeId,
    pub accept: Oid,
    pub accepted_at: u64,
    pub reseal: Check,
    /// The recipient's UIK is in `to`, `cc` or `bcc`.
    pub addressed: Check,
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

/// Something in the file that did not verify or link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub oid: Option<Oid>,
    pub what: String,
}

/// The checker's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub msg_id: MessageId,
    pub envelope: Oid,
    pub origin: NodeId,
    pub envelope_hlc: u64,
    pub content: Content,
    pub sender: Option<SenderReport>,
    pub recipients: Vec<RecipientReport>,
    /// (mailbox, reason, signer) of each Bounce.
    pub bounces: Vec<(Option<MailboxId>, u64, NodeId)>,
    pub problems: Vec<Problem>,
}

impl Report {
    pub fn recipient(&self, mailbox: &MailboxId) -> Option<&RecipientReport> {
        self.recipients.iter().find(|r| r.mailbox == *mailbox)
    }

    /// Whether the file shows that `device` of `mailbox` could open the
    /// message.
    pub fn could_open(&self, mailbox: &MailboxId, device: &Kid) -> bool {
        self.recipient(mailbox).is_some_and(|r| {
            r.devices
                .iter()
                .any(|d| d.device == *device && d.could_open)
        })
    }

    /// The verdicts of `device`'s rejections.
    pub fn verdicts(&self, mailbox: &MailboxId, device: &Kid) -> Vec<Verdict> {
        self.recipient(mailbox)
            .map(|r| {
                r.rejections
                    .iter()
                    .filter(|x| x.device == *device)
                    .map(|x| x.verdict.clone())
                    .collect()
            })
            .unwrap_or_default()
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

/// Weighs one well-formed rejection (§11.5 table). A grant check that
/// failed (a ReleaseReceipt in the file whose recomputed grant does not
/// match) points to the home node; one that could not be made leaves the
/// rejection [`Verdict::Unsettled`]: missing evidence blames nobody.
pub fn weigh(
    code: u64,
    before_delivery: bool,
    reseal: &Check,
    grants: &Check,
    content_ok_through: impl Fn(RejectCode) -> bool,
) -> Verdict {
    let effective = RejectCode::from_code(code).unwrap_or(if before_delivery {
        RejectCode::K1DoesNotOpen
    } else {
        RejectCode::KwDoesNotOpen
    });
    let after = |extra: bool| match grants {
        _ if !reseal.passed() => Verdict::Stands(Blame::Sender),
        Check::Failed(_) => Verdict::Stands(Blame::HomeNode),
        Check::NotChecked(why) => Verdict::Unsettled(why),
        Check::Passed if extra => Verdict::Refuted,
        Check::Passed => Verdict::Stands(Blame::Sender),
    };
    match effective {
        RejectCode::EntryInvalid => Verdict::Stands(Blame::Dispute),
        RejectCode::K1DoesNotOpen if reseal.passed() => Verdict::Refuted,
        RejectCode::K1DoesNotOpen => Verdict::Stands(Blame::Sender),
        RejectCode::MekNotHeld => Verdict::Reported,
        RejectCode::GrantMismatch | RejectCode::KwDoesNotOpen => after(true),
        c => after(content_ok_through(c)),
    }
}

struct Statements {
    submits: Vec<Verified<Submit>>,
    sreceipts: Vec<Verified<SubmissionReceipt>>,
    accepts: Vec<Verified<AcceptReceipt>>,
    deliveries: Vec<Verified<DeliveryReceipt>>,
    releases: Vec<Verified<ReleaseReceipt>>,
    reads: Vec<Verified<ReadReceipt>>,
    stamps: Vec<Verified<Stamp>>,
    bounces: Vec<Verified<Bounce>>,
    envelopes: Vec<Verified<Envelope>>,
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
        self.problems.push(Problem {
            oid,
            what: what.into(),
        });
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

    fn user_for_uik(&self, uik: &Kid) -> Option<usize> {
        self.users.iter().position(|u| u.uik_kid() == *uik)
    }

    /// Whether `uik` counts for `mailbox` at `hlc`, the rule a device and
    /// the verifier share (§11.4 check 5, §11.7, §12.7): a UserCert signed
    /// by the accepting node `home` names it for the mailbox, and the
    /// directory holds it current then (which covers the previous UIK
    /// within its overlap). A UserCert from another node, or an old one,
    /// does not make a UIK count.
    fn uik_counts(&self, mailbox: &MailboxId, home: &NodeId, uik: &Kid, hlc: u64) -> bool {
        self.users
            .iter()
            .any(|u| u.mailbox() == *mailbox && u.home == *home && u.uik_kid() == *uik)
            && self.dir.uik_current(mailbox, uik, hlc)
    }

    /// The named KeyBundle, if it may be re-sealed to for `mailbox`: signed
    /// by a UIK that counts for the mailbox at the envelope's time, with
    /// neither that UIK nor the bundle's key revoked before it. Its
    /// validity window is not required to cover that time, because a
    /// sender may use the newest bundle it holds when none is current
    /// (§11.3) and the devices may still hold its key.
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
        let mek_revoked = KemPublicKey::from_slice(&kb.body().mek_pk)
            .is_ok_and(|k| self.dir.revoked_before(&k.kid(), hlc));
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
                    if !certs.iter().any(|(x, _)| x.cert.oid() == d.cert.oid()) {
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

    /// The device's certificates for `mailbox` that make it valid at
    /// `hlc` (§11.5, §12.7): each is valid then, under a UIK that counts
    /// for the mailbox then (a UserCert from the accepting node `home`
    /// names it and the directory holds it current), with neither the
    /// device key nor the UIK revoked before then.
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
                        && self.uik_counts(mailbox, home, &user.uik_kid(), hlc)
                        && trust::device_valid_at(d, user, hlc, self.dir).is_ok()
                })
                .map(|(d, _)| d)
                .collect()
        })
    }

    /// Whether any of the device's certificates is valid for `mailbox` at
    /// `hlc`, as [`Checker::valid_certs`] judges them.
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

    /// Whether the device holds a certificate for `mailbox`.
    fn device_of(&self, kid: &Kid, mailbox: &MailboxId) -> bool {
        self.devices
            .get(kid)
            .is_some_and(|certs| certs.iter().any(|(d, _)| d.mailbox() == *mailbox))
    }

    fn add_bundle(&mut self, obj: &SignedObject) {
        let Ok(h) = obj.header(self.limits) else {
            self.problem(Some(obj.oid()), "KeyBundle is malformed");
            return;
        };
        let Some(ui) = self.user_for_uik(&h.signer) else {
            self.problem(
                Some(obj.oid()),
                "KeyBundle signed by a UIK with no UserCert in the file",
            );
            return;
        };
        match trust::verify_key_bundle(obj, &self.users[ui], &self.mesh, self.limits) {
            Ok(b) => {
                self.bundles.insert(obj.oid(), (h.signer, b));
            }
            Err(e) => self.problem(Some(obj.oid()), format!("KeyBundle does not verify: {e}")),
        }
    }

    fn node_signed<B: Body>(&mut self, obj: &SignedObject) -> Option<Verified<B>> {
        let h = obj.header(self.limits).ok()?;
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
        let h = obj.header(self.limits).ok()?;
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

    fn statements(&mut self, objs: &[SignedObject], msg_id: &MessageId) -> Statements {
        let mut s = Statements {
            submits: vec![],
            sreceipts: vec![],
            accepts: vec![],
            deliveries: vec![],
            releases: vec![],
            reads: vec![],
            stamps: vec![],
            bounces: vec![],
            envelopes: vec![],
        };
        let mut seen = HashSet::new();
        for obj in objs {
            if !seen.insert(obj.oid()) {
                continue;
            }
            let ok = match obj.t() {
                ObjectType::Submit => self.device_signed::<Submit>(obj).map(|v| {
                    let ok = v.body().msg_id == *msg_id;
                    s.submits.push(v);
                    ok
                }),
                ObjectType::SubmissionReceipt => {
                    self.node_signed::<SubmissionReceipt>(obj).map(|v| {
                        let ok = v.body().msg_id == *msg_id;
                        s.sreceipts.push(v);
                        ok
                    })
                }
                ObjectType::AcceptReceipt => self.node_signed::<AcceptReceipt>(obj).map(|v| {
                    let ok = v.body().msg_id == *msg_id;
                    s.accepts.push(v);
                    ok
                }),
                ObjectType::DeliveryReceipt => {
                    self.device_signed::<DeliveryReceipt>(obj).map(|v| {
                        let ok = v.body().msg_id == *msg_id;
                        s.deliveries.push(v);
                        ok
                    })
                }
                ObjectType::ReleaseReceipt => self.node_signed::<ReleaseReceipt>(obj).map(|v| {
                    let ok = v.body().msg_id == *msg_id;
                    s.releases.push(v);
                    ok
                }),
                ObjectType::ReadReceipt => self.device_signed::<ReadReceipt>(obj).map(|v| {
                    let ok = v.body().msg_id == *msg_id;
                    s.reads.push(v);
                    ok
                }),
                ObjectType::Stamp => self.node_signed::<Stamp>(obj).map(|v| {
                    let ok = v.body().msg_id.is_none_or(|m| m == *msg_id);
                    s.stamps.push(v);
                    ok
                }),
                ObjectType::Bounce => self.node_signed::<Bounce>(obj).map(|v| {
                    let ok = v.body().msg_id == *msg_id;
                    s.bounces.push(v);
                    ok
                }),
                // The Envelopes to other destinations of the same message.
                ObjectType::Envelope => self.node_signed::<Envelope>(obj).map(|v| {
                    let ok = v.body().msg_id == *msg_id;
                    s.envelopes.push(v);
                    ok
                }),
                other => {
                    self.problem(
                        Some(obj.oid()),
                        format!("unexpected statement type {other:?}"),
                    );
                    Some(true)
                }
            };
            if ok == Some(false) {
                self.problem(Some(obj.oid()), "statement is for another message");
            }
        }
        // Drop statements for other messages.
        s.submits.retain(|v| v.body().msg_id == *msg_id);
        s.sreceipts.retain(|v| v.body().msg_id == *msg_id);
        s.accepts.retain(|v| v.body().msg_id == *msg_id);
        s.deliveries.retain(|v| v.body().msg_id == *msg_id);
        s.releases.retain(|v| v.body().msg_id == *msg_id);
        s.reads.retain(|v| v.body().msg_id == *msg_id);
        s.bounces.retain(|v| v.body().msg_id == *msg_id);
        s.envelopes.retain(|v| v.body().msg_id == *msg_id);
        s
    }
}

/// The re-seal check for one mailbox: the passing wrap, if any.
#[allow(clippy::too_many_arguments)]
fn reseal(
    cek: Option<&[u8; 32]>,
    rs: Option<&[u8; 32]>,
    bundle: Result<&Verified<KeyBundle>, Check>,
    certified_hint: Option<bool>,
    mesh: &MeshId,
    mailbox: &MailboxId,
    msg_id: &MessageId,
    wrap_hash: &[u8; 32],
) -> (Check, Option<(bool, Wrap)>) {
    let Some(cek) = cek else {
        return (Check::NotChecked("no CEK disclosed"), None);
    };
    let Some(rs) = rs else {
        return (
            Check::NotChecked("no wrap secret disclosed for this mailbox"),
            None,
        );
    };
    let kb = match bundle {
        Ok(kb) => kb.body(),
        Err(check) => return (check, None),
    };
    if Suite::from_code(kb.suite).is_err() || kb.mek_pk.len() != Suite::One.kem_pk_len() {
        return (
            Check::NotChecked("the KeyBundle's suite is not usable in this build"),
            None,
        );
    }
    let Ok(mek) = KemPublicKey::from_slice(&kb.mek_pk) else {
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

/// The grant check for one step over every ReleaseReceipt the home node
/// signed for it, against the KEM keys of the device's certificates that
/// were valid at the delivery (`certs`). It passes when one of those keys
/// recomputes the `grant_hash` of every such ReleaseReceipt, and fails
/// only on evidence: a ReleaseReceipt that no valid KEM key recomputes, or
/// two for one step that disagree, whatever their order in the file. With
/// no ReleaseReceipt, no valid certificate, or no grant to recompute, it
/// is not checked.
fn grant_check(
    k: Option<&[u8; 32]>,
    which: Which,
    delivery: &DeliveryReceipt,
    device: &Kid,
    certs: &[&DeviceIdentity],
    releases: &[&Verified<ReleaseReceipt>],
    mesh: &MeshId,
) -> Check {
    let Some(k) = k else {
        return Check::NotChecked("the re-seal check did not pass");
    };
    if releases.is_empty() {
        return Check::NotChecked("no matching ReleaseReceipt in the file");
    }
    if certs.is_empty() {
        return Check::NotChecked("no certificate of the device was valid at the delivery");
    }
    let grants: Vec<[u8; 32]> = certs
        .iter()
        .filter_map(|d| {
            grant::seal_grant(
                k,
                &delivery.nonce,
                which,
                device,
                &d.kem,
                mesh,
                &delivery.msg_id,
            )
            .ok()
        })
        .map(|g| grant::grant_hash(&g))
        .collect();
    if grants.is_empty() {
        return Check::NotChecked("the grant could not be recomputed from the device's KEM keys");
    }
    if grants
        .iter()
        .any(|gh| releases.iter().all(|r| eq32(gh, &r.body().grant_hash)))
    {
        Check::Passed
    } else {
        Check::Failed(
            "the home node signed a ReleaseReceipt whose grant_hash no valid KEM key of the device recomputes",
        )
    }
}

/// The grant result a rejection is weighed by: any failed step first (it
/// is evidence against the home node), then any step not checked.
fn combined_grants(k2: &Check, k3: Option<&Check>) -> Check {
    let steps = || std::iter::once(k2).chain(k3);
    steps()
        .find(|c| matches!(c, Check::Failed(_)))
        .or_else(|| steps().find(|c| matches!(c, Check::NotChecked(_))))
        .cloned()
        .unwrap_or(Check::Passed)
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

    // The Envelope, signed by the origin node, fixes msg_id and the body.
    let env_obj = &bundle.envelope;
    let eh = env_obj.header(limits)?;
    let origin_key = dir
        .allied_node_key(&eh.signer, eh.hlc)
        .ok_or(CryptoError::Invalid(
            "the Envelope's signer is not an allied node",
        ))?;
    let envelope = sig::verify::<Envelope>(env_obj, &origin_key, mesh, limits)?;
    let env = envelope.body();
    let msg_id = env.msg_id;
    let envelope_oid = envelope.oid();

    // Certificates: UserCerts first, then what they certify.
    for obj in bundle
        .certificates
        .iter()
        .filter(|o| o.t() == ObjectType::UserCert)
    {
        c.add_user(obj);
    }
    for obj in bundle
        .certificates
        .iter()
        .filter(|o| o.t() == ObjectType::DeviceCert)
    {
        c.add_device(obj, None);
    }
    for obj in bundle
        .certificates
        .iter()
        .filter(|o| o.t() == ObjectType::KeyBundle)
    {
        c.add_bundle(obj);
    }

    // Content, with the disclosed CEK.
    let sealed_body: &[u8] = if bundle.sealed_body.is_empty() {
        &env.body
    } else {
        &bundle.sealed_body
    };
    let mut sender_info: Option<SenderInfo> = None;
    let mut opened: Option<SignedObject> = None;
    let content = match &bundle.cek {
        None => Content::NotDisclosed,
        Some(_)
            if crate::node::check_msg_id(&env.body_salt, &env.key_commit, sealed_body, &msg_id)
                .is_err() =>
        {
            c.problem(
                None,
                "the sealed body in the file is not the one msg_id commits to",
            );
            Content::Failed(RejectCode::BodyInvalid)
        }
        Some(cek) => {
            match body::open_body(cek, &env.body_salt, &env.key_commit, sealed_body, limits) {
                Err(BodyError::KeyCommit) => Content::Failed(RejectCode::KeyCommitMismatch),
                Err(BodyError::Content(_)) => Content::Failed(RejectCode::BodyInvalid),
                Ok(sm) => match trust::verify_sender(&sm, mesh, eh.hlc, dir, limits)
                    .inspect(|_| opened = Some(sm.clone()))
                {
                    Err(SenderFault::Format) => Content::Failed(RejectCode::BodyInvalid),
                    Err(SenderFault::Certificates) => {
                        Content::Failed(RejectCode::SenderCertInvalid)
                    }
                    Err(SenderFault::Signature) => Content::Failed(RejectCode::BadSignature),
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
                },
            }
        }
    };
    let content_fail = match &content {
        Content::Verified { .. } => None,
        Content::NotDisclosed => Some(RejectCode::KeyCommitMismatch),
        Content::Failed(code) => Some(*code),
    };
    let certified_hint = match &content {
        Content::Verified { certified, .. } => Some(*certified),
        _ => None,
    };

    let st = c.statements(&bundle.statements, &msg_id);

    // The signed Envelopes in the file, by id, with their times and
    // destinations.
    let mut envelopes: HashMap<Oid, (u64, NodeId)> =
        HashMap::from([(envelope_oid, (eh.hlc, env.dest))]);
    for e in &st.envelopes {
        let b = e.body();
        if e.header().signer != eh.signer
            || b.body_salt != env.body_salt
            || b.key_commit != env.key_commit
            || b.body != env.body
        {
            c.problem(
                Some(e.oid()),
                "an Envelope differs from the file's Envelope for this message",
            );
            continue;
        }
        envelopes.insert(e.oid(), (e.header().hlc, b.dest));
    }

    // The sender's side.
    let mut eids: HashSet<Oid> = HashSet::from([envelope_oid]);
    let sender = st.submits.first().map(|submit| {
        let sr = st
            .sreceipts
            .iter()
            .find(|r| r.body().submit == submit.oid() && r.body().device == submit.header().signer);
        if let Some(sr) = sr {
            eids.extend(sr.body().eids.iter().copied());
        }
        SenderReport {
            device: submit.header().signer,
            submit: submit.oid(),
            submit_hlc: submit.header().hlc,
            accepted_by: sr.map(|r| (r.header().signer, r.header().hlc)),
        }
    });
    if let (Some(s), Some(info)) = (&sender, &sender_info)
        && s.device != info.device.kid()
    {
        c.problem(
            Some(s.submit),
            "the Submit is signed by another device than the Message",
        );
    }

    let mut recipients = Vec::new();
    for a in &st.accepts {
        let ab = a.body();
        if !eids.contains(&ab.eid) {
            c.problem(
                Some(a.oid()),
                "AcceptReceipt names an Envelope of another submission",
            );
            continue;
        }
        // The device judges the sender at the AcceptReceipt's envelope time,
        // so that time must be the signed Envelope's own.
        let Some(&(envelope_hlc, dest)) = envelopes.get(&ab.eid) else {
            c.problem(
                Some(a.oid()),
                "AcceptReceipt names an Envelope that is not in the file",
            );
            continue;
        };
        if ab.envelope_hlc != envelope_hlc || ab.origin != eh.signer {
            c.problem(
                Some(a.oid()),
                "AcceptReceipt's envelope time or origin differs from the signed Envelope",
            );
            continue;
        }
        if a.header().signer != dest {
            c.problem(
                Some(a.oid()),
                "AcceptReceipt is not signed by its Envelope's destination",
            );
            continue;
        }
        // The sender checks at this Envelope's time.
        let content_fail = match &opened {
            Some(sm) if envelope_hlc != eh.hlc => {
                match trust::verify_sender(sm, mesh, envelope_hlc, dir, limits) {
                    Ok(_) => None,
                    Err(SenderFault::Format) => Some(RejectCode::BodyInvalid),
                    Err(SenderFault::Certificates) => Some(RejectCode::SenderCertInvalid),
                    Err(SenderFault::Signature) => Some(RejectCode::BadSignature),
                }
            }
            _ => content_fail,
        };
        let mailbox = ab.mailbox;
        let home = a.header().signer;
        let user_idx = c
            .users
            .iter()
            .position(|u| u.mailbox() == mailbox && u.home == home);
        if user_idx.is_none() {
            c.problem(
                Some(a.oid()),
                "no UserCert from the accepting node for this mailbox",
            );
        }
        let disclosed = bundle.wraps.iter().find(|w| w.mailbox == mailbox);
        let named_bundle = match disclosed {
            Some(w) => c.bundle_for(&w.key_bundle, &mailbox, &home, envelope_hlc),
            None => Err(Check::NotChecked("no KeyBundle named for this mailbox")),
        };
        let (reseal_check, passing) = reseal(
            bundle.cek.as_ref(),
            disclosed.map(|w| &w.rs),
            named_bundle,
            certified_hint,
            mesh,
            &mailbox,
            &msg_id,
            &ab.wrap_hash,
        );
        let certified = passing
            .as_ref()
            .map(|(cert, _)| *cert)
            .or(certified_hint)
            .unwrap_or(false);
        let addressed = match &sender_info {
            None => Check::NotChecked("content not verified"),
            Some(_) if user_idx.is_none() => {
                Check::NotChecked("no UserCert from the accepting node for this mailbox")
            }
            Some(info) => {
                if info.message.body().all_recipients().any(|r| {
                    r.mailbox == mailbox && c.uik_counts(&mailbox, &home, &r.uik, envelope_hlc)
                }) {
                    Check::Passed
                } else {
                    Check::Failed(
                        "no recipient in to, cc or bcc names this mailbox with an identity key current at the envelope's time",
                    )
                }
            }
        };

        let mut devices = Vec::new();
        for d in st.deliveries.iter().filter(|d| d.body().accept == a.oid()) {
            let db = d.body();
            let kid = d.header().signer;
            if !c.devices.contains_key(&kid) {
                continue;
            }
            if !c.device_of(&kid, &mailbox)
                || db.mailbox != mailbox
                || !eq32(&db.wrap_hash, &ab.wrap_hash)
            {
                c.problem(
                    Some(d.oid()),
                    "DeliveryReceipt does not match its AcceptReceipt",
                );
                continue;
            }
            // Every ReleaseReceipt the home node signed for a step.
            let release_for = |which: Which, pred: Oid| -> Vec<&Verified<ReleaseReceipt>> {
                st.releases
                    .iter()
                    .filter(|r| {
                        let rb = r.body();
                        rb.which == which
                            && rb.predecessor == pred
                            && rb.mailbox == mailbox
                            && rb.device == kid
                            && eq32(&rb.wrap_hash, &ab.wrap_hash)
                            && r.header().signer == home
                    })
                    .collect()
            };
            let earliest =
                |rs: &[&Verified<ReleaseReceipt>]| rs.iter().map(|r| r.header().hlc).min();
            let release2 = release_for(Which::K2, d.oid());
            let delivered_at = earliest(&release2);
            let attested = delivered_at.unwrap_or(d.header().hlc);
            // The device's certificates valid at the delivery: any one of
            // them makes the device valid, and the grants are checked
            // against their KEM keys.
            let certs = c.valid_certs(&kid, &mailbox, &home, attested);
            let signer_valid = !certs.is_empty();
            let grant = grant_check(
                passing.as_ref().map(|(_, w)| &*w.k2),
                Which::K2,
                db,
                &kid,
                &certs,
                &release2,
                mesh,
            );
            let mut equivocal = release2.len() > 1
                && release2
                    .iter()
                    .any(|r| r.body().grant_hash != release2[0].body().grant_hash);
            let (certified_grant, certified_open_at) = if certified {
                let open = st.reads.iter().find(|r| {
                    r.header().signer == kid
                        && r.body().status == ReadStatus::CertifiedOpen
                        && r.body().delivery == Some(d.oid())
                });
                let release3 = open.map_or_else(Vec::new, |o| release_for(Which::K3, o.oid()));
                equivocal |= release3.len() > 1
                    && release3
                        .iter()
                        .any(|r| r.body().grant_hash != release3[0].body().grant_hash);
                let k3 = passing.as_ref().and_then(|(_, w)| w.k3.as_deref());
                let check = match (k3, open) {
                    (Some(_), None) => Check::NotChecked("no certified open in the file"),
                    _ => grant_check(k3, Which::K3, db, &kid, &certs, &release3, mesh),
                };
                // The open time counts only once its grant checked.
                let at = if check.passed() {
                    earliest(&release3)
                } else {
                    None
                };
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
            let could_open = reseal_check.passed()
                && grant.passed()
                && certified_grant.as_ref().is_none_or(Check::passed)
                && content_fail.is_none()
                && addressed.passed()
                && signer_valid;

            // Read time: a disclosed capsule first, then a clear claim.
            let mut read = None;
            for cap in &bundle.capsules {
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
                let Some(key) = c.device_key(&kid) else {
                    continue;
                };
                let Ok(r) = sig::verify::<ReadReceipt>(&obj, key, mesh, limits) else {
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
                let stamp = st.stamps.iter().find(|s| {
                    let sb = s.body();
                    sb.kind == StampKind::Receipt
                        && sb.digest == cap.digest
                        && sb.msg_id == Some(msg_id)
                        && sb.mailbox == mailbox
                        && s.header().signer == home
                });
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
                && let Some(r) = st.reads.iter().find(|r| {
                    r.header().signer == kid
                        && r.body().status == ReadStatus::Displayed
                        && r.body().delivery == Some(d.oid())
                })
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
                certified_open_at,
                signer_valid,
                could_open,
                read,
            });
        }

        // Rejections by this mailbox's devices.
        let mut rejections = Vec::new();
        for r in st
            .reads
            .iter()
            .filter(|r| r.body().status == ReadStatus::Rejected)
        {
            let kid = r.header().signer;
            if !c.device_of(&kid, &mailbox) {
                continue;
            }
            let rb = r.body();
            if rb.accept.is_some_and(|x| x != a.oid()) {
                continue;
            }
            let code = rb.reason.unwrap_or(0);
            let stamped_at = st
                .stamps
                .iter()
                .find(|s| {
                    s.body().digest == receipt::digest(&r.object().to_bytes())
                        && s.header().signer == home
                })
                .map(|s| s.header().hlc);
            // The signer is judged at the home node's Stamp, or else at its
            // own time.
            let signer_valid =
                c.device_valid(&kid, &mailbox, &home, stamped_at.unwrap_or(r.header().hlc));
            let verdict = if !rb.is_well_formed() {
                Verdict::Malformed("breaks the status-3 pairing rules")
            } else if !signer_valid {
                Verdict::Malformed("signed by a device that was not valid at that time")
            } else {
                match rb.delivery {
                    Some(dl) => {
                        match devices.iter().find(|x| x.delivery == dl && x.device == kid) {
                            None => Verdict::Malformed("names a DeliveryReceipt not in the file"),
                            Some(dr) => {
                                let grants =
                                    combined_grants(&dr.grant, dr.certified_grant.as_ref());
                                weigh(code, false, &reseal_check, &grants, |stage| {
                                    content_fail.is_none_or(|f| (f as u8) > stage as u8)
                                        && (stage != RejectCode::NotAddressed || addressed.passed())
                                })
                            }
                        }
                    }
                    None => weigh(
                        code,
                        true,
                        &reseal_check,
                        &Check::NotChecked("before delivery"),
                        |_| false,
                    ),
                }
            };
            rejections.push(Rejection {
                device: kid,
                receipt: r.oid(),
                code,
                known: RejectCode::from_code(code),
                stamped_at,
                verdict,
            });
        }

        recipients.push(RecipientReport {
            mailbox,
            home,
            accept: a.oid(),
            accepted_at: a.header().hlc,
            reseal: reseal_check,
            addressed,
            devices,
            rejections,
        });
    }

    // Rejections that name no AcceptReceipt in the file.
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
                "a rejection names no AcceptReceipt in the file",
            );
        }
    }

    let bounces = st
        .bounces
        .iter()
        .map(|b| (b.body().mailbox, b.body().reason, b.header().signer))
        .collect();
    Ok(Report {
        msg_id,
        envelope: envelope_oid,
        origin: eh.signer,
        envelope_hlc: eh.hlc,
        content,
        sender,
        recipients,
        bounces,
        problems: c.problems,
    })
}
