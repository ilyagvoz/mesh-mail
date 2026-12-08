//! The scoreboard: the goal's checks, each passing, failing or not built yet,
//! one score line per run, and the same result as a small JSON file.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::io;
use std::path::Path;

use crate::sut::Part;

/// One promise of the goal, checked by the acceptance run.
///
/// The list and the keys are stable: later rounds compare scores by key, so
/// add a check only with an amendment to the design's section 19.3, and never
/// rename one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckId {
    Genesis,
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
    JunkK2Refused,
    WrongReleaseBlamed,
    FalseRejectionRefuted,
    UncommittedJunkK2Bounced,
    MislabelledMekBlamed,
    SwappedK2Blamed,
    TwoReleasesBlamed,
    ForgedFromUnverified,
    ReceiptsSealed,
    LostAcceptanceResent,
    FalseCode4Disputed,
    ForeignReleaseNotCounted,
    ListSwapBlamed,
    JoinerJoins,
    JoinerMail,
    RogueNoCert,
    RogueUncertifiedOperator,
    RogueStolenKit,
    RogueStolenKitAndKey,
    RogueRevokedViaJoiner,
}

impl CheckId {
    pub const ALL: [Self; 34] = [
        Self::Genesis,
        Self::MailDelivered,
        Self::EndToEndEncrypted,
        Self::SenderSignatures,
        Self::SendReceipts,
        Self::DeliveryReceipts,
        Self::ReadReceipts,
        Self::EvidenceVerifies,
        Self::EvidenceAfterRenewal,
        Self::Converged,
        Self::CrashSafe,
        Self::ClockSkew,
        Self::DiskFull,
        Self::JunkWrapRefused,
        Self::JunkK2Refused,
        Self::WrongReleaseBlamed,
        Self::FalseRejectionRefuted,
        Self::UncommittedJunkK2Bounced,
        Self::MislabelledMekBlamed,
        Self::SwappedK2Blamed,
        Self::TwoReleasesBlamed,
        Self::ForgedFromUnverified,
        Self::ReceiptsSealed,
        Self::LostAcceptanceResent,
        Self::FalseCode4Disputed,
        Self::ForeignReleaseNotCounted,
        Self::ListSwapBlamed,
        Self::JoinerJoins,
        Self::JoinerMail,
        Self::RogueNoCert,
        Self::RogueUncertifiedOperator,
        Self::RogueStolenKit,
        Self::RogueStolenKitAndKey,
        Self::RogueRevokedViaJoiner,
    ];

    /// The stable key used in the JSON file and in reports.
    pub fn key(self) -> &'static str {
        match self {
            Self::Genesis => "genesis",
            Self::MailDelivered => "mail_delivered",
            Self::EndToEndEncrypted => "end_to_end_encrypted",
            Self::SenderSignatures => "sender_signatures",
            Self::SendReceipts => "send_receipts",
            Self::DeliveryReceipts => "delivery_receipts",
            Self::ReadReceipts => "read_receipts",
            Self::EvidenceVerifies => "evidence_verifies",
            Self::EvidenceAfterRenewal => "evidence_survives_device_renewal",
            Self::Converged => "converged",
            Self::CrashSafe => "crash_safe",
            Self::ClockSkew => "clock_skew",
            Self::DiskFull => "disk_full",
            Self::JunkWrapRefused => "junk_wrap_refused",
            Self::JunkK2Refused => "junk_k2_refused",
            Self::WrongReleaseBlamed => "wrong_release_blamed_on_node",
            Self::FalseRejectionRefuted => "false_rejection_refuted",
            Self::UncommittedJunkK2Bounced => "uncommitted_junk_k2_bounced",
            Self::MislabelledMekBlamed => "mislabelled_mek_blamed_on_sender",
            Self::SwappedK2Blamed => "swapped_k2_blamed_on_node",
            Self::TwoReleasesBlamed => "two_releases_blamed_on_node",
            Self::ForgedFromUnverified => "forged_from_unverified",
            Self::ReceiptsSealed => "relays_hold_no_receipt_in_clear",
            Self::LostAcceptanceResent => "lost_acceptance_resent_by_relay",
            Self::FalseCode4Disputed => "false_code4_disputed",
            Self::ForeignReleaseNotCounted => "foreign_release_not_counted",
            Self::ListSwapBlamed => "list_swap_blamed_on_sender_server",
            Self::JoinerJoins => "joiner_joins",
            Self::JoinerMail => "joiner_mail",
            Self::RogueNoCert => "rogue_a_no_cert",
            Self::RogueUncertifiedOperator => "rogue_b_uncertified_operator",
            Self::RogueStolenKit => "rogue_c_stolen_kit",
            Self::RogueStolenKitAndKey => "rogue_d_stolen_kit_and_disc_key",
            Self::RogueRevokedViaJoiner => "rogue_e_revoked_via_joiner",
        }
    }

    /// What the check promises, in plain words.
    pub fn promise(self) -> &'static str {
        match self {
            Self::Genesis => {
                "The mesh is founded (steward key, Charter with quorum 2, operator \
                 certificates, root-endorsed node certificates) and N1, N2, N3 each \
                 see the other two as allied."
            }
            Self::MailDelivered => {
                "Every message is filed exactly once per recipient mailbox and shows \
                 once on each recipient device, after outages on every link and every \
                 node and client went offline; Bcc stays hidden."
            }
            Self::EndToEndEncrypted => {
                "Every recipient device decrypted its copy to the exact text and \
                 attachments sent, with key_commit matching, and no node's stored \
                 data holds any message's plaintext, as it is or inside a zstd frame."
            }
            Self::SenderSignatures => {
                "Every received message names its true sender, and the sender's \
                 signature and certificate chain verify."
            }
            Self::SendReceipts => {
                "For every message the sender's client holds a signed Submit and \
                 SubmissionReceipt, each linked to its predecessor."
            }
            Self::DeliveryReceipts => {
                "For every message and recipient: a signed AcceptReceipt, and a \
                 DeliveryReceipt and ReleaseReceipt for each recipient device (user \
                 A has two), all in the sender's client and linked."
            }
            Self::ReadReceipts => {
                "For every message and recipient, once a device displays it: a signed \
                 ReadReceipt with its node's Stamp, in the sender's client."
            }
            Self::EvidenceVerifies => {
                "The evidence verifier, re-seal and grant checks included, passes on an \
                 exported bundle for every message and recipient, and reports the read \
                 time of every displayed message as attested (capsule keys included); \
                 each bundle carries every Envelope body, rebuilt on the sender's device \
                 from its SubmissionReceipt, the list hashes and the committed wrap \
                 hashes, and the origin and commitment checks pass."
            }
            Self::EvidenceAfterRenewal => {
                "A2 renews its DeviceCert between a certified message's delivery and \
                 its certified open, and the certificate it reports changes. The \
                 evidence of mail delivered before, of the certified message and of \
                 a message delivered after all verifies, and the verifier names the \
                 certificate each grant used: the old one for earlier mail and both \
                 grants of the certified message, the new one for later mail \
                 (design v1.4 row 11)."
            }
            Self::Converged => {
                "After healing, origin copies are deleted and every node's mesh-state \
                 fingerprint is equal."
            }
            Self::CrashSafe => {
                "A node that crashes between commit and receipt loses and duplicates \
                 nothing."
            }
            Self::ClockSkew => {
                "N3, with its clock a day off, reports loose or unsynced time and finds \
                 its mesh-time offset is about minus one day; N1's and N2's clocks are \
                 not dragged forward; and N3's users' mail still flows."
            }
            Self::DiskFull => {
                "A node whose disk fills, so that its stores' real writes fail, answers \
                 busy, loses nothing, corrupts no store, and takes mail again once space \
                 returns."
            }
            Self::JunkWrapRefused => {
                "A sender's junk wrap, covered by its wrap commitment so the Envelope is \
                 filed, draws a stamped status-3 receipt with code 2 from the recipient \
                 device; the verifier refuses to say it could be opened, its origin and \
                 commitment checks pass, and the rejection stands and points to the \
                 sender."
            }
            Self::JunkK2Refused => {
                "A sender that wraps K1 and kw correctly but escrows a junk K2, covered \
                 by its wrap commitment, has it filed and draws a stamped status-3 \
                 receipt with code 5; the verifier refuses to say it could be opened, \
                 its origin and commitment checks pass, and the rejection stands and \
                 points to the sender."
            }
            Self::WrongReleaseBlamed => {
                "A home node that releases a wrong K2 draws a stamped status-3 receipt \
                 with code 4 from its user's device; the verifier refuses to say it \
                 could be opened, and the rejection stands and points to the node."
            }
            Self::FalseRejectionRefuted => {
                "A device that sends a stamped code-5 rejection for a good message is \
                 shown as refuted: the verifier says it could be opened and blames no \
                 one else."
            }
            Self::UncommittedJunkK2Bounced => {
                "A sender that escrows a junk K2 but commits to the honest wrap hash has \
                 its Envelope refused with a signed Bounce, reason 13: nothing is filed, \
                 no delivery is claimed and the message never shows."
            }
            Self::MislabelledMekBlamed => {
                "A sender that seals K1 to one of the recipient's MEKs but names another \
                 in the entry draws a stamped code-2 rejection; the verifier refuses to \
                 say it could be opened, and the rejection stands and points to the \
                 sender."
            }
            Self::SwappedK2Blamed => {
                "A destination node that swaps the escrowed K2 when filing, and hashes \
                 its swap into h2 and wrap_hash, draws a stamped code-5 rejection; the \
                 verifier's commitment check flags the node, and the rejection stands \
                 and points to the node, not the sender."
            }
            Self::TwoReleasesBlamed => {
                "A home node that sends the origin a correct ReleaseReceipt but gives \
                 the device a wrong grant with a second ReleaseReceipt draws a stamped \
                 code-4 rejection; the verifier flags two releases, refuses to say the \
                 device could open it, and the rejection stands and points to the node."
            }
            Self::ForgedFromUnverified => {
                "A sender whose Message names another address and node in from, while \
                 carrying its own certificates, is shown as unverified with code 8 under \
                 its true address, draws a stamped code-8 rejection, and the verifier \
                 agrees: the rejection stands and points to the sender."
            }
            Self::ReceiptsSealed => {
                "No relay's stored ReceiptEnvelope holds, in clear, a mailbox id or \
                 device kid, and a relayed acceptance for two recipients is padded to \
                 the same size as one for one recipient (at least 1280 bytes)."
            }
            Self::LostAcceptanceResent => {
                "An acceptance lost after the first relay forwarded it, by a node that \
                 signed custody and then lost it, comes back when the origin re-sends: \
                 that relay answers with its stored acceptance, the message is filed \
                 once and accepted, and it is not bounced."
            }
            Self::FalseCode4Disputed => {
                "A device that sends a false code 4 embedding the correct ReleaseReceipt \
                 is shown as a dispute between recipient and node, never refuted and \
                 never as could open, and its DeliveryReceipt still counts as delivery."
            }
            Self::ForeignReleaseNotCounted => {
                "A device that embeds another delivery's genuine ReleaseReceipt in a \
                 code-4 rejection has it listed as malformed and not counted: the \
                 verifier says the device could open the message and blames no one."
            }
            Self::ListSwapBlamed => {
                "An origin that swaps a sealed list and files a matching Sent-copy key 9 \
                 makes user A's second device show 'your server changed this message', \
                 and the verifier, from that device's file without key 9, points the \
                 rejection to the sender's server."
            }
            Self::JoinerJoins => {
                "N4, with a valid admission and only stale kit addresses, finds N2 by \
                 LAN beacon, joins while a link is down, and is allied in the views of \
                 N1, N2 and N3 in time."
            }
            Self::JoinerMail => {
                "A user on N4 and a user on N1 exchange mail with every receipt, and \
                 neither node stores its plaintext."
            }
            Self::RogueNoCert => {
                "Rogue (a), with no node certificate, is refused with 0x10 before any \
                 data (and every node logs the refusal with 0x10), receives nothing, \
                 cannot read beacons, and leaves nothing stored."
            }
            Self::RogueUncertifiedOperator => {
                "Rogue (b), certified by an uncertified operator with random \
                 endorsements, is refused the same way."
            }
            Self::RogueStolenKit => {
                "Rogue (c), holding N4's join kit but its own key, is refused the same \
                 way."
            }
            Self::RogueStolenKitAndKey => {
                "Rogue (d), holding N4's kit and the discovery key but its own key, \
                 reads beacons yet is refused, receives nothing and leaves nothing \
                 stored."
            }
            Self::RogueRevokedViaJoiner => {
                "Rogue (e), a node with a complete bundle revoked by its own operator \
                 before N4's kit was exported, dials N4 first and then every node: each \
                 closes with 0x11 before AuthAccept, and it receives no AuthAccept and \
                 no data and leaves nothing stored."
            }
        }
    }

    /// The parts of the system this check needs. While any is missing the
    /// check is not built yet.
    pub fn needs(self) -> &'static [Part] {
        use Part::*;
        match self {
            Self::Genesis => &[Admin, Node],
            Self::MailDelivered
            | Self::EndToEndEncrypted
            | Self::SenderSignatures
            | Self::SendReceipts
            | Self::DeliveryReceipts
            | Self::ReadReceipts
            | Self::Converged => &[Admin, Node, Client],
            Self::EvidenceVerifies => &[Admin, Node, Client, Evidence],
            Self::EvidenceAfterRenewal => &[Admin, Node, Client, Evidence, DeviceRenewal],
            Self::CrashSafe => &[Admin, Node, Client, CrashPoint],
            Self::ClockSkew => &[Admin, Node, Client, ClockSkew],
            Self::DiskFull => &[Admin, Node, Client, DiskFull],
            Self::JunkWrapRefused => &[Admin, Node, Client, Evidence, JunkWrap],
            Self::JunkK2Refused => &[Admin, Node, Client, Evidence, JunkK2],
            Self::WrongReleaseBlamed => &[Admin, Node, Client, Evidence, WrongRelease],
            Self::FalseRejectionRefuted => &[Admin, Node, Client, Evidence, FalseRejection],
            Self::UncommittedJunkK2Bounced => &[Admin, Node, Client, UncommittedJunkK2],
            Self::MislabelledMekBlamed => &[Admin, Node, Client, Evidence, MislabelledMek],
            Self::SwappedK2Blamed => &[Admin, Node, Client, Evidence, SwapK2],
            Self::TwoReleasesBlamed => &[Admin, Node, Client, Evidence, TwoReleases],
            Self::ForgedFromUnverified => &[Admin, Node, Client, Evidence, ForgedFrom],
            Self::ReceiptsSealed => &[Admin, Node, Client],
            Self::LostAcceptanceResent => &[Admin, Node, Client, LoseAcceptance],
            Self::FalseCode4Disputed => &[Admin, Node, Client, Evidence, FalseCode4],
            Self::ForeignReleaseNotCounted => &[Admin, Node, Client, Evidence, ForeignRelease],
            Self::ListSwapBlamed => &[Admin, Node, Client, Evidence, SwapList],
            Self::JoinerJoins => &[Admin, Node, Beacons],
            Self::JoinerMail => &[Admin, Node, Client, Beacons],
            Self::RogueNoCert
            | Self::RogueUncertifiedOperator
            | Self::RogueStolenKit
            | Self::RogueStolenKitAndKey
            | Self::RogueRevokedViaJoiner => &[Admin, Node, Beacons, Rogue],
        }
    }

    /// Checks whose failure makes this one fail too, without running it.
    pub fn after(self) -> &'static [CheckId] {
        match self {
            Self::Genesis => &[],
            Self::JoinerMail | Self::RogueRevokedViaJoiner => &[Self::Genesis, Self::JoinerJoins],
            _ => &[Self::Genesis],
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.key() == key)
    }
}

impl fmt::Display for CheckId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// How one check came out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    /// Built, and the promise does not hold (or could not be shown).
    Fail(String),
    /// These parts are not built yet.
    NotBuilt(Vec<Part>),
}

impl Outcome {
    pub fn word(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail(_) => "fail",
            Self::NotBuilt(_) => "not_built",
        }
    }
}

/// The result of one acceptance run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scoreboard {
    pub seed: u64,
    pub mode: String,
    results: BTreeMap<CheckId, Outcome>,
}

impl Scoreboard {
    /// A board with every check not built yet.
    pub fn new(seed: u64, mode: impl Into<String>) -> Self {
        let results = CheckId::ALL
            .into_iter()
            .map(|c| (c, Outcome::NotBuilt(c.needs().to_vec())))
            .collect();
        Self {
            seed,
            mode: mode.into(),
            results,
        }
    }

    pub fn set(&mut self, check: CheckId, outcome: Outcome) {
        self.results.insert(check, outcome);
    }

    pub fn get(&self, check: CheckId) -> &Outcome {
        &self.results[&check]
    }

    pub fn passed(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Pass))
    }

    pub fn failed(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Fail(_)))
    }

    pub fn not_built(&self) -> usize {
        self.count(|o| matches!(o, Outcome::NotBuilt(_)))
    }

    fn count(&self, f: impl Fn(&Outcome) -> bool) -> usize {
        self.results.values().filter(|o| f(o)).count()
    }

    pub fn total(&self) -> usize {
        self.results.len()
    }

    /// Checks in their stable order with their outcomes.
    pub fn iter(&self) -> impl Iterator<Item = (CheckId, &Outcome)> {
        CheckId::ALL.into_iter().map(|c| (c, &self.results[&c]))
    }

    /// The one-line score, for example
    /// `acceptance: 0 of 19 pass, 0 fail, 19 not built (mode ci, seed 19)`.
    pub fn line(&self) -> String {
        format!(
            "acceptance: {} of {} pass, {} fail, {} not built (mode {}, seed {})",
            self.passed(),
            self.total(),
            self.failed(),
            self.not_built(),
            self.mode,
            self.seed
        )
    }

    /// One line per check, then the score line.
    pub fn report(&self) -> String {
        let mut out = String::new();
        for (check, outcome) in self.iter() {
            let detail = match outcome {
                Outcome::Pass => String::new(),
                Outcome::Fail(why) => format!(": {why}"),
                Outcome::NotBuilt(parts) => format!(": needs {}", parts_list(parts)),
            };
            let _ = writeln!(out, "  {:<10} {check}{detail}", outcome.word());
        }
        out.push_str(&self.line());
        out
    }

    /// The board as JSON:
    /// `{"version":1,"seed":..,"mode":..,"score":{..},"checks":[{"key":..,"status":..,"detail":..,"needs":[..]}]}`.
    pub fn to_json(&self) -> String {
        let mut s = String::from("{\"version\":1");
        let _ = write!(s, ",\"seed\":{}", self.seed);
        let _ = write!(s, ",\"mode\":{}", json_str(&self.mode));
        let _ = write!(s, ",\"line\":{}", json_str(&self.line()));
        let _ = write!(
            s,
            ",\"score\":{{\"pass\":{},\"fail\":{},\"not_built\":{},\"total\":{}}}",
            self.passed(),
            self.failed(),
            self.not_built(),
            self.total()
        );
        s.push_str(",\"checks\":[");
        for (i, (check, outcome)) in self.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let detail = match outcome {
                Outcome::Fail(why) => why.clone(),
                _ => String::new(),
            };
            let needs: Vec<String> = check.needs().iter().map(|p| json_str(p.key())).collect();
            let missing: Vec<String> = match outcome {
                Outcome::NotBuilt(parts) => parts.iter().map(|p| json_str(p.key())).collect(),
                _ => Vec::new(),
            };
            let _ = write!(
                s,
                "{{\"key\":{},\"status\":\"{}\",\"promise\":{},\"detail\":{},\"needs\":[{}],\"missing\":[{}]}}",
                json_str(check.key()),
                outcome.word(),
                json_str(check.promise()),
                json_str(&detail),
                needs.join(","),
                missing.join(",")
            );
        }
        s.push_str("]}\n");
        s
    }

    /// Write [`to_json`](Self::to_json) to `path`, creating its folder.
    pub fn write_json(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, self.to_json())
    }
}

fn parts_list(parts: &[Part]) -> String {
    parts.iter().map(|p| p.key()).collect::<Vec<_>>().join(", ")
}

/// A JSON string literal.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique_and_round_trip() {
        let mut keys: Vec<_> = CheckId::ALL.iter().map(|c| c.key()).collect();
        for c in CheckId::ALL {
            assert_eq!(CheckId::from_key(c.key()), Some(c));
        }
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), CheckId::ALL.len());
    }

    #[test]
    fn a_new_board_is_all_not_built() {
        let b = Scoreboard::new(7, "ci");
        assert_eq!(b.not_built(), 34);
        assert_eq!(
            b.line(),
            "acceptance: 0 of 34 pass, 0 fail, 34 not built (mode ci, seed 7)"
        );
    }

    #[test]
    fn counts_and_json() {
        let mut b = Scoreboard::new(1, "ci");
        b.set(CheckId::Genesis, Outcome::Pass);
        b.set(
            CheckId::MailDelivered,
            Outcome::Fail("2 of 30 \"lost\"\nline".into()),
        );
        assert_eq!((b.passed(), b.failed(), b.not_built()), (1, 1, 32));
        let j = b.to_json();
        assert!(j.starts_with("{\"version\":1,\"seed\":1,\"mode\":\"ci\""));
        assert!(j.contains("\"pass\":1,\"fail\":1,\"not_built\":32,\"total\":34"));
        assert!(j.contains(r#""key":"genesis","status":"pass""#));
        assert!(j.contains(r#""detail":"2 of 30 \"lost\"\nline""#));
        assert!(j.contains(r#""missing":["admin","node","client"]"#));
        assert!(b.report().contains("fail       mail_delivered: 2 of 30"));
    }

    #[test]
    fn json_escapes_control_characters() {
        assert_eq!(json_str("a\u{1}b\\"), "\"a\\u0001b\\\\\"");
    }
}
