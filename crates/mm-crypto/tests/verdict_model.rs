//! The cases of design v1.4's verdict model
//! (`design/protocol-v1.4-verdict-model.py`), run on the real code: each
//! test names the model case it reproduces and checks the outcome the
//! model prints for v1.4. The model's v1.3 rows, which show each fault
//! under the old rules, have no counterpart here, and its fault 2 (the
//! delivered set re-queueing an acceptance) is the node's routing.

use crate::common;

use common::*;
use mm_core::cbor::{MapBuilder, Value};
use mm_core::ids::Oid;
use mm_core::object::SignedObject;
use mm_core::types::receipts::{ReceiptItem, ReceiptItemKind};
use mm_core::types::{
    AcceptReceipt, Bounce, EvidenceBundle, Grant, KeyBundle, ReadReceipt, ReadStatus,
    ReceiptEnvelope, ReceiptRequest, RecipientEntry, RejectCode, ReleaseReceipt, SubmissionReceipt,
    Submit, Which,
};
use mm_crypto::evidence::{self, Blame, Check, RecipientReport, Report, Verdict};
use mm_crypto::keys::MailboxKey;
use mm_crypto::seal::{self, Destination, SealOptions};
use mm_crypto::sig::Signer as _;
use mm_crypto::{node, wrap};

const A: usize = 0;
const B: usize = 1;
/// On a third node: the Submission's second list (the model's node E).
const C: usize = 2;

fn world() -> World {
    World::new(1404, 3, 1)
}

fn honest(_: &mut RecipientEntry) {}

fn plain() -> ReceiptRequest {
    ReceiptRequest {
        read: false,
        certified_read: false,
    }
}

fn check(w: &World, file: &EvidenceBundle) -> Report {
    evidence::verify(file, &w.mesh, &w.dir, &w.limits).unwrap()
}

fn rec<'a>(w: &World, report: &'a Report) -> &'a RecipientReport {
    report.recipient(&w.users[B].mailbox).unwrap()
}

/// A message from A to B (and to C on another node when `two`), sealed
/// with `tamper` applied to each entry.
fn send(
    w: &mut World,
    two: bool,
    tamper: impl FnMut(&mut RecipientEntry),
    commit: Commit,
    origin_swaps: bool,
) -> Sent {
    let rcpts: &[usize] = if two { &[B, C] } else { &[B] };
    let sm = w.compose(A, rcpts, "model", plain());
    w.submit_with(
        A,
        &sm,
        rcpts,
        SealOptions::default(),
        tamper,
        commit,
        origin_swaps,
    )
}

/// How far B's device 0 gets with what its home node gives it.
struct Run {
    delivered: Option<Delivered>,
    grant: Option<Grant>,
    result: Result<(), RejectCode>,
}

/// Device check 1, the K2 release (`grant` makes it, from the delivery),
/// the grant check and the opening.
fn run_with(
    w: &mut World,
    filed: &Filed,
    grant: impl FnOnce(&mut World, &Delivered) -> Grant,
) -> Run {
    let delivered = match w.deliver(filed, B, 0) {
        Ok(d) => d,
        Err(code) => {
            return Run {
                delivered: None,
                grant: None,
                result: Err(code),
            };
        }
    };
    let pred = delivered.delivery.oid();
    let g = grant(w, &delivered);
    let result = w
        .check_grant(filed, B, 0, &delivered, Which::K2, pred, &g)
        .and_then(|k2| w.open_mail(filed, B, 0, &delivered, &k2, None).map(|_| ()));
    Run {
        delivered: Some(delivered),
        grant: Some(g),
        result,
    }
}

/// With an honest home node: the escrowed K2.
fn run(w: &mut World, filed: &Filed) -> Run {
    run_with(w, filed, |w, d| {
        w.release(B, 0, d, Which::K2, &filed.k2, d.delivery.oid())
    })
}

/// B's statements: the acceptance, the delivery and `releases` (the
/// file's ReleaseReceipts), and the device's rejection with `code` (its
/// own result unless given), embedding the ReleaseReceipt it was given.
fn statements(
    w: &World,
    filed: &Filed,
    run: &Run,
    releases: &[SignedObject],
    code: Option<u64>,
) -> Vec<SignedObject> {
    let mut st = vec![filed.entry.accept.clone()];
    if let Some(d) = &run.delivered {
        st.push(d.delivery.object().clone());
    }
    st.extend(releases.iter().cloned());
    if let Some(code) = code.or(run.result.err().map(|c| c as u64)) {
        let delivery = run.delivered.as_ref().map(|d| d.delivery.oid());
        let embedded = run.grant.iter().map(|g| g.release.clone()).collect();
        let (rej, stamp) = w.reject_with(filed, B, 0, delivery, code, embedded);
        st.extend([rej, stamp]);
    }
    st
}

/// The file's own ReleaseReceipt: the one the device was given.
fn given(run: &Run) -> Vec<SignedObject> {
    run.grant.iter().map(|g| g.release.clone()).collect()
}

fn one_rejection(r: &RecipientReport) -> &Verdict {
    assert_eq!(r.rejections.len(), 1, "{:?}", r.rejections);
    &r.rejections[0].verdict
}

#[test]
fn honest_message_could_open() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Ok(()));
    let st = statements(&w, &filed, &run, &given(&run), None);
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert_eq!(r.reseal, Check::Passed);
    assert_eq!(r.origin, Check::Passed);
    assert_eq!(r.commitment, Check::Passed);
    assert!(r.devices[0].could_open);
    assert!(r.devices[0].delivered_at.is_some());
}

/// 19.3 junk wrap (code 2): stands against the sender.
#[test]
fn junk_wrap_code_2_stands_against_the_sender() {
    let mut w = world();
    let sent = send(&mut w, false, |e| e.ct1[0] ^= 1, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Err(RejectCode::K1DoesNotOpen));
    let st = statements(&w, &filed, &run, &[], None);
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert!(matches!(r.reseal, Check::Failed(_)));
    assert_eq!(r.commitment, Check::Passed);
    assert_eq!(r.origin, Check::Passed);
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Sender));
}

/// 19.3 junk K2 that the commitment covers (code 5): stands against the
/// sender.
#[test]
fn junk_k2_committed_code_5_stands_against_the_sender() {
    let mut w = world();
    let sent = send(&mut w, false, |e| e.k2 = [0x4b; 32], Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Err(RejectCode::KwDoesNotOpen));
    let st = statements(&w, &filed, &run, &given(&run), None);
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert!(matches!(r.reseal, Check::Failed(_)));
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Sender));
    assert!(!r.devices[0].could_open);
}

/// 19.3 junk K2 with an honest commitment: the destination refuses the
/// Envelope (Bounce 13), files nothing and claims no delivery.
#[test]
fn junk_k2_with_an_honest_commitment_is_bounce_13() {
    let mut w = world();
    let sent = send(&mut w, false, |e| e.k2 = [0x4b; 32], Commit::Honest, false);
    let bounce = match w.file_with(&sent, B, |_| {}) {
        Err(b) => b,
        Ok(_) => panic!("the destination filed an uncommitted wrap"),
    };
    let b = bounce.parse::<Bounce>(&w.limits).unwrap().body;
    assert_eq!((b.reason, b.mailbox), (13, None));
    let report = check(&w, &w.evidence(A, &sent, &[B], vec![bounce], vec![]));
    assert!(report.recipient(&w.users[B].mailbox).is_none());
    assert_eq!(report.bounces.len(), 1);
    assert_eq!(report.bounces[0].reason, 13);
    assert!(!report.bounces[0].contradicted);
}

/// 19.3 wrong release (code 4): the receipt matches the wrong grant, so
/// the rejection stands against the node.
#[test]
fn wrong_release_code_4_stands_against_the_node() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let wrong = [0x77; 32];
    let run = run_with(&mut w, &filed, |w, d| {
        w.release(B, 0, d, Which::K2, &wrong, d.delivery.oid())
    });
    assert_eq!(run.result, Err(RejectCode::GrantMismatch));
    let st = statements(&w, &filed, &run, &given(&run), None);
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert!(matches!(r.devices[0].grant, Check::Failed(_)));
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::HomeNode));
}

/// 19.3 false code 5: refuted.
#[test]
fn false_code_5_is_refuted() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Ok(()));
    let st = statements(&w, &filed, &run, &given(&run), Some(5));
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert_eq!(one_rejection(r), &Verdict::Refuted);
    assert!(r.devices[0].could_open);
}

/// A second KeyBundle for B's mailbox in epoch 1, which B's devices hold.
fn second_bundle(w: &mut World, u: usize) -> (MailboxKey, SignedObject) {
    let mek2 = MailboxKey::generate(&mut w.rng, 1);
    let bundle = w.sign_plain(
        &w.users[u].uik,
        KeyBundle {
            epoch: 1,
            suite: 1,
            mek_pk: mek2.public().0.to_vec(),
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 60 * DAY_MS,
        },
    );
    w.users[u].more_meks.extend([mek2.clone()]);
    (mek2, bundle)
}

/// P2: B's K1 sealed to bundle 1's key but labelled with bundle 2's. B's
/// device holds both and honestly sends code 2; whichever bundle the file
/// names, the re-seal fails and the rejection stands against the sender.
#[test]
fn p2_mislabelled_mek_code_2_stands_against_the_sender() {
    let mut w = world();
    let (mek2, bundle2) = second_bundle(&mut w, B);
    let kid2 = mek2.kid();
    let sent = send(&mut w, false, move |e| e.mek = kid2, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Err(RejectCode::K1DoesNotOpen));
    let st = statements(&w, &filed, &run, &[], None);
    for (name, named) in [
        ("bundle 1", w.users[B].bundle.oid()),
        ("bundle 2", bundle2.oid()),
    ] {
        let mut file = w.evidence(A, &sent, &[B], st.clone(), vec![]);
        file.certificates.extend([bundle2.clone()]);
        file.wraps[0].key_bundle = named;
        let report = check(&w, &file);
        let r = rec(&w, &report);
        assert!(matches!(r.reseal, Check::Failed(_)), "{name}");
        assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Sender), "{name}");
    }
}

/// P3: the destination swaps K2 when filing and hashes its swap. The
/// device's code 5 stands against the node through the commitment check
/// (key 10); without key 10 it falls on the sender.
#[test]
fn p3_node_swaps_k2_at_filing() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = match w.file_with(&sent, B, |e| e.k2 = [0x5c; 32]) {
        Ok(f) => f,
        Err(b) => panic!("bounced: {b:?}"),
    };
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Err(RejectCode::KwDoesNotOpen));
    let st = statements(&w, &filed, &run, &given(&run), None);
    let mut file = w.evidence(A, &sent, &[B], st, vec![]);
    let report = check(&w, &file);
    let r = rec(&w, &report);
    assert!(matches!(r.commitment, Check::Failed(_)));
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::HomeNode));
    assert!(!r.devices[0].could_open);

    file.committed.clear();
    let report = check(&w, &file);
    let r = rec(&w, &report);
    assert!(matches!(r.commitment, Check::NotChecked(_)));
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Sender));
}

/// P5: a good ReleaseReceipt to the origin, a wrong grant with a second
/// receipt to the device: stands against the node.
#[test]
fn p5_two_receipts_stand_against_the_node() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let wrong = [0x77; 32];
    let run = run_with(&mut w, &filed, |w, d| {
        w.release(B, 0, d, Which::K2, &wrong, d.delivery.oid())
    });
    assert_eq!(run.result, Err(RejectCode::GrantMismatch));
    let d = run.delivered.as_ref().unwrap();
    let good = w.release(B, 0, d, Which::K2, &filed.k2, d.delivery.oid());
    let st = statements(&w, &filed, &run, &[good.release], None);
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::HomeNode));
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.what.contains("different ReleaseReceipts"))
    );
}

/// A good receipt everywhere, junk grant bytes to the device: code 4 is a
/// dispute between recipient and node.
#[test]
fn junk_grant_bytes_with_a_good_receipt_are_a_dispute() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let run = run_with(&mut w, &filed, |w, d| {
        let mut g = w.release(B, 0, d, Which::K2, &filed.k2, d.delivery.oid());
        g.ct[0] ^= 1;
        g
    });
    assert_eq!(run.result, Err(RejectCode::GrantMismatch));
    let st = statements(&w, &filed, &run, &given(&run), None);
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert_eq!(r.devices[0].grant, Check::Passed);
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Dispute));
    assert!(!r.devices[0].could_open);
}

/// False code 4 with a correct receipt (P1-like, and the model's F3): a
/// dispute; "could open" is withheld and the delivery still stands.
#[test]
fn false_code_4_with_a_correct_receipt_is_a_dispute_and_delivered() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Ok(()));
    let st = statements(&w, &filed, &run, &given(&run), Some(4));
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Dispute));
    assert!(!r.devices[0].could_open);
    assert!(r.devices[0].delivered_at.is_some());
}

/// The origin swaps the sealed list (row 8): the device's code 5 stands
/// against the sender's server, by key 9.
#[test]
fn origin_swap_stands_against_the_senders_server() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, true);
    let filed = w.file(&sent, B);
    let run = run(&mut w, &filed);
    assert_eq!(run.result, Err(RejectCode::KwDoesNotOpen));
    let st = statements(&w, &filed, &run, &given(&run), None);
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert!(matches!(r.origin, Check::Failed(_)));
    assert!(matches!(r.commitment, Check::NotChecked(_)));
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::SenderServer));
}

/// The model's two-list message (B and C on two nodes), with a junk wrap
/// for B and the origin's swap of B's list as asked: the Sent record, B's
/// filing and B's statements after its device's rejection.
fn origin_swap_two(
    w: &mut World,
    junk_wrap: bool,
    origin_swaps: bool,
) -> (Sent, Filed, Vec<SignedObject>) {
    let tamper = move |e: &mut RecipientEntry| {
        if junk_wrap {
            e.ct1[0] ^= 1;
        }
    };
    let sent = send(w, true, tamper, Commit::Sealed, origin_swaps);
    assert_eq!(sent.envelopes.len(), 2);
    let filed = w.file(&sent, B);
    let run = run(w, &filed);
    assert!(run.result.is_err());
    let st = statements(w, &filed, &run, &given(&run), None);
    (sent, filed, st)
}

/// The origin swaps a list; key 9 and the other Envelope are missing: the
/// origin check cannot be made, so the code 5 stands against the sender.
#[test]
fn origin_swap_without_key_9_and_an_envelope_falls_on_the_sender() {
    let mut w = world();
    let (sent, filed, st) = origin_swap_two(&mut w, false, true);
    let mut file = w.evidence(A, &sent, &[B, C], st, vec![]);
    file.list_hashes = None;
    file.envelopes
        .retain(|b| b.as_slice() == filed.envelope.body());
    let report = check(&w, &file);
    let r = rec(&w, &report);
    assert!(matches!(r.origin, Check::NotChecked(_)));
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Sender));
}

/// F5: the origin swaps a list and files a Sent-copy key 9 that matches
/// its own Envelopes; another of A's devices exports. Checked against
/// Submit key 24, that key 9 fails ("your server changed this message"),
/// so the file carries every Envelope and no key 9: stands against the
/// sender's server. Even a key 9 used unchecked is ignored by the
/// verifier.
#[test]
fn f5_origin_swap_with_a_matching_key_9_and_another_device() {
    let mut w = world();
    let (sent, _filed, st) = origin_swap_two(&mut w, false, true);
    let submit = sent.submit.parse::<Submit>(&w.limits).unwrap().body;
    assert!(seal::check_sent_dests(&submit, &sent.origin_dests).is_err());
    assert!(seal::check_sent_dests(&submit, &sent.dests).is_ok());
    let mut file = w.evidence(A, &sent, &[B, C], st, vec![]);
    file.list_hashes = None;
    let report = check(&w, &file);
    let r = rec(&w, &report);
    assert!(matches!(r.origin, Check::Failed(_)));
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::SenderServer));

    // The origin's own key 9, used without the check: it does not give
    // Submit key 24, so the verifier sets it aside and checks every
    // Envelope instead.
    let origin_key9: Vec<[u8; 32]> = sent
        .origin_dests
        .iter()
        .map(|d| wrap::dest_list_hash(d).unwrap())
        .collect();
    file.list_hashes = Some(origin_key9);
    let report = check(&w, &file);
    let r = rec(&w, &report);
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::SenderServer));
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.what.contains("key 9 does not give"))
    );
}

/// F5: an honest origin, a junk wrap, and another device exporting with
/// the checked Sent-copy key 9: code 2 stands against the sender.
#[test]
fn f5_honest_origin_junk_wrap_other_device() {
    let mut w = world();
    let (sent, _filed, st) = origin_swap_two(&mut w, true, false);
    let submit = sent.submit.parse::<Submit>(&w.limits).unwrap().body;
    let key9 = seal::check_sent_dests(&submit, &sent.origin_dests).unwrap();
    assert_eq!(key9, sent.list_hashes);
    let mut file = w.evidence(A, &sent, &[B, C], st, vec![]);
    file.list_hashes = Some(key9);
    let report = check(&w, &file);
    let r = rec(&w, &report);
    assert_eq!(r.origin, Check::Passed);
    assert_eq!(one_rejection(r), &Verdict::Stands(Blame::Sender));
}

/// F5: key 9 left out, every Envelope in the file: an origin swap stands
/// against the sender's server, and an honest origin's junk wrap against
/// the sender.
#[test]
fn f5_key_9_left_out_with_every_envelope() {
    for (junk_wrap, origin_swaps, want) in [
        (false, true, Blame::SenderServer),
        (true, false, Blame::Sender),
    ] {
        let mut w = world();
        let (sent, _filed, st) = origin_swap_two(&mut w, junk_wrap, origin_swaps);
        let mut file = w.evidence(A, &sent, &[B, C], st, vec![]);
        file.list_hashes = None;
        let report = check(&w, &file);
        let r = rec(&w, &report);
        assert!(!matches!(r.origin, Check::NotChecked(_)), "{want:?}");
        assert_eq!(one_rejection(r), &Verdict::Stands(want));
    }
}

/// P7: a false code 2 by a revoked device, on a junk wrap: not counted.
#[test]
fn p7_false_code_2_by_a_revoked_device_is_not_counted() {
    let mut w = world();
    let sent = send(&mut w, false, |e| e.ct1[0] ^= 1, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let kid = kid_of(&w.users[B].devices[0]);
    w.dir.revoke(kid, hlc(T0_MS));
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2);
    let st = vec![filed.entry.accept.clone(), rej, stamp];
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = rec(&w, &report);
    assert!(matches!(one_rejection(r), Verdict::Malformed(_)));
}

/// F6: a code 4 embedding a genuine ReleaseReceipt of another delivery
/// (B's other device) is malformed, not counted, and the device that
/// sent it is still shown as able to open.
#[test]
fn f6_code_4_embedding_another_deliverys_receipt_is_not_counted() {
    let mut w = world();
    let b2 = w.add_user("two-devices", w.users[B].home, 2);
    let sm = w.compose(A, &[b2], "two devices", plain());
    let sent = w.submit(A, &sm, &[b2], SealOptions::default(), honest);
    let filed = w.file(&sent, b2);
    let d1 = w.deliver(&filed, b2, 1).unwrap();
    let other = w.release(b2, 1, &d1, Which::K2, &filed.k2, d1.delivery.oid());
    let d0 = w.deliver(&filed, b2, 0).unwrap();
    let g0 = w.release(b2, 0, &d0, Which::K2, &filed.k2, d0.delivery.oid());
    let (rej, stamp) = w.reject_with(
        &filed,
        b2,
        0,
        Some(d0.delivery.oid()),
        4,
        vec![other.release.clone()],
    );
    let st = vec![
        filed.entry.accept.clone(),
        d0.delivery.object().clone(),
        g0.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[b2], st, vec![]));
    let r = report.recipient(&w.users[b2].mailbox).unwrap();
    assert!(matches!(one_rejection(r), Verdict::Malformed(_)));
    assert!(r.devices[0].could_open);
}

// ---- Fault 1: sealed, padded receipt envelopes (§11.7, §20.1) ----------

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The acceptance travels sealed to the origin's release key: a relay
/// reads the header, epoch, suite, size and the clear `eid` of key 22, and
/// no mailbox. The origin opens the items and counts the acceptance only
/// from inside; a relay counts key 22 only when the Envelope's `dest`
/// signed it.
#[test]
fn f1_acceptance_is_sealed_and_counted_from_inside() {
    let mut w = world();
    let sent = send(&mut w, false, honest, Commit::Sealed, false);
    let filed = w.file(&sent, B);
    let (home, origin) = (w.users[B].home, w.users[A].home);
    let origin_id = w.nodes[origin].id();
    let epoch = w.nodes[origin].release_epoch;
    let eid = filed.envelope.oid();
    let env_ref = node::EnvelopeRef::of(&filed.envelope, &w.limits).unwrap();
    let mailbox = w.users[B].mailbox;
    let item = ReceiptItem {
        msg_id: sent.msg_id,
        kind: ReceiptItemKind::Statement,
        data: filed.entry.accept.to_bytes(),
        stamp: None,
        mailbox: None,
    };
    let release_pk = w.nodes[origin].release.public_key();
    let sealed = node::seal_receipt_items(
        &mut w.rng,
        &w.mesh,
        &origin_id,
        epoch,
        &release_pk,
        std::slice::from_ref(&item),
        &w.limits,
    )
    .unwrap();
    let re = w.sign_plain(
        &w.nodes[home].signing,
        ReceiptEnvelope {
            dest: origin_id,
            ttl: T0_MS + 30 * DAY_MS,
            release_epoch: epoch,
            suite: 1,
            sealed: sealed.clone(),
            accepts: Some(eid),
        },
    );
    // In clear, the acceptance shows B's mailbox; sealed, the relay's view
    // holds none.
    assert!(contains(&filed.entry.accept.to_bytes(), &mailbox.0));
    assert!(!contains(&re.to_bytes(), &mailbox.0));
    let parsed = re.parse::<ReceiptEnvelope>(&w.limits).unwrap();
    assert_eq!(parsed.body.accepts, Some(eid));

    // A relay holding the Envelope counts key 22 only from its dest.
    let env_dest = w.nodes[home].id();
    assert!(node::relay_counts_acceptance(
        &parsed.header.signer,
        &env_dest
    ));
    assert!(!node::relay_counts_acceptance(&w.nodes[C].id(), &env_dest));

    // The origin opens the items and counts the AcceptReceipt inside.
    let items = node::open_receipt_items(
        &w.nodes[origin].release,
        &w.mesh,
        &origin_id,
        epoch,
        &sealed,
        &w.limits,
    )
    .unwrap();
    assert_eq!(items, vec![item]);
    let home_pk = w.nodes[home].signing.public_key();
    let acc = node::acceptance(&items, &env_ref, &home_pk, &w.mesh, &w.limits);
    assert!(acc.answered());
    assert_eq!(acc.accepts.len(), 1);
    // Another node's key does not verify it: not counted.
    let other_pk = w.nodes[C].signing.public_key();
    assert!(!node::acceptance(&items, &env_ref, &other_pk, &w.mesh, &w.limits).answered());

    // The dest names the eid in key 22 but seals no acceptance: the origin
    // counts nothing.
    let junk = ReceiptItem {
        msg_id: sent.msg_id,
        kind: ReceiptItemKind::ReadCapsule,
        data: vec![0x42; 80],
        stamp: None,
        mailbox: None,
    };
    let sealed = node::seal_receipt_items(
        &mut w.rng,
        &w.mesh,
        &origin_id,
        epoch,
        &release_pk,
        std::slice::from_ref(&junk),
        &w.limits,
    )
    .unwrap();
    let items = node::open_receipt_items(
        &w.nodes[origin].release,
        &w.mesh,
        &origin_id,
        epoch,
        &sealed,
        &w.limits,
    )
    .unwrap();
    assert!(!node::acceptance(&items, &env_ref, &home_pk, &w.mesh, &w.limits).answered());
}

/// The 1280-byte floor of a receipt envelope hides the same counts as a
/// sealed recipient list's floor hides recipients: 1 to 3.
#[test]
fn f1_padding_floor_hides_the_same_counts_as_the_sealed_list() {
    let mut w = world();
    let home = w.users[B].home;
    let dest = Destination {
        node: w.nodes[home].id(),
        release_epoch: w.nodes[home].release_epoch,
        release_pk: w.nodes[home].release.public_key(),
    };
    let msg = mm_core::MessageId([0x33; 32]);
    let mut list_lens = vec![];
    let mut acc_lens = vec![];
    for n in 1..=8u64 {
        let entries: Vec<RecipientEntry> = (0..n)
            .map(|i| RecipientEntry {
                mailbox: mm_core::ids::MailboxId([i as u8; 16]),
                uik: mm_core::ids::Kid([1; 32]),
                mek: mm_core::ids::Kid([2; 32]),
                enc1: vec![3; 32],
                ct1: vec![4; 48],
                kw: [5; 48],
                k2: [6; 32],
                k3: None,
            })
            .collect();
        let sealed =
            seal::seal_recipient_list(&mut w.rng, &w.mesh, &dest, &msg, &entries, &w.limits)
                .unwrap();
        list_lens.extend([sealed.ct.len()]);
        let items: Vec<ReceiptItem> = (0..n)
            .map(|i| {
                let a = w.sign_plain(
                    &w.nodes[home].signing,
                    AcceptReceipt {
                        eid: Oid([7; 32]),
                        msg_id: msg,
                        mailbox: mm_core::ids::MailboxId([i as u8; 16]),
                        wrap_hash: [8; 32],
                        origin: w.nodes[0].id(),
                        envelope_hlc: hlc(T0_MS),
                        mailbox_seq: 100_000 + i,
                    },
                );
                ReceiptItem {
                    msg_id: msg,
                    kind: ReceiptItemKind::Statement,
                    data: a.to_bytes(),
                    stamp: None,
                    mailbox: None,
                }
            })
            .collect();
        let sealed = node::seal_receipt_items(
            &mut w.rng,
            &w.mesh,
            &dest.node,
            dest.release_epoch,
            &dest.release_pk,
            &items,
            &w.limits,
        )
        .unwrap();
        acc_lens.extend([sealed.ct.len()]);
    }
    let hidden = |lens: &[usize]| -> Vec<usize> {
        lens.iter()
            .enumerate()
            .filter(|(_, l)| **l == lens[0])
            .map(|(i, _)| i + 1)
            .collect()
    };
    assert_eq!(list_lens[0], w.limits.min_padded_body + 16);
    assert_eq!(acc_lens[0], w.limits.min_padded_receipts + 16);
    assert_eq!(hidden(&list_lens), vec![1, 2, 3]);
    assert_eq!(hidden(&acc_lens), hidden(&list_lens));
}

// ---- Sizes of the largest send ------------------------------------------

/// A Submit and a SubmissionReceipt at `max_submit_refs` (320) fit one
/// object; one more reference is refused. A status-3 receipt with four
/// embedded ReleaseReceipts fits; a fifth is refused. An acceptance of 15
/// Bounces fits one receipt envelope.
#[test]
fn sizes_at_the_limits_fit() {
    let w = world();
    let refs = w.limits.max_submit_refs;
    assert_eq!(refs, 320);
    let submit = |dests: usize, atts: usize| Submit {
        msg_id: mm_core::MessageId([1; 32]),
        dests: vec![w.nodes[1].id(); dests],
        rcpt_count: 100_000,
        rcpt_digest: [2; 32],
        size: 1 << 30,
        attachments: vec![[3; 32]; atts],
        prio: 1,
        ttl: hlc(T0_MS),
        lists: [4; 32],
    };
    for (dests, atts, fits) in [(refs, 0, true), (1, refs - 1, true), (refs + 1, 0, false)] {
        let obj = w.sign_device(&w.users[A].devices[0], submit(dests, atts));
        assert!(obj.to_bytes().len() <= w.limits.max_object_bytes);
        assert_eq!(
            obj.parse::<Submit>(&w.limits).is_ok(),
            fits,
            "{dests} lists, {atts} attachments"
        );
    }
    let sr = w.sign_plain(
        &w.nodes[0].signing,
        SubmissionReceipt {
            submit: Oid([5; 32]),
            msg_id: mm_core::MessageId([1; 32]),
            eids: vec![Oid([6; 32]); refs],
            sender_mailbox: w.users[A].mailbox,
            device: w.users[A].devices[0].keys.kid(),
            envelope_hlc: hlc(T0_MS),
        },
    );
    assert!(sr.to_bytes().len() <= w.limits.max_object_bytes);
    assert!(sr.parse::<SubmissionReceipt>(&w.limits).is_ok());

    let release = w.sign_plain(
        &w.nodes[1].signing,
        ReleaseReceipt {
            predecessor: Oid([7; 32]),
            msg_id: mm_core::MessageId([1; 32]),
            mailbox: w.users[B].mailbox,
            device: w.users[B].devices[0].keys.kid(),
            wrap_hash: [8; 32],
            grant_hash: [9; 32],
            which: Which::K2,
            cert: w.users[B].devices[0].cert.clone(),
        },
    );
    for (n, fits) in [(4, true), (5, false)] {
        let rr = w.sign_device(
            &w.users[B].devices[0],
            ReadReceipt {
                msg_id: mm_core::MessageId([1; 32]),
                message: None,
                delivery: Some(Oid([7; 32])),
                status: ReadStatus::Rejected,
                reason: Some(4),
                accept: Some(Oid([10; 32])),
                releases: Some(vec![release.clone(); n]),
            },
        );
        assert!(rr.to_bytes().len() <= w.limits.max_object_bytes);
        assert_eq!(rr.parse::<ReadReceipt>(&w.limits).is_ok(), fits, "{n}");
    }

    let mut w = world();
    let home = w.users[B].home;
    let bounces: Vec<ReceiptItem> = (0..15u8)
        .map(|i| {
            let mut detail = MapBuilder::new();
            detail.put(0, Value::Array(vec![Value::Bytes(vec![i; 32]); 5]));
            let b = w.sign_plain(
                &w.nodes[home].signing,
                Bounce {
                    msg_id: mm_core::MessageId([1; 32]),
                    eid: Oid([i; 32]),
                    mailbox: Some(mm_core::ids::MailboxId([i; 16])),
                    reason: 5,
                    detail: detail.build(),
                },
            );
            ReceiptItem {
                msg_id: mm_core::MessageId([1; 32]),
                kind: ReceiptItemKind::Bounce,
                data: b.to_bytes(),
                stamp: None,
                mailbox: None,
            }
        })
        .collect();
    let origin = w.nodes[0].id();
    let pk = w.nodes[0].release.public_key();
    let sealed =
        node::seal_receipt_items(&mut w.rng, &w.mesh, &origin, 3, &pk, &bounces, &w.limits)
            .unwrap();
    let re = w.sign_plain(
        &w.nodes[home].signing,
        ReceiptEnvelope {
            dest: origin,
            ttl: T0_MS + 30 * DAY_MS,
            release_epoch: 3,
            suite: 1,
            sealed,
            accepts: Some(Oid([1; 32])),
        },
    );
    assert!(re.to_bytes().len() <= w.limits.max_envelope_bytes);
}
