//! End-to-end tests of design v1.2 §11: seal, file, deliver, grant, open,
//! receipts and the evidence checker, with the faulty parties of §19.3.

use crate::common;

use common::*;
use mm_core::types::{EvidenceBundle, ReceiptRequest, RecipientEntry, RejectCode, Which};
use mm_crypto::evidence::{self, Blame, Check, Content, ReadTime, Verdict};
use mm_crypto::seal::SealOptions;
use mm_crypto::{SecureRng, grant, receipt};

const A: usize = 0; // on node 0
const B: usize = 1; // on node 1
const C: usize = 2; // on node 2

fn world() -> World {
    World::new(2026, 3, 1)
}

fn honest(_: &mut RecipientEntry) {}

fn read_req() -> ReceiptRequest {
    ReceiptRequest {
        read: true,
        certified_read: false,
    }
}

fn check(w: &World, bundle: &EvidenceBundle) -> evidence::Report {
    // The file survives its own encoding.
    let bytes = bundle.to_bytes();
    let decoded = EvidenceBundle::decode(&bytes, 1 << 24, &w.limits).unwrap();
    assert_eq!(&decoded, bundle);
    evidence::verify(&decoded, &w.mesh, &w.dir, &w.limits).unwrap()
}

#[test]
fn honest_message_full_chain() {
    let mut w = world();
    let sm = w.compose(A, &[B, C], "Hello from A", read_req());
    let sent = w.submit(
        A,
        &sm,
        &[B, C],
        SealOptions {
            compress: true,
            certified: false,
        },
        honest,
    );
    assert_eq!(sent.envelopes.len(), 2);

    let mut statements = vec![];
    let mut capsules = vec![];
    for u in [B, C] {
        let filed = w.file(&sent, u);
        let delivered = w.deliver(&filed, u, 0).unwrap();
        let g = w.release(
            u,
            0,
            &delivered,
            Which::K2,
            &filed.k2,
            delivered.delivery.oid(),
        );
        let k2 = w
            .check_grant(
                &filed,
                u,
                0,
                &delivered,
                Which::K2,
                delivered.delivery.oid(),
                &g,
            )
            .unwrap();
        let opened = w.open_mail(&filed, u, 0, &delivered, &k2, None).unwrap();
        assert_eq!(opened.message, sm);
        assert_eq!(
            opened.sender.message.body().parts[0].content,
            b"Hello from A"
        );
        let (_, capsule, stamp) = w.read_receipt(&sent, A, u, 0, &delivered, &opened);
        statements.extend([
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g.release.clone(),
            stamp,
        ]);
        capsules.push(capsule);
    }
    // The sender's other device recovers the CEK and wrap seed.
    let report = check(&w, &w.evidence(A, &sent, &[B, C], statements, capsules));
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(matches!(
        report.content,
        Content::Verified {
            certified: false,
            ..
        }
    ));
    assert!(report.sender.as_ref().unwrap().accepted_by.is_some());
    for u in [B, C] {
        let r = report.recipient(&w.users[u].mailbox).unwrap();
        assert_eq!(r.reseal, Check::Passed);
        assert_eq!(r.addressed, Check::Passed);
        let d = &r.devices[0];
        assert_eq!(d.grant, Check::Passed);
        assert!(d.could_open);
        assert!(
            matches!(d.read, Some(ReadTime::Attested { .. })),
            "{:?}",
            d.read
        );
        assert!(r.rejections.is_empty());
    }
    let summary = report.summary();
    assert!(summary.contains("could open: yes"), "{summary}");
    assert!(summary.contains("stamped by the home node"), "{summary}");
}

#[test]
fn self_copy_recovers_the_secrets() {
    let mut w = world();
    let sm = w.compose(A, &[B], "x", read_req());
    let options = SealOptions {
        compress: false,
        certified: false,
    };
    let recipients = vec![w.recipient(B)];
    let dests = w.destinations();
    let own = mm_crypto::seal::OwnMailbox {
        mailbox: w.users[A].mailbox,
        mek: w.users[A].mek.public(),
    };
    let mesh = w.mesh;
    let limits = w.limits;
    let sealed = mm_crypto::seal::seal_message(
        &mut w.rng,
        &mesh,
        &sm,
        &recipients,
        &dests,
        &own,
        options,
        &limits,
    )
    .unwrap();
    // Submission key 5 names the self copy's MEK by key id (v1.4 row 8).
    assert_eq!(sealed.self_copy.mek, w.users[A].mek.kid());
    let got = mm_crypto::seal::open_self_copy(
        &w.users[A].mek.secret,
        &mesh,
        &w.users[A].mailbox,
        &sealed.msg_id(),
        &sealed.self_copy.sealed,
    )
    .unwrap();
    assert_eq!(*got.cek, *sealed.secrets.cek);
    assert_eq!(*got.wrap_seed, *sealed.secrets.wrap_seed);
    // Only the sender's mailbox key opens it.
    assert!(
        mm_crypto::seal::open_self_copy(
            &w.users[B].mek.secret,
            &mesh,
            &w.users[A].mailbox,
            &sealed.msg_id(),
            &sealed.self_copy.sealed
        )
        .is_err()
    );
}

/// §19.3: a sender seals a junk wrap for one recipient. The device sends a
/// stamped code-2 rejection; the checker refuses to say it could open.
#[test]
fn junk_wrap_rejection_stands_against_the_sender() {
    let mut w = world();
    let sm = w.compose(A, &[B], "junk wrap", read_req());
    // K1 sealed to a key the recipient does not hold.
    let other = mm_crypto::KemSecretKey::generate(&mut w.rng).public_key();
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), |e| {
        let junk = mm_crypto::hpke::seal_derived(&other, b"junk", b"", &[9; 32], &[1; 32]).unwrap();
        e.enc1 = junk.enc;
        e.ct1 = junk.ct;
    });
    let filed = w.file(&sent, B);
    let code = w.deliver(&filed, B, 0).unwrap_err();
    assert_eq!(code, RejectCode::K1DoesNotOpen);
    let (rej, stamp) = w.reject(&filed, B, 0, None, code as u64);
    let report = check(
        &w,
        &w.evidence(
            A,
            &sent,
            &[B],
            vec![filed.entry.accept.clone(), rej, stamp],
            vec![],
        ),
    );
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(r.reseal, Check::Failed(_)));
    assert!(r.devices.is_empty());
    assert_eq!(r.rejections.len(), 1);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));
    assert!(r.rejections[0].stamped_at.is_some());
    assert!(!report.could_open(&w.users[B].mailbox, &kid_of(&w.users[B].devices[0])));
}

/// §19.3: the sender wraps K1 and kw correctly but escrows a junk K2. The
/// device delivers, gets the junk K2 (which matches h2, since the node
/// hashed what it was given), and kw does not open: code 5. The honest
/// rejection stands against the sender and the forged evidence fails.
#[test]
fn junk_escrowed_k2_rejection_stands_and_forged_evidence_fails() {
    let mut w = world();
    let sm = w.compose(A, &[B], "junk escrow", read_req());
    let junk: [u8; 32] = w.rng.bytes();
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), |e| e.k2 = junk);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let k2 = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap();
    assert_eq!(*k2, junk);
    let code = w
        .open_mail(&filed, B, 0, &delivered, &k2, None)
        .unwrap_err();
    assert_eq!(code, RejectCode::KwDoesNotOpen);
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        code as u64,
        vec![g.release.clone()],
    );

    // The sender's "evidence": every statement, its honest rs and the CEK.
    let statements = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
        rej.clone(),
        stamp.clone(),
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(
        matches!(r.reseal, Check::Failed(_)),
        "the derived K2 must not match the escrowed one"
    );
    assert!(!r.devices[0].could_open);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));

    // Leaving the rejection out does not help: "could open" rests only on
    // positive checks.
    let statements = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    assert!(!report.could_open(&w.users[B].mailbox, &kid_of(&w.users[B].devices[0])));
}

/// §19.3: the home node releases a wrong K2. Code 4, embedding the
/// ReleaseReceipt that came with it; the rejection stands against the node.
#[test]
fn wrong_k2_from_the_node_rejection_stands_against_the_node() {
    let mut w = world();
    let sm = w.compose(A, &[B], "wrong release", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let wrong: [u8; 32] = w.rng.bytes();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &wrong,
        delivered.delivery.oid(),
    );
    let code = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap_err();
    assert_eq!(code, RejectCode::GrantMismatch);
    // The device embeds the ReleaseReceipt that came with the grant (key 22).
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        code as u64,
        vec![g.release.clone()],
    );
    let statements = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.reseal, Check::Passed);
    assert!(matches!(r.devices[0].grant, Check::Failed(_)));
    assert!(!r.devices[0].could_open);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}

/// The right K2 in a grant that is not the deterministic one: the device
/// would decrypt, but the grant check would fail and void the evidence.
/// The device catches it (code 4) and embeds the ReleaseReceipt, whose
/// grant hash the derived key does not recompute: it points to the node.
#[test]
fn right_key_in_a_non_deterministic_grant_is_caught_by_the_device() {
    let mut w = world();
    let sm = w.compose(A, &[B], "random grant", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let dev = &w.users[B].devices[0];
    let mut pt = filed.k2.to_vec();
    pt.extend_from_slice(&delivered.delivery.body().nonce);
    let info = mm_crypto::info::grant(&w.mesh, &dev.keys.kid(), &sent.msg_id, Which::K2);
    let kem = dev.keys.kem_public();
    let random = mm_crypto::hpke::seal(&mut w.rng, &kem, &info, b"", &pt).unwrap();
    let home = w.users[B].home;
    let g = w.grant_from(
        B,
        0,
        &delivered,
        Which::K2,
        random,
        delivered.delivery.oid(),
        &w.nodes[home].signing,
    );
    let code = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap_err();
    assert_eq!(code, RejectCode::GrantMismatch);
    // The device embeds the ReleaseReceipt that came with the grant (key 22).
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        code as u64,
        vec![g.release.clone()],
    );
    let statements = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}

/// §19.3: a device sends a false code-5 rejection for a good message. It is
/// shown as refuted, as are false codes 6–10 and an unknown code after
/// delivery, each embedding the right ReleaseReceipt. A false code 4 with
/// the right receipt is a dispute between the recipient and its node, never
/// refuted (design v1.4 row 3): its delivery still stands, but "could open"
/// is not shown.
#[test]
fn false_rejections_of_a_good_message_are_refuted() {
    let mut w = world();
    let sm = w.compose(A, &[B], "good", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let k2 = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap();
    w.open_mail(&filed, B, 0, &delivered, &k2, None).unwrap();
    let base = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    let d = Some(delivered.delivery.oid());
    let mut statements = base.clone();
    for code in [5, 6, 7, 8, 9, 10, 42] {
        let (rej, stamp) = w.reject_with(&filed, B, 0, d, code, vec![g.release.clone()]);
        statements.extend([rej, stamp]);
    }
    // Malformed: code 5 with no delivery, code 2 with one, code 0, code 5
    // without its which-2 ReleaseReceipt.
    for (code, delivery) in [(5, None), (2, d), (0, d), (5, d)] {
        statements.push(w.reject(&filed, B, 0, delivery, code).0);
    }
    let report = check(&w, &w.evidence(A, &sent, &[B], statements.clone(), vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(r.devices[0].could_open);
    let verdict = |r: &evidence::RecipientReport, code: u64| {
        r.rejections
            .iter()
            .find(|x| x.code == code && !matches!(x.verdict, Verdict::Malformed(_)))
            .map(|x| x.verdict.clone())
            .unwrap()
    };
    for code in [5, 6, 7, 8, 9, 10, 42] {
        assert_eq!(verdict(r, code), Verdict::Refuted, "code {code}");
    }
    assert_eq!(
        r.rejections
            .iter()
            .filter(|x| matches!(x.verdict, Verdict::Malformed(_)))
            .count(),
        4
    );

    // A false code 4 with the right receipt: a dispute.
    let (rej, stamp) = w.reject_with(&filed, B, 0, d, 4, vec![g.release.clone()]);
    statements.extend([rej, stamp]);
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(verdict(r, 4), Verdict::Stands(Blame::Dispute));
    assert!(!r.devices[0].could_open);
    assert!(r.devices[0].delivered_at.is_some());
}

/// Codes 1–3 come before any DeliveryReceipt. Weighed when the device
/// signed none: code 1 is a dispute, a false code 2 is refuted, code 3 is
/// reported, and an unknown code before delivery weighs like code 2. A
/// code 1–3 rejection by a device that also signed a DeliveryReceipt for
/// the message is contradicted by its own signature, and is not counted
/// (design v1.3 §11.7; it used to stand).
#[test]
fn rejections_before_delivery() {
    let mut w = world();
    let sm = w.compose(A, &[B], "good", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let mut statements = vec![filed.entry.accept.clone()];
    for code in [1, 2, 3, 43] {
        let (rej, stamp) = w.reject(&filed, B, 0, None, code);
        statements.extend([rej, stamp]);
    }
    let report = check(&w, &w.evidence(A, &sent, &[B], statements.clone(), vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    let verdict = |r: &evidence::RecipientReport, code: u64| {
        r.rejections
            .iter()
            .find(|x| x.code == code)
            .map(|x| x.verdict.clone())
            .unwrap()
    };
    assert_eq!(verdict(r, 1), Verdict::Stands(Blame::Dispute));
    assert_eq!(verdict(r, 2), Verdict::Refuted);
    assert_eq!(verdict(r, 3), Verdict::Reported);
    assert_eq!(
        verdict(r, 43),
        Verdict::Refuted,
        "unknown code before delivery weighs like code 2"
    );

    // The same device then delivers: its earlier codes 1–3 are not counted.
    let delivered = w.deliver(&filed, B, 0).unwrap();
    statements.push(delivered.delivery.object().clone());
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    for code in [1, 2, 3] {
        assert!(
            matches!(verdict(r, code), Verdict::Malformed(_)),
            "code {code}"
        );
    }
}

/// Code 10: the sender sealed to B a message addressed to C only.
#[test]
fn message_not_addressed_to_the_recipient() {
    let mut w = world();
    let sm = w.compose(A, &[C], "for C", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let k2 = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap();
    let code = w
        .open_mail(&filed, B, 0, &delivered, &k2, None)
        .unwrap_err();
    assert_eq!(code, RejectCode::NotAddressed);
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        code as u64,
        vec![g.release.clone()],
    );
    let statements = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(r.addressed, Check::Failed(_)));
    assert!(!r.devices[0].could_open);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));
}

/// Certified read: K3 is released only against a status-2 receipt.
#[test]
fn certified_read() {
    let mut w = world();
    let req = ReceiptRequest {
        read: true,
        certified_read: true,
    };
    let sm = w.compose(A, &[B], "certified", req);
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions {
            compress: true,
            certified: true,
        },
        honest,
    );
    let filed = w.file(&sent, B);
    assert!(filed.entry.k3_required);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g2 = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let k2 = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g2,
        )
        .unwrap();
    // Without K3 the message does not open.
    assert_eq!(
        w.open_mail(&filed, B, 0, &delivered, &k2, None)
            .unwrap_err(),
        RejectCode::GrantMismatch
    );
    let before = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g2.release.clone(),
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], before.clone(), vec![]));
    let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert_eq!(d.grant, Check::Passed);
    assert!(!d.could_open, "not opened until the certified open");

    // Open: status 2, then the K3 grant names it.
    let open = w.sign_device(
        &w.users[B].devices[0],
        receipt::certified_open(sent.msg_id, delivered.delivery.oid()),
    );
    let k3_escrow = filed.k3.as_ref().unwrap();
    let g3 = w.release(B, 0, &delivered, Which::K3, k3_escrow, open.oid());
    let k3 = w
        .check_grant(&filed, B, 0, &delivered, Which::K3, open.oid(), &g3)
        .unwrap();
    // A K3 grant naming the DeliveryReceipt instead is refused.
    assert!(
        w.check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K3,
            delivered.delivery.oid(),
            &g3
        )
        .is_err()
    );
    let opened = w
        .open_mail(&filed, B, 0, &delivered, &k2, Some(&k3))
        .unwrap();
    let (_, capsule, stamp) = w.read_receipt(&sent, A, B, 0, &delivered, &opened);
    let mut statements = before;
    statements.extend([open, g3.release.clone(), stamp]);
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![capsule]));
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert_eq!(d.certified_grant, Some(Check::Passed));
    assert!(d.certified_open_at.is_some());
    assert!(d.could_open);
}

/// Without the capsule key, the read time is the device's claim.
#[test]
fn read_time_without_capsule_key_is_a_claim() {
    let mut w = world();
    let sm = w.compose(A, &[B], "claim", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let k2 = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap();
    let opened = w.open_mail(&filed, B, 0, &delivered, &k2, None).unwrap();
    let (receipt_obj, mut capsule, stamp) = w.read_receipt(&sent, A, B, 0, &delivered, &opened);
    let base = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    let mut statements = base.clone();
    statements.extend([receipt_obj.clone(), stamp.clone()]);
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert!(matches!(d.read, Some(ReadTime::Claimed { .. })));
    // A wrong capsule key is not counted.
    capsule.key[0] ^= 1;
    let mut statements = base;
    statements.push(stamp);
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![capsule]));
    assert_eq!(
        report.recipient(&w.users[B].mailbox).unwrap().devices[0].read,
        None
    );
}

/// Edits to the receipt chain are detected.
#[test]
fn chain_edits_are_detected() {
    let mut w = world();
    let sm = w.compose(A, &[B], "chain", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let good = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    let mb = w.users[B].mailbox;
    let dev = kid_of(&w.users[B].devices[0]);
    assert!(check(&w, &w.evidence(A, &sent, &[B], good.clone(), vec![])).could_open(&mb, &dev));

    // A flipped byte in any statement breaks its signature.
    for i in 0..good.len() {
        let mut edited = good.clone();
        let obj = &edited[i];
        let mut body = obj.body().to_vec();
        let last = body.len() - 1;
        body[last] ^= 1;
        edited[i] = mm_core::object::SignedObject::from_parts(obj.t(), body, *obj.sig());
        let report = check(&w, &w.evidence(A, &sent, &[B], edited, vec![]));
        assert!(!report.could_open(&mb, &dev), "statement {i}");
        assert!(!report.problems.is_empty());
    }
    // A missing ReleaseReceipt: no grant check, no "could open".
    let report = check(&w, &w.evidence(A, &sent, &[B], good[..2].to_vec(), vec![]));
    assert!(!report.could_open(&mb, &dev));
    // A DeliveryReceipt re-signed to name another AcceptReceipt no longer
    // links, so the delivery does not count.
    let mut db = delivered.delivery.body().clone();
    db.accept = mm_core::ids::Oid([0; 32]);
    let forged = w.sign_device(&w.users[B].devices[0], db);
    let report = check(
        &w,
        &w.evidence(
            A,
            &sent,
            &[B],
            vec![good[0].clone(), forged, good[2].clone()],
            vec![],
        ),
    );
    assert!(report.recipient(&mb).unwrap().devices.is_empty());
    // A ReleaseReceipt by another node does not count.
    let other = (w.users[B].home + 1) % 3;
    let g_other = w.grant_from(
        B,
        0,
        &delivered,
        Which::K2,
        mm_core::types::Sealed {
            enc: g.enc.clone(),
            ct: g.ct.clone(),
        },
        delivered.delivery.oid(),
        &w.nodes[other].signing,
    );
    let report = check(
        &w,
        &w.evidence(
            A,
            &sent,
            &[B],
            vec![good[0].clone(), good[1].clone(), g_other.release],
            vec![],
        ),
    );
    assert!(!report.could_open(&mb, &dev));
    // A wrong rs or CEK fails the re-seal check.
    let mut bundle = w.evidence(A, &sent, &[B], good.clone(), vec![]);
    bundle.wraps[0].rs[0] ^= 1;
    assert!(matches!(
        check(&w, &bundle).recipient(&mb).unwrap().reseal,
        Check::Failed(_)
    ));
    let mut bundle = w.evidence(A, &sent, &[B], good.clone(), vec![]);
    bundle.cek = Some([0; 32]);
    let report = check(&w, &bundle);
    assert_eq!(
        report.content,
        Content::Failed(RejectCode::KeyCommitMismatch)
    );
    assert!(!report.could_open(&mb, &dev));
    // An edited Envelope body is not the one the origin listed: nothing
    // counts, and the file proves nothing.
    let mut bundle = w.evidence(A, &sent, &[B], good.clone(), vec![]);
    let last = bundle.envelopes[0].len() - 1;
    bundle.envelopes[0][last] ^= 1;
    assert!(evidence::verify(&bundle, &w.mesh, &w.dir, &w.limits).is_err());
    // So is a SubmissionReceipt whose signature is forged.
    let mut bundle = w.evidence(A, &sent, &[B], good, vec![]);
    let sr = &bundle.statements[1];
    bundle.statements[1] =
        mm_core::object::SignedObject::from_parts(sr.t(), sr.body().to_vec(), [0; 64]);
    assert!(evidence::verify(&bundle, &w.mesh, &w.dir, &w.limits).is_err());
}

/// Tampering and wrong keys on the device side.
#[test]
fn device_checks_before_delivery() {
    let mut w = world();
    let sm = w.compose(A, &[B], "tamper", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let ctx = w.device_ctx(B, 0);
    let mek = &w.users[B].held();
    // No mailbox key at all: code 3.
    assert_eq!(
        mm_crypto::open::check_entry(&ctx, &filed.entry, &[]).unwrap_err(),
        RejectCode::MekNotHeld
    );
    // Other keys, but not the one the entry's `mek` names: code 3 (the key
    // id picks the key, so code 2 means the named key does not open K1).
    let other = w.users[C].held();
    assert_eq!(
        mm_crypto::open::check_entry(&ctx, &filed.entry, &other).unwrap_err(),
        RejectCode::MekNotHeld
    );
    // Entry edits: code 1.
    type Edit = Box<dyn Fn(&mut mm_core::types::IncomingMail)>;
    let edits: Vec<Edit> = vec![
        Box::new(|e| e.sealed_body[0] ^= 1),
        Box::new(|e| e.kw[0] ^= 1),
        Box::new(|e| e.h2[0] ^= 1),
        Box::new(|e| e.h3 = Some([0; 32])),
        Box::new(|e| e.k3_required = true),
        Box::new(|e| e.enc1[0] ^= 1),
        // The MEK label is bound into the wrap hash.
        Box::new(|e| e.mek.0[0] ^= 1),
    ];
    for edit in edits {
        let mut e = filed.entry.clone();
        edit(&mut e);
        assert_eq!(
            mm_crypto::open::check_entry(&ctx, &e, mek).unwrap_err(),
            RejectCode::EntryInvalid
        );
    }
    // Another mailbox's device: code 1.
    let ctx_c = w.device_ctx(C, 0);
    assert_eq!(
        mm_crypto::open::check_entry(&ctx_c, &filed.entry, mek).unwrap_err(),
        RejectCode::EntryInvalid
    );
}

/// Many recipients on one node: the list is split over several Envelopes,
/// and every recipient still opens.
#[test]
fn long_recipient_lists_are_split() {
    let mut w = World::new(7, 2, 0);
    let a = w.add_user("a", 0, 1);
    let rcpts: Vec<usize> = (0..40)
        .map(|i| w.add_user(&format!("r{i}"), 1, 1))
        .collect();
    let sm = w.compose(a, &rcpts, "to many", read_req());
    let sent = w.submit(a, &sm, &rcpts, SealOptions::default(), honest);
    assert!(
        sent.envelopes.len() > 1,
        "{} envelopes",
        sent.envelopes.len()
    );
    for env in &sent.envelopes {
        assert!(env.to_bytes().len() <= w.limits.max_envelope_bytes);
    }
    for &u in [rcpts[0], rcpts[39]].iter() {
        let filed = w.file(&sent, u);
        let delivered = w.deliver(&filed, u, 0).unwrap();
        let g = w.release(
            u,
            0,
            &delivered,
            Which::K2,
            &filed.k2,
            delivered.delivery.oid(),
        );
        let k2 = w
            .check_grant(
                &filed,
                u,
                0,
                &delivered,
                Which::K2,
                delivered.delivery.oid(),
                &g,
            )
            .unwrap();
        w.open_mail(&filed, u, 0, &delivered, &k2, None).unwrap();
    }
}

/// Every device presents its own DeliveryReceipt and gets its own grant.
#[test]
fn per_device_delivery() {
    let mut w = World::new(9, 2, 0);
    let a = w.add_user("a", 0, 1);
    let b = w.add_user("b", 1, 2);
    let sm = w.compose(a, &[b], "two devices", read_req());
    let sent = w.submit(a, &sm, &[b], SealOptions::default(), honest);
    let filed = w.file(&sent, b);
    let mut statements = vec![filed.entry.accept.clone()];
    let mut grants = vec![];
    for d in 0..2 {
        let delivered = w.deliver(&filed, b, d).unwrap();
        let g = w.release(
            b,
            d,
            &delivered,
            Which::K2,
            &filed.k2,
            delivered.delivery.oid(),
        );
        let k2 = w
            .check_grant(
                &filed,
                b,
                d,
                &delivered,
                Which::K2,
                delivered.delivery.oid(),
                &g,
            )
            .unwrap();
        w.open_mail(&filed, b, d, &delivered, &k2, None).unwrap();
        statements.extend([delivered.delivery.object().clone(), g.release.clone()]);
        grants.push(grant::grant_hash(&mm_core::types::Sealed {
            enc: g.enc,
            ct: g.ct,
        }));
    }
    assert_ne!(grants[0], grants[1]);
    let report = check(&w, &w.evidence(a, &sent, &[b], statements, vec![]));
    let r = report.recipient(&w.users[b].mailbox).unwrap();
    assert_eq!(r.devices.len(), 2);
    assert!(r.devices.iter().all(|d| d.could_open));
    // A grant for one device does not open on the other.
    let delivered0 = w.deliver(&filed, b, 0).unwrap();
    let g0 = w.release(
        b,
        0,
        &delivered0,
        Which::K2,
        &filed.k2,
        delivered0.delivery.oid(),
    );
    let delivered1 = w.deliver(&filed, b, 1).unwrap();
    assert!(
        w.check_grant(
            &filed,
            b,
            1,
            &delivered1,
            Which::K2,
            delivered1.delivery.oid(),
            &g0
        )
        .is_err()
    );
}

/// A revoked sender device: the device rejects with code 8, and the
/// checker's content check fails at the same stage.
#[test]
fn revoked_sender_device() {
    let mut w = world();
    let sm = w.compose(A, &[B], "revoked", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let dev_a = kid_of(&w.users[A].devices[0]);
    w.dir.revoke(dev_a, 0);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let k2 = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap();
    assert_eq!(
        w.open_mail(&filed, B, 0, &delivered, &k2, None)
            .unwrap_err(),
        RejectCode::SenderCertInvalid
    );
    let report = check(
        &w,
        &w.evidence(A, &sent, &[B], vec![filed.entry.accept.clone()], vec![]),
    );
    assert_eq!(
        report.content,
        Content::Failed(RejectCode::SenderCertInvalid)
    );
}

/// A home node that signs an AcceptReceipt with a later envelope time than
/// the signed Envelope's (after the sender device's revocation) makes the
/// device reject with code 8. The checker must not count that entry, and so
/// must not refute the rejection.
#[test]
fn accept_with_a_wrong_envelope_time_is_not_counted() {
    let mut w = world();
    let sm = w.compose(A, &[B], "late accept", read_req());
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let mut filed = w.file(&sent, B);
    let mut accept = filed
        .entry
        .accept
        .parse::<mm_core::types::AcceptReceipt>(&w.limits)
        .unwrap()
        .body;
    let env_hlc = accept.envelope_hlc;
    accept.envelope_hlc = env_hlc + (1 << 30);
    let home = w.users[B].home;
    filed.entry.accept = w.sign_plain(&w.nodes[home].signing, accept);
    w.dir.revoke(kid_of(&w.users[A].devices[0]), env_hlc + 1);

    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let k2 = w
        .check_grant(
            &filed,
            B,
            0,
            &delivered,
            Which::K2,
            delivered.delivery.oid(),
            &g,
        )
        .unwrap();
    let code = w
        .open_mail(&filed, B, 0, &delivered, &k2, None)
        .unwrap_err();
    assert_eq!(code, RejectCode::SenderCertInvalid);
    let (rej, stamp) = w.reject(&filed, B, 0, Some(delivered.delivery.oid()), code as u64);
    let statements = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], statements, vec![]));
    // The sender was valid at the Envelope's own time.
    assert!(matches!(report.content, Content::Verified { .. }));
    assert!(report.recipient(&w.users[B].mailbox).is_none());
    assert!(!report.could_open(&w.users[B].mailbox, &kid_of(&w.users[B].devices[0])));
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.what.contains("envelope time"))
    );
}
