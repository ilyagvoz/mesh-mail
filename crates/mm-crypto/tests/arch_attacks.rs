//! Regression tests from the Architect's review of pull request #4: each
//! probe tried to make the device or the evidence checker give a wrong
//! answer, and each now checks the answer the design asks for. The
//! review's probes 2, 3 and 6 showed gaps in the design itself (the MEK
//! epoch label, a destination node framing the sender, the `from`
//! address); design v1.3 and v1.4 closed them: probes 2 and 3 are cases
//! of `verdict_model.rs`, probe 6 is below. Since v1.4 a rejection after
//! delivery embeds the ReleaseReceipts the device was given (ReadReceipt
//! key 22).

use crate::common;

use common::*;
use mm_core::types::mail::MIME_TEXT_PLAIN;
use mm_core::types::{
    AcceptReceipt, DeviceCert, KeyBundle, Message, Part, ReceiptRequest, RecipientEntry,
    RejectCode, UserCert, UserCertKind, UserRef, Which,
};
use mm_crypto::evidence::{self, Blame, Check, Content, Report, Verdict};
use mm_crypto::keys::MailboxKey;
use mm_crypto::seal::SealOptions;
use mm_crypto::sig::{Signer, SigningKey};
use mm_crypto::{KemPublicKey, KemSecretKey, SecureRng, receipt};

const A: usize = 0;
const B: usize = 1;

fn world() -> World {
    World::new(2026, 3, 1)
}
fn honest(_: &mut RecipientEntry) {}
fn req(certified: bool) -> ReceiptRequest {
    ReceiptRequest {
        read: true,
        certified_read: certified,
    }
}
fn check(w: &World, file: &mm_core::types::EvidenceBundle) -> Report {
    evidence::verify(file, &w.mesh, &w.dir, &w.limits).unwrap()
}

/// Probe 1. Certified message, honest node and sender. The device signs
/// its DeliveryReceipt, gets the right K2, never makes the certified open,
/// and sends a false code 5, 4 or 7, embedding the K2 ReleaseReceipt. A
/// code 5 or 7 without the which-3 ReleaseReceipt is malformed (the device
/// cannot reach those checks without K3); a false code 4 with the correct
/// receipt is a dispute. Either way the honest node is not blamed.
#[test]
fn p1_missing_certified_open_blames_nobody() {
    let mut w = world();
    let sm = w.compose(A, &[B], "certified", req(true));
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
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g2 = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    w.check_grant(
        &filed,
        B,
        0,
        &delivered,
        Which::K2,
        delivered.delivery.oid(),
        &g2,
    )
    .unwrap();
    for code in [5u64, 4, 7] {
        let (rej, stamp) = w.reject_with(
            &filed,
            B,
            0,
            Some(delivered.delivery.oid()),
            code,
            vec![g2.release.clone()],
        );
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g2.release.clone(),
            rej,
            stamp,
        ];
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        let r = report.recipient(&w.users[B].mailbox).unwrap();
        assert_eq!(r.reseal, Check::Passed);
        assert_eq!(r.devices[0].grant, Check::Passed);
        assert!(matches!(
            r.devices[0].certified_grant,
            Some(Check::NotChecked(_))
        ));
        assert!(!r.devices[0].could_open);
        let want_malformed = code != 4;
        match &r.rejections[0].verdict {
            Verdict::Malformed(_) => assert!(want_malformed, "code {code}"),
            v => assert_eq!(
                (code, v),
                (4, &Verdict::Stands(Blame::Dispute)),
                "code {code}"
            ),
        }
    }

    // With the certified open but no which-3 ReleaseReceipt: a code 5 is
    // still malformed, and no open time is reported.
    let open = w.sign_device(
        &w.users[B].devices[0],
        receipt::certified_open(sent.msg_id, delivered.delivery.oid()),
    );
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        5,
        vec![g2.release.clone()],
    );
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g2.release.clone(),
        open.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(
        r.devices[0].certified_grant,
        Some(Check::NotChecked(_))
    ));
    assert_eq!(r.devices[0].certified_open_at, None);
    assert!(matches!(r.rejections[0].verdict, Verdict::Malformed(_)));

    // A wrong K3 released: the which-3 grant fails, which is evidence, and
    // the device's code 4 (or a code 5) stands against the node.
    let wrong: [u8; 32] = w.rng.bytes();
    let g3 = w.release(B, 0, &delivered, Which::K3, &wrong, open.oid());
    for code in [4u64, 5] {
        let (rej, stamp) = w.reject_with(
            &filed,
            B,
            0,
            Some(delivered.delivery.oid()),
            code,
            vec![g2.release.clone(), g3.release.clone()],
        );
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g2.release.clone(),
            open.clone(),
            g3.release.clone(),
            rej,
            stamp,
        ];
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        let r = report.recipient(&w.users[B].mailbox).unwrap();
        assert!(
            matches!(r.devices[0].certified_grant, Some(Check::Failed(_))),
            "code {code}"
        );
        assert_eq!(r.devices[0].certified_open_at, None, "code {code}");
        assert_eq!(
            r.rejections[0].verdict,
            Verdict::Stands(Blame::HomeNode),
            "code {code}"
        );
    }
}

/// A plain message whose file holds no K2 ReleaseReceipt at all: a code 5
/// that embeds none is malformed (the device cannot reach check 5 without
/// one), and a code 4 that embeds none is a dispute, never blamed on the
/// node, which is blamed only on positive evidence.
#[test]
fn missing_release_receipt_blames_nobody() {
    let mut w = world();
    let sm = w.compose(A, &[B], "no release", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    for (code, want) in [(5u64, None), (4, Some(Verdict::Stands(Blame::Dispute)))] {
        let (rej, stamp) =
            w.reject_with(&filed, B, 0, Some(delivered.delivery.oid()), code, vec![]);
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            rej,
            stamp,
        ];
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        let r = report.recipient(&w.users[B].mailbox).unwrap();
        assert_eq!(r.reseal, Check::Passed);
        assert!(matches!(r.devices[0].grant, Check::NotChecked(_)));
        assert!(!r.devices[0].could_open, "code {code}");
        match want {
            None => assert!(
                matches!(r.rejections[0].verdict, Verdict::Malformed(_)),
                "code {code}: {:?}",
                r.rejections[0].verdict
            ),
            Some(v) => assert_eq!(r.rejections[0].verdict, v, "code {code}"),
        }
    }
}

fn compose_to(w: &World, from: usize, to: Vec<UserRef>) -> mm_core::object::SignedObject {
    let u = &w.users[from];
    let msg = Message {
        uid: [7; 16],
        from: w.user_ref(from),
        to,
        cc: vec![],
        bcc: None,
        subject: "Hello".to_owned(),
        date: T0_MS,
        in_reply_to: None,
        refs: vec![],
        parts: vec![Part {
            mime: MIME_TEXT_PLAIN.to_owned(),
            content: b"hi".to_vec(),
        }],
        attachments: vec![],
        receipts: req(false),
        device_cert: u.devices[0].cert.clone(),
        user_cert: u.user_cert.clone(),
        resend_of: None,
        expires: None,
    };
    w.sign_device(&u.devices[0], msg)
}

/// A UserCert for B's mailbox with a fresh UIK, signed by node `signer`.
fn extra_user_cert(w: &World, signer: usize, uik: &SigningKey) -> mm_core::object::SignedObject {
    w.sign_plain(
        &w.nodes[signer].signing,
        UserCert {
            local: "user0".to_owned(),
            mailbox: w.users[B].mailbox,
            uik_pk: uik.public_key().to_bytes(),
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    )
}

/// The message to B under `uik`, delivered, opened by B's device, with its
/// result and the sender's file (no extra certificates).
fn addressed_to(
    w: &mut World,
    uik: mm_core::ids::Kid,
) -> (Result<(), RejectCode>, mm_core::types::EvidenceBundle) {
    let mut to = w.user_ref(B);
    to.uik = uik;
    let sm = compose_to(w, A, vec![to]);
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
    let opened = w.open_mail(&filed, B, 0, &delivered, &k2, None).map(|_| ());
    let mut st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    if let Err(code) = opened {
        let (rej, stamp) = w.reject_with(
            &filed,
            B,
            0,
            Some(delivered.delivery.oid()),
            code as u64,
            vec![g.release.clone()],
        );
        st.extend([rej, stamp]);
    }
    let file = w.evidence(A, &sent, &[B], st, vec![]);
    (opened, file)
}

/// Probe 4. The Message names, for B's mailbox, a UIK that is not current
/// for it: (a) one from a UserCert that the sender's own node signed for
/// B's mailbox id; (b) B's earlier UIK, whose time has ended. The device
/// says "not addressed to you" (code 10), and adding that UserCert to the
/// file no longer refutes it.
#[test]
fn p4_another_or_old_usercert_does_not_address_the_recipient() {
    for variant in ["other-node", "old-uik"] {
        let mut w = world();
        let other = SigningKey::generate(&mut w.rng);
        let signer = if variant == "other-node" {
            w.users[A].home
        } else {
            w.users[B].home
        };
        let cert = extra_user_cert(&w, signer, &other);
        if variant == "old-uik" {
            let mb = w.users[B].mailbox;
            let home = w.nodes[w.users[B].home].id();
            w.dir.set_uik(home, mb, other.kid(), 0, 1);
        }
        let (opened, mut file) = addressed_to(&mut w, other.kid());
        assert_eq!(opened, Err(RejectCode::NotAddressed), "{variant}");
        for with_cert in [false, true] {
            if with_cert {
                file.certificates.push(cert.clone());
            }
            let report = check(&w, &file);
            let r = report.recipient(&w.users[B].mailbox).unwrap();
            assert!(
                matches!(r.addressed, Check::Failed(_)),
                "{variant} {with_cert}"
            );
            assert!(!r.devices[0].could_open, "{variant} {with_cert}");
            assert_eq!(
                r.rejections[0].verdict,
                Verdict::Stands(Blame::Sender),
                "{variant} {with_cert}"
            );
        }
    }
}

/// The other side of the rule: a UIK that B's home node certified and that
/// is current at the envelope's time (as B's previous UIK is within its
/// overlap after a rotation) addresses B, on the device and in the
/// checker alike. The device used to accept only the UIK it holds now.
#[test]
fn previous_uik_within_its_overlap_addresses_the_recipient() {
    let mut w = world();
    let previous = SigningKey::generate(&mut w.rng);
    let cert = extra_user_cert(&w, w.users[B].home, &previous);
    let mb = w.users[B].mailbox;
    let home = w.nodes[w.users[B].home].id();
    w.dir.set_uik(home, mb, previous.kid(), 0, u64::MAX);
    let (opened, mut file) = addressed_to(&mut w, previous.kid());
    assert_eq!(opened, Ok(()));
    file.certificates.push(cert);
    let report = check(&w, &file);
    let r = report.recipient(&mb).unwrap();
    assert_eq!(r.addressed, Check::Passed);
    assert!(r.devices[0].could_open);
}

/// Probe 5. The home node signs two ReleaseReceipts for one
/// DeliveryReceipt: the right grant (sent to the origin) and a wrong K2
/// (given to the device). The device sends code 4, embedding the receipt
/// it was given. The verdict does not depend on the order of the
/// statements, and holds even when the node keeps the wrong receipt out of
/// the origin's hands: the embedded copy is evidence.
#[test]
fn p5_conflicting_release_receipts_stand_against_the_node_in_any_order() {
    let mut w = world();
    let sm = w.compose(A, &[B], "equivocate", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let good = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let wrong: [u8; 32] = w.rng.bytes();
    let bad = w.release(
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
            &bad,
        )
        .unwrap_err();
    assert_eq!(code, RejectCode::GrantMismatch);
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        code as u64,
        vec![bad.release.clone()],
    );
    for (name, order) in [
        (
            "good first",
            vec![good.release.clone(), bad.release.clone()],
        ),
        ("bad first", vec![bad.release.clone(), good.release.clone()]),
    ] {
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
        ];
        st.extend(order);
        st.extend([rej.clone(), stamp.clone()]);
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        let r = report.recipient(&w.users[B].mailbox).unwrap();
        assert!(matches!(r.devices[0].grant, Check::Failed(_)), "{name}");
        assert!(!r.devices[0].could_open, "{name}");
        assert_eq!(
            r.rejections[0].verdict,
            Verdict::Stands(Blame::HomeNode),
            "{name}"
        );
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.what.contains("different ReleaseReceipts")),
            "{name}"
        );
    }
    // Only the right ReleaseReceipt in the statements: the wrong one the
    // rejection embeds still proves the node's misbehaviour.
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        good.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
    // A device given junk bytes with the right receipt embeds that receipt:
    // a dispute, never refuted (the single-releaser limit of §11.7).
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        code as u64,
        vec![good.release.clone()],
    );
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        good.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Dispute));
    assert!(!r.devices[0].could_open);
    assert!(r.devices[0].delivered_at.is_some());
}

/// Probe 7. A rejection signed by a device that was revoked before the
/// home node stamped it is listed, not counted.
#[test]
fn p7_rejection_by_a_revoked_device_is_not_counted() {
    let mut w = world();
    let sm = w.compose(A, &[B], "revoked rejecter", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let kid = kid_of(&w.users[B].devices[0]);
    w.dir.revoke(kid, hlc(T0_MS));
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2);
    let mut file = w.evidence(
        A,
        &sent,
        &[B],
        vec![filed.entry.accept.clone(), rej, stamp],
        vec![],
    );
    // A failing re-seal would let a counted code 2 stand against the
    // sender.
    file.wraps[0].rs = [0u8; 32];
    let report = check(&w, &file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(r.reseal, Check::Failed(_)));
    assert!(matches!(r.rejections[0].verdict, Verdict::Malformed(_)));
}

/// Probe 8. Spot checks of strict CBOR decoding.
#[test]
fn p8_cbor_spot_checks() {
    use mm_core::cbor::decode;
    let cases: &[(&str, &[u8], bool)] = &[
        ("uint 5 shortest", &[0x05], true),
        ("uint 5 in 1-byte form", &[0x18, 0x05], false),
        ("uint 24 shortest", &[0x18, 0x18], true),
        ("uint 255 in 2-byte form", &[0x19, 0x00, 0xff], false),
        ("bstr len in non-shortest form", &[0x58, 0x01, 0xaa], false),
        ("indefinite array", &[0x9f, 0x01, 0xff], false),
        ("map keys ascending", &[0xa2, 0x01, 0x00, 0x02, 0x00], true),
        (
            "map keys descending",
            &[0xa2, 0x02, 0x00, 0x01, 0x00],
            false,
        ),
        ("map duplicate key", &[0xa2, 0x01, 0x00, 0x01, 0x00], false),
        ("map negative key", &[0xa1, 0x20, 0x00], false),
        ("map key non-shortest", &[0xa1, 0x18, 0x01, 0x00], false),
        ("false", &[0xf4], true),
        ("true", &[0xf5], true),
        ("null", &[0xf6], true),
        ("undefined", &[0xf7], false),
        ("simple 16", &[0xf0], false),
        ("half float", &[0xf9, 0x3c, 0x00], false),
        ("tag 0", &[0xc0, 0x60], false),
        ("text NFC", &[0x62, 0xc3, 0xa9], true),
        (
            "text not NFC (e + combining acute)",
            &[0x63, 0x65, 0xcc, 0x81],
            false,
        ),
        ("text bad utf8", &[0x61, 0xff], false),
        ("trailing byte", &[0x01, 0x01], false),
        ("negative int", &[0x20], true),
    ];
    for (name, bytes, ok) in cases {
        assert_eq!(decode(bytes, 1024).is_ok(), *ok, "{name}");
    }
    let nest = |d: usize| {
        let mut v = vec![0x81u8; d];
        v.push(0x00);
        v
    };
    assert!(decode(&nest(16), 1024).is_ok());
    assert!(decode(&nest(17), 1024).is_err());
}

/// Probe 9. The sender's own node signs a UserCert for B's mailbox id with
/// a UIK the sender holds; the sender signs a KeyBundle under it for a key
/// it holds and seals B's K1 to that key. Since v1.3 the entry names its
/// MEK by key id: labelled with the forged key, B's device sends code 3
/// ("not held"), which is reported and never refuted; labelled with B's
/// own key, B's device honestly sends code 2. The forged KeyBundle passes
/// the re-seal check in neither case.
#[test]
fn p9_forged_keybundle_does_not_pass_the_reseal() {
    let mut w = world();
    let u_forged = SigningKey::generate(&mut w.rng);
    let x = MailboxKey::generate(&mut w.rng, 1);
    let forged_cert = extra_user_cert(&w, w.users[A].home, &u_forged);
    let forged_bundle = w.sign_plain(
        &u_forged,
        KeyBundle {
            epoch: 1,
            suite: 1,
            mek_pk: x.public().0.to_vec(),
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 60 * DAY_MS,
        },
    );
    // Seal B's K1 to X: swap B's MEK while sealing, then restore it.
    let real_kid = w.users[B].mek.kid();
    let real = std::mem::replace(&mut w.users[B].mek, x);
    let sm = w.compose(A, &[B], "forged bundle", req(false));
    let labelled_x = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), |e| {
        e.mek = real_kid;
    });
    let _x = std::mem::replace(&mut w.users[B].mek, real);

    // Labelled with X's key id: B holds no such MEK (code 3, reported).
    let filed = w.file(&labelled_x, B);
    let code = w.deliver(&filed, B, 0).unwrap_err();
    assert_eq!(code, RejectCode::MekNotHeld);
    let (rej, stamp) = w.reject(&filed, B, 0, None, code as u64);
    let mut file = w.evidence(
        A,
        &labelled_x,
        &[B],
        vec![filed.entry.accept.clone(), rej, stamp],
        vec![],
    );
    file.certificates.push(forged_cert.clone());
    file.certificates.push(forged_bundle.clone());
    file.wraps[0].key_bundle = forged_bundle.oid();
    let report = check(&w, &file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(r.reseal, Check::Failed(_)), "{:?}", r.reseal);
    assert_eq!(r.rejections[0].verdict, Verdict::Reported);
    assert!(!r.devices.iter().any(|d| d.could_open));

    // Labelled with B's own key id but sealed to X: K1 does not open.
    let filed = w.file(&sent, B);
    let code = w.deliver(&filed, B, 0).unwrap_err();
    assert_eq!(code, RejectCode::K1DoesNotOpen);
    let (rej, stamp) = w.reject(&filed, B, 0, None, code as u64);
    let mut file = w.evidence(
        A,
        &sent,
        &[B],
        vec![filed.entry.accept.clone(), rej, stamp],
        vec![],
    );
    let report = check(&w, &file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(r.reseal, Check::Failed(_)));
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));

    file.certificates.push(forged_cert);
    file.certificates.push(forged_bundle.clone());
    file.wraps[0].key_bundle = forged_bundle.oid();
    let report = check(&w, &file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(r.reseal, Check::Failed(_)), "{:?}", r.reseal);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));

    // The same forged bundle is refused even when its UserCert comes from
    // B's own home node, if the directory never held that UIK current.
    let mut w2 = world();
    let u2 = SigningKey::generate(&mut w2.rng);
    let cert2 = extra_user_cert(&w2, w2.users[B].home, &u2);
    let bundle2 = w2.sign_plain(
        &u2,
        KeyBundle {
            epoch: 1,
            suite: 1,
            mek_pk: w2.users[B].mek.public().0.to_vec(),
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 60 * DAY_MS,
        },
    );
    let sm = w2.compose(A, &[B], "uncertified uik", req(false));
    let sent = w2.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w2.file(&sent, B);
    let mut file = w2.evidence(A, &sent, &[B], vec![filed.entry.accept.clone()], vec![]);
    assert_eq!(
        check(&w2, &file)
            .recipient(&w2.users[B].mailbox)
            .unwrap()
            .reseal,
        Check::Passed
    );
    file.certificates.extend([cert2, bundle2.clone()]);
    file.wraps[0].key_bundle = bundle2.oid();
    assert!(matches!(
        check(&w2, &file)
            .recipient(&w2.users[B].mailbox)
            .unwrap()
            .reseal,
        Check::Failed(_)
    ));
}

/// An AcceptReceipt counts only if its signer is its Envelope's
/// destination: another allied node cannot accept for B.
#[test]
fn accept_by_a_node_other_than_the_destination_is_not_counted() {
    let mut w = world();
    let sm = w.compose(A, &[B], "wrong acceptor", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let ab: AcceptReceipt = filed
        .entry
        .accept
        .parse::<AcceptReceipt>(&w.limits)
        .unwrap()
        .body;
    let third = 2;
    assert_ne!(third, w.users[B].home);
    let forged = w.sign_plain(&w.nodes[third].signing, ab);
    let report = check(&w, &w.evidence(A, &sent, &[B], vec![forged], vec![]));
    assert!(report.recipient(&w.users[B].mailbox).is_none());
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.what.contains("not signed by its Envelope's destination"))
    );
}

// Second look at the pull request: the file may hold several DeviceCerts
// for one device key. The checker keeps them all; a device is valid when
// any one is valid under an identity key that counts, and a grant is
// checked against the KEM keys of the certificates valid at the delivery.
// Each case is checked with the extra certificate listed first and last.

/// B's device 0 under another certificate for the same signing key.
fn second_cert(
    w: &World,
    uik: &SigningKey,
    kem_pk: [u8; 32],
    not_before: u64,
    not_after: u64,
) -> mm_core::object::SignedObject {
    let d = &w.users[B].devices[0];
    w.sign_plain(
        uik,
        DeviceCert {
            device_pk: d.keys.signing.public_key().to_bytes(),
            kem_pk: kem_pk.to_vec(),
            name: "device 0".to_owned(),
            primary: true,
            not_before,
            not_after,
            mailbox: w.users[B].mailbox,
            suite: 1,
        },
    )
}

/// The file with `extra` added before and after its own certificates.
fn both_orders(
    file: &mm_core::types::EvidenceBundle,
    extra: &[mm_core::object::SignedObject],
) -> [mm_core::types::EvidenceBundle; 2] {
    let mut first = file.clone();
    first.certificates.splice(0..0, extra.iter().cloned());
    let mut last = file.clone();
    last.certificates.extend(extra.iter().cloned());
    [first, last]
}

/// A junk wrap for B (its `rs` zeroed in the file) and B's honest code 2
/// before delivery.
fn junk_wrap_rejected(w: &mut World, subject: &str) -> mm_core::types::EvidenceBundle {
    let sm = w.compose(A, &[B], subject, req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2);
    let mut file = w.evidence(
        A,
        &sent,
        &[B],
        vec![filed.entry.accept.clone(), rej, stamp],
        vec![],
    );
    file.wraps[0].rs = [0u8; 32];
    file
}

fn assert_code_2_stands(w: &World, file: &mm_core::types::EvidenceBundle, case: &str) {
    let report = check(w, file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(
        matches!(r.reseal, Check::Failed(_)),
        "{case}: {:?}",
        r.reseal
    );
    assert_eq!(r.rejections.len(), 1, "{case}");
    assert_eq!(
        r.rejections[0].verdict,
        Verdict::Stands(Blame::Sender),
        "{case}"
    );
}

/// Probe 10. B's device was certified before, with the same keys, under a
/// certificate that expired before this mail. The sender seals a junk
/// wrap and adds the expired certificate: B's honest code 2 still stands
/// against the sender.
#[test]
fn p10_an_expired_duplicate_devicecert_does_not_void_a_rejection() {
    let mut w = world();
    let kem = w.users[B].devices[0].keys.kem_public().0;
    let old = second_cert(
        &w,
        &w.users[B].uik,
        kem,
        T0_MS - 400 * DAY_MS,
        T0_MS - 35 * DAY_MS,
    );
    let file = junk_wrap_rejected(&mut w, "expired duplicate");
    assert_code_2_stands(&w, &file, "current certificate only");
    for (i, f) in both_orders(&file, &[old]).iter().enumerate() {
        assert_code_2_stands(&w, f, &format!("expired certificate in order {i}"));
    }
}

/// Probe 10b. B rotated its identity key: its device was first certified
/// by the old key (current only long before this mail) and is now
/// certified, with the same device keys, by the current one. The sender
/// adds B's old UserCert and the old DeviceCert: B's honest code 2 still
/// stands against the sender.
#[test]
fn p10b_a_devicecert_under_a_past_identity_key_does_not_void_a_rejection() {
    let mut w = world();
    let uik0 = SigningKey::generate(&mut w.rng);
    let mb = w.users[B].mailbox;
    let old_user = w.sign_plain(
        &w.nodes[w.users[B].home].signing,
        UserCert {
            local: w.users[B].local.clone(),
            mailbox: mb,
            uik_pk: uik0.public_key().to_bytes(),
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    );
    let home = w.nodes[w.users[B].home].id();
    w.dir.set_uik(home, mb, uik0.kid(), 0, 1);
    let kem = w.users[B].devices[0].keys.kem_public().0;
    let old_dev = second_cert(&w, &uik0, kem, T0_MS - 400 * DAY_MS, T0_MS + 365 * DAY_MS);
    let file = junk_wrap_rejected(&mut w, "old identity key");
    for (i, f) in both_orders(&file, &[old_user, old_dev]).iter().enumerate() {
        assert_code_2_stands(&w, f, &format!("old identity key in order {i}"));
    }
}

/// The message to B, delivered to device 0, its K2 released by the home
/// node to `kem` (the device's own KEM key unless a faulty node picks
/// another), and the device's rejection with `code` after delivery.
fn released_then_rejected(
    w: &mut World,
    kem: Option<&KemPublicKey>,
    code: u64,
) -> mm_core::types::EvidenceBundle {
    let sm = w.compose(A, &[B], "released", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = match kem {
        None => w.release(
            B,
            0,
            &delivered,
            Which::K2,
            &filed.k2,
            delivered.delivery.oid(),
        ),
        Some(kem) => {
            let dev = &w.users[B].devices[0];
            // The receipt carries the device's certificate (key 23) while
            // the grant is sealed to `kem`.
            let sealed = mm_crypto::grant::seal_grant(
                &filed.k2,
                &delivered.delivery.body().nonce,
                Which::K2,
                &dev.keys.kid(),
                kem,
                &w.mesh,
                &delivered.delivery.body().msg_id,
            )
            .unwrap();
            let home = w.users[B].home;
            w.grant_from(
                B,
                0,
                &delivered,
                Which::K2,
                sealed,
                delivered.delivery.oid(),
                &w.nodes[home].signing,
            )
        }
    };
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        code,
        vec![g.release.clone()],
    );
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
        rej,
        stamp,
    ];
    w.evidence(A, &sent, &[B], st, vec![])
}

/// Probe 11. B's device holds a second, valid certificate for the same
/// signing key with another KEM key (as a suite change would make). The
/// home node released the right K2 to the key it holds; the device falsely
/// sends code 5. With the other certificate in the file, in either order,
/// the grant still checks and the honest node is not blamed.
#[test]
fn p11_a_second_valid_devicecert_with_another_kem_key_does_not_blame_the_node() {
    let mut w = world();
    let other = KemSecretKey::generate(&mut w.rng);
    let dup = second_cert(
        &w,
        &w.users[B].uik,
        *other.public_key().as_bytes(),
        T0_MS - DAY_MS,
        T0_MS + 365 * DAY_MS,
    );
    let file = released_then_rejected(&mut w, None, 5);
    let mb = w.users[B].mailbox;
    let [first, last] = both_orders(&file, &[dup]);
    for (case, f) in [
        ("one certificate", file),
        ("other KEM key first", first),
        ("other KEM key last", last),
    ] {
        let report = check(&w, &f);
        let r = report.recipient(&mb).unwrap();
        assert_eq!(r.devices[0].grant, Check::Passed, "{case}");
        assert!(r.devices[0].could_open, "{case}");
        assert_eq!(r.rejections[0].verdict, Verdict::Refuted, "{case}");
    }
}

/// The other side of probe 11: a home node that released K2 to the KEM
/// key of a certificate that had expired before the delivery (one the
/// device no longer holds) is blamed for the device's honest code 4, even
/// with that certificate in the file. Only certificates valid at the
/// delivery lend their KEM keys to the grant check.
#[test]
fn a_grant_to_an_expired_certificates_kem_key_stands_against_the_node() {
    let mut w = world();
    let old_kem = KemSecretKey::generate(&mut w.rng);
    let old = second_cert(
        &w,
        &w.users[B].uik,
        *old_kem.public_key().as_bytes(),
        T0_MS - 400 * DAY_MS,
        T0_MS - 35 * DAY_MS,
    );
    let file = released_then_rejected(&mut w, Some(&old_kem.public_key()), 4);
    let mb = w.users[B].mailbox;
    for (i, f) in both_orders(&file, &[old]).iter().enumerate() {
        let report = check(&w, f);
        let r = report.recipient(&mb).unwrap();
        assert!(
            matches!(r.devices[0].grant, Check::Failed(_)),
            "order {i}: {:?}",
            r.devices[0].grant
        );
        assert!(!r.devices[0].could_open, "order {i}");
        assert_eq!(
            r.rejections[0].verdict,
            Verdict::Stands(Blame::HomeNode),
            "order {i}"
        );
    }
}

/// Probe 6 and design v1.3 row 4 / v1.4 row 7: `from` must match the
/// sender's verified records. Its `node` must be the UserCert's signer and
/// its `addr` the UserCert's `local` "@" a name of that node's NodeCert
/// valid at the envelope's time or at the Message's `date` (a rename while
/// the mail waited is accepted). Anything else is code 8, on the device and
/// in the checker, and the rejection stands against the sender.
#[test]
fn p6_from_must_match_the_senders_records() {
    let mut w = world();
    let home = w.nodes[w.users[A].home].id();
    // A name of A's node that ended after the Message's date and before
    // the envelope's time.
    w.dir.name_node(home, "old-name", 0, T0_MS + 500);
    let own = w.user_ref(A);
    let local = w.users[A].local.clone();
    let mut other_name = own.clone();
    other_name.addr = format!("{local}@node1");
    let mut other_node = own.clone();
    other_node.node = w.nodes[1].id();
    let mut renamed = own.clone();
    renamed.addr = format!("{local}@old-name");
    let mut nowhere = own.clone();
    nowhere.addr = format!("{local}@nowhere");
    let mut other_local = own.clone();
    other_local.addr = "ceo@node0".to_owned();
    for (case, from, ok) in [
        ("own address", own, true),
        ("a name valid at the Message's date only", renamed, true),
        ("another node's name", other_name, false),
        ("another node id", other_node, false),
        ("a name never valid", nowhere, false),
        ("another local part", other_local, false),
    ] {
        let u = &w.users[A];
        let msg = Message {
            uid: [7; 16],
            from,
            to: vec![w.user_ref(B)],
            cc: vec![],
            bcc: None,
            subject: "Hello".to_owned(),
            date: T0_MS,
            in_reply_to: None,
            refs: vec![],
            parts: vec![Part {
                mime: MIME_TEXT_PLAIN.to_owned(),
                content: b"hi".to_vec(),
            }],
            attachments: vec![],
            receipts: req(false),
            device_cert: u.devices[0].cert.clone(),
            user_cert: u.user_cert.clone(),
            resend_of: None,
            expires: None,
        };
        let sm = w.sign_device(&u.devices[0], msg);
        let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
        let filed = w.file(&sent, B);
        let delivered = w.deliver(&filed, B, 0).unwrap();
        let pred = delivered.delivery.oid();
        let g = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
        let k2 = w
            .check_grant(&filed, B, 0, &delivered, Which::K2, pred, &g)
            .unwrap();
        let opened = w.open_mail(&filed, B, 0, &delivered, &k2, None).map(|_| ());
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g.release.clone(),
        ];
        if ok {
            assert_eq!(opened, Ok(()), "{case}");
        } else {
            assert_eq!(opened, Err(RejectCode::SenderCertInvalid), "{case}");
            // Shown as unverified from the sender its certificates prove,
            // never from the `from` it claims (§11.4 checks 5 and 7).
            let shown = w
                .rejected_sender(&filed, B, 0, &delivered, &k2)
                .expect("the certificates and signature verify");
            assert_eq!(shown.user.uik_kid(), w.user_ref(A).uik, "{case}");
            assert_eq!(shown.user.cert.body().local, local, "{case}");
            assert_eq!(shown.user.home, home, "{case}");
            let (rej, stamp) = w.reject_with(
                &filed,
                B,
                0,
                Some(pred),
                RejectCode::SenderCertInvalid as u64,
                vec![g.release.clone()],
            );
            st.extend([rej, stamp]);
        }
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        let r = report.recipient(&w.users[B].mailbox).unwrap();
        if ok {
            assert!(matches!(report.content, Content::Verified { .. }), "{case}");
            assert!(r.devices[0].could_open, "{case}");
        } else {
            assert_eq!(
                report.content,
                Content::Failed(RejectCode::SenderCertInvalid),
                "{case}"
            );
            assert_eq!(
                r.rejections[0].verdict,
                Verdict::Stands(Blame::Sender),
                "{case}"
            );
        }
    }
}
