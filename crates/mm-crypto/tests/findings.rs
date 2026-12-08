//! One test for each of the Architect's remaining findings on the crypto
//! core (the fix pass after pull request #4): each failed on the code
//! before this change. Findings covered elsewhere: a code 1–3 after the
//! device's own delivery (`end_to_end::rejections_before_delivery`), the
//! K3 grant that fails (`arch_attacks::p1_*`), the seal vectors and the
//! compare-only vector mode (`vectors`), and the zeroising and
//! constant-time points (unit tests in mm-core and mm-crypto).

use crate::common;

use common::*;
use mm_core::object::{Seq, SignedObject, Statement};
use mm_core::types::mail::AttachmentRef;
use mm_core::types::mail::MIME_TEXT_PLAIN;
use mm_core::types::{
    AcceptReceipt, Bounce, EvidenceBundle, Grant, KeyBundle, Message, Part, ReceiptRequest,
    RecipientEntry, RejectCode, Stamp, StampKind, SubmissionReceipt, Submit, UserCert,
    UserCertKind, UserRef, Which,
};
use mm_crypto::evidence::{self, Blame, Check, Report, Verdict};
use mm_crypto::keys::MailboxKey;
use mm_crypto::receipt;
use mm_crypto::seal::SealOptions;
use mm_crypto::sig::{self, Signer as _, SigningKey};

const A: usize = 0;
const B: usize = 1;
const OTHER_NODE: usize = 2;

fn world() -> World {
    World::new(1405, 3, 1)
}

fn honest(_: &mut RecipientEntry) {}

fn req(certified: bool) -> ReceiptRequest {
    ReceiptRequest {
        read: true,
        certified_read: certified,
    }
}

fn check(w: &World, file: &EvidenceBundle) -> Report {
    evidence::verify(file, &w.mesh, &w.dir, &w.limits).unwrap()
}

/// A message to B, filed, delivered to device 0 and its K2 released.
fn delivered_message(w: &mut World, certified: bool) -> (Sent, Filed, Delivered, Grant) {
    let sm = w.compose(A, &[B], "finding", req(certified));
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions {
            compress: false,
            certified,
        },
        honest,
    );
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    w.check_grant(&filed, B, 0, &delivered, Which::K2, pred, &g)
        .unwrap();
    (sent, filed, delivered, g)
}

/// An epoch may have two KeyBundles (§12.5). A sender that picks B's
/// second one seals to its key; B's device holds both and opens the
/// message, and the file that names that bundle shows "could open". The
/// device used to take the epoch's one MEK and send an honest code 2 the
/// checker then refuted.
#[test]
fn two_bundles_in_one_epoch_open_on_the_device_and_in_evidence() {
    let mut w = world();
    let mek2 = MailboxKey::generate(&mut w.rng, 1);
    let bundle2 = w.sign_plain(
        &w.users[B].uik,
        KeyBundle {
            epoch: 1,
            suite: 1,
            mek_pk: mek2.public().0.to_vec(),
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 60 * DAY_MS,
        },
    );
    // The sender's directory offers bundle 2 (the test mesh seals to the
    // user's `mek`); B's devices keep bundle 1's key first and hold both.
    let mek1 = std::mem::replace(&mut w.users[B].mek, mek2.clone());
    let sm = w.compose(A, &[B], "second bundle", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    w.users[B].mek = mek1;
    w.users[B].more_meks = vec![mek2];
    let bundle1 = std::mem::replace(&mut w.users[B].bundle, bundle2);
    assert_eq!(w.users[B].held().len(), 2);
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
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    let mut file = w.evidence(A, &sent, &[B], st, vec![]);
    let report = check(&w, &file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.reseal, Check::Passed);
    assert!(r.devices[0].could_open);
    // Naming bundle 1 instead fails: its key id is not the entry's `mek`.
    file.certificates.extend([bundle1.clone()]);
    file.wraps[0].key_bundle = bundle1.oid();
    let report = check(&w, &file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(matches!(r.reseal, Check::Failed(_)));
    assert!(!r.devices[0].could_open);
}

/// Two different AcceptReceipts from B's home node for one mailbox and
/// message are flagged as that node's conflict, in either order, and
/// withhold "could open". The report used to read only the first.
#[test]
fn duplicate_accepts_are_flagged_in_either_order() {
    let mut w = world();
    let (sent, filed, delivered, g) = delivered_message(&mut w, false);
    let mut ab = filed
        .entry
        .accept
        .parse::<AcceptReceipt>(&w.limits)
        .unwrap()
        .body;
    ab.mailbox_seq += 1;
    let home = w.users[B].home;
    let second = w.sign_plain(&w.nodes[home].signing, ab);
    let mb = w.users[B].mailbox;
    let dev = kid_of(&w.users[B].devices[0]);
    for (name, accepts) in [
        ("filed first", [filed.entry.accept.clone(), second.clone()]),
        ("second first", [second.clone(), filed.entry.accept.clone()]),
    ] {
        let mut st: Vec<SignedObject> = accepts.to_vec();
        st.extend([delivered.delivery.object().clone(), g.release.clone()]);
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        assert!(report.recipients_for(&mb).count() >= 1, "{name}");
        assert!(
            report.recipients_for(&mb).all(|r| r.node_conflict),
            "{name}"
        );
        assert!(!report.could_open(&mb, &dev), "{name}");
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.what.contains("two different AcceptReceipts")),
            "{name}"
        );
    }
}

/// Certified mail: the open time is the which-3 release's, and the device
/// must be valid then. A device revoked after its status-2 receipt but
/// before the K3 release gets no certified open time and no "could open".
/// Its validity used to be judged at the K2 release.
#[test]
fn certified_open_needs_a_valid_device_at_the_which_3_release() {
    let mut w = world();
    let (sent, filed, delivered, g2) = delivered_message(&mut w, true);
    let open = w.sign_device(
        &w.users[B].devices[0],
        receipt::certified_open(sent.msg_id, delivered.delivery.oid()),
    );
    let k3 = filed.k3.as_ref().unwrap();
    let g3 = w.release(B, 0, &delivered, Which::K3, k3, open.oid());
    let file = |w: &World, g3: &Grant| {
        w.evidence(
            A,
            &sent,
            &[B],
            vec![
                filed.entry.accept.clone(),
                delivered.delivery.object().clone(),
                g2.release.clone(),
                open.clone(),
                g3.release.clone(),
            ],
            vec![],
        )
    };
    let report = check(&w, &file(&w, &g3));
    let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert_eq!(d.certified_grant, Some(Check::Passed));
    let g3_hlc = g3.release.header(&w.limits).unwrap().hlc;
    assert_eq!(d.certified_open_at, Some(g3_hlc));
    assert!(d.could_open);

    // Revoked between the status-2 receipt and a later K3 release.
    let kid = kid_of(&w.users[B].devices[0]);
    w.dir.revoke(kid, w.tick());
    let late = w.release(B, 0, &delivered, Which::K3, k3, open.oid());
    let report = check(&w, &file(&w, &late));
    let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert_eq!(d.certified_open_at, None);
    assert!(!d.could_open);
}

/// A device that opened twice sends two status-2 receipts; the node's K3
/// release may name either. Every status-2 receipt counts for the K3
/// grant check, not only the first.
#[test]
fn k3_released_against_any_status_2_receipt_counts() {
    for released_against in [0, 1] {
        let mut w = world();
        let (sent, filed, delivered, g2) = delivered_message(&mut w, true);
        let opens: Vec<SignedObject> = (0..2)
            .map(|_| {
                w.sign_device(
                    &w.users[B].devices[0],
                    receipt::certified_open(sent.msg_id, delivered.delivery.oid()),
                )
            })
            .collect();
        let k3 = filed.k3.as_ref().unwrap();
        let g3 = w.release(
            B,
            0,
            &delivered,
            Which::K3,
            k3,
            opens[released_against].oid(),
        );
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g2.release.clone(),
        ];
        st.extend(opens.iter().cloned());
        st.extend([g3.release.clone()]);
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
        assert_eq!(
            d.certified_grant,
            Some(Check::Passed),
            "against receipt {released_against}"
        );
        assert!(d.certified_open_at.is_some(), "against {released_against}");
        assert!(d.could_open, "against {released_against}");
    }
}

/// A second, different Submit for the message is flagged, and a
/// SubmissionReceipt counts only from the node that signed the Envelopes:
/// one re-signed by another allied node lends them nothing. Only the
/// first Submit used to be read, and the receipt's signer went unchecked.
#[test]
fn two_submits_are_flagged_and_a_receipt_from_another_node_does_not_count() {
    let mut w = world();
    let (sent, filed, delivered, g) = delivered_message(&mut w, false);
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    let mut other = sent.submit.parse::<Submit>(&w.limits).unwrap().body;
    other.ttl += 1;
    let second = w.sign_device(&w.users[A].devices[0], other);
    let mut with_second = st.clone();
    with_second.extend([second]);
    let report = check(&w, &w.evidence(A, &sent, &[B], with_second, vec![]));
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.what.contains("two different Submits"))
    );
    // The original pair still carries the chain.
    assert!(report.could_open(&w.users[B].mailbox, &kid_of(&w.users[B].devices[0])));

    let sr = sent
        .submission_receipt
        .parse::<SubmissionReceipt>(&w.limits)
        .unwrap()
        .body;
    let forged = w.sign_plain(&w.nodes[OTHER_NODE].signing, sr);
    let mut file = w.evidence(A, &sent, &[B], st, vec![]);
    let at = file
        .statements
        .iter()
        .position(|s| s.oid() == sent.submission_receipt.oid())
        .unwrap();
    file.statements[at] = forged;
    assert!(evidence::verify(&file, &w.mesh, &w.dir, &w.limits).is_err());
}

/// Bounces are linked to the statements of the same node they contradict:
/// "not collected" (7) against its release for the mailbox, an entry
/// refused (2–6, 8, 12) against its acceptance of that entry, a whole
/// Envelope refused (3, 8, 13 with no mailbox) against any acceptance of
/// it. Each marks the node's conflict and withholds "could open"; the
/// same Bounce from another node contradicts nothing.
#[test]
fn bounces_contradicting_a_release_or_an_acceptance_are_linked() {
    let mut w = world();
    let (sent, filed, delivered, g) = delivered_message(&mut w, false);
    let mb = w.users[B].mailbox;
    let dev = kid_of(&w.users[B].devices[0]);
    let eid = filed.envelope.oid();
    let home = w.users[B].home;
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    for (signer, reason, mailbox, contradicted) in [
        (home, 7, Some(mb), true),
        (home, 5, Some(mb), true),
        (home, 8, None, true),
        (home, 13, None, true),
        (OTHER_NODE, 7, Some(mb), false),
        (home, 1, Some(mb), false),
    ] {
        let bounce = w.sign_plain(
            &w.nodes[signer].signing,
            Bounce {
                msg_id: sent.msg_id,
                eid,
                mailbox,
                reason,
                detail: mm_core::cbor::Map::new(),
            },
        );
        let mut with = st.clone();
        with.extend([bounce]);
        let report = check(&w, &w.evidence(A, &sent, &[B], with, vec![]));
        let case = format!("reason {reason} from node {signer}");
        assert_eq!(report.bounces.len(), 1, "{case}");
        assert_eq!(report.bounces[0].contradicted, contradicted, "{case}");
        let r = report.recipient(&mb).unwrap();
        assert_eq!(r.node_conflict, contradicted, "{case}");
        assert_eq!(report.could_open(&mb, &dev), !contradicted, "{case}");
    }
}

/// A rejection that names a DeliveryReceipt the file does not hold is
/// unsettled (the file lacks a statement only the device signed), not
/// malformed.
#[test]
fn a_rejection_naming_a_delivery_not_in_the_file_is_unsettled() {
    let mut w = world();
    let (sent, filed, delivered, g) = delivered_message(&mut w, false);
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(delivered.delivery.oid()),
        5,
        vec![g.release.clone()],
    );
    let st = vec![filed.entry.accept.clone(), rej, stamp];
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.rejections.len(), 1);
    assert!(
        matches!(r.rejections[0].verdict, Verdict::Unsettled(_)),
        "{:?}",
        r.rejections[0].verdict
    );
}

/// A rejection is weighed against its own device's delivery only. One
/// that names the DeliveryReceipt of another device of the same mailbox is
/// malformed: it used to be weighed with that device's grant, so an
/// unknown code was refuted and a code 4 stood as a dispute on another
/// device's evidence. Found by an automated review of this change.
#[test]
fn a_rejection_naming_another_devices_delivery_is_malformed() {
    let mut w = world();
    let b2 = w.add_user("two-devices", w.users[B].home, 2);
    let sm = w.compose(A, &[b2], "two devices", req(false));
    let sent = w.submit(A, &sm, &[b2], SealOptions::default(), honest);
    let filed = w.file(&sent, b2);
    let d0 = w.deliver(&filed, b2, 0).unwrap();
    let g0 = w.release(b2, 0, &d0, Which::K2, &filed.k2, d0.delivery.oid());
    let d1 = w.deliver(&filed, b2, 1).unwrap();
    let g1 = w.release(b2, 1, &d1, Which::K2, &filed.k2, d1.delivery.oid());
    let kid0 = kid_of(&w.users[b2].devices[0]);
    for (case, device, code, malformed) in [
        (
            "an unknown code naming the other device's delivery",
            0,
            200,
            true,
        ),
        ("a code 4 naming the other device's delivery", 0, 4, true),
        ("an unknown code naming its own delivery", 1, 200, false),
    ] {
        let (rej, stamp) = w.reject(&filed, b2, device, Some(d1.delivery.oid()), code);
        let st = vec![
            filed.entry.accept.clone(),
            d0.delivery.object().clone(),
            g0.release.clone(),
            d1.delivery.object().clone(),
            g1.release.clone(),
            rej,
            stamp,
        ];
        let report = check(&w, &w.evidence(A, &sent, &[b2], st, vec![]));
        let r = report.recipient(&w.users[b2].mailbox).unwrap();
        assert_eq!(r.rejections.len(), 1, "{case}");
        let verdict = &r.rejections[0].verdict;
        if malformed {
            assert!(
                matches!(verdict, Verdict::Malformed(_)),
                "{case}: {verdict:?}"
            );
            let dr = r.devices.iter().find(|d| d.device == kid0).unwrap();
            assert!(dr.could_open, "{case}");
        } else {
            assert_eq!(*verdict, Verdict::Refuted, "{case}");
        }
    }
}

/// The time a rejection is judged at comes from a Stamp of kind 1
/// (receipt) for this message only. A revocation Stamp whose digest is the
/// rejection's bytes, dated before the device's revocation, does not make
/// a revoked device's rejection count; a receipt Stamp of that date does.
/// The lookup used to match the digest and signer alone.
#[test]
fn only_a_receipt_stamp_dates_a_rejection() {
    let mut w = world();
    let sm = w.compose(A, &[B], "stamp kind", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), |e| e.ct1[0] ^= 1);
    let filed = w.file(&sent, B);
    let kid = kid_of(&w.users[B].devices[0]);
    w.dir.revoke(kid, w.tick());
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2);
    let home = w.users[B].home;
    let early = |kind| {
        let st = Statement::new(
            w.mesh,
            w.nodes[home].id(),
            hlc(T0_MS - 1000),
            Seq::None,
            Stamp {
                digest: receipt::digest(&rej.to_bytes()),
                // Set exactly on kind-1 stamps, so each one is well formed.
                msg_id: (kind == StampKind::Receipt).then_some(sent.msg_id),
                mailbox: w.users[B].mailbox,
                kind,
            },
        );
        sig::sign(&w.nodes[home].signing, &st).unwrap()
    };
    for (kind, counted) in [(StampKind::Revocation, false), (StampKind::Receipt, true)] {
        let st = vec![
            filed.entry.accept.clone(),
            rej.clone(),
            stamp.clone(),
            early(kind),
        ];
        let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
        let v = &report.recipient(&w.users[B].mailbox).unwrap().rejections[0].verdict;
        if counted {
            assert_eq!(v, &Verdict::Stands(Blame::Sender), "{kind:?}");
        } else {
            assert!(matches!(v, Verdict::Malformed(_)), "{kind:?}: {v:?}");
        }
    }
}

fn compose_to(w: &World, from: usize, to: Vec<UserRef>) -> SignedObject {
    w.sign_device(&w.users[from].devices[0], message_to(w, from, to))
}

fn message_to(w: &World, from: usize, to: Vec<UserRef>) -> Message {
    let u = &w.users[from];
    Message {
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
    }
}

/// mm-core decoder: a Message's attachments count toward
/// `max_message_bytes` in total (§15), and a total that overflows is
/// refused. Each attachment used to be checked on its own only.
#[test]
fn attachments_count_toward_the_message_limit_in_total() {
    let w = world();
    let max = w.limits.max_message_bytes as u64;
    let att = |size: u64, chunk_size: u64| AttachmentRef {
        name: "a.bin".to_owned(),
        mime: "application/octet-stream".to_owned(),
        size,
        key: [1; 32],
        nonce_prefix: [2; 7],
        chunk_size,
        count: size.div_ceil(chunk_size).max(1),
        root: [3; 32],
        compressed: false,
    };
    let chunk = 64 * 1024;
    for (case, attachments, ok) in [
        ("one at the limit", vec![att(max, chunk)], true),
        (
            "two at the limit",
            vec![att(max / 2, chunk), att(max / 2, chunk)],
            true,
        ),
        (
            "two over the limit",
            vec![att(max / 2 + 1, chunk), att(max / 2, chunk)],
            false,
        ),
        (
            "a total that overflows",
            vec![att(1 << 63, 1 << 40), att(1 << 63, 1 << 40)],
            false,
        ),
    ] {
        let mut msg = message_to(&w, A, vec![w.user_ref(B)]);
        msg.attachments = attachments;
        let sm = w.sign_device(&w.users[A].devices[0], msg);
        assert_eq!(sm.parse::<Message>(&w.limits).is_ok(), ok, "{case}");
    }
}

/// Mailbox ids are unique only per node, so the directory is keyed by
/// (home node, mailbox). Another user holds B's mailbox id on another
/// node: its UIK neither addresses B nor lends a KeyBundle to B's re-seal
/// check, on the device and in the checker alike. Keyed by the mailbox
/// alone, both counted.
#[test]
fn the_directory_is_keyed_by_home_node_and_mailbox() {
    let mut w = world();
    let mb = w.users[B].mailbox;
    let other_uik = SigningKey::generate(&mut w.rng);
    let other_node = w.nodes[OTHER_NODE].id();
    w.dir.set_uik(other_node, mb, other_uik.kid(), 0, u64::MAX);
    let other_cert = w.sign_plain(
        &w.nodes[OTHER_NODE].signing,
        UserCert {
            local: "namesake".to_owned(),
            mailbox: mb,
            uik_pk: other_uik.public_key().to_bytes(),
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    );

    // The Message names B's mailbox at B's node with the namesake's UIK.
    let mut to = w.user_ref(B);
    to.uik = other_uik.kid();
    let sm = compose_to(&w, A, vec![to]);
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    let k2 = w
        .check_grant(&filed, B, 0, &delivered, Which::K2, pred, &g)
        .unwrap();
    let code = w
        .open_mail(&filed, B, 0, &delivered, &k2, None)
        .unwrap_err();
    assert_eq!(code, RejectCode::NotAddressed);
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(pred),
        code as u64,
        vec![g.release.clone()],
    );
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
        rej,
        stamp,
    ];
    let mut file = w.evidence(A, &sent, &[B], st, vec![]);
    file.certificates.extend([other_cert.clone()]);
    let report = check(&w, &file);
    let r = report.recipient(&mb).unwrap();
    assert!(matches!(r.addressed, Check::Failed(_)));
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));

    // A KeyBundle under the namesake's UIK, for a key the sender holds,
    // named for B's wrap: it does not count for (B's node, B's mailbox).
    let x = MailboxKey::generate(&mut w.rng, 1);
    let bundle = w.sign_plain(
        &other_uik,
        KeyBundle {
            epoch: 1,
            suite: 1,
            mek_pk: x.public().0.to_vec(),
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 60 * DAY_MS,
        },
    );
    let real = std::mem::replace(&mut w.users[B].mek, x);
    let sm = w.compose(A, &[B], "namesake bundle", req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let _x = std::mem::replace(&mut w.users[B].mek, real);
    let filed = w.file(&sent, B);
    assert_eq!(w.deliver(&filed, B, 0).unwrap_err(), RejectCode::MekNotHeld);
    let mut file = w.evidence(A, &sent, &[B], vec![filed.entry.accept.clone()], vec![]);
    file.certificates.extend([other_cert, bundle.clone()]);
    file.wraps[0].key_bundle = bundle.oid();
    let report = check(&w, &file);
    assert!(matches!(
        report.recipient(&mb).unwrap().reseal,
        Check::Failed(_)
    ));
}
