//! Design v1.4 rows 18–20, from the Architect's probes of pull request
//! #11. Each test states what the design asks for.
//!
//! Row 18: an embedded ReleaseReceipt is its home node's statement whatever
//! time it claims (probe A and its control). Row 19: the sealer refuses a
//! Message a recipient's decoder would refuse (probe C). Row 20 (probe B) is
//! the node's to build and is ignored here until it does.
//!
//! The last three tests are the Architect's second-look probes of row 18's
//! two date filters (pull request #11 at d83673c): without the which-3
//! filter, or without the which-2 filter, one of them fails.

use crate::common;

use common::*;
use mm_core::object::{Seq, SignedObject, Statement};
use mm_core::types::{
    DeviceCert, ReceiptRequest, RecipientEntry, RejectCode, ReleaseReceipt, Which,
};
use mm_crypto::KemSecretKey;
use mm_crypto::evidence::{self, Blame, Check, Report, Verdict};
use mm_crypto::receipt;
use mm_crypto::seal::SealOptions;
use mm_crypto::sig::{self, Signer as _, SigningKey};

const A: usize = 0;
const B: usize = 1;

fn plain() -> ReceiptRequest {
    ReceiptRequest {
        read: false,
        certified_read: false,
    }
}

fn check(w: &World, file: &mm_core::types::EvidenceBundle) -> Report {
    evidence::verify(file, &w.mesh, &w.dir, &w.limits).unwrap()
}

/// Re-signs `obj`'s body under `key` at `at` (an HLC).
fn resign_release(w: &World, key: &SigningKey, obj: &SignedObject, at: u64) -> SignedObject {
    let body = obj.parse::<ReleaseReceipt>(&w.limits).unwrap().body;
    let st = Statement::new(w.mesh, key.kid(), at, Seq::None, body);
    sig::sign(key, &st).unwrap()
}

/// Probe A. P5 with one change: the second, wrong ReleaseReceipt the node
/// gives the device carries an HLC outside the node's allied window
/// (here: before its admission). The device checks the receipt under its
/// home node's key, as §11.4 says, so it rejects with code 4 and embeds
/// it. Design (§11.5 key 22, v1.3 row 6): two different ReleaseReceipts
/// from the node for one delivery prove its misbehaviour, and the
/// rejection stands against it; "could open" is not printed.
#[test]
fn probe_a_wrong_release_dated_outside_the_nodes_window() {
    let mut w = World::new(1111, 3, 1);
    let home = w.users[B].home;
    let node_key = w.nodes[home].signing.public_key();
    // A real node is allied from its admission on.
    w.dir.ally(node_key, hlc(T0_MS - 10 * DAY_MS), u64::MAX);
    let sm = w.compose(A, &[B], "probe a", plain());
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    // To the origin: the correct grant's receipt.
    let good = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    // To the device: a wrong grant, its receipt dated before admission.
    let mut g = w.release(B, 0, &delivered, Which::K2, &[0x77; 32], pred);
    g.release = resign_release(&w, &w.nodes[home].signing, &g.release, hlc(1_000));
    let res = w.check_grant(&filed, B, 0, &delivered, Which::K2, pred, &g);
    assert_eq!(res.err(), Some(RejectCode::GrantMismatch), "device rejects");
    let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), 4, vec![g.release.clone()]);
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        good.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    eprintln!(
        "probe A: verdict {:?}; could_open {}; grant {:?}",
        r.rejections.first().map(|x| &x.verdict),
        r.devices[0].could_open,
        r.devices[0].grant
    );
    assert_eq!(
        r.rejections[0].verdict,
        Verdict::Stands(Blame::HomeNode),
        "the node's own signature on the wrong receipt is evidence against it"
    );
    assert!(!r.devices[0].could_open, "could open must not be printed");
}

/// Probe A, control: the same wrong receipt dated inside the window
/// stands against the node (P5).
#[test]
fn probe_a_control_wrong_release_dated_inside_the_window() {
    let mut w = World::new(1111, 3, 1);
    let home = w.users[B].home;
    let node_key = w.nodes[home].signing.public_key();
    w.dir.ally(node_key, hlc(T0_MS - 10 * DAY_MS), u64::MAX);
    let sm = w.compose(A, &[B], "probe a", plain());
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let good = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    let g = w.release(B, 0, &delivered, Which::K2, &[0x77; 32], pred);
    let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), 4, vec![g.release.clone()]);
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
    assert!(!r.devices[0].could_open);
}

/// Probe B. Row 11 and a repeated Release. The device's first certificate
/// C1 expires on day 5; a second, C2, with another KEM key, is valid from
/// day 4. The node first releases on day 0, sealing to C1's key (the only
/// one valid then), and signs R1. On day 10 the device repeats Release;
/// the node returns the same grant and signs a second receipt R2 for it
/// (v1.4 does not say whether it may). A file that holds R2 but not R1
/// dates the delivery at day 10, where only C2 is valid, and the honest
/// node's grant "fails".
#[test]
#[ignore = "design v1.4 row 20: the node must sign one ReleaseReceipt per step and repeat it; the node's to build, not the crypto crate's"]
fn probe_b_a_file_without_the_first_release() {
    let mut w = World::new(2222, 3, 1);
    let home = w.users[B].home;
    let d0 = &w.users[B].devices[0];
    let c1 = w.sign_plain(
        &w.users[B].uik,
        DeviceCert {
            device_pk: d0.keys.signing.public_key().to_bytes(),
            kem_pk: d0.keys.kem_public().0.to_vec(),
            name: "device 0".to_owned(),
            primary: true,
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 5 * DAY_MS,
            mailbox: w.users[B].mailbox,
            suite: 1,
        },
    );
    let kem2 = KemSecretKey::generate(&mut w.rng);
    let c2 = w.sign_plain(
        &w.users[B].uik,
        DeviceCert {
            device_pk: w.users[B].devices[0].keys.signing.public_key().to_bytes(),
            kem_pk: kem2.public_key().0.to_vec(),
            name: "device 0".to_owned(),
            primary: true,
            not_before: T0_MS + 4 * DAY_MS,
            not_after: T0_MS + 365 * DAY_MS,
            mailbox: w.users[B].mailbox,
            suite: 1,
        },
    );
    w.users[B].devices[0].cert = c1;
    let sm = w.compose(A, &[B], "probe b", plain());
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    let k2 = w
        .check_grant(&filed, B, 0, &delivered, Which::K2, pred, &g)
        .unwrap();
    w.open_mail(&filed, B, 0, &delivered, &k2, None).unwrap();
    let r1 = g.release.clone();
    let r2 = resign_release(&w, &w.nodes[home].signing, &r1, hlc(T0_MS + 10 * DAY_MS));
    let mk = |rels: Vec<SignedObject>| {
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
        ];
        st.extend(rels);
        let mut f = w.evidence(A, &sent, &[B], st, vec![]);
        f.certificates.push(c2.clone());
        f
    };
    let both = check(&w, &mk(vec![r1.clone(), r2.clone()]));
    let only_r2 = check(&w, &mk(vec![r2.clone()]));
    let g_both = &both.recipient(&w.users[B].mailbox).unwrap().devices[0].grant;
    let g_r2 = &only_r2.recipient(&w.users[B].mailbox).unwrap().devices[0].grant;
    eprintln!("probe B: with R1 and R2: {g_both:?}; with R2 only: {g_r2:?}");
    assert_eq!(g_both, &Check::Passed);
    assert!(
        !g_r2.failed(),
        "a missing node statement must not count as a failed check against the node: {g_r2:?}"
    );
}

/// Probe C, design v1.4 row 19. A Message whose one attachment was
/// compressed: its plaintext `size` is just over `max_message_bytes`, while
/// its ciphertext (what Submit key 20 and the origin count, §11.3 step 9,
/// §15) is far below. Every recipient's decoder refuses it (code 7), and the
/// rejection would stand against the sender, so the sender's own sealer
/// must refuse it first and ask the user to split the message (§11.3 step
/// 1). At exactly `max_message_bytes` it seals.
#[test]
fn probe_c_compressed_attachment_over_the_plaintext_total() {
    use mm_core::types::{AttachmentRef, Message};
    use mm_crypto::CryptoError;
    use mm_crypto::seal::{self, OwnMailbox};
    let mut w = World::new(3333, 3, 1);
    let sm0 = w.compose(A, &[B], "probe c", plain());
    let max = w.limits.max_message_bytes as u64;
    let with_size = |w: &World, size: u64| {
        let mut msg = sm0.parse::<Message>(&w.limits).unwrap().body;
        msg.attachments = vec![AttachmentRef {
            name: "log.txt".to_owned(),
            mime: "text/plain".to_owned(),
            size,
            key: [1; 32],
            nonce_prefix: [2; 7],
            chunk_size: 64 * 1024,
            count: 48,
            root: [3; 32],
            compressed: true,
        }];
        w.sign_device(&w.users[A].devices[0], msg)
    };
    let over = with_size(&w, max + 1);
    let at_max = with_size(&w, max);
    assert!(
        over.parse::<Message>(&w.limits).is_err(),
        "the decoder refuses it"
    );
    assert!(at_max.parse::<Message>(&w.limits).is_ok());
    let (mesh, limits) = (w.mesh, w.limits);
    let recipients = vec![w.recipient(B)];
    let dests = w.destinations();
    let own = OwnMailbox {
        mailbox: w.users[A].mailbox,
        mek: w.users[A].mek.public(),
    };
    let seal = |w: &mut World, sm| {
        seal::seal_message(
            &mut w.rng,
            &mesh,
            sm,
            &recipients,
            &dests,
            &own,
            SealOptions::default(),
            &limits,
        )
    };
    let res = seal(&mut w, &over);
    eprintln!("probe C: sealer result {:?}", res.as_ref().err());
    assert!(
        matches!(res, Err(CryptoError::TooLarge(why)) if why.contains("split the message")),
        "the sender's own crate refuses what every recipient refuses"
    );
    assert_eq!(
        seal::check_own_message(&over, &mesh, &limits).err(),
        res.err()
    );
    assert!(seal(&mut w, &at_max).is_ok(), "at the limit it seals");
    // A Message of another mesh is refused too: the recipient's sender
    // check refuses it with code 7.
    let other = mm_core::ids::MeshId([0x5a; 32]);
    assert_eq!(
        seal::check_own_message(&at_max, &other, &limits),
        Err(CryptoError::WrongMesh)
    );
    // Over the limit before any attachment: the encoded Message itself.
    let tiny = mm_core::params::Limits {
        max_message_bytes: at_max.to_bytes().len() - 1,
        ..limits
    };
    assert!(matches!(
        seal::check_own_message(&at_max, &mesh, &tiny),
        Err(CryptoError::TooLarge(_))
    ));
}

// ---- Row 18's date filters (the Architect's second look at #11) ---------

/// An honest certified message. The device opens it (status 2), then sends
/// a false code-5 rejection embedding both of the node's releases. The
/// node dates its correct which-3 receipt at `k3_at` (inside its window
/// when `None`); its allied window ends at T0 + 1 day.
fn certified_with_k3_at(k3_at: Option<u64>) -> Report {
    let mut w = World::new(5555, 3, 1);
    let home = w.users[B].home;
    let node_key = w.nodes[home].signing.public_key();
    w.dir
        .ally(node_key, hlc(T0_MS - 10 * DAY_MS), hlc(T0_MS + DAY_MS));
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
        |_: &mut RecipientEntry| {},
    );
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g2 = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    let open = w.sign_device(
        &w.users[B].devices[0],
        receipt::certified_open(sent.msg_id, pred),
    );
    let k3_escrow = filed.k3.clone().unwrap();
    let mut g3 = w.release(B, 0, &delivered, Which::K3, &k3_escrow, open.oid());
    if let Some(at) = k3_at {
        g3.release = resign_release(&w, &w.nodes[home].signing, &g3.release, at);
    }
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(pred),
        5,
        vec![g2.release.clone(), g3.release.clone()],
    );
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g2.release.clone(),
        open,
        rej,
        stamp,
    ];
    check(&w, &w.evidence(A, &sent, &[B], st, vec![]))
}

/// Row 18: a which-3 receipt dated outside the node's allied window gives
/// no certified open time, so "could open" is withheld; the problem list
/// names the node's date as the cause, not the device's certificate.
#[test]
fn which3_dated_outside_the_window_gives_no_open_time() {
    let report = certified_with_k3_at(Some(hlc(T0_MS + 2 * DAY_MS)));
    let r = &report.recipients[0];
    let d = &r.devices[0];
    assert_eq!(d.certified_grant, Some(Check::Passed));
    assert_eq!(
        d.certified_open_at, None,
        "an out-of-window receipt gives no time"
    );
    assert!(!d.could_open, "no attested open time, so no could open");
    assert!(
        !matches!(r.rejections[0].verdict, Verdict::Stands(_)),
        "the false rejection must not stand"
    );
    let problems: Vec<&str> = report.problems.iter().map(|p| p.what.as_str()).collect();
    assert!(
        problems.contains(
            &"the home node dated its K3 release outside its allied window, so it gives no open time"
        ),
        "{problems:?}"
    );
    assert!(
        !problems.contains(&"the device was not valid when the home node released K3"),
        "the device's certificate is not the cause: {problems:?}"
    );
}

/// The control: dated inside the window, the receipt gives the open time.
#[test]
fn which3_dated_inside_the_window_gives_the_open_time() {
    let report = certified_with_k3_at(None);
    let r = &report.recipients[0];
    let d = &r.devices[0];
    assert_eq!(d.certified_grant, Some(Check::Passed));
    assert!(d.certified_open_at.is_some());
    assert!(d.could_open);
    assert!(!matches!(r.rejections[0].verdict, Verdict::Stands(_)));
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

/// Probe A's case, asking for the delivery time: the wrong which-2 receipt
/// the device embeds is dated before the node's admission, so it gives no
/// time (row 18), and the delivery time is the correct receipt's.
#[test]
fn delivery_time_ignores_an_out_of_window_release() {
    let mut w = World::new(1111, 3, 1);
    let home = w.users[B].home;
    let node_key = w.nodes[home].signing.public_key();
    w.dir.ally(node_key, hlc(T0_MS - 10 * DAY_MS), u64::MAX);
    let sm = w.compose(A, &[B], "probe a", plain());
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let good = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    let good_at = good.release.header(&w.limits).unwrap().hlc;
    let mut g = w.release(B, 0, &delivered, Which::K2, &[0x77; 32], pred);
    g.release = resign_release(&w, &w.nodes[home].signing, &g.release, hlc(1_000));
    assert_eq!(
        w.check_grant(&filed, B, 0, &delivered, Which::K2, pred, &g)
            .err(),
        Some(RejectCode::GrantMismatch)
    );
    let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), 4, vec![g.release.clone()]);
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        good.release.clone(),
        rej,
        stamp,
    ];
    let report = check(&w, &w.evidence(A, &sent, &[B], st, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    let d = &r.devices[0];
    assert_eq!(d.delivered_at, Some(good_at));
    assert!(d.signer_valid);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}
