//! Design v1.4 row 34 on the node and the device.
//!
//! (c) A NodeKeys release key that may not be published is refused where
//! the record is checked, so no sender holds a release key it cannot seal a
//! recipient list to, and a release key is read in its record's own suite,
//! never in another. In suite 1 that is a 32-byte X25519 key of small
//! order; with the `suite2` feature, an X-Wing key whose X25519 part has
//! small order too.
//!
//! (a) Mailbox ids are unique only per node: what the device keeps and
//! judges per recipient is keyed by (home node, mailbox), never by the
//! mailbox alone.

use mm_core::types::{NodeKeys, SubmissionReceipt, Submit};
use mm_crypto::KemSecretKey;

use super::super::{release_key_of, sign_with};
use super::*;
use crate::proto::Material;

/// X25519 points of small order, canonical and not (u = 0, u = 1, a point
/// of order 8, u = p + 1, and u = 1 with the top bit set).
fn small_order_points() -> Vec<[u8; 32]> {
    let hex32 = |s: &str| -> [u8; 32] {
        let b: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        b.try_into().unwrap()
    };
    let mut one_top = [0u8; 32];
    one_top[0] = 1;
    one_top[31] = 0x80;
    vec![
        [0; 32],
        hex32("0100000000000000000000000000000000000000000000000000000000000000"),
        hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        one_top,
    ]
}

/// Carol's record as n2 publishes it, with n2's NodeKeys replaced by one
/// n2 signed for `release_pk` in `suite` at `epoch`.
fn carol_with_keys(f: &Fixture, suite: u64, epoch: u64, release_pk: &[u8]) -> Material {
    let remote = f.remote.as_ref().expect("a fixture with n2");
    let mut m = Material::decode(&remote.carol.2).unwrap();
    let n2 = identity("n2", f.mesh);
    let now = now_ms();
    m.node_keys = sign_with(
        &n2.signing,
        &f.mesh,
        now << 16,
        NodeKeys {
            epoch,
            suite,
            handshake_pk: n2.signing.public_key().to_bytes().to_vec(),
            release_pk: release_pk.to_vec(),
            not_before: now - 1000,
            not_after: now + 1_000_000,
            bundle_pk: release_pk.to_vec(),
        },
    )
    .unwrap()
    .to_bytes();
    m
}

fn n2_id(f: &Fixture) -> NodeId {
    identity("n2", f.mesh).id()
}

/// The release key n1 holds for n2, if any: (epoch, key).
fn learned(f: &Fixture) -> Option<(u64, [u8; 32])> {
    f.core()
        .release_keys
        .read()
        .unwrap()
        .get(&n2_id(f))
        .map(|(e, k)| (*e, k.0))
}

/// A device's directory that knows n1 and n2.
fn device_directory(f: &Fixture) -> ClientDirectory {
    let dir = ClientDirectory::new(f.mesh);
    dir.set_nodes(&[node_entry("n1"), node_entry("n2")]);
    dir
}

#[test]
fn a_release_key_of_small_order_is_refused_by_the_node() {
    let f = Fixture::with_remote();
    assert_eq!(learned(&f), None, "n1 has not heard of n2's keys yet");
    for point in small_order_points() {
        let m = carol_with_keys(&f, 1, 5, &point);
        assert!(
            f.core().check_material(&m).is_err(),
            "a record with release key {point:02x?} was accepted"
        );
        assert!(
            f.core()
                .absorb(&[sealed("n2", f.mesh, 7, m.encode())])
                .is_empty(),
            "a record with release key {point:02x?} was passed on"
        );
        assert_eq!(learned(&f), None, "release key {point:02x?} was learned");
    }
    // An honest key in the same record is learned, exactly as given.
    let honest = KemSecretKey::from_bytes(seed("n2 honest release")).public_key();
    let m = carol_with_keys(&f, 1, 5, &honest.0);
    assert_eq!(
        f.core()
            .absorb(&[sealed("n2", f.mesh, 7, m.encode())])
            .len(),
        1
    );
    assert_eq!(learned(&f), Some((5, honest.0)));
}

/// A stored record is read again at start: a small-order key in one stored
/// before the check is not learned then either.
#[test]
fn a_stored_release_key_of_small_order_is_not_learned_at_start() {
    let f = Fixture::with_remote();
    let limits = f.core().limits;
    for point in small_order_points() {
        let m = carol_with_keys(&f, 1, 5, &point);
        assert!(release_key_of(&m.node_keys, &limits).is_none());
    }
    let honest = KemSecretKey::from_bytes(seed("n2 honest release")).public_key();
    let m = carol_with_keys(&f, 1, 5, &honest.0);
    let (node, epoch, key) = release_key_of(&m.node_keys, &limits).unwrap();
    assert_eq!((node, epoch, key.0), (n2_id(&f), 5, honest.0));
}

/// A 32-byte key in a NodeKeys record of suite 2 is not an X25519 key: the
/// node never takes it for n2's suite-1 release key.
#[test]
fn a_release_key_is_read_in_its_records_suite() {
    let f = Fixture::with_remote();
    let honest = KemSecretKey::from_bytes(seed("n2 honest release")).public_key();
    let m = carol_with_keys(&f, 2, 5, &honest.0);
    // Without the suite-2 build the record's other parts still count; with
    // it, the record's suite-2 key is malformed and the record is refused.
    let _ = f.core().absorb(&[sealed("n2", f.mesh, 7, m.encode())]);
    assert_eq!(learned(&f), None);
    assert!(release_key_of(&m.node_keys, &f.core().limits).is_none());
}

#[test]
fn a_device_refuses_a_record_whose_release_key_has_small_order() {
    let f = Fixture::with_remote();
    let dir = device_directory(&f);
    for point in small_order_points() {
        let m = carol_with_keys(&f, 1, 5, &point);
        assert!(
            dir.add(&m.encode()).is_err(),
            "a record with release key {point:02x?} was kept"
        );
    }
    // A key of another suite, even of 32 bytes, is never read as X25519.
    let honest = KemSecretKey::from_bytes(seed("n2 honest release")).public_key();
    assert!(
        dir.add(&carol_with_keys(&f, 2, 5, &honest.0).encode())
            .is_err()
    );
    assert!(dir.records().is_empty());
    let r = dir
        .add(&carol_with_keys(&f, 1, 5, &honest.0).encode())
        .unwrap();
    assert_eq!((r.release_epoch, r.release_pk), (5, honest));
}

/// A mailbox key, too, is read in its KeyBundle's own suite: a 32-byte key
/// in a bundle of another suite (one the format leaves open, like 3) is not
/// an X25519 key this app may seal to. (A suite-2 bundle of 32 bytes is
/// already refused by its format's key length.)
#[test]
fn a_device_reads_a_mailbox_key_in_its_bundles_suite() {
    let f = Fixture::with_remote();
    let dir = device_directory(&f);
    let honest = KemSecretKey::from_bytes(seed("n2 honest release")).public_key();
    let mut m = carol_with_keys(&f, 1, 5, &honest.0);
    let (_, uik) = user_keys("carol");
    let now = now_ms();
    let bundle = |suite| {
        sign_with(
            &uik,
            &f.mesh,
            now << 16,
            mm_core::types::KeyBundle {
                epoch: 2,
                suite,
                mek_pk: KemSecretKey::from_bytes(seed("carol mek 2"))
                    .public_key()
                    .0
                    .to_vec(),
                not_before: now - 1000,
                not_after: now + 1_000_000,
            },
        )
        .unwrap()
        .to_bytes()
    };
    for suite in [2, 3] {
        m.key_bundle = bundle(suite);
        assert!(dir.add(&m.encode()).is_err(), "suite {suite}");
    }
    m.key_bundle = bundle(1);
    assert_eq!(dir.add(&m.encode()).unwrap().mek_epoch, 2);
}

/// With suite 2 built: an X-Wing release key whose X25519 part has small
/// order is refused by the node and by the device; an honest one passes
/// the node's check, but neither takes it for a suite-1 key.
#[cfg(feature = "suite2")]
#[test]
fn a_suite_2_release_key_that_cannot_be_sealed_to_is_refused() {
    use mm_crypto::suite::suite2::XWingSecretKey;
    let f = Fixture::with_remote();
    let dir = device_directory(&f);
    let honest = XWingSecretKey::generate(&mut mm_crypto::OsRng)
        .public_key()
        .as_bytes()
        .to_vec();
    for point in small_order_points() {
        let mut bad = honest.clone();
        let at = bad.len() - 32;
        bad[at..].copy_from_slice(&point);
        let m = carol_with_keys(&f, 2, 5, &bad);
        assert!(f.core().check_material(&m).is_err());
        assert!(
            f.core()
                .absorb(&[sealed("n2", f.mesh, 7, m.encode())])
                .is_empty()
        );
        assert!(dir.add(&m.encode()).is_err());
    }
    let m = carol_with_keys(&f, 2, 5, &honest);
    assert!(f.core().check_material(&m).is_ok());
    assert_eq!(learned(&f), None, "a suite-2 key is not a suite-1 one");
    assert!(dir.add(&m.encode()).is_err(), "this app seals in suite 1");
}

/// Alice's namesake on n2: a user of n2 whose mailbox id is the one Alice
/// has on n1 (mailbox ids are unique only per node), with her record.
fn alice_on_n2(f: &Fixture) -> (Arc<DeviceSecrets>, Material) {
    let n2 = identity("n2", f.mesh);
    let (mailbox, _) = user_keys("alice");
    let secrets = Arc::new(DeviceSecrets {
        address: "alice@n2".into(),
        mailbox,
        home: n2.id(),
        uik: SigningKey::from_seed(&seed("uik alice@n2")),
        device: SigningKey::from_seed(&seed("device alice@n2")),
        device_kem: KemSecretKey::from_bytes(seed("device kem alice@n2")),
        device_name: "the other Alice's phone".into(),
        primary: true,
        meks: vec![MailboxKey {
            epoch: 1,
            secret: KemSecretKey::from_bytes(seed("mek alice@n2")),
        }],
    });
    let (cert, bundle) = secrets.enrolment(&f.mesh, now_ms());
    let user_cert = sign_with(
        &n2.signing,
        &f.mesh,
        now_ms() << 16,
        mm_core::types::UserCert {
            local: "alice".into(),
            mailbox,
            uik_pk: secrets.uik.public_key().to_bytes(),
            prev: None,
            kind: mm_core::types::UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    )
    .unwrap();
    let carol = Material::decode(&f.remote.as_ref().unwrap().carol.2).unwrap();
    let material = Material {
        address: "alice@n2".into(),
        mailbox,
        user_cert: user_cert.to_bytes(),
        device_certs: vec![cert.to_bytes()],
        key_bundle: bundle.to_bytes(),
        node_keys: carol.node_keys,
    };
    (secrets, material)
}

/// A statement signed by a node.
fn node_says<B: mm_core::object::Body>(f: &Fixture, node: &str, body: B) -> Vec<u8> {
    sign_with(
        &identity(node, f.mesh).signing,
        &f.mesh,
        now_ms() << 16,
        body,
    )
    .unwrap()
    .to_bytes()
}

/// A statement signed by a device.
fn device_says<B: mm_core::object::Body>(f: &Fixture, device: &SigningKey, body: B) -> Vec<u8> {
    let st = Statement::new(
        f.mesh,
        device.kid(),
        now_ms() << 16,
        Seq::Device { dseq: 1 },
        body,
    );
    sig::sign(device, &st).unwrap().to_bytes()
}

/// Design v1.4 row 34 (a): the sender's device judges and files each
/// statement for the recipient (home node, mailbox), never the mailbox
/// alone. With Alice on n1 and her namesake on n2 both in Bob's directory,
/// n2 signs for its own Alice; a statement by either Alice's device counts
/// for that Alice's home; and n2 still cannot sign for a mailbox that only
/// n1 holds.
#[test]
fn statements_about_namesakes_count_for_their_own_home() {
    let f = Fixture::with_remote();
    let (n1, n2) = (identity("n1", f.mesh).id(), n2_id(&f));
    let (twin, twin_material) = alice_on_n2(&f);
    let dir = device_directory(&f);
    for m in f.core().lookup(&[]) {
        dir.add(&m).unwrap();
    }
    dir.add(&twin_material.encode()).unwrap();
    let bob = CoreCrypto::new(
        f.bob.secrets.clone(),
        f.bob.secrets.enrolment(&f.mesh, now_ms()).0,
        dir,
        Box::new(mm_client::SystemClock),
    );
    let alice = f.alice.mailbox();
    assert_eq!(twin.mailbox, alice, "namesakes share one mailbox id");

    let accept = |node: &str, mailbox: MailboxId| {
        node_says(
            &f,
            node,
            mm_core::types::AcceptReceipt {
                eid: Oid([1; 32]),
                msg_id: MessageId([7; 32]),
                mailbox,
                wrap_hash: [2; 32],
                origin: n1,
                envelope_hlc: 1,
                mailbox_seq: 1,
            },
        )
    };
    // The statements Bob's device counts so far: a device's receipt is
    // settled by the acceptance it names (design v1.4 row 38).
    let counted = std::cell::RefCell::new(std::collections::BTreeMap::new());
    let info = |bytes: &[u8]| bob.verify_statement(bytes, None, &*counted.borrow());
    let count = |bytes: &[u8]| {
        let oid = mm_client::Oid(
            SignedObject::decode(bytes, &f.core().limits)
                .unwrap()
                .oid()
                .0,
        );
        counted.borrow_mut().insert(oid, bytes.to_vec());
        oid
    };
    let home = |bytes: &[u8]| {
        let i = info(bytes).unwrap();
        (i.home, i.mailbox.map(|m| m.0))
    };
    // Each node signs for its own Alice, and the statement says which.
    assert_eq!(home(&accept("n2", alice)), (Some(n2.0), Some(alice.0)));
    assert_eq!(home(&accept("n1", alice)), (Some(n1.0), Some(alice.0)));
    // A mailbox only n1 holds is not n2's to sign for.
    assert!(info(&accept("n2", f.bob.mailbox())).is_err());
    let release = |node: &str, mailbox: MailboxId| {
        node_says(
            &f,
            node,
            mm_core::types::ReleaseReceipt {
                predecessor: Oid([3; 32]),
                msg_id: MessageId([7; 32]),
                mailbox,
                device: twin.device.kid(),
                wrap_hash: [2; 32],
                grant_hash: [8; 32],
                which: mm_core::types::Which::K2,
                cert: twin.enrolment(&f.mesh, now_ms()).0,
            },
        )
    };
    assert_eq!(home(&release("n2", alice)), (Some(n2.0), Some(alice.0)));
    assert!(info(&release("n2", f.bob.mailbox())).is_err());
    // Bounces: a_bounce_counts_only_for_its_own_list_and_from_its_own_nodes.

    // A device's receipt is about the (home node, mailbox) whose acceptance
    // it names, and counts there as its own user's device.
    let delivery = |device: &SigningKey, accepted_by: &str| {
        let accept = count(&accept(accepted_by, alice));
        device_says(
            &f,
            device,
            DeliveryReceipt {
                msg_id: MessageId([7; 32]),
                accept: Oid(accept.0),
                mailbox: alice,
                wrap_hash: [2; 32],
                nonce: [4; 16],
            },
        )
    };
    let twin_s = delivery(&twin.device, "n2");
    let alice_s = delivery(&f.alice.secrets.device, "n1");
    assert_eq!(home(&twin_s), (Some(n2.0), Some(alice.0)));
    assert_eq!(home(&alice_s), (Some(n1.0), Some(alice.0)));
    // Neither counts for the other's home: each Alice's record lists only
    // her own device.
    for (device, node) in [(&twin.device, "n1"), (&f.alice.secrets.device, "n2")] {
        let not = info(&delivery(device, node)).unwrap_err();
        assert!(not.waits && not.why.contains("not one of"), "{not:?}");
    }
    // So is its read receipt, through its delivery receipt.
    let read = |device: &SigningKey, delivery: &[u8]| {
        let delivery = count(delivery);
        device_says(
            &f,
            device,
            mm_crypto::receipt::displayed(MessageId([7; 32]), Oid([5; 32]), Oid(delivery.0)),
        )
    };
    assert_eq!(
        home(&read(&twin.device, &twin_s)),
        (Some(n2.0), Some(alice.0))
    );
    assert_eq!(
        home(&read(&f.alice.secrets.device, &alice_s)),
        (Some(n1.0), Some(alice.0))
    );
}

/// Row 34 (a) through the real crypto end to end: Alice's device seals to
/// Bob and records his home node with his address; Bob's device opens the
/// mail and records it too; and his read receipt, sealed back to Alice and
/// stamped by the node, is filed under his home node. Each is what the app
/// keys a recipient's receipts by, so a wrong home there would leave every
/// recipient at Sent.
#[test]
fn the_real_crypto_records_each_recipients_home() {
    let f = Fixture::new();
    let n1 = f.core().id();
    let bob = &f.bob.secrets;
    let material = f
        .core()
        .lookup(std::slice::from_ref(&bob.address))
        .pop()
        .unwrap();
    let composed = Composed {
        from: f.alice.secrets.address.clone(),
        to: vec![bob.address.clone()],
        cc: vec![],
        bcc: vec![],
        subject: "hello".into(),
        body: "one message".into(),
        in_reply_to: None,
        read_receipt: true,
        certified_read: false,
        created_ms: now_ms(),
        attachments: Vec::new(),
    };
    let keys = [DirectoryRecord {
        address: bob.address.clone(),
        mailbox: mm_client::MailboxId(bob.mailbox.0),
        material,
    }];
    let variant = f
        .alice
        .crypto
        .seal(&composed, &keys, &mut *f.alice.counter.lock().unwrap())
        .unwrap()
        .remove(0);
    assert_eq!(variant.homes, vec![(bob.address.clone(), n1.0)]);

    // Bob's device opens it.
    let msg_id = variant.msg_id;
    Fixture::submit(f.core(), &f.alice.kid(), &variant.submission);
    let entry = f
        .log(&f.bob.mailbox(), kind::INCOMING)
        .pop()
        .expect("mail filed for Bob");
    let mail = mm_client::IncomingMail {
        msg_id,
        k3_required: false,
        entry,
    };
    let mut counter = f.bob.counter.lock().unwrap();
    let delivery = f.bob.crypto.check_incoming(&mail, &mut *counter).unwrap();
    let grant = Fixture::release(f.core(), &f.bob.kid(), &delivery).unwrap();
    let opened = f
        .bob
        .crypto
        .open_incoming(&mail, &grant, &delivery, &mut *counter)
        .unwrap();
    assert_eq!(opened.homes, vec![(bob.address.clone(), n1.0)]);

    // His read receipt comes back to Alice in a capsule.
    let receipt = f
        .bob
        .crypto
        .read_receipt(&mail, &opened, &delivery, &mut *counter)
        .unwrap();
    drop(counter);
    let capsule = receipt.capsule.expect("a sealed read receipt");
    let stamp = Fixture::send_receipt(f.core(), &f.bob.kid(), &msg_id, &capsule).unwrap();
    let info = f
        .alice
        .crypto
        .open_capsule(
            &msg_id,
            &capsule,
            &stamp,
            &filed_statements(&f, &f.alice.mailbox()),
        )
        .unwrap();
    assert_eq!(
        (info.home, info.mailbox.map(|m| m.0)),
        (Some(n1.0), Some(bob.mailbox.0))
    );
}

/// A Submit counts as the user's own only from a device of the user's own
/// (home node, mailbox): the namesake's device on n2 is a stranger to
/// Alice on n1, though their mailbox ids are one.
#[test]
fn a_namesakes_submit_is_not_taken_for_an_own_device() {
    let f = Fixture::with_remote();
    let (twin, twin_material) = alice_on_n2(&f);
    let dir = device_directory(&f);
    for m in f.core().lookup(&[]) {
        dir.add(&m).unwrap();
    }
    dir.add(&twin_material.encode()).unwrap();
    let alice = CoreCrypto::new(
        f.alice.secrets.clone(),
        f.alice.secrets.enrolment(&f.mesh, now_ms()).0,
        dir,
        Box::new(mm_client::SystemClock),
    );
    let submit = |device: &SigningKey| {
        device_says(
            &f,
            device,
            mm_core::types::Submit {
                msg_id: MessageId([9; 32]),
                dests: vec![identity("n1", f.mesh).id()],
                rcpt_count: 1,
                rcpt_digest: [5; 32],
                size: 1,
                attachments: vec![],
                prio: 1,
                ttl: now_ms() + 1_000_000,
                lists: [6; 32],
            },
        )
    };
    assert!(
        alice
            .verify_statement(&submit(&f.alice.secrets.device), None, &NoStatements)
            .is_ok()
    );
    let err = alice
        .verify_statement(&submit(&twin.device), None, &NoStatements)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("not one of alice@n1's devices that this computer knows"),
        "{err}"
    );
}

/// Row 34 (c) on the node for the other published keys: a KeyBundle or
/// DeviceCert whose KEM key has small order is refused when the node checks
/// a record from another node, and when its own user publishes it, so it
/// never reaches a sender's directory.
#[test]
fn the_node_refuses_small_order_keys_in_certificates() {
    let f = Fixture::with_remote();
    let now = now_ms();
    let point = small_order_points()[2];

    // A record from n2 with Carol's bundle or device key of small order.
    let (_, carol_uik) = user_keys("carol");
    let carol = Material::decode(&f.remote.as_ref().unwrap().carol.2).unwrap();
    let bundle = |uik: &SigningKey, key: &[u8]| {
        sign_with(
            uik,
            &f.mesh,
            now << 16,
            mm_core::types::KeyBundle {
                epoch: 2,
                suite: 1,
                mek_pk: key.to_vec(),
                not_before: now - 1000,
                not_after: now + 1_000_000,
            },
        )
        .unwrap()
    };
    let device_cert = |uik: &SigningKey, mailbox: MailboxId, key: &[u8]| {
        sign_with(
            uik,
            &f.mesh,
            now << 16,
            mm_core::types::DeviceCert {
                device_pk: SigningKey::from_seed(&seed("a device"))
                    .public_key()
                    .to_bytes(),
                kem_pk: key.to_vec(),
                name: "a device".into(),
                primary: false,
                not_before: now - 1000,
                not_after: now + 1_000_000,
                mailbox,
                suite: 1,
            },
        )
        .unwrap()
    };
    let mut m = carol.clone();
    m.key_bundle = bundle(&carol_uik, &point).to_bytes();
    assert!(f.core().check_material(&m).is_err());
    let mut m = carol.clone();
    m.device_certs
        .push(device_cert(&carol_uik, carol.mailbox, &point).to_bytes());
    assert!(f.core().check_material(&m).is_err());
    assert!(f.core().check_material(&carol).is_ok());

    // Alice's own devices publishing to n1: at enrolment, and later with
    // PublishKeys (op 28), where a bundle refused is not stored, so an
    // honest one for the same epoch is new.
    let (_, alice_uik) = user_keys("alice");
    let honest_mek = KemSecretKey::from_bytes(seed("a later mek")).public_key();
    let later = |key: &[u8]| {
        sign_with(
            &alice_uik,
            &f.mesh,
            now << 16,
            mm_core::types::KeyBundle {
                epoch: 3,
                suite: 1,
                mek_pk: key.to_vec(),
                not_before: now - 1000,
                not_after: now + 1_000_000,
            },
        )
        .unwrap()
        .to_bytes()
    };
    let published = f
        .core()
        .publish_keys(
            &f.alice.kid(),
            &Value::map([(
                0,
                Value::Array(vec![
                    Value::bytes(later(&point)),
                    Value::bytes(later(&honest_mek.0)),
                ]),
            )]),
        )
        .unwrap();
    let codes: Vec<u64> = proto::array_at(&published, 0, "results")
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert_eq!(codes, vec![status::UNSUPPORTED_SUITE, status::OK]);
    let honest = KemSecretKey::from_bytes(seed("a device kem")).public_key();
    let cert = device_cert(&alice_uik, f.alice.mailbox(), &honest.0);
    assert!(
        f.core()
            .admit_device(&cert, Some(&bundle(&alice_uik, &point)))
            .is_err()
    );
    let bad_cert = device_cert(&alice_uik, f.alice.mailbox(), &point);
    assert!(f.core().admit_device(&bad_cert, None).is_err());
    assert!(
        f.core()
            .admit_device(&cert, Some(&bundle(&alice_uik, &honest.0)))
            .is_ok()
    );
}

/// A Bounce is about the one Envelope it names: that Envelope's
/// destination node and the recipients the sender listed for it, never the
/// message's other Envelopes (§10.5, §11.4). Bob writes to Alice on n1 and
/// Carol on n2, so his Submission has one list for each node. A
/// bounce that names no mailbox counts for its list's node, signed by that
/// node or by the origin, n1, alone; one that names a mailbox, by its
/// destination alone; and one that names an Envelope Bob's server did not
/// list counts for no one. Until Bob's device counts his server's receipt,
/// which says what went where, a bounce waits.
#[test]
fn a_bounce_counts_only_for_its_own_list_and_from_its_own_nodes() {
    let f = Fixture::with_remote();
    let (n1, n2) = (f.core().id(), n2_id(&f));
    let (carol, carol_mailbox, carol_material) = f.remote.as_ref().unwrap().carol.clone();
    let dir = device_directory(&f);
    for m in f.core().lookup(&[]) {
        dir.add(&m).unwrap();
    }
    let bob = CoreCrypto::new(
        f.bob.secrets.clone(),
        f.bob.secrets.enrolment(&f.mesh, now_ms()).0,
        dir,
        Box::new(mm_client::SystemClock),
    );
    let alice = &f.alice.secrets;
    let keys = [
        DirectoryRecord {
            address: alice.address.clone(),
            mailbox: mm_client::MailboxId(alice.mailbox.0),
            material: f
                .core()
                .lookup(std::slice::from_ref(&alice.address))
                .pop()
                .unwrap(),
        },
        DirectoryRecord {
            address: carol.clone(),
            mailbox: mm_client::MailboxId(carol_mailbox.0),
            material: carol_material,
        },
    ];
    let composed = Composed {
        from: f.bob.secrets.address.clone(),
        to: vec![alice.address.clone(), carol.clone()],
        cc: vec![],
        bcc: vec![],
        subject: "two nodes".into(),
        body: "one list for each".into(),
        in_reply_to: None,
        read_receipt: false,
        certified_read: false,
        created_ms: now_ms(),
        attachments: Vec::new(),
    };
    let variant = bob
        .seal(&composed, &keys, &mut *f.bob.counter.lock().unwrap())
        .unwrap()
        .remove(0);
    let msg_id = MessageId(variant.msg_id.0);
    let bounce = |node: &str, eid: Oid, mailbox: Option<MailboxId>, reason: u64| {
        node_says(
            &f,
            node,
            mm_core::types::Bounce {
                msg_id,
                eid,
                mailbox,
                reason,
                detail: Default::default(),
            },
        )
    };
    // Before his server's receipt has counted here, a bounce waits for it.
    let early = bob
        .verify_statement(&bounce("n2", Oid([1; 32]), None, 13), None, &NoStatements)
        .unwrap_err();
    assert!(early.waits, "{early:?}");

    Fixture::submit(f.core(), &f.bob.kid(), &variant.submission);
    let counted = filed_statements(&f, &f.bob.mailbox());
    // Both of his own statements count on his device, as the app needs.
    for st in counted.values() {
        bob.verify_statement(st, None, &counted).unwrap();
    }
    let receipt = counted
        .values()
        .find_map(|st| {
            SignedObject::decode(st, &f.core().limits)
                .unwrap()
                .parse::<SubmissionReceipt>(&f.core().limits)
                .ok()
        })
        .expect("the SubmissionReceipt is in Bob's log")
        .body;
    let submit = counted
        .values()
        .find_map(|st| {
            SignedObject::decode(st, &f.core().limits)
                .unwrap()
                .parse::<Submit>(&f.core().limits)
                .ok()
        })
        .unwrap()
        .body;
    let eid_for =
        |node: NodeId| receipt.eids[submit.dests.iter().position(|d| *d == node).unwrap()];
    let (to_n1, to_n2) = (eid_for(n1), eid_for(n2));
    let about = |bytes: &[u8]| {
        bob.verify_statement(bytes, None, &counted)
            .map(|i| (i.home, i.mailbox.map(|m| m.0)))
    };
    // n2 bounces its own list, or the origin gives up on it: n2's alone.
    assert_eq!(
        about(&bounce("n2", to_n2, None, 13)),
        Ok((Some(n2.0), None))
    );
    assert_eq!(about(&bounce("n1", to_n2, None, 1)), Ok((Some(n2.0), None)));
    assert_eq!(
        about(&bounce("n1", to_n1, None, 13)),
        Ok((Some(n1.0), None))
    );
    // n2 cannot bounce the list that went to n1, as a whole or one
    // recipient of it.
    for b in [
        bounce("n2", to_n1, None, 13),
        bounce("n2", to_n1, Some(alice.mailbox), 2),
    ] {
        let not = about(&b).unwrap_err();
        assert!(!not.waits && not.why.contains("signed by"), "{not:?}");
    }
    // A recipient's bounce is its destination's, not the origin's.
    let not = about(&bounce("n1", to_n2, Some(carol_mailbox), 2)).unwrap_err();
    assert!(!not.waits, "{not:?}");
    assert_eq!(
        about(&bounce("n2", to_n2, Some(carol_mailbox), 2)),
        Ok((Some(n2.0), Some(carol_mailbox.0)))
    );
    // One naming a mailbox is about that mailbox on its destination: n2's
    // bounce of Bob's mailbox id is about a mailbox on n2, never Bob's.
    assert_eq!(
        about(&bounce("n2", to_n2, Some(f.bob.mailbox()), 2)),
        Ok((Some(n2.0), Some(f.bob.mailbox().0)))
    );
    // An Envelope Bob's server did not list is no part of his message.
    let not = about(&bounce("n2", Oid([1; 32]), None, 13)).unwrap_err();
    assert!(!not.waits && not.why.contains("did not send"), "{not:?}");

    let oid_of =
        |st: &[u8]| mm_client::Oid(SignedObject::decode(st, &f.core().limits).unwrap().oid().0);
    let submit_bytes = counted
        .values()
        .find(|st| SignedObject::decode(st, &f.core().limits).unwrap().t() == ObjectType::Submit)
        .unwrap()
        .clone();
    // His Submit need not count here, only be held: its device may have
    // left his record since. The receipt's signature covers it by its oid.
    let mut no_submit = counted.clone();
    no_submit.remove(&oid_of(&submit_bytes));
    let held = Held(no_submit.clone(), vec![submit_bytes.clone()]);
    assert_eq!(
        bob.verify_statement(&bounce("n2", to_n2, None, 13), None, &held)
            .map(|i| i.home),
        Ok(Some(n2.0))
    );
    let not = bob
        .verify_statement(&bounce("n2", to_n2, None, 13), None, &no_submit)
        .unwrap_err();
    assert!(not.waits, "{not:?}");
    // A receipt that n2 signs, listing the Envelopes the other way round,
    // is not Bob's server's: n2 still cannot bounce n1's list by it, even
    // where a store hands it over in place of the real one.
    let mut forged = counted.clone();
    forged.retain(|_, st| {
        SignedObject::decode(st, &f.core().limits).unwrap().t() != ObjectType::SubmissionReceipt
    });
    let swapped = node_says(
        &f,
        "n2",
        SubmissionReceipt {
            eids: receipt.eids.iter().rev().copied().collect(),
            ..receipt.clone()
        },
    );
    forged.insert(oid_of(&swapped), swapped);
    let not = bob
        .verify_statement(&bounce("n2", to_n1, None, 13), None, &forged)
        .unwrap_err();
    assert!(not.waits, "only Bob's server's receipt settles it: {not:?}");
    // One of Bob's server's receipts that lists more Envelopes than his
    // Submit has destinations says nothing of where one went.
    let mut longer = no_submit;
    longer.retain(|_, st| {
        SignedObject::decode(st, &f.core().limits).unwrap().t() != ObjectType::SubmissionReceipt
    });
    let mut eids = receipt.eids.clone();
    eids.push(Oid([1; 32]));
    let extra = node_says(
        &f,
        "n1",
        SubmissionReceipt {
            eids,
            ..receipt.clone()
        },
    );
    longer.insert(oid_of(&extra), extra);
    longer.insert(oid_of(&submit_bytes), submit_bytes);
    let not = bob
        .verify_statement(&bounce("n2", to_n2, None, 13), None, &longer)
        .unwrap_err();
    assert!(!not.waits && not.why.contains("disagree"), "{not:?}");
}

/// Counted statements, and statements held that do not count.
struct Held(
    std::collections::BTreeMap<mm_client::Oid, Vec<u8>>,
    Vec<Vec<u8>>,
);

impl mm_client::CountedStatements for Held {
    fn statement(&self, oid: &mm_client::Oid) -> Option<Vec<u8>> {
        self.0.statement(oid)
    }

    fn submission_receipts(&self, msg_id: &MessageId) -> Vec<Vec<u8>> {
        self.0.submission_receipts(msg_id)
    }

    fn held_submits(&self, _msg_id: &MessageId) -> Vec<Vec<u8>> {
        self.1.clone()
    }
}
