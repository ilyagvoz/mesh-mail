//! A device key that a second user's record also claims (design v1.4 row
//! 38).
//!
//! A DeviceCert proves no possession of its key: any allied node can
//! publish a user of its own whose certificate carries another user's
//! device key, and can even copy that user's mailbox id, identity key and
//! certificates whole under its own name. Here a rogue allied node, n3,
//! publishes such a copy of Bob. Alice sends to Bob; the receipts Bob's
//! device signs must count for Bob alone, never for the copy, and the copy
//! must not stop them counting. A receipt names its recipient through the
//! statement it names (a DeliveryReceipt its AcceptReceipt, signed by Bob's
//! home node; a ReadReceipt its DeliveryReceipt), and counts only if that
//! recipient's own record lists its key.

use std::collections::BTreeMap;

use mm_client::{CountedStatements, NotCounted};
use mm_core::types::{
    AcceptReceipt, NodeKeys, ReadReceipt, ReadStatus, ReceiptEnvelope, ReceiptItem,
    ReceiptItemKind, Stamp, StampKind, UserCert, UserCertKind,
};
use mm_crypto::{OsRng, receipt};

use super::super::sign_with;
use super::*;

/// How the rogue record copies Bob.
#[derive(Clone, Copy, Debug)]
enum Theft {
    /// A user of n3's own (its own mailbox id and identity key) whose
    /// DeviceCert carries Bob's device key.
    DeviceKey,
    /// Bob whole, under n3's name: his mailbox id, his identity key, his
    /// own DeviceCerts and KeyBundle.
    Everything,
}

/// The record a node `node` publishes for user `local`, copying Bob's
/// record as `copy` says.
fn copied_record(f: &Fixture, node: &str, local: &str, copy: Theft) -> Vec<u8> {
    let bob = &f.bob.secrets;
    let (mailbox, uik_pk) = match copy {
        Theft::Everything => (bob.mailbox, bob.uik.public_key().to_bytes()),
        Theft::DeviceKey => {
            let own = device_secrets(local, node, identity(node, f.mesh).signing.kid());
            (own.mailbox, own.uik.public_key().to_bytes())
        }
    };
    let devices = match copy {
        Theft::Everything => None,
        // n3's own user, enrolled with Bob's device key.
        Theft::DeviceKey => Some(SigningKey::from_seed(&seed("device bob"))),
    };
    rogue_record(f, node, local, mailbox, uik_pk, devices)
}

/// A record node `node` signs for `local`, with Bob's record's node keys
/// re-signed by `node`. With `device`, the user's identity key is
/// `local`'s own and its one DeviceCert carries `device`; without, the
/// record keeps Bob's DeviceCerts and KeyBundle.
fn rogue_record(
    f: &Fixture,
    node: &str,
    local: &str,
    mailbox: MailboxId,
    uik_pk: [u8; 32],
    device: Option<SigningKey>,
) -> Vec<u8> {
    let original = f
        .core()
        .lookup(std::slice::from_ref(&f.bob.secrets.address))
        .pop()
        .expect("n1 publishes Bob's record");
    let mut m = proto::Material::decode(&original).unwrap();
    let signer = identity(node, f.mesh);
    let now = now_ms();
    if let Some(device) = device {
        let own = device_secrets(local, node, signer.signing.kid());
        let thief = DeviceSecrets {
            address: own.address.clone(),
            mailbox,
            home: own.home,
            uik: user_keys(local).1,
            device,
            device_kem: own.device_kem.clone(),
            device_name: own.device_name.clone(),
            primary: true,
            meks: own.meks.clone(),
        };
        assert_eq!(thief.uik.public_key().to_bytes(), uik_pk);
        let (cert, bundle) = thief.enrolment(&f.mesh, now);
        m.device_certs = vec![cert.to_bytes()];
        m.key_bundle = bundle.to_bytes();
    }
    m.address = format!("{local}@{node}");
    m.mailbox = mailbox;
    m.user_cert = sign_with(
        &signer.signing,
        &f.mesh,
        now << 16,
        UserCert {
            local: local.into(),
            mailbox,
            uik_pk,
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    )
    .unwrap()
    .to_bytes();
    let keys = SignedObject::decode(&m.node_keys, &f.core().limits)
        .unwrap()
        .parse::<NodeKeys>(&f.core().limits)
        .unwrap()
        .body;
    m.node_keys = sign_with(&signer.signing, &f.mesh, now << 16, keys)
        .unwrap()
        .to_bytes();
    m.encode()
}

/// Alice's device, with a directory that knows n1, n3 and Bob, and the
/// extra records `extra`, each checked as the device checks any record.
fn alice_with(f: &Fixture, extra: &[Vec<u8>]) -> (CoreCrypto, ClientDirectory) {
    let dir = ClientDirectory::new(f.mesh);
    dir.set_nodes(&[node_entry("n1"), node_entry("n3")]);
    let bob = f
        .core()
        .lookup(std::slice::from_ref(&f.bob.secrets.address))
        .pop()
        .unwrap();
    dir.add(&bob).unwrap();
    for m in extra {
        dir.add(m)
            .expect("the copied record checks like any other: a DeviceCert proves no possession");
    }
    let s = f.alice.secrets.clone();
    let (cert, _) = s.enrolment(&f.mesh, now_ms());
    let crypto = CoreCrypto::new(s, cert, dir.clone(), Box::new(mm_client::SystemClock));
    (crypto, dir)
}

fn oid_of(f: &Fixture, statement: &[u8]) -> mm_client::Oid {
    mm_client::Oid(
        SignedObject::decode(statement, &f.core().limits)
            .unwrap()
            .oid()
            .0,
    )
}

/// What Bob's device signs for one message of Alice's: its DeliveryReceipt
/// (through the real check of the mail), a clear ReadReceipt, and the same
/// ReadReceipt sealed to Alice in a capsule with n1's Stamp; and n1's
/// AcceptReceipt, from Alice's log.
struct Signed {
    msg_id: MessageId,
    accept: Vec<u8>,
    delivery: Vec<u8>,
    read: Vec<u8>,
    capsule: Vec<u8>,
    stamp: Vec<u8>,
}

impl Signed {
    /// The statements Alice's device counts once it counted the acceptance
    /// and, with `delivery`, the DeliveryReceipt.
    fn counted(&self, f: &Fixture, delivery: bool) -> BTreeMap<mm_client::Oid, Vec<u8>> {
        let mut c = BTreeMap::new();
        c.insert(oid_of(f, &self.accept), self.accept.clone());
        if delivery {
            c.insert(oid_of(f, &self.delivery), self.delivery.clone());
        }
        c
    }
}

/// n1's AcceptReceipt of `msg_id`, as filed in Alice's log.
fn acceptance(f: &Fixture, msg_id: &MessageId) -> Vec<u8> {
    filed_statements(f, &f.alice.mailbox())
        .into_values()
        .find(|st| {
            SignedObject::decode(st, &f.core().limits)
                .unwrap()
                .parse::<AcceptReceipt>(&f.core().limits)
                .is_ok_and(|a| a.body.msg_id == *msg_id)
        })
        .expect("n1 filed its acceptance in Alice's log")
}

/// A ReadReceipt `device` signs, naming `delivery`.
fn read_receipt(f: &Fixture, device: &SigningKey, msg_id: MessageId, delivery: &[u8]) -> Vec<u8> {
    let dobj = SignedObject::decode(delivery, &f.core().limits).unwrap();
    signed_read(
        f,
        device,
        receipt::displayed(msg_id, Oid([7; 32]), dobj.oid()),
    )
}

/// `rr` as `device` signs it.
fn signed_read(f: &Fixture, device: &SigningKey, rr: ReadReceipt) -> Vec<u8> {
    sig::sign(
        device,
        &Statement::new(
            f.mesh,
            device.kid(),
            now_ms() << 16,
            Seq::Device { dseq: 99 },
            rr,
        ),
    )
    .unwrap()
    .to_bytes()
}

fn bob_signs(f: &Fixture) -> Signed {
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    let bob = &f.bob.secrets;
    let read = read_receipt(f, &bob.device, msg_id, &delivery);
    let alice = &f.alice.secrets;
    let capsule = receipt::seal_capsule(
        &mut OsRng,
        &alice.current_mek().public(),
        &f.mesh,
        &alice.mailbox,
        &msg_id,
        &SignedObject::decode(&read, &f.core().limits).unwrap(),
    )
    .unwrap();
    let stamp = sign_with(
        &identity("n1", f.mesh).signing,
        &f.mesh,
        now_ms() << 16,
        Stamp {
            digest: receipt::digest(&capsule),
            msg_id: Some(msg_id),
            mailbox: alice.mailbox,
            kind: StampKind::Receipt,
        },
    )
    .unwrap()
    .to_bytes();
    Signed {
        msg_id,
        accept: acceptance(f, &msg_id),
        delivery,
        read,
        capsule,
        stamp,
    }
}

/// Every way Alice's device credits Bob's receipts, each with the
/// recipient (home node, mailbox) it is credited to, or the address the
/// device's name is shown under, or why it does not count.
fn credited(
    crypto: &CoreCrypto,
    dir: &ClientDirectory,
    f: &Fixture,
    s: &Signed,
) -> Vec<(&'static str, Result<String, String>)> {
    let shown = |r: Result<mm_client::StatementInfo, NotCounted>| {
        r.map(|i| {
            assert_eq!(i.device, Some(f.bob.kid().0));
            format!("{:?} {:?}", i.home, i.mailbox)
        })
        .map_err(|e| format!("{e:?}"))
    };
    let capsule = crypto.open_capsule(&s.msg_id, &s.capsule, &s.stamp, &s.counted(f, true));
    let name = match &capsule {
        Ok(i) => {
            crate::client::device_name(dir, &i.home.unwrap(), &i.mailbox.unwrap(), &f.bob.kid().0)
                .map(|(address, _)| address)
                .ok_or_else(|| "no device".to_owned())
        }
        Err(e) => Err(format!("no counted read receipt: {e}")),
    };
    vec![
        (
            "delivery",
            shown(crypto.verify_statement(&s.delivery, None, &s.counted(f, false))),
        ),
        (
            "read",
            shown(crypto.verify_statement(&s.read, None, &s.counted(f, true))),
        ),
        ("capsule", shown(capsule)),
        ("device name", name),
    ]
}

/// What Bob's receipts are credited to: Bob, on n1.
fn bob_s(f: &Fixture, what: &str) -> String {
    if what == "device name" {
        f.bob.secrets.address.clone()
    } else {
        format!(
            "{:?} {:?}",
            Some(f.core().id().0),
            Some(mm_client::MailboxId(f.bob.mailbox().0))
        )
    }
}

/// With Bob's record alone, every receipt is Bob's.
#[test]
fn bob_s_receipts_are_bob_s_without_a_copy() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let (alice, dir) = alice_with(&f, &[]);
    for (what, got) in credited(&alice, &dir, &f, &s) {
        assert_eq!(got, Ok(bob_s(&f, what)), "{what}");
    }
}

/// A rogue allied node's copy of Bob's device key, or of Bob whole, whether
/// its name sorts before or after Bob's and whichever record arrived
/// first: every receipt Bob's device signed still counts for Bob, on n1,
/// and none for the copy.
#[test]
fn a_copied_device_key_neither_steals_nor_blocks_bob_s_receipts() {
    let mut wrong = Vec::new();
    let f = Fixture::new();
    let s = bob_signs(&f);
    for copy in [Theft::DeviceKey, Theft::Everything] {
        for local in ["aa", "zz"] {
            let rogue = copied_record(&f, "n3", local, copy);
            let (alice, dir) = alice_with(&f, std::slice::from_ref(&rogue));
            assert_eq!(dir.records().len(), 2, "the copy is in Alice's directory");
            let (late, late_dir) = alice_with(&f, &[]);
            late_dir.add(&rogue).unwrap();
            for (order, crypto, dir) in [("first", &alice, &dir), ("last", &late, &late_dir)] {
                for (what, got) in credited(crypto, dir, &f, &s) {
                    if got != Ok(bob_s(&f, what)) {
                        wrong.push(format!("{copy:?} {local}@n3 added {order}: {what} {got:?}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Two records of one user (the same home node and mailbox, under two
/// names) are one user: Bob's receipts are still Bob's.
#[test]
fn two_records_of_one_user_are_one_claim() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    // n1 signs a second name, "a-bob", for Bob's own mailbox and keys.
    let alias = copied_record(&f, "n1", "a-bob", Theft::Everything);
    let (alice, dir) = alice_with(&f, &[alias]);
    assert_eq!(dir.records()[0].address, "a-bob@n1");
    for (what, got) in credited(&alice, &dir, &f, &s) {
        if what == "device name" {
            // Either of Bob's names is Bob.
            assert_eq!(got, Ok("a-bob@n1".to_owned()), "{what}");
        } else {
            assert_eq!(got, Ok(bob_s(&f, what)), "{what}");
        }
    }
}

/// A rogue node's own device, enrolled under a copy of Bob's mailbox id,
/// signs receipts that name Bob's mailbox and n1's acceptance: none counts,
/// for Bob or for the copy, since Bob's own record does not list that key.
/// They wait, in case Bob's record later does.
#[test]
fn a_rogue_device_s_receipt_never_counts_for_bob() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let thief = SigningKey::from_seed(&seed("device thief"));
    let rogue = rogue_record(
        &f,
        "n3",
        "aa",
        f.bob.mailbox(),
        user_keys("aa").1.public_key().to_bytes(),
        Some(SigningKey::from_seed(&seed("device thief"))),
    );
    let (alice, _) = alice_with(&f, &[rogue]);
    let accept = SignedObject::decode(&s.accept, &f.core().limits).unwrap();
    let a = accept
        .parse::<AcceptReceipt>(&f.core().limits)
        .unwrap()
        .body;
    let forged = sig::sign(
        &thief,
        &Statement::new(
            f.mesh,
            thief.kid(),
            now_ms() << 16,
            Seq::Device { dseq: 1 },
            DeliveryReceipt {
                msg_id: s.msg_id,
                accept: accept.oid(),
                mailbox: a.mailbox,
                wrap_hash: a.wrap_hash,
                nonce: [9; 16],
            },
        ),
    )
    .unwrap()
    .to_bytes();
    let not = alice
        .verify_statement(&forged, None, &s.counted(&f, false))
        .unwrap_err();
    assert!(not.waits, "{not:?}");
    assert_eq!(
        not.why,
        "the device that signed it is not one of bob@n1's devices that this computer knows"
    );
    assert_eq!(not.msg_id, Some(s.msg_id));
    assert_eq!(not.mailbox, Some(mm_client::MailboxId(f.bob.mailbox().0)));
    // Its read receipt waits for that delivery receipt, which never counts.
    let read = read_receipt(&f, &thief, s.msg_id, &forged);
    let not = alice
        .verify_statement(&read, None, &s.counted(&f, false))
        .unwrap_err();
    assert!(not.waits && not.why.contains("delivery receipt"), "{not:?}");
}

/// A receipt waits for the statement it names: a DeliveryReceipt for its
/// acceptance, a ReadReceipt for its DeliveryReceipt. Meanwhile it is
/// about no recipient. Once those count, it counts.
#[test]
fn a_receipt_waits_for_the_statement_it_names() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let (alice, _) = alice_with(&f, &[]);
    let none: BTreeMap<mm_client::Oid, Vec<u8>> = BTreeMap::new();
    let not = alice
        .verify_statement(&s.delivery, None, &none)
        .unwrap_err();
    assert!(not.waits && not.why.contains("acceptance"), "{not:?}");
    // Kept under its message; the mailbox it claims is unchecked until the
    // acceptance settles it, so it is about no recipient yet.
    assert_eq!(
        (not.msg_id, not.kind.clone(), not.mailbox, not.home),
        (
            Some(s.msg_id),
            Some(mm_client::StatementKind::Delivery),
            None,
            None
        )
    );
    assert!(
        alice
            .verify_statement(&s.delivery, None, &s.counted(&f, false))
            .is_ok()
    );
    for read in [
        alice.verify_statement(&s.read, None, &s.counted(&f, false)),
        alice.open_capsule(&s.msg_id, &s.capsule, &s.stamp, &s.counted(&f, false)),
    ] {
        let not = read.unwrap_err();
        assert!(not.waits && not.why.contains("delivery receipt"), "{not:?}");
        assert_eq!(not.msg_id, Some(s.msg_id));
    }
    assert!(
        alice
            .verify_statement(&s.read, None, &s.counted(&f, true))
            .is_ok()
    );
}

/// A receipt from a device of Bob's that Alice's directory does not list
/// yet waits, and counts once Bob's newer record arrives; the directory's
/// generation says it changed.
#[test]
fn a_new_device_s_receipt_counts_once_its_record_arrives() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let (alice, dir) = alice_with(&f, &[]);
    let phone = bob_s_second_device(&f);
    let delivery = device_delivery(&f, &phone.device, &s);
    let not = alice
        .verify_statement(&delivery, None, &s.counted(&f, false))
        .unwrap_err();
    assert!(not.waits && not.why.contains("bob@n1"), "{not:?}");
    about_bob(&f, &not);
    // The phone's read, naming that delivery as if it had counted (as one
    // does before a device is dropped from a record): settled through it
    // to Bob, it waits as his.
    let mut counted = s.counted(&f, false);
    counted.insert(oid_of(&f, &delivery), delivery.clone());
    let read = read_receipt(&f, &phone.device, s.msg_id, &delivery);
    let not = alice.verify_statement(&read, None, &counted).unwrap_err();
    assert!(not.waits && not.why.contains("bob@n1"), "{not:?}");
    about_bob(&f, &not);
    let before = dir.generation();
    let newer = f
        .core()
        .lookup(std::slice::from_ref(&f.bob.secrets.address))
        .pop()
        .unwrap();
    dir.add(&newer).unwrap();
    assert!(dir.generation() > before);
    let info = alice
        .verify_statement(&delivery, None, &s.counted(&f, false))
        .unwrap();
    assert_eq!(info.device, Some(phone.device.kid().0));
    assert_eq!(info.mailbox, Some(mm_client::MailboxId(f.bob.mailbox().0)));
    // The same record again changes nothing.
    let now = dir.generation();
    dir.add(&newer).unwrap();
    assert_eq!(dir.generation(), now);
}

/// What never counts is refused for good, not kept waiting: a bad
/// signature, and a ReadReceipt that names another device's
/// DeliveryReceipt. A bad signature on a receipt whose recipient is
/// settled is shown as that recipient's.
#[test]
fn bad_receipts_are_refused_for_good() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let (alice, _) = alice_with(&f, &[]);
    let mut bad = s.delivery.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let not = alice
        .verify_statement(&bad, None, &s.counted(&f, false))
        .unwrap_err();
    assert!(!not.waits, "{not:?}");
    about_bob(&f, &not);
    let mut bad = s.read.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let not = alice
        .verify_statement(&bad, None, &s.counted(&f, true))
        .unwrap_err();
    assert!(!not.waits, "{not:?}");
    about_bob(&f, &not);
    // The same, sealed to Alice in a capsule.
    let capsule = receipt::seal_capsule(
        &mut OsRng,
        &f.alice.secrets.current_mek().public(),
        &f.mesh,
        &f.alice.secrets.mailbox,
        &s.msg_id,
        &SignedObject::decode(&bad, &f.core().limits).unwrap(),
    )
    .unwrap();
    let not = alice
        .open_capsule(&s.msg_id, &capsule, &s.stamp, &s.counted(&f, true))
        .unwrap_err();
    assert!(!not.waits, "{not:?}");
    about_bob(&f, &not);
    // Bob's phone names his laptop's DeliveryReceipt.
    let phone = bob_s_second_device(&f);
    let (alice, _) = alice_with(&f, &[]);
    let read = read_receipt(&f, &phone.device, s.msg_id, &s.delivery);
    let not = alice
        .verify_statement(&read, None, &s.counted(&f, true))
        .unwrap_err();
    assert!(
        !not.waits && not.why.contains("another device's"),
        "{not:?}"
    );
    // A receipt of display that names the acceptance but no delivery
    // receipt: only a rejection before delivery may (design §11.5).
    let accept = Some(
        SignedObject::decode(&s.accept, &f.core().limits)
            .unwrap()
            .oid(),
    );
    let delivery = Some(
        SignedObject::decode(&s.delivery, &f.core().limits)
            .unwrap()
            .oid(),
    );
    let bob = &f.bob.secrets.device;
    let body = |delivery, status, accept| ReadReceipt {
        msg_id: s.msg_id,
        message: Some(Oid([7; 32])),
        delivery,
        status,
        reason: (status == ReadStatus::Rejected).then_some(5),
        accept,
        releases: None,
    };
    let no_delivery = signed_read(&f, bob, body(None, ReadStatus::Displayed, accept));
    let not = alice
        .verify_statement(&no_delivery, None, &s.counted(&f, true))
        .unwrap_err();
    assert!(
        !not.waits && not.why.contains("delivery receipt"),
        "{not:?}"
    );
    // A rejection after delivery whose acceptance is not its delivery
    // receipt's.
    let crossed = signed_read(
        &f,
        bob,
        body(delivery, ReadStatus::Rejected, Some(Oid([3; 32]))),
    );
    let not = alice
        .verify_statement(&crossed, None, &s.counted(&f, true))
        .unwrap_err();
    assert!(
        !not.waits && not.why.contains("another acceptance"),
        "{not:?}"
    );
    // A refusal sealed to Alice in a capsule, as only a receipt of display
    // is: it does not count as a read.
    let refusal = signed_read(&f, bob, body(delivery, ReadStatus::Rejected, accept));
    let capsule = receipt::seal_capsule(
        &mut OsRng,
        &f.alice.secrets.current_mek().public(),
        &f.mesh,
        &f.alice.secrets.mailbox,
        &s.msg_id,
        &SignedObject::decode(&refusal, &f.core().limits).unwrap(),
    )
    .unwrap();
    let not = alice
        .open_capsule(&s.msg_id, &capsule, &s.stamp, &s.counted(&f, true))
        .unwrap_err();
    assert!(!not.waits && not.why.contains("another receipt"), "{not:?}");
    // The control: a rejection before delivery counts through the
    // acceptance it names, and one after through its delivery receipt.
    for ok in [
        body(None, ReadStatus::Rejected, accept),
        body(delivery, ReadStatus::Rejected, accept),
    ] {
        let rr = signed_read(&f, bob, ok);
        alice
            .verify_statement(&rr, None, &s.counted(&f, true))
            .unwrap();
    }
}

/// Whom a receipt that fails once its recipient is settled is about: Bob
/// on n1, the recipient of the acceptance it names, so the app shows why
/// it does not count on Bob's line alone, never on a namesake's on another
/// node (design v1.4 row 38).
fn about_bob(f: &Fixture, not: &NotCounted) {
    assert_eq!(
        (not.home, not.mailbox),
        (
            Some(identity("n1", f.mesh).signing.kid().0),
            Some(mm_client::MailboxId(f.bob.mailbox().0)),
        ),
        "{not:?}"
    );
}

/// A Stamp that n9, a server not known as allied, signs for `of`.
fn n9_stamp(f: &Fixture, msg_id: MessageId, of: &[u8]) -> Vec<u8> {
    sign_with(
        &identity("n9", f.mesh).signing,
        &f.mesh,
        now_ms() << 16,
        Stamp {
            digest: receipt::digest(of),
            msg_id: Some(msg_id),
            mailbox: f.alice.secrets.mailbox,
            kind: StampKind::Receipt,
        },
    )
    .unwrap()
    .to_bytes()
}

/// What a server signs about a mailbox waits, rather than being refused,
/// while the directory knows only a copy of that mailbox on another
/// server, and says meanwhile whom it is about; it counts once Bob's own
/// record arrives. A Stamp by a server not known as allied waits too
/// (design v1.4 row 38).
#[test]
fn what_the_directory_may_settle_later_waits() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let dir = ClientDirectory::new(f.mesh);
    dir.set_nodes(&[node_entry("n1"), node_entry("n3")]);
    dir.add(&copied_record(&f, "n3", "aa", Theft::Everything))
        .unwrap();
    let me = f.alice.secrets.clone();
    let (cert, _) = me.enrolment(&f.mesh, now_ms());
    let alice = CoreCrypto::new(me, cert, dir.clone(), Box::new(mm_client::SystemClock));
    let none: BTreeMap<mm_client::Oid, Vec<u8>> = BTreeMap::new();
    let not = alice.verify_statement(&s.accept, None, &none).unwrap_err();
    assert!(not.waits, "{not:?}");
    assert_eq!(
        (not.msg_id, not.kind.clone(), not.mailbox, not.home),
        (
            Some(s.msg_id),
            Some(mm_client::StatementKind::Accept),
            Some(mm_client::MailboxId(f.bob.mailbox().0)),
            Some(identity("n1", f.mesh).signing.kid().0),
        )
    );
    let bob = f
        .core()
        .lookup(std::slice::from_ref(&f.bob.secrets.address))
        .pop()
        .unwrap();
    dir.add(&bob).unwrap();
    alice.verify_statement(&s.accept, None, &none).unwrap();

    // The Stamp is checked once the receipt's recipient is settled: it
    // waits as Bob's, beside a whole copy of him on n3.
    let stamp = n9_stamp(&f, s.msg_id, &s.capsule);
    let not = alice
        .open_capsule(&s.msg_id, &s.capsule, &stamp, &s.counted(&f, true))
        .unwrap_err();
    assert!(not.waits && not.why.contains("not allied"), "{not:?}");
    about_bob(&f, &not);
    for (statement, delivery) in [(&s.delivery, false), (&s.read, true)] {
        let stamp = n9_stamp(&f, s.msg_id, statement);
        let not = alice
            .verify_statement(statement, Some(&stamp), &s.counted(&f, delivery))
            .unwrap_err();
        assert!(not.waits && not.why.contains("not allied"), "{not:?}");
        about_bob(&f, &not);
    }

    // n9 becomes allied: a change of trust is a change of the directory,
    // which is what has the app check its waiting receipts again, and
    // they count.
    let before = dir.generation();
    dir.set_nodes(&[node_entry("n1"), node_entry("n3"), node_entry("n9")]);
    assert_ne!(dir.generation(), before, "a trust change must be seen");
    alice
        .open_capsule(&s.msg_id, &s.capsule, &stamp, &s.counted(&f, true))
        .unwrap();
    for (statement, delivery) in [(&s.delivery, false), (&s.read, true)] {
        let stamp = n9_stamp(&f, s.msg_id, statement);
        alice
            .verify_statement(statement, Some(&stamp), &s.counted(&f, delivery))
            .unwrap();
    }
    let before = dir.generation();
    dir.set_nodes(&[node_entry("n9"), node_entry("n3"), node_entry("n1")]);
    assert_eq!(dir.generation(), before, "the same allies are no change");
}

/// A receipt from Bob's device waits, rather than being refused, while
/// Alice's directory has no record of Bob at all; it is Bob's meanwhile,
/// and counts once his record arrives (design v1.4 row 38).
#[test]
fn a_receipt_waits_for_its_user_s_record() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let dir = ClientDirectory::new(f.mesh);
    dir.set_nodes(&[node_entry("n1")]);
    let me = f.alice.secrets.clone();
    let (cert, _) = me.enrolment(&f.mesh, now_ms());
    let alice = CoreCrypto::new(me, cert, dir.clone(), Box::new(mm_client::SystemClock));
    let none: BTreeMap<mm_client::Oid, Vec<u8>> = BTreeMap::new();
    alice.verify_statement(&s.accept, None, &none).unwrap();
    let not = alice
        .verify_statement(&s.delivery, None, &s.counted(&f, false))
        .unwrap_err();
    assert!(
        not.waits && not.why.contains("does not have that person's keys"),
        "{not:?}"
    );
    about_bob(&f, &not);
    let before = dir.generation();
    let bob = f
        .core()
        .lookup(std::slice::from_ref(&f.bob.secrets.address))
        .pop()
        .unwrap();
    dir.add(&bob).unwrap();
    assert_ne!(dir.generation(), before);
    let info = alice
        .verify_statement(&s.delivery, None, &s.counted(&f, false))
        .unwrap();
    assert_eq!(
        (info.home, info.mailbox),
        (
            Some(identity("n1", f.mesh).signing.kid().0),
            Some(mm_client::MailboxId(f.bob.mailbox().0)),
        )
    );
}

/// A DeliveryReceipt counts only through the acceptance it names, and only
/// if it agrees with it: the same mailbox and message, and the very
/// statement its oid names. Each way it can disagree is refused for good,
/// with a whole copy of Bob on n3 that would take the receipt if one
/// slipped through.
#[test]
fn a_receipt_must_agree_with_the_acceptance_it_names() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let l = &f.core().limits;
    let accept = SignedObject::decode(&s.accept, l).unwrap();
    let a = accept.parse::<AcceptReceipt>(l).unwrap().body;
    let bob = &f.bob.secrets;
    let delivery = |msg_id, accept, mailbox| {
        sig::sign(
            &bob.device,
            &Statement::new(
                f.mesh,
                bob.device.kid(),
                now_ms() << 16,
                Seq::Device { dseq: 9 },
                DeliveryReceipt {
                    msg_id,
                    accept,
                    mailbox,
                    wrap_hash: a.wrap_hash,
                    nonce: [5; 16],
                },
            ),
        )
        .unwrap()
        .to_bytes()
    };
    let copy = copied_record(&f, "n3", "aa", Theft::Everything);
    let (alice, _) = alice_with(&f, &[copy]);
    // Each is refused for good, and, disagreeing with what it names, is
    // settled to no recipient: it goes on no one's line.
    let refused = |r: Result<mm_client::StatementInfo, NotCounted>| {
        let not = r.unwrap_err();
        assert!(!not.waits, "{not:?}");
        assert_eq!((not.mailbox, not.home), (None, None), "{not:?}");
        not.why
    };

    // Bob's device names his acceptance but another mailbox.
    let other_mailbox = delivery(s.msg_id, accept.oid(), f.alice.secrets.mailbox);
    let why = refused(alice.verify_statement(&other_mailbox, None, &s.counted(&f, false)));
    assert!(why.contains("another mailbox"), "{why}");

    // It names the acceptance of another message to Bob.
    let second = f.send();
    let accept2 = acceptance(&f, &second);
    let mut counted = s.counted(&f, false);
    counted.insert(oid_of(&f, &accept2), accept2.clone());
    let named = SignedObject::decode(&accept2, l).unwrap().oid();
    let other_message = delivery(s.msg_id, named, a.mailbox);
    refused(alice.verify_statement(&other_message, None, &counted));

    // What this device holds under the oid it names is n3's acceptance of
    // the same message, for its copy of Bob.
    let n3 = sign_with(
        &identity("n3", f.mesh).signing,
        &f.mesh,
        now_ms() << 16,
        a.clone(),
    )
    .unwrap()
    .to_bytes();
    let mut lying = BTreeMap::new();
    lying.insert(oid_of(&f, &s.accept), n3);
    refused(alice.verify_statement(&s.delivery, None, &lying));
    // The control: with the real acceptance it counts for Bob.
    assert!(
        alice
            .verify_statement(&s.delivery, None, &s.counted(&f, false))
            .is_ok()
    );
}

/// Bob's second device, "bob's phone", admitted to n1.
fn bob_s_second_device(f: &Fixture) -> DeviceSecrets {
    let bob = &f.bob.secrets;
    let phone = DeviceSecrets {
        address: bob.address.clone(),
        mailbox: bob.mailbox,
        home: bob.home,
        uik: SigningKey::from_seed(&bob.uik.to_seed()),
        device: SigningKey::from_seed(&seed("device bob phone")),
        device_kem: KemSecretKey::from_bytes(seed("device kem bob phone")),
        device_name: "bob's phone".into(),
        primary: false,
        meks: bob.meks.clone(),
    };
    let (cert, _) = phone.enrolment(&f.mesh, now_ms());
    f.core().admit_device(&cert, None).unwrap();
    phone
}

/// A DeliveryReceipt `device` signs for the message `s` is about.
fn device_delivery(f: &Fixture, device: &SigningKey, s: &Signed) -> Vec<u8> {
    let accept = SignedObject::decode(&s.accept, &f.core().limits).unwrap();
    let a = accept
        .parse::<AcceptReceipt>(&f.core().limits)
        .unwrap()
        .body;
    sig::sign(
        device,
        &Statement::new(
            f.mesh,
            device.kid(),
            now_ms() << 16,
            Seq::Device { dseq: 1 },
            DeliveryReceipt {
                msg_id: s.msg_id,
                accept: accept.oid(),
                mailbox: a.mailbox,
                wrap_hash: a.wrap_hash,
                nonce: [5; 16],
            },
        ),
    )
    .unwrap()
    .to_bytes()
}

/// Counted statements are looked up by `oid` alone: a map holding the
/// wrong bytes under an `oid` settles nothing.
#[test]
fn a_named_statement_must_be_the_one_its_oid_names() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let (alice, _) = alice_with(&f, &[]);
    let mut lying = BTreeMap::new();
    lying.insert(oid_of(&f, &s.accept), s.delivery.clone());
    assert!(lying.statement(&oid_of(&f, &s.accept)).is_some());
    let not = alice
        .verify_statement(&s.delivery, None, &lying)
        .unwrap_err();
    assert!(!not.waits, "{not:?}");
}

/// Bob's device checks, opens and reads the message `msg_id` filed for him,
/// as the app does: its DeliveryReceipt goes out with its Release, its read
/// receipt sealed to Alice with SendReceipt. Both reach Alice's log.
fn bob_reads(f: &Fixture, msg_id: MessageId) {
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
    let receipt = f
        .bob
        .crypto
        .read_receipt(&mail, &opened, &delivery, &mut *counter)
        .unwrap();
    let capsule = receipt.capsule.expect("a sealed read receipt");
    Fixture::send_receipt(f.core(), &f.bob.kid(), &msg_id, &capsule).unwrap();
}

fn draft_to(address: &str) -> mm_client::Draft {
    mm_client::Draft {
        to: address.to_owned(),
        subject: "hello".into(),
        body: "one message".into(),
        read_receipt: true,
        ..mm_client::Draft::default()
    }
}

/// Through the real app: Bob's node takes in a rogue allied node's user
/// that carries Bob's device key, and serves it to Alice's app with Bob's.
/// Bob's delivery and read receipts still count for Bob: the app shows his
/// mail read, with nothing it does not count.
#[test]
fn the_real_app_counts_bob_s_receipts_beside_a_copy_of_his_key() {
    let f = Fixture::with_remote();
    let rogue = copied_record(&f, "n2", "aa", Theft::DeviceKey);
    assert_eq!(
        f.core().absorb(&[sealed("n2", f.mesh, 1, rogue)]).len(),
        1,
        "n1 takes the copy in"
    );
    let tmp = tempfile::tempdir().unwrap();
    let (mut alice, dir) = real_client_with(&f, tmp.path(), std::time::Duration::from_secs(3600));
    alice.sync_now().unwrap();
    assert!(dir.record("aa@n2").is_some(), "Alice's app holds the copy");
    let id = alice.send(&draft_to(&f.bob.secrets.address)).unwrap();
    alice.sync_now().unwrap();
    let msg_id = alice.variants(id).unwrap()[0];
    bob_reads(&f, msg_id);
    alice.sync_now().unwrap();
    let detail = alice.message(id).unwrap();
    let bob = &detail.recipients[0];
    assert_eq!(bob.state, mm_client::DeliveryState::Read, "{bob:?}");
    assert!(bob.not_counted.is_empty(), "{bob:?}");
    assert!(detail.not_counted.is_empty(), "{:?}", detail.not_counted);
}

/// Through the real app: a DeliveryReceipt from a device of Bob's that
/// Alice's app does not know yet waits, and the app says why on Bob's
/// line. Once its directory changes, the app checks it again and it
/// counts.
#[test]
fn the_real_app_counts_a_waiting_receipt_once_its_directory_changes() {
    let f = Fixture::new();
    let tmp = tempfile::tempdir().unwrap();
    let (mut alice, dir) = real_client_with(&f, tmp.path(), std::time::Duration::from_secs(3600));
    alice.sync_now().unwrap();
    let id = alice.send(&draft_to(&f.bob.secrets.address)).unwrap();
    alice.sync_now().unwrap();
    let msg_id = alice.variants(id).unwrap()[0];
    // Bob links his phone after Alice's app last read his record.
    let phone = Arc::new(bob_s_second_device(&f));
    let phone_dir = ClientDirectory::new(f.mesh);
    phone_dir.set_nodes(&[node_entry("n1")]);
    for m in f.core().lookup(&[]) {
        phone_dir.add(&m).unwrap();
    }
    let phone_crypto = CoreCrypto::new(
        phone.clone(),
        phone.enrolment(&f.mesh, now_ms()).0,
        phone_dir,
        Box::new(mm_client::SystemClock),
    );
    let mail = mm_client::IncomingMail {
        msg_id,
        k3_required: false,
        entry: f
            .log(&f.bob.mailbox(), kind::INCOMING)
            .pop()
            .expect("mail filed for Bob"),
    };
    let delivery = phone_crypto
        .check_incoming(&mail, &mut Counter::default())
        .unwrap();
    Fixture::release(f.core(), &phone.device.kid(), &delivery).unwrap();
    alice.sync_now().unwrap();
    let bob = alice.message(id).unwrap().recipients.remove(0);
    assert_eq!(bob.state, mm_client::DeliveryState::Accepted, "{bob:?}");
    assert_eq!(
        bob.not_counted,
        vec![
            "A delivery receipt does not count yet: the device that signed it is not one of \
             bob@n1's devices that this computer knows"
                .to_owned()
        ]
    );
    // The app's directory takes Bob's new record, as the link's next
    // timed refresh would. (Wanting an address held already asks for
    // nothing since the slow-link work: only a timed refresh reads it
    // again.)
    for m in f.core().lookup(&[]) {
        dir.add(&m).unwrap();
    }
    alice.sync_now().unwrap();
    let bob = alice.message(id).unwrap().recipients.remove(0);
    assert_eq!(bob.state, mm_client::DeliveryState::Delivered(1), "{bob:?}");
    assert!(bob.not_counted.is_empty(), "{bob:?}");
}

/// n2, an allied node, files `items` in n1, in a ReceiptEnvelope it signs.
/// n1 files a device's statements as they come: only the app checks them.
fn n2_files(f: &Fixture, items: &[ReceiptItem]) {
    let n1 = identity("n1", f.mesh);
    let n2 = identity("n2", f.mesh);
    let sealed = mm_crypto::node::seal_receipt_items(
        &mut OsRng,
        &f.mesh,
        &n1.id(),
        1,
        &n1.release.public_key(),
        items,
        &f.core().limits,
    )
    .unwrap();
    let env = sign_with(
        &n2.signing,
        &f.mesh,
        now_ms() << 16,
        ReceiptEnvelope {
            dest: n1.id(),
            ttl: 8,
            release_epoch: 1,
            suite: 1,
            sealed,
            accepts: None,
        },
    )
    .unwrap();
    f.core().file_receipts(&env.to_bytes()).unwrap();
}

/// Through the real app: a rogue allied server files receipts for Alice's
/// message to Bob that no device of Bob's signed: a DeliveryReceipt that
/// claims Bob's mailbox and names an acceptance that does not exist, one
/// that names Alice's SubmissionReceipt as its acceptance, and a refusal
/// that names nothing. None is settled to Bob, so none goes on his line,
/// though he is the message's only recipient: each goes under the
/// message, as a receipt naming it. Bob's own read still counts (design
/// v1.4 row 38).
#[test]
fn a_rogue_server_s_receipts_go_on_no_one_s_line() {
    let f = Fixture::with_remote();
    let tmp = tempfile::tempdir().unwrap();
    let (mut alice, _dir) = real_client_with(&f, tmp.path(), std::time::Duration::from_secs(3600));
    alice.sync_now().unwrap();
    let id = alice.send(&draft_to(&f.bob.secrets.address)).unwrap();
    alice.sync_now().unwrap();
    let msg_id = alice.variants(id).unwrap()[0];
    let submission = filed_statements(&f, &f.alice.mailbox())
        .into_values()
        .map(|st| SignedObject::decode(&st, &f.core().limits).unwrap())
        .find(|o| o.t() == ObjectType::SubmissionReceipt)
        .expect("n1 filed its SubmissionReceipt in Alice's log")
        .oid();
    let rogue = SigningKey::from_seed(&seed("rogue device"));
    let delivery = |accept: Oid, n: u8| {
        sig::sign(
            &rogue,
            &Statement::new(
                f.mesh,
                rogue.kid(),
                now_ms() << 16,
                Seq::Device { dseq: u64::from(n) },
                DeliveryReceipt {
                    msg_id,
                    accept,
                    mailbox: f.bob.mailbox(),
                    wrap_hash: [n; 32],
                    nonce: [n; 16],
                },
            ),
        )
        .unwrap()
        .to_bytes()
    };
    let refusal = signed_read(
        &f,
        &rogue,
        ReadReceipt {
            msg_id,
            message: None,
            delivery: None,
            status: ReadStatus::Rejected,
            reason: Some(3),
            accept: None,
            releases: None,
        },
    );
    let item = |data| ReceiptItem {
        msg_id,
        kind: ReceiptItemKind::Statement,
        data,
        stamp: None,
        mailbox: None,
    };
    n2_files(
        &f,
        &[
            item(delivery(Oid([7; 32]), 1)),
            item(delivery(submission, 2)),
            item(refusal),
        ],
    );
    alice.sync_now().unwrap();
    let detail = alice.message(id).unwrap();
    let bob = &detail.recipients[0];
    assert!(bob.not_counted.is_empty(), "{bob:?}");
    assert_eq!(detail.not_counted.len(), 3, "{:?}", detail.not_counted);
    assert!(
        detail
            .not_counted
            .iter()
            .all(|l| l.starts_with("A receipt naming this message does not count")),
        "{:?}",
        detail.not_counted
    );

    bob_reads(&f, msg_id);
    alice.sync_now().unwrap();
    let detail = alice.message(id).unwrap();
    let bob = &detail.recipients[0];
    assert_eq!(bob.state, mm_client::DeliveryState::Read, "{bob:?}");
    assert!(bob.not_counted.is_empty(), "{bob:?}");
    assert_eq!(detail.not_counted.len(), 3, "{:?}", detail.not_counted);
}
