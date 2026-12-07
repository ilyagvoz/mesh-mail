//! A device key that a second user's record also claims.
//!
//! A DeviceCert proves no possession of its key: any allied node can
//! publish a user of its own whose certificate carries another user's
//! device key, and can even copy that user's mailbox id, identity key and
//! certificates whole. Here a rogue allied node, n3, publishes `aa@n3`
//! (which sorts before `bob@n1`) with Bob's device key. Alice sends to Bob;
//! the receipts Bob's device signs must never be credited to `aa@n3`.

use mm_core::types::{NodeKeys, ReadReceipt, Stamp, StampKind, UserCert, UserCertKind};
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
    let original = f
        .core()
        .lookup(std::slice::from_ref(&bob.address))
        .pop()
        .expect("n1 publishes Bob's record");
    let mut m = proto::Material::decode(&original).unwrap();
    let signer = identity(node, f.mesh);
    let now = now_ms();
    let (mailbox, uik_pk) = match copy {
        Theft::Everything => (bob.mailbox, bob.uik.public_key().to_bytes()),
        Theft::DeviceKey => {
            // n3's own user, enrolled with Bob's device key.
            let own = device_secrets(local, node, signer.signing.kid());
            let thief = DeviceSecrets {
                address: own.address.clone(),
                mailbox: own.mailbox,
                home: own.home,
                uik: user_keys(local).1,
                device: SigningKey::from_seed(&seed("device bob")),
                device_kem: own.device_kem.clone(),
                device_name: own.device_name.clone(),
                primary: true,
                meks: own.meks.clone(),
            };
            assert_eq!(thief.device.kid(), f.bob.kid());
            let (cert, bundle) = thief.enrolment(&f.mesh, now);
            m.device_certs = vec![cert.to_bytes()];
            m.key_bundle = bundle.to_bytes();
            (own.mailbox, own.uik.public_key().to_bytes())
        }
    };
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
            .expect("the copied record checks like any other: that is the fault");
    }
    let s = f.alice.secrets.clone();
    let (cert, _) = s.enrolment(&f.mesh, now_ms());
    let crypto = CoreCrypto::new(s, cert, dir.clone(), Box::new(mm_client::SystemClock));
    (crypto, dir)
}

/// What Bob's device signs for one message of Alice's: its DeliveryReceipt
/// (through the real check of the mail), a clear ReadReceipt, and the same
/// ReadReceipt sealed to Alice in a capsule with n1's Stamp.
struct Signed {
    msg_id: MessageId,
    delivery: Vec<u8>,
    read: Vec<u8>,
    capsule: Vec<u8>,
    stamp: Vec<u8>,
}

fn bob_signs(f: &Fixture) -> Signed {
    let msg_id = f.send();
    let delivery = f.delivery_receipt(&msg_id);
    let dobj = SignedObject::decode(&delivery, &f.core().limits).unwrap();
    let bob = &f.bob.secrets;
    let rr: ReadReceipt = receipt::displayed(msg_id, Oid([7; 32]), dobj.oid());
    let read = sig::sign(
        &bob.device,
        &Statement::new(
            f.mesh,
            bob.device.kid(),
            now_ms() << 16,
            Seq::Device { dseq: 99 },
            rr,
        ),
    )
    .unwrap();
    let alice = &f.alice.secrets;
    let capsule = receipt::seal_capsule(
        &mut OsRng,
        &alice.current_mek().public(),
        &f.mesh,
        &alice.mailbox,
        &msg_id,
        &read,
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
        delivery,
        read: read.to_bytes(),
        capsule,
        stamp,
    }
}

/// Every way Alice's device credits Bob's receipts, each with what it is
/// credited to (a recipient mailbox, or the address the device's name is
/// shown under), or why it is refused.
fn credited(
    crypto: &CoreCrypto,
    dir: &ClientDirectory,
    f: &Fixture,
    s: &Signed,
) -> Vec<(&'static str, Result<String, String>)> {
    let shown = |r: Result<mm_client::StatementInfo, mm_client::CryptoError>| {
        r.map(|i| {
            assert_eq!(i.device, Some(f.bob.kid().0));
            format!("{:?}", i.mailbox)
        })
        .map_err(|e| format!("{e:?}"))
    };
    vec![
        (
            "delivery",
            shown(crypto.verify_statement(&s.delivery, None)),
        ),
        ("read", shown(crypto.verify_statement(&s.read, None))),
        (
            "capsule",
            shown(crypto.open_capsule(&s.msg_id, &s.capsule, &s.stamp)),
        ),
        (
            "device name",
            crate::client::device_name(dir, &f.bob.kid().0)
                .map(|(address, _)| address)
                .ok_or_else(|| "no device".to_owned()),
        ),
    ]
}

/// What Bob's receipts are credited to when only Bob's record claims his
/// device key.
fn bob_s(f: &Fixture, what: &str) -> String {
    if what == "device name" {
        f.bob.secrets.address.clone()
    } else {
        format!("{:?}", Some(mm_client::MailboxId(f.bob.mailbox().0)))
    }
}

/// With Bob's record alone, every receipt is Bob's: the check below is
/// not one that refuses everything.
#[test]
fn bob_s_receipts_are_bob_s_without_a_copy() {
    let f = Fixture::new();
    let s = bob_signs(&f);
    let (alice, dir) = alice_with(&f, &[]);
    for (what, got) in credited(&alice, &dir, &f, &s) {
        assert_eq!(got, Ok(bob_s(&f, what)), "{what}");
    }
}

/// A rogue allied node's copy of Bob's device key: no receipt Bob's device
/// signed is credited to the rogue's user, nor to anyone the sender cannot
/// tell from it.
#[test]
fn a_device_key_two_users_claim_counts_for_neither() {
    let mut wrong = Vec::new();
    for copy in [Theft::DeviceKey, Theft::Everything] {
        let f = Fixture::new();
        let s = bob_signs(&f);
        let rogue = copied_record(&f, "n3", "aa", copy);
        let (alice, dir) = alice_with(&f, &[rogue]);
        assert_eq!(
            dir.records()[0].address,
            "aa@n3",
            "the copy is the first record in address order"
        );
        for (what, got) in credited(&alice, &dir, &f, &s) {
            if got.is_ok() {
                wrong.push(format!("{copy:?}: Bob's {what} credited to {got:?}"));
            }
        }
        // The same holds whichever record arrived first.
        let (alice, dir) = alice_with(&f, &[]);
        dir.add(&copied_record(&f, "n3", "aa", copy)).unwrap();
        for (what, got) in credited(&alice, &dir, &f, &s) {
            if got.is_ok() {
                wrong.push(format!("{copy:?}, copy added last: {what} {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Two records of one user (the same home node and mailbox, under two
/// names) are one claim: Bob's receipts are still Bob's.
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
