//! Design §11.4 "Which certificate a release uses" (v1.4 rows 30 and 31) on
//! one node with the real crypto on both sides: a renewal published with
//! PublishKeys (op 28), the release that chooses the newest valid
//! certificate and keeps it in key 23 of its ReleaseReceipt, a release
//! racing a renewal, and the certified open (op 25) whose K3 grant reuses
//! the first release's choice after a renewal. The client half runs a real
//! [`mm_client::Client`] over an in-process link to the same node.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

use mm_client::{Client, ClientParts, MailCrypto, MemoryVault, OwnCert, Params};
use mm_core::object::Body;
use mm_core::types::{DeviceCert, Grant, IncomingMail, ReleaseReceipt, Which};
use mm_crypto::open::{self, DeviceContext};
use mm_crypto::receipt;
use mm_net::{Request, Response};

use super::*;
use crate::client::{LinkConfig, QuicHomeNode};
use crate::node::{CERT_SKEW_TOLERANCE_MS, newest_valid};

const HOUR: u64 = 3_600_000;

impl Fixture {
    fn publish(core: &MailCore, device: &Kid, objects: &[Vec<u8>]) -> Vec<u64> {
        let answer = core
            .publish_keys(
                device,
                &Value::map([(
                    0,
                    Value::Array(objects.iter().map(|o| Value::bytes(o.clone())).collect()),
                )]),
            )
            .unwrap_or_else(|e| panic!("publish refused: {e:?}"));
        proto::array_at(&answer, 0, "results")
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect()
    }

    pub(super) fn open_release(core: &MailCore, device: &Kid, read: &[u8]) -> Result<Vec<u8>, u64> {
        core.open_release(device, &Value::map([(0, Value::bytes(read.to_vec()))]))
            .map(|v| proto::bytes_at(&v, 0, "grant").unwrap())
            .map_err(|e| e.0)
    }

    /// A DeviceCert for `user`'s device, signed by its identity key at
    /// `signed_ms`, valid from `not_before`, carrying `kem`'s public key.
    fn cert(&self, user: &User, signed_ms: u64, not_before: u64, kem: &KemSecretKey) -> Vec<u8> {
        let s = &user.secrets;
        sig::sign(
            &s.uik,
            &Statement::new(
                self.mesh,
                s.uik.kid(),
                signed_ms << 16,
                Seq::None,
                DeviceCert {
                    device_pk: s.device.public_key().to_bytes(),
                    kem_pk: kem.public_key().0.to_vec(),
                    name: s.device_name.clone(),
                    primary: s.primary,
                    not_before,
                    not_after: signed_ms + 3650 * 86_400_000,
                    mailbox: s.mailbox,
                    suite: 1,
                },
            ),
        )
        .unwrap()
        .to_bytes()
    }

    /// Bob's device renews through its own crypto layer, which then holds
    /// the new key; returns the new certificate.
    fn renew_bob(&self) -> OwnCert {
        self.bob.crypto.renew_device(self.clock.now()).unwrap()
    }

    /// Alice's certified-read message to Bob, submitted.
    pub(super) fn send_certified(&self) -> MessageId {
        let to = &self.bob.secrets;
        let material = self
            .core()
            .lookup(std::slice::from_ref(&to.address))
            .pop()
            .unwrap();
        let composed = Composed {
            from: self.alice.secrets.address.clone(),
            to: vec![to.address.clone()],
            cc: vec![],
            bcc: vec![],
            subject: "certified".into(),
            body: "open me".into(),
            in_reply_to: None,
            read_receipt: true,
            certified_read: false,
            created_ms: now_ms(),
            attachments: Vec::new(),
        };
        let keys = [DirectoryRecord {
            address: to.address.clone(),
            mailbox: mm_client::MailboxId(to.mailbox.0),
            material,
        }];
        let v = self
            .alice
            .crypto
            .seal_certified(&composed, &keys, &mut *self.alice.counter.lock().unwrap())
            .unwrap()
            .remove(0);
        Self::submit(self.core(), &self.alice.kid(), &v.submission);
        v.msg_id
    }

    /// The entry filed for Bob for `msg_id`.
    pub(super) fn bob_entry(&self, msg_id: &MessageId) -> IncomingMail {
        let l = self.core().limits;
        self.log(&self.bob.mailbox(), kind::INCOMING)
            .into_iter()
            .map(|b| {
                IncomingMail::from_value(
                    &mm_core::cbor::decode(&b, l.max_envelope_bytes).unwrap(),
                    &l,
                )
                .unwrap()
            })
            .find(|e| {
                e.accept
                    .parse::<mm_core::types::AcceptReceipt>(&l)
                    .unwrap()
                    .body
                    .msg_id
                    == *msg_id
            })
            .expect("mail filed for Bob")
    }

    /// Bob's DeliveryReceipt for `msg_id`, whatever its entry says of K3.
    pub(super) fn delivery_for(&self, msg_id: &MessageId) -> Vec<u8> {
        let entry = self.bob_entry(msg_id);
        let mail = mm_client::IncomingMail {
            msg_id: *msg_id,
            k3_required: entry.k3_required,
            entry: mm_core::cbor::encode(&entry.to_value()),
        };
        self.bob
            .crypto
            .check_incoming(&mail, &mut *self.bob.counter.lock().unwrap())
            .unwrap_or_else(|e| panic!("Bob's device refused the mail: {e:?}"))
    }

    /// Bob's device opens a K2 grant through its crypto layer.
    fn bob_opens(&self, msg_id: &MessageId, grant: &[u8], delivery: &[u8]) -> bool {
        let entry = self.bob_entry(msg_id);
        let mail = mm_client::IncomingMail {
            msg_id: *msg_id,
            k3_required: entry.k3_required,
            entry: mm_core::cbor::encode(&entry.to_value()),
        };
        self.bob
            .crypto
            .open_incoming(
                &mail,
                grant,
                delivery,
                &mut *self.bob.counter.lock().unwrap(),
            )
            .is_ok()
    }

    /// The last mail filed for `user`, released to and opened by that
    /// user's device.
    fn open_last(&self, user: &User) -> mm_client::OpenedMessage {
        let l = self.core().limits;
        let last = self
            .log(&user.mailbox(), kind::INCOMING)
            .pop()
            .expect("mail filed");
        let e = IncomingMail::from_value(
            &mm_core::cbor::decode(&last, l.max_envelope_bytes).unwrap(),
            &l,
        )
        .unwrap();
        let mail = mm_client::IncomingMail {
            msg_id: e
                .accept
                .parse::<mm_core::types::AcceptReceipt>(&l)
                .unwrap()
                .body
                .msg_id,
            k3_required: e.k3_required,
            entry: mm_core::cbor::encode(&e.to_value()),
        };
        let mut counter = user.counter.lock().unwrap();
        let d = user.crypto.check_incoming(&mail, &mut *counter).unwrap();
        let g = Fixture::release(self.core(), &user.kid(), &d).unwrap();
        user.crypto
            .open_incoming(&mail, &g, &d, &mut *counter)
            .unwrap()
    }

    /// Bob's device signs a statement.
    pub(super) fn bob_signs<B: Body>(&self, body: B) -> SignedObject {
        let device = &self.bob.secrets.device;
        let dseq = self.bob.counter.lock().unwrap().next_dseq().unwrap();
        sig::sign(
            device,
            &Statement::new(
                self.mesh,
                device.kid(),
                self.clock.now() << 16,
                Seq::Device { dseq },
                body,
            ),
        )
        .unwrap()
    }
}

fn grant_of(bytes: &[u8]) -> Grant {
    let l = mm_core::params::Limits::default();
    Grant::from_value(
        &mm_core::cbor::decode(bytes, l.max_object_bytes).unwrap(),
        &l,
    )
    .unwrap()
}

fn release_of(grant: &[u8]) -> ReleaseReceipt {
    let l = mm_core::params::Limits::default();
    grant_of(grant)
        .release
        .parse::<ReleaseReceipt>(&l)
        .unwrap()
        .body
}

/// The `oid` of the certificate a grant was sealed to (key 23).
fn cert_of(grant: &[u8]) -> Oid {
    release_of(grant).cert.oid()
}

fn oid_of(cert: &[u8]) -> Oid {
    SignedObject::decode(cert, &mm_core::params::Limits::default())
        .unwrap()
        .oid()
}

fn enrolled(f: &Fixture, user: &User) -> Oid {
    let cert = f.core().store().device(&user.kid()).unwrap().unwrap().cert;
    oid_of(&cert)
}

/// A renewal published and accepted: mail first released before it keeps
/// the old certificate (a repeat Release too), mail first released after
/// it is sealed to the new one, and the device opens both. The directory
/// carries the new certificate.
#[test]
fn a_renewal_seals_later_deliveries_to_the_new_certificate() {
    let f = Fixture::new();
    let old = enrolled(&f, &f.bob);
    let before = f.send();
    let d_before = f.delivery_for(&before);
    let g_before = Fixture::release(f.core(), &f.bob.kid(), &d_before).unwrap();
    assert_eq!(cert_of(&g_before), old);

    let renewal = f.renew_bob();
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&renewal.cert)),
        vec![status::OK]
    );
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&renewal.cert)),
        vec![status::DUPLICATE],
        "a repeat is status 12"
    );
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &d_before),
        Ok(g_before.clone()),
        "a repeat Release re-sealed a release already made"
    );

    let after = f.send();
    let d_after = f.delivery_for(&after);
    let g_after = Fixture::release(f.core(), &f.bob.kid(), &d_after).unwrap();
    assert_eq!(cert_of(&g_after), Oid(renewal.oid.0));
    assert!(
        f.bob_opens(&before, &g_before, &d_before),
        "the old key no longer opens"
    );
    assert!(
        f.bob_opens(&after, &g_after, &d_after),
        "the new key does not open"
    );
    assert_eq!(enrolled(&f, &f.bob), Oid(renewal.oid.0));
    // Each ReleaseReceipt at the origin carries the certificate its grant
    // used, so Alice's log holds both.
    let carried: HashSet<Oid> = f
        .log(&f.alice.mailbox(), kind::STATEMENT)
        .iter()
        .filter_map(|b| {
            let (st, _) = proto::read_statement_body(b).unwrap();
            let obj = SignedObject::decode(&st, &f.core().limits).unwrap();
            (obj.t() == ObjectType::ReleaseReceipt).then(|| {
                obj.parse::<ReleaseReceipt>(&f.core().limits)
                    .unwrap()
                    .body
                    .cert
                    .oid()
            })
        })
        .collect();
    assert_eq!(carried, HashSet::from([old, Oid(renewal.oid.0)]));
}

use std::collections::HashSet;

/// Row 31: a certificate whose `not_before` the node's HLC has not reached
/// is stored, but op 28 answers 23 (repeat too) and releases keep to the
/// valid one; once the node's clock reaches it, op 28 answers success and
/// releases use it. Within `cert_skew_tolerance` ahead counts as not valid
/// too, since a certificate valid with no tolerance comes first.
#[test]
fn a_certificate_not_yet_valid_is_held_and_answered_23() {
    let f = Fixture::new();
    let old = enrolled(&f, &f.bob);
    let now = f.clock.now();
    let kem = KemSecretKey::from_bytes(seed("bob's next kem"));
    let ahead = f.cert(&f.bob, now, now + 30 * 60_000, &kem);
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&ahead)),
        vec![status::NOT_YET_VALID]
    );
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&ahead)),
        vec![status::NOT_YET_VALID],
        "a repeat of a certificate not yet valid is still 23"
    );
    assert!(
        f.core()
            .store()
            .device_certs(&f.bob.kid())
            .unwrap()
            .contains(&ahead),
        "status 23 still stores it"
    );
    let m = f.send();
    let g = Fixture::release(f.core(), &f.bob.kid(), &f.delivery_for(&m)).unwrap();
    assert_eq!(cert_of(&g), old, "sealed to a certificate not yet valid");

    f.clock.advance(31 * 60_000);
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&ahead)),
        vec![status::DUPLICATE]
    );
    let m = f.send();
    let g = Fixture::release(f.core(), &f.bob.kid(), &f.delivery_for(&m)).unwrap();
    assert_eq!(cert_of(&g), oid_of(&ahead));
}

/// Op 28's success dates the certificate's acceptance on the node's HLC:
/// a wall clock that then steps back cannot date a later release before
/// the `not_before` that success vouched for (§13.1, row 31 (4)).
#[test]
fn a_clock_stepping_back_after_op_28_keeps_the_renewal() {
    let f = Fixture::new();
    f.clock.advance(HOUR as i64);
    let now = f.clock.now();
    let kem = KemSecretKey::from_bytes(seed("bob's renewed kem"));
    let renewal = f.cert(&f.bob, now, now, &kem);
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&renewal)),
        vec![status::OK]
    );
    f.clock.advance(-20_000);
    let m = f.send();
    let g = Fixture::release(f.core(), &f.bob.kid(), &f.delivery_for(&m)).unwrap();
    assert_eq!(
        cert_of(&g),
        oid_of(&renewal),
        "a release after op 28's success fell back to the old certificate"
    );
}

/// Row 18's limit on the choice: a node that is not allied at the
/// release keeps to certificates also valid at the DeliveryReceipt's
/// `hlc`, since the verifier then dates the delivery by it. A renewal valid
/// from after the delivery, and valid at the release, is chosen by an
/// allied node and passed over by one that is not.
#[test]
fn a_node_that_is_not_allied_keeps_to_certificates_valid_at_the_delivery() {
    for allied in [true, false] {
        let f = Fixture::with_trust(allied);
        let old = enrolled(&f, &f.bob);
        let m = f.send();
        let d = f.delivery_for(&m);
        let now = f.clock.now();
        let kem = KemSecretKey::from_bytes(seed("bob's later kem"));
        let later = f.cert(&f.bob, now, now + HOUR / 2, &kem);
        f.clock.advance(HOUR as i64);
        assert_eq!(
            Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&later)),
            vec![status::OK]
        );
        let g = Fixture::release(f.core(), &f.bob.kid(), &d).unwrap();
        let want = if allied { oid_of(&later) } else { old };
        assert_eq!(cert_of(&g), want, "allied: {allied}");
    }
}

/// Op 28 refuses what is not the session's user's own: a certificate
/// signed by another identity key, or for another mailbox, and expired
/// certificates; each object gets its own status.
#[test]
fn publish_keys_takes_only_the_users_own_valid_certificates() {
    let f = Fixture::new();
    let now = f.clock.now();
    let kem = KemSecretKey::from_bytes(seed("kem"));
    let alices = f.cert(&f.alice, now, now - HOUR, &kem);
    let mut expired_body =
        SignedObject::decode(&f.cert(&f.bob, now, now - HOUR, &kem), &f.core().limits)
            .unwrap()
            .parse::<DeviceCert>(&f.core().limits)
            .unwrap()
            .body;
    expired_body.not_after = now - HOUR / 2;
    let s = &f.bob.secrets;
    let expired = sig::sign(
        &s.uik,
        &Statement::new(f.mesh, s.uik.kid(), now << 16, Seq::None, expired_body),
    )
    .unwrap()
    .to_bytes();
    let good = f.cert(&f.bob, now, now - HOUR, &kem);
    assert_eq!(
        Fixture::publish(
            f.core(),
            &f.bob.kid(),
            &[alices, expired, good, vec![1, 2, 3]]
        ),
        vec![
            status::INVALID_SIGNATURE,
            status::EXPIRED,
            status::OK,
            status::INVALID_OBJECT
        ]
    );
}

/// Op 28 cannot move a device of another account: Alice certifies Bob's
/// device key under her own identity key and mailbox, newer than Bob's
/// certificate. The node refuses it, keeps nothing of it in the directory,
/// and Bob's address, sign-in and releases are untouched.
#[test]
fn publish_keys_refuses_a_device_of_another_account() {
    let f = Fixture::new();
    let now = f.clock.now();
    let bob_before = f.core().store().device(&f.bob.kid()).unwrap().unwrap();
    let a = &f.alice.secrets;
    let theft = sig::sign(
        &a.uik,
        &Statement::new(
            f.mesh,
            a.uik.kid(),
            (now + 1000 * HOUR) << 16,
            Seq::None,
            DeviceCert {
                device_pk: f.bob.secrets.device.public_key().to_bytes(),
                kem_pk: KemSecretKey::from_bytes(seed("alice's kem for bob"))
                    .public_key()
                    .0
                    .to_vec(),
                name: "taken".into(),
                primary: false,
                not_before: now - HOUR,
                not_after: now + 3650 * 86_400_000,
                mailbox: a.mailbox,
                suite: 1,
            },
        ),
    )
    .unwrap()
    .to_bytes();
    assert_eq!(
        Fixture::publish(f.core(), &f.alice.kid(), std::slice::from_ref(&theft)),
        vec![status::FORBIDDEN]
    );
    let row = f.core().store().device(&f.bob.kid()).unwrap().unwrap();
    assert_eq!(
        row.mailbox, bob_before.mailbox,
        "Bob's device changed mailbox"
    );
    assert_eq!(row.cert, bob_before.cert);
    assert!(
        !f.core()
            .store()
            .device_certs(&f.bob.kid())
            .unwrap()
            .contains(&theft),
        "the refused certificate was kept"
    );
    assert_eq!(
        f.core()
            .lookup(std::slice::from_ref(&f.bob.secrets.address))
            .len(),
        1,
        "Bob's address no longer resolves"
    );
    let m = f.send();
    let g = Fixture::release(f.core(), &f.bob.kid(), &f.delivery_for(&m)).unwrap();
    assert_eq!(cert_of(&g), oid_of(&bob_before.cert));

    // Nor does a sign-in move it: the same certificate presented at
    // admission is refused, and the row keeps Bob's mailbox.
    let obj = SignedObject::decode(&theft, &f.core().limits).unwrap();
    assert!(f.core().admit_device(&obj, None).is_err());
    let row = f.core().store().device(&f.bob.kid()).unwrap().unwrap();
    assert_eq!(
        row.mailbox, bob_before.mailbox,
        "a sign-in moved Bob's device"
    );
}

/// "A release racing a renewal": the release reads the device's
/// certificates as stored when its transaction starts. A renewal stored
/// before then is used; one whose PublishKeys arrives while the release's
/// transaction is open waits for it, succeeds after, and is not used for
/// that delivery, whose repeat returns the same grant; the next delivery
/// uses it.
#[test]
fn a_release_racing_a_renewal() {
    let f = Fixture::new();
    let old = enrolled(&f, &f.bob);

    // Stored just before the release's transaction starts: used.
    let first = f.renew_bob();
    let m1 = f.send();
    let d1 = f.delivery_for(&m1);
    {
        let (core, kid, cert) = (f.core().clone(), f.bob.kid(), first.cert.clone());
        f.before_store(move || {
            assert_eq!(Fixture::publish(&core, &kid, &[cert]), vec![status::OK]);
        });
    }
    let g1 = Fixture::release(f.core(), &f.bob.kid(), &d1).unwrap();
    assert_eq!(cert_of(&g1), Oid(first.oid.0));
    assert_ne!(cert_of(&g1), old);

    // Arrives while the release's transaction is open: it waits, and the
    // release keeps the certificate it read.
    let second = f.renew_bob();
    let m2 = f.send();
    let d2 = f.delivery_for(&m2);
    let (done_tx, done_rx) = mpsc::channel();
    let started = Arc::new(AtomicBool::new(false));
    {
        let (core, kid, cert, started) = (
            f.core().clone(),
            f.bob.kid(),
            second.cert.clone(),
            started.clone(),
        );
        *super::super::lock(&f.core().faults.during_release) = Some(Box::new(move || {
            let flag = started.clone();
            std::thread::spawn(move || {
                flag.store(true, Ordering::SeqCst);
                let r = Fixture::publish(&core, &kid, &[cert]);
                done_tx.send(r).unwrap();
            });
            // Give the publish every chance to run first; it cannot, since
            // the release holds the store.
            while !started.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }));
    }
    let g2 = Fixture::release(f.core(), &f.bob.kid(), &d2).unwrap();
    assert_eq!(
        done_rx.recv_timeout(std::time::Duration::from_secs(10)),
        Ok(vec![status::OK]),
        "the racing PublishKeys"
    );
    assert_eq!(
        cert_of(&g2),
        Oid(first.oid.0),
        "a certificate stored after the release started was used"
    );
    assert_eq!(
        Fixture::release(f.core(), &f.bob.kid(), &d2),
        Ok(g2.clone())
    );
    assert!(f.bob_opens(&m2, &g2, &d2));

    let m3 = f.send();
    let g3 = Fixture::release(f.core(), &f.bob.kid(), &f.delivery_for(&m3)).unwrap();
    assert_eq!(cert_of(&g3), Oid(second.oid.0));
}

/// K3 after a renewal: a certified message delivered and its K2 released
/// under the old certificate; the device renews, the node accepts it and
/// seals later mail to the new key; the certified open then gets a K3
/// grant sealed to the old certificate, which key 23 of both receipts
/// names, and which the device's own check of the K3 grant accepts. A
/// repeat OpenRelease returns the same grant; the origin holds the status-2
/// receipt and both ReleaseReceipts once.
#[test]
fn k3_after_a_renewal_uses_the_first_releases_certificate() {
    let f = Fixture::new();
    let old = enrolled(&f, &f.bob);
    let m = f.send_certified();
    let entry = f.bob_entry(&m);
    assert!(entry.k3_required);
    let d = f.delivery_for(&m);
    let g2 = Fixture::release(f.core(), &f.bob.kid(), &d).unwrap();
    assert_eq!(cert_of(&g2), old);

    let renewal = f.renew_bob();
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&renewal.cert)),
        vec![status::OK]
    );
    let later = f.send();
    let g_later = Fixture::release(f.core(), &f.bob.kid(), &f.delivery_for(&later)).unwrap();
    assert_eq!(cert_of(&g_later), Oid(renewal.oid.0));

    let dobj = SignedObject::decode(&d, &f.core().limits).unwrap();
    let read = f.bob_signs(receipt::certified_open(m, dobj.oid()));
    let g3 = Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()).unwrap();
    let r3 = release_of(&g3);
    assert_eq!(r3.which, Which::K3);
    assert_eq!(r3.predecessor, read.oid());
    assert_eq!(
        r3.cert.oid(),
        old,
        "K3 was not sealed to the first release's certificate"
    );
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()),
        Ok(g3.clone()),
        "a repeat OpenRelease gave another grant"
    );

    // The device's own checks (design §11.4 decryption step 1, §11.5 step
    // 2): K2 and K3 open with the old key, K3 under the K2 receipt's
    // certificate.
    let s = &f.bob.secrets;
    let ctx = DeviceContext {
        mesh: f.mesh,
        mailbox: s.mailbox,
        uik: s.uik.kid(),
        device: s.device.kid(),
        device_kem: s.device_kem.public_key(),
        home_key: f.core().me.signing.public_key(),
        limits: f.core().limits,
    };
    let own = [
        open::OwnKem {
            cert: old,
            secret: s.device_kem.clone(),
        },
        open::OwnKem {
            cert: Oid(renewal.oid.0),
            secret: KemSecretKey::from_bytes(renewal.secret.clone().try_into().unwrap()),
        },
    ];
    let delivery =
        sig::verify::<DeliveryReceipt>(&dobj, &s.device.public_key(), &f.mesh, &f.core().limits)
            .unwrap();
    let k2 = open::check_grant(
        &ctx,
        &own,
        &entry,
        &delivery,
        dobj.oid(),
        Which::K2,
        &grant_of(&g2),
        None,
    )
    .expect("the K2 grant checks");
    let k3 = open::check_grant(
        &ctx,
        &own,
        &entry,
        &delivery,
        read.oid(),
        Which::K3,
        &grant_of(&g3),
        Some(&k2.cert),
    )
    .expect("the K3 grant checks");
    assert_eq!(k3.cert, old);

    // At the origin: the status-2 receipt and the which-3 ReleaseReceipt,
    // each once, beside the delivery's two.
    assert_eq!(f.statements(ObjectType::ReadReceipt), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 3);
}

/// Op 25's checks: a status-2 receipt only, signed by this device, naming
/// the DeliveryReceipt its K2 was released against, for a message that
/// asked for certified read.
#[test]
fn open_release_refuses_what_it_must() {
    let f = Fixture::new();
    let m = f.send_certified();
    let d = f.delivery_for(&m);
    let dobj = SignedObject::decode(&d, &f.core().limits).unwrap();
    let read = f
        .bob_signs(receipt::certified_open(m, dobj.oid()))
        .to_bytes();
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read),
        Err(status::NOT_FOUND),
        "K3 before K2"
    );
    Fixture::release(f.core(), &f.bob.kid(), &d).unwrap();
    let other = f
        .bob_signs(receipt::certified_open(m, Oid([5; 32])))
        .to_bytes();
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &other),
        Err(status::FORBIDDEN)
    );
    let shown = f
        .bob_signs(receipt::displayed(m, Oid([6; 32]), dobj.oid()))
        .to_bytes();
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &shown),
        Err(status::INVALID_OBJECT)
    );
    assert_eq!(
        Fixture::open_release(f.core(), &f.alice.kid(), &read),
        Err(status::INVALID_SIGNATURE),
        "another device's receipt"
    );
    // Not certified: no K3 to release.
    let plain = f.send();
    let dp = f.delivery_for(&plain);
    Fixture::release(f.core(), &f.bob.kid(), &dp).unwrap();
    let dpo = SignedObject::decode(&dp, &f.core().limits).unwrap();
    let read = f
        .bob_signs(receipt::certified_open(plain, dpo.oid()))
        .to_bytes();
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read),
        Err(status::NOT_FOUND)
    );
    assert!(
        Fixture::open_release(
            f.core(),
            &f.bob.kid(),
            &f.bob_signs(receipt::certified_open(m, dobj.oid()))
                .to_bytes()
        )
        .is_ok()
    );
}

/// The choice itself: no tolerance first, then within the tolerance; of
/// those, the greatest header `hlc`, then `not_before`, then `oid`; and a
/// node that is not allied keeps to certificates valid at the delivery
/// too.
#[test]
fn the_newest_valid_certificate_is_chosen() {
    let f = Fixture::new();
    let l = f.core().limits;
    let uik = f.bob.secrets.uik.public_key();
    let verified = |b: &[u8]| {
        sig::verify::<DeviceCert>(&SignedObject::decode(b, &l).unwrap(), &uik, &f.mesh, &l).unwrap()
    };
    let t = 1_800_000_000_000;
    let k = |s: &str| KemSecretKey::from_bytes(seed(s));
    let a = f.cert(&f.bob, t - 10 * HOUR, t - 10 * HOUR, &k("a"));
    let b = f.cert(&f.bob, t - HOUR, t - 2 * HOUR, &k("b"));
    // Signed later but valid only from half an hour after `t`.
    let c = f.cert(&f.bob, t, t + HOUR / 2, &k("c"));
    let pick = |certs: &[&Vec<u8>], at: u64, delivered: Option<u64>| {
        newest_valid(
            certs.iter().map(|c| verified(c)).collect(),
            at,
            delivered,
            CERT_SKEW_TOLERANCE_MS,
        )
        .map(|v| v.object().oid())
    };
    assert_eq!(pick(&[&a, &b, &c], t, None), Some(oid_of(&b)));
    assert_eq!(pick(&[&a, &c], t, None), Some(oid_of(&a)), "strict first");
    assert_eq!(
        pick(&[&c], t, None),
        Some(oid_of(&c)),
        "then within the tolerance"
    );
    assert_eq!(pick(&[&c], t - HOUR, None), None);
    assert_eq!(pick(&[&a, &b, &c], t + HOUR, None), Some(oid_of(&c)));
    // Not allied: also valid at the delivery, which came before `b`.
    assert_eq!(pick(&[&a, &b], t, Some(t - 5 * HOUR)), Some(oid_of(&a)));
    // Equal `hlc`: the later `not_before`, then the greater `oid`.
    let d = f.cert(&f.bob, t - HOUR, t - HOUR, &k("d"));
    assert_eq!(pick(&[&b, &d], t, None), Some(oid_of(&d)));
    let e = f.cert(&f.bob, t - HOUR, t - HOUR, &k("e"));
    let max = std::cmp::max(oid_of(&d).0, oid_of(&e).0);
    assert_eq!(pick(&[&d, &e], t, None).map(|o| o.0), Some(max));
}

// ----- the client -----

/// What the in-process link does to each request.
#[derive(Default)]
struct LinkControl {
    /// The link is down: nothing reaches the node.
    down: bool,
    /// The node carries out the next Release, and the answer is lost.
    lose_release_answer: bool,
    /// Answer op 28 with these statuses without the node seeing it (a
    /// node that says it accepted a renewal and did not).
    fake_publish: Option<Vec<u64>>,
    /// Op 28 calls that reached the node or the fake.
    publishes: u32,
    /// Answer this many more Lookups with no record (a record not found
    /// yet).
    hide_lookups: u32,
}

/// Bob's client over an in-process link to the fixture's node, with its
/// own clock.
fn bob_client(
    f: &Fixture,
    clock: Arc<TestClock>,
    vault: &MemoryVault,
) -> (Client, Arc<Mutex<LinkControl>>) {
    bob_client_on(f, clock, vault, mm_net::link::LinkClass::Lan)
}

/// [`bob_client`] over a link of `class`.
fn bob_client_on(
    f: &Fixture,
    clock: Arc<TestClock>,
    vault: &MemoryVault,
    class: mm_net::link::LinkClass,
) -> (Client, Arc<Mutex<LinkControl>>) {
    let (client, control, _) = bob_client_with_dir(f, clock, vault, class);
    (client, control)
}

/// [`bob_client_on`], with the directory its link and crypto share.
fn bob_client_with_dir(
    f: &Fixture,
    clock: Arc<TestClock>,
    vault: &MemoryVault,
    class: mm_net::link::LinkClass,
) -> (Client, Arc<Mutex<LinkControl>>, ClientDirectory) {
    let control = Arc::new(Mutex::new(LinkControl::default()));
    let core = f.core().clone();
    let kid = f.bob.kid();
    let c = control.clone();
    let node: crate::client::InProcess = Box::new(move |req: &Request| {
        let mut c = c.lock().unwrap();
        if c.down {
            return None;
        }
        if req.op == proto::op::PUBLISH_KEYS {
            c.publishes += 1;
            if let Some(codes) = &c.fake_publish {
                return Some(Response::ok(Value::map([(
                    0,
                    Value::Array(codes.iter().map(|s| Value::Uint(*s)).collect()),
                )])));
            }
        }
        let mut r = core.handle_now(PeerId(kid.0), req);
        if req.op == proto::op::LOOKUP && c.hide_lookups > 0 {
            c.hide_lookups -= 1;
            // The records are left out; the trust feed still comes.
            if let Value::Map(m) = &mut r.body {
                m.retain(|(k, _)| *k != Value::Uint(0));
                m.insert(0, (Value::Uint(0), Value::Array(vec![])));
            }
        }
        if req.op == proto::op::RELEASE && std::mem::take(&mut c.lose_release_answer) {
            return None;
        }
        Some(r)
    });
    let dir = ClientDirectory::new(f.mesh);
    let cfg = LinkConfig {
        home: f.core().id(),
        address: Arc::new(|| None),
        dial_timeout: std::time::Duration::from_secs(1),
        call_timeout: std::time::Duration::from_secs(1),
        refresh: std::time::Duration::from_millis(0),
        link: class.settings(),
    };
    let (cert, _) = f.bob.secrets.enrolment(&f.mesh, f.bob_issued());
    let crypto = CoreCrypto::new(
        f.bob.secrets.clone(),
        cert,
        dir.clone(),
        Box::new(SharedClock(clock.clone())),
    );
    let client = Client::open(
        &f.tmp.path().join("bob-client.db"),
        &f.bob.secrets.address,
        vault,
        ClientParts {
            node: Box::new(QuicHomeNode::in_process(cfg, dir.clone(), node)),
            crypto: Box::new(crypto),
            clock: Box::new(SharedClock(clock)),
            rng: Box::new(mm_client::OsRng),
            params: Params::default(),
        },
    )
    .unwrap();
    (client, control, dir)
}

/// The message Bob's client holds for `msg_id`: "Open" or why it is
/// locked, and its notice.
fn bob_message(client: &Client, msg_id: &MessageId) -> (String, Option<String>) {
    for s in client.list(mm_client::Folder::Inbox).unwrap() {
        if s.msg_id == Some(*msg_id) {
            let d = client.message(s.id).unwrap();
            let state = d.locked_reason.clone().unwrap_or_else(|| "Open".into());
            return (state, d.notice);
        }
    }
    panic!("Bob's client does not hold the message");
}

/// Row 31, the device's half: a renewal whose `not_before` the node has not
/// reached is published at the first sync (answered 23), not again within
/// the same session until 10 minutes pass, again at the next session start,
/// and is done once the node answers success. Mail first released after
/// that opens with the new key.
#[test]
fn the_client_publishes_a_renewal_until_its_node_takes_it() {
    let f = Fixture::new();
    // The device's clock runs two hours ahead of the node's, so the
    // renewal's `not_before` (an hour before its signing time) lies an
    // hour past the node's clock.
    let clock = Arc::new(TestClock::default());
    clock.advance(2 * HOUR as i64);
    let vault = MemoryVault::default();
    let (mut client, link) = bob_client(&f, clock.clone(), &vault);
    client.sync_now().unwrap();
    let renewed = client.renew_device().unwrap();
    assert_eq!(
        client.current_cert().unwrap(),
        Some(enrolled(&f, &f.bob)).map(|o| mm_client::Oid(o.0))
    );

    client.sync_now().unwrap();
    let state = client.device_certs().unwrap().pop().unwrap();
    assert_eq!((state.accepted_ms, state.last_status), (None, Some(23)));
    assert_eq!(link.lock().unwrap().publishes, 1);
    client.sync_now().unwrap();
    assert_eq!(
        link.lock().unwrap().publishes,
        1,
        "published again within 10 minutes"
    );
    clock.advance(10 * 60_000);
    client.sync_now().unwrap();
    assert_eq!(
        link.lock().unwrap().publishes,
        2,
        "not published again after 10 minutes"
    );

    // A new session publishes at once.
    link.lock().unwrap().down = true;
    assert!(client.sync_now().unwrap().error.is_some());
    link.lock().unwrap().down = false;
    client.sync_now().unwrap();
    assert_eq!(
        link.lock().unwrap().publishes,
        3,
        "not published at the session start"
    );

    // Mail meanwhile still uses the old key.
    let m1 = f.send();
    client.sync_now().unwrap();
    assert_eq!(bob_message(&client, &m1).0, "Open");

    // The node's clock reaches the renewal: the next publish is accepted.
    f.clock.advance(2 * HOUR as i64);
    clock.advance(10 * 60_000);
    client.sync_now().unwrap();
    let state = client.device_certs().unwrap().pop().unwrap();
    assert!(
        state.accepted_ms.is_some(),
        "status {:?}",
        state.last_status
    );
    assert_eq!(client.current_cert().unwrap(), Some(renewed));
    let m2 = f.send();
    client.sync_now().unwrap();
    assert_eq!(bob_message(&client, &m2), ("Open".into(), None));
    let grant = f
        .core()
        .store()
        .release(&m2, &f.bob.mailbox(), &f.bob.kid(), 2)
        .unwrap()
        .unwrap();
    assert_eq!(cert_of(&grant.grant).0, renewed.0);

    // A restart keeps the new key: grants sealed to it still open.
    drop(client);
    let (mut client, _link) = bob_client(&f, clock, &vault);
    let m3 = f.send();
    client.sync_now().unwrap();
    assert_eq!(bob_message(&client, &m3), ("Open".into(), None));
    assert_eq!(client.current_cert().unwrap(), Some(renewed));
}

/// New mail carries the newest certificate the home node has accepted:
/// the enrolment one while a renewal waits on status 23 (a device whose
/// clock runs ahead would otherwise send a certificate that recipients,
/// judging it by the node's clock, refuse), then the renewal once taken.
#[test]
fn new_mail_carries_the_certificate_the_node_accepted() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    clock.advance(2 * HOUR as i64);
    let vault = MemoryVault::default();
    let (mut client, _link) = bob_client(&f, clock.clone(), &vault);
    client.sync_now().unwrap();
    let renewed = client.renew_device().unwrap();
    client.sync_now().unwrap();
    assert_eq!(client.device_certs().unwrap()[0].last_status, Some(23));
    let draft = mm_client::Draft {
        to: f.alice.secrets.address.clone(),
        subject: "hello".into(),
        body: "from Bob".into(),
        ..mm_client::Draft::default()
    };
    let sent_and_opened = |client: &mut Client| {
        let before = f.log(&f.alice.mailbox(), kind::INCOMING).len();
        client.send(&draft).unwrap();
        for _ in 0..20 {
            client.sync_now().unwrap();
            if f.log(&f.alice.mailbox(), kind::INCOMING).len() > before {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        f.open_last(&f.alice)
    };
    assert_eq!(
        sent_and_opened(&mut client).sender_cert.map(|o| o.0),
        Some(enrolled(&f, &f.bob).0),
        "mail carried a renewal the node had not accepted"
    );

    f.clock.advance(2 * HOUR as i64);
    clock.advance(10 * 60_000);
    client.sync_now().unwrap();
    assert!(client.device_certs().unwrap()[0].accepted_ms.is_some());
    assert_eq!(
        sent_and_opened(&mut client).sender_cert,
        Some(renewed),
        "mail did not carry the accepted renewal"
    );
}

/// A renewal's `not_before` is at most `cert_skew_tolerance` before its
/// signing time, never after it, and never before the older certificate's
/// (design §11.4): a second renewal made after the device's clock stepped
/// back keeps the first one's `not_before`.
#[test]
fn a_renewal_never_starts_before_the_older_certificate() {
    let f = Fixture::new();
    let t = f.clock.now();
    let first = f.bob.crypto.renew_device(t).unwrap();
    assert_eq!(first.not_before_ms, t - CERT_SKEW_TOLERANCE_MS);
    let second = f.bob.crypto.renew_device(t - HOUR / 2).unwrap();
    assert_eq!(second.not_before_ms, first.not_before_ms);
    assert!(second.hlc > first.hlc);
}

/// The device keeps the key of a renewal until 30 days past its
/// `not_after`, so late grants still open; after that the client deletes
/// it at its next start.
#[test]
fn an_own_key_is_deleted_30_days_after_its_certificate_ends() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let vault = MemoryVault::default();
    let (mut client, _link) = bob_client(&f, clock.clone(), &vault);
    let renewed = client.renew_device().unwrap();
    let end = client.device_certs().unwrap()[0].not_after_ms;
    drop(client);
    let to_end = end as i64 - clock.now() as i64;
    clock.advance(to_end + 29 * 86_400_000);
    let (client, _link) = bob_client(&f, clock.clone(), &vault);
    assert_eq!(
        client.device_certs().unwrap().first().map(|c| c.oid),
        Some(renewed),
        "deleted within 30 days of its end"
    );
    drop(client);
    clock.advance(2 * 86_400_000);
    let (client, _link) = bob_client(&f, clock, &vault);
    assert!(
        client.device_certs().unwrap().is_empty(),
        "kept more than 30 days past its end"
    );
}

/// Row 31's notice: shown only when the node had accepted the newer
/// certificate before the message's first Release went out and still used
/// an older one; a first Release that went out before the acceptance, and
/// whose answer was lost, raises none when its repeat returns the old
/// grant.
#[test]
fn the_client_notices_only_a_server_that_used_an_older_key_after_accepting_a_newer() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let vault = MemoryVault::default();
    let (mut client, link) = bob_client(&f, clock.clone(), &vault);
    client.sync_now().unwrap();

    // The first Release reaches the node before the renewal, and its
    // answer is lost; the repeat after the renewal returns the old grant.
    let m1 = f.send();
    link.lock().unwrap().lose_release_answer = true;
    assert!(client.sync_now().unwrap().error.is_some());
    clock.advance(1_000);
    client.renew_device().unwrap();
    client.sync_now().unwrap();
    assert!(client.device_certs().unwrap()[0].accepted_ms.is_some());
    assert_eq!(bob_message(&client, &m1), ("Open".into(), None));

    // A node that answers success to a renewal and keeps sealing to the
    // old key: the notice.
    clock.advance(60_000);
    client.renew_device().unwrap();
    link.lock().unwrap().fake_publish = Some(vec![status::OK]);
    client.sync_now().unwrap();
    let m2 = f.send();
    clock.advance(60_000);
    client.sync_now().unwrap();
    let (state, note) = bob_message(&client, &m2);
    assert_eq!(state, "Open");
    assert_eq!(
        note.as_deref(),
        Some("your server used an older device key for this message")
    );
}

/// No notice either when the newer certificate the node accepted was not
/// valid when the node signed the release: the node rightly used the
/// older one.
#[test]
fn no_notice_when_the_newer_certificate_was_not_yet_valid_at_the_release() {
    let f = Fixture::new();
    // The device's clock is two hours ahead: its renewal is valid from an
    // hour past the node's clock. A node that answers success at once
    // (wrongly, row 31's fault 4) still seals the next delivery to the old
    // key, and rightly so.
    let clock = Arc::new(TestClock::default());
    clock.advance(2 * HOUR as i64);
    let vault = MemoryVault::default();
    let (mut client, link) = bob_client(&f, clock.clone(), &vault);
    client.sync_now().unwrap();
    client.renew_device().unwrap();
    link.lock().unwrap().fake_publish = Some(vec![status::OK]);
    client.sync_now().unwrap();
    link.lock().unwrap().fake_publish = None;
    clock.advance(1_000);
    let m = f.send();
    client.sync_now().unwrap();
    assert_eq!(bob_message(&client, &m), ("Open".into(), None));
}

/// A renewal made on another connection to the same mailbox (an app
/// window) reaches the connection that syncs: it publishes the certificate
/// and opens grants sealed to the new key.
#[test]
fn a_renewal_from_another_connection_opens_on_the_syncing_one() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let vault = MemoryVault::default();
    let (mut syncing, _link) = bob_client(&f, clock.clone(), &vault);
    syncing.sync_now().unwrap();
    let (mut window, _) = bob_client(&f, clock.clone(), &vault);
    let renewed = window.renew_device().unwrap();
    syncing.sync_now().unwrap();
    assert_eq!(syncing.current_cert().unwrap(), Some(renewed));
    let m = f.send();
    syncing.sync_now().unwrap();
    assert_eq!(bob_message(&syncing, &m), ("Open".into(), None));
    let grant = f
        .core()
        .store()
        .release(&m, &f.bob.mailbox(), &f.bob.kid(), 2)
        .unwrap()
        .unwrap();
    assert_eq!(cert_of(&grant.grant).0, renewed.0);
}

impl Fixture {
    /// The enrolment time the fixture gave Bob's device (its certificate
    /// is the one the node stored at enrolment).
    fn bob_issued(&self) -> u64 {
        let l = self.core().limits;
        let first = self
            .core()
            .store()
            .device_certs(&self.bob.kid())
            .unwrap()
            .into_iter()
            .filter_map(|b| SignedObject::decode(&b, &l).ok())
            .filter_map(|o| o.parse::<DeviceCert>(&l).ok())
            .min_by_key(|c| c.header.hlc)
            .unwrap();
        first.header.hlc >> 16
    }
}

/// A renewal's `not_before` lies up to `cert_skew_tolerance` before its
/// signing time (design §11.4), so a node whose clock is up to that much
/// behind the device's takes it at once.
#[test]
fn a_node_whose_clock_is_behind_takes_a_renewal_at_once() {
    let f = Fixture::new();
    let renewal = f
        .bob
        .crypto
        .renew_device(f.clock.now() + 50 * 60_000)
        .unwrap();
    assert_eq!(
        Fixture::publish(f.core(), &f.bob.kid(), std::slice::from_ref(&renewal.cert)),
        vec![status::OK]
    );
    let m = f.send();
    let g = Fixture::release(f.core(), &f.bob.kid(), &f.delivery_for(&m)).unwrap();
    assert_eq!(cert_of(&g).0, renewal.oid.0);
}

/// Row 45: a device on a slow link holds only the records it needs, so
/// the sender's may be missing when a message that asks for a read
/// receipt is shown. Showing it then neither fails nor loses the receipt:
/// the device looks the sender up and sends the receipt at a later sync.
#[test]
fn a_read_receipt_waits_for_the_senders_record() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let vault = MemoryVault::default();
    let (mut client, link) = bob_client_on(&f, clock, &vault, mm_net::link::LinkClass::Severe);
    // Every Lookup until the message is shown finds nothing.
    link.lock().unwrap().hide_lookups = u32::MAX;
    let m = f.send();
    client.sync_now().unwrap();
    let id = client
        .list(mm_client::Folder::Inbox)
        .unwrap()
        .into_iter()
        .find(|s| s.msg_id == Some(m))
        .unwrap()
        .id;
    let shown = client.open_message(id).unwrap();
    assert!(shown.read_receipt_requested);
    assert!(!shown.read_receipt_sent, "made without the sender's record");
    link.lock().unwrap().hide_lookups = 0;
    client.sync_now().unwrap();
    assert!(client.message(id).unwrap().read_receipt_sent);
    assert_eq!(f.log(&f.alice.mailbox(), kind::READ_CAPSULE).len(), 1);
}

/// Row 45: a device on a slow link keeps only the records it needs, and
/// its link starts each run with none. The records the client stored for
/// the people it mailed are handed back at start and checked once the
/// trust feed is here, so receipts from those people's devices still
/// verify after a restart (a record of another node's user, which this
/// device's own node would not send).
#[test]
fn a_restarted_client_still_knows_its_recipients() {
    let f = Fixture::with_remote();
    let clock = Arc::new(TestClock::default());
    let vault = MemoryVault::default();
    let (carol, mailbox, material) = f.remote.as_ref().unwrap().carol.clone();
    let severe = mm_net::link::LinkClass::Severe;
    {
        let (mut client, _, _) = bob_client_with_dir(&f, clock.clone(), &vault, severe);
        client
            .add_directory_records(&[mm_client::DirectoryRecord {
                address: carol.clone(),
                mailbox: mm_client::MailboxId(mailbox.0),
                material,
            }])
            .unwrap();
    }
    let (mut client, _, dir) = bob_client_with_dir(&f, clock, &vault, severe);
    assert!(dir.record(&carol).is_none(), "checked only with the feed");
    client.sync_now().unwrap();
    let held = dir.record(&carol).expect("Carol's stored record is held");
    assert_eq!(held.devices.len(), 1);
}
