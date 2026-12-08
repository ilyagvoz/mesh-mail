//! Certified read on the client (design §11.5): the status-2 receipt is
//! signed only on the user's open, at most once per message, kept before it
//! is sent and sent again byte for byte; the open finishes whatever the
//! link does meanwhile; grants that do not match are refused.

use crate::common;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, Fault, ManualClock, Op, SeededRng, TestCrypto};
use mm_client::{
    Certified, Client, ClientParts, CountedStatements, CryptoError, DeliveryState, DeviceCounter,
    DirectoryRecord, Folder, GrantCert, IncomingError, IncomingMail, KeyVault, LocalId, MailCrypto,
    NotCounted, OpenedMessage, OutgoingReceipt, OwnCert, SealedVariant, StatementInfo,
    StatementKind,
};
use mm_client::{Composed, MessageId, Oid, SentCopy};

const ALICE: &str = "alice@north";
const BOB: &str = "bob@south";

fn mesh() -> (FakeNode, ManualClock) {
    let node = FakeNode::new();
    node.add_user(ALICE);
    node.add_user(BOB);
    (node, ManualClock::new(T0))
}

/// Bob's inbox id of the one message he holds.
fn only(client: &Client) -> LocalId {
    let list = client.list(Folder::Inbox).unwrap();
    assert_eq!(list.len(), 1);
    list[0].id
}

/// Statements of `kind` filed for Alice, as her client holds them.
fn alice_holds(alice: &Client, m: &MessageId, kind: &StatementKind) -> usize {
    alice
        .receipts(m)
        .unwrap()
        .iter()
        .filter(|r| r.kind == *kind)
        .count()
}

#[test]
fn a_certified_message_is_signed_for_only_when_opened() {
    let (node, clock) = mesh();
    let (a, b) = (Device::new(ALICE, &clock), Device::new(BOB, &clock));
    let (mut alice, mut bob) = (a.open(&node), b.open(&node));
    let id = alice
        .send(&mm_client::Draft {
            certified_read: true,
            ..draft(BOB, "Contract", "Sign here.")
        })
        .unwrap();
    settle(&mut alice);
    let m = alice.message(id).unwrap().msg_id.unwrap();
    settle(&mut bob);

    let id = only(&bob);
    for _ in 0..3 {
        let d = bob.open_message(id).unwrap();
        assert_eq!(d.certified, Some(Certified::Waiting));
        assert!(d.body.is_empty() && d.locked_reason.is_some());
        settle(&mut bob);
    }
    assert_eq!(
        bob.list(Folder::Inbox).unwrap()[0].certified,
        Some(Certified::Waiting)
    );
    assert_eq!(node.calls(Op::OpenRelease), 0, "asked for K3 unopened");
    settle(&mut alice);
    assert_eq!(alice_holds(&alice, &m, &StatementKind::CertifiedOpen), 0);
    assert_eq!(
        alice.list(Folder::Sent).unwrap()[0].delivery,
        Some(DeliveryState::Delivered(1))
    );

    bob.open_certified(id).unwrap();
    settle(&mut bob);
    // The signed open is signed before the message is checked: it is no
    // proof of reading (§11.5), so Alice sees "read" only once Bob's app
    // shows the message and sends its status-1 receipt.
    settle(&mut alice);
    assert_eq!(alice_holds(&alice, &m, &StatementKind::CertifiedOpen), 1);
    assert_eq!(alice_holds(&alice, &m, &StatementKind::Read), 0);
    assert_eq!(
        alice.list(Folder::Sent).unwrap()[0].delivery,
        Some(DeliveryState::Delivered(1))
    );
    let d = bob.open_message(id).unwrap();
    assert_eq!(d.certified, Some(Certified::Opened));
    assert_eq!(d.body, "Sign here.");
    assert!(d.read_receipt_sent);
    settle(&mut bob);
    // Opened: a second open signs nothing.
    bob.open_certified(id).unwrap();
    settle(&mut bob);
    assert_eq!(node.open_requests().len(), 1);

    settle(&mut alice);
    assert_eq!(alice_holds(&alice, &m, &StatementKind::CertifiedOpen), 1);
    assert_eq!(alice_holds(&alice, &m, &StatementKind::Read), 1);
    assert_eq!(
        alice.list(Folder::Sent).unwrap()[0].delivery,
        Some(DeliveryState::Read)
    );
}

/// Mail that did not ask for certified read is not opened this way.
#[test]
fn only_certified_mail_takes_a_certified_open() {
    let (node, clock) = mesh();
    let b = Device::new(BOB, &clock);
    let mut bob = b.open(&node);
    node.deliver_from(ALICE, &[BOB], "Plain", "hello", false);
    settle(&mut bob);
    let id = only(&bob);
    assert!(bob.open_certified(id).is_err());
    assert_eq!(bob.message(id).unwrap().certified, None);
    assert!(node.open_requests().is_empty());
}

/// Opened offline, even before the device has its K2: the receipt is
/// signed once and kept, a restart keeps it, and the open finishes when
/// the server is back, without the user opening again.
#[test]
fn an_offline_open_finishes_later_with_one_receipt() {
    let (node, clock) = mesh();
    let b = Device::new(BOB, &clock);
    let (mut bob, w) = watched(&b, &node, 1);
    node.deliver_certified_from(ALICE, &[BOB], "Offline", "kept");
    // Pulled, but the link drops before the Release.
    node.inject(Op::Release, Fault::Unreachable);
    assert!(bob.sync_now().unwrap().error.is_some());
    let id = only(&bob);
    node.set_reachable(false);
    let d = bob.open_certified(id).unwrap();
    assert_eq!(d.certified, Some(Certified::Opening));
    bob.open_certified(id).unwrap();
    assert_eq!(w.signed.load(Ordering::SeqCst), 1, "signed twice before K2");
    assert!(bob.sync_now().unwrap().error.is_some());
    drop(bob);
    let (mut bob, w) = watched(&b, &node, 3);
    assert_eq!(bob.message(id).unwrap().certified, Some(Certified::Opening));
    bob.open_certified(id).unwrap();
    node.set_reachable(true);
    settle(&mut bob);
    assert_eq!(bob.message(id).unwrap().body, "kept");
    assert_eq!(
        w.signed.load(Ordering::SeqCst),
        0,
        "signed again after a restart"
    );
    assert_eq!(node.open_requests().len(), 1);
}

/// A lost answer, a call that never reached the node and a refusal that
/// may pass are all asked again, each time with the stored bytes.
#[test]
fn every_repeat_sends_the_same_receipt() {
    for fault in [
        Fault::LoseReply,
        Fault::Unreachable,
        Fault::Busy { retry_after_ms: 10 },
        Fault::Refuse { code: 15 },
        // A node that does not know op 25 yet.
        Fault::Refuse { code: 2 },
    ] {
        let (node, clock) = mesh();
        let b = Device::new(BOB, &clock);
        let mut bob = b.open(&node);
        node.deliver_certified_from(ALICE, &[BOB], "Repeat", "again");
        settle(&mut bob);
        let id = only(&bob);
        bob.open_certified(id).unwrap();
        node.inject(Op::OpenRelease, fault);
        bob.sync_now().unwrap();
        assert_eq!(
            bob.message(id).unwrap().certified,
            Some(Certified::Opening),
            "{fault:?}"
        );
        clock.advance_ms(60_000);
        settle(&mut bob);
        assert_eq!(bob.message(id).unwrap().body, "again", "{fault:?}");
        // Faults other than a lost answer stop the call before the node
        // reads it; the node records the receipts it read.
        assert_eq!(node.calls(Op::OpenRelease), 2, "{fault:?}");
        let sent = node.open_requests();
        let reached = if fault == Fault::LoseReply { 2 } else { 1 };
        assert_eq!(sent.len(), reached, "{fault:?}");
        assert!(sent.iter().all(|r| *r == sent[0]), "{fault:?}");
    }
}

/// A refusal that cannot pass keeps the message, with the reason, and
/// signs nothing more.
#[test]
fn a_final_refusal_keeps_the_message_and_signs_no_more() {
    let (node, clock) = mesh();
    let b = Device::new(BOB, &clock);
    let mut bob = b.open(&node);
    node.deliver_certified_from(ALICE, &[BOB], "Refused", "never");
    settle(&mut bob);
    let id = only(&bob);
    bob.open_certified(id).unwrap();
    node.inject(Op::OpenRelease, Fault::Refuse { code: 6 });
    settle(&mut bob);
    let d = bob.message(id).unwrap();
    assert!(
        d.locked_reason
            .as_deref()
            .is_some_and(|r| r.contains("status 6")),
        "{:?}",
        d.locked_reason
    );
    assert_eq!(bob.list(Folder::Inbox).unwrap().len(), 1);
    bob.open_certified(id).unwrap();
    settle(&mut bob);
    assert_eq!(
        node.calls(Op::OpenRelease),
        1,
        "asked again after a final refusal"
    );
}

/// A K3 that does not match its hash is refused with code 4, and a K2 that
/// does not match is refused before the user is asked to open anything.
#[test]
fn grants_that_do_not_match_are_refused() {
    let (node, clock) = mesh();
    let (a, b) = (Device::new(ALICE, &clock), Device::new(BOB, &clock));
    let mut alice = a.open(&node);
    let (mut bob, w) = watched(&b, &node, 1);
    let send = |alice: &mut Client, subject: &str| {
        let id = alice
            .send(&mm_client::Draft {
                certified_read: true,
                ..draft(BOB, subject, "x")
            })
            .unwrap();
        settle(alice);
        alice.message(id).unwrap().msg_id.unwrap()
    };

    let m3 = send(&mut alice, "bad K3");
    settle(&mut bob);
    let id = only(&bob);
    node.tamper_next_k3();
    bob.open_certified(id).unwrap();
    settle(&mut bob);
    let d = bob.message(id).unwrap();
    assert!(d.locked_reason.unwrap().contains("reason code 4"));
    assert_eq!(d.certified, None);
    settle(&mut alice);
    assert_eq!(
        alice_holds(&alice, &m3, &StatementKind::Rejected { code: 4 }),
        1
    );

    node.tamper_next_grant();
    let m2 = send(&mut alice, "bad K2");
    settle(&mut bob);
    let id2 = bob
        .list(Folder::Inbox)
        .unwrap()
        .into_iter()
        .find(|s| s.msg_id == Some(m2))
        .unwrap()
        .id;
    assert_eq!(bob.message(id2).unwrap().certified, None);
    bob.open_certified(id2).unwrap();
    settle(&mut bob);
    assert_eq!(
        w.signed.load(Ordering::SeqCst),
        1,
        "signed for a refused message"
    );
    assert_eq!(node.open_requests().len(), 1);
    settle(&mut alice);
    assert_eq!(
        alice_holds(&alice, &m2, &StatementKind::Rejected { code: 4 }),
        1
    );
}

// ----- two connections ------------------------------------------------

type Hook = Box<dyn FnOnce() + Send>;

/// [`TestCrypto`] that counts the certified opens it signs, can run a step
/// (another connection's open, a crash) just before signing one, and can
/// fail one signing or one open as a local fault.
struct Watched {
    inner: TestCrypto,
    signed: Arc<AtomicU32>,
    before_sign: Arc<Mutex<Option<Hook>>>,
    fail_sign: Arc<AtomicBool>,
    fail_open: Arc<AtomicBool>,
    receipts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MailCrypto for Watched {
    fn seal(
        &self,
        message: &Composed,
        keys: &[DirectoryRecord],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<SealedVariant>, CryptoError> {
        self.inner.seal(message, keys, counter)
    }
    fn check_incoming(
        &self,
        mail: &IncomingMail,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, IncomingError> {
        self.inner.check_incoming(mail, counter)
    }
    fn open_incoming(
        &self,
        mail: &IncomingMail,
        grant: &[u8],
        delivery: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        self.inner.open_incoming(mail, grant, delivery, counter)
    }
    fn open_sent_copy(&self, copy: &SentCopy) -> Result<OpenedMessage, CryptoError> {
        self.inner.open_sent_copy(copy)
    }
    fn read_receipt(
        &self,
        mail: &IncomingMail,
        opened: &OpenedMessage,
        delivery: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OutgoingReceipt, CryptoError> {
        self.inner.read_receipt(mail, opened, delivery, counter)
    }
    fn verify_statement(
        &self,
        statement: &[u8],
        stamp: Option<&[u8]>,
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted> {
        self.inner.verify_statement(statement, stamp, counted)
    }
    fn open_capsule(
        &self,
        msg_id: &MessageId,
        capsule: &[u8],
        stamp: &[u8],
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted> {
        self.inner.open_capsule(msg_id, capsule, stamp, counted)
    }
    fn directory_generation(&self) -> u64 {
        self.inner.directory_generation()
    }
    fn open_attachment(
        &self,
        reference: &[u8],
        chunks: &[Vec<u8>],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.open_attachment(reference, chunks)
    }
    fn device_ack(
        &self,
        upto_seq: u64,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.device_ack(upto_seq, counter)
    }
    fn add_own_certs(&self, certs: &[OwnCert]) {
        self.inner.add_own_certs(certs);
    }
    fn grant_cert(&self, grant: &[u8]) -> Option<GrantCert> {
        self.inner.grant_cert(grant)
    }
    fn enrolled_cert(&self) -> Option<Oid> {
        self.inner.enrolled_cert()
    }
    fn check_certified(
        &self,
        mail: &IncomingMail,
        grant: &[u8],
        delivery: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<(), IncomingError> {
        self.inner.check_certified(mail, grant, delivery, counter)
    }
    fn certified_open(
        &self,
        mail: &IncomingMail,
        delivery: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError> {
        let hook = self.before_sign.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        if self.fail_sign.swap(false, Ordering::SeqCst) {
            return Err(CryptoError("the device counter could not be stored".into()));
        }
        self.signed.fetch_add(1, Ordering::SeqCst);
        let r = self.inner.certified_open(mail, delivery, counter)?;
        self.receipts.lock().unwrap().push(r.clone());
        Ok(r)
    }
    fn open_certified(
        &self,
        mail: &IncomingMail,
        k2: &[u8],
        read: &[u8],
        k3: &[u8],
        delivery: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        if self.fail_open.swap(false, Ordering::SeqCst) {
            return Err(IncomingError::Local(CryptoError(
                "the device counter could not be stored".into(),
            )));
        }
        self.inner
            .open_certified(mail, k2, read, k3, delivery, counter)
    }
}

struct Watch {
    signed: Arc<AtomicU32>,
    before_sign: Arc<Mutex<Option<Hook>>>,
    fail_sign: Arc<AtomicBool>,
    fail_open: Arc<AtomicBool>,
    receipts: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn watched(device: &Device, node: &FakeNode, seed: u64) -> (Client, Watch) {
    let signed = Arc::new(AtomicU32::new(0));
    let before_sign = Arc::new(Mutex::new(None));
    let fail_sign = Arc::new(AtomicBool::new(false));
    let fail_open = Arc::new(AtomicBool::new(false));
    let receipts = Arc::new(Mutex::new(Vec::new()));
    let parts = ClientParts {
        node: Box::new(node.link(&device.address)),
        crypto: Box::new(Watched {
            inner: TestCrypto::new(
                &device.address,
                Box::new(device.clock.clone()),
                Box::new(SeededRng::new(seed)),
            ),
            signed: signed.clone(),
            before_sign: before_sign.clone(),
            fail_sign: fail_sign.clone(),
            fail_open: fail_open.clone(),
            receipts: receipts.clone(),
        }),
        clock: Box::new(device.clock.clone()),
        rng: Box::new(SeededRng::new(seed + 1)),
        params: device.params.clone(),
    };
    let client = Client::open(
        &device.path,
        &device.address,
        device.vault.as_ref() as &dyn KeyVault,
        parts,
    )
    .unwrap();
    (
        client,
        Watch {
            signed,
            before_sign,
            fail_sign,
            fail_open,
            receipts,
        },
    )
}

/// Two connections to one mailbox (the app window and its sync) open the
/// same message at once: while one signs, the other signs nothing.
#[test]
fn two_connections_opening_at_once_sign_once() {
    let (node, clock) = mesh();
    let b = Device::new(BOB, &clock);
    let (mut window, wa) = watched(&b, &node, 1);
    let (mut other, wb) = watched(&b, &node, 2);
    node.deliver_certified_from(ALICE, &[BOB], "Race", "once");
    settle(&mut other);
    let id = only(&window);
    let other = Arc::new(Mutex::new(other));
    let o = other.clone();
    *wa.before_sign.lock().unwrap() = Some(Box::new(move || {
        o.lock().unwrap().open_certified(id).unwrap();
    }));
    window.open_certified(id).unwrap();
    assert_eq!(wa.signed.load(Ordering::SeqCst), 1);
    assert_eq!(
        wb.signed.load(Ordering::SeqCst),
        0,
        "both connections signed"
    );
    let mut other = Arc::try_unwrap(other).ok().unwrap().into_inner().unwrap();
    settle(&mut other);
    assert_eq!(window.message(id).unwrap().body, "once");
    assert_eq!(node.open_requests().len(), 1);
}

/// A connection that stopped while signing (its receipt never stored)
/// holds off others for a minute only; one that failed to sign lets go at
/// once.
#[test]
fn a_connection_that_stopped_while_signing_lets_go() {
    let (node, clock) = mesh();
    let b = Device::new(BOB, &clock);
    let (mut bob, w) = watched(&b, &node, 1);
    node.deliver_certified_from(ALICE, &[BOB], "Stopped", "resumed");
    settle(&mut bob);
    let id = only(&bob);
    *w.before_sign.lock().unwrap() = Some(Box::new(|| panic!("the app stopped")));
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = bob.open_certified(id);
    }));
    assert!(stopped.is_err());
    drop(bob);
    let (mut bob, w) = watched(&b, &node, 3);
    bob.open_certified(id).unwrap();
    assert_eq!(
        w.signed.load(Ordering::SeqCst),
        0,
        "signed under a live claim"
    );
    assert_eq!(bob.message(id).unwrap().certified, Some(Certified::Waiting));
    clock.advance_ms(61_000);
    bob.open_certified(id).unwrap();
    assert_eq!(w.signed.load(Ordering::SeqCst), 1);
    settle(&mut bob);
    assert_eq!(bob.message(id).unwrap().body, "resumed");
}

/// A signing that failed stores nothing and holds nothing: the next open
/// signs at once. An open that failed on this device keeps its K3, so the
/// next pass opens without asking the node again.
#[test]
fn local_faults_are_tried_again_without_asking_twice() {
    let (node, clock) = mesh();
    let b = Device::new(BOB, &clock);
    let (mut bob, w) = watched(&b, &node, 1);
    node.deliver_certified_from(ALICE, &[BOB], "Fault", "through");
    settle(&mut bob);
    let id = only(&bob);
    w.fail_sign.store(true, Ordering::SeqCst);
    assert!(bob.open_certified(id).is_err());
    assert_eq!(bob.message(id).unwrap().certified, Some(Certified::Waiting));
    bob.open_certified(id).unwrap();
    assert_eq!(w.signed.load(Ordering::SeqCst), 1);
    w.fail_open.store(true, Ordering::SeqCst);
    bob.sync_now().unwrap();
    assert!(
        !w.fail_open.load(Ordering::SeqCst),
        "the open was not tried"
    );
    assert_eq!(bob.message(id).unwrap().certified, Some(Certified::Opening));
    settle(&mut bob);
    assert_eq!(bob.message(id).unwrap().body, "through");
    assert_eq!(node.calls(Op::OpenRelease), 1, "asked for K3 twice");
}

/// A connection held up for over a minute while it signs loses its claim,
/// and another may sign meanwhile. The first receipt stored is the one
/// kept and sent: the late one replaces nothing.
#[test]
fn a_late_signer_does_not_replace_a_stored_receipt() {
    let (node, clock) = mesh();
    let b = Device::new(BOB, &clock);
    let (mut slow, ws) = watched(&b, &node, 1);
    let (other, wo) = watched(&b, &node, 2);
    node.deliver_certified_from(ALICE, &[BOB], "Late", "first kept");
    settle(&mut slow);
    let id = only(&slow);
    let other = Arc::new(Mutex::new(other));
    let (o, c) = (other.clone(), clock.clone());
    *ws.before_sign.lock().unwrap() = Some(Box::new(move || {
        c.advance_ms(61_000);
        o.lock().unwrap().open_certified(id).unwrap();
    }));
    slow.open_certified(id).unwrap();
    assert_eq!(ws.signed.load(Ordering::SeqCst), 1);
    assert_eq!(wo.signed.load(Ordering::SeqCst), 1);
    settle(&mut slow);
    assert_eq!(slow.message(id).unwrap().body, "first kept");
    let first = wo.receipts.lock().unwrap()[0].clone();
    assert_eq!(
        node.open_requests(),
        vec![first],
        "the late receipt was sent"
    );
}
