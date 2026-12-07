//! Certified read on the client (design §11.5), against a real node and the
//! real crypto on both sides: the recipient's client shows a certified
//! message as waiting, signs its status-2 ReadReceipt only when the user
//! opens it, asks the node for K3 (OpenRelease, op 25), opens the message
//! with the key the K2 grant's certificate names (key 23), and finishes an
//! open the link or the node cut short with the receipt it stored, never a
//! second one.

use mm_client::{Certified, Client, ClientParts, DeliveryState, Folder, MemoryVault, Params};
use mm_core::types::{DeviceCert, Grant, ReadReceipt, ReadStatus, ReleaseReceipt, Which};
use mm_net::{Request, Response};

use super::*;
use crate::client::{LinkConfig, QuicHomeNode};

const DAY: u64 = 86_400_000;

/// What the in-process link does, and which node it reaches.
struct Link {
    /// The node: swapped for a fresh one over the same data at a restart.
    core: Arc<MailCore>,
    /// Nothing reaches the node.
    down: bool,
    /// The node carries out the next OpenRelease, and the answer is lost.
    lose_open_answer: bool,
    /// Every Release answer carries a K2 grant whose ciphertext was
    /// changed on the way (a node or a link that cheats).
    tamper_release: bool,
    /// The receipt of every OpenRelease that reached the node.
    opens: Vec<Vec<u8>>,
}

type SharedLink = Arc<Mutex<Link>>;

fn link(f: &Fixture) -> SharedLink {
    Arc::new(Mutex::new(Link {
        core: f.core().clone(),
        down: false,
        lose_open_answer: false,
        tamper_release: false,
        opens: Vec::new(),
    }))
}

/// A Release answer whose grants' ciphertexts were changed on the way.
fn tampered(body: &Value) -> Value {
    let lim = mm_core::params::Limits::default();
    let outcomes = proto::array_at(body, 0, "outcomes")
        .unwrap()
        .iter()
        .map(|o| {
            let msg_id = proto::bytes_at(o, 0, "msg_id").unwrap();
            let grant = proto::opt_bytes_at(o, 1).map(|b| {
                let v = mm_core::cbor::decode(&b, lim.max_object_bytes).unwrap();
                let mut g = Grant::from_value(&v, &lim).unwrap();
                g.ct[0] ^= 1;
                Value::bytes(mm_core::cbor::encode(&g.to_value()))
            });
            Value::map([
                (0, Value::bytes(msg_id)),
                (1, grant.unwrap_or(Value::Null)),
                (2, Value::Uint(proto::u64_at(o, 2, "status").unwrap())),
            ])
        })
        .collect();
    Value::map([(0, Value::Array(outcomes))])
}

/// The enrolment time of `user`'s device (its first certificate on the
/// node).
fn issued(f: &Fixture, user: &User) -> u64 {
    let l = f.core().limits;
    f.core()
        .store()
        .device_certs(&user.kid())
        .unwrap()
        .into_iter()
        .filter_map(|b| SignedObject::decode(&b, &l).ok())
        .filter_map(|o| o.parse::<DeviceCert>(&l).ok())
        .map(|c| c.header.hlc >> 16)
        .min()
        .unwrap()
}

/// `user`'s real client over an in-process link, with its own clock and
/// database (`name`).
fn client(
    f: &Fixture,
    user: &User,
    name: &str,
    clock: &Arc<TestClock>,
    vault: &MemoryVault,
    link: &SharedLink,
) -> Client {
    let kid = user.kid();
    let l = link.clone();
    let node: crate::client::InProcess = Box::new(move |req: &Request| {
        let mut l = l.lock().unwrap();
        if l.down {
            return None;
        }
        let core = l.core.clone();
        let mut r: Response = core.handle_now(PeerId(kid.0), req);
        if req.op == proto::op::RELEASE && l.tamper_release && r.status == status::OK {
            r.body = tampered(&r.body);
        }
        if req.op == proto::op::OPEN_RELEASE {
            l.opens
                .push(proto::bytes_at(&req.body, 0, "receipt").unwrap());
            if std::mem::take(&mut l.lose_open_answer) {
                return None;
            }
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
        link: mm_net::link::LinkClass::Lan.settings(),
    };
    let (cert, _) = user.secrets.enrolment(&f.mesh, issued(f, user));
    let crypto = CoreCrypto::new(
        user.secrets.clone(),
        cert,
        dir.clone(),
        Box::new(SharedClock(clock.clone())),
    );
    Client::open(
        &f.tmp.path().join(name),
        &user.secrets.address,
        vault,
        ClientParts {
            node: Box::new(QuicHomeNode::in_process(cfg, dir, node)),
            crypto: Box::new(crypto),
            clock: Box::new(SharedClock(clock.clone())),
            rng: Box::new(mm_client::OsRng),
            params: Params::default(),
        },
    )
    .unwrap()
}

/// A fresh node over the fixture node's data, as after a restart: what it
/// knows comes from its store alone.
fn restarted(f: &Fixture) -> Arc<MailCore> {
    let signing = SigningKey::from_seed(&seed("node n1"));
    let entry = NodeEntry {
        id: signing.kid().0,
        key: signing.public_key().to_bytes(),
        name: "n1".into(),
    };
    let accounts = ["alice", "bob"]
        .map(|local| {
            let m = seed(&format!("mailbox {local}"));
            Account {
                local: local.into(),
                mailbox: MailboxId(m[..16].try_into().unwrap()),
                uik_pk: SigningKey::from_seed(&seed(&format!("uik {local}")))
                    .public_key()
                    .to_bytes(),
            }
        })
        .to_vec();
    let h = f._rt.handle().clone();
    MailCore::open(
        NodeIdentity {
            name: "n1".into(),
            mesh: f.mesh,
            signing,
            release: KemSecretKey::from_bytes(seed("release n1")),
            release_epoch: 1,
        },
        accounts,
        &f.tmp.path().join("n1"),
        Arc::new(StaticTrust::new(vec![entry])),
        f.clock.clone(),
        Arc::new(move |fut| {
            h.spawn(fut);
        }),
    )
    .unwrap()
}

/// Alice's client sends Bob a certified-read message; returns its id.
fn alice_sends_certified(alice: &mut Client, subject: &str) -> MessageId {
    let id = alice
        .send(&mm_client::Draft {
            to: "bob@n1".into(),
            subject: subject.into(),
            body: format!("the body of {subject}"),
            certified_read: true,
            ..mm_client::Draft::default()
        })
        .unwrap();
    alice.sync_now().unwrap();
    let m = alice.message(id).unwrap().msg_id.expect("sealed");
    assert_eq!(
        alice
            .receipts(&m)
            .unwrap()
            .iter()
            .filter(|r| r.kind == mm_client::StatementKind::Submission)
            .count(),
        1,
        "not submitted"
    );
    m
}

/// The local id of `msg_id` in a client's inbox.
fn local(client: &Client, msg_id: &MessageId) -> mm_client::LocalId {
    client
        .list(Folder::Inbox)
        .unwrap()
        .into_iter()
        .find(|s| s.msg_id == Some(*msg_id))
        .expect("in the inbox")
        .id
}

/// The status-2 ReadReceipts the origin filed for Alice.
fn certified_opens(f: &Fixture) -> Vec<SignedObject> {
    let l = f.core().limits;
    f.log(&f.alice.mailbox(), kind::STATEMENT)
        .iter()
        .map(|b| {
            let (st, _) = proto::read_statement_body(b).unwrap();
            SignedObject::decode(&st, &l).unwrap()
        })
        .filter(|o| {
            o.parse::<ReadReceipt>(&l)
                .is_ok_and(|r| r.body.status == ReadStatus::CertifiedOpen)
        })
        .collect()
}

/// The K3 grant the node stored for Bob's device.
fn stored_k3(f: &Fixture, m: &MessageId) -> Option<Vec<u8>> {
    f.core()
        .store()
        .release(m, &f.bob.mailbox(), &f.bob.kid(), Which::K3 as u8)
        .unwrap()
        .map(|g| g.grant)
}

fn cert_of(grant: &[u8]) -> Oid {
    let l = mm_core::params::Limits::default();
    Grant::from_value(
        &mm_core::cbor::decode(grant, l.max_object_bytes).unwrap(),
        &l,
    )
    .unwrap()
    .release
    .parse::<ReleaseReceipt>(&l)
    .unwrap()
    .body
    .cert
    .oid()
}

/// End to end: a certified message waits on Bob's device and nothing is
/// signed for it until Bob opens it, however often he looks at it; his open
/// signs one status-2 receipt naming his DeliveryReceipt, the node releases
/// K3, the message opens with a verified signature, and the sender holds
/// the receipt (shown as read). Showing it then sends the usual status-1
/// receipt. A second open signs nothing more.
#[test]
fn a_certified_message_opens_only_when_its_reader_signs() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let (va, vb) = (MemoryVault::default(), MemoryVault::default());
    let (la, lb) = (link(&f), link(&f));
    let mut alice = client(&f, &f.alice, "alice.db", &clock, &va, &la);
    let mut bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();

    let m = alice_sends_certified(&mut alice, "terms");
    bob.sync_now().unwrap();
    let id = local(&bob, &m);
    let d = bob.open_message(id).unwrap();
    assert_eq!(d.certified, Some(Certified::Waiting));
    assert!(
        d.locked_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("A certified message is waiting.")),
        "{:?}",
        d.locked_reason
    );
    assert!(d.body.is_empty());
    let summary = bob.list(Folder::Inbox).unwrap().remove(0);
    assert!(summary.locked && summary.certified == Some(Certified::Waiting));
    // Looking and syncing sign nothing and ask for nothing.
    for _ in 0..2 {
        bob.open_message(id).unwrap();
        bob.sync_now().unwrap();
    }
    assert!(lb.lock().unwrap().opens.is_empty(), "K3 asked for unopened");
    assert!(certified_opens(&f).is_empty(), "a receipt signed unopened");
    // K2 was released (the DeliveryReceipt and its release are filed).
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 1);

    let d = bob.open_certified(id).unwrap();
    assert_eq!(d.certified, Some(Certified::Opening));
    bob.sync_now().unwrap();
    let d = bob.open_message(id).unwrap();
    assert_eq!(d.locked_reason, None);
    assert_eq!(d.certified, Some(Certified::Opened));
    assert_eq!(d.body, "the body of terms");
    assert_eq!(d.signature, mm_client::SignatureState::Verified);
    assert!(d.read_receipt_sent, "no status-1 receipt queued on display");

    // One status-2 receipt, naming Bob's DeliveryReceipt, filed once.
    let opens = certified_opens(&f);
    assert_eq!(opens.len(), 1);
    let l = f.core().limits;
    let r = opens[0].parse::<ReadReceipt>(&l).unwrap().body;
    let delivery = bob_delivery_oid(&f, &m);
    assert_eq!((r.msg_id, r.delivery), (m, Some(delivery)));
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), 2, "K2 and K3");
    assert_eq!(lb.lock().unwrap().opens.len(), 1);

    // Opening again signs nothing.
    bob.open_certified(id).unwrap();
    bob.sync_now().unwrap();
    assert_eq!(certified_opens(&f).len(), 1);
    assert_eq!(lb.lock().unwrap().opens.len(), 1);

    // The sender holds the certified open and the read receipt.
    alice.sync_now().unwrap();
    let kinds: Vec<_> = alice
        .receipts(&m)
        .unwrap()
        .into_iter()
        .map(|r| r.kind)
        .collect();
    assert!(
        kinds.contains(&mm_client::StatementKind::CertifiedOpen),
        "{kinds:?}"
    );
    assert!(kinds.contains(&mm_client::StatementKind::Read), "{kinds:?}");
    let sent = alice.list(Folder::Sent).unwrap().remove(0);
    assert_eq!(sent.delivery, Some(DeliveryState::Read));
}

/// The oid of Bob's DeliveryReceipt for `m`, as the origin filed it.
fn bob_delivery_oid(f: &Fixture, m: &MessageId) -> Oid {
    let l = f.core().limits;
    f.log(&f.alice.mailbox(), kind::STATEMENT)
        .iter()
        .map(|b| {
            let (st, _) = proto::read_statement_body(b).unwrap();
            SignedObject::decode(&st, &l).unwrap()
        })
        .find(|o| {
            o.parse::<DeliveryReceipt>(&l)
                .is_ok_and(|d| d.body.msg_id == *m)
        })
        .expect("Bob's DeliveryReceipt filed")
        .oid()
}

/// Offline and cut-off opens: Bob opens with the link down (the receipt is
/// signed and kept, the message says it waits for the server), the link
/// comes back and the node carries out OpenRelease but its answer is lost,
/// and the next pass asks again with the same bytes and opens. The origin
/// files the receipt once.
#[test]
fn an_open_cut_off_by_the_link_finishes_with_the_same_receipt() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let (va, vb) = (MemoryVault::default(), MemoryVault::default());
    let (la, lb) = (link(&f), link(&f));
    let mut alice = client(&f, &f.alice, "alice.db", &clock, &va, &la);
    let mut bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();
    let m = alice_sends_certified(&mut alice, "offline");
    bob.sync_now().unwrap();
    let id = local(&bob, &m);

    lb.lock().unwrap().down = true;
    let d = bob.open_certified(id).unwrap();
    assert_eq!(d.certified, Some(Certified::Opening));
    assert!(
        d.locked_reason
            .as_deref()
            .is_some_and(|r| r.contains("opens when your server releases its key")),
        "{:?}",
        d.locked_reason
    );
    assert!(bob.sync_now().unwrap().error.is_some());
    // A double click while offline signs nothing more.
    bob.open_certified(id).unwrap();

    lb.lock().unwrap().down = false;
    lb.lock().unwrap().lose_open_answer = true;
    assert!(bob.sync_now().unwrap().error.is_some());
    assert!(stored_k3(&f, &m).is_some(), "the node did not release K3");
    assert_eq!(bob.message(id).unwrap().certified, Some(Certified::Opening));
    bob.sync_now().unwrap();
    let d = bob.open_message(id).unwrap();
    assert_eq!(d.body, "the body of offline");

    let opens = lb.lock().unwrap().opens.clone();
    assert_eq!(opens.len(), 2);
    assert_eq!(opens[0], opens[1], "the repeat carried another receipt");
    assert_eq!(certified_opens(&f).len(), 1);
}

/// A node restart between the release and its answer: the restarted node
/// knows the K3 grant it stored and gives the same one to the repeat, and
/// the client restarting too finishes the open from its own store, without
/// the user opening again.
#[test]
fn an_open_survives_a_node_restart_and_a_client_restart() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let (va, vb) = (MemoryVault::default(), MemoryVault::default());
    let (la, lb) = (link(&f), link(&f));
    let mut alice = client(&f, &f.alice, "alice.db", &clock, &va, &la);
    let mut bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();
    let m = alice_sends_certified(&mut alice, "restart");
    bob.sync_now().unwrap();
    let id = local(&bob, &m);

    bob.open_certified(id).unwrap();
    lb.lock().unwrap().lose_open_answer = true;
    assert!(bob.sync_now().unwrap().error.is_some());
    let first = stored_k3(&f, &m).expect("K3 released before the restart");

    // Both restart.
    drop(bob);
    let fresh = restarted(&f);
    lb.lock().unwrap().core = fresh.clone();
    let mut bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    assert_eq!(bob.message(id).unwrap().certified, Some(Certified::Opening));
    let stored = |core: &MailCore| {
        core.store()
            .release(&m, &f.bob.mailbox(), &f.bob.kid(), Which::K3 as u8)
            .unwrap()
            .map(|g| g.grant)
    };
    assert_eq!(
        stored(&fresh),
        Some(first.clone()),
        "not the same node data"
    );
    bob.sync_now().unwrap();
    let d = bob.open_message(id).unwrap();
    assert_eq!(d.body, "the body of restart");
    assert_eq!(stored_k3(&f, &m), Some(first));
    let opens = lb.lock().unwrap().opens.clone();
    assert_eq!(opens.len(), 2);
    assert_eq!(opens[0], opens[1]);
    assert_eq!(certified_opens(&f).len(), 1);
}

/// After device renewals: K2 came under a renewed certificate that the
/// device has since replaced, and the user opened the message while the
/// link was down. The device's clock then passes 30 days beyond that
/// certificate's end and the client restarts: it keeps that key, since K3
/// will be sealed to it, opens the message once the link is back, and
/// drops the key at its next start.
#[test]
fn a_certified_open_after_renewals_keeps_the_key_its_k3_needs() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let (va, vb) = (MemoryVault::default(), MemoryVault::default());
    let (la, lb) = (link(&f), link(&f));
    let mut alice = client(&f, &f.alice, "alice.db", &clock, &va, &la);
    let mut bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();

    let first = bob.renew_device().unwrap();
    bob.sync_now().unwrap();
    assert_eq!(bob.current_cert().unwrap(), Some(first));
    let m = alice_sends_certified(&mut alice, "renewed");
    clock.advance(1_000);
    f.clock.advance(1_000);
    bob.sync_now().unwrap();
    let id = local(&bob, &m);
    let k2 = f
        .core()
        .store()
        .release(&m, &f.bob.mailbox(), &f.bob.kid(), Which::K2 as u8)
        .unwrap()
        .unwrap()
        .grant;
    assert_eq!(cert_of(&k2).0, first.0, "K2 not sealed to the renewal");

    clock.advance(60_000);
    f.clock.advance(60_000);
    let second = bob.renew_device().unwrap();
    bob.sync_now().unwrap();
    assert_eq!(bob.current_cert().unwrap(), Some(second));

    lb.lock().unwrap().down = true;
    bob.open_certified(id).unwrap();
    let end = bob
        .device_certs()
        .unwrap()
        .into_iter()
        .find(|c| c.oid == first)
        .unwrap()
        .not_after_ms;
    drop(bob);
    clock.advance((end + 31 * DAY - clock.now()) as i64);
    let mut bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    assert!(
        bob.device_certs().unwrap().iter().any(|c| c.oid == first),
        "the key a pending K3 needs was deleted"
    );
    lb.lock().unwrap().down = false;
    bob.sync_now().unwrap();
    let d = bob.open_message(id).unwrap();
    assert_eq!(d.body, "the body of renewed", "{:?}", d.locked_reason);
    assert_eq!(cert_of(&stored_k3(&f, &m).unwrap()).0, first.0);

    // Settled: the next start lets the key go.
    drop(bob);
    let bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    assert!(!bob.device_certs().unwrap().iter().any(|c| c.oid == first));
}

// ----- the node's send of a certified open's receipts ------------------

/// Bob's certified mail, its DeliveryReceipt released (K2), and the
/// status-2 ReadReceipt his device signs to open it.
fn signed_open(f: &Fixture) -> (MessageId, Vec<u8>, SignedObject) {
    let m = f.send_certified();
    let d = f.delivery_for(&m);
    Fixture::release(f.core(), &f.bob.kid(), &d).unwrap();
    let dobj = SignedObject::decode(&d, &f.core().limits).unwrap();
    let read = f.bob_signs(mm_crypto::receipt::certified_open(m, dobj.oid()));
    (m, d, read)
}

/// The ReadReceipts filed in Alice's log, as their bytes.
fn read_receipts_filed(f: &Fixture) -> Vec<Vec<u8>> {
    f.log(&f.alice.mailbox(), kind::STATEMENT)
        .iter()
        .map(|b| proto::read_statement_body(b).unwrap().0)
        .filter(|st| {
            SignedObject::decode(st, &f.core().limits).unwrap().t() == ObjectType::ReadReceipt
        })
        .collect()
}

/// A first OpenRelease stores its K3 grant, and then the send of its
/// receipts to the origin fails. The device still gets its grant (a
/// refusal would have the client try again for a key already stored, or
/// give up on the mail), and the node holds the send and retries it with
/// the status-2 receipt the release answers, not the DeliveryReceipt.
#[test]
fn an_open_release_whose_send_fails_still_answers_the_grant() {
    let f = Fixture::new();
    let (_, d, read) = signed_open(&f);
    let releases = f.statements(ObjectType::ReleaseReceipt);
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    let g3 = Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes())
        .expect("the stored grant, not the send's error");
    assert_eq!(held(&f), 1);
    assert!(read_receipts_filed(&f).is_empty());

    f.core().retry_release_sends();
    assert_eq!(held(&f), 0);
    assert_eq!(
        read_receipts_filed(&f),
        vec![read.to_bytes()],
        "the retry did not send the receipt the release answers"
    );
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), releases + 1);
    assert_eq!(delivery_receipts_filed(&f), vec![d]);
    // A repeat answers the same grant, and files nothing twice.
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()),
        Ok(g3)
    );
    assert_eq!(read_receipts_filed(&f).len(), 1);
    assert_eq!(f.statements(ObjectType::ReleaseReceipt), releases + 1);
}

/// A repeat OpenRelease whose send fails answers its stored grant too.
#[test]
fn a_repeat_open_release_whose_send_fails_still_answers_the_grant() {
    let f = Fixture::new();
    let (_, _, read) = signed_open(&f);
    let g3 = Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()).unwrap();
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()),
        Ok(g3)
    );
    assert_eq!(held(&f), 1);
    f.core().retry_release_sends();
    assert_eq!(held(&f), 0);
    assert_eq!(read_receipts_filed(&f), vec![read.to_bytes()]);
}

/// A crash right after a K3 grant is stored: its send is held in the same
/// transaction, so the restart sends it.
#[test]
fn an_open_release_stopped_before_its_send_is_sent_at_restart() {
    let f = Fixture::new();
    let (_, _, read) = signed_open(&f);
    f.core()
        .faults
        .stop_after_release
        .store(1, Ordering::SeqCst);
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()),
        Err(status::INTERNAL)
    );
    assert_eq!(held(&f), 1);
    f.core().attach(f.node.handle.clone());
    assert_eq!(held(&f), 0);
    assert_eq!(read_receipts_filed(&f), vec![read.to_bytes()]);
}

/// A K3 row stored before the store kept the status-2 receipt holds the
/// DeliveryReceipt where that receipt belongs, and the upgrade holds its
/// send. The retry sends its ReleaseReceipt alone, not the DeliveryReceipt
/// as the receipt it answers; a repeat OpenRelease carries the answered
/// receipt, which the row then keeps and sends.
#[test]
fn a_k3_row_from_before_sends_the_read_receipt_it_answers() {
    let f = Fixture::new();
    let (m, d, read) = signed_open(&f);
    f.core().faults.send_receipts.store(1, Ordering::SeqCst);
    let g3 = Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()).unwrap();
    let key = (m, f.bob.mailbox(), f.bob.kid(), Which::K3 as u8);
    f.core().store().put_release_answer(&key, &d).unwrap();
    let stored = f
        .core()
        .store()
        .release(&m, &key.1, &key.2, key.3)
        .unwrap()
        .unwrap();
    let items = f.core().release_items(&key, &stored).unwrap();
    assert_eq!(items.len(), 1, "a DeliveryReceipt sent as the K3's answer");
    assert_ne!(items[0].data, d);

    f.core().retry_release_sends();
    assert_eq!(held(&f), 0);
    assert!(read_receipts_filed(&f).is_empty());
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()),
        Ok(g3)
    );
    assert_eq!(read_receipts_filed(&f), vec![read.to_bytes()]);
    let kept = f.core().store().release(&m, &key.1, &key.2, key.3).unwrap();
    assert_eq!(kept.unwrap().delivery, Some(read.to_bytes()));
}

/// A K2 grant that does not open is refused with code 4 when it comes,
/// before the user is asked to open the message: nothing is signed for it,
/// and K3 is never asked for.
#[test]
fn a_k2_grant_that_does_not_open_is_refused_before_any_signing() {
    let f = Fixture::new();
    let clock = Arc::new(TestClock::default());
    let (va, vb) = (MemoryVault::default(), MemoryVault::default());
    let (la, lb) = (link(&f), link(&f));
    let mut alice = client(&f, &f.alice, "alice.db", &clock, &va, &la);
    let mut bob = client(&f, &f.bob, "bob.db", &clock, &vb, &lb);
    alice.sync_now().unwrap();
    bob.sync_now().unwrap();
    let m = alice_sends_certified(&mut alice, "tampered");
    lb.lock().unwrap().tamper_release = true;
    bob.sync_now().unwrap();
    let id = local(&bob, &m);
    let d = bob.open_certified(id).unwrap();
    assert_eq!(d.certified, None);
    assert!(
        d.locked_reason
            .as_deref()
            .is_some_and(|r| r.contains("reason code 4")),
        "{:?}",
        d.locked_reason
    );
    bob.sync_now().unwrap();
    assert!(lb.lock().unwrap().opens.is_empty(), "signed for a bad K2");
    assert!(certified_opens(&f).is_empty());
}

/// The device opens K3 only with its own status-2 receipt for this
/// delivery, as it stored it: a stored receipt of another kind, or for
/// another delivery, is a fault on this device, not the node's, and is
/// not blamed on the node with code 4.
#[test]
fn the_stored_open_receipt_must_be_this_deliverys() {
    let f = Fixture::new();
    let m = f.send_certified();
    let mail = mm_client::IncomingMail {
        msg_id: m,
        k3_required: true,
        entry: mm_core::cbor::encode(&f.bob_entry(&m).to_value()),
    };
    let d = f.delivery_for(&m);
    let g2 = Fixture::release(f.core(), &f.bob.kid(), &d).unwrap();
    let d_oid = SignedObject::decode(&d, &f.core().limits).unwrap().oid();
    let read = f.bob_signs(mm_crypto::receipt::certified_open(m, d_oid));
    let g3 = Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()).unwrap();
    let open = |receipt: &SignedObject| {
        f.bob.crypto.open_certified(
            &mail,
            &g2,
            &receipt.to_bytes(),
            &g3,
            &d,
            &mut *f.bob.counter.lock().unwrap(),
        )
    };
    let declined = f.bob_signs(mm_crypto::receipt::declined(m, d_oid));
    assert!(
        matches!(open(&declined), Err(mm_client::IncomingError::Local(_))),
        "a receipt of another status"
    );
    let elsewhere = f.bob_signs(mm_crypto::receipt::certified_open(m, Oid([7; 32])));
    assert!(
        matches!(open(&elsewhere), Err(mm_client::IncomingError::Local(_))),
        "a receipt for another delivery"
    );
    // Another status-2 receipt of this device for this delivery (signed
    // before its store was restored, say): the K3 release answers the
    // first, and that is no fault of the node's.
    let again = f.bob_signs(mm_crypto::receipt::certified_open(m, d_oid));
    assert_ne!(again.oid(), read.oid());
    assert!(
        matches!(open(&again), Err(mm_client::IncomingError::Local(_))),
        "the node blamed for another receipt of this device's"
    );
    let opened = open(&read).expect("the right receipt opens");
    assert_eq!(opened.body, "open me");
}

/// A repeat OpenRelease answers the stored grant even when its resend
/// fails before the send (here, a stored grant that no longer reads): the
/// grant is the device's to check, and the node holds the send.
#[test]
fn a_repeat_open_release_answers_its_grant_whatever_the_resend_does() {
    let f = Fixture::new();
    let (m, _, read) = signed_open(&f);
    Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()).unwrap();
    let key = (m, f.bob.mailbox(), f.bob.kid(), Which::K3 as u8);
    f.core().store().set_release_grant(&key, b"not a grant");
    assert_eq!(
        Fixture::open_release(f.core(), &f.bob.kid(), &read.to_bytes()),
        Ok(b"not a grant".to_vec())
    );
    assert_eq!(held(&f), 1);
}
