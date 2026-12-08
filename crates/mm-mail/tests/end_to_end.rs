//! One message from a client on one node to a client on another, over real
//! QUIC sessions, with every receipt back: Submit and SubmissionReceipt
//! from the origin, AcceptReceipt from the destination, DeliveryReceipt
//! and ReleaseReceipt for the device, and the stamped read receipt.

use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mm_client::{Client, Draft, Folder, MemoryVault, SignatureState, StatementKind};
use mm_core::ids::{MailboxId, MeshId};
use mm_core::object::{ObjectType, SignedObject, signature_input};
use mm_core::types::{EvidenceBundle, SubmissionReceipt};
use mm_crypto::keys::MailboxKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey};
use mm_mail::client::{ClientDirectory, DeviceSecrets, LinkConfig, evidence, normalize_text};
use mm_mail::node::{Account, NodeIdentity, StaticTrust};
use mm_mail::proto::NodeEntry;
use mm_mail::wiring::{self, MailNode, NodeSetup};
use mm_net::{PeerId, SharedSecretTrust};
use mm_node::{NodeParams, PeerAddr, SystemClock};
use sha2::{Digest, Sha256};

const SECRET: [u8; 32] = [0x42; 32];

fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct NodeKit {
    name: &'static str,
    signing: SigningKey,
}

impl NodeKit {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            signing: SigningKey::from_seed(&seed(&format!("node {name}"))),
        }
    }

    fn entry(&self) -> NodeEntry {
        NodeEntry {
            id: self.signing.kid().0,
            key: self.signing.public_key().to_bytes(),
            name: self.name.to_owned(),
        }
    }
}

struct UserKit {
    local: &'static str,
    home: usize,
    mailbox: MailboxId,
    uik: SigningKey,
}

impl UserKit {
    fn new(local: &'static str, home: usize) -> Self {
        let m = seed(&format!("mailbox {local}"));
        Self {
            local,
            home,
            mailbox: MailboxId(m[..16].try_into().unwrap()),
            uik: SigningKey::from_seed(&seed(&format!("uik {local}"))),
        }
    }
}

fn start(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    kits: &[NodeKit],
    users: &[UserKit],
    i: usize,
    dir: &Path,
) -> MailNode {
    let _g = rt.enter();
    let kit = &kits[i];
    let me = NodeIdentity {
        name: kit.name.to_owned(),
        mesh,
        signing: SigningKey::from_seed(&kit.signing.to_seed()),
        release: KemSecretKey::from_bytes(seed(&format!("release {}", kit.name))),
        release_epoch: 1,
    };
    let accounts = users
        .iter()
        .filter(|u| u.home == i)
        .map(|u| Account {
            local: u.local.to_owned(),
            mailbox: u.mailbox,
            uik_pk: u.uik.public_key().to_bytes(),
        })
        .collect();
    let setup = NodeSetup {
        accounts,
        trust: Arc::new(StaticTrust::new(kits.iter().map(NodeKit::entry).collect())),
        node_auth: Arc::new(SharedSecretTrust::new(
            PeerId(kit.signing.kid().0),
            mesh.0,
            SECRET,
        )),
        // These tests are about the mail; the hold of design v1.4 row 48
        // is the acceptance run's and the mail core's own tests'.
        params: NodeParams {
            time_settle_wait: Duration::ZERO,
            ..NodeParams::default()
        },
        seed: i as u64 + 1,
        hooks: Vec::new(),
        trust_store: None,
    };
    wiring::start_node(
        me,
        setup,
        &dir.join(kit.name),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(SystemClock),
        {
            let h = rt.handle().clone();
            Arc::new(move |f| {
                h.spawn(f);
            })
        },
    )
    .unwrap()
}

fn device(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    kits: &[NodeKit],
    user: &UserKit,
    name: &str,
    home_addr: SocketAddr,
    dir: &Path,
) -> (Client, ClientDirectory, Arc<DeviceSecrets>) {
    device_on(
        rt,
        mesh,
        kits,
        user,
        name,
        home_addr,
        dir,
        mm_net::link::LinkClass::Lan.settings(),
        Duration::from_secs(10),
    )
}

#[allow(clippy::too_many_arguments)]
fn device_on(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    kits: &[NodeKit],
    user: &UserKit,
    name: &str,
    home_addr: SocketAddr,
    dir: &Path,
    link: mm_net::link::LinkSettings,
    call_timeout: Duration,
) -> (Client, ClientDirectory, Arc<DeviceSecrets>) {
    let address = format!("{}@{}", user.local, kits[user.home].name);
    let secrets = Arc::new(DeviceSecrets {
        address: address.clone(),
        mailbox: user.mailbox,
        home: kits[user.home].signing.kid(),
        uik: SigningKey::from_seed(&user.uik.to_seed()),
        device: SigningKey::from_seed(&seed(&format!("device {name}"))),
        device_kem: KemSecretKey::from_bytes(seed(&format!("device kem {name}"))),
        device_name: name.to_owned(),
        primary: true,
        meks: vec![MailboxKey {
            epoch: 1,
            secret: KemSecretKey::from_bytes(seed(&format!("mek {}", user.local))),
        }],
    });
    let parts = {
        let _g = rt.enter();
        wiring::device_parts(
            rt.handle().clone(),
            mesh,
            secrets.clone(),
            now_ms(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            LinkConfig {
                home: kits[user.home].signing.kid(),
                address: Arc::new(move || Some(home_addr)),
                dial_timeout: Duration::from_secs(5),
                call_timeout,
                refresh: Duration::from_millis(500),
                link,
            },
            7,
        )
        .unwrap()
    };
    let (client, directory) = wiring::open_client(
        &dir.join(format!("{name}.db")),
        &address,
        &MemoryVault::default(),
        parts,
    )
    .unwrap();
    (client, directory, secrets)
}

fn wait_for(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < timeout, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn one_message_with_every_receipt() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh"));
    let kits = [NodeKit::new("n1"), NodeKit::new("n2")];
    let users = [UserKit::new("a1", 0), UserKit::new("b1", 1)];
    let n1 = start(&rt, mesh, &kits, &users, 0, tmp.path());
    let n2 = start(&rt, mesh, &kits, &users, 1, tmp.path());
    for (from, to) in [(&n1, &n2), (&n2, &n1)] {
        from.handle
            .add_peer(PeerAddr {
                id: PeerId(to.core.id().0),
                name: to.core.name().to_owned(),
                addr: to.handle.local_addr().unwrap(),
                link_rate_kbps: None,
            })
            .unwrap();
    }
    let (mut alice, alice_dir, alice_secrets) = device(
        &rt,
        mesh,
        &kits,
        &users[0],
        "A1",
        n1.handle.local_addr().unwrap(),
        tmp.path(),
    );
    let (mut bob, bob_dir, _) = device(
        &rt,
        mesh,
        &kits,
        &users[1],
        "B1",
        n2.handle.local_addr().unwrap(),
        tmp.path(),
    );
    // Alice's second device, which did not seal the message: it holds the
    // Sent copy.
    let (mut alice_b, alice_b_dir, alice_b_secrets) = device(
        &rt,
        mesh,
        &kits,
        &users[0],
        "A1b",
        n1.handle.local_addr().unwrap(),
        tmp.path(),
    );

    // Enrolment rides on the first session; each node then floods its
    // users' records to the other.
    alice.sync_now().unwrap();
    alice_b.sync_now().unwrap();
    bob.sync_now().unwrap();
    wait_for("the directory to converge", Duration::from_secs(20), || {
        n1.core.fingerprint() == n2.core.fingerprint() && n1.core.records().len() == 2
    });

    // Decomposed text: the signed message carries it composed (NFC).
    let subject = "Cafe\u{301} at noon";
    let body = "Shall we meet at the cafe\u{301}?\nA.";
    let sent_id = alice
        .send(&Draft {
            to: "b1@n2".into(),
            subject: subject.into(),
            body: body.into(),
            read_receipt: true,
            ..Draft::default()
        })
        .unwrap();

    // Bob's device takes it in, has its key released, opens it and shows it.
    let mut inbox_id = None;
    wait_for("the message to open on B1", Duration::from_secs(30), || {
        alice.sync_now().unwrap();
        bob.sync_now().unwrap();
        let list = bob.list(Folder::Inbox).unwrap();
        inbox_id = list.iter().find(|m| !m.locked).map(|m| m.id);
        inbox_id.is_some()
    });
    let detail = bob.open_message(inbox_id.unwrap()).unwrap();
    assert_eq!(detail.from, "a1@n1");
    assert_eq!(detail.subject, normalize_text(subject));
    assert_eq!(detail.subject, "Caf\u{e9} at noon");
    assert_eq!(detail.body, normalize_text(body));
    assert_eq!(detail.signature, SignatureState::Verified);
    assert!(detail.read_receipt_requested);
    assert!(detail.read_receipt_sent);
    let _ = bob_dir;

    // Every receipt comes back to Alice's device, verified.
    let msg_id = alice.variants(sent_id).unwrap()[0];
    let want = [
        StatementKind::Submit,
        StatementKind::Submission,
        StatementKind::Accept,
        StatementKind::Delivery,
        StatementKind::Release,
        StatementKind::Read,
    ];
    wait_for("every receipt at A1", Duration::from_secs(30), || {
        bob.sync_now().unwrap();
        alice.sync_now().unwrap();
        let got = alice.receipts(&msg_id).unwrap();
        want.iter().all(|k| got.iter().any(|r| r.kind == *k))
    });
    let receipts = alice.receipts(&msg_id).unwrap();
    let read = receipts
        .iter()
        .find(|r| r.kind == StatementKind::Read)
        .unwrap();
    assert!(read.stamp.is_some(), "the read receipt carries its Stamp");
    assert_eq!(read.mailbox.map(|m| m.0), Some(users[1].mailbox.0));
    let delivery = receipts
        .iter()
        .find(|r| r.kind == StatementKind::Delivery)
        .unwrap();
    let release = receipts
        .iter()
        .find(|r| r.kind == StatementKind::Release)
        .unwrap();
    assert_eq!(
        delivery.device, release.device,
        "released to the device that signed"
    );
    assert_eq!(read.device, delivery.device);

    // Alice's device rebuilds the one Envelope its node signed for, and its
    // evidence file for Bob checks out with a third party's verifier.
    let sent = alice.sent_variant(&msg_id).unwrap().unwrap();
    let submission = sent
        .submission
        .expect("the sealing device keeps its Submission");
    let limits = mm_core::params::Limits::default();
    let rebuilt = evidence::rebuild(&mesh, &limits, &msg_id, &submission, &receipts)
        .unwrap()
        .expect("the SubmissionReceipt is held");
    assert_eq!(rebuilt.bodies.len(), 1);
    assert!(!rebuilt.changed);
    let file = evidence::export(
        &alice_secrets,
        &alice_dir,
        &msg_id,
        &submission,
        &sent.sealed_to,
        &receipts,
        &users[1].mailbox,
    )
    .unwrap();
    let bundle = EvidenceBundle::decode(&file, 1 << 24, &limits).unwrap();
    let report =
        mm_crypto::evidence::verify(&bundle, &mesh, &alice_dir.crypto_directory(), &limits)
            .unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(report.envelopes.len(), 1);
    let r = report.recipient(&users[1].mailbox).unwrap();
    assert!(r.origin.passed() && r.commitment.passed() && r.reseal.passed());

    // Alice's other device: its node sends the Sent copy's key-9 list with
    // it; the copy and the list agree with the Submit, so it rebuilds the
    // same Envelope and shows no change, and its own evidence file (key 9
    // included) checks out too (design §11.3, v1.4 rows 5 and 21).
    let mut copy = None;
    wait_for(
        "the Sent copy and its statements at A1b",
        Duration::from_secs(30),
        || {
            alice_b.sync_now().unwrap();
            let held = alice_b.receipts(&msg_id).unwrap();
            copy = alice_b
                .sent_variant(&msg_id)
                .unwrap()
                .and_then(|v| v.sent_copy)
                .filter(|_| {
                    [StatementKind::Submit, StatementKind::Submission]
                        .iter()
                        .all(|k| held.iter().any(|r| r.kind == *k))
                });
            copy.is_some()
        },
    );
    let copy = copy.unwrap();
    assert!(
        copy.dests.is_some(),
        "the node sends key 9 with the Sent copy"
    );
    let b_receipts = alice_b.receipts(&msg_id).unwrap();
    let b_rebuilt = evidence::rebuild_sent_copy(
        &alice_b_dir,
        &alice_b_secrets.home,
        &alice_b_secrets.mailbox,
        &msg_id,
        &copy,
        &b_receipts,
    )
    .unwrap()
    .expect("the Sent copy's statements are held");
    assert!(!b_rebuilt.changed, "an honest server changed nothing");
    assert_eq!(b_rebuilt.bodies, rebuilt.bodies);
    // It looks up Bob's records, whose certificates its file carries.
    alice_b_dir.want("b1@n2");
    wait_for("Bob's records at A1b", Duration::from_secs(20), || {
        alice_b.sync_now().unwrap();
        alice_b_dir.record("b1@n2").is_some()
    });
    let file = evidence::export_sent_copy(
        &alice_b_secrets,
        &alice_b_dir,
        &msg_id,
        &copy,
        &b_receipts,
        &users[1].mailbox,
    )
    .unwrap();
    let bundle = EvidenceBundle::decode(&file, 1 << 24, &limits).unwrap();
    assert!(bundle.list_hashes.is_some(), "key 9 checked, so carried");
    let report =
        mm_crypto::evidence::verify(&bundle, &mesh, &alice_b_dir.crypto_directory(), &limits)
            .unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let rb = report.recipient(&users[1].mailbox).unwrap();
    assert!(rb.origin.passed() && rb.commitment.passed() && rb.reseal.passed());
    // A key 9 the server altered no longer agrees with the Submit: the
    // device shows the change, and still rebuilds the Envelopes the server
    // signed for (here none, so its evidence names no Envelope).
    let mut forged = copy.clone();
    let mut list = forged.dests.take().unwrap();
    let last = list.len() - 1;
    list[last] ^= 1;
    forged.dests = Some(list);
    let changed = evidence::rebuild_sent_copy(
        &alice_b_dir,
        &alice_b_secrets.home,
        &alice_b_secrets.mailbox,
        &msg_id,
        &forged,
        &b_receipts,
    )
    .unwrap()
    .unwrap();
    assert!(changed.changed, "an altered key 9 shows as a change");
    // A copy that comes without a key 9 small enough to come inline, as
    // from a node that could not read the list from its own store, is
    // unchecked: shown, but not blamed on the server, and no evidence file
    // is made from it.
    let mut withheld = copy.clone();
    withheld.dests = None;
    let unchecked = evidence::rebuild_sent_copy(
        &alice_b_dir,
        &alice_b_secrets.home,
        &alice_b_secrets.mailbox,
        &msg_id,
        &withheld,
        &b_receipts,
    )
    .unwrap()
    .expect("a copy without its list is not left silent");
    assert_eq!(
        unchecked,
        evidence::Rebuild {
            bodies: Vec::new(),
            changed: false,
            unchecked: Some(evidence::Unchecked::NotSent),
        },
        "a missing key 9 is unchecked, not a change"
    );
    // Leaving the list out hides no change the copy shows without it: a
    // body that does not give the Submit's msg_id is still a change.
    let mut body_changed = withheld.clone();
    let v = mm_core::cbor::decode(&body_changed.entry, limits.max_envelope_bytes).unwrap();
    let mut sc = mm_core::types::SentCopy::from_value(&v, &limits).unwrap();
    sc.sealed_body[0] ^= 1;
    body_changed.entry = mm_core::cbor::encode(&sc.to_value());
    let changed = evidence::rebuild_sent_copy(
        &alice_b_dir,
        &alice_b_secrets.home,
        &alice_b_secrets.mailbox,
        &msg_id,
        &body_changed,
        &b_receipts,
    )
    .unwrap()
    .unwrap();
    assert!(
        changed.changed && changed.unchecked.is_none(),
        "a changed body shows without the list: {changed:?}"
    );
    let why = evidence::export_sent_copy(
        &alice_b_secrets,
        &alice_b_dir,
        &msg_id,
        &withheld,
        &b_receipts,
        &users[1].mailbox,
    )
    .unwrap_err();
    assert!(why.contains("cannot check"), "{why}");
    // A server that claims the list is too large to come inline (key 9's
    // size, which nobody signs) and leaves it out: no list that agrees with
    // this one-destination Submit is that large, so the device shows the
    // change rather than waiting for a fetch.
    let mut inflated = withheld.clone();
    let v = mm_core::cbor::decode(&inflated.entry, limits.max_envelope_bytes).unwrap();
    let mut sc = mm_core::types::SentCopy::from_value(&v, &limits).unwrap();
    sc.dests.total = mm_mail::proto::MAX_INLINE_DESTS + 1;
    inflated.entry = mm_core::cbor::encode(&sc.to_value());
    let changed = evidence::rebuild_sent_copy(
        &alice_b_dir,
        &alice_b_secrets.home,
        &alice_b_secrets.mailbox,
        &msg_id,
        &inflated,
        &b_receipts,
    )
    .unwrap()
    .expect("an inflated, withheld key 9 is not left silent");
    assert!(
        changed.changed && changed.unchecked.is_none(),
        "an impossible key-9 size shows as a change: {changed:?}"
    );
    // Another user's device does not take Alice's Submit for its own.
    assert_eq!(
        evidence::rebuild_sent_copy(
            &alice_b_dir,
            &alice_b_secrets.home,
            &users[1].mailbox,
            &msg_id,
            &copy,
            &b_receipts
        ),
        Ok(None),
        "a Sent copy is checked against its own user's Submit only"
    );
    let d = &r.devices[0];
    assert!(d.could_open && d.delivered_at.is_some());
    assert!(matches!(
        d.read,
        Some(mm_crypto::evidence::ReadTime::Attested { .. })
    ));

    // Both nodes settle: the origin dropped its copy once accepted, and
    // each filed the message once.
    wait_for("the origin copy to go", Duration::from_secs(20), || {
        n1.handle.origin_copies().unwrap_or(1) == 0
    });
    let filed = n2.core.filings();
    assert_eq!(filed.len(), 1);
    assert_eq!(filed[0], (msg_id, "b1@n2".to_owned()));

    // The Bounce the origin files when its copy expires unaccepted (design
    // §10.5), asked for directly, since a copy lives 30 days: Alice's device
    // reads it like any other Bounce. The Envelope is the one n1 signed for.
    let submission_receipt = receipts
        .iter()
        .find(|r| r.kind == StatementKind::Submission)
        .unwrap();
    let eids = SignedObject::decode(&submission_receipt.statement, &limits)
        .unwrap()
        .parse::<SubmissionReceipt>(&limits)
        .unwrap()
        .body
        .eids;
    let body = rebuilt.bodies[0].clone();
    let sig = kits[0]
        .signing
        .sign_bytes(&signature_input(ObjectType::Envelope, &body));
    let envelope = SignedObject::from_parts(ObjectType::Envelope, body, sig);
    assert_eq!(eids, vec![envelope.oid()]);
    assert!(
        n2.core
            .ttl_bounce(&envelope.oid(), &envelope.to_bytes())
            .is_none(),
        "only the origin bounces"
    );
    // The same Envelope signed by another node is not n1's to bounce, though
    // n1 knows its message.
    let foreign_sig = kits[1]
        .signing
        .sign_bytes(&signature_input(ObjectType::Envelope, &rebuilt.bodies[0]));
    let foreign =
        SignedObject::from_parts(ObjectType::Envelope, rebuilt.bodies[0].clone(), foreign_sig);
    assert!(
        n1.core
            .ttl_bounce(&foreign.oid(), &foreign.to_bytes())
            .is_none(),
        "a node bounces only the Envelopes it signed"
    );
    let (mailbox, bounce, _) = n1
        .core
        .ttl_bounce(&envelope.oid(), &envelope.to_bytes())
        .expect("the origin bounces for its own user");
    assert_eq!(mailbox, users[0].mailbox.0);
    let (_, again, _) = n1
        .core
        .ttl_bounce(&envelope.oid(), &envelope.to_bytes())
        .unwrap();
    assert_eq!(again, bounce, "asked again, the same Bounce");
    wait_for("the TTL Bounce at A1", Duration::from_secs(20), || {
        alice.sync_now().unwrap();
        alice
            .receipts(&msg_id)
            .unwrap()
            .iter()
            .any(|r| r.kind == StatementKind::Bounce { reason: 1 } && r.oid.0 == bounce.0)
    });
    alice.sync_now().unwrap();
    let ttl_bounces = alice
        .receipts(&msg_id)
        .unwrap()
        .iter()
        .filter(|r| r.kind == StatementKind::Bounce { reason: 1 })
        .count();
    assert_eq!(ttl_bounces, 1, "the sender gets exactly one");
    let sent = alice.message(sent_id).unwrap();
    assert_eq!(
        sent.subject, subject,
        "the sender's own row keeps what was typed"
    );

    // Nothing of the text is stored in clear on either node.
    for node in ["n1", "n2"] {
        for f in walk(&tmp.path().join(node)) {
            let bytes = std::fs::read(&f).unwrap();
            assert!(
                !contains(&bytes, b"Shall we meet"),
                "plaintext in {}",
                f.display()
            );
        }
    }
    n1.handle.shutdown();
    n2.handle.shutdown();
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// With no direct link between the origin and the destination, the mail
/// and its acceptance cross a relay; the relay holds the acceptance only
/// sealed (design v1.4 §19.3 step 4), and reports it with its message.
#[test]
fn acceptance_crosses_a_relay_sealed() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh relay"));
    let kits = [NodeKit::new("n1"), NodeKit::new("n2"), NodeKit::new("n3")];
    let users = [UserKit::new("a1", 0), UserKit::new("c1", 2)];
    let nodes: Vec<MailNode> = (0..3)
        .map(|i| start(&rt, mesh, &kits, &users, i, tmp.path()))
        .collect();
    // A line: n1 - n2 - n3.
    for (a, b) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        nodes[a]
            .handle
            .add_peer(PeerAddr {
                id: PeerId(nodes[b].core.id().0),
                name: nodes[b].core.name().to_owned(),
                addr: nodes[b].handle.local_addr().unwrap(),
                link_rate_kbps: None,
            })
            .unwrap();
    }
    // mm-node routes by static next hops (design §10.2 comes later).
    let id = |i: usize| PeerId(nodes[i].core.id().0);
    nodes[0].handle.set_route(id(2), vec![id(1)]).unwrap();
    nodes[2].handle.set_route(id(0), vec![id(1)]).unwrap();
    let (mut alice, _ad, _) = device(
        &rt,
        mesh,
        &kits,
        &users[0],
        "A1",
        nodes[0].handle.local_addr().unwrap(),
        tmp.path(),
    );
    let (mut carol, _cd, _) = device(
        &rt,
        mesh,
        &kits,
        &users[1],
        "C1",
        nodes[2].handle.local_addr().unwrap(),
        tmp.path(),
    );
    alice.sync_now().unwrap();
    carol.sync_now().unwrap();
    wait_for("the directory to converge", Duration::from_secs(30), || {
        nodes.iter().all(|n| n.core.records().len() == 2)
            && nodes[0].core.fingerprint() == nodes[2].core.fingerprint()
            && nodes[0].core.fingerprint() == nodes[1].core.fingerprint()
    });
    let sent_id = alice
        .send(&Draft {
            to: "c1@n3".into(),
            subject: "via n2".into(),
            body: "relayed".into(),
            ..Draft::default()
        })
        .unwrap();
    let mut variants = Vec::new();
    wait_for("A1 to seal it", Duration::from_secs(30), || {
        alice.sync_now().unwrap();
        variants = alice.variants(sent_id).unwrap();
        !variants.is_empty()
    });
    let msg_id = variants[0];
    wait_for("the acceptance at A1", Duration::from_secs(60), || {
        alice.sync_now().unwrap();
        carol.sync_now().unwrap();
        let got = alice.receipts(&msg_id).unwrap();
        got.iter().any(|r| r.kind == StatementKind::Accept)
    });
    let relayed = nodes[1]
        .core
        .relayed_receipts(nodes[1].handle.held_receipts().unwrap());
    assert!(
        relayed.iter().any(|(m, _)| *m == Some(msg_id)),
        "n2 reports the acceptance it relayed, with its message"
    );
    for (_, bytes) in &relayed {
        for id in [&users[0].mailbox.0[..], &users[1].mailbox.0[..]] {
            assert!(!contains(bytes, id), "a mailbox id in clear at n2");
        }
    }
    for n in &nodes {
        n.handle.shutdown();
    }
}

/// Deterministic bytes that do not compress.
fn noise(len: usize, mut x: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Deterministic prose of about `len` bytes, varied enough that it stays
/// well over the inline limit once compressed.
fn prose(len: usize) -> String {
    const WORDS: [&str; 16] = [
        "mesh", "radio", "harbour", "relay", "north", "packet", "lantern", "quiet", "signal",
        "ridge", "ferry", "copper", "window", "letter", "orchard", "tide",
    ];
    let bytes = noise(len, 0x9e37_79b9_7f4a_7c15);
    let mut out = String::new();
    let mut i = 0;
    while out.len() < len {
        let b = bytes[i % bytes.len()];
        out.push_str(WORDS[usize::from(b & 15)]);
        out.push_str(&format!("{}", b >> 4));
        out.push(if i % 13 == 12 { '\n' } else { ' ' });
        i += 1;
    }
    out
}

/// Cuts `a`-`b` for `outage` once `from -> to` has carried `after` more
/// bytes than it had when this was called, so the cut lands mid-transfer.
fn cut_mid_transfer(
    net: &mm_testkit::FaultNet,
    from: &'static str,
    to: &'static str,
    after: u64,
    outage: Duration,
) -> std::thread::JoinHandle<bool> {
    let net = net.clone();
    let base = net.stats(from, to).bytes_out;
    std::thread::spawn(move || {
        let start = Instant::now();
        while net.stats(from, to).bytes_out < base + after {
            if start.elapsed() > Duration::from_secs(120) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        net.note(format!("cut {from}-{to} mid-transfer"));
        net.cut(from, to);
        std::thread::sleep(outage);
        net.restore(from, to);
        true
    })
}

/// A 100 KB file and a 48 KB body go from a client on one node to clients
/// on two others, over slow, lossy, high-latency links that are cut in the
/// middle of the upload and of a download. Both readers open the body and
/// the file, every receipt comes back, and neither transfer starts over.
#[test]
fn attachment_and_long_body_over_poor_links() {
    use mm_client::{Attachment, AttachmentState};
    use mm_testkit::{FaultNet, LinkProfile, Seed, UdpRelay};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let _g = rt.enter();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh files"));
    let net = FaultNet::new(Seed(11));
    let kits = [NodeKit::new("n1"), NodeKit::new("n2"), NodeKit::new("n3")];
    let users = [
        UserKit::new("a1", 0),
        UserKit::new("b1", 1),
        UserKit::new("c1", 2),
    ];
    let nodes: Vec<MailNode> = (0..3)
        .map(|i| start(&rt, mesh, &kits, &users, i, tmp.path()))
        .collect();
    let addr = |i: usize| nodes[i].handle.local_addr().unwrap();

    // Node to node: 256 kbit/s, 120 ms each way, 1% loss.
    let backbone = LinkProfile::perfect()
        .with_latency(Duration::from_millis(120))
        .with_jitter(Duration::from_millis(20));
    let backbone = LinkProfile {
        bandwidth_bytes_per_sec: Some(32 * 1024),
        loss: 0.01,
        ..backbone
    };
    let mut relays = Vec::new();
    for (a, b) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
        net.set_profile_both(kits[a].name, kits[b].name, backbone);
        let relay = UdpRelay::start(&net, kits[a].name, kits[b].name, Some(addr(b))).unwrap();
        nodes[a]
            .handle
            .add_peer(PeerAddr {
                id: PeerId(nodes[b].core.id().0),
                name: kits[b].name.to_owned(),
                addr: relay.local_addr(),
                link_rate_kbps: None,
            })
            .unwrap();
        relays.push(relay);
    }

    // Device to home node: 128 kbit/s, 300 ms each way, 2% loss.
    let access = LinkProfile {
        bandwidth_bytes_per_sec: Some(16 * 1024),
        loss: 0.02,
        ..LinkProfile::perfect()
            .with_latency(Duration::from_millis(300))
            .with_jitter(Duration::from_millis(50))
    };
    let mut clients = Vec::new();
    for (i, dev) in ["A1", "B1", "C1"].into_iter().enumerate() {
        net.set_profile_both(dev, kits[i].name, access);
        let relay = UdpRelay::start(&net, dev, kits[i].name, Some(addr(i))).unwrap();
        clients.push(device_on(
            &rt,
            mesh,
            &kits,
            &users[i],
            dev,
            relay.local_addr(),
            tmp.path(),
            mm_net::LinkClass::Constrained.settings(),
            Duration::from_secs(8),
        ));
        relays.push(relay);
    }
    let mut it = clients.into_iter();
    let (mut alice, _ad, _) = it.next().unwrap();
    let (mut bob, _bd, _) = it.next().unwrap();
    let (mut carol, _cd, _) = it.next().unwrap();

    wait_for("enrolment", Duration::from_secs(60), || {
        [&mut alice, &mut bob, &mut carol]
            .into_iter()
            .all(|c| c.sync_now().map(|r| r.error.is_none()).unwrap_or(false))
    });
    wait_for("the directory to converge", Duration::from_secs(60), || {
        nodes.iter().all(|n| n.core.records().len() == 3)
            && nodes[0].core.fingerprint() == nodes[1].core.fingerprint()
            && nodes[0].core.fingerprint() == nodes[2].core.fingerprint()
    });

    // Long enough that it still goes as a file of its own after the
    // sender compresses it (design §11.3 step 2, §11.6 item 7): about
    // 12 KB compressed against the 8 KiB inline limit.
    let body = prose(48_000);
    assert!(
        mm_crypto::body::encode_payload(body.as_bytes(), true)
            .unwrap()
            .len()
            > mm_core::params::Limits::default().inline_body_max,
        "the body compresses under the inline limit, so no long body is sent"
    );
    let file = noise(100_000, 0x1234_5678_9abc_def1);
    let sent_id = alice
        .send(&Draft {
            to: "b1@n2".into(),
            cc: "c1@n3".into(),
            subject: "the survey, with its map".into(),
            body: body.clone(),
            read_receipt: true,
            attachments: vec![Attachment {
                name: "map.bin".into(),
                mime: "application/octet-stream".into(),
                data: file.clone(),
            }],
            ..Draft::default()
        })
        .unwrap();

    // The upload: cut A1's link once most of it has gone, for longer than
    // a call may wait, so the session drops and a new one resumes.
    let upload_cut = cut_mid_transfer(&net, "A1", "n1", 90_000, Duration::from_secs(12));
    let mut variants = Vec::new();
    let mut alice_cut = 0;
    wait_for(
        "the server to sign for it",
        Duration::from_secs(150),
        || {
            if alice.sync_now().is_ok_and(|r| r.error.is_some()) {
                alice_cut += 1;
            }
            variants = alice.variants(sent_id).unwrap();
            !variants.is_empty()
                && alice
                    .receipts(&variants[0])
                    .unwrap()
                    .iter()
                    .any(|r| r.kind == StatementKind::Submission)
        },
    );
    assert!(upload_cut.join().unwrap(), "the upload was cut");
    assert!(alice_cut > 0, "A1 saw its link drop");
    let up = net.stats("A1", "n1").bytes_out;

    // Bob's download is cut the same way; Carol's is not.
    let bob_down = net.stats("n2", "B1").bytes_out;
    let carol_down = net.stats("n3", "C1").bytes_out;
    let download_cut = cut_mid_transfer(&net, "n2", "B1", 80_000, Duration::from_secs(12));
    let mut bob_cut = 0;
    for (who, client) in [("B1", &mut bob), ("C1", &mut carol)] {
        let mut id = None;
        wait_for(
            &format!("the body and the file at {who}"),
            Duration::from_secs(180),
            || {
                let _ = alice.sync_now();
                if client.sync_now().is_ok_and(|r| r.error.is_some()) && who == "B1" {
                    bob_cut += 1;
                }
                id = client
                    .list(Folder::Inbox)
                    .unwrap()
                    .into_iter()
                    .find(|m| !m.locked)
                    .map(|m| m.id);
                id.is_some_and(|id| {
                    let d = client.message(id).unwrap();
                    !d.body_pending
                        && d.attachments.len() == 1
                        && d.attachments[0].state == AttachmentState::Ready
                })
            },
        );
        let id = id.unwrap();
        let detail = client.open_message(id).unwrap();
        assert_eq!(detail.from, "a1@n1");
        assert_eq!(detail.body, normalize_text(&body), "the long body at {who}");
        assert_eq!(detail.signature, SignatureState::Verified);
        assert_eq!(detail.attachments[0].name, "map.bin");
        assert_eq!(detail.attachments[0].size, file.len() as u64);
        let got = client.attachment(id, 0).unwrap();
        assert!(got.data == file, "the file at {who} is the one sent");
    }
    assert!(download_cut.join().unwrap(), "B1's download was cut");
    assert!(bob_cut > 0, "B1 saw its link drop");
    let bob_down = net.stats("n2", "B1").bytes_out - bob_down;
    let carol_down = net.stats("n3", "C1").bytes_out - carol_down;

    // Every receipt comes back to Alice: hers from n1, and from each
    // recipient's node and device.
    let msg_id = variants[0];
    wait_for("every receipt at A1", Duration::from_secs(120), || {
        let _ = bob.sync_now();
        let _ = carol.sync_now();
        let _ = alice.sync_now();
        let got = alice.receipts(&msg_id).unwrap();
        let n = |k: StatementKind| got.iter().filter(|r| r.kind == k).count();
        n(StatementKind::Submit) >= 1
            && n(StatementKind::Submission) >= 1
            && n(StatementKind::Accept) >= 2
            && n(StatementKind::Delivery) >= 2
            && n(StatementKind::Release) >= 2
            && n(StatementKind::Read) >= 2
    });
    let sent = alice.message(sent_id).unwrap();
    assert!(sent.problem.is_none(), "{:?}", sent.problem);
    assert!(
        sent.recipients
            .iter()
            .all(|r| r.state == mm_client::DeliveryState::Read),
        "{:?}",
        sent.recipients
    );

    // Resumed, not restarted: a restart would carry again all that went
    // before the cut (90 KB up, 80 KB down). The sealed file and the
    // compressed body come to about 115 KB; with the link's overhead and the piece lost at the
    // cut, a resumed upload carries about 150 KB.
    eprintln!("upload {up} B; downloads B1 {bob_down} B (cut), C1 {carol_down} B");
    assert!(up < 185_000, "the upload carried {up} bytes");
    assert!(
        bob_down < carol_down + 60_000,
        "B1's cut download carried {bob_down} bytes against C1's {carol_down}"
    );

    // Nothing of the file or the body is in clear on any node.
    for node in ["n1", "n2", "n3"] {
        for f in walk(&tmp.path().join(node)) {
            let bytes = std::fs::read(&f).unwrap();
            assert!(!contains(&bytes, &file[..64]), "file in {}", f.display());
            assert!(
                !contains(&bytes, &body.as_bytes()[..64]),
                "body in {}",
                f.display()
            );
        }
    }
    drop(relays);
    for n in &nodes {
        n.handle.shutdown();
    }
}

/// A Bcc recipient on a third node gets its own variant (design §11.2):
/// sealed only to it, sent in a Submission of its own, filed by its home
/// node under that variant's `msg_id`, and opened with a verified
/// signature. The To recipient's node never files it, and the To copy
/// names no Bcc recipient.
#[test]
fn bcc_reaches_a_mailbox_on_another_node() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh bcc"));
    let kits = [NodeKit::new("n1"), NodeKit::new("n2"), NodeKit::new("n3")];
    let users = [
        UserKit::new("a1", 0),
        UserKit::new("b1", 1),
        UserKit::new("c1", 2),
    ];
    let nodes: Vec<MailNode> = (0..3)
        .map(|i| start(&rt, mesh, &kits, &users, i, tmp.path()))
        .collect();
    for a in 0..3 {
        for b in 0..3 {
            if a != b {
                nodes[a]
                    .handle
                    .add_peer(PeerAddr {
                        id: PeerId(nodes[b].core.id().0),
                        name: nodes[b].core.name().to_owned(),
                        addr: nodes[b].handle.local_addr().unwrap(),
                        link_rate_kbps: None,
                    })
                    .unwrap();
            }
        }
    }
    let mut devices: Vec<Client> = ["A1", "B1", "C1"]
        .iter()
        .enumerate()
        .map(|(i, name)| {
            device(
                &rt,
                mesh,
                &kits,
                &users[i],
                name,
                nodes[i].handle.local_addr().unwrap(),
                tmp.path(),
            )
            .0
        })
        .collect();
    for d in &mut devices {
        d.sync_now().unwrap();
    }
    wait_for("the directory to converge", Duration::from_secs(30), || {
        nodes.iter().all(|n| n.core.records().len() == 3)
            && nodes[0].core.fingerprint() == nodes[1].core.fingerprint()
            && nodes[0].core.fingerprint() == nodes[2].core.fingerprint()
    });
    let sent_id = devices[0]
        .send(&Draft {
            to: "b1@n2".into(),
            bcc: "c1@n3".into(),
            subject: "bcc".into(),
            body: "seen by two".into(),
            read_receipt: true,
            ..Draft::default()
        })
        .unwrap();
    let mut variants = Vec::new();
    wait_for("A1 to seal it", Duration::from_secs(30), || {
        devices[0].sync_now().unwrap();
        variants = devices[0].variants(sent_id).unwrap();
        !variants.is_empty()
    });
    assert_eq!(variants.len(), 2, "the visible variant and one Bcc variant");
    let main = devices[0].message(sent_id).unwrap().msg_id.unwrap();
    assert_eq!(main, variants[0], "the message's id is its visible variant");
    let bcc_variant = variants[1];

    // Both recipients open their copy.
    let mut opened = [None, None];
    wait_for("B1 and C1 to open it", Duration::from_secs(60), || {
        for d in &mut devices {
            d.sync_now().unwrap();
        }
        for (k, d) in devices[1..].iter().enumerate() {
            opened[k] = d
                .list(Folder::Inbox)
                .unwrap()
                .into_iter()
                .find(|m| !m.locked)
                .map(|m| (m.id, m.msg_id));
        }
        opened.iter().all(Option::is_some)
    });
    let (b_local, b_msg) = opened[0].unwrap();
    let (c_local, c_msg) = opened[1].unwrap();
    assert_eq!(b_msg, Some(main));
    assert_eq!(c_msg, Some(bcc_variant), "C1 holds the Bcc variant");
    let b = devices[1].open_message(b_local).unwrap();
    let c = devices[2].open_message(c_local).unwrap();
    for d in [&b, &c] {
        assert_eq!(d.from, "a1@n1");
        assert_eq!(d.body, "seen by two");
        assert_eq!(d.signature, SignatureState::Verified);
        assert_eq!(d.to, ["b1@n2"]);
        assert!(d.read_receipt_sent);
    }

    // Each home node filed its own variant once; n2 never saw c1.
    assert_eq!(nodes[2].core.filings(), [(bcc_variant, "c1@n3".to_owned())]);
    assert_eq!(nodes[1].core.filings(), [(main, "b1@n2".to_owned())]);

    // The acceptance run's adapter names every variant by the id it gave
    // the message at send: c2's filing and C1's copy count for it.
    let aliases = mm_acceptance::mail::MsgAliases::default();
    let run_id = aliases
        .record_sent(&devices[0], "A1", sent_id)
        .unwrap()
        .expect("sealed");
    assert_eq!(run_id.0, main.0);
    let filed = aliases.filings(nodes[2].core.filings());
    assert_eq!(filed.len(), 1);
    assert_eq!(
        (&filed[0].msg, filed[0].mailbox.as_str()),
        (&run_id, "c1@n3")
    );
    assert_eq!(aliases.message_of(&c_msg.unwrap().0), run_id);

    // The Bcc variant's receipts come back to A1 under its own id.
    wait_for("C1's read receipt at A1", Duration::from_secs(30), || {
        devices[2].sync_now().unwrap();
        devices[0].sync_now().unwrap();
        let got = devices[0].receipts(&bcc_variant).unwrap();
        [
            StatementKind::Accept,
            StatementKind::Delivery,
            StatementKind::Read,
        ]
        .iter()
        .all(|k| got.iter().any(|r| r.kind == *k))
    });
    for n in &nodes {
        n.handle.shutdown();
    }
}
