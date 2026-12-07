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
use mm_crypto::keys::MailboxKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey};
use mm_mail::client::{ClientDirectory, DeviceSecrets, LinkConfig, normalize_text};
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
        params: NodeParams::default(),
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
) -> (Client, ClientDirectory) {
    let address = format!("{}@{}", user.local, kits[user.home].name);
    let secrets = DeviceSecrets {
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
    };
    let parts = {
        let _g = rt.enter();
        wiring::device_parts(
            rt.handle().clone(),
            mesh,
            Arc::new(secrets),
            now_ms(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            LinkConfig {
                home: kits[user.home].signing.kid(),
                address: Arc::new(move || Some(home_addr)),
                dial_timeout: Duration::from_secs(5),
                call_timeout: Duration::from_secs(10),
                refresh: Duration::from_millis(500),
                link: mm_net::link::LinkClass::Lan.settings(),
            },
            7,
        )
        .unwrap()
    };
    wiring::open_client(
        &dir.join(format!("{name}.db")),
        &address,
        &MemoryVault::default(),
        parts,
    )
    .unwrap()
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
    let (mut alice, _alice_dir) = device(
        &rt,
        mesh,
        &kits,
        &users[0],
        "A1",
        n1.handle.local_addr().unwrap(),
        tmp.path(),
    );
    let (mut bob, bob_dir) = device(
        &rt,
        mesh,
        &kits,
        &users[1],
        "B1",
        n2.handle.local_addr().unwrap(),
        tmp.path(),
    );

    // Enrolment rides on the first session; each node then floods its
    // users' records to the other.
    alice.sync_now().unwrap();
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

    // Both nodes settle: the origin dropped its copy once accepted, and
    // each filed the message once.
    wait_for("the origin copy to go", Duration::from_secs(20), || {
        n1.handle.origin_copies().unwrap_or(1) == 0
    });
    let filed = n2.core.filings();
    assert_eq!(filed.len(), 1);
    assert_eq!(filed[0], (msg_id, "b1@n2".to_owned()));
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
    let (mut alice, _ad) = device(
        &rt,
        mesh,
        &kits,
        &users[0],
        "A1",
        nodes[0].handle.local_addr().unwrap(),
        tmp.path(),
    );
    let (mut carol, _cd) = device(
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
