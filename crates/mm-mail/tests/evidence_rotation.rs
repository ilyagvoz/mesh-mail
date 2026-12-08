//! A sender's evidence file after the recipient rotates its mailbox key
//! (design §11.7, keys 2 and 7, and the re-seal check): the file names and
//! carries the KeyBundle the wrap was sealed to, which the sealing device
//! kept with the variant, not the one its directory holds now. An honest
//! sender's file then still shows the recipient could open the message.
//!
//! The same message also shows the sealing device's refusal to export a
//! file when its node signed for other Envelopes ("your server changed this
//! message").

use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mm_client::{Client, DirectoryRecord, Draft, MemoryVault, StatementKind};
use mm_core::ids::{MailboxId, MeshId};
use mm_core::object::{Seq, Statement};
use mm_core::types::{EvidenceBundle, KeyBundle};
use mm_crypto::keys::MailboxKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey, sig};
use mm_mail::client::{ClientDirectory, DeviceSecrets, LinkConfig, evidence};
use mm_mail::node::{Account, NodeIdentity, StaticTrust};
use mm_mail::proto::{Material, NodeEntry};
use mm_mail::wiring::{self, MailNode, NodeSetup};
use mm_net::{PeerId, SharedSecretTrust};
use mm_node::{NodeParams, SystemClock};
use sha2::{Digest, Sha256};

fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn mailbox(local: &str) -> MailboxId {
    MailboxId(
        seed(&format!("rot mailbox {local}"))[..16]
            .try_into()
            .unwrap(),
    )
}

fn uik(local: &str) -> SigningKey {
    SigningKey::from_seed(&seed(&format!("rot uik {local}")))
}

const USERS: [&str; 2] = ["a1", "z1"];

fn node_key() -> SigningKey {
    SigningKey::from_seed(&seed("rot node n1"))
}

fn start(rt: &tokio::runtime::Runtime, mesh: MeshId, dir: &Path) -> MailNode {
    let _g = rt.enter();
    let signing = node_key();
    let entry = NodeEntry {
        id: signing.kid().0,
        key: signing.public_key().to_bytes(),
        name: "n1".to_owned(),
    };
    let me = NodeIdentity {
        name: "n1".to_owned(),
        mesh,
        signing: SigningKey::from_seed(&signing.to_seed()),
        release: KemSecretKey::from_bytes(seed("rot release n1")),
        release_epoch: 1,
    };
    let setup = NodeSetup {
        accounts: USERS
            .iter()
            .map(|u| Account {
                local: (*u).to_owned(),
                mailbox: mailbox(u),
                uik_pk: uik(u).public_key().to_bytes(),
            })
            .collect(),
        trust: Arc::new(StaticTrust::new(vec![entry])),
        node_auth: Arc::new(SharedSecretTrust::new(
            PeerId(signing.kid().0),
            mesh.0,
            [0x42; 32],
        )),
        // One node has no neighbour to settle its time (design v1.4 row
        // 48): these tests date by its own clock from the start.
        params: NodeParams {
            time_settle_wait: std::time::Duration::ZERO,
            ..NodeParams::default()
        },
        seed: 1,
        hooks: Vec::new(),
        trust_store: None,
    };
    wiring::start_node(
        me,
        setup,
        &dir.join("n1"),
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
    node: &MailNode,
    local: &str,
    name: &str,
    dir: &Path,
) -> (Client, ClientDirectory, Arc<DeviceSecrets>) {
    let address = format!("{local}@n1");
    let home_addr = node.handle.local_addr().unwrap();
    let secrets = Arc::new(DeviceSecrets {
        address: address.clone(),
        mailbox: mailbox(local),
        home: node_key().kid(),
        uik: uik(local),
        device: SigningKey::from_seed(&seed(&format!("rot device {name}"))),
        device_kem: KemSecretKey::from_bytes(seed(&format!("rot device kem {name}"))),
        device_name: name.to_owned(),
        primary: true,
        meks: vec![MailboxKey {
            epoch: 1,
            secret: KemSecretKey::from_bytes(seed(&format!("rot mek {local}"))),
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
                home: node_key().kid(),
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
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `record` with its KeyBundle replaced by one of epoch 2 for a new mailbox
/// key, signed by the same identity key: the recipient rotated its key.
fn rotated(mesh: &MeshId, record: &[u8], local: &str) -> Vec<u8> {
    let mut m = Material::decode(record).unwrap();
    let now = now_ms();
    let key = uik(local);
    let bundle = sig::sign(
        &key,
        &Statement::new(
            *mesh,
            key.kid(),
            now << 16,
            Seq::None,
            KeyBundle {
                epoch: 2,
                suite: 1,
                mek_pk: KemSecretKey::from_bytes(seed(&format!("rot mek 2 {local}")))
                    .public_key()
                    .0
                    .to_vec(),
                not_before: now - 1000,
                not_after: now + 1_000_000_000,
            },
        ),
    )
    .unwrap();
    assert_ne!(bundle.to_bytes(), m.key_bundle);
    m.key_bundle = bundle.to_bytes();
    m.encode()
}

#[test]
fn evidence_after_the_recipients_key_rotation_names_the_sealed_bundle() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("rot mesh"));
    let node = start(&rt, mesh, tmp.path());
    let (mut alice, alice_dir, alice_secrets) = device(&rt, mesh, &node, "a1", "A1", tmp.path());
    let (mut zed, _, _) = device(&rt, mesh, &node, "z1", "Z1", tmp.path());
    // Alice's second device.
    let (mut alice_b, alice_b_dir, alice_b_secrets) =
        device(&rt, mesh, &node, "a1", "A1b", tmp.path());
    alice.sync_now().unwrap();
    alice_b.sync_now().unwrap();
    zed.sync_now().unwrap();

    let sent_id = alice
        .send(&Draft {
            to: "z1@n1".into(),
            subject: "Before the rotation".into(),
            body: "Sealed to the first key.".into(),
            ..Draft::default()
        })
        .unwrap();
    let mut msg_id = None;
    wait_for(
        "the delivery and release receipts at A1",
        Duration::from_secs(30),
        || {
            alice.sync_now().unwrap();
            zed.sync_now().unwrap();
            let Some(id) = alice.variants(sent_id).unwrap().first().copied() else {
                return false;
            };
            msg_id = Some(id);
            let got = alice.receipts(&id).unwrap();
            [
                StatementKind::Submission,
                StatementKind::Accept,
                StatementKind::Delivery,
                StatementKind::Release,
            ]
            .iter()
            .all(|k| got.iter().any(|r| r.kind == *k))
        },
    );
    let msg_id = msg_id.unwrap();
    let receipts = alice.receipts(&msg_id).unwrap();
    let sent = alice.sent_variant(&msg_id).unwrap().unwrap();
    let submission = sent.submission.clone().unwrap();
    let zed_mailbox = mailbox("z1");
    let limits = mm_core::params::Limits::default();
    let check = |dir: &ClientDirectory, file: &[u8]| {
        let bundle = EvidenceBundle::decode(file, 1 << 24, &limits).unwrap();
        let report =
            mm_crypto::evidence::verify(&bundle, &mesh, &dir.crypto_directory(), &limits).unwrap();
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        let r = report.recipient(&zed_mailbox).unwrap().clone();
        assert!(r.origin.passed() && r.commitment.passed(), "{r:?}");
        (bundle, r)
    };

    // The sealing device kept Zed's record as it sealed to it.
    let sealed_record = alice_dir.record("z1@n1").unwrap();
    assert_eq!(
        sent.sealed_to,
        vec![DirectoryRecord {
            address: "z1@n1".into(),
            mailbox: mm_client::MailboxId(zed_mailbox.0),
            material: sealed_record.material.clone(),
        }]
    );
    let before = evidence::export(
        &alice_secrets,
        &alice_dir,
        &msg_id,
        &submission,
        &sent.sealed_to,
        &receipts,
        &zed_mailbox,
    )
    .unwrap();
    let (_, r) = check(&alice_dir, &before);
    assert!(r.reseal.passed(), "{r:?}");

    // Alice's other device holds the Sent copy, not the Submission.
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
                    [
                        StatementKind::Submit,
                        StatementKind::Submission,
                        StatementKind::Accept,
                    ]
                    .iter()
                    .all(|k| held.iter().any(|r| r.kind == *k))
                });
            copy.is_some()
        },
    );

    // Zed rotates its mailbox key; Alice's devices learn the new record,
    // which replaces the old one in their directories and stores. (No sync
    // after this: a refresh from the node would bring the old one back.)
    let new_material = rotated(&mesh, &sealed_record.material, "z1");
    for (client, dir) in [(&mut alice, &alice_dir), (&mut alice_b, &alice_b_dir)] {
        dir.add(&new_material).unwrap();
        client
            .add_directory_records(&[DirectoryRecord {
                address: "z1@n1".into(),
                mailbox: mm_client::MailboxId(zed_mailbox.0),
                material: new_material.clone(),
            }])
            .unwrap();
    }
    let new_bundle = alice_dir.record("z1@n1").unwrap();
    assert_eq!(new_bundle.mek_epoch, 2);

    // The sealing device's file still names and carries the bundle it
    // sealed to, read back from its store, and the re-seal check passes.
    let sent = alice.sent_variant(&msg_id).unwrap().unwrap();
    let after = evidence::export(
        &alice_secrets,
        &alice_dir,
        &msg_id,
        &submission,
        &sent.sealed_to,
        &receipts,
        &zed_mailbox,
    )
    .unwrap();
    let (bundle, r) = check(&alice_dir, &after);
    assert!(r.reseal.passed(), "{r:?}");
    let old_bundle = Material::decode(&sealed_record.material)
        .unwrap()
        .key_bundle;
    let old_oid = mm_core::object::SignedObject::decode(&old_bundle, &limits)
        .unwrap()
        .oid();
    assert_eq!(bundle.wraps.len(), 1);
    assert_eq!(bundle.wraps[0].key_bundle, old_oid);
    assert!(bundle.certificates.iter().any(|c| c.oid() == old_oid));
    // The same file as before the rotation, but for the new bundle, which
    // goes in beside the recipient's current certificates.
    let before = EvidenceBundle::decode(&before, 1 << 24, &limits).unwrap();
    assert_eq!(bundle.statements, before.statements);
    assert_eq!(bundle.envelopes, before.envelopes);
    assert_eq!(bundle.wraps, before.wraps);
    let oids = |b: &EvidenceBundle| {
        b.certificates
            .iter()
            .map(|c| c.oid())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let new_oid = mm_core::object::SignedObject::decode(
        &Material::decode(&new_material).unwrap().key_bundle,
        &limits,
    )
    .unwrap()
    .oid();
    let mut expected = oids(&before);
    expected.insert(new_oid);
    assert_eq!(oids(&bundle), expected);

    // Without the kept record (a variant sealed before the device kept
    // them) only the new bundle is held, which the wrap was not sealed to:
    // the file discloses no wrap secret, so the re-seal check is not done,
    // where naming the new bundle would fail it against the sender.
    let unkept = evidence::export(
        &alice_secrets,
        &alice_dir,
        &msg_id,
        &submission,
        &[],
        &receipts,
        &zed_mailbox,
    )
    .unwrap();
    let (bundle, r) = check(&alice_dir, &unkept);
    assert!(bundle.wraps.is_empty());
    assert!(!r.reseal.passed() && !r.reseal.failed(), "{r:?}");

    // Alice's other device, which holds only the Sent copy and the new
    // record, makes such a file too.
    let b_file = evidence::export_sent_copy(
        &alice_b_secrets,
        &alice_b_dir,
        &msg_id,
        &copy.unwrap(),
        &alice_b.receipts(&msg_id).unwrap(),
        &zed_mailbox,
    )
    .unwrap();
    let (bundle, r) = check(&alice_b_dir, &b_file);
    assert!(bundle.wraps.is_empty());
    assert!(!r.reseal.failed(), "{r:?}");

    // A node that signed for Envelopes other than those the Submission
    // gives (design §11.3): the sealing device rebuilds none, and refuses
    // to export a file that would carry none, rather than one that proves
    // nothing. Here the node's key re-signs its SubmissionReceipt with one
    // Envelope id changed.
    let changed: Vec<_> = receipts
        .iter()
        .cloned()
        .map(|mut r| {
            if r.kind == StatementKind::Submission {
                let obj = mm_core::object::SignedObject::decode(&r.statement, &limits).unwrap();
                let h = obj.header(&limits).unwrap();
                let mut body = obj
                    .parse::<mm_core::types::SubmissionReceipt>(&limits)
                    .unwrap()
                    .body;
                body.eids[0].0[0] ^= 1;
                let resigned = sig::sign(
                    &node_key(),
                    &Statement::new(h.mesh, h.signer, h.hlc, h.seq, body),
                )
                .unwrap();
                r.oid = mm_client::Oid(resigned.oid().0);
                r.statement = resigned.to_bytes();
            }
            r
        })
        .collect();
    assert_ne!(changed, receipts);
    let rebuilt = evidence::rebuild(&mesh, &limits, &msg_id, &submission, &changed)
        .unwrap()
        .unwrap();
    assert!(rebuilt.changed && rebuilt.bodies.is_empty(), "{rebuilt:?}");
    let refused = match evidence::export(
        &alice_secrets,
        &alice_dir,
        &msg_id,
        &submission,
        &sent.sealed_to,
        &changed,
        &zed_mailbox,
    ) {
        Ok(file) => panic!("exported a {}-byte file with no Envelope", file.len()),
        Err(e) => e,
    };
    assert!(
        refused.starts_with("your server changed this message"),
        "{refused}"
    );
}
