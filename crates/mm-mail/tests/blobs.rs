//! A device's files at its home node (design §11.6): the node takes a
//! chunked upload and checks it, serves it back only to mailboxes that hold
//! it, and refuses a submission whose files it does not hold whole.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use mm_client::{
    Attachment, ChunkPiece, Composed, CryptoError, DeviceCounter, HomeNode, MailCrypto, NodeError,
    SealedBlob, chunk_id, merkle_root,
};
use mm_core::ids::{MailboxId, MeshId};
use mm_crypto::keys::MailboxKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey};
use mm_mail::client::{DeviceSecrets, LinkConfig};
use mm_mail::node::{Account, NodeIdentity, StaticTrust};
use mm_mail::proto::NodeEntry;
use mm_mail::wiring::{self, DeviceParts, MailNode, NodeSetup};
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
    MailboxId(seed(&format!("mailbox {local}"))[..16].try_into().unwrap())
}

fn uik(local: &str) -> SigningKey {
    SigningKey::from_seed(&seed(&format!("uik {local}")))
}

const USERS: [&str; 2] = ["a1", "z1"];

fn node_key() -> SigningKey {
    SigningKey::from_seed(&seed("node n1"))
}

fn start(rt: &tokio::runtime::Runtime, mesh: MeshId, dir: &std::path::Path) -> MailNode {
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
        release: KemSecretKey::from_bytes(seed("release n1")),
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
        params: NodeParams::default(),
        seed: 1,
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

fn device(rt: &tokio::runtime::Runtime, mesh: MeshId, node: &MailNode, local: &str) -> DeviceParts {
    let _g = rt.enter();
    let home = node_key().kid();
    let addr = node.handle.local_addr().unwrap();
    let secrets = DeviceSecrets {
        address: format!("{local}@n1"),
        mailbox: mailbox(local),
        home,
        uik: uik(local),
        device: SigningKey::from_seed(&seed(&format!("device {local}"))),
        device_kem: KemSecretKey::from_bytes(seed(&format!("device kem {local}"))),
        device_name: local.to_uppercase(),
        primary: true,
        meks: vec![MailboxKey {
            epoch: 1,
            secret: KemSecretKey::from_bytes(seed(&format!("mek {local}"))),
        }],
    };
    wiring::device_parts(
        rt.handle().clone(),
        mesh,
        Arc::new(secrets),
        now_ms(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        LinkConfig {
            home,
            address: Arc::new(move || Some(addr)),
            dial_timeout: Duration::from_secs(5),
            call_timeout: Duration::from_secs(10),
            refresh: Duration::from_millis(500),
            link: mm_net::LinkClass::Lan.settings(),
        },
        3,
    )
    .unwrap()
}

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

fn status(e: Result<impl std::fmt::Debug, NodeError>) -> u16 {
    match e {
        Err(NodeError::Status { code, .. }) => code,
        other => panic!("expected a status, got {other:?}"),
    }
}

fn fetch(node: &mut dyn HomeNode, root: &[u8; 32], count: u64) -> Result<Vec<u8>, NodeError> {
    let want: Vec<(u64, u64)> = (0..count).map(|i| (i, 0)).collect();
    let mut pieces: Vec<ChunkPiece> = Vec::new();
    node.get_chunks(root, &want, &mut |p| pieces.push(p))?;
    pieces.sort_by_key(|p| (p.index, p.offset));
    Ok(pieces.into_iter().flat_map(|p| p.data).collect())
}

struct Counter(u64);

impl DeviceCounter for Counter {
    fn next_dseq(&mut self) -> Result<u64, CryptoError> {
        self.0 += 1;
        Ok(self.0)
    }
}

#[test]
fn a_device_uploads_reads_back_and_submits_its_files() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh blobs"));
    let n1 = start(&rt, mesh, tmp.path());
    let mut a = device(&rt, mesh, &n1, "a1");
    let mut z = device(&rt, mesh, &n1, "z1");
    // Each device's first session enrols it; then A1 learns both records.
    z.node.refresh().unwrap();
    let start = std::time::Instant::now();
    let records = loop {
        let got = a.node.refresh().unwrap();
        if got.len() == 2 {
            break got;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{got:?}");
        std::thread::sleep(Duration::from_millis(50));
    };
    let z_record: Vec<_> = records
        .into_iter()
        .filter(|r| r.address == "z1@n1")
        .collect();

    // A plain upload: three 16 KiB chunks, the last one short.
    let data = noise(40_000, 5);
    let chunks: Vec<Vec<u8>> = data.chunks(16 * 1024).map(<[u8]>::to_vec).collect();
    let ids: Vec<[u8; 32]> = chunks.iter().map(|c| chunk_id(c)).collect();
    let blob = SealedBlob {
        root: merkle_root(&ids),
        chunk_size: 16 * 1024,
        chunks,
    };
    a.node.put_blob(&blob).unwrap();
    // Again: the node holds it, so nothing more is sent.
    a.node.put_blob(&blob).unwrap();
    let page = a.node.manifest_page(&blob.root, 0).unwrap();
    assert_eq!((page.total, page.ids), (3, ids));
    assert_eq!(fetch(&mut a.node, &blob.root, 3).unwrap(), data);

    // A device asks for at most 64 chunks in one ChunkGet, each once.
    let twice = [(0, 0), (0, 0)];
    assert_eq!(
        status(a.node.get_chunks(&blob.root, &twice, &mut |_| {})),
        1
    );
    let many: Vec<(u64, u64)> = (0..65).map(|i| (i, 0)).collect();
    assert_eq!(status(a.node.get_chunks(&blob.root, &many, &mut |_| {})), 1);

    // Another mailbox gets nothing of it, not even whether it exists.
    assert_eq!(status(z.node.manifest_page(&blob.root, 0)), 5);
    assert_eq!(status(fetch(&mut z.node, &blob.root, 3)), 5);
    // Nor a way to claim or change it: its uploads are answered as for an
    // unknown root, and none of them is kept.
    assert_eq!(status(z.node.put_blob(&blob)), 15);
    assert_eq!(
        fetch(&mut a.node, &blob.root, 3).unwrap(),
        data,
        "untouched"
    );
    assert_eq!(status(z.node.manifest_page(&blob.root, 0)), 5);
    let unknown = [9u8; 32];
    assert_eq!(status(a.node.manifest_page(&unknown, 0)), 5);

    // Chunks that do not make the root they claim are refused.
    let mut forged = blob.clone();
    forged.chunks[1][0] ^= 1;
    forged.root = [7; 32];
    assert_eq!(status(a.node.put_blob(&forged)), 8);
    // So is a chunk size that is not a power of two within the node's bounds.
    let mut odd = blob.clone();
    odd.chunk_size = 20_000;
    let odd_ids: Vec<[u8; 32]> = odd.chunks.iter().map(|c| chunk_id(c)).collect();
    odd.root = merkle_root(&odd_ids[..2]);
    odd.chunks.truncate(2);
    assert_eq!(status(a.node.put_blob(&odd)), 8);

    // A message with a file: refused (status 20) until its chunks are in.
    let composed = Composed {
        from: "a1@n1".into(),
        to: vec!["z1@n1".into()],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "the plan".into(),
        // Over the inline limit: it goes as a file of its own.
        body: "a long plan, line after line.\n".repeat(700),
        in_reply_to: None,
        read_receipt: false,
        created_ms: now_ms(),
        attachments: vec![Attachment {
            name: "plan.bin".into(),
            mime: "application/octet-stream".into(),
            data: noise(70_000, 6),
        }],
    };
    let variants = a
        .crypto
        .seal(&composed, &z_record, &mut Counter(0))
        .unwrap();
    assert_eq!(variants.len(), 1);
    let v = &variants[0];
    assert_eq!(v.blobs.len(), 2, "the file and the long body");
    assert_eq!(status(a.node.submit(&v.submission)), 20);
    a.node.put_blob(&v.blobs[0]).unwrap();
    assert_eq!(status(a.node.submit(&v.submission)), 20);
    a.node.put_blob(&v.blobs[1]).unwrap();
    assert!(!a.node.submit(&v.submission).unwrap().is_empty());
    n1.handle.shutdown();
}
