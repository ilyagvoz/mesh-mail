//! A device's files at its home node (design §11.6): the node takes a
//! chunked upload and checks it, serves it back only to mailboxes that hold
//! it, and refuses a submission whose files it does not hold whole.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use mm_client::{
    Attachment, ChunkPiece, Composed, CryptoError, DeviceCounter, DirectoryRecord, EntryBody,
    HomeNode, MailCrypto, NodeError, PullRequest, SealedBlob, chunk_id, merkle_root,
};
use mm_core::ids::{MailboxId, MeshId};
use mm_crypto::keys::MailboxKey;
use mm_crypto::{KemSecretKey, Signer as _, SigningKey};
use mm_mail::client::{DeviceSecrets, LinkConfig};
use mm_mail::node::{Account, NodeIdentity, StaticTrust};
use mm_mail::proto::NodeEntry;
use mm_mail::wiring::{self, DeviceParts, MailNode, NodeSetup};
use mm_net::cbor::Value;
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
    start_with(rt, mesh, dir, NodeParams::default(), Arc::new(SystemClock))
}

fn start_with(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    dir: &std::path::Path,
    params: NodeParams,
    clock: Arc<dyn mm_node::Clock>,
) -> MailNode {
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
        // One node has no neighbour to settle its time (design v1.4 row
        // 48): these tests date by its own clock from the start.
        params: NodeParams {
            time_settle_wait: Duration::ZERO,
            ..params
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
        clock,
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
    device_named(rt, mesh, node, local, &format!("device {local}"), true)
}

/// A device of `local`'s mailbox with its own key, from `label`.
fn device_named(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    node: &MailNode,
    local: &str,
    label: &str,
    primary: bool,
) -> DeviceParts {
    let _g = rt.enter();
    let home = node_key().kid();
    let addr = node.handle.local_addr().unwrap();
    let secrets = DeviceSecrets {
        address: format!("{local}@n1"),
        mailbox: mailbox(local),
        home,
        uik: uik(local),
        device: SigningKey::from_seed(&seed(label)),
        device_kem: KemSecretKey::from_bytes(seed(&format!("{label} kem"))),
        device_name: local.to_uppercase(),
        primary,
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
    node.get_chunks(root, &want, &mut |p| {
        pieces.push(p);
        true
    })?;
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
    // Pieces come no larger than the device asked for (at most 15 KiB).
    let mut sizes = Vec::new();
    a.node
        .get_chunks(&blob.root, &[(0, 0)], &mut |p| {
            sizes.push(p.data.len());
            true
        })
        .unwrap();
    assert!(
        sizes.len() > 1 && sizes.iter().all(|n| *n <= 15 * 1024),
        "{sizes:?}"
    );
    // A device that wants no more stops the stream: nothing more is
    // handed on, and the link goes on working.
    let mut got = 0;
    a.node
        .get_chunks(&blob.root, &[(0, 0), (1, 0), (2, 0)], &mut |_| {
            got += 1;
            false
        })
        .unwrap();
    assert_eq!(got, 1);
    assert_eq!(fetch(&mut a.node, &blob.root, 3).unwrap(), data);

    // A device asks for at most 64 chunks in one ChunkGet, each once.
    let twice = [(0, 0), (0, 0)];
    assert_eq!(
        status(a.node.get_chunks(&blob.root, &twice, &mut |_| true)),
        1
    );
    let many: Vec<(u64, u64)> = (0..65).map(|i| (i, 0)).collect();
    assert_eq!(
        status(a.node.get_chunks(&blob.root, &many, &mut |_| true)),
        1
    );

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
        // Over the inline limit: it goes as a file of its own. Hex of
        // noise compresses only to about half, 12 KB, so it stays over the
        // limit after compression.
        body: noise(12_000, 7)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        in_reply_to: None,
        read_receipt: false,
        certified_read: false,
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
    // The long body's chunk list alone, whole and checked, but none of
    // its bytes: still to be uploaded, not final.
    let body = &v.blobs[1];
    let body_ids: Vec<[u8; 32]> = body.chunks.iter().map(|c| chunk_id(c)).collect();
    a.node
        .raw_call(
            22,
            Value::map([
                (0, Value::bytes(body.root)),
                (
                    1,
                    Value::map([
                        (0, Value::Uint(0)),
                        (
                            1,
                            Value::Array(body_ids.iter().map(|i| Value::bytes(*i)).collect()),
                        ),
                    ]),
                ),
                (3, Value::Uint(body_ids.len() as u64)),
                (4, Value::Uint(body.chunk_size)),
            ]),
        )
        .unwrap();
    assert_eq!(status(a.node.submit(&v.submission)), 20);
    a.node.put_blob(&v.blobs[1]).unwrap();
    assert!(!a.node.submit(&v.submission).unwrap().is_empty());

    // The sent copy's destination list is kept for the sender's mailbox,
    // so its other devices can fetch it, and for nobody else.
    let dests = sent_copy_dests(&mut a.node);
    assert_eq!(
        fetch(&mut a.node, &dests.root, dests.count).unwrap().len() as u64,
        dests.total
    );
    assert_eq!(status(z.node.manifest_page(&dests.root, 0)), 5);

    // A file uploaded with one chunk size and submitted with another is
    // refused for good (status 8): the Submission must state the upload.
    let other = a
        .crypto
        .seal(&composed, &z_record, &mut Counter(10))
        .unwrap();
    let ov = &other[0];
    for b in &ov.blobs {
        a.node
            .put_blob(&SealedBlob {
                chunk_size: b.chunk_size * 2,
                ..b.clone()
            })
            .unwrap();
    }
    assert_eq!(status(a.node.submit(&ov.submission)), 8);
    n1.handle.shutdown();
}

/// A long text that compresses under the inline limit goes inline: the
/// sender compresses before it pads and seals (design §11.3 steps 2 to 4),
/// and the size that decides inline or a file of its own is the sealed,
/// compressed body's (§11.6 item 7). So it needs no upload, and the node
/// takes the submission at once.
#[test]
fn a_long_text_that_compresses_under_the_limit_goes_inline() {
    let rt = runtime();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh blobs inline"));
    let n1 = start(&rt, mesh, tmp.path());
    let mut a = device(&rt, mesh, &n1, "a1");
    let mut z = device(&rt, mesh, &n1, "z1");
    let (_, z_record) = records_of_both(&mut a, &mut z);
    let limits = mm_core::params::Limits::default();
    let body = "a long plan, line after line.\n".repeat(700);
    assert!(
        body.len() > 2 * limits.inline_body_max,
        "long before compression"
    );
    let composed = Composed {
        from: "a1@n1".into(),
        to: vec!["z1@n1".into()],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "the plan".into(),
        body,
        in_reply_to: None,
        read_receipt: false,
        certified_read: false,
        created_ms: now_ms(),
        attachments: Vec::new(),
    };
    let variants = a
        .crypto
        .seal(&composed, &z_record, &mut Counter(0))
        .unwrap();
    assert_eq!(variants.len(), 1);
    let v = &variants[0];
    assert!(v.blobs.is_empty(), "no file for a body that fits inline");
    assert!(!a.node.submit(&v.submission).unwrap().is_empty());
    n1.handle.shutdown();
}

/// The destination list of the one sent copy in the device's log.
fn sent_copy_dests(node: &mut dyn HomeNode) -> mm_core::types::BlobRef {
    let limits = mm_core::params::Limits::default();
    let page = node
        .pull(&PullRequest {
            state: None,
            max_bytes: 1 << 20,
            max_items: 100,
        })
        .unwrap();
    page.entries
        .into_iter()
        .find_map(|e| match e.body {
            EntryBody::SentCopy(c) => {
                let v = mm_core::cbor::decode(&c.entry, limits.max_envelope_bytes).unwrap();
                Some(
                    mm_core::types::SentCopy::from_value(&v, &limits)
                        .unwrap()
                        .dests,
                )
            }
            _ => None,
        })
        .expect("a sent copy in the log")
}

fn records_of_both(
    a: &mut DeviceParts,
    z: &mut DeviceParts,
) -> (Vec<DirectoryRecord>, Vec<DirectoryRecord>) {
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
    let of = |addr: &str| -> Vec<DirectoryRecord> {
        records
            .iter()
            .filter(|r| r.address == addr)
            .cloned()
            .collect()
    };
    (of("a1@n1"), of("z1@n1"))
}

fn with_file(from: &str, to: &str, seed: u64) -> Composed {
    Composed {
        from: format!("{from}@n1"),
        to: vec![format!("{to}@n1")],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "a file".into(),
        body: "see the file".into(),
        in_reply_to: None,
        read_receipt: false,
        certified_read: false,
        created_ms: now_ms(),
        attachments: vec![Attachment {
            name: "f.bin".into(),
            mime: "application/octet-stream".into(),
            data: noise(70_000, seed),
        }],
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// One device's ChunkPut, as a misbehaving device might send it: the
/// answer's bitmap of chunks held, how much of the chunk list is held,
/// and whether the object is whole.
fn raw_put(
    node: &mut mm_mail::client::QuicHomeNode,
    root: [u8; 32],
    start: u64,
    ids: &[[u8; 32]],
    count: u64,
) -> Result<(Vec<u8>, u64, bool), NodeError> {
    let page = Value::map([
        (0, Value::Uint(start)),
        (
            1,
            Value::Array(ids.iter().map(|i| Value::bytes(*i)).collect()),
        ),
    ]);
    let r = node.raw_call(
        22,
        Value::map([
            (0, Value::bytes(root)),
            (1, page),
            (3, Value::Uint(count)),
            (4, Value::Uint(16 * 1024)),
        ]),
    )?;
    Ok((
        r.get(0).and_then(Value::as_bytes).unwrap().to_vec(),
        r.get(1).and_then(Value::as_u64).unwrap(),
        r.get(3).and_then(Value::as_bool).unwrap(),
    ))
}

/// A device that knows the chunk ids of another mailbox's file (every
/// recipient does) names them in an upload under a made-up root and never
/// finishes it. It learns nothing of them and reads nothing through it.
#[test]
fn a_chunk_list_naming_anothers_chunks_gives_no_way_in() {
    let rt = runtime();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh blobs"));
    let n1 = start(&rt, mesh, tmp.path());
    let mut a = device(&rt, mesh, &n1, "a1");
    let mut z = device(&rt, mesh, &n1, "z1");
    z.node.refresh().unwrap();
    a.node.refresh().unwrap();

    let data = noise(40_000, 5);
    let chunks: Vec<Vec<u8>> = data.chunks(16 * 1024).map(<[u8]>::to_vec).collect();
    let ids: Vec<[u8; 32]> = chunks.iter().map(|c| chunk_id(c)).collect();
    let blob = SealedBlob {
        root: merkle_root(&ids),
        chunk_size: 16 * 1024,
        chunks,
    };
    a.node.put_blob(&blob).unwrap();

    // A's three ids, then a fourth that never comes.
    let fake = [0xEE; 32];
    let (bitmap, have, whole) = raw_put(&mut z.node, fake, 0, &ids, 4).unwrap();
    assert_eq!(
        (bitmap, have, whole),
        (vec![0], 3, false),
        "nothing shown held"
    );
    let chunk_have = z.node.raw_call(8, Value::map([(0, Value::bytes(fake))]));
    assert_eq!(status(chunk_have), 5);
    assert_eq!(status(z.node.manifest_page(&fake, 0)), 5);
    assert_eq!(status(fetch(&mut z.node, &fake, 3)), 5);
    // Its pieces go nowhere either.
    let piece = z.node.raw_call(
        22,
        Value::map([
            (0, Value::bytes(fake)),
            (
                2,
                Value::Array(vec![Value::map([
                    (0, Value::Uint(3)),
                    (1, Value::Uint(0)),
                    (2, Value::bytes(vec![1u8; 100])),
                    (3, Value::Bool(true)),
                ])]),
            ),
            (3, Value::Uint(4)),
            (4, Value::Uint(16 * 1024)),
        ]),
    );
    let piece = piece.unwrap();
    assert_eq!(piece.get(0).and_then(Value::as_bytes), Some(&[0u8][..]));
    // Finishing the list shows it does not make its root: refused.
    let fourth = [[4u8; 32]];
    assert_eq!(status(raw_put(&mut z.node, fake, 3, &fourth, 4)), 8);
    assert_eq!(status(fetch(&mut z.node, &fake, 3)), 5);
    // A's file is untouched, and still A's alone.
    assert_eq!(fetch(&mut a.node, &blob.root, 3).unwrap(), data);
    assert_eq!(status(fetch(&mut z.node, &blob.root, 3)), 5);

    // A mailbox has at most 16 lists under way: a 17th drops the oldest.
    for i in 0..17u8 {
        let (_, have, _) = raw_put(&mut z.node, [i; 32], 0, &[[i; 32]], 4).unwrap();
        assert_eq!(have, 1);
    }
    let (_, have, _) = raw_put(&mut z.node, [1; 32], 1, &[[1; 32]], 4).unwrap();
    assert_eq!(have, 2, "a recent list is kept");
    let (_, have, _) = raw_put(&mut z.node, [0; 32], 1, &[[0; 32]], 4).unwrap();
    assert_eq!(have, 0, "the oldest list was dropped");
    n1.handle.shutdown();
}

/// Sends the bytes of chunk `index` of an upload in pieces of 8 KiB, as a
/// device would; returns the last answer's bitmap and whether the object
/// is whole.
fn raw_chunk(
    node: &mut mm_mail::client::QuicHomeNode,
    root: [u8; 32],
    index: u64,
    data: &[u8],
    count: u64,
) -> (Vec<u8>, bool) {
    let mut answer = None;
    let pieces: Vec<&[u8]> = data.chunks(8 * 1024).collect();
    for (n, piece) in pieces.iter().enumerate() {
        let r = node
            .raw_call(
                22,
                Value::map([
                    (0, Value::bytes(root)),
                    (
                        2,
                        Value::Array(vec![Value::map([
                            (0, Value::Uint(index)),
                            (1, Value::Uint((n * 8 * 1024) as u64)),
                            (2, Value::bytes(piece.to_vec())),
                            (3, Value::Bool(n + 1 == pieces.len())),
                        ])]),
                    ),
                    (3, Value::Uint(count)),
                    (4, Value::Uint(16 * 1024)),
                ]),
            )
            .unwrap();
        answer = Some(r);
    }
    let r = answer.unwrap();
    (
        r.get(0).and_then(Value::as_bytes).unwrap().to_vec(),
        r.get(3).and_then(Value::as_bool).unwrap(),
    )
}

/// A device that knows the chunk ids of another mailbox's file builds an
/// honest root over them (with one chunk of its own, or over some of them
/// alone), so the whole list checks. The node holds those chunks already,
/// but they count for the upload only once this mailbox sends their bytes
/// itself: until then it is shown nothing held and reads nothing.
#[test]
fn an_honest_root_over_anothers_chunk_ids_gives_no_way_in() {
    let rt = runtime();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh blobs"));
    let n1 = start(&rt, mesh, tmp.path());
    let mut a = device(&rt, mesh, &n1, "a1");
    let mut z = device(&rt, mesh, &n1, "z1");
    z.node.refresh().unwrap();
    a.node.refresh().unwrap();

    let data = noise(40_000, 5);
    let chunks: Vec<Vec<u8>> = data.chunks(16 * 1024).map(<[u8]>::to_vec).collect();
    let ids: Vec<[u8; 32]> = chunks.iter().map(|c| chunk_id(c)).collect();
    let blob = SealedBlob {
        root: merkle_root(&ids),
        chunk_size: 16 * 1024,
        chunks: chunks.clone(),
    };
    a.node.put_blob(&blob).unwrap();

    let shut = |z: &mut DeviceParts, root: &[u8; 32]| {
        let have = z.node.raw_call(8, Value::map([(0, Value::bytes(*root))]));
        assert_eq!(status(have), 5, "ChunkHave");
        assert_eq!(status(z.node.manifest_page(root, 0)), 5, "ManifestGet");
        assert_eq!(status(fetch(&mut z.node, root, 3)), 5, "ChunkGet");
    };

    // A's three ids and one chunk of Z's own: the list makes its root.
    let own = noise(1_000, 9);
    let mut list = ids.clone();
    list.push(chunk_id(&own));
    let root = merkle_root(&list);
    let (bitmap, have, whole) = raw_put(&mut z.node, root, 0, &list, 4).unwrap();
    assert_eq!(
        (bitmap, have, whole),
        (vec![0], 4, false),
        "none held for Z"
    );
    shut(&mut z, &root);
    // Z's own chunk counts once its bytes are in; A's still do not.
    let (bitmap, whole) = raw_chunk(&mut z.node, root, 3, &own, 4);
    assert_eq!((bitmap, whole), (vec![0x10], false));
    shut(&mut z, &root);

    // Some of A's ids alone, an honest root over them.
    let sub = merkle_root(&ids[..2]);
    let (bitmap, have, whole) = raw_put(&mut z.node, sub, 0, &ids[..2], 2).unwrap();
    assert_eq!(
        (bitmap, have, whole),
        (vec![0], 2, false),
        "none held for Z"
    );
    shut(&mut z, &sub);
    // Bytes that are not the chunk's prove nothing.
    let (bitmap, whole) = raw_chunk(&mut z.node, sub, 0, &noise(16 * 1024, 77), 2);
    assert_eq!((bitmap, whole), (vec![0], false));
    shut(&mut z, &sub);
    // A mailbox that does hold the bytes, and sends them, has the object.
    let (bitmap, whole) = raw_chunk(&mut z.node, sub, 0, &chunks[0], 2);
    assert_eq!((bitmap, whole), (vec![0x80], false));
    shut(&mut z, &sub);
    let (bitmap, whole) = raw_chunk(&mut z.node, sub, 1, &chunks[1], 2);
    assert_eq!((bitmap, whole), (vec![0xC0], true));
    assert_eq!(fetch(&mut z.node, &sub, 2).unwrap(), data[..32 * 1024]);

    // A's file is untouched, and still A's alone.
    assert_eq!(fetch(&mut a.node, &blob.root, 3).unwrap(), data);
    shut(&mut z, &blob.root);
    n1.handle.shutdown();
}

/// A Submission that names a file only another mailbox uploaded, with a
/// Submit its own device signed, is refused for good (status 8).
#[test]
fn a_submission_naming_anothers_file_is_refused() {
    use mm_core::object::Statement;
    use mm_core::types::Submit;
    let rt = runtime();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh blobs"));
    let n1 = start(&rt, mesh, tmp.path());
    let mut a = device(&rt, mesh, &n1, "a1");
    let mut z = device(&rt, mesh, &n1, "z1");
    let (a_rec, z_rec) = records_of_both(&mut a, &mut z);
    let limits = mm_core::params::Limits::default();
    let decode = |b: &[u8]| mm_core::types::Submission::decode(b, 256 * 1024, &limits).unwrap();

    // A uploads a file of its own message to Z.
    let va = a
        .crypto
        .seal(&with_file("a1", "z1", 11), &z_rec, &mut Counter(0))
        .unwrap();
    a.node.put_blob(&va[0].blobs[0]).unwrap();
    let a_file = decode(&va[0].submission).attachments[0];

    // Z seals a message of its own, swaps in A's file, and signs the
    // Submit again with its own device key.
    let vz = z
        .crypto
        .seal(&with_file("z1", "a1", 12), &a_rec, &mut Counter(0))
        .unwrap();
    let mut forged = decode(&vz[0].submission);
    let mut submit = Statement::<Submit>::decode(forged.submit.body(), &limits).unwrap();
    submit.body.attachments[0] = a_file.root;
    submit.body.size = submit.body.size - forged.attachments[0].total + a_file.total;
    forged.attachments[0] = a_file;
    forged.submit =
        mm_crypto::sig::sign(&SigningKey::from_seed(&seed("device z1")), &submit).unwrap();
    let forged = mm_core::cbor::encode(&forged.to_value());
    assert_eq!(status(z.node.submit(&forged)), 8);
    n1.handle.shutdown();
}

/// The node already holds pages of a file's chunk list for its true count,
/// kept aside while an item that misstated the count was fetched, and that
/// fetch has failed its check: no manifest is under way. A device's
/// upload of the whole, checked list is still kept, both when those pages
/// were right and when a rogue served wrong ids, and the file completes.
#[test]
fn an_upload_is_kept_over_pages_held_from_an_earlier_fetch() {
    let rt = runtime();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh blobs"));
    let n1 = start(&rt, mesh, tmp.path());
    let mut a = device(&rt, mesh, &n1, "a1");
    a.node.refresh().unwrap();

    for (x, honest) in [(11, true), (12, false)] {
        let data = noise(40_000, x);
        let chunks: Vec<Vec<u8>> = data.chunks(16 * 1024).map(<[u8]>::to_vec).collect();
        let ids: Vec<[u8; 32]> = chunks.iter().map(|c| chunk_id(c)).collect();
        let blob = SealedBlob {
            root: merkle_root(&ids),
            chunk_size: 16 * 1024,
            chunks,
        };
        let object = |count| mm_node::chunks::ChunkRef {
            root: blob.root,
            count,
            chunk_size: 16 * 1024,
        };
        // A fetch for a misstated count of 2 begins; pages for the true
        // count of 3 are kept aside meanwhile; the count of 2 then fails.
        let held = if honest {
            ids[..2].to_vec()
        } else {
            vec![[0xAB; 32], [0xCD; 32]]
        };
        n1.handle
            .put_manifest_page(&object(2), 0, &[[1; 32]])
            .unwrap();
        let info = n1.handle.put_manifest_page(&object(3), 0, &held).unwrap();
        assert_eq!((info.have, info.complete), (2, false));
        let failed = n1.handle.put_manifest_page(&object(2), 1, &[[2; 32]]);
        assert!(
            failed
                .unwrap_err()
                .to_string()
                .contains("does not match its root")
        );
        assert!(n1.handle.blob_state(&blob.root).unwrap().is_none());

        a.node.put_blob(&blob).unwrap();
        assert_eq!(fetch(&mut a.node, &blob.root, 3).unwrap(), data, "{honest}");
        let page = a.node.manifest_page(&blob.root, 0).unwrap();
        assert_eq!((page.total, page.ids), (3, ids));
    }
    n1.handle.shutdown();
}

/// The wall clock moved by an offset a test sets: the node's grace time
/// passes without a real wait.
#[derive(Debug, Default)]
struct OffsetClock(std::sync::atomic::AtomicU64);

impl OffsetClock {
    fn advance(&self, by: Duration) {
        self.0
            .fetch_add(by.as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
    }
}

impl mm_node::Clock for OffsetClock {
    fn now_ms(&self) -> u64 {
        now_ms() + self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A blob of `len` bytes of noise in 16 KiB chunks.
fn blob_of(len: usize, x: u64) -> SealedBlob {
    let chunks: Vec<Vec<u8>> = noise(len, x)
        .chunks(16 * 1024)
        .map(<[u8]>::to_vec)
        .collect();
    let ids: Vec<[u8; 32]> = chunks.iter().map(|c| chunk_id(c)).collect();
    SealedBlob {
        root: merkle_root(&ids),
        chunk_size: 16 * 1024,
        chunks,
    }
}

/// Design §11.6 item 8. A mailbox's uploads that no message names are
/// bounded by the node's upload quota, for all its devices together, and
/// one past it is refused with status 13; an upload no device touches for
/// the grace time is collected, while one a message names, or one a
/// device keeps working on, stays. A device whose upload was collected
/// uploads it again and sends its message.
#[test]
fn unsent_uploads_are_bounded_and_collected_after_their_grace_time() {
    let rt = runtime();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh blobs"));
    let clock = Arc::new(OffsetClock::default());
    let grace = Duration::from_secs(3600);
    // Objects of at most 10 chunks of 16 KiB; room for two of them.
    let params = NodeParams {
        max_message_bytes: 160_000,
        upload_quota: 320_000,
        upload_grace: grace,
        ..NodeParams::default()
    };
    let n1 = start_with(&rt, mesh, tmp.path(), params, clock.clone());
    let mut laptop = device(&rt, mesh, &n1, "a1");
    let mut phone = device_named(&rt, mesh, &n1, "a1", "a1's phone", false);
    let mut z = device(&rt, mesh, &n1, "z1");
    z.node.refresh().unwrap();
    phone.node.refresh().unwrap();
    let start = std::time::Instant::now();
    let z_record: Vec<_> = loop {
        let got = laptop.node.refresh().unwrap();
        if got.len() == 2 {
            break got.into_iter().filter(|r| r.address == "z1@n1").collect();
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{got:?}");
        std::thread::sleep(Duration::from_millis(50));
    };
    let staged = |n1: &MailNode| n1.handle.staged_bytes(&mailbox("a1").0).unwrap();

    // What one chunk of 16 KiB may need: its bytes, tag and list entry.
    let room = 16 * 1024 + 16 + 64;
    // The laptop leaves a 155 KB upload (10 chunks) unsent: it takes its
    // bytes and its list.
    let left = blob_of(155_000, 11);
    laptop.node.put_blob(&left).unwrap();
    let left_takes = 155_000 + 10 * 64;
    assert_eq!(staged(&n1), left_takes);
    // The quota is the mailbox's: the phone cannot begin 150 KB more (10
    // chunks), and its chunk list is refused before any of its bytes are
    // taken.
    let more = blob_of(150_000, 12);
    assert!(left_takes + 10 * room > 320_000);
    assert_eq!(status(phone.node.put_blob(&more)), 13);
    assert_eq!(staged(&n1), left_takes);
    // 100 KB (7 chunks) fit: the phone begins them, and sends one chunk.
    let half = blob_of(100_000, 13);
    let (_, have, whole) = raw_put(&mut phone.node, half.root, 0, &half.manifest(), 7).unwrap();
    assert_eq!((have, whole), (7, false));
    let (bitmap, whole) = raw_chunk(&mut phone.node, half.root, 0, &half.chunks[0], 7);
    assert_eq!((bitmap, whole), (vec![0b1000_0000], false));
    assert_eq!(staged(&n1), left_takes + 7 * room, "its room is held");
    // Another mailbox has its own room.
    z.node.put_blob(&blob_of(150_000, 14)).unwrap();

    // The laptop sends a message with a file: uploaded, then named.
    let composed = Composed {
        from: "a1@n1".into(),
        to: vec!["z1@n1".into()],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "the file".into(),
        body: "here it is".into(),
        in_reply_to: None,
        read_receipt: false,
        certified_read: false,
        created_ms: now_ms(),
        attachments: vec![Attachment {
            name: "f.bin".into(),
            mime: "application/octet-stream".into(),
            data: noise(20_000, 14),
        }],
    };
    let variants = laptop
        .crypto
        .seal(&composed, &z_record, &mut Counter(0))
        .unwrap();
    let sent = &variants[0];
    assert_eq!(sent.blobs.len(), 1);
    // The phone's half-sent upload holds the room: the laptop waits.
    assert_eq!(status(laptop.node.put_blob(&sent.blobs[0])), 13);
    // The laptop's unsent upload goes once the grace time has passed with
    // no progress; asking what is held is none. The phone's half goes
    // with it, and so does Z's unsent upload. Not before.
    clock.advance(grace / 2);
    laptop.node.put_blob(&left).unwrap();
    assert_eq!(n1.handle.collect_stale_uploads().unwrap(), 0);
    assert_eq!(
        fetch(&mut laptop.node, &left.root, 10).unwrap().len(),
        155_000
    );
    clock.advance(grace / 2 + Duration::from_secs(1));
    assert_eq!(n1.handle.collect_stale_uploads().unwrap(), 3);
    assert_eq!(staged(&n1), 0);
    assert_eq!(status(laptop.node.manifest_page(&left.root, 0)), 5);
    assert_eq!(status(fetch(&mut laptop.node, &left.root, 10)), 5);
    assert_eq!(status(phone.node.manifest_page(&half.root, 0)), 5);

    // Now the message's file fits, and the message names it.
    laptop.node.put_blob(&sent.blobs[0]).unwrap();
    assert!(staged(&n1) > 20_000);
    assert!(!laptop.node.submit(&sent.submission).unwrap().is_empty());
    assert_eq!(staged(&n1), 0, "a named file leaves the quota");
    // An upload the phone keeps going on, a chunk at a time over a link
    // that is mostly down, stays.
    let kept = blob_of(30_000, 15);
    raw_put(&mut phone.node, kept.root, 0, &kept.manifest(), 2).unwrap();
    raw_chunk(&mut phone.node, kept.root, 0, &kept.chunks[0], 2);
    clock.advance(grace * 2 / 3);
    let (_, whole) = raw_chunk(&mut phone.node, kept.root, 1, &kept.chunks[1], 2);
    assert!(whole);
    clock.advance(grace * 2 / 3);
    assert_eq!(n1.handle.collect_stale_uploads().unwrap(), 0);
    assert_eq!(fetch(&mut phone.node, &kept.root, 2).unwrap().len(), 30_000);
    // The sent file stays, for the sender's devices and its recipient,
    // however long: a message names it.
    clock.advance(grace * 10);
    assert_eq!(
        n1.handle.collect_stale_uploads().unwrap(),
        1,
        "the phone's, at last"
    );
    let file = &sent.blobs[0];
    let count = file.chunks.len() as u64;
    let want: Vec<u8> = file.chunks.concat();
    assert_eq!(fetch(&mut phone.node, &file.root, count).unwrap(), want);
    assert_eq!(fetch(&mut z.node, &file.root, count).unwrap(), want);

    // A message whose file was collected before it was sent: the device
    // uploads it again and the message goes.
    let mut late = composed.clone();
    late.subject = "the file, again".into();
    late.attachments[0].data = noise(20_000, 16);
    let later = laptop
        .crypto
        .seal(&late, &z_record, &mut Counter(10))
        .unwrap();
    let lv = &later[0];
    laptop.node.put_blob(&lv.blobs[0]).unwrap();
    clock.advance(grace * 2);
    assert_eq!(n1.handle.collect_stale_uploads().unwrap(), 1);
    assert_eq!(status(laptop.node.submit(&lv.submission)), 20);
    laptop.node.put_blob(&lv.blobs[0]).unwrap();
    assert!(!laptop.node.submit(&lv.submission).unwrap().is_empty());
    n1.handle.shutdown();
}
