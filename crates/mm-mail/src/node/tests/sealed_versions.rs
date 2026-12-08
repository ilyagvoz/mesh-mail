//! Design v1.4 row 49: a directory record's version is sealed by the
//! record's home node, the node its address names. A node keeps, per
//! address, the record at the highest version, so before this any allied
//! neighbour (or a thief of an allied key) could send someone else's old,
//! validly signed record at a huge bare version: every node kept it for
//! good, newer keys for that address never replaced it, and each re-send
//! at a higher version counted as new and was flooded on.

use std::sync::RwLock;

use mm_net::Request;

use super::super::store::{MailStore, PutRemote};
use super::super::{MeshTrust, op};
use super::*;
use crate::devauth::DeviceGate as _;
use crate::proto::{DirRecord, Material};

fn n2(f: &Fixture) -> &MailCore {
    &f.remote.as_ref().expect("a fixture with n2")._node.core
}

/// Carol's record as n2 sends it now.
fn carol_now(f: &Fixture) -> DirRecord {
    let mut r = n2(f).local_records();
    assert_eq!(r.len(), 1, "n2 hosts Carol alone");
    r.pop().unwrap()
}

/// Carol enrols a second device at n2: her record changes, at a higher
/// version.
fn carol_adds_a_device(f: &Fixture) {
    let (mailbox, uik) = user_keys("carol");
    let phone = DeviceSecrets {
        address: "carol@n2".into(),
        mailbox,
        home: n2(f).id(),
        uik,
        device: SigningKey::from_seed(&seed("device carol phone")),
        device_kem: KemSecretKey::from_bytes(seed("device kem carol phone")),
        device_name: "carol's phone".into(),
        primary: false,
        meks: vec![MailboxKey {
            epoch: 1,
            secret: KemSecretKey::from_bytes(seed("mek carol")),
        }],
    };
    let (cert, _) = phone.enrolment(&f.mesh, now_ms());
    n2(f).admit_device(&cert, None).unwrap();
}

/// What n1 holds for Carol: (version, material).
fn stored(f: &Fixture) -> Option<(u64, Vec<u8>)> {
    f.core()
        .store()
        .remote("carol@n2")
        .unwrap()
        .map(|r| (r.version, r.material))
}

/// Every record n1 flooded since the last call.
fn flooded(f: &Fixture) -> Vec<DirRecord> {
    std::mem::take(&mut *super::super::lock(&f.core().faults.flooded))
        .into_iter()
        .flatten()
        .collect()
}

/// A STATE_DELTA, as a neighbour sends it, of `records` as given.
fn delta(records: Vec<Value>) -> Request {
    Request::new(op::STATE_DELTA, Value::map([(0, Value::Array(records))]))
}

/// The input a home node signs, byte for byte: the label, the mesh, the
/// version big-endian, and SHA-256 of the material ("abc" here).
#[test]
fn the_seal_input_is_fixed() {
    let mesh = MeshId([7; 32]);
    let mut want = b"MM1-DIRVER\0".to_vec();
    want.extend_from_slice(&[7; 32]);
    want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0x01, 0x02]);
    want.extend_from_slice(&[
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ]);
    assert_eq!(proto::seal_input(&mesh, 0x0102, b"abc"), want);
}

/// The attack, and its variants: Carol's old record at a raised version
/// under its own old seal, under an allied relay's seal, or under a seal
/// made in another mesh; the newest seal over the old contents; and the
/// old record at its own version. Whether n1 holds the old record or the
/// newest, none changes what it holds, serves or sends on, and the real
/// newer record still replaces the old.
#[test]
fn an_old_record_at_a_raised_version_changes_nothing() {
    let f = Fixture::with_remote();
    let old = carol_now(&f);
    carol_adds_a_device(&f);
    let new = carol_now(&f);
    assert!(new.version > old.version);
    assert_ne!(new.material, old.material);
    let other_mesh = MeshId(seed("another mesh"));
    let pinned = [
        DirRecord {
            version: u64::MAX,
            ..old.clone()
        },
        DirRecord {
            version: new.version + 1,
            ..old.clone()
        },
        // n1 is allied: an allied node's seal over someone else's record.
        sealed("n1", f.mesh, u64::MAX, old.material.clone()),
        DirRecord {
            seal: sealed("n2", other_mesh, new.version + 1, old.material.clone()).seal,
            ..sealed("n2", f.mesh, new.version + 1, old.material.clone())
        },
        DirRecord {
            material: old.material.clone(),
            ..new.clone()
        },
        old.clone(),
    ];
    let try_all = |f: &Fixture| {
        for rec in &pinned {
            assert!(
                f.core().absorb(std::slice::from_ref(rec)).is_empty(),
                "taken: version {}",
                rec.version
            );
            f.core()
                .node_request(
                    mm_net::PeerId([9; 32]),
                    &MailCore::delta_request(std::slice::from_ref(rec)),
                )
                .unwrap();
        }
    };

    // n1 holds the old record.
    assert_eq!(
        f.core().absorb(std::slice::from_ref(&old)),
        vec![old.clone()]
    );
    flooded(&f);
    try_all(&f);
    assert_eq!(stored(&f), Some((old.version, old.material.clone())));
    assert!(flooded(&f).is_empty(), "nothing was passed on");

    // The real newer record still replaces it.
    assert_eq!(
        f.core().absorb(std::slice::from_ref(&new)),
        vec![new.clone()]
    );
    flooded(&f);
    try_all(&f);
    assert_eq!(stored(&f), Some((new.version, new.material.clone())));
    assert_eq!(f.core().lookup(&["carol@n2".into()]), vec![new.material]);
    assert!(flooded(&f).is_empty(), "nothing was passed on");
}

/// A real newer record, sealed by Carol's home node, replaces the old one
/// and goes on to the neighbours, once: the same record again is not new.
#[test]
fn a_real_newer_version_replaces_the_old_and_goes_on_once() {
    let f = Fixture::with_remote();
    let old = carol_now(&f);
    flooded(&f);
    f.core()
        .node_request(
            mm_net::PeerId([9; 32]),
            &MailCore::delta_request(std::slice::from_ref(&old)),
        )
        .unwrap();
    assert_eq!(stored(&f), Some((old.version, old.material.clone())));
    assert_eq!(flooded(&f), vec![old.clone()]);

    carol_adds_a_device(&f);
    let new = carol_now(&f);
    f.core()
        .node_request(
            mm_net::PeerId([9; 32]),
            &MailCore::delta_request(std::slice::from_ref(&new)),
        )
        .unwrap();
    assert_eq!(stored(&f), Some((new.version, new.material.clone())));
    assert_eq!(
        f.core().lookup(&["carol@n2".into()]),
        vec![new.material.clone()]
    );
    assert_eq!(flooded(&f), vec![new.clone()]);

    // Sent again, by the same neighbour or another: nothing new.
    f.core()
        .node_request(
            mm_net::PeerId([9; 32]),
            &MailCore::delta_request(&[new.clone(), old]),
        )
        .unwrap();
    assert!(flooded(&f).is_empty());
    // And it goes to a new neighbour with its seal.
    assert!(f.core().sealed_records().contains(&new));
}

/// A record without a seal, as a node that does not seal versions yet
/// sends it, or with a seal of the wrong size, is refused alone: a sealed
/// record in the same delta is still taken.
#[test]
fn a_record_without_a_seal_is_refused_alone() {
    let f = Fixture::with_remote();
    let carol = carol_now(&f);
    flooded(&f);
    let bare = |seal: Option<Value>| {
        let mut v = vec![
            (0, Value::Uint(carol.version + 1)),
            (1, Value::bytes(carol.material.clone())),
        ];
        v.extend(seal.map(|s| (2, s)));
        Value::map(v)
    };
    for seal in [None, Some(Value::bytes([0u8; 63])), Some(Value::Uint(1))] {
        f.core()
            .node_request(mm_net::PeerId([9; 32]), &delta(vec![bare(seal)]))
            .unwrap();
        assert_eq!(stored(&f), None);
    }
    f.core()
        .node_request(
            mm_net::PeerId([9; 32]),
            &delta(vec![bare(None), carol.to_value()]),
        )
        .unwrap();
    assert_eq!(stored(&f), Some((carol.version, carol.material.clone())));
    assert_eq!(flooded(&f), vec![carol]);
}

/// A record stored before versions were sealed (perhaps pinned there by
/// the attack) still serves devices, but never goes to a peer, and any
/// sealed record of its address replaces it, whatever the versions.
#[test]
fn a_record_stored_before_seals_serves_devices_and_gives_way() {
    let f = Fixture::with_remote();
    let old = carol_now(&f);
    let path = f.tmp.path().join("n1").join("mail.db");
    let c = rusqlite::Connection::open(&path).unwrap();
    for address in ["carol@n2", "dave@n2"] {
        c.execute(
            "INSERT INTO remote(address, version, material) VALUES (?1, ?2, ?3)",
            rusqlite::params![address, i64::MAX, old.material],
        )
        .unwrap();
    }
    assert_eq!(
        f.core().lookup(&["carol@n2".into()]),
        vec![old.material.clone()]
    );
    assert!(
        !f.core()
            .sealed_records()
            .iter()
            .any(|r| r.material == old.material),
        "an unsealed record went to a peer"
    );

    // The same contents, sealed at their own lower version, replace the
    // unsealed row, and so does a newer record.
    assert_eq!(
        f.core().absorb(std::slice::from_ref(&old)),
        vec![old.clone()]
    );
    assert_eq!(stored(&f), Some((old.version, old.material.clone())));
    carol_adds_a_device(&f);
    let new = carol_now(&f);
    assert!(new.version < i64::MAX as u64);
    assert_eq!(
        f.core().absorb(std::slice::from_ref(&new)),
        vec![new.clone()]
    );
    assert_eq!(stored(&f), Some((new.version, new.material.clone())));
    // It goes to peers, beside the unsealed row of another address.
    let to_peers = f.core().sealed_records();
    assert!(to_peers.contains(&new));
    assert!(!to_peers.iter().any(|r| r.material == old.material));
    assert_eq!(
        f.core().lookup(&["dave@n2".into()]),
        vec![old.material],
        "still served to devices"
    );
}

/// The store's migration: a `remote` table from before gains the seal and
/// home columns, its rows kept unsealed; what `put_remote` then does.
#[test]
fn the_store_migrates_records_from_before_seals() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("mail.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE remote(address TEXT PRIMARY KEY, version INTEGER NOT NULL,
                material BLOB NOT NULL);
             INSERT INTO remote VALUES ('carol@n2', 1000, x'01');",
        )
        .unwrap();
    }
    let store = MailStore::open(&path).unwrap();
    let row = store.remote("carol@n2").unwrap().unwrap();
    assert_eq!(
        (row.version, row.material, row.sealed),
        (1000, vec![1], None)
    );
    assert_eq!(store.remotes().unwrap().len(), 1);
    assert!(store.sealed_remotes().unwrap().is_empty());

    let (n2, n3) = (Kid([2; 32]), Kid([3; 32]));
    let rec = |version: u64, m: u8| DirRecord {
        version,
        material: vec![m],
        seal: [m; 64],
    };
    assert_eq!(
        store.put_remote("carol@n2", &n2, &rec(5, 2)).unwrap(),
        PutRemote::Stored
    );
    assert_eq!(store.sealed_remotes().unwrap(), vec![rec(5, 2)]);
    assert_eq!(
        store.put_remote("carol@n2", &n2, &rec(5, 3)).unwrap(),
        PutRemote::NotNewer
    );
    assert_eq!(
        store.put_remote("carol@n2", &n2, &rec(4, 3)).unwrap(),
        PutRemote::NotNewer
    );
    assert_eq!(
        store.put_remote("carol@n2", &n3, &rec(9, 3)).unwrap(),
        PutRemote::OtherHome(vec![2])
    );
    assert!(
        !store
            .replace_remote("carol@n2", &n3, &rec(1, 3), &[9])
            .unwrap()
    );
    assert!(
        store
            .replace_remote("carol@n2", &n3, &rec(1, 3), &[2])
            .unwrap()
    );
    // Two records of n3 that both found n2's: whichever is written first,
    // the newer one stays.
    assert!(
        !store
            .replace_remote("carol@n2", &n3, &rec(1, 3), &[2])
            .unwrap()
    );
    assert!(
        store
            .replace_remote("carol@n2", &n3, &rec(3, 3), &[2])
            .unwrap()
    );
    assert!(
        !store
            .replace_remote("carol@n2", &n3, &rec(1, 3), &[2])
            .unwrap()
    );
    assert_eq!(store.remote("carol@n2").unwrap().unwrap().version, 3);
    assert_eq!(
        store.remote("carol@n2").unwrap().unwrap().sealed,
        Some(([3; 64], n3))
    );
    assert_eq!(
        store.put_remote("carol@n2", &n3, &rec(4, 4)).unwrap(),
        PutRemote::Stored
    );
    drop(store);
    // Opened again: nothing more to migrate. A row whose seal or home is
    // not whole (no write of the store makes one) counts as unsealed: it
    // fails no read, goes to no peer, and a sealed record replaces it.
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "INSERT INTO remote VALUES ('dave@n2', 7, x'05', zeroblob(63), zeroblob(32));
             INSERT INTO remote VALUES ('erin@n2', 7, x'06', zeroblob(64), NULL);",
        )
        .unwrap();
    }
    let store = MailStore::open(&path).unwrap();
    assert_eq!(store.sealed_remotes().unwrap(), vec![rec(4, 4)]);
    for (address, material) in [("dave@n2", 5), ("erin@n2", 6)] {
        let row = store.remote(address).unwrap().unwrap();
        assert_eq!((row.material, row.sealed), (vec![material], None));
        assert_eq!(
            store.put_remote(address, &n2, &rec(1, 7)).unwrap(),
            PutRemote::Stored
        );
    }
    assert_eq!(store.sealed_remotes().unwrap().len(), 3);
}

/// A trust set a test changes: nodes renamed, nodes gone.
#[derive(Debug, Default)]
struct MovableTrust(RwLock<Vec<NodeEntry>>);

impl MovableTrust {
    fn set(&self, nodes: Vec<NodeEntry>) {
        *self.0.write().unwrap() = nodes;
    }
}

impl MeshTrust for MovableTrust {
    fn node_key(&self, id: &NodeId) -> Option<mm_crypto::sig::PublicKey> {
        StaticTrust::new(self.nodes()).node_key(id)
    }

    fn nodes(&self) -> Vec<NodeEntry> {
        self.0.read().unwrap().clone()
    }
}

/// `entry` under another name.
fn named(entry: &NodeEntry, name: &str) -> NodeEntry {
    NodeEntry {
        name: name.into(),
        ..entry.clone()
    }
}

/// Node `key` (its key from seed "node `key`") under name `name`, with
/// accounts `locals`, over `trust`, at `dir`/`key`.
fn start_over(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    (key, name): (&str, &str),
    locals: &[&str],
    trust: Arc<dyn MeshTrust>,
    dir: &std::path::Path,
) -> MailNode {
    let _g = rt.enter();
    let h = rt.handle().clone();
    let me = NodeIdentity {
        name: name.into(),
        ..identity(key, mesh)
    };
    let kid = me.signing.kid();
    wiring::start_node(
        me,
        NodeSetup {
            accounts: locals
                .iter()
                .map(|local| {
                    let (mailbox, uik) = user_keys(local);
                    Account {
                        local: (*local).into(),
                        mailbox,
                        uik_pk: uik.public_key().to_bytes(),
                    }
                })
                .collect(),
            trust,
            node_auth: Arc::new(SharedSecretTrust::new(PeerId(kid.0), mesh.0, [0x42; 32])),
            // Dates by the node's own clock from the start, as the other
            // test helpers do; the hold of design v1.4 row 48 has its own
            // tests (`settle`).
            params: NodeParams {
                time_settle_wait: std::time::Duration::ZERO,
                ..NodeParams::default()
            },
            seed: 1,
            hooks: Vec::new(),
            trust_store: None,
        },
        &dir.join(key),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(TestClock::default()),
        Arc::new(move |f| {
            h.spawn(f);
        }),
    )
    .unwrap()
}

/// As [`start_over`], hosting Carol with one device enrolled.
pub(super) fn carol_host(
    rt: &tokio::runtime::Runtime,
    mesh: MeshId,
    (key, name): (&str, &str),
    trust: Vec<NodeEntry>,
    dir: &std::path::Path,
) -> MailNode {
    let node = start_over(
        rt,
        mesh,
        (key, name),
        &["carol"],
        Arc::new(StaticTrust::new(trust)),
        dir,
    );
    let carol = device_secrets("carol", name, node.core.id());
    let (cert, bundle) = carol.enrolment(&mesh, now_ms());
    node.core.admit_device(&cert, Some(&bundle)).unwrap();
    node
}

/// Versions of two home nodes do not compare. A user who moves (§12.8)
/// gets a new address at the new node, whose own versions start low: it
/// is taken beside the old one. When a node name passes to another node,
/// that node's record of an address under the name replaces the old
/// node's only once the old node no longer holds the name. While both
/// do (a contested name, §6.9), the record stored first stays: neither
/// node's record pushes the other's out once stored, at any version, nor
/// is counted as new again and again. And no node takes a record of an
/// address under its own name from another node that claims the name.
#[test]
fn versions_of_two_home_nodes_do_not_compare() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mesh = MeshId(seed("mesh"));
    let (e1, e2, e3) = (node_entry("n1"), node_entry("n2"), node_entry("n3"));
    let trust = Arc::new(MovableTrust::default());
    trust.set(vec![e1.clone(), e2.clone(), e3.clone()]);
    let n1 = start_over(
        &rt,
        mesh,
        ("n1", "n1"),
        &["alice"],
        trust.clone(),
        tmp.path(),
    );
    let n2 = carol_host(
        &rt,
        mesh,
        ("n2", "n2"),
        vec![e1.clone(), e2.clone()],
        tmp.path(),
    );
    // Carol's record at n2 has gone through a few versions.
    let (carol_mb, _) = user_keys("carol");
    for _ in 0..4 {
        n2.core.store().bump_version(&carol_mb).unwrap();
    }
    let at_n2 = n2.core.local_records().pop().unwrap();
    assert!(at_n2.version >= 5);
    assert_eq!(n1.core.absorb(std::slice::from_ref(&at_n2)).len(), 1);

    // Carol moves to n3: a new address, at n3's first version.
    let n3 = carol_host(
        &rt,
        mesh,
        ("n3", "n3"),
        vec![e1.clone(), e3.clone()],
        tmp.path(),
    );
    let at_n3 = n3.core.local_records().pop().unwrap();
    assert!(at_n3.version < at_n2.version);
    assert_eq!(n1.core.absorb(std::slice::from_ref(&at_n3)), vec![at_n3]);
    let held = |a: &str| {
        let r = n1.core.store().remote(a).unwrap().expect("a record held");
        (r.version, r.material)
    };
    let at = |r: &DirRecord| (r.version, r.material.clone());
    assert_eq!(held("carol@n2"), at(&at_n2));

    // n3 is renamed n2 while n2 still holds the name: contested. n3's
    // record for carol@n2, at a lower version or a higher one, stays out.
    let n3_as_n2 = carol_host(
        &rt,
        mesh,
        ("n3", "n2"),
        vec![e1.clone(), named(&e3, "n2")],
        &tmp.path().join("renamed"),
    );
    trust.set(vec![e1.clone(), e2.clone(), named(&e3, "n2")]);
    let low = n3_as_n2.core.local_records().pop().unwrap();
    for _ in 0..10 {
        n3_as_n2.core.store().bump_version(&carol_mb).unwrap();
    }
    let high = n3_as_n2.core.local_records().pop().unwrap();
    assert!(low.version < at_n2.version && high.version > at_n2.version);
    for rec in [&low, &high] {
        assert!(n1.core.absorb(std::slice::from_ref(rec)).is_empty());
    }
    assert_eq!(held("carol@n2"), at(&at_n2));

    // n2 gives the name up: n3's record, even at its lower version, takes
    // the address. n2's old record then stays out.
    trust.set(vec![e1.clone(), named(&e2, "n2-old"), named(&e3, "n2")]);
    assert_eq!(
        n1.core.absorb(std::slice::from_ref(&low)),
        vec![low.clone()]
    );
    assert_eq!(held("carol@n2"), at(&low));
    assert!(n1.core.absorb(std::slice::from_ref(&at_n2)).is_empty());
    // n3's own versions order its records from there.
    assert_eq!(
        n1.core.absorb(std::slice::from_ref(&high)),
        vec![high.clone()]
    );
    assert!(n1.core.absorb(std::slice::from_ref(&low)).is_empty());
    assert_eq!(held("carol@n2"), at(&high));

    // n3 claims n1's own name too: n1 takes nothing under it from n3.
    let n3_as_n1 = carol_host(
        &rt,
        mesh,
        ("n3", "n1"),
        vec![named(&e1, "n1"), named(&e3, "n1")],
        &tmp.path().join("claims-n1"),
    );
    trust.set(vec![e1.clone(), named(&e2, "n2-old"), named(&e3, "n1")]);
    let claim = n3_as_n1.core.local_records().pop().unwrap();
    assert_eq!(
        Material::decode(&claim.material).unwrap().address,
        "carol@n1"
    );
    assert!(n1.core.absorb(std::slice::from_ref(&claim)).is_empty());
    assert!(n1.core.store().remote("carol@n1").unwrap().is_none());
}
