//! Design v1.4 row 48: the mail HLC takes no time before the node's mesh
//! time settles. A node whose clock runs a day ahead signs nothing at its
//! first start, answers BUSY where it would have to, and signs its
//! NodeKeys and UserCerts once its time settles, dated by the settled
//! time; a TTL Bounce that cannot wait moves only the HLC's counter, in
//! its signature and where it is filed.

use std::sync::atomic::AtomicBool;

use super::*;
use crate::node::NODE_KEYS;
use crate::node::store::MailStore;
use crate::proto::Material;

const DAY_MS: i64 = 86_400_000;

/// A node's time before and after it settles: a day ahead and not
/// settled, until the test steps it back and settles it, as mesh time does
/// at its first decision.
#[derive(Debug, Default)]
struct Settling {
    clock: TestClock,
    settled: AtomicBool,
}

impl Settling {
    fn settle(&self) {
        self.clock.advance(-DAY_MS);
        self.settled.store(true, Ordering::SeqCst);
    }
}

impl mm_node::Clock for Settling {
    fn now_ms(&self) -> u64 {
        self.clock.now()
    }

    fn settled(&self) -> bool {
        self.settled.load(Ordering::SeqCst)
    }
}

fn open(
    dir: &std::path::Path,
    clock: Arc<Settling>,
    rt: &tokio::runtime::Runtime,
) -> Arc<MailCore> {
    let mesh = MeshId(seed("mesh"));
    let accounts = ["alice", "bob"]
        .map(|local| {
            let (mailbox, uik) = user_keys(local);
            Account {
                local: local.into(),
                mailbox,
                uik_pk: uik.public_key().to_bytes(),
            }
        })
        .to_vec();
    let h = rt.handle().clone();
    MailCore::open(
        identity("n1", mesh),
        accounts,
        dir,
        Arc::new(StaticTrust::new(vec![node_entry("n1")])),
        clock,
        Arc::new(move |fut| {
            h.spawn(fut);
        }),
    )
    .unwrap()
}

fn header_ms(bytes: &[u8]) -> u64 {
    let limits = mm_core::params::Limits::default();
    super::super::hlc::ms(
        SignedObject::decode(bytes, &limits)
            .unwrap()
            .header(&limits)
            .unwrap()
            .hlc,
    )
}

#[test]
fn a_first_start_signs_nothing_until_its_time_settles() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("n1");
    let clock = Arc::new(Settling::default());
    clock.clock.advance(DAY_MS);
    let core = open(&dir, clock.clone(), &rt);
    let mesh = MeshId(seed("mesh"));
    let home = Kid(node_entry("n1").id);
    for local in ["alice", "bob"] {
        let (cert, bundle) = device_secrets(local, "n1", home).enrolment(&mesh, now_ms());
        core.admit_device(&cert, Some(&bundle)).unwrap();
    }

    // Before: no HLC used, nothing signed or published, and what would
    // need the HLC answers BUSY.
    assert_eq!(core.hlc_ms(), None);
    assert!(core.records().is_empty(), "records before the time settled");
    {
        let store = MailStore::open(&dir.join("mail.db")).unwrap();
        assert_eq!(store.meta(NODE_KEYS).unwrap(), None);
        assert_eq!(store.user_cert(&user_keys("alice").0).unwrap(), None);
    }
    assert_eq!(core.tick().unwrap_err().0, status::BUSY);
    assert_eq!(core.hlc_ms(), None);

    // The time settles a day back: the node's housekeeping tells the
    // service, which signs what was held back, with no record read first,
    // dated by the settled time.
    clock.settle();
    mm_node::Service::time_settled(&*core);
    {
        let store = MailStore::open(&dir.join("mail.db")).unwrap();
        assert!(store.meta(NODE_KEYS).unwrap().is_some(), "NodeKeys signed");
        for local in ["alice", "bob"] {
            assert!(store.user_cert(&user_keys(local).0).unwrap().is_some());
        }
    }
    assert!(core.certs_signed.load(Ordering::SeqCst), "looked for once");
    let records = core.records();
    assert_eq!(records.len(), 2, "both accounts' records");
    let now = now_ms();
    for (_, _, material) in &records {
        let m = Material::decode(material).unwrap();
        for signed in [&m.user_cert, &m.node_keys] {
            let at = header_ms(signed);
            assert!(
                at.abs_diff(now) < 60_000,
                "dated {} ms off",
                at as i64 - now as i64
            );
        }
    }
    let hlc = core.hlc_ms().expect("an HLC once signed");
    assert!(hlc.abs_diff(now) < 60_000);

    // A restart keeps them, and starts at the persisted HLC + 10 s.
    drop(core);
    let again = open(&dir, clock.clone(), &rt);
    assert_eq!(again.records(), records, "a restart signed them again");
}

/// A TTL Bounce cannot wait: while the time is not settled it takes the
/// counter alone, never a time ahead of the last one used; at a first
/// start, with no time used, it is BUSY.
#[test]
fn a_tick_that_cannot_wait_moves_only_the_counter() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("n1");
    let clock = Arc::new(Settling::default());
    // A first start has no time used to date at: not even the counter.
    let core = open(&dir, clock.clone(), &rt);
    assert_eq!(core.tick_now().unwrap_err().0, status::BUSY);
    drop(core);
    clock.settled.store(true, Ordering::SeqCst);
    let core = open(&dir, clock.clone(), &rt);
    let used = core.tick().unwrap();
    drop(core);
    // Restarted with the clock a day ahead, before its time settles.
    clock.settled.store(false, Ordering::SeqCst);
    clock.clock.advance(DAY_MS);
    let core = open(&dir, clock.clone(), &rt);
    let t = core.tick_now().unwrap();
    assert!(t > used);
    // At the restart point, persisted + 10 s: within 10 s past the last
    // value used, nowhere near the day-ahead clock.
    let (ms, last) = (super::super::hlc::ms(t), super::super::hlc::ms(used));
    assert!(
        ms > last && ms <= last + super::super::hlc::PERSIST_MS,
        "{ms} {last}"
    );
    assert!(core.tick().is_err(), "a full tick before the time settled");
}
