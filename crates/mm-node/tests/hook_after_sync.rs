//! With a trust store, session hooks (discovery's op 13, design §7.3) wait
//! for the session's trust sync (Ready, §8.6, §9.4): a hooked op asked
//! for before then is answered BUSY without reaching the hook, and the
//! hook hears of the session only once it is Ready. A key handed on
//! earlier could reach a node whose revocation the sync was bringing.

#[path = "../../mm-admission/tests/common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Mesh, kid_of};
use mm_admission::net::system_clock;
use mm_net::rpc::{op, status};
use mm_net::{PeerId, Request, Response, Session, SharedSecretTrust, Value};
use mm_node::trust::NodeTrust;
use mm_node::{
    Node, NodeConfig, NodeHandle, NodeParams, PeerAddr, SessionHook, Spawner, SystemClock,
    TestCodec,
};

const SECRET: [u8; 32] = [0x42; 32];
const HOOK_MARK: u64 = 0x4b;

#[derive(Debug, Default)]
struct Probe {
    sessions: Mutex<Vec<Session>>,
    served: Mutex<u64>,
}

impl SessionHook for Probe {
    fn ops(&self) -> &[u64] {
        &[op::DISCOVERY_KEY]
    }
    fn serve(&self, _peer: PeerId, _req: &Request) -> Response {
        *self.served.lock().unwrap() += 1;
        Response::ok(Value::Uint(HOOK_MARK))
    }
    fn session_up(&self, s: &Session) {
        self.sessions.lock().unwrap().push(s.clone());
    }
}

impl Probe {
    fn first(&self) -> Option<Session> {
        self.sessions.lock().unwrap().first().cloned()
    }
}

fn start(
    m: &Mesh,
    name: &str,
    dir: &std::path::Path,
    hook: Arc<Probe>,
    params: NodeParams,
) -> (NodeHandle, std::net::SocketAddr, PeerId) {
    let me = PeerId(kid_of(&m.nodes[name].key).0);
    let mesh_id = *m.mesh.as_bytes();
    let nt = NodeTrust::open(&dir.join(name), m.genesis_trust()).unwrap();
    nt.set_clock(system_clock());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let mut config = NodeConfig::new(name, me, dir.join(name));
    config.mesh_id = mesh_id;
    config.params = params;
    config.hooks = vec![hook];
    config.trust = Some(nt);
    let spawner: Spawner = Arc::new(|f| {
        tokio::spawn(f);
    });
    let h = Node::start(
        config,
        socket,
        Arc::new(SharedSecretTrust::new(me, mesh_id, SECRET)),
        Arc::new(TestCodec),
        Arc::new(SystemClock),
        spawner,
    )
    .unwrap();
    (h, addr, me)
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..400 {
        if let Some(t) = f() {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn ready(h: &NodeHandle) -> u64 {
    h.stats().unwrap().sessions_ready
}

/// B is Ready at once; A's trust sync is held back 1.5 s, and its op 13
/// waits 0.5 s for it. B asks A for op 13 while A is still Syncing: BUSY,
/// and A's hook neither served it nor heard of the session. Once A is
/// Ready, its hook hears of the session and op 13 reaches it.
#[tokio::test(flavor = "multi_thread")]
async fn op13_and_session_up_wait_for_the_trust_sync() {
    let m = Mesh::new(31);
    let dir = tempfile::tempdir().unwrap();
    let (a_hook, b_hook) = (Arc::new(Probe::default()), Arc::new(Probe::default()));
    let slow = NodeParams {
        trust_sync_delay: Duration::from_millis(1500),
        request_timeout: Duration::from_secs(1),
        ..NodeParams::for_tests()
    };
    let (a, _, _) = start(&m, "n1", dir.path(), a_hook.clone(), slow);
    let (b, b_addr, b_id) = start(
        &m,
        "n2",
        dir.path(),
        b_hook.clone(),
        NodeParams::for_tests(),
    );
    a.add_peer(PeerAddr {
        id: b_id,
        name: "n2".into(),
        addr: b_addr,
        link_rate_kbps: None,
    })
    .unwrap();

    let s = until("B's session to be Ready", || b_hook.first()).await;
    assert!(ready(&b) >= 1);
    assert_eq!(ready(&a), 0, "A's trust sync is held back");
    assert!(
        a_hook.first().is_none(),
        "A's hook heard of a Syncing session"
    );
    let req = Request::new(op::DISCOVERY_KEY, Value::Null);
    let r = s.call(&req, 0, Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        r.status,
        status::BUSY,
        "A served op 13 before its trust sync"
    );
    assert_eq!(*a_hook.served.lock().unwrap(), 0);
    assert!(a_hook.first().is_none());

    until("A's hook to hear of the session", || a_hook.first()).await;
    assert!(ready(&a) >= 1, "A's hook heard of the session before Ready");
    let r = s.call(&req, 0, Duration::from_secs(5)).await.unwrap();
    assert_eq!((r.status, r.body), (status::OK, Value::Uint(HOOK_MARK)));
    assert_eq!(*a_hook.served.lock().unwrap(), 1);
}
