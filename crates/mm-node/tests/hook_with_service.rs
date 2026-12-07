//! On a node that has both a client service and a session hook, a
//! neighbour's request for the hook's operation (discovery, op 13) reaches
//! the hook, not the service: hook ops are routed ahead of the service.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mm_net::rpc::{op, status};
use mm_net::{PeerId, Request, Response, Session, SharedSecretTrust, Value};
use mm_node::{
    BoxFuture, Node, NodeConfig, NodeHandle, PeerAddr, Service, SessionHook, Spawner, SystemClock,
    TestCodec,
};

const SECRET: [u8; 32] = [0x42; 32];
const MESH_ID: [u8; 32] = [0x01; 32];
const HOOK_MARK: u64 = 0x4b;

#[derive(Debug, Default)]
struct Probe {
    sessions: Mutex<Vec<Session>>,
}

impl SessionHook for Probe {
    fn ops(&self) -> &[u64] {
        &[op::DISCOVERY_KEY]
    }
    fn serve(&self, _peer: PeerId, _req: &Request) -> Response {
        Response::ok(Value::Uint(HOOK_MARK))
    }
    fn session_up(&self, s: &Session) {
        self.sessions.lock().unwrap().push(s.clone());
    }
}

/// A client service like the mail core: it knows no discovery op.
struct NoDevices;

impl Service for NoDevices {
    fn is_device(&self, _peer: &PeerId) -> bool {
        false
    }
    fn handle(&self, _peer: PeerId, _req: Request) -> BoxFuture<Response> {
        Box::pin(async { Response::error(status::UNKNOWN_OP) })
    }
}

fn start(
    name: &str,
    n: u8,
    dir: &std::path::Path,
    hook: Arc<Probe>,
    service: bool,
) -> (NodeHandle, std::net::SocketAddr) {
    let me = PeerId([n; 32]);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let mut config = NodeConfig::new(name, me, dir.join(name));
    config.mesh_id = MESH_ID;
    config.seed = n as u64;
    config.hooks = vec![hook];
    let spawner: Spawner = Arc::new(|f| {
        tokio::spawn(f);
    });
    let svc: Option<Arc<dyn Service>> = if service {
        Some(Arc::new(NoDevices))
    } else {
        None
    };
    let h = Node::start_with(
        config,
        socket,
        Arc::new(SharedSecretTrust::new(me, MESH_ID, SECRET)),
        Arc::new(TestCodec),
        Arc::new(SystemClock),
        spawner,
        svc,
    )
    .unwrap();
    (h, addr)
}

async fn ask_op13(with_service: bool) -> Response {
    let dir = tempfile::tempdir().unwrap();
    let a_hook = Arc::new(Probe::default());
    let b_hook = Arc::new(Probe::default());
    let (a, _) = start("a", 1, dir.path(), a_hook.clone(), false);
    let (_b, b_addr) = start("b", 2, dir.path(), b_hook, with_service);
    a.add_peer(PeerAddr {
        id: PeerId([2; 32]),
        name: "b".into(),
        addr: b_addr,
        link_rate_kbps: None,
    })
    .unwrap();
    let mut session = None;
    for _ in 0..200 {
        if let Some(s) = a_hook.sessions.lock().unwrap().first().cloned() {
            session = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let s = session.expect("a reached b");
    s.call(
        &Request::new(op::DISCOVERY_KEY, Value::Null),
        0,
        Duration::from_secs(5),
    )
    .await
    .expect("b answered")
}

#[tokio::test(flavor = "multi_thread")]
async fn op13_reaches_hook_without_service() {
    let r = ask_op13(false).await;
    assert_eq!((r.status, r.body), (status::OK, Value::Uint(HOOK_MARK)));
}

#[tokio::test(flavor = "multi_thread")]
async fn op13_reaches_hook_with_client_service() {
    let r = ask_op13(true).await;
    assert_eq!(
        (r.status, r.body),
        (status::OK, Value::Uint(HOOK_MARK)),
        "op 13 went to the client service, not the discovery hook"
    );
}
