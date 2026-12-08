//! Putting the pieces together: a node that serves mail, and a client
//! device linked to its home node. Tests and the acceptance adapters build
//! on these; a binary would too.

use std::path::Path;
use std::sync::Arc;

use mm_client::{Client, ClientParts, KeyVault, Params};
use mm_core::ids::MeshId;
use mm_net::auth::Authenticator;
use mm_net::{EndpointSettings, PeerId, Transport};
use mm_node::{
    Clock, MeshTime, Node, NodeConfig, NodeHandle, NodeParams, NodeTrust, SessionHook, Spawner,
};

use crate::client::{
    CachedNode, ClientDirectory, CoreCrypto, DeviceSecrets, LinkConfig, QuicHomeNode,
};
use crate::devauth::{DeviceAuth, DualAuth};
use crate::node::{Account, MailCodec, MailCore, MeshTrust, NodeIdentity};

/// A running mail node.
#[derive(Clone, Debug)]
pub struct MailNode {
    pub core: Arc<MailCore>,
    pub handle: NodeHandle,
    /// The node's mesh time (design §13.2): its clock, state and samples.
    pub time: Arc<MeshTime>,
}

/// What a mail node needs besides its identity.
#[allow(missing_debug_implementations)]
pub struct NodeSetup {
    pub accounts: Vec<Account>,
    pub trust: Arc<dyn MeshTrust>,
    /// Authenticates neighbour nodes (devices are told apart by ALPN).
    pub node_auth: Arc<dyn Authenticator>,
    pub params: NodeParams,
    pub seed: u64,
    /// Features that serve their own operations on every neighbour
    /// session, ahead of the mail service: discovery's op 13, say (see
    /// [`SessionHook`]). [`crate::allied::start_allied_node`] fills it.
    pub hooks: Vec<Arc<dyn SessionHook>>,
    /// The node's trust store, when it admits allied nodes: its
    /// [`NodeTrust::set`] must be the set `node_auth` judges with. With
    /// one, every session first syncs mesh state (Charter chain,
    /// certificates, revocations, PeerRecords) and only then moves mail.
    pub trust_store: Option<NodeTrust>,
}

/// Starts a node with its mail service. Call inside a Tokio runtime.
/// `clock` is the system clock: the node keeps mesh time over it.
pub fn start_node(
    me: NodeIdentity,
    setup: NodeSetup,
    data_dir: &Path,
    socket: std::net::UdpSocket,
    clock: Arc<dyn Clock>,
    spawn: Spawner,
) -> Result<MailNode, String> {
    let time = Arc::new(MeshTime::new(clock));
    start_node_with_time(me, setup, data_dir, socket, time, spawn)
}

/// As [`start_node`], with mesh time built by the caller, who may already
/// read it: give its [`MeshTime::admission_clock`] to the node's
/// authenticator, so certificates are judged by mesh time and its state
/// (design §13.3). The node signs its time answers with its
/// identity key and checks its neighbours' against the keys `setup.trust`
/// holds for them; the mail service dates everything by it, once it is
/// settled (`setup.params.time_settle_wait`, design v1.4 row 48). The
/// offset it adopts is kept in `data_dir/mesh.offset`.
pub fn start_node_with_time(
    me: NodeIdentity,
    setup: NodeSetup,
    data_dir: &Path,
    socket: std::net::UdpSocket,
    time: Arc<MeshTime>,
    spawn: Spawner,
) -> Result<MailNode, String> {
    let name = me.name.clone();
    let id = me.id();
    let mesh = me.mesh;
    // Design v1.4 row 48: the node dates nothing until its time settles,
    // and starts from the offset it last adopted.
    time.set_name(&name);
    time.set_settle_wait(setup.params.time_settle_wait);
    time.keep_in(&data_dir.join("mesh.offset"));
    let identity = mm_crypto::SigningKey::from_seed(&me.signing.to_seed());
    time.set_signer(
        mm_node::meshtime::SigningKey::from_seed(&me.signing.to_seed()),
        mesh.0,
    );
    let keys = setup.trust.clone();
    time.set_keys(
        mesh.0,
        Arc::new(move |peer: &PeerId| {
            keys.node_key(&mm_core::ids::Kid(peer.0))
                .map(|k| k.to_bytes())
                .into_iter()
                .collect()
        }),
    );
    let clock: Arc<dyn Clock> = time.clone();
    let core = MailCore::open(
        me,
        setup.accounts,
        data_dir,
        setup.trust,
        clock.clone(),
        spawn.clone(),
    )?;
    let auth = Arc::new(DualAuth::new(setup.node_auth, core.clone(), identity, mesh));
    let mut config = NodeConfig::new(name, PeerId(id.0), data_dir);
    config.mesh_id = mesh.0;
    config.params = setup.params;
    config.seed = setup.seed;
    config.hooks = setup.hooks;
    config.trust = setup.trust_store;
    config.mesh_time = Some(time.clone());
    let handle = Node::start_with(
        config,
        socket,
        auth,
        Arc::new(MailCodec::new(core.clone())),
        clock,
        spawn,
        Some(core.clone()),
    )
    .map_err(|e| e.to_string())?;
    core.attach(handle.clone());
    Ok(MailNode { core, handle, time })
}

/// A client device's parts, before the client opens its database.
#[derive(Debug)]
pub struct DeviceParts {
    pub node: QuicHomeNode,
    pub crypto: CoreCrypto,
    pub directory: ClientDirectory,
}

/// Builds a device's link and crypto. `issued_ms` fixes its enrolment
/// certificates (keep it across restarts). Call inside a Tokio runtime.
pub fn device_parts(
    rt: tokio::runtime::Handle,
    mesh: MeshId,
    secrets: Arc<DeviceSecrets>,
    issued_ms: u64,
    socket: std::net::UdpSocket,
    link: LinkConfig,
    seed: u64,
) -> Result<DeviceParts, String> {
    let (cert, bundle) = secrets.enrolment(&mesh, issued_ms);
    let auth = Arc::new(DeviceAuth::new(
        mesh,
        mm_crypto::SigningKey::from_seed(&secrets.device.to_seed()),
        cert.clone(),
        Some(bundle),
    ));
    let transport = Arc::new(
        Transport::new(
            socket,
            EndpointSettings::new(mm_net::DEVICE_ALPN),
            auth,
            seed,
        )
        .map_err(|e| e.to_string())?,
    );
    let directory = ClientDirectory::new(mesh);
    let node = QuicHomeNode::new(rt, transport, link, directory.clone());
    let crypto = CoreCrypto::new(
        secrets,
        cert,
        directory.clone(),
        Box::new(mm_client::SystemClock),
    );
    Ok(DeviceParts {
        node,
        crypto,
        directory,
    })
}

/// Opens the client over `parts`. Blocking: call off the runtime.
pub fn open_client(
    path: &Path,
    address: &str,
    vault: &dyn KeyVault,
    parts: DeviceParts,
) -> Result<(Client, ClientDirectory), String> {
    let client = Client::open(
        path,
        address,
        vault,
        ClientParts {
            node: Box::new(parts.node),
            crypto: Box::new(parts.crypto),
            clock: Box::new(mm_client::SystemClock),
            rng: Box::new(mm_client::OsRng),
            params: Params::default(),
        },
    )
    .map_err(|e| e.to_string())?;
    Ok((client, parts.directory))
}

/// Opens a second connection to a device's mailbox, for an app window: it
/// reads, composes, seals and shows, and leaves the node to the connection
/// that syncs (which must share `directory`). Blocking: call off the
/// runtime.
pub fn open_window(
    path: &Path,
    vault: &dyn KeyVault,
    mesh: MeshId,
    secrets: Arc<DeviceSecrets>,
    issued_ms: u64,
    directory: ClientDirectory,
) -> Result<Client, String> {
    let (cert, _) = secrets.enrolment(&mesh, issued_ms);
    let address = secrets.address.clone();
    Client::open(
        path,
        &address,
        vault,
        ClientParts {
            node: Box::new(CachedNode::new(directory.clone())),
            crypto: Box::new(CoreCrypto::new(
                secrets,
                cert,
                directory,
                Box::new(mm_client::SystemClock),
            )),
            clock: Box::new(mm_client::SystemClock),
            rng: Box::new(mm_client::OsRng),
            params: Params::default(),
        },
    )
    .map_err(|e| e.to_string())
}
