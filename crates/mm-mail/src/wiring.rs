//! Putting the pieces together: a node that serves mail, and a client
//! device linked to its home node. Tests and the acceptance adapters build
//! on these; a binary would too.

use std::path::Path;
use std::sync::Arc;

use mm_client::{Client, ClientParts, KeyVault, Params};
use mm_core::ids::MeshId;
use mm_net::auth::Authenticator;
use mm_net::{EndpointSettings, PeerId, Transport};
use mm_node::{Clock, Node, NodeConfig, NodeHandle, NodeParams, NodeTrust, SessionHook, Spawner};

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
pub fn start_node(
    me: NodeIdentity,
    setup: NodeSetup,
    data_dir: &Path,
    socket: std::net::UdpSocket,
    clock: Arc<dyn Clock>,
    spawn: Spawner,
) -> Result<MailNode, String> {
    let name = me.name.clone();
    let id = me.id();
    let mesh = me.mesh;
    let identity = mm_crypto::SigningKey::from_seed(&me.signing.to_seed());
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
    Ok(MailNode { core, handle })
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
