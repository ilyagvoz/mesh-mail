//! The Mesh Mail server node: stores mail for its users and federates with
//! other nodes. Placeholder skeleton.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use mm_core::MemoryStore;

/// Default UDP port for the node's QUIC listener.
pub const DEFAULT_PORT: u16 = 4650;

/// How a node is configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    /// The node's name, the part after `@` in its users' addresses.
    pub name: String,
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
}

impl NodeConfig {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            listen: SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_PORT)),
            data_dir: PathBuf::from("data"),
        }
    }
}

/// A running node. For now it only holds its config and an in-memory store.
#[derive(Debug)]
pub struct Node {
    config: NodeConfig,
    store: MemoryStore,
}

impl Node {
    pub fn new(config: NodeConfig) -> Self {
        Self {
            config,
            store: MemoryStore::new(),
        }
    }

    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    pub fn store(&self) -> &MemoryStore {
        &self.store
    }

    /// The protocol this node speaks, for the version banner.
    pub fn protocol(&self) -> String {
        String::from_utf8_lossy(mm_net::ALPN).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_node_is_empty_and_listens_on_default_port() {
        let node = Node::new(NodeConfig::new("node-a"));
        assert_eq!(node.config().name, "node-a");
        assert_eq!(node.config().listen.port(), DEFAULT_PORT);
        assert!(node.store().is_empty());
        assert_eq!(node.protocol(), "mesh-mail/0");
    }
}
