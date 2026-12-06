//! `mm-node`: run a Mesh Mail server node.

use mm_node::{Node, NodeConfig};

fn main() {
    let name = std::env::args().nth(1).unwrap_or_else(|| "node".to_owned());
    let node = Node::new(NodeConfig::new(name));
    println!(
        "mm-node {} ({}) '{}' would listen on {}: networking is not implemented yet",
        env!("CARGO_PKG_VERSION"),
        node.protocol(),
        node.config().name,
        node.config().listen,
    );
}
