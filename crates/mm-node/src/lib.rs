//! The Mesh Mail server node: QUIC links to neighbouring nodes and
//! store-and-forward over them, so mail survives slow, laggy and
//! intermittent links (design §8, §10, §14, §18).
//!
//! - [`node`]: the running node, its sessions and its loops.
//! - [`store`]: the SQLite store (queue, custody, mailboxes, chunks).
//! - [`item`]: how routable items look to the node, behind [`ItemCodec`].
//! - [`chunks`]: chunk ids and Merkle roots of large objects.
//! - [`meshtime`]: mesh time from neighbours' signed clock samples, and
//!   the clock state it gives (design §13.2–§13.4).
//! - [`hook`]: [`SessionHook`], for node-to-node features kept in their
//!   own crates (discovery).
//! - [`trust`]: the trust store kept on disk, its sync, chain-link
//!   fetches, alerts and pruner (design §9; v1.4 rows 23 and 33).
//! - [`router`]: next-hop choice.
//! - [`rate`]: each peer link's rate estimate (design §14.6, row 44).
//! - [`params`]: every timer and limit, with the design's defaults.

// A lock guard in a match or if-let head lives through the arms, which may
// lock again: a self-deadlock (it hung a run once). Bind the value first.
#![deny(clippy::significant_drop_in_scrutinee)]

pub mod chunks;
pub mod hook;
pub mod item;
pub mod meshtime;
pub mod node;
pub mod params;
pub mod rate;
pub mod router;
pub mod store;
pub mod trust;

pub use hook::SessionHook;
pub use item::{ItemCodec, ItemId, ItemKind, ItemMeta, MailboxId, NotFiled, TestCodec, TestItem};
pub use meshtime::{MeshTime, TimeReport, TimeState};
#[cfg(feature = "fault-hooks")]
pub use node::LoseFilter;
pub use node::{
    BlobState, BoxFuture, Clock, Node, NodeConfig, NodeError, NodeHandle, NodeStats, PeerAddr,
    REFUSAL_LOG, RefusalLog, Service, Spawner, SystemClock, tokio_spawner,
};
pub use params::NodeParams;
pub use store::{FiledEntry, Filing, Held, ItemView, Store};
pub use trust::{NodeTrust, TrustAlerts, TrustError};

/// Default UDP port for the node's QUIC listener (design §16.2).
pub const DEFAULT_PORT: u16 = mm_net::DEFAULT_PORT;

/// The protocol this node speaks, for the version banner.
pub fn protocol() -> String {
    String::from_utf8_lossy(mm_net::ALPN).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speaks_mm1_on_the_design_port() {
        assert_eq!(protocol(), "mm1");
        assert_eq!(DEFAULT_PORT, 47700);
    }
}
