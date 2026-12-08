//! Discovery and joining for Mesh Mail (design §7, §6.7 step 5).
//!
//! A node learns where allied nodes are from its join kit's contacts,
//! addresses its operator set, signed PeerRecords in mesh state, and LAN
//! beacons. An address alone never makes a peer trusted: every session is
//! authenticated (§8.3), so a wrong or hostile address costs one failed
//! attempt.
//!
//! - [`keys`]: the discovery key ring, adoption and rotation (§7.3).
//! - [`schedule`]: when beacons go out (§7.2).
//! - [`joiner`]: how a joiner finds the mesh, stale-key attempts (§7.6).
//! - [`select`]: which neighbours to keep (§7.4).
//! - [`wire`]: op 13 DiscoveryKey and the Hello's epoch (§7.3, §8.4).
//! - [`store`]: the keys, the planned rotation, and the revocations and
//!   removed nodes acted on, kept on disk (§18.1).
//! - [`lan`]: where beacons travel; UDP multicast (§7.2).
//! - [`agent`]: [`Discovery`], one node's running discovery.
//! - [`glue`]: discovery inside an `mm-node` node.
//!
//! The beacon format and its tag and hint are in `mm_admission::beacon`.

pub mod agent;
pub mod glue;
pub mod joiner;
pub mod keys;
pub mod lan;
pub mod params;
pub mod schedule;
pub mod select;
pub mod store;
pub mod wire;

pub use agent::{
    ContactSource, Dialer, Discovery, DiscoveryConfig, DiscoveryStats, FirstContact, Resolver,
};
pub use glue::{NodeHook, hello_source};
pub use lan::{Lan, UdpLan, UdpLanConfig};
pub use params::DiscoveryParams;
pub use store::{KeyStore, StoreError};
