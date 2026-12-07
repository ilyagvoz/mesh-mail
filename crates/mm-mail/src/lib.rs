//! The mail path of Mesh Mail joined end to end (design §11, §12, §20.1).
//!
//! - [`node`]: a node's mail service over `mm-core` and `mm-crypto`: the
//!   origin's checks and Envelopes, filing with escrow at the destination,
//!   K2 release, stamps, receipt routing, mailbox logs, directory records,
//!   and the item codec `mm-node` routes with.
//! - [`client`]: what `mm-client` plugs into its two seams: [`client::CoreCrypto`]
//!   (`MailCrypto` over `mm-crypto`) and [`client::QuicHomeNode`] (`HomeNode`
//!   over `mm-net`).
//! - [`devauth`]: device sessions, and the node authenticator that tells
//!   devices from nodes.
//! - [`proto`]: the device operations on the wire.
//! - [`wiring`]: a node with its mail service, and a client device.
//! - [`allied`]: a mail node in an allied mesh: admission, the trust
//!   store and discovery.

pub mod allied;
#[cfg(feature = "fault-hooks")]
pub mod cheats;
pub mod client;
pub mod devauth;
pub mod node;
pub mod proto;
pub mod wiring;
