//! The plug-in point: which pieces of Mesh Mail exist today.
//!
//! When a piece lands, write its adapter (implementing the trait from
//! [`crate::sut`] by calling the real crate) in this crate, add the real
//! crate to this crate's `[dependencies]`, and register it here. Declare a
//! feature part only once the node or client honours it. Nothing else in the
//! acceptance run changes: the checks that needed that piece start running,
//! and the score moves.

use std::sync::Arc;

use crate::sut::{Part, System};

/// The system as built so far: founding and admission (`mm-admission`),
/// nodes and clients over `mm-mail` (`mm-node`, `mm-client`, `mm-crypto`),
/// with discovery (`mm-discovery`: LAN beacons, joiner mode), and rogues
/// that dial those nodes with bad credentials (`mm-net`).
pub fn current() -> System {
    // Nodes and clients share one id per message across its Bcc variants.
    let aliases = crate::mail::MsgAliases::default();
    let nodes = crate::mail::MailNodes::new(aliases.clone());
    let rogue = crate::rogue::MailRogues::new(&nodes);
    System {
        admin: Some(Arc::new(crate::mail::MailAdmin)),
        node: Some(Arc::new(nodes)),
        client: Some(Arc::new(crate::mail::MailClients::new(aliases))),
        rogue: Some(Arc::new(rogue)),
        features: [Part::Beacons].into_iter().collect(),
        ..System::none()
    }
}
