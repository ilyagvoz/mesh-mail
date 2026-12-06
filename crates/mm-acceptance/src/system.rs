//! The plug-in point: which pieces of Mesh Mail exist today.
//!
//! When a piece lands, write its adapter (implementing the trait from
//! [`crate::sut`] by calling the real crate) in this crate, add the real
//! crate to this crate's `[dependencies]`, and register it here. Declare a
//! feature part only once the node or client honours it. Nothing else in the
//! acceptance run changes: the checks that needed that piece start running,
//! and the score moves.

use std::sync::Arc;

use crate::sut::System;

/// The system as built so far: founding and admission (`mm-admission`), and
/// nodes and clients over `mm-mail` (`mm-node`, `mm-client`, `mm-crypto`).
/// No feature part is declared yet.
pub fn current() -> System {
    System {
        admin: Some(Arc::new(crate::mail::MailAdmin)),
        node: Some(Arc::new(crate::mail::MailNodes::default())),
        client: Some(Arc::new(crate::mail::MailClients::default())),
        ..System::none()
    }
}
