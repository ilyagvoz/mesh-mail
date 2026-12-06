//! The plug-in point: which pieces of Mesh Mail exist today.
//!
//! When a piece lands, write its adapter (implementing the trait from
//! [`crate::sut`] by calling the real crate) in this crate, add the real
//! crate to this crate's `[dependencies]`, and register it here. Declare a
//! feature part only once the node or client honours it. Nothing else in the
//! acceptance run changes: the checks that needed that piece start running,
//! and the score moves.

use crate::sut::System;

/// The system as built so far: nothing yet.
pub fn current() -> System {
    System::none()
}
