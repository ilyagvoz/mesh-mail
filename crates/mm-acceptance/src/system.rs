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
/// with discovery (`mm-discovery`: LAN beacons, joiner mode); `mm-crypto`'s
/// evidence verifier, the adapters sharing what the founding fixed; rogues
/// that dial those nodes with bad credentials (`mm-net`); and the cheating
/// cases and faults the hooks plant.
pub fn current() -> System {
    let shared = Arc::new(crate::mail::Shared::default());
    let nodes = crate::mail::MailNodes::new(shared.clone());
    let rogue = crate::rogue::MailRogues::new(&nodes);
    System {
        admin: Some(Arc::new(crate::mail::MailAdmin::new(shared.clone()))),
        node: Some(Arc::new(nodes)),
        client: Some(Arc::new(crate::mail::MailClients::new(shared.clone()))),
        evidence: Some(Arc::new(crate::mail::MailEvidence::new(shared))),
        rogue: Some(Arc::new(rogue)),
        features: [
            Part::Beacons,
            Part::JunkWrap,
            Part::JunkK2,
            Part::UncommittedJunkK2,
            Part::WrongRelease,
            Part::SwapK2,
            Part::TwoReleases,
            Part::FalseRejection,
            Part::FalseCode4,
            Part::ForeignRelease,
            Part::MislabelledMek,
            Part::ForgedFrom,
            Part::CrashPoint,
            Part::DiskFull,
            Part::ClockSkew,
            Part::LoseAcceptance,
            Part::SwapList,
            Part::DeviceRenewal,
        ]
        .into(),
    }
}
