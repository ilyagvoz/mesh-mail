#![doc = include_str!("../README.md")]

pub mod harness;
pub mod log;
pub mod net;
pub mod placeholder;
pub mod profile;
pub mod relay;
pub mod rng;
mod shaper;
pub mod wait;

pub use harness::{Mesh, MeshBuilder, NodeCtx, Proto};
pub use log::{FaultEvent, FaultKind, FaultLog, LinkId, LinkStats};
pub use net::{FaultNet, Schedule};
pub use profile::{BurstLoss, LinkProfile, TcpOnDown};
pub use relay::{TcpRelay, UdpRelay};
pub use rng::Seed;
pub use shaper::DropReason;
pub use wait::{Timeout, wait_for, wait_until};
