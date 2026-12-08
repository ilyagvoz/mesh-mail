#![doc = include_str!("../README.md")]

pub mod admission;
pub mod lan;
pub mod mail;
pub mod rogue;
pub mod scenario;
pub mod score;
pub mod sut;
pub mod system;
pub mod topology;
pub mod trace_log;

pub use scenario::{Mode, RunConfig, run};
pub use score::{CheckId, Outcome, Scoreboard};
pub use sut::{Part, System};
