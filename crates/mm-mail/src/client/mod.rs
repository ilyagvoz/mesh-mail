//! The device side: [`CoreCrypto`] (the client's [`mm_client::MailCrypto`]
//! over `mm-crypto`) and [`QuicHomeNode`] (its [`mm_client::HomeNode`]
//! over `mm-net`), sharing one [`ClientDirectory`].

mod crypto;
mod directory;
pub mod evidence;
mod link;
pub mod linking;

pub use crypto::{CoreCrypto, DeviceSecrets, device_name, normalize_text};
pub use directory::{ClientDirectory, Record};
pub use link::{CachedNode, InProcess, LinkConfig, QuicHomeNode};
