//! Errors the client reports to the app.

use std::fmt;

use crate::address::AddressError;
use crate::crypto::CryptoError;
use crate::vault::VaultError;

/// Something the client could not do.
#[derive(Debug)]
pub enum ClientError {
    /// The local database failed or refused the key.
    Store(String),
    /// The database key could not be loaded or created.
    Vault(VaultError),
    /// An address the user typed is not valid.
    Address(AddressError),
    /// The message breaks a limit or lacks something; the text says what.
    Invalid(String),
    /// Sealing or signing failed.
    Crypto(CryptoError),
    /// No such message, draft or outbox item.
    NotFound,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => write!(f, "local mailbox: {e}"),
            Self::Vault(e) => write!(f, "database key: {e}"),
            Self::Address(e) => e.fmt(f),
            Self::Invalid(e) => f.write_str(e),
            Self::Crypto(e) => write!(f, "encryption: {e}"),
            Self::NotFound => f.write_str("not found"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<rusqlite::Error> for ClientError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(e.to_string())
    }
}

impl From<AddressError> for ClientError {
    fn from(e: AddressError) -> Self {
        Self::Address(e)
    }
}

impl From<CryptoError> for ClientError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<VaultError> for ClientError {
    fn from(e: VaultError) -> Self {
        Self::Vault(e)
    }
}
