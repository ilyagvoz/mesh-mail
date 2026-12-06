//! The database key lives in the OS keychain (design §18.2). Where no
//! keychain service is running (a bare Linux session, for example) the key
//! falls back to a file readable only by the user, and the app says so.

use std::path::PathBuf;

use mm_client::{DbKey, FileVault, KeyVault, VaultError};

const SERVICE: &str = "mesh-mail";

/// The OS keychain, with a file fallback.
#[derive(Debug)]
pub struct DesktopVault {
    keychain: bool,
    file: FileVault,
}

impl DesktopVault {
    /// Uses the keychain if it is available, else files under `fallback_dir`.
    pub fn new(fallback_dir: PathBuf) -> Self {
        Self {
            keychain: keyring::Entry::store_status().is_ok(),
            file: FileVault::new(fallback_dir),
        }
    }

    /// Whether keys go to the OS keychain.
    pub fn uses_keychain(&self) -> bool {
        self.keychain
    }

    /// Copies a file-kept key into the keychain, reads it back, and only
    /// then deletes the file. Any failure leaves the file in place.
    fn move_to_keychain(&self, account: &str, key: &DbKey) {
        let Ok(entry) = Self::entry(account) else {
            return;
        };
        if entry.set_secret(&key.0).is_err() {
            return;
        }
        if entry.get_secret().is_ok_and(|b| b.as_slice() == key.0) {
            let _ = self.file.remove(account);
        }
    }

    fn entry(account: &str) -> Result<keyring::Entry, VaultError> {
        keyring::Entry::new(SERVICE, account).map_err(|e| VaultError(e.to_string()))
    }
}

impl KeyVault for DesktopVault {
    fn load(&self, account: &str) -> Result<Option<DbKey>, VaultError> {
        if self.keychain {
            match Self::entry(account)?.get_secret() {
                Ok(bytes) => {
                    let key: [u8; 32] = bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| VaultError("the keychain entry is damaged".into()))?;
                    return Ok(Some(DbKey(key)));
                }
                Err(keyring::Error::NoEntry) => {}
                Err(e) => return Err(VaultError(e.to_string())),
            }
        }
        // A key kept in a file while no keychain was running still opens the
        // database once a keychain appears, and moves into it.
        let key = self.file.load(account)?;
        if self.keychain
            && let Some(key) = &key
        {
            self.move_to_keychain(account, key);
        }
        Ok(key)
    }

    fn store(&self, account: &str, key: &DbKey) -> Result<(), VaultError> {
        if self.keychain {
            Self::entry(account)?
                .set_secret(&key.0)
                .map_err(|e| VaultError(e.to_string()))
        } else {
            self.file.store(account, key)
        }
    }
}
