//! Where the database key lives. The design keeps it in the OS keychain
//! (§12, §18.2); the desktop app supplies a keychain-backed [`KeyVault`].
//! The client crate itself stays free of platform code.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::clock::Rng;

/// A 256-bit SQLCipher key. Not printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DbKey(pub [u8; 32]);

impl fmt::Debug for DbKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DbKey(…)")
    }
}

impl DbKey {
    /// A fresh random key.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut key = [0u8; 32];
        rng.fill(&mut key);
        Self(key)
    }

    pub(crate) fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parses 64 hex characters.
    pub fn from_hex(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() != 64 || !s.is_ascii() {
            return None;
        }
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Self(key))
    }
}

/// The key store failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultError(pub String);

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for VaultError {}

/// Holds one database key per account.
pub trait KeyVault: Send + Sync {
    /// Returns the stored key, if any.
    fn load(&self, account: &str) -> Result<Option<DbKey>, VaultError>;
    /// Stores a key.
    fn store(&self, account: &str, key: &DbKey) -> Result<(), VaultError>;

    /// Returns the stored key, or creates, stores and returns a new one.
    fn load_or_create(&self, account: &str, rng: &mut dyn Rng) -> Result<DbKey, VaultError> {
        if let Some(key) = self.load(account)? {
            return Ok(key);
        }
        let key = DbKey::generate(rng);
        self.store(account, &key)?;
        // Return what the vault now holds: if another process stored a key
        // at the same moment, both then use the same one.
        Ok(self.load(account)?.unwrap_or(key))
    }
}

/// Keeps keys in memory only (tests).
#[derive(Debug, Default)]
pub struct MemoryVault {
    keys: Mutex<Vec<(String, DbKey)>>,
}

impl KeyVault for MemoryVault {
    fn load(&self, account: &str) -> Result<Option<DbKey>, VaultError> {
        let keys = self
            .keys
            .lock()
            .map_err(|_| VaultError("poisoned".into()))?;
        Ok(keys
            .iter()
            .find(|(a, _)| a == account)
            .map(|(_, k)| k.clone()))
    }

    fn store(&self, account: &str, key: &DbKey) -> Result<(), VaultError> {
        let mut keys = self
            .keys
            .lock()
            .map_err(|_| VaultError("poisoned".into()))?;
        keys.retain(|(a, _)| a != account);
        keys.push((account.to_owned(), key.clone()));
        Ok(())
    }
}

/// Keeps each key in a file readable only by the user. This is the fallback
/// for systems with no keychain service: the key then has only the file
/// system's protection, which the app must tell the user.
#[derive(Debug, Clone)]
pub struct FileVault {
    dir: PathBuf,
}

impl FileVault {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, account: &str) -> PathBuf {
        let safe: String = account
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.dbkey"))
    }

    /// Deletes a stored key file, if there is one.
    pub fn remove(&self, account: &str) -> Result<(), VaultError> {
        match fs::remove_file(self.path(account)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(VaultError(e.to_string())),
        }
    }
}

fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

impl KeyVault for FileVault {
    fn load(&self, account: &str) -> Result<Option<DbKey>, VaultError> {
        match fs::read_to_string(self.path(account)) {
            Ok(s) => DbKey::from_hex(&s)
                .map(Some)
                .ok_or_else(|| VaultError("the key file is damaged".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(VaultError(e.to_string())),
        }
    }

    fn store(&self, account: &str, key: &DbKey) -> Result<(), VaultError> {
        fs::create_dir_all(&self.dir).map_err(|e| VaultError(e.to_string()))?;
        write_private(&self.path(account), key.to_hex().as_bytes())
            .map_err(|e| VaultError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::SeededRng;

    #[test]
    fn hex_round_trips_and_debug_hides_the_key() {
        let key = DbKey::generate(&mut SeededRng::new(3));
        assert_eq!(DbKey::from_hex(&key.to_hex()), Some(key.clone()));
        assert_eq!(format!("{key:?}"), "DbKey(…)");
        assert_eq!(DbKey::from_hex("zz"), None);
    }

    #[test]
    fn vaults_create_once_then_return_the_same_key() {
        let dir = tempdir();
        let vaults: [Box<dyn KeyVault>; 2] = [
            Box::new(MemoryVault::default()),
            Box::new(FileVault::new(dir.join("keys"))),
        ];
        for vault in vaults {
            let mut rng = SeededRng::new(9);
            let first = vault.load_or_create("me@n1", &mut rng).unwrap();
            let again = vault.load_or_create("me@n1", &mut rng).unwrap();
            assert_eq!(first, again);
            let other = vault.load_or_create("you@n1", &mut rng).unwrap();
            assert_ne!(first, other);
        }
        let _ = fs::remove_dir_all(dir);
    }

    fn tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mm-vault-{}-{}",
            std::process::id(),
            crate::testing::unique()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
