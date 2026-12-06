//! Identity objects: addresses and user references (§11.1), node key
//! records (§8.2), user and device certificates and key bundles (§12.5–12.7),
//! and key shares (§12.5).

use crate::cbor::{MapBuilder, Value};
use crate::ids::{KeyAlg, Kid, MailboxId, NodeId, Oid};
use crate::object::{Body, Fields, FormatError, ObjectType};

/// Whether `local` is a valid address local part: `[a-z0-9][a-z0-9._-]{0,63}`.
pub fn is_valid_local(local: &str) -> bool {
    let b = local.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// Whether `name` is a valid node name: `[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?`.
pub fn is_valid_node_name(name: &str) -> bool {
    let b = name.as_bytes();
    let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=32).contains(&b.len())
        && edge(&b[0])
        && edge(&b[b.len() - 1])
        && b.iter().all(|c| edge(c) || *c == b'-')
}

/// Splits a strict `local@node` address. Input must already be lowercase
/// ASCII: the client case-folds what a person types before calling this.
pub fn parse_address(addr: &str) -> Option<(&str, &str)> {
    let (local, node) = addr.split_once('@')?;
    (is_valid_local(local) && is_valid_node_name(node)).then_some((local, node))
}

/// `UserRef = {0: addr, 1: uik (kid), 2: mailbox, 3: node}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRef {
    pub addr: String,
    /// Key id of the user's identity key.
    pub uik: Kid,
    pub mailbox: MailboxId,
    pub node: NodeId,
}

impl UserRef {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.addr.as_str())
            .put(1, self.uik.0)
            .put(2, self.mailbox.0)
            .put(3, self.node.0);
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, key: u64, f: &Fields<'_>) -> Result<Self, FormatError> {
        let m = Fields::nested(v, Some(key), &[0, 1, 2, 3], f.limits())?;
        let addr = m.text(0)?;
        if parse_address(addr).is_none() {
            return Err(FormatError::Invalid {
                key,
                why: "not a valid local@node address",
            });
        }
        Ok(Self {
            addr: addr.to_owned(),
            uik: Kid(m.fixed(1)?),
            mailbox: MailboxId(m.fixed(2)?),
            node: Kid(m.fixed(3)?),
        })
    }
}

pub(crate) fn user_refs_value(refs: &[UserRef]) -> Value {
    Value::Array(refs.iter().map(UserRef::to_value).collect())
}

pub(crate) fn user_refs_from(
    items: &[Value],
    key: u64,
    f: &Fields<'_>,
) -> Result<Vec<UserRef>, FormatError> {
    items
        .iter()
        .map(|v| UserRef::from_value(v, key, f))
        .collect()
}

/// NodeKeys (t = 4), signed by the node's identity key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeKeys {
    pub epoch: u64,
    pub suite: u64,
    pub handshake_pk: Vec<u8>,
    pub release_pk: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
    pub bundle_pk: Vec<u8>,
}

impl Body for NodeKeys {
    const TYPE: ObjectType = ObjectType::NodeKeys;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.epoch)
            .put(17, self.suite)
            .put(18, self.handshake_pk.clone())
            .put(19, self.release_pk.clone())
            .put(20, self.not_before)
            .put(21, self.not_after)
            .put(22, self.bundle_pk.clone());
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let keys = Self {
            epoch: f.uint(16)?,
            suite: f.uint(17)?,
            handshake_pk: f.bytes(18)?.to_vec(),
            release_pk: f.bytes(19)?.to_vec(),
            not_before: f.uint(20)?,
            not_after: f.uint(21)?,
            bundle_pk: f.bytes(22)?.to_vec(),
        };
        if keys.not_after < keys.not_before {
            return Err(FormatError::Invalid {
                key: 21,
                why: "not_after is before not_before",
            });
        }
        Ok(keys)
    }
}

/// The kind of a UserCert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UserCertKind {
    NewAccount = 1,
    KeyRotation = 2,
    RecoveryReset = 3,
    MovedIn = 4,
    MovedOut = 5,
}

impl UserCertKind {
    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::NewAccount,
            2 => Self::KeyRotation,
            3 => Self::RecoveryReset,
            4 => Self::MovedIn,
            5 => Self::MovedOut,
            _ => return None,
        })
    }
}

/// `{0: node_id, 1: local}`: where a moved mailbox came from or went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Moved {
    pub node: NodeId,
    pub local: String,
}

/// UserCert (t = 8), signed by the home node (design §12.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCert {
    pub local: String,
    pub mailbox: MailboxId,
    /// The user identity key (Ed25519).
    pub uik_pk: [u8; 32],
    /// The previous UserCert of this mailbox.
    pub prev: Option<Oid>,
    pub kind: UserCertKind,
    /// For kinds 2 and 4: the previous identity key's signature over
    /// `"MM1-ROT" ‖ 0x00 ‖ mesh_id ‖ mailbox ‖ new uik_pk ‖ prev ‖ new home`.
    pub rot_sig: Option<[u8; 64]>,
    pub moved: Option<Moved>,
}

impl Body for UserCert {
    const TYPE: ObjectType = ObjectType::UserCert;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.local.as_str())
            .put(17, self.mailbox.0)
            .put(18, self.uik_pk)
            .put_nullable(19, self.prev.map(|o| o.0))
            .put(20, self.kind as u8)
            .put_nullable(21, self.rot_sig)
            .put_nullable(
                22,
                self.moved.as_ref().map(|m| {
                    let mut mb = MapBuilder::new();
                    mb.put(0, m.node.0).put(1, m.local.as_str());
                    mb.build()
                }),
            );
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let local = f.text(16)?;
        if !is_valid_local(local) {
            return Err(FormatError::Invalid {
                key: 16,
                why: "not a valid local part",
            });
        }
        let kind = UserCertKind::from_code(f.uint(20)?).ok_or(FormatError::Invalid {
            key: 20,
            why: "unknown UserCert kind",
        })?;
        let moved = match f.null_value(22)? {
            None => None,
            Some(v) => {
                let m = Fields::nested(v, Some(22), &[0, 1], f.limits())?;
                Some(Moved {
                    node: Kid(m.fixed(0)?),
                    local: m.text(1)?.to_owned(),
                })
            }
        };
        let cert = Self {
            local: local.to_owned(),
            mailbox: MailboxId(f.fixed(17)?),
            uik_pk: f.fixed(18)?,
            prev: f.null_fixed(19)?.map(Oid),
            kind,
            rot_sig: f.null_fixed(21)?,
            moved,
        };
        let needs_rot = matches!(kind, UserCertKind::KeyRotation | UserCertKind::MovedIn);
        if needs_rot != cert.rot_sig.is_some() {
            return Err(FormatError::Invalid {
                key: 21,
                why: "rot_sig is required exactly for kinds 2 and 4",
            });
        }
        let needs_moved = matches!(kind, UserCertKind::MovedIn | UserCertKind::MovedOut);
        if needs_moved != cert.moved.is_some() {
            return Err(FormatError::Invalid {
                key: 22,
                why: "moved is required exactly for kinds 4 and 5",
            });
        }
        if (kind == UserCertKind::NewAccount) != cert.prev.is_none() {
            return Err(FormatError::Invalid {
                key: 19,
                why: "only a new account has no previous certificate",
            });
        }
        Ok(cert)
    }
}

/// DeviceCert (t = 9), signed by the user identity key (design v1.3 §12.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    /// The device's Ed25519 signing key.
    pub device_pk: [u8; 32],
    /// The device's KEM public key for grants, key shares and links: a
    /// key of `suite`'s KEM (32-byte X25519 in suite 1, X-Wing in suite 2).
    pub kem_pk: Vec<u8>,
    pub name: String,
    /// Whether the device holds the user identity key.
    pub primary: bool,
    pub not_before: u64,
    pub not_after: u64,
    pub mailbox: MailboxId,
    /// The crypto suite of `kem_pk` (key 23, design v1.3 row 7f).
    pub suite: u64,
}

impl Body for DeviceCert {
    const TYPE: ObjectType = ObjectType::DeviceCert;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.device_pk)
            .put(17, self.kem_pk.clone())
            .put(18, self.name.as_str())
            .put(19, self.primary)
            .put(20, self.not_before)
            .put(21, self.not_after)
            .put(22, self.mailbox.0)
            .put(23, self.suite);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let cert = Self {
            device_pk: f.fixed(16)?,
            kem_pk: f.bytes(17)?.to_vec(),
            name: f.text(18)?.to_owned(),
            primary: f.bool(19)?,
            not_before: f.uint(20)?,
            not_after: f.uint(21)?,
            mailbox: MailboxId(f.fixed(22)?),
            suite: f.uint(23)?,
        };
        if cert.not_after < cert.not_before {
            return Err(FormatError::Invalid {
                key: 21,
                why: "not_after is before not_before",
            });
        }
        // The KEM key must be one of its suite's KEM.
        if KeyAlg::of_kem_suite(cert.suite).map(KeyAlg::public_key_len) != Some(cert.kem_pk.len()) {
            return Err(FormatError::Invalid {
                key: 17,
                why: "kem_pk is not a key of the certificate's suite",
            });
        }
        Ok(cert)
    }
}

/// KeyBundle (t = 10), signed by the user identity key: one epoch of the
/// user's mailbox encryption key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBundle {
    pub epoch: u64,
    pub suite: u64,
    pub mek_pk: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
}

impl Body for KeyBundle {
    const TYPE: ObjectType = ObjectType::KeyBundle;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.epoch)
            .put(17, self.suite)
            .put(18, self.mek_pk.clone())
            .put(19, self.not_before)
            .put(20, self.not_after);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let bundle = Self {
            epoch: f.uint(16)?,
            suite: f.uint(17)?,
            mek_pk: f.bytes(18)?.to_vec(),
            not_before: f.uint(19)?,
            not_after: f.uint(20)?,
        };
        if bundle.not_after < bundle.not_before {
            return Err(FormatError::Invalid {
                key: 20,
                why: "not_after is before not_before",
            });
        }
        // The MEK public key has its suite's fixed length (X25519 32 bytes,
        // X-Wing 1216, §4.4). A suite this format does not know is left to
        // the reader, which cannot use it.
        if mek_pk_len(bundle.suite).is_some_and(|n| n != bundle.mek_pk.len()) {
            return Err(FormatError::Invalid {
                key: 18,
                why: "mek_pk does not have its suite's key length",
            });
        }
        Ok(bundle)
    }
}

/// The MEK public key length of a suite this format knows (§4.4).
pub fn mek_pk_len(suite: u64) -> Option<usize> {
    match suite {
        1 => Some(32),
        2 => Some(1216),
        _ => None,
    }
}

/// KeyShare (t = 50), signed by the device that created the key: one MEK
/// private key, sealed to another device of the same user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyShare {
    pub epoch: u64,
    pub bundle: Oid,
    pub to_device: Kid,
    pub enc: Vec<u8>,
    pub ct: Vec<u8>,
}

impl Body for KeyShare {
    const TYPE: ObjectType = ObjectType::KeyShare;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.epoch)
            .put(17, self.bundle.0)
            .put(18, self.to_device.0)
            .put(19, self.enc.clone())
            .put(20, self.ct.clone());
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        Ok(Self {
            epoch: f.uint(16)?,
            bundle: Oid(f.fixed(17)?),
            to_device: Kid(f.fixed(18)?),
            enc: f.bytes(19)?.to_vec(),
            ct: f.bytes(20)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_syntax() {
        for ok in [
            "a@n",
            "alice.b-c_d@node-1",
            "0@0",
            &format!("{}@n", "a".repeat(64)),
        ] {
            assert!(parse_address(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "@n",
            "a@",
            "Alice@n",
            ".a@n",
            "a@-n",
            "a@n-",
            "a@n.o",
            "a@@n",
            "a b@n",
            &format!("{}@n", "a".repeat(65)),
            &format!("a@{}", "n".repeat(33)),
        ] {
            assert!(parse_address(bad).is_none(), "{bad}");
        }
        assert!(is_valid_node_name(&"n".repeat(32)));
    }
}
