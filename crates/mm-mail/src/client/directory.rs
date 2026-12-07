//! What a device knows of the mesh: the allied nodes (from its home node's
//! trust feed) and the directory records it has looked up, each checked
//! before it is kept. [`super::CoreCrypto`] and [`super::QuicHomeNode`]
//! share one [`ClientDirectory`]: the link fills it, the crypto reads it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use mm_core::ids::{Kid, MailboxId, MeshId, NodeId};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::{KeyBundle, NodeKeys};
use mm_crypto::sig::{self, PublicKey};
use mm_crypto::trust::{self, DeviceIdentity, Directory, UserIdentity};
use mm_crypto::{KemPublicKey, StaticDirectory};

use crate::proto::{Material, NodeEntry};

/// One checked directory record.
#[derive(Clone, Debug)]
pub struct Record {
    pub address: String,
    pub mailbox: MailboxId,
    pub home: NodeId,
    pub uik: PublicKey,
    pub user_cert: SignedObject,
    pub devices: Vec<DeviceIdentity>,
    pub mek_epoch: u64,
    pub mek: KemPublicKey,
    pub release_epoch: u64,
    pub release_pk: KemPublicKey,
    /// The record as the node sent it.
    pub material: Vec<u8>,
}

impl Record {
    /// A device of this user by key id, with its name.
    pub fn device(&self, kid: &Kid) -> Option<&DeviceIdentity> {
        self.devices.iter().find(|d| d.kid() == *kid)
    }
}

#[derive(Default)]
struct Inner {
    nodes: BTreeMap<NodeId, (PublicKey, String)>,
    records: BTreeMap<String, Record>,
    wanted: BTreeSet<String>,
}

/// The device's shared view of the mesh.
#[derive(Clone)]
pub struct ClientDirectory {
    mesh: MeshId,
    limits: Limits,
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for ClientDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = self.lock();
        f.debug_struct("ClientDirectory")
            .field("nodes", &i.nodes.len())
            .field("records", &i.records.len())
            .finish()
    }
}

impl ClientDirectory {
    pub fn new(mesh: MeshId) -> Self {
        Self {
            mesh,
            limits: Limits::default(),
            inner: Arc::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn mesh(&self) -> MeshId {
        self.mesh
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Replaces the allied nodes (the trust feed).
    pub fn set_nodes(&self, nodes: &[NodeEntry]) {
        let mut map = BTreeMap::new();
        for n in nodes {
            if let Ok(pk) = PublicKey::from_bytes(&n.key)
                && pk.kid().0 == n.id
            {
                map.insert(Kid(n.id), (pk, n.name.clone()));
            }
        }
        self.lock().nodes = map;
    }

    /// Whether the trust feed has arrived.
    pub fn has_nodes(&self) -> bool {
        !self.lock().nodes.is_empty()
    }

    pub fn node_key(&self, id: &NodeId) -> Option<PublicKey> {
        self.lock().nodes.get(id).map(|(k, _)| *k)
    }

    pub fn node_name(&self, id: &NodeId) -> Option<String> {
        self.lock().nodes.get(id).map(|(_, n)| n.clone())
    }

    /// A directory for `mm-crypto`'s checks: the allied nodes, and the
    /// current UIK of every user known here.
    pub fn crypto_directory(&self) -> StaticDirectory {
        let i = self.lock();
        let mut d = StaticDirectory::new();
        for (id, (pk, name)) in &i.nodes {
            d.ally(*pk, 0, u64::MAX);
            d.name_node(*id, name, 0, u64::MAX);
        }
        for r in i.records.values() {
            d.set_uik(r.home, r.mailbox, r.uik.kid(), 0, u64::MAX);
        }
        d
    }

    /// Checks a record and keeps it. Its UserCert must be signed by the
    /// allied node its address names, its DeviceCerts and KeyBundle by the
    /// user's identity key, and its NodeKeys by that same node.
    pub fn add(&self, material: &[u8]) -> Result<Record, String> {
        let m = Material::decode(material).map_err(|e| e.to_string())?;
        let dir = self.crypto_directory();
        let uc = SignedObject::decode(&m.user_cert, &self.limits).map_err(|e| e.to_string())?;
        let user: UserIdentity = trust::verify_user_cert(&uc, &self.mesh, &dir, &self.limits)
            .map_err(|e| e.to_string())?;
        let node_name = self.node_name(&user.home).ok_or("unknown home node")?;
        if m.address != format!("{}@{}", user.cert.body().local, node_name)
            || user.mailbox() != m.mailbox
        {
            return Err("address does not match its certificate".into());
        }
        let mut devices = Vec::new();
        for d in &m.device_certs {
            let d = SignedObject::decode(d, &self.limits).map_err(|e| e.to_string())?;
            devices.push(
                trust::verify_device_cert(&d, &user, &self.mesh, &self.limits)
                    .map_err(|e| e.to_string())?,
            );
        }
        let kb = SignedObject::decode(&m.key_bundle, &self.limits).map_err(|e| e.to_string())?;
        let kb = trust::verify_key_bundle(&kb, &user, &self.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        let KeyBundle { epoch, mek_pk, .. } = kb.body().clone();
        let node_key = dir
            .allied_node_key(&user.home, u64::MAX - 1)
            .ok_or("home node not allied")?;
        let nk = SignedObject::decode(&m.node_keys, &self.limits).map_err(|e| e.to_string())?;
        let nk = sig::verify::<NodeKeys>(&nk, &node_key, &self.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        let record = Record {
            address: m.address.clone(),
            mailbox: m.mailbox,
            home: user.home,
            uik: user.uik,
            user_cert: uc,
            devices,
            mek_epoch: epoch,
            mek: KemPublicKey::from_slice(&mek_pk).map_err(|e| e.to_string())?,
            release_epoch: nk.body().epoch,
            release_pk: KemPublicKey::from_slice(&nk.body().release_pk)
                .map_err(|e| e.to_string())?,
            material: material.to_vec(),
        };
        let mut i = self.lock();
        i.wanted.remove(&record.address);
        i.records.insert(record.address.clone(), record.clone());
        Ok(record)
    }

    pub fn record(&self, address: &str) -> Option<Record> {
        self.lock().records.get(address).cloned()
    }

    pub fn by_mailbox(&self, mailbox: &MailboxId) -> Option<Record> {
        self.lock()
            .records
            .values()
            .find(|r| r.mailbox == *mailbox)
            .cloned()
    }

    /// The user and device a device key belongs to.
    ///
    /// `None` if no record holds the key, and also if records of two users,
    /// two (home node, mailbox) pairs, both hold it. A DeviceCert proves no
    /// possession of its key, so any allied node can publish a user of its
    /// own whose certificate carries another user's device key, and can
    /// even copy that user's mailbox id, identity key and certificates
    /// whole. Nothing then tells the true holder from the copy, so a
    /// statement that key signed is credited to neither: never to the
    /// first namesake in address order.
    pub fn device(&self, kid: &Kid) -> Option<(Record, DeviceIdentity)> {
        let i = self.lock();
        let mut found: Option<(&Record, &DeviceIdentity)> = None;
        for r in i.records.values() {
            let Some(d) = r.device(kid) else { continue };
            match found {
                None => found = Some((r, d)),
                Some((f, _)) if (f.home, f.mailbox) == (r.home, r.mailbox) => {}
                Some(_) => return None,
            }
        }
        found.map(|(r, d)| (r.clone(), d.clone()))
    }

    pub fn records(&self) -> Vec<Record> {
        self.lock().records.values().cloned().collect()
    }

    /// Asks the link to look `address` up at its next chance.
    pub fn want(&self, address: &str) {
        self.lock().wanted.insert(address.to_owned());
    }

    /// Addresses wanted and not yet looked up.
    pub fn take_wanted(&self) -> Vec<String> {
        std::mem::take(&mut self.lock().wanted)
            .into_iter()
            .collect()
    }
}
