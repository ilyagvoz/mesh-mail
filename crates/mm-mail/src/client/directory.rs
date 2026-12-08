//! What a device knows of the mesh: the allied nodes (from its home node's
//! trust feed) and the directory records it has looked up, each checked
//! before it is kept. [`super::CoreCrypto`] and [`super::QuicHomeNode`]
//! share one [`ClientDirectory`]: the link fills it, the crypto reads it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use mm_core::ids::{Kid, MailboxId, MeshId, NodeId};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::KeyBundle;
use mm_crypto::kem::AnyKemPublicKey;
use mm_crypto::sig::PublicKey;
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
    /// Addresses a lookup did not find: asked again at the next timed
    /// refresh, not at every pass that wants them.
    missed: BTreeSet<String>,
    /// Records the client stored, handed back at start and not checked
    /// yet (the trust feed may not be here): by address.
    kept: BTreeMap<String, Vec<u8>>,
    /// Counts the changes to `nodes` and `records`.
    generation: u64,
}

/// Why no device of a user's record answers to a key (design v1.4 row 38).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoDevice {
    /// No record of that user, that (home node, mailbox), is known here.
    NoRecord,
    /// The user's record is known, under `address`, and lists no device
    /// with that key.
    NotListed { address: String },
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
        let mut i = self.lock();
        let same = |a: &BTreeMap<NodeId, (PublicKey, String)>| {
            a.len() == map.len()
                && a.iter().zip(&map).all(|((ia, (ka, na)), (ib, (kb, nb)))| {
                    ia == ib && ka.to_bytes() == kb.to_bytes() && na == nb
                })
        };
        if !same(&i.nodes) {
            i.generation += 1;
        }
        i.nodes = map;
    }

    /// A number that grows whenever the allied nodes or a record change.
    pub fn generation(&self) -> u64 {
        self.lock().generation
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
        let record = self.check(material)?;
        let mut i = self.lock();
        i.wanted.remove(&record.address);
        i.missed.remove(&record.address);
        let old = i.records.insert(record.address.clone(), record.clone());
        if old.is_none_or(|o| o.material != record.material) {
            i.generation += 1;
        }
        Ok(record)
    }

    /// Checks a record as [`Self::add`] does, without keeping it: for one
    /// the device kept itself, like a recipient's record as it was when a
    /// message was sealed to it.
    pub fn check(&self, material: &[u8]) -> Result<Record, String> {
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
        let KeyBundle {
            epoch,
            suite,
            mek_pk,
            ..
        } = kb.body().clone();
        let node_key = dir
            .allied_node_key(&user.home, u64::MAX - 1)
            .ok_or("home node not allied")?;
        let nk = SignedObject::decode(&m.node_keys, &self.limits).map_err(|e| e.to_string())?;
        // The home node's release key: refused if it may not be published
        // (design v1.4 row 34 (c)), so the outbox never holds a key it
        // cannot seal the recipient list to.
        let nk = trust::verify_node_keys(&nk, &node_key, &self.mesh, &self.limits)
            .map_err(|e| e.to_string())?;
        let record = Record {
            address: m.address.clone(),
            mailbox: m.mailbox,
            home: user.home,
            uik: user.uik,
            user_cert: uc,
            devices,
            mek_epoch: epoch,
            mek: suite_1_key(AnyKemPublicKey::from_suite_bytes(suite, &mek_pk))?,
            release_epoch: nk.body().epoch,
            release_pk: suite_1_key(trust::node_release_key(nk.body()))?,
            material: material.to_vec(),
        };
        Ok(record)
    }

    pub fn record(&self, address: &str) -> Option<Record> {
        self.lock().records.get(address).cloned()
    }

    /// A record by mailbox id alone: the first of its namesakes, if more
    /// than one node has the id. Prefer [`Self::by_home_mailbox`].
    pub fn by_mailbox(&self, mailbox: &MailboxId) -> Option<Record> {
        self.lock()
            .records
            .values()
            .find(|r| r.mailbox == *mailbox)
            .cloned()
    }

    /// The record of mailbox `mailbox` on node `home`. Mailbox ids are
    /// unique only per node, so a recipient is named by both (design v1.4
    /// row 34 (a)).
    pub fn by_home_mailbox(&self, home: &NodeId, mailbox: &MailboxId) -> Option<Record> {
        self.lock()
            .records
            .values()
            .find(|r| r.home == *home && r.mailbox == *mailbox)
            .cloned()
    }

    /// Every node known to hold a mailbox of id `mailbox`.
    pub fn homes_of(&self, mailbox: &MailboxId) -> Vec<NodeId> {
        self.lock()
            .records
            .values()
            .filter(|r| r.mailbox == *mailbox)
            .map(|r| r.home)
            .collect()
    }

    /// The device of key `kid` in the record of the user (`home`,
    /// `mailbox`), with that record: the only user a statement that names
    /// (`home`, `mailbox`) and is signed by `kid` can count for (design v1.4
    /// row 38).
    ///
    /// A DeviceCert proves no possession of its key, so any allied node can
    /// publish a user of its own whose certificate carries another user's
    /// device key, or copy that user's mailbox id, identity key and
    /// certificates whole under its own name. Neither matters here: what
    /// other records hold the key is never asked. A receipt names its user
    /// through the statement it names (a DeliveryReceipt its AcceptReceipt,
    /// signed by the recipient's home node), and it counts for that user
    /// only if that user's own record lists the key.
    pub fn user_device(
        &self,
        home: &NodeId,
        mailbox: &MailboxId,
        kid: &Kid,
    ) -> Result<(Record, DeviceIdentity), NoDevice> {
        let i = self.lock();
        let mut address = None;
        for r in i.records.values() {
            if r.home != *home || r.mailbox != *mailbox {
                continue;
            }
            if let Some(d) = r.device(kid) {
                return Ok((r.clone(), d.clone()));
            }
            address.get_or_insert_with(|| r.address.clone());
        }
        Err(match address {
            Some(address) => NoDevice::NotListed { address },
            None => NoDevice::NoRecord,
        })
    }

    pub fn records(&self) -> Vec<Record> {
        self.lock().records.values().cloned().collect()
    }

    /// Asks the link to look `address` up at its next pull, unless it is
    /// held already or a lookup missed it since the last timed refresh.
    pub fn want(&self, address: &str) {
        let mut i = self.lock();
        if !i.records.contains_key(address) && !i.missed.contains(address) {
            i.wanted.insert(address.to_owned());
        }
    }

    /// Notes that a lookup of `addresses` did not find these.
    pub fn missed(&self, addresses: impl IntoIterator<Item = String>) {
        let mut i = self.lock();
        for a in addresses {
            if !i.records.contains_key(&a) {
                i.missed.insert(a);
            }
        }
    }

    /// Addresses a lookup missed, to ask for again at a timed refresh.
    pub fn take_missed(&self) -> Vec<String> {
        std::mem::take(&mut self.lock().missed)
            .into_iter()
            .collect()
    }

    /// Keeps a record the client stored earlier, to check and hold once
    /// the trust feed is here ([`Self::settle_kept`]). One held already
    /// stays as it is.
    pub fn keep(&self, address: &str, material: Vec<u8>) {
        let mut i = self.lock();
        if !i.records.contains_key(address) {
            i.kept.insert(address.to_owned(), material);
        }
    }

    /// The kept records not checked yet: (address, material).
    pub fn kept(&self) -> Vec<(String, Vec<u8>)> {
        let i = self.lock();
        i.kept
            .iter()
            .filter(|(a, _)| !i.records.contains_key(*a))
            .map(|(a, m)| (a.clone(), m.clone()))
            .collect()
    }

    /// Checks and holds the kept records, once the trust feed is here. A
    /// record held meanwhile (fresh from a lookup) wins; one that does not
    /// check is dropped.
    pub fn settle_kept(&self) {
        if !self.has_nodes() {
            return;
        }
        let kept = std::mem::take(&mut self.lock().kept);
        for (address, material) in kept {
            if self.record(&address).is_some() {
                continue;
            }
            if let Err(why) = self.add(&material) {
                tracing::debug!("stored record of {address} refused: {why}");
            }
        }
    }

    /// Whether an address waits for a lookup.
    pub fn has_wanted(&self) -> bool {
        !self.lock().wanted.is_empty()
    }

    /// Addresses wanted and not yet looked up.
    pub fn take_wanted(&self) -> Vec<String> {
        std::mem::take(&mut self.lock().wanted)
            .into_iter()
            .collect()
    }
}

/// A key of a checked record, read in the suite its record names: this app
/// seals in suite 1 alone, so a key of another suite (even one of 32
/// bytes) is never taken for an X25519 key.
fn suite_1_key(
    key: Result<AnyKemPublicKey, mm_crypto::CryptoError>,
) -> Result<KemPublicKey, String> {
    match key.map_err(|e| e.to_string())? {
        AnyKemPublicKey::One(k) => Ok(k),
        #[allow(unreachable_patterns)]
        _ => Err("a key of a suite this app does not seal in".into()),
    }
}
