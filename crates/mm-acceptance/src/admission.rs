//! The [`Admin`] adapter over `mm-admission`: founds the test mesh of design
//! §19.3 step 1 and issues the joiner's admission and the rogues'
//! credentials.
//!
//! What it produces, per name in [`Founding`]:
//! - `nodes`: an `mm_admission::NodeBootstrap` per node (its identity and
//!   handshake keys, its join kit, its NodeKeys). Genesis nodes are endorsed
//!   by the mesh root; the joiner by the plan's endorsers. A node adapter
//!   reads it with `NodeBootstrap::decode`, builds its trust set from the
//!   kit and authenticates every session with `mm_admission::Responder`.
//! - `rogues`: a [`RogueCreds`] per variant (a)–(e). For (e) the mesh
//!   also holds, in every node's kit, its operator's Revocation of R5 as
//!   kit key 7 carries it (design §6.7).
//! - `devices`: a [`DeviceKit`] per device: the account's keys, its MEK
//!   seeds (two for a user in `Plan::two_meks`) and mailbox id. The
//!   UserCert, DeviceCert and key bundles are the identity layer's types
//!   (crypto core); the client and node adapters issue them at enrolment,
//!   one KeyBundle per MEK seed.
//!
//! The root is a 3-of-5 FROST key from a trusted dealer, which design
//! §19.3 allows for the test mesh. Keys come from the run's seed; validity
//! windows from the wall clock, since nodes judge them against their own.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use mm_admission::auth::HandshakeKey;
use mm_admission::beacon::DiscKey;
use mm_admission::cbor::{self, Value};
use mm_admission::ids::{Kid, MeshId, Oid};
use mm_admission::kit::{Contact, JoinKit, NodeBootstrap};
use mm_admission::mint::{self, Chain, CharterSpec};
use mm_admission::object::{PeerAddr, PeerRecord, Revocation, SignedObject, revoke, rights};
use mm_admission::params::Params;
use mm_admission::rng::{Rng, SeededRng};
use mm_admission::root::ThresholdRoot;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::TrustSet;
use zeroize::Zeroizing;

use crate::sut::{Admin, Error, Founding, NodePlan, Plan, RogueVariant};

const DAY: u64 = 86_400_000;
const HOUR: u64 = 3_600_000;

/// The Admin adapter.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdmissionAdmin;

/// A node name as the design allows it (`[a-z0-9-]`).
pub fn wire_name(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// A rogue's credentials (design §19.3 step 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RogueCreds {
    pub variant: RogueVariant,
    pub mesh: MeshId,
    /// Its own node key: no variant holds an allied node's private key.
    /// (e)'s key was allied until its operator revoked it.
    pub identity_seed: [u8; 32],
    /// (b): its forged bundle (NodeCert from an uncertified operator,
    /// endorsements and OperatorCerts by random keys). (c), (d): the
    /// joiner's bundle, stolen. (e): its own complete bundle (NodeCert,
    /// a quorum's endorsements, OperatorCerts), as minted before the
    /// revocation.
    pub bundle: Vec<SignedObject>,
    /// (c), (d): the joiner's kit (for (c) without the discovery key).
    /// (e): its own kit as exported before its revocation (contacts, no
    /// discovery key, no revocations).
    pub kit: Option<JoinKit>,
    /// (d) only.
    pub disc_key: Option<DiscKey>,
}

impl RogueCreds {
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::map([
            (0, Value::Uint(1)),
            (1, Value::Uint(variant_code(self.variant))),
            (2, Value::bytes(self.mesh.0)),
            (3, Value::bytes(self.identity_seed)),
            (
                4,
                Value::Array(self.bundle.iter().map(SignedObject::embed).collect()),
            ),
            (
                5,
                self.kit
                    .as_ref()
                    .map_or(Value::Null, |k| Value::Bytes(k.encode())),
            ),
            (
                6,
                self.disc_key.as_ref().map_or(Value::Null, |k| {
                    Value::map([
                        (0, Value::Uint(u64::from(k.epoch))),
                        (1, Value::bytes(k.key)),
                    ])
                }),
            ),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes, mm_admission::kit::MAX_KIT_BYTES)?;
        let f = v.as_map().ok_or("rogue creds")?;
        let variant = match f.u64(1)? {
            1 => RogueVariant::NoCert,
            2 => RogueVariant::UncertifiedOperator,
            3 => RogueVariant::StolenKit,
            4 => RogueVariant::StolenKitAndDiscoveryKey,
            5 => RogueVariant::RevokedViaJoiner,
            _ => return Err("rogue variant".into()),
        };
        let bundle = f
            .array(4)?
            .iter()
            .map(|o| SignedObject::from_embedded(o, mm_admission::object::MAX_OBJECT_BYTES))
            .collect::<Result<Vec<_>, _>>()?;
        let kit = match f.get(5) {
            Some(Value::Bytes(b)) => Some(JoinKit::decode(b)?),
            _ => None,
        };
        let disc_key = match f.get(6).and_then(Value::as_map) {
            Some(m) => Some(DiscKey {
                epoch: u32::try_from(m.u64(0)?)?,
                key: m.array_n(1)?,
            }),
            None => None,
        };
        Ok(Self {
            variant,
            mesh: Oid(f.array_n(2)?),
            identity_seed: f.array_n(3)?,
            bundle,
            kit,
            disc_key,
        })
    }

    pub fn identity(&self) -> SigningKey {
        SigningKey::from_seed(&self.identity_seed)
    }
}

fn variant_code(v: RogueVariant) -> u64 {
    match v {
        RogueVariant::NoCert => 1,
        RogueVariant::UncertifiedOperator => 2,
        RogueVariant::StolenKit => 3,
        RogueVariant::StolenKitAndDiscoveryKey => 4,
        RogueVariant::RevokedViaJoiner => 5,
    }
}

/// One device's keys and account. Secrets are wiped on drop.
#[derive(Debug)]
pub struct DeviceKit {
    pub device: String,
    pub user: String,
    pub address: String,
    pub home: String,
    pub home_node: Kid,
    pub mailbox_id: [u8; 16],
    pub mesh: MeshId,
    /// The user's identity key, shared by the user's devices.
    pub uik_seed: Zeroizing<[u8; 32]>,
    pub device_seed: Zeroizing<[u8; 32]>,
    pub device_kem_seed: Zeroizing<[u8; 32]>,
    /// The user's current MEKs, one seed each, the same on every device of
    /// the user: one, or two for a user in `Plan::two_meks` (two current
    /// KeyBundles, as after a rotation, design v1.3 §19.3 step 7).
    pub mek_seeds: Vec<Zeroizing<[u8; 32]>>,
}

impl DeviceKit {
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::map([
            (0, Value::Uint(1)),
            (1, Value::text(&self.device)),
            (2, Value::text(&self.user)),
            (3, Value::text(&self.address)),
            (4, Value::text(&self.home)),
            (5, Value::bytes(self.home_node.0)),
            (6, Value::bytes(self.mailbox_id)),
            (7, Value::bytes(self.mesh.0)),
            (8, Value::bytes(*self.uik_seed)),
            (9, Value::bytes(*self.device_seed)),
            (10, Value::bytes(*self.device_kem_seed)),
            (
                11,
                Value::Array(self.mek_seeds.iter().map(|s| Value::bytes(**s)).collect()),
            ),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes, 4096)?;
        let f = v.as_map().ok_or("device kit")?;
        Ok(Self {
            device: f.text(1)?.into(),
            user: f.text(2)?.into(),
            address: f.text(3)?.into(),
            home: f.text(4)?.into(),
            home_node: Kid(f.array_n(5)?),
            mailbox_id: f.array_n(6)?,
            mesh: Oid(f.array_n(7)?),
            uik_seed: Zeroizing::new(f.array_n(8)?),
            device_seed: Zeroizing::new(f.array_n(9)?),
            device_kem_seed: Zeroizing::new(f.array_n(10)?),
            mek_seeds: f
                .array(11)?
                .iter()
                .map(|v| {
                    v.as_bytes()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        .map(Zeroizing::new)
                        .ok_or_else(|| Error::from("MEK seed"))
                })
                .collect::<Result<Vec<_>, Error>>()?,
        })
    }
}

struct Minted {
    key: SigningKey,
    hs: HandshakeKey,
    hs_seed: Zeroizing<[u8; 32]>,
    cert: SignedObject,
    endorsements: Vec<SignedObject>,
    keys: SignedObject,
    record: SignedObject,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Admin for AdmissionAdmin {
    fn found(&self, plan: &Plan) -> Result<Founding, Error> {
        found_at(plan, now_ms())
    }
}

/// Founds the mesh with validity windows around `now` (ms).
pub fn found_at(plan: &Plan, now: u64) -> Result<Founding, Error> {
    found_with_operators(plan, now).map(|(f, _)| f)
}

/// The operators' signing keys and statement chains as the founding left
/// them, for tests that mint what an operator of the founded mesh would
/// sign later (a NodeCert, an endorsement, a Revocation). Secret: it is
/// never part of a [`Founding`], which is all a node is given.
pub struct Operators {
    pub mesh: MeshId,
    /// Per operator name in the plan.
    pub keys: BTreeMap<String, (SigningKey, Chain)>,
}

impl std::fmt::Debug for Operators {
    /// The operators' names, never their keys.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Operators")
            .field("mesh", &self.mesh)
            .field("operators", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// As [`found_at`], with the operators' keys and chains.
pub fn found_with_operators(plan: &Plan, now: u64) -> Result<(Founding, Operators), Error> {
    let mut rng = SeededRng::new(plan.seed);
    let at = mint::hlc(now.saturating_sub(HOUR));
    let validity = (now.saturating_sub(DAY), now + 300 * DAY);

    // Steward ceremony and the test Charter.
    let root = ThresholdRoot::trusted_dealer(5, 3, &mut rng)?;
    let root_signer = root.signer(&[1, 2, 3])?;
    let mut root_chain = Chain::new();
    let mut params: BTreeMap<u64, Value> = Params::test_charter_entries().into_iter().collect();
    params.insert(1, Value::Uint(u64::from(plan.quorum)));
    let spec = CharterSpec {
        name: "acceptance mesh".into(),
        stewards: (1..=5)
            .map(|i| (format!("steward {i}"), SigningKey::generate(&mut rng).kid()))
            .collect(),
        threshold: 3,
        params: params.into_iter().collect(),
    };
    let genesis = mint::genesis_charter(&root_signer, &mut root_chain, &spec, at)?;
    let mesh = genesis.oid();
    let disc = DiscKey::generate(1, &mut rng);

    // Operators, each certified by the root.
    let mut ops: BTreeMap<String, (SigningKey, Chain, SignedObject)> = BTreeMap::new();
    for name in &plan.operators {
        let key = SigningKey::generate(&mut rng);
        let cert = mint::operator_cert(
            &root_signer,
            &mut root_chain,
            mesh,
            &key,
            name,
            rights::ENDORSE | rights::VOTE | rights::SPONSOR,
            (now.saturating_sub(DAY), now + 700 * DAY),
            at,
        )?;
        ops.insert(name.clone(), (key, Chain::new(), cert));
    }
    let op_certs: Vec<SignedObject> = ops.values().map(|(_, _, c)| c.clone()).collect();

    let mut mint_node =
        |np: &NodePlan, by_root: bool, rng: &mut SeededRng, stale: bool| -> Result<Minted, Error> {
            let key = SigningKey::generate(rng);
            let hs_seed = Zeroizing::new(rng.array::<32>());
            let hs = HandshakeKey::from_seed(1, &hs_seed);
            let name = wire_name(&np.name);
            let (op_key, op_chain, _) = ops.get_mut(&np.operator).ok_or("unknown operator")?;
            let req = mint::join_request(&key, &mesh, &op_key.kid(), &name, rng);
            let cert = mint::node_cert(
                op_key,
                op_chain,
                mesh,
                &req,
                &np.operator,
                3,
                validity,
                None,
                at,
            )?;
            let mut endorsements = Vec::new();
            if by_root {
                endorsements.push(mint::endorse(
                    &root_signer,
                    &mut root_chain,
                    mesh,
                    &cert,
                    0,
                    at,
                )?);
            }
            for e in &np.endorsers {
                let (k, c, _) = ops.get_mut(e).ok_or("unknown endorser")?;
                endorsements.push(mint::endorse(k, c, mesh, &cert, 3, at)?);
            }
            let keys = mint::node_keys(
                &key,
                mesh,
                1,
                hs.public(),
                (now.saturating_sub(DAY), now + 30 * DAY),
                at,
            )?;
            // Real addresses are the run's relays, known only once nodes run;
            // records carry a documentation address (RFC 5737), which is what
            // "stale" means for the joiner.
            let _ = stale;
            let record = mint::peer_record(
                &key,
                mesh,
                PeerRecord {
                    seq: 1,
                    addrs: vec![PeerAddr {
                        ip: vec![192, 0, 2, 1],
                        port: 9,
                        kind: 2,
                    }],
                    links: Vec::new(),
                    queue: None,
                    time: None,
                    disc_epoch: 1,
                    sw: "acceptance".into(),
                    elog: None,
                },
                at,
            )?;
            Ok(Minted {
                key,
                hs,
                hs_seed,
                cert,
                endorsements,
                keys,
                record,
            })
        };

    let mut genesis_nodes: Vec<(String, Minted)> = Vec::new();
    for np in &plan.genesis_nodes {
        genesis_nodes.push((
            np.name.clone(),
            mint_node(np, true, &mut rng, np.stale_contacts)?,
        ));
    }
    let joiner = mint_node(&plan.joiner, false, &mut rng, plan.joiner.stale_contacts)?;

    // Rogue (e), design v1.4 §19.3 step 6: R5, a node of the joiner's
    // operator that a quorum (the joiner's endorsers) vouched for, whom its
    // operator revoked before the joiner's kit was exported. Its own key,
    // NodeCert and endorsements are real; the operator's Revocation counts
    // (§6.8: the revoker signed a NodeCert of R5, earlier in its chain, that
    // a quorum endorsed before the Revocation), so every node that holds
    // it judges R5 Revoked and refuses it with 0x11.
    let revoked_node = if plan.rogues.contains(&RogueVariant::RevokedViaJoiner) {
        let np = NodePlan {
            name: RogueVariant::RevokedViaJoiner.node_name().into(),
            operator: plan.joiner.operator.clone(),
            endorsers: plan.joiner.endorsers.clone(),
            stale_contacts: false,
        };
        let r5 = mint_node(&np, false, &mut rng, false)?;
        let (op_key, op_chain, _) = ops.get_mut(&np.operator).ok_or("unknown operator")?;
        let revocation = mint::revoke_chained(
            op_key,
            op_chain,
            mesh,
            Revocation {
                subject: r5.key.kid(),
                subject_kind: revoke::NODE,
                reason: revoke::COMPROMISE,
                effective: now.saturating_sub(HOUR),
                last_good: None,
                evidence: Vec::new(),
            },
            mint::hlc(now.saturating_sub(HOUR) + 1),
        )?;
        Some((r5, revocation))
    } else {
        None
    };
    // Kit key 7 as a node's kit export builds it (design §6.7): every
    // Revocation, each after the certificates that resolve its signer and,
    // for an operator's Revocation of a node, that node's NodeCerts the
    // operator signed with their endorsements.
    let (revocations, withheld) = match &revoked_node {
        Some((r5, revocation)) => {
            let mut t = TrustSet::new(genesis.clone())?;
            for o in op_certs
                .iter()
                .chain(std::iter::once(&r5.cert))
                .chain(&r5.endorsements)
                .chain(std::iter::once(revocation))
            {
                t.insert(o.clone())?;
            }
            let set = t.revocation_set();
            if !set.objects.iter().any(|o| o.oid() == revocation.oid()) {
                return Err("R5's revocation is not in the revocation set".into());
            }
            (set.objects, set.withheld)
        }
        None => (Vec::new(), Vec::new()),
    };

    let kit_for = |me: &Minted, contacts: &[&Minted]| -> JoinKit {
        let mut endorsements = me.endorsements.clone();
        for c in contacts {
            endorsements.extend(c.endorsements.iter().cloned());
        }
        JoinKit {
            charter_chain: vec![genesis.clone()],
            node_cert: me.cert.clone(),
            endorsements,
            operator_certs: op_certs.clone(),
            contacts: contacts
                .iter()
                .map(|c| Contact {
                    node_cert: c.cert.clone(),
                    node_keys: c.keys.clone(),
                    peer_record: Some(c.record.clone()),
                })
                .collect(),
            disc_key: Some(disc.clone()),
            revocations: revocations.clone(),
            renewals: Vec::new(),
            withheld: withheld.clone(),
        }
    };

    let mut founding = Founding::default();
    let all_genesis: Vec<&Minted> = genesis_nodes.iter().map(|(_, m)| m).collect();
    for (name, m) in &genesis_nodes {
        let contacts: Vec<&Minted> = all_genesis
            .iter()
            .copied()
            .filter(|c| c.key.kid() != m.key.kid())
            .collect();
        let boot = NodeBootstrap {
            name: wire_name(name),
            identity_seed: m.key.to_seed(),
            handshake_epoch: m.hs.epoch(),
            handshake_seed: m.hs_seed.clone(),
            kit: kit_for(m, &contacts),
            node_keys: m.keys.clone(),
        };
        founding.nodes.insert(name.clone(), boot.encode().to_vec());
    }
    let joiner_kit = kit_for(&joiner, &all_genesis);
    founding.nodes.insert(
        plan.joiner.name.clone(),
        NodeBootstrap {
            name: wire_name(&plan.joiner.name),
            identity_seed: joiner.key.to_seed(),
            handshake_epoch: joiner.hs.epoch(),
            handshake_seed: joiner.hs_seed.clone(),
            kit: joiner_kit.clone(),
            node_keys: joiner.keys.clone(),
        }
        .encode()
        .to_vec(),
    );

    // Users and devices.
    for u in &plan.two_meks {
        if !plan.users.iter().any(|p| &p.name == u) {
            return Err(format!("two_meks names {u}, who is not a user of the plan").into());
        }
    }
    let home_ids: BTreeMap<String, Kid> = genesis_nodes
        .iter()
        .map(|(n, m)| (n.clone(), m.key.kid()))
        .chain(std::iter::once((
            plan.joiner.name.clone(),
            joiner.key.kid(),
        )))
        .collect();
    for u in &plan.users {
        let address = format!("{}@{}", u.name, wire_name(&u.home));
        founding.addresses.insert(u.name.clone(), address.clone());
        let uik_seed = rng.array::<32>();
        let mailbox_id = rng.array::<16>();
        let meks = if plan.two_meks.contains(&u.name) {
            2
        } else {
            1
        };
        let mek_seeds: Vec<[u8; 32]> = (0..meks).map(|_| rng.array::<32>()).collect();
        for d in &u.devices {
            let kit = DeviceKit {
                device: d.clone(),
                user: u.name.clone(),
                address: address.clone(),
                home: u.home.clone(),
                home_node: *home_ids.get(&u.home).ok_or("unknown home node")?,
                mailbox_id,
                mesh,
                uik_seed: Zeroizing::new(uik_seed),
                device_seed: Zeroizing::new(rng.array::<32>()),
                device_kem_seed: Zeroizing::new(rng.array::<32>()),
                mek_seeds: mek_seeds.iter().copied().map(Zeroizing::new).collect(),
            };
            founding.devices.insert(d.clone(), kit.encode());
        }
    }

    // Rogues.
    for v in &plan.rogues {
        let identity_seed = rng.array::<32>();
        let creds = match v {
            RogueVariant::NoCert => RogueCreds {
                variant: *v,
                mesh,
                identity_seed,
                bundle: Vec::new(),
                kit: None,
                disc_key: None,
            },
            RogueVariant::UncertifiedOperator => {
                let me = SigningKey::from_seed(&identity_seed);
                let op = SigningKey::generate(&mut rng);
                let fake_root = SigningKey::generate(&mut rng);
                let mut fake_chain = Chain::new();
                let req = mint::join_request(&me, &mesh, &op.kid(), "rb", &mut rng);
                let cert = mint::node_cert(
                    &op,
                    &mut Chain::new(),
                    mesh,
                    &req,
                    "rogue",
                    3,
                    validity,
                    None,
                    at,
                )?;
                let mut bundle = vec![cert.clone()];
                for _ in 0..plan.quorum.max(2) {
                    let k = SigningKey::generate(&mut rng);
                    bundle.push(mint::endorse(&k, &mut Chain::new(), mesh, &cert, 7, at)?);
                    bundle.push(mint::operator_cert(
                        &fake_root,
                        &mut fake_chain,
                        mesh,
                        &k,
                        "fake",
                        7,
                        validity,
                        at,
                    )?);
                }
                RogueCreds {
                    variant: *v,
                    mesh,
                    identity_seed,
                    bundle,
                    kit: None,
                    disc_key: None,
                }
            }
            RogueVariant::StolenKit | RogueVariant::StolenKitAndDiscoveryKey => {
                let with_key = v.has_discovery_key();
                let mut kit = joiner_kit.clone();
                if !with_key {
                    kit.disc_key = None;
                }
                RogueCreds {
                    variant: *v,
                    mesh,
                    identity_seed,
                    bundle: kit.bundle(),
                    kit: Some(kit),
                    disc_key: with_key.then(|| disc.clone()),
                }
            }
            RogueVariant::RevokedViaJoiner => {
                let (r5, _) = revoked_node.as_ref().ok_or("R5 was not minted")?;
                // Its kit as exported while it was allied: contacts, and
                // neither the discovery key (it reads no beacons, as
                // `has_discovery_key` says) nor the later revocation.
                let mut kit = kit_for(r5, &all_genesis);
                kit.disc_key = None;
                kit.revocations = Vec::new();
                RogueCreds {
                    variant: *v,
                    mesh,
                    identity_seed: *r5.key.to_seed(),
                    bundle: kit.bundle(),
                    kit: Some(kit),
                    disc_key: None,
                }
            }
        };
        founding.rogues.insert(*v, creds.encode());
    }
    let keys = ops
        .into_iter()
        .map(|(name, (key, chain, _))| (name, (key, chain)))
        .collect();
    Ok((founding, Operators { mesh, keys }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sut::UserPlan;
    use mm_admission::auth::{CLOSE_REVOKED, Creds, DialTarget, Initiator, Responder};
    use mm_admission::object::ObjectType;
    use mm_admission::trust::ClockState;

    fn plan() -> Plan {
        let np = |n: &str, op: &str, e: &[&str], stale| NodePlan {
            name: n.into(),
            operator: op.into(),
            endorsers: e.iter().map(|s| s.to_string()).collect(),
            stale_contacts: stale,
        };
        Plan {
            seed: 19,
            quorum: 2,
            operators: ["op1", "op2", "op3", "op4"].map(String::from).to_vec(),
            genesis_nodes: vec![
                np("N1", "op1", &[], false),
                np("N2", "op2", &[], false),
                np("N3", "op3", &[], false),
            ],
            joiner: np("N4", "op4", &["op1", "op2"], true),
            users: vec![
                UserPlan {
                    name: "a1".into(),
                    home: "N1".into(),
                    devices: vec!["A1".into(), "A1b".into()],
                },
                UserPlan {
                    name: "d1".into(),
                    home: "N4".into(),
                    devices: vec!["D1".into()],
                },
            ],
            rogues: RogueVariant::ALL.to_vec(),
            time_scale: 1.0,
            two_meks: vec!["a1".into()],
        }
    }

    const NOW: u64 = 1_796_515_200_000;

    fn hello() -> Value {
        Value::map([(0, Value::text("acceptance"))])
    }

    /// The admission checks of §19.3 steps 1, 5 and 6, at the trust layer:
    /// every genesis node allied in every view, the joiner admitted by its
    /// kit, and every rogue variant refused with its code: 0x10, or 0x11
    /// for (e), whose operator revoked it.
    #[test]
    fn founding_admits_the_mesh_and_the_joiner_and_refuses_every_rogue() {
        let p = plan();
        let f = found_at(&p, NOW).unwrap();
        assert_eq!(f.nodes.len(), 4);
        assert_eq!(f.rogues.len(), 5);
        assert_eq!(f.devices.len(), 3);
        assert_eq!(f.addresses["a1"], "a1@n1");

        let boots: BTreeMap<String, NodeBootstrap> = f
            .nodes
            .iter()
            .map(|(n, b)| (n.clone(), NodeBootstrap::decode(b).unwrap()))
            .collect();
        let n2 = &boots["N2"];
        let mut t2 = n2.kit.trust_set().unwrap();
        // As a node starts (`AlliedAuthenticator::from_bootstrap`): its own
        // NodeKeys, whose window bounds its handshake key.
        t2.insert(n2.node_keys.clone()).unwrap();
        let j = t2.judge(NOW, ClockState::Synced);
        for n in ["N1", "N3"] {
            assert!(
                j.node(&boots[n].identity().kid()).is_allied(),
                "{n} allied in N2's view"
            );
        }
        // Each node's own kit makes it allied.
        for (n, b) in &boots {
            b.kit
                .check(&b.identity().public_key(), NOW, ClockState::Synced)
                .unwrap_or_else(|e| panic!("{n}: {e}"));
        }

        // The responder: N2.
        let n2_key = n2.identity();
        let n2_hs = n2.handshake();
        let resp = Responder {
            identity: &n2_key,
            handshake: std::slice::from_ref(&n2_hs),
            trust: &t2,
            tau_ms: NOW,
            clock: ClockState::Synced,
            hello: hello(),
            link_rate: None,
        };
        let mut rng = SeededRng::new(7);
        let target = |kit: &JoinKit| {
            let kt = kit.trust_set().unwrap();
            DialTarget::from_trust(&kt, &n2_key.kid(), NOW, ClockState::Synced).unwrap()
        };

        // The joiner gets in with its kit alone.
        let n4 = &boots["N4"];
        let n4_key = n4.identity();
        let init = Initiator {
            mesh: t2.mesh_id(),
            identity: &n4_key,
            creds: Creds::Bundle(n4.kit.bundle()),
            target: target(&n4.kit),
            hello: hello(),
        };
        let (bytes, _) = init.auth_init(&[1; 32], &mut rng).unwrap();
        let a = resp
            .respond(&bytes, &[1; 32], &[2; 32], &mut rng)
            .expect("joiner admitted");
        assert_eq!(a.peer, n4_key.kid());

        // Every rogue variant is refused with its code (0x11 for (e)).
        let stolen_target = target(&n4.kit);
        for (v, b) in &f.rogues {
            let creds = RogueCreds::decode(b).unwrap();
            assert_eq!(creds.variant, *v);
            assert_eq!(creds.disc_key.is_some(), v.has_discovery_key());
            let key = creds.identity();
            let c = if creds.bundle.is_empty() {
                Creds::Bundle(Vec::new())
            } else {
                Creds::Bundle(creds.bundle.clone())
            };
            let init = Initiator {
                mesh: t2.mesh_id(),
                identity: &key,
                creds: c,
                target: stolen_target.clone(),
                hello: hello(),
            };
            let (bytes, _) = init.auth_init(&[3; 32], &mut rng).unwrap();
            let before = t2.len();
            let r = resp.respond(&bytes, &[3; 32], &[4; 32], &mut rng);
            assert_eq!(r.map(|_| ()).unwrap_err().code, v.refusal_code(), "{v:?}");
            assert_eq!(t2.len(), before);
        }
    }

    /// One responder of the run, as its node starts: its kit's trust set and
    /// its own NodeKeys.
    fn trust_of(b: &NodeBootstrap) -> mm_admission::trust::TrustSet {
        let mut t = b.kit.trust_set().unwrap();
        t.insert(b.node_keys.clone()).unwrap();
        t
    }

    /// R5's dial of `to` with `creds`: the close code it gets.
    fn r5_dial(
        to: &NodeBootstrap,
        trust: &mm_admission::trust::TrustSet,
        r5: &RogueCreds,
        creds: Creds,
        rng: &mut SeededRng,
    ) -> u64 {
        let key = to.identity();
        let hs = to.handshake();
        let resp = Responder {
            identity: &key,
            handshake: std::slice::from_ref(&hs),
            trust,
            tau_ms: NOW,
            clock: ClockState::Synced,
            hello: hello(),
            link_rate: None,
        };
        // R5 learned the target's keys as an allied node would (from a
        // PeerRecord or the target's own view of itself).
        let target = DialTarget::from_trust(trust, &key.kid(), NOW, ClockState::Synced).unwrap();
        let r5_key = r5.identity();
        let init = Initiator {
            mesh: trust.mesh_id(),
            identity: &r5_key,
            creds,
            target,
            hello: hello(),
        };
        let (bytes, _) = init.auth_init(&[5; 32], rng).unwrap();
        let before = trust.len();
        let r = resp.respond(&bytes, &[5; 32], &[6; 32], rng);
        assert_eq!(trust.len(), before, "nothing stored from R5");
        r.map(|_| ()).expect_err("R5 refused").code
    }

    /// Rogue (e), design v1.4 §19.3 step 6: R5's bundle is real (its own
    /// key, its NodeCert, a quorum's endorsements), and without the
    /// revocation it would be allied. Every node's kit carries its
    /// operator's Revocation as kit key 7 does (§6.7), so the joiner, dialled
    /// first in joiner mode, and every genesis node refuse it with 0x11 in
    /// either mode.
    #[test]
    fn rogue_e_is_revoked_everywhere() {
        let f = found_at(&plan(), NOW).unwrap();
        let r5 = RogueCreds::decode(&f.rogues[&RogueVariant::RevokedViaJoiner]).unwrap();
        assert_eq!(r5.variant, RogueVariant::RevokedViaJoiner);
        assert!(r5.disc_key.is_none());
        let kit = r5.kit.as_ref().expect("R5's own kit");
        assert!(kit.disc_key.is_none() && kit.revocations.is_empty());
        // Its own kit, from before the revocation, made it allied.
        kit.check(&r5.identity().public_key(), NOW, ClockState::Synced)
            .expect("R5 was allied before its revocation");
        assert_eq!(r5.bundle, kit.bundle());

        let boots: BTreeMap<String, NodeBootstrap> = f
            .nodes
            .iter()
            .map(|(n, b)| (n.clone(), NodeBootstrap::decode(b).unwrap()))
            .collect();
        let mut rng = SeededRng::new(11);
        let cert = r5.bundle[0].oid();
        for n in ["N4", "N1", "N2", "N3"] {
            let b = &boots[n];
            let t = trust_of(b);
            assert_eq!(
                t.judge(NOW, ClockState::Synced)
                    .node(&r5.identity().kid())
                    .refusal_code(),
                Some(CLOSE_REVOKED),
                "{n} judges R5 revoked"
            );
            let joining = r5_dial(b, &t, &r5, Creds::Bundle(r5.bundle.clone()), &mut rng);
            assert_eq!(joining, CLOSE_REVOKED, "{n}, joiner mode");
            let node = r5_dial(b, &t, &r5, Creds::Cert(cert), &mut rng);
            assert_eq!(node, CLOSE_REVOKED, "{n}, node-to-node mode");
        }
    }

    /// §19.3 step 6 (e) as its text reads: N4's kit carries the Revocation
    /// and its signer's OperatorCert but not R5's NodeCert or endorsements
    /// (kit key 7 since row 22 carries them; this is the older, thinner
    /// kit). The Revocation cannot count until R5 presents its bundle; mode
    /// 4 must apply it before it judges (row 14), so R5 still gets 0x11.
    #[test]
    fn rogue_e_is_revoked_by_a_joiner_whose_kit_lacks_its_endorsements() {
        let f = found_at(&plan(), NOW).unwrap();
        let r5 = RogueCreds::decode(&f.rogues[&RogueVariant::RevokedViaJoiner]).unwrap();
        let mut n4 = NodeBootstrap::decode(&f.nodes["N4"]).unwrap();
        let before = n4.kit.revocations.len();
        n4.kit.revocations.retain(|o| {
            matches!(
                mint::type_of(o),
                ObjectType::Revocation | ObjectType::OperatorCert
            )
        });
        assert!(n4.kit.revocations.len() < before, "R5's bundle left out");
        assert!(
            n4.kit
                .revocations
                .iter()
                .any(|o| mint::type_of(o) == ObjectType::Revocation),
            "the Revocation stays"
        );
        n4.kit
            .check(&n4.identity().public_key(), NOW, ClockState::Synced)
            .expect("N4 still allied by its thinner kit");
        let t = trust_of(&n4);
        assert!(
            !t.judge(NOW, ClockState::Synced)
                .node(&r5.identity().kid())
                .is_allied()
        );
        let mut rng = SeededRng::new(12);
        let code = r5_dial(&n4, &t, &r5, Creds::Bundle(r5.bundle.clone()), &mut rng);
        assert_eq!(code, CLOSE_REVOKED);
    }

    /// `Plan::two_meks`: those users get two MEK seeds, the same on each of
    /// their devices; everyone else one. A name that is no user is refused.
    #[test]
    fn two_meks_gives_those_users_two_mek_seeds_on_every_device() {
        let f = found_at(&plan(), NOW).unwrap();
        let a1 = DeviceKit::decode(&f.devices["A1"]).unwrap();
        let a1b = DeviceKit::decode(&f.devices["A1b"]).unwrap();
        let d1 = DeviceKit::decode(&f.devices["D1"]).unwrap();
        assert_eq!(a1.mek_seeds.len(), 2);
        assert_ne!(*a1.mek_seeds[0], *a1.mek_seeds[1], "two distinct MEKs");
        let seeds = |k: &DeviceKit| k.mek_seeds.iter().map(|s| **s).collect::<Vec<_>>();
        assert_eq!(seeds(&a1), seeds(&a1b), "both private keys on every device");
        assert_eq!(d1.mek_seeds.len(), 1);
        assert!(!seeds(&a1).contains(&*d1.mek_seeds[0]));

        let mut p = plan();
        p.two_meks = Vec::new();
        let f = found_at(&p, NOW).unwrap();
        assert_eq!(
            DeviceKit::decode(&f.devices["A1"]).unwrap().mek_seeds.len(),
            1
        );
        p.two_meks = vec!["nobody".into()];
        assert!(found_at(&p, NOW).is_err());
    }

    #[test]
    fn founding_is_deterministic_per_seed() {
        // Keys and ids follow the seed. Root signatures do not: FROST nonces
        // always come from the OS, since seeded nonces could leak the root key.
        let a = found_at(&plan(), NOW).unwrap();
        let b = found_at(&plan(), NOW).unwrap();
        assert_eq!(a.devices, b.devices);
        assert_eq!(
            a.rogues.keys().collect::<Vec<_>>(),
            b.rogues.keys().collect::<Vec<_>>()
        );
        for (v, bytes) in &a.rogues {
            let ra = RogueCreds::decode(bytes).unwrap();
            let rb = RogueCreds::decode(&b.rogues[v]).unwrap();
            assert_eq!(ra.mesh, rb.mesh, "{v:?}");
            assert_eq!(ra.identity_seed, rb.identity_seed, "{v:?}");
            let oids = |r: &RogueCreds| r.bundle.iter().map(|o| o.oid()).collect::<Vec<_>>();
            assert_eq!(oids(&ra), oids(&rb), "{v:?}");
        }
        let dk = DeviceKit::decode(&a.devices["A1b"]).unwrap();
        let dk1 = DeviceKit::decode(&a.devices["A1"]).unwrap();
        assert_eq!(dk.mailbox_id, dk1.mailbox_id, "one mailbox per user");
        assert_ne!(*dk.device_seed, *dk1.device_seed, "a key per device");
    }
}
