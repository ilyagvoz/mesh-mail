//! The join kit (`.mmjoin`, design §6.7) and a node's bootstrap file.
//!
//! A join kit holds everything a new node needs to join on its own, and no
//! private key: the Charter chain, its NodeCert with the endorsements and
//! the endorsers' OperatorCerts, contacts (NodeCert, NodeKeys, PeerRecord of
//! a few allied nodes), the discovery key, the current revocations, and,
//! for a NodeCert that renews another, the earlier NodeCerts that keep the
//! renewal's endorsements outside the quota.
//! Before it dials anyone, the joiner checks with [`JoinKit::check`] that
//! the kit really makes it allied: a node whose admission is incomplete
//! never connects (§6.7).

use zeroize::Zeroizing;

use crate::beacon::DiscKey;
use crate::cbor::{self, Value};
use crate::error::{Error, Result};
use crate::ids::{Kid, Oid};
use crate::object::{Body, MAX_OBJECT_BYTES, ObjectType, SignedObject, Statement};
use crate::sig::{PublicKey, SigningKey};
use crate::trust::{ClockState, NodeStatus, Provenance, RevocationSet, TrustSet};

/// Largest kit read.
pub const MAX_KIT_BYTES: usize = 1 << 20;

/// Largest bootstrap file read: room for every kit that fits
/// [`MAX_KIT_BYTES`], its own NodeKeys (at most [`MAX_OBJECT_BYTES`]) and
/// its few other fields (a node name of at most 32 bytes, two seeds, an
/// epoch and the heads: under 200 bytes), so
/// any kit an export accepts can start its node (design v1.4 row 33 (c)).
/// The kit inside is still read under [`MAX_KIT_BYTES`].
pub const MAX_BOOTSTRAP_BYTES: usize = MAX_KIT_BYTES + MAX_OBJECT_BYTES + 1024;

/// One allied contact in a kit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub node_cert: SignedObject,
    pub node_keys: SignedObject,
    pub peer_record: Option<SignedObject>,
}

/// A join kit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinKit {
    /// Genesis first, then each Charter, then every statement signed by a
    /// superseded root key.
    pub charter_chain: Vec<SignedObject>,
    pub node_cert: SignedObject,
    /// The endorsements of `node_cert`. A kit also carries its contacts'
    /// endorsements here, so the joiner can check that each contact is
    /// allied before it trusts its address (design gap noted for §6.7).
    pub endorsements: Vec<SignedObject>,
    pub operator_certs: Vec<SignedObject>,
    pub contacts: Vec<Contact>,
    /// The discovery key. A kit handed to someone who must not read beacons
    /// can leave it out.
    pub disc_key: Option<DiscKey>,
    /// The current revocation and suspension sets (§6.7 key 7). Each
    /// Revocation not signed by the root comes with the NodeCert or
    /// OperatorCert that names its signer, so the joiner can check it at
    /// once: build it with [`TrustSet::revocation_set_for`] and
    /// [`Self::set_revocations`].
    pub revocations: Vec<SignedObject>,
    /// For the node's own NodeCert and each contact's that renews another
    /// (§6.7 key 8): the earlier NodeCerts, each with its endorsements by
    /// the operators whose kind-2 endorsements of the renewal are in
    /// `endorsements`, and those operators' OperatorCerts. Empty when none
    /// renews another: build it with [`TrustSet::renewal_set`]. The
    /// joiner's mode-4 bundle takes its own part from here (§8.3).
    pub renewals: Vec<SignedObject>,
    /// Key 9 `withheld` (design v1.4 row 33 (c)): the subjects (key ids)
    /// whose Revocations key 7 left out to stay within its bound. Until its
    /// first trust sync the joiner holds back every node named here and
    /// takes every statement of an operator key named here as undecided
    /// ([`TrustSet::hold_withheld`]). Empty when key 7 is whole, and then
    /// not written.
    pub withheld: Vec<Kid>,
}

/// Most entries kit key 9 may name: a kit holds at most 1 MiB, and each
/// entry takes 34 bytes.
pub const MAX_WITHHELD: usize = MAX_KIT_BYTES / 34;

fn objs(v: &[SignedObject]) -> Value {
    Value::Array(v.iter().map(SignedObject::embed).collect())
}

fn read_objs(v: Option<&Value>) -> Result<Vec<SignedObject>> {
    v.and_then(Value::as_array)
        .ok_or(Error::Malformed("kit object list"))?
        .iter()
        .map(|o| SignedObject::from_embedded(o, MAX_OBJECT_BYTES))
        .collect()
}

impl JoinKit {
    pub fn encode(&self) -> Vec<u8> {
        let mut withheld: Vec<Kid> = self.withheld.clone();
        withheld.sort();
        withheld.dedup();
        let key9 = (!withheld.is_empty()).then(|| {
            (
                9,
                Value::Array(withheld.iter().map(|k| Value::bytes(k.0)).collect()),
            )
        });
        cbor::encode(&Value::map(
            [
                (0, Value::Uint(1)),
                (1, objs(&self.charter_chain)),
                (2, self.node_cert.embed()),
                (3, objs(&self.endorsements)),
                (4, objs(&self.operator_certs)),
                (
                    5,
                    Value::Array(
                        self.contacts
                            .iter()
                            .map(|c| {
                                Value::map([
                                    (0, c.node_cert.embed()),
                                    (1, c.node_keys.embed()),
                                    (
                                        2,
                                        c.peer_record
                                            .as_ref()
                                            .map_or(Value::Null, SignedObject::embed),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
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
                (7, objs(&self.revocations)),
                (8, objs(&self.renewals)),
            ]
            .into_iter()
            .chain(key9),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let v = cbor::decode(bytes, MAX_KIT_BYTES)?;
        let f = v.as_map().ok_or(Error::Malformed("kit is not a map"))?;
        let bad = |_| Error::Malformed("kit field");
        f.only_keys(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]).map_err(bad)?;
        if f.u64(0).map_err(bad)? != 1 {
            return Err(Error::Malformed("kit version"));
        }
        let contacts = f
            .array(5)
            .map_err(bad)?
            .iter()
            .map(|c| {
                let m = c.as_map().ok_or(Error::Malformed("contact"))?;
                m.only_keys(&[0, 1, 2]).map_err(bad)?;
                Ok(Contact {
                    node_cert: SignedObject::from_embedded(
                        m.get(0).ok_or(Error::Malformed("contact"))?,
                        MAX_OBJECT_BYTES,
                    )?,
                    node_keys: SignedObject::from_embedded(
                        m.get(1).ok_or(Error::Malformed("contact"))?,
                        MAX_OBJECT_BYTES,
                    )?,
                    peer_record: match m.get(2) {
                        None | Some(Value::Null) => None,
                        Some(p) => Some(SignedObject::from_embedded(p, MAX_OBJECT_BYTES)?),
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let disc_key = match f.get(6) {
            None | Some(Value::Null) => None,
            Some(d) => {
                let m = d.as_map().ok_or(Error::Malformed("disc_key"))?;
                m.only_keys(&[0, 1]).map_err(bad)?;
                Some(DiscKey {
                    epoch: u32::try_from(m.u64(0).map_err(bad)?)
                        .map_err(|_| Error::Malformed("disc epoch"))?,
                    key: m.array_n(1).map_err(bad)?,
                })
            }
        };
        Ok(Self {
            charter_chain: read_objs(f.get(1))?,
            node_cert: SignedObject::from_embedded(
                f.get(2).ok_or(Error::Malformed("node_cert"))?,
                MAX_OBJECT_BYTES,
            )?,
            endorsements: read_objs(f.get(3))?,
            operator_certs: read_objs(f.get(4))?,
            contacts,
            disc_key,
            revocations: {
                let r = read_objs(f.get(7))?;
                if r.iter().any(|o| {
                    !matches!(
                        o.object_type(),
                        ObjectType::Revocation
                            | ObjectType::SuspensionVote
                            | ObjectType::SuspensionLift
                            | ObjectType::NodeCert
                            | ObjectType::OperatorCert
                            | ObjectType::Endorsement
                            | ObjectType::PendingAdmission
                    )
                }) {
                    return Err(Error::Malformed("kit revocations hold another type"));
                }
                r
            },
            // A kit written before key 8 existed carries no renewals.
            renewals: {
                let r = match f.get(8) {
                    None => Vec::new(),
                    v => read_objs(v)?,
                };
                if r.iter().any(|o| {
                    !matches!(
                        o.object_type(),
                        ObjectType::NodeCert | ObjectType::Endorsement | ObjectType::OperatorCert
                    )
                }) {
                    return Err(Error::Malformed("kit renewals hold another type"));
                }
                r
            },
            // Absent or empty when key 7 is whole; a kit written before
            // key 9 existed has none.
            withheld: match f.get(9) {
                None => Vec::new(),
                Some(v) => {
                    let list = v.as_array().ok_or(Error::Malformed("kit withheld"))?;
                    if list.len() > MAX_WITHHELD {
                        return Err(Error::Malformed("kit withheld is too long"));
                    }
                    let mut out: Vec<Kid> = Vec::with_capacity(list.len());
                    for e in list {
                        let b = e.as_bytes().ok_or(Error::Malformed("kit withheld entry"))?;
                        let k: [u8; 32] = b
                            .try_into()
                            .map_err(|_| Error::Malformed("kit withheld entry"))?;
                        // Written sorted, without repeats, so a kit has one
                        // encoding.
                        if out.last().is_some_and(|l| l.0 >= k) {
                            return Err(Error::Malformed("kit withheld is not sorted"));
                        }
                        out.push(Kid(k));
                    }
                    out
                }
            },
        })
    }

    /// The oids of everything the kit carries outside keys 7 and 9: what
    /// [`TrustSet::revocation_set_for`] takes as `carried`.
    pub fn carried(&self) -> Vec<Oid> {
        self.carried_objects()
            .into_iter()
            .map(SignedObject::oid)
            .collect()
    }

    /// Everything the kit carries outside keys 7 and 9: what
    /// [`TrustSet::revocation_set_carrying`] takes as `carried`.
    pub fn carried_objects(&self) -> Vec<&SignedObject> {
        let mut v: Vec<&SignedObject> = self
            .charter_chain
            .iter()
            .chain([&self.node_cert])
            .chain(&self.endorsements)
            .chain(&self.operator_certs)
            .chain(&self.renewals)
            .collect();
        for c in &self.contacts {
            v.push(&c.node_cert);
            v.push(&c.node_keys);
            v.extend(c.peer_record.iter());
        }
        v
    }

    /// Sets keys 7 and 9 from a [`RevocationSet`].
    pub fn set_revocations(&mut self, set: RevocationSet) {
        self.revocations = set.objects;
        self.withheld = set.withheld;
    }

    /// Fills keys 7 and 9 from `trust` for what the rest of the kit
    /// carries, held by `trust` or not (§6.7, design v1.4 row 33 (c)).
    /// Fails, naming the subject, when the groups the kit's own provenance
    /// relies on pass key 7's bound alone; and with [`Error::TooLarge`],
    /// leaving keys 7 and 9 as they were, when the whole kit would then
    /// pass [`MAX_KIT_BYTES`], which no joiner reads. Call it once the
    /// kit's other keys are set.
    pub fn fill_revocations(&mut self, trust: &TrustSet) -> Result<()> {
        let carried: Vec<SignedObject> = self.carried_objects().into_iter().cloned().collect();
        let set = trust.revocation_set_carrying(&carried)?;
        let old = (
            std::mem::take(&mut self.revocations),
            std::mem::take(&mut self.withheld),
        );
        self.set_revocations(set);
        let len = self.encode().len();
        if len > MAX_KIT_BYTES {
            (self.revocations, self.withheld) = old;
            return Err(Error::TooLarge {
                len,
                limit: MAX_KIT_BYTES,
            });
        }
        Ok(())
    }

    /// Every object in the kit, in an order that lets each resolve its
    /// signer.
    pub fn objects(&self) -> Vec<SignedObject> {
        let mut v: Vec<SignedObject> = self.charter_chain.clone();
        v.extend(self.operator_certs.iter().cloned());
        // The renewals' OperatorCerts, then the kit's own NodeCert before
        // its earlier ones (a judgement takes a node's NodeCerts in the
        // order they were stored, so the kit's own is judged first while an
        // earlier one is still valid), then their endorsements.
        let of = |t: ObjectType| self.renewals.iter().filter(move |o| o.object_type() == t);
        v.extend(of(ObjectType::OperatorCert).cloned());
        v.push(self.node_cert.clone());
        v.extend(of(ObjectType::NodeCert).cloned());
        v.extend(of(ObjectType::Endorsement).cloned());
        v.extend(self.endorsements.iter().cloned());
        for c in &self.contacts {
            v.push(c.node_cert.clone());
            v.push(c.node_keys.clone());
            v.extend(c.peer_record.iter().cloned());
        }
        v.extend(self.revocations.iter().cloned());
        v
    }

    /// The trust set the kit describes. Fails if the Charter chain does not
    /// start at a genesis Charter.
    pub fn trust_set(&self) -> Result<TrustSet> {
        let genesis = self
            .charter_chain
            .first()
            .ok_or(Error::Malformed("kit has no Charter"))?
            .clone();
        let mut t = TrustSet::new(genesis)?;
        for o in self.objects().into_iter().skip(1) {
            // Objects that do not verify are simply not stored; the check
            // below decides whether the kit is usable.
            let _ = t.insert_from(o, crate::trust::Source::Kit);
        }
        t.hold_withheld(&self.withheld);
        Ok(t)
    }

    /// The joiner's own check before it dials: the kit must make
    /// `node_pk`'s node allied at `tau_ms`.
    pub fn check(&self, node_pk: &PublicKey, tau_ms: u64, clock: ClockState) -> Result<Provenance> {
        let t = self.trust_set()?;
        match t.judge(tau_ms, clock).node(&node_pk.kid()) {
            NodeStatus::Allied(p) if p.node_cert == self.node_cert.oid() => Ok(*p),
            NodeStatus::Allied(_) => Err(Error::Invalid(
                "allied by another certificate than the kit's",
            )),
            _ => Err(Error::Invalid("the kit does not make this node allied")),
        }
    }

    /// The joiner's mode-4 credentials (§8.3): its NodeCert, the
    /// endorsements of that NodeCert (the kit may also carry its contacts'
    /// endorsements, which are left out), and the OperatorCerts; then, for
    /// a renewal, its own part of key 8: its earlier NodeCerts with their
    /// endorsements and those endorsers' OperatorCerts, so the responder
    /// keeps the renewal's endorsements outside the quota once stored.
    pub fn bundle(&self) -> Vec<SignedObject> {
        let mesh = self.charter_chain.first().map(SignedObject::oid);
        let parse = |o: &SignedObject| Statement::parse(o.clone(), mesh.as_ref()).ok();
        let own: Vec<SignedObject> = self
            .endorsements
            .iter()
            .filter(|e| {
                matches!(
                    parse(e).map(|s| s.body),
                    Some(Body::Endorsement(en)) if en.subject == self.node_cert.oid()
                )
            })
            .cloned()
            .collect();
        // Only the OperatorCerts of the node's own endorsers and of its
        // operator: key 4 also holds the contacts' endorsers', which in a
        // mesh with many operators would crowd the renewal part out of the
        // responder's bound, and then the bundle itself.
        let mut wanted: Vec<crate::ids::Kid> = own
            .iter()
            .chain(std::iter::once(&self.node_cert))
            .filter_map(|o| parse(o).map(|s| s.header.signer))
            .collect();
        wanted.sort();
        wanted.dedup();
        let op_certs: Vec<SignedObject> = self
            .operator_certs
            .iter()
            .filter(|o| {
                matches!(
                    parse(o).map(|s| s.body),
                    Some(Body::OperatorCert(c))
                        if wanted.contains(&crate::ids::kid(crate::ids::KeyAlg::Ed25519, &c.op_pk))
                )
            })
            .cloned()
            .collect();
        let mut v = crate::auth::joiner_bundle(&self.node_cert, &own, &op_certs);
        let Some(Body::NodeCert(me)) = parse(&self.node_cert).map(|s| s.body) else {
            return v;
        };
        // Its own earlier NodeCerts (same key), nearest first as key 8
        // lists them, each with its endorsements there and the
        // OperatorCerts of those endorsers not already in the bundle. A
        // NodeCert goes in with all of its part or not at all, and none
        // once the responder's bound would be passed: without one, the
        // renewal counts under the quota there, which errs toward refusing.
        let parsed: Vec<(SignedObject, Statement)> = self
            .renewals
            .iter()
            .filter_map(|o| parse(o).map(|s| (o.clone(), s)))
            .collect();
        for (o, s) in &parsed {
            if !matches!(&s.body, Body::NodeCert(n) if n.node_pk == me.node_pk) {
                continue;
            }
            let mut group: Vec<SignedObject> = vec![o.clone()];
            for (eo, es) in &parsed {
                let Body::Endorsement(en) = &es.body else {
                    continue;
                };
                if en.subject != o.oid() {
                    continue;
                }
                for (co, cs) in &parsed {
                    if let Body::OperatorCert(c) = &cs.body
                        && crate::ids::kid(crate::ids::KeyAlg::Ed25519, &c.op_pk)
                            == es.header.signer
                    {
                        group.push(co.clone());
                    }
                }
                group.push(eo.clone());
            }
            let mut fresh: Vec<SignedObject> = Vec::new();
            for g in group {
                if !v.iter().chain(&fresh).any(|x| x.oid() == g.oid()) {
                    fresh.push(g);
                }
            }
            if v.len() + fresh.len() > crate::auth::MAX_BUNDLE {
                break;
            }
            v.extend(fresh);
        }
        v
    }
}

/// Everything a node starts with: its secrets and its kit. The secrets are
/// wiped on drop and never printed.
pub struct NodeBootstrap {
    pub name: String,
    pub identity_seed: Zeroizing<[u8; 32]>,
    pub handshake_epoch: u64,
    pub handshake_seed: Zeroizing<[u8; 32]>,
    pub kit: JoinKit,
    /// Its own NodeKeys, to publish.
    pub node_keys: SignedObject,
}

impl std::fmt::Debug for NodeBootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeBootstrap")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl NodeBootstrap {
    pub fn identity(&self) -> SigningKey {
        SigningKey::from_seed(&self.identity_seed)
    }

    pub fn handshake(&self) -> crate::auth::HandshakeKey {
        crate::auth::HandshakeKey::from_seed(self.handshake_epoch, &self.handshake_seed)
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(cbor::encode(&Value::map([
            (0, Value::Uint(1)),
            (1, Value::text(&self.name)),
            (2, Value::bytes(*self.identity_seed)),
            (3, Value::Uint(self.handshake_epoch)),
            (4, Value::bytes(*self.handshake_seed)),
            (5, Value::Bytes(self.kit.encode())),
            (6, self.node_keys.embed()),
        ])))
    }

    /// Reads a bootstrap file of at most [`MAX_BOOTSTRAP_BYTES`]; its kit
    /// is read as [`JoinKit::decode`] reads one, within [`MAX_KIT_BYTES`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let v = cbor::decode(bytes, MAX_BOOTSTRAP_BYTES)?;
        let f = v.as_map().ok_or(Error::Malformed("bootstrap"))?;
        let bad = |_| Error::Malformed("bootstrap field");
        f.only_keys(&[0, 1, 2, 3, 4, 5, 6]).map_err(bad)?;
        if f.u64(0).map_err(bad)? != 1 {
            return Err(Error::Malformed("bootstrap version"));
        }
        Ok(Self {
            name: f.text(1).map_err(bad)?.to_owned(),
            identity_seed: Zeroizing::new(f.array_n(2).map_err(bad)?),
            handshake_epoch: f.u64(3).map_err(bad)?,
            handshake_seed: Zeroizing::new(f.array_n(4).map_err(bad)?),
            kit: JoinKit::decode(f.bytes(5).map_err(bad)?)?,
            node_keys: SignedObject::from_embedded(
                f.get(6).ok_or(Error::Malformed("node_keys"))?,
                MAX_OBJECT_BYTES,
            )?,
        })
    }
}
