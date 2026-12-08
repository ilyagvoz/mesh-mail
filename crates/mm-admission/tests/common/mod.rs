//! A small test mesh, as in design §19.3: a 3-of-5 FROST root, a test
//! Charter (quorum 2), three certified operators each running a genesis
//! node endorsed by the root, and a fourth operator, uncertified, whose node
//! N4 is admitted by two certified operators' endorsements.

#![allow(dead_code)]

use std::collections::BTreeMap;

use mm_admission::auth::{self, Creds, DialTarget, HandshakeKey, Initiator, Responder};
use mm_admission::beacon::DiscKey;
use mm_admission::cbor::Value;
use mm_admission::ids::{Kid, MeshId};
use mm_admission::kit::{Contact, JoinKit};
use mm_admission::mint::{self, Chain, CharterSpec};
use mm_admission::object::{Charter, PeerRecord, SignedObject, Statement, rights};
use mm_admission::params::Params;
use mm_admission::rng::{Rng, SeededRng};
use mm_admission::root::ThresholdRoot;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{ClockState, TrustSet};
use mm_admission::{Admitted, Refusal};

pub const DAY: u64 = 86_400_000;
/// "Now" in the tests: 2026-12-06.
pub const T0: u64 = 1_796_515_200_000;
pub const SYNCED: ClockState = ClockState::Synced;

pub struct Operator {
    pub label: String,
    pub key: SigningKey,
    pub chain: Chain,
    pub cert: Option<SignedObject>,
}

pub struct Node {
    pub name: String,
    pub key: SigningKey,
    pub hs: HandshakeKey,
    pub cert: SignedObject,
    pub endorsements: Vec<SignedObject>,
    pub keys: SignedObject,
    pub record: SignedObject,
}

pub struct Mesh {
    pub rng: SeededRng,
    pub root: ThresholdRoot,
    pub root_chain: Chain,
    pub genesis: SignedObject,
    pub charter: Charter,
    pub mesh: MeshId,
    pub ops: BTreeMap<String, Operator>,
    pub nodes: BTreeMap<String, Node>,
    pub disc: DiscKey,
    /// Lets [`Self::cert_for`] and [`Self::endorse`] sign below an
    /// operator chain's last `hlc`, which `mint` refuses (§3.2). For tests
    /// that date statements in the past against a trust set that never
    /// holds the chain's later statements, or that make a fork on purpose.
    pub backdating: bool,
}

pub fn hlc(ms: u64) -> u64 {
    mint::hlc(ms)
}

impl Mesh {
    /// The §19.3 mesh, with the test Charter's parameters plus `extra`.
    ///
    /// `MM_ADMISSION_SEED=<n>` shifts every test's seed, to rerun the suite
    /// on other keys.
    pub fn new_with(seed: u64, extra: Vec<(u64, Value)>) -> Self {
        let shift = std::env::var("MM_ADMISSION_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mut rng = SeededRng::new(seed.wrapping_add(shift.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        let root = ThresholdRoot::trusted_dealer(5, 3, &mut rng).unwrap();
        let stewards = (1..=5)
            .map(|i| (format!("steward{i}"), SigningKey::generate(&mut rng).kid()))
            .collect();
        let mut params: BTreeMap<u64, Value> = Params::test_charter_entries().into_iter().collect();
        params.extend(extra);
        let spec = CharterSpec {
            name: "test mesh".into(),
            stewards,
            threshold: 3,
            params: params.into_iter().collect(),
        };
        let mut root_chain = Chain::new();
        let signer = root.signer(&[1, 2, 3]).unwrap();
        let genesis =
            mint::genesis_charter(&signer, &mut root_chain, &spec, hlc(T0 - 30 * DAY)).unwrap();
        let mesh = genesis.oid();
        let charter = match Statement::parse(genesis.clone(), None).unwrap().body {
            mm_admission::object::Body::Charter(c) => c,
            _ => unreachable!(),
        };
        let disc = DiscKey::generate(1, &mut rng);
        let mut m = Self {
            rng,
            root,
            root_chain,
            genesis,
            charter,
            mesh,
            ops: BTreeMap::new(),
            nodes: BTreeMap::new(),
            disc,
            backdating: false,
        };
        for (i, op) in ["op1", "op2", "op3", "op4"].iter().enumerate() {
            let key = SigningKey::generate(&mut m.rng);
            let cert = (i < 3).then(|| {
                let signer = m.root.signer(&[2, 3, 4]).unwrap();
                mint::operator_cert(
                    &signer,
                    &mut m.root_chain,
                    mesh,
                    &key,
                    op,
                    rights::ENDORSE | rights::VOTE | rights::SPONSOR,
                    (T0 - 30 * DAY, T0 + 700 * DAY),
                    hlc(T0 - 29 * DAY),
                )
                .unwrap()
            });
            m.ops.insert(
                op.to_string(),
                Operator {
                    label: op.to_string(),
                    key,
                    chain: Chain::new(),
                    cert,
                },
            );
        }
        for (i, n) in ["n1", "n2", "n3"].iter().enumerate() {
            m.add_node(
                n,
                &format!("op{}", i + 1),
                &[],
                true,
                (T0 - 28 * DAY, T0 + 300 * DAY),
                hlc(T0 - 28 * DAY),
            );
        }
        m.add_node(
            "n4",
            "op4",
            &["op1", "op2"],
            false,
            (T0 - DAY, T0 + 300 * DAY),
            hlc(T0 - DAY),
        );
        m
    }

    pub fn new(seed: u64) -> Self {
        Self::new_with(seed, Vec::new())
    }

    /// A node with a NodeCert from `operator`, endorsed by `endorsers` (or
    /// by the root).
    pub fn add_node(
        &mut self,
        name: &str,
        operator: &str,
        endorsers: &[&str],
        by_root: bool,
        validity: (u64, u64),
        at: u64,
    ) {
        let key = SigningKey::generate(&mut self.rng);
        let hs = HandshakeKey::generate(1, &mut self.rng);
        let cert = self.cert_for(&key, name, operator, validity, at);
        let mut endorsements = Vec::new();
        if by_root {
            let signer = self.root.signer(&[1, 3, 5]).unwrap();
            endorsements.push(
                mint::endorse(&signer, &mut self.root_chain, self.mesh, &cert, 0, at + 1).unwrap(),
            );
        }
        for e in endorsers {
            endorsements.push(self.endorse(e, &cert, at + 2));
        }
        let keys = mint::node_keys(
            &key,
            self.mesh,
            1,
            hs.public(),
            (T0 - 30 * DAY, T0 + 30 * DAY),
            at,
        )
        .unwrap();
        let record = mint::peer_record(
            &key,
            self.mesh,
            PeerRecord {
                seq: 1,
                addrs: vec![mm_admission::object::PeerAddr {
                    ip: vec![192, 0, 2, 1],
                    port: 47700,
                    kind: 1,
                }],
                links: vec![],
                queue: None,
                time: None,
                disc_epoch: 1,
                sw: "test".into(),
                elog: None,
            },
            at,
        )
        .unwrap();
        self.nodes.insert(
            name.into(),
            Node {
                name: name.into(),
                key,
                hs,
                cert,
                endorsements,
                keys,
                record,
            },
        );
    }

    pub fn cert_for(
        &mut self,
        key: &SigningKey,
        name: &str,
        operator: &str,
        validity: (u64, u64),
        at: u64,
    ) -> SignedObject {
        let op = self.ops.get_mut(operator).unwrap();
        if self.backdating {
            op.chain.last_hlc = 0;
        }
        let req = mint::join_request(key, &self.mesh, &op.key.kid(), name, &mut self.rng);
        mint::node_cert(
            &op.key,
            &mut op.chain,
            self.mesh,
            &req,
            operator,
            3,
            validity,
            None,
            at,
        )
        .unwrap()
    }

    pub fn endorse(&mut self, op: &str, cert: &SignedObject, at: u64) -> SignedObject {
        let o = self.ops.get_mut(op).unwrap();
        if self.backdating {
            o.chain.last_hlc = 0;
        }
        mint::endorse(&o.key, &mut o.chain, self.mesh, cert, 3, at).unwrap()
    }

    pub fn op_certs(&self) -> Vec<SignedObject> {
        self.ops.values().filter_map(|o| o.cert.clone()).collect()
    }

    /// The trust set a node starts with: genesis, OperatorCerts and the
    /// named nodes' objects.
    pub fn trust(&self, nodes: &[&str]) -> TrustSet {
        let mut t = TrustSet::new(self.genesis.clone()).unwrap();
        for o in self.op_certs() {
            assert!(t.insert(o).unwrap().is_stored());
        }
        for n in nodes {
            let node = &self.nodes[*n];
            for o in std::iter::once(&node.cert)
                .chain(&node.endorsements)
                .chain([&node.keys, &node.record])
            {
                assert!(t.insert(o.clone()).unwrap().is_stored(), "{n}: {o:?}");
            }
        }
        t
    }

    pub fn genesis_trust(&self) -> TrustSet {
        self.trust(&["n1", "n2", "n3"])
    }

    /// A join kit for `node`, with `contacts` (their root endorsements ride
    /// in the endorsements list so the joiner can check them).
    pub fn kit_for(&self, node: &str, contacts: &[&str]) -> JoinKit {
        let n = &self.nodes[node];
        let mut endorsements = n.endorsements.clone();
        for c in contacts {
            endorsements.extend(self.nodes[*c].endorsements.iter().cloned());
        }
        JoinKit {
            charter_chain: vec![self.genesis.clone()],
            node_cert: n.cert.clone(),
            endorsements,
            operator_certs: self.op_certs(),
            contacts: contacts
                .iter()
                .map(|c| {
                    let cn = &self.nodes[*c];
                    Contact {
                        node_cert: cn.cert.clone(),
                        node_keys: cn.keys.clone(),
                        peer_record: Some(cn.record.clone()),
                    }
                })
                .collect(),
            disc_key: Some(self.disc.clone()),
            revocations: vec![],
            renewals: vec![],
            withheld: vec![],
        }
    }

    pub fn target(&self, trust: &TrustSet, node: &str) -> DialTarget {
        DialTarget::from_trust(trust, &self.nodes[node].key.kid(), T0, SYNCED)
            .expect("target allied with keys")
    }

    /// A target built straight from a node's own objects (what a rogue can
    /// learn from a stolen kit or the network).
    pub fn raw_target(&self, node: &str) -> DialTarget {
        let n = &self.nodes[node];
        DialTarget {
            node: n.key.kid(),
            node_pk: n.key.public_key(),
            kem_epoch: 1,
            handshake_pk: n.hs.public(),
        }
    }
}

/// Signs a statement in `chain` the way a broken or hostile tool would:
/// without the checks `mint` makes before it takes a position (design v1.4
/// row 33 (h)), so tests can show that peers refuse what it makes.
pub fn sign_unchecked(
    signer: &dyn Signer,
    chain: &mut Chain,
    mesh: MeshId,
    hlc: u64,
    body: mm_admission::object::Body,
) -> SignedObject {
    use mm_admission::object::{ChainPos, Header};
    let header = Header {
        t: body.object_type(),
        mesh,
        signer: signer.kid(),
        hlc,
        chain: Some(ChainPos {
            cseq: chain.next.max(1),
            cprev: chain.head,
        }),
    };
    let obj = mm_admission::object::sign(signer, &header, &body).unwrap();
    chain.next = chain.next.max(1) + 1;
    chain.head = Some(obj.oid());
    chain.last_hlc = hlc;
    obj
}

pub fn hello(tag: u64) -> Value {
    Value::map([(0, Value::text("test")), (1, Value::Uint(tag))])
}

/// Runs both sides of §8.3 over simulated exporters. `Ok` carries the
/// responder's admission; `Err` the refusal (from whichever side refused).
pub fn handshake(
    initiator: &Initiator<'_>,
    responder: &Responder<'_>,
    rng: &mut dyn Rng,
) -> Result<Admitted, Refusal> {
    let mut e_i = [0u8; 32];
    let mut e_r = [0u8; 32];
    rng.fill(&mut e_i);
    rng.fill(&mut e_r);
    let (init, state) = initiator.auth_init(&e_i, rng).expect("AuthInit builds");
    let admitted = responder.respond(&init, &e_i, &e_r, rng)?;
    state.finish(&admitted.accept, &e_r)?;
    Ok(admitted)
}

pub fn responder<'a>(
    m: &'a Mesh,
    node: &str,
    trust: &'a TrustSet,
    tau: u64,
    clock: ClockState,
) -> Responder<'a> {
    let n = &m.nodes[node];
    Responder {
        identity: &n.key,
        handshake: std::slice::from_ref(&n.hs),
        trust,
        tau_ms: tau,
        clock,
        hello: hello(2),
        link_rate: None,
    }
}

pub fn initiator<'a>(
    m: &Mesh,
    identity: &'a dyn Signer,
    creds: Creds,
    target: DialTarget,
) -> Initiator<'a> {
    Initiator {
        mesh: m.mesh,
        identity,
        creds,
        target,
        hello: hello(1),
    }
}

pub fn kid_of(s: &dyn Signer) -> Kid {
    s.kid()
}

pub fn refused_with(r: Result<Admitted, Refusal>, code: u64) -> Refusal {
    match r {
        Ok(a) => panic!("expected refusal {code:#x}, was admitted: {:?}", a.peer),
        Err(e) => {
            assert_eq!(e.code, code, "refused for {}", e.reason);
            e
        }
    }
}

#[allow(unused_imports)]
pub use auth::{CLOSE_EXPIRED, CLOSE_REFUSED, CLOSE_REVOKED, CLOSE_SUSPENDED};

/// Design v1.4 row 40 (e): an honest operator's Revocation of its own key
/// that every node deletes, and that later decides again. op1's chain gets
/// a trunk of six statements (`trunk`); the honest tool revokes op1 on top
/// of it (`honest`, `last_good` = the trunk's top). A thief of op1's key
/// then signs `low`, a Revocation of op1 on a fork after the trunk's fourth
/// statement (the lowest), and three heads (`heads`), each on a fork after
/// the trunk's first, second and third statement and climbing two above
/// the trunk's top: their walks join the lowest one's lower than the honest
/// one's, so with them held the cap cuts the honest one and every node
/// deletes it (rows 35 (d), 40 (c, d)). Last the thief signs `lower`, on a
/// fork after the trunk's first statement: now every walk joins the
/// lowest one's at that statement, the honest one's `last_good` sits lowest
/// of the heads, and the thief's first lies on its walk, so the honest one
/// would decide again, held or not. `stmts` are the trunk and the thief's
/// statements below its heads, none of them Revocations.
pub struct OwnAgain {
    pub key: SigningKey,
    pub trunk: Vec<SignedObject>,
    pub stmts: Vec<SignedObject>,
    pub honest: SignedObject,
    pub low: SignedObject,
    pub heads: Vec<SignedObject>,
    pub lower: SignedObject,
}

pub fn own_again(m: &Mesh) -> OwnAgain {
    use mm_admission::object::{Revocation, revoke};
    let o1 = &m.ops["op1"];
    let key = SigningKey::from_seed(&o1.key.to_seed());
    let pending = |chain: &mut Chain, at: u64| {
        mint::pending_admission(
            &key,
            chain,
            m.mesh,
            &m.nodes["n1"].cert,
            T0 + 7 * DAY,
            "sponsored",
            hlc(at),
        )
        .unwrap()
    };
    let own_rev = |chain: &mut Chain, last_good: &SignedObject, at: u64| {
        mint::revoke_chained(
            &key,
            chain,
            m.mesh,
            Revocation {
                subject: key.kid(),
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(last_good.oid()),
                evidence: vec![],
            },
            hlc(at),
        )
        .unwrap()
    };
    let mut c = o1.chain.clone();
    let mut trunk = Vec::new();
    let mut forks = Vec::new();
    for i in 0..6u64 {
        trunk.push(pending(&mut c, T0 + i));
        forks.push(c.clone());
    }
    let honest = own_rev(&mut c, &trunk[5], T0 + DAY);
    let mut lc = forks[3].clone();
    let low = own_rev(&mut lc, &trunk[3], T0 + DAY + 1);
    let mut stmts = trunk.clone();
    let mut heads = Vec::new();
    for (k, fork) in forks.iter().take(3).enumerate() {
        let mut hc = fork.clone();
        let mut top = None;
        // From the trunk's statement k + 1 up to two above its top.
        for j in k..7 {
            let q = pending(&mut hc, T0 + 10 * (k as u64 + 1) + j as u64);
            stmts.push(q.clone());
            top = Some(q);
        }
        heads.push(own_rev(&mut hc, &top.unwrap(), T0 + DAY + 2 + k as u64));
    }
    let mut wc = forks[0].clone();
    let lower = own_rev(&mut wc, &trunk[0], T0 + DAY + 9);
    OwnAgain {
        key,
        trunk,
        stmts,
        honest,
        low,
        heads,
        lower,
    }
}
