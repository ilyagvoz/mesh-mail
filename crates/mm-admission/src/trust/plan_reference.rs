//! The keep plan of §9.1 as it was worked out before it was bounded: kept
//! word for word as the reference that the bounded
//! [`TrustSet::plan_with`] must match. Its cost grows with the square of
//! one operator key's chain (each Endorsement scanned every earlier one of
//! its signer), so it is built only for tests and the `plan-check`
//! feature, never in a node.

use super::*;

impl TrustSet {
    /// [`TrustSet::plan_with`], the way it was before it was bounded.
    pub(super) fn plan_reference<'j>(&'j self, j: &'j Judge<'j>, tau_ms: u64) -> KeepPlan {
        const D: u64 = 86_400_000;
        let view = self.view();
        let l = j.lenient().unwrap_or(j);
        let p = &j.params;
        let is_root = |k: &Kid| view.root_key(k).is_some();
        // Row 35 (d): of one key's Revocations of one subject (a key other
        // than a root key), those that decide.
        let deciding = deciding_revocations(&view);
        // Row 40 (c): those that decide nothing and that nothing kept rests
        // on are kept at no position.
        let free = free_revocations(
            &view,
            &deciding,
            &self.waiting_last_goods(),
            self.longest_chain_run(),
        );
        // Rows 22 and 27 (a): what each node Revocation by an operator that
        // counts, or would but for a missing link or a dispute, relies on.
        let mut pinned: HashSet<Oid> = HashSet::new();
        for r in view.all_revocations() {
            let Body::Revocation(rv) = &r.body else {
                continue;
            };
            if free.contains(&r.oid()) {
                continue;
            }
            if rv.subject_kind != revoke::NODE
                || r.header.signer == rv.subject
                || is_root(&r.header.signer)
                || !l.op_relied(r)
                || j.node_revoked(&rv.subject)
            {
                continue;
            }
            // Only a Revocation with rule K's power pins: one whose signer's
            // NodeCert of the node, earlier in its chain, a quorum vouched
            // for at its date. One that strikes only its signer's own
            // NodeCerts needs no older links: if they go, the hold-back
            // keeps those NodeCerts out.
            let mut vouched = false;
            for c in view
                .node_certs(&rv.subject)
                .into_iter()
                .filter(|c| c.header.signer == r.header.signer)
            {
                if !l.vouches(&rv.subject, c, r) {
                    continue;
                }
                vouched = true;
                pinned.insert(c.oid());
                pinned.extend(l.vouchers_for(&rv.subject, c, r));
                pinned.extend(
                    view.renewal_part(c)
                        .into_iter()
                        .filter(|x| x.header.chain.is_some())
                        .map(Statement::oid),
                );
            }
            if vouched {
                pinned.insert(r.oid());
            }
        }
        // Row 27 (b): for a revoked key, the run is kept only up to the
        // highest `last_good` of the Revocations that decide; one not held
        // (or not the key's own statement) caps at its Revocation's own
        // `cseq` − 1, or not at all for the root's.
        let mut cap: HashMap<Kid, u64> = HashMap::new();
        for key in revoked_operator_keys(&view) {
            let (revs, _) = j.deciding(&key);
            let c = revs
                .iter()
                .filter_map(|r| match &r.body {
                    Body::Revocation(rv) => Some(match rv.last_good.and_then(|lg| view.get(&lg)) {
                        Some(g) if g.header.signer == key && g.header.chain.is_some() => {
                            g.header.chain.map_or(0, |c| c.cseq)
                        }
                        _ if r.header.signer == key => {
                            r.header.chain.map_or(0, |c| c.cseq.saturating_sub(1))
                        }
                        _ => u64::MAX,
                    }),
                    _ => None,
                })
                .max();
            if let Some(c) = c {
                cap.insert(key, c);
            }
        }
        // Each operator key's statements by `cseq`, and its votes.
        let mut by_key: HashMap<Kid, Vec<(u64, Oid)>> = HashMap::new();
        for s in self.index.stmts.values() {
            if let Some(pos) = s.header.chain
                && !is_root(&s.header.signer)
            {
                by_key
                    .entry(s.header.signer)
                    .or_default()
                    .push((pos.cseq, s.oid()));
            }
        }
        for v in by_key.values_mut() {
            v.sort();
        }
        // Row 27 (f): the fork evidence of each key with no counting
        // Revocation, by fork point.
        let mut forks: HashMap<Kid, Vec<(u64, Vec<Oid>)>> = HashMap::new();
        for (key, stmts) in &by_key {
            if !j.operator_revocations(key).is_empty() {
                continue;
            }
            let mut f: Vec<(u64, Vec<Oid>)> = Vec::new();
            for w in stmts.chunk_by(|a, b| a.0 == b.0) {
                if w.len() > 1 {
                    f.push((w[0].0, w.iter().map(|x| x.1).collect()));
                }
            }
            for (cseq, oid) in stmts {
                if let Some(s) = view.get(oid)
                    && let Some(prev) = s.header.chain.and_then(|c| c.cprev)
                    && let Some(ps) = view.get(&prev)
                    && ps.header.signer == *key
                    && ps.header.hlc > s.header.hlc
                {
                    f.push((*cseq, vec![*oid, prev]));
                }
            }
            if !f.is_empty() {
                forks.insert(*key, f);
            }
        }
        // Row 33 (e), settled: the keep rule honours the most any Charter's
        // `quota_window` may be, a fixed 90 days that reads no Charter. A
        // node that keeps by the windows of the Charters it holds would
        // prune links that a Charter reaching it later, dated before the
        // endorsements it judges, still needs.
        let quota_window = MAX_QUOTA_WINDOW;
        // Row 33 (e): each operator key's endorsements, by `cseq`, with
        // their `hlc`.
        let mut endorsements_by: HashMap<Kid, Vec<(u64, u64, Oid)>> = HashMap::new();
        for s in self.index.stmts.values() {
            if let (Body::Endorsement(_), Some(pos)) = (&s.body, s.header.chain)
                && !is_root(&s.header.signer)
            {
                endorsements_by.entry(s.header.signer).or_default().push((
                    pos.cseq,
                    s.header.hlc_ms(),
                    s.oid(),
                ));
            }
        }
        let window = p.node_cert_max_life.saturating_add(365 * D);
        // Row 35 (a): a PendingAdmission lives in its own right only when
        // its signer holds an OperatorCert with right 4.
        let sponsor = |k: &Kid| {
            view.op_certs(k).into_iter().any(
                |c| matches!(&c.body, Body::OperatorCert(o) if o.rights & rights::SPONSOR != 0),
            )
        };
        let mut live: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        let add = |o: Oid, live: &mut HashSet<Oid>, queue: &mut VecDeque<Oid>| {
            if live.insert(o) {
                queue.push_back(o);
            }
        };
        // Live in their own right.
        for s in self.index.stmts.values() {
            let h = s.header.hlc_ms();
            let own = match &s.body {
                _ if s.header.chain.is_some() && is_root(&s.header.signer) => true,
                // Row 33 (g): except one the root's walks exclude, once a
                // root Revocation of its signer counts; row 35 (d): of a key
                // other than a root key, only one that decides.
                Body::Revocation(_) => {
                    !j.released_by_root(s)
                        && (is_root(&s.header.signer) || deciding.contains(&s.oid()))
                }
                // Row 35 (a): only while anchored, and to the end of the
                // life it may claim.
                Body::NodeCert(n) => {
                    view.anchored(&s.oid())
                        && tau_ms
                            <= n.not_after
                                .min(n.not_before.saturating_add(p.node_cert_max_life))
                                .saturating_add(365 * D)
                }
                Body::Endorsement(e) => match view.get(&e.subject).map(|c| &c.body) {
                    // Live with its NodeCert, below.
                    Some(Body::NodeCert(_)) => false,
                    // A succession endorsement, while its proposal is held.
                    Some(_) => true,
                    // Stored as a link before its NodeCert: 7 days (from its
                    // `hlc`; the store does not know when it arrived, and
                    // the node's own 7-day timer may run later).
                    None => tau_ms <= h.saturating_add(7 * D),
                },
                Body::SuspensionVote(_) => {
                    tau_ms <= h.saturating_add(p.suspension_period).saturating_add(30 * D)
                }
                Body::PendingAdmission(pa) => {
                    sponsor(&s.header.signer)
                        && tau_ms
                            <= pa
                                .expires
                                .min(h.saturating_add(crate::object::PENDING_ADMISSION_MAX_LIFE))
                }
                _ => false,
            };
            if own || pinned.contains(&s.oid()) {
                add(s.oid(), &mut live, &mut queue);
            }
        }
        // Row 33 (f): each node Revocation by an operator key, by key and
        // `cseq`; not one every root walk proves off, which is no link (g).
        let operator_node_revs: Vec<(Kid, u64, Kid)> = view
            .all_revocations()
            .into_iter()
            .filter_map(|r| match (&r.body, r.header.chain) {
                (Body::Revocation(rv), Some(pos))
                    if rv.subject_kind == revoke::NODE
                        && r.header.signer != rv.subject
                        && !is_root(&r.header.signer)
                        && !free.contains(&r.oid())
                        && !j.off_every_root_walk(r) =>
                {
                    Some((r.header.signer, pos.cseq, rv.subject))
                }
                _ => None,
            })
            .collect();
        let mut from: HashMap<Kid, u64> = HashMap::new();
        loop {
            while let Some(oid) = queue.pop_front() {
                let Some(s) = view.get(&oid) else { continue };
                match &s.body {
                    Body::NodeCert(n) => {
                        // Its endorsements live with it.
                        for e in view.endorsements(&oid) {
                            add(e.oid(), &mut live, &mut queue);
                        }
                        // Row 25 (a): the NodeCert it renews.
                        if let Some(prev) = n.renews
                            && matches!(view.get(&prev).map(|x| &x.body),
                            Some(Body::NodeCert(o)) if o.node_pk == n.node_pk)
                        {
                            add(prev, &mut live, &mut queue);
                        }
                    }
                    Body::Endorsement(e) => {
                        // Row 27 (f): a kind-2 endorsement keeps its NodeCert,
                        // so it is never listed again for the quota.
                        if e.kind == endorse_kind::RENEW
                            && matches!(
                                view.get(&e.subject).map(|x| &x.body),
                                Some(Body::NodeCert(_))
                            )
                        {
                            add(e.subject, &mut live, &mut queue);
                        }
                        // Row 33 (e): the earlier endorsements of its signer
                        // that its quota counts stay, as links, so pruning
                        // never changes the endorsement quota.
                        if let Some(pos) = s.header.chain
                            && let Some(earlier) = endorsements_by.get(&s.header.signer)
                        {
                            let h = s.header.hlc_ms();
                            for (c, eh, o) in earlier {
                                if *c < pos.cseq && eh.saturating_add(quota_window) > h {
                                    add(*o, &mut live, &mut queue);
                                }
                            }
                        }
                    }
                    // Row 35 (d): a live Revocation of an operator key keeps
                    // its `last_good`, so what decides stays decided when
                    // the keep rule drops a Revocation that `last_good`
                    // names among those that decide nothing.
                    Body::Revocation(rv) if rv.subject_kind == revoke::OPERATOR => {
                        if let Some(lg) = rv.last_good
                            && view.get(&lg).is_some()
                        {
                            add(lg, &mut live, &mut queue);
                        }
                    }
                    // Row 27 (f): earlier votes of its signer that its quota
                    // counts.
                    Body::SuspensionVote(_) => {
                        if let Some(pos) = s.header.chain {
                            let h = s.header.hlc_ms();
                            for v in view.chain(&s.header.signer) {
                                if matches!(v.body, Body::SuspensionVote(_))
                                    && v.header.signer == s.header.signer
                                    && v.header.chain.is_some_and(|c| c.cseq < pos.cseq)
                                    && v.header.hlc_ms().saturating_add(SUSPEND_QUOTA_WINDOW) > h
                                {
                                    add(v.oid(), &mut live, &mut queue);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                let Some(pos) = s.header.chain else { continue };
                let key = s.header.signer;
                if is_root(&key) {
                    continue;
                }
                // Row 27 (f): a fork's evidence while the key keeps a statement
                // at or above the fork point.
                if let Some(f) = forks.get(&key) {
                    for (at, members) in f {
                        if pos.cseq >= *at {
                            for m in members.iter().filter(|m| !free.contains(*m)) {
                                add(*m, &mut live, &mut queue);
                            }
                        }
                    }
                }
                // The run above a statement that keeps it (row 23).
                let keeps_run =
                    pinned.contains(&oid) || tau_ms <= s.header.hlc_ms().saturating_add(window);
                let old = from.get(&key).copied().unwrap_or(u64::MAX);
                if keeps_run && pos.cseq < old {
                    from.insert(key, pos.cseq);
                    let top = old.min(cap.get(&key).copied().unwrap_or(u64::MAX));
                    if let Some(stmts) = by_key.get(&key) {
                        let first = stmts.partition_point(|(c, _)| *c <= pos.cseq);
                        for (c, o) in &stmts[first..] {
                            if *c > top {
                                break;
                            }
                            // Row 33 (g): a Revocation that every root walk
                            // proves off is not live, not even as a link of
                            // the run, though it sits at a kept position (a
                            // thief's fork below the root's `last_good`).
                            // One on any root walk stays: that walk needs it.
                            if view.get(o).is_some_and(|x| j.off_every_root_walk(x)) {
                                continue;
                            }
                            // Row 40 (c): nor one that decides nothing and
                            // that nothing kept rests on.
                            if free.contains(o) {
                                continue;
                            }
                            add(*o, &mut live, &mut queue);
                        }
                    }
                }
            }
            // Row 33 (f): a node Revocation by an operator that is kept as a
            // link of a kept run keeps a NodeCert of its node that its
            // signer signed, so that every node can verify that link. One
            // is enough (any such NodeCert resolves the signer): the one
            // its signer's chain does not exclude, lowest in that chain,
            // so a thief of a retired key cannot make nodes keep every
            // NodeCert it signs naming such a node.
            for (key, cseq, node) in &operator_node_revs {
                let in_run = from.get(key).is_some_and(|f| f < cseq)
                    && *cseq <= cap.get(key).copied().unwrap_or(u64::MAX);
                if !in_run {
                    continue;
                }
                let resolver = view
                    .node_certs(node)
                    .into_iter()
                    .filter(|c| c.header.signer == *key)
                    .min_by_key(|c| {
                        (
                            j.op_chain(c) == ChainVerdict::Excluded,
                            c.header.chain.map_or(u64::MAX, |p| p.cseq),
                            c.oid(),
                        )
                    });
                if let Some(c) = resolver {
                    add(c.oid(), &mut live, &mut queue);
                }
            }
            if queue.is_empty() {
                break;
            }
        }
        KeepPlan { live, from, cap }
    }
}

/// The bounded keep plan against its reference, on meshes with long,
/// forked and revoked operator chains.
#[cfg(test)]
#[path = "../../tests/common/mod.rs"]
pub(super) mod common;

#[cfg(test)]
mod tests {
    use super::common::{DAY, Mesh, T0, hlc};
    use super::*;
    use crate::mint;
    use crate::object::{Revocation, SuspensionVote};
    use crate::sig::{Signer, SigningKey};

    /// A small, seeded xorshift: the scenarios only need to vary.
    struct Dice(u64);
    impl Dice {
        fn roll(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n.max(1)
        }
    }

    /// What one scenario built, for the check that it tried what it should.
    #[derive(Default, Debug)]
    struct Tally {
        held: usize,
        live: usize,
        runs: usize,
        caps: usize,
    }

    /// A mesh where op1 and op2 sign long chains of NodeCerts (new nodes,
    /// and more of the same node), Endorsements, SuspensionVotes and node
    /// Revocations, dated with small steps, jumps of months past the quota
    /// windows, and steps back (forks by `hlc`), with forks at one `cseq`;
    /// op2 revokes itself, sometimes more than once and at made-up
    /// `last_good`s, and in some the root revokes op2. Some statements
    /// never arrive (missing links), and the rest arrive in shuffled order.
    fn scenario(seed: u64) -> TrustSet {
        let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut m = Mesh::new(9_000 + seed);
        m.backdating = true;
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        let mesh = m.mesh;
        let mut objs: Vec<SignedObject> = Vec::new();
        let mut certs: Vec<SignedObject> = Vec::new();
        let mut node_keys: Vec<SigningKey> = Vec::new();
        let mut own: HashMap<&str, Vec<Oid>> = HashMap::new();
        let mut snapshots: HashMap<&str, Vec<mint::Chain>> = HashMap::new();
        let mut ms = T0 - 700 * DAY;
        let steps = 60 + d.roll(140);
        for i in 0..steps {
            let op = if d.roll(3) == 0 { "op1" } else { "op2" };
            ms = match d.roll(14) {
                0 => ms + (90 + d.roll(120)) * DAY,
                1 => ms.saturating_sub(d.roll(40) * DAY),
                // To the edge of a quota window.
                2 => ms + 90 * DAY,
                3 => ms + 30 * DAY,
                _ => ms + d.roll(3 * DAY),
            };
            ms = ms.min(T0 + 30 * DAY);
            let at = hlc(ms);
            if d.roll(6) == 0 {
                snapshots
                    .entry(op)
                    .or_default()
                    .push(m.ops[op].chain.clone());
            }
            let kid = m.ops[op].key.kid();
            let obj = match d.roll(11) {
                0..=2 => {
                    // Another NodeCert of a node already certified, or a
                    // new node.
                    if node_keys.is_empty() || d.roll(4) != 0 {
                        node_keys.push(SigningKey::generate(&mut m.rng));
                    }
                    let k = if d.roll(2) == 0 {
                        node_keys.len() - 1
                    } else {
                        d.roll(node_keys.len() as u64) as usize
                    };
                    let from = ms.saturating_sub(DAY);
                    let c =
                        m.cert_for(&node_keys[k], "x", op, (from, from + d.roll(400) * DAY), at);
                    certs.push(c.clone());
                    c
                }
                3..=5 if !certs.is_empty() => {
                    let c = certs[d.roll(certs.len() as u64) as usize].clone();
                    m.endorse(op, &c, at)
                }
                6 => {
                    let o = m.ops.get_mut(op).unwrap();
                    o.chain.last_hlc = 0;
                    let subject = if node_keys.is_empty() || d.roll(3) == 0 {
                        m.nodes["n1"].key.kid()
                    } else {
                        node_keys[d.roll(node_keys.len() as u64) as usize].kid()
                    };
                    mint::suspension_vote(
                        &o.key,
                        &mut o.chain,
                        mesh,
                        SuspensionVote {
                            subject,
                            subject_kind: revoke::NODE,
                            reason: 2,
                            evidence: vec![],
                            note: String::new(),
                        },
                        at,
                    )
                    .unwrap()
                }
                7 if !node_keys.is_empty() => {
                    let subject = node_keys[d.roll(node_keys.len() as u64) as usize].kid();
                    let o = m.ops.get_mut(op).unwrap();
                    o.chain.last_hlc = 0;
                    mint::revoke_chained(
                        &o.key,
                        &mut o.chain,
                        mesh,
                        Revocation {
                            subject,
                            subject_kind: revoke::NODE,
                            reason: revoke::COMPROMISE,
                            effective: ms,
                            last_good: None,
                            evidence: vec![],
                        },
                        at,
                    )
                    .unwrap()
                }
                // A fork: a statement at a `cseq` the key already used.
                8 if snapshots.get(op).is_some_and(|s| !s.is_empty()) && !certs.is_empty() => {
                    let s = snapshots.get_mut(op).unwrap();
                    let mut chain = s.remove(d.roll(s.len() as u64) as usize);
                    chain.last_hlc = 0;
                    let o = &m.ops[op];
                    if d.roll(2) == 0 && !node_keys.is_empty() {
                        let subject = node_keys[d.roll(node_keys.len() as u64) as usize].kid();
                        mint::revoke_chained(
                            &o.key,
                            &mut chain,
                            mesh,
                            Revocation {
                                subject,
                                subject_kind: revoke::NODE,
                                reason: revoke::COMPROMISE,
                                effective: ms,
                                last_good: None,
                                evidence: vec![],
                            },
                            at,
                        )
                        .unwrap()
                    } else {
                        let c = certs[d.roll(certs.len() as u64) as usize].clone();
                        mint::endorse(&o.key, &mut chain, mesh, &c, 3, at).unwrap()
                    }
                }
                // op2 revokes itself, at one of its statements or a
                // made-up one.
                9 if op == "op2" && d.roll(3) == 0 => {
                    let lg = match own.get(op) {
                        Some(v) if !v.is_empty() && d.roll(4) != 0 => {
                            v[d.roll(v.len() as u64) as usize]
                        }
                        _ => Oid([d.roll(255) as u8 + 1; 32]),
                    };
                    let o = m.ops.get_mut(op).unwrap();
                    o.chain.last_hlc = 0;
                    mint::revoke_chained(
                        &o.key,
                        &mut o.chain,
                        mesh,
                        Revocation {
                            subject: kid,
                            subject_kind: revoke::OPERATOR,
                            reason: revoke::COMPROMISE,
                            effective: ms,
                            last_good: Some(lg),
                            evidence: vec![],
                        },
                        at,
                    )
                    .unwrap()
                }
                _ if !certs.is_empty() => {
                    let c = certs[d.roll(certs.len() as u64) as usize].clone();
                    m.endorse(op, &c, at)
                }
                _ => continue,
            };
            own.entry(op).or_default().push(obj.oid());
            objs.push(obj);
            // The root revokes op2 at one of its statements.
            if i + 1 == steps
                && seed.is_multiple_of(3)
                && let Some(v) = own.get("op2").filter(|v| !v.is_empty())
            {
                let lg = v[d.roll(v.len() as u64) as usize];
                let signer = m.root.signer(&[1, 2, 3]).unwrap();
                m.root_chain.last_hlc = 0;
                objs.push(
                    mint::revoke_chained(
                        &signer,
                        &mut m.root_chain,
                        mesh,
                        Revocation {
                            subject: m.ops["op2"].key.kid(),
                            subject_kind: revoke::OPERATOR,
                            reason: revoke::COMPROMISE,
                            effective: ms,
                            last_good: Some(lg),
                            evidence: vec![],
                        },
                        at,
                    )
                    .unwrap(),
                );
            }
        }
        // Shuffled, and some never arrive.
        for i in (1..objs.len()).rev() {
            objs.swap(i, d.roll(i as u64 + 1) as usize);
        }
        for o in objs {
            if d.roll(20) != 0 {
                let _ = t.insert(o);
            }
        }
        t
    }

    fn compare(t: &TrustSet, tally: &mut Tally) {
        tally.held += t.len();
        for tau in [
            T0 - 400 * DAY,
            T0 - 100 * DAY,
            T0,
            T0 + 120 * DAY,
            T0 + 500 * DAY,
            T0 + 900 * DAY,
            T0 + 3000 * DAY,
        ] {
            // As every caller builds it: on a synced judge.
            let j = t.judge(tau, ClockState::Synced);
            let new = t.plan_with(&j, tau);
            let old = t.plan_reference(&j, tau);
            assert!(
                new == old,
                "keep plans differ at {tau}: {} live vs {} in the reference",
                new.live.len(),
                old.live.len()
            );
            tally.live += new.live.len();
            tally.runs += new.from.len();
            tally.caps += new.cap.len();
        }
    }

    /// The bounded keep plan keeps exactly what the reference keeps, with
    /// the same runs and caps, on 40 seeded meshes, at times from before
    /// the chains to years after.
    #[test]
    fn the_bounded_keep_plan_matches_its_reference() {
        // The meshes are independent of each other, and the reference's
        // cost (the square of a chain) makes them the crate's longest
        // test: they are spread over the machine's cores, each seed
        // built and compared as it would be one after another.
        const SEEDS: u64 = 40;
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get().min(8)) as u64;
        let tally = std::thread::scope(|s| {
            let parts: Vec<_> = (0..workers)
                .map(|w| {
                    s.spawn(move || {
                        let mut tally = Tally::default();
                        for seed in (w..SEEDS).step_by(workers as usize) {
                            let t = scenario(seed);
                            compare(&t, &mut tally);
                        }
                        tally
                    })
                })
                .collect();
            parts
                .into_iter()
                .map(|p| p.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .fold(Tally::default(), |mut all, t| {
                    all.held += t.held;
                    all.live += t.live;
                    all.runs += t.runs;
                    all.caps += t.caps;
                    all
                })
        });
        // The scenarios reach what they are for: stored chains, live
        // runs, and revoked keys with caps.
        assert!(tally.held > 40 * 50, "{tally:?}");
        assert!(
            tally.live > 0 && tally.runs > 0 && tally.caps > 0,
            "{tally:?}"
        );
    }

    /// A node Revocation at the very `cseq` the run is kept from (a fork:
    /// the live vote there keeps the run above it) is not in the run, so
    /// it keeps no NodeCert of its node; one above `from` is, and keeps
    /// its node's NodeCert by the same key, lowest in the chain (row 33
    /// (f)).
    #[test]
    fn only_a_node_revocation_above_the_runs_floor_keeps_a_resolver() {
        let mut m = Mesh::new(9_500);
        let mesh = m.mesh;
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        // Years on, when op2's genesis statements keep nothing.
        let tau = T0 + 1000 * DAY;
        let revoke = |subject: &SigningKey| Revocation {
            subject: subject.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: tau,
            last_good: None,
            evidence: vec![],
        };
        // NodeCerts of two nodes, long expired and never endorsed.
        let (a, b) = (
            SigningKey::generate(&mut m.rng),
            SigningKey::generate(&mut m.rng),
        );
        let cert_a = m.cert_for(&a, "a", "op2", (T0 - DAY, T0 + DAY), hlc(T0));
        let cert_b = m.cert_for(&b, "b", "op2", (T0 - DAY, T0 + DAY), hlc(T0));
        let after_certs = m.ops["op2"].chain.clone();
        // Next, a live vote, which keeps the run above it.
        let o = m.ops.get_mut("op2").unwrap();
        let vote = mint::suspension_vote(
            &o.key,
            &mut o.chain,
            mesh,
            SuspensionVote {
                subject: m.nodes["n1"].key.kid(),
                subject_kind: revoke::NODE,
                reason: 2,
                evidence: vec![],
                note: String::new(),
            },
            hlc(tau),
        )
        .unwrap();
        // Above it, a Revocation of node b: in the run.
        let rev_b = mint::revoke_chained(&o.key, &mut o.chain, mesh, revoke(&b), hlc(tau)).unwrap();
        // At the vote's own `cseq`, a Revocation of node a: not in it.
        let mut fork = after_certs;
        let rev_a = mint::revoke_chained(&o.key, &mut fork, mesh, revoke(&a), hlc(tau)).unwrap();
        for obj in [&cert_a, &cert_b, &vote, &rev_a, &rev_b] {
            assert!(t.insert(obj.clone()).unwrap().is_stored());
        }
        let j = t.judge(tau, ClockState::Synced);
        let plan = t.plan_with(&j, tau);
        assert!(plan == t.plan_reference(&j, tau));
        let op2 = m.ops["op2"].key.kid();
        let at = Statement::parse(vote.clone(), Some(&mesh))
            .unwrap()
            .header
            .chain
            .unwrap()
            .cseq;
        assert_eq!(plan.from.get(&op2), Some(&at));
        for o in [&vote, &rev_a, &rev_b] {
            assert!(plan.live.contains(&o.oid()));
        }
        assert!(plan.live.contains(&cert_b.oid()), "rev_b's resolver");
        assert!(
            !plan.live.contains(&cert_a.oid()),
            "rev_a is not in the run"
        );
    }
}
