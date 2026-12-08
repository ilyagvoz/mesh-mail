//! Row 40 (c)'s sweep, kept in step with what changed.
//!
//! The sweep deletes every held Revocation, by a key other than a root
//! key, that row 35 (d) keeps in no group and that nothing kept rests on
//! ([`free_revocations`]). Worked out whole, it reads every held
//! Revocation, and it runs after each one a peer sends: a thief of one
//! operator key who sends thousands of node Revocations would have a node
//! read all it holds for each of them, so storing them cost their square.
//!
//! So a node keeps, between sweeps, what each group decides
//! ([`deciding_of_group`]) and what each key's walks keep, and notes in
//! [`Dirt`] what changed: a statement added or deleted, a NodeCert of a
//! subject, a branch recorded, a `last_good` that starts or stops waiting.
//! A sweep then works out again only the groups and walks those changes
//! reach, and judges only the Revocations whose standing they can move.
//! What a sweep left held was kept, and stays so until something it rests
//! on changes, which marks it; so the Revocations it deletes are exactly
//! those the whole sweep deletes. [`TrustSet::sweep_reference`], the whole
//! sweep word for word, checks that on every sweep in tests and under the
//! `plan-check` feature.

use super::*;

/// Row 35 (d): one key's Revocations of one subject, of one kind: signer,
/// subject, `subject_kind`.
pub(super) type GroupKey = (Kid, Kid, u64);

fn group_key(s: &Statement) -> Option<GroupKey> {
    match &s.body {
        Body::Revocation(r) => Some((s.header.signer, r.subject, r.subject_kind)),
        _ => None,
    }
}

/// An operator key's Revocation of itself, with its `last_good`.
fn own_last_good(s: &Statement) -> Option<Oid> {
    match &s.body {
        Body::Revocation(r)
            if r.subject_kind == revoke::OPERATOR && r.subject == s.header.signer =>
        {
            r.last_good
        }
        _ => None,
    }
}

/// What changed in an index since the last sweep, as the sweep needs it.
/// Past [`Dirt::bound`] entries it gives up the detail and asks for a whole
/// sweep, so it never holds more than a share of what the index does.
#[derive(Clone, Debug, Default)]
pub(super) struct Dirt {
    /// Everything: a Charter came (root keys, `max_chain_run`), or too
    /// much changed to note one by one.
    all: bool,
    /// Groups whose members changed.
    groups: HashSet<GroupKey>,
    /// Keys a `last_good` of whose Revocations came or went: their own
    /// Revocations of themselves are judged again, and their walks walked
    /// again.
    keys: HashSet<Kid>,
    /// Statements that came or went: a walk the sweep watches that passes
    /// or ends at one is walked again ([`Cache::watch`]).
    touched: HashSet<Oid>,
    /// Subjects a NodeCert came for: their groups are judged again.
    subjects: HashSet<Kid>,
    /// Statements whose keeping is to be judged again.
    oids: HashSet<Oid>,
    /// Statements that went, with their signers: a walk that passed one
    /// is walked again, with every walk of its key.
    gone: HashMap<Oid, Kid>,
}

impl Dirt {
    fn len(&self) -> usize {
        self.groups.len()
            + self.keys.len()
            + self.touched.len()
            + self.subjects.len()
            + self.oids.len()
            + self.gone.len()
    }

    /// Past this many entries (a quarter of what the index holds, at least
    /// 4096) the next sweep is whole: as cheap per change as the detail.
    fn bound(&mut self, held: usize) {
        if !self.all && self.len() > (held / 4).max(4096) {
            *self = Dirt {
                all: true,
                ..Dirt::default()
            };
        }
    }
}

impl Index {
    /// Notes, for the sweep, that `oid` was just added to this index.
    pub(super) fn note_added(&mut self, oid: &Oid) {
        if let Some(s) = self.stmts.get(oid).cloned() {
            self.note_change(&s, true);
        }
    }

    /// Notes, for the sweep, that `oid`, still held, is about to go.
    pub(super) fn note_removed(&mut self, oid: &Oid) {
        if let Some(s) = self.stmts.get(oid).cloned() {
            self.note_change(&s, false);
        }
    }

    /// Notes that a Revocation of `key` by itself has its branch recorded
    /// ([`Index::branch`]).
    pub(super) fn note_branch(&mut self, key: &Kid) {
        if !self.dirt.all {
            self.dirt.groups.insert((*key, *key, revoke::OPERATOR));
        }
    }

    /// Notes that what waits for `key` changed: a `last_good` waited for
    /// is kept (row 40 (c)).
    pub(super) fn note_wait(&mut self, key: &WaitKey) {
        if let (WaitKey::Link(o), false) = (key, self.dirt.all) {
            self.dirt.oids.insert(*o);
            self.dirt.bound(self.stmts.len());
        }
    }

    fn note_change(&mut self, s: &Statement, added: bool) {
        let oid = s.oid();
        // The reverse index is kept whatever the dirt.
        if let Body::Revocation(r) = &s.body
            && let Some(lg) = r.last_good
        {
            if added {
                self.lg_refs.entry(lg).or_default().insert(oid);
            } else if let Some(v) = self.lg_refs.get_mut(&lg) {
                v.remove(&oid);
                if v.is_empty() {
                    self.lg_refs.remove(&lg);
                }
            }
        }
        if self.dirt.all {
            return;
        }
        // A walk may pass `oid` or end at it; one starts from it if it is a
        // `last_good`.
        self.dirt.touched.insert(oid);
        if !added {
            self.dirt.gone.insert(oid, s.header.signer);
        }
        if let Some(refs) = self.lg_refs.get(&oid) {
            for r in refs {
                if let Some(Body::Revocation(rv)) = self.stmts.get(r).map(|x| &x.body)
                    && rv.subject_kind == revoke::OPERATOR
                {
                    self.dirt.keys.insert(rv.subject);
                }
            }
        }
        match &s.body {
            Body::Revocation(r) => {
                self.dirt
                    .groups
                    .insert((s.header.signer, r.subject, r.subject_kind));
                self.dirt.oids.insert(oid);
                self.dirt.oids.extend(r.last_good);
                // Whether or not it decides, the key it revokes is worked
                // out again: so one that goes while deciding, were any
                // path ever to delete such a one, leaves no walk behind.
                if r.subject_kind == revoke::OPERATOR {
                    self.dirt.keys.insert(r.subject);
                }
            }
            Body::NodeCert(n) => {
                self.dirt.subjects.insert(n.node_id());
            }
            Body::Charter(_) => self.dirt.all = true,
            _ => {}
        }
        self.dirt.bound(self.stmts.len());
    }
}

/// One walk down a key's chain that row 40 (c) keeps ([`walk_down`]): the
/// key, the `last_good` it starts from, and how far it goes (none for a
/// root key's).
type RunKey = (Kid, Oid, Option<u64>);

/// Where one such walk stands, as last walked: so many statements, of so
/// many bytes, the last at `cseq` `last`, stopped at link `end`. Only its
/// length is kept, not what it passes: walks from many `last_good`s down
/// one chain pass mostly the same statements, and what they pass is found
/// again from the `last_good` down the `cprev` links, which no statement
/// that comes moves.
#[derive(Clone, Copy, Debug)]
struct Run {
    len: u64,
    bytes: u64,
    last: Option<u64>,
    end: Option<Oid>,
}

/// What the sweep keeps between runs: what each group decides, and what
/// each key's walks keep, as of the last sweep.
#[derive(Clone, Debug, Default)]
pub(super) struct Cache {
    /// Set once a whole sweep filled it.
    ready: bool,
    /// What each group with any member deciding decides.
    groups: HashMap<GroupKey, Vec<Oid>>,
    /// The same, all together.
    deciding: HashSet<Oid>,
    /// Per revoked operator key, the statements of it on the walks down
    /// from the `last_good`s of its Revocations by a root key or deciding
    /// ([`walk_down`]), each with how many of those walks pass it.
    walks: HashMap<Kid, HashMap<Oid, u32>>,
    /// Each of those walks.
    runs: HashMap<RunKey, Run>,
    /// Per key, its walks in [`Self::runs`].
    key_runs: HashMap<Kid, HashSet<RunKey>>,
    /// The walks in [`Self::runs`] that stopped at each link: one that
    /// comes carries them on.
    ends: HashMap<Oid, Vec<RunKey>>,
    /// Where the walks that `deciding_and_open` read for a key's own
    /// Revocations of itself could change: a statement on one, or the link
    /// it stopped at. Only the statements that come or go are noted
    /// ([`Dirt::touched`]), and one that comes is on no walk read before
    /// it but as the link that walk stopped at; so the key's group is
    /// judged again only when one of its walks changes, not on every
    /// statement its chain grows by.
    watch: HashMap<Oid, Vec<Kid>>,
    /// The same, per key.
    watched: HashMap<Kid, Vec<Oid>>,
}

/// [`walk_down`] from `next`, or carried on from where `run` stopped: the
/// statements it passes now, and where it then stands.
fn walk_on(
    view: &View<'_>,
    key: &Kid,
    next: Option<Oid>,
    mut run: Run,
    limit: Option<u64>,
) -> (Vec<Oid>, Run) {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut next = next;
    while let Some(o) = next {
        let Some(cur) = view.get(&o) else { break };
        if cur.header.signer != *key || !seen.insert(o) {
            break;
        }
        let Some(pos) = cur.header.chain else { break };
        // A jump in `cseq` ends it, as it ends [`walk`].
        if run.last.is_some_and(|c| c.saturating_sub(1) != pos.cseq) {
            break;
        }
        if let Some(n) = limit
            && (run.len >= n || run.bytes >= MAX_CHAIN_RUN_BYTES)
        {
            break;
        }
        out.push(o);
        run.len += 1;
        run.bytes = run.bytes.saturating_add(cur.obj.body().len() as u64);
        run.last = Some(pos.cseq);
        next = pos.cprev;
    }
    // Where it stopped: the `cprev` of its last statement, or where it
    // started.
    run.end = next;
    (out, run)
}

/// What walk `run` from `lg` passes: `len` statements down the `cprev`
/// links, all still held.
fn replay(view: &View<'_>, lg: Oid, run: &Run) -> Vec<Oid> {
    let mut out = Vec::new();
    let mut next = Some(lg);
    while (out.len() as u64) < run.len {
        let Some(o) = next else { break };
        out.push(o);
        next = view
            .get(&o)
            .and_then(|s| s.header.chain)
            .and_then(|c| c.cprev);
    }
    out
}

/// Adds `item` under each of `oids` in `map`.
fn watch_add<T: Copy>(map: &mut HashMap<Oid, Vec<T>>, oids: &[Oid], item: T) {
    for o in oids {
        map.entry(*o).or_default().push(item);
    }
}

/// Takes `item` from under each of `oids` in `map`.
fn watch_drop<T: Copy + PartialEq>(map: &mut HashMap<Oid, Vec<T>>, oids: &[Oid], item: T) {
    for o in oids {
        if let Some(v) = map.get_mut(o) {
            if let Some(i) = v.iter().position(|k| *k == item) {
                v.swap_remove(i);
            }
            if v.is_empty() {
                map.remove(o);
            }
        }
    }
}

impl Cache {
    /// Records what key `key`'s own group was worked out from
    /// ([`Self::watch`]).
    fn set_watch(&mut self, key: Kid, mut oids: Vec<Oid>) {
        oids.sort();
        oids.dedup();
        let old = self.watched.remove(&key).unwrap_or_default();
        watch_drop(&mut self.watch, &old, key);
        watch_add(&mut self.watch, &oids, key);
        if !oids.is_empty() {
            self.watched.insert(key, oids);
        }
    }

    /// Brings the cache up to date with `dirt`; the held Revocations whose
    /// keeping is to be judged again.
    fn update(&mut self, view: &View<'_>, dirt: Dirt, max_run: u64) -> HashSet<Oid> {
        let mut judge = dirt.oids;
        let mut walks = HashSet::new();
        let mut stale = HashSet::new();
        let mut rebuild = HashSet::new();
        let mut groups = dirt.groups;
        if dirt.all || !self.ready {
            *self = Cache {
                ready: true,
                ..Cache::default()
            };
            let all = view.all_revocations();
            judge = all.iter().map(|s| s.oid()).collect();
            groups = all.iter().filter_map(|s| group_key(s)).collect();
            walks = all
                .iter()
                .filter_map(|s| match &s.body {
                    Body::Revocation(r) if r.subject_kind == revoke::OPERATOR => Some(r.subject),
                    _ => None,
                })
                .collect();
        } else {
            for subject in &dirt.subjects {
                groups.extend(view.revocations(subject).into_iter().filter_map(group_key));
            }
            let mut keys = dirt.keys;
            for o in &dirt.touched {
                keys.extend(self.watch.get(o).into_iter().flatten());
                for rk in self.ends.get(o).into_iter().flatten() {
                    stale.insert(*rk);
                    walks.insert(rk.0);
                }
            }
            // A statement gone from a walk: every walk of its key is
            // walked again whole.
            for (o, key) in &dirt.gone {
                if self.walks.get(key).is_some_and(|w| w.contains_key(o)) {
                    rebuild.insert(*key);
                    walks.insert(*key);
                }
            }
            for k in &keys {
                groups.insert((*k, *k, revoke::OPERATOR));
            }
            walks.extend(keys);
        }
        for g in groups {
            self.regroup(view, g, &mut judge, &mut walks);
        }
        for k in walks {
            let whole = rebuild.contains(&k);
            self.rewalk(view, k, max_run, &stale, whole, &mut judge);
        }
        // The `last_good` of a key's Revocation of itself is kept while
        // that one is: judged again with it, and so on down.
        let mut next: Vec<Oid> = judge.iter().copied().collect();
        while let Some(o) = next.pop() {
            if let Some(lg) = view.get(&o).and_then(own_last_good)
                && judge.insert(lg)
            {
                next.push(lg);
            }
        }
        judge
    }

    /// Works out again what group `g` decides; marks each Revocation whose
    /// standing moved, its `last_good`, and the key it revokes.
    fn regroup(
        &mut self,
        view: &View<'_>,
        g: GroupKey,
        judge: &mut HashSet<Oid>,
        walks: &mut HashSet<Kid>,
    ) {
        let (signer, subject, kind) = g;
        let new: HashSet<Oid> = if view.root_key(&signer).is_some() {
            // A root key's decide in no group; what they walk is kept.
            if kind == revoke::OPERATOR {
                walks.insert(subject);
            }
            HashSet::new()
        } else {
            let mut members: Vec<&Statement> = view
                .revocations(&subject)
                .into_iter()
                .filter(|x| {
                    x.header.signer == signer
                        && matches!(&x.body, Body::Revocation(r) if r.subject_kind == kind)
                })
                .collect();
            members.sort_by_key(|s| s.oid());
            let (keep, _, read) = deciding_open_walks(view, &members);
            if signer == subject && kind == revoke::OPERATOR {
                // The walks `deciding_and_open` read: from each `last_good`
                // that places one of the key's Revocations of itself.
                let mut on = Vec::new();
                for (lg, w) in read {
                    on.push(lg);
                    on.extend(w.run);
                    match w.end {
                        WalkEnd::Complete => {}
                        WalkEnd::Missing(_, o)
                        | WalkEnd::Foreign(_, o)
                        | WalkEnd::NoHead(o)
                        | WalkEnd::ForeignHead(o) => on.push(o),
                    }
                }
                self.set_watch(signer, on);
            }
            keep
        };
        let old = self.groups.remove(&g).unwrap_or_default();
        let mut moved = |o: &Oid| {
            judge.insert(*o);
            if let Some(Body::Revocation(r)) = view.get(o).map(|s| &s.body) {
                judge.extend(r.last_good);
                if r.subject_kind == revoke::OPERATOR {
                    walks.insert(r.subject);
                }
            }
        };
        for o in old.iter().filter(|o| !new.contains(*o)) {
            self.deciding.remove(o);
            moved(o);
        }
        for o in new.iter().filter(|o| old.binary_search(o).is_err()) {
            self.deciding.insert(*o);
            moved(o);
        }
        if !new.is_empty() {
            let mut v: Vec<Oid> = new.into_iter().collect();
            v.sort();
            self.groups.insert(g, v);
        }
    }

    /// Works out again which walks down `key`'s chain row 40 (c) keeps;
    /// starts those new, carries on those `stale` (the link they stopped
    /// at came), or, if `whole`, walks them all again; marks every
    /// statement that came onto them or left them.
    fn rewalk(
        &mut self,
        view: &View<'_>,
        key: Kid,
        max_run: u64,
        stale: &HashSet<RunKey>,
        whole: bool,
        judge: &mut HashSet<Oid>,
    ) {
        let mut need: HashSet<RunKey> = HashSet::new();
        for r in view.revocations(&key) {
            let Body::Revocation(rv) = &r.body else {
                continue;
            };
            let Some(lg) = rv.last_good else { continue };
            if rv.subject_kind != revoke::OPERATOR {
                continue;
            }
            let by_root = view.root_key(&r.header.signer).is_some();
            if !by_root && !self.deciding.contains(&r.oid()) {
                continue;
            }
            need.insert((key, lg, (!by_root).then_some(max_run)));
        }
        let old = self.key_runs.remove(&key).unwrap_or_default();
        let mut counts = self.walks.remove(&key).unwrap_or_default();
        // Each statement on a walk taken off, put on or carried on, with
        // whether it was on any of the key's walks before.
        let mut was: HashMap<Oid, bool> = HashMap::new();
        if whole {
            // A statement on them went: what they passed is not found again
            // down the links, so all of them start again.
            was.extend(counts.drain().map(|(o, _)| (o, true)));
        }
        for rk in old.iter().filter(|rk| whole || !need.contains(*rk)) {
            let Some(run) = self.runs.remove(rk) else {
                continue;
            };
            watch_drop(&mut self.ends, run.end.as_slice(), *rk);
            if whole {
                continue;
            }
            for o in replay(view, rk.1, &run) {
                was.entry(o).or_insert(true);
                if let Some(c) = counts.get_mut(&o) {
                    *c -= 1;
                    if *c == 0 {
                        counts.remove(&o);
                    }
                }
            }
        }
        for rk in &need {
            let (_, lg, limit) = *rk;
            let (from, at) = match self.runs.get(rk) {
                Some(_) if !stale.contains(rk) => continue,
                Some(r) => (r.end, *r),
                None => (
                    Some(lg),
                    Run {
                        len: 0,
                        bytes: 0,
                        last: None,
                        end: None,
                    },
                ),
            };
            let (passed, run) = walk_on(view, &key, from, at, limit);
            for o in passed {
                was.entry(o).or_insert_with(|| counts.contains_key(&o));
                *counts.entry(o).or_default() += 1;
            }
            watch_drop(&mut self.ends, at.end.as_slice(), *rk);
            watch_add(&mut self.ends, run.end.as_slice(), *rk);
            self.runs.insert(*rk, run);
        }
        judge.extend(
            was.into_iter()
                .filter(|(o, before)| *before != counts.contains_key(o))
                .map(|(o, _)| o),
        );
        if !counts.is_empty() {
            self.walks.insert(key, counts);
        }
        if !need.is_empty() {
            self.key_runs.insert(key, need);
        }
    }
}

/// Judges whether held Revocations are kept, as [`free_revocations`]
/// does, one at a time.
struct Keeping<'a, 'v> {
    view: &'a View<'v>,
    cache: &'a Cache,
    lg_refs: &'a HashMap<Oid, HashSet<Oid>>,
    waiting: &'a HashMap<WaitKey, BTreeSet<Oid>>,
    seen: HashMap<Oid, bool>,
}

impl<'a> Keeping<'a, '_> {
    /// Held, by a key other than a root key, and deciding in no group.
    fn candidate(&self, o: &Oid) -> bool {
        self.view.get(o).is_some_and(|s| {
            matches!(s.body, Body::Revocation(_))
                && self.view.root_key(&s.header.signer).is_none()
                && !self.cache.deciding.contains(o)
        })
    }

    /// Whether row 40 (c) keeps `o`: a `last_good` that waits, or that a
    /// Revocation by a root key or deciding names; on a walk such a one
    /// keeps; or the `last_good` of a key's Revocation of itself that
    /// is kept.
    fn kept(&mut self, o: &Oid) -> bool {
        if let Some(k) = self.seen.get(o) {
            return *k;
        }
        // A `last_good` names a statement signed before it, so no chain of
        // them comes back here; this only stops a walk round, were one made.
        self.seen.insert(*o, false);
        let lg_refs: &'a HashMap<Oid, HashSet<Oid>> = self.lg_refs;
        let refs = lg_refs.get(o);
        let k = self.waiting.contains_key(&WaitKey::Link(*o))
            || self.view.get(o).is_some_and(|s| {
                self.cache
                    .walks
                    .get(&s.header.signer)
                    .is_some_and(|w| w.contains_key(o))
            })
            || refs.into_iter().flatten().any(|r| {
                self.cache.deciding.contains(r)
                    || self
                        .view
                        .get(r)
                        .is_some_and(|s| self.view.root_key(&s.header.signer).is_some())
            })
            || refs.into_iter().flatten().any(|r| {
                self.view.get(r).and_then(own_last_good).is_some()
                    && self.candidate(r)
                    && self.kept(r)
            });
        self.seen.insert(*o, k);
        k
    }
}

impl TrustSet {
    /// Row 40 (c): the held Revocations the sweep deletes now, sorted:
    /// those row 35 (d) keeps in no group and that nothing kept rests on.
    /// The same as [`free_revocations`] over all of them; its cost follows
    /// what changed since the last sweep.
    pub(super) fn sweep_gone(&mut self) -> Vec<Oid> {
        let max_run = self.longest_chain_run();
        let dirt = std::mem::take(&mut self.index.dirt);
        let view = View {
            layers: [Some(&self.index), None],
        };
        let judge = self.swept.update(&view, dirt, max_run);
        let mut k = Keeping {
            view: &view,
            cache: &self.swept,
            lg_refs: &self.index.lg_refs,
            waiting: &self.waiting_by_key,
            seen: HashMap::new(),
        };
        let mut gone: Vec<Oid> = judge
            .into_iter()
            .filter(|o| k.candidate(o) && !k.kept(o))
            .collect();
        gone.sort();
        gone
    }

    /// The sweep worked out whole, as it was before it kept in step: the
    /// reference [`Self::sweep_gone`] must match.
    #[cfg(any(test, feature = "plan-check"))]
    pub(super) fn sweep_reference(&self) -> Vec<Oid> {
        let view = self.view();
        let deciding = deciding_revocations(&view);
        let waiting = self.waiting_last_goods();
        let run = self.longest_chain_run();
        let mut gone: Vec<Oid> = free_revocations(&view, &deciding, &waiting, run)
            .into_iter()
            .collect();
        gone.sort();
        gone
    }
}

/// The kept-in-step sweep against the whole one, on meshes where peers,
/// the node itself and links bring node Revocations that displace one
/// another and name others as `last_good`, an operator's Revocations of
/// itself (forked, on branches, at made-up `last_good`s that wait) and a
/// root key's of it. In tests every sweep checks itself against
/// [`TrustSet::sweep_reference`]; these meshes give it sweeps that delete.
#[cfg(test)]
mod tests {
    use super::super::plan_reference::common::{DAY, Mesh, T0, hlc};
    use super::*;
    use crate::mint;
    use crate::object::{Revocation, SignedObject};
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

    /// What one scenario did, for the check that it tried what it should.
    #[derive(Default, Debug)]
    struct Tally {
        sweeps_that_delete: usize,
        deleted: usize,
        held: usize,
    }

    fn revocation(subject: Kid, kind: u64, effective: u64, last_good: Option<Oid>) -> Revocation {
        Revocation {
            subject,
            subject_kind: kind,
            reason: revoke::COMPROMISE,
            effective,
            last_good,
            evidence: vec![],
        }
    }

    fn scenario(seed: u64, tally: &mut Tally) {
        let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut m = Mesh::new(12_000 + seed);
        m.backdating = true;
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        let mesh = m.mesh;
        let n4 = m.nodes["n4"].key.kid();
        let mut objs: Vec<SignedObject> = Vec::new();
        let mut nodes: Vec<Kid> = Vec::new();
        let mut certs: Vec<SignedObject> = Vec::new();
        let mut revs: Vec<Oid> = Vec::new();
        let mut own: HashMap<&str, Vec<Oid>> = HashMap::new();
        let mut snapshots: HashMap<&str, Vec<mint::Chain>> = HashMap::new();
        let steps = 50 + d.roll(100);
        for i in 0..steps {
            let op = if d.roll(3) == 0 { "op1" } else { "op2" };
            let at = hlc(T0) + 4 * i;
            if d.roll(5) == 0 {
                snapshots
                    .entry(op)
                    .or_default()
                    .push(m.ops[op].chain.clone());
            }
            // A fork: from a chain as it was, at a `cseq` already used.
            let fork = |d: &mut Dice, m: &mut Mesh, snaps: &mut HashMap<&str, Vec<mint::Chain>>| {
                let mut c = match snaps
                    .get_mut(op)
                    .filter(|s| !s.is_empty() && d.roll(3) == 0)
                {
                    Some(s) => s[d.roll(s.len() as u64) as usize].clone(),
                    None => m.ops[op].chain.clone(),
                };
                c.last_hlc = 0;
                c
            };
            let pick = |d: &mut Dice, v: &[Oid]| {
                (!v.is_empty()).then(|| v[d.roll(v.len() as u64) as usize])
            };
            let opkid = m.ops[op].key.kid();
            let obj = match d.roll(12) {
                0..=2 => {
                    let k = SigningKey::generate(&mut m.rng);
                    let c = m.cert_for(&k, "x", op, (T0 - d.roll(40) * DAY, T0 + 300 * DAY), at);
                    nodes.push(k.kid());
                    certs.push(c.clone());
                    own.entry(op).or_default().push(c.oid());
                    objs.push(c.clone());
                    m.endorse(op, &c, at + 1)
                }
                3..=5 if !nodes.is_empty() => {
                    // Mostly the first few nodes, so Revocations of one
                    // subject displace one another.
                    let few = nodes.len().min(4) as u64;
                    let range = if d.roll(3) == 0 {
                        nodes.len() as u64
                    } else {
                        few
                    };
                    let subject = nodes[d.roll(range) as usize];
                    let lg = if d.roll(2) == 0 {
                        pick(&mut d, &revs)
                    } else {
                        None
                    };
                    let mut chain = fork(&mut d, &mut m, &mut snapshots);
                    let r = mint::revoke_chained(
                        &m.ops[op].key,
                        &mut chain,
                        mesh,
                        revocation(subject, revoke::NODE, T0 - d.roll(60) * DAY, lg),
                        at + 2,
                    )
                    .unwrap();
                    if d.roll(2) == 0 {
                        m.ops.get_mut(op).unwrap().chain = chain;
                    }
                    r
                }
                6..=8 if op == "op2" || d.roll(3) == 0 => {
                    // At one of its key's statements, at a Revocation of
                    // another key, or at a made-up one, which waits.
                    let lg = match pick(&mut d, own.get(op).map_or(&[][..], |v| v)) {
                        Some(o) if d.roll(5) > 1 => o,
                        _ if d.roll(2) == 0 && !revs.is_empty() => pick(&mut d, &revs).unwrap(),
                        _ => Oid([d.roll(250) as u8 + 1; 32]),
                    };
                    let mut chain = fork(&mut d, &mut m, &mut snapshots);
                    let r = mint::revoke_chained(
                        &m.ops[op].key,
                        &mut chain,
                        mesh,
                        revocation(opkid, revoke::OPERATOR, T0, Some(lg)),
                        at + 2,
                    )
                    .unwrap();
                    if d.roll(2) == 0 {
                        m.ops.get_mut(op).unwrap().chain = chain;
                    }
                    r
                }
                9 if d.roll(2) == 0 && own.get("op2").is_some_and(|v| !v.is_empty()) => {
                    let lg = pick(&mut d, &own["op2"]);
                    let signer = m.root.signer(&[1, 2, 3]).unwrap();
                    m.root_chain.last_hlc = 0;
                    let op2 = m.ops["op2"].key.kid();
                    let r = mint::revoke_chained(
                        &signer,
                        &mut m.root_chain,
                        mesh,
                        revocation(op2, revoke::OPERATOR, T0, lg),
                        at + 3,
                    )
                    .unwrap();
                    objs.push(r);
                    continue;
                }
                _ if !certs.is_empty() => {
                    let c = certs[d.roll(certs.len() as u64) as usize].clone();
                    m.endorse(op, &c, at + 1)
                }
                _ => continue,
            };
            if obj.object_type() == ObjectType::Revocation {
                revs.push(obj.oid());
            }
            own.entry(op).or_default().push(obj.oid());
            objs.push(obj);
        }
        // Mostly in order, with some swapped; some come late, some never.
        for _ in 0..objs.len() / 4 {
            let (a, b) = (d.roll(objs.len() as u64), d.roll(objs.len() as u64));
            objs.swap(a as usize, b as usize);
        }
        let mut late = Vec::new();
        let mut deliver = |t: &mut TrustSet, d: &mut Dice, o: SignedObject| {
            let from = match d.roll(10) {
                0 | 1 => Source::Local,
                2 => Source::Asked(n4),
                _ => Source::Peer(n4),
            };
            let _ = t.insert_from(o, from);
            // The node's own inserts and links sweep nothing; sweep after
            // each anyway, as a later peer's Revocation would.
            if d.roll(4) != 0 {
                t.sweep();
            }
            let gone = t.take_displaced().len();
            tally.deleted += gone;
            tally.sweeps_that_delete += usize::from(gone > 0);
        };
        for o in objs {
            match d.roll(10) {
                0 | 1 => late.push(o),
                2 => {}
                _ => deliver(&mut t, &mut d, o),
            }
        }
        for o in late {
            deliver(&mut t, &mut d, o);
        }
        t.sweep();
        tally.held += t.len();
    }

    /// op2's chain as the targeted tests below build it: a node `x`'s
    /// NodeCert and op2's Endorsement of it, then op2's Revocation `r1` of
    /// `x`, then statements `a`, `s`, `b`, `c` and `t` (Endorsements of
    /// that NodeCert); with op2's chain as it stood after the NodeCert
    /// (`after_cert`) and after `t` (`after_t`).
    struct Chain2 {
        m: Mesh,
        t: TrustSet,
        x: SigningKey,
        cert: SignedObject,
        e: SignedObject,
        r1: SignedObject,
        stmts: Vec<SignedObject>,
        after_cert: mint::Chain,
        after_t: mint::Chain,
    }

    fn chain2(seed: u64, max_run: u64) -> Chain2 {
        let mut m = Mesh::new_with(seed, vec![(51, crate::cbor::Value::Uint(max_run))]);
        let t = m.trust(&["n1", "n2", "n3", "n4"]);
        let x = SigningKey::generate(&mut m.rng);
        let at = hlc(T0);
        let cert = m.cert_for(&x, "x", "op2", (T0 - 10 * DAY, T0 + 300 * DAY), at);
        let after_cert = m.ops["op2"].chain.clone();
        let e = m.endorse("op2", &cert, at + 1);
        let o = m.ops.get_mut("op2").unwrap();
        let r1 = mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            revocation(x.kid(), revoke::NODE, T0 - DAY, None),
            at + 2,
        )
        .unwrap();
        let stmts: Vec<SignedObject> = (0..5)
            .map(|i| m.endorse("op2", &cert, at + 3 + i))
            .collect();
        let after_t = m.ops["op2"].chain.clone();
        Chain2 {
            m,
            t,
            x,
            cert,
            e,
            r1,
            stmts,
            after_cert,
            after_t,
        }
    }

    impl Chain2 {
        fn peer(&self) -> Source {
            Source::Peer(self.m.nodes["n4"].key.kid())
        }

        /// op2's Revocation of itself at `last_good`, signed on `chain`.
        fn own(&self, chain: &mint::Chain, last_good: Oid, at: u64) -> SignedObject {
            let mut c = chain.clone();
            c.last_hlc = 0;
            let o = &self.m.ops["op2"];
            mint::revoke_chained(
                &o.key,
                &mut c,
                self.m.mesh,
                revocation(o.key.kid(), revoke::OPERATOR, T0, Some(last_good)),
                at,
            )
            .unwrap()
        }

        /// op2's Revocation of `x` at the `cseq` after its NodeCert, a day
        /// earlier than `r1`: it displaces `r1` in their group.
        fn r0(&self) -> SignedObject {
            let mut c = self.after_cert.clone();
            c.last_hlc = 0;
            let o = &self.m.ops["op2"];
            mint::revoke_chained(
                &o.key,
                &mut c,
                self.m.mesh,
                revocation(self.x.kid(), revoke::NODE, T0 - 2 * DAY, None),
                hlc(T0) + 50,
            )
            .unwrap()
        }

        fn stored(&mut self, o: &SignedObject, from: Source) {
            let r = self.t.insert_from(o.clone(), from);
            assert!(matches!(r, Ok(ref v) if v.is_stored()), "{r:?}");
        }
    }

    /// A Revocation kept only as a link of a deciding one's walk goes when
    /// that one stops deciding: the walk it was on is walked again. With
    /// walks three statements long, op2's Revocation of itself at `s`
    /// keeps `r1` (`s`, `a`, `r1`) once `r0` displaces it; then one at
    /// op2's NodeCert's Endorsement becomes the lowest and one at `t`
    /// (above `s`) a head, so the one at `s` decides nothing, and `r1`,
    /// on neither of their walks, goes.
    #[test]
    fn a_revocation_kept_by_a_walk_goes_with_the_walk() {
        let mut c = chain2(12_500, 3);
        let peer = c.peer();
        let (s, t) = (c.stmts[1].oid(), c.stmts[4].oid());
        for o in [c.cert.clone(), c.e.clone()] {
            c.stored(&o, Source::Local);
        }
        for o in std::iter::once(c.r1.clone()).chain(c.stmts.clone()) {
            c.stored(&o, peer);
        }
        let at_s = c.own(&c.after_t, s, hlc(T0) + 60);
        c.stored(&at_s, peer);
        c.stored(&c.r0(), peer);
        assert!(c.t.contains(&c.r1.oid()), "kept on the walk from s");
        let at_e = c.own(&c.after_t, c.e.oid(), hlc(T0) + 61);
        c.stored(&at_e, peer);
        assert!(c.t.contains(&at_s.oid()) && c.t.contains(&c.r1.oid()));
        let at_t = c.own(&c.after_t, t, hlc(T0) + 62);
        c.stored(&at_t, peer);
        assert!(!c.t.contains(&at_s.oid()), "below the one at t");
        assert!(!c.t.contains(&c.r1.oid()), "on no kept walk");
    }

    /// A statement gone from a kept walk has every walk of its key walked
    /// again. No path deletes one today (the walk keeps it), so this
    /// deletes it by hand: a root key's walk from `top` keeps `r1` and
    /// `r2` once `r0` displaces both; with `r2`, between them, gone, the
    /// walk stops above it, and `r1` goes.
    #[test]
    fn a_walk_that_loses_a_link_is_walked_again() {
        let mut c = chain2(12_510, 4096);
        let peer = c.peer();
        for o in [c.cert.clone(), c.e.clone()] {
            c.stored(&o, Source::Local);
        }
        for o in std::iter::once(c.r1.clone()).chain(c.stmts.clone()) {
            c.stored(&o, peer);
        }
        let x = c.x.kid();
        let o = c.m.ops.get_mut("op2").unwrap();
        let r2 = mint::revoke_chained(
            &o.key,
            &mut o.chain,
            c.m.mesh,
            revocation(x, revoke::NODE, T0 - DAY, None),
            hlc(T0) + 20,
        )
        .unwrap();
        c.stored(&r2, Source::Local);
        let top = c.m.endorse("op2", &c.cert.clone(), hlc(T0) + 21);
        c.stored(&top, peer);
        let signer = c.m.root.signer(&[1, 2, 3]).unwrap();
        c.m.root_chain.last_hlc = 0;
        let op2 = c.m.ops["op2"].key.kid();
        let by_root = mint::revoke_chained(
            &signer,
            &mut c.m.root_chain,
            c.m.mesh,
            revocation(op2, revoke::OPERATOR, T0, Some(top.oid())),
            hlc(T0) + 41,
        )
        .unwrap();
        c.stored(&by_root, Source::Local);
        c.stored(&c.r0(), peer);
        assert!(c.t.contains(&c.r1.oid()) && c.t.contains(&r2.oid()));
        c.t.index.remove_revocation(&r2.oid());
        c.t.sweep();
        assert!(!c.t.contains(&c.r1.oid()), "below a link the walk lost");
    }

    /// A Revocation kept only as the `last_good` of a key's Revocation of
    /// itself that is kept stays (row 40 (c)): op2's at `r1`, at the
    /// `cseq` of `r0` (so it decides nothing), is kept as the `last_good`
    /// of a root key's, and keeps `r1` once `r0` displaces it.
    #[test]
    fn a_kept_own_revocation_keeps_its_last_good() {
        let mut c = chain2(12_501, 4096);
        let peer = c.peer();
        for o in [c.cert.clone(), c.e.clone()] {
            c.stored(&o, Source::Local);
        }
        c.stored(&c.r1.clone(), peer);
        let low = c.own(&c.after_cert, c.r1.oid(), hlc(T0) + 40);
        c.stored(&low, Source::Local);
        let signer = c.m.root.signer(&[1, 2, 3]).unwrap();
        c.m.root_chain.last_hlc = 0;
        let op2 = c.m.ops["op2"].key.kid();
        let by_root = mint::revoke_chained(
            &signer,
            &mut c.m.root_chain,
            c.m.mesh,
            revocation(op2, revoke::OPERATOR, T0, Some(low.oid())),
            hlc(T0) + 41,
        )
        .unwrap();
        c.stored(&by_root, Source::Local);
        c.stored(&c.r0(), peer);
        assert!(c.t.contains(&low.oid()) && c.t.contains(&c.r1.oid()));
    }

    /// A NodeCert with an earlier `not_before` judges its node's group
    /// again: two Revocations dated before the first one's `not_before`
    /// tie on its day (lowest `oid` kept); the earlier NodeCert sets them
    /// apart, and the later of them goes.
    #[test]
    fn an_earlier_nodecert_judges_its_nodes_group_again() {
        let mut m = Mesh::new(12_502);
        let peer = Source::Peer(m.nodes["n4"].key.kid());
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        let at = hlc(T0);
        let revoke_node = |m: &mut Mesh, node: Kid, effective: u64, at: u64| {
            let o = m.ops.get_mut("op2").unwrap();
            mint::revoke_chained(
                &o.key,
                &mut o.chain,
                m.mesh,
                revocation(node, revoke::NODE, effective, None),
                at,
            )
            .unwrap()
        };
        // Nodes x, y and z, each certified from T0 by op2 and endorsed.
        let mut keys = Vec::new();
        for i in 0..3 {
            let k = SigningKey::generate(&mut m.rng);
            let cert = m.cert_for(&k, "n", "op2", (T0, T0 + 300 * DAY), at + 2 * i);
            let e = m.endorse("op2", &cert, at + 2 * i + 1);
            for o in [cert, e] {
                assert!(t.insert(o).unwrap().is_stored());
            }
            keys.push(k);
        }
        let (x, y, z) = (keys[0].kid(), keys[1].kid(), keys[2].kid());
        // `ra` lowest in the chain; `rb` dated later but with the lower
        // `oid`, so it is kept as the earliest while both fall on T0's day.
        let ra = revoke_node(&mut m, x, T0 - 5 * DAY, at + 10);
        let base = m.ops["op2"].chain.clone();
        let (rb, chain) = (11..)
            .find_map(|i| {
                let mut c = base.clone();
                let o = &m.ops["op2"];
                let r = mint::revoke_chained(
                    &o.key,
                    &mut c,
                    m.mesh,
                    revocation(x, revoke::NODE, T0 - 3 * DAY, None),
                    at + i,
                )
                .unwrap();
                (r.oid() < ra.oid()).then_some((r, c))
            })
            .unwrap();
        m.ops.get_mut("op2").unwrap().chain = chain;
        for o in [&ra, &rb] {
            assert!(t.insert(o.clone()).unwrap().is_stored());
        }
        // A peer's Revocation of y sweeps: both of x's decide.
        let ry = revoke_node(&mut m, y, T0, at + 40);
        assert!(t.insert_from(ry, peer).unwrap().is_stored());
        assert!(t.contains(&ra.oid()) && t.contains(&rb.oid()));
        // A NodeCert of x from 10 days back; then a peer's Revocation of z
        // sweeps, and only `ra` decides.
        let earlier = m.cert_for(
            &keys[0],
            "x",
            "op2",
            (T0 - 10 * DAY, T0 + 300 * DAY),
            at + 45,
        );
        assert!(t.insert(earlier).unwrap().is_stored());
        let rz = revoke_node(&mut m, z, T0, at + 50);
        assert!(t.insert_from(rz, peer).unwrap().is_stored());
        assert!(t.contains(&ra.oid()) && !t.contains(&rb.oid()));
    }

    /// A root key's Revocation of op2 keeps the walk down from its
    /// `last_good`, whole: `r1`, on it below `s`, stays once `r0`
    /// displaces it.
    #[test]
    fn a_root_keys_walk_keeps_what_it_passes() {
        let mut c = chain2(12_504, 3);
        let peer = c.peer();
        for o in [c.cert.clone(), c.e.clone()] {
            c.stored(&o, Source::Local);
        }
        for o in std::iter::once(c.r1.clone()).chain(c.stmts.clone()) {
            c.stored(&o, peer);
        }
        let signer = c.m.root.signer(&[1, 2, 3]).unwrap();
        c.m.root_chain.last_hlc = 0;
        let op2 = c.m.ops["op2"].key.kid();
        let by_root = mint::revoke_chained(
            &signer,
            &mut c.m.root_chain,
            c.m.mesh,
            revocation(op2, revoke::OPERATOR, T0, Some(c.stmts[4].oid())),
            hlc(T0) + 41,
        )
        .unwrap();
        c.stored(&by_root, peer);
        c.stored(&c.r0(), peer);
        assert!(c.t.contains(&c.r1.oid()), "on the root key's walk");
    }

    /// A link that comes onto a kept walk keeps what it reaches: op2's
    /// Revocation of itself at `s` (or a root key's, `by_root`) waits on
    /// `a`, below it, not held, so its walk keeps `s` alone; `r1`,
    /// displaced, is kept only as the `last_good` of op2's Revocation of
    /// node y. Once `a` comes, the walk reaches `r1`, and keeps it when
    /// another of y displaces that one.
    fn a_link_lengthens_a_kept_walk(by_root: bool) {
        let mut c = chain2(12_505, 4096);
        let peer = c.peer();
        for o in [c.cert.clone(), c.e.clone()] {
            c.stored(&o, Source::Local);
        }
        c.stored(&c.r1.clone(), peer);
        let a = c.stmts[0].clone();
        for o in c.stmts.clone().into_iter().skip(1) {
            c.stored(&o, Source::Local);
        }
        let at_s = if by_root {
            let signer = c.m.root.signer(&[1, 2, 3]).unwrap();
            c.m.root_chain.last_hlc = 0;
            let op2 = c.m.ops["op2"].key.kid();
            mint::revoke_chained(
                &signer,
                &mut c.m.root_chain,
                c.m.mesh,
                revocation(op2, revoke::OPERATOR, T0, Some(c.stmts[1].oid())),
                hlc(T0) + 40,
            )
            .unwrap()
        } else {
            c.own(&c.after_t, c.stmts[1].oid(), hlc(T0) + 40)
        };
        c.stored(&at_s, Source::Local);
        let y = SigningKey::generate(&mut c.m.rng);
        let cert_y =
            c.m.cert_for(&y, "y", "op2", (T0, T0 + 300 * DAY), hlc(T0) + 41);
        let e_y = c.m.endorse("op2", &cert_y, hlc(T0) + 42);
        for o in [cert_y, e_y] {
            c.stored(&o, Source::Local);
        }
        let ry = |c: &Chain2, chain: &mint::Chain, effective: u64, lg: Option<Oid>, at: u64| {
            let mut ch = chain.clone();
            ch.last_hlc = 0;
            let o = &c.m.ops["op2"];
            mint::revoke_chained(
                &o.key,
                &mut ch,
                c.m.mesh,
                revocation(y.kid(), revoke::NODE, effective, lg),
                at,
            )
            .unwrap()
        };
        let head = c.m.ops["op2"].chain.clone();
        let n = ry(&c, &head, T0, Some(c.r1.oid()), hlc(T0) + 43);
        c.stored(&n, Source::Local);
        c.stored(&c.r0(), peer);
        assert!(c.t.contains(&c.r1.oid()), "the last_good of n");
        c.stored(&a, Source::Local);
        let n2 = ry(&c, &c.after_cert, T0 - 4 * DAY, None, hlc(T0) + 44);
        c.stored(&n2, peer);
        assert!(!c.t.contains(&n.oid()));
        assert!(c.t.contains(&c.r1.oid()), "on the walk down from s");
    }

    #[test]
    fn a_link_that_lengthens_a_kept_walk_keeps_what_it_reaches() {
        a_link_lengthens_a_kept_walk(false);
        a_link_lengthens_a_kept_walk(true);
    }

    /// A link deep below a head of a key's own Revocations, past what a
    /// kept walk reaches, ranks it (row 40 (d)). op2 revokes itself at
    /// `g1` (the lowest) and at `y1`, `z1` and `w1`, on branches off its
    /// chain at `g2` and `g3`, all joining the lowest one's walk at `g1`;
    /// and at `x3`, on a branch off `g5` whose walk stops at `g4`, not
    /// held: where it joins is not known, so it is kept, uncut. Kept walks
    /// are two statements long here, so none reaches `g4`. Once `g4`
    /// comes, `x3`'s joins at `g1` too, the highest of four heads, and its
    /// Revocation goes.
    #[test]
    fn a_link_deep_below_a_head_ranks_it() {
        let mut m = Mesh::new_with(12_506, vec![(51, crate::cbor::Value::Uint(2))]);
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        let mesh = m.mesh;
        let x = SigningKey::generate(&mut m.rng);
        let mut at = hlc(T0);
        let cert = m.cert_for(&x, "x", "op2", (T0, T0 + 300 * DAY), at);
        let mut main = m.ops["op2"].chain.clone();
        let op2 = &m.ops["op2"];
        let mut next = |chain: &mut mint::Chain| {
            at += 1;
            chain.last_hlc = 0;
            mint::endorse(&op2.key, chain, mesh, &cert, 3, at).unwrap()
        };
        let mut g = vec![cert.clone()];
        let mut after = Vec::new();
        for _ in 1..=6 {
            g.push(next(&mut main));
            after.push(main.clone());
        }
        // `after[i - 1]`: the chain as it stood after `g[i]`.
        let mut fork = |i: usize, n: usize| {
            let mut c = after[i - 1].clone();
            let v: Vec<SignedObject> = (0..n).map(|_| next(&mut c)).collect();
            (v, c)
        };
        let (y, y_chain) = fork(2, 1);
        let (z, z_chain) = fork(3, 1);
        let (w, w_chain) = fork(3, 1);
        let (xs, _) = fork(5, 3);
        let (v, v_chain) = fork(3, 6);
        let own = |chain: &mint::Chain, lg: &SignedObject, at: u64| {
            let mut c = chain.clone();
            c.last_hlc = 0;
            mint::revoke_chained(
                &op2.key,
                &mut c,
                mesh,
                revocation(op2.key.kid(), revoke::OPERATOR, T0, Some(lg.oid())),
                at,
            )
            .unwrap()
        };
        let low = own(&after[0], &g[1], at + 1);
        let heads = [
            own(&y_chain, &y[0], at + 2),
            own(&z_chain, &z[0], at + 3),
            own(&w_chain, &w[0], at + 4),
        ];
        let xr = own(&v_chain, &xs[2], at + 5);
        let g4 = g.remove(4);
        for o in g.iter().chain(&y).chain(&z).chain(&w).chain(&xs).chain(&v) {
            assert!(t.insert(o.clone()).unwrap().is_stored());
        }
        for o in std::iter::once(&low).chain(&heads).chain([&xr]) {
            assert!(t.insert(o.clone()).unwrap().is_stored());
        }
        t.sweep();
        for o in std::iter::once(&low).chain(&heads).chain([&xr]) {
            assert!(t.contains(&o.oid()));
        }
        assert!(t.insert(g4).unwrap().is_stored());
        t.sweep();
        for o in std::iter::once(&low).chain(&heads) {
            assert!(t.contains(&o.oid()));
        }
        assert!(!t.contains(&xr.oid()), "the fourth head");
    }

    /// The `last_good` of a key's Revocation of itself goes in the same
    /// sweep as that one: op2's at `r1`, deciding nothing, is kept only as
    /// the `last_good` of op2's deciding Revocation of node y, and keeps
    /// `r1` once `r0` displaces it; when another of y displaces that one,
    /// all three go at once.
    #[test]
    fn a_kept_own_revocations_last_good_goes_with_it() {
        let mut c = chain2(12_503, 4096);
        let peer = c.peer();
        for o in [c.cert.clone(), c.e.clone()] {
            c.stored(&o, Source::Local);
        }
        c.stored(&c.r1.clone(), peer);
        let own = c.own(&c.after_cert, c.r1.oid(), hlc(T0) + 40);
        c.stored(&own, Source::Local);
        // Node y, certified and endorsed by op2, and op2's Revocation of y
        // at `own`; a peer may not send that one (row 40 (c)).
        let y = SigningKey::generate(&mut c.m.rng);
        let cert_y =
            c.m.cert_for(&y, "y", "op2", (T0, T0 + 300 * DAY), hlc(T0) + 41);
        let e_y = c.m.endorse("op2", &cert_y, hlc(T0) + 42);
        for o in [cert_y, e_y] {
            c.stored(&o, Source::Local);
        }
        let ry = |c: &Chain2, chain: &mint::Chain, effective: u64, lg: Option<Oid>, at: u64| {
            let mut ch = chain.clone();
            ch.last_hlc = 0;
            let o = &c.m.ops["op2"];
            mint::revoke_chained(
                &o.key,
                &mut ch,
                c.m.mesh,
                revocation(y.kid(), revoke::NODE, effective, lg),
                at,
            )
            .unwrap()
        };
        let head = c.m.ops["op2"].chain.clone();
        let n = ry(&c, &head, T0, Some(own.oid()), hlc(T0) + 43);
        c.stored(&n, Source::Local);
        c.stored(&c.r0(), peer);
        for o in [&own, &n, &c.r1] {
            assert!(c.t.contains(&o.oid()));
        }
        // Lower in op2's chain and earlier: it displaces `n`.
        let n2 = ry(&c, &c.after_cert, T0 - 4 * DAY, None, hlc(T0) + 44);
        c.stored(&n2, peer);
        for o in [&own, &n, &c.r1] {
            assert!(!c.t.contains(&o.oid()));
        }
    }

    /// Every sweep of 60 seeded meshes matches the whole sweep (each checks
    /// itself in tests), and the meshes give it sweeps that delete.
    #[test]
    fn the_kept_in_step_sweep_matches_the_whole_one() {
        let mut tally = Tally::default();
        for seed in 0..60 {
            scenario(seed, &mut tally);
        }
        eprintln!("{tally:?}");
        assert!(tally.sweeps_that_delete > 40, "{tally:?}");
    }
}
