//! Rule 3's count of an operator's endorsement, the quota included (§6.6
//! rule 3; design v1.4 rows 25 (d), 27 (e) and 33 (e)), worked out for the
//! endorsements a judge asks about rather than for its signer's whole
//! chain.
//!
//! §6.8's test of an operator's node Revocation judges, as of the
//! Revocation's date, whether a quorum vouched for a NodeCert
//! ([`Judge::as_of`]). Each date is a judge of its own, and judging a key's
//! whole chain of endorsements in each would make a thief of one operator
//! key, signing NodeCerts, endorsements and node Revocations, cost every
//! judgement its Revocations times its chain. So what rule 3 reads of a
//! chain whatever τ, the clock state or the root view ([`ChainTally`]: each
//! endorsement's place in the chain, whether it is listed under the
//! quota, how many listed ones fall within its window) is worked out once
//! for every judge of the view and shared ([`Shared`]); a judge then checks
//! only what reads τ for the endorsement it asks about: that it is in
//! time and its signer certified at its `hlc`. The one listing that turns
//! on τ, a renewal's, which is outside the quota only when an earlier
//! endorsement of the NodeCert it renews counts, is judged in one pass
//! over those renewals and endorsements alone ([`Sweep`]). That pass
//! reads τ only through whether each endorsement of a renewed NodeCert is
//! in time and its signer certified then, and judges dated between two
//! [`DateClasses`] boundaries agree on the latter for every endorsement in
//! time for both. What a judge asks of the pass, about an endorsement in
//! time for it, reads only endorsements below it in the chain, and those
//! are dated no later than it unless a link withheld hides a fall in `hlc`
//! (§3.2): so a dated judge takes the pass of the latest date of its class
//! before the next such endorsement ([`ChainTally::inverted`],
//! [`Judge::class_sweep`]). A thief's renewals between its node
//! Revocations are then swept once for each such endorsement it dates
//! between them, and once if it dates none, not once a Revocation. The
//! result is what `Judge::tallies` gives, which tests and the
//! `plan-check` feature hold it to.

use super::*;

#[cfg(test)]
thread_local! {
    /// How dated judges' passes over renewals were shared, on this thread:
    /// built for a class that runs to its end, and for one cut short by an
    /// endorsement dated after a later one in its chain
    /// ([`Judge::class_sweep`]). So tests see both kinds built.
    pub(super) static SWEPT: std::cell::Cell<[u64; 2]> = const { std::cell::Cell::new([0; 2]) };
}

#[cfg(test)]
fn swept(way: usize) {
    SWEPT.with(|c| {
        let mut v = c.get();
        v[way] += 1;
        c.set(v);
    });
}

/// How an endorsement is listed under its signer's quota (§6.6 rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listing {
    /// Listed, or not, whatever τ: by its place in its chain (an excluded
    /// one never, an undecided one only where it counts for nothing) and
    /// its kind.
    Fixed(bool),
    /// A kind-2 endorsement in the counting part of its chain whose subject
    /// renews `prev`, a held NodeCert with the same `node_pk`, of which its
    /// signer holds a node endorsement at a lower `cseq`: outside the quota
    /// if one of those counts, which turns on τ (`Judge::tallies`'s
    /// `renewal_vouched`).
    Renewal(Oid),
}

/// One endorsement in its signer's chain, with what rule 3 reads of it
/// whatever τ.
struct Entry<'a> {
    stmt: &'a Statement,
    cseq: u64,
    /// Its `hlc`, in ms.
    h: u64,
    /// The `endorse_quota` and `quota_window` in force at its `hlc`.
    quota: u64,
    window: u64,
    listing: Listing,
    /// [`Judge::endorsement_relied`].
    relied: bool,
    /// How many endorsements at a lower `cseq`, listed whatever τ, fall
    /// within its window.
    fixed_before: u64,
    /// The NodeCert it is a node endorsement of, when a renewal's listing
    /// turns on whether it counts.
    vouches_for: Option<Oid>,
}

/// What rule 3 reads of one operator key's chain of endorsements whatever
/// τ, the clock state or the root view, for one leniency: built once for
/// every judge of a view ([`Shared::tallies`]).
pub(super) struct ChainTally<'a> {
    /// In `cseq` order, then by `oid`, as `Judge::tallies` takes them.
    entries: Vec<Entry<'a>>,
    at: HashMap<Oid, usize>,
    /// The entries a [`Sweep`] visits, in chain order: the renewals whose
    /// listing turns on τ, and the endorsements of what they renew.
    sweep: Vec<usize>,
    /// The `hlc` (ms), sorted, of each of those endorsements that is relied
    /// on and dated after an entry higher in the chain: a fall in `hlc`
    /// that only a withheld link can hide (§3.2, [`chain_fork_at`]). Only
    /// these can be dated after a dated judge's τ + tolerance and below an
    /// endorsement in time for it ([`Judge::class_sweep`]).
    inverted: Vec<u64>,
}

/// The [`Sweep`] of a key's renewals at the latest date of a class of dates
/// ([`Judge::class_sweep`]); `None` where that date turned out to judge
/// otherwise.
pub(super) type ClassSweep = Option<Rc<Sweep>>;

/// A key, a leniency and a class of dates ([`Judge::class_of`]).
pub(super) type ClassKey = (Kid, bool, usize, usize, usize);

/// What may make two judges dated for §6.8's test ([`Judge::as_of`]) judge
/// an endorsement's signer otherwise, for one in time for both: the Charter
/// in force at their dates, and the root-signed statements that certify or
/// lift a suspension, which count only in time.
pub(super) struct DateClasses {
    /// From when each statement of the whole held Charter chain is in
    /// force ([`Judge::in_force`]), in order.
    froms: Vec<u64>,
    /// The `hlc` (ms) of every held OperatorCert and SuspensionLift,
    /// sorted.
    root_dates: Vec<u64>,
}

/// One judge's listing of a key's renewals whose listing turns on τ.
pub(super) struct Sweep {
    /// By entry.
    listed: HashMap<usize, bool>,
    /// Those listed, for the count within an endorsement's window.
    renewals: Dominance,
}

impl<'a> Judge<'a> {
    /// Whether endorsement `e` in `op`'s chain counts under rule 3 here:
    /// what `Self::tallies` gives it.
    pub(super) fn counts_lazily(&self, op: &Kid, e: &Oid) -> bool {
        let t = self.chain_tally(op);
        let Some(&i) = t.at.get(e) else {
            return false;
        };
        let x = &t.entries[i];
        if !x.relied || !self.endorsement_timely(x.stmt) {
            return false;
        }
        if t.sweep.is_empty() {
            return x.listing != Listing::Fixed(true) || x.fixed_before < x.quota;
        }
        let s = self.sweep_for(op, &t);
        let listed = match x.listing {
            Listing::Fixed(v) => v,
            Listing::Renewal(_) => s.listed.get(&i).copied().unwrap_or(true),
        };
        !listed || x.fixed_before + s.renewals.within(x.cseq, x.h, x.window) < x.quota
    }

    /// [`ChainTally`] of `op` for this judge's leniency, kept in [`Shared`].
    fn chain_tally(&self, op: &Kid) -> Rc<ChainTally<'a>> {
        let key = (*op, self.lenient);
        if let Some(t) = self.shared.tallies.borrow().get(&key) {
            return Rc::clone(t);
        }
        let t = Rc::new(self.chain_tally_uncached(op));
        self.shared.tallies.borrow_mut().insert(key, Rc::clone(&t));
        t
    }

    fn chain_tally_uncached(&self, op: &Kid) -> ChainTally<'a> {
        let mut chain: Vec<(u64, &'a Statement, &'a crate::object::Endorsement)> = self
            .view
            .chain(op)
            .into_iter()
            .filter(|s| s.header.signer == *op)
            .filter_map(|s| match (&s.header.chain, &s.body) {
                (Some(p), Body::Endorsement(e)) => Some((p.cseq, s, e)),
                _ => None,
            })
            .collect();
        chain.sort_by_key(|(c, s, _)| (*c, s.oid()));
        let schedule = self.quota_schedule();
        let mut entries: Vec<Entry<'a>> = Vec::with_capacity(chain.len());
        let mut at: HashMap<Oid, usize> = HashMap::with_capacity(chain.len());
        // The `hlc` (ms) of every endorsement listed whatever τ at a lower
        // `cseq`, sorted, so the count within a window is a binary search.
        let mut listed_before: Vec<u64> = Vec::new();
        // The held NodeCerts that an endorsement at a lower `cseq` is a
        // node endorsement of.
        let mut endorsed_before: HashSet<Oid> = HashSet::new();
        let mut i = 0;
        while i < chain.len() {
            let cseq = chain[i].0;
            let mut group_listed = Vec::new();
            let mut group_endorsed = Vec::new();
            // Statements at one `cseq` (a fork) do not see each other.
            while i < chain.len() && chain[i].0 == cseq {
                let (_, e, en) = chain[i];
                i += 1;
                // As `Judge::tallies` lists them (design v1.4 row 27 (e)).
                let node_kind = matches!(en.kind, endorse_kind::ADMIT | endorse_kind::RENEW);
                let listing = match self.op_chain(e) {
                    ChainVerdict::Excluded => Listing::Fixed(false),
                    ChainVerdict::Undecided if self.lenient => Listing::Fixed(false),
                    ChainVerdict::Undecided => Listing::Fixed(node_kind),
                    ChainVerdict::Counts => match en.kind {
                        endorse_kind::ADMIT => Listing::Fixed(true),
                        // With no node endorsement of what it renews below
                        // it, nothing can put it outside the quota.
                        endorse_kind::RENEW => match self.renewed(en) {
                            Some(prev) if endorsed_before.contains(&prev) => Listing::Renewal(prev),
                            _ => Listing::Fixed(true),
                        },
                        _ => Listing::Fixed(false),
                    },
                };
                let h = e.header.hlc_ms();
                let (quota, window) = quota_at(schedule, e.header.hlc);
                let first = listed_before.partition_point(|lh| lh.saturating_add(window) <= h);
                if listing == Listing::Fixed(true) {
                    group_listed.push(h);
                }
                if let Some(Body::NodeCert(n)) = self.view.get(&en.subject).map(|c| &c.body)
                    && is_node_endorsement(e, &n.node_id())
                {
                    group_endorsed.push(en.subject);
                }
                at.insert(e.oid(), entries.len());
                entries.push(Entry {
                    stmt: e,
                    cseq,
                    h,
                    quota,
                    window,
                    listing,
                    relied: self.endorsement_relied(e, en),
                    fixed_before: (listed_before.len() - first) as u64,
                    vouches_for: None,
                });
            }
            for h in group_listed {
                let at = listed_before.partition_point(|lh| *lh <= h);
                listed_before.insert(at, h);
            }
            endorsed_before.extend(group_endorsed);
        }
        // The NodeCerts whose renewals' listing turns on τ, and the node
        // endorsements of them that may put those renewals outside the
        // quota.
        let renewed: HashSet<Oid> = entries
            .iter()
            .filter_map(|x| match x.listing {
                Listing::Renewal(prev) => Some(prev),
                Listing::Fixed(_) => None,
            })
            .collect();
        let mut sweep = Vec::new();
        for (k, x) in entries.iter_mut().enumerate() {
            if let Body::Endorsement(en) = &x.stmt.body
                && renewed.contains(&en.subject)
                && let Some(Body::NodeCert(n)) = self.view.get(&en.subject).map(|c| &c.body)
                && is_node_endorsement(x.stmt, &n.node_id())
            {
                x.vouches_for = Some(en.subject);
            }
            if x.vouches_for.is_some() || matches!(x.listing, Listing::Renewal(_)) {
                sweep.push(k);
            }
        }
        // From the top of the chain down, the least `hlc` at a higher
        // `cseq`.
        let mut inverted = Vec::new();
        let mut above = u64::MAX;
        let mut k = entries.len();
        while k > 0 {
            let cseq = entries[k - 1].cseq;
            let mut least = u64::MAX;
            while k > 0 && entries[k - 1].cseq == cseq {
                k -= 1;
                let x = &entries[k];
                least = least.min(x.h);
                if x.vouches_for.is_some() && x.relied && x.h > above {
                    inverted.push(x.h);
                }
            }
            above = above.min(least);
        }
        inverted.sort_unstable();
        ChainTally {
            entries,
            at,
            sweep,
            inverted,
        }
    }

    /// The NodeCert that the subject of kind-2 endorsement `en` renews,
    /// when both are held and share a `node_pk`: only then can the
    /// renewal be outside the quota.
    fn renewed(&self, en: &crate::object::Endorsement) -> Option<Oid> {
        let Some(Body::NodeCert(n)) = self.view.get(&en.subject).map(|c| &c.body) else {
            return None;
        };
        let prev = n.renews?;
        matches!(
            self.view.get(&prev).map(|p| &p.body),
            Some(Body::NodeCert(old)) if old.node_pk == n.node_pk
        )
        .then_some(prev)
    }

    /// The [`Sweep`] that lists the renewals below an entry of `op`'s chain
    /// as this judge would, for an entry in time here: on a judge dated for
    /// §6.8's test, that of its class ([`Self::class_sweep`]).
    fn sweep_for(&self, op: &Kid, t: &ChainTally<'a>) -> Rc<Sweep> {
        self.class_sweep(op, t).unwrap_or_else(|| self.sweep(op, t))
    }

    /// On a judge dated for §6.8's test ([`Self::dated`]), the [`Sweep`] of
    /// `op`'s chain at the latest date with the same Charter in force, the
    /// same root-dated statements in time ([`DateClasses`]) and the same
    /// inverted endorsements of `op` in time ([`ChainTally::inverted`]):
    /// built once for every judge of that class ([`Shared::tops`]).
    ///
    /// It lists every renewal below an endorsement `x` in time here as
    /// this judge would. The pass reads τ only through whether each relied
    /// endorsement of a renewed NodeCert is in time and its signer
    /// certified then. One in time for both judges is certified alike for
    /// both, as the class has the same parameters, OperatorCerts and lifts
    /// in time, and the votes read are dated before it. So the two passes
    /// part only at one dated after this judge's τ + tolerance and no later
    /// than the other's; below `x`, which is dated no later than this
    /// judge's, such a one is inverted, and the class has none so dated.
    fn class_sweep(&self, op: &Kid, t: &ChainTally<'a>) -> ClassSweep {
        let (class, last, _cut_short) = self.class_of(t)?;
        let (k, r, c) = class;
        let key: ClassKey = (*op, self.lenient, k, r, c);
        if let Some(v) = self.shared.tops.borrow().get(&key) {
            return v.clone();
        }
        let top = self.as_of(last);
        let v = (top.class_of(t).is_some_and(|(there, ..)| there == class)
            && top.tol == self.tol
            && top.params == self.params)
            .then(|| top.sweep(op, t));
        #[cfg(test)]
        if v.is_some() {
            swept(usize::from(_cut_short));
        }
        self.shared.tops.borrow_mut().insert(key, v.clone());
        v
    }

    /// On a judge dated for §6.8's test, its class of dates for `op`'s
    /// chain `t`: how many Charters of the whole held chain are in force
    /// (none before the genesis Charter's date), how many root-dated
    /// statements and how many of `t`'s inverted endorsements are in time;
    /// with the latest `hlc` of the class, and whether an inverted
    /// endorsement ends it.
    fn class_of(&self, t: &ChainTally<'a>) -> Option<((usize, usize, usize), u64, bool)> {
        let at = self.dated?;
        let (k, r, mut last) = self.date_class(at);
        let here = self.tau.saturating_add(self.tol);
        let c = t.inverted.partition_point(|h| *h <= here);
        let cut = t.inverted.get(c).map(|h| self.last_before(*h));
        if let Some(l) = cut {
            last = last.min(l).max(at);
        }
        Some(((k, r, c), last, cut.is_some_and(|l| l == last)))
    }

    /// [`Self::class_of`] for `op`'s chain, and the latest `hlc` of the
    /// class: for tests that pin the edges of classes.
    #[cfg(test)]
    pub(super) fn date_class_of(&self, op: &Kid) -> Option<((usize, usize, usize), u64)> {
        let t = self.chain_tally(op);
        self.class_of(&t).map(|(class, last, _)| (class, last))
    }

    /// The latest `hlc` at which a judge dated then, with this judge's
    /// tolerance, does not have a statement dated `h` (ms) in time.
    fn last_before(&self, h: u64) -> u64 {
        let ms = h.saturating_sub(1).saturating_sub(self.tol);
        ms.saturating_mul(1 << 16) | 0xFFFF
    }

    /// The class of date `at` (an `hlc`) for a judge dated then with this
    /// judge's tolerance: how many Charters of the whole held chain are in
    /// force, so 0 before the genesis Charter's date and 1 in its era, and
    /// how many root-dated statements fall in time; and the latest `hlc`
    /// that shares both.
    fn date_class(&self, at: u64) -> (usize, usize, u64) {
        let d = self.shared.dates.get_or_init(|| self.date_classes());
        let next = d.froms.partition_point(|f| *f <= at);
        let in_time = (at >> 16).saturating_add(self.tol);
        let r = d.root_dates.partition_point(|h| *h <= in_time);
        let mut last = u64::MAX;
        if let Some(f) = d.froms.get(next) {
            last = last.min(f.saturating_sub(1));
        }
        if let Some(h) = d.root_dates.get(r) {
            last = last.min(self.last_before(*h));
        }
        (next, r, last.max(at))
    }

    fn date_classes(&self) -> DateClasses {
        let root = self.whole_root();
        let froms = self.in_force(&root).into_iter().map(|(f, _)| f).collect();
        let mut root_dates: Vec<u64> = self
            .view
            .layers()
            .flat_map(|l| l.op_certs.values().chain(l.lifts.values()))
            .flatten()
            .filter_map(|o| self.view.get(o))
            .map(|s| s.header.hlc_ms())
            .collect();
        root_dates.sort_unstable();
        DateClasses { froms, root_dates }
    }

    /// [`Sweep`] of `op`'s chain here, built once per judge.
    fn sweep(&self, op: &Kid, t: &ChainTally<'a>) -> Rc<Sweep> {
        if let Some(s) = self.sweeps.borrow().get(op) {
            return Rc::clone(s);
        }
        let s = Rc::new(self.sweep_uncached(t));
        self.sweeps.borrow_mut().insert(*op, Rc::clone(&s));
        s
    }

    /// One pass, in chain order, over the renewals whose listing turns on τ
    /// and the endorsements of what they renew: each renewal is listed
    /// unless one of those, at a lower `cseq`, counts; and whether that one
    /// counts reads only renewals below it.
    fn sweep_uncached(&self, t: &ChainTally<'a>) -> Sweep {
        // The NodeCerts with a counting node endorsement at a lower `cseq`.
        let mut vouched: HashSet<Oid> = HashSet::new();
        // The `hlc` (ms) of the renewals listed at a lower `cseq`, sorted.
        let mut listed_before: Vec<u64> = Vec::new();
        let mut listed: HashMap<usize, bool> = HashMap::new();
        let mut points: Vec<(u64, u64)> = Vec::new();
        let mut k = 0;
        while k < t.sweep.len() {
            let cseq = t.entries[t.sweep[k]].cseq;
            let mut group_listed = Vec::new();
            let mut group_vouched = Vec::new();
            while k < t.sweep.len() && t.entries[t.sweep[k]].cseq == cseq {
                let i = t.sweep[k];
                k += 1;
                let x = &t.entries[i];
                let l = match x.listing {
                    Listing::Fixed(v) => v,
                    Listing::Renewal(prev) => {
                        let l = !vouched.contains(&prev);
                        listed.insert(i, l);
                        if l {
                            group_listed.push(x.h);
                        }
                        l
                    }
                };
                if let Some(subject) = x.vouches_for {
                    let first =
                        listed_before.partition_point(|lh| lh.saturating_add(x.window) <= x.h);
                    let renewals = (listed_before.len() - first) as u64;
                    let counts = x.relied
                        && self.endorsement_timely(x.stmt)
                        && (!l || x.fixed_before + renewals < x.quota);
                    if counts {
                        group_vouched.push(subject);
                    }
                }
            }
            for h in &group_listed {
                let at = listed_before.partition_point(|lh| lh <= h);
                listed_before.insert(at, *h);
            }
            points.extend(group_listed.into_iter().map(|h| (cseq, h)));
            vouched.extend(group_vouched);
        }
        Sweep {
            listed,
            renewals: Dominance::new(&points),
        }
    }
}

/// Points `(cseq, hlc)` in `cseq` order, for the count of those below a
/// `cseq` that fall within a window before an `hlc`: a merge-sort tree,
/// each question a logarithm squared, however the questions come.
pub(super) struct Dominance {
    cseqs: Vec<u64>,
    /// Leaf `size + i` holds point `i`'s `hlc`; each node above, its
    /// leaves' `hlc`s, sorted.
    tree: Vec<Vec<u64>>,
    size: usize,
}

impl Dominance {
    fn new(points: &[(u64, u64)]) -> Self {
        let size = points.len();
        let mut tree: Vec<Vec<u64>> = vec![Vec::new(); 2 * size];
        for (i, (_, h)) in points.iter().enumerate() {
            tree[size + i] = vec![*h];
        }
        for i in (1..size).rev() {
            let (a, b) = (&tree[2 * i], &tree[2 * i + 1]);
            let mut m = Vec::with_capacity(a.len() + b.len());
            let (mut x, mut y) = (0, 0);
            while x < a.len() || y < b.len() {
                if y == b.len() || (x < a.len() && a[x] <= b[y]) {
                    m.push(a[x]);
                    x += 1;
                } else {
                    m.push(b[y]);
                    y += 1;
                }
            }
            tree[i] = m;
        }
        Self {
            cseqs: points.iter().map(|p| p.0).collect(),
            tree,
            size,
        }
    }

    /// How many points at a `cseq` below `cseq` have an `hlc` within
    /// `window` before `h`: `hlc + window > h`, as `Judge::tallies`
    /// counts them.
    fn within(&self, cseq: u64, h: u64, window: u64) -> u64 {
        let len = self.cseqs.partition_point(|c| *c < cseq);
        let count =
            |v: &[u64]| (v.len() - v.partition_point(|lh| lh.saturating_add(window) <= h)) as u64;
        let (mut l, mut r) = (self.size, self.size + len);
        let mut n = 0;
        while l < r {
            if l & 1 == 1 {
                n += count(&self.tree[l]);
                l += 1;
            }
            if r & 1 == 1 {
                r -= 1;
                n += count(&self.tree[r]);
            }
            l >>= 1;
            r >>= 1;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::Dominance;

    /// The tree counts as a scan of every point does, for every question.
    #[test]
    fn dominance_counts_as_a_scan_does() {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut roll = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for len in [0usize, 1, 2, 3, 5, 8, 13, 31, 64, 100] {
            let mut points: Vec<(u64, u64)> = (0..len).map(|_| (roll(40), roll(1000))).collect();
            points.sort_by_key(|p| p.0);
            let d = Dominance::new(&points);
            for _ in 0..200 {
                let (c, h, w) = (roll(45), roll(1100), roll(300));
                let scan = points
                    .iter()
                    .filter(|(pc, ph)| *pc < c && ph.saturating_add(w) > h)
                    .count() as u64;
                assert_eq!(d.within(c, h, w), scan, "{len} points, {c} {h} {w}");
            }
        }
        // Saturation: a window that runs past the end of time.
        let d = Dominance::new(&[(1, u64::MAX - 1), (2, 5)]);
        assert_eq!(d.within(3, u64::MAX - 1, u64::MAX), 2);
    }
}
