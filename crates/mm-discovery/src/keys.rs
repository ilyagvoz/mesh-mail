//! The discovery key ring and its rotation (design §7.3).
//!
//! A node beacons under its newest key and recognises beacons under the
//! newest and the one before it. A key offered inside an authenticated
//! session replaces the newest when its (epoch, SHA-256(key)) is greater;
//! the replaced key is kept for `keep_previous` (7 days). Rotation: on
//! learning of a revocation or suspension, or once `key_rotation` (30 days)
//! has passed since the newest epoch began, a node waits a random time up
//! to `rotation_jitter` (10 minutes); if no newer epoch reached it
//! meanwhile, it makes epoch + 1 and spreads it. Concurrent rotations
//! converge on the greatest (epoch, hash).
//!
//! Epoch bound (§7.3, row 36). No key above the epoch cap is adopted or
//! made: `cap(t) = 2^24 + (t − 2026-01-01) / 1 min`, a bound every node
//! computes from its clock alone, which rises far faster than an honest
//! mesh's epoch and reaches the top of the 4-byte field only after some
//! eight thousand years. So an allied node can no longer hand on a key at
//! the top epoch: whatever it hands on, a rotation made after its
//! revocation can always take a greater epoch. A rotation waits until
//! epoch + 2 is within the cap (at most two minutes when an insider pushed
//! the mesh to the cap). A key held above the cap (from a kit, or from a
//! clock that ran ahead) counts as no key: the node states no epoch in its
//! Hello and hands the key on to nobody, so its peers send theirs, and a
//! planned rotation makes a fresh key just under the cap. And a node adopts a key from its
//! peers at most once per `adopt_gap` (60 s), whether its epoch or only its
//! hash is greater, so an allied node cannot make the mesh spread a stream
//! of keys. No step bound: two halves of a mesh that were apart for long
//! converge in one adoption, however far apart their epochs.

use mm_admission::beacon::DiscKey;
use mm_admission::rng::Rng;

use crate::params::DiscoveryParams;

/// The keys a node holds.
#[derive(Clone, Debug)]
pub struct KeyRing {
    current: DiscKey,
    /// When `current` began here (adopted or made), in ms.
    began_ms: u64,
    /// The key `current` replaced, and when it was replaced.
    previous: Option<(DiscKey, u64)>,
    /// When a key from a peer was last adopted, in ms. Own rotations
    /// leave it.
    adopted_ms: Option<u64>,
}

/// The epoch cap at `now_ms` (§7.3): `epoch_cap_base` plus one per
/// `epoch_cap_step` since `epoch_cap_origin_ms`, at most `u32::MAX`.
pub fn epoch_cap(now_ms: u64, p: &DiscoveryParams) -> u32 {
    let step = (p.epoch_cap_step.as_millis() as u64).max(1);
    let steps = now_ms.saturating_sub(p.epoch_cap_origin_ms) / step;
    let cap = u64::from(p.epoch_cap_base).saturating_add(steps);
    u32::try_from(cap).unwrap_or(u32::MAX)
}

/// The first time, in ms, at which the cap reaches `epoch`, or `None`
/// if it never does.
pub fn cap_reaches(epoch: u32, p: &DiscoveryParams) -> Option<u64> {
    let step = (p.epoch_cap_step.as_millis() as u64).max(1);
    let over = u64::from(epoch.saturating_sub(p.epoch_cap_base));
    over.checked_mul(step)?.checked_add(p.epoch_cap_origin_ms)
}

/// The epoch a node holding `held` states in its Hello (§8.4 key 7):
/// none when it holds no key, or holds one above its cap (a held-over key
/// counts as none, so its peers send theirs).
pub fn stated_epoch(held: Option<u32>, now_ms: u64, p: &DiscoveryParams) -> Option<u32> {
    held.filter(|&e| e <= epoch_cap(now_ms, p))
}

/// Whether a node with no key yet takes `offered`: only within the cap.
pub fn first_key(offered: &DiscKey, now_ms: u64, p: &DiscoveryParams) -> Offer {
    over_cap(offered.epoch, now_ms, p).unwrap_or(Offer::Adopted)
}

/// The answer to a key above the cap: later (status 4) within
/// `cap_grace` steps, else refused (status 22). `None` within the cap.
fn over_cap(epoch: u32, now_ms: u64, p: &DiscoveryParams) -> Option<Offer> {
    let cap = epoch_cap(now_ms, p);
    if epoch <= cap {
        return None;
    }
    if epoch - cap <= p.cap_grace
        && let Some(at) = cap_reaches(epoch, p)
    {
        return Some(Offer::Later {
            retry_after_ms: at.saturating_sub(now_ms).max(1),
        });
    }
    Some(Offer::Refused)
}

/// What [`KeyRing::offer`] did with an offered key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// It replaces the newest key.
    Adopted,
    /// The ring already holds it, or something greater.
    Kept,
    /// It would be adopted after `retry_after_ms`: the adoption gap has not
    /// passed, or the cap reaches its epoch within `cap_grace` steps
    /// (op 13 answers status 4 with `retry_after_ms`).
    Later { retry_after_ms: u64 },
    /// Its epoch is above the cap by more than `cap_grace` (op 13 answers
    /// status 22). A key handed on near the top of the epoch field.
    Refused,
}

/// What a node keeps of its key ring across restarts (§18.1 `discovery`,
/// row 36): the newest key and when it began here, the previous key and
/// when it was replaced (it is kept until `keep_previous` after that), and
/// when a key from a peer was last adopted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingParts {
    pub current: DiscKey,
    pub began_ms: u64,
    pub previous: Option<(DiscKey, u64)>,
    pub adopted_ms: Option<u64>,
}

impl KeyRing {
    /// A ring as it was stored ([`Self::parts`]).
    pub fn from_parts(p: RingParts) -> Self {
        Self {
            current: p.current,
            began_ms: p.began_ms,
            previous: p.previous,
            adopted_ms: p.adopted_ms,
        }
    }

    /// What is stored of the ring.
    pub fn parts(&self) -> RingParts {
        RingParts {
            current: self.current.clone(),
            began_ms: self.began_ms,
            previous: self.previous.clone(),
            adopted_ms: self.adopted_ms,
        }
    }

    pub fn new(current: DiscKey, now_ms: u64) -> Self {
        Self {
            current,
            began_ms: now_ms,
            previous: None,
            adopted_ms: None,
        }
    }

    /// A ring whose first key came from a peer (a node that started
    /// without one): that adoption counts toward the gap.
    pub fn adopted(current: DiscKey, now_ms: u64) -> Self {
        Self {
            adopted_ms: Some(now_ms),
            ..Self::new(current, now_ms)
        }
    }

    /// The key a node is started on (its kit's), when it already holds a
    /// stored ring: taken only when it is greater than the newest key held
    /// and within the cap, as an operator's fresher kit would be. Not
    /// counted as an adoption from a peer. Returns whether it was taken.
    pub fn take_start_key(&mut self, key: DiscKey, now_ms: u64, p: &DiscoveryParams) -> bool {
        if !self.current.is_superseded_by(&key) || key.epoch > epoch_cap(now_ms, p) {
            return false;
        }
        let old = std::mem::replace(&mut self.current, key);
        self.previous = Some((old, now_ms));
        self.began_ms = now_ms;
        true
    }

    /// The newest key: what beacons are built with and what is handed on.
    pub fn current(&self) -> &DiscKey {
        &self.current
    }

    pub fn epoch(&self) -> u32 {
        self.current.epoch
    }

    /// When the newest epoch began here.
    pub fn began_ms(&self) -> u64 {
        self.began_ms
    }

    /// The previous key, while it is kept.
    pub fn previous(&self, now_ms: u64, p: &DiscoveryParams) -> Option<&DiscKey> {
        let (k, replaced) = self.previous.as_ref()?;
        (now_ms.saturating_sub(*replaced) < p.keep_previous.as_millis() as u64).then_some(k)
    }

    /// The keys a beacon is checked under (§7.2): the newest epoch held
    /// and the one before it. The previous key counts while it is kept and
    /// its epoch is the newest or the one before (two keys of one epoch
    /// meet after concurrent rotations).
    pub fn listening(&self, now_ms: u64, p: &DiscoveryParams) -> Vec<DiscKey> {
        let mut v = vec![self.current.clone()];
        if let Some(prev) = self.previous(now_ms, p)
            && prev.epoch.saturating_add(1) >= self.current.epoch
        {
            v.push(prev.clone());
        }
        v
    }

    /// Whether the newest key is above the cap (a kit's, or kept while
    /// the clock ran ahead): it counts as no key (§7.3, row 36).
    pub fn held_over(&self, now_ms: u64, p: &DiscoveryParams) -> bool {
        self.current.epoch > epoch_cap(now_ms, p)
    }

    /// The epoch to state in the Hello: none while the key is held over.
    pub fn stated_epoch(&self, now_ms: u64, p: &DiscoveryParams) -> Option<u32> {
        stated_epoch(Some(self.current.epoch), now_ms, p)
    }

    /// Whether to hand the newest key to a peer whose Hello stated
    /// `peer_epoch` when a session comes up: never a held-over key, else
    /// as [`Self::should_send`].
    pub fn hands_on(&self, peer_epoch: Option<u64>, now_ms: u64, p: &DiscoveryParams) -> bool {
        !self.held_over(now_ms, p) && self.should_send(peer_epoch)
    }

    /// A key offered by an allied peer (op 13): adopted when its
    /// (epoch, SHA-256(key)) is greater than the newest held, or the newest
    /// held is above the cap; its epoch is within the cap; and `adopt_gap`
    /// has passed since the last key adopted from a peer (§7.3).
    pub fn offer(&mut self, offered: DiscKey, now_ms: u64, p: &DiscoveryParams) -> Offer {
        // A key held above the cap (a kit's, or kept while the clock ran
        // ahead) counts as none: any key within the cap replaces it.
        if !self.held_over(now_ms, p) && !self.current.is_superseded_by(&offered) {
            return Offer::Kept;
        }
        if let Some(answer) = over_cap(offered.epoch, now_ms, p) {
            return answer;
        }
        // A gap that would end more than `adopt_gap` from now means the
        // clock went back: it counts as passed.
        let gap = p.adopt_gap.as_millis() as u64;
        if let Some(at) = self.adopted_ms
            && now_ms >= at
            && now_ms < at.saturating_add(gap)
        {
            return Offer::Later {
                retry_after_ms: at + gap - now_ms,
            };
        }
        self.adopted_ms = Some(now_ms);
        let old = std::mem::replace(&mut self.current, offered);
        self.previous = Some((old, now_ms));
        self.began_ms = now_ms;
        Offer::Adopted
    }

    /// Whether a rotation may make epoch + 1 now: only while epoch + 1 +
    /// `rotate_margin` is within the cap (§7.3).
    pub fn may_rotate(&self, now_ms: u64, p: &DiscoveryParams) -> bool {
        u64::from(self.current.epoch) + 1 + u64::from(p.rotate_margin)
            <= u64::from(epoch_cap(now_ms, p))
    }

    /// Makes epoch + 1 (a rotation) and returns it. The caller checks
    /// [`Self::may_rotate`] first; a node uses [`Self::rotate_within`].
    pub fn rotate(&mut self, rng: &mut dyn Rng, now_ms: u64) -> DiscKey {
        self.replace_with(self.current.epoch.saturating_add(1), rng, now_ms)
    }

    /// A planned rotation, once [`Rotation::due`]: epoch + 1, or, for a
    /// key held over, a fresh key at cap − `rotate_margin`, so that peers
    /// whose clocks run up to that many minutes behind take it (row 36).
    pub fn rotate_within(
        &mut self,
        rng: &mut dyn Rng,
        now_ms: u64,
        p: &DiscoveryParams,
    ) -> DiscKey {
        if self.held_over(now_ms, p) {
            let epoch = epoch_cap(now_ms, p).saturating_sub(p.rotate_margin);
            self.replace_with(epoch, rng, now_ms)
        } else {
            self.rotate(rng, now_ms)
        }
    }

    fn replace_with(&mut self, epoch: u32, rng: &mut dyn Rng, now_ms: u64) -> DiscKey {
        let next = DiscKey::generate(epoch, rng);
        let old = std::mem::replace(&mut self.current, next.clone());
        self.previous = Some((old, now_ms));
        self.began_ms = now_ms;
        next
    }

    /// Whether to send the newest key to a peer whose Hello stated
    /// `peer_epoch` (§7.3: the side with the newer epoch sends op 13).
    ///
    /// Also when the epochs are equal: the Hello carries the epoch only,
    /// and two halves of a partition that each rotated hold the same epoch
    /// with different keys. Were neither to send, they would never
    /// converge, and would stop recognising each other's beacons once the
    /// previous key lapses. The receiver keeps the greater (epoch, hash),
    /// so sending an equal key costs one small request and changes
    /// nothing. A peer that stated no epoch is sent the key too.
    pub fn should_send(&self, peer_epoch: Option<u64>) -> bool {
        peer_epoch.is_none_or(|e| u64::from(self.current.epoch) >= e)
    }
}

/// A pending rotation (§7.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rotation {
    /// When to rotate, and the plan's baseline: the newest epoch held when
    /// the rotation was planned or last triggered.
    pending: Option<(u64, u32)>,
}

impl Rotation {
    /// Plans a rotation after a random wait. If one is already planned,
    /// keeps its time and raises its baseline to the epoch held now
    /// (row 36): a revocation learned after the node took a key from the
    /// revoked node must still rotate past that key, so only an epoch
    /// above the key held when the node learned of it cancels the plan.
    pub fn trigger(&mut self, ring: &KeyRing, now_ms: u64, rng: &mut dyn Rng, p: &DiscoveryParams) {
        if let Some((at, planned)) = self.pending {
            self.pending = Some((at, planned.max(ring.epoch())));
            return;
        }
        let jitter = p.rotation_jitter.as_millis() as u64;
        let mut b = [0u8; 8];
        rng.fill(&mut b);
        let wait = if jitter == 0 {
            0
        } else {
            u64::from_le_bytes(b) % (jitter + 1)
        };
        self.pending = Some((now_ms.saturating_add(wait), ring.epoch()));
    }

    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// The planned rotation: its time and its baseline, as stored.
    pub fn planned(&self) -> Option<(u64, u32)> {
        self.pending
    }

    /// A rotation as it was stored ([`Self::planned`]).
    pub fn from_planned(pending: Option<(u64, u32)>) -> Self {
        Self { pending }
    }

    /// Whether to rotate now. An epoch above the plan's baseline that
    /// arrived while waiting cancels the rotation; a newest epoch older
    /// than `key_rotation` plans one; a rotation that the epoch cap does
    /// not yet allow stays planned; a clock that went back since it was
    /// planned does not hold it. A key held over plans one too, due
    /// without waiting for the cap: [`KeyRing::rotate_within`] then makes
    /// a fresh key under the cap.
    pub fn due(
        &mut self,
        ring: &KeyRing,
        now_ms: u64,
        rng: &mut dyn Rng,
        p: &DiscoveryParams,
    ) -> bool {
        // A key held over counts as none: it plans a rotation too.
        if now_ms.saturating_sub(ring.began_ms()) >= p.key_rotation.as_millis() as u64
            || (ring.held_over(now_ms, p) && self.pending.is_none())
        {
            self.trigger(ring, now_ms, rng, p);
        }
        // A planned time further off than the longest wait means the clock
        // went back since it was planned: the wait counts as passed.
        let jitter = p.rotation_jitter.as_millis() as u64;
        if let Some((at, planned)) = self.pending
            && at > now_ms.saturating_add(jitter)
        {
            self.pending = Some((now_ms, planned));
        }
        match self.pending {
            Some((_, planned)) if ring.epoch() > planned => {
                self.pending = None;
                false
            }
            // A rotation waits, still planned, until the cap leaves room.
            Some((at, _))
                if now_ms >= at && (ring.may_rotate(now_ms, p) || ring.held_over(now_ms, p)) =>
            {
                self.pending = None;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use mm_admission::rng::SeededRng;

    use super::*;

    const DAY: u64 = 86_400_000;

    fn key(epoch: u32, b: u8) -> DiscKey {
        DiscKey {
            epoch,
            key: [b; 32],
        }
    }

    #[test]
    fn adopts_only_a_greater_epoch_or_hash_and_keeps_the_previous_seven_days() {
        let p = DiscoveryParams::default();
        let mut r = KeyRing::new(key(3, 1), 0);
        assert_eq!(r.offer(key(2, 9), 10, &p), Offer::Kept);
        assert_eq!(r.offer(key(3, 1), 10, &p), Offer::Kept);
        assert_eq!(r.offer(key(4, 2), 100, &p), Offer::Adopted);
        assert_eq!(r.current(), &key(4, 2));
        assert_eq!(r.listening(100, &p), vec![key(4, 2), key(3, 1)]);
        assert_eq!(r.listening(100 + 7 * DAY - 1, &p).len(), 2);
        assert_eq!(r.listening(100 + 7 * DAY, &p), vec![key(4, 2)]);
        // At an equal epoch the greater hash wins, and only it.
        let (x, y) = (key(4, 7), key(4, 8));
        let (lo, hi) = if x.is_superseded_by(&y) {
            (x, y)
        } else {
            (y, x)
        };
        let mut r = KeyRing::new(lo.clone(), 0);
        assert_eq!(r.offer(hi.clone(), 1, &p), Offer::Adopted);
        assert_eq!(r.offer(lo.clone(), 2, &p), Offer::Kept);
        assert_eq!(r.current(), &hi);
        // Both keys of the epoch are heard while the loser is kept.
        assert_eq!(r.listening(2, &p), vec![hi, lo]);
    }

    #[test]
    fn a_ring_rebuilt_from_its_parts_is_the_same_ring() {
        let p = DiscoveryParams::default();
        let mut r = KeyRing::new(key(3, 1), 10);
        assert_eq!(r.offer(key(4, 2), 100, &p), Offer::Adopted);
        let back = KeyRing::from_parts(r.parts());
        assert_eq!(back.parts(), r.parts());
        assert_eq!(back.current(), &key(4, 2));
        assert_eq!(back.began_ms(), 100);
        assert_eq!(back.listening(200, &p), vec![key(4, 2), key(3, 1)]);
        // The adoption gap runs on from the stored adoption.
        let mut back = back;
        assert!(matches!(
            back.offer(key(5, 2), 200, &p),
            Offer::Later { .. }
        ));
        let rot = Rotation::from_planned(Some((7, 4)));
        assert_eq!(rot.planned(), Some((7, 4)));
        assert_eq!(Rotation::from_planned(None), Rotation::default());
    }

    #[test]
    fn hears_the_newest_epoch_and_the_one_before_only() {
        let p = DiscoveryParams::default();
        let mut r = KeyRing::new(key(1, 1), 0);
        r.offer(key(5, 1), 1, &p);
        // Epoch 1 is not the one before 5: not listened to, though kept.
        assert!(r.previous(1, &p).is_some());
        assert_eq!(r.listening(1, &p), vec![key(5, 1)]);
    }

    #[test]
    fn sends_when_newer_or_equal_or_unknown() {
        let r = KeyRing::new(key(4, 1), 0);
        assert!(r.should_send(Some(3)));
        assert!(r.should_send(Some(4)));
        assert!(!r.should_send(Some(5)));
        assert!(r.should_send(None));
    }

    #[test]
    fn rotation_waits_and_a_newer_epoch_cancels_it() {
        let p = DiscoveryParams::default();
        let mut rng = SeededRng::new(1);
        let mut ring = KeyRing::new(key(1, 1), 0);
        let mut rot = Rotation::default();
        rot.trigger(&ring, 1000, &mut rng, &p);
        assert!(rot.is_pending());
        // Not before the jittered wait has passed (at most 10 minutes).
        let mut fired = None;
        for t in (1000..=1000 + 600_000).step_by(1000) {
            if rot.due(&ring, t, &mut rng, &p) {
                fired = Some(t);
                break;
            }
        }
        let t = fired.expect("rotates within the jitter");
        let next = ring.rotate(&mut rng, t);
        assert_eq!(next.epoch, 2);
        assert_eq!(ring.listening(t, &p).len(), 2);

        // A newer epoch that arrives during the wait cancels it.
        rot.trigger(&ring, t, &mut rng, &p);
        ring.offer(key(3, 3), t + 1, &p);
        assert!(!rot.due(&ring, t + 600_001, &mut rng, &p));
        assert!(!rot.is_pending());
    }

    #[test]
    fn an_old_epoch_plans_a_rotation() {
        let p = DiscoveryParams {
            rotation_jitter: std::time::Duration::ZERO,
            ..DiscoveryParams::default()
        };
        let mut rng = SeededRng::new(2);
        let ring = KeyRing::new(key(1, 1), 0);
        let mut rot = Rotation::default();
        assert!(!rot.due(&ring, 30 * DAY - 1, &mut rng, &p));
        assert!(rot.due(&ring, 30 * DAY, &mut rng, &p));
    }

    /// Unix ms at which the default cap is `cap`.
    fn when_cap_is(cap: u32, p: &DiscoveryParams) -> u64 {
        cap_reaches(cap, p).unwrap()
    }

    #[test]
    fn the_cap_starts_at_2_to_the_24_and_rises_one_a_minute() {
        let p = DiscoveryParams::default();
        assert_eq!(epoch_cap(0, &p), 1 << 24);
        assert_eq!(epoch_cap(p.epoch_cap_origin_ms, &p), 1 << 24);
        assert_eq!(epoch_cap(p.epoch_cap_origin_ms + 59_999, &p), 1 << 24);
        assert_eq!(epoch_cap(p.epoch_cap_origin_ms + 60_000, &p), (1 << 24) + 1);
        // A year on: 525,600 more.
        let year = 365 * DAY;
        assert_eq!(
            epoch_cap(p.epoch_cap_origin_ms + year, &p),
            (1 << 24) + 525_600
        );
        // It reaches the top of the 4-byte field only after 8,000 years.
        assert!(epoch_cap(p.epoch_cap_origin_ms + 8_000 * year, &p) < u32::MAX);
        assert_eq!(epoch_cap(u64::MAX, &p), u32::MAX);
        let t = when_cap_is((1 << 24) + 10, &p);
        assert_eq!(epoch_cap(t, &p), (1 << 24) + 10);
        assert_eq!(epoch_cap(t - 1, &p), (1 << 24) + 9);
    }

    #[test]
    fn a_key_above_the_cap_is_refused_and_one_just_above_comes_later() {
        let p = DiscoveryParams::default();
        let cap = (1 << 24) + 1000;
        let t = when_cap_is(cap, &p);
        let mut r = KeyRing::new(key(7, 1), t);
        // The probe's plant: the top epoch.
        assert_eq!(r.offer(key(u32::MAX, 0x42), t, &p), Offer::Refused);
        assert_eq!(
            r.offer(key(cap + p.cap_grace + 1, 2), t, &p),
            Offer::Refused
        );
        // Within the grace: later, when the cap reaches it.
        assert_eq!(
            r.offer(key(cap + 3, 2), t, &p),
            Offer::Later {
                retry_after_ms: 3 * 60_000
            }
        );
        assert_eq!(r.epoch(), 7);
        assert_eq!(r.offer(key(cap + 3, 2), t + 3 * 60_000, &p), Offer::Adopted);
        // The grace's edge: `cap_grace` above is later, one more refused.
        let mut r = KeyRing::new(key(7, 1), t);
        assert!(matches!(
            r.offer(key(cap + p.cap_grace, 2), t, &p),
            Offer::Later { .. }
        ));
        assert_eq!(
            r.offer(key(cap + p.cap_grace + 1, 2), t, &p),
            Offer::Refused
        );
        // A node with no key yet: the same bound.
        assert_eq!(first_key(&key(u32::MAX, 1), t, &p), Offer::Refused);
        assert_eq!(first_key(&key(cap, 1), t, &p), Offer::Adopted);
    }

    #[test]
    fn a_key_from_a_peer_at_most_once_per_adopt_gap() {
        let p = DiscoveryParams::default();
        let gap = p.adopt_gap.as_millis() as u64;
        let mut r = KeyRing::new(key(3, 1), 0);
        assert_eq!(r.offer(key(4, 1), 1000, &p), Offer::Adopted);
        assert_eq!(
            r.offer(key(5, 1), 1001, &p),
            Offer::Later {
                retry_after_ms: gap - 1
            }
        );
        // A key of the held epoch with a greater hash counts too: else an
        // allied node could make the mesh spread keys of rising hash, made
        // in advance and sent in order, with no pause.
        let best = (2..=20u8)
            .map(|b| key(4, b))
            .reduce(|a, b| if a.is_superseded_by(&b) { b } else { a })
            .unwrap();
        assert!(key(4, 1).is_superseded_by(&best));
        assert_eq!(
            r.offer(best.clone(), 1002, &p),
            Offer::Later {
                retry_after_ms: gap - 2
            }
        );
        assert_eq!(r.offer(best.clone(), 1000 + gap, &p), Offer::Adopted);
        assert_eq!(r.current(), &best);
        assert_eq!(
            r.offer(key(5, 1), 1000 + gap + 1, &p),
            Offer::Later {
                retry_after_ms: gap - 1
            }
        );
        assert_eq!(r.offer(key(5, 1), 1000 + 2 * gap, &p), Offer::Adopted);
        // Its own rotations are not counted.
        let mut rng = SeededRng::new(3);
        r.rotate(&mut rng, 1000 + 2 * gap + 1);
        assert_eq!(r.epoch(), 6);
        assert_eq!(
            r.offer(key(7, 1), 1000 + 2 * gap + 2, &p),
            Offer::Later {
                retry_after_ms: gap - 2
            }
        );
        // A ring whose first key came from a peer counts that adoption.
        let mut f = KeyRing::adopted(key(4, 1), 1000);
        assert_eq!(
            f.offer(key(5, 1), 1000, &p),
            Offer::Later {
                retry_after_ms: gap
            }
        );
    }

    #[test]
    fn a_clock_that_went_back_does_not_hold_the_gap() {
        // A node a day ahead adopts a key, then its clock steps back a day
        // (§13.2: an unsynced node steps once). The gap counts as passed.
        let p = DiscoveryParams::default();
        let mut r = KeyRing::new(key(3, 1), 0);
        assert_eq!(r.offer(key(4, 1), 1000 + DAY, &p), Offer::Adopted);
        assert_eq!(r.offer(key(5, 1), 1000, &p), Offer::Adopted);
        // And the gap runs again from the new clock.
        assert!(matches!(r.offer(key(6, 1), 1001, &p), Offer::Later { .. }));
    }

    #[test]
    fn a_key_held_above_the_cap_counts_as_none() {
        // A kit made before the cap, or a key kept while the clock ran
        // ahead: any key within the cap replaces it, also a lower one.
        let p = DiscoveryParams::default();
        let cap = (1 << 24) + 1000;
        let t = when_cap_is(cap, &p);
        let mut r = KeyRing::new(key(u32::MAX, 0x42), t);
        assert!(r.held_over(t, &p));
        assert_eq!(r.offer(key(u32::MAX - 5, 1), t, &p), Offer::Refused);
        assert_eq!(r.offer(key(9, 1), t, &p), Offer::Adopted);
        assert_eq!(r.current(), &key(9, 1));
        assert!(!r.held_over(t, &p));
        // From then on the usual order holds.
        assert_eq!(r.offer(key(8, 1), t + DAY, &p), Offer::Kept);
    }

    #[test]
    fn a_held_over_key_is_stated_as_none_and_handed_on_to_nobody() {
        // Else its peers, seeing a newer epoch in its Hello, never send
        // theirs, and the node keeps the key until its cap catches up.
        let p = DiscoveryParams::default();
        let cap = (1 << 24) + 1000;
        let t = when_cap_is(cap, &p);
        let r = KeyRing::new(key(cap + 1, 0x42), t);
        assert_eq!(r.stated_epoch(t, &p), None);
        assert_eq!(stated_epoch(Some(cap + 1), t, &p), None);
        assert!(!r.hands_on(Some(5), t, &p));
        assert!(!r.hands_on(None, t, &p));
        // A peer that hears no epoch sends its key, and it is taken.
        let peer = KeyRing::new(key(cap - 10, 1), t);
        assert!(peer.hands_on(r.stated_epoch(t, &p).map(u64::from), t, &p));
        let mut r2 = r.clone();
        assert_eq!(r2.offer(peer.current().clone(), t, &p), Offer::Adopted);
        // A minute on, the cap reaches it: stated and handed on again.
        assert_eq!(r.stated_epoch(t + 60_000, &p), Some(cap + 1));
        assert!(r.hands_on(Some(5), t + 60_000, &p));
        assert!(!r.hands_on(Some(u64::from(cap) + 2), t + 60_000, &p));
        assert_eq!(stated_epoch(None, t, &p), None);
    }

    #[test]
    fn a_clock_that_went_back_does_not_hold_a_planned_rotation() {
        // Planned while the clock ran a day ahead, then the clock steps
        // back: the rotation is made at once, not a day later.
        let p = DiscoveryParams::default();
        let mut rng = SeededRng::new(8);
        let ring = KeyRing::new(key(5, 1), 0);
        let mut rot = Rotation::default();
        rot.trigger(&ring, 10 * DAY, &mut rng, &p);
        assert!(rot.due(&ring, 9 * DAY, &mut rng, &p));
        // Within the longest wait, the plan's own time holds.
        let mut rot = Rotation::default();
        rot.trigger(&ring, 10 * DAY, &mut rng, &p);
        let wait = rot.pending.unwrap().0 - 10 * DAY;
        if wait > 0 {
            assert!(!rot.due(&ring, 10 * DAY, &mut rng, &p));
        }
        assert!(rot.due(&ring, 10 * DAY + wait, &mut rng, &p));
    }

    #[test]
    fn a_planned_rotation_on_a_held_over_key_makes_a_fresh_one_under_the_cap() {
        let p = DiscoveryParams {
            rotation_jitter: std::time::Duration::ZERO,
            ..DiscoveryParams::default()
        };
        let cap = (1 << 24) + 1000;
        let t = when_cap_is(cap, &p);
        let mut rng = SeededRng::new(5);
        let mut r = KeyRing::new(key(u32::MAX, 0x42), t);
        let mut rot = Rotation::default();
        rot.trigger(&r, t, &mut rng, &p);
        assert!(rot.due(&r, t, &mut rng, &p));
        let k = r.rotate_within(&mut rng, t, &p);
        assert_eq!(k.epoch, cap - p.rotate_margin);
        assert_eq!(r.current(), &k);
        assert!(!r.held_over(t, &p));
        assert_eq!(r.stated_epoch(t, &p), Some(cap - p.rotate_margin));
        // Within the cap, `rotate_within` is the usual epoch + 1.
        assert_eq!(r.rotate_within(&mut rng, t, &p).epoch, k.epoch + 1);
        // Unplanned, a held-over key plans a rotation of its own, after
        // the usual random wait.
        let p = DiscoveryParams::default();
        let mut r = KeyRing::new(key(u32::MAX, 0x42), t);
        let mut idle = Rotation::default();
        let mut fired = None;
        for s in (t..=t + 600_000).step_by(1000) {
            if idle.due(&r, s, &mut rng, &p) {
                fired = Some(s);
                break;
            }
        }
        let s = fired.expect("a held-over key is rotated within the jitter");
        assert_eq!(r.rotate_within(&mut rng, s, &p).epoch, epoch_cap(s, &p) - 1);
        assert!(!r.held_over(s, &p));
        assert!(!idle.is_pending());
    }

    #[test]
    fn a_revocation_learned_while_a_rotation_is_planned_still_rotates_past_the_key_taken() {
        // A rotation is already planned (an earlier revocation, or the
        // 30-day timer) when the insider hands on a key at the cap. The
        // node takes it, and only then learns that the insider is revoked.
        let p = DiscoveryParams {
            rotation_jitter: std::time::Duration::from_secs(600),
            ..DiscoveryParams::default()
        };
        let cap = (1 << 24) + 3000;
        let t = when_cap_is(cap, &p);
        let mut rng = SeededRng::new(6);
        let mut ring = KeyRing::new(key(cap - 500, 1), t - DAY);
        let mut rot = Rotation::default();
        rot.trigger(&ring, t, &mut rng, &p);
        assert_eq!(ring.offer(key(cap, 0x42), t + 1000, &p), Offer::Adopted);
        rot.trigger(&ring, t + 2000, &mut rng, &p);
        // The plan stands, and fires once the cap leaves room.
        let mut fired = None;
        for s in (t + 2000..=t + 2000 + 900_000).step_by(1000) {
            if rot.due(&ring, s, &mut rng, &p) {
                fired = Some(s);
                break;
            }
        }
        let s = fired.expect("the planned rotation still fires");
        assert_eq!(ring.rotate(&mut rng, s).epoch, cap + 1);
    }

    #[test]
    fn a_key_above_the_baseline_cancels_the_plan_but_an_equal_one_does_not() {
        let p = DiscoveryParams::default();
        let cap = (1 << 24) + 3000;
        let t = when_cap_is(cap, &p);
        let mut rng = SeededRng::new(7);
        let mut ring = KeyRing::new(key(cap - 500, 1), t - DAY);
        let mut rot = Rotation {
            pending: Some((t + 300_000, cap - 500)),
        };
        // An equal epoch with a greater hash is taken, and the plan stands.
        assert_eq!(ring.offer(key(cap - 500, 9), t + 1000, &p), Offer::Adopted);
        assert!(!rot.due(&ring, t + 1000, &mut rng, &p));
        assert!(rot.is_pending());
        // A rotation from elsewhere, above the baseline, cancels it.
        assert_eq!(
            ring.offer(key(cap - 499, 1), t + 70_000, &p),
            Offer::Adopted
        );
        assert!(!rot.due(&ring, t + 70_000, &mut rng, &p));
        assert!(!rot.is_pending());
    }

    #[test]
    fn halves_far_apart_converge_in_one_adoption() {
        // No step bound: whatever an honest half reached, the other half
        // takes it in one adoption.
        let p = DiscoveryParams::default();
        let t = when_cap_is((1 << 24) + 500_000, &p);
        let mut r = KeyRing::new(key(5, 1), t);
        assert_eq!(r.offer(key(5 + 1_000_000, 9), t, &p), Offer::Adopted);
    }

    #[test]
    fn a_rotation_waits_until_the_cap_leaves_room() {
        let p = DiscoveryParams {
            rotation_jitter: std::time::Duration::ZERO,
            ..DiscoveryParams::default()
        };
        let cap = (1 << 24) + 2000;
        let t = when_cap_is(cap, &p);
        let mut rng = SeededRng::new(4);
        // An insider pushed the ring to the cap.
        let mut ring = KeyRing::new(key(cap, 0x42), t);
        let mut rot = Rotation::default();
        rot.trigger(&ring, t, &mut rng, &p);
        assert!(!ring.may_rotate(t, &p));
        assert!(!rot.due(&ring, t, &mut rng, &p));
        assert!(!rot.due(&ring, t + 60_000, &mut rng, &p));
        assert!(rot.is_pending(), "still planned");
        // Two steps later the cap leaves room for epoch + 1 and a margin.
        assert!(rot.due(&ring, t + 120_000, &mut rng, &p));
        let next = ring.rotate(&mut rng, t + 120_000);
        assert_eq!(next.epoch, cap + 1);
        // A peer whose clock is a minute behind takes it.
        let mut peer = KeyRing::new(key(cap, 0x42), t);
        assert_eq!(peer.offer(next, t + 60_000, &p), Offer::Adopted);
    }
}
