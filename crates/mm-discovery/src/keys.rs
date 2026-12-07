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
}

/// What [`KeyRing::offer`] did with an offered key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// It replaces the newest key.
    Adopted,
    /// The ring already holds it, or something greater.
    Kept,
}

impl KeyRing {
    pub fn new(current: DiscKey, now_ms: u64) -> Self {
        Self {
            current,
            began_ms: now_ms,
            previous: None,
        }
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

    /// A key offered by an allied peer (op 13): adopted when its
    /// (epoch, SHA-256(key)) is greater than the newest held.
    pub fn offer(&mut self, offered: DiscKey, now_ms: u64) -> Offer {
        if !self.current.is_superseded_by(&offered) {
            return Offer::Kept;
        }
        let old = std::mem::replace(&mut self.current, offered);
        self.previous = Some((old, now_ms));
        self.began_ms = now_ms;
        Offer::Adopted
    }

    /// Makes epoch + 1 (a rotation) and returns it.
    pub fn rotate(&mut self, rng: &mut dyn Rng, now_ms: u64) -> DiscKey {
        let next = DiscKey::generate(self.current.epoch.saturating_add(1), rng);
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
    /// When to rotate, and the epoch held when the rotation was planned.
    pending: Option<(u64, u32)>,
}

impl Rotation {
    /// Plans a rotation after a random wait, unless one is pending.
    pub fn trigger(&mut self, ring: &KeyRing, now_ms: u64, rng: &mut dyn Rng, p: &DiscoveryParams) {
        if self.pending.is_none() {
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
    }

    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Whether to rotate now. A newer epoch that arrived while waiting
    /// cancels the rotation; a newest epoch older than `key_rotation`
    /// plans one.
    pub fn due(
        &mut self,
        ring: &KeyRing,
        now_ms: u64,
        rng: &mut dyn Rng,
        p: &DiscoveryParams,
    ) -> bool {
        if now_ms.saturating_sub(ring.began_ms()) >= p.key_rotation.as_millis() as u64 {
            self.trigger(ring, now_ms, rng, p);
        }
        match self.pending {
            Some((_, planned)) if ring.epoch() > planned => {
                self.pending = None;
                false
            }
            Some((at, _)) if now_ms >= at => {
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
        assert_eq!(r.offer(key(2, 9), 10), Offer::Kept);
        assert_eq!(r.offer(key(3, 1), 10), Offer::Kept);
        assert_eq!(r.offer(key(4, 2), 100), Offer::Adopted);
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
        assert_eq!(r.offer(hi.clone(), 1), Offer::Adopted);
        assert_eq!(r.offer(lo.clone(), 2), Offer::Kept);
        assert_eq!(r.current(), &hi);
        // Both keys of the epoch are heard while the loser is kept.
        assert_eq!(r.listening(2, &p), vec![hi, lo]);
    }

    #[test]
    fn hears_the_newest_epoch_and_the_one_before_only() {
        let p = DiscoveryParams::default();
        let mut r = KeyRing::new(key(1, 1), 0);
        r.offer(key(5, 1), 1);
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
        ring.offer(key(3, 3), t + 1);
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
}
