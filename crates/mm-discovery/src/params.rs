//! Discovery's timers and limits, with the design's defaults (§7, §16.2).

use std::time::Duration;

/// 2026-01-01T00:00:00Z in Unix milliseconds: where the epoch cap starts
/// to rise (§7.3).
pub const EPOCH_CAP_ORIGIN_MS: u64 = 1_767_225_600_000;

/// Every timer and limit discovery uses. Tests shorten them; a node reads
/// them from its configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveryParams {
    /// UDP port beacons go to (§7.2, `beacon_port`).
    pub beacon_port: u16,
    /// Beacon interval during `beacon_fast_for` after a start or an
    /// interface change (§7.2: 5 s).
    pub beacon_fast: Duration,
    /// How long beacons go at `beacon_fast` (§7.2: the first minute).
    pub beacon_fast_for: Duration,
    /// The interval doubles up to this (§7.2: 60 s).
    pub beacon_slow: Duration,
    /// Random jitter on every interval, as a share of it (§7.2: ±20%).
    pub beacon_jitter: f64,
    /// A node dials a node it heard by beacon again at most this often,
    /// unless the address changed: a beacon every 5 s must not defeat the
    /// dial backoff (§8.7).
    pub beacon_redial: Duration,
    /// How often the hint list (the allied node ids) is rebuilt from the
    /// trust set at most, beside every change of the trust set.
    pub allied_refresh: Duration,
    /// `disc_key_rotation` (§7.3, §16.1: 30 days).
    pub key_rotation: Duration,
    /// Before rotating, wait a random time up to this (§7.3: 10 minutes),
    /// so concurrent rotations are few.
    pub rotation_jitter: Duration,
    /// How long the previous key is kept after a newer one is adopted
    /// (§7.3: 7 days).
    pub keep_previous: Duration,
    /// A joiner whose key is stale tries at most this many authenticated
    /// attempts per beacon source address, one per kit contact (§7.6: 8).
    pub stale_attempts: usize,
    /// Then it gives up on that address for this long (§7.6: 30 minutes).
    pub stale_give_up: Duration,
    /// At least this long between two attempts at one address, so the
    /// responder's per-address refusal limit (§8.3: 5 a minute) is never
    /// reached.
    pub stale_gap: Duration,
    /// How long a kit contact's first recorded address is given before
    /// its other addresses are tried, one at a time.
    pub contact_fallback: Duration,
    /// Beacon source addresses tracked for stale-key attempts at most.
    pub stale_sources: usize,
    /// `max_active_peers` (§7.4, §16.2: 8).
    pub max_active_peers: usize,
    /// Candidates kept beyond the active set (§7.4: 32).
    pub max_candidates: usize,
    /// How often the active set is reviewed (§7.4: 5 minutes, jittered).
    pub review_interval: Duration,
    /// How often discovery's own loop wakes (key rotation, trust changes).
    pub tick: Duration,
    /// Timeout of an op-13 call. It must be above the peer's hold of an
    /// op 13 that waits for the trust sync (half the node's
    /// `request_timeout`, §7.3), or a BUSY answer arrives after the call
    /// gave up and counts toward `key_sends` as no answer; a mail node's
    /// wiring raises it to the node's own `request_timeout`
    /// (`mm-mail`'s `op13_timeout`).
    pub request_timeout: Duration,
    /// Wait before an op-13 call that got no answer is sent again on the
    /// same session; it doubles each time, up to `key_resend_max`.
    pub key_resend: Duration,
    pub key_resend_max: Duration,
    /// Op-13 calls on one session for one key, the first included.
    pub key_sends: usize,
    /// A key that a peer refused as above its cap (status 22) is offered
    /// again on the same session this often, while it is still the newest
    /// key held and the session lives. These offers are not counted in
    /// `key_sends` (§7.3: one hour).
    pub key_reoffer: Duration,
    /// The epoch cap (§7.3): no key above `cap(t)` is adopted or made,
    /// where `cap(t) = epoch_cap_base + (t − epoch_cap_origin_ms) /
    /// epoch_cap_step` (at most `u32::MAX`; `epoch_cap_base` before the
    /// origin). Protocol constants, the same at every node: 2^24,
    /// 2026-01-01T00:00:00Z, one minute. A node keeps the defaults and
    /// never reads them from its configuration; only tests change them.
    pub epoch_cap_base: u32,
    pub epoch_cap_origin_ms: u64,
    pub epoch_cap_step: Duration,
    /// A rotation makes epoch + 1 only while epoch + 1 + `rotate_margin`
    /// is within the cap, so peers whose clocks run up to that many steps
    /// behind take it at once (§7.3: 1).
    pub rotate_margin: u32,
    /// An offered epoch at most this many steps above the cap is answered
    /// "later" (status 4, until the cap reaches it); one further above is
    /// refused (status 22) (§7.3: 20, so a sender's resends, waiting at
    /// most `key_resend_max` each, outlast the wait).
    pub cap_grace: u32,
    /// A node adopts a key from its peers at most once per this
    /// (`disc_adopt_gap`, §7.3, §16.2: 60 s), whether its epoch or only its
    /// hash is greater. Its own rotations are not counted.
    pub adopt_gap: Duration,
}

impl Default for DiscoveryParams {
    fn default() -> Self {
        Self {
            beacon_port: mm_admission::beacon::BEACON_PORT,
            beacon_fast: Duration::from_secs(5),
            beacon_fast_for: Duration::from_secs(60),
            beacon_slow: Duration::from_secs(60),
            beacon_jitter: 0.2,
            beacon_redial: Duration::from_secs(60),
            allied_refresh: Duration::from_secs(30),
            key_rotation: Duration::from_secs(30 * 86_400),
            rotation_jitter: Duration::from_secs(600),
            keep_previous: Duration::from_secs(7 * 86_400),
            stale_attempts: 8,
            stale_give_up: Duration::from_secs(1800),
            stale_gap: Duration::from_secs(15),
            contact_fallback: Duration::from_secs(10),
            stale_sources: 256,
            max_active_peers: 8,
            max_candidates: 32,
            review_interval: Duration::from_secs(300),
            tick: Duration::from_secs(1),
            request_timeout: Duration::from_secs(60),
            key_resend: Duration::from_secs(5),
            key_resend_max: Duration::from_secs(300),
            key_sends: 6,
            key_reoffer: Duration::from_secs(3600),
            epoch_cap_base: 1 << 24,
            epoch_cap_origin_ms: EPOCH_CAP_ORIGIN_MS,
            epoch_cap_step: Duration::from_secs(60),
            rotate_margin: 1,
            cap_grace: 20,
            adopt_gap: Duration::from_secs(60),
        }
    }
}
