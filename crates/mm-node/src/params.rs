//! Node parameters (design §16). Every timer and limit the node uses is
//! here, with the design's default; nothing is hard-coded elsewhere.

use std::time::Duration;

use mm_net::LinkOverrides;

use crate::item::ItemKind;

/// Parameters of one node: node-local ones (§16.2) and, until the Charter
/// is replicated, the mesh-wide ones the store-and-forward layer reads
/// (§16.1).
#[derive(Clone, Debug, PartialEq)]
pub struct NodeParams {
    /// Overrides of the per-class keep-alive, idle timeout and initial RTT.
    pub link: LinkOverrides,
    /// Initial RTT and idle timeout of accepted connections (§14.1 notes).
    pub server_initial_rtt: Duration,
    pub server_idle_timeout: Duration,
    /// Lower bound of `auth_timeout` (§8.3).
    pub auth_timeout_min: Duration,
    /// Refusals before authentication a minute from one source address
    /// before that address is ignored for `refusal_block` (§8.3
    /// `refusal_limit`).
    pub refusals_per_minute: usize,
    /// Refusals a minute from one host, whatever its ports, before the
    /// whole host is ignored for a while (§8.3 `refusal_limit` by host).
    /// Peers behind one NAT or relay share a host: set it above what they
    /// and the attackers among them can reach together.
    pub refusals_per_minute_per_host: usize,
    /// How long an address or host over its refusal bound is ignored.
    pub refusal_block: Duration,
    /// A refusal before authentication closes after a random wait in this
    /// range (§8.3: 200–800 ms), so a prober cannot tell why from when. A
    /// known peer refused with a status (revoked, expired, suspended) is
    /// closed at once, whatever this says.
    pub refusal_delay: (Duration, Duration),
    /// `backoff_base` / `backoff_cap` (§8.7).
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
    /// A session must last this long to count as a successful contact that
    /// starts the peer's backoff over (§8.7); a shorter one counts as a
    /// failure, so a peer that accepts and then drops is not redialled in
    /// a tight loop.
    pub stable_session: Duration,
    /// `retry_bucket`: dials per second and burst (§8.7).
    pub retry_rate: f64,
    pub retry_burst: u32,
    /// `custody_batch_delay` (§10.4, Charter 43), and its value on severe
    /// links, where each CustodyReceipt saved is a round trip.
    pub custody_batch_delay: Duration,
    pub custody_batch_delay_severe: Duration,
    /// Re-offer an item handed to a neighbour that sent no custody in
    /// this long (the neighbour answers "have" if it holds it).
    pub custody_wait: Duration,
    /// `e2e_timeout`: the origin re-sends an item not accepted in this
    /// long, doubling after each re-send (§10.5).
    pub e2e_timeout: Duration,
    /// `spray_budget` (Charter 22) and `max_hops` (Charter 23).
    pub spray_budget: u32,
    pub max_hops: usize,
    /// `max_envelope_bytes` (Charter 37).
    pub max_envelope_bytes: usize,
    /// `chunk_size` (Charter 27) for objects this node splits.
    pub chunk_size: usize,
    /// The smallest chunk size a Charter may choose (design §11.6: 16 KiB
    /// to 1 MiB, powers of two). An item naming another is refused.
    pub min_chunk_size: u64,
    /// `max_message_bytes` (Charter): an object referenced by an item may
    /// hold at most this many bytes, so at most this over its chunk size
    /// (plus one) chunks.
    pub max_message_bytes: u64,
    /// Queue space offered to neighbours as credit (§10.4). The last
    /// sixteenth is kept for receipts (see [`NodeParams::room_limit`]).
    pub max_queue_bytes: u64,
    /// Base time allowed for one request; the expected transfer time of
    /// its bytes is added on top.
    pub request_timeout: Duration,
    /// Link rate assumed when nothing better is known, for timeouts: the
    /// slowest profile of §19.2, 9.6 kbit/s.
    pub assumed_rate_bytes_per_sec: u64,
    /// Housekeeping period: queue scan, expiry, re-sends.
    pub tick: Duration,
    /// Sessions are re-classified this often (§14.1).
    pub reclassify_interval: Duration,
    /// Of two sessions with one peer dialled by different nodes, the one
    /// dialled by the lower node id survives (§7.4). Before a new session
    /// is refused for that, the held one must answer a probe within this
    /// time plus four round trips (capped by `request_timeout`, but never
    /// below this window); if it
    /// does not, its peer restarted and the new session replaces it.
    pub dup_window: Duration,
    /// A fixed probe timeout in place of the one computed from
    /// `dup_window` and the round trip. Tests set it to make probes fail.
    pub probe_timeout: Option<Duration>,
    /// Holds every Status answer this long. Zero but in tests, which use
    /// it to make a probe from one end slower than the other's.
    pub status_answer_delay: Duration,
    /// Holds each session's trust sync back this long before it starts.
    /// Zero but in tests, which use it to keep one end Syncing after the
    /// other is Ready, as a slow link or a large trust log would.
    pub trust_sync_delay: Duration,
    /// Holds each eager trust push (§9.4) back this long before it is
    /// sent. Zero but in tests, which use it for a push that a slow or
    /// lossy link delays past later requests on the same session.
    pub trust_push_delay: Duration,
    /// Sends of one eager push of trust objects (§9.4) to one peer, the
    /// first included, while each gets no answer (row 37).
    pub trust_push_sends: usize,
    /// Drops the first this many sends of each eager trust push, as if
    /// each got no answer. Zero but in tests, which use it for pushes that
    /// a lossy link loses: the first send, or every one (`u32::MAX`).
    pub trust_push_drops: u32,
    /// The ephemeral TLS certificate is replaced this often (§8.1).
    pub cert_rotation: Duration,
    /// Sessions a peer may run at once (`max_streams`, §15).
    pub max_streams: u32,
    /// How often a node with a trust store asks again for missing operator
    /// chain links and refreshes its chain alerts, besides after each
    /// trust sync and each stored revocation (design v1.4 rows 23, 33).
    pub trust_check_interval: Duration,
    /// How often the §9.1 pruner runs over the trust store.
    pub trust_prune_interval: Duration,
    /// Bytes of objects asked for in one StateDelta page or GetObjects
    /// answer: below the smallest `max_frame` (16 KiB) less 1 KiB of
    /// framing, so a page crosses any link (§8.5).
    pub trust_page_bytes: usize,
    /// Most StateDelta pages one trust sync pulls before the session is
    /// closed (a peer must not keep a session Syncing for ever, §9.4). The
    /// bookmark keeps what was pulled, so an honest log larger than this
    /// finishes over the next sessions.
    pub trust_sync_max_pages: usize,
    /// A dial starts fresh attempts while it makes no progress (see
    /// `mm_net::Transport::dial_with`), but never sooner than this after
    /// the last.
    pub redial_min_wait: Duration,
    /// While the peer stays silent, the wait between fresh attempts
    /// doubles after every attempt, up to this.
    pub redial_max_wait: Duration,
    /// Whether a node that keeps mesh time samples its neighbours' clocks
    /// (design §13.2). Off, it still answers TimeSample, but its offset
    /// never moves.
    pub time_sampling: bool,
    /// Each neighbour's clock is sampled at session start and then this
    /// often, jittered by a tenth either way (§13.2: 10 minutes).
    pub time_sample_interval: Duration,
    /// A sample that failed (timeout, lost link) is tried again after this.
    pub time_sample_retry: Duration,
    /// `time_settle_wait` (design v1.4 row 48): after a start, how long a
    /// node with mesh time waits for its first decision before it dates
    /// what it signs by its own clock (and its kept offset). Until then it
    /// signs, sends and files nothing new: devices and neighbours are told
    /// BUSY and try again. Zero: no wait, as before row 48.
    pub time_settle_wait: Duration,
    /// `link_est_life` (§16.2, row 44): how long a peer's rate estimate,
    /// and the rate it last stated, stand without a newer one.
    pub link_est_life: Duration,
    /// `probe_answer_gap`: at most one LinkProbe (op 15) answered per
    /// session in this time.
    pub probe_answer_gap: Duration,
    /// `probe_retry`: the least wait between two LinkProbes to one peer,
    /// at first. It doubles after each probe up to `probe_retry_max`
    /// (24 h), and returns to this once an estimate has stood that long.
    pub probe_retry: Duration,
    pub probe_retry_max: Duration,
    /// `upload_quota` (§16.2): bytes a mailbox's devices may hold here in
    /// uploads that no message names yet (ChunkPut, §11.6 item 8), all its
    /// devices together. 64 MiB: room for two messages of the largest
    /// size with their padding, tags and rounding, so one always fits
    /// beside another left unsent. The node never applies less than twice
    /// `max_message_bytes` ([`crate::node::upload_quota`]). A chunk list or
    /// piece past it is refused with status 13.
    pub upload_quota: u64,
    /// `upload_grace` (§16.2): a mailbox's uploads that no message names
    /// are collected once it has made no progress on any of them (no chunk
    /// list or whole chunk taken) for this long. A device that comes back
    /// later uploads them again.
    pub upload_grace: Duration,
    /// How often the node looks for uploads past `upload_grace`.
    pub upload_sweep: Duration,
}

impl Default for NodeParams {
    fn default() -> Self {
        Self {
            link: LinkOverrides::default(),
            server_initial_rtt: Duration::from_secs(1),
            server_idle_timeout: Duration::from_secs(600),
            auth_timeout_min: Duration::from_secs(10),
            refusals_per_minute: 5,
            refusals_per_minute_per_host: 20,
            refusal_block: Duration::from_secs(600),
            refusal_delay: (Duration::from_millis(200), Duration::from_millis(800)),
            backoff_base: Duration::from_secs(2),
            backoff_cap: Duration::from_secs(15 * 60),
            stable_session: Duration::from_secs(30),
            retry_rate: 10.0,
            retry_burst: 50,
            custody_batch_delay: Duration::from_secs(2),
            custody_batch_delay_severe: Duration::from_secs(10),
            custody_wait: Duration::from_secs(10 * 60),
            e2e_timeout: Duration::from_secs(60 * 60),
            spray_budget: 2,
            max_hops: 16,
            max_envelope_bytes: 14 * 1024,
            chunk_size: 64 * 1024,
            min_chunk_size: 16 * 1024,
            max_message_bytes: 25 * 1024 * 1024,
            max_queue_bytes: 1 << 30,
            request_timeout: Duration::from_secs(60),
            assumed_rate_bytes_per_sec: 1200,
            tick: Duration::from_secs(1),
            reclassify_interval: Duration::from_secs(60),
            dup_window: Duration::from_secs(10),
            probe_timeout: None,
            status_answer_delay: Duration::ZERO,
            trust_sync_delay: Duration::ZERO,
            trust_push_delay: Duration::ZERO,
            trust_push_sends: 6,
            trust_push_drops: 0,
            cert_rotation: Duration::from_secs(24 * 60 * 60),
            max_streams: 64,
            trust_check_interval: Duration::from_secs(60),
            trust_prune_interval: Duration::from_secs(60 * 60),
            trust_page_bytes: 12 * 1024,
            trust_sync_max_pages: 16 * 1024,
            redial_min_wait: Duration::from_millis(500),
            redial_max_wait: Duration::from_secs(60),
            time_sampling: true,
            time_sample_interval: Duration::from_secs(10 * 60),
            time_sample_retry: Duration::from_secs(30),
            time_settle_wait: Duration::from_secs(120),
            link_est_life: Duration::from_secs(7 * 24 * 3600),
            probe_answer_gap: Duration::from_secs(10 * 60),
            probe_retry: Duration::from_secs(10 * 60),
            probe_retry_max: Duration::from_secs(24 * 3600),
            upload_quota: 64 * 1024 * 1024,
            upload_grace: Duration::from_secs(7 * 24 * 3600),
            upload_sweep: Duration::from_secs(10 * 60),
        }
    }
}

impl NodeParams {
    /// Short timers for tests: dead links noticed in seconds, quick
    /// retries and re-sends. The behaviour is the same, only faster.
    pub fn for_tests() -> Self {
        Self {
            link: LinkOverrides {
                keep_alive: Some(Duration::from_millis(700)),
                idle_timeout: Some(Duration::from_secs(5)),
                initial_rtt: None,
            },
            server_idle_timeout: Duration::from_secs(5),
            auth_timeout_min: Duration::from_secs(8),
            backoff_base: Duration::from_millis(200),
            backoff_cap: Duration::from_secs(2),
            retry_rate: 50.0,
            custody_batch_delay: Duration::from_millis(100),
            custody_batch_delay_severe: Duration::from_millis(500),
            custody_wait: Duration::from_secs(20),
            e2e_timeout: Duration::from_secs(40),
            request_timeout: Duration::from_secs(15),
            tick: Duration::from_millis(100),
            reclassify_interval: Duration::from_secs(5),
            dup_window: Duration::from_secs(3),
            trust_check_interval: Duration::from_secs(2),
            trust_prune_interval: Duration::from_secs(5),
            // A probe-only session's sample waits for a second; with these
            // a test link gets its estimate within a minute.
            probe_answer_gap: Duration::from_secs(5),
            probe_retry: Duration::from_secs(5),
            // Tests of other parts date by the node's own clock from the
            // start, as before row 48; the tests of the hold set a wait.
            time_settle_wait: Duration::ZERO,
            ..Self::default()
        }
    }

    /// How full the queue may get with an item of this kind. Receipts may
    /// use all of `max_queue_bytes`; mail (and an offer that names no kind)
    /// stops a sixteenth short, so a relay full of mail still takes the
    /// receipts that will drain it (§10.8 puts receipts first).
    pub fn room_limit(&self, kind: Option<ItemKind>) -> u64 {
        match kind {
            Some(ItemKind::Receipt) => self.max_queue_bytes,
            _ => self.max_queue_bytes - self.max_queue_bytes / 16,
        }
    }

    /// How long a request that must wait for the session's trust sync (an
    /// item op, or a hooked op such as discovery's op 13) is held at most
    /// before the node answers 11 (BUSY): half `request_timeout`, so the
    /// answer reaches an asker that waits as long as this node would
    /// (design §7.3, §9.4). An asker that waits no longer than this takes
    /// the BUSY for no answer; discovery's op-13 timeout is therefore
    /// never below `request_timeout` (`mm-mail`'s `op13_timeout`).
    pub fn sync_hold(&self) -> Duration {
        self.request_timeout / 2
    }

    /// The timers of the link rate estimate (§14.6).
    pub fn rate_timers(&self) -> crate::rate::RateTimers {
        crate::rate::RateTimers {
            life: self.link_est_life,
            probe_retry: self.probe_retry,
            probe_retry_max: self.probe_retry_max,
        }
    }

    /// Time allowed for a request carrying `bytes` over a link moving
    /// about `rate` bytes a second.
    pub fn timeout_for(&self, bytes: usize, rate: Option<u64>) -> Duration {
        let rate = rate.unwrap_or(self.assumed_rate_bytes_per_sec).max(1);
        self.request_timeout + Duration::from_millis(bytes as u64 * 1000 / rate)
    }
}
