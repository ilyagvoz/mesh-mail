//! Node parameters (design §16). Every timer and limit the node uses is
//! here, with the design's default; nothing is hard-coded elsewhere.

use std::time::Duration;

use mm_net::LinkOverrides;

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
    /// `backoff_base` / `backoff_cap` (§8.7).
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
    /// `retry_bucket`: dials per second and burst (§8.7).
    pub retry_rate: f64,
    pub retry_burst: u32,
    /// `custody_batch_delay` (§10.4, Charter 43).
    pub custody_batch_delay: Duration,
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
    /// Queue space offered to neighbours as credit (§10.4).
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
    /// Two sessions with one peer established within this window are a
    /// simultaneous dial: the one initiated by the lower node id survives
    /// (§7.4). Further apart, the newer one replaces the older, which is
    /// what a peer that restarted needs.
    pub dup_window: Duration,
    /// The ephemeral TLS certificate is replaced this often (§8.1).
    pub cert_rotation: Duration,
    /// Sessions a peer may run at once (`max_streams`, §15).
    pub max_streams: u32,
}

impl Default for NodeParams {
    fn default() -> Self {
        Self {
            link: LinkOverrides::default(),
            server_initial_rtt: Duration::from_secs(1),
            server_idle_timeout: Duration::from_secs(600),
            auth_timeout_min: Duration::from_secs(10),
            backoff_base: Duration::from_secs(2),
            backoff_cap: Duration::from_secs(15 * 60),
            retry_rate: 10.0,
            retry_burst: 50,
            custody_batch_delay: Duration::from_secs(2),
            custody_wait: Duration::from_secs(10 * 60),
            e2e_timeout: Duration::from_secs(60 * 60),
            spray_budget: 2,
            max_hops: 16,
            max_envelope_bytes: 14 * 1024,
            chunk_size: 64 * 1024,
            max_queue_bytes: 1 << 30,
            request_timeout: Duration::from_secs(60),
            assumed_rate_bytes_per_sec: 1200,
            tick: Duration::from_secs(1),
            reclassify_interval: Duration::from_secs(60),
            dup_window: Duration::from_secs(10),
            cert_rotation: Duration::from_secs(24 * 60 * 60),
            max_streams: 64,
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
            custody_wait: Duration::from_secs(20),
            e2e_timeout: Duration::from_secs(40),
            request_timeout: Duration::from_secs(15),
            tick: Duration::from_millis(100),
            reclassify_interval: Duration::from_secs(5),
            dup_window: Duration::from_secs(3),
            ..Self::default()
        }
    }

    /// Time allowed for a request carrying `bytes` over a link moving
    /// about `rate` bytes a second.
    pub fn timeout_for(&self, bytes: usize, rate: Option<u64>) -> Duration {
        let rate = rate.unwrap_or(self.assumed_rate_bytes_per_sec).max(1);
        self.request_timeout + Duration::from_millis(bytes as u64 * 1000 / rate)
    }
}
