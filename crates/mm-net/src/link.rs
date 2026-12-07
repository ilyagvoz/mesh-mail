//! Link classes and the QUIC settings each one gets (design §14.1).

use std::sync::Arc;
use std::time::Duration;

use quinn::{AckFrequencyConfig, IdleTimeout, TransportConfig, VarInt};

/// How good a link is, from measured or remembered round-trip time,
/// bandwidth and loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinkClass {
    /// bandwidth < 32 kbit/s, or RTT > 1.5 s, or loss > 10%.
    Severe,
    /// bandwidth < 512 kbit/s, or RTT > 400 ms, or loss > 3%.
    Constrained,
    /// Anything else that is not a LAN.
    Wan,
    /// RTT < 10 ms and bandwidth > 50 Mbit/s; with no bandwidth known,
    /// RTT < 10 ms alone (row 44).
    Lan,
}

/// What is known about a link. Unknown values do not push the class either
/// way.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LinkEstimate {
    pub srtt: Option<Duration>,
    pub bw_kbps: Option<u64>,
    /// Share of packets lost, 0..=1.
    pub loss: Option<f64>,
}

impl LinkClass {
    /// The first rule that matches, as in design §14.1. With nothing known
    /// the link counts as WAN. Where the bandwidth is not known (or reads
    /// "fast", which callers pass as unknown) the bandwidth clauses do not
    /// apply, and an RTT under 10 ms alone makes a link LAN (row 44).
    pub fn classify(e: &LinkEstimate) -> Self {
        let rtt = e.srtt.map(|d| d.as_millis() as u64);
        let bw = e.bw_kbps;
        let loss = e.loss;
        if bw.is_some_and(|b| b < 32)
            || rtt.is_some_and(|r| r > 1500)
            || loss.is_some_and(|l| l > 0.10)
        {
            Self::Severe
        } else if bw.is_some_and(|b| b < 512)
            || rtt.is_some_and(|r| r > 400)
            || loss.is_some_and(|l| l > 0.03)
        {
            Self::Constrained
        } else if rtt.is_some_and(|r| r < 10) && bw.is_none_or(|b| b > 50_000) {
            Self::Lan
        } else {
            Self::Wan
        }
    }

    /// The design's defaults for this class.
    pub fn settings(self) -> LinkSettings {
        // How long a peer on a slow link may hold an ACK back. At 9.6
        // kbit/s a full packet takes a second to arrive, so a shorter wait
        // would ACK every packet alone; QUIC caps it at the round trip.
        const SLOW_ACK_DELAY: Duration = Duration::from_millis(1000);
        const KIB: u64 = 1024;
        const MIB: u64 = 1024 * KIB;
        match self {
            Self::Lan => LinkSettings {
                class: self,
                initial_rtt: Duration::from_millis(10),
                keep_alive: Duration::from_secs(10),
                idle_timeout: Duration::from_secs(60),
                stream_receive_window: 4 * MIB,
                receive_window: 16 * MIB,
                send_window: 8 * MIB,
                max_frame: MIB as usize,
                batch_window: Duration::ZERO,
                offer_batch: 64,
                ack_threshold: None,
                ack_delay: Duration::from_millis(25),
            },
            Self::Wan => LinkSettings {
                class: self,
                initial_rtt: Duration::from_millis(333),
                keep_alive: Duration::from_secs(15),
                idle_timeout: Duration::from_secs(120),
                stream_receive_window: MIB,
                receive_window: 4 * MIB,
                send_window: 2 * MIB,
                max_frame: MIB as usize,
                batch_window: Duration::from_millis(50),
                offer_batch: 64,
                ack_threshold: None,
                ack_delay: Duration::from_millis(25),
            },
            Self::Constrained => LinkSettings {
                class: self,
                initial_rtt: Duration::from_secs(2),
                keep_alive: Duration::from_secs(20),
                idle_timeout: Duration::from_secs(300),
                stream_receive_window: 64 * KIB,
                receive_window: 256 * KIB,
                send_window: 128 * KIB,
                max_frame: 64 * KIB as usize,
                batch_window: Duration::from_millis(500),
                offer_batch: 16,
                ack_threshold: Some(4),
                ack_delay: SLOW_ACK_DELAY,
            },
            Self::Severe => LinkSettings {
                class: self,
                initial_rtt: Duration::from_secs(5),
                keep_alive: Duration::from_secs(30),
                idle_timeout: Duration::from_secs(600),
                stream_receive_window: 64 * KIB,
                receive_window: 256 * KIB,
                send_window: 128 * KIB,
                max_frame: 16 * KIB as usize,
                batch_window: Duration::from_secs(2),
                offer_batch: 4,
                ack_threshold: Some(8),
                ack_delay: SLOW_ACK_DELAY,
            },
        }
    }
}

/// QUIC and framing settings for one session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkSettings {
    pub class: LinkClass,
    pub initial_rtt: Duration,
    /// Interval of QUIC keep-alive PINGs. With `idle_timeout` this decides
    /// how fast a dead link is noticed: a link that carries nothing back
    /// for `idle_timeout` is dropped, and the peer is redialled with
    /// backoff.
    pub keep_alive: Duration,
    pub idle_timeout: Duration,
    pub stream_receive_window: u64,
    pub receive_window: u64,
    pub send_window: u64,
    /// Largest frame this side sends on the link.
    pub max_frame: usize,
    pub batch_window: Duration,
    /// Items per Offer.
    pub offer_batch: usize,
    /// ACK frequency asked of the peer (design §14.1): it may hold back
    /// its ACK until more than this many ack-eliciting packets arrived or
    /// `ack_delay` passed. `None` keeps QUIC's default (an ACK for every
    /// second packet, within 25 ms).
    pub ack_threshold: Option<u32>,
    /// The longest the peer may hold an ACK back, with `ack_threshold`.
    /// QUIC caps it at the round-trip time.
    pub ack_delay: Duration,
}

/// Node-local overrides of the per-class settings: `None` keeps the
/// class's value. Tests use these to notice dead links in seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkOverrides {
    pub keep_alive: Option<Duration>,
    pub idle_timeout: Option<Duration>,
    pub initial_rtt: Option<Duration>,
}

impl LinkSettings {
    /// Applies overrides, and the peer's remembered RTT as the initial RTT
    /// when there is one (RFC 9002 §6.2.2, design §14.1 notes).
    pub fn adjusted(mut self, o: &LinkOverrides, remembered_rtt: Option<Duration>) -> Self {
        if let Some(rtt) = remembered_rtt {
            self.initial_rtt = rtt.max(Duration::from_millis(1));
        }
        if let Some(v) = o.initial_rtt {
            self.initial_rtt = v;
        }
        if let Some(v) = o.keep_alive {
            self.keep_alive = v;
        }
        if let Some(v) = o.idle_timeout {
            self.idle_timeout = v;
        }
        self
    }

    /// Bytes of data in one chunk piece: `max_frame` less 1 KiB of framing
    /// (design §8.5).
    pub fn piece_size(&self) -> usize {
        self.max_frame - 1024
    }

    /// The QUIC transport configuration for these settings.
    pub fn transport(&self, max_bidi_streams: u32) -> Arc<TransportConfig> {
        let mut t = TransportConfig::default();
        t.initial_rtt(self.initial_rtt)
            .keep_alive_interval(Some(self.keep_alive))
            .max_idle_timeout(Some(idle(self.idle_timeout)))
            .stream_receive_window(varint(self.stream_receive_window))
            .receive_window(varint(self.receive_window))
            .send_window(self.send_window)
            .max_concurrent_bidi_streams(VarInt::from_u32(max_bidi_streams))
            .max_concurrent_uni_streams(VarInt::from_u32(0));
        if let Some(threshold) = self.ack_threshold {
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(VarInt::from_u32(threshold))
                .max_ack_delay(Some(self.ack_delay));
            t.ack_frequency_config(Some(ack));
        }
        Arc::new(t)
    }
}

fn varint(v: u64) -> VarInt {
    VarInt::from_u64(v).unwrap_or(VarInt::MAX)
}

fn idle(d: Duration) -> IdleTimeout {
    IdleTimeout::try_from(d).unwrap_or_else(|_| IdleTimeout::from(VarInt::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn est(rtt_ms: Option<u64>, bw: Option<u64>, loss: Option<f64>) -> LinkEstimate {
        LinkEstimate {
            srtt: rtt_ms.map(Duration::from_millis),
            bw_kbps: bw,
            loss,
        }
    }

    #[test]
    fn classifies_by_the_first_matching_rule() {
        assert_eq!(LinkClass::classify(&est(None, None, None)), LinkClass::Wan);
        assert_eq!(
            LinkClass::classify(&est(Some(1), Some(9), None)),
            LinkClass::Severe,
            "9.6 kbit/s is severe even on a short path"
        );
        assert_eq!(
            LinkClass::classify(&est(Some(1600), None, None)),
            LinkClass::Severe
        );
        assert_eq!(
            LinkClass::classify(&est(Some(50), None, Some(0.11))),
            LinkClass::Severe
        );
        assert_eq!(
            LinkClass::classify(&est(Some(600), Some(64), Some(0.01))),
            LinkClass::Constrained
        );
        assert_eq!(
            LinkClass::classify(&est(Some(2), Some(100_000), Some(0.0))),
            LinkClass::Lan
        );
        assert_eq!(
            LinkClass::classify(&est(Some(2), None, None)),
            LinkClass::Lan,
            "with no bandwidth known, a short RTT alone makes a LAN (row 44)"
        );
        assert_eq!(
            LinkClass::classify(&est(Some(2), Some(20_000), None)),
            LinkClass::Wan,
            "a known bandwidth below 50 Mbit/s is no LAN"
        );
    }

    #[test]
    fn settings_follow_the_design_table() {
        let s = LinkClass::Severe.settings();
        assert_eq!(s.max_frame, 16 * 1024);
        assert_eq!(s.piece_size(), 15 * 1024);
        assert_eq!(s.keep_alive, Duration::from_secs(30));
        let c = LinkClass::Constrained.settings();
        assert_eq!(c.max_frame, 64 * 1024);
        assert_eq!(c.offer_batch, 16);
    }

    #[test]
    fn overrides_and_history_apply() {
        let o = LinkOverrides {
            keep_alive: Some(Duration::from_millis(500)),
            idle_timeout: Some(Duration::from_secs(4)),
            initial_rtt: None,
        };
        let s = LinkClass::Wan
            .settings()
            .adjusted(&o, Some(Duration::from_millis(700)));
        assert_eq!(s.initial_rtt, Duration::from_millis(700));
        assert_eq!(s.keep_alive, Duration::from_millis(500));
        assert_eq!(s.idle_timeout, Duration::from_secs(4));
        let _ = s.transport(64);
    }
}
