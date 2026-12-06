//! The record of every fault the relay injected: counters per link, and a
//! bounded, timestamped event log for replaying what happened in a failed run.

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use crate::shaper::DropReason;

/// One direction of traffic between two named nodes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkId {
    pub from: String,
    pub to: String,
}

impl LinkId {
    pub fn new(from: impl Into<String>, to: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
        }
    }

    /// The other direction.
    pub fn reverse(&self) -> Self {
        Self::new(self.to.clone(), self.from.clone())
    }
}

impl fmt::Display for LinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}->{}", self.from, self.to)
    }
}

/// Counters for one direction of one link. Counts cover UDP datagrams and
/// TCP chunks alike.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Packets that reached the relay.
    pub packets_in: u64,
    pub bytes_in: u64,
    /// Packets handed on to the far end (duplicates included).
    pub packets_out: u64,
    pub bytes_out: u64,
    pub dropped_loss: u64,
    pub dropped_burst: u64,
    pub dropped_queue: u64,
    pub dropped_down: u64,
    pub dropped_no_listener: u64,
    pub duplicated: u64,
    pub reordered: u64,
    /// TCP chunks delayed by simulated retransmission.
    pub retransmitted: u64,
}

impl LinkStats {
    pub fn dropped(&self) -> u64 {
        self.dropped_loss
            + self.dropped_burst
            + self.dropped_queue
            + self.dropped_down
            + self.dropped_no_listener
    }

    pub(crate) fn count_drop(&mut self, reason: DropReason) {
        match reason {
            DropReason::Loss => self.dropped_loss += 1,
            DropReason::Burst => self.dropped_burst += 1,
            DropReason::QueueFull => self.dropped_queue += 1,
            DropReason::LinkDown => self.dropped_down += 1,
            DropReason::NoListener => self.dropped_no_listener += 1,
        }
    }
}

/// Something the relay or the harness did.
#[derive(Clone, Debug, PartialEq)]
pub enum FaultKind {
    /// A packet was dropped. `ordinal` is its position in the link's stream
    /// (from 0), the same on every replay of the seed.
    Dropped {
        reason: DropReason,
        ordinal: u64,
        len: usize,
    },
    Duplicated {
        ordinal: u64,
    },
    Reordered {
        ordinal: u64,
    },
    /// A TCP chunk was delayed by simulated retransmissions.
    Retransmitted {
        ordinal: u64,
        times: u32,
    },
    /// The link's effective state changed, and why.
    LinkUp {
        cause: String,
    },
    LinkDown {
        cause: String,
    },
    /// TCP connections over the link were reset.
    TcpReset,
    ProfileChanged {
        profile: String,
    },
    Partitioned {
        groups: Vec<Vec<String>>,
    },
    Healed,
    NodeOffline {
        node: String,
    },
    NodeOnline {
        node: String,
    },
    NodeStarted {
        node: String,
    },
    NodeStopped {
        node: String,
    },
    /// Free text from a test, to line its own steps up with the faults.
    Note {
        text: String,
    },
}

/// A timestamped entry in the fault log.
#[derive(Clone, Debug, PartialEq)]
pub struct FaultEvent {
    /// Time since the network was created.
    pub at: Duration,
    pub link: Option<LinkId>,
    pub kind: FaultKind,
}

impl fmt::Display for FaultEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:>9.3}s]", self.at.as_secs_f64())?;
        if let Some(link) = &self.link {
            write!(f, " {link}")?;
        }
        match &self.kind {
            FaultKind::Dropped {
                reason,
                ordinal,
                len,
            } => write!(f, " dropped #{ordinal} ({len} B): {reason}"),
            FaultKind::Duplicated { ordinal } => write!(f, " duplicated #{ordinal}"),
            FaultKind::Reordered { ordinal } => write!(f, " held back #{ordinal}"),
            FaultKind::Retransmitted { ordinal, times } => {
                write!(f, " retransmitted #{ordinal} x{times}")
            }
            FaultKind::LinkUp { cause } => write!(f, " UP ({cause})"),
            FaultKind::LinkDown { cause } => write!(f, " DOWN ({cause})"),
            FaultKind::TcpReset => write!(f, " TCP connections reset"),
            FaultKind::ProfileChanged { profile } => write!(f, " profile {profile}"),
            FaultKind::Partitioned { groups } => write!(f, " partition {groups:?}"),
            FaultKind::Healed => write!(f, " partition healed"),
            FaultKind::NodeOffline { node } => write!(f, " node {node} offline"),
            FaultKind::NodeOnline { node } => write!(f, " node {node} online"),
            FaultKind::NodeStarted { node } => write!(f, " node {node} started"),
            FaultKind::NodeStopped { node } => write!(f, " node {node} stopped"),
            FaultKind::Note { text } => write!(f, " note: {text}"),
        }
    }
}

/// Bounded log of fault events, oldest first.
#[derive(Clone, Debug)]
pub struct FaultLog {
    events: VecDeque<FaultEvent>,
    capacity: usize,
    /// Events pushed out by the bound.
    evicted: u64,
}

impl FaultLog {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::new(),
            capacity,
            evicted: 0,
        }
    }

    pub(crate) fn record(&mut self, event: FaultEvent) {
        tracing::debug!(target: "mm_testkit::fault", "{event}");
        if self.events.len() == self.capacity {
            self.events.pop_front();
            self.evicted += 1;
        }
        self.events.push_back(event);
    }

    pub fn events(&self) -> impl Iterator<Item = &FaultEvent> {
        self.events.iter()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Events pushed out of the log by its bound.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Ordinals of the packets dropped on `link` for `reason`, in order.
    pub fn dropped_ordinals(&self, link: &LinkId, reason: DropReason) -> Vec<u64> {
        self.events
            .iter()
            .filter(|e| e.link.as_ref() == Some(link))
            .filter_map(|e| match e.kind {
                FaultKind::Dropped {
                    reason: r, ordinal, ..
                } if r == reason => Some(ordinal),
                _ => None,
            })
            .collect()
    }

    /// The last `n` events, one per line.
    pub fn tail(&self, n: usize) -> String {
        let skip = self.events.len().saturating_sub(n);
        let mut out = String::new();
        if skip > 0 || self.evicted > 0 {
            out += &format!("... {} earlier event(s)\n", skip as u64 + self.evicted);
        }
        for e in self.events.iter().skip(skip) {
            out += &format!("{e}\n");
        }
        out
    }
}

impl fmt::Display for FaultLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.tail(usize::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_is_bounded_and_says_so() {
        let mut log = FaultLog::new(2);
        for i in 0..3 {
            log.record(FaultEvent {
                at: Duration::from_millis(i),
                link: Some(LinkId::new("a", "b")),
                kind: FaultKind::Dropped {
                    reason: DropReason::Loss,
                    ordinal: i,
                    len: 10,
                },
            });
        }
        assert_eq!(log.len(), 2);
        assert_eq!(
            log.dropped_ordinals(&LinkId::new("a", "b"), DropReason::Loss),
            vec![1, 2]
        );
        let text = log.to_string();
        assert!(text.starts_with("... 1 earlier event(s)"), "{text}");
        assert!(
            text.contains("a->b dropped #2 (10 B): random loss"),
            "{text}"
        );
    }
}
