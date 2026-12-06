//! How a joiner finds the mesh (design §7.6).
//!
//! At start the joiner (a) listens for beacons, recognising its kit
//! contacts by `hint`, and (b) dials every address in its contacts'
//! PeerRecords, with the node's per-address backoff. Whichever succeeds
//! first wins. If its discovery key is stale, so that it hears beacons it
//! cannot verify, it may try at most 8 authenticated attempts per beacon
//! source address, one per kit contact, then gives up on that address for
//! 30 minutes. Once one session is up it receives the current key and
//! continues as a normal node.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mm_admission::NodeId;
use mm_admission::beacon::{BEACON_LEN, MAGIC};
use mm_admission::kit::JoinKit;
use mm_admission::object::{Body, PeerRecord, Statement};

use crate::params::DiscoveryParams;

/// The dialable addresses of a PeerRecord (§7.1): LAN, public and
/// peer-observed ones. Kind 4 (reachable through a rendezvous node) names
/// a node, not an address, and is left to routing (§7.5).
pub fn record_addrs(record: &PeerRecord) -> Vec<SocketAddr> {
    record
        .addrs
        .iter()
        .filter(|a| matches!(a.kind, 1..=3) && a.port != 0)
        .filter_map(|a| {
            let ip = match a.ip.len() {
                4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&a.ip[..]).ok()?)),
                16 => {
                    let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&a.ip[..]).ok()?);
                    v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
                }
                _ => return None,
            };
            (!ip.is_unspecified() && !ip.is_multicast()).then_some(SocketAddr::new(ip, a.port))
        })
        .collect()
}

/// The node ids of a kit's contacts, in kit order: whom a joiner with a
/// stale key tries (§7.6).
pub fn kit_contacts(kit: &JoinKit) -> Vec<NodeId> {
    let mesh = kit.charter_chain.first().map(|g| g.oid());
    kit.contacts
        .iter()
        .filter_map(
            |c| match Statement::parse(c.node_cert.clone(), mesh.as_ref()) {
                Ok(Statement {
                    body: Body::NodeCert(n),
                    ..
                }) => Some(n.node_id()),
                _ => None,
            },
        )
        .collect()
}

/// The epoch a datagram states, if it looks like a beacon at all: the
/// right length, magic and reserved byte. Says nothing about its tag.
pub fn stated_epoch(datagram: &[u8]) -> Option<u32> {
    if datagram.len() != BEACON_LEN || &datagram[0..4] != MAGIC || datagram[5] != 0 {
        return None;
    }
    Some(u32::from_be_bytes([
        datagram[8],
        datagram[9],
        datagram[10],
        datagram[11],
    ]))
}

#[derive(Clone, Debug, Default)]
struct Source {
    /// Contacts tried at this address so far, in kit order.
    tried: usize,
    /// When the last attempt started (ms).
    last_ms: Option<u64>,
    in_flight: bool,
    /// Given up until then (ms).
    banned_until: Option<u64>,
}

/// The stale-key attempts of §7.6, per beacon source address.
#[derive(Clone, Debug, Default)]
pub struct StaleProbes {
    sources: HashMap<SocketAddr, Source>,
}

/// Attempts allowed per address and round: one per contact, at most
/// `stale_attempts`.
fn round_limit(p: &DiscoveryParams, contacts: usize) -> usize {
    p.stale_attempts.min(contacts)
}

impl StaleProbes {
    pub fn new() -> Self {
        Self::default()
    }

    /// A beacon from `addr` (source address with its port field) that the
    /// joiner cannot verify. Returns the kit contact to try there next, if
    /// an attempt is allowed now; the caller dials `addr` expecting it and
    /// reports with [`Self::done`].
    pub fn next(
        &mut self,
        addr: SocketAddr,
        now_ms: u64,
        contacts: &[NodeId],
        p: &DiscoveryParams,
    ) -> Option<NodeId> {
        let limit = round_limit(p, contacts.len());
        if limit == 0 {
            return None;
        }
        if !self.sources.contains_key(&addr) && self.sources.len() >= p.stale_sources {
            // A flood of fake source addresses must not grow this without
            // bound, nor crowd out a real source. Forget the idle ones and
            // the expired bans first, then the bans still running; only
            // attempts in flight are kept.
            self.sources
                .retain(|_, s| s.in_flight || s.banned_until.is_some_and(|u| now_ms < u));
            if self.sources.len() >= p.stale_sources {
                self.sources.retain(|_, s| s.in_flight);
            }
            if self.sources.len() >= p.stale_sources {
                return None;
            }
        }
        let s = self.sources.entry(addr).or_default();
        if s.in_flight {
            return None;
        }
        if let Some(until) = s.banned_until {
            if now_ms < until {
                return None;
            }
            *s = Source::default();
        }
        if s.last_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < p.stale_gap.as_millis() as u64)
        {
            return None;
        }
        if s.tried >= limit {
            s.banned_until = Some(now_ms + p.stale_give_up.as_millis() as u64);
            return None;
        }
        let c = contacts[s.tried];
        s.tried += 1;
        s.last_ms = Some(now_ms);
        s.in_flight = true;
        Some(c)
    }

    /// The attempt at `addr` ended. After the last allowed attempt fails,
    /// the address is given up on.
    pub fn done(
        &mut self,
        addr: SocketAddr,
        ok: bool,
        now_ms: u64,
        contacts: usize,
        p: &DiscoveryParams,
    ) {
        let Some(s) = self.sources.get_mut(&addr) else {
            return;
        };
        s.in_flight = false;
        if ok {
            self.sources.remove(&addr);
        } else if s.tried >= round_limit(p, contacts) {
            s.banned_until = Some(now_ms + p.stale_give_up.as_millis() as u64);
        }
    }

    /// Attempts made at `addr` in its current round.
    pub fn tried(&self, addr: &SocketAddr) -> usize {
        self.sources.get(addr).map_or(0, |s| s.tried)
    }

    pub fn sources(&self) -> usize {
        self.sources.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mm_admission::ids::Kid;
    use mm_admission::object::PeerAddr;

    use super::*;

    fn contacts(n: u8) -> Vec<NodeId> {
        (1..=n).map(|i| Kid([i; 32])).collect()
    }

    #[test]
    fn at_most_eight_attempts_one_per_contact_then_thirty_minutes_off() {
        let p = DiscoveryParams::default();
        let gap = p.stale_gap.as_millis() as u64;
        let c = contacts(10);
        let a: SocketAddr = "10.0.0.5:47700".parse().unwrap();
        let mut sp = StaleProbes::new();
        let mut now = 0;
        let mut tried = Vec::new();
        for _ in 0..20 {
            if let Some(n) = sp.next(a, now, &c, &p) {
                // No second attempt while one is in flight.
                assert_eq!(sp.next(a, now + gap * 2, &c, &p), None);
                // None sooner than the gap after the last.
                sp.done(a, false, now + 10, c.len(), &p);
                assert_eq!(sp.next(a, now + gap - 1, &c, &p), None);
                tried.push(n);
            }
            now += gap;
        }
        assert_eq!(tried, c[..8].to_vec(), "each of the first 8 contacts once");
        let off = now;
        assert_eq!(sp.next(a, off + 60_000, &c, &p), None);
        let back = 8 * gap + 10 + p.stale_give_up.as_millis() as u64;
        assert_eq!(
            sp.next(a, back, &c, &p),
            Some(c[0]),
            "a new round after 30 minutes"
        );
    }

    #[test]
    fn fewer_contacts_fewer_attempts_and_success_ends_the_round() {
        let p = DiscoveryParams {
            stale_gap: Duration::ZERO,
            ..DiscoveryParams::default()
        };
        let c = contacts(2);
        let a: SocketAddr = "10.0.0.5:47700".parse().unwrap();
        let b: SocketAddr = "10.0.0.6:47700".parse().unwrap();
        let mut sp = StaleProbes::new();
        assert_eq!(sp.next(a, 0, &c, &p), Some(c[0]));
        sp.done(a, false, 0, 2, &p);
        assert_eq!(sp.next(a, 0, &c, &p), Some(c[1]));
        sp.done(a, false, 0, 2, &p);
        assert_eq!(sp.next(a, 1, &c, &p), None);
        // Another address has its own round.
        assert_eq!(sp.next(b, 1, &c, &p), Some(c[0]));
        sp.done(b, true, 1, 2, &p);
        assert_eq!(sp.tried(&b), 0);
        assert_eq!(sp.next(a, 2, &[], &p), None);
    }

    #[test]
    fn a_flood_of_sources_stays_bounded() {
        let p = DiscoveryParams {
            stale_sources: 4,
            stale_attempts: 1,
            ..DiscoveryParams::default()
        };
        let c = contacts(1);
        let mut sp = StaleProbes::new();
        for i in 0..100u16 {
            let a = SocketAddr::new("10.0.0.9".parse().unwrap(), 1000 + i);
            if sp.next(a, 0, &c, &p).is_some() {
                sp.done(a, false, 0, 1, &p);
            }
            assert!(sp.sources() <= 4);
        }
    }

    #[test]
    fn a_flood_of_idle_sources_leaves_room_for_a_new_one() {
        let p = DiscoveryParams {
            stale_sources: 4,
            stale_attempts: 2,
            ..DiscoveryParams::default()
        };
        let c = contacts(2);
        let mut sp = StaleProbes::new();
        for i in 0..20u16 {
            let a = SocketAddr::new("10.0.0.9".parse().unwrap(), 1000 + i);
            // One attempt each, failed: idle, not yet given up on.
            assert_eq!(sp.next(a, 0, &c, &p), Some(c[0]), "source {i}");
            sp.done(a, false, 0, 2, &p);
            assert!(sp.sources() <= 4);
        }
        // Only attempts in flight are never forgotten.
        let mut sp = StaleProbes::new();
        for i in 0..4u16 {
            let a = SocketAddr::new("10.0.0.9".parse().unwrap(), 2000 + i);
            assert!(sp.next(a, 0, &c, &p).is_some());
        }
        let late: SocketAddr = "10.0.0.10:47700".parse().unwrap();
        assert_eq!(sp.next(late, 0, &c, &p), None);
    }

    #[test]
    fn record_addresses_skip_rendezvous_and_junk() {
        let rec = |addrs: Vec<PeerAddr>| PeerRecord {
            seq: 1,
            addrs,
            links: Vec::new(),
            queue: None,
            time: None,
            disc_epoch: 1,
            sw: String::new(),
            elog: None,
        };
        let a = |ip: Vec<u8>, port, kind| PeerAddr { ip, port, kind };
        let mapped = std::net::Ipv4Addr::new(192, 0, 2, 7)
            .to_ipv6_mapped()
            .octets()
            .to_vec();
        let r = rec(vec![
            a(vec![192, 0, 2, 1], 47700, 1),
            a(mapped, 47701, 2),
            a(
                vec![0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                47700,
                3,
            ),
            a(vec![9; 32], 47700, 4),
            a(vec![1, 2, 3], 47700, 2),
            a(vec![0, 0, 0, 0], 47700, 2),
            a(vec![192, 0, 2, 9], 0, 2),
            a(vec![192, 0, 2, 9], 47700, 9),
        ]);
        assert_eq!(
            record_addrs(&r),
            vec![
                "192.0.2.1:47700".parse::<SocketAddr>().unwrap(),
                "192.0.2.7:47701".parse().unwrap(),
                "[2001:db8::1]:47700".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn stated_epoch_needs_a_beacon_shape() {
        let mut b = [0u8; BEACON_LEN];
        b[..4].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&9u32.to_be_bytes());
        assert_eq!(stated_epoch(&b), Some(9));
        b[5] = 1;
        assert_eq!(stated_epoch(&b), None);
        assert_eq!(stated_epoch(&b[..47]), None);
    }
}
