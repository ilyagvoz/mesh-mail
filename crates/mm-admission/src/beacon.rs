//! LAN beacons and the discovery key (design §7.2, §7.3): the crypto the
//! discovery work builds on.
//!
//! A beacon is 48 bytes that only holders of the discovery key can
//! recognise: an outsider sees random bytes, cannot link two beacons, and
//! cannot move one to another address, because the tag binds the sender's
//! address and port. A matching hint tells an allied listener which known
//! node sent it. Recognising a beacon never makes a peer trusted: the
//! listener still dials and authenticates (§8.3).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::ids::{self, NodeId};
use crate::rng::Rng;

pub const BEACON_LEN: usize = 48;
pub const MAGIC: &[u8; 4] = b"MMB1";
/// Default beacon port (§16.2 `beacon_port`).
pub const BEACON_PORT: u16 = 47701;
/// How long a beacon's `r` is remembered to drop replays.
pub const REPLAY_WINDOW: Duration = Duration::from_secs(600);
/// Bound on the replay cache.
const MAX_REPLAY: usize = 8192;

/// Flag bits.
pub const FLAG_JOINERS: u8 = 1;
pub const FLAG_RENDEZVOUS: u8 = 2;

/// A discovery key with its epoch (§7.3).
#[derive(Clone, PartialEq, Eq)]
pub struct DiscKey {
    pub epoch: u32,
    pub key: [u8; 32],
}

impl std::fmt::Debug for DiscKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DiscKey(epoch {})", self.epoch)
    }
}

impl DiscKey {
    pub fn generate(epoch: u32, rng: &mut dyn Rng) -> Self {
        let mut key = [0u8; 32];
        rng.fill(&mut key);
        Self { epoch, key }
    }

    /// Whether `offered` replaces `self`: greater (epoch, SHA-256(key)).
    pub fn is_superseded_by(&self, offered: &Self) -> bool {
        (offered.epoch, ids::sha256(&[&offered.key])) > (self.epoch, ids::sha256(&[&self.key]))
    }

    fn mac(&self, parts: &[&[u8]]) -> Hmac<Sha256> {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).expect("any key length");
        for p in parts {
            m.update(p);
        }
        m
    }
}

fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Builds one beacon from `src` (the interface address it is sent from).
pub fn build(
    key: &DiscKey,
    flags: u8,
    src: SocketAddr,
    node: &NodeId,
    rng: &mut dyn Rng,
) -> [u8; BEACON_LEN] {
    let mut r = [0u8; 16];
    rng.fill(&mut r);
    let port = src.port().to_be_bytes();
    let tag = key
        .mac(&[b"MM1-BEACON", &r, &ip16(src.ip()), &port])
        .finalize()
        .into_bytes();
    let hint = key.mac(&[b"MM1-HINT", &r, &node.0]).finalize().into_bytes();
    let mut b = [0u8; BEACON_LEN];
    b[0..4].copy_from_slice(MAGIC);
    b[4] = flags & (FLAG_JOINERS | FLAG_RENDEZVOUS);
    b[6..8].copy_from_slice(&port);
    b[8..12].copy_from_slice(&key.epoch.to_be_bytes());
    b[12..28].copy_from_slice(&r);
    b[28..40].copy_from_slice(&tag[..12]);
    b[40..48].copy_from_slice(&hint[..8]);
    b
}

/// A beacon that checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub node: NodeId,
    /// Where to dial: the packet's source address with the beacon's port.
    pub addr: SocketAddr,
    pub flags: u8,
}

/// Checks the tag only: whether `datagram`, received from `from`, was made
/// with one of `keys`. This is what a party without the node list (or a
/// rogue holding a stolen key) can learn.
pub fn tag_verifies(datagram: &[u8], from: IpAddr, keys: &[DiscKey]) -> Option<usize> {
    if datagram.len() != BEACON_LEN || &datagram[0..4] != MAGIC || datagram[5] != 0 {
        return None;
    }
    let epoch = u32::from_be_bytes([datagram[8], datagram[9], datagram[10], datagram[11]]);
    let port = &datagram[6..8];
    let r = &datagram[12..28];
    keys.iter().position(|k| {
        k.epoch == epoch
            && k.mac(&[b"MM1-BEACON", r, &ip16(from), port])
                .verify_truncated_left(&datagram[28..40])
                .is_ok()
    })
}

/// Reads beacons: tag under the stated epoch's key, replay cache, then the
/// hint against the known allied nodes (§7.2 "Receiving").
#[derive(Debug, Default)]
pub struct Listener {
    seen: HashMap<[u8; 16], Instant>,
}

impl Listener {
    pub fn new() -> Self {
        Self::default()
    }

    /// `keys`: the newest epoch held and the one before it. A beacon that
    /// fails any check returns `None` and is dropped silently.
    pub fn read(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        keys: &[DiscKey],
        allied: &[NodeId],
        now: Instant,
    ) -> Option<Heard> {
        let k = &keys[tag_verifies(datagram, from.ip(), keys)?];
        let mut r = [0u8; 16];
        r.copy_from_slice(&datagram[12..28]);
        self.seen
            .retain(|_, t| now.duration_since(*t) < REPLAY_WINDOW);
        if self.seen.contains_key(&r) {
            return None;
        }
        if self.seen.len() >= MAX_REPLAY {
            return None;
        }
        self.seen.insert(r, now);
        let node = allied.iter().find(|n| {
            k.mac(&[b"MM1-HINT", &r, &n.0])
                .verify_truncated_left(&datagram[40..48])
                .is_ok()
        })?;
        let port = u16::from_be_bytes([datagram[6], datagram[7]]);
        Some(Heard {
            node: *node,
            addr: SocketAddr::new(from.ip(), port),
            flags: datagram[4],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::Kid;
    use crate::rng::SeededRng;

    #[test]
    fn allied_listener_recognises_and_outsider_cannot() {
        let mut rng = SeededRng::new(5);
        let k = DiscKey::generate(1, &mut rng);
        let node = Kid([9; 32]);
        let src: SocketAddr = "10.0.0.2:47700".parse().unwrap();
        let b = build(&k, FLAG_JOINERS, src, &node, &mut rng);
        let mut l = Listener::new();
        let now = Instant::now();
        let heard = l.read(
            &b,
            "10.0.0.2:5555".parse().unwrap(),
            std::slice::from_ref(&k),
            &[Kid([1; 32]), node],
            now,
        );
        assert_eq!(
            heard,
            Some(Heard {
                node,
                addr: src,
                flags: FLAG_JOINERS
            })
        );
        // Replay from the same address is dropped.
        assert!(
            l.read(&b, src, std::slice::from_ref(&k), &[node], now)
                .is_none()
        );
        // Moved to another address: the tag fails.
        assert!(tag_verifies(&b, "10.0.0.3".parse().unwrap(), std::slice::from_ref(&k)).is_none());
        // Another key: nothing.
        let other = DiscKey::generate(1, &mut rng);
        assert!(tag_verifies(&b, src.ip(), &[other]).is_none());
        // Unknown node: tag ok, no hint match.
        let b2 = build(&k, 0, src, &Kid([3; 32]), &mut rng);
        assert!(Listener::new().read(&b2, src, &[k], &[node], now).is_none());
    }

    #[test]
    fn key_adoption_order() {
        let a = DiscKey {
            epoch: 1,
            key: [1; 32],
        };
        let b = DiscKey {
            epoch: 2,
            key: [0; 32],
        };
        assert!(a.is_superseded_by(&b));
        assert!(!b.is_superseded_by(&a));
    }
}
