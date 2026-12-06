//! Helpers shared by the harness's integration tests.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::Instant;

/// Timing-sensitive tests take this so they don't share the CPU with each
/// other on small CI machines.
pub static TIMING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A datagram carrying a sequence number, padded to `len` bytes.
pub fn numbered(seq: u32, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len.max(4)];
    p[..4].copy_from_slice(&seq.to_be_bytes());
    p
}

pub fn seq_of(p: &[u8]) -> u32 {
    u32::from_be_bytes(p[..4].try_into().expect("at least 4 bytes"))
}

/// Send `count` numbered datagrams in small batches, so no socket buffer on
/// the way (64 KiB by default on Windows) overflows on its own.
pub async fn send_numbered(socket: &UdpSocket, to: SocketAddr, count: u32, len: usize) {
    for seq in 0..count {
        socket.send_to(&numbered(seq, len), to).await.unwrap();
        if seq % 10 == 9 {
            tokio::time::sleep(ms(1)).await;
        }
    }
}

/// Everything that arrives on `socket` until it has been quiet for `quiet`:
/// sequence numbers in arrival order, with arrival times.
pub async fn collect(socket: &UdpSocket, quiet: Duration) -> Vec<(u32, Instant)> {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 65_536];
    while let Ok(Ok((n, _))) = tokio::time::timeout(quiet, socket.recv_from(&mut buf)).await {
        if n >= 4 {
            got.push((seq_of(&buf[..n]), Instant::now()));
        }
    }
    got
}

/// How many times each sequence number arrived.
pub fn counts(got: &[(u32, Instant)]) -> BTreeMap<u32, usize> {
    let mut m = BTreeMap::new();
    for (s, _) in got {
        *m.entry(*s).or_default() += 1;
    }
    m
}

pub fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}
