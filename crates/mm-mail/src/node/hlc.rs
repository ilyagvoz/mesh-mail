//! The mail service's hybrid logical clock (design §13.1): milliseconds in
//! the high 48 bits, a counter in the low 16.
//!
//! It never moves back, across restarts too (§13.1, v1.4 row 32): before
//! the service signs, sends or files with an HLC whose milliseconds are 10 s
//! or more past the persisted value, it persists that HLC first, so every
//! HLC it used lies below persisted + 10 s; at start it begins at
//! `max(persisted + 10 s, now)`. Row 30's choice of certificate leans on
//! this: once op 28 answers success for a certificate, every later release
//! is dated at or after its `not_before`.
//!
//! Because it never moves back, it takes no wall-clock time before the
//! node's mesh time is settled (v1.4 row 48): the caller asks
//! [`mm_node::Clock::settled`] before [`Hlc::tick`]. The one use that
//! cannot wait, a TTL Bounce, takes [`Hlc::tick_logical`], which moves
//! only the counter.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// How far the clock may run past its persisted value before it persists
/// again (design §13.1).
pub const PERSIST_MS: u64 = 10_000;

/// The milliseconds of an HLC.
pub fn ms(hlc: u64) -> u64 {
    hlc >> 16
}

#[derive(Debug)]
pub struct Hlc {
    last: u64,
    /// Milliseconds of the last persisted HLC.
    persisted_ms: u64,
    path: Option<PathBuf>,
}

impl Hlc {
    /// A clock that persists nothing (tests of other parts).
    #[cfg(test)]
    pub fn volatile() -> Self {
        Self {
            last: 0,
            persisted_ms: u64::MAX / 2,
            path: None,
        }
    }

    /// Opens the clock kept at `path`, starting at `persisted + 10 s` if
    /// the file holds a value.
    pub fn open(path: &Path) -> io::Result<Self> {
        let persisted = match fs::read(path) {
            Ok(b) => Some(u64::from_be_bytes(b.as_slice().try_into().map_err(
                |_| io::Error::new(io::ErrorKind::InvalidData, "the stored clock is damaged"),
            )?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let (last, persisted_ms) = match persisted {
            // The milliseconds fill 48 bits: a stored value whose restart
            // point would not fit is damaged, not a time to start from.
            Some(p) if ms(p) + PERSIST_MS >= 1 << 48 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the stored clock is out of range",
                ));
            }
            Some(p) => ((ms(p) + PERSIST_MS) << 16, ms(p)),
            None => (0, 0),
        };
        Ok(Self {
            last,
            persisted_ms,
            path: Some(path.to_path_buf()),
        })
    }

    /// The milliseconds of the last HLC used (or the restart point).
    pub fn last_ms(&self) -> u64 {
        ms(self.last)
    }

    /// The clock's milliseconds now, without using a value: the greater of
    /// the last HLC used and the wall clock.
    #[cfg(test)]
    pub fn now_ms(&self, wall_ms: u64) -> u64 {
        ms(self.last).max(wall_ms)
    }

    /// The next HLC (a local event, §13.1), persisted first if it is 10 s
    /// or more past the persisted value.
    pub fn tick(&mut self, wall_ms: u64) -> io::Result<u64> {
        self.take((wall_ms << 16).max(self.last + 1))
    }

    /// The next HLC from the counter alone, with no wall-clock time: for a
    /// use that cannot wait while the node's time is not settled (v1.4
    /// row 48). It dates at the last time used, never ahead of it.
    pub fn tick_logical(&mut self) -> io::Result<u64> {
        self.take(self.last + 1)
    }

    fn take(&mut self, t: u64) -> io::Result<u64> {
        if ms(t) >= self.persisted_ms.saturating_add(PERSIST_MS) {
            if let Some(path) = &self.path {
                persist(path, t)?;
            }
            self.persisted_ms = ms(t);
        }
        self.last = t;
        Ok(t)
    }
}

/// Writes `hlc` to `path` so that a crash leaves either the old value or
/// the new one, and the new one is on disk when this returns.
fn persist(path: &Path, hlc: u64) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&hlc.to_be_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent()
        && let Ok(d) = fs::File::open(dir)
    {
        // Not every platform lets a directory be synced; the rename is
        // still atomic there.
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restart_never_moves_the_clock_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.hlc");
        let mut h = Hlc::open(&path).unwrap();
        let wall = 1_800_000_000_000;
        let first = h.tick(wall).unwrap();
        assert_eq!(ms(first), wall);
        // Within 10 s of the persisted value: used, not persisted again.
        let mut used = first;
        for step in 1..=9_999 {
            used = h.tick(wall + step).unwrap();
        }
        let stored = u64::from_be_bytes(fs::read(&path).unwrap().try_into().unwrap());
        assert_eq!(stored, first, "persisted again within 10 s");
        // The wall clock goes back an hour across a restart.
        let mut h = Hlc::open(&path).unwrap();
        let after = h.tick(wall - 3_600_000).unwrap();
        assert!(after > used, "the clock moved back across a restart");
        assert!(ms(after) >= ms(first) + PERSIST_MS);
    }

    #[test]
    fn a_value_10_s_past_the_persisted_one_is_persisted_before_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.hlc");
        let mut h = Hlc::open(&path).unwrap();
        let wall = 1_800_000_000_000;
        h.tick(wall).unwrap();
        let jump = h.tick(wall + PERSIST_MS).unwrap();
        let stored = u64::from_be_bytes(fs::read(&path).unwrap().try_into().unwrap());
        assert_eq!(stored, jump);
        // A crash right after: the restarted clock starts past every value
        // used.
        let mut h = Hlc::open(&path).unwrap();
        assert!(h.tick(0).unwrap() > jump);
        assert!(h.now_ms(0) >= ms(jump) + PERSIST_MS);
    }

    #[test]
    fn a_stored_value_past_the_48_bit_range_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.hlc");
        fs::write(&path, u64::MAX.to_be_bytes()).unwrap();
        let e = Hlc::open(&path).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_logical_tick_never_takes_the_wall_clock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.hlc");
        let mut h = Hlc::open(&path).unwrap();
        let wall = 1_800_000_000_000;
        let first = h.tick(wall).unwrap();
        let next = h.tick_logical().unwrap();
        assert_eq!(next, first + 1);
        // A restart: it starts past every value used, and a logical tick
        // stays there, however far ahead the wall clock reads.
        let mut h = Hlc::open(&path).unwrap();
        let after = h.tick_logical().unwrap();
        assert!(after > next);
        assert_eq!(ms(after), wall + PERSIST_MS);
        assert_eq!(h.last_ms(), wall + PERSIST_MS);
    }

    #[test]
    fn the_counter_orders_events_within_a_millisecond() {
        let mut h = Hlc::volatile();
        let a = h.tick(5).unwrap();
        let b = h.tick(5).unwrap();
        let c = h.tick(4).unwrap();
        assert!(a < b && b < c);
        assert_eq!(ms(c), 5);
    }
}
