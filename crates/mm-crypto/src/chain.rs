//! The evidence log (design §11.7): an append-only list of statement ids
//! where each row stores `SHA-256(previous row hash ‖ statement oid)`. A
//! party publishes its head (row count and hash); on audit it must produce
//! the rows between two published heads, and any edit, removal, insertion
//! or reordering changes every later hash.
//!
//! The design does not fix the hash before the first row; this crate uses
//! 32 zero bytes.

use mm_core::ids::{Oid, sha256};

/// The hash before the first row.
pub const GENESIS: [u8; 32] = [0; 32];

/// A published log head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogHead {
    pub count: u64,
    pub hash: [u8; 32],
}

impl LogHead {
    pub const EMPTY: Self = Self {
        count: 0,
        hash: GENESIS,
    };

    /// The head after appending `oid`.
    pub fn next(&self, oid: &Oid) -> Self {
        Self {
            count: self.count + 1,
            hash: row_hash(&self.hash, oid),
        }
    }
}

/// `SHA-256(prev ‖ oid)`.
pub fn row_hash(prev: &[u8; 32], oid: &Oid) -> [u8; 32] {
    sha256(&[prev, &oid.0])
}

/// An in-memory evidence log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvidenceLog {
    rows: Vec<(Oid, [u8; 32])>,
}

impl EvidenceLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a statement and returns the new head.
    pub fn append(&mut self, oid: Oid) -> LogHead {
        let head = self.head().next(&oid);
        self.rows.push((oid, head.hash));
        head
    }

    pub fn head(&self) -> LogHead {
        self.head_at(self.rows.len() as u64)
            .unwrap_or(LogHead::EMPTY)
    }

    /// The head after the first `count` rows.
    pub fn head_at(&self, count: u64) -> Option<LogHead> {
        match count {
            0 => Some(LogHead::EMPTY),
            n => self
                .rows
                .get(usize::try_from(n - 1).ok()?)
                .map(|(_, hash)| LogHead {
                    count: n,
                    hash: *hash,
                }),
        }
    }

    /// The statement ids between two heads, for an audit.
    pub fn segment(&self, from: u64, to: u64) -> Option<Vec<Oid>> {
        let (a, b) = (usize::try_from(from).ok()?, usize::try_from(to).ok()?);
        (a <= b && b <= self.rows.len())
            .then(|| self.rows[a..b].iter().map(|(oid, _)| *oid).collect())
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// Checks that `oids` lead from head `from` to head `to`.
pub fn verify_segment(from: &LogHead, oids: &[Oid], to: &LogHead) -> bool {
    let end = oids.iter().fold(*from, |head, oid| head.next(oid));
    end == *to
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn oid(i: u8) -> Oid {
        Oid([i; 32])
    }

    #[test]
    fn rows_chain() {
        let mut log = EvidenceLog::new();
        assert_eq!(log.head(), LogHead::EMPTY);
        let h1 = log.append(oid(1));
        assert_eq!(h1.hash, row_hash(&GENESIS, &oid(1)));
        let h2 = log.append(oid(2));
        assert_eq!(
            h2,
            LogHead {
                count: 2,
                hash: row_hash(&h1.hash, &oid(2))
            }
        );
        assert_eq!(log.head_at(1), Some(h1));
        assert_eq!(log.segment(1, 2), Some(vec![oid(2)]));
        assert!(verify_segment(&h1, &[oid(2)], &h2));
        assert!(log.segment(2, 1).is_none());
    }

    proptest! {
        /// Any edit, removal, insertion or swap between two heads is caught.
        #[test]
        fn edits_are_detected(n in 2usize..20, at in 0usize..20, op in 0u8..4, fresh in any::<u8>()) {
            let at = at % n;
            let oids: Vec<Oid> = (0..n).map(|i| oid(i as u8)).collect();
            let mut log = EvidenceLog::new();
            for o in &oids { log.append(*o); }
            let head = log.head();
            prop_assert!(verify_segment(&LogHead::EMPTY, &oids, &head));
            let mut edited = oids.clone();
            match op {
                0 => edited[at] = Oid([fresh % 200 + 50; 32]),
                1 => { edited.remove(at); }
                2 => edited.insert(at, Oid([fresh % 200 + 50; 32])),
                _ => { let j = (at + 1) % n; edited.swap(at, j); }
            }
            prop_assert!(!verify_segment(&LogHead::EMPTY, &edited, &head));
        }
    }
}
