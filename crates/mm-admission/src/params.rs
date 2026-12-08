//! The mesh-wide parameters this layer reads from the Charter (design §16.1).
//! Code never hard-codes them (§0 item 12): a missing number means the
//! default below. Durations are milliseconds.

use crate::cbor::Value;

const DAY: u64 = 86_400_000;
const HOUR: u64 = 3_600_000;

/// The admission parameters, read from the current Charter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// 1 `admission_quorum`.
    pub admission_quorum: u64,
    /// 2 `endorse_quota`.
    pub endorse_quota: u64,
    /// 3 `quota_window`.
    pub quota_window: u64,
    /// 4 `suspension_period`.
    pub suspension_period: u64,
    /// 5 `suspend_quota` (votes per 30 days).
    pub suspend_quota: u64,
    /// 7 `node_cert_max_life`.
    pub node_cert_max_life: u64,
    /// 8 `node_cert_renew_before`.
    pub node_cert_renew_before: u64,
    /// 9 `operator_cert_max_life`.
    pub operator_cert_max_life: u64,
    /// 10 `cert_skew_tolerance`.
    pub cert_skew_tolerance: u64,
    /// 11 `node_kem_rotation`.
    pub node_kem_rotation: u64,
    /// 12 `node_kem_overlap`.
    pub node_kem_overlap: u64,
    /// 35 `disc_key_rotation`.
    pub disc_key_rotation: u64,
    /// 36 `max_object_bytes`.
    pub max_object_bytes: u64,
    /// 39 `peer_record_min_interval`.
    pub peer_record_min_interval: u64,
    /// 40 `peer_record_refresh`: a node originates a new PeerRecord at
    /// least this often, even with nothing changed (§7.1).
    pub peer_record_refresh: u64,
    /// 49 `node_keys_max`: live NodeKeys kept per node (design v1.4 row 35
    /// (b)).
    pub node_keys_max: u64,
    /// 50 `peer_record_max_bytes`: the most a whole encoded PeerRecord may
    /// be (row 35 (c)).
    pub peer_record_max_bytes: u64,
    /// 51 `max_chain_run`: the most statements of one operator key a walk
    /// fetches below a `last_good` (row 35 (e)); [`MAX_CHAIN_RUN_BYTES`]
    /// bounds its bytes.
    pub max_chain_run: u64,
    /// 52 `node_new_mailboxes_per_day` (row 35 (g), for the identity layer).
    pub node_new_mailboxes_per_day: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            admission_quorum: 3,
            endorse_quota: 5,
            quota_window: 30 * DAY,
            suspension_period: 14 * DAY,
            suspend_quota: 2,
            node_cert_max_life: 365 * DAY,
            node_cert_renew_before: 30 * DAY,
            operator_cert_max_life: 730 * DAY,
            cert_skew_tolerance: HOUR,
            node_kem_rotation: 30 * DAY,
            node_kem_overlap: 7 * DAY,
            disc_key_rotation: 30 * DAY,
            max_object_bytes: 12 * 1024,
            peer_record_min_interval: 60_000,
            peer_record_refresh: HOUR,
            node_keys_max: 4,
            peer_record_max_bytes: 4608,
            max_chain_run: 4096,
            node_new_mailboxes_per_day: 200,
        }
    }
}

/// The most bytes of one operator key's statements a walk fetches below a
/// `last_good` (§16.1 parameter 51, design v1.4 row 35 (e)).
pub const MAX_CHAIN_RUN_BYTES: u64 = 2 * 1024 * 1024;

/// The window over which `suspend_quota` counts (§6.8).
pub const SUSPEND_QUOTA_WINDOW: u64 = 30 * DAY;

/// The most `quota_window` may be (§16.1 parameter 3, design v1.4 row 33
/// (e)). A Charter with more is invalid, and the root's tool refuses to sign
/// one. The keep rule (§9.1) keeps an endorsement as a quota link by this
/// fixed bound, which reads no Charter, so a Charter that reaches a node
/// after it pruned finds every link its quota needs.
pub const MAX_QUOTA_WINDOW: u64 = 90 * DAY;

impl Params {
    /// Reads the Charter's `params` map. Unknown numbers are ignored; a
    /// known number with a value that is not an unsigned integer, or a
    /// quorum of zero, keeps the default (a Charter cannot switch admission
    /// off by a typo).
    pub fn from_charter(entries: &[(u64, Value)]) -> Self {
        let mut p = Self::default();
        for (k, v) in entries {
            let Some(n) = v.as_u64() else { continue };
            match k {
                1 if n > 0 => p.admission_quorum = n,
                2 => p.endorse_quota = n,
                3 => p.quota_window = n,
                4 => p.suspension_period = n,
                5 => p.suspend_quota = n,
                7 => p.node_cert_max_life = n,
                8 => p.node_cert_renew_before = n,
                9 => p.operator_cert_max_life = n,
                10 => p.cert_skew_tolerance = n,
                11 if n > 0 => p.node_kem_rotation = n,
                12 => p.node_kem_overlap = n,
                35 => p.disc_key_rotation = n,
                36 if n >= 1024 => p.max_object_bytes = n,
                39 => p.peer_record_min_interval = n,
                40 if n > 0 => p.peer_record_refresh = n,
                49 if n > 0 => p.node_keys_max = n,
                // A record the origination rules allow must always fit
                // (row 35 (c): the largest is 4,455 B).
                50 if n >= 4608 => p.peer_record_max_bytes = n,
                51 if n > 0 => p.max_chain_run = n,
                52 => p.node_new_mailboxes_per_day = n,
                _ => {}
            }
        }
        p
    }

    /// Whether a Charter's `params` map keeps the bounds design §16.1 sets
    /// on it: `quota_window`, when set as a number, is at most
    /// [`MAX_QUOTA_WINDOW`] (row 33 (e)). A Charter that breaks one is
    /// invalid: parsing refuses it, and so does the root's tool before it
    /// signs.
    pub fn check_charter(entries: &[(u64, Value)]) -> crate::error::Result<()> {
        for (k, v) in entries {
            if *k == 3 && v.as_u64().is_some_and(|n| n > MAX_QUOTA_WINDOW) {
                return Err(crate::error::Error::Invalid(
                    "quota_window over 90 days (design §16.1)",
                ));
            }
        }
        Ok(())
    }

    /// The test Charter's values (design §16.1 "Test" column) for the
    /// parameters this layer reads.
    pub fn test_charter_entries() -> Vec<(u64, Value)> {
        vec![
            (1, Value::Uint(2)),
            (2, Value::Uint(100)),
            (35, Value::Uint(HOUR)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let p = Params::from_charter(&Params::test_charter_entries());
        assert_eq!(p.admission_quorum, 2);
        assert_eq!(p.endorse_quota, 100);
        assert_eq!(p.quota_window, 30 * DAY);
        assert_eq!(p.peer_record_refresh, HOUR);
        let p = Params::from_charter(&[(1, Value::Uint(0)), (1000, Value::Uint(9))]);
        assert_eq!(p.admission_quorum, 3);
        // §7.1: `peer_record_refresh` (40) is read; zero keeps the default.
        let p = Params::from_charter(&[(40, Value::Uint(300_000))]);
        assert_eq!(p.peer_record_refresh, 300_000);
        let p = Params::from_charter(&[(40, Value::Uint(0))]);
        assert_eq!(p.peer_record_refresh, HOUR);
    }

    #[test]
    fn quota_window_is_at_most_90_days() {
        assert!(Params::check_charter(&[(3, Value::Uint(MAX_QUOTA_WINDOW))]).is_ok());
        assert!(Params::check_charter(&[(3, Value::Uint(MAX_QUOTA_WINDOW + 1))]).is_err());
        assert!(Params::check_charter(&[(2, Value::Uint(u64::MAX))]).is_ok());
        assert!(Params::check_charter(&Params::test_charter_entries()).is_ok());
    }
}
