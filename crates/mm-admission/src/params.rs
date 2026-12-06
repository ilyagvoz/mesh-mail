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
    /// 12 `node_kem_overlap`.
    pub node_kem_overlap: u64,
    /// 35 `disc_key_rotation`.
    pub disc_key_rotation: u64,
    /// 36 `max_object_bytes`.
    pub max_object_bytes: u64,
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
            node_kem_overlap: 7 * DAY,
            disc_key_rotation: 30 * DAY,
            max_object_bytes: 12 * 1024,
        }
    }
}

/// The window over which `suspend_quota` counts (§6.8).
pub const SUSPEND_QUOTA_WINDOW: u64 = 30 * DAY;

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
                12 => p.node_kem_overlap = n,
                35 => p.disc_key_rotation = n,
                36 if n >= 1024 => p.max_object_bytes = n,
                _ => {}
            }
        }
        p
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
        let p = Params::from_charter(&[(1, Value::Uint(0)), (1000, Value::Uint(9))]);
        assert_eq!(p.admission_quorum, 3);
    }
}
