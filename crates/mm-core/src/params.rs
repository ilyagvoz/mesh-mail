//! Mesh-wide parameters (design §16.1) and the size limits taken from them.
//!
//! Code reads parameters from the Charter's `params` map (parameter number to
//! value) and never hard-codes them (design §0 decision 12). This module is
//! the registry of numbers, names and defaults; [`Limits`] collects the
//! sizes every decoder and the sealing pipeline check.

use crate::cbor::{Map, Value};

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// The unit a parameter's value is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Milliseconds.
    Millis,
    /// Bytes.
    Bytes,
    /// A plain count.
    Count,
    /// A code whose meaning the parameter defines.
    Code,
}

/// One mesh-wide parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Param {
    /// Its number in the Charter's `params` map.
    pub number: u64,
    pub name: &'static str,
    pub unit: Unit,
    /// The value when the Charter does not set it.
    pub default: u64,
    /// The value in the acceptance-test Charter, where it differs.
    pub test: Option<u64>,
}

const fn p(number: u64, name: &'static str, unit: Unit, default: u64, test: Option<u64>) -> Param {
    Param {
        number,
        name,
        unit,
        default,
        test,
    }
}

/// Every mesh-wide parameter of design §16.1, in number order.
///
/// `read_receipts` and `roaming` are choices, not quantities; the design
/// fixes their defaults (`always`, `allowed`) but not their encoding, so they
/// are listed as code 1 and nothing in this crate reads them.
pub const PARAMS: &[Param] = &[
    p(1, "admission_quorum", Unit::Count, 3, Some(2)),
    p(2, "endorse_quota", Unit::Count, 5, Some(100)),
    p(3, "quota_window", Unit::Millis, 30 * DAY, None),
    p(4, "suspension_period", Unit::Millis, 14 * DAY, None),
    p(5, "suspend_quota", Unit::Count, 2, None),
    p(6, "dependent_grace", Unit::Millis, 14 * DAY, None),
    p(7, "node_cert_max_life", Unit::Millis, 365 * DAY, None),
    p(8, "node_cert_renew_before", Unit::Millis, 30 * DAY, None),
    p(9, "operator_cert_max_life", Unit::Millis, 730 * DAY, None),
    p(10, "cert_skew_tolerance", Unit::Millis, HOUR, None),
    p(11, "node_kem_rotation", Unit::Millis, 30 * DAY, None),
    p(12, "node_kem_overlap", Unit::Millis, 7 * DAY, None),
    p(13, "release_key_retention", Unit::Millis, 210 * DAY, None),
    p(14, "mek_epoch_len", Unit::Millis, 7 * DAY, Some(HOUR)),
    p(15, "mek_publish_ahead", Unit::Count, 4, None),
    p(16, "mek_grace", Unit::Millis, 30 * DAY, Some(2 * HOUR)),
    p(17, "mek_retention", Unit::Millis, 180 * DAY, Some(DAY)),
    p(18, "release_window", Unit::Millis, 180 * DAY, Some(DAY)),
    p(19, "release_retention", Unit::Millis, 180 * DAY, Some(DAY)),
    p(20, "uik_overlap", Unit::Millis, 30 * DAY, None),
    p(21, "max_ttl", Unit::Millis, 30 * DAY, Some(DAY)),
    p(22, "spray_budget", Unit::Count, 2, None),
    p(23, "max_hops", Unit::Count, 16, None),
    p(24, "max_message_bytes", Unit::Bytes, 25 * MIB, None),
    p(25, "inline_body_max", Unit::Bytes, 8 * KIB, None),
    p(26, "min_padded_body", Unit::Bytes, 1024, None),
    p(27, "chunk_size", Unit::Bytes, 64 * KIB, None),
    p(28, "read_receipts", Unit::Code, 1, None),
    p(29, "roaming", Unit::Code, 1, None),
    p(30, "user_msgs_per_hour", Unit::Count, 120, Some(10_000)),
    p(31, "user_rcpts_per_day", Unit::Count, 1000, Some(100_000)),
    p(32, "user_bytes_per_day", Unit::Bytes, 500 * MIB, None),
    p(33, "origin_items_per_min", Unit::Count, 600, None),
    p(34, "first_contact_pow_bits", Unit::Count, 0, None),
    p(35, "disc_key_rotation", Unit::Millis, 30 * DAY, Some(HOUR)),
    p(36, "max_object_bytes", Unit::Bytes, 12 * KIB, None),
    p(37, "max_envelope_bytes", Unit::Bytes, 14 * KIB, None),
    p(38, "elog_witness_days", Unit::Count, 90, None),
    p(
        39,
        "peer_record_min_interval",
        Unit::Millis,
        60 * SECOND,
        Some(5 * SECOND),
    ),
    p(
        40,
        "peer_record_refresh",
        Unit::Millis,
        HOUR,
        Some(5 * MINUTE),
    ),
    p(
        41,
        "full_reconcile_interval",
        Unit::Millis,
        6 * HOUR,
        Some(10 * MINUTE),
    ),
    p(42, "receipt_batch_delay", Unit::Millis, 5 * SECOND, None),
    p(43, "custody_batch_delay", Unit::Millis, 2 * SECOND, None),
    p(44, "max_rcpts_sealed", Unit::Bytes, 4 * KIB, None),
    p(45, "bundle_key_retention", Unit::Millis, 365 * DAY, None),
    p(46, "min_padded_receipts", Unit::Bytes, 1280, None),
    p(47, "max_submit_refs", Unit::Count, 320, None),
    p(48, "max_attachments", Unit::Count, 128, None),
];

/// The largest any single protocol item may be: the smallest `max_frame`
/// (16 KiB) less 1 KiB (design §0 decision 13). A Charter cannot raise
/// `max_object_bytes` or `max_envelope_bytes` above it.
pub const MAX_ITEM_BYTES: usize = 15 * 1024;

/// The registry entry for `number`, if it is a known parameter.
pub fn param(number: u64) -> Option<&'static Param> {
    PARAMS.iter().find(|p| p.number == number)
}

/// The registry entry with this name.
pub fn param_by_name(name: &str) -> Option<&'static Param> {
    PARAMS.iter().find(|p| p.name == name)
}

/// The value of parameter `number` from a Charter's `params` map, or its
/// default. A value that is present but not an unsigned integer is an error.
pub fn value_of(params: &Map, number: u64) -> Result<u64, ParamError> {
    let entry = param(number).ok_or(ParamError::Unknown(number))?;
    match params.get(number) {
        None => Ok(entry.default),
        Some(Value::Uint(v)) => Ok(*v),
        Some(_) => Err(ParamError::NotUint(number)),
    }
}

/// A parameter could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// No parameter has this number.
    Unknown(u64),
    /// The Charter holds something other than an unsigned integer for it.
    NotUint(u64),
    /// The value cannot work (for example, a size limit of zero).
    Unusable(u64),
}

impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown(n) => write!(f, "unknown mesh parameter {n}"),
            Self::NotUint(n) => write!(f, "mesh parameter {n} is not an unsigned integer"),
            Self::Unusable(n) => write!(f, "mesh parameter {n} has an unusable value"),
        }
    }
}

impl std::error::Error for ParamError {}

/// The size limits every decoder and the sealing pipeline check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest mesh-state object or receipt, in bytes (parameter 36).
    pub max_object_bytes: usize,
    /// Largest routable item (Envelope, ReceiptEnvelope), in bytes (37).
    pub max_envelope_bytes: usize,
    /// Largest sealed body carried inline in an Envelope (25).
    pub inline_body_max: usize,
    /// Smallest padded body (26).
    pub min_padded_body: usize,
    /// Largest sealed recipient list, `enc` and `ct` together (44).
    pub max_rcpts_sealed: usize,
    /// Largest decrypted message (24).
    pub max_message_bytes: usize,
    /// Smallest padded item list of a ReceiptEnvelope (46, design v1.4).
    pub min_padded_receipts: usize,
    /// Most sealed recipient lists plus attachments in one message (47).
    pub max_submit_refs: usize,
    /// Most attachment references in one message, the body's own
    /// `message/x-mm1-body` included (48, design v1.4 row 29).
    pub max_attachments: usize,
}

impl Default for Limits {
    /// The design's defaults, which are also the acceptance-test values.
    fn default() -> Self {
        Self {
            max_object_bytes: 12 * 1024,
            max_envelope_bytes: 14 * 1024,
            inline_body_max: 8 * 1024,
            min_padded_body: 1024,
            max_rcpts_sealed: 4 * 1024,
            max_message_bytes: 25 * 1024 * 1024,
            min_padded_receipts: 1280,
            max_submit_refs: 320,
            max_attachments: 128,
        }
    }
}

impl Limits {
    /// The limits a Charter's `params` map sets, with defaults for the rest.
    pub fn from_params(params: &Map) -> Result<Self, ParamError> {
        let get = |n: u64| -> Result<usize, ParamError> {
            let v = value_of(params, n)?;
            match usize::try_from(v) {
                Ok(v) if v > 0 => Ok(v),
                _ => Err(ParamError::Unusable(n)),
            }
        };
        let limits = Self {
            max_message_bytes: get(24)?,
            inline_body_max: get(25)?,
            min_padded_body: get(26)?,
            max_object_bytes: get(36)?,
            max_envelope_bytes: get(37)?,
            max_rcpts_sealed: get(44)?,
            min_padded_receipts: get(46)?,
            max_submit_refs: get(47)?,
            max_attachments: get(48)?,
        };
        // The design's own invariant (§0 decision 13): no item is larger
        // than the smallest frame less 1 KiB, no part outgrows an Envelope,
        // and an Envelope holds its inline body.
        if limits.max_object_bytes > MAX_ITEM_BYTES {
            return Err(ParamError::Unusable(36));
        }
        if limits.max_envelope_bytes > MAX_ITEM_BYTES {
            return Err(ParamError::Unusable(37));
        }
        if limits.inline_body_max >= limits.max_envelope_bytes {
            return Err(ParamError::Unusable(25));
        }
        // The smallest padded body, with its tag, must fit inline.
        if limits.min_padded_body + 16 > limits.inline_body_max {
            return Err(ParamError::Unusable(26));
        }
        if limits.max_rcpts_sealed >= limits.max_envelope_bytes {
            return Err(ParamError::Unusable(44));
        }
        if limits.min_padded_receipts >= limits.max_envelope_bytes {
            return Err(ParamError::Unusable(46));
        }
        // Design v1.4 row 29: with at most `max_attachments` references, a
        // stub body and a sealed list up to `max_rcpts_sealed`, every
        // Envelope fits `max_envelope_bytes`, so sending the body as
        // `message/x-mm1-body` always suffices. A Charter that breaks this
        // would let a sender seal a message no origin can carry.
        if limits
            .envelope_floor()
            .is_none_or(|floor| floor > limits.max_envelope_bytes)
        {
            return Err(ParamError::Unusable(48));
        }
        Ok(limits)
    }

    /// The bound design v1.4 row 29 puts on a Charter: 400 +
    /// [`Self::widest_attachment_ref`] × `max_attachments` +
    /// `max_rcpts_sealed` + `min_padded_body` + 16, the largest Envelope
    /// with that many of the widest attachment references, the longest
    /// sealed list and the smallest padded body with its tag (400 bytes
    /// bound the Envelope's other fields, header and signature). The
    /// design's 52 bytes a reference is the width at the default
    /// `max_message_bytes`; a Charter that raises it widens the references.
    /// `None` on overflow.
    pub fn envelope_floor(&self) -> Option<usize> {
        self.max_attachments
            .checked_mul(Self::widest_attachment_ref(self.max_message_bytes))?
            .checked_add(400)?
            .checked_add(self.max_rcpts_sealed)?
            .checked_add(self.min_padded_body)?
            .checked_add(16)
    }

    /// The widest encoded attachment reference (`{0: root, 1: count, 2:
    /// chunk_size, 3: total}`) in a message the sender and origin accept
    /// under `max_message_bytes`: `total` is at most `max_message_bytes`,
    /// `chunk_size` at most 1 MiB, and every chunk but the last is full
    /// with at least 16 KiB and a 16-byte tag, which bounds `count` (at
    /// most 2^32 − 1 in any case, as the decoder requires). 52
    /// bytes at the default 25 MiB, 58 at the widest.
    pub fn widest_attachment_ref(max_message_bytes: usize) -> usize {
        fn uint_len(v: u64) -> usize {
            match v {
                0..=23 => 1,
                24..=0xff => 2,
                0x100..=0xffff => 3,
                0x1_0000..=0xffff_ffff => 5,
                _ => 9,
            }
        }
        let total = max_message_bytes as u64;
        let count = (total / (16 * 1024 + 16) + 1).min(u64::from(u32::MAX));
        // Map head, four one-byte keys, and the 32-byte root with its head.
        1 + 4 + 34 + uint_len(count) + uint_len(1 << 20) + uint_len(total)
    }

    /// The largest protocol item, used as the cap before an item's type is
    /// known.
    pub fn largest_item(&self) -> usize {
        self.max_object_bytes.max(self.max_envelope_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::MapBuilder;

    #[test]
    fn registry_is_complete_and_ordered() {
        assert_eq!(PARAMS.len(), 48);
        for (i, p) in PARAMS.iter().enumerate() {
            assert_eq!(p.number, i as u64 + 1, "{}", p.name);
        }
        assert_eq!(param_by_name("max_envelope_bytes").unwrap().number, 37);
    }

    #[test]
    fn default_limits_match_the_registry() {
        let from_empty = Limits::from_params(&Map::new()).unwrap();
        assert_eq!(from_empty, Limits::default());
        assert_eq!(Limits::default().max_object_bytes, 12_288);
        assert_eq!(Limits::default().max_envelope_bytes, 14_336);
        assert_eq!(Limits::default().inline_body_max, 8_192);
        assert_eq!(Limits::default().max_rcpts_sealed, 4_096);
        assert_eq!(Limits::default().min_padded_receipts, 1_280);
        assert_eq!(Limits::default().max_submit_refs, 320);
        assert_eq!(Limits::default().max_attachments, 128);
    }

    #[test]
    fn charter_values_override_defaults() {
        let mut b = MapBuilder::new();
        b.put(36, 10_000u64).put(25, 4_096u64);
        let limits = Limits::from_params(&b.build()).unwrap();
        assert_eq!(limits.max_object_bytes, 10_000);
        assert_eq!(limits.inline_body_max, 4_096);
        assert_eq!(limits.max_envelope_bytes, 14_336);
    }

    #[test]
    fn bad_values_are_refused() {
        let mut b = MapBuilder::new();
        b.put(36, "big");
        assert_eq!(
            Limits::from_params(&b.build()),
            Err(ParamError::NotUint(36))
        );
        let mut b = MapBuilder::new();
        b.put(37, 0u64);
        assert_eq!(
            Limits::from_params(&b.build()),
            Err(ParamError::Unusable(37))
        );
        let mut b = MapBuilder::new();
        b.put(25, 20_000u64);
        assert_eq!(
            Limits::from_params(&b.build()),
            Err(ParamError::Unusable(25))
        );
        assert_eq!(value_of(&Map::new(), 99), Err(ParamError::Unknown(99)));
    }

    /// Review finding: a Charter could set item sizes past the frame
    /// budget of §0 decision 13, or a minimum body that never fits inline.
    #[test]
    fn size_parameters_have_upper_bounds() {
        for (n, v) in [
            (36u64, 16_384u64),
            (37, 15_361),
            (26, 8_177),
            (46, 14_336),
            (47, 0),
        ] {
            let mut b = MapBuilder::new();
            b.put(n, v);
            assert_eq!(
                Limits::from_params(&b.build()),
                Err(ParamError::Unusable(n)),
                "parameter {n} = {v}"
            );
        }
        let mut b = MapBuilder::new();
        b.put(36, 15_360u64).put(37, 15_360u64);
        assert!(Limits::from_params(&b.build()).is_ok());
    }

    /// Design v1.4 row 29: a Charter is invalid unless 400 + 52 ×
    /// `max_attachments` + `max_rcpts_sealed` + `min_padded_body` + 16 ≤
    /// `max_envelope_bytes`, so no Charter can let a message carry more
    /// attachment references than an Envelope holds.
    #[test]
    fn max_attachments_is_bound_by_the_envelope_size() {
        // The defaults: 400 + 52 × 128 + 4096 + 1024 + 16 = 12 192.
        let d = Limits::default();
        assert_eq!(Limits::widest_attachment_ref(d.max_message_bytes), 52);
        assert_eq!(d.envelope_floor(), Some(12_192));
        // The largest cap the default sizes allow: (14 336 − 5 536) / 52.
        for (v, ok) in [(169u64, true), (170, false), (0, false), (u64::MAX, false)] {
            let mut b = MapBuilder::new();
            b.put(48, v);
            let got = Limits::from_params(&b.build());
            if ok {
                assert_eq!(got.unwrap().max_attachments, v as usize);
            } else {
                assert_eq!(got, Err(ParamError::Unusable(48)), "max_attachments = {v}");
            }
        }
        // Each other term of the bound can break it too, with the cap kept.
        for (n, v) in [(37u64, 12_191u64), (44, 6_241), (26, 3_169)] {
            let mut b = MapBuilder::new();
            b.put(n, v);
            assert_eq!(
                Limits::from_params(&b.build()),
                Err(ParamError::Unusable(48)),
                "parameter {n} = {v}"
            );
        }
        // At the edge, each holds.
        for (n, v) in [(37u64, 12_192u64), (44, 6_240), (26, 3_168)] {
            let mut b = MapBuilder::new();
            b.put(n, v);
            assert!(
                Limits::from_params(&b.build()).is_ok(),
                "parameter {n} = {v}"
            );
        }
        // A larger `max_message_bytes` widens each reference (review
        // finding on pull request #19): 1 TiB makes it 58 bytes, so a list
        // at 6 240 bytes no longer leaves room for 128.
        assert_eq!(Limits::widest_attachment_ref(1 << 40), 58);
        assert_eq!(Limits::widest_attachment_ref(usize::MAX), 58);
        let mut b = MapBuilder::new();
        b.put(24, 1u64 << 40).put(44, 6_240u64);
        assert_eq!(
            Limits::from_params(&b.build()),
            Err(ParamError::Unusable(48))
        );
        let mut b = MapBuilder::new();
        b.put(24, 1u64 << 40).put(48, 100u64);
        assert!(Limits::from_params(&b.build()).is_ok());
        // A mesh may lower the cap to raise another size.
        let mut b = MapBuilder::new();
        b.put(48, 64u64).put(44, 9_000u64);
        assert!(Limits::from_params(&b.build()).is_ok());
    }
}
