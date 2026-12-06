//! Strict, deterministic CBOR (RFC 8949), as design §3.1 requires.
//!
//! The encoder writes core deterministic encoding (RFC 8949 §4.2.1): the
//! shortest form of every integer and length, definite lengths only, and map
//! keys in ascending order. The decoder accepts exactly that encoding and
//! nothing else, so for every input it accepts, `encode(decode(x)) == x`.
//! That is what lets signatures cover exact bytes and ids hash them: no
//! statement ever needs to be re-encoded, and no two encodings of one value
//! are both valid.
//!
//! The decoder refuses:
//! - input longer than the caller's limit, before reading a byte of it;
//! - indefinite lengths, and the reserved additional-information values;
//! - any integer, length or map key not in its shortest form;
//! - tags (v1 defines none), floating-point values, `undefined` and every
//!   simple value other than `false`, `true` and `null`;
//! - map keys that are not unsigned integers, duplicate keys and keys out of
//!   ascending order;
//! - text that is not UTF-8, not in the Unicode Stream-Safe Text Format
//!   (UAX #15: no run of more than [`MAX_NONSTARTERS`] non-starters), or
//!   not in Unicode NFC;
//! - nesting deeper than [`MAX_DEPTH`] arrays and maps;
//! - truncated input, and trailing bytes after the top-level item.
//!
//! Memory follows the bytes actually read, never a length the input claims:
//! lengths are checked against the bytes left, arrays and maps grow as their
//! items arrive (a claimed count reserves at most [`PREALLOC_MAX`] slots),
//! and one decode builds at most [`max_items`] arrays, maps and scalars. So
//! a short input cannot make the decoder reserve, or fill, more memory than
//! a small multiple of its limit.

use std::fmt;

/// Deepest nesting of arrays and maps the decoder accepts (design §3.1).
pub const MAX_DEPTH: usize = 16;

/// The most slots an array or map reserves before its items arrive.
pub const PREALLOC_MAX: usize = 16;

/// The longest run of non-starters (characters of nonzero canonical
/// combining class, counted in their full decompositions) that text may
/// hold: the Unicode Stream-Safe Text Format (UAX #15 §13). Without it, an
/// NFC check buffers a whole run, so 2 KB of sealed combining marks made
/// the decoder request about 500 MB.
pub const MAX_NONSTARTERS: usize = 30;

/// Bytes of the limit allowed per decoded item; see [`max_items`].
pub const LIMIT_BYTES_PER_ITEM: usize = 32;

/// The most items (scalars, strings, arrays, maps and map entries) one
/// decode under `limit` builds: one per [`LIMIT_BYTES_PER_ITEM`] bytes of
/// the limit, plus 1024. A decoded item takes about 32 bytes in memory, so
/// the tree stays within a small multiple of the limit, however densely an
/// input packs one-byte items.
pub fn max_items(limit: usize) -> usize {
    (limit / LIMIT_BYTES_PER_ITEM).saturating_add(1024)
}

/// Whether `s` is in the Stream-Safe Text Format (UAX #15 §13), checked in
/// constant memory: the stream-safe transform inserts a combining grapheme
/// joiner wherever a run passes [`MAX_NONSTARTERS`], so text it leaves
/// unchanged is stream-safe. (The library's limit is the same 30.)
fn is_stream_safe(s: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    s.chars().stream_safe().eq(s.chars())
}

/// A decoded CBOR data item, restricted to what the protocol allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 1: the integer `-1 - n`. No protocol field uses one, but
    /// unknown fields may, and they must still decode.
    Nint(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3, always UTF-8 in NFC.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, with unsigned integer keys only.
    Map(Map),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Simple value 22.
    Null,
}

impl Value {
    /// A short name for the item's kind, for error messages.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Uint(_) => "unsigned integer",
            Self::Nint(_) => "negative integer",
            Self::Bytes(_) => "byte string",
            Self::Text(_) => "text string",
            Self::Array(_) => "array",
            Self::Map(_) => "map",
            Self::Bool(_) => "boolean",
            Self::Null => "null",
        }
    }

    /// Overwrites every byte string and text string in the item with
    /// zeros and empties it, for trees that held secrets (a recipient
    /// list's escrowed key halves, design §4.1). Numbers and the tree's
    /// shape stay.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Bytes(b) => b.zeroize(),
            Self::Text(t) => t.zeroize(),
            Self::Array(items) => items.iter_mut().for_each(Self::wipe),
            Self::Map(m) => m.entries.iter_mut().for_each(|(_, v)| v.wipe()),
            Self::Uint(_) | Self::Nint(_) | Self::Bool(_) | Self::Null => {}
        }
    }
}

impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Self::Uint(v)
    }
}

impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Self::Uint(v.into())
    }
}

impl From<u16> for Value {
    fn from(v: u16) -> Self {
        Self::Uint(v.into())
    }
}

impl From<u8> for Value {
    fn from(v: u8) -> Self {
        Self::Uint(v.into())
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8]> for Value {
    fn from(v: &[u8]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl<const N: usize> From<[u8; N]> for Value {
    fn from(v: [u8; N]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl<const N: usize> From<&[u8; N]> for Value {
    fn from(v: &[u8; N]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}

impl From<Map> for Value {
    fn from(v: Map) -> Self {
        Self::Map(v)
    }
}

impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Self::Array(v)
    }
}

/// A CBOR map with unsigned integer keys, held in ascending key order with no
/// duplicates. Every way of making one keeps that invariant.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Map {
    entries: Vec<(u64, Value)>,
}

impl Map {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a map from entries in any order. Fails on a duplicate key.
    pub fn from_entries(mut entries: Vec<(u64, Value)>) -> Result<Self, CborError> {
        entries.sort_by_key(|(k, _)| *k);
        if entries.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(CborError::DuplicateKey);
        }
        Ok(Self { entries })
    }

    /// The value under `key`, if present.
    pub fn get(&self, key: u64) -> Option<&Value> {
        self.entries
            .binary_search_by_key(&key, |(k, _)| *k)
            .ok()
            .map(|i| &self.entries[i].1)
    }

    /// Whether `key` is present.
    pub fn contains(&self, key: u64) -> bool {
        self.get(key).is_some()
    }

    /// Entries in ascending key order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Value)> {
        self.entries.iter().map(|(k, v)| (*k, v))
    }

    /// Keys in ascending order.
    pub fn keys(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries.iter().map(|(k, _)| *k)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Builds a [`Map`] field by field. Keys may be added in any order.
#[derive(Debug, Default)]
pub struct MapBuilder {
    entries: Vec<(u64, Value)>,
}

impl MapBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `key`. Adding a key twice is a programming error and panics in
    /// [`MapBuilder::build`].
    pub fn put(&mut self, key: u64, value: impl Into<Value>) -> &mut Self {
        self.entries.push((key, value.into()));
        self
    }

    /// Adds `key` only when `value` is `Some` (an optional field, `?`).
    pub fn put_opt<V: Into<Value>>(&mut self, key: u64, value: Option<V>) -> &mut Self {
        if let Some(v) = value {
            self.put(key, v);
        }
        self
    }

    /// Adds `key` with the value, or with `null` (a field typed `T / null`).
    pub fn put_nullable<V: Into<Value>>(&mut self, key: u64, value: Option<V>) -> &mut Self {
        match value {
            Some(v) => self.put(key, v),
            None => self.put(key, Value::Null),
        }
    }

    /// The finished map.
    ///
    /// # Panics
    /// If a key was added twice: that is a bug in the caller, never input.
    pub fn build(self) -> Map {
        match Map::from_entries(self.entries) {
            Ok(map) => map,
            Err(_) => panic!("MapBuilder: a key was added twice"),
        }
    }
}

/// Why bytes are not strict CBOR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborError {
    /// The input is longer than the caller allows.
    TooLarge { len: usize, limit: usize },
    /// The input ends inside an item.
    Truncated,
    /// Bytes follow the top-level item.
    TrailingBytes,
    /// An integer, length or key is not in its shortest form.
    NonCanonicalInteger,
    /// An indefinite length, or a stray "break" byte.
    Indefinite,
    /// Additional-information values 28 to 30, which RFC 8949 reserves.
    Reserved,
    /// A tag (major type 6); v1 allows none.
    Tag,
    /// A floating-point value.
    Float,
    /// `undefined` or another simple value than `false`, `true`, `null`.
    SimpleValue,
    /// A text string that is not UTF-8.
    InvalidUtf8,
    /// A text string that is not in Unicode NFC.
    NotNfc,
    /// A text string with a run of more than [`MAX_NONSTARTERS`]
    /// non-starters (not in the Stream-Safe Text Format).
    NotStreamSafe,
    /// A map key that is not an unsigned integer.
    MapKeyNotUint,
    /// The same map key twice.
    DuplicateKey,
    /// Map keys out of ascending order.
    UnorderedKeys,
    /// Arrays and maps nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// More items than [`max_items`] allows for the limit.
    TooManyItems,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, limit } => {
                write!(f, "CBOR input of {len} bytes exceeds the limit of {limit}")
            }
            Self::Truncated => f.write_str("CBOR input is truncated"),
            Self::TrailingBytes => f.write_str("bytes follow the CBOR item"),
            Self::NonCanonicalInteger => f.write_str("CBOR integer not in shortest form"),
            Self::Indefinite => f.write_str("indefinite-length CBOR is not allowed"),
            Self::Reserved => f.write_str("reserved CBOR additional information"),
            Self::Tag => f.write_str("CBOR tags are not allowed"),
            Self::Float => f.write_str("CBOR floating-point values are not allowed"),
            Self::SimpleValue => f.write_str("CBOR simple value not allowed"),
            Self::InvalidUtf8 => f.write_str("CBOR text is not UTF-8"),
            Self::NotNfc => f.write_str("CBOR text is not in Unicode NFC"),
            Self::NotStreamSafe => write!(
                f,
                "CBOR text has a run of more than {MAX_NONSTARTERS} non-starters"
            ),
            Self::MapKeyNotUint => f.write_str("CBOR map key is not an unsigned integer"),
            Self::DuplicateKey => f.write_str("duplicate CBOR map key"),
            Self::UnorderedKeys => f.write_str("CBOR map keys are not in ascending order"),
            Self::TooDeep => write!(f, "CBOR nesting deeper than {MAX_DEPTH}"),
            Self::TooManyItems => f.write_str("CBOR input has too many items for its limit"),
        }
    }
}

impl std::error::Error for CborError {}

const MAJOR_UINT: u8 = 0;
const MAJOR_NINT: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

/// Encodes `value` in core deterministic encoding.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

/// Encodes `value` into one buffer of exactly its encoded length, for trees
/// that hold secrets (escrowed key halves, a disclosed content key). A
/// buffer that grows as it is written leaves earlier copies of what it held
/// in freed memory at every reallocation; this one is allocated once, so
/// the only copy is the one returned, which the caller wipes.
pub fn encode_exact(value: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(value));
    encode_into(value, &mut out);
    out
}

/// The length of `value`'s deterministic encoding.
pub fn encoded_len(value: &Value) -> usize {
    match value {
        Value::Uint(n) | Value::Nint(n) => head_len(*n),
        Value::Bytes(b) => head_len(b.len() as u64) + b.len(),
        Value::Text(s) => head_len(s.len() as u64) + s.len(),
        Value::Array(items) => {
            head_len(items.len() as u64) + items.iter().map(encoded_len).sum::<usize>()
        }
        Value::Map(map) => {
            head_len(map.len() as u64)
                + map
                    .iter()
                    .map(|(k, v)| head_len(k) + encoded_len(v))
                    .sum::<usize>()
        }
        Value::Bool(_) | Value::Null => 1,
    }
}

/// The length of an item head carrying `arg`.
fn head_len(arg: u64) -> usize {
    if arg < 24 {
        1
    } else if arg <= u8::MAX.into() {
        2
    } else if arg <= u16::MAX.into() {
        3
    } else if arg <= u32::MAX.into() {
        5
    } else {
        9
    }
}

/// Appends the deterministic encoding of `value` to `out`.
pub fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Uint(n) => write_head(out, MAJOR_UINT, *n),
        Value::Nint(n) => write_head(out, MAJOR_NINT, *n),
        Value::Bytes(b) => {
            write_head(out, MAJOR_BYTES, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            write_head(out, MAJOR_TEXT, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            write_head(out, MAJOR_ARRAY, items.len() as u64);
            for item in items {
                encode_into(item, out);
            }
        }
        Value::Map(map) => {
            write_head(out, MAJOR_MAP, map.len() as u64);
            for (k, v) in map.iter() {
                write_head(out, MAJOR_UINT, k);
                encode_into(v, out);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= u8::MAX.into() {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX.into() {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX.into() {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Decodes one strict CBOR item that must span all of `bytes`, after checking
/// that `bytes` is at most `limit` long.
pub fn decode(bytes: &[u8], limit: usize) -> Result<Value, CborError> {
    if bytes.len() > limit {
        return Err(CborError::TooLarge {
            len: bytes.len(),
            limit,
        });
    }
    let mut d = Decoder {
        buf: bytes,
        pos: 0,
        items_left: max_items(limit),
    };
    let value = d.item(0)?;
    if d.pos != bytes.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(value)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    /// Items this decode may still build.
    items_left: usize,
}

impl Decoder<'_> {
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        if n > self.remaining() {
            return Err(CborError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        Ok(self.take(1)?[0])
    }

    /// Reads the argument for additional information `ai` of a non-simple
    /// major type, refusing every non-shortest form.
    fn argument(&mut self, ai: u8) -> Result<u64, CborError> {
        match ai {
            0..=23 => Ok(ai.into()),
            24 => {
                let v = u64::from(self.byte()?);
                if v < 24 {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(v)
            }
            25 => {
                let b = self.take(2)?;
                let v = u64::from(u16::from_be_bytes([b[0], b[1]]));
                if v <= u8::MAX.into() {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(v)
            }
            26 => {
                let b = self.take(4)?;
                let v = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                if v <= u16::MAX.into() {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(v)
            }
            27 => {
                let b = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                let v = u64::from_be_bytes(a);
                if v <= u32::MAX.into() {
                    return Err(CborError::NonCanonicalInteger);
                }
                Ok(v)
            }
            28..=30 => Err(CborError::Reserved),
            _ => Err(CborError::Indefinite),
        }
    }

    /// A length argument, checked against the bytes left: every element
    /// takes at least `min_bytes_each` bytes.
    fn length(&mut self, ai: u8, min_bytes_each: usize) -> Result<usize, CborError> {
        let n = self.argument(ai)?;
        let n = usize::try_from(n).map_err(|_| CborError::Truncated)?;
        if n.checked_mul(min_bytes_each)
            .is_none_or(|need| need > self.remaining())
        {
            return Err(CborError::Truncated);
        }
        Ok(n)
    }

    /// Counts one more item against the decode's budget.
    fn count_item(&mut self) -> Result<(), CborError> {
        self.items_left = self
            .items_left
            .checked_sub(1)
            .ok_or(CborError::TooManyItems)?;
        Ok(())
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        self.count_item()?;
        let initial = self.byte()?;
        let major = initial >> 5;
        let ai = initial & 0x1f;
        match major {
            MAJOR_UINT => Ok(Value::Uint(self.argument(ai)?)),
            MAJOR_NINT => Ok(Value::Nint(self.argument(ai)?)),
            MAJOR_BYTES => {
                let n = self.length(ai, 1)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            MAJOR_TEXT => {
                let n = self.length(ai, 1)?;
                let raw = self.take(n)?;
                let s = std::str::from_utf8(raw).map_err(|_| CborError::InvalidUtf8)?;
                // Stream-safe first, in constant memory: the NFC check that
                // follows then buffers at most one short run at a time.
                if !is_stream_safe(s) {
                    return Err(CborError::NotStreamSafe);
                }
                if !unicode_normalization::is_nfc(s) {
                    return Err(CborError::NotNfc);
                }
                Ok(Value::Text(s.to_owned()))
            }
            MAJOR_ARRAY => {
                if depth >= MAX_DEPTH {
                    return Err(CborError::TooDeep);
                }
                let n = self.length(ai, 1)?;
                // Never size from the claimed count: it costs the sender
                // one byte per level.
                let mut items = Vec::with_capacity(n.min(PREALLOC_MAX));
                for _ in 0..n {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            MAJOR_MAP => {
                if depth >= MAX_DEPTH {
                    return Err(CborError::TooDeep);
                }
                let n = self.length(ai, 2)?;
                let mut entries: Vec<(u64, Value)> = Vec::with_capacity(n.min(PREALLOC_MAX));
                for _ in 0..n {
                    self.count_item()?;
                    let key_initial = self.byte()?;
                    if key_initial >> 5 != MAJOR_UINT {
                        return Err(CborError::MapKeyNotUint);
                    }
                    let key = self.argument(key_initial & 0x1f)?;
                    if let Some((prev, _)) = entries.last() {
                        if key == *prev {
                            return Err(CborError::DuplicateKey);
                        }
                        if key < *prev {
                            return Err(CborError::UnorderedKeys);
                        }
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(Map { entries }))
            }
            MAJOR_TAG => Err(CborError::Tag),
            MAJOR_SIMPLE => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                25..=27 => Err(CborError::Float),
                28..=30 => Err(CborError::Reserved),
                31 => Err(CborError::Indefinite),
                _ => Err(CborError::SimpleValue),
            },
            _ => unreachable!("a major type has three bits"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn dec(hex_str: &str) -> Result<Value, CborError> {
        decode(&hex::decode(hex_str).unwrap(), 1 << 20)
    }

    #[test]
    fn wipe_empties_every_string_and_keeps_the_shape() {
        let mut inner = MapBuilder::new();
        inner.put(0, vec![0x4bu8; 32]).put(1, 7u64);
        let mut b = MapBuilder::new();
        b.put(0, vec![0x99u8; 48]).put(
            1,
            Value::Array(vec![
                Value::Text("secret".to_owned()),
                Value::Map(inner.build()),
                Value::Null,
            ]),
        );
        let mut v = Value::Map(b.build());
        v.wipe();
        let mut want_inner = MapBuilder::new();
        want_inner.put(0, Vec::<u8>::new()).put(1, 7u64);
        let mut want = MapBuilder::new();
        want.put(0, Vec::<u8>::new()).put(
            1,
            Value::Array(vec![
                Value::Text(String::new()),
                Value::Map(want_inner.build()),
                Value::Null,
            ]),
        );
        assert_eq!(v, Value::Map(want.build()));
    }

    #[test]
    fn integers_use_shortest_form() {
        for (n, hex_str) in [
            (0u64, "00"),
            (23, "17"),
            (24, "1818"),
            (255, "18ff"),
            (256, "190100"),
            (65535, "19ffff"),
            (65536, "1a00010000"),
            (u64::from(u32::MAX), "1affffffff"),
            (u64::from(u32::MAX) + 1, "1b0000000100000000"),
            (u64::MAX, "1bffffffffffffffff"),
        ] {
            assert_eq!(hex::encode(encode(&Value::Uint(n))), hex_str, "{n}");
            assert_eq!(dec(hex_str), Ok(Value::Uint(n)), "{n}");
        }
    }

    #[test]
    fn non_shortest_integers_are_refused() {
        for bad in [
            "1800",               // 0 in one extra byte
            "1817",               // 23 in one extra byte
            "1900ff",             // 255 in two bytes
            "1a0000ffff",         // 65535 in four bytes
            "1b00000000ffffffff", // u32::MAX in eight bytes
            "3800",               // -1 in one extra byte
            "5800",               // empty byte string, long length
            "7900 00",            // empty text, two-byte length
            "9800",               // empty array, long length
            "b800",               // empty map, long length
        ] {
            let bad = bad.replace(' ', "");
            assert_eq!(dec(&bad), Err(CborError::NonCanonicalInteger), "{bad}");
        }
    }

    #[test]
    fn non_canonical_map_keys_are_refused() {
        // {0: 1} with key 0 written as 0x1800.
        assert_eq!(dec("a1180001"), Err(CborError::NonCanonicalInteger));
    }

    #[test]
    fn indefinite_lengths_are_refused() {
        for bad in ["5fff", "7fff", "9fff", "bfff", "ff"] {
            assert_eq!(dec(bad), Err(CborError::Indefinite), "{bad}");
        }
    }

    #[test]
    fn reserved_additional_information_is_refused() {
        for bad in ["1c", "1d", "1e", "5c", "fc"] {
            assert_eq!(dec(bad), Err(CborError::Reserved), "{bad}");
        }
    }

    #[test]
    fn tags_floats_and_other_simple_values_are_refused() {
        assert_eq!(dec("c11a514b67b0"), Err(CborError::Tag));
        assert_eq!(dec("d818456449455446"), Err(CborError::Tag));
        assert_eq!(dec("f93c00"), Err(CborError::Float)); // 1.0 half
        assert_eq!(dec("fa3f800000"), Err(CborError::Float)); // 1.0 single
        assert_eq!(dec("fb3ff0000000000000"), Err(CborError::Float)); // 1.0 double
        assert_eq!(dec("f7"), Err(CborError::SimpleValue)); // undefined
        assert_eq!(dec("f0"), Err(CborError::SimpleValue)); // simple(16)
        assert_eq!(dec("f820"), Err(CborError::SimpleValue)); // simple(32)
        assert_eq!(dec("f4"), Ok(Value::Bool(false)));
        assert_eq!(dec("f5"), Ok(Value::Bool(true)));
        assert_eq!(dec("f6"), Ok(Value::Null));
    }

    #[test]
    fn maps_need_unique_ascending_uint_keys() {
        assert_eq!(dec("a2000001f5").unwrap().kind(), "map");
        assert_eq!(dec("a2000000f5"), Err(CborError::DuplicateKey));
        assert_eq!(dec("a2010000f5"), Err(CborError::UnorderedKeys));
        assert_eq!(dec("a1616100"), Err(CborError::MapKeyNotUint)); // {"a": 0}
        assert_eq!(dec("a12000"), Err(CborError::MapKeyNotUint)); // {-1: 0}
        // 24 sorts after 23 even though both are one-byte keys in the map.
        assert!(dec("a21700181800").is_ok());
        assert_eq!(dec("a21818001700"), Err(CborError::UnorderedKeys));
    }

    #[test]
    fn text_must_be_utf8_and_nfc() {
        assert_eq!(dec("62c328"), Err(CborError::InvalidUtf8));
        // "é" precomposed (NFC) is accepted; "e" + combining acute is not.
        assert_eq!(dec("62c3a9"), Ok(Value::Text("\u{e9}".into())));
        assert_eq!(dec("6365cc81"), Err(CborError::NotNfc));
    }

    #[test]
    fn text_must_be_stream_safe() {
        let text = |s: String| encode(&Value::Text(s));
        let marks = |k: usize| "\u{301}".repeat(k);
        // "b" and 30 combining acutes is NFC and stream-safe; 31 is not.
        let ok = format!("b{}", marks(MAX_NONSTARTERS));
        assert_eq!(decode(&text(ok.clone()), 1 << 20), Ok(Value::Text(ok)));
        let long = format!("b{}", marks(MAX_NONSTARTERS + 1));
        assert_eq!(decode(&text(long), 1 << 20), Err(CborError::NotStreamSafe));
        // Runs of 30 between starters are fine, however many.
        let runs = format!("b{}", marks(MAX_NONSTARTERS)).repeat(100);
        assert_eq!(decode(&text(runs.clone()), 1 << 20), Ok(Value::Text(runs)));
        // A long run is refused before the NFC check, NFC or not.
        let long_not_nfc = format!("a{}", marks(1000));
        assert_eq!(
            decode(&text(long_not_nfc), 1 << 20),
            Err(CborError::NotStreamSafe)
        );
    }

    #[test]
    fn nesting_is_limited() {
        let mut ok = vec![0x81u8; MAX_DEPTH - 1];
        ok.push(0x80);
        assert!(decode(&ok, 1024).is_ok(), "16 levels are fine");
        let mut deep = vec![0x81u8; MAX_DEPTH];
        deep.push(0x80);
        assert_eq!(decode(&deep, 1024), Err(CborError::TooDeep));
        let mut deep_map = [0xa1u8, 0x00].repeat(MAX_DEPTH);
        deep_map.push(0xa0);
        assert_eq!(decode(&deep_map, 1024), Err(CborError::TooDeep));
    }

    #[test]
    fn truncation_trailing_bytes_and_size_limit() {
        assert_eq!(dec("19ff"), Err(CborError::Truncated));
        assert_eq!(dec("4401"), Err(CborError::Truncated));
        assert_eq!(dec("810001"), Err(CborError::TrailingBytes));
        assert_eq!(dec(""), Err(CborError::Truncated));
        assert_eq!(
            decode(&[0u8; 10], 9),
            Err(CborError::TooLarge { len: 10, limit: 9 })
        );
    }

    #[test]
    fn hostile_lengths_do_not_allocate() {
        // A byte string, array and map each claiming 2^64 - 1 elements.
        for bad in [
            "5bffffffffffffffff",
            "9bffffffffffffffff",
            "bbffffffffffffffff",
            "9a7fffffff00",
        ] {
            assert_eq!(dec(bad), Err(CborError::Truncated), "{bad}");
        }
    }

    #[test]
    fn nested_claimed_counts_are_refused() {
        // The review's shape: 16 nested arrays, each claiming nearly all
        // the bytes left, then a break byte. Each level used to reserve its
        // claimed count before reading an element.
        let n = 1usize << 20;
        let mut buf = vec![];
        for k in 0..16u32 {
            buf.push(0x9a);
            buf.extend_from_slice(&((n as u32) - 5 * (k + 1)).to_be_bytes());
        }
        buf.resize(n, 0xff);
        assert_eq!(decode(&buf, n), Err(CborError::Indefinite));
    }

    #[test]
    fn items_are_budgeted_by_the_limit() {
        let limit = 1 << 16;
        let budget = max_items(limit);
        assert_eq!(budget, 2048 + 1024);
        // An array counts as one item, its elements one each.
        let array = |k: usize| encode(&Value::Array(vec![Value::Uint(0); k]));
        assert!(decode(&array(budget - 1), limit).is_ok());
        assert_eq!(decode(&array(budget), limit), Err(CborError::TooManyItems));
        // Map entries count too.
        let map = |k: usize| {
            encode(&Value::Map(Map {
                entries: (0..k as u64).map(|i| (i, Value::Null)).collect(),
            }))
        };
        assert!(decode(&map((budget - 1) / 2), limit).is_ok());
        assert_eq!(
            decode(&map(budget / 2 + 1), limit),
            Err(CborError::TooManyItems)
        );
    }

    #[test]
    fn map_builder_sorts_and_map_lookup_works() {
        let mut b = MapBuilder::new();
        b.put(20, "x")
            .put(1, 5u64)
            .put_opt::<u64>(7, None)
            .put_nullable::<u64>(3, None);
        let map = b.build();
        assert_eq!(map.keys().collect::<Vec<_>>(), vec![1, 3, 20]);
        assert_eq!(map.get(3), Some(&Value::Null));
        assert_eq!(map.get(7), None);
        let bytes = encode(&Value::Map(map.clone()));
        assert_eq!(hex::encode(&bytes), "a3010503f6146178");
        assert_eq!(decode(&bytes, 100), Ok(Value::Map(map)));
    }

    #[test]
    #[should_panic(expected = "added twice")]
    fn map_builder_panics_on_duplicate_keys() {
        let mut b = MapBuilder::new();
        b.put(1, 1u64).put(1, 2u64);
        let _ = b.build();
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            any::<u64>().prop_map(Value::Uint),
            any::<u64>().prop_map(Value::Nint),
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
            "\\PC{0,20}".prop_map(|s: String| {
                use unicode_normalization::UnicodeNormalization;
                Value::Text(s.nfc().collect())
            }),
            any::<bool>().prop_map(Value::Bool),
            Just(Value::Null),
        ];
        leaf.prop_recursive(6, 64, 8, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::btree_map(any::<u64>(), inner, 0..6).prop_map(|m| {
                    Value::Map(Map::from_entries(m.into_iter().collect()).unwrap())
                }),
            ]
        })
    }

    proptest! {
        #[test]
        fn values_round_trip(v in arb_value()) {
            let bytes = encode(&v);
            prop_assert_eq!(decode(&bytes, bytes.len()), Ok(v));
        }

        /// `encode_exact` writes the same bytes into one buffer allocated
        /// once at exactly their length, so it never reallocates and leaves
        /// no earlier copy of a secret in freed memory.
        #[test]
        fn exact_encoding_is_the_encoding_in_one_allocation(v in arb_value()) {
            let bytes = encode(&v);
            prop_assert_eq!(encoded_len(&v), bytes.len());
            let exact = encode_exact(&v);
            prop_assert_eq!(exact.capacity(), bytes.len());
            prop_assert_eq!(exact, bytes);
        }

        #[test]
        fn accepted_input_is_the_only_encoding(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(v) = decode(&bytes, 1024) {
                prop_assert_eq!(encode(&v), bytes);
            }
        }

        #[test]
        fn mutated_encodings_never_decode_to_a_different_encoding(
            v in arb_value(), idx in any::<prop::sample::Index>(), byte in any::<u8>()
        ) {
            let mut bytes = encode(&v);
            if !bytes.is_empty() {
                let i = idx.index(bytes.len());
                bytes[i] = byte;
                if let Ok(w) = decode(&bytes, 1 << 16) {
                    prop_assert_eq!(encode(&w), bytes);
                }
            }
        }
    }
}
