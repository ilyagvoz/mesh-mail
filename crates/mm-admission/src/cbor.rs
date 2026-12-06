//! Strict, deterministic CBOR (RFC 8949), as design §3.1 requires.
//!
//! This is a small codec of the admission crate's own, so that it does not
//! depend on the crypto core while that is still in review. It accepts
//! exactly what the crypto core's codec accepts and its API is shaped the
//! same way, so the two fold into one when both have merged.
//!
//! The encoder writes core deterministic encoding (RFC 8949 §4.2.1). The
//! decoder accepts that encoding and nothing else, so for every input it
//! accepts, `encode(decode(x)) == x`. It refuses: input over the caller's
//! limit (before reading a byte); indefinite lengths and reserved
//! additional-information values; any integer, length or key not in its
//! shortest form; tags, floats, `undefined` and every simple value but
//! `false`, `true` and `null`; map keys that are not unsigned integers, and
//! keys repeated or out of ascending order; text that is not UTF-8 in NFC;
//! nesting deeper than [`MAX_DEPTH`]; truncated input and trailing bytes.
//!
//! **Allocation is bounded by the bytes actually present.** A length or an
//! element count is checked against the bytes left before anything is
//! reserved: a byte string needs its length in bytes, and every array
//! element or map entry needs at least one byte. Arrays and maps reserve at
//! most [`PREALLOC_ITEMS`] up front and grow only as items are decoded, so
//! nested containers that each claim every byte left cannot make the
//! decoder reserve that many elements once per level: what is reserved is
//! proportional to the items actually read.

use std::fmt;

use unicode_normalization::is_nfc;

/// Deepest nesting of arrays and maps accepted (design §3.1).
pub const MAX_DEPTH: usize = 16;

/// Most elements an array or map reserves before its items are read.
pub const PREALLOC_ITEMS: usize = 64;

/// A decoded CBOR item, restricted to what the protocol allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    /// The integer `-1 - n`. No field of this layer uses one, but unknown
    /// fields may.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries in ascending key order, keys unique.
    Map(Vec<(u64, Value)>),
    Bool(bool),
    Null,
}

/// Why bytes were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborError {
    TooLarge { len: usize, limit: usize },
    Truncated,
    TrailingBytes,
    NotShortest,
    Indefinite,
    Reserved,
    Tag,
    Float,
    SimpleValue(u8),
    MapKeyNotUint,
    MapKeyOrder,
    BadUtf8,
    NotNfc,
    TooDeep,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, limit } => write!(f, "{len} bytes over the limit of {limit}"),
            Self::Truncated => f.write_str("truncated"),
            Self::TrailingBytes => f.write_str("trailing bytes after the item"),
            Self::NotShortest => f.write_str("integer or length not in shortest form"),
            Self::Indefinite => f.write_str("indefinite length"),
            Self::Reserved => f.write_str("reserved additional information"),
            Self::Tag => f.write_str("tags are not allowed"),
            Self::Float => f.write_str("floating-point values are not allowed"),
            Self::SimpleValue(v) => write!(f, "simple value {v} is not allowed"),
            Self::MapKeyNotUint => f.write_str("map key is not an unsigned integer"),
            Self::MapKeyOrder => f.write_str("map keys repeated or out of order"),
            Self::BadUtf8 => f.write_str("text is not UTF-8"),
            Self::NotNfc => f.write_str("text is not in Unicode NFC"),
            Self::TooDeep => f.write_str("nested too deeply"),
        }
    }
}

impl std::error::Error for CborError {}

/// Decodes exactly one item filling all of `bytes`.
pub fn decode(bytes: &[u8], limit: usize) -> Result<Value, CborError> {
    if bytes.len() > limit {
        return Err(CborError::TooLarge {
            len: bytes.len(),
            limit,
        });
    }
    let mut r = Reader { bytes, pos: 0 };
    let v = r.item(0)?;
    if r.pos != bytes.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

/// A vector for a container that claims `n` items: at most
/// [`PREALLOC_ITEMS`] reserved up front, the rest as items are read.
fn reserve<T>(n: usize) -> Vec<T> {
    let cap = n.min(PREALLOC_ITEMS);
    #[cfg(test)]
    RESERVED.with(|r| r.set(r.get() + cap));
    Vec::with_capacity(cap)
}

#[cfg(test)]
thread_local! {
    /// Elements reserved up front on this thread, for the tests.
    static RESERVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn left(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.bytes.get(self.pos).ok_or(CborError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        if n > self.left() {
            return Err(CborError::Truncated);
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// The argument of an initial byte, in shortest form only.
    fn arg(&mut self, info: u8) -> Result<u64, CborError> {
        let v = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => {
                let v = u64::from(self.byte()?);
                if v < 24 {
                    return Err(CborError::NotShortest);
                }
                v
            }
            25 => {
                let s = self.take(2)?;
                let v = u64::from(u16::from_be_bytes([s[0], s[1]]));
                if v <= 0xff {
                    return Err(CborError::NotShortest);
                }
                v
            }
            26 => {
                let s = self.take(4)?;
                let v = u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
                if v <= 0xffff {
                    return Err(CborError::NotShortest);
                }
                v
            }
            27 => {
                let s = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(s);
                let v = u64::from_be_bytes(a);
                if v <= 0xffff_ffff {
                    return Err(CborError::NotShortest);
                }
                v
            }
            31 => return Err(CborError::Indefinite),
            _ => return Err(CborError::Reserved),
        };
        Ok(v)
    }

    /// A length or count that must fit in the bytes left, `min_each` bytes
    /// per unit. Checked before any allocation.
    fn bounded(&mut self, info: u8, min_each: usize) -> Result<usize, CborError> {
        let n = self.arg(info)?;
        let n = usize::try_from(n).map_err(|_| CborError::Truncated)?;
        if n.checked_mul(min_each)
            .is_none_or(|need| need > self.left())
        {
            return Err(CborError::Truncated);
        }
        Ok(n)
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        let ib = self.byte()?;
        let (major, info) = (ib >> 5, ib & 0x1f);
        match major {
            0 => Ok(Value::Uint(self.arg(info)?)),
            1 => Ok(Value::Nint(self.arg(info)?)),
            2 => {
                let n = self.bounded(info, 1)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.bounded(info, 1)?;
                let s = std::str::from_utf8(self.take(n)?).map_err(|_| CborError::BadUtf8)?;
                if !is_nfc(s) {
                    return Err(CborError::NotNfc);
                }
                Ok(Value::Text(s.to_owned()))
            }
            4 => {
                if depth >= MAX_DEPTH {
                    return Err(CborError::TooDeep);
                }
                let n = self.bounded(info, 1)?;
                let mut items = reserve(n);
                for _ in 0..n {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                if depth >= MAX_DEPTH {
                    return Err(CborError::TooDeep);
                }
                // A key and a value need at least two bytes.
                let n = self.bounded(info, 2)?;
                let mut entries: Vec<(u64, Value)> = reserve(n);
                for _ in 0..n {
                    let kb = self.byte()?;
                    if kb >> 5 != 0 {
                        return Err(CborError::MapKeyNotUint);
                    }
                    let key = self.arg(kb & 0x1f)?;
                    if entries.last().is_some_and(|(k, _)| *k >= key) {
                        return Err(CborError::MapKeyOrder);
                    }
                    let v = self.item(depth + 1)?;
                    entries.push((key, v));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(CborError::Tag),
            _ => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                25..=27 => Err(CborError::Float),
                31 => Err(CborError::Indefinite),
                28..=30 => Err(CborError::Reserved),
                24 => {
                    let v = self.byte()?;
                    Err(CborError::SimpleValue(v))
                }
                v => Err(CborError::SimpleValue(v)),
            },
        }
    }
}

/// Encodes in core deterministic encoding.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, v);
    out
}

/// The length of the head that starts an item with argument `n` (a
/// length, count or unsigned value): an array of `n` items takes this many
/// bytes before its first item.
pub fn head_len(n: u64) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn write(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Nint(n) => head(out, 1, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            for i in items {
                write(out, i);
            }
        }
        Value::Map(entries) => {
            let mut sorted: Vec<&(u64, Value)> = entries.iter().collect();
            sorted.sort_by_key(|(k, _)| *k);
            debug_assert!(
                sorted.windows(2).all(|w| w[0].0 < w[1].0),
                "duplicate map key"
            );
            head(out, 5, sorted.len() as u64);
            for (k, v) in sorted {
                head(out, 0, *k);
                write(out, v);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

impl Value {
    pub fn bytes(b: impl AsRef<[u8]>) -> Self {
        Self::Bytes(b.as_ref().to_vec())
    }

    pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
    }

    /// A map from entries in any order. Keys must be unique.
    pub fn map(entries: impl IntoIterator<Item = (u64, Value)>) -> Self {
        let mut e: Vec<(u64, Value)> = entries.into_iter().collect();
        e.sort_by_key(|(k, _)| *k);
        Self::Map(e)
    }

    pub fn opt_bytes(b: Option<impl AsRef<[u8]>>) -> Self {
        b.map_or(Self::Null, Self::bytes)
    }

    pub fn as_map(&self) -> Option<Fields<'_>> {
        match self {
            Self::Map(e) => Some(Fields(e)),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            _ => None,
        }
    }
}

/// Read access to a decoded map, with the field rules of design §3.1.
#[derive(Clone, Copy, Debug)]
pub struct Fields<'a>(pub &'a [(u64, Value)]);

/// A field missing or of the wrong type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldError(pub u64);

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "field {} missing or of the wrong type", self.0)
    }
}

impl std::error::Error for FieldError {}

impl<'a> Fields<'a> {
    pub fn get(&self, key: u64) -> Option<&'a Value> {
        self.0
            .binary_search_by_key(&key, |(k, _)| *k)
            .ok()
            .map(|i| &self.0[i].1)
    }

    /// Refuses unknown keys below 16 (header keys are listed in `allowed`);
    /// keys of 16 and above that are unknown are ignored (§3.1).
    pub fn only_known_low_keys(&self, allowed: &[u64]) -> Result<(), FieldError> {
        match self.0.iter().find(|(k, _)| *k < 16 && !allowed.contains(k)) {
            Some((k, _)) => Err(FieldError(*k)),
            None => Ok(()),
        }
    }

    /// For nested maps whose keys all have fixed meanings: refuses any key
    /// not listed.
    pub fn only_keys(&self, allowed: &[u64]) -> Result<(), FieldError> {
        match self.0.iter().find(|(k, _)| !allowed.contains(k)) {
            Some((k, _)) => Err(FieldError(*k)),
            None => Ok(()),
        }
    }

    pub fn u64(&self, key: u64) -> Result<u64, FieldError> {
        self.get(key).and_then(Value::as_u64).ok_or(FieldError(key))
    }

    pub fn opt_u64(&self, key: u64) -> Result<Option<u64>, FieldError> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or(FieldError(key)),
        }
    }

    pub fn bool(&self, key: u64) -> Result<bool, FieldError> {
        match self.get(key) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(FieldError(key)),
        }
    }

    pub fn bytes(&self, key: u64) -> Result<&'a [u8], FieldError> {
        self.get(key)
            .and_then(Value::as_bytes)
            .ok_or(FieldError(key))
    }

    pub fn array_n<const N: usize>(&self, key: u64) -> Result<[u8; N], FieldError> {
        self.bytes(key)?.try_into().map_err(|_| FieldError(key))
    }

    /// A fixed-size byte string, or null.
    pub fn opt_array_n<const N: usize>(&self, key: u64) -> Result<Option<[u8; N]>, FieldError> {
        match self.get(key) {
            Some(Value::Null) => Ok(None),
            Some(Value::Bytes(b)) => b
                .as_slice()
                .try_into()
                .map(Some)
                .map_err(|_| FieldError(key)),
            _ => Err(FieldError(key)),
        }
    }

    /// As [`Self::opt_array_n`], but a missing key also reads as null.
    pub fn absent_or_array_n<const N: usize>(
        &self,
        key: u64,
    ) -> Result<Option<[u8; N]>, FieldError> {
        if self.get(key).is_none() {
            return Ok(None);
        }
        self.opt_array_n(key)
    }

    pub fn text(&self, key: u64) -> Result<&'a str, FieldError> {
        match self.get(key) {
            Some(Value::Text(s)) => Ok(s),
            _ => Err(FieldError(key)),
        }
    }

    pub fn opt_text(&self, key: u64) -> Result<Option<&'a str>, FieldError> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Text(s)) => Ok(Some(s)),
            _ => Err(FieldError(key)),
        }
    }

    pub fn array(&self, key: u64) -> Result<&'a [Value], FieldError> {
        self.get(key)
            .and_then(Value::as_array)
            .ok_or(FieldError(key))
    }

    pub fn map(&self, key: u64) -> Result<Fields<'a>, FieldError> {
        self.get(key).and_then(Value::as_map).ok_or(FieldError(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `head_len` is what `head` writes, at every edge between two head
    /// sizes (design v1.4 row 33 (c): key 7's bound counts its own head).
    #[test]
    fn head_len_matches_head_at_every_edge() {
        for n in [
            0,
            23,
            24,
            25,
            0xff,
            0x100,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
            u64::MAX,
        ] {
            for major in [0, 2, 4, 5] {
                let mut out = Vec::new();
                head(&mut out, major, n);
                assert_eq!(head_len(n), out.len(), "n = {n}, major {major}");
            }
        }
        // An array of 24 items takes a two-byte head before its first item.
        let items = vec![Value::Uint(0); 24];
        assert_eq!(encode(&Value::Array(items)).len(), head_len(24) + 24);
        assert_eq!(head_len(24), 2);
    }

    fn rt(v: &Value) {
        let b = encode(v);
        assert_eq!(&decode(&b, 1 << 20).unwrap(), v);
    }

    #[test]
    fn round_trips() {
        rt(&Value::Uint(0));
        rt(&Value::Uint(23));
        rt(&Value::Uint(24));
        rt(&Value::Uint(u64::MAX));
        rt(&Value::Nint(5));
        rt(&Value::bytes([1, 2, 3]));
        rt(&Value::text("héllo"));
        rt(&Value::Array(vec![Value::Null, Value::Bool(true)]));
        rt(&Value::map([(17, Value::Uint(1)), (2, Value::Null)]));
    }

    #[test]
    fn refuses_non_shortest_and_oddities() {
        assert_eq!(decode(&[0x18, 0x05], 9), Err(CborError::NotShortest));
        assert_eq!(decode(&[0x19, 0x00, 0x10], 9), Err(CborError::NotShortest));
        assert_eq!(decode(&[0x5f], 9), Err(CborError::Indefinite));
        assert_eq!(decode(&[0xc0, 0x00], 9), Err(CborError::Tag));
        assert_eq!(decode(&[0xf9, 0, 0], 9), Err(CborError::Float));
        assert_eq!(decode(&[0xf7], 9), Err(CborError::SimpleValue(23)));
        assert_eq!(decode(&[0x00, 0x00], 9), Err(CborError::TrailingBytes));
        // Duplicate and out-of-order keys.
        assert_eq!(
            decode(&[0xa2, 0x01, 0x00, 0x01, 0x00], 9),
            Err(CborError::MapKeyOrder)
        );
        assert_eq!(
            decode(&[0xa2, 0x02, 0x00, 0x01, 0x00], 9),
            Err(CborError::MapKeyOrder)
        );
        // Text key.
        assert_eq!(
            decode(&[0xa1, 0x61, 0x61, 0x00], 9),
            Err(CborError::MapKeyNotUint)
        );
        // Not NFC: "e" + combining acute.
        assert_eq!(decode(&[0x63, b'e', 0xcc, 0x81], 9), Err(CborError::NotNfc));
    }

    #[test]
    fn limit_checked_before_reading() {
        assert_eq!(
            decode(&[0u8; 10], 9),
            Err(CborError::TooLarge { len: 10, limit: 9 })
        );
    }

    /// The Architect's review of the admission pull request (finding J):
    /// 16 nested arrays, each claiming as many elements as there are bytes
    /// left in a 16 KiB frame, made every level reserve that many, about
    /// 262 000 elements (8 MiB) for one frame. Now each level reserves at
    /// most `PREALLOC_ITEMS` before its items are read.
    #[test]
    fn nested_containers_reserve_only_a_few_elements_each() {
        let frame = 16 * 1024;
        for head in [0x99u8, 0xb9] {
            // An array (or a map) with a 2-byte count, at every level.
            let mut b = Vec::with_capacity(frame);
            for _ in 0..MAX_DEPTH {
                let left = ((frame - b.len() - 3) / if head == 0xb9 { 2 } else { 1 }) as u16;
                b.push(head);
                b.extend_from_slice(&left.to_be_bytes());
                if head == 0xb9 {
                    b.push(0x00); // the key of the entry that holds the next map
                }
            }
            b.resize(frame, 0x00);
            RESERVED.with(|r| r.set(0));
            assert!(decode(&b, frame).is_err());
            let reserved = RESERVED.with(|r| r.get());
            assert!(
                reserved <= MAX_DEPTH * PREALLOC_ITEMS,
                "{head:#x}: {reserved} elements reserved up front"
            );
        }
    }

    #[test]
    fn depth_is_bounded() {
        let mut b = vec![0x81; MAX_DEPTH];
        b.push(0x00);
        assert!(decode(&b, 100).is_ok());
        let mut b = vec![0x81; MAX_DEPTH + 1];
        b.push(0x00);
        assert_eq!(decode(&b, 100), Err(CborError::TooDeep));
    }

    /// A count or length larger than the bytes present is refused before
    /// any allocation: a few bytes can claim 2^64 - 1 elements.
    #[test]
    fn hostile_counts_allocate_nothing() {
        for major in [2u8, 3, 4, 5] {
            let mut b = vec![(major << 5) | 27];
            b.extend_from_slice(&u64::MAX.to_be_bytes());
            assert_eq!(decode(&b, 64), Err(CborError::Truncated));
            let mut b = vec![(major << 5) | 26];
            b.extend_from_slice(&0x0fff_ffffu32.to_be_bytes());
            b.extend_from_slice(&[0u8; 32]);
            assert_eq!(decode(&b, 64), Err(CborError::Truncated));
        }
        // A map of n entries needs 2n bytes: n bytes of entries is short.
        let mut b = vec![0xb8, 40];
        b.extend_from_slice(&[0u8; 40]);
        assert_eq!(decode(&b, 128), Err(CborError::Truncated));
    }
}
