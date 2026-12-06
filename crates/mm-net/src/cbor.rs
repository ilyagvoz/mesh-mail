//! A small, strict CBOR codec (RFC 8949) for request and response frames.
//!
//! It covers the subset the protocol uses (design §3.1): unsigned and
//! negative integers, byte and text strings, arrays, maps, `true`, `false`
//! and `null`. Encoding is core deterministic (shortest forms, definite
//! lengths, map keys sorted by their encoded bytes). Decoding rejects
//! indefinite lengths, tags, floats, other simple values, non-shortest
//! forms, unsorted or duplicate map keys, nesting deeper than
//! [`MAX_DEPTH`], and trailing bytes. Because every accepted item is in
//! deterministic form, decoding then encoding gives back the same bytes, so
//! signed objects carried inside frames keep their exact bytes.
//!
//! The protocol's full object codec (types, validity rules) belongs to the
//! core crate; this module only needs to carry frames.

use std::fmt;

/// Deepest nesting accepted (design §3.1).
pub const MAX_DEPTH: usize = 16;

/// Most elements a container reserves before its items are read. A peer
/// can claim as many items as there are bytes left at every nesting level,
/// so reserving the claimed count would let one 1 MiB frame make a node
/// reserve gigabytes; past this many, the vector grows as items arrive.
const PREALLOC_ITEMS: usize = 64;

/// A CBOR data item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    /// A negative integer `-1 - n`, holding `n`.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries in any order; encoding sorts them.
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

/// Why bytes are not an acceptable CBOR item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborError {
    /// The input ended inside an item.
    Truncated,
    /// Bytes followed the item.
    Trailing,
    /// A construct the protocol forbids (tag, float, indefinite length...).
    Forbidden(&'static str),
    /// An integer or length not in its shortest form.
    NotShortest,
    /// Map keys out of order or repeated.
    BadMapKeys,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A text string that is not UTF-8.
    BadUtf8,
    /// A well-formed item with the wrong shape for its use.
    Shape(&'static str),
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated CBOR"),
            Self::Trailing => f.write_str("trailing bytes after CBOR item"),
            Self::Forbidden(what) => write!(f, "forbidden CBOR construct: {what}"),
            Self::NotShortest => f.write_str("CBOR integer or length not in shortest form"),
            Self::BadMapKeys => f.write_str("CBOR map keys unsorted or duplicated"),
            Self::TooDeep => f.write_str("CBOR nested too deeply"),
            Self::BadUtf8 => f.write_str("CBOR text is not UTF-8"),
            Self::Shape(what) => write!(f, "unexpected CBOR shape: {what}"),
        }
    }
}

impl std::error::Error for CborError {}

impl Value {
    /// A map with unsigned integer keys, the protocol's usual shape.
    pub fn map<I: IntoIterator<Item = (u64, Value)>>(entries: I) -> Self {
        Self::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Self::Uint(k), v))
                .collect(),
        )
    }

    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(b.into())
    }

    pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
    }

    /// Looks up integer key `key` in a map.
    pub fn get(&self, key: u64) -> Option<&Value> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find(|(k, _)| *k == Self::Uint(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Required integer field `key` of a map.
    pub fn req_u64(&self, key: u64) -> Result<u64, CborError> {
        self.get(key)
            .and_then(Value::as_u64)
            .ok_or(CborError::Shape("missing integer field"))
    }

    /// Required byte-string field `key` of a map.
    pub fn req_bytes(&self, key: u64) -> Result<&[u8], CborError> {
        self.get(key)
            .and_then(Value::as_bytes)
            .ok_or(CborError::Shape("missing byte-string field"))
    }

    /// Required array field `key` of a map.
    pub fn req_array(&self, key: u64) -> Result<&[Value], CborError> {
        self.get(key)
            .and_then(Value::as_array)
            .ok_or(CborError::Shape("missing array field"))
    }

    /// Optional array field: missing means empty.
    pub fn opt_array(&self, key: u64) -> Result<&[Value], CborError> {
        match self.get(key) {
            None => Ok(&[]),
            Some(v) => v
                .as_array()
                .ok_or(CborError::Shape("field is not an array")),
        }
    }

    /// Required fixed-size byte-string field.
    pub fn req_array_n<const N: usize>(&self, key: u64) -> Result<[u8; N], CborError> {
        self.req_bytes(key)?
            .try_into()
            .map_err(|_| CborError::Shape("byte string of the wrong length"))
    }

    /// Deterministic encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Uint(v) => head(0, *v, out),
            Self::Nint(v) => head(1, *v, out),
            Self::Bytes(b) => {
                head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Self::Text(s) => {
                head(3, s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Array(items) => {
                head(4, items.len() as u64, out);
                for item in items {
                    item.encode_into(out);
                }
            }
            Self::Map(entries) => {
                let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = entries
                    .iter()
                    .map(|(k, v)| (k.encode(), v.encode()))
                    .collect();
                encoded.sort_by(|a, b| a.0.cmp(&b.0));
                encoded.dedup_by(|a, b| a.0 == b.0);
                head(5, encoded.len() as u64, out);
                for (k, v) in encoded {
                    out.extend_from_slice(&k);
                    out.extend_from_slice(&v);
                }
            }
            Self::Bool(false) => out.push(0xf4),
            Self::Bool(true) => out.push(0xf5),
            Self::Null => out.push(0xf6),
        }
    }

    /// Decodes exactly one item filling all of `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, CborError> {
        let mut d = Decoder { buf, pos: 0 };
        let v = d.item(0)?;
        if d.pos != buf.len() {
            return Err(CborError::Trailing);
        }
        Ok(v)
    }
}

impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Self::Uint(v)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

fn head(major: u8, v: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if v < 24 {
        out.push(m | v as u8);
    } else if v <= u64::from(u8::MAX) {
        out.extend_from_slice(&[m | 24, v as u8]);
    } else if v <= u64::from(u16::MAX) {
        out.push(m | 25);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else if v <= u64::from(u32::MAX) {
        out.push(m | 26);
        out.extend_from_slice(&(v as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&v.to_be_bytes());
    }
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

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Decoder<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(CborError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    /// Reads a head: major type and argument, checking shortest form.
    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let first = self.take(1)?[0];
        let major = first >> 5;
        let info = first & 0x1f;
        let arg = match info {
            0..=23 => u64::from(info),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(CborError::NotShortest);
                }
                v
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.take(2)?.try_into().expect("2")));
                if v <= u64::from(u8::MAX) {
                    return Err(CborError::NotShortest);
                }
                v
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.take(4)?.try_into().expect("4")));
                if v <= u64::from(u16::MAX) {
                    return Err(CborError::NotShortest);
                }
                v
            }
            27 => {
                let v = u64::from_be_bytes(self.take(8)?.try_into().expect("8"));
                if v <= u64::from(u32::MAX) {
                    return Err(CborError::NotShortest);
                }
                v
            }
            31 => return Err(CborError::Forbidden("indefinite length")),
            _ => return Err(CborError::Forbidden("reserved additional information")),
        };
        Ok((major, arg))
    }

    fn len(&mut self, arg: u64) -> Result<usize, CborError> {
        let n = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
        // Every element takes at least one byte, so a length beyond what is
        // left is truncated; checking now avoids huge allocations.
        if n > self.buf.len() - self.pos {
            return Err(CborError::Truncated);
        }
        Ok(n)
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth >= MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let start = self.pos;
        let (major, arg) = self.head()?;
        Ok(match major {
            0 => Value::Uint(arg),
            1 => Value::Nint(arg),
            2 => {
                let n = self.len(arg)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.len(arg)?;
                let s = std::str::from_utf8(self.take(n)?).map_err(|_| CborError::BadUtf8)?;
                Value::Text(s.to_owned())
            }
            4 => {
                let n = self.len(arg)?;
                let mut items = reserve(n);
                for _ in 0..n {
                    items.push(self.item(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let n = self.len(arg)?;
                let mut entries = reserve(n);
                let mut prev_key: Option<&[u8]> = None;
                for _ in 0..n {
                    let key_start = self.pos;
                    let k = self.item(depth + 1)?;
                    let key_bytes = &self.buf[key_start..self.pos];
                    if let Some(prev) = prev_key
                        && prev >= key_bytes
                    {
                        return Err(CborError::BadMapKeys);
                    }
                    prev_key = Some(key_bytes);
                    let v = self.item(depth + 1)?;
                    entries.push((k, v));
                }
                Value::Map(entries)
            }
            6 => return Err(CborError::Forbidden("tag")),
            _ => {
                // Major 7: only false, true and null, encoded in one byte.
                if self.pos - start != 1 {
                    return Err(CborError::Forbidden("float or simple value"));
                }
                match arg {
                    20 => Value::Bool(false),
                    21 => Value::Bool(true),
                    22 => Value::Null,
                    _ => return Err(CborError::Forbidden("float or simple value")),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8949_examples_round_trip() {
        // RFC 8949 Appendix A.
        let cases: &[(&str, Value)] = &[
            ("00", Value::Uint(0)),
            ("17", Value::Uint(23)),
            ("1818", Value::Uint(24)),
            ("1903e8", Value::Uint(1000)),
            ("1a000f4240", Value::Uint(1_000_000)),
            ("1b000000e8d4a51000", Value::Uint(1_000_000_000_000)),
            ("20", Value::Nint(0)),
            ("3863", Value::Nint(99)),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
            ("4401020304", Value::bytes([1, 2, 3, 4])),
            ("6449455446", Value::text("IETF")),
            (
                "83010203",
                Value::Array(vec![Value::Uint(1), Value::Uint(2), Value::Uint(3)]),
            ),
            (
                "a201020304",
                Value::map([(1, Value::Uint(2)), (3, Value::Uint(4))]),
            ),
        ];
        for (h, v) in cases {
            assert_eq!(&Value::decode(&hex(h)).unwrap(), v, "{h}");
            assert_eq!(v.encode(), hex(h), "{h}");
        }
    }

    #[test]
    fn encoding_sorts_map_keys() {
        let v = Value::map([(3, Value::Null), (1, Value::Null), (24, Value::Null)]);
        assert_eq!(v.encode(), hex("a301f603f61818f6"));
        assert_eq!(
            Value::decode(&v.encode()).unwrap().get(24),
            Some(&Value::Null)
        );
    }

    #[test]
    fn rejects_non_deterministic_and_forbidden_input() {
        let bad: &[(&str, CborError)] = &[
            ("1817", CborError::NotShortest),
            ("190017", CborError::NotShortest),
            ("5f4101ff", CborError::Forbidden("indefinite length")),
            ("c11a514b67b0", CborError::Forbidden("tag")),
            ("f93c00", CborError::Forbidden("float or simple value")),
            ("f7", CborError::Forbidden("float or simple value")),
            ("a203040102", CborError::BadMapKeys),
            ("a201020103", CborError::BadMapKeys),
            ("0000", CborError::Trailing),
            ("44010203", CborError::Truncated),
            ("62c328", CborError::BadUtf8),
            ("9bffffffffffffffff", CborError::Truncated),
        ];
        for (h, e) in bad {
            assert_eq!(Value::decode(&hex(h)).as_ref(), Err(e), "{h}");
        }
    }

    #[test]
    fn depth_is_limited() {
        let mut v = Value::Null;
        for _ in 0..MAX_DEPTH - 1 {
            v = Value::Array(vec![v]);
        }
        assert!(Value::decode(&v.encode()).is_ok());
        let deeper = Value::Array(vec![v]);
        assert_eq!(Value::decode(&deeper.encode()), Err(CborError::TooDeep));
    }

    #[test]
    fn decode_then_encode_keeps_bytes() {
        let v = Value::map([
            (0, Value::Uint(7)),
            (
                1,
                Value::Array(vec![Value::bytes(vec![9; 300]), Value::text("é")]),
            ),
            (16, Value::Nint(5)),
        ]);
        let bytes = v.encode();
        assert_eq!(Value::decode(&bytes).unwrap().encode(), bytes);
    }

    /// 16 nested arrays (or maps), each claiming as many elements as there
    /// are bytes left in a full 1 MiB frame, used to make every level
    /// reserve that many: about 16 million elements, hundreds of MiB, for
    /// one frame from an unadmitted peer. Now each level reserves at most
    /// `PREALLOC_ITEMS` before its items are read.
    #[test]
    fn nested_containers_reserve_only_a_few_elements_each() {
        let frame = crate::frame::ABSOLUTE_MAX_FRAME;
        for head in [0x9au8, 0xba] {
            let is_map = head == 0xba;
            // An array (or a map) with a 4-byte count, at every level.
            let mut b = Vec::with_capacity(frame);
            for _ in 0..MAX_DEPTH {
                let left = (frame - b.len() - 5) / if is_map { 2 } else { 1 };
                b.push(head);
                b.extend_from_slice(&(left as u32).to_be_bytes());
                if is_map {
                    b.push(0x00); // the key of the entry that holds the next map
                }
            }
            b.resize(frame, 0x00);
            RESERVED.with(|r| r.set(0));
            assert!(Value::decode(&b).is_err());
            let reserved = RESERVED.with(|r| r.get());
            assert!(
                reserved <= MAX_DEPTH * PREALLOC_ITEMS,
                "{head:#x}: {reserved} elements reserved up front"
            );
        }
    }

    /// Containers longer than the up-front reservation still decode whole.
    #[test]
    fn long_containers_still_decode() {
        let n = PREALLOC_ITEMS as u64 * 3 + 1;
        let v = Value::map([
            (0, Value::Array((0..n).map(Value::Uint).collect())),
            (1, Value::map((0..n).map(|i| (i, Value::Null)))),
        ]);
        let bytes = v.encode();
        assert_eq!(Value::decode(&bytes).unwrap(), v);
    }
}
