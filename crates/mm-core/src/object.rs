//! The object model (design §3.2–§3.5): the type registry, the common
//! header, signed objects, and typed statement bodies.
//!
//! A statement body is a CBOR map: keys 0–15 are the common header, keys from
//! 16 the type's own fields. Unknown keys of 16 and above are ignored on read
//! (forward compatibility); unknown keys below 16 make the object invalid.
//! The same rule applies to the small nested maps inside bodies.
//!
//! A [`SignedObject`] carries its body as the exact bytes that were signed,
//! and nothing here ever re-encodes a body after signing. Typed views are
//! parsed from those bytes; signing and verifying live in `mm-crypto`.

use std::fmt;

use crate::cbor::{self, CborError, Map, MapBuilder, Value};
use crate::ids::{self, Kid, MeshId, Oid};
use crate::params::Limits;

/// The protocol version every statement carries in key 0.
pub const PROTOCOL_VERSION: u64 = 1;

/// The label that starts every signature input (design §3.3).
pub const SIG_LABEL: &[u8] = b"MM1-SIG\0";

/// Statement types of design §3.5. Codes not listed are reserved or private
/// and are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum ObjectType {
    Charter = 1,
    NodeCert = 2,
    Endorsement = 3,
    NodeKeys = 4,
    Revocation = 5,
    SuspensionVote = 6,
    PeerRecord = 7,
    UserCert = 8,
    DeviceCert = 9,
    KeyBundle = 10,
    NameAssignment = 11,
    PendingAdmission = 12,
    OperatorCert = 13,
    SuspensionLift = 14,
    Envelope = 32,
    SubmissionReceipt = 33,
    CustodyReceipt = 34,
    AcceptReceipt = 35,
    DeliveryReceipt = 36,
    ReleaseReceipt = 37,
    ReadReceipt = 38,
    ReceiptEnvelope = 39,
    Bounce = 40,
    Stamp = 41,
    Submit = 47,
    Message = 48,
    SyncOp = 49,
    KeyShare = 50,
    AbuseReport = 51,
    KeyBackup = 52,
    DeviceAck = 53,
    BundleManifest = 60,
}

/// Which sequence fields a statement's header carries, by who signs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerClass {
    /// Signed by a device key: `dseq` (key 5) is required.
    Device,
    /// Signed by an operator or mesh root key: `cseq` and `cprev` (6, 7).
    Chain,
    /// Signed by a node or a user identity key: no sequence field.
    Plain,
    /// Revocations, which any of the above may sign: at most one kind.
    Any,
}

impl ObjectType {
    pub const ALL: [Self; 32] = [
        Self::Charter,
        Self::NodeCert,
        Self::Endorsement,
        Self::NodeKeys,
        Self::Revocation,
        Self::SuspensionVote,
        Self::PeerRecord,
        Self::UserCert,
        Self::DeviceCert,
        Self::KeyBundle,
        Self::NameAssignment,
        Self::PendingAdmission,
        Self::OperatorCert,
        Self::SuspensionLift,
        Self::Envelope,
        Self::SubmissionReceipt,
        Self::CustodyReceipt,
        Self::AcceptReceipt,
        Self::DeliveryReceipt,
        Self::ReleaseReceipt,
        Self::ReadReceipt,
        Self::ReceiptEnvelope,
        Self::Bounce,
        Self::Stamp,
        Self::Submit,
        Self::Message,
        Self::SyncOp,
        Self::KeyShare,
        Self::AbuseReport,
        Self::KeyBackup,
        Self::DeviceAck,
        Self::BundleManifest,
    ];

    /// The type with this code, if it is defined in v1.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|t| u64::from(t.code()) == code)
    }

    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Which header sequence fields the type carries.
    pub const fn signer_class(self) -> SignerClass {
        match self {
            Self::Charter
            | Self::NodeCert
            | Self::Endorsement
            | Self::SuspensionVote
            | Self::NameAssignment
            | Self::PendingAdmission
            | Self::OperatorCert
            | Self::SuspensionLift => SignerClass::Chain,
            Self::Revocation => SignerClass::Any,
            Self::DeliveryReceipt
            | Self::ReadReceipt
            | Self::Submit
            | Self::Message
            | Self::SyncOp
            | Self::KeyShare
            | Self::AbuseReport
            | Self::KeyBackup
            | Self::DeviceAck => SignerClass::Device,
            Self::NodeKeys
            | Self::PeerRecord
            | Self::UserCert
            | Self::DeviceCert
            | Self::KeyBundle
            | Self::Envelope
            | Self::SubmissionReceipt
            | Self::CustodyReceipt
            | Self::AcceptReceipt
            | Self::ReleaseReceipt
            | Self::ReceiptEnvelope
            | Self::Bounce
            | Self::Stamp
            | Self::BundleManifest => SignerClass::Plain,
        }
    }

    /// The largest encoding of a signed object of this type.
    pub fn size_limit(self, limits: &Limits) -> usize {
        match self {
            Self::Envelope | Self::ReceiptEnvelope => limits.max_envelope_bytes,
            // The inner message exists only after decryption; a long body
            // travels as an attachment, so only the total is bounded.
            Self::Message => limits.max_message_bytes,
            _ => limits.max_object_bytes,
        }
    }
}

impl fmt::Display for ObjectType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} (t = {})", self.code())
    }
}

/// Why bytes are not a valid protocol object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Not strict CBOR.
    Cbor(CborError),
    /// The item is larger than its limit.
    TooLarge { len: usize, limit: usize },
    /// The top-level item, or a field, is not the expected CBOR kind.
    WrongKind {
        key: Option<u64>,
        expected: &'static str,
    },
    /// A required field is absent.
    Missing { key: u64 },
    /// A byte string has the wrong length.
    WrongLength {
        key: u64,
        expected: usize,
        got: usize,
    },
    /// A key below 16 that this map does not define.
    UnknownKey { key: u64 },
    /// `v` is not 1.
    BadVersion(u64),
    /// A type code v1 does not define.
    UnknownType(u64),
    /// The body's `t` differs from the outer type.
    TypeMismatch { outer: u16, inner: u64 },
    /// The object is of another type than the caller asked for.
    WrongType {
        expected: ObjectType,
        got: ObjectType,
    },
    /// The header's sequence fields do not fit the signer class.
    BadSequence(&'static str),
    /// A field's value breaks a rule of its type.
    Invalid { key: u64, why: &'static str },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cbor(e) => write!(f, "{e}"),
            Self::TooLarge { len, limit } => {
                write!(f, "item of {len} bytes exceeds the limit of {limit}")
            }
            Self::WrongKind {
                key: Some(k),
                expected,
            } => write!(f, "field {k} is not a {expected}"),
            Self::WrongKind {
                key: None,
                expected,
            } => write!(f, "item is not a {expected}"),
            Self::Missing { key } => write!(f, "field {key} is missing"),
            Self::WrongLength { key, expected, got } => {
                write!(f, "field {key} has {got} bytes, expected {expected}")
            }
            Self::UnknownKey { key } => write!(f, "unknown field {key}"),
            Self::BadVersion(v) => write!(f, "unsupported protocol version {v}"),
            Self::UnknownType(t) => write!(f, "unknown object type {t}"),
            Self::TypeMismatch { outer, inner } => {
                write!(f, "body type {inner} does not match outer type {outer}")
            }
            Self::WrongType { expected, got } => write!(f, "expected {expected}, got {got}"),
            Self::BadSequence(why) => write!(f, "bad header sequence fields: {why}"),
            Self::Invalid { key, why } => write!(f, "field {key}: {why}"),
        }
    }
}

impl std::error::Error for FormatError {}

impl From<CborError> for FormatError {
    fn from(e: CborError) -> Self {
        match e {
            CborError::TooLarge { len, limit } => Self::TooLarge { len, limit },
            other => Self::Cbor(other),
        }
    }
}

/// Typed, checked access to the fields of one CBOR map.
#[derive(Debug, Clone, Copy)]
pub struct Fields<'a> {
    map: &'a Map,
    limits: &'a Limits,
}

impl<'a> Fields<'a> {
    /// Wraps `map`, refusing any key below 16 that is not in `known_low`.
    pub fn new(map: &'a Map, known_low: &[u64], limits: &'a Limits) -> Result<Self, FormatError> {
        if let Some(key) = map.keys().find(|k| *k < 16 && !known_low.contains(k)) {
            return Err(FormatError::UnknownKey { key });
        }
        Ok(Self { map, limits })
    }

    /// Wraps a nested map value.
    pub fn nested(
        value: &'a Value,
        key: Option<u64>,
        known_low: &[u64],
        limits: &'a Limits,
    ) -> Result<Self, FormatError> {
        match value {
            Value::Map(m) => Self::new(m, known_low, limits),
            _ => Err(FormatError::WrongKind {
                key,
                expected: "map",
            }),
        }
    }

    pub fn limits(&self) -> &'a Limits {
        self.limits
    }

    pub fn raw(&self) -> &'a Map {
        self.map
    }

    fn req(&self, key: u64) -> Result<&'a Value, FormatError> {
        self.map.get(key).ok_or(FormatError::Missing { key })
    }

    /// `None` when absent; `Some(None)` when null.
    fn nullable(&self, key: u64) -> Result<Option<&'a Value>, FormatError> {
        match self.req(key)? {
            Value::Null => Ok(None),
            v => Ok(Some(v)),
        }
    }

    pub fn uint(&self, key: u64) -> Result<u64, FormatError> {
        as_uint(self.req(key)?, key)
    }

    pub fn opt_uint(&self, key: u64) -> Result<Option<u64>, FormatError> {
        self.map.get(key).map(|v| as_uint(v, key)).transpose()
    }

    pub fn null_uint(&self, key: u64) -> Result<Option<u64>, FormatError> {
        self.nullable(key)?.map(|v| as_uint(v, key)).transpose()
    }

    /// An unsigned integer that must fit `T`.
    pub fn small<T: TryFrom<u64>>(&self, key: u64) -> Result<T, FormatError> {
        T::try_from(self.uint(key)?).map_err(|_| FormatError::Invalid {
            key,
            why: "value out of range",
        })
    }

    pub fn bool(&self, key: u64) -> Result<bool, FormatError> {
        match self.req(key)? {
            Value::Bool(b) => Ok(*b),
            _ => Err(wrong(key, "boolean")),
        }
    }

    pub fn bytes(&self, key: u64) -> Result<&'a [u8], FormatError> {
        as_bytes(self.req(key)?, key)
    }

    pub fn fixed<const N: usize>(&self, key: u64) -> Result<[u8; N], FormatError> {
        as_fixed(self.req(key)?, key)
    }

    pub fn opt_fixed<const N: usize>(&self, key: u64) -> Result<Option<[u8; N]>, FormatError> {
        self.map.get(key).map(|v| as_fixed(v, key)).transpose()
    }

    pub fn null_fixed<const N: usize>(&self, key: u64) -> Result<Option<[u8; N]>, FormatError> {
        self.nullable(key)?.map(|v| as_fixed(v, key)).transpose()
    }

    pub fn text(&self, key: u64) -> Result<&'a str, FormatError> {
        match self.req(key)? {
            Value::Text(s) => Ok(s),
            _ => Err(wrong(key, "text string")),
        }
    }

    pub fn array(&self, key: u64) -> Result<&'a [Value], FormatError> {
        as_array(self.req(key)?, key)
    }

    pub fn opt_array(&self, key: u64) -> Result<Option<&'a [Value]>, FormatError> {
        self.map.get(key).map(|v| as_array(v, key)).transpose()
    }

    pub fn map(&self, key: u64) -> Result<&'a Map, FormatError> {
        match self.req(key)? {
            Value::Map(m) => Ok(m),
            _ => Err(wrong(key, "map")),
        }
    }

    pub fn null_value(&self, key: u64) -> Result<Option<&'a Value>, FormatError> {
        self.nullable(key)
    }

    pub fn value(&self, key: u64) -> Result<&'a Value, FormatError> {
        self.req(key)
    }

    pub fn opt_value(&self, key: u64) -> Option<&'a Value> {
        self.map.get(key)
    }

    /// An array of fixed-length byte strings, with at most `max` elements.
    pub fn fixed_list<const N: usize>(
        &self,
        key: u64,
        max: usize,
    ) -> Result<Vec<[u8; N]>, FormatError> {
        let items = self.array(key)?;
        if items.len() > max {
            return Err(FormatError::Invalid {
                key,
                why: "too many elements",
            });
        }
        items.iter().map(|v| as_fixed(v, key)).collect()
    }

    /// A signed object embedded as a byte string.
    pub fn signed(&self, key: u64) -> Result<SignedObject, FormatError> {
        SignedObject::decode(self.bytes(key)?, self.limits)
    }

    pub fn null_signed(&self, key: u64) -> Result<Option<SignedObject>, FormatError> {
        self.nullable(key)?
            .map(|v| SignedObject::decode(as_bytes(v, key)?, self.limits))
            .transpose()
    }
}

fn wrong(key: u64, expected: &'static str) -> FormatError {
    FormatError::WrongKind {
        key: Some(key),
        expected,
    }
}

/// The value as an unsigned integer.
pub fn as_uint(v: &Value, key: u64) -> Result<u64, FormatError> {
    match v {
        Value::Uint(n) => Ok(*n),
        _ => Err(wrong(key, "unsigned integer")),
    }
}

/// The value as a byte string.
pub fn as_bytes(v: &Value, key: u64) -> Result<&[u8], FormatError> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(wrong(key, "byte string")),
    }
}

/// The value as a byte string of exactly `N` bytes.
pub fn as_fixed<const N: usize>(v: &Value, key: u64) -> Result<[u8; N], FormatError> {
    let b = as_bytes(v, key)?;
    b.try_into().map_err(|_| FormatError::WrongLength {
        key,
        expected: N,
        got: b.len(),
    })
}

/// The value as an array.
pub fn as_array(v: &Value, key: u64) -> Result<&[Value], FormatError> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(wrong(key, "array")),
    }
}

/// A list of fixed-length byte strings, as CBOR.
pub fn fixed_list_value<const N: usize>(items: &[[u8; N]]) -> Value {
    Value::Array(items.iter().map(|i| Value::Bytes(i.to_vec())).collect())
}

/// The sequence fields of a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seq {
    /// No sequence field (node and user identity keys).
    None,
    /// A device's statement counter, from 1.
    Device { dseq: u64 },
    /// A position in an operator's or root's statement chain.
    Chain { cseq: u64, cprev: Option<Oid> },
}

/// The common header of every statement body (design §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub t: ObjectType,
    pub mesh: MeshId,
    /// Key id of the signing key.
    pub signer: Kid,
    /// The signer's hybrid logical clock at signing.
    pub hlc: u64,
    pub seq: Seq,
}

impl Header {
    /// Checks the sequence fields against the type's signer class.
    pub fn check_seq(&self) -> Result<(), FormatError> {
        match (self.t.signer_class(), self.seq) {
            (SignerClass::Device | SignerClass::Any, Seq::Device { dseq }) => {
                if dseq == 0 {
                    return Err(FormatError::BadSequence("dseq starts at 1"));
                }
                Ok(())
            }
            (SignerClass::Chain | SignerClass::Any, Seq::Chain { cseq, cprev }) => {
                match (cseq, cprev) {
                    (0, _) => Err(FormatError::BadSequence("cseq starts at 1")),
                    (1, Some(_)) => Err(FormatError::BadSequence("cprev must be null at cseq 1")),
                    (2.., None) => Err(FormatError::BadSequence("cprev is required after cseq 1")),
                    _ => Ok(()),
                }
            }
            (SignerClass::Plain | SignerClass::Any, Seq::None) => Ok(()),
            (SignerClass::Device, _) => {
                Err(FormatError::BadSequence("device statements need dseq"))
            }
            (SignerClass::Chain, _) => Err(FormatError::BadSequence("chain statements need cseq")),
            (SignerClass::Plain, _) => Err(FormatError::BadSequence(
                "this signer carries no sequence field",
            )),
        }
    }

    fn write(&self, b: &mut MapBuilder) {
        b.put(0, PROTOCOL_VERSION)
            .put(1, self.t.code())
            .put(2, self.mesh.0)
            .put(3, self.signer.0)
            .put(4, self.hlc);
        match self.seq {
            Seq::None => {}
            Seq::Device { dseq } => {
                b.put(5, dseq);
            }
            Seq::Chain { cseq, cprev } => {
                b.put(6, cseq).put_nullable(7, cprev.map(|o| o.0));
            }
        }
    }

    /// Reads the header of a body map, checking `v`, `t` against `outer`,
    /// unknown low keys and the sequence fields.
    fn read<'a>(
        map: &'a Map,
        outer: ObjectType,
        limits: &'a Limits,
    ) -> Result<(Self, Fields<'a>), FormatError> {
        let known: &[u64] = match outer.signer_class() {
            SignerClass::Device => &[0, 1, 2, 3, 4, 5],
            SignerClass::Chain => &[0, 1, 2, 3, 4, 6, 7],
            SignerClass::Plain => &[0, 1, 2, 3, 4],
            SignerClass::Any => &[0, 1, 2, 3, 4, 5, 6, 7],
        };
        let f = Fields::new(map, known, limits)?;
        let v = f.uint(0)?;
        if v != PROTOCOL_VERSION {
            return Err(FormatError::BadVersion(v));
        }
        let t = f.uint(1)?;
        if t != u64::from(outer.code()) {
            return Err(FormatError::TypeMismatch {
                outer: outer.code(),
                inner: t,
            });
        }
        let seq = match (f.opt_uint(5)?, map.contains(6) || map.contains(7)) {
            (Some(_), true) => return Err(FormatError::BadSequence("both dseq and cseq")),
            (Some(dseq), false) => Seq::Device { dseq },
            (None, true) => Seq::Chain {
                cseq: f.uint(6)?,
                cprev: f.null_fixed(7)?.map(Oid),
            },
            (None, false) => Seq::None,
        };
        let header = Self {
            t: outer,
            mesh: MeshId(f.fixed(2)?),
            signer: Kid(f.fixed(3)?),
            hlc: f.uint(4)?,
            seq,
        };
        header.check_seq()?;
        Ok((header, f))
    }
}

/// A statement type's own fields (keys 16 and up).
pub trait Body: Sized {
    const TYPE: ObjectType;

    /// Adds the type's fields to the body map.
    fn write_fields(&self, b: &mut MapBuilder);

    /// Reads and checks the type's fields.
    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError>;
}

/// A header and a typed body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement<B> {
    pub header: Header,
    pub body: B,
}

impl<B: Body> Statement<B> {
    /// A statement of `B`'s type; `seq` must fit its signer class.
    pub fn new(mesh: MeshId, signer: Kid, hlc: u64, seq: Seq, body: B) -> Self {
        Self {
            header: Header {
                t: B::TYPE,
                mesh,
                signer,
                hlc,
                seq,
            },
            body,
        }
    }

    /// The body's exact bytes, which are what gets signed and hashed.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.header.t != B::TYPE {
            return Err(FormatError::WrongType {
                expected: B::TYPE,
                got: self.header.t,
            });
        }
        self.header.check_seq()?;
        let mut b = MapBuilder::new();
        self.header.write(&mut b);
        self.body.write_fields(&mut b);
        Ok(cbor::encode(&Value::Map(b.build())))
    }

    /// Parses a body of `B`'s type from its exact bytes.
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self, FormatError> {
        let value = cbor::decode(bytes, B::TYPE.size_limit(limits))?;
        let Value::Map(map) = &value else {
            return Err(FormatError::WrongKind {
                key: None,
                expected: "map",
            });
        };
        let (header, fields) = Header::read(map, B::TYPE, limits)?;
        Ok(Self {
            header,
            body: B::read_fields(&fields)?,
        })
    }
}

/// `"MM1-SIG" ‖ 0x00 ‖ u16_be(t) ‖ body`: the bytes an Ed25519 signature on a
/// statement covers.
pub fn signature_input(t: ObjectType, body: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(SIG_LABEL.len() + 2 + body.len());
    input.extend_from_slice(SIG_LABEL);
    input.extend_from_slice(&t.code().to_be_bytes());
    input.extend_from_slice(body);
    input
}

/// `SignedObject = [t, body, sig]` (design §3.3). Whether `sig` is valid is
/// for `mm-crypto` to say; this type only guarantees the form.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedObject {
    t: ObjectType,
    body: Vec<u8>,
    sig: [u8; 64],
}

impl fmt::Debug for SignedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedObject")
            .field("t", &self.t)
            .field("oid", &self.oid())
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl SignedObject {
    /// Assembles a signed object from a body and a signature over it.
    pub fn from_parts(t: ObjectType, body: Vec<u8>, sig: [u8; 64]) -> Self {
        Self { t, body, sig }
    }

    pub fn t(&self) -> ObjectType {
        self.t
    }

    /// The body's exact bytes.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn sig(&self) -> &[u8; 64] {
        &self.sig
    }

    /// The object id of the body.
    pub fn oid(&self) -> Oid {
        ids::oid(self.t.code(), &self.body)
    }

    /// The bytes the signature covers.
    pub fn signature_input(&self) -> Vec<u8> {
        signature_input(self.t, &self.body)
    }

    /// The CBOR encoding of `[t, body, sig]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::Uint(self.t.code().into()),
            Value::Bytes(self.body.clone()),
            Value::Bytes(self.sig.to_vec()),
        ]))
    }

    /// Decodes a signed protocol item: at most [`Limits::largest_item`]
    /// bytes, and at most its own type's limit. Inner messages, which may be
    /// larger, go through [`SignedObject::decode_message`].
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self, FormatError> {
        Self::decode_capped(bytes, limits.largest_item(), limits)
    }

    /// Decodes the inner Message (t = 48) of a decrypted body.
    pub fn decode_message(bytes: &[u8], limits: &Limits) -> Result<Self, FormatError> {
        let obj = Self::decode_capped(bytes, limits.max_message_bytes, limits)?;
        if obj.t != ObjectType::Message {
            return Err(FormatError::WrongType {
                expected: ObjectType::Message,
                got: obj.t,
            });
        }
        Ok(obj)
    }

    fn decode_capped(bytes: &[u8], cap: usize, limits: &Limits) -> Result<Self, FormatError> {
        let value = cbor::decode(bytes, cap)?;
        let Value::Array(items) = value else {
            return Err(FormatError::WrongKind {
                key: None,
                expected: "array",
            });
        };
        let [t, body, sig]: [Value; 3] = items.try_into().map_err(|_| FormatError::WrongKind {
            key: None,
            expected: "array of 3",
        })?;
        let code = as_uint(&t, 0)?;
        let t = ObjectType::from_code(code).ok_or(FormatError::UnknownType(code))?;
        let limit = t.size_limit(limits);
        if bytes.len() > limit {
            return Err(FormatError::TooLarge {
                len: bytes.len(),
                limit,
            });
        }
        let Value::Bytes(body) = body else {
            return Err(wrong(1, "byte string"));
        };
        let sig = as_fixed::<64>(&sig, 2)?;
        Ok(Self { t, body, sig })
    }

    /// The header alone, so a verifier can find the signer's key.
    pub fn header(&self, limits: &Limits) -> Result<Header, FormatError> {
        let value = cbor::decode(&self.body, self.t.size_limit(limits))?;
        let Value::Map(map) = &value else {
            return Err(FormatError::WrongKind {
                key: None,
                expected: "map",
            });
        };
        Ok(Header::read(map, self.t, limits)?.0)
    }

    /// Parses the body as type `B`.
    pub fn parse<B: Body>(&self, limits: &Limits) -> Result<Statement<B>, FormatError> {
        if self.t != B::TYPE {
            return Err(FormatError::WrongType {
                expected: B::TYPE,
                got: self.t,
            });
        }
        Statement::decode(&self.body, limits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal body for exercising the header machinery.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Probe {
        n: u64,
    }

    impl Body for Probe {
        const TYPE: ObjectType = ObjectType::Stamp;
        fn write_fields(&self, b: &mut MapBuilder) {
            b.put(16, self.n);
        }
        fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
            Ok(Self { n: f.uint(16)? })
        }
    }

    fn probe() -> Statement<Probe> {
        Statement::new(MeshId([1; 32]), Kid([2; 32]), 77, Seq::None, Probe { n: 5 })
    }

    fn reencode_with(map_edit: impl FnOnce(&mut Vec<(u64, Value)>)) -> Vec<u8> {
        let bytes = probe().encode().unwrap();
        let Value::Map(m) = cbor::decode(&bytes, 1000).unwrap() else {
            unreachable!()
        };
        let mut entries: Vec<(u64, Value)> = m.iter().map(|(k, v)| (k, v.clone())).collect();
        map_edit(&mut entries);
        cbor::encode(&Value::Map(Map::from_entries(entries).unwrap()))
    }

    #[test]
    fn statements_round_trip_byte_for_byte() {
        let limits = Limits::default();
        let s = probe();
        let bytes = s.encode().unwrap();
        let back = Statement::<Probe>::decode(&bytes, &limits).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.encode().unwrap(), bytes);
    }

    #[test]
    fn unknown_high_keys_are_ignored_and_low_keys_refused() {
        let limits = Limits::default();
        let with_high = reencode_with(|e| e.push((99, Value::Text("future".into()))));
        assert!(Statement::<Probe>::decode(&with_high, &limits).is_ok());
        let with_low = reencode_with(|e| e.push((9, Value::Uint(1))));
        assert_eq!(
            Statement::<Probe>::decode(&with_low, &limits),
            Err(FormatError::UnknownKey { key: 9 })
        );
        // dseq on a node-signed statement is an unknown low key too.
        let with_dseq = reencode_with(|e| e.push((5, Value::Uint(1))));
        assert_eq!(
            Statement::<Probe>::decode(&with_dseq, &limits),
            Err(FormatError::UnknownKey { key: 5 })
        );
    }

    #[test]
    fn version_and_type_are_checked() {
        let limits = Limits::default();
        let v2 = reencode_with(|e| e[0].1 = Value::Uint(2));
        assert_eq!(
            Statement::<Probe>::decode(&v2, &limits),
            Err(FormatError::BadVersion(2))
        );
        let other_t = reencode_with(|e| e[1].1 = Value::Uint(40));
        assert_eq!(
            Statement::<Probe>::decode(&other_t, &limits),
            Err(FormatError::TypeMismatch {
                outer: 41,
                inner: 40
            })
        );
        let short_mesh = reencode_with(|e| e[2].1 = Value::Bytes(vec![1; 31]));
        assert_eq!(
            Statement::<Probe>::decode(&short_mesh, &limits),
            Err(FormatError::WrongLength {
                key: 2,
                expected: 32,
                got: 31
            })
        );
    }

    #[test]
    fn sequence_fields_follow_the_signer_class() {
        let device = Header {
            t: ObjectType::DeliveryReceipt,
            mesh: MeshId([0; 32]),
            signer: Kid([0; 32]),
            hlc: 1,
            seq: Seq::None,
        };
        assert!(device.check_seq().is_err());
        assert!(
            Header {
                seq: Seq::Device { dseq: 1 },
                ..device
            }
            .check_seq()
            .is_ok()
        );
        assert!(
            Header {
                seq: Seq::Device { dseq: 0 },
                ..device
            }
            .check_seq()
            .is_err()
        );
        let chain = Header {
            t: ObjectType::OperatorCert,
            ..device
        };
        for (cseq, cprev, ok) in [
            (1, None, true),
            (1, Some(Oid([1; 32])), false),
            (2, None, false),
            (2, Some(Oid([1; 32])), true),
            (0, None, false),
        ] {
            assert_eq!(
                Header {
                    seq: Seq::Chain { cseq, cprev },
                    ..chain
                }
                .check_seq()
                .is_ok(),
                ok,
                "{cseq} {cprev:?}"
            );
        }
        let revocation = Header {
            t: ObjectType::Revocation,
            ..device
        };
        assert!(revocation.check_seq().is_ok());
        assert!(
            Header {
                seq: Seq::Device { dseq: 3 },
                ..revocation
            }
            .check_seq()
            .is_ok()
        );
    }

    #[test]
    fn signed_objects_round_trip_and_check_type_and_size() {
        let limits = Limits::default();
        let body = probe().encode().unwrap();
        let obj = SignedObject::from_parts(ObjectType::Stamp, body.clone(), [9; 64]);
        let bytes = obj.to_bytes();
        let back = SignedObject::decode(&bytes, &limits).unwrap();
        assert_eq!(back, obj);
        assert_eq!(back.oid(), ids::oid(41, &body));
        assert_eq!(back.parse::<Probe>(&limits).unwrap(), probe());
        assert_eq!(back.header(&limits).unwrap(), probe().header);

        // Unknown and reserved types.
        let bad = cbor::encode(&Value::Array(vec![
            Value::Uint(15),
            Value::Bytes(body.clone()),
            Value::Bytes(vec![0; 64]),
        ]));
        assert_eq!(
            SignedObject::decode(&bad, &limits),
            Err(FormatError::UnknownType(15))
        );
        // A short signature.
        let short = cbor::encode(&Value::Array(vec![
            Value::Uint(41),
            Value::Bytes(body.clone()),
            Value::Bytes(vec![0; 63]),
        ]));
        assert!(matches!(
            SignedObject::decode(&short, &limits),
            Err(FormatError::WrongLength { .. })
        ));
        // Over the object limit.
        let big = SignedObject::from_parts(ObjectType::Stamp, vec![0; 13_000], [0; 64]);
        assert!(matches!(
            SignedObject::decode(&big.to_bytes(), &limits),
            Err(FormatError::TooLarge { .. })
        ));
        // An Envelope may be larger than a mesh-state object.
        let env = SignedObject::from_parts(ObjectType::Envelope, vec![0; 13_000], [0; 64]);
        assert!(SignedObject::decode(&env.to_bytes(), &limits).is_ok());
        // Asking for the wrong type.
        assert!(matches!(
            env.parse::<Probe>(&limits),
            Err(FormatError::WrongType { .. })
        ));
    }

    #[test]
    fn signature_input_is_labelled_and_typed() {
        let input = signature_input(ObjectType::Message, b"abc");
        assert_eq!(input, b"MM1-SIG\0\x00\x30abc");
    }

    #[test]
    fn every_registered_code_round_trips() {
        for t in ObjectType::ALL {
            assert_eq!(ObjectType::from_code(t.code().into()), Some(t));
        }
        for code in (15..=31).chain(42..=46).chain(54..=59).chain(61..=255) {
            assert_eq!(ObjectType::from_code(code), None, "{code}");
        }
    }
}
