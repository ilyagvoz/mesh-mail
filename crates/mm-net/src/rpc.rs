//! Requests, responses, operation numbers and status codes (design §8.5).

use crate::cbor::{CborError, Value};

/// Operation numbers (design §8.5). Only those this crate's users serve
/// today are listed; the rest arrive with their features.
pub mod op {
    pub const TIME_SAMPLE: u64 = 1;
    pub const OFFER: u64 = 6;
    pub const TRANSFER: u64 = 7;
    pub const CHUNK_HAVE: u64 = 8;
    pub const CHUNK_GET: u64 = 9;
    pub const CUSTODY: u64 = 10;
    pub const STATUS: u64 = 11;
    /// Hands on the discovery key (design §7.3).
    pub const DISCOVERY_KEY: u64 = 13;
    pub const MANIFEST_GET: u64 = 14;
    /// Asks for an answer of `size` zero bytes, to time it (design §14.6).
    pub const LINK_PROBE: u64 = 15;
}

/// Response status codes (design §8.5).
pub mod status {
    pub const OK: u64 = 0;
    pub const BAD_REQUEST: u64 = 1;
    pub const UNKNOWN_OP: u64 = 2;
    pub const TOO_LARGE: u64 = 3;
    pub const RATE_LIMITED: u64 = 4;
    pub const NOT_FOUND: u64 = 5;
    pub const FORBIDDEN: u64 = 6;
    pub const INVALID_SIGNATURE: u64 = 7;
    pub const INVALID_OBJECT: u64 = 8;
    pub const BUSY: u64 = 11;
    pub const DUPLICATE: u64 = 12;
    pub const QUOTA_EXCEEDED: u64 = 13;
    pub const NOT_ALLIED: u64 = 14;
    pub const INTERNAL: u64 = 15;
    pub const EXPIRED: u64 = 17;
    pub const CHUNKS_MISSING: u64 = 20;
    pub const POLICY_REFUSED: u64 = 22;
}

/// Connection close codes (design §8.5).
pub mod close {
    pub const NORMAL: u32 = 0x00;
    pub const REFUSED: u32 = 0x10;
    pub const REVOKED: u32 = 0x11;
    pub const EXPIRED: u32 = 0x12;
    pub const SUSPENDED: u32 = 0x13;
    pub const VERSION_MISMATCH: u32 = 0x14;
    pub const OVERLOADED: u32 = 0x15;
    pub const SHUTTING_DOWN: u32 = 0x16;
    pub const PROTOCOL_VIOLATION: u32 = 0x17;
    pub const DUPLICATE_SESSION: u32 = 0x18;
}

/// Stream priorities, higher first (design §8.5).
pub mod prio {
    pub const AUTH: i32 = 7;
    pub const RECEIPTS: i32 = 6;
    pub const MAIL_URGENT: i32 = 5;
    pub const MAIL: i32 = 4;
    pub const STATE: i32 = 3;
    pub const CHUNKS_WAITED: i32 = 2;
    pub const CHUNKS: i32 = 1;
    pub const BULK: i32 = 0;
}

/// `{0: op, 1: body}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub op: u64,
    pub body: Value,
}

impl Request {
    pub fn new(op: u64, body: Value) -> Self {
        Self { op, body }
    }

    pub fn to_value(&self) -> Value {
        Value::map([(0, Value::Uint(self.op)), (1, self.body.clone())])
    }

    pub fn from_value(v: Value) -> Result<Self, CborError> {
        let op = v.req_u64(0)?;
        let body = take_field(v, 1).unwrap_or(Value::Null);
        Ok(Self { op, body })
    }
}

/// `{0: status, 1: body, 2: retry_after_ms}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u64,
    pub body: Value,
    pub retry_after_ms: Option<u64>,
}

impl Response {
    pub fn ok(body: Value) -> Self {
        Self {
            status: status::OK,
            body,
            retry_after_ms: None,
        }
    }

    pub fn error(status: u64) -> Self {
        Self {
            status,
            body: Value::Null,
            retry_after_ms: None,
        }
    }

    pub fn busy(retry_after_ms: u64) -> Self {
        Self {
            status: status::BUSY,
            body: Value::Null,
            retry_after_ms: Some(retry_after_ms),
        }
    }

    pub fn is_ok(&self) -> bool {
        self.status == status::OK
    }

    pub fn to_value(&self) -> Value {
        let mut m = vec![(0, Value::Uint(self.status)), (1, self.body.clone())];
        if let Some(r) = self.retry_after_ms {
            m.push((2, Value::Uint(r)));
        }
        Value::map(m)
    }

    pub fn from_value(v: Value) -> Result<Self, CborError> {
        let status = v.req_u64(0)?;
        let retry_after_ms = v.get(2).and_then(Value::as_u64);
        let body = take_field(v, 1).unwrap_or(Value::Null);
        Ok(Self {
            status,
            body,
            retry_after_ms,
        })
    }
}

/// Moves field `key` out of a map without cloning it.
fn take_field(v: Value, key: u64) -> Option<Value> {
    match v {
        Value::Map(entries) => entries
            .into_iter()
            .find(|(k, _)| *k == Value::Uint(key))
            .map(|(_, v)| v),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_round_trip() {
        let req = Request::new(op::OFFER, Value::map([(0, Value::Array(vec![]))]));
        let back = Request::from_value(Value::decode(&req.to_value().encode()).unwrap()).unwrap();
        assert_eq!(back, req);

        let resp = Response::busy(1500);
        let back = Response::from_value(Value::decode(&resp.to_value().encode()).unwrap()).unwrap();
        assert_eq!(back, resp);
        assert!(!back.is_ok());
    }
}
