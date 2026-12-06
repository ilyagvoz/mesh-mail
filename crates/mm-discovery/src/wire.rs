//! Discovery on the wire: op 13 DiscoveryKey (design §7.3, §8.5) and the
//! Hello's `disc_epoch` (key 7, §8.4).

use mm_admission::beacon::DiscKey;
use mm_net::rpc::op;
use mm_net::{Request, Value};

/// The Hello key that carries the newest discovery-key epoch (§8.4).
pub const HELLO_DISC_EPOCH: u64 = 7;

/// The DiscoveryKey request: {0: epoch, 1: key bstr(32)}.
pub fn key_request(key: &DiscKey) -> Request {
    Request::new(
        op::DISCOVERY_KEY,
        Value::map([
            (0, Value::Uint(u64::from(key.epoch))),
            (1, Value::bytes(key.key.to_vec())),
        ]),
    )
}

/// Reads a DiscoveryKey request strictly: a map of exactly keys 0 and 1,
/// an epoch that fits the beacon's 4 bytes, and a 32-byte key.
pub fn parse_key_request(req: &Request) -> Option<DiscKey> {
    if req.op != op::DISCOVERY_KEY {
        return None;
    }
    let Value::Map(entries) = &req.body else {
        return None;
    };
    if entries.len() != 2 {
        return None;
    }
    let epoch = u32::try_from(req.body.get(0)?.as_u64()?).ok()?;
    let key: [u8; 32] = req.body.get(1)?.as_bytes()?.try_into().ok()?;
    Some(DiscKey { epoch, key })
}

/// The Hello entry that states `epoch`.
pub fn hello_entry(epoch: u32) -> (u64, mm_admission::cbor::Value) {
    (
        HELLO_DISC_EPOCH,
        mm_admission::cbor::Value::Uint(u64::from(epoch)),
    )
}

/// The epoch a peer's Hello states, if any.
pub fn hello_epoch(hello: &mm_admission::cbor::Value) -> Option<u64> {
    hello.as_map()?.get(HELLO_DISC_EPOCH)?.as_u64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_13_round_trips_and_rejects_anything_else() {
        let k = DiscKey {
            epoch: 7,
            key: [5; 32],
        };
        let req = key_request(&k);
        assert_eq!(req.op, 13);
        assert_eq!(parse_key_request(&req), Some(k.clone()));
        // Through the encoder, as it crosses a session.
        let back = Request::from_value(Value::decode(&req.to_value().encode()).unwrap()).unwrap();
        assert_eq!(parse_key_request(&back), Some(k));

        let bad = |body: Value| parse_key_request(&Request::new(13, body));
        assert_eq!(bad(Value::Null), None);
        assert_eq!(bad(Value::map([(0, Value::Uint(1))])), None);
        assert_eq!(
            bad(Value::map([
                (0, Value::Uint(1)),
                (1, Value::bytes(vec![0; 31]))
            ])),
            None
        );
        assert_eq!(
            bad(Value::map([
                (0, Value::Uint(u64::from(u32::MAX) + 1)),
                (1, Value::bytes(vec![0; 32]))
            ])),
            None
        );
        assert_eq!(
            bad(Value::map([
                (0, Value::Uint(1)),
                (1, Value::bytes(vec![0; 32])),
                (2, Value::Null)
            ])),
            None
        );
        assert_eq!(
            parse_key_request(&Request::new(
                12,
                Value::map([(0, Value::Uint(1)), (1, Value::bytes(vec![0; 32]))])
            )),
            None
        );
    }

    #[test]
    fn hello_states_the_epoch() {
        let h = mm_admission::cbor::Value::map([hello_entry(9)]);
        assert_eq!(hello_epoch(&h), Some(9));
        assert_eq!(
            hello_epoch(&mm_admission::cbor::Value::Map(Vec::new())),
            None
        );
        assert_eq!(hello_epoch(&mm_admission::cbor::Value::Null), None);
    }
}
