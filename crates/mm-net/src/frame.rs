//! Frames: a QUIC varint byte length, then one CBOR item (design §8.5).

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::cbor::{CborError, Value};
use crate::varint;

/// The largest frame any link class allows (LAN and WAN, design §14.1).
/// Receivers enforce this bound; senders size frames to their own link
/// class's smaller `max_frame`, so the two ends never need to agree on the
/// class exactly.
pub const ABSOLUTE_MAX_FRAME: usize = 1 << 20;

/// Why a frame could not be read.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// The stream ended inside a frame.
    Truncated,
    /// The length prefix exceeds the allowed maximum.
    TooLarge {
        len: u64,
        max: usize,
    },
    Cbor(CborError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "frame i/o: {e}"),
            Self::Truncated => f.write_str("stream ended inside a frame"),
            Self::TooLarge { len, max } => write!(f, "frame of {len} bytes exceeds {max}"),
            Self::Cbor(e) => write!(f, "frame payload: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(e)
        }
    }
}

impl From<CborError> for FrameError {
    fn from(e: CborError) -> Self {
        Self::Cbor(e)
    }
}

/// The encoded frame for `value`: length prefix and CBOR bytes.
pub fn encode(value: &Value) -> Vec<u8> {
    let body = value.encode();
    let mut out = Vec::with_capacity(body.len() + 8);
    varint::encode(body.len() as u64, &mut out);
    out.extend_from_slice(&body);
    out
}

/// Writes one frame.
pub async fn write<W: AsyncWrite + Unpin>(w: &mut W, value: &Value) -> io::Result<()> {
    w.write_all(&encode(value)).await
}

/// Reads one frame of at most `max` bytes. `Ok(None)` when the stream ends
/// cleanly before a frame starts.
pub async fn read<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Option<Value>, FrameError> {
    let mut first = [0u8; 1];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let n = varint::len_from_first(first[0]);
    let mut prefix = [0u8; 8];
    prefix[0] = first[0];
    r.read_exact(&mut prefix[1..n]).await?;
    let (len, _) = varint::decode(&prefix[..n]).expect("complete varint");
    if len > max as u64 {
        return Err(FrameError::TooLarge { len, max });
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).await?;
    Ok(Some(Value::decode(&body)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_round_trip_and_end_cleanly() {
        let a = Value::map([(0, Value::Uint(6)), (1, Value::bytes(vec![1; 70]))]);
        let b = Value::Null;
        let mut buf = Vec::new();
        write(&mut buf, &a).await.unwrap();
        write(&mut buf, &b).await.unwrap();
        // 70-byte body needs a 2-byte length prefix.
        assert_eq!(buf[0] >> 6, 1);
        let mut r = &buf[..];
        assert_eq!(read(&mut r, 1024).await.unwrap(), Some(a));
        assert_eq!(read(&mut r, 1024).await.unwrap(), Some(b));
        assert_eq!(read(&mut r, 1024).await.unwrap(), None);
    }

    #[tokio::test]
    async fn oversized_and_truncated_frames_fail() {
        let big = Value::bytes(vec![0; 2000]);
        let buf = encode(&big);
        assert!(matches!(
            read(&mut &buf[..], 1000).await,
            Err(FrameError::TooLarge { .. })
        ));
        assert!(matches!(
            read(&mut &buf[..buf.len() - 1], 4000).await,
            Err(FrameError::Truncated)
        ));
    }
}
