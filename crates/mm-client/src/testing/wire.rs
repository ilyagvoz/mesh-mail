//! The made-up formats [`super::TestCrypto`] and [`super::FakeNode`] agree
//! on. None of this is the MM1 wire format; it only carries the same facts.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::StatementKind;
use crate::store::{from_cbor, to_cbor};

pub(crate) fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// The "signature" of `signer` over `bytes`. Anyone can compute it.
pub(crate) fn fake_sig(signer: &str, bytes: &[u8]) -> [u8; 32] {
    sha(&[b"test-signature", signer.as_bytes(), bytes])
}

pub(crate) fn device_kid(address: &str) -> [u8; 32] {
    sha(&[b"test-device", address.as_bytes()])
}

/// A user's mailbox id, from the address's local part alone: mailbox ids
/// are unique only per node, so two users of one local part on two nodes
/// are namesakes, as two nodes of a real mesh may pick one id.
pub(crate) fn mailbox_of(address: &str) -> [u8; 16] {
    let local = address.split_once('@').map_or(address, |(l, _)| l);
    let h = sha(&[b"test-mailbox", local.as_bytes()]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

/// The id of a user's home node, from the address's node name.
pub(crate) fn home_of(address: &str) -> [u8; 32] {
    let node = address.split_once('@').map_or("", |(_, n)| n);
    sha(&[b"test-home", node.as_bytes()])
}

/// The plaintext message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Msg {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: String,
    pub date_ms: u64,
    pub in_reply_to: Option<[u8; 32]>,
    pub read_receipt: bool,
    /// Certified read (design §11.5): the entry needs K3.
    #[serde(default)]
    pub certified: bool,
    pub salt: [u8; 16],
    /// The same in every Bcc variant of one message.
    pub uid: [u8; 16],
    #[serde(default)]
    pub attachments: Vec<TestAttachment>,
}

/// A file the fake message carries by reference: its chunks travel as a
/// blob, in clear (this is the insecure stand-in).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TestAttachment {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub root: [u8; 32],
    pub count: u64,
    pub chunk_size: u64,
    pub long_body: bool,
}

/// A "sealed" message: the plaintext and the sender's fake signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sealed {
    pub msg: Vec<u8>,
    pub sig: [u8; 32],
}

impl Sealed {
    pub(crate) fn new(msg: &Msg, dseq: u64) -> Self {
        let bytes = to_cbor(&(msg, dseq));
        let sig = fake_sig(&msg.from, &bytes);
        Self { msg: bytes, sig }
    }

    pub(crate) fn decode(&self) -> Option<Msg> {
        let (msg, _dseq): (Msg, u64) = from_cbor(&self.msg).ok()?;
        Some(msg)
    }

    pub(crate) fn verifies(&self) -> bool {
        self.decode()
            .is_some_and(|m| fake_sig(&m.from, &self.msg) == self.sig)
    }

    pub(crate) fn oid(&self) -> [u8; 32] {
        sha(&[b"test-oid", &self.msg])
    }

    pub(crate) fn msg_id(&self) -> [u8; 32] {
        sha(&[b"test-msg-id", &self.msg, &self.sig])
    }
}

/// A Submission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Submission {
    pub msg_id: [u8; 32],
    pub recipients: Vec<(String, [u8; 16])>,
    pub sealed: Sealed,
    pub blobs: Vec<[u8; 32]>,
}

/// Any statement: receipts, bounces, acks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Statement {
    pub kind: StatementKind,
    pub msg_id: [u8; 32],
    pub mailbox: Option<[u8; 16]>,
    /// The home node of `mailbox`.
    pub home: Option<[u8; 32]>,
    pub device: Option<[u8; 32]>,
    pub at_ms: u64,
    pub dseq: u64,
    pub signer: String,
    pub sig: [u8; 32],
}

impl Statement {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign(
        signer: &str,
        kind: StatementKind,
        msg_id: [u8; 32],
        mailbox: Option<[u8; 16]>,
        home: Option<[u8; 32]>,
        device: Option<[u8; 32]>,
        at_ms: u64,
        dseq: u64,
    ) -> Vec<u8> {
        let mut s = Self {
            kind,
            msg_id,
            mailbox,
            home,
            device,
            at_ms,
            dseq,
            signer: signer.to_owned(),
            sig: [0; 32],
        };
        s.sig = fake_sig(signer, &to_cbor(&s));
        to_cbor(&s)
    }

    pub(crate) fn verify(bytes: &[u8]) -> Option<Self> {
        let s: Self = from_cbor(bytes).ok()?;
        let mut unsigned = s.clone();
        unsigned.sig = [0; 32];
        (fake_sig(&s.signer, &to_cbor(&unsigned)) == s.sig).then_some(s)
    }
}

/// A kind-1 entry body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub msg_id: [u8; 32],
    pub mailbox: [u8; 16],
    pub sealed: Sealed,
    /// False makes the recipient's K1 check fail (a junk wrap, code 2).
    pub wrap_ok: bool,
    pub accept: Vec<u8>,
}

/// A release grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Grant {
    pub msg_id: [u8; 32],
    /// False makes the granted key not match its hash (code 4).
    pub key_ok: bool,
    /// Which key: 2 (Release) or 3 (OpenRelease, certified read).
    #[serde(default = "k2")]
    pub which: u8,
}

fn k2() -> u8 {
    2
}

/// A sent copy (kind 6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SelfCopy {
    pub sealed: Sealed,
}
