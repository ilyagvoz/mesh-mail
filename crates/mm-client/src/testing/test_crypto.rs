//! An insecure [`MailCrypto`] for tests and the demo: nothing is encrypted
//! and the "signatures" are public hashes. It behaves like the real layer
//! where the client can tell: content ids, variants per Bcc recipient,
//! delivery receipts before opening, rejections with reason codes, one
//! counter value per signed statement.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use super::wire::{
    self, Entry, Grant, Msg, Sealed, SelfCopy, Statement, Submission, TestAttachment, device_kid,
};
use crate::clock::{Clock, Rng};
use crate::crypto::{
    BlobRef, CountedStatements, CryptoError, DeviceCounter, IncomingError, MailCrypto, NotCounted,
    OpenedAttachment, OpenedMessage, Rejection, SealedBlob, SealedVariant, SignatureState,
    StatementInfo, StatementKind, chunk_id, merkle_root,
};
use crate::node::{DirectoryRecord, IncomingMail, OutgoingReceipt, SentCopy};
use crate::store::{from_cbor, to_cbor};
use crate::types::{Composed, MailboxId, Oid};
use mm_core::MessageId;

/// Sealed bodies larger than this go as a blob (`inline_body_max`, §16).
const INLINE_BODY_MAX: usize = 8 * 1024;
/// The fake's chunk size: the smallest a Charter may choose.
pub const TEST_CHUNK_SIZE: usize = 16 * 1024;

/// A file as the fake "seals" it: in clear, in chunks, named by the root
/// of their ids.
fn test_blob(
    name: &str,
    mime: &str,
    data: &[u8],
    long_body: bool,
    chunk_size: usize,
) -> (TestAttachment, SealedBlob) {
    let chunks: Vec<Vec<u8>> = if data.is_empty() {
        vec![Vec::new()]
    } else {
        data.chunks(chunk_size).map(<[u8]>::to_vec).collect()
    };
    let ids: Vec<[u8; 32]> = chunks.iter().map(|c| chunk_id(c)).collect();
    let root = merkle_root(&ids);
    (
        TestAttachment {
            name: name.to_owned(),
            mime: mime.to_owned(),
            size: data.len() as u64,
            root,
            count: chunks.len() as u64,
            chunk_size: chunk_size as u64,
            long_body,
        },
        SealedBlob {
            root,
            chunk_size: chunk_size as u64,
            chunks,
        },
    )
}

/// What a [`TestCrypto`] knows of the directory: every signer, but those
/// hidden. A receipt a hidden signer signed waits, as one whose signer's
/// record the real layer has not seen yet does (design v1.4 row 38).
/// Clones share the same view.
#[derive(Clone, Debug, Default)]
pub struct TestDirectory {
    inner: Arc<Mutex<Seen>>,
}

#[derive(Debug, Default)]
struct Seen {
    hidden: BTreeSet<String>,
    /// Statements (by oid) that name another, which must count first.
    names: BTreeMap<Oid, Oid>,
    /// How many times each statement (by oid) was checked.
    checked: BTreeMap<Oid, u32>,
    generation: u64,
}

impl TestDirectory {
    /// From now on, receipts `address`'s devices sign wait.
    pub fn hide(&self, address: &str) {
        let mut i = self.inner.lock().expect("directory lock");
        i.hidden.insert(address.to_owned());
        i.generation += 1;
    }

    /// `address`'s devices are known again: the directory changed.
    pub fn show(&self, address: &str) {
        let mut i = self.inner.lock().expect("directory lock");
        i.hidden.remove(address);
        i.generation += 1;
    }

    /// `statement` names `named`, as a ReadReceipt names its
    /// DeliveryReceipt: it waits until `named` counts on this device. This
    /// changes no directory.
    pub fn names(&self, statement: &[u8], named: &[u8]) {
        self.inner
            .lock()
            .expect("directory lock")
            .names
            .insert(oid(statement), oid(named));
    }

    /// How many times this device checked `statement`.
    pub fn checked(&self, statement: &[u8]) -> u32 {
        self.inner
            .lock()
            .expect("directory lock")
            .checked
            .get(&oid(statement))
            .copied()
            .unwrap_or(0)
    }

    fn check(&self, statement: &[u8]) {
        *self
            .inner
            .lock()
            .expect("directory lock")
            .checked
            .entry(oid(statement))
            .or_default() += 1;
    }

    fn hidden(&self, address: &str) -> bool {
        self.inner
            .lock()
            .expect("directory lock")
            .hidden
            .contains(address)
    }

    fn named(&self, statement: &[u8]) -> Option<Oid> {
        self.inner
            .lock()
            .expect("directory lock")
            .names
            .get(&oid(statement))
            .copied()
    }

    fn generation(&self) -> u64 {
        self.inner.lock().expect("directory lock").generation
    }
}

/// The insecure test double. One per device.
pub struct TestCrypto {
    address: String,
    clock: Box<dyn Clock>,
    rng: Mutex<Box<dyn Rng>>,
    directory: TestDirectory,
    chunk_size: usize,
}

impl std::fmt::Debug for TestCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestCrypto")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl TestCrypto {
    pub fn new(address: &str, clock: Box<dyn Clock>, rng: Box<dyn Rng>) -> Self {
        Self {
            address: address.to_owned(),
            clock,
            rng: Mutex::new(rng),
            directory: TestDirectory::default(),
            chunk_size: TEST_CHUNK_SIZE,
        }
    }

    /// Cuts files into chunks of `n` bytes, as a sender that does not
    /// keep to the bounds might.
    #[must_use]
    pub fn with_chunk_size(mut self, n: usize) -> Self {
        self.chunk_size = n;
        self
    }

    /// This device's view of the directory, to hide and show signers in.
    pub fn directory(&self) -> TestDirectory {
        self.directory.clone()
    }

    /// Whether `s` counts: a hidden signer's device statement waits.
    fn counts(&self, s: &Statement) -> Result<(), NotCounted> {
        if s.device.is_some() && self.directory.hidden(&s.signer) {
            return Err(NotCounted {
                msg_id: Some(MessageId(s.msg_id)),
                kind: Some(s.kind.clone()),
                mailbox: s.mailbox.map(MailboxId),
                home: s.home,
                waits: true,
                why: format!(
                    "the device that signed it is not one of {}'s devices that this computer \
                     knows",
                    s.signer
                ),
            });
        }
        Ok(())
    }

    fn salt(&self) -> [u8; 16] {
        let mut salt = [0u8; 16];
        self.rng.lock().expect("rng lock").fill(&mut salt);
        salt
    }

    fn dseq(counter: &mut dyn DeviceCounter) -> Result<u64, CryptoError> {
        counter.next_dseq()
    }

    fn reject(
        &self,
        mail: &IncomingMail,
        entry: Option<&Entry>,
        code: u8,
        detail: &str,
        counter: &mut dyn DeviceCounter,
    ) -> IncomingError {
        let dseq = match counter.next_dseq() {
            Ok(n) => n,
            Err(e) => return IncomingError::Local(e),
        };
        let receipt = Statement::sign(
            &self.address,
            StatementKind::Rejected { code },
            mail.msg_id.0,
            entry.map(|e| e.mailbox),
            entry.map(|_| wire::home_of(&self.address)),
            Some(device_kid(&self.address)),
            self.clock.now_ms(),
            dseq,
        );
        IncomingError::Rejected(Rejection {
            code,
            receipt,
            detail: detail.to_owned(),
            sender: None,
        })
    }
}

fn opened(sealed: &Sealed, signature: SignatureState) -> Option<OpenedMessage> {
    let m = sealed.decode()?;
    let all = || m.to.iter().chain(&m.cc).chain(&m.bcc);
    let mailboxes = all()
        .map(|a| (a.clone(), MailboxId(wire::mailbox_of(a))))
        .collect();
    let homes = all().map(|a| (a.clone(), wire::home_of(a))).collect();
    Some(OpenedMessage {
        oid: Oid(sealed.oid()),
        uid: m.uid,
        from: m.from,
        to: m.to,
        cc: m.cc,
        bcc: m.bcc,
        mailboxes,
        homes,
        subject: m.subject,
        body: m.body,
        date_ms: m.date_ms,
        in_reply_to: m.in_reply_to.map(Oid),
        read_receipt_requested: m.read_receipt || m.certified,
        signature,
        sender_cert: None,
        attachments: m
            .attachments
            .iter()
            .map(|a| OpenedAttachment {
                name: a.name.clone(),
                mime: a.mime.clone(),
                size: a.size,
                long_body: a.long_body,
                blob: BlobRef {
                    root: a.root,
                    count: a.count,
                    chunk_size: a.chunk_size,
                },
                reference: to_cbor(a),
            })
            .collect(),
    })
}

/// A statement's content id.
fn oid(statement: &[u8]) -> Oid {
    Oid(wire::sha(&[b"test-oid", statement]))
}

fn info(s: &Statement, oid_of: &[u8]) -> StatementInfo {
    StatementInfo {
        msg_id: MessageId(s.msg_id),
        kind: s.kind.clone(),
        oid: oid(oid_of),
        mailbox: s.mailbox.map(MailboxId),
        home: s.home,
        device: s.device,
        at_ms: s.at_ms,
    }
}

impl MailCrypto for TestCrypto {
    fn seal(
        &self,
        message: &Composed,
        keys: &[DirectoryRecord],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<SealedVariant>, CryptoError> {
        let mailbox = |addr: &str| -> Result<[u8; 16], CryptoError> {
            keys.iter()
                .find(|r| r.address == addr)
                .map(|r| r.mailbox.0)
                .ok_or_else(|| CryptoError(format!("no keys for {addr}")))
        };
        // The visible variant, then one per Bcc recipient (§11.2).
        let mut plans: Vec<(Vec<String>, Vec<String>)> = Vec::new();
        let visible: Vec<String> = message.to.iter().chain(&message.cc).cloned().collect();
        if !visible.is_empty() {
            plans.push((visible, Vec::new()));
        }
        for b in &message.bcc {
            if !message.to.contains(b) && !message.cc.contains(b) {
                plans.push((vec![b.clone()], vec![b.clone()]));
            }
        }
        let uid = self.salt();
        // Files, and a long body, are "sealed" once for every variant.
        let mut atts = Vec::new();
        let mut blobs = Vec::new();
        for a in &message.attachments {
            let (att, blob) = test_blob(&a.name, &a.mime, &a.data, false, self.chunk_size);
            atts.push(att);
            blobs.push(blob);
        }
        let long_body = message.body.len() > INLINE_BODY_MAX;
        if long_body {
            let (att, blob) = test_blob(
                "",
                "message/x-mm1-body",
                message.body.as_bytes(),
                true,
                self.chunk_size,
            );
            atts.push(att);
            blobs.push(blob);
        }
        let mut out = Vec::new();
        for (recipients, bcc) in plans {
            let msg = Msg {
                from: message.from.clone(),
                to: message.to.clone(),
                cc: message.cc.clone(),
                bcc,
                subject: message.subject.clone(),
                body: if long_body {
                    String::new()
                } else {
                    message.body.clone()
                },
                date_ms: message.created_ms,
                in_reply_to: message.in_reply_to.map(|o| o.0),
                read_receipt: message.read_receipt,
                certified: message.certified_read,
                salt: self.salt(),
                uid,
                attachments: atts.clone(),
            };
            let sealed = Sealed::new(&msg, Self::dseq(counter)?);
            let msg_id = sealed.msg_id();
            let recipients: Vec<(String, [u8; 16])> = recipients
                .iter()
                .map(|a| Ok((a.clone(), mailbox(a)?)))
                .collect::<Result<_, CryptoError>>()?;
            let blobs = blobs.clone();
            let submission = Submission {
                msg_id,
                recipients: recipients.clone(),
                sealed,
                blobs: blobs.iter().map(|b| b.root).collect(),
            };
            out.push(SealedVariant {
                msg_id: MessageId(msg_id),
                homes: recipients
                    .iter()
                    .map(|(a, _)| (a.clone(), wire::home_of(a)))
                    .collect(),
                recipients: recipients
                    .into_iter()
                    .map(|(a, m)| (a, MailboxId(m)))
                    .collect(),
                submission: to_cbor(&submission),
                blobs,
            });
        }
        Ok(out)
    }

    fn check_incoming(
        &self,
        mail: &IncomingMail,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, IncomingError> {
        let Ok(entry) = from_cbor::<Entry>(&mail.entry) else {
            return Err(self.reject(mail, None, 1, "the entry is malformed", counter));
        };
        if entry.msg_id != mail.msg_id.0 || Statement::verify(&entry.accept).is_none() {
            return Err(self.reject(
                mail,
                Some(&entry),
                1,
                "the server's acceptance does not verify",
                counter,
            ));
        }
        if !entry.wrap_ok {
            return Err(self.reject(
                mail,
                Some(&entry),
                2,
                "the message key does not open",
                counter,
            ));
        }
        let dseq = counter.next_dseq()?;
        Ok(Statement::sign(
            &self.address,
            StatementKind::Delivery,
            mail.msg_id.0,
            Some(entry.mailbox),
            Some(wire::home_of(&self.address)),
            Some(device_kid(&self.address)),
            self.clock.now_ms(),
            dseq,
        ))
    }

    fn open_incoming(
        &self,
        mail: &IncomingMail,
        grant: &[u8],
        _delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        let entry: Entry = from_cbor(&mail.entry)
            .map_err(|_| self.reject(mail, None, 7, "the entry is malformed", counter))?;
        self.check_grant(mail, &entry, grant, 2, counter)?;
        self.open_entry(mail, &entry, counter)
    }

    fn open_sent_copy(&self, copy: &SentCopy) -> Result<OpenedMessage, CryptoError> {
        let c: SelfCopy = from_cbor(&copy.entry).map_err(|e| CryptoError(e.to_string()))?;
        let state = if c.sealed.verifies() {
            SignatureState::Verified
        } else {
            SignatureState::Invalid("the self copy's signature does not verify".into())
        };
        opened(&c.sealed, state).ok_or_else(|| CryptoError("the self copy does not decode".into()))
    }

    fn check_certified(
        &self,
        mail: &IncomingMail,
        grant: &[u8],
        _delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<(), IncomingError> {
        let entry: Entry = from_cbor(&mail.entry)
            .map_err(|_| self.reject(mail, None, 7, "the entry is malformed", counter))?;
        self.check_grant(mail, &entry, grant, 2, counter)
    }

    fn certified_open(
        &self,
        mail: &IncomingMail,
        _delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError> {
        let entry: Entry = from_cbor(&mail.entry).map_err(|e| CryptoError(e.to_string()))?;
        Ok(Statement::sign(
            &self.address,
            StatementKind::CertifiedOpen,
            mail.msg_id.0,
            Some(entry.mailbox),
            Some(wire::home_of(&self.address)),
            Some(device_kid(&self.address)),
            self.clock.now_ms(),
            counter.next_dseq()?,
        ))
    }

    fn open_certified(
        &self,
        mail: &IncomingMail,
        k2_grant: &[u8],
        read_receipt: &[u8],
        k3_grant: &[u8],
        _delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        let entry: Entry = from_cbor(&mail.entry)
            .map_err(|_| self.reject(mail, None, 7, "the entry is malformed", counter))?;
        Statement::verify(read_receipt)
            .filter(|r| r.kind == StatementKind::CertifiedOpen && r.msg_id == mail.msg_id.0)
            .ok_or_else(|| CryptoError("the stored open receipt is not this message's".into()))?;
        self.check_grant(mail, &entry, k2_grant, 2, counter)?;
        self.check_grant(mail, &entry, k3_grant, 3, counter)?;
        self.open_entry(mail, &entry, counter)
    }

    fn read_receipt(
        &self,
        mail: &IncomingMail,
        _opened: &OpenedMessage,
        _delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OutgoingReceipt, CryptoError> {
        let entry: Entry = from_cbor(&mail.entry).map_err(|e| CryptoError(e.to_string()))?;
        let capsule = Statement::sign(
            &self.address,
            StatementKind::Read,
            mail.msg_id.0,
            Some(entry.mailbox),
            Some(wire::home_of(&self.address)),
            Some(device_kid(&self.address)),
            self.clock.now_ms(),
            counter.next_dseq()?,
        );
        Ok(OutgoingReceipt {
            msg_id: mail.msg_id,
            capsule: Some(capsule),
            clear: None,
        })
    }

    fn open_attachment(
        &self,
        reference: &[u8],
        chunks: &[Vec<u8>],
    ) -> Result<Vec<u8>, CryptoError> {
        let a: TestAttachment = from_cbor(reference).map_err(|e| CryptoError(e.to_string()))?;
        let ids: Vec<[u8; 32]> = chunks.iter().map(|c| chunk_id(c)).collect();
        if ids.len() as u64 != a.count || merkle_root(&ids) != a.root {
            return Err(CryptoError("the chunks do not match the root".into()));
        }
        let data = chunks.concat();
        if data.len() as u64 != a.size {
            return Err(CryptoError("the size does not match".into()));
        }
        Ok(data)
    }

    fn verify_statement(
        &self,
        statement: &[u8],
        _stamp: Option<&[u8]>,
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted> {
        self.directory.check(statement);
        let s = Statement::verify(statement)
            .ok_or_else(|| NotCounted::refused("signature does not verify"))?;
        self.counts(&s)?;
        if let Some(named) = self.directory.named(statement)
            && counted.statement(&named).is_none()
        {
            return Err(NotCounted {
                msg_id: Some(MessageId(s.msg_id)),
                kind: Some(s.kind.clone()),
                mailbox: s.mailbox.map(MailboxId),
                home: s.home,
                ..NotCounted::waiting("the statement it names has not counted on this computer yet")
            });
        }
        Ok(info(&s, statement))
    }

    fn open_capsule(
        &self,
        msg_id: &MessageId,
        capsule: &[u8],
        _stamp: &[u8],
        _counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted> {
        let s = Statement::verify(capsule)
            .ok_or_else(|| NotCounted::refused("signature does not verify"))?;
        if s.msg_id != msg_id.0 || s.kind != StatementKind::Read {
            return Err(NotCounted::refused("the capsule is for another message"));
        }
        self.counts(&s)?;
        Ok(info(&s, capsule))
    }

    fn directory_generation(&self) -> u64 {
        self.directory.generation()
    }

    fn device_ack(
        &self,
        upto_seq: u64,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError> {
        let dseq = counter.next_dseq()?;
        Ok(to_cbor(&(self.address.clone(), upto_seq, dseq)))
    }
}

impl TestCrypto {
    /// The grant for key `which` checks: the right message, the right
    /// key (code 4 otherwise).
    fn check_grant(
        &self,
        mail: &IncomingMail,
        entry: &Entry,
        grant: &[u8],
        which: u8,
        counter: &mut dyn DeviceCounter,
    ) -> Result<(), IncomingError> {
        let grant: Grant = from_cbor(grant).map_err(|_| {
            self.reject(mail, Some(entry), 4, "the key grant is malformed", counter)
        })?;
        if !grant.key_ok || grant.msg_id != mail.msg_id.0 || grant.which != which {
            return Err(self.reject(
                mail,
                Some(entry),
                4,
                "the released key does not match",
                counter,
            ));
        }
        Ok(())
    }

    /// Decryption steps after the grants: signature, body, recipients.
    fn open_entry(
        &self,
        mail: &IncomingMail,
        entry: &Entry,
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        let entry = entry.clone();
        if !entry.sealed.verifies() {
            return Err(self.reject(
                mail,
                Some(&entry),
                9,
                "the sender's signature does not verify",
                counter,
            ));
        }
        let Some(message) = opened(&entry.sealed, SignatureState::Verified) else {
            return Err(self.reject(mail, Some(&entry), 7, "the body does not decode", counter));
        };
        let me = &self.address;
        if !message.to.contains(me) && !message.cc.contains(me) && !message.bcc.contains(me) {
            return Err(self.reject(
                mail,
                Some(&entry),
                10,
                "you are not among its recipients",
                counter,
            ));
        }
        Ok(message)
    }
}
