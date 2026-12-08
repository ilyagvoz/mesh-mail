//! [`MailCrypto`] over `mm-crypto` (design §11.3–11.5): sealing and
//! signing on the sender's device, the recipient device's checks, grants
//! and opening, read-receipt capsules, and the checks on every statement
//! the sender's log carries back.

use std::collections::{BTreeMap, BTreeSet};

use mm_client::{
    BlobRef, Composed, CountedStatements, CryptoError, DeviceCounter, DirectoryRecord, GrantCert,
    IncomingError, MailCrypto, NotCounted, OpenedAttachment, OpenedMessage, OutgoingReceipt,
    OwnCert, Rejection, SealedBlob, SealedVariant, SignatureState, StatementInfo, StatementKind,
};
use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, NodeId, Oid};
use mm_core::object::{Body, ObjectType, Seq, SignedObject, Statement};
use mm_core::types::mail::{MIME_LONG_BODY, MIME_TEXT_PLAIN};
use mm_core::types::{
    AcceptReceipt, AttachmentInfo, AttachmentRef, Bounce, DeliveryReceipt, DeviceCert, Grant,
    IncomingMail, KeyBundle, Message, Part, ReadReceipt, ReadStatus, ReceiptRequest, RejectCode,
    ReleaseReceipt, SentCopy, Stamp, SubmissionReceipt, Submit, UserRef, Which,
};
use mm_crypto::keys::MailboxKey;
use mm_crypto::open::{self, DeviceContext};
use mm_crypto::seal::{self, Destination, OwnMailbox, Recipient, SealOptions};
use mm_crypto::sig::{self, PublicKey, Signer as _, SigningKey};
use mm_crypto::trust::{self, Directory, hlc_ms};
use mm_crypto::{KemSecretKey, OsRng, SecureRng, StaticDirectory, attach, body, receipt};
use unicode_normalization::UnicodeNormalization;

use super::directory::{ClientDirectory, NoDevice, Record};

const DAY_MS: u64 = 86_400_000;
/// `cert_skew_tolerance` (design §16): how far before its signing time a
/// renewal's `not_before` may lie (§11.4).
const CERT_SKEW_TOLERANCE_MS: u64 = 3_600_000;
/// How long a DeviceCert this device makes is valid.
const DEVICE_CERT_LIFE_MS: u64 = 3650 * DAY_MS;
/// How long the origin keeps trying to deliver (design §16 `msg_ttl`).
const MSG_TTL_MS: u64 = 30 * DAY_MS;

fn err(e: impl std::fmt::Display) -> CryptoError {
    CryptoError(e.to_string())
}

/// One file encrypted for a message (§11.6): its reference for the
/// Message, what nodes see of it, and the chunks to upload.
struct SealedFile {
    reference: AttachmentRef,
    info: AttachmentInfo,
    blob: SealedBlob,
}

/// Encrypts a file in chunks of the default size. Text is compressed
/// first (§11.6 step 1); other types usually are compressed already.
fn seal_file(name: &str, mime: &str, data: &[u8]) -> Result<SealedFile, CryptoError> {
    let compress = mime.starts_with("text/") || mime == MIME_LONG_BODY;
    let e = attach::encrypt(
        &mut OsRng,
        name,
        mime,
        data,
        attach::DEFAULT_CHUNK_SIZE,
        compress,
    )
    .map_err(err)?;
    let info = AttachmentInfo {
        root: e.reference.root,
        count: e.reference.count,
        chunk_size: e.reference.chunk_size,
        total: e.chunks.iter().map(|c| c.len() as u64).sum(),
    };
    Ok(SealedFile {
        info,
        blob: SealedBlob {
            root: e.reference.root,
            chunk_size: e.reference.chunk_size,
            chunks: e.chunks,
        },
        reference: e.reference,
    })
}

/// The refusal that means the body does not fit an Envelope inline, so
/// it goes as `message/x-mm1-body` instead (§11.3 step 6, §11.6 item 7).
fn body_too_long(e: &mm_crypto::CryptoError) -> bool {
    matches!(e, mm_crypto::CryptoError::TooLarge(why) if why.contains("max_envelope_bytes") || why.contains("inline body"))
}

/// Text as the protocol signs it (design v1.4 row 10): the stream-safe
/// text format, then NFC.
pub fn normalize_text(s: &str) -> String {
    s.stream_safe().nfc().collect()
}

/// One device's keys, and the user's identity key it was given to enrol
/// with (the founding kit hands every device of a user the same one).
pub struct DeviceSecrets {
    pub address: String,
    pub mailbox: MailboxId,
    pub home: NodeId,
    pub uik: SigningKey,
    pub device: SigningKey,
    pub device_kem: KemSecretKey,
    pub device_name: String,
    pub primary: bool,
    /// Mailbox keys by epoch, newest last.
    pub meks: Vec<MailboxKey>,
}

impl std::fmt::Debug for DeviceSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceSecrets")
            .field("address", &self.address)
            .field("device", &self.device.kid())
            .finish_non_exhaustive()
    }
}

impl DeviceSecrets {
    pub fn mek(&self, epoch: u64) -> Option<&MailboxKey> {
        self.meks.iter().find(|m| m.epoch == epoch)
    }

    pub fn current_mek(&self) -> &MailboxKey {
        self.meks.last().expect("at least one mailbox key")
    }

    fn sign_uik<B: Body>(&self, mesh: &mm_core::ids::MeshId, hlc: u64, body: B) -> SignedObject {
        sig::sign(
            &self.uik,
            &Statement::new(*mesh, self.uik.kid(), hlc, Seq::None, body),
        )
        .expect("signing with a held key")
    }

    /// This device's DeviceCert and the mailbox's KeyBundle, signed with
    /// the UIK at `issued_ms`. The same `issued_ms` gives the same bytes,
    /// so a device re-enrolling at each connection changes nothing.
    pub fn enrolment(
        &self,
        mesh: &mm_core::ids::MeshId,
        issued_ms: u64,
    ) -> (SignedObject, SignedObject) {
        let cert = self.sign_uik(
            mesh,
            issued_ms << 16,
            DeviceCert {
                device_pk: self.device.public_key().to_bytes(),
                kem_pk: self.device_kem.public_key().0.to_vec(),
                name: self.device_name.clone(),
                primary: self.primary,
                not_before: issued_ms.saturating_sub(DAY_MS),
                not_after: issued_ms + DEVICE_CERT_LIFE_MS,
                mailbox: self.mailbox,
                suite: 1,
            },
        );
        let mek = self.current_mek();
        let bundle = self.sign_uik(
            mesh,
            issued_ms << 16,
            KeyBundle {
                epoch: mek.epoch,
                suite: 1,
                mek_pk: mek.public().0.to_vec(),
                not_before: issued_ms.saturating_sub(DAY_MS),
                not_after: issued_ms + 3650 * DAY_MS,
            },
        );
        (cert, bundle)
    }
}

/// One of this device's own DeviceCerts and the private key of its KEM
/// key.
#[derive(Clone)]
struct OwnKey {
    cert: SignedObject,
    secret: KemSecretKey,
}

/// `mm-crypto` for one device.
pub struct CoreCrypto {
    s: std::sync::Arc<DeviceSecrets>,
    device_cert: SignedObject,
    dir: ClientDirectory,
    clock: Box<dyn mm_client::Clock>,
    /// Every certificate of this device's own whose key it keeps: the
    /// enrolment one, then renewals (design §11.4). A grant opens with the
    /// key of the one its ReleaseReceipt carries (key 23, v1.4 row 31).
    own: std::sync::RwLock<Vec<OwnKey>>,
    /// The own certificate new mail carries, as the client names it: the
    /// newest the home node accepted; `None` is the enrolment one.
    sending: std::sync::RwLock<Option<Oid>>,
}

impl std::fmt::Debug for CoreCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreCrypto")
            .field("device", &self.s)
            .finish_non_exhaustive()
    }
}

/// A directory that accepts a sender whose record this device has not
/// looked up yet on the strength of the UserCert the message carries
/// (signed by an allied node); a user it knows must match its record.
struct SenderDirectory {
    inner: StaticDirectory,
    /// (home node, mailbox): mailbox ids are unique only per node.
    known: BTreeSet<(NodeId, MailboxId)>,
}

impl Directory for SenderDirectory {
    fn allied_node_key(&self, node: &NodeId, hlc: u64) -> Option<PublicKey> {
        self.inner.allied_node_key(node, hlc)
    }

    fn uik_current(&self, home: &NodeId, mailbox: &MailboxId, uik: &Kid, hlc: u64) -> bool {
        !self.known.contains(&(*home, *mailbox)) || self.inner.uik_current(home, mailbox, uik, hlc)
    }

    fn node_name_valid(&self, node: &NodeId, name: &str, at_ms: u64) -> bool {
        self.inner.node_name_valid(node, name, at_ms)
    }

    fn revoked_before(&self, kid: &Kid, hlc: u64) -> bool {
        self.inner.revoked_before(kid, hlc)
    }
}

impl CoreCrypto {
    pub fn new(
        secrets: std::sync::Arc<DeviceSecrets>,
        device_cert: SignedObject,
        dir: ClientDirectory,
        clock: Box<dyn mm_client::Clock>,
    ) -> Self {
        let own = vec![OwnKey {
            cert: device_cert.clone(),
            secret: secrets.device_kem.clone(),
        }];
        Self {
            s: secrets,
            device_cert,
            dir,
            clock,
            own: std::sync::RwLock::new(own),
            sending: std::sync::RwLock::new(None),
        }
    }

    /// Each own certificate's `oid` with its KEM private key.
    fn own_kems(&self) -> Vec<open::OwnKem> {
        self.own
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|k| open::OwnKem {
                cert: k.cert.oid(),
                secret: k.secret.clone(),
            })
            .collect()
    }

    /// The certificate new mail carries: the own one the client named
    /// (the newest the home node accepted), if this device holds it, else
    /// the enrolment one. Grants still open with any own key.
    pub(crate) fn sending_cert(&self) -> SignedObject {
        let named = *self.sending.read().unwrap_or_else(|e| e.into_inner());
        named
            .and_then(|oid| {
                self.own
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .find(|k| k.cert.oid() == oid)
                    .map(|k| k.cert.clone())
            })
            .unwrap_or_else(|| self.device_cert.clone())
    }

    /// Checks that `cert` is this device's, for this mailbox, carrying the
    /// public half of `secret`.
    fn is_own(&self, cert: &SignedObject, secret: &KemSecretKey) -> bool {
        cert.parse::<DeviceCert>(self.limits()).is_ok_and(|c| {
            c.body.device_pk == self.s.device.public_key().to_bytes()
                && c.body.mailbox == self.s.mailbox
                && c.body.kem_pk.as_slice() == secret.public_key().0.as_slice()
        })
    }

    fn mesh(&self) -> mm_core::ids::MeshId {
        self.dir.mesh()
    }

    fn limits(&self) -> &mm_core::params::Limits {
        self.dir.limits()
    }

    fn sign_device<B: Body>(
        &self,
        body: B,
        counter: &mut dyn DeviceCounter,
    ) -> Result<SignedObject, CryptoError> {
        let dseq = counter.next_dseq()?;
        let st = Statement::new(
            self.mesh(),
            self.s.device.kid(),
            self.clock.now_ms() << 16,
            Seq::Device { dseq },
            body,
        );
        sig::sign(&self.s.device, &st).map_err(err)
    }

    fn sender_directory(&self) -> SenderDirectory {
        let mut inner = self.dir.crypto_directory();
        inner.set_uik(self.s.home, self.s.mailbox, self.s.uik.kid(), 0, u64::MAX);
        let mut known: BTreeSet<(NodeId, MailboxId)> = self
            .dir
            .records()
            .iter()
            .map(|r| (r.home, r.mailbox))
            .collect();
        known.insert((self.s.home, self.s.mailbox));
        SenderDirectory { inner, known }
    }

    fn ctx(&self) -> Result<DeviceContext, CryptoError> {
        let home_key = self
            .dir
            .node_key(&self.s.home)
            .ok_or_else(|| err("the home node's key is not known yet"))?;
        Ok(DeviceContext {
            mesh: self.mesh(),
            mailbox: self.s.mailbox,
            uik: self.s.uik.kid(),
            device: self.s.device.kid(),
            device_kem: self.s.device_kem.public_key(),
            home_key,
            limits: *self.limits(),
        })
    }

    fn entry(&self, mail: &mm_client::IncomingMail) -> Result<IncomingMail, CryptoError> {
        let v =
            mm_core::cbor::decode(&mail.entry, self.limits().max_envelope_bytes).map_err(err)?;
        IncomingMail::from_value(&v, self.limits()).map_err(err)
    }

    fn reject(
        &self,
        msg_id: MessageId,
        entry: &IncomingMail,
        delivery: Option<Oid>,
        code: RejectCode,
        releases: Vec<SignedObject>,
        counter: &mut dyn DeviceCounter,
    ) -> IncomingError {
        let made = receipt::rejection(msg_id, entry.accept.oid(), delivery, None, code, releases)
            .map_err(err)
            .and_then(|r| self.sign_device(r, counter));
        match made {
            Ok(obj) => IncomingError::Rejected(Rejection {
                code: code as u8,
                receipt: obj.to_bytes(),
                detail: reject_detail(code).to_owned(),
                sender: None,
            }),
            Err(e) => IncomingError::Local(e),
        }
    }

    fn opened(&self, m: &Message, oid: Oid, signature: SignatureState) -> OpenedMessage {
        let body = m
            .parts
            .iter()
            .filter(|p| p.mime == MIME_TEXT_PLAIN)
            .map(|p| String::from_utf8_lossy(&p.content).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        OpenedMessage {
            oid: mm_client::Oid(oid.0),
            uid: m.uid,
            from: m.from.addr.clone(),
            to: m.to.iter().map(|r| r.addr.clone()).collect(),
            cc: m.cc.iter().map(|r| r.addr.clone()).collect(),
            bcc: m.bcc.iter().flatten().map(|r| r.addr.clone()).collect(),
            mailboxes: m
                .all_recipients()
                .map(|r| (r.addr.clone(), mm_client::MailboxId(r.mailbox.0)))
                .collect(),
            homes: m
                .all_recipients()
                .map(|r| (r.addr.clone(), r.node.0))
                .collect(),
            subject: m.subject.clone(),
            body,
            date_ms: m.date,
            in_reply_to: m.in_reply_to.map(|o| mm_client::Oid(o.0)),
            read_receipt_requested: m.receipts.read || m.receipts.certified_read,
            signature,
            sender_cert: Some(mm_client::Oid(m.device_cert.oid().0)),
            attachments: m
                .attachments
                .iter()
                .map(|a| OpenedAttachment {
                    name: a.name.clone(),
                    mime: a.mime.clone(),
                    size: a.size,
                    long_body: a.mime == MIME_LONG_BODY,
                    blob: BlobRef {
                        root: a.root,
                        count: a.count,
                        chunk_size: a.chunk_size,
                    },
                    reference: a.encode(),
                })
                .collect(),
        }
    }

    /// A user's address as its verified UserCert gives it: its `local`,
    /// "@", and the name of the node that signed it (§11.4 check 5).
    fn address_of(&self, user: &trust::UserIdentity) -> Option<String> {
        let name = self.dir.node_name(&user.home)?;
        Some(format!("{}@{name}", user.cert.body().local))
    }

    /// The key of device `kid` of the user (`home`, `mailbox`): this
    /// device's own, or one that user's own record lists (design v1.4 row
    /// 38). What other users' records list is never asked.
    fn user_device_key(
        &self,
        home: &NodeId,
        mailbox: &MailboxId,
        kid: &Kid,
    ) -> Result<PublicKey, NotCounted> {
        if (*home, *mailbox, *kid) == (self.s.home, self.s.mailbox, self.s.device.kid()) {
            return Ok(self.s.device.public_key());
        }
        match self.dir.user_device(home, mailbox, kid) {
            Ok((_, d)) => Ok(d.key),
            Err(NoDevice::NoRecord) => Err(NotCounted::waiting(
                "this computer does not have that person's keys yet",
            )),
            Err(NoDevice::NotListed { address }) => Err(NotCounted::waiting(format!(
                "the device that signed it is not one of {address}'s devices that this \
                 computer knows"
            ))),
        }
    }

    /// The recipient an AcceptReceipt this device counts is about: its
    /// signer, the recipient's home node, and its mailbox. A device's
    /// receipt that names it is about that recipient (design v1.4 row 38).
    fn counted_accept(
        &self,
        counted: &dyn CountedStatements,
        accept: &Oid,
        msg_id: &MessageId,
    ) -> Result<(NodeId, MailboxId), NotCounted> {
        let l = self.limits();
        let bytes = counted
            .statement(&mm_client::Oid(accept.0))
            .ok_or_else(|| {
                NotCounted::waiting(
                    "the server's acceptance that it names has not reached this computer yet",
                )
            })?;
        let obj = SignedObject::decode(&bytes, l)
            .ok()
            .filter(|o| o.oid() == *accept)
            .and_then(|o| Some((o.header(l).ok()?.signer, o.parse::<AcceptReceipt>(l).ok()?)))
            .filter(|(_, a)| a.body.msg_id == *msg_id);
        match obj {
            Some((home, a)) => Ok((home, a.body.mailbox)),
            None => Err(NotCounted::refused(
                "it names something other than a server's acceptance of this message",
            )),
        }
    }

    /// The Envelope `eid` of message `msg_id`, as this device counts it:
    /// the origin that signed for it (the SubmissionReceipt that lists it)
    /// and its destination node. A SubmissionReceipt lists its `eids` in
    /// the order of the Submission's destinations, which the Submit it
    /// names states as key 17 (§11.3 step 7), so the Envelope's place in
    /// one is its node's place in the other.
    fn envelope_of(
        &self,
        counted: &dyn CountedStatements,
        msg_id: &MessageId,
        eid: &Oid,
    ) -> Result<(NodeId, NodeId), NotCounted> {
        let l = self.limits();
        let mut receipts = 0;
        for bytes in counted.submission_receipts(msg_id) {
            let Some((origin, r)) = SignedObject::decode(&bytes, l).ok().and_then(|o| {
                Some((
                    o.header(l).ok()?.signer,
                    o.parse::<SubmissionReceipt>(l).ok()?.body,
                ))
            }) else {
                continue;
            };
            // Only this user's home signs one (as the SubmissionReceipt
            // arm checks): a store handing over another's is not trusted.
            if r.msg_id != *msg_id || origin != self.s.home {
                continue;
            }
            receipts += 1;
            let Some(j) = r.eids.iter().position(|e| e == eid) else {
                continue;
            };
            // The Submit the receipt names, by its oid, which the home
            // node's signature covers: it need not count here itself (its
            // device may have left the user's record since).
            let dests = counted
                .statement(&mm_client::Oid(r.submit.0))
                .into_iter()
                .chain(counted.held_submits(msg_id))
                .find_map(|bytes| {
                    SignedObject::decode(&bytes, l)
                        .ok()
                        .filter(|o| o.oid() == r.submit)
                        .and_then(|o| o.parse::<Submit>(l).ok())
                })
                .ok_or_else(|| {
                    NotCounted::waiting(
                        "this message's own signed submission has not reached this computer yet",
                    )
                })?
                .body
                .dests;
            return match dests.get(j) {
                Some(dest) if dests.len() == r.eids.len() => Ok((origin, *dest)),
                _ => Err(NotCounted::refused(
                    "your server's receipt and the message's submission disagree on where it went",
                )),
            };
        }
        Err(if receipts == 0 {
            NotCounted::waiting(
                "your server's receipt for this message has not reached this computer yet",
            )
        } else {
            NotCounted::refused("it names a part of the message that your server did not send")
        })
    }

    /// The recipient a DeliveryReceipt this device counts is about, through
    /// its AcceptReceipt, the device that signed it, and that AcceptReceipt.
    fn counted_delivery(
        &self,
        counted: &dyn CountedStatements,
        delivery: &Oid,
        msg_id: &MessageId,
    ) -> Result<(NodeId, MailboxId, Kid, Oid), NotCounted> {
        let l = self.limits();
        let bytes = counted
            .statement(&mm_client::Oid(delivery.0))
            .ok_or_else(|| {
                NotCounted::waiting(
                    "the delivery receipt it names has not counted on this computer yet",
                )
            })?;
        let named = SignedObject::decode(&bytes, l)
            .ok()
            .filter(|o| o.oid() == *delivery)
            .and_then(|o| {
                Some((
                    o.header(l).ok()?.signer,
                    o.parse::<DeliveryReceipt>(l).ok()?,
                ))
            })
            .filter(|(_, d)| d.body.msg_id == *msg_id);
        let Some((device, d)) = named else {
            return Err(NotCounted::refused(
                "it names something other than a delivery receipt for this message",
            ));
        };
        let (home, mailbox) = self.counted_accept(counted, &d.body.accept, msg_id)?;
        Ok((home, mailbox, device, d.body.accept))
    }

    /// Settles a device's ReadReceipt by what it names: its own
    /// DeliveryReceipt, or, for a rejection before delivery only, the
    /// AcceptReceipt (design v1.4 row 38). Returns its recipient and its
    /// signer's key.
    fn settle_read(
        &self,
        counted: &dyn CountedStatements,
        b: &ReadReceipt,
        signer: &Kid,
    ) -> Result<(NodeId, MailboxId, PublicKey), NotCounted> {
        let (home, mailbox) = match (b.delivery, b.accept) {
            (Some(d), accept) => {
                let (home, mailbox, device, named) =
                    self.counted_delivery(counted, &d, &b.msg_id)?;
                if device != *signer {
                    return Err(NotCounted::refused(
                        "it names another device's delivery receipt",
                    ));
                }
                if accept.is_some_and(|a| a != named) {
                    return Err(NotCounted::refused(
                        "it names another acceptance than its delivery receipt does",
                    ));
                }
                (home, mailbox)
            }
            (None, Some(a)) if b.status == ReadStatus::Rejected => {
                self.counted_accept(counted, &a, &b.msg_id)?
            }
            (None, _) => {
                return Err(NotCounted::refused(
                    "it does not name its device's delivery receipt",
                ));
            }
        };
        let key = self
            .user_device_key(&home, &mailbox, signer)
            .map_err(|e| settled(e, &home, &mailbox))?;
        Ok((home, mailbox, key))
    }

    /// A node's key for a statement it signed: one this device does not
    /// know as allied yet may count once the trust feed says so.
    fn allied_key(&self, id: &NodeId) -> Result<PublicKey, NotCounted> {
        self.dir.node_key(id).ok_or_else(|| {
            NotCounted::waiting(
                "the server that signed it is not allied, as far as this computer knows",
            )
        })
    }

    /// The node a mailbox lives on must be the one that signs for it.
    /// Mailbox ids are unique only per node, so a namesake on another node
    /// is another recipient (design v1.4 row 34 (a)): the statement stands
    /// if a known record has this mailbox on `signer`, or none has it at
    /// all, and it then counts for (`signer`, mailbox) alone.
    /// The directory may learn the mailbox's home later (a record that
    /// arrives, a move), so a statement that fails this waits (design v1.4
    /// row 38).
    fn check_home(&self, mailbox: &MailboxId, signer: &NodeId) -> Result<(), NotCounted> {
        let homes = self.dir.homes_of(mailbox);
        if homes.is_empty() || homes.contains(signer) {
            Ok(())
        } else {
            Err(NotCounted::waiting(
                "the server that signed it is not that mailbox's home, as far as this \
                 computer knows",
            ))
        }
    }

    fn check_stamp(&self, stamp: &[u8], of: &[u8]) -> Result<u64, NotCounted> {
        let obj = SignedObject::decode(stamp, self.limits()).map_err(err)?;
        let h = obj.header(self.limits()).map_err(err)?;
        let key = self.allied_key(&h.signer)?;
        let st = sig::verify::<Stamp>(&obj, &key, &self.mesh(), self.limits()).map_err(err)?;
        if st.body().digest != receipt::digest(of) {
            return Err(err("the Stamp is for something else").into());
        }
        Ok(hlc_ms(h.hlc))
    }
}

impl CoreCrypto {
    /// This device's own DeliveryReceipt for `mail`, verified, and its
    /// `oid`.
    fn own_delivery(
        &self,
        mail: &mm_client::IncomingMail,
        delivery_receipt: &[u8],
    ) -> Result<(sig::Verified<DeliveryReceipt>, Oid), CryptoError> {
        let dobj = SignedObject::decode(delivery_receipt, self.limits()).map_err(err)?;
        let delivery = sig::verify::<DeliveryReceipt>(
            &dobj,
            &self.s.device.public_key(),
            &self.mesh(),
            self.limits(),
        )
        .map_err(err)?;
        if delivery.body().msg_id != mail.msg_id {
            return Err(err("the DeliveryReceipt is for another message"));
        }
        Ok((delivery, dobj.oid()))
    }

    /// A grant as the node sent it, if it decodes.
    fn grant(&self, bytes: &[u8]) -> Option<Grant> {
        mm_core::cbor::decode(bytes, self.limits().max_object_bytes)
            .ok()
            .and_then(|v| Grant::from_value(&v, self.limits()).ok())
    }
}

fn reject_detail(code: RejectCode) -> &'static str {
    match code {
        RejectCode::EntryInvalid => "the server's acceptance does not verify",
        RejectCode::K1DoesNotOpen => "the message key does not open",
        RejectCode::MekNotHeld => "this device no longer holds the mailbox key",
        RejectCode::GrantMismatch => "the released key does not match",
        RejectCode::KwDoesNotOpen => "the message key wrap does not open",
        RejectCode::KeyCommitMismatch => "the content does not match its commitment",
        RejectCode::BodyInvalid => "the message does not decode",
        RejectCode::SenderCertInvalid => "the sender's certificates do not verify",
        RejectCode::BadSignature => "the sender's signature does not verify",
        RejectCode::NotAddressed => "you are not among its recipients",
    }
}

fn user_ref(r: &Record) -> UserRef {
    UserRef {
        addr: r.address.clone(),
        uik: r.uik.kid(),
        mailbox: r.mailbox,
        node: r.home,
    }
}

impl CoreCrypto {
    /// Seals as [`MailCrypto::seal`] does, asking for certified read
    /// (design §11.5) whatever the message says: each recipient entry
    /// escrows K3 too.
    #[cfg(test)]
    pub(crate) fn seal_certified(
        &self,
        message: &Composed,
        keys: &[DirectoryRecord],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<SealedVariant>, CryptoError> {
        self.seal_with(message, keys, counter, true)
    }

    fn seal_with(
        &self,
        message: &Composed,
        keys: &[DirectoryRecord],
        counter: &mut dyn DeviceCounter,
        certified: bool,
    ) -> Result<Vec<SealedVariant>, CryptoError> {
        let own = self
            .dir
            .record(&self.s.address)
            .ok_or_else(|| err("this account's own certificate is not known yet"))?;
        let mut recs: BTreeMap<String, Record> = BTreeMap::new();
        for k in keys {
            let r = self
                .dir
                .add(&k.material)
                .map_err(|e| err(format!("keys for {}: {e}", k.address)))?;
            recs.insert(k.address.clone(), r);
        }
        let rec = |a: &String| -> Result<&Record, CryptoError> {
            recs.get(a).ok_or_else(|| err(format!("no keys for {a}")))
        };
        let to: Vec<UserRef> = message
            .to
            .iter()
            .map(|a| rec(a).map(user_ref))
            .collect::<Result<_, _>>()?;
        let cc: Vec<UserRef> = message
            .cc
            .iter()
            .map(|a| rec(a).map(user_ref))
            .collect::<Result<_, _>>()?;
        // The visible variant, then one per Bcc recipient (§11.2).
        let mut plans: Vec<(Vec<String>, Option<Vec<UserRef>>)> = Vec::new();
        let mut visible: Vec<String> = Vec::new();
        for a in message.to.iter().chain(&message.cc) {
            if !visible.contains(a) {
                visible.push(a.clone());
            }
        }
        if !visible.is_empty() {
            plans.push((visible, None));
        }
        for b in &message.bcc {
            if !message.to.contains(b) && !message.cc.contains(b) {
                plans.push((vec![b.clone()], Some(vec![user_ref(rec(b)?)])));
            }
        }
        let subject = normalize_text(&message.subject);
        let text = normalize_text(&message.body);
        let uid: [u8; 16] = OsRng.bytes();
        let now = self.clock.now_ms();
        let ttl = now + MSG_TTL_MS;
        let device_cert = self.sending_cert();
        let mek = self.s.current_mek();
        let own_mb = OwnMailbox {
            mailbox: self.s.mailbox,
            mek: mek.public(),
        };
        #[cfg(feature = "fault-hooks")]
        let cheats = crate::cheats::seal_cheats(&self.s.device.kid()).unwrap_or_default();
        #[cfg_attr(not(feature = "fault-hooks"), allow(unused_mut))]
        let mut from = user_ref(&own);
        #[cfg(feature = "fault-hooks")]
        if let Some(a) = &cheats.forge_from {
            // A cheating sender names another user in `from`, in every
            // variant, before any is signed.
            from = user_ref(
                &self
                    .dir
                    .record(a)
                    .ok_or_else(|| err(format!("no keys for {a}, the address to forge")))?,
            );
        }
        let mut out = Vec::new();
        for (addrs, bcc) in plans {
            // Each variant encrypts its files afresh (§11.6), so a Bcc
            // copy shares no chunk or root with the others: no server or
            // recipient can tie them together by their files.
            let files: Vec<SealedFile> = message
                .attachments
                .iter()
                .map(|a| seal_file(&normalize_text(&a.name), &a.mime, &a.data))
                .collect::<Result<_, _>>()?;
            let mut long_body: Option<SealedFile> = None;
            let mut recipients = Vec::new();
            let mut dests: Vec<Destination> = Vec::new();
            for a in &addrs {
                let r = rec(a)?;
                recipients.push(Recipient {
                    mailbox: r.mailbox,
                    uik: r.uik.kid(),
                    home: r.home,
                    mek: r.mek,
                });
                if !dests.iter().any(|d| d.node == r.home) {
                    dests.push(Destination {
                        node: r.home,
                        release_epoch: r.release_epoch,
                        release_pk: r.release_pk,
                    });
                }
            }
            // The body inline first; if it does not fit an Envelope, the
            // text goes as a `message/x-mm1-body` file and the Message
            // keeps an empty text part (§11.6 item 7).
            let mut inline = true;
            let (submission, used_long, msg_id) = loop {
                let mut attachments: Vec<AttachmentRef> =
                    files.iter().map(|f| f.reference.clone()).collect();
                let mut infos: Vec<AttachmentInfo> = files.iter().map(|f| f.info).collect();
                if !inline {
                    if long_body.is_none() {
                        long_body = Some(seal_file("", MIME_LONG_BODY, text.as_bytes())?);
                    }
                    let lb = long_body.as_ref().expect("sealed just above");
                    attachments.push(lb.reference.clone());
                    infos.push(lb.info);
                }
                let msg = Message {
                    uid,
                    from: from.clone(),
                    to: to.clone(),
                    cc: cc.clone(),
                    bcc: bcc.clone(),
                    subject: subject.clone(),
                    date: message.created_ms,
                    in_reply_to: message.in_reply_to.map(|o| Oid(o.0)),
                    refs: vec![],
                    parts: vec![Part {
                        mime: MIME_TEXT_PLAIN.to_owned(),
                        content: if inline {
                            text.as_bytes().to_vec()
                        } else {
                            Vec::new()
                        },
                    }],
                    attachments,
                    receipts: ReceiptRequest {
                        read: message.read_receipt,
                        certified_read: certified,
                    },
                    device_cert: device_cert.clone(),
                    user_cert: own.user_cert.clone(),
                    resend_of: None,
                    expires: None,
                };
                let sm = self.sign_device(msg, counter)?;
                #[cfg_attr(not(feature = "fault-hooks"), allow(unused_mut))]
                let mut sealed = seal::seal_message(
                    &mut OsRng,
                    &self.mesh(),
                    &sm,
                    &recipients,
                    &dests,
                    &own_mb,
                    // The sender compresses before padding and encryption
                    // (design §11.3 step 2, §14.3): inside this one message
                    // only, so no other message's text shapes its size. The
                    // inline-or-file choice below is made on the compressed
                    // size (§11.3 step 4, §11.6 item 7).
                    SealOptions {
                        certified,
                        compress: true,
                    },
                    self.limits(),
                )
                .map_err(err)?;
                if inline && !sealed.body.is_inline(self.limits()) {
                    inline = false;
                    continue;
                }
                #[cfg(feature = "fault-hooks")]
                {
                    let tamper: Vec<_> = cheats
                        .entries
                        .iter()
                        .filter(|(a, _)| addrs.contains(a))
                        .map(|(a, c)| rec(a).map(|r| (r.mailbox, r.home, *c)))
                        .collect::<Result<_, _>>()?;
                    let mut meks = Vec::new();
                    for (a, keys) in cheats.meks.iter().filter(|(a, _)| addrs.contains(a)) {
                        let mailbox = rec(a)?.mailbox;
                        for k in keys {
                            meks.push((
                                mailbox,
                                mm_crypto::KemPublicKey::from_slice(k).map_err(err)?,
                            ));
                        }
                    }
                    crate::cheats::tamper_lists(
                        &mut sealed,
                        &tamper,
                        &meks,
                        &recipients,
                        &dests,
                        &self.mesh(),
                        self.limits(),
                    )
                    .map_err(err)?;
                }
                let submit = match seal::submit_for(&sealed, &infos, 1, ttl, self.limits()) {
                    Ok(s) => s,
                    Err(e) if inline && body_too_long(&e) => {
                        inline = false;
                        continue;
                    }
                    Err(e) => return Err(err(e)),
                };
                let submit = self.sign_device(submit, counter)?;
                let submission =
                    seal::submission(submit, &sealed, infos, 1, ttl, self.limits()).map_err(err)?;
                break (submission, !inline, sealed.msg_id());
            };
            let mut blobs: Vec<SealedBlob> = files.into_iter().map(|f| f.blob).collect();
            if used_long && let Some(lb) = long_body {
                blobs.push(lb.blob);
            }
            out.push(SealedVariant {
                msg_id,
                recipients: addrs
                    .iter()
                    .map(|a| Ok((a.clone(), mm_client::MailboxId(rec(a)?.mailbox.0))))
                    .collect::<Result<_, CryptoError>>()?,
                homes: addrs
                    .iter()
                    .map(|a| Ok((a.clone(), rec(a)?.home.0)))
                    .collect::<Result<_, CryptoError>>()?,
                submission: submission.to_bytes(),
                blobs,
            });
        }
        Ok(out)
    }
}

impl CoreCrypto {
    /// Checks a statement as `verify_statement` says, before what it fails
    /// on is told what it claimed to be about.
    fn check_statement(
        &self,
        statement: &[u8],
        stamp: Option<&[u8]>,
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted> {
        let l = *self.limits();
        let mesh = self.mesh();
        let obj = SignedObject::decode(statement, &l).map_err(err)?;
        let h = obj.header(&l).map_err(err)?;
        let signer = h.signer;
        // The recipient a statement is about is (home node, mailbox), never
        // the mailbox alone (design v1.4 row 34 (a)). A device's statement
        // is about the recipient it names through the statement it names,
        // and counts only if that recipient's own record lists its key
        // (row 38).
        // A Bounce naming no mailbox is about every recipient of one
        // destination node's list: that node.
        let mut list_home: Option<NodeId> = None;
        let (msg_id, kind, mailbox, device): (_, _, Option<(NodeId, MailboxId)>, _) = match obj.t()
        {
            ObjectType::Submit => {
                let claim = obj.parse::<Submit>(&l).map_err(err)?.body.msg_id;
                let not = |e| claimed(e, claim, StatementKind::Submit);
                let key = self
                    .user_device_key(&self.s.home, &self.s.mailbox, &signer)
                    .map_err(not)?;
                let v =
                    sig::verify::<Submit>(&obj, &key, &mesh, &l).map_err(|e| not(err(e).into()))?;
                (v.body().msg_id, StatementKind::Submit, None, Some(signer.0))
            }
            ObjectType::SubmissionReceipt => {
                if signer != self.s.home {
                    return Err(err("a SubmissionReceipt not from the home node").into());
                }
                let v =
                    sig::verify::<SubmissionReceipt>(&obj, &self.allied_key(&signer)?, &mesh, &l)
                        .map_err(err)?;
                (v.body().msg_id, StatementKind::Submission, None, None)
            }
            ObjectType::AcceptReceipt => {
                let v = sig::verify::<AcceptReceipt>(&obj, &self.allied_key(&signer)?, &mesh, &l)
                    .map_err(err)?;
                // Signed by its server: about (that server, that mailbox).
                self.check_home(&v.body().mailbox, &signer)
                    .map_err(|e| settled(e, &signer, &v.body().mailbox))?;
                let b = v.body();
                (
                    b.msg_id,
                    StatementKind::Accept,
                    Some((signer, b.mailbox)),
                    None,
                )
            }
            ObjectType::DeliveryReceipt => {
                // What it claims, before its key is known: the mailbox and
                // the AcceptReceipt it names. Its recipient is settled only
                // once it agrees with that acceptance.
                let claim = obj.parse::<DeliveryReceipt>(&l).map_err(err)?.body;
                let not = |e| claimed(e, claim.msg_id, StatementKind::Delivery);
                let (home, mb) = self
                    .counted_accept(counted, &claim.accept, &claim.msg_id)
                    .map_err(not)?;
                if mb != claim.mailbox {
                    return Err(not(NotCounted::refused(
                        "it names another mailbox than the server's acceptance it names",
                    )));
                }
                let key = self
                    .user_device_key(&home, &mb, &signer)
                    .map_err(|e| settled(not(e), &home, &mb))?;
                let v = sig::verify::<DeliveryReceipt>(&obj, &key, &mesh, &l)
                    .map_err(|e| settled(not(err(e).into()), &home, &mb))?;
                (
                    v.body().msg_id,
                    StatementKind::Delivery,
                    Some((home, mb)),
                    Some(signer.0),
                )
            }
            ObjectType::ReleaseReceipt => {
                let v = sig::verify::<ReleaseReceipt>(&obj, &self.allied_key(&signer)?, &mesh, &l)
                    .map_err(err)?;
                self.check_home(&v.body().mailbox, &signer)
                    .map_err(|e| settled(e, &signer, &v.body().mailbox))?;
                let b = v.body();
                (
                    b.msg_id,
                    StatementKind::Release,
                    Some((signer, b.mailbox)),
                    Some(b.device.0),
                )
            }
            ObjectType::ReadReceipt => {
                let claim = obj.parse::<ReadReceipt>(&l).map_err(err)?.body;
                let kind = read_kind(&claim);
                let not = |e| claimed(e, claim.msg_id, kind.clone());
                let (home, mb, key) = self.settle_read(counted, &claim, &signer).map_err(not)?;
                let v = sig::verify::<ReadReceipt>(&obj, &key, &mesh, &l)
                    .map_err(|e| settled(not(err(e).into()), &home, &mb))?;
                (v.body().msg_id, kind, Some((home, mb)), Some(signer.0))
            }
            ObjectType::Bounce => {
                // A Bounce is about the Envelope it names, so about that
                // Envelope's destination node and the recipients the
                // sender listed for it, never the message's other
                // Envelopes. Only that destination, which files or
                // refuses it, or the origin, which gives up on it, may
                // sign one; and one that names a mailbox is the
                // destination's alone (§10.5, §11.4).
                let claim = obj.parse::<Bounce>(&l).map_err(err)?.body;
                let (origin, dest) = self.envelope_of(counted, &claim.msg_id, &claim.eid)?;
                let ok = signer == dest || (claim.mailbox.is_none() && signer == origin);
                if !ok {
                    return Err(NotCounted::refused(if claim.mailbox.is_some() {
                        "a bounce of one recipient not signed by the server the message went to"
                    } else {
                        "a bounce signed by neither your server nor the server that part of \
                         the message went to"
                    }));
                }
                let v = sig::verify::<Bounce>(&obj, &self.allied_key(&signer)?, &mesh, &l)
                    .map_err(err)?;
                let b = v.body();
                list_home = Some(dest);
                (
                    b.msg_id,
                    StatementKind::Bounce {
                        reason: u8::try_from(b.reason).unwrap_or(u8::MAX),
                    },
                    b.mailbox.map(|m| (dest, m)),
                    None,
                )
            }
            t => return Err(err(format!("not a statement about mail: {t:?}")).into()),
        };
        // A Stamp that fails leaves the statement about the recipient it
        // settled on, never a namesake of theirs on another node.
        let at_ms = match stamp {
            Some(s) => self.check_stamp(s, statement).map_err(|e| match &mailbox {
                Some((home, mb)) => settled(e, home, mb),
                None => e,
            })?,
            None => hlc_ms(h.hlc),
        };
        Ok(StatementInfo {
            msg_id,
            kind,
            oid: mm_client::Oid(obj.oid().0),
            mailbox: mailbox.map(|(_, m)| mm_client::MailboxId(m.0)),
            home: mailbox.map(|(h, _)| h).or(list_home).map(|h| h.0),
            device,
            at_ms,
        })
    }

    /// Fills in the message a statement that does not count names, and
    /// what it claims to be, read from its body without checking it, where
    /// the check did not get that far: so the app keeps it under that
    /// message. Whom it claims to be about stays unset: an unchecked claim
    /// goes on no recipient's line (design v1.4 row 38).
    fn about(&self, statement: &[u8], mut not: NotCounted) -> NotCounted {
        let l = self.limits();
        let Some(obj) = SignedObject::decode(statement, l).ok() else {
            return not;
        };
        let claim = match obj.t() {
            ObjectType::Submit => obj
                .parse::<Submit>(l)
                .ok()
                .map(|v| (v.body.msg_id, StatementKind::Submit)),
            ObjectType::SubmissionReceipt => obj
                .parse::<SubmissionReceipt>(l)
                .ok()
                .map(|v| (v.body.msg_id, StatementKind::Submission)),
            ObjectType::AcceptReceipt => obj
                .parse::<AcceptReceipt>(l)
                .ok()
                .map(|v| (v.body.msg_id, StatementKind::Accept)),
            ObjectType::DeliveryReceipt => obj
                .parse::<DeliveryReceipt>(l)
                .ok()
                .map(|v| (v.body.msg_id, StatementKind::Delivery)),
            ObjectType::ReleaseReceipt => obj
                .parse::<ReleaseReceipt>(l)
                .ok()
                .map(|v| (v.body.msg_id, StatementKind::Release)),
            ObjectType::ReadReceipt => obj
                .parse::<ReadReceipt>(l)
                .ok()
                .map(|v| (v.body.msg_id, read_kind(&v.body))),
            ObjectType::Bounce => obj.parse::<Bounce>(l).ok().map(|v| {
                (
                    v.body.msg_id,
                    StatementKind::Bounce {
                        reason: u8::try_from(v.body.reason).unwrap_or(u8::MAX),
                    },
                )
            }),
            _ => None,
        };
        if let Some((msg_id, kind)) = claim {
            not.msg_id.get_or_insert(msg_id);
            not.kind.get_or_insert(kind);
        }
        not
    }
}

impl MailCrypto for CoreCrypto {
    fn seal(
        &self,
        message: &Composed,
        keys: &[DirectoryRecord],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<SealedVariant>, CryptoError> {
        self.seal_with(message, keys, counter, message.certified_read)
    }

    fn check_incoming(
        &self,
        mail: &mm_client::IncomingMail,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, IncomingError> {
        let entry = self.entry(mail)?;
        let ctx = self.ctx()?;
        match open::check_entry(&ctx, &entry, &self.s.meks) {
            Ok(accepted) => {
                let d = open::delivery_receipt(&accepted, OsRng.bytes());
                Ok(self.sign_device(d, counter)?.to_bytes())
            }
            Err(code) => Err(self.reject(mail.msg_id, &entry, None, code, vec![], counter)),
        }
    }

    fn open_incoming(
        &self,
        mail: &mm_client::IncomingMail,
        grant: &[u8],
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        let entry = self.entry(mail)?;
        let ctx = self.ctx()?;
        let accepted = open::check_entry(&ctx, &entry, &self.s.meks)
            .map_err(|c| err(format!("the entry no longer checks (code {})", c as u8)))?;
        let dobj = SignedObject::decode(delivery_receipt, self.limits()).map_err(err)?;
        let delivery = sig::verify::<DeliveryReceipt>(
            &dobj,
            &self.s.device.public_key(),
            &self.mesh(),
            self.limits(),
        )
        .map_err(err)?;
        let d_oid = dobj.oid();
        let g = mm_core::cbor::decode(grant, self.limits().max_object_bytes)
            .ok()
            .and_then(|v| Grant::from_value(&v, self.limits()).ok());
        let Some(g) = g else {
            return Err(self.reject(
                mail.msg_id,
                &entry,
                Some(d_oid),
                RejectCode::GrantMismatch,
                vec![],
                counter,
            ));
        };
        let releases = vec![g.release.clone()];
        let own = self.own_kems();
        let k2 = open::check_grant(&ctx, &own, &entry, &delivery, d_oid, Which::K2, &g, None)
            .map_err(|c| {
                self.reject(
                    mail.msg_id,
                    &entry,
                    Some(d_oid),
                    c,
                    releases.clone(),
                    counter,
                )
            })?;
        let dir = self.sender_directory();
        let opened =
            open::open_mail(&ctx, &entry, &accepted, &k2.key, None, &dir).map_err(|c| {
                let rejected = self.reject(mail.msg_id, &entry, Some(d_oid), c, releases, counter);
                // Shown from the sender its certificates prove, when they do
                // (only `from` or the recipients failed), never from the
                // Message's `from` text (§11.4 checks 5 and 7).
                match rejected {
                    IncomingError::Rejected(mut r) => {
                        r.sender =
                            open::rejected_sender(&ctx, &entry, &accepted, &k2.key, None, &dir)
                                .and_then(|s| self.address_of(&s.user));
                        IncomingError::Rejected(r)
                    }
                    other => other,
                }
            })?;
        #[cfg(feature = "fault-hooks")]
        crate::cheats::note_release(&self.s.device.kid(), &mail.msg_id, &g.release);
        // A read receipt is sealed to the sender's mailbox key, from its
        // directory record. A device that syncs the directory lazily
        // (§12.9) may not hold it: ask for it now, so that it is here by
        // the time the message is shown.
        let m = opened.sender.message.body();
        if (m.receipts.read || m.receipts.certified_read) && self.dir.record(&m.from.addr).is_none()
        {
            self.dir.want(&m.from.addr);
        }
        Ok(self.opened(
            opened.sender.message.body(),
            opened.message_oid(),
            SignatureState::Verified,
        ))
    }

    fn check_certified(
        &self,
        mail: &mm_client::IncomingMail,
        grant: &[u8],
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<(), IncomingError> {
        let entry = self.entry(mail)?;
        let ctx = self.ctx()?;
        let (delivery, d_oid) = self.own_delivery(mail, delivery_receipt)?;
        let Some(g) = self.grant(grant) else {
            return Err(self.reject(
                mail.msg_id,
                &entry,
                Some(d_oid),
                RejectCode::GrantMismatch,
                vec![],
                counter,
            ));
        };
        open::check_grant(
            &ctx,
            &self.own_kems(),
            &entry,
            &delivery,
            d_oid,
            Which::K2,
            &g,
            None,
        )
        .map(|_| ())
        .map_err(|c| {
            self.reject(
                mail.msg_id,
                &entry,
                Some(d_oid),
                c,
                vec![g.release.clone()],
                counter,
            )
        })
    }

    fn certified_open(
        &self,
        mail: &mm_client::IncomingMail,
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError> {
        let (_, d_oid) = self.own_delivery(mail, delivery_receipt)?;
        let rr = receipt::certified_open(mail.msg_id, d_oid);
        Ok(self.sign_device(rr, counter)?.to_bytes())
    }

    fn open_certified(
        &self,
        mail: &mm_client::IncomingMail,
        k2_grant: &[u8],
        read_receipt: &[u8],
        k3_grant: &[u8],
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        let entry = self.entry(mail)?;
        let ctx = self.ctx()?;
        let accepted = open::check_entry(&ctx, &entry, &self.s.meks)
            .map_err(|c| err(format!("the entry no longer checks (code {})", c as u8)))?;
        let (delivery, d_oid) = self.own_delivery(mail, delivery_receipt)?;
        // The stored status-2 receipt: this device's, for this message and
        // this delivery. The K3 grant's ReleaseReceipt names it.
        let robj = SignedObject::decode(read_receipt, self.limits()).map_err(err)?;
        let read = sig::verify::<ReadReceipt>(
            &robj,
            &self.s.device.public_key(),
            &self.mesh(),
            self.limits(),
        )
        .map_err(err)?;
        let r = read.body();
        if r.status != ReadStatus::CertifiedOpen
            || r.msg_id != mail.msg_id
            || r.delivery != Some(d_oid)
        {
            return Err(err("the stored open receipt is not this delivery's").into());
        }
        // The K2 grant passed its check when it came: one that no longer
        // reads is this device's fault.
        let g2 = self
            .grant(k2_grant)
            .ok_or_else(|| err("the stored K2 grant no longer reads"))?;
        let Some(g3) = self.grant(k3_grant) else {
            return Err(self.reject(
                mail.msg_id,
                &entry,
                Some(d_oid),
                RejectCode::GrantMismatch,
                vec![g2.release],
                counter,
            ));
        };
        // A K3 release that answers another status-2 receipt of this
        // device's (one signed before its store was restored, say) is not
        // the node's fault, and a rejection could not show it: the
        // receipt it names is not this device's to embed.
        if g3
            .release
            .parse::<ReleaseReceipt>(self.limits())
            .is_ok_and(|r| r.body.predecessor != robj.oid())
        {
            return Err(err("the key answers another open receipt of this device").into());
        }
        let releases = vec![g2.release.clone(), g3.release.clone()];
        let own = self.own_kems();
        let refuse = |c: RejectCode, counter: &mut dyn DeviceCounter| {
            self.reject(
                mail.msg_id,
                &entry,
                Some(d_oid),
                c,
                releases.clone(),
                counter,
            )
        };
        let k2 = open::check_grant(&ctx, &own, &entry, &delivery, d_oid, Which::K2, &g2, None)
            .map_err(|c| refuse(c, counter))?;
        // K3 is sealed to the certificate the K2 release chose (design
        // §11.4 "Fixed once"), which this device keeps while K3 is pending.
        let k3 = open::check_grant(
            &ctx,
            &own,
            &entry,
            &delivery,
            robj.oid(),
            Which::K3,
            &g3,
            Some(&k2.cert),
        )
        .map_err(|c| refuse(c, counter))?;
        let dir = self.sender_directory();
        let opened = open::open_mail(&ctx, &entry, &accepted, &k2.key, Some(&k3.key), &dir)
            .map_err(|c| refuse(c, counter))?;
        Ok(self.opened(
            opened.sender.message.body(),
            opened.message_oid(),
            SignatureState::Verified,
        ))
    }

    fn open_sent_copy(&self, copy: &mm_client::SentCopy) -> Result<OpenedMessage, CryptoError> {
        let v =
            mm_core::cbor::decode(&copy.entry, self.limits().max_envelope_bytes).map_err(err)?;
        let sc = SentCopy::from_value(&v, self.limits()).map_err(err)?;
        let mek = mm_crypto::keys::find_mek(&self.s.meks, &sc.mek)
            .ok_or_else(|| err("the mailbox key that sealed it is not held"))?;
        let secrets = seal::open_self_copy(
            &mek.secret,
            &self.mesh(),
            &self.s.mailbox,
            &sc.msg_id,
            &sc.sealed,
        )
        .map_err(err)?;
        let sm = body::open_body(
            &secrets.cek,
            &sc.body_salt,
            &sc.key_commit,
            &sc.sealed_body,
            self.limits(),
        )
        .map_err(|e| err(format!("{e:?}")))?;
        let hlc = sm.header(self.limits()).map_err(err)?.hlc;
        let dir = self.sender_directory();
        match trust::verify_sender(&sm, &self.mesh(), hlc, &dir, self.limits()) {
            Ok(sender) => {
                Ok(self.opened(sender.message.body(), sm.oid(), SignatureState::Verified))
            }
            Err(f) => {
                let st = sm.parse::<Message>(self.limits()).map_err(err)?;
                Ok(self.opened(
                    &st.body,
                    sm.oid(),
                    SignatureState::Invalid(format!("{f:?}")),
                ))
            }
        }
    }

    fn read_receipt(
        &self,
        mail: &mm_client::IncomingMail,
        opened: &OpenedMessage,
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OutgoingReceipt, CryptoError> {
        #[cfg(feature = "fault-hooks")]
        if let Some((code, release)) = crate::cheats::take_lie(&self.s.device.kid(), &mail.msg_id) {
            // A lying device: a status-3 rejection of a message it opened.
            let entry = self.entry(mail)?;
            let dobj = SignedObject::decode(delivery_receipt, self.limits()).map_err(err)?;
            let r = receipt::rejection(
                mail.msg_id,
                entry.accept.oid(),
                Some(dobj.oid()),
                None,
                code,
                vec![release],
            )
            .map_err(err)?;
            return Ok(OutgoingReceipt {
                msg_id: mail.msg_id,
                capsule: None,
                clear: Some(self.sign_device(r, counter)?.to_bytes()),
            });
        }
        let Some(sender) = self.dir.record(&opened.from) else {
            self.dir.want(&opened.from);
            return Err(err("the sender's keys are not known yet"));
        };
        let dobj = SignedObject::decode(delivery_receipt, self.limits()).map_err(err)?;
        let rr = receipt::displayed(mail.msg_id, Oid(opened.oid.0), dobj.oid());
        let obj = self.sign_device(rr, counter)?;
        let capsule = receipt::seal_capsule(
            &mut OsRng,
            &sender.mek,
            &self.mesh(),
            &sender.mailbox,
            &mail.msg_id,
            &obj,
        )
        .map_err(err)?;
        Ok(OutgoingReceipt {
            msg_id: mail.msg_id,
            capsule: Some(capsule),
            clear: None,
        })
    }

    fn verify_statement(
        &self,
        statement: &[u8],
        stamp: Option<&[u8]>,
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted> {
        self.check_statement(statement, stamp, counted)
            .map_err(|not| self.about(statement, not))
    }

    fn open_capsule(
        &self,
        msg_id: &MessageId,
        capsule: &[u8],
        stamp: &[u8],
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted> {
        let l = *self.limits();
        let mesh = self.mesh();
        let not = |e| claimed(e, *msg_id, StatementKind::Read);
        let obj = self
            .s
            .meks
            .iter()
            .rev()
            .find_map(|m| {
                receipt::open_capsule(&m.secret, &mesh, &self.s.mailbox, msg_id, capsule, &l).ok()
            })
            .map(|(obj, _)| obj)
            .ok_or_else(|| not(NotCounted::refused("the capsule does not open")))?;
        let signer = obj.header(&l).map_err(|e| not(err(e).into()))?.signer;
        let claim = obj
            .parse::<ReadReceipt>(&l)
            .map_err(|e| not(err(e).into()))?
            .body;
        if claim.msg_id != *msg_id || claim.status != ReadStatus::Displayed {
            return Err(not(NotCounted::refused(
                "the capsule holds another receipt",
            )));
        }
        let (home, mb, key) = self.settle_read(counted, &claim, &signer).map_err(not)?;
        sig::verify::<ReadReceipt>(&obj, &key, &mesh, &l)
            .map_err(|e| settled(not(err(e).into()), &home, &mb))?;
        let at_ms = self
            .check_stamp(stamp, capsule)
            .map_err(|e| settled(not(e), &home, &mb))?;
        Ok(StatementInfo {
            msg_id: *msg_id,
            kind: StatementKind::Read,
            oid: mm_client::Oid(obj.oid().0),
            mailbox: Some(mm_client::MailboxId(mb.0)),
            home: Some(home.0),
            device: Some(signer.0),
            at_ms,
        })
    }

    fn directory_generation(&self) -> u64 {
        self.dir.generation()
    }

    fn open_attachment(
        &self,
        reference: &[u8],
        chunks: &[Vec<u8>],
    ) -> Result<Vec<u8>, CryptoError> {
        let r = AttachmentRef::decode(reference, self.limits()).map_err(err)?;
        attach::decrypt(&r, chunks, self.limits()).map_err(err)
    }

    fn device_ack(
        &self,
        upto_seq: u64,
        _counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError> {
        // The node keeps no per-device cursor yet (design §12.2 DeviceAck):
        // the ack names the position only.
        Ok(mm_net::cbor::Value::map([(0, mm_net::cbor::Value::Uint(upto_seq))]).encode())
    }

    fn renew_device(&self, now_ms: u64) -> Result<OwnCert, CryptoError> {
        let mut own = self.own.write().unwrap_or_else(|e| e.into_inner());
        let newest = own
            .iter()
            .filter_map(|k| k.cert.parse::<DeviceCert>(self.limits()).ok())
            .max_by_key(|c| (c.header.hlc, c.body.not_before))
            .ok_or_else(|| err("this device holds no certificate to renew"))?;
        // Newer than every certificate held, signed now; valid from up to
        // `cert_skew_tolerance` before now, so a node whose clock is
        // behind takes it at once, never before the older one's
        // `not_before` and never after its signing time (§11.4).
        let hlc = (now_ms << 16).max(newest.header.hlc + 1);
        let not_before = now_ms
            .saturating_sub(CERT_SKEW_TOLERANCE_MS)
            .max(newest.body.not_before)
            .min(now_ms);
        let secret = KemSecretKey::from_bytes(OsRng.bytes());
        let body = DeviceCert {
            device_pk: self.s.device.public_key().to_bytes(),
            kem_pk: secret.public_key().0.to_vec(),
            name: self.s.device_name.clone(),
            primary: self.s.primary,
            not_before,
            not_after: now_ms + DEVICE_CERT_LIFE_MS,
            mailbox: self.s.mailbox,
            suite: 1,
        };
        let not_after = body.not_after;
        let cert = self.s.sign_uik(&self.mesh(), hlc, body);
        own.push(OwnKey {
            cert: cert.clone(),
            secret: secret.clone(),
        });
        Ok(OwnCert {
            oid: mm_client::Oid(cert.oid().0),
            cert: cert.to_bytes(),
            secret: secret.to_bytes().to_vec(),
            hlc,
            not_before_ms: not_before,
            not_after_ms: not_after,
        })
    }

    fn keep_records(&self, records: &[DirectoryRecord]) {
        for r in records {
            self.dir.keep(&r.address, r.material.clone());
        }
    }

    fn add_own_certs(&self, certs: &[OwnCert]) {
        let mut own = self.own.write().unwrap_or_else(|e| e.into_inner());
        for c in certs {
            if own.iter().any(|k| k.cert.oid().0 == c.oid.0) {
                continue;
            }
            let Ok(cert) = SignedObject::decode(&c.cert, self.limits()) else {
                continue;
            };
            let Ok(bytes) = <[u8; 32]>::try_from(c.secret.as_slice()) else {
                continue;
            };
            let secret = KemSecretKey::from_bytes(bytes);
            if cert.oid().0 == c.oid.0 && self.is_own(&cert, &secret) {
                own.push(OwnKey { cert, secret });
            }
        }
    }

    fn enrolled_cert(&self) -> Option<mm_client::Oid> {
        Some(mm_client::Oid(self.device_cert.oid().0))
    }

    fn send_with_cert(&self, cert: Option<mm_client::Oid>) {
        *self.sending.write().unwrap_or_else(|e| e.into_inner()) = cert.map(|c| Oid(c.0));
    }

    fn grant_cert(&self, grant: &[u8]) -> Option<GrantCert> {
        let l = self.limits();
        let g = mm_core::cbor::decode(grant, l.max_object_bytes)
            .ok()
            .and_then(|v| Grant::from_value(&v, l).ok())?;
        let release = g.release.parse::<ReleaseReceipt>(l).ok()?;
        let cert = release.body.cert.parse::<DeviceCert>(l).ok()?;
        Some(GrantCert {
            cert: mm_client::Oid(release.body.cert.oid().0),
            hlc: cert.header.hlc,
            not_before_ms: cert.body.not_before,
            release_ms: hlc_ms(release.header.hlc),
        })
    }
}

/// What a statement that does not count claims to be about, for the
/// user (unchecked): fills in what `e` does not say yet.
/// What a ReadReceipt claims to be, by its status.
fn read_kind(b: &ReadReceipt) -> StatementKind {
    match b.status {
        ReadStatus::Displayed => StatementKind::Read,
        ReadStatus::CertifiedOpen => StatementKind::CertifiedOpen,
        ReadStatus::Rejected => StatementKind::Rejected {
            code: b.reason.and_then(|r| u8::try_from(r).ok()).unwrap_or(0),
        },
        ReadStatus::Declined => StatementKind::Declined,
    }
}

/// What a statement that does not count claims: the message it names and
/// what it is, unchecked, so it is kept under that message. Never whom it
/// is about: that is `settled` (design v1.4 row 38).
fn claimed(mut e: NotCounted, msg_id: MessageId, kind: StatementKind) -> NotCounted {
    e.msg_id.get_or_insert(msg_id);
    e.kind.get_or_insert(kind);
    e
}

/// What a statement that fails once its recipient is settled is about:
/// that recipient, (`home`, `mailbox`), so the app shows why it does not
/// count on that recipient's line alone, never on a namesake's on another
/// node. A statement is settled once it agrees with what fixes its
/// recipient: a device's, the acceptance it names; a server's, its own
/// signature (design v1.4 row 38).
fn settled(mut e: NotCounted, home: &NodeId, mailbox: &MailboxId) -> NotCounted {
    e.home = Some(home.0);
    e.mailbox = Some(mm_client::MailboxId(mailbox.0));
    e
}

/// The address and name of the device `kid` of the recipient (`home`,
/// `mailbox`) that a counted receipt names (design v1.4 row 38): never a
/// device of another record that carries the same key.
pub fn device_name(
    dir: &ClientDirectory,
    home: &[u8; 32],
    mailbox: &mm_client::MailboxId,
    kid: &[u8; 32],
) -> Option<(String, String)> {
    dir.user_device(&Kid(*home), &MailboxId(mailbox.0), &Kid(*kid))
        .ok()
        .map(|(r, d)| (r.address, d.cert.body().name.clone()))
}
