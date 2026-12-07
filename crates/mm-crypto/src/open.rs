//! Opening mail on the recipient's device (design v1.4 §11.4): the checks
//! before a DeliveryReceipt, the grant checks, and decryption with the
//! sender checks. Each failure is the status-3 reason code the device sends.

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, Oid};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::{
    AcceptReceipt, DeliveryReceipt, DeviceCert, Grant, IncomingMail, RejectCode, ReleaseReceipt,
    Which,
};

use crate::body::{self, BodyError};
use crate::grant::{self, NONCE_LEN};
use crate::kem::{KemPublic, KemPublicKey, KemSecret, KemSecretKey};
use crate::keys::{MailboxKey, find_mek};
use crate::node;
use crate::sig::{self, PublicKey, Verified};
use crate::trust::{self, Directory, SenderFault, SenderInfo};
use crate::wrap::{self, Secret32, eq32};

/// Who the device is. `K` is the family of its KEM keys: suite 1's by
/// default, X-Wing's in suite 2, or [`crate::kem::AnyKemPublicKey`] for a
/// device that holds keys of both suites; the mailbox keys it opens with
/// are of the same family ([`KemPublic::Secret`]).
#[derive(Clone, Debug)]
pub struct DeviceContext<K = KemPublicKey> {
    pub mesh: MeshId,
    pub mailbox: MailboxId,
    /// The user's current UIK. Whether a message is addressed to this
    /// user is asked of the [`Directory`], which also knows the previous
    /// UIK within its overlap.
    pub uik: Kid,
    /// This device's signing key id.
    pub device: Kid,
    /// The KEM key of this device's current DeviceCert. A grant is checked
    /// against the key of the certificate its ReleaseReceipt carries (see
    /// [`check_grant`]).
    pub device_kem: K,
    /// The home node's signing key.
    pub home_key: PublicKey,
    pub limits: Limits,
}

impl<K> DeviceContext<K> {
    /// The home node's id: mailbox ids are unique only per node.
    pub fn home(&self) -> NodeId {
        self.home_key.kid()
    }
}

/// A mail entry that passed the checks before delivery.
pub struct Accepted {
    pub accept: Verified<AcceptReceipt>,
    k1: Secret32,
}

impl std::fmt::Debug for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accepted")
            .field("accept", &self.accept.oid())
            .finish_non_exhaustive()
    }
}

impl Accepted {
    pub fn msg_id(&self) -> MessageId {
        self.accept.body().msg_id
    }
}

/// Device check 1: the AcceptReceipt verifies and names this mailbox,
/// `msg_id` recomputes, the wrap hash matches, `h3` agrees with
/// `k3_required` (else code 1); the device holds the private key of the MEK
/// whose key id is the entry's `mek`, among every mailbox key it holds, of
/// either suite (an epoch can have two bundles, §12.5; else code 3); K1
/// opens with exactly that key (else code 2). The lengths of `enc1` and
/// `ct1` are those of a suite this build has; a K1 that does not open
/// with the named key is code 2 whatever the failure, a suite-2 `enc1`
/// whose X25519 part has small order included (the Architect's look at pull request #15).
pub fn check_entry<K: KemPublic>(
    ctx: &DeviceContext<K>,
    entry: &IncomingMail,
    held: &[MailboxKey<K::Secret>],
) -> Result<Accepted, RejectCode> {
    let accept = sig::verify::<AcceptReceipt>(&entry.accept, &ctx.home_key, &ctx.mesh, &ctx.limits)
        .map_err(|_| RejectCode::EntryInvalid)?;
    let a = accept.body();
    let wrap_ok = wrap::check_wrap_lengths_any(&entry.enc1, &entry.ct1).is_ok()
        && eq32(
            &wrap::wrap_hash(
                &entry.mek,
                &entry.enc1,
                &entry.ct1,
                &entry.kw,
                &entry.h2,
                entry.h3.as_ref(),
            ),
            &a.wrap_hash,
        );
    if a.mailbox != ctx.mailbox
        || node::check_msg_id(
            &entry.body_salt,
            &entry.key_commit,
            &entry.sealed_body,
            &a.msg_id,
        )
        .is_err()
        || !wrap_ok
        || entry.h3.is_some() != entry.k3_required
    {
        return Err(RejectCode::EntryInvalid);
    }
    let mek = find_mek(held, &entry.mek).ok_or(RejectCode::MekNotHeld)?;
    let k1 = wrap::open_k1(
        &mek.secret,
        &ctx.mesh,
        &ctx.mailbox,
        &a.msg_id,
        &entry.enc1,
        &entry.ct1,
    )
    .map_err(|_| RejectCode::K1DoesNotOpen)?;
    Ok(Accepted { accept, k1 })
}

/// The DeliveryReceipt body the device signs once check 1 passed.
pub fn delivery_receipt(accepted: &Accepted, nonce: [u8; NONCE_LEN]) -> DeliveryReceipt {
    let a = accepted.accept.body();
    DeliveryReceipt {
        msg_id: a.msg_id,
        accept: accepted.accept.oid(),
        mailbox: a.mailbox,
        wrap_hash: a.wrap_hash,
        nonce,
    }
}

/// One of this device's own DeviceCerts, by `oid`, with the KEM private
/// key of the public key it carries, of the certificate's suite. The device
/// keeps an old one at least while a delivery whose K2 grant it opened with
/// it still waits for its K3 grant (§11.4, "Which certificate a release
/// uses").
#[derive(Clone)]
pub struct OwnKem<S = KemSecretKey> {
    pub cert: Oid,
    pub secret: S,
}

impl<S> std::fmt::Debug for OwnKem<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnKem")
            .field("cert", &self.cert)
            .finish_non_exhaustive()
    }
}

/// A grant that checked: the released key, and the `oid` of the device's
/// certificate the ReleaseReceipt carries (key 23), which a K3 grant of the
/// same delivery must carry too.
pub struct Granted {
    pub key: Secret32,
    pub cert: Oid,
}

impl std::fmt::Debug for Granted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Granted")
            .field("cert", &self.cert)
            .finish_non_exhaustive()
    }
}

/// Checks a grant (§11.4 decryption step 1, §11.5 step 2) and returns the
/// released key with the certificate it was sealed to. Beyond the design's
/// checks (the nonce and `h2`/`h3`), the device also checks the
/// ReleaseReceipt that comes with the grant: signed by its home node,
/// naming `predecessor`, this message, mailbox, device and wrap hash, with
/// a `grant_hash` that is the hash of this grant; and that the grant is the
/// deterministic one for the released key. Without these, a home node could
/// hand over the right key in a grant that does not match its
/// ReleaseReceipt, and so void its user's delivery evidence unnoticed.
///
/// The KEM key is that of the DeviceCert the ReleaseReceipt carries (key
/// 23, design v1.4 rows 30 and 31): it must be one of this device's own
/// (`own`), and for K3 the one the delivery's which-2 receipt carried
/// (`k2_cert`, required for K3 and ignored for K2). A grant to an older
/// certificate of its own is no failure. Any failure is code 4.
#[allow(clippy::too_many_arguments)]
pub fn check_grant<K, S: KemSecret>(
    ctx: &DeviceContext<K>,
    own: &[OwnKem<S>],
    entry: &IncomingMail,
    delivery: &Verified<DeliveryReceipt>,
    predecessor: Oid,
    which: Which,
    g: &Grant,
    k2_cert: Option<&Oid>,
) -> Result<Granted, RejectCode> {
    let d = delivery.body();
    let fault = RejectCode::GrantMismatch;
    if g.msg_id != d.msg_id || g.mailbox != ctx.mailbox || g.which != which {
        return Err(fault);
    }
    let release = sig::verify::<ReleaseReceipt>(&g.release, &ctx.home_key, &ctx.mesh, &ctx.limits)
        .map_err(|_| fault)?;
    let r = release.body();
    let cert_oid = r.cert.oid();
    let kem = own
        .iter()
        .find(|o| o.cert == cert_oid)
        .map(|o| &o.secret)
        .ok_or(fault)?;
    if which == Which::K3 && k2_cert != Some(&cert_oid) {
        return Err(fault);
    }
    // The carried certificate is this device's: its signing key, mailbox
    // and KEM key (the `own` list names it by `oid`; this guards against a
    // list that pairs an `oid` with another key).
    let cert = r
        .cert
        .parse::<DeviceCert>(&ctx.limits)
        .map_err(|_| fault)?
        .body;
    // The certificate's suite and KEM key are the held key's (in suite 1,
    // as before: a 32-byte key is necessarily of suite 1).
    if PublicKey::from_bytes(&cert.device_pk).map(|k| k.kid()) != Ok(ctx.device)
        || cert.mailbox != ctx.mailbox
        || cert.suite != kem.suite().code()
        || cert.kem_pk.as_slice() != kem.public().key_bytes()
    {
        return Err(fault);
    }
    let sealed = mm_core::types::Sealed {
        enc: g.enc.clone(),
        ct: g.ct.clone(),
    };
    let (k, nonce) = grant::open_grant(kem, &sealed, &ctx.mesh, &ctx.device, &d.msg_id, which)
        .map_err(|_| fault)?;
    if nonce != d.nonce {
        return Err(fault);
    }
    let expected = match which {
        Which::K2 => Some(entry.h2),
        Which::K3 => entry.h3,
    };
    let got = match which {
        Which::K2 => wrap::h2(&k),
        Which::K3 => wrap::h3(&k),
    };
    if !expected.is_some_and(|h| eq32(&h, &got)) {
        return Err(fault);
    }
    let gh = grant::grant_hash(&sealed);
    let recomputed = grant::seal_grant(
        &k,
        &nonce,
        which,
        &ctx.device,
        &kem.public(),
        &ctx.mesh,
        &d.msg_id,
    )
    .map_err(|_| fault)?;
    if r.predecessor != predecessor
        || r.msg_id != d.msg_id
        || r.mailbox != ctx.mailbox
        || r.device != ctx.device
        || r.wrap_hash != d.wrap_hash
        || r.which != which
        || !eq32(&r.grant_hash, &gh)
        || recomputed != sealed
    {
        return Err(fault);
    }
    Ok(Granted {
        key: k,
        cert: cert_oid,
    })
}

/// An opened, verified message.
#[derive(Debug)]
pub struct Opened {
    pub sender: SenderInfo,
    /// The inner Message's SignedObject.
    pub message: SignedObject,
}

impl Opened {
    pub fn message_oid(&self) -> Oid {
        self.message.oid()
    }
}

/// Decrypts a message with its key halves (§11.4 decryption steps 1–3):
/// `kw` (code 5), `key_commit` (6) and the body (7).
fn decrypt<K>(
    ctx: &DeviceContext<K>,
    entry: &IncomingMail,
    accepted: &Accepted,
    k2: &[u8; 32],
    k3: Option<&[u8; 32]>,
) -> Result<SignedObject, RejectCode> {
    let msg_id = accepted.msg_id();
    if entry.k3_required && k3.is_none() {
        return Err(RejectCode::GrantMismatch);
    }
    let k3 = if entry.k3_required { k3 } else { None };
    let kwk = wrap::kw_key(&msg_id, &ctx.mailbox, &accepted.k1, k2, k3);
    let cek = wrap::open_kw(&kwk, &msg_id, &ctx.mailbox, &entry.kw)
        .map_err(|_| RejectCode::KwDoesNotOpen)?;
    body::open_body(
        &cek,
        &entry.body_salt,
        &entry.key_commit,
        &entry.sealed_body,
        &ctx.limits,
    )
    .map_err(|e| match e {
        BodyError::KeyCommit => RejectCode::KeyCommitMismatch,
        BodyError::Content(_) => RejectCode::BodyInvalid,
    })
}

/// Who sent a message that [`open_mail`] rejected, as its certificates
/// prove it: `Some` only when it decrypts and its certificates and
/// signature verify, so that only its `from` (code 8) or its recipients
/// (code 10) failed. The device shows the message as unverified, from this
/// sender, never from the Message's `from` text (design §11.4 checks 5 and
/// 7).
pub fn rejected_sender<K>(
    ctx: &DeviceContext<K>,
    entry: &IncomingMail,
    accepted: &Accepted,
    k2: &[u8; 32],
    k3: Option<&[u8; 32]>,
    dir: &dyn Directory,
) -> Option<SenderInfo> {
    let sm = decrypt(ctx, entry, accepted, k2, k3).ok()?;
    let envelope_hlc = accepted.accept.body().envelope_hlc;
    trust::verify_signer(&sm, &ctx.mesh, envelope_hlc, dir, &ctx.limits).ok()
}

/// Decrypts and checks a message with its key halves (§11.4 decryption
/// steps 1–5): `kw` (code 5), `key_commit` (6), the body (7), the sender
/// (7, 8, 9), `from` (8) and that this user is a recipient (10): some
/// entry of `to`, `cc` or `bcc` names this user's home node, this mailbox
/// and a UIK that counts for it at the envelope's time, the previous UIK
/// within its overlap included (§12.7), the rule the evidence checker
/// applies too.
pub fn open_mail<K>(
    ctx: &DeviceContext<K>,
    entry: &IncomingMail,
    accepted: &Accepted,
    k2: &[u8; 32],
    k3: Option<&[u8; 32]>,
    dir: &dyn Directory,
) -> Result<Opened, RejectCode> {
    let sm = decrypt(ctx, entry, accepted, k2, k3)?;
    let envelope_hlc = accepted.accept.body().envelope_hlc;
    let sender = trust::verify_sender(&sm, &ctx.mesh, envelope_hlc, dir, &ctx.limits).map_err(
        |f| match f {
            SenderFault::Format => RejectCode::BodyInvalid,
            SenderFault::Certificates => RejectCode::SenderCertInvalid,
            SenderFault::Signature => RejectCode::BadSignature,
        },
    )?;
    let m = sender.message.body();
    let home = ctx.home();
    if !m.all_recipients().any(|r| {
        r.mailbox == ctx.mailbox
            && r.node == home
            && dir.uik_current(&home, &ctx.mailbox, &r.uik, envelope_hlc)
    }) {
        return Err(RejectCode::NotAddressed);
    }
    Ok(Opened {
        sender,
        message: sm,
    })
}
