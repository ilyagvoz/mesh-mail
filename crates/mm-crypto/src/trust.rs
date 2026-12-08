//! What a device or verifier must know about the mesh to judge a signer,
//! and the certificate checks built on it (design v1.4 §6.6, §6.8, §11.4
//! checks 4 and 5, §12.7).
//!
//! The [`Directory`] trait is the seam for the admission task: the allied
//! rule over Charters, NodeCerts, endorsements and FROST-signed root
//! statements, revocations and the UserCert chain all sit behind it. This
//! crate supplies only [`StaticDirectory`], an in-memory table for tests
//! and tools.

use std::collections::HashMap;

use mm_core::ids::{Kid, MailboxId, MeshId, NodeId};
use mm_core::object::{ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{DeviceCert, KeyBundle, Message, NodeKeys, UserCert, parse_address};

use crate::error::CryptoError;
use crate::kem::AnyKemPublicKey;
use crate::sig::{self, PublicKey, Verified};
use crate::suite::Suite;

/// The milliseconds part of an HLC (48-bit ms ‖ 16-bit counter, §13.1).
pub fn hlc_ms(hlc: u64) -> u64 {
    hlc >> 16
}

/// Mesh knowledge needed to judge signers at a point in time.
pub trait Directory {
    /// The signing key of `node` if it was an allied node at `hlc` (§6.6).
    fn allied_node_key(&self, node: &NodeId, hlc: u64) -> Option<PublicKey>;

    /// Whether `uik` was the current UIK of the mailbox `mailbox` of home
    /// node `home` at `hlc`, or the previous one within its overlap (§12.7).
    /// Mailbox ids are unique only per node, so the rule is keyed by both
    /// (design v1.3 row 7e).
    fn uik_current(&self, home: &NodeId, mailbox: &MailboxId, uik: &Kid, hlc: u64) -> bool;

    /// Whether `uik` counts for the mailbox at some HLC in `[from, to]`,
    /// by the rule of [`Directory::uik_current`]. A directory that cannot
    /// tell answers `true`, so that a certificate is never ruled out by its
    /// UIK on a guess (the span of design v1.4 row 32).
    fn uik_current_within(
        &self,
        home: &NodeId,
        mailbox: &MailboxId,
        uik: &Kid,
        from: u64,
        to: u64,
    ) -> bool {
        let _ = (home, mailbox, uik, from, to);
        true
    }

    /// Whether `name` is the name in a NodeCert of `node` valid at `at_ms`
    /// (§11.4 check 5; design v1.4 row 7).
    fn node_name_valid(&self, node: &NodeId, name: &str, at_ms: u64) -> bool;

    /// Whether `kid` (a device key, UIK or key bundle) was revoked with
    /// effect before `hlc`, counting only revocations whose time is before
    /// `hlc` (§6.8).
    fn revoked_before(&self, kid: &Kid, hlc: u64) -> bool;

    /// Tolerance for certificate validity windows, in ms; `None` when the
    /// clock is unsynced and `not_after` is not enforced (§13.3).
    fn cert_tolerance_ms(&self) -> Option<u64> {
        Some(3_600_000)
    }
}

/// A key with the HLC range `[from, until)` it is current for.
type Spans = Vec<(Kid, u64, u64)>;

/// An in-memory [`Directory`].
#[derive(Clone, Debug, Default)]
pub struct StaticDirectory {
    nodes: HashMap<NodeId, (PublicKey, u64, u64)>,
    /// Keyed by (home node, mailbox): mailbox ids are unique only per node.
    uiks: HashMap<(NodeId, MailboxId), Spans>,
    names: HashMap<NodeId, Vec<(String, u64, u64)>>,
    revoked: HashMap<Kid, u64>,
    tolerance: Option<u64>,
}

impl StaticDirectory {
    pub fn new() -> Self {
        Self {
            tolerance: Some(3_600_000),
            ..Self::default()
        }
    }

    /// `key`'s node is allied for HLCs in `[from, until)`.
    pub fn ally(&mut self, key: PublicKey, from: u64, until: u64) -> &mut Self {
        self.nodes.insert(key.kid(), (key, from, until));
        self
    }

    /// `uik` is current for `mailbox` of home node `home` for HLCs in
    /// `[from, until)`.
    pub fn set_uik(
        &mut self,
        home: NodeId,
        mailbox: MailboxId,
        uik: Kid,
        from: u64,
        until: u64,
    ) -> &mut Self {
        self.uiks
            .entry((home, mailbox))
            .or_default()
            .push((uik, from, until));
        self
    }

    /// `node` holds a NodeCert naming it `name`, valid for milliseconds in
    /// `[from_ms, until_ms)`.
    pub fn name_node(
        &mut self,
        node: NodeId,
        name: &str,
        from_ms: u64,
        until_ms: u64,
    ) -> &mut Self {
        self.names
            .entry(node)
            .or_default()
            .push((name.to_owned(), from_ms, until_ms));
        self
    }

    /// `kid` is revoked from `at` on.
    pub fn revoke(&mut self, kid: Kid, at: u64) -> &mut Self {
        self.revoked.insert(kid, at);
        self
    }

    pub fn set_tolerance(&mut self, tolerance: Option<u64>) -> &mut Self {
        self.tolerance = tolerance;
        self
    }
}

impl Directory for StaticDirectory {
    fn allied_node_key(&self, node: &NodeId, hlc: u64) -> Option<PublicKey> {
        self.nodes
            .get(node)
            .filter(|(_, from, until)| (*from..*until).contains(&hlc))
            .map(|(key, _, _)| *key)
    }

    fn uik_current(&self, home: &NodeId, mailbox: &MailboxId, uik: &Kid, hlc: u64) -> bool {
        self.uiks.get(&(*home, *mailbox)).is_some_and(|v| {
            v.iter()
                .any(|(k, from, until)| k == uik && (*from..*until).contains(&hlc))
        })
    }

    fn uik_current_within(
        &self,
        home: &NodeId,
        mailbox: &MailboxId,
        uik: &Kid,
        from: u64,
        to: u64,
    ) -> bool {
        self.uiks.get(&(*home, *mailbox)).is_some_and(|v| {
            v.iter()
                .any(|(k, start, until)| k == uik && *start <= to && from < *until)
        })
    }

    fn node_name_valid(&self, node: &NodeId, name: &str, at_ms: u64) -> bool {
        self.names.get(node).is_some_and(|v| {
            v.iter()
                .any(|(n, from, until)| n == name && (*from..*until).contains(&at_ms))
        })
    }

    fn revoked_before(&self, kid: &Kid, hlc: u64) -> bool {
        self.revoked.get(kid).is_some_and(|at| *at < hlc)
    }

    fn cert_tolerance_ms(&self) -> Option<u64> {
        self.tolerance
    }
}

/// A UserCert whose home-node signature checked.
#[derive(Clone, Debug)]
pub struct UserIdentity {
    pub cert: Verified<UserCert>,
    pub uik: PublicKey,
    /// The home node that signed the certificate.
    pub home: NodeId,
}

impl UserIdentity {
    pub fn mailbox(&self) -> MailboxId {
        self.cert.body().mailbox
    }

    pub fn uik_kid(&self) -> Kid {
        self.uik.kid()
    }
}

/// Checks a UserCert: signed by a node that was allied at its `hlc`, with a
/// valid UIK.
pub fn verify_user_cert(
    obj: &SignedObject,
    mesh: &MeshId,
    dir: &dyn Directory,
    limits: &Limits,
) -> Result<UserIdentity, CryptoError> {
    let header = obj.header(limits)?;
    let key = dir
        .allied_node_key(&header.signer, header.hlc)
        .ok_or(CryptoError::Invalid(
            "UserCert signer is not an allied node",
        ))?;
    let cert = sig::verify::<UserCert>(obj, &key, mesh, limits)?;
    let uik = PublicKey::from_bytes(&cert.body().uik_pk)?;
    Ok(UserIdentity {
        home: header.signer,
        uik,
        cert,
    })
}

/// A DeviceCert whose UIK signature checked.
#[derive(Clone, Debug)]
pub struct DeviceIdentity {
    pub cert: Verified<DeviceCert>,
    pub key: PublicKey,
    /// The device's KEM key, when its suite (DeviceCert key 23) is one this
    /// build can seal to; `None` otherwise (a suite-2 key in a build
    /// without suite 2). A grant to it cannot then be recomputed here.
    pub kem: Option<AnyKemPublicKey>,
}

impl DeviceIdentity {
    pub fn kid(&self) -> Kid {
        self.key.kid()
    }

    pub fn mailbox(&self) -> MailboxId {
        self.cert.body().mailbox
    }
}

/// Checks a DeviceCert under the UIK of `user`, for the same mailbox. A
/// KEM key of a suite this build can seal to must be one that may be
/// published: in suite 2, an X-Wing key whose ML-KEM part is canonical and
/// whose X25519 part is not of small order (the Architect's look at pull
/// request #15); in suite 1, a 32-byte X25519 key not of small order
/// (design v1.4 row 34 (c)). Else [`CryptoError::BadPublicKey`].
pub fn verify_device_cert(
    obj: &SignedObject,
    user: &UserIdentity,
    mesh: &MeshId,
    limits: &Limits,
) -> Result<DeviceIdentity, CryptoError> {
    let cert = sig::verify::<DeviceCert>(obj, &user.uik, mesh, limits)?;
    if cert.body().mailbox != user.mailbox() {
        return Err(CryptoError::Mismatch("DeviceCert mailbox"));
    }
    let key = PublicKey::from_bytes(&cert.body().device_pk)?;
    let body = cert.body();
    let kem = match Suite::from_code(body.suite) {
        Ok(suite) if suite.require_usable().is_ok() => {
            Some(AnyKemPublicKey::from_suite_bytes(body.suite, &body.kem_pk)?)
        }
        _ => None,
    };
    Ok(DeviceIdentity { cert, key, kem })
}

/// Checks a KeyBundle under the UIK of `user`. A MEK of a suite this build
/// can seal to must be one that may be published (see
/// [`verify_device_cert`]): a suite-1 X25519 key of small order is refused
/// as a suite-2 key that cannot be sealed to is (design v1.4 row 34 (c)), so
/// that no outbox waits on a key no sender can seal to. The suites this
/// build lacks are checked as before.
pub fn verify_key_bundle(
    obj: &SignedObject,
    user: &UserIdentity,
    mesh: &MeshId,
    limits: &Limits,
) -> Result<Verified<KeyBundle>, CryptoError> {
    let kb = sig::verify::<KeyBundle>(obj, &user.uik, mesh, limits)?;
    let body = kb.body();
    if let Ok(suite) = Suite::from_code(body.suite)
        && suite.require_usable().is_ok()
    {
        AnyKemPublicKey::from_suite_bytes(body.suite, &body.mek_pk)?;
    }
    Ok(kb)
}

/// Checks a NodeKeys record under its node's signing key `node_key`. A
/// release key of a suite this build can seal to must be one that may be
/// published (see [`verify_device_cert`]): in suite 2, an X-Wing key whose
/// ML-KEM part is canonical and whose X25519 part is not of small order; in
/// suite 1, a 32-byte X25519 key not of small order (design v1.4 row 34
/// (c)). Else [`CryptoError::BadPublicKey`], so that no sender holds a
/// release key it cannot seal a recipient list to. The suites this build
/// lacks are checked as before; [`node_release_key`] then refuses them.
pub fn verify_node_keys(
    obj: &SignedObject,
    node_key: &PublicKey,
    mesh: &MeshId,
    limits: &Limits,
) -> Result<Verified<NodeKeys>, CryptoError> {
    let nk = sig::verify::<NodeKeys>(obj, node_key, mesh, limits)?;
    let body = nk.body();
    if let Ok(suite) = Suite::from_code(body.suite)
        && suite.require_usable().is_ok()
    {
        AnyKemPublicKey::from_suite_bytes(body.suite, &body.release_pk)?;
    }
    Ok(nk)
}

/// The release key a NodeKeys record names, read in the record's own suite
/// (key 17), never in another: a key of a suite this build lacks is
/// [`CryptoError::SuiteUnsupported`], and one that may not be published is
/// [`CryptoError::BadPublicKey`] (design v1.4 row 34 (c)).
pub fn node_release_key(nk: &NodeKeys) -> Result<AnyKemPublicKey, CryptoError> {
    AnyKemPublicKey::from_suite_bytes(nk.suite, &nk.release_pk)
}

/// Whether a device of `user` could sign at `hlc`: the UIK was current for
/// the mailbox, neither the device nor the UIK was revoked before `hlc`, and
/// `hlc` is inside the DeviceCert's validity window (with the directory's
/// tolerance; `not_after` is skipped when unsynced).
pub fn device_valid_at(
    device: &DeviceIdentity,
    user: &UserIdentity,
    hlc: u64,
    dir: &dyn Directory,
) -> Result<(), CryptoError> {
    if !dir.uik_current(&user.home, &user.mailbox(), &user.uik_kid(), hlc) {
        return Err(CryptoError::Invalid("UIK is not current for the mailbox"));
    }
    if dir.revoked_before(&device.kid(), hlc) || dir.revoked_before(&user.uik_kid(), hlc) {
        return Err(CryptoError::Invalid("key revoked"));
    }
    let ms = hlc_ms(hlc);
    let body = device.cert.body();
    match dir.cert_tolerance_ms() {
        Some(tol) => {
            if ms.saturating_add(tol) < body.not_before || ms > body.not_after.saturating_add(tol) {
                return Err(CryptoError::Invalid("DeviceCert not valid at that time"));
            }
        }
        None => {
            if ms < body.not_before {
                return Err(CryptoError::Invalid("DeviceCert not yet valid"));
            }
        }
    }
    Ok(())
}

/// The sender of an opened Message, checked (§11.4 device check 4).
#[derive(Clone, Debug)]
pub struct SenderInfo {
    pub message: Verified<Message>,
    pub user: UserIdentity,
    pub device: DeviceIdentity,
}

/// Which sender check failed, as the reject code the device would send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderFault {
    /// Not a type-48 SignedObject of this mesh (code 7).
    Format,
    /// Certificates, current UIK, revocation, or `from` (code 8).
    Certificates,
    /// The Message signature (code 9).
    Signature,
}

/// Checks a decrypted Message the way a recipient device does (§11.4 check
/// 4 and the first half of check 5): type and mesh, the embedded UserCert
/// and DeviceCert, the current-UIK and revocation rules at the envelope's
/// `hlc`, the strict signature, then `from`: its `uik` and `mailbox` are the
/// UserCert's, its `node` the UserCert's signer, and its `addr` exactly the
/// UserCert's `local`, "@", and the name in a NodeCert of that node valid
/// at the envelope's `hlc` or at the Message's `date` (design v1.4 row 7).
pub fn verify_sender(
    sm: &SignedObject,
    mesh: &MeshId,
    envelope_hlc: u64,
    dir: &dyn Directory,
    limits: &Limits,
) -> Result<SenderInfo, SenderFault> {
    let sender = verify_signer(sm, mesh, envelope_hlc, dir, limits)?;
    let m = sender.message.body();
    let from = &m.from;
    let user = &sender.user;
    let addr_ok = parse_address(&from.addr).is_some_and(|(local, name)| {
        local == user.cert.body().local
            && (dir.node_name_valid(&user.home, name, hlc_ms(envelope_hlc))
                || dir.node_name_valid(&user.home, name, m.date))
    });
    if from.uik != user.uik_kid()
        || from.mailbox != user.mailbox()
        || from.node != user.home
        || !addr_ok
    {
        return Err(SenderFault::Certificates);
    }
    Ok(sender)
}

/// [`verify_sender`] without its `from` check: who signed the Message, as
/// the certificates it carries prove it. A device that rejects a message
/// for its `from` (code 8) or its recipients (code 10) shows the sender
/// from this, never from the Message's text (design §11.4 checks 5 and 7).
pub fn verify_signer(
    sm: &SignedObject,
    mesh: &MeshId,
    envelope_hlc: u64,
    dir: &dyn Directory,
    limits: &Limits,
) -> Result<SenderInfo, SenderFault> {
    if sm.t() != ObjectType::Message {
        return Err(SenderFault::Format);
    }
    let statement = sm
        .parse::<Message>(limits)
        .map_err(|_| SenderFault::Format)?;
    if statement.header.mesh != *mesh {
        return Err(SenderFault::Format);
    }
    let body = &statement.body;
    let user = verify_user_cert(&body.user_cert, mesh, dir, limits)
        .map_err(|_| SenderFault::Certificates)?;
    let device = verify_device_cert(&body.device_cert, &user, mesh, limits)
        .map_err(|_| SenderFault::Certificates)?;
    device_valid_at(&device, &user, envelope_hlc, dir).map_err(|_| SenderFault::Certificates)?;
    let message = sig::verify::<Message>(sm, &device.key, mesh, limits)
        .map_err(|_| SenderFault::Signature)?;
    Ok(SenderInfo {
        message,
        user,
        device,
    })
}
