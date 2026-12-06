//! The crypto a node does for mail (design v1.2 §11.3 origin checks,
//! §11.4 filing and release). Storage, routing and signing policy live in
//! the node; this module only computes and checks.

use mm_core::MessageId;
use mm_core::cbor;
use mm_core::ids::{self, Kid, MeshId, NodeId, Oid};
use mm_core::params::Limits;
use mm_core::types::mail::recipient_list_from;
use mm_core::types::{DeliveryReceipt, RecipientEntry, ReleaseReceipt, Sealed, Which};

use crate::error::CryptoError;
use crate::grant;
use crate::hpke;
use crate::info;
use crate::kem::{KemPublicKey, KemSecretKey};
use crate::pad;
use crate::wrap;

/// Origin check 3: `msg_id` recomputes from the body.
pub fn check_msg_id(
    body_salt: &[u8; 32],
    key_commit: &[u8; 32],
    sealed_body: &[u8],
    msg_id: &MessageId,
) -> Result<(), CryptoError> {
    if ids::msg_id(body_salt, key_commit, sealed_body) != *msg_id {
        return Err(CryptoError::Mismatch("msg_id"));
    }
    Ok(())
}

/// Opens a sealed recipient list with the release key of its epoch and
/// strips it strictly (§11.3 step 6, §11.4 step 2). Any failure is Bounce
/// reason 8.
pub fn open_recipient_list(
    release_sk: &KemSecretKey,
    mesh: &MeshId,
    dest: &NodeId,
    msg_id: &MessageId,
    release_epoch: u64,
    sealed: &Sealed,
    limits: &Limits,
) -> Result<Vec<RecipientEntry>, CryptoError> {
    if sealed.len() > limits.max_rcpts_sealed {
        return Err(CryptoError::TooLarge("sealed recipient list"));
    }
    let padded = hpke::open(
        release_sk,
        sealed,
        &info::rcpts(mesh, dest, msg_id, release_epoch)?,
        b"",
    )?;
    let list = pad::unpad(&padded)?;
    let value =
        cbor::decode(list, limits.max_rcpts_sealed).map_err(|e| CryptoError::Format(e.into()))?;
    Ok(recipient_list_from(&value, limits)?)
}

/// What the destination node stores and signs for one recipient entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filing {
    pub h2: [u8; 32],
    pub h3: Option<[u8; 32]>,
    pub wrap_hash: [u8; 32],
}

/// `h2`, `h3` and `wrap_hash` for an entry (§11.4 step 3).
pub fn file_entry(entry: &RecipientEntry) -> Result<Filing, CryptoError> {
    wrap::check_wrap_lengths(&entry.enc1, &entry.ct1)?;
    let h2 = wrap::h2(&entry.k2);
    let h3 = entry.k3.as_ref().map(wrap::h3);
    Ok(Filing {
        h2,
        h3,
        wrap_hash: wrap::wrap_hash(&entry.enc1, &entry.ct1, &entry.kw, &h2, h3.as_ref()),
    })
}

/// A release grant and its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub grant: Sealed,
    pub grant_hash: [u8; 32],
}

/// Seals the grant of an escrowed key to a device (§11.4 Release; §11.5
/// OpenRelease with `which` = 3 and the DeliveryReceipt's nonce).
pub fn release_grant(
    escrowed: &[u8; 32],
    which: Which,
    delivery: &DeliveryReceipt,
    device: &Kid,
    device_kem: &KemPublicKey,
    mesh: &MeshId,
) -> Result<Release, CryptoError> {
    let grant = grant::seal_grant(
        escrowed,
        &delivery.nonce,
        which,
        device,
        device_kem,
        mesh,
        &delivery.msg_id,
    )?;
    Ok(Release {
        grant_hash: grant::grant_hash(&grant),
        grant,
    })
}

/// The ReleaseReceipt body for a grant. `predecessor` is the DeliveryReceipt
/// for `which` = 2 and the status-2 ReadReceipt for `which` = 3.
pub fn release_receipt(
    predecessor: Oid,
    delivery: &DeliveryReceipt,
    device: Kid,
    which: Which,
    release: &Release,
) -> ReleaseReceipt {
    ReleaseReceipt {
        predecessor,
        msg_id: delivery.msg_id,
        mailbox: delivery.mailbox,
        device,
        wrap_hash: delivery.wrap_hash,
        grant_hash: release.grant_hash,
        which,
    }
}
