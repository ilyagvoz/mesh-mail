//! The HPKE `info` strings of design v1.4 §4.3, and the other domain labels of
//! §11. `‖` in the design is plain concatenation; ids are raw bytes and
//! epochs are `u32` big-endian.

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId};
use mm_core::types::Which;

use crate::error::CryptoError;

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// An epoch as the `u32_be` the `info` strings carry.
pub fn epoch32(epoch: u64) -> Result<[u8; 4], CryptoError> {
    u32::try_from(epoch)
        .map(u32::to_be_bytes)
        .map_err(|_| CryptoError::Invalid("epoch does not fit in 32 bits"))
}

/// Wrap of K1 to a recipient MEK, and the sender's self copy (§11.3).
pub fn wrap1(mesh: &MeshId, mailbox: &MailboxId, msg_id: &MessageId) -> Vec<u8> {
    cat(&[b"MM1-WRAP1", &mesh.0, &mailbox.0, &msg_id.0])
}

/// Recipient list sealed to the destination node's release key (§11.3).
pub fn rcpts(
    mesh: &MeshId,
    dest: &NodeId,
    msg_id: &MessageId,
    release_epoch: u64,
) -> Result<Vec<u8>, CryptoError> {
    Ok(cat(&[
        b"MM1-RCPTS",
        &mesh.0,
        &dest.0,
        &msg_id.0,
        &epoch32(release_epoch)?,
    ]))
}

/// Receipt-envelope items sealed to the destination node's release key
/// (design v1.4 §11.7).
pub fn rcptenv(mesh: &MeshId, dest: &NodeId, release_epoch: u64) -> Result<Vec<u8>, CryptoError> {
    Ok(cat(&[
        b"MM1-RCPTENV",
        &mesh.0,
        &dest.0,
        &epoch32(release_epoch)?,
    ]))
}

/// Release grant of K2 or K3 to a device (§11.4).
pub fn grant(mesh: &MeshId, device: &Kid, msg_id: &MessageId, which: Which) -> Vec<u8> {
    cat(&[b"MM1-GRANT", &mesh.0, &device.0, &msg_id.0, &[which as u8]])
}

/// The label of a grant's derived ephemeral key (§11.4). Not an HPKE
/// `info`: it is the HKDF `info` of `ikmG`.
pub fn grant_eph(device: &Kid, msg_id: &MessageId, which: Which) -> Vec<u8> {
    cat(&[b"MM1-GRANT-EPH", &device.0, &msg_id.0, &[which as u8]])
}

/// A mailbox private key shared with another device (§12.5).
pub fn kshare(mesh: &MeshId, device: &Kid, epoch: u64) -> Result<Vec<u8>, CryptoError> {
    Ok(cat(&[b"MM1-KSHARE", &mesh.0, &device.0, &epoch32(epoch)?]))
}

/// Read-receipt capsule sealed to the sender's MEK (§11.5).
pub fn rcpt(mesh: &MeshId, sender_mailbox: &MailboxId, msg_id: &MessageId) -> Vec<u8> {
    cat(&[b"MM1-RCPT", &mesh.0, &sender_mailbox.0, &msg_id.0])
}

/// Sync operation or snapshot key sealed to the user's own mailbox (§12.4).
pub fn op(mesh: &MeshId, mailbox: &MailboxId, epoch: u64) -> Result<Vec<u8>, CryptoError> {
    Ok(cat(&[b"MM1-OP", &mesh.0, &mailbox.0, &epoch32(epoch)?]))
}

/// Bundle file key sealed to the target node's bundle key (§14.5).
pub fn bundle(mesh: &MeshId, target: &NodeId) -> Vec<u8> {
    cat(&[b"MM1-BUNDLE", &mesh.0, &target.0])
}

/// Device linking (§12.6).
pub fn link(mesh: &MeshId, new_device: &Kid) -> Vec<u8> {
    cat(&[b"MM1-LINK", &mesh.0, &new_device.0])
}

/// Session authentication (§8.3).
pub fn auth(mesh: &MeshId, responder: &NodeId, kem_epoch: u64) -> Result<Vec<u8>, CryptoError> {
    Ok(cat(&[
        b"MM1-AUTH",
        &mesh.0,
        &responder.0,
        &epoch32(kem_epoch)?,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts() {
        let mesh = MeshId([1; 32]);
        let mb = MailboxId([2; 16]);
        let mid = MessageId([3; 32]);
        let kid = Kid([4; 32]);
        let w = wrap1(&mesh, &mb, &mid);
        assert_eq!(w.len(), 9 + 32 + 16 + 32);
        assert!(w.starts_with(b"MM1-WRAP1"));
        let r = rcpts(&mesh, &kid, &mid, 0x0102_0304).unwrap();
        assert_eq!(&r[r.len() - 4..], &[1, 2, 3, 4]);
        assert_eq!(grant(&mesh, &kid, &mid, Which::K3).last(), Some(&3));
        assert_eq!(grant_eph(&kid, &mid, Which::K2).last(), Some(&2));
        assert!(rcpts(&mesh, &kid, &mid, 1 << 32).is_err());
        let e = rcptenv(&mesh, &kid, 7).unwrap();
        assert_eq!(e.len(), 11 + 32 + 32 + 4);
        assert!(e.starts_with(b"MM1-RCPTENV"));
        assert_eq!(&e[e.len() - 4..], &[0, 0, 0, 7]);
        assert!(rcptenv(&mesh, &kid, 1 << 32).is_err());
    }
}
