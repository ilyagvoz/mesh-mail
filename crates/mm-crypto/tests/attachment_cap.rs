//! Design v1.4 row 29: at most `max_attachments` (Charter parameter 48,
//! 128) attachment references per message, the body's own
//! `message/x-mm1-body` included. The sender's crate refuses more before
//! sealing and before it submits, the origin refuses more (status 3), and
//! the Charter bound on the parameter keeps every Envelope of such a
//! message within `max_envelope_bytes` once the body goes as
//! `message/x-mm1-body`.

use crate::common;

use common::*;
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::{
    AttachmentInfo, AttachmentRef, Message, ReceiptRequest, Sealed, SubmissionDest, Submit,
};
use mm_core::{Kid, MessageId};
use mm_crypto::seal::{self, OwnMailbox, SealOptions, SealedMessage, TOO_MANY_ATTACHMENTS};
use mm_crypto::{CryptoError, SecureRng, node};

const A: usize = 0;
const B: usize = 1;

fn plain() -> ReceiptRequest {
    ReceiptRequest {
        read: false,
        certified_read: false,
    }
}

fn infos(rng: &mut impl SecureRng, n: usize) -> Vec<AttachmentInfo> {
    (0..n)
        .map(|_| AttachmentInfo {
            root: rng.bytes(),
            count: 1,
            chunk_size: 65_536,
            total: 1_000,
        })
        .collect()
}

fn seal(w: &mut World, sm: &SignedObject) -> Result<SealedMessage, CryptoError> {
    let (mesh, limits) = (w.mesh, w.limits);
    let recipients = [w.recipient(B)];
    let dests = w.destinations();
    let own = OwnMailbox {
        mailbox: w.users[A].mailbox,
        mek: w.users[A].mek.public(),
    };
    seal::seal_message(
        &mut w.rng,
        &mesh,
        sm,
        &recipients,
        &dests,
        &own,
        SealOptions::default(),
        &limits,
    )
}

/// A short message to B, sealed: its body is inline and small.
fn sealed_short(w: &mut World) -> SealedMessage {
    let sm = w.compose(A, &[B], "row 29", plain());
    seal(w, &sm).unwrap()
}

/// The sender's crate refuses a Submit with more than `max_attachments`
/// references, though the message is within `max_submit_refs` and every
/// Envelope would fit: the client asks the user to split the message.
/// At the cap it goes.
#[test]
fn the_client_refuses_more_than_max_attachments() {
    let mut w = World::new(2901, 3, 1);
    let limits = w.limits;
    assert_eq!(limits.max_attachments, 128);
    let sealed = sealed_short(&mut w);
    let ttl = T0_MS + DAY_MS;

    let at_cap = infos(&mut w.rng, limits.max_attachments);
    assert!(seal::submit_for(&sealed, &at_cap, 1, ttl, &limits).is_ok());

    let over = infos(&mut w.rng, limits.max_attachments + 1);
    assert!(sealed.dests.len() + over.len() <= limits.max_submit_refs);
    assert_eq!(
        seal::submit_for(&sealed, &over, 1, ttl, &limits).err(),
        Some(CryptoError::TooLarge(TOO_MANY_ATTACHMENTS))
    );
    // Not for the Envelope's size: a client with no cap would build it.
    let uncapped = Limits {
        max_attachments: limits.max_submit_refs,
        ..limits
    };
    assert!(seal::submit_for(&sealed, &over, 1, ttl, &uncapped).is_ok());
}

/// A client that skipped its check: the origin refuses the Submission
/// with more than `max_attachments` references (status 3, as for
/// `max_submit_refs`), though every Envelope of it would fit. At the cap
/// it is accepted.
#[test]
fn the_origin_refuses_more_than_max_attachments() {
    let mut w = World::new(2902, 3, 1);
    let limits = w.limits;
    let uncapped = Limits {
        max_attachments: limits.max_submit_refs,
        ..limits
    };
    let sealed = sealed_short(&mut w);
    let ttl = T0_MS + DAY_MS;
    let submission_of = |w: &World, atts: &[AttachmentInfo]| {
        let submit = seal::submit_for(&sealed, atts, 1, ttl, &uncapped).unwrap();
        let signed = w.sign_device(&w.users[A].devices[0], submit.clone());
        let submission = seal::submission(signed, &sealed, atts.to_vec(), 1, ttl, &limits).unwrap();
        (submission, submit)
    };

    let over = infos(&mut w.rng, limits.max_attachments + 1);
    let (submission, submit) = submission_of(&w, &over);
    assert_eq!(
        node::check_submission(&submission, &submit, &sealed.dests, &limits),
        Err(CryptoError::TooLarge("attachments over max_attachments"))
    );
    assert!(node::check_submission(&submission, &submit, &sealed.dests, &uncapped).is_ok());

    let at_cap = infos(&mut w.rng, limits.max_attachments);
    let (submission, submit) = submission_of(&w, &at_cap);
    assert!(node::check_submission(&submission, &submit, &sealed.dests, &limits).is_ok());
}

/// The sender's crate refuses a Message with more than `max_attachments`
/// references before it seals it, as the design's client order asks; at
/// the cap it seals.
#[test]
fn the_sealer_refuses_a_message_with_more_than_max_attachments() {
    let mut w = World::new(2903, 3, 1);
    let limits = w.limits;
    let sm0 = w.compose(A, &[B], "many files", plain());
    let with_refs = |w: &World, n: usize| {
        let mut msg = sm0.parse::<Message>(&w.limits).unwrap().body;
        msg.attachments = (0..n)
            .map(|i| AttachmentRef {
                name: format!("f{i}.txt"),
                mime: "text/plain".to_owned(),
                size: 100,
                key: [1; 32],
                nonce_prefix: [2; 7],
                chunk_size: 64 * 1024,
                count: 1,
                root: [i as u8; 32],
                compressed: false,
            })
            .collect();
        w.sign_device(&w.users[A].devices[0], msg)
    };
    let over = with_refs(&w, limits.max_attachments + 1);
    assert_eq!(
        seal::check_own_message(&over, &w.mesh, &limits),
        Err(CryptoError::TooLarge(TOO_MANY_ATTACHMENTS))
    );
    assert_eq!(
        seal(&mut w, &over).err(),
        Some(CryptoError::TooLarge(TOO_MANY_ATTACHMENTS))
    );
    let at_cap = with_refs(&w, limits.max_attachments);
    assert!(seal(&mut w, &at_cap).is_ok());
}

/// The largest signed Envelope with `n` of the widest attachment references
/// a message within `max_message_bytes` can carry, a sealed body of `body`
/// bytes and one sealed list of `enc` + `ct` bytes, every other field at
/// its widest.
fn widest_envelope(
    max_message_bytes: usize,
    body: usize,
    enc: usize,
    ct: usize,
    n: usize,
) -> usize {
    let submit = Submit {
        msg_id: MessageId([1; 32]),
        dests: vec![Kid([2; 32])],
        rcpt_count: u64::MAX,
        rcpt_digest: [3; 32],
        size: u64::MAX,
        attachments: vec![[7; 32]; n],
        prio: u8::MAX,
        ttl: u64::MAX,
        lists: [4; 32],
    };
    let dest = SubmissionDest {
        node: Kid([2; 32]),
        release_epoch: u64::MAX,
        suite: u64::MAX,
        rcpts_sealed: Sealed {
            enc: vec![5; enc],
            ct: vec![6; ct],
        },
        wraps: [8; 32],
        wrap_hashes: vec![[9; 32]],
    };
    // Each field at the widest the sender's and origin's checks let
    // through: `total` up to `max_message_bytes`, `count` up to one chunk
    // per 16 KiB and tag of it (and 2^32 − 1), `chunk_size` up to 1 MiB.
    let total = max_message_bytes as u64;
    let att = AttachmentInfo {
        root: [7; 32],
        count: (total / (16 * 1024 + 16) + 1).min(u64::from(u32::MAX)),
        chunk_size: 1 << 20,
        total,
    };
    node::envelope_size_bound(
        &submit,
        &[1; 32],
        &[2; 32],
        &vec![0; body],
        &[dest],
        &vec![att; n],
    )
    .unwrap()
}

/// The Charter bound of row 29 (400 + the widest reference ×
/// `max_attachments` + `max_rcpts_sealed` + `min_padded_body` + 16) is at
/// least the largest Envelope the origin builds with that many references,
/// the body sent as `message/x-mm1-body` (a stub of `min_padded_body` +
/// 16) and a sealed list up to `max_rcpts_sealed`, in either suite, also
/// where the Charter raises `max_message_bytes` and so widens the
/// references. So a Charter that passes the bound always lets the body's
/// move make the Envelope fit, and at the defaults 128 references leave
/// about 2 KB to spare.
#[test]
fn the_charter_bound_covers_the_widest_envelope() {
    let shapes = [
        (1024usize, 4096usize),
        (1024, 6240),
        (2048, 4096),
        (3168, 4096),
    ];
    for max_message_bytes in [25usize << 20, 1 << 32, 1 << 40, usize::MAX] {
        for (min_padded_body, max_rcpts_sealed) in shapes {
            let stub = min_padded_body + 16;
            for n in [0usize, 1, 64, 128, 169] {
                let limits = Limits {
                    max_message_bytes,
                    min_padded_body,
                    max_rcpts_sealed,
                    max_attachments: n,
                    ..Limits::default()
                };
                let floor = limits.envelope_floor().unwrap();
                // Suite 1 (`enc` 32 bytes) and suite 2 (1120), the list at
                // the largest size and at the smallest padded one, where it
                // fits.
                for enc in [32usize, 1120] {
                    for ct in [max_rcpts_sealed - enc, min_padded_body + 16] {
                        if enc + ct > max_rcpts_sealed {
                            continue;
                        }
                        let size = widest_envelope(max_message_bytes, stub, enc, ct, n);
                        assert!(
                            size <= floor,
                            "message {max_message_bytes}, body {stub}, list {enc} + {ct}, \
                             {n} refs: {size} > {floor}"
                        );
                    }
                }
            }
        }
    }
    let d = Limits::default();
    let at_defaults = widest_envelope(
        d.max_message_bytes,
        d.min_padded_body + 16,
        1120,
        d.max_rcpts_sealed - 1120,
        d.max_attachments,
    );
    assert!(at_defaults + 2_000 <= d.max_envelope_bytes, "{at_defaults}");
}
