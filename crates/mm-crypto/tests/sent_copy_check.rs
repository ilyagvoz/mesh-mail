//! Design v1.4 rows 5 and 21 (§11.3, "Rebuilding the Envelopes"): the
//! sender's other devices hold the Sent copy and its key-9 list, which the
//! origin writes and nobody signs. Before rebuilding the Envelopes from
//! them, a device checks both against the Submit its user's sealing device
//! signed; any change the origin made shows as a mismatch.

mod common;

use common::*;
use mm_core::types::{AttachmentInfo, ReceiptRequest};
use mm_crypto::seal::{self, OwnMailbox, SealOptions, SealedMessage};
use mm_crypto::{CryptoError, node};

const A: usize = 0;
const B: usize = 1;
const C: usize = 2;

/// A message from A to B and C (two destinations, one list each), sealed,
/// with one attachment, and the Submit A's device signs for it.
fn sealed(w: &mut World) -> (SealedMessage, Vec<AttachmentInfo>, mm_core::types::Submit) {
    let sm = w.compose(
        A,
        &[B, C],
        "rows 5 and 21",
        ReceiptRequest {
            read: false,
            certified_read: false,
        },
    );
    let (mesh, limits) = (w.mesh, w.limits);
    let recipients = [w.recipient(B), w.recipient(C)];
    let dests = w.destinations();
    let own = OwnMailbox {
        mailbox: w.users[A].mailbox,
        mek: w.users[A].mek.public(),
    };
    let sealed = seal::seal_message(
        &mut w.rng,
        &mesh,
        &sm,
        &recipients,
        &dests,
        &own,
        SealOptions::default(),
        &limits,
    )
    .unwrap();
    let atts = vec![AttachmentInfo {
        root: [7; 32],
        count: 1,
        chunk_size: 65_536,
        total: 1_000,
    }];
    let submit = seal::submit_for(&sealed, &atts, 1, T0_MS + DAY_MS, &limits).unwrap();
    (sealed, atts, submit)
}

fn check(
    s: &SealedMessage,
    atts: &[AttachmentInfo],
    submit: &mm_core::types::Submit,
    dests: &[mm_core::types::SubmissionDest],
) -> Result<(), CryptoError> {
    node::check_sent_copy(
        submit,
        &s.body.body_salt,
        &s.body.key_commit,
        &s.body.sealed_body,
        atts,
        dests,
    )
}

#[test]
fn an_honest_sent_copy_and_key_9_agree_with_the_submit() {
    let mut w = World::new(501, 3, 1);
    let (s, atts, submit) = sealed(&mut w);
    assert!(s.dests.len() >= 2);
    assert_eq!(check(&s, &atts, &submit, &s.dests), Ok(()));
}

/// Row 5: a list the origin swapped (sealed anew, with `wraps` and
/// `wrap_hashes` recomputed to match) no longer gives the Submit's `lists`.
#[test]
fn a_swapped_list_does_not_give_the_submits_lists() {
    let mut w = World::new(502, 3, 1);
    let (s, atts, submit) = sealed(&mut w);
    let (mesh, limits) = (w.mesh, w.limits);
    let dest = w
        .destinations()
        .into_iter()
        .find(|d| d.node == s.dests[1].node)
        .unwrap();
    let entry = seal::recipient_entry(
        &[9; 32],
        &[8; 32],
        false,
        &mesh,
        &submit.msg_id,
        &w.recipient(C),
    )
    .unwrap();
    let swapped =
        seal::submission_dest(&mut w.rng, &mesh, &dest, &submit.msg_id, &[entry], &limits)
            .unwrap();
    let mut dests = s.dests.clone();
    dests[1] = swapped;
    assert_eq!(
        check(&s, &atts, &submit, &dests),
        Err(CryptoError::Mismatch(
            "the Sent copy's lists do not give the Submit's lists"
        ))
    );
}

/// Each other field the Submit commits to: a mismatch fails the check.
#[test]
fn every_field_the_submit_commits_to_is_checked() {
    let mut w = World::new(503, 3, 1);
    let (s, atts, submit) = sealed(&mut w);

    // A list's wraps that does not recompute from its wrap hashes.
    let mut d = s.dests.clone();
    d[0].wraps[0] ^= 1;
    assert!(check(&s, &atts, &submit, &d).is_err());

    // Unsorted (or repeated) wrap hashes.
    let mut d = s.dests.clone();
    let h = d[0].wrap_hashes[0];
    d[0].wrap_hashes.push(h);
    assert!(check(&s, &atts, &submit, &d).is_err());

    // The lists in another order: destinations no longer match key 17.
    let mut d = s.dests.clone();
    d.swap(0, 1);
    assert_eq!(
        check(&s, &atts, &submit, &d),
        Err(CryptoError::Mismatch(
            "the Sent copy's lists are not for the Submit's destinations in order"
        ))
    );

    // A list left out.
    assert!(check(&s, &atts, &submit, &s.dests[..1]).is_err());

    // Row 21: another attachment root, another total, another body.
    let mut a = atts.clone();
    a[0].root[0] ^= 1;
    assert_eq!(
        check(&s, &a, &submit, &s.dests),
        Err(CryptoError::Mismatch(
            "the Sent copy's attachment roots are not the Submit's"
        ))
    );
    let mut a = atts.clone();
    a[0].total += 1;
    assert_eq!(
        check(&s, &a, &submit, &s.dests),
        Err(CryptoError::Mismatch(
            "the Sent copy's sealed body and attachments do not sum to the Submit's size"
        ))
    );
    assert!(check(&s, &[], &submit, &s.dests).is_err());
    let mut body = s.body.sealed_body.clone();
    body[0] ^= 1;
    assert_eq!(
        node::check_sent_copy(
            &submit,
            &s.body.body_salt,
            &s.body.key_commit,
            &body,
            &atts,
            &s.dests,
        ),
        Err(CryptoError::Mismatch("msg_id"))
    );
}
