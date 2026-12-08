//! The smaller points of the Architect's review of the crypto core's v1.4
//! build (pull request #11), each with the behaviour the design asks for:
//! Envelope size at the client and the origin (§11.3 step 6, origin step
//! 6), what the origin counts as an acceptance (§11.4 step 3, §11.7), the
//! Sent-copy check before a rebuild (design v1.4 row 21), a re-seal the
//! build cannot make (§11.7), and the decoder's smaller rules. The
//! secret-copy points are in `secret_copies.rs`, which needs a binary of
//! its own.

use crate::common;

use common::*;
use mm_core::cbor::Map;
use mm_core::object::SignedObject;
use mm_core::params::Limits;
#[cfg(not(feature = "suite2"))]
use mm_core::types::Which;
use mm_core::types::{
    AcceptReceipt, AttachmentInfo, Bounce, EvidenceBundle, KeyBundle, ReceiptItem, ReceiptItemKind,
    ReceiptRequest, RecipientEntry, Submit,
};
#[cfg(not(feature = "suite2"))]
use mm_crypto::evidence::RESEAL_NOT_IN_BUILD;
use mm_crypto::evidence::{self, Blame, Check, Verdict};
use mm_crypto::node::{self, EnvelopeRef};
use mm_crypto::seal::{self, SealOptions};
use mm_crypto::sig::Signer as _;
use mm_crypto::{CryptoError, SecureRng};

const A: usize = 0;
const B: usize = 1;

fn plain() -> ReceiptRequest {
    ReceiptRequest {
        read: false,
        certified_read: false,
    }
}

fn honest(_: &mut RecipientEntry) {}

fn sent_plain(w: &mut World) -> Sent {
    let sm = w.compose(A, &[B], "follow-ups", plain());
    w.submit(A, &sm, &[B], SealOptions::default(), honest)
}

fn attachments(rng: &mut impl SecureRng, n: usize) -> Vec<AttachmentInfo> {
    (0..n)
        .map(|_| AttachmentInfo {
            root: rng.bytes(),
            count: 1,
            chunk_size: 65_536,
            total: 1_000,
        })
        .collect()
}

// ---- Envelope size (§11.3 step 6, origin step 6) ------------------------

/// A message with a long inline body and as many attachment references as
/// `max_attachments` (128, design v1.4 row 29) allows: every Envelope
/// built from it is over `max_envelope_bytes` (14 KiB), though the message
/// is within every count and `max_message_bytes`. The sender's client
/// refuses to submit it (it would send the body as `message/x-mm1-body`),
/// and the origin refuses a Submission that still carries it, rather than
/// sign an Envelope no link takes. With 16 references the same message
/// fits.
#[test]
fn an_envelope_over_max_envelope_bytes_is_refused_at_client_and_origin() {
    let mut w = World::new(4141, 3, 1);
    let limits = w.limits;
    let text: String = (0..LONG_TEXT)
        .map(|_| char::from(b'a' + w.rng.bytes::<1>()[0] % 26))
        .collect();
    let sm = w.compose(A, &[B], &text, plain());
    let recipients = [w.recipient(B)];
    let own = seal::OwnMailbox {
        mailbox: w.users[A].mailbox,
        mek: w.users[A].mek.public(),
    };
    let dests = w.destinations();
    let sealed = seal::seal_message(
        &mut w.rng,
        &w.mesh,
        &sm,
        &recipients,
        &dests,
        &own,
        SealOptions {
            compress: false,
            certified: false,
        },
        &limits,
    )
    .unwrap();
    assert!(sealed.body.is_inline(&limits));
    let ttl = T0_MS + DAY_MS;

    let few = attachments(&mut w.rng, 16);
    assert!(seal::submit_for(&sealed, &few, 1, ttl, &limits).is_ok());

    let many = attachments(&mut w.rng, limits.max_attachments);
    let refused = seal::submit_for(&sealed, &many, 1, ttl, &limits);
    assert!(
        matches!(refused, Err(CryptoError::TooLarge(why)) if why.contains("max_envelope_bytes")),
        "the client must refuse it: {refused:?}"
    );

    // A client that skipped its check: the origin refuses the Submission.
    let roomy = Limits {
        max_envelope_bytes: 64 * 1024,
        ..limits
    };
    let submit = seal::submit_for(&sealed, &many, 1, ttl, &roomy).unwrap();
    let bound = node::envelope_size_bound(
        &submit,
        &sealed.body.body_salt,
        &sealed.body.key_commit,
        &sealed.body.sealed_body,
        &sealed.dests,
        &many,
    )
    .unwrap();
    assert!(bound > limits.max_envelope_bytes, "bound {bound}");
    let signed = w.sign_device(&w.users[A].devices[0], submit.clone());
    let submission = seal::submission(signed, &sealed, many.clone(), 1, ttl, &limits).unwrap();
    let refused = node::check_submission(&submission, &submit, &sealed.dests, &limits);
    assert!(
        matches!(refused, Err(CryptoError::TooLarge(why)) if why.contains("max_envelope_bytes")),
        "the origin must refuse it: {refused:?}"
    );
    assert!(node::check_submission(&submission, &submit, &sealed.dests, &roomy).is_ok());
}

/// Characters of body text that, uncompressed and padded, still go inline.
const LONG_TEXT: usize = 6_000;

/// The bound is the size of the Envelope an origin signs, at most: the
/// harness's origin signs each Envelope, and none is longer.
#[test]
fn the_envelope_size_bound_covers_the_signed_envelopes() {
    let mut w = World::new(4142, 3, 1);
    let sent = sent_plain(&mut w);
    let submit = sent.submit.parse::<Submit>(&w.limits).unwrap().body;
    let body = w.body_of(&sent);
    let bound = node::envelope_size_bound(
        &submit,
        &body.body_salt,
        &body.key_commit,
        &body.sealed_body,
        &sent.dests,
        &[],
    )
    .unwrap();
    let longest = sent
        .envelopes
        .iter()
        .map(|e| e.to_bytes().len())
        .max()
        .unwrap();
    assert!(longest <= bound, "{longest} > {bound}");
    // The only slack is the hlc's width.
    assert!(bound - longest <= 8, "{longest} vs {bound}");
}

// ---- What the origin counts (§11.4 step 3, §11.7) ------------------------

fn item(kind: ReceiptItemKind, obj: &SignedObject, msg_id: mm_core::MessageId) -> ReceiptItem {
    ReceiptItem {
        msg_id,
        kind,
        data: obj.to_bytes(),
        stamp: None,
        mailbox: None,
    }
}

/// An AcceptReceipt that names the Envelope's `eid` but restates another
/// origin or another envelope time is not the acceptance the sender's
/// device checks (§11.7 "their server filed a different copy"), so the
/// origin does not count it.
#[test]
fn the_origin_counts_an_acceptance_only_with_its_own_origin_and_time() {
    let mut w = World::new(4143, 3, 1);
    let sent = sent_plain(&mut w);
    let filed = w.file(&sent, B);
    let home = w.users[B].home;
    let home_key = w.nodes[home].signing.public_key();
    let env = EnvelopeRef::of(&filed.envelope, &w.limits).unwrap();
    let accept = filed
        .entry
        .accept
        .parse::<AcceptReceipt>(&w.limits)
        .unwrap()
        .body;
    assert_eq!(accept.origin, env.origin);
    assert_eq!(accept.envelope_hlc, env.envelope_hlc);

    let count = |obj: &SignedObject| {
        let items = [item(ReceiptItemKind::Statement, obj, sent.msg_id)];
        node::acceptance(&items, &env, &home_key, &w.mesh, &w.limits).answered()
    };
    assert!(count(&filed.entry.accept), "the honest acceptance counts");

    let wrong_time = w.sign_plain(
        &w.nodes[home].signing,
        AcceptReceipt {
            envelope_hlc: accept.envelope_hlc + 1,
            ..accept.clone()
        },
    );
    assert!(!count(&wrong_time), "another envelope time must not count");

    let wrong_origin = w.sign_plain(
        &w.nodes[home].signing,
        AcceptReceipt {
            origin: w.nodes[2].id(),
            ..accept.clone()
        },
    );
    assert!(!count(&wrong_origin), "another origin must not count");
}

/// A Bounce counts only in a bounce item (kind 3), as §11.7 lays the
/// items out; in a statement item (kind 1) it is dropped.
#[test]
fn the_origin_counts_a_bounce_only_in_a_bounce_item() {
    let mut w = World::new(4144, 3, 1);
    let sent = sent_plain(&mut w);
    let filed = w.file(&sent, B);
    let home = w.users[B].home;
    let home_key = w.nodes[home].signing.public_key();
    let env = EnvelopeRef::of(&filed.envelope, &w.limits).unwrap();
    let bounce = w.sign_plain(
        &w.nodes[home].signing,
        Bounce {
            msg_id: sent.msg_id,
            eid: env.eid,
            mailbox: Some(w.users[B].mailbox),
            reason: 6,
            detail: Map::new(),
        },
    );
    let count = |kind| {
        let items = [item(kind, &bounce, sent.msg_id)];
        node::acceptance(&items, &env, &home_key, &w.mesh, &w.limits)
    };
    assert_eq!(count(ReceiptItemKind::Bounce).bounces.len(), 1);
    assert!(!count(ReceiptItemKind::Statement).answered());
}

// ---- The Sent-copy check before a rebuild (design v1.4 row 21) ----------

/// The sender's other devices rebuild the Envelopes from the Sent copy,
/// which the origin writes and nobody signs. An origin that changed the
/// body, an attachment root or an attachment's size, in the Envelopes it
/// signed and in the Sent copy alike, passes the rebuild's eid check; the
/// row-21 checks against the Submit catch each one, and the rebuilt
/// bodies are kept, since they prove the change.
#[test]
fn a_sent_copy_the_origin_changed_is_caught_before_the_rebuild() {
    let mut w = World::new(4145, 3, 1);
    let sent = sent_plain(&mut w);
    let body = w.body_of(&sent);
    let submitted = attachments(&mut w.rng, 2);
    let mut submit = sent.submit.parse::<Submit>(&w.limits).unwrap().body;
    submit.attachments = submitted.iter().map(|a| a.root).collect();
    submit.size += submitted.iter().map(|a| a.total).sum::<u64>();
    let origin = w.nodes[w.users[A].home].id();
    let hlc = sent.envelope_hlc;

    // The origin's Envelopes from what it writes to the Sent copy, and
    // the device's rebuild from that same Sent copy.
    let rebuild = |salt: &[u8; 32], sealed_body: &[u8], atts: &[AttachmentInfo]| {
        let bodies = node::envelope_bodies(
            &w.mesh,
            &origin,
            hlc,
            &submit,
            salt,
            &body.key_commit,
            sealed_body,
            &sent.dests,
            atts,
        )
        .unwrap();
        let eids: Vec<_> = bodies.iter().map(|b| mm_core::ids::oid(32, b)).collect();
        seal::rebuild_from_sent_copy(
            &w.mesh,
            &submit,
            &origin,
            hlc,
            salt,
            &body.key_commit,
            sealed_body,
            &sent.dests,
            atts,
            &eids,
        )
    };
    // Each change is named, and the rebuilt bodies, which the origin signed
    // for, are kept for evidence key 4.
    let changed = |r: Result<seal::SentCopyRebuild, CryptoError>| {
        let r = r.unwrap();
        assert_eq!(r.bodies.len(), sent.dests.len());
        matches!(r.changed, Some(CryptoError::Mismatch(why)) if why.starts_with("your server changed this message"))
    };

    // The honest Sent copy rebuilds.
    let honest = rebuild(&body.body_salt, &body.sealed_body, &submitted).unwrap();
    assert!(honest.changed.is_none());

    // An attachment root swapped.
    let mut swapped = submitted.clone();
    swapped[1].root = [0x5a; 32];
    assert!(changed(rebuild(
        &body.body_salt,
        &body.sealed_body,
        &swapped
    )));

    // An attachment's size changed, its root kept.
    let mut resized = submitted.clone();
    resized[0].total += 1;
    assert!(changed(rebuild(
        &body.body_salt,
        &body.sealed_body,
        &resized
    )));

    // An attachment dropped.
    assert!(changed(rebuild(
        &body.body_salt,
        &body.sealed_body,
        &submitted[..1]
    )));

    // The sealed body changed.
    let mut other_body = body.sealed_body.clone();
    other_body[0] ^= 1;
    assert!(changed(rebuild(&body.body_salt, &other_body, &submitted)));

    // Another body salt.
    assert!(changed(rebuild(&[0x11; 32], &body.sealed_body, &submitted)));
}

// ---- A re-seal the build cannot make (§11.7) -----------------------------

/// A suite-2 KeyBundle of B's, signed by B's identity key. Without the
/// `suite2` feature its key is random bytes of the right length (the build
/// cannot read it anyway); with it, a real X-Wing key, since a suite-2
/// bundle must then hold one that may be published (the Architect's look at pull request #15).
fn suite2_bundle(w: &mut World) -> SignedObject {
    #[cfg(not(feature = "suite2"))]
    let pq_key = {
        let mut pq_key = vec![0u8; 1216];
        for chunk in pq_key.chunks_mut(32) {
            let r: [u8; 32] = w.rng.bytes();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
        pq_key
    };
    #[cfg(feature = "suite2")]
    let pq_key = mm_crypto::suite::suite2::XWingSecretKey::generate(&mut w.rng)
        .public_key()
        .as_bytes()
        .to_vec();
    w.sign_plain(
        &w.users[B].uik,
        KeyBundle {
            epoch: 2,
            suite: 2,
            mek_pk: pq_key,
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 60 * DAY_MS,
        },
    )
}

/// B's device rejects before delivery with code 2; the file names `bundle`
/// in place of the bundle the message was sealed to. Returns the report's
/// re-seal check and the rejection's verdict.
fn code2_naming(w: &mut World, sent: &Sent, bundle: Option<SignedObject>) -> (Check, Verdict) {
    let filed = w.file(sent, B);
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2);
    let st = vec![filed.entry.accept.clone(), rej, stamp];
    let mut file: EvidenceBundle = w.evidence(A, sent, &[B], st, vec![]);
    if let Some(b) = bundle {
        file.wraps[0].key_bundle = b.oid();
        file.certificates.push(b);
    }
    let report = evidence::verify(&file, &w.mesh, &w.dir, &w.limits).unwrap();
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.rejections.len(), 1);
    (r.reseal.clone(), r.rejections[0].verdict.clone())
}

/// The message's sealed lists are of suite 2, a suite this build does not
/// seal to, and the file names B's suite-2 bundle and discloses the CEK
/// and wrap secret the check needs. The re-seal check is not made, and the
/// device's code-2 rejection is left in dispute: the sender supplied what
/// the check needs, so it does not stand against the sender. (With the
/// `suite2` feature the build makes this check; `tests/suite2_pipeline.rs`
/// covers it there.)
#[cfg(not(feature = "suite2"))]
#[test]
fn a_reseal_the_build_cannot_make_leaves_the_rejection_in_dispute() {
    let mut w = World::new(4146, 3, 1);
    w.list_suite = Some(2);
    let sent = sent_plain(&mut w);
    let bundle = suite2_bundle(&mut w);
    let (reseal, verdict) = code2_naming(&mut w, &sent, Some(bundle));
    assert_eq!(reseal, Check::NotChecked(RESEAL_NOT_IN_BUILD));
    assert!(matches!(verdict, Verdict::Unsettled(_)), "{verdict:?}");
}

/// Still in a build that cannot make the re-seal check: B's home node
/// signed two different ReleaseReceipts for one delivery, and the device's
/// code 4 embeds the wrong one. That proves the node wrong whatever the
/// re-seal check, so the rejection stands against the node, not in
/// dispute. (A build without suite 2 only.)
#[cfg(not(feature = "suite2"))]
#[test]
fn two_releases_for_one_step_still_prove_the_node_wrong_without_the_reseal() {
    let mut w = World::new(4152, 3, 1);
    w.list_suite = Some(2);
    let sent = sent_plain(&mut w);
    let bundle = suite2_bundle(&mut w);
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let good = w.release(B, 0, &delivered, Which::K2, &filed.k2, pred);
    let wrong = w.release(B, 0, &delivered, Which::K2, &[0x77; 32], pred);
    let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), 4, vec![wrong.release.clone()]);
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        good.release.clone(),
        rej,
        stamp,
    ];
    let mut file = w.evidence(A, &sent, &[B], st, vec![]);
    file.wraps[0].key_bundle = bundle.oid();
    file.certificates.push(bundle);
    let report = evidence::verify(&file, &w.mesh, &w.dir, &w.limits).unwrap();
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.reseal, Check::NotChecked(RESEAL_NOT_IN_BUILD));
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}

/// The not-in-build rule leaves a rejection in dispute only where the
/// re-seal would point to the sender. Where a server is already proven at
/// fault, the rejection stands against that server, re-seal or not: the
/// origin swapped the suite-2 list (the origin check fails), or B's home
/// node filed a wrap the sender did not commit to (the commitment check
/// fails). The file names B's suite-2 bundle either way. (A build without
/// suite 2 only.)
#[cfg(not(feature = "suite2"))]
#[test]
fn a_server_at_fault_is_blamed_though_the_build_cannot_reseal() {
    // The origin swaps the list.
    let mut w = World::new(4153, 3, 1);
    w.list_suite = Some(2);
    let sm = w.compose(A, &[B], "swapped", plain());
    let sent = w.submit_with(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        honest,
        Commit::Sealed,
        true,
    );
    let bundle = suite2_bundle(&mut w);
    let filed = w.file(&sent, B);
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2);
    let st = vec![filed.entry.accept.clone(), rej, stamp];
    let mut file = w.evidence(A, &sent, &[B], st, vec![]);
    file.wraps[0].key_bundle = bundle.oid();
    file.certificates.push(bundle);
    let report = evidence::verify(&file, &w.mesh, &w.dir, &w.limits).unwrap();
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.reseal, Check::NotChecked(RESEAL_NOT_IN_BUILD));
    assert!(r.origin.failed(), "{:?}", r.origin);
    assert_eq!(
        r.rejections[0].verdict,
        Verdict::Stands(Blame::SenderServer)
    );

    // B's home node files a wrap the sender did not commit to.
    let mut w = World::new(4154, 3, 1);
    w.list_suite = Some(2);
    let sent = sent_plain(&mut w);
    let bundle = suite2_bundle(&mut w);
    let filed = match w.file_with(&sent, B, |e| e.kw[0] ^= 1) {
        Ok(f) => f,
        Err(b) => panic!("bounced: {b:?}"),
    };
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2);
    let st = vec![filed.entry.accept.clone(), rej, stamp];
    let mut file = w.evidence(A, &sent, &[B], st, vec![]);
    file.wraps[0].key_bundle = bundle.oid();
    file.certificates.push(bundle);
    let report = evidence::verify(&file, &w.mesh, &w.dir, &w.limits).unwrap();
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.reseal, Check::NotChecked(RESEAL_NOT_IN_BUILD));
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}

/// The escape the rule must not open: the message is sealed in suite 1, so
/// its wraps are to suite-1 keys, and a sender whose wrap failed names B's
/// suite-2 bundle in the file. The bundle is not of the Envelope's suite:
/// the re-seal check fails and the rejection stands against the sender.
#[test]
fn naming_a_bundle_of_another_suite_than_the_envelopes_fails_the_reseal() {
    let mut w = World::new(4146, 3, 1);
    let sent = sent_plain(&mut w);
    let bundle = suite2_bundle(&mut w);
    let (reseal, verdict) = code2_naming(&mut w, &sent, Some(bundle));
    assert_eq!(
        reseal,
        Check::Failed("the named KeyBundle is not of the Envelope's suite")
    );
    assert_eq!(verdict, Verdict::Stands(Blame::Sender));
}

/// The same file naming the suite-1 bundle the message was sealed to: the
/// re-seal passes and the false code 2 is refuted, as before.
#[test]
fn the_same_rejection_against_the_sealed_bundle_is_refuted() {
    let mut w = World::new(4146, 3, 1);
    let sent = sent_plain(&mut w);
    let (reseal, verdict) = code2_naming(&mut w, &sent, None);
    assert_eq!(reseal, Check::Passed);
    assert_eq!(verdict, Verdict::Refuted);
}

// ---- The decoder's smaller rules (review checklist) ----------------------

/// A reason-13 Bounce answers a whole Envelope, of which nothing was
/// filed (§11.4 step 2): it names no mailbox, and one that does is
/// refused.
#[test]
fn a_reason_13_bounce_names_no_mailbox() {
    let w = World::new(4147, 3, 1);
    let home = w.users[B].home;
    let mk = |mailbox| {
        w.sign_plain(
            &w.nodes[home].signing,
            Bounce {
                msg_id: mm_core::MessageId([1; 32]),
                eid: mm_core::ids::Oid([2; 32]),
                mailbox,
                reason: 13,
                detail: Map::new(),
            },
        )
    };
    assert!(mk(None).parse::<Bounce>(&w.limits).is_ok());
    assert!(
        mk(Some(w.users[B].mailbox))
            .parse::<Bounce>(&w.limits)
            .is_err()
    );
}

/// A KeyBundle's key has its suite's length: 32 bytes in suite 1, 1216 in
/// suite 2. A suite this format does not know is left to the reader.
#[test]
fn a_key_bundle_key_has_its_suites_length() {
    let w = World::new(4148, 3, 1);
    let mk = |suite, len| {
        w.sign_plain(
            &w.users[B].uik,
            KeyBundle {
                epoch: 1,
                suite,
                mek_pk: vec![9; len],
                not_before: 0,
                not_after: 1,
            },
        )
        .parse::<KeyBundle>(&w.limits)
    };
    assert!(mk(1, 32).is_ok());
    assert!(mk(1, 1216).is_err());
    assert!(mk(2, 1216).is_ok());
    assert!(mk(2, 32).is_err());
    assert!(mk(9, 7).is_ok());
}

/// The origin drops a receipt item that does not parse on its own and
/// keeps the others (§11.7 drops items one by one): one bad item no longer
/// voids the acceptance beside it.
#[test]
fn one_bad_receipt_item_does_not_void_the_others() {
    let mut w = World::new(4149, 3, 1);
    let sent = sent_plain(&mut w);
    let filed = w.file(&sent, B);
    let (origin, home) = (w.users[A].home, w.users[B].home);
    let origin_id = w.nodes[origin].id();
    let epoch = w.nodes[origin].release_epoch;
    let good = item(ReceiptItemKind::Statement, &filed.entry.accept, sent.msg_id);
    // An item of a kind §11.7 does not define, built by hand.
    let mut bad = mm_core::cbor::MapBuilder::new();
    bad.put(0, sent.msg_id.0)
        .put(1, 9u8)
        .put(2, vec![0u8; 8])
        .put(3, mm_core::cbor::Value::Null)
        .put(4, mm_core::cbor::Value::Null);
    let list = mm_core::cbor::Value::Array(vec![
        mm_core::cbor::Value::Map(bad.build()),
        good.to_value(),
    ]);
    let items = ReceiptItem::list_from(&list, &w.limits).unwrap();
    assert_eq!(items, vec![good.clone()]);

    // Through the sealed path: the origin opens and counts the good one.
    let release_pk = w.nodes[origin].release.public_key();
    let sealed = node::seal_receipt_items(
        &mut w.rng,
        &w.mesh,
        &origin_id,
        epoch,
        &release_pk,
        std::slice::from_ref(&good),
        &w.limits,
    )
    .unwrap();
    let opened = node::open_receipt_items(
        &w.nodes[origin].release,
        &w.mesh,
        &origin_id,
        epoch,
        &sealed,
        &w.limits,
    )
    .unwrap();
    let env = EnvelopeRef::of(&filed.envelope, &w.limits).unwrap();
    let home_key = w.nodes[home].signing.public_key();
    assert!(node::acceptance(&opened, &env, &home_key, &w.mesh, &w.limits).answered());
}

/// The evidence file's debug print shows that a content key and wrap
/// secrets are disclosed, never their bytes.
#[test]
fn the_evidence_files_debug_print_hides_the_content_key() {
    let mut w = World::new(4150, 3, 1);
    let sent = sent_plain(&mut w);
    let file = w.evidence(A, &sent, &[B], vec![], vec![]);
    let cek = file.cek.unwrap();
    let printed = format!("{file:?}");
    assert!(
        !printed.contains(&format!("{cek:?}")),
        "the CEK shows in {printed}"
    );
    let rs = file.wraps[0].rs;
    assert!(!printed.contains(&format!("{rs:?}")), "a wrap secret shows");
    assert!(printed.contains("cek: Some(\"[disclosed]\")"), "{printed}");
}

/// Both encodings of the evidence file are unchanged by the new
/// single-allocation encoder: a file round-trips.
#[test]
fn the_evidence_file_round_trips() {
    let mut w = World::new(4151, 3, 1);
    let sent = sent_plain(&mut w);
    let file = w.evidence(A, &sent, &[B], vec![], vec![]);
    let bytes = file.to_bytes();
    let back = EvidenceBundle::decode(&bytes, 1 << 20, &w.limits).unwrap();
    assert_eq!(back, file);
    assert_eq!(back.to_bytes(), bytes);
}
