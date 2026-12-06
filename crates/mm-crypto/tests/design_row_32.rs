//! Design v1.4 row 32: dating a delivery whose which-2 ReleaseReceipt is
//! not in the evidence file.
//!
//! §11.7 dates a delivery by its first which-2 receipt dated in its node's
//! allied window, else by the DeliveryReceipt's own `hlc` (row 18). When
//! the file holds no which-2 receipt for the delivery at all, neither on
//! its own nor embedded in a rejection by that device, the DeliveryReceipt
//! does not date the first release: a device that renewed while out of
//! reach was rightly given a certificate not valid then. The node's HLC
//! only grows, it files before it releases and it releases K3 after K2, so
//! the first release lies between its AcceptReceipt and its earliest
//! which-3 receipt. A certificate that fails a test of time at the
//! DeliveryReceipt then fails the grant check only when that span rules it
//! out; otherwise a matching grant leaves the check not made, never failed.
//!
//! The first test is the Architect's probe of pull request #22
//! (`reviews/crypto-row31-pr22-probes/arch_probe_pr22.rs`); the second is
//! the Architect's row 32 probe (`arch_probe_row32.rs`): five ways a
//! dishonest node is still blamed.

mod common;

use common::*;
use mm_core::ids::Oid;
use mm_core::object::SignedObject;
use mm_core::types::{
    DeviceCert, EvidenceBundle, Grant, ReceiptRequest, RecipientEntry, UserCert, UserCertKind,
    Which,
};
use mm_crypto::evidence::{self, Blame, Check, DeviceReport, GrantCert, Report, Verdict};
use mm_crypto::receipt;
use mm_crypto::seal::SealOptions;
use mm_crypto::sig::{PublicKey, Signer as _, SigningKey};
use mm_crypto::{KemSecretKey, SecureRng as _, SeededRng, node};

const A: usize = 0;
const B: usize = 1;
const MIN_MS: u64 = 60_000;
const HOUR_MS: u64 = 3_600_000;

const UNDATED: &str = "the which-2 ReleaseReceipt that dates the first release is not in the file";
const NOT_VALID: &str = "the release carries a certificate not valid for this device";
const WRONG_GRANT: &str = "the home node signed a ReleaseReceipt whose grant_hash is not that of the grant to the certificate it carries";

/// A certified message from A to B: B's home node files it at `accept` and
/// B's device 0 signs its DeliveryReceipt at `deliver` (ms; each signature
/// is dated one second after the clock is set).
struct Story {
    w: World,
    sent: Sent,
    filed: Filed,
    delivered: Delivered,
}

fn story(seed: u64, accept: u64, deliver: u64) -> Story {
    let mut w = World::new(seed, 3, 1);
    let sm = w.compose(
        A,
        &[B],
        "row 32",
        ReceiptRequest {
            read: true,
            certified_read: true,
        },
    );
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions {
            compress: true,
            certified: true,
        },
        |_: &mut RecipientEntry| {},
    );
    w.now.set(accept);
    let filed = w.file(&sent, B);
    w.now.set(deliver);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    Story {
        w,
        sent,
        filed,
        delivered,
    }
}

impl Story {
    fn pred(&self) -> Oid {
        self.delivered.delivery.oid()
    }

    fn k3(&self) -> [u8; 32] {
        *self.filed.k3.clone().unwrap()
    }

    /// A DeviceCert for B's device 0 under `uik`, with `kem`.
    fn cert(&self, uik: &SigningKey, kem: &KemSecretKey, nb: u64, na: u64) -> SignedObject {
        let d = &self.w.users[B].devices[0];
        self.w.sign_plain(
            uik,
            DeviceCert {
                device_pk: d.keys.signing.public_key().to_bytes(),
                kem_pk: kem.public_key().0.to_vec(),
                name: "device 0".to_owned(),
                primary: true,
                not_before: nb,
                not_after: na,
                mailbox: self.w.users[B].mailbox,
                suite: 1,
            },
        )
    }

    /// The home node's release of `key` at `at`, sealed by `release_grant`
    /// to `cert` (verified under `uik`), the receipt carrying it.
    fn release(
        &self,
        at: u64,
        which: Which,
        key: &[u8; 32],
        predecessor: Oid,
        cert: &SignedObject,
        uik: &PublicKey,
    ) -> Grant {
        let w = &self.w;
        w.now.set(at);
        let verified = mm_crypto::sig::verify::<DeviceCert>(cert, uik, &w.mesh, &w.limits).unwrap();
        let r = node::release_grant(
            key,
            which,
            self.delivered.delivery.body(),
            &w.users[B].devices[0].keys.kid(),
            &verified,
            &w.mesh,
        )
        .unwrap();
        w.grant_from_cert(
            B,
            0,
            &self.delivered,
            which,
            r.grant,
            predecessor,
            &w.nodes[w.users[B].home].signing,
            cert.clone(),
        )
    }

    /// A release of `key` at `at` sealed to `kem` whatever `cert` the
    /// receipt carries, with no check of the certificate (a faulty node).
    fn release_raw(
        &self,
        at: u64,
        which: Which,
        key: &[u8; 32],
        predecessor: Oid,
        kem: &KemSecretKey,
        cert: &SignedObject,
    ) -> Grant {
        let w = &self.w;
        w.now.set(at);
        let body = self.delivered.delivery.body();
        let sealed = mm_crypto::grant::seal_grant(
            key,
            &body.nonce,
            which,
            &w.users[B].devices[0].keys.kid(),
            &kem.public_key(),
            &w.mesh,
            &body.msg_id,
        )
        .unwrap();
        w.grant_from_cert(
            B,
            0,
            &self.delivered,
            which,
            sealed,
            predecessor,
            &w.nodes[w.users[B].home].signing,
            cert.clone(),
        )
    }

    /// B's device signs a certified open of its delivery at `at`.
    fn open(&self, at: u64) -> SignedObject {
        self.w.now.set(at);
        self.w.sign_device(
            &self.w.users[B].devices[0],
            receipt::certified_open(self.sent.msg_id, self.pred()),
        )
    }

    /// A code 4 by B's device at `at` embedding `releases`, and its Stamp.
    fn code4(&self, at: u64, releases: Vec<SignedObject>) -> Vec<SignedObject> {
        self.w.now.set(at);
        let (rej, stamp) = self
            .w
            .reject_with(&self.filed, B, 0, Some(self.pred()), 4, releases);
        vec![rej, stamp]
    }

    /// The sender's file: AcceptReceipt, DeliveryReceipt and `more`.
    fn file(&self, more: &[SignedObject]) -> EvidenceBundle {
        let mut st = vec![
            self.filed.entry.accept.clone(),
            self.delivered.delivery.object().clone(),
        ];
        st.extend(more.iter().cloned());
        self.w.evidence(A, &self.sent, &[B], st, vec![])
    }

    fn report(&self, file: &EvidenceBundle) -> Report {
        evidence::verify(file, &self.w.mesh, &self.w.dir, &self.w.limits).unwrap()
    }

    fn device(&self, file: &EvidenceBundle) -> DeviceReport {
        let mb = self.w.users[B].mailbox;
        self.report(file).recipient(&mb).unwrap().devices[0].clone()
    }

    fn verdict(&self, file: &EvidenceBundle) -> Verdict {
        let mb = self.w.users[B].mailbox;
        self.report(file).recipient(&mb).unwrap().rejections[0]
            .verdict
            .clone()
    }

    /// B's own UIK, as a public key.
    fn uik1(&self) -> PublicKey {
        self.w.users[B].uik.public_key()
    }
}

/// The probe of #22, mended. B's device signs its DeliveryReceipt, is out
/// of reach three hours, renews (C2's `not_before` beyond the tolerance)
/// and publishes C2 before its Release, so the honest node seals K2 and K3
/// to C2. A file that leaves out the which-2 receipt no longer fails the
/// K3 grant: it is not checked, "could open" is withheld, and a false code
/// 4 embedding only the which-3 receipt is a dispute, never the node's
/// fault. The full file still checks and passes.
#[test]
fn a_file_without_the_which_2_receipt_does_not_blame_the_honest_node() {
    let s = story(3201, T0_MS, T0_MS + MIN_MS);
    let kem2 = KemSecretKey::generate(&mut SeededRng::from_u64(3201));
    let t = T0_MS + 3 * HOUR_MS;
    let c2 = s.cert(&s.w.users[B].uik, &kem2, t - 1000, t + 365 * DAY_MS);
    let g2 = s.release(t, Which::K2, &s.filed.k2, s.pred(), &c2, &s.uik1());
    let open = s.open(t + MIN_MS);
    let g3 = s.release(
        t + 2 * MIN_MS,
        Which::K3,
        &s.k3(),
        open.oid(),
        &c2,
        &s.uik1(),
    );
    let at = t + 3 * MIN_MS;

    let full = s.file(&[g2.release.clone(), open.clone(), g3.release.clone()]);
    let d = s.device(&full);
    assert_eq!(d.grant, Check::Passed);
    assert_eq!(d.certified_grant, Some(Check::Passed));
    assert!(d.could_open);
    assert_eq!(
        d.grant_certs,
        vec![
            GrantCert {
                which: Which::K2,
                cert: c2.oid()
            },
            GrantCert {
                which: Which::K3,
                cert: c2.oid()
            },
        ]
    );

    let partial = [open.clone(), g3.release.clone()];
    let d = s.device(&s.file(&partial));
    assert_eq!(
        d.grant,
        Check::NotChecked("no matching ReleaseReceipt in the file")
    );
    assert_eq!(d.certified_grant, Some(Check::NotChecked(UNDATED)));
    assert!(!d.could_open);
    assert!(d.grant_certs.is_empty());

    // A false code 4: embedding only the which-3 receipt, or both.
    for (embedded, with_k2) in [
        (vec![g3.release.clone()], false),
        (vec![g3.release.clone()], true),
        (vec![g2.release.clone(), g3.release.clone()], false),
        (vec![g2.release.clone(), g3.release.clone()], true),
    ] {
        let mut st = partial.to_vec();
        if with_k2 {
            st.push(g2.release.clone());
        }
        st.extend(s.code4(at, embedded.clone()));
        assert_eq!(
            s.verdict(&s.file(&st)),
            Verdict::Stands(Blame::Dispute),
            "embedding {}, which-2 in the file: {with_k2}",
            embedded.len()
        );
    }
}

/// The Architect's row 32 probe: the same story, the file without the
/// which-2 receipt, and a node that misbehaves in ways its AcceptReceipt
/// and which-3 receipt still prove. Each is failed on the node's word and
/// a code 4 embedding the which-3 receipt stands against it; the honest
/// node is not checked and the code 4 is a dispute.
#[test]
fn the_span_still_proves_a_dishonest_node() {
    for case in ["honest", "expired", "future", "junk K3", "backdated"] {
        let s = story(3202, T0_MS, T0_MS + MIN_MS);
        let mut rng = SeededRng::from_u64(3202);
        let uik = &s.w.users[B].uik;
        let t = T0_MS + 3 * HOUR_MS;
        let c2 = s.cert(
            uik,
            &KemSecretKey::generate(&mut rng),
            t - 1000,
            t + 365 * DAY_MS,
        );
        let carried = match case {
            // Lapsed long before the acceptance.
            "expired" => s.cert(
                uik,
                &KemSecretKey::generate(&mut rng),
                T0_MS - 400 * DAY_MS,
                T0_MS - 2 * DAY_MS,
            ),
            // Valid only a month after the which-3 receipt.
            "future" => s.cert(
                uik,
                &KemSecretKey::generate(&mut rng),
                t + 30 * DAY_MS,
                t + 365 * DAY_MS,
            ),
            _ => c2,
        };
        let g2 = s.release(t, Which::K2, &s.filed.k2, s.pred(), &carried, &s.uik1());
        let open = s.open(t + MIN_MS);
        let (k3, k3_at) = match case {
            "junk K3" => ([7u8; 32], t + 2 * MIN_MS),
            // Dated an hour before the node's own acceptance.
            "backdated" => (s.k3(), T0_MS - HOUR_MS),
            _ => (s.k3(), t + 2 * MIN_MS),
        };
        let g3 = s.release(k3_at, Which::K3, &k3, open.oid(), &carried, &s.uik1());
        let _ = g2; // never in the file
        let st = [open.clone(), g3.release.clone()];
        let d = s.device(&s.file(&st));
        let mut with_rej = st.to_vec();
        with_rej.extend(s.code4(t + 3 * MIN_MS, vec![g3.release.clone()]));
        let verdict = s.verdict(&s.file(&with_rej));
        assert!(!d.could_open, "{case}");
        match case {
            "honest" => {
                assert_eq!(d.certified_grant, Some(Check::NotChecked(UNDATED)));
                assert_eq!(verdict, Verdict::Stands(Blame::Dispute));
            }
            "junk K3" => {
                assert_eq!(d.certified_grant, Some(Check::Failed(WRONG_GRANT)));
                assert_eq!(verdict, Verdict::Stands(Blame::HomeNode));
            }
            _ => {
                assert_eq!(d.certified_grant, Some(Check::Failed(NOT_VALID)), "{case}");
                assert_eq!(verdict, Verdict::Stands(Blame::HomeNode), "{case}");
            }
        }
    }
}

/// A which-3 receipt dated before the node's own AcceptReceipt proves the
/// node wrong by itself (an honest node's HLC only grows, and it files
/// before it releases), even where the certificate's window alone would
/// leave room: the model's case, with the certificate valid, with the
/// tolerance, until exactly the acceptance and no later.
#[test]
fn a_which_3_receipt_dated_before_the_acceptance_fails() {
    let s = story(3203, T0_MS + 100 * MIN_MS, T0_MS + 101 * MIN_MS);
    let a_ms = s.filed.entry.accept.header(&s.w.limits).unwrap().hlc >> 16;
    let uik = &s.w.users[B].uik;
    let kem = KemSecretKey::generate(&mut SeededRng::from_u64(3203));
    let cert = s.cert(uik, &kem, T0_MS - DAY_MS, a_ms - HOUR_MS);
    let open = s.open(T0_MS + 102 * MIN_MS);
    let g3 = s.release(
        T0_MS + 50 * MIN_MS,
        Which::K3,
        &s.k3(),
        open.oid(),
        &cert,
        &s.uik1(),
    );
    let st = [open.clone(), g3.release.clone()];
    let d = s.device(&s.file(&st));
    assert_eq!(d.certified_grant, Some(Check::Failed(NOT_VALID)));
    let mut with_rej = st.to_vec();
    with_rej.extend(s.code4(T0_MS + 103 * MIN_MS, vec![g3.release.clone()]));
    assert_eq!(
        s.verdict(&s.file(&with_rej)),
        Verdict::Stands(Blame::HomeNode)
    );

    // Dated after the acceptance, the same certificate is not ruled out.
    let g3 = s.release(
        T0_MS + 105 * MIN_MS,
        Which::K3,
        &s.k3(),
        open.oid(),
        &cert,
        &s.uik1(),
    );
    let d = s.device(&s.file(&[open.clone(), g3.release.clone()]));
    assert_eq!(d.certified_grant, Some(Check::NotChecked(UNDATED)));
}

/// The other honest flows row 32 names. A renewal signed by an identity key
/// that only starts to count after the DeliveryReceipt, and a device clock
/// two hours ahead, so that the certificate the node rightly chose lapsed
/// before the DeliveryReceipt's `hlc`: each is not checked without the
/// which-2 receipt (a false code 4 is a dispute) and passes with it.
#[test]
fn a_rotated_identity_key_and_a_fast_device_clock_are_not_blamed() {
    for case in ["rotated uik", "device clock ahead"] {
        let (accept, deliver, k2_at, k3_at) = match case {
            "rotated uik" => (10, 11, 200, 210),
            _ => (10, 132, 20, 25),
        };
        let mut s = story(3204, T0_MS + accept * MIN_MS, T0_MS + deliver * MIN_MS);
        let home = s.w.users[B].home;
        let node_id = s.w.nodes[home].id();
        let mb = s.w.users[B].mailbox;
        let mut rng = SeededRng::from_u64(3204);
        let kem = KemSecretKey::generate(&mut rng);
        let uik2 = SigningKey::generate(&mut s.w.rng);
        let mut extra_certs = vec![];
        let (cert, signer) = if case == "rotated uik" {
            // U2 counts from 150 min on; C2 under it is valid from T0, so
            // only the identity key fails at the DeliveryReceipt.
            s.w.dir
                .set_uik(node_id, mb, uik2.kid(), hlc(T0_MS + 150 * MIN_MS), u64::MAX);
            extra_certs.push(s.w.sign_plain(
                &s.w.nodes[home].signing,
                UserCert {
                    local: s.w.users[B].local.clone(),
                    mailbox: mb,
                    uik_pk: uik2.public_key().to_bytes(),
                    prev: None,
                    kind: UserCertKind::NewAccount,
                    rot_sig: None,
                    moved: None,
                },
            ));
            let c = s.cert(&uik2, &kem, T0_MS, T0_MS + 365 * DAY_MS);
            (c, uik2.public_key())
        } else {
            // Lapses at 30 min; the device dates its DeliveryReceipt at
            // 132 min by its own fast clock.
            let c = s.cert(&s.w.users[B].uik, &kem, T0_MS - DAY_MS, T0_MS + 30 * MIN_MS);
            (c, s.uik1())
        };
        let g2 = s.release(
            T0_MS + k2_at * MIN_MS,
            Which::K2,
            &s.filed.k2,
            s.pred(),
            &cert,
            &signer,
        );
        let open = s.open(T0_MS + (k3_at - 1) * MIN_MS);
        let g3 = s.release(
            T0_MS + k3_at * MIN_MS,
            Which::K3,
            &s.k3(),
            open.oid(),
            &cert,
            &signer,
        );
        let file = |more: &[SignedObject]| {
            let mut f = s.file(more);
            f.certificates.extend(extra_certs.iter().cloned());
            f
        };
        let full = file(&[g2.release.clone(), open.clone(), g3.release.clone()]);
        let d = s.device(&full);
        assert_eq!(d.grant, Check::Passed, "{case}");
        assert_eq!(d.certified_grant, Some(Check::Passed), "{case}");

        let partial = [open.clone(), g3.release.clone()];
        let d = s.device(&file(&partial));
        assert_eq!(
            d.certified_grant,
            Some(Check::NotChecked(UNDATED)),
            "{case}"
        );
        assert!(!d.could_open, "{case}");
        let mut with_rej = partial.to_vec();
        with_rej.extend(s.code4(T0_MS + (k3_at + 1) * MIN_MS, vec![g3.release.clone()]));
        assert_eq!(
            s.verdict(&file(&with_rej)),
            Verdict::Stands(Blame::Dispute),
            "{case}"
        );
    }
}

/// Revocations rule a certificate out over the whole span when they came
/// before it starts: the carried certificate's identity key revoked before
/// the acceptance (the device stays valid through its first certificate,
/// so its code 4 counts and stands against the node), and the device key
/// itself revoked before the acceptance (the grant check fails; the
/// device's own rejection is not counted then).
#[test]
fn a_revocation_before_the_acceptance_still_fails() {
    for case in ["uik", "device key"] {
        let mut s = story(3205, T0_MS + 10 * MIN_MS, T0_MS + 11 * MIN_MS);
        let home = s.w.users[B].home;
        let node_id = s.w.nodes[home].id();
        let mb = s.w.users[B].mailbox;
        let kem = KemSecretKey::generate(&mut SeededRng::from_u64(3205));
        let uik2 = SigningKey::generate(&mut s.w.rng);
        s.w.dir
            .set_uik(node_id, mb, uik2.kid(), hlc(T0_MS + 150 * MIN_MS), u64::MAX);
        let user2 = s.w.sign_plain(
            &s.w.nodes[home].signing,
            UserCert {
                local: s.w.users[B].local.clone(),
                mailbox: mb,
                uik_pk: uik2.public_key().to_bytes(),
                prev: None,
                kind: UserCertKind::NewAccount,
                rot_sig: None,
                moved: None,
            },
        );
        let cert = s.cert(&uik2, &kem, T0_MS, T0_MS + 365 * DAY_MS);
        let revoked = match case {
            "uik" => uik2.kid(),
            _ => s.w.users[B].devices[0].keys.kid(),
        };
        s.w.dir.revoke(revoked, hlc(T0_MS + 5 * MIN_MS));
        let open = s.open(T0_MS + 209 * MIN_MS);
        let g3 = s.release(
            T0_MS + 210 * MIN_MS,
            Which::K3,
            &s.k3(),
            open.oid(),
            &cert,
            &uik2.public_key(),
        );
        let file = |more: &[SignedObject]| {
            let mut f = s.file(more);
            f.certificates.push(user2.clone());
            f
        };
        let st = [open.clone(), g3.release.clone()];
        let d = s.device(&file(&st));
        assert_eq!(d.certified_grant, Some(Check::Failed(NOT_VALID)), "{case}");
        assert!(!d.could_open, "{case}");
        if case == "uik" {
            let mut with_rej = st.to_vec();
            with_rej.extend(s.code4(T0_MS + 211 * MIN_MS, vec![g3.release.clone()]));
            assert_eq!(
                s.verdict(&file(&with_rej)),
                Verdict::Stands(Blame::HomeNode)
            );
        }
    }
}

/// A which-2 receipt in the file dates the delivery by the DeliveryReceipt
/// also when its node dated it outside its allied window, since such a node
/// keeps to certificates valid then (§11.4 "The choice"): the span of row
/// 32 is for a file with no which-2 receipt at all. Here the node seals K2
/// and K3 to C2, not valid at the DeliveryReceipt, and dates its which-2
/// receipt after its allied window ends. Whether that receipt is only in
/// the file (where it gives no time and is not one of the file's counted
/// statements) or embedded in the device's code 4, the K3 grant fails on
/// the node's word and the code 4 stands against it.
#[test]
fn a_which_2_receipt_outside_the_allied_window_still_dates_the_delivery() {
    let mut s = story(3206, T0_MS + 10 * MIN_MS, T0_MS + 11 * MIN_MS);
    let kem2 = KemSecretKey::generate(&mut SeededRng::from_u64(3206));
    let t = T0_MS + 3 * HOUR_MS;
    let c2 = s.cert(&s.w.users[B].uik, &kem2, t - 1000, t + 365 * DAY_MS);
    let window_end = T0_MS + 5 * HOUR_MS;
    let g2 = s.release(
        window_end + HOUR_MS,
        Which::K2,
        &s.filed.k2,
        s.pred(),
        &c2,
        &s.uik1(),
    );
    let open = s.open(t + MIN_MS);
    let g3 = s.release(
        t + 2 * MIN_MS,
        Which::K3,
        &s.k3(),
        open.oid(),
        &c2,
        &s.uik1(),
    );
    let rej_k3 = s.code4(t + 3 * MIN_MS, vec![g3.release.clone()]);
    let rej_both = s.code4(t + 4 * MIN_MS, vec![g2.release.clone(), g3.release.clone()]);
    let home = s.w.users[B].home;
    let key = s.w.nodes[home].signing.public_key();
    s.w.dir.ally(key, 0, hlc(window_end));

    let base = [open.clone(), g3.release.clone()];
    // Without the which-2 receipt anywhere: the span, and not checked.
    let d = s.device(&s.file(&base));
    assert_eq!(d.certified_grant, Some(Check::NotChecked(UNDATED)));

    // The which-2 receipt only in the file, outside the window.
    let mut st = base.to_vec();
    st.push(g2.release.clone());
    let d = s.device(&s.file(&st));
    assert_eq!(d.certified_grant, Some(Check::Failed(NOT_VALID)));
    assert!(!d.could_open);
    let mut with_rej = st.clone();
    with_rej.extend(rej_k3.iter().cloned());
    assert_eq!(
        s.verdict(&s.file(&with_rej)),
        Verdict::Stands(Blame::HomeNode)
    );

    // Embedded in the device's code 4 only.
    let mut st = base.to_vec();
    st.extend(rej_both.iter().cloned());
    let d = s.device(&s.file(&st));
    assert_eq!(d.certified_grant, Some(Check::Failed(NOT_VALID)));
    assert_eq!(s.verdict(&s.file(&st)), Verdict::Stands(Blame::HomeNode));
}

/// The span ends at the earliest which-3 receipt: a later certified open
/// of the same delivery does not widen it. The node sealed both K3 grants
/// to a certificate valid only a month after the first of them; the second
/// open comes a day after that, but the first receipt still rules it out.
#[test]
fn the_earliest_which_3_receipt_closes_the_span() {
    let mut s = story(3207, T0_MS, T0_MS + MIN_MS);
    let kem = KemSecretKey::generate(&mut s.w.rng);
    let t = T0_MS + 3 * HOUR_MS;
    let future = s.cert(&s.w.users[B].uik, &kem, t + 30 * DAY_MS, t + 365 * DAY_MS);
    let open1 = s.open(t + MIN_MS);
    let g3a = s.release(
        t + 2 * MIN_MS,
        Which::K3,
        &s.k3(),
        open1.oid(),
        &future,
        &s.uik1(),
    );
    let open2 = s.open(t + 31 * DAY_MS);
    let g3b = s.release(
        t + 31 * DAY_MS + MIN_MS,
        Which::K3,
        &s.k3(),
        open2.oid(),
        &future,
        &s.uik1(),
    );
    let d = s.device(&s.file(&[open2.clone(), g3b.release.clone()]));
    assert_eq!(d.certified_grant, Some(Check::NotChecked(UNDATED)));
    let d = s.device(&s.file(&[
        open1.clone(),
        g3a.release.clone(),
        open2.clone(),
        g3b.release.clone(),
    ]));
    assert_eq!(d.certified_grant, Some(Check::Failed(NOT_VALID)));
}

/// The tests that do not depend on time fail as before when the delivery
/// is undated: a certificate of B's device key for another mailbox of the
/// same home node, and one for B's mailbox under a UserCert another node
/// signed, are not B's device's for this delivery whenever it was made.
/// Each is sealed to correctly, and each is valid at the DeliveryReceipt.
#[test]
fn the_tests_that_do_not_depend_on_time_still_fail() {
    for case in ["other mailbox", "other node"] {
        let mut s = story(3208, T0_MS, T0_MS + MIN_MS);
        let home = s.w.users[B].home;
        let signer_node = if case == "other node" {
            (home + 1) % 3
        } else {
            home
        };
        let mailbox = if case == "other node" {
            s.w.users[B].mailbox
        } else {
            mm_core::ids::MailboxId(s.w.rng.bytes())
        };
        let kem = KemSecretKey::generate(&mut s.w.rng);
        let uik = SigningKey::generate(&mut s.w.rng);
        let user = s.w.sign_plain(
            &s.w.nodes[signer_node].signing,
            UserCert {
                local: "someone".to_owned(),
                mailbox,
                uik_pk: uik.public_key().to_bytes(),
                prev: None,
                kind: UserCertKind::NewAccount,
                rot_sig: None,
                moved: None,
            },
        );
        let node_id = s.w.nodes[signer_node].id();
        s.w.dir.set_uik(node_id, mailbox, uik.kid(), 0, u64::MAX);
        let d = &s.w.users[B].devices[0];
        let cert = s.w.sign_plain(
            &uik,
            DeviceCert {
                device_pk: d.keys.signing.public_key().to_bytes(),
                kem_pk: kem.public_key().0.to_vec(),
                name: "device 0".to_owned(),
                primary: true,
                not_before: T0_MS - DAY_MS,
                not_after: T0_MS + 365 * DAY_MS,
                mailbox,
                suite: 1,
            },
        );
        let t = T0_MS + 3 * HOUR_MS;
        let open = s.open(t + MIN_MS);
        let g3 = s.release_raw(t + 2 * MIN_MS, Which::K3, &s.k3(), open.oid(), &kem, &cert);
        let st = [open.clone(), g3.release.clone()];
        let file = |more: &[SignedObject]| {
            let mut f = s.file(more);
            f.certificates.push(user.clone());
            f
        };
        let dr = s.device(&file(&st));
        assert_eq!(dr.certified_grant, Some(Check::Failed(NOT_VALID)), "{case}");
        let mut with_rej = st.to_vec();
        with_rej.extend(s.code4(t + 3 * MIN_MS, vec![g3.release.clone()]));
        assert_eq!(
            s.verdict(&file(&with_rej)),
            Verdict::Stands(Blame::HomeNode),
            "{case}"
        );
    }
}

/// With an unsynced clock the verifier does not enforce `not_after`
/// (§13.3), in the span as at a single time: a certificate valid only after
/// the which-3 receipt is still ruled out; one that lapsed long ago is
/// valid at the DeliveryReceipt itself and checks; the renewal of the probe
/// is not checked; and a lapsed certificate under an identity key that
/// counts only after the DeliveryReceipt is not checked either, since an
/// unsynced node may rightly choose it.
#[test]
fn an_unsynced_verifier_keeps_to_not_before_alone() {
    for case in ["renewal", "future", "lapsed", "lapsed, new uik"] {
        let mut s = story(3210, T0_MS, T0_MS + MIN_MS);
        s.w.dir.set_tolerance(None);
        let kem = KemSecretKey::generate(&mut s.w.rng);
        let uik2 = SigningKey::generate(&mut s.w.rng);
        let t = T0_MS + 3 * HOUR_MS;
        let (nb, na) = match case {
            "renewal" => (t - 1000, t + 365 * DAY_MS),
            "future" => (t + 30 * DAY_MS, t + 365 * DAY_MS),
            _ => (T0_MS - 400 * DAY_MS, T0_MS - 2 * DAY_MS),
        };
        let mut extra = vec![];
        let (cert, signer) = if case == "lapsed, new uik" {
            let home = s.w.users[B].home;
            let node_id = s.w.nodes[home].id();
            let mb = s.w.users[B].mailbox;
            s.w.dir
                .set_uik(node_id, mb, uik2.kid(), hlc(T0_MS + 150 * MIN_MS), u64::MAX);
            extra.push(s.w.sign_plain(
                &s.w.nodes[home].signing,
                UserCert {
                    local: s.w.users[B].local.clone(),
                    mailbox: mb,
                    uik_pk: uik2.public_key().to_bytes(),
                    prev: None,
                    kind: UserCertKind::NewAccount,
                    rot_sig: None,
                    moved: None,
                },
            ));
            (s.cert(&uik2, &kem, nb, na), uik2.public_key())
        } else {
            (s.cert(&s.w.users[B].uik, &kem, nb, na), s.uik1())
        };
        let open = s.open(t + MIN_MS);
        let g3 = s.release(
            t + 2 * MIN_MS,
            Which::K3,
            &s.k3(),
            open.oid(),
            &cert,
            &signer,
        );
        let mut f = s.file(&[open.clone(), g3.release.clone()]);
        f.certificates.extend(extra);
        let d = s.device(&f);
        let want = match case {
            "future" => Check::Failed(NOT_VALID),
            "lapsed" => Check::Passed,
            _ => Check::NotChecked(UNDATED),
        };
        assert_eq!(d.certified_grant, Some(want), "{case}");
    }
}

/// A certificate under an identity key of the mailbox that stopped counting
/// before the acceptance (replaced, never revoked) is ruled out over the
/// whole span: the node's own statements prove its release wrong, so the
/// K3 grant fails and a code 4 embedding only the which-3 receipt stands
/// against the node. Whoever holds the old key's private half could
/// otherwise have the node seal to a KEM key of their own, keep the which-2
/// receipt from the origin, and leave the check not made.
#[test]
fn a_certificate_under_an_identity_key_that_stopped_counting_fails() {
    let mut s = story(3209, T0_MS + 10 * MIN_MS, T0_MS + 11 * MIN_MS);
    let home = s.w.users[B].home;
    let node_id = s.w.nodes[home].id();
    let mb = s.w.users[B].mailbox;
    let u0 = SigningKey::generate(&mut s.w.rng);
    s.w.dir
        .set_uik(node_id, mb, u0.kid(), 0, hlc(T0_MS - DAY_MS));
    let user0 = s.w.sign_plain(
        &s.w.nodes[home].signing,
        UserCert {
            local: s.w.users[B].local.clone(),
            mailbox: mb,
            uik_pk: u0.public_key().to_bytes(),
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    );
    let kem = KemSecretKey::generate(&mut s.w.rng);
    let cert = s.cert(&u0, &kem, T0_MS - 365 * DAY_MS, T0_MS + 365 * DAY_MS);
    let open = s.open(T0_MS + HOUR_MS);
    let g3 = s.release(
        T0_MS + HOUR_MS + MIN_MS,
        Which::K3,
        &s.k3(),
        open.oid(),
        &cert,
        &u0.public_key(),
    );
    let file = |more: &[SignedObject]| {
        let mut f = s.file(more);
        f.certificates.push(user0.clone());
        f
    };
    let st = [open.clone(), g3.release.clone()];
    let d = s.device(&file(&st));
    assert_eq!(d.certified_grant, Some(Check::Failed(NOT_VALID)));
    let mut with_rej = st.to_vec();
    with_rej.extend(s.code4(T0_MS + HOUR_MS + 2 * MIN_MS, vec![g3.release.clone()]));
    assert_eq!(
        s.verdict(&file(&with_rej)),
        Verdict::Stands(Blame::HomeNode)
    );
}

/// The edges of the identity-key test: a UIK that stops counting exactly at
/// the acceptance's hlc counts at no time in the span, so the release is
/// ruled out; one that still counts at that hlc may have been current at an
/// honest first release made then, so the check is not made.
#[test]
fn an_identity_key_replaced_inside_the_span_is_not_ruled_out() {
    for (after, want, blame) in [
        (0, Check::Failed(NOT_VALID), Blame::HomeNode),
        (1, Check::NotChecked(UNDATED), Blame::Dispute),
    ] {
        let mut s = story(3210, T0_MS + 10 * MIN_MS, T0_MS + 11 * MIN_MS);
        // The AcceptReceipt's own hlc starts the span.
        let until = s.filed.entry.accept.header(&s.w.limits).unwrap().hlc + after;
        let home = s.w.users[B].home;
        let node_id = s.w.nodes[home].id();
        let mb = s.w.users[B].mailbox;
        let u0 = SigningKey::generate(&mut s.w.rng);
        s.w.dir.set_uik(node_id, mb, u0.kid(), 0, until);
        let user0 = s.w.sign_plain(
            &s.w.nodes[home].signing,
            UserCert {
                local: s.w.users[B].local.clone(),
                mailbox: mb,
                uik_pk: u0.public_key().to_bytes(),
                prev: None,
                kind: UserCertKind::NewAccount,
                rot_sig: None,
                moved: None,
            },
        );
        let kem = KemSecretKey::generate(&mut s.w.rng);
        let cert = s.cert(&u0, &kem, T0_MS - 365 * DAY_MS, T0_MS + 365 * DAY_MS);
        let open = s.open(T0_MS + HOUR_MS);
        let g3 = s.release(
            T0_MS + HOUR_MS + MIN_MS,
            Which::K3,
            &s.k3(),
            open.oid(),
            &cert,
            &u0.public_key(),
        );
        let file = |more: &[SignedObject]| {
            let mut f = s.file(more);
            f.certificates.push(user0.clone());
            f
        };
        let st = [open.clone(), g3.release.clone()];
        assert_eq!(s.device(&file(&st)).certified_grant, Some(want));
        let mut with_rej = st.to_vec();
        with_rej.extend(s.code4(T0_MS + HOUR_MS + 2 * MIN_MS, vec![g3.release.clone()]));
        assert_eq!(s.verdict(&file(&with_rej)), Verdict::Stands(blame));
    }
}

/// The other side of the identity-key test: a UIK that only starts counting
/// after the earliest which-3 receipt counts at no time in the span, so the
/// release is ruled out; one that starts counting exactly at that receipt's
/// hlc may have been current at a first release made then, so the check is
/// not made.
#[test]
fn an_identity_key_that_starts_counting_after_the_span_is_ruled_out() {
    for (after, want, blame) in [
        (1, Check::Failed(NOT_VALID), Blame::HomeNode),
        (0, Check::NotChecked(UNDATED), Blame::Dispute),
    ] {
        let mut s = story(3211, T0_MS + 10 * MIN_MS, T0_MS + 11 * MIN_MS);
        let home = s.w.users[B].home;
        let node_id = s.w.nodes[home].id();
        let mb = s.w.users[B].mailbox;
        let u2 = SigningKey::generate(&mut s.w.rng);
        let user2 = s.w.sign_plain(
            &s.w.nodes[home].signing,
            UserCert {
                local: s.w.users[B].local.clone(),
                mailbox: mb,
                uik_pk: u2.public_key().to_bytes(),
                prev: None,
                kind: UserCertKind::NewAccount,
                rot_sig: None,
                moved: None,
            },
        );
        let kem = KemSecretKey::generate(&mut s.w.rng);
        let cert = s.cert(&u2, &kem, T0_MS - 365 * DAY_MS, T0_MS + 365 * DAY_MS);
        let open = s.open(T0_MS + HOUR_MS);
        let g3 = s.release(
            T0_MS + HOUR_MS + MIN_MS,
            Which::K3,
            &s.k3(),
            open.oid(),
            &cert,
            &u2.public_key(),
        );
        // The earliest (here the only) which-3 receipt's hlc ends the span.
        let start = g3.release.header(&s.w.limits).unwrap().hlc + after;
        s.w.dir.set_uik(node_id, mb, u2.kid(), start, u64::MAX);
        let file = |more: &[SignedObject]| {
            let mut f = s.file(more);
            f.certificates.push(user2.clone());
            f
        };
        let st = [open.clone(), g3.release.clone()];
        assert_eq!(s.device(&file(&st)).certified_grant, Some(want));
        let mut with_rej = st.to_vec();
        with_rej.extend(s.code4(T0_MS + HOUR_MS + 2 * MIN_MS, vec![g3.release.clone()]));
        assert_eq!(s.verdict(&file(&with_rej)), Verdict::Stands(blame));
    }
}
