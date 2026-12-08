//! Design v1.4 row 31 (mends row 30): a ReleaseReceipt carries the
//! DeviceCert its grant is sealed to (key 23). The device opens a grant
//! with that certificate's key, which must be one of its own, and the K3
//! grant's must be the K2 grant's. The evidence checker recomputes each
//! grant with the carried certificate alone, fails only on the node's own
//! signed word, leaves the check undone when the file holds no UserCert
//! for the certificate's identity key, and reports which certificate each
//! checked grant used.
//!
//! The first test is the Cryptographer's probe of row 30
//! (`reviews/newest-cert-row30-probes/arch_probe_row30.rs`): before row 31,
//! a file that left out the device's renewal made the honest home node
//! look guilty (code 9 stood against it, code 4 too).

use crate::common;

use common::*;
use mm_core::object::{ObjectType, SignedObject};
use mm_core::types::{
    DeviceCert, EvidenceBundle, ReadReceipt, ReadStatus, ReceiptRequest, RecipientEntry,
    RejectCode, ReleaseReceipt, UserCert, UserCertKind, Which,
};
use mm_crypto::evidence::{self, Blame, Check, GrantCert, Report, Verdict};
use mm_crypto::open::{self, OwnKem};
use mm_crypto::receipt;
use mm_crypto::seal::SealOptions;
use mm_crypto::sig::{Signer as _, SigningKey};
use mm_crypto::{KemSecretKey, node};

const A: usize = 0;
const B: usize = 1;

fn req(certified: bool) -> ReceiptRequest {
    ReceiptRequest {
        read: certified,
        certified_read: certified,
    }
}

fn check(w: &World, file: &EvidenceBundle) -> Report {
    evidence::verify(file, &w.mesh, &w.dir, &w.limits).unwrap()
}

/// A DeviceCert for B's device 0 signed by `uik`, with `kem` and the given
/// validity (milliseconds).
fn cert_for(
    w: &World,
    uik: &SigningKey,
    kem: &KemSecretKey,
    not_before: u64,
    not_after: u64,
) -> SignedObject {
    let d = &w.users[B].devices[0];
    w.sign_plain(
        uik,
        DeviceCert {
            device_pk: d.keys.signing.public_key().to_bytes(),
            kem_pk: kem.public_key().0.to_vec(),
            name: "device 0".to_owned(),
            primary: true,
            not_before,
            not_after,
            mailbox: w.users[B].mailbox,
            suite: 1,
        },
    )
}

/// B's device 0 renews: C2, with a fresh KEM key, valid from just before
/// T0 (as the probe has it). C1 is the World's own certificate.
struct Renewed {
    w: World,
    kem2: KemSecretKey,
    c2: SignedObject,
}

fn renewed(seed: u64) -> Renewed {
    let mut w = World::new(seed, 3, 1);
    let kem2 = KemSecretKey::generate(&mut w.rng);
    let c2 = cert_for(
        &w,
        &w.users[B].uik,
        &kem2,
        T0_MS - 1000,
        T0_MS + 365 * DAY_MS,
    );
    Renewed { w, kem2, c2 }
}

impl Renewed {
    fn c1(&self) -> SignedObject {
        self.w.users[B].devices[0].cert.clone()
    }

    /// The device's own certificates and their KEM private keys.
    fn own(&self) -> Vec<OwnKem> {
        let d = &self.w.users[B].devices[0];
        vec![
            OwnKem {
                cert: d.cert.oid(),
                secret: d.keys.kem.clone(),
            },
            OwnKem {
                cert: self.c2.oid(),
                secret: self.kem2.clone(),
            },
        ]
    }
}

/// The honest home node's release of `key` to `cert` (the chosen one):
/// the grant sealed by `release_grant` and the receipt carrying `cert`.
fn release_to(
    w: &World,
    delivered: &Delivered,
    which: Which,
    key: &[u8; 32],
    predecessor: mm_core::ids::Oid,
    cert: &SignedObject,
) -> mm_core::types::Grant {
    let home = w.users[B].home;
    let dev = &w.users[B].devices[0];
    let r = node::release_grant(
        key,
        which,
        delivered.delivery.body(),
        &dev.keys.kid(),
        &w.verified_cert(B, cert),
        &w.mesh,
    )
    .unwrap();
    assert_eq!(r.cert, *cert);
    w.grant_from_cert(
        B,
        0,
        delivered,
        which,
        r.grant,
        predecessor,
        &w.nodes[home].signing,
        cert.clone(),
    )
}

/// A grant of `key` sealed to `kem`, whatever `cert` the receipt carries
/// (a faulty node).
#[allow(clippy::too_many_arguments)]
fn release_mismatched(
    w: &World,
    delivered: &Delivered,
    which: Which,
    key: &[u8; 32],
    predecessor: mm_core::ids::Oid,
    kem: &KemSecretKey,
    cert: &SignedObject,
) -> mm_core::types::Grant {
    let home = w.users[B].home;
    let dev = &w.users[B].devices[0];
    let sealed = mm_crypto::grant::seal_grant(
        key,
        &delivered.delivery.body().nonce,
        which,
        &dev.keys.kid(),
        &kem.public_key(),
        &w.mesh,
        &delivered.delivery.body().msg_id,
    )
    .unwrap();
    w.grant_from_cert(
        B,
        0,
        delivered,
        which,
        sealed,
        predecessor,
        &w.nodes[home].signing,
        cert.clone(),
    )
}

fn device_check(
    r: &Renewed,
    filed: &Filed,
    delivered: &Delivered,
    which: Which,
    predecessor: mm_core::ids::Oid,
    g: &mm_core::types::Grant,
    k2_cert: Option<&mm_core::ids::Oid>,
) -> Result<open::Granted, RejectCode> {
    let ctx = r.w.device_ctx(B, 0);
    open::check_grant(
        &ctx,
        &r.own(),
        &filed.entry,
        &delivered.delivery,
        predecessor,
        which,
        g,
        k2_cert,
    )
}

/// The probe of row 30, mended: the node seals to the newest certificate
/// C2 and the receipt carries it. Whether or not the file also holds C2 as
/// a certificate, the grant checks against C2, the checker names C2, a
/// false code 9 is refuted and a code 4 is a dispute, never against the
/// honest node.
#[test]
fn a_file_missing_the_renewal_no_longer_blames_the_node() {
    let mut r = renewed(3031);
    let sm = r.w.compose(A, &[B], "row 31", req(false));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g = release_to(&r.w, &delivered, Which::K2, &filed.k2, pred, &r.c2);

    // The device opens it with C2's key, the one the receipt carries.
    let granted = device_check(&r, &filed, &delivered, Which::K2, pred, &g, None).unwrap();
    assert_eq!(granted.cert, r.c2.oid());
    assert_eq!(*granted.key, *filed.k2);

    let w = &r.w;
    let mk = |extra: &[SignedObject], more: Vec<SignedObject>| {
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g.release.clone(),
        ];
        st.extend(more);
        let mut f = w.evidence(A, &sent, &[B], st, vec![]);
        f.certificates.extend(extra.iter().cloned());
        f
    };
    let want = vec![GrantCert {
        which: Which::K2,
        cert: r.c2.oid(),
    }];
    for extra in [&[][..], std::slice::from_ref(&r.c2)] {
        let report = check(w, &mk(extra, vec![]));
        let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
        assert_eq!(
            d.grant,
            Check::Passed,
            "file with C2: {}",
            !extra.is_empty()
        );
        assert!(d.could_open);
        assert_eq!(d.grant_certs, want);
        assert!(report.problems.is_empty(), "{:?}", report.problems);
    }
    // The rejections the probe ran: code 9 refuted, code 4 a dispute.
    for (code, verdict) in [
        (9u64, Verdict::Refuted),
        (4u64, Verdict::Stands(Blame::Dispute)),
    ] {
        let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), code, vec![g.release.clone()]);
        for extra in [&[][..], std::slice::from_ref(&r.c2)] {
            let report = check(w, &mk(extra, vec![rej.clone(), stamp.clone()]));
            let rr = report.recipient(&w.users[B].mailbox).unwrap();
            assert_eq!(
                rr.rejections[0].verdict,
                verdict,
                "code {code}, file with C2: {}",
                !extra.is_empty()
            );
        }
    }
    // The C1-only file without any receipt is unchanged: nothing to check.
    let bare = {
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
        ];
        check(w, &w.evidence(A, &sent, &[B], st, vec![]))
    };
    let d = &bare.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert!(matches!(d.grant, Check::NotChecked(_)));
    assert!(d.grant_certs.is_empty());
}

/// A grant to the older certificate C1, valid at the delivery, is a good
/// grant (row 30 "The device"): the checker passes it and names C1.
#[test]
fn a_grant_to_an_older_valid_certificate_checks_and_names_it() {
    let mut r = renewed(3132);
    let sm = r.w.compose(A, &[B], "older", req(false));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let c1 = r.c1();
    let g = release_to(&r.w, &delivered, Which::K2, &filed.k2, pred, &c1);
    let granted = device_check(&r, &filed, &delivered, Which::K2, pred, &g, None).unwrap();
    assert_eq!(granted.cert, c1.oid());
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        g.release.clone(),
    ];
    let mut f = r.w.evidence(A, &sent, &[B], st, vec![]);
    f.certificates.push(r.c2.clone());
    let report = check(&r.w, &f);
    let d = &report.recipient(&r.w.users[B].mailbox).unwrap().devices[0];
    assert_eq!(d.grant, Check::Passed);
    assert_eq!(
        d.grant_certs,
        vec![GrantCert {
            which: Which::K2,
            cert: c1.oid()
        }]
    );
}

/// A node that names C1 in its receipt and seals the grant to C2's key:
/// the device refuses it (code 4), and the checker fails the grant on the
/// node's own receipt, so a code 9 and the device's code 4 both stand
/// against the node.
#[test]
fn a_node_naming_one_certificate_and_sealing_to_another_fails() {
    let mut r = renewed(3133);
    let sm = r.w.compose(A, &[B], "named C1", req(false));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let c1 = r.c1();
    let g = release_mismatched(&r.w, &delivered, Which::K2, &filed.k2, pred, &r.kem2, &c1);
    assert_eq!(
        device_check(&r, &filed, &delivered, Which::K2, pred, &g, None).err(),
        Some(RejectCode::GrantMismatch),
        "the device opens with the carried certificate's key alone"
    );
    let w = &r.w;
    for code in [9u64, 4] {
        let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), code, vec![g.release.clone()]);
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g.release.clone(),
            rej,
            stamp,
        ];
        let mut f = w.evidence(A, &sent, &[B], st, vec![]);
        f.certificates.push(r.c2.clone());
        let report = check(w, &f);
        let rr = report.recipient(&w.users[B].mailbox).unwrap();
        assert!(rr.devices[0].grant.failed(), "{:?}", rr.devices[0].grant);
        assert!(!rr.devices[0].could_open);
        assert!(rr.devices[0].grant_certs.is_empty());
        assert_eq!(
            rr.rejections[0].verdict,
            Verdict::Stands(Blame::HomeNode),
            "code {code}"
        );
    }
}

/// A certified message: K2 and K3 both to C2. The device checks the K3
/// grant against the K2 grant's certificate; the checker reports both.
/// Then a node that grants K3 to C1 (sealed correctly to C1's key): the
/// device refuses it, and the checker fails the delivery's grants since
/// its receipts carry different certificates, so a code 9, or a code 4
/// embedding that K3 receipt, stands against the node.
#[test]
fn k3_must_carry_the_k2_certificate() {
    let mut r = renewed(3134);
    let sm = r.w.compose(A, &[B], "certified", req(true));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions {
            compress: true,
            certified: true,
        },
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g2 = release_to(&r.w, &delivered, Which::K2, &filed.k2, pred, &r.c2);
    let k2 = device_check(&r, &filed, &delivered, Which::K2, pred, &g2, None).unwrap();
    let open_rr = r.w.sign_device(
        &r.w.users[B].devices[0],
        receipt::certified_open(sent.msg_id, pred),
    );
    let k3_escrow = filed.k3.clone().unwrap();
    let c1 = r.c1();

    // Honest: K3 to C2 as well.
    let g3 = release_to(
        &r.w,
        &delivered,
        Which::K3,
        &k3_escrow,
        open_rr.oid(),
        &r.c2,
    );
    let k3 = device_check(
        &r,
        &filed,
        &delivered,
        Which::K3,
        open_rr.oid(),
        &g3,
        Some(&k2.cert),
    )
    .unwrap();
    r.w.open_mail(&filed, B, 0, &delivered, &k2.key, Some(&k3.key))
        .unwrap();
    // A K3 check needs the K2 grant's certificate.
    assert!(device_check(&r, &filed, &delivered, Which::K3, open_rr.oid(), &g3, None).is_err());
    let w = &r.w;
    let mk = |g3: &mm_core::types::Grant, more: Vec<SignedObject>| {
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g2.release.clone(),
            open_rr.clone(),
            g3.release.clone(),
        ];
        st.extend(more);
        w.evidence(A, &sent, &[B], st, vec![])
    };
    let report = check(w, &mk(&g3, vec![]));
    let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert_eq!(d.grant, Check::Passed);
    assert_eq!(d.certified_grant, Some(Check::Passed));
    assert!(d.could_open);
    assert_eq!(
        d.grant_certs,
        vec![
            GrantCert {
                which: Which::K2,
                cert: r.c2.oid()
            },
            GrantCert {
                which: Which::K3,
                cert: r.c2.oid()
            },
        ]
    );

    // Faulty: K3 to C1, sealed correctly to C1's key.
    let bad3 = release_to(&r.w, &delivered, Which::K3, &k3_escrow, open_rr.oid(), &c1);
    assert_eq!(
        device_check(
            &r,
            &filed,
            &delivered,
            Which::K3,
            open_rr.oid(),
            &bad3,
            Some(&k2.cert)
        )
        .err(),
        Some(RejectCode::GrantMismatch)
    );
    let report = check(w, &mk(&bad3, vec![]));
    let d = &report.recipient(&w.users[B].mailbox).unwrap().devices[0];
    assert_eq!(
        d.certified_grant,
        Some(Check::Failed(
            "releases of one delivery carry different certificates"
        ))
    );
    assert!(!d.could_open);
    assert!(d.grant_certs.is_empty());
    for (code, embedded) in [
        (9u64, vec![g2.release.clone(), bad3.release.clone()]),
        (4u64, vec![g2.release.clone(), bad3.release.clone()]),
    ] {
        let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), code, embedded);
        let report = check(w, &mk(&bad3, vec![rej, stamp]));
        let rr = report.recipient(&w.users[B].mailbox).unwrap();
        assert_eq!(
            rr.rejections[0].verdict,
            Verdict::Stands(Blame::HomeNode),
            "code {code}"
        );
    }
    // The file holds the honest K3 receipt; the device's code 4 embeds the
    // one to C1 it was given: the node is proven wrong by the embedded
    // receipt alone.
    let (rej, stamp) = w.reject_with(
        &filed,
        B,
        0,
        Some(pred),
        4,
        vec![g2.release.clone(), bad3.release.clone()],
    );
    let report = check(w, &mk(&g3, vec![rej, stamp]));
    let rr = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(rr.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}

/// The renewal is signed by a new identity key whose UserCert the file
/// leaves out: the grant check is not made, never failed, and a false
/// code 9 is left unsettled. With the UserCert, it checks and is refuted.
#[test]
fn a_missing_usercert_leaves_the_grant_not_checked() {
    let mut w = World::new(3135, 3, 1);
    let home = w.users[B].home;
    let node_id = w.nodes[home].id();
    let mb = w.users[B].mailbox;
    let uik2 = SigningKey::generate(&mut w.rng);
    w.dir.set_uik(node_id, mb, uik2.kid(), 0, u64::MAX);
    let user2 = w.sign_plain(
        &w.nodes[home].signing,
        UserCert {
            local: w.users[B].local.clone(),
            mailbox: mb,
            uik_pk: uik2.public_key().to_bytes(),
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    );
    let kem2 = KemSecretKey::generate(&mut w.rng);
    let c2 = cert_for(&w, &uik2, &kem2, T0_MS - 1000, T0_MS + 365 * DAY_MS);
    let sm = w.compose(A, &[B], "new uik", req(false));
    let sent = w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = w.file(&sent, B);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    // The node's release: release_grant needs the cert verified under uik2.
    let verified =
        mm_crypto::sig::verify::<DeviceCert>(&c2, &uik2.public_key(), &w.mesh, &w.limits).unwrap();
    let rel = node::release_grant(
        &filed.k2,
        Which::K2,
        delivered.delivery.body(),
        &w.users[B].devices[0].keys.kid(),
        &verified,
        &w.mesh,
    )
    .unwrap();
    let g = w.grant_from_cert(
        B,
        0,
        &delivered,
        Which::K2,
        rel.grant,
        pred,
        &w.nodes[home].signing,
        c2.clone(),
    );
    let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), 9, vec![g.release.clone()]);
    let mk = |with_user: bool| {
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g.release.clone(),
            rej.clone(),
            stamp.clone(),
        ];
        let mut f = w.evidence(A, &sent, &[B], st, vec![]);
        if with_user {
            f.certificates.push(user2.clone());
        }
        f
    };
    let without = check(&w, &mk(false));
    let rr = without.recipient(&mb).unwrap();
    assert_eq!(
        rr.devices[0].grant,
        Check::NotChecked("the UIK of the carried certificate is not in the file")
    );
    assert!(rr.devices[0].grant_certs.is_empty());
    assert!(matches!(rr.rejections[0].verdict, Verdict::Unsettled(_)));
    let with = check(&w, &mk(true));
    let rr = with.recipient(&mb).unwrap();
    assert_eq!(rr.devices[0].grant, Check::Passed);
    assert_eq!(rr.rejections[0].verdict, Verdict::Refuted);
    assert_eq!(
        rr.devices[0].grant_certs,
        vec![GrantCert {
            which: Which::K2,
            cert: c2.oid()
        }]
    );
}

/// The carried certificate must be this device's, valid at the delivery:
/// one that expired long before, one of another device, one whose identity
/// key does not count for the mailbox, and one whose device key was
/// revoked before the delivery each fail the grant check on the node's
/// word, even when the grant is sealed correctly to its key.
#[test]
fn a_carried_certificate_not_valid_for_the_device_fails() {
    for case in ["expired", "other device", "uik not current", "revoked"] {
        let mut w = World::new(3136, 3, 1);
        let home = w.users[B].home;
        let kem = KemSecretKey::generate(&mut w.rng);
        // The UserCert of a past identity key, for the "uik not current"
        // case: the file holds it, so the check is made.
        let mut past_user = None;
        let cert = match case {
            "expired" => cert_for(
                &w,
                &w.users[B].uik,
                &kem,
                T0_MS - 400 * DAY_MS,
                T0_MS - 35 * DAY_MS,
            ),
            "other device" => {
                let keys = mm_crypto::DeviceKeys::generate(&mut w.rng);
                w.sign_plain(
                    &w.users[B].uik,
                    DeviceCert {
                        device_pk: keys.signing.public_key().to_bytes(),
                        kem_pk: kem.public_key().0.to_vec(),
                        name: "device 1".to_owned(),
                        primary: false,
                        not_before: T0_MS - DAY_MS,
                        not_after: T0_MS + 365 * DAY_MS,
                        mailbox: w.users[B].mailbox,
                        suite: 1,
                    },
                )
            }
            "uik not current" => {
                let uik0 = SigningKey::generate(&mut w.rng);
                let node_id = w.nodes[home].id();
                let mb = w.users[B].mailbox;
                w.dir.set_uik(node_id, mb, uik0.kid(), 0, 1);
                let user0 = w.sign_plain(
                    &w.nodes[home].signing,
                    UserCert {
                        local: w.users[B].local.clone(),
                        mailbox: mb,
                        uik_pk: uik0.public_key().to_bytes(),
                        prev: None,
                        kind: UserCertKind::NewAccount,
                        rot_sig: None,
                        moved: None,
                    },
                );
                past_user = Some(user0);
                cert_for(&w, &uik0, &kem, T0_MS - DAY_MS, T0_MS + 365 * DAY_MS)
            }
            _ => cert_for(
                &w,
                &w.users[B].uik,
                &kem,
                T0_MS - DAY_MS,
                T0_MS + 365 * DAY_MS,
            ),
        };
        let sm = w.compose(A, &[B], case, req(false));
        let sent = w.submit(
            A,
            &sm,
            &[B],
            SealOptions::default(),
            |_: &mut RecipientEntry| {},
        );
        let filed = w.file(&sent, B);
        let delivered = w.deliver(&filed, B, 0).unwrap();
        let pred = delivered.delivery.oid();
        if case == "revoked" {
            // Revoked before the delivery: the whole device, so the
            // checker also says it was not valid at the delivery.
            let kid = w.users[B].devices[0].keys.kid();
            w.dir.revoke(kid, hlc(T0_MS - 1));
        }
        let g = release_mismatched(&w, &delivered, Which::K2, &filed.k2, pred, &kem, &cert);
        let (rej, stamp) = w.reject_with(&filed, B, 0, Some(pred), 9, vec![g.release.clone()]);
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g.release.clone(),
            rej,
            stamp,
        ];
        let mut f = w.evidence(A, &sent, &[B], st, vec![]);
        f.certificates.extend(past_user);
        let report = check(&w, &f);
        let rr = report.recipient(&w.users[B].mailbox).unwrap();
        let d = &rr.devices[0];
        eprintln!("{case}: {:?}", d.grant);
        assert!(d.grant.failed(), "{case}: {:?}", d.grant);
        assert!(!d.could_open, "{case}");
        assert!(d.grant_certs.is_empty(), "{case}");
        if case != "revoked" {
            // (A revoked device's own rejection is not counted.)
            assert_eq!(
                rr.rejections[0].verdict,
                Verdict::Stands(Blame::HomeNode),
                "{case}"
            );
        }
    }
}

/// The device refuses a grant whose receipt carries a certificate that is
/// not one of its own, even one valid for it that it does not list.
#[test]
fn the_device_opens_only_with_its_own_certificates() {
    let mut r = renewed(3137);
    let sm = r.w.compose(A, &[B], "own", req(false));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g = release_to(&r.w, &delivered, Which::K2, &filed.k2, pred, &r.c2);
    let ctx = r.w.device_ctx(B, 0);
    let only_c1 = &r.own()[..1];
    assert_eq!(
        open::check_grant(
            &ctx,
            only_c1,
            &filed.entry,
            &delivered.delivery,
            pred,
            Which::K2,
            &g,
            None
        )
        .err(),
        Some(RejectCode::GrantMismatch)
    );
    // An `own` list that pairs C2's oid with C1's key is refused too.
    let d = &r.w.users[B].devices[0];
    let paired_wrong = [OwnKem {
        cert: r.c2.oid(),
        secret: d.keys.kem.clone(),
    }];
    assert!(
        open::check_grant(
            &ctx,
            &paired_wrong,
            &filed.entry,
            &delivered.delivery,
            pred,
            Which::K2,
            &g,
            None
        )
        .is_err()
    );
}

/// The node's `release_grant` takes the key from the certificate and
/// refuses one of another device or mailbox.
#[test]
fn release_grant_takes_the_key_from_the_certificate() {
    let mut r = renewed(3138);
    let sm = r.w.compose(A, &[B], "release", req(false));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let w = &r.w;
    let kid = w.users[B].devices[0].keys.kid();
    let c2 = w.verified_cert(B, &r.c2);
    let rel = node::release_grant(
        &filed.k2,
        Which::K2,
        delivered.delivery.body(),
        &kid,
        &c2,
        &w.mesh,
    )
    .unwrap();
    let expected = mm_crypto::grant::seal_grant(
        &filed.k2,
        &delivered.delivery.body().nonce,
        Which::K2,
        &kid,
        &r.kem2.public_key(),
        &w.mesh,
        &delivered.delivery.body().msg_id,
    )
    .unwrap();
    assert_eq!(rel.grant, expected);
    assert_eq!(rel.cert, r.c2);
    let body = node::release_receipt(
        delivered.delivery.oid(),
        delivered.delivery.body(),
        kid,
        Which::K2,
        &rel,
    );
    assert_eq!(body.cert, r.c2);
    // Another device's key.
    assert!(
        node::release_grant(
            &filed.k2,
            Which::K2,
            delivered.delivery.body(),
            &w.users[A].devices[0].keys.kid(),
            &c2,
            &w.mesh,
        )
        .is_err()
    );
    // Another user's certificate (another mailbox).
    let a_cert = w.verified_cert(A, &w.users[A].devices[0].cert);
    assert!(
        node::release_grant(
            &filed.k2,
            Which::K2,
            delivered.delivery.body(),
            &kid,
            &a_cert,
            &w.mesh,
        )
        .is_err()
    );
}

/// Key 23 is required and holds a DeviceCert; the sizes the design's model
/// gives on suite 1 (a 64-byte device name: DeviceCert 335 B,
/// ReleaseReceipt 692 B) hold within a few bytes, and a status-3 receipt
/// embedding four of them fits `max_object_bytes`.
#[test]
fn key_23_codec_and_sizes() {
    let w = World::new(3139, 3, 1);
    let d = &w.users[B].devices[0];
    let cert = w.sign_plain(
        &w.users[B].uik,
        DeviceCert {
            device_pk: d.keys.signing.public_key().to_bytes(),
            kem_pk: d.keys.kem_public().0.to_vec(),
            name: "d".repeat(64),
            primary: true,
            not_before: T0_MS,
            not_after: T0_MS + 365 * DAY_MS,
            mailbox: w.users[B].mailbox,
            suite: 1,
        },
    );
    let body = ReleaseReceipt {
        predecessor: mm_core::ids::Oid([7; 32]),
        msg_id: mm_core::MessageId([1; 32]),
        mailbox: w.users[B].mailbox,
        device: d.keys.kid(),
        wrap_hash: [8; 32],
        grant_hash: [9; 32],
        which: Which::K2,
        cert: cert.clone(),
    };
    let home = w.users[B].home;
    let rel = w.sign_plain(&w.nodes[home].signing, body.clone());
    let back = rel.parse::<ReleaseReceipt>(&w.limits).unwrap().body;
    assert_eq!(back, body);
    let (cert_len, rel_len) = (cert.to_bytes().len(), rel.to_bytes().len());
    eprintln!("suite 1, 64-byte name: DeviceCert {cert_len} B, ReleaseReceipt {rel_len} B");
    assert!(cert_len.abs_diff(335) <= 16, "{cert_len}");
    assert!(rel_len.abs_diff(692) <= 32, "{rel_len}");
    let rr = w.sign_device(
        d,
        ReadReceipt {
            msg_id: mm_core::MessageId([1; 32]),
            message: None,
            delivery: Some(mm_core::ids::Oid([7; 32])),
            status: ReadStatus::Rejected,
            reason: Some(4),
            accept: Some(mm_core::ids::Oid([10; 32])),
            releases: Some(vec![rel.clone(); 4]),
        },
    );
    eprintln!("status 3 with four: {} B", rr.to_bytes().len());
    assert!(rr.to_bytes().len() <= w.limits.max_object_bytes);
    assert!(rr.parse::<ReadReceipt>(&w.limits).is_ok());

    // Without key 23 it does not decode.
    let signed = w.sign_plain(&w.nodes[home].signing, NoCert(body.clone()));
    assert_eq!(signed.t(), ObjectType::ReleaseReceipt);
    assert!(signed.parse::<ReleaseReceipt>(&w.limits).is_err());
    // With something other than a DeviceCert in it, neither.
    let user_cert = w.users[B].user_cert.clone();
    assert_eq!(user_cert.t(), ObjectType::UserCert);
    let wrong = ReleaseReceipt {
        cert: user_cert,
        ..body.clone()
    };
    let signed = w.sign_plain(&w.nodes[home].signing, wrong);
    assert!(signed.parse::<ReleaseReceipt>(&w.limits).is_err());
}

/// A ReleaseReceipt body written without key 23.
struct NoCert(ReleaseReceipt);

impl mm_core::object::Body for NoCert {
    const TYPE: ObjectType = ObjectType::ReleaseReceipt;

    fn write_fields(&self, b: &mut mm_core::cbor::MapBuilder) {
        let r = &self.0;
        b.put(16, r.predecessor.0)
            .put(17, r.msg_id.0)
            .put(18, r.mailbox.0)
            .put(19, r.device.0)
            .put(20, r.wrap_hash)
            .put(21, r.grant_hash)
            .put(22, r.which as u8);
    }

    fn read_fields(_: &mm_core::object::Fields<'_>) -> Result<Self, mm_core::object::FormatError> {
        unreachable!("written only")
    }
}

/// Every receipt of a step must carry the grant its certificate gives, not
/// just one of them (§11.7). Two status-2 opens of one delivery each get a
/// which-3 receipt; that is no equivocation, since they name different
/// predecessors. When one of them carries a `grant_hash` that is not the
/// grant of the escrowed K3 to the carried certificate, the certified
/// grant fails on the node's own word and "could open" is withheld, even
/// though the other receipt is right (the row 31 review's mutation of
/// `all` into `any`).
#[test]
fn every_which_3_receipt_must_carry_the_right_grant() {
    let mut r = renewed(3138);
    let sm = r.w.compose(A, &[B], "two opens", req(true));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions {
            compress: true,
            certified: true,
        },
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let g2 = release_to(&r.w, &delivered, Which::K2, &filed.k2, pred, &r.c2);
    let k3 = filed.k3.clone().unwrap();
    let dev = &r.w.users[B].devices[0];
    let open1 =
        r.w.sign_device(dev, receipt::certified_open(sent.msg_id, pred));
    let open2 =
        r.w.sign_device(dev, receipt::certified_open(sent.msg_id, pred));
    assert_ne!(open1.oid(), open2.oid());
    let right = release_to(&r.w, &delivered, Which::K3, &k3, open1.oid(), &r.c2);
    // Sealed to C2's own key, so only the key inside is wrong.
    let wrong = release_mismatched(
        &r.w,
        &delivered,
        Which::K3,
        &[7u8; 32],
        open2.oid(),
        &r.kem2,
        &r.c2,
    );
    let w = &r.w;
    let mk = |k3_receipts: Vec<SignedObject>| {
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g2.release.clone(),
            open1.clone(),
            open2.clone(),
        ];
        st.extend(k3_receipts);
        w.evidence(A, &sent, &[B], st, vec![])
    };
    let mb = w.users[B].mailbox;

    // Both right: the certified grant passes.
    let both_right = release_to(w, &delivered, Which::K3, &k3, open2.oid(), &r.c2);
    let report = check(
        w,
        &mk(vec![right.release.clone(), both_right.release.clone()]),
    );
    let d = &report.recipient(&mb).unwrap().devices[0];
    assert_eq!(d.certified_grant, Some(Check::Passed));
    assert!(d.could_open);

    // One right, one wrong, in either order of the file.
    for k3_receipts in [
        vec![right.release.clone(), wrong.release.clone()],
        vec![wrong.release.clone(), right.release.clone()],
    ] {
        let report = check(w, &mk(k3_receipts));
        let d = &report.recipient(&mb).unwrap().devices[0];
        assert_eq!(d.grant, Check::Passed);
        assert_eq!(
            d.certified_grant,
            Some(Check::Failed(
                "the home node signed a ReleaseReceipt whose grant_hash is not that of the grant to the certificate it carries"
            ))
        );
        assert!(!d.could_open);
        assert_eq!(
            d.grant_certs,
            vec![GrantCert {
                which: Which::K2,
                cert: r.c2.oid()
            }]
        );
    }
}

/// The device's own check that the certificate a ReleaseReceipt carries is
/// its own in every field, its signing key, its mailbox and its KEM key,
/// and not only by `oid` in its list of own keys (§11.4 decryption step
/// 1, row 31). The list here pairs a certificate's `oid` with a KEM key the
/// certificate does not hold, as a client bug could, and the node seals to
/// that key: the grant opens and recomputes, so only this check refuses it
/// (the row 31 review's backup check in `open.rs`).
#[test]
fn the_device_checks_the_carried_certificate_field_by_field() {
    let mut r = renewed(3139);
    let sm = r.w.compose(A, &[B], "own fields", req(false));
    let sent = r.w.submit(
        A,
        &sm,
        &[B],
        SealOptions::default(),
        |_: &mut RecipientEntry| {},
    );
    let filed = r.w.file(&sent, B);
    let delivered = r.w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    // C1's KEM key: the one the node seals to and the list names.
    let kem1 = r.w.users[B].devices[0].keys.kem.clone();
    let other_device = mm_crypto::DeviceKeys::generate(&mut r.w.rng);
    let w = &r.w;
    let d = &w.users[B].devices[0];
    let with = |device_pk: [u8; 32], mailbox, kem_pk: Vec<u8>| {
        w.sign_plain(
            &w.users[B].uik,
            DeviceCert {
                device_pk,
                kem_pk,
                name: "device 0".to_owned(),
                primary: true,
                not_before: T0_MS - DAY_MS,
                not_after: T0_MS + 365 * DAY_MS,
                mailbox,
                suite: 1,
            },
        )
    };
    let own_pk = d.keys.signing.public_key().to_bytes();
    let kem1_pk = kem1.public_key().0.to_vec();
    let cases = [
        // Another KEM key: C2 itself, listed with C1's secret.
        ("kem key", r.c2.clone()),
        (
            "device key",
            with(
                other_device.signing.public_key().to_bytes(),
                w.users[B].mailbox,
                kem1_pk.clone(),
            ),
        ),
        ("mailbox", with(own_pk, w.users[A].mailbox, kem1_pk.clone())),
    ];
    let ctx = w.device_ctx(B, 0);
    for (case, cert) in cases {
        let own = vec![OwnKem {
            cert: cert.oid(),
            secret: kem1.clone(),
        }];
        let g = release_mismatched(w, &delivered, Which::K2, &filed.k2, pred, &kem1, &cert);
        let got = open::check_grant(
            &ctx,
            &own,
            &filed.entry,
            &delivered.delivery,
            pred,
            Which::K2,
            &g,
            None,
        );
        assert_eq!(got.err(), Some(RejectCode::GrantMismatch), "{case}");
    }
    // The same grant with a certificate that is C1 in every field opens.
    let own = vec![OwnKem {
        cert: d.cert.oid(),
        secret: kem1.clone(),
    }];
    let g = release_mismatched(w, &delivered, Which::K2, &filed.k2, pred, &kem1, &d.cert);
    let got = open::check_grant(
        &ctx,
        &own,
        &filed.entry,
        &delivered.delivery,
        pred,
        Which::K2,
        &g,
        None,
    )
    .unwrap();
    assert_eq!(got.cert, d.cert.oid());
}
