//! Discovery keys and the trust sync (design §7.3, §8.6, §9.4): op 13 is
//! served, and a key offered, only on a session whose trust sync is done
//! (Ready), and a key a Syncing peer answered BUSY is offered again.
//!
//! Real nodes over QUIC in the fault harness, each with a trust store, so
//! every session syncs the trust set before it is Ready.

mod common;

use std::time::Instant;

use common::{Net, Opts, Running, TURN, ms, now_ms, secs};
use mm_admission::beacon::DiscKey;
use mm_admission::object::{Revocation, revoke};
use mm_admission::sig::Signer;
use mm_testkit::LinkProfile;

/// N1, N2 and N3, each with a trust store, up and connected.
async fn genesis(net: &Net) -> (Running, Running, Running) {
    for n in ["N1", "N2", "N3"] {
        net.add_founded(n, Opts::genesis().with_store());
    }
    for n in ["N1", "N2", "N3"] {
        net.started(n).await;
    }
    for (a, b) in [("N1", "N2"), ("N2", "N3"), ("N1", "N3")] {
        net.wait(secs(30), &format!("{a} and {b} connected"), || {
            net.connected(a, b) && net.connected(b, a)
        })
        .await;
    }
    (
        net.running("N1").unwrap(),
        net.running("N2").unwrap(),
        net.running("N3").unwrap(),
    )
}

/// N3 is revoked at N1 while N1 and N2 are cut apart, and N1 rotates its
/// discovery key. When the link comes back, N2 must not take N1's new key
/// before its trust sync with N1 has brought the revocation: until then N2
/// still finds N3 allied and would hand the key on. Before the fix, N3
/// got the new key in 5 of 5 runs on a perfect link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_made_after_a_revocation_never_reaches_the_revoked_node() {
    let _turn = TURN.lock().await;
    let net = Net::new(800, LinkProfile::perfect());
    let (n1, n2, n3) = genesis(&net).await;
    let old = n1.disc.current_key().unwrap();

    net.mesh.net().cut("N1", "N2");
    net.wait(secs(30), "N1 and N2 apart", || {
        !net.connected("N1", "N2") && !net.connected("N2", "N1")
    })
    .await;

    let boot = net.boot("N3");
    let key = boot.identity();
    let now = now_ms();
    let rev = mm_admission::mint::revoke_self(
        &key,
        boot.kit.trust_set().unwrap().mesh_id(),
        Revocation {
            subject: key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: now - 60_000,
            last_good: None,
            evidence: Vec::new(),
        },
        mm_admission::mint::hlc(now - 60_000),
    )
    .unwrap();
    let oid = rev.oid();
    n1.handle.insert_trust(rev).unwrap();
    net.wait(secs(20), "N1 to rotate", || n1.disc.epoch() > old.epoch)
        .await;
    let new = n1.disc.current_key().unwrap();
    assert!(
        n3.disc.current_key().unwrap().epoch < new.epoch,
        "N3 had no session with N1 or N2 that could carry the new key yet"
    );

    net.mesh
        .net()
        .set_profile_both("N1", "N2", LinkProfile::perfect());
    let n2_trust = n2.handle.trust().unwrap();
    let t0 = Instant::now();
    let (mut n2_key_at, mut n2_rev_at) = (None, None);
    while t0.elapsed() < secs(30) {
        // The key is read first: if N2 holds it, the revocation, read
        // after, must be there too.
        let has_key = n2.disc.current_key().is_some_and(|k| k.epoch >= new.epoch);
        let has_rev = n2_trust.contains(&oid);
        if has_key && n2_key_at.is_none() {
            n2_key_at = Some(t0.elapsed());
        }
        if has_rev && n2_rev_at.is_none() {
            n2_rev_at = Some(t0.elapsed());
        }
        assert!(
            !has_key || has_rev,
            "N2 took the new key before the revocation, at {:?}",
            t0.elapsed()
        );
        let n3_epoch = n3.disc.current_key().map_or(0, |k| k.epoch);
        assert!(
            n3_epoch < new.epoch,
            "the revoked N3 got a key made after its revocation (epoch {n3_epoch}) at {:?}; \
             N2 took the key at {n2_key_at:?}, the revocation at {n2_rev_at:?}",
            t0.elapsed()
        );
        if has_key && has_rev && t0.elapsed() > secs(3) {
            break;
        }
        tokio::time::sleep(ms(2)).await;
    }
    assert!(
        n2_key_at.is_some() && n2_rev_at.is_some(),
        "N2 took the new key at {n2_key_at:?}, the revocation at {n2_rev_at:?}"
    );
    assert!(
        n3.disc.current_key().unwrap().epoch < new.epoch,
        "N3 stays behind"
    );
    net.shutdown().await;
}

/// On a slow link one side's trust sync can outlast the time the other
/// side's op 13 waits for it (half its request timeout): the call is
/// answered BUSY, and the key must be offered again until it is taken.
///
/// N2 starts with a newer key than N1, over a 150 ms link. N1's trust
/// sync is held back 3 s, so N1 is Ready long after N2, while its op 13
/// waits only 1 s. Before the fix a BUSY answer counted as answered, and
/// N1 never got the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_answered_busy_on_a_slow_link_is_offered_again_once_ready() {
    let _turn = TURN.lock().await;
    let net = Net::new(
        801,
        LinkProfile {
            latency: ms(150),
            ..LinkProfile::perfect()
        },
    );
    let newer = DiscKey {
        epoch: 2,
        key: [0x42; 32],
    };
    // N1's trust sync starts 3 s late, standing in for a slow link that
    // carries a large trust log; its op 13 waits 1 s for it.
    let mut n1 = Opts::genesis().with_store();
    n1.node.trust_sync_delay = secs(3);
    n1.node.request_timeout = secs(2);
    let mut n2 = Opts {
        key: Some(Some(newer.clone())),
        ..Opts::genesis().with_store()
    };
    n2.params.key_resend = ms(500);
    n2.params.key_resend_max = secs(2);
    net.add_founded("N1", n1);
    net.add_founded("N2", n2);
    let n1 = net.started("N1").await;
    let n2 = net.started("N2").await;
    net.wait(secs(30), "N1 to adopt epoch 2 from N2", || {
        n1.disc.current_key().as_ref() == Some(&newer)
    })
    .await;
    let (s1, s2) = (n1.disc.stats(), n2.disc.stats());
    assert!(
        s2.keys_busy >= 1,
        "N1 answered BUSY while it synced, or this test did not test the re-offer: {s2:?}"
    );
    assert_eq!(s1.keys_adopted, 1, "{s1:?}");
    net.shutdown().await;
}

/// The offering side waits for its own trust sync too. N2 holds its own
/// revocation (as a node does once it has heard of it from elsewhere);
/// N1 has not heard of it, and holds a newer key. N1's sync with N2
/// brings the revocation and ends the session: N1 must not hand N2 the
/// key before that, as it did when it offered at session up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_is_offered_only_after_the_offering_side_synced() {
    let _turn = TURN.lock().await;
    let net = Net::new(802, LinkProfile::perfect());
    let newer = DiscKey {
        epoch: 2,
        key: [0x42; 32],
    };
    net.add_founded("N2", Opts::genesis().with_store());
    let n2 = net.started("N2").await;
    let boot = net.boot("N2");
    let key = boot.identity();
    let now = now_ms();
    let rev = mm_admission::mint::revoke_self(
        &key,
        boot.kit.trust_set().unwrap().mesh_id(),
        Revocation {
            subject: key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: now - 60_000,
            last_good: None,
            evidence: Vec::new(),
        },
        mm_admission::mint::hlc(now - 60_000),
    )
    .unwrap();
    n2.handle.insert_trust(rev).unwrap();
    let mut n1 = Opts {
        key: Some(Some(newer.clone())),
        ..Opts::genesis().with_store()
    };
    n1.params.key_resend = ms(200);
    net.add_founded("N1", n1);
    let n1 = net.started("N1").await;
    let t0 = Instant::now();
    let mut met = false;
    while t0.elapsed() < secs(8) {
        met |= net.connected("N1", "N2") || net.connected("N2", "N1");
        assert_ne!(
            n2.disc.current_key().as_ref(),
            Some(&newer),
            "the revoked N2 got N1's key at {:?}; N1 {:?}",
            t0.elapsed(),
            n1.disc.stats()
        );
        tokio::time::sleep(ms(2)).await;
    }
    let opened = n1.handle.stats().unwrap().sessions_opened;
    assert!(
        met || opened > 0,
        "N1 and N2 never had a session: nothing was tested"
    );
    assert_eq!(n1.disc.stats().keys_sent, 0, "{:?}", n1.disc.stats());
    net.shutdown().await;
}
