//! Discovery keys and the trust sync (design §7.3, §8.6, §9.4): op 13 is
//! served, and a key offered, only on a session whose trust sync is done
//! (Ready), and a key a Syncing peer answered BUSY is offered again. On a
//! Ready session op 13 is served only once the receiver holds what the
//! offering peer's trust log held when it offered, so a revocation whose
//! eager push was lost or delayed still comes before the key it caused.
//!
//! Real nodes over QUIC in the fault harness, each with a trust store, so
//! every session syncs the trust set before it is Ready.

mod common;

use std::collections::HashSet;
use std::time::{Duration, Instant};

use common::{Net, Opts, Running, TURN, ms, now_ms, secs};
use mm_admission::beacon::DiscKey;
use mm_admission::object::{Revocation, revoke};
use mm_admission::sig::Signer;
use mm_testkit::LinkProfile;

/// N1, N2 and N3, each with a trust store, up and connected.
async fn genesis(net: &Net) -> (Running, Running, Running) {
    genesis_with(net, Opts::genesis().with_store()).await
}

/// As [`genesis`], with N1 run as `n1` says.
async fn genesis_with(net: &Net, n1: Opts) -> (Running, Running, Running) {
    net.add_founded("N1", n1);
    for n in ["N2", "N3"] {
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

    let rev = revoke_n3(&net);
    let oid = rev.oid();
    let mut keys = LeakCheck::new([&n1, &n2, &n3]);
    n1.handle.insert_trust(rev).unwrap();
    net.wait(secs(20), "N1 to rotate", || n1.disc.epoch() > old.epoch)
        .await;
    let new = n1.disc.current_key().unwrap();
    assert!(
        keys.n3_leak(&n1, &n2, &n3).is_none(),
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
        let leak = keys.n3_leak(&n1, &n2, &n3);
        assert!(
            leak.is_none(),
            "the revoked N3 got a key made after its revocation (epoch {leak:?}) at {:?}; \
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
    assert!(keys.n3_leak(&n1, &n2, &n3).is_none(), "N3 stays behind");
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

/// Which discovery keys N3 must never hold once it is revoked: those
/// that N1 or N2 held before N3 did, and that none of the three held
/// before the revocation. N3 makes keys of its own once it learns of its
/// own revocation (it rotates as any node does, row 36), at the same epoch
/// as N1's new key: those leak nothing, so this compares key bytes, not
/// epochs.
struct LeakCheck {
    before: HashSet<[u8; 32]>,
    theirs: HashSet<[u8; 32]>,
    n3_own: HashSet<[u8; 32]>,
}

impl LeakCheck {
    /// Made just before the revocation is stored.
    fn new(nodes: [&Running; 3]) -> Self {
        let before = nodes
            .iter()
            .filter_map(|n| n.disc.current_key())
            .map(|k| k.key)
            .collect();
        Self {
            before,
            theirs: HashSet::new(),
            n3_own: HashSet::new(),
        }
    }

    /// One look. N1's and N2's keys are read before N3's, so a key that
    /// reached N3 through them is already theirs. Returns the epoch of
    /// N3's key if it is one of theirs.
    fn n3_leak(&mut self, n1: &Running, n2: &Running, n3: &Running) -> Option<u32> {
        for n in [n1, n2] {
            if let Some(k) = n.disc.current_key()
                && !self.before.contains(&k.key)
                && !self.n3_own.contains(&k.key)
            {
                self.theirs.insert(k.key);
            }
        }
        let k = n3.disc.current_key()?;
        if self.theirs.contains(&k.key) {
            return Some(k.epoch);
        }
        if !self.before.contains(&k.key) {
            self.n3_own.insert(k.key);
        }
        None
    }
}

/// N3's own Revocation of itself (as a compromised node would be
/// revoked), dated a minute ago.
fn revoke_n3(net: &Net) -> mm_admission::object::SignedObject {
    let boot = net.boot("N3");
    let key = boot.identity();
    let now = now_ms();
    mm_admission::mint::revoke_self(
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
    .unwrap()
}

/// N1, N2 and N3 all Ready with each other. N1 stores N3's revocation;
/// its eager push of it to N2 is lost or held back as `n1` says, and
/// N1 rotates its discovery key and offers the new key to N2, still on
/// the same Ready session. N2 must not take the key before it holds the
/// revocation: until then N3 looks allied to N2, which would hand the key
/// on to it. Before the fix N2 took the key first and N3 got it.
///
/// Once all are Ready, the N1-N2 link becomes `n1_n2`; N2 must take the
/// key within `within` of N1's rotation.
async fn revocation_push_lost_or_late(seed: u64, n1: Opts, n1_n2: LinkProfile, within: Duration) {
    let _turn = TURN.lock().await;
    let net = Net::new(seed, LinkProfile::perfect());
    let (n1, n2, n3) = genesis_with(&net, n1).await;
    let id = |n: &str| mm_net::PeerId(net.id(n).0);
    for (a, b) in [("N1", "N2"), ("N2", "N1"), ("N2", "N3"), ("N3", "N2")] {
        let h = net.running(a).unwrap().handle;
        net.wait(secs(30), &format!("{a} Ready with {b}"), || {
            h.trust_ready().unwrap().contains(&id(b))
        })
        .await;
    }
    let old = n1.disc.current_key().unwrap();
    assert!(n3.disc.current_key().unwrap().epoch >= old.epoch);
    net.net_profile("N1", "N2", n1_n2);

    let rev = revoke_n3(&net);
    let oid = rev.oid();
    let n2_trust = n2.handle.trust().unwrap();
    let pushes = n1.handle.stats().unwrap().trust_pushes;
    let mut keys = LeakCheck::new([&n1, &n2, &n3]);
    n1.handle.insert_trust(rev).unwrap();
    assert!(
        n1.handle.stats().unwrap().trust_pushes > pushes,
        "N1 pushed the revocation to N2"
    );

    let t0 = Instant::now();
    let (mut n2_key_at, mut n2_rev_at, mut n1_rotated_at) = (None, None, None);
    while t0.elapsed() < within + secs(8) {
        // One clock reading a look: the key and the revocation can both
        // land within one look, and must then get the same time.
        let now = t0.elapsed();
        if n1_rotated_at.is_none() && n1.disc.epoch() > old.epoch {
            n1_rotated_at = Some(now);
        }
        let new_epoch = n1.disc.epoch();
        // The key is read first: if N2 holds it, the revocation, read
        // after, must be there too.
        let has_key =
            n1_rotated_at.is_some() && n2.disc.current_key().is_some_and(|k| k.epoch >= new_epoch);
        let has_rev = n2_trust.contains(&oid);
        if has_key && n2_key_at.is_none() {
            n2_key_at = Some(now);
        }
        if has_rev && n2_rev_at.is_none() {
            n2_rev_at = Some(now);
        }
        assert!(
            !has_key || has_rev,
            "N2 took N1's new key before the revocation, at {now:?}"
        );
        let leak = keys.n3_leak(&n1, &n2, &n3);
        assert!(
            leak.is_none(),
            "the revoked N3 got a key made after its revocation (epoch {leak:?}) at {now:?}; \
             N1 rotated at {n1_rotated_at:?}, N2 took the key at {n2_key_at:?}, \
             the revocation at {n2_rev_at:?}"
        );
        if n2_key_at.is_some() && now > within.max(secs(8)) {
            break;
        }
        tokio::time::sleep(ms(2)).await;
    }
    let rotated = n1_rotated_at.expect("N1 rotated its key after the revocation");
    let took = n2_key_at.expect("N2 took N1's new key");
    let held = n2_rev_at.expect("N2 holds the revocation");
    assert!(held <= took, "{held:?} {took:?}");
    assert!(keys.n3_leak(&n1, &n2, &n3).is_none(), "N3 stays behind");
    // A held-back push had not reached N2 yet either: the test tested a
    // Ready session's catch-up, not the push.
    assert!(
        took < rotated + within,
        "N2 took the key only at {took:?}, N1 rotated at {rotated:?}"
    );
    net.shutdown().await;
}

/// The push is lost: no send of it gets an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_made_after_a_revocation_whose_push_was_lost_never_reaches_the_revoked_node() {
    let mut n1 = Opts::genesis().with_store();
    n1.node.trust_push_drops = u32::MAX;
    revocation_push_lost_or_late(803, n1, LinkProfile::perfect(), secs(4)).await;
}

/// The push is held back 6 s, as on a slow or lossy link, so the key's
/// offer, sent later on the same session, overtakes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_made_after_a_revocation_whose_push_was_delayed_never_reaches_the_revoked_node() {
    let mut n1 = Opts::genesis().with_store();
    n1.node.trust_push_delay = secs(6);
    revocation_push_lost_or_late(804, n1, LinkProfile::perfect(), secs(4)).await;
}

/// The push is lost on the slowest link of §19.2 (9.6 kbit/s, 600 ms
/// round trip, 2% loss) between N1 and N2: N2 still catches up and takes
/// the key, and N3 still never gets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_revocation_push_on_a_slow_lossy_link_still_keeps_the_key_from_the_revoked_node() {
    let mut n1 = Opts::genesis().with_store();
    n1.node.trust_push_drops = u32::MAX;
    let p1 = LinkProfile {
        latency: ms(300),
        jitter: ms(30),
        bandwidth_bytes_per_sec: Some(1200),
        loss: 0.02,
        ..LinkProfile::perfect()
    };
    revocation_push_lost_or_late(805, n1, p1, secs(30)).await;
}

/// op1 revokes N3, and N1 stores the Revocation (from its operator's
/// tools) while it does not count yet: op1's NodeCert of N3 is held, but
/// not the endorsements that give op1 rule K's power over N3 (§6.8), so
/// N3 stays allied by its own operator's NodeCert, and N1 has nothing to
/// rotate for. Then N1 is cut off from N2 (`cut`), or not, and the
/// endorsements arrive at N1: N3 is revoked there with no new
/// Revocation. N1 must rotate then, once, and no key made or held by a
/// node that already finds N3 revoked may reach N3.
///
/// Before the fix N1 rotated as the Revocation was stored, while N3 was
/// allied and could take that key, and not again once N3 was revoked.
/// Cut off, N1 kept a key that N3 held. (Joined, N2 rotated when the
/// power reached it, as a peer's Revocation waits there until it counts,
/// and N1 took N2's key.)
async fn power_arrives_later(seed: u64, cut: bool) {
    let _turn = TURN.lock().await;
    let mut net = Net::new(seed, LinkProfile::perfect());
    let power = net.late_power("N3");
    let (n1, n2, n3) = genesis(&net).await;
    let id = |n: &str| mm_net::PeerId(net.id(n).0);
    for (a, b) in [("N1", "N2"), ("N2", "N1"), ("N1", "N3"), ("N3", "N1")] {
        let h = net.running(a).unwrap().handle;
        net.wait(secs(30), &format!("{a} Ready with {b}"), || {
            h.trust_ready().unwrap().contains(&id(b))
        })
        .await;
    }
    let n3_id = net.id("N3");
    // Every key N3 ever held: a revoked node may keep them all.
    let mut n3_ever: HashSet<[u8; 32]> = HashSet::new();
    let n3_look = |ever: &mut HashSet<[u8; 32]>| {
        if let Some(k) = n3.disc.current_key() {
            ever.insert(k.key);
        }
    };
    let old = n1.disc.current_key().unwrap();
    n1.handle.insert_trust(power.cert.clone()).unwrap();
    n1.handle.insert_trust(power.revocation.clone()).unwrap();
    // Stored, not counting: N3 stays allied at N1. Long enough for a
    // rotation planned now (rotation_jitter 300 ms) to be made.
    let t0 = Instant::now();
    while t0.elapsed() < secs(1) {
        assert!(n1.disc.is_allied(&n3_id), "N3 revoked before the power");
        n3_look(&mut n3_ever);
        tokio::time::sleep(ms(2)).await;
    }
    let early = n1.disc.current_key().unwrap();
    let rotations = n1.disc.stats().rotations;
    if cut {
        net.mesh.net().cut("N1", "N2");
        net.wait(secs(30), "N1 and N2 apart", || {
            !net.connected("N1", "N2") && !net.connected("N2", "N1")
        })
        .await;
    }

    // Keys held before the power arrived, and every key N3 held first:
    // none of those is a leak. A key that N1 or N2 holds while it finds
    // N3 revoked, and that N3 then holds, is.
    let before: HashSet<[u8; 32]> = [&n1, &n2, &n3]
        .iter()
        .filter_map(|n| n.disc.current_key())
        .map(|k| k.key)
        .collect();
    let (mut theirs, mut n3_had) = (HashSet::new(), HashSet::new());
    let n2_trust = n2.handle.trust().unwrap();
    for e in &power.endorsements {
        n1.handle.insert_trust(e.clone()).unwrap();
    }
    let power_oids: Vec<_> = power.endorsements.iter().map(|e| e.oid()).collect();
    let t0 = Instant::now();
    // N1 moves past `early`: by its own rotation, or (joined) by taking
    // N2's, made when the power reached N2; a rotation N1 planned is then
    // dropped, as one key change is enough.
    let (mut rotated_at, mut moved_at, mut settled_at) = (None, None, None);
    let mut healed = !cut;
    while t0.elapsed() < secs(20) {
        let now = t0.elapsed();
        if rotated_at.is_none() && n1.disc.stats().rotations > rotations {
            rotated_at = Some(now);
        }
        if moved_at.is_none() && n1.disc.epoch() > early.epoch {
            moved_at = Some(now);
        }
        // Cut off, N1 rotates on its own; then the link comes back.
        if !healed && moved_at.is_some_and(|r| now > r + secs(1)) {
            net.mesh
                .net()
                .set_profile_both("N1", "N2", LinkProfile::perfect());
            healed = true;
        }
        for n in [&n1, &n2] {
            if let Some(k) = n.disc.current_key()
                && !n.disc.is_allied(&n3_id)
                && !before.contains(&k.key)
                && !n3_had.contains(&k.key)
            {
                theirs.insert(k.key);
            }
        }
        // N2 finds N3 allied until it holds the power: it must not take a
        // key made after N3 was revoked before that.
        let k2 = n2.disc.current_key();
        if k2.as_ref().is_some_and(|k| theirs.contains(&k.key)) {
            assert!(
                power_oids.iter().all(|o| n2_trust.contains(o)),
                "N2 took a key made after N3's revocation took effect before what \
                 revokes N3, at {now:?}"
            );
        }
        n3_look(&mut n3_ever);
        if let Some(k) = n3.disc.current_key() {
            assert!(
                !theirs.contains(&k.key),
                "the revoked N3 got a key made after its revocation took effect \
                 (epoch {}) at {now:?}; N1 rotated at {rotated_at:?}",
                k.epoch
            );
            n3_had.insert(k.key);
        }
        let k1 = n1.disc.current_key();
        if settled_at.is_none() && healed && moved_at.is_some() && k1 == k2 {
            settled_at = Some(now);
        }
        if settled_at.is_some_and(|s| now > s + secs(2)) {
            break;
        }
        tokio::time::sleep(ms(2)).await;
    }
    assert!(
        !n1.disc.is_allied(&n3_id),
        "N3 revoked once the power is held"
    );
    let k1 = n1.disc.current_key().unwrap();
    assert!(
        !n3_ever.contains(&k1.key),
        "the revoked N3 held N1's current key (epoch {}), so it can read N1's beacons; N1 was \
         on epoch {} before the Revocation and {} once it was stored; it rotated after the \
         power at {rotated_at:?}",
        k1.epoch,
        old.epoch,
        early.epoch
    );
    assert_eq!(
        early, old,
        "N1 rotated for a Revocation that did not count yet"
    );
    assert!(moved_at.is_some(), "N1's key moved on once N3 was revoked");
    if cut {
        assert!(rotated_at.is_some(), "N1, cut off, rotated on its own");
    }
    assert!(
        n1.disc.stats().rotations <= rotations + 1,
        "one rotation at most"
    );
    assert!(settled_at.is_some(), "N1 and N2 on one key again");
    net.shutdown().await;
}

/// N1 alone holds the power when it arrives: nothing but N1's own
/// rotation moves its key away from N3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_whose_power_arrives_while_cut_off_rotates_the_key_away_from_the_revoked_node()
{
    power_arrives_later(806, true).await;
}

/// The same with N2 joined throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_whose_power_arrives_later_rotates_the_key_away_from_the_revoked_node() {
    power_arrives_later(807, false).await;
}
