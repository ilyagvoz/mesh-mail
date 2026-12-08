//! Real nodes over QUIC in the fault harness: a joiner whose kit contacts
//! are stale finds the mesh by beacon and joins in joiner mode; rogues on
//! the same LAN are refused and learn nothing; the discovery key is handed
//! on inside sessions and rolls when a node is revoked (design §6.7, §7,
//! §8.3, §19.3 steps 5 and 6).

use crate::common;

use common::{Net, Opts, TURN, ms, now_ms, secs};
use mm_acceptance::sut::RogueVariant;
use mm_admission::auth::Mode;
use mm_admission::beacon::{self, BEACON_LEN, DiscKey};
use mm_admission::object::{Revocation, revoke};
use mm_admission::sig::Signer;
use mm_discovery::{ContactSource, DiscoveryParams};
use mm_net::PeerId;
use mm_testkit::{LinkProfile, Proto};

/// N1, N2 and N3 up and connected through their kits' contacts; N2 also
/// beacons on the LAN segment. N2 closes a refusal of an unknown dialler
/// after 20–80 ms, not the 200–800 ms of §8.3: whom it refuses, how often
/// a joiner or rogue tries, and what the refused learn do not turn on that
/// wait, and these tests would otherwise spend most of their time in it.
async fn genesis(net: &Net) {
    let mut n2 = Opts::genesis().on_lan();
    n2.node.refusal_delay = (ms(20), ms(80));
    genesis_with(net, n2).await;
}

/// As [`genesis`], with N2 started under `n2`.
async fn genesis_with(net: &Net, n2: Opts) {
    net.add_founded("N1", Opts::genesis());
    net.add_founded("N2", n2);
    net.add_founded("N3", Opts::genesis());
    for n in ["N1", "N2", "N3"] {
        net.started(n).await;
    }
    for (a, b) in [("N1", "N2"), ("N2", "N3"), ("N1", "N3")] {
        net.wait(secs(20), &format!("{a} and {b} connected"), || {
            net.connected(a, b)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_with_stale_contacts_finds_n2_by_beacon_and_joins_in_joiner_mode() {
    let _turn = TURN.lock().await;
    let net = Net::new(51, LinkProfile::perfect());
    genesis(&net).await;
    let n2 = net.id("N2");
    let n4 = net.id("N4");
    // Before it starts, nobody holds the joiner's NodeCert.
    let n2r = net.running("N2").unwrap();
    assert!(!n2r.disc.is_allied(&n4));

    net.add_founded("N4", Opts::joiner());
    let j = net.started("N4").await;
    // Its kit's own trust set already finds it allied: it may dial.
    assert_eq!(j.auth.mode_toward(&PeerId(n2.0)), Mode::Joining);
    net.wait(secs(20), "N4 to join through N2", || net.joined("N4", "N2"))
        .await;

    let first = j.disc.first_contact().expect("a first contact");
    assert_eq!(first.peer, n2);
    assert_eq!(
        first.via,
        ContactSource::Beacon,
        "found by beacon, not by its stale kit addresses"
    );
    let st = j.disc.stats();
    assert!(st.beacons_recognised >= 1 && st.beacon_dials >= 1, "{st:?}");
    assert_eq!(st.stale_attempts, 0, "its key is current");
    // N2 admitted it in joiner mode and stored its bundle (§6.7 step 5):
    // N4 is allied in N2's view now, and N4 will use mode 1 toward N2.
    assert!(n2r.disc.is_allied(&n4));
    assert_eq!(j.auth.mode_toward(&PeerId(n2.0)), Mode::NodeToNode);
    // Its kit's contact addresses were stale: no session with N1 or N3
    // came from them, and N2 heard no refusal.
    assert!(!net.connected("N4", "N1") && !net.connected("N4", "N3"));
    assert_eq!(n2r.handle.stats().unwrap().auth_refusals, 0);
    net.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outsider_on_the_lan_sees_only_unlinkable_random_bytes() {
    let _turn = TURN.lock().await;
    let net = Net::new(52, LinkProfile::perfect());
    // N2 beacons every 50 ms, not 200, so the listener hears its 12 in
    // well under a second: what a beacon shows does not depend on the pace.
    let mut n2 = Opts::genesis().on_lan();
    n2.params.beacon_fast = ms(50);
    genesis_with(&net, n2).await;
    // A passive listener on the segment.
    let r = net.mesh.add_external("R").unwrap();
    let _sock = r.bind_udp().unwrap();
    r.wait_peer("N2", Proto::Udp, secs(5)).await.unwrap();
    let mut rx = net.lan.port("R").attach(&r);
    let mut heard = Vec::new();
    let t0 = std::time::Instant::now();
    while heard.len() < 12 && t0.elapsed() < secs(20) {
        if let Ok(Some(f)) = tokio::time::timeout(secs(2), rx.recv()).await {
            heard.push(f);
        }
    }
    assert!(heard.len() >= 12, "N2 beacons");
    let ids: Vec<[u8; 32]> = ["N1", "N2", "N3", "N4"]
        .iter()
        .map(|n| net.id(n).0)
        .collect();
    let n2_key = net.boot("N2").kit.disc_key.unwrap();
    let guess = DiscKey {
        epoch: n2_key.epoch,
        key: [0; 32],
    };
    let mut seen_r = std::collections::HashSet::new();
    for (from, b) in &heard {
        assert_eq!(b.len(), BEACON_LEN);
        // No node id, nor any 6 bytes of one, appears.
        for id in &ids {
            for w in id.windows(6) {
                assert!(!b.windows(6).any(|x| x == w), "a node id leaks");
            }
        }
        // What §7.2 shows: magic, flags, port and epoch. Nothing else is
        // the same from one beacon to the next.
        assert!(
            seen_r.insert(b[12..48].to_vec()),
            "r, tag and hint differ every time"
        );
        // Without the key nothing verifies; with it, the tag binds N2's
        // address and port as this listener sees them.
        assert!(beacon::tag_verifies(b, from.ip(), std::slice::from_ref(&guess)).is_none());
        assert!(beacon::tag_verifies(b, from.ip(), std::slice::from_ref(&n2_key)).is_some());
        let elsewhere: std::net::IpAddr = "10.9.9.9".parse().unwrap();
        assert!(beacon::tag_verifies(b, elsewhere, std::slice::from_ref(&n2_key)).is_none());
    }
    net.shutdown().await;
}

/// §19.3 step 6, at the discovery layer: R on the LAN with N4's kit, with
/// (d) or without (c) the discovery key, but its own node key. It is
/// refused with 0x10 and no session; (c) cannot verify a tag.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rogues_with_a_stolen_kit_are_refused_and_without_the_key_read_no_beacon() {
    let _turn = TURN.lock().await;
    let net = Net::new(53, LinkProfile::perfect());
    genesis(&net).await;
    let n2r = net.running("N2").unwrap();
    // (c) goes first: its wait counts N2's refusals, and a late refusal of
    // (d)'s redial would count towards it. (d)'s wait also needs its own
    // failed dial.
    for (v, name) in [
        (RogueVariant::StolenKit, "Rc"),
        (RogueVariant::StolenKitAndDiscoveryKey, "Rd"),
    ] {
        let refused_before = n2r.handle.stats().unwrap().auth_refusals;
        net.add(name, net.rogue_boot(v), Opts::joiner());
        let r = net.started(name).await;
        net.wait(secs(20), &format!("{name} to try N2"), || {
            let st = r.disc.stats();
            st.beacon_dials + st.stale_attempts > 0
        })
        .await;
        if v.has_discovery_key() {
            // It dials N2 at the beacon's address: wait until N2 has
            // refused it and its dial has failed.
            net.wait(secs(20), &format!("N2 to refuse {name}"), || {
                n2r.handle.stats().unwrap().auth_refusals > refused_before
                    && r.handle.stats().unwrap().dial_failures > 0
            })
            .await;
        } else {
            // It tries its three kit contacts at the beacon's address, one
            // at a time: wait until N2 has refused all three, then give a
            // fourth past the bound time to start (beacons come every 100
            // ms, attempts 150 ms apart). That the bound then holds for 30
            // minutes is the unit test
            // `at_most_eight_attempts_one_per_contact_then_thirty_minutes_off`.
            net.wait(
                secs(20),
                &format!("N2 to refuse {name} three times"),
                || n2r.handle.stats().unwrap().auth_refusals >= refused_before + 3,
            )
            .await;
            tokio::time::sleep(ms(400)).await;
        }
        let st = r.disc.stats();
        if v.has_discovery_key() {
            assert!(st.tags_verified > 0, "(d) holds the key and recognises N2");
        } else {
            assert_eq!(st.tags_verified, 0, "(c) cannot verify a beacon tag");
            assert!(st.stale_attempts > 0 && st.stale_attempts <= 3);
        }
        assert!(
            r.handle.connected().unwrap().is_empty(),
            "{name} has no session"
        );
        assert_eq!(r.handle.stats().unwrap().sessions_opened, 0);
        assert!(r.disc.first_contact().is_none());
        assert!(
            !n2r.disc.is_allied(&r.id),
            "N2 stored nothing that makes it allied"
        );
        assert!(
            !n2r.handle.connected().unwrap().contains(&PeerId(r.id.0)),
            "N2 holds no session with {name}"
        );
        net.mesh.stop(name).await;
    }
    assert!(
        n2r.handle.stats().unwrap().auth_refusals > 0,
        "N2 refused them"
    );
    net.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_newer_key_is_handed_on_inside_sessions() {
    let _turn = TURN.lock().await;
    let net = Net::new(54, LinkProfile::perfect());
    let newer = DiscKey {
        epoch: 2,
        key: [0x42; 32],
    };
    net.add_founded("N1", Opts::genesis());
    net.add_founded(
        "N2",
        Opts {
            key: Some(Some(newer.clone())),
            ..Opts::genesis()
        },
    );
    net.started("N1").await;
    net.started("N2").await;
    net.wait(secs(20), "N1 to adopt epoch 2 from N2", || {
        net.running("N1")
            .is_some_and(|r| r.disc.current_key().as_ref() == Some(&newer))
    })
    .await;
    let n1 = net.running("N1").unwrap();
    let n2 = net.running("N2").unwrap();
    assert!(n2.disc.stats().keys_sent >= 1);
    assert_eq!(n1.disc.stats().keys_adopted, 1);
    // N3 starts later at epoch 1 and catches up from whichever it meets.
    net.add_founded("N3", Opts::genesis());
    net.started("N3").await;
    net.wait(secs(20), "N3 to adopt epoch 2", || {
        net.running("N3")
            .is_some_and(|r| r.disc.current_key().as_ref() == Some(&newer))
    })
    .await;
    // Hellos state the epoch: each peer's last Hello says 2 now.
    let hello = n1.auth.peer_hello(&PeerId(n2.id.0));
    assert!(hello.is_some());
    net.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_rolls_the_key_and_the_revoked_node_is_left_behind() {
    let _turn = TURN.lock().await;
    let net = Net::new(55, LinkProfile::perfect());
    genesis(&net).await;
    let (n1, n2, n3) = (
        net.running("N1").unwrap(),
        net.running("N2").unwrap(),
        net.running("N3").unwrap(),
    );
    let old = n1.disc.current_key().unwrap();
    // N3 revokes itself; trust sync would bring it to N1 and N2.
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
    for r in [&n1, &n2] {
        r.auth.trust().write().unwrap().insert(rev.clone()).unwrap();
    }
    net.wait(secs(20), "N1 and N2 to roll to one newer key", || {
        let (a, b) = (
            n1.disc.current_key().unwrap(),
            n2.disc.current_key().unwrap(),
        );
        a.epoch >= 2 && a == b
    })
    .await;
    // Give any stray hand-on time to land.
    tokio::time::sleep(ms(500)).await;
    let new = n1.disc.current_key().unwrap();
    assert_eq!(
        n3.disc.current_key(),
        Some(old.clone()),
        "nobody handed N3 the new key"
    );
    assert_eq!(n3.disc.stats().keys_adopted, 0);
    // N3 cannot recognise a beacon under the new key.
    let addr: std::net::SocketAddr = "10.0.0.2:47700".parse().unwrap();
    let b = beacon::build(&new, 0, addr, &n2.id, &mut mm_admission::rng::OsRng);
    assert!(beacon::tag_verifies(&b, addr.ip(), std::slice::from_ref(&old)).is_none());
    assert!(beacon::tag_verifies(&b, addr.ip(), &[new]).is_some());
    net.shutdown().await;
}

/// Row 36: a key held above the node's own epoch cap (here a kit made
/// before the cap, at the top of the field) counts as no key. N1 states no
/// epoch in its Hello and hands the key on to nobody, and its own planned
/// rotation makes a fresh key just under its cap, which the mesh takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_held_above_the_cap_is_replaced_over_real_sessions() {
    let _turn = TURN.lock().await;
    let net = Net::new(57, LinkProfile::perfect());
    let top = DiscKey {
        epoch: u32::MAX,
        key: [0x42; 32],
    };
    net.add_founded(
        "N1",
        Opts {
            key: Some(Some(top.clone())),
            ..Opts::genesis()
        },
    );
    net.add_founded("N2", Opts::genesis());
    net.add_founded("N3", Opts::genesis());
    for n in ["N1", "N2", "N3"] {
        net.started(n).await;
    }
    net.wait(secs(30), "all three on one key under the cap", || {
        let keys: Vec<_> = ["N1", "N2", "N3"]
            .iter()
            .map(|n| net.running(n).and_then(|r| r.disc.current_key()))
            .collect();
        keys.iter().all(|k| k.is_some() && k != &Some(top.clone()))
            && keys.iter().all(|k| k == &keys[0])
    })
    .await;
    let p = DiscoveryParams::default();
    let k = net.running("N1").unwrap().disc.current_key().unwrap();
    assert!(k.epoch <= mm_discovery::keys::epoch_cap(now_ms(), &p));
    for n in ["N2", "N3"] {
        let r = net.running(n).unwrap();
        assert_eq!(
            r.disc.stats().keys_refused,
            0,
            "{n} was never offered the held-over key"
        );
    }
    net.shutdown().await;
}

/// The Hello rule alone over real sessions: N1 holds a key above its cap
/// and its own rotation is far off, so it takes N2's key because its Hello
/// states no epoch and N2 sends.
///
/// Only N1 dials: N2 cannot resolve N1's address. Were both to dial, the
/// two crossed handshakes could finish either side of N1's adoption, and
/// the Hello N2 keeps from N1 (that of the last handshake, whatever the
/// tie-break then keeps) would state the epoch N1 had just taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_holding_a_key_above_its_cap_states_no_epoch_and_is_sent_one() {
    let _turn = TURN.lock().await;
    let net = Net::new(58, LinkProfile::perfect());
    let top = DiscKey {
        epoch: u32::MAX - 1,
        key: [0x43; 32],
    };
    net.add_founded(
        "N1",
        Opts {
            key: Some(Some(top.clone())),
            params: DiscoveryParams {
                // The rotation the held-over key plans is due within
                // this wait: 30 days, so it never comes in the test.
                rotation_jitter: secs(30 * 86_400),
                ..common::fast_params()
            },
            ..Opts::genesis()
        },
    );
    let n1 = net.started("N1").await;
    // Before it meets anyone, N1 holds the key above its cap and states
    // no epoch.
    assert_eq!(n1.disc.current_key(), Some(top));
    assert_eq!(mm_discovery::wire::hello_epoch(&n1.disc.hello()), None);
    net.add_founded(
        "N2",
        Opts {
            resolve: false,
            ..Opts::genesis()
        },
    );
    let n2 = net.started("N2").await;
    let kit = n2.disc.current_key().unwrap();
    net.wait(secs(30), "N1 to take N2's key", || {
        n1.disc.current_key().as_ref() == Some(&kit)
    })
    .await;
    assert_eq!(n1.disc.stats().rotations, 0);
    assert_eq!(n1.disc.stats().keys_adopted, 1);
    assert_eq!(n1.disc.stats().keys_sent, 0, "N1 handed on no key");
    assert_eq!(n2.disc.current_key(), Some(kit));
    assert_eq!(n2.disc.stats().keys_refused, 0);
    assert_eq!(n2.disc.stats().keys_sent, 1);
    // N1's Hello, as N2 holds it from their one session, stated no epoch.
    assert_eq!(n2.handle.stats().unwrap().sessions_opened, 1);
    let hello = n2
        .auth
        .peer_hello(&PeerId(n1.id.0))
        .expect("a Hello from N1");
    assert_eq!(mm_discovery::wire::hello_epoch(&hello), None);
    net.shutdown().await;
}

/// §7.6: a joiner whose kit key is stale cannot verify N2's beacons. It
/// tries its kit contacts one at a time at the beacon's address, gets in
/// when it names N2, and is handed the current key in that session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_with_a_stale_key_gets_in_by_trying_its_contacts_and_is_handed_the_key() {
    let _turn = TURN.lock().await;
    let net = Net::new(56, LinkProfile::perfect());
    genesis(&net).await;
    let current = net.running("N2").unwrap().disc.current_key().unwrap();
    let stale = DiscKey {
        epoch: 0,
        key: [0x5a; 32],
    };
    net.add_founded(
        "N4",
        Opts {
            key: Some(Some(stale)),
            ..Opts::joiner()
        },
    );
    let j = net.started("N4").await;
    net.wait(secs(20), "N4 to join through N2", || net.joined("N4", "N2"))
        .await;
    let first = j.disc.first_contact().unwrap();
    assert_eq!(
        (first.peer, first.via),
        (net.id("N2"), ContactSource::Beacon)
    );
    let st = j.disc.stats();
    assert_eq!(st.tags_verified, 0, "its key could verify nothing");
    // Kit order is N1, N2, N3: N1 was tried at N2's address and refused.
    assert!((2..=3).contains(&st.stale_attempts), "{st:?}");
    net.wait(secs(10), "N4 to be handed the current key", || {
        j.disc.current_key().as_ref() == Some(&current)
    })
    .await;
    // With it, N4 now recognises beacons like any allied node.
    net.wait(secs(10), "N4 to verify a beacon", || {
        j.disc.stats().tags_verified > 0
    })
    .await;
    net.shutdown().await;
}

/// A joiner whose kit key has the mesh's epoch but another key (exported
/// in one half of a split mesh, say): it can verify no beacon, and none
/// states a newer epoch, yet it tries its contacts at a beacon's address
/// (§7.6: "beacons it cannot verify"), joins, and ends on one key with N2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_with_the_mesh_epoch_but_another_key_tries_its_contacts_and_joins() {
    let _turn = TURN.lock().await;
    let net = Net::new(57, LinkProfile::perfect());
    genesis(&net).await;
    let current = net.running("N2").unwrap().disc.current_key().unwrap();
    let other = DiscKey {
        epoch: current.epoch,
        key: [0x5a; 32],
    };
    net.add_founded(
        "N4",
        Opts {
            key: Some(Some(other)),
            ..Opts::joiner()
        },
    );
    let j = net.started("N4").await;
    net.wait(secs(20), "N4 to join through N2", || net.joined("N4", "N2"))
        .await;
    let first = j.disc.first_contact().unwrap();
    assert_eq!(
        (first.peer, first.via),
        (net.id("N2"), ContactSource::Beacon)
    );
    let st = j.disc.stats();
    assert!(st.stale_attempts > 0, "{st:?}");
    // The two keys meet in the session: both keep the greater.
    let n2 = net.running("N2").unwrap();
    net.wait(secs(10), "N4 and N2 on one key", || {
        j.disc.current_key().is_some() && j.disc.current_key() == n2.disc.current_key()
    })
    .await;
    net.shutdown().await;
}

/// A joiner whose kit was exported after a rotation that the node on its
/// LAN has not caught up with: N2's beacons state an older epoch than the
/// kit's key, so they are as unverifiable as any other. It still tries its
/// contacts at N2's address (§7.6: "any beacon it cannot verify", row 42),
/// joins, and hands N2 the newer key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_whose_kit_is_newer_than_the_lan_node_tries_its_contacts_and_joins() {
    let _turn = TURN.lock().await;
    let net = Net::new(65, LinkProfile::perfect());
    genesis(&net).await;
    let current = net.running("N2").unwrap().disc.current_key().unwrap();
    let newer = DiscKey {
        epoch: current.epoch + 1,
        key: [0x5a; 32],
    };
    net.add_founded(
        "N4",
        Opts {
            key: Some(Some(newer.clone())),
            ..Opts::joiner()
        },
    );
    let j = net.started("N4").await;
    net.wait(secs(20), "N4 to join through N2", || net.joined("N4", "N2"))
        .await;
    let first = j.disc.first_contact().unwrap();
    assert_eq!(
        (first.peer, first.via),
        (net.id("N2"), ContactSource::Beacon)
    );
    let st = j.disc.stats();
    assert_eq!(st.tags_verified, 0, "{st:?}");
    assert!(st.stale_attempts > 0, "{st:?}");
    // N4's key is not older, so it hands it on, and N2 takes the newer.
    let n2 = net.running("N2").unwrap();
    net.wait(secs(10), "N2 to take N4's newer key", || {
        n2.disc.current_key().as_ref() == Some(&newer)
    })
    .await;
    net.shutdown().await;
}

/// A joiner whose kit key is above its epoch cap holds it as no key
/// (§7.3), yet the key's epoch, far above any beacon's, must not stop it
/// trying its contacts at a beacon it cannot verify (§7.6, row 42). It
/// joins, and N4 and N2 end on one key within the cap (N4's own rotation
/// may beat N2's key to it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_whose_kit_key_is_over_the_cap_still_tries_its_contacts() {
    let _turn = TURN.lock().await;
    let net = Net::new(66, LinkProfile::perfect());
    genesis(&net).await;
    let current = net.running("N2").unwrap().disc.current_key().unwrap();
    let over = DiscKey {
        epoch: u32::MAX,
        key: [0x5a; 32],
    };
    net.add_founded(
        "N4",
        Opts {
            key: Some(Some(over)),
            ..Opts::joiner()
        },
    );
    let j = net.started("N4").await;
    net.wait(secs(20), "N4 to join through N2", || net.joined("N4", "N2"))
        .await;
    let first = j.disc.first_contact().unwrap();
    assert_eq!(
        (first.peer, first.via),
        (net.id("N2"), ContactSource::Beacon)
    );
    assert!(j.disc.stats().stale_attempts > 0, "{:?}", j.disc.stats());
    let n2 = net.running("N2").unwrap();
    net.wait(secs(20), "N4 and N2 on one key under the cap", || {
        let k = j.disc.current_key();
        k.is_some() && k.as_ref().map(|k| k.epoch) != Some(u32::MAX) && k == n2.disc.current_key()
    })
    .await;
    let k = n2.disc.current_key().unwrap();
    assert!(k.epoch >= current.epoch);
    assert!(k.epoch <= mm_discovery::keys::epoch_cap(now_ms(), &DiscoveryParams::default()));
    net.shutdown().await;
}
