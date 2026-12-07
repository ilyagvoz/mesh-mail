//! Discovery and joining over slow, lossy and intermittent simulated links
//! (design §19.2 profiles P1 and P2, outages), with beacons lost on the
//! LAN too. Slow: run with `--features slow-tests`.

mod common;

use common::{Net, Opts, TURN, ms, now_ms, secs};
use mm_acceptance::sut::RogueVariant;
use mm_admission::beacon::DiscKey;
use mm_admission::object::{Revocation, revoke};
use mm_admission::sig::Signer;
use mm_discovery::ContactSource;
use mm_net::PeerId;
use mm_testkit::{BurstLoss, LinkProfile, Schedule};

/// P1: 9.6 kbit/s, 600 ms RTT, 2% loss.
fn p1() -> LinkProfile {
    LinkProfile {
        latency: ms(300),
        jitter: ms(30),
        bandwidth_bytes_per_sec: Some(1200),
        loss: 0.02,
        ..LinkProfile::perfect()
    }
}

/// P2: 64 kbit/s, 1.2 s RTT, 1% loss in short bursts.
fn p2() -> LinkProfile {
    LinkProfile {
        latency: ms(600),
        jitter: ms(60),
        bandwidth_bytes_per_sec: Some(8000),
        burst_loss: Some(BurstLoss::new(0.01, 3.0)),
        ..LinkProfile::perfect()
    }
}

async fn genesis(net: &Net, n2: Opts) {
    net.add_founded("N1", Opts::genesis());
    net.add_founded("N2", n2);
    net.add_founded("N3", Opts::genesis());
    for n in ["N1", "N2", "N3"] {
        net.started(n).await;
    }
    for (a, b) in [("N1", "N2"), ("N2", "N3")] {
        net.wait(secs(90), &format!("{a} and {b} connected"), || {
            net.connected(a, b)
        })
        .await;
    }
}

fn lossy_lan(loss_permille: u64) -> Opts {
    Opts {
        lan: Some(loss_permille),
        ..Opts::genesis()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_finds_the_mesh_over_a_slow_lossy_link_with_a_lossy_lan() {
    let _turn = TURN.lock().await;
    let net = Net::new(61, p2());
    net.net_profile("N4", "N2", p1());
    genesis(&net, lossy_lan(300)).await;
    net.add_founded(
        "N4",
        Opts {
            lan: Some(300),
            ..Opts::joiner()
        },
    );
    let j = net.started("N4").await;
    net.wait(secs(120), "N4 to join through N2 over P1", || {
        net.joined("N4", "N2")
    })
    .await;
    let first = j.disc.first_contact().unwrap();
    assert_eq!(
        (first.peer, first.via),
        (net.id("N2"), ContactSource::Beacon)
    );
    assert!(net.running("N2").unwrap().disc.is_allied(&net.id("N4")));
    net.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_waits_out_an_outage_and_joins_when_the_link_returns() {
    let _turn = TURN.lock().await;
    let net = Net::new(62, p2());
    genesis(&net, Opts::genesis().on_lan()).await;
    // The joiner's link to N2 is down when it starts, and an inter-node
    // link is down too (§19.3 step 7).
    net.mesh.net().cut("N4", "N2");
    net.mesh.net().cut("N1", "N3");
    net.add_founded("N4", Opts::joiner());
    let j = net.started("N4").await;
    tokio::time::sleep(secs(8)).await;
    assert!(j.disc.first_contact().is_none());
    assert_eq!(
        j.disc.stats().beacons_recognised,
        0,
        "no beacon crosses a cut link"
    );
    net.mesh.net().restore("N4", "N2");
    net.wait(secs(90), "N4 to join after the outage", || {
        net.joined("N4", "N2")
    })
    .await;
    assert_eq!(j.disc.first_contact().unwrap().via, ContactSource::Beacon);
    net.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flapping_link_still_carries_the_key_and_a_rotation() {
    let _turn = TURN.lock().await;
    let net = Net::new(63, p1());
    let newer = DiscKey {
        epoch: 2,
        key: [0x24; 32],
    };
    net.add_founded("N1", Opts::genesis());
    net.add_founded(
        "N2",
        Opts {
            key: Some(Some(newer.clone())),
            ..Opts::genesis()
        },
    );
    net.mesh
        .net()
        .schedule("N1", "N2", Schedule::flap(secs(12), secs(3)));
    let (n1, n2) = (net.started("N1").await, net.started("N2").await);
    net.wait(secs(120), "N1 to adopt epoch 2 over a flapping P1", || {
        n1.disc.current_key().as_ref() == Some(&newer)
    })
    .await;
    // A revocation of N3, known to both: they roll to one newer key.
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
    net.wait(
        secs(120),
        "N1 and N2 to agree on a key past epoch 2",
        || {
            let (a, b) = (
                n1.disc.current_key().unwrap(),
                n2.disc.current_key().unwrap(),
            );
            a.epoch >= 3 && a == b
        },
    )
    .await;
    net.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_joiner_gets_in_while_a_rogue_with_the_key_keeps_trying() {
    let _turn = TURN.lock().await;
    let net = Net::new(64, p2());
    genesis(&net, Opts::genesis().on_lan()).await;
    net.add(
        "Rd",
        net.rogue_boot(RogueVariant::StolenKitAndDiscoveryKey),
        Opts::joiner(),
    );
    let rd = net.started("Rd").await;
    net.add_founded("N4", Opts::joiner());
    net.started("N4").await;
    net.wait(secs(90), "N4 to join beside the rogue", || {
        net.connected("N4", "N2")
    })
    .await;
    tokio::time::sleep(secs(3)).await;
    assert!(rd.disc.stats().beacon_dials > 0);
    assert!(rd.handle.connected().unwrap().is_empty());
    let n2 = net.running("N2").unwrap();
    assert!(!n2.handle.connected().unwrap().contains(&PeerId(rd.id.0)));
    assert!(n2.handle.stats().unwrap().sessions_opened >= 3);
    net.shutdown().await;
}
