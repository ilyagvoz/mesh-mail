//! A real QUIC connection (quinn) through the UDP relay, over a slow, lossy,
//! jittery, reordering, duplicating link that also goes down mid-transfer.
//! The nodes will speak QUIC, so this is the relay's most important client.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use mm_testkit::{BurstLoss, LinkProfile, Mesh, NodeCtx, Proto, Schedule, Seed};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const WAIT: Duration = Duration::from_secs(10);

async fn echo_server(ctx: NodeCtx, cert: CertificateDer<'static>, key: Vec<u8>) {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
    let config = quinn::ServerConfig::with_single_cert(vec![cert], key).unwrap();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        ctx.bind_udp_std().unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    while let Some(incoming) = endpoint.accept().await {
        ctx.spawn(async move {
            let Ok(conn) = incoming.await else { return };
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(data) = recv.read_to_end(1 << 20).await else {
                    return;
                };
                let _ = send.write_all(&data).await;
                let _ = send.finish();
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_delivers_intact_over_a_bad_link_with_an_outage() {
    let certified = rcgen::generate_simple_self_signed(vec!["mesh".to_string()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = certified.signing_key.serialize_der();

    let bad = LinkProfile::perfect()
        .with_latency(ms(40))
        .with_jitter(ms(10))
        .with_bandwidth(200_000)
        .with_loss(0.03)
        .with_burst_loss(BurstLoss::new(0.02, 3.0))
        .with_reorder(0.05, ms(15))
        .with_duplicate(0.02);
    let mesh = Mesh::builder().seed(Seed(31)).default_profile(bad).build();
    let server_cert = cert.clone();
    mesh.add_task("srv", move |ctx| {
        echo_server(ctx, server_cert.clone(), key.clone())
    })
    .unwrap();
    let cli = mesh.add_external("cli").unwrap();
    let to = cli.wait_peer("srv", Proto::Udp, WAIT).await.unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );

    let transfer = async {
        let conn = endpoint.connect(to, "mesh").unwrap().await.unwrap();
        // Half a second of outage in the middle of the transfer.
        mesh.net().schedule(
            "cli",
            "srv",
            Schedule::Script(vec![(ms(150), false), (ms(650), true)]),
        );
        let data: Vec<u8> = (0..64_000u32).map(|i| (i * 7 % 256) as u8).collect();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        let back = recv.read_to_end(1 << 20).await.unwrap();
        conn.close(0u32.into(), b"done");
        (data, back)
    };
    let (data, back) = match tokio::time::timeout(Duration::from_secs(60), transfer).await {
        Ok(r) => r,
        Err(_) => panic!("transfer stuck\n{}", mesh.report()),
    };
    assert_eq!(back, data, "every byte back, in order\n{}", mesh.report());

    let up = mesh.net().stats("cli", "srv");
    let down = mesh.net().stats("srv", "cli");
    let report = mesh.report();
    assert!(up.dropped_loss + up.dropped_burst > 0, "{report}");
    assert!(
        up.dropped_down + down.dropped_down > 0,
        "outage hit: {report}"
    );
    assert!(up.duplicated + down.duplicated > 0, "{report}");
    assert!(up.reordered + down.reordered > 0, "{report}");
}
