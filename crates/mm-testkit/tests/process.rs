//! Nodes as separate processes: the stdin/stdout protocol, relays to and
//! from them, and kill-and-restart behind a stable relay address.

use crate::common;

use std::time::Duration;

use common::*;
use mm_testkit::placeholder::{echo_node, udp_ping};
use mm_testkit::{Mesh, Proto, Seed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;

const WAIT: Duration = Duration::from_secs(20);

fn echo_process() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mm-testkit-echo"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_nodes_join_the_mesh_and_survive_restarts() {
    let mesh = Mesh::builder().seed(Seed(21)).build();
    let a = mesh.add_external("a").unwrap();
    mesh.add_process("p", echo_process).unwrap();
    mesh.add_task("q", echo_node).unwrap();

    // The process announced its sockets; relays to it exist.
    let to_p = a.wait_peer("p", Proto::Udp, WAIT).await.unwrap();
    let tcp_p = a.wait_peer("p", Proto::Tcp, WAIT).await.unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(udp_ping(&sock, to_p, b"over udp", ms(2000)).await.is_some());
    let mut tcp = TcpStream::connect(tcp_p).await.unwrap();
    tcp.write_all(b"over tcp").await.unwrap();
    let mut buf = [0u8; 8];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"over tcp");

    // It was told, on stdin, how to reach its peer q through a relay.
    let relay_to_q = mesh.peer_addr("p", "q", Proto::Udp).unwrap();
    let expected = format!("MM-SAW-PEER q udp {relay_to_q}");
    mesh.wait_until(WAIT, "p to read its peer line", || {
        mesh.output("p").contains(&expected)
    })
    .await
    .unwrap();
    assert!(mesh.output("p").iter().any(|l| l == "echo node p up"));

    // Killed and started again: new port, same relay address.
    mesh.stop("p").await;
    assert!(udp_ping(&sock, to_p, b"down", ms(300)).await.is_none());
    mesh.start("p").unwrap();
    mesh.wait_until(WAIT, "p to listen again", || {
        mesh.listen_addr("p", Proto::Udp).is_some()
    })
    .await
    .unwrap();
    assert_eq!(a.peer("p", Proto::Udp), Some(to_p));
    assert!(udp_ping(&sock, to_p, b"back", ms(2000)).await.is_some());
    mesh.shutdown().await;
}
