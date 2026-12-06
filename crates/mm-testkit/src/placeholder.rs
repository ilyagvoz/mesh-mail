//! Stand-in nodes for the harness's own tests, until the real node exists:
//! a UDP and TCP echo server, in-process or as a separate process, and
//! small probes for measuring a link through it.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::Instant;

use crate::harness::{LISTEN_LINE, NodeCtx, PEER_LINE};

async fn echo_udp(socket: UdpSocket) {
    let mut buf = vec![0u8; 65_536];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, from)) => {
                let _ = socket.send_to(&buf[..n], from).await;
            }
            // Windows reports an earlier send's ICMP error on the next recv.
            Err(_) => tokio::task::yield_now().await,
        }
    }
}

async fn echo_tcp(listener: TcpListener, spawn: impl Fn(tokio::net::TcpStream)) {
    loop {
        if let Ok((conn, _)) = listener.accept().await {
            spawn(conn);
        }
    }
}

async fn echo_conn(mut conn: tokio::net::TcpStream) {
    let _ = conn.set_nodelay(true);
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if conn.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// An in-process echo node: echoes every UDP datagram and every byte of
/// every TCP connection back to its sender. Use as
/// `mesh.add_task("a", echo_node)`.
pub async fn echo_node(ctx: NodeCtx) {
    let udp = ctx.bind_udp().expect("bind udp");
    let tcp = ctx.bind_tcp().expect("bind tcp");
    let spawner = ctx.clone();
    ctx.spawn(echo_tcp(tcp, move |conn| spawner.spawn(echo_conn(conn))));
    echo_udp(udp).await;
}

/// The echo node as a process, speaking the harness's stdin/stdout
/// protocol: prints its `MM-LISTEN` lines, echoes, and acknowledges each
/// `MM-PEER` line it reads with `MM-SAW-PEER ...`. Exits when stdin closes.
pub async fn run_echo_process() -> io::Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    println!("{LISTEN_LINE} udp {}", udp.local_addr()?);
    println!("{LISTEN_LINE} tcp {}", tcp.local_addr()?);
    let name = std::env::var(crate::harness::NODE_NAME_ENV).unwrap_or_default();
    eprintln!("echo node {name} up");
    tokio::spawn(echo_udp(udp));
    tokio::spawn(echo_tcp(tcp, |conn| {
        tokio::spawn(echo_conn(conn));
    }));
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if let Some(rest) = line.strip_prefix(PEER_LINE) {
            println!("MM-SAW-PEER{rest}");
        }
    }
    Ok(())
}

/// Send `payload` to `to` and wait up to `timeout` for the same bytes to
/// come back; the round-trip time, or `None` if they never did.
pub async fn udp_ping(
    socket: &UdpSocket,
    to: SocketAddr,
    payload: &[u8],
    timeout: Duration,
) -> Option<Duration> {
    let start = Instant::now();
    socket.send_to(payload, to).await.ok()?;
    let mut buf = vec![0u8; 65_536];
    let deadline = start + timeout;
    loop {
        let r = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
        match r {
            Err(_) => return None,
            Ok(Ok((n, _))) if &buf[..n] == payload => return Some(start.elapsed()),
            Ok(_) => {} // a stale reply or a transient error
        }
    }
}
