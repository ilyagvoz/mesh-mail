//! `mm-node`: run a Mesh Mail server node.
//!
//! ```text
//! mm-node --name NAME [--data DIR] [--listen ADDR] [--peer NAME=ADDR]...
//! ```
//!
//! Until allied-node certificates land, nodes trust each other through a
//! shared secret (TEST ONLY): set `MM_TRUST_SECRET` to the same 64 hex
//! characters on every node of the mesh.
//!
//! Under the mm-testkit harness (`MM_NODE_NAME` set), the node binds
//! loopback, prints `MM-LISTEN udp <addr>`, takes neighbours from
//! `MM-PEER <name> udp <addr>` lines on stdin, and exits when stdin closes.
//! `MM_FAST_TIMERS=1` selects the short test timers.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use mm_net::{PeerId, SharedSecretTrust};
use mm_node::{Node, NodeConfig, NodeParams, PeerAddr, SystemClock, TestCodec, tokio_spawner};
use tokio::io::AsyncBufReadExt;

struct Args {
    name: String,
    data: Option<PathBuf>,
    listen: SocketAddr,
    peers: Vec<(String, SocketAddr)>,
    harness: bool,
}

fn parse_args() -> Result<Args, String> {
    let harness_name = std::env::var("MM_NODE_NAME").ok();
    let mut args = Args {
        name: harness_name.clone().unwrap_or_default(),
        data: std::env::var_os("MM_DATA_DIR").map(PathBuf::from),
        listen: if harness_name.is_some() {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], mm_node::DEFAULT_PORT))
        },
        peers: Vec::new(),
        harness: harness_name.is_some(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = |what: &str| it.next().ok_or(format!("{a} needs {what}"));
        match a.as_str() {
            "--name" => args.name = value("a name")?,
            "--data" => args.data = Some(PathBuf::from(value("a directory")?)),
            "--listen" => {
                args.listen = value("an address")?
                    .parse()
                    .map_err(|e| format!("--listen: {e}"))?;
            }
            "--peer" => {
                let v = value("NAME=ADDR")?;
                let (n, addr) = v.split_once('=').ok_or("--peer takes NAME=ADDR")?;
                let addr = addr.parse().map_err(|e| format!("--peer {n}: {e}"))?;
                args.peers.push((n.to_owned(), addr));
            }
            "-h" | "--help" => {
                return Err(
                    "usage: mm-node --name NAME [--data DIR] [--listen ADDR] [--peer NAME=ADDR]..."
                        .into(),
                );
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if args.name.is_empty() {
        return Err("--name is required".into());
    }
    Ok(args)
}

fn secret() -> Result<[u8; 32], String> {
    let hex = std::env::var("MM_TRUST_SECRET")
        .map_err(|_| "MM_TRUST_SECRET (64 hex characters) is required".to_owned())?;
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<_>>()
        .ok_or("MM_TRUST_SECRET is not hex")?;
    bytes
        .try_into()
        .map_err(|_| "MM_TRUST_SECRET must be 32 bytes".to_owned())
}

fn peer(name: &str, addr: SocketAddr) -> PeerAddr {
    PeerAddr {
        id: PeerId::for_test_name(name),
        name: name.to_owned(),
        addr,
        link_rate_kbps: None,
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let (args, secret) = match parse_args().and_then(|a| Ok((a, secret()?))) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("mm-node: {e}");
            return ExitCode::from(2);
        }
    };
    let id = PeerId::for_test_name(&args.name);
    let data = args
        .data
        .clone()
        .unwrap_or_else(|| PathBuf::from("data").join(&args.name));
    let mut config = NodeConfig::new(args.name.clone(), id, data);
    if std::env::var("MM_FAST_TIMERS").is_ok_and(|v| v == "1") {
        config.params = NodeParams::for_tests();
    }
    if let Some(seed) = std::env::var("MM_TEST_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        config.seed = seed;
    }
    config.peers = args.peers.iter().map(|(n, a)| peer(n, *a)).collect();
    let socket = match std::net::UdpSocket::bind(args.listen) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mm-node: cannot bind {}: {e}", args.listen);
            return ExitCode::FAILURE;
        }
    };
    let _ = socket.set_nonblocking(true);
    let local = socket.local_addr().ok();
    let auth = Arc::new(SharedSecretTrust::new(id, config.mesh_id, secret));
    let handle = match Node::start(
        config,
        socket,
        auth,
        Arc::new(TestCodec),
        Arc::new(SystemClock),
        tokio_spawner(),
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("mm-node: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(addr) = local {
        if args.harness {
            println!("MM-LISTEN udp {addr}");
        } else {
            println!(
                "mm-node {} ({}) '{}' listening on {addr}",
                env!("CARGO_PKG_VERSION"),
                mm_node::protocol(),
                args.name
            );
        }
    }
    // Neighbours from stdin (the harness protocol); exit when it closes.
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let ["MM-PEER", name, "udp", addr] = parts[..]
            && let Ok(addr) = addr.parse()
        {
            let _ = handle.add_peer(peer(name, addr));
        }
    }
    if args.harness {
        handle.shutdown();
        return ExitCode::SUCCESS;
    }
    // Not under the harness: keep running after stdin closes.
    std::future::pending::<()>().await;
    ExitCode::SUCCESS
}
