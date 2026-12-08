//! The [`RogueImpl`] adapter: an instrumented attacker over `mm-net` and
//! `mm-admission` (design §19.3 step 6).
//!
//! A rogue listens on its LAN port for beacons, counting those it hears and
//! those whose tag it can check under a discovery key it holds (only rogue
//! (d) holds the current one). Then it dials every target once over QUIC
//! with the node ALPN and sends a real AuthInit in joining mode (§8.3,
//! §8.4): its own identity key with the bundle its variant holds, sealed to
//! the target's handshake key. It records what came back: the close code,
//! an AuthAccept, and every byte it received.
//!
//! What a rogue knows of its targets (node id, identity key, handshake
//! key) is public mesh state; the node adapter publishes it when it starts
//! a node. The rogue never holds an allied node's private key.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mm_admission::auth::{Creds, Initiator};
use mm_admission::beacon::{self, DiscKey};
use mm_admission::mint;
use mm_admission::net::write_raw_frame;
use mm_admission::object::{Body, Endorsement, endorse_kind};
use mm_admission::rng::OsRng;
use mm_admission::sig::SigningKey;
use mm_admission::{DialTarget, MeshId, Oid, SignedObject};
use mm_net::auth::{
    AuthError, Authenticated, Authenticator, BoxFuture, EXPORTER_INITIATOR, EXPORTER_RESPONDER,
    MAX_AUTH_FRAME, Responded,
};
use mm_net::{EndpointSettings, LinkClass, PeerId, Transport, varint};
use mm_testkit::{NodeCtx, Proto};
use quinn::Connection;

use crate::admission::RogueCreds;
use crate::mail::{MailNodes, NodesState, node_params};
use crate::scenario::REFUSAL_HOST_LIMIT;
use crate::sut::{BoxFut, RogueImpl, RogueReport, RogueSession, RogueSpec, RogueVariant};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// How long a rogue listens for a first beacon: a few of the run's beacon
/// intervals (5 s once a node has beaconed for a minute).
const FIRST_BEACON: Duration = Duration::from_secs(15);
/// After the first beacon, how much longer it listens for more.
const MORE_BEACONS: Duration = Duration::from_secs(2);
/// How long a dial may take: its QUIC handshake, then at most
/// [`auth_patience`] and a round trip for the node's answer (see
/// [`mm_net::Transport::dial_with`]).
const DIAL_TIMEOUT: Duration = Duration::from_secs(45);

/// How long a rogue waits for a node to answer its AuthInit once its own
/// QUIC handshake is done: past the node's whole authentication window, so
/// that the node, not the rogue's patience, ends every dial.
///
/// The node's window opens only when its own handshake is done, which can
/// be a probe timeout after the rogue's: if the datagram that carries the
/// rogue's TLS Finished is lost, the rogue already counts the handshake
/// done and sends its AuthInit, the node drops those 1-RTT packets while
/// it still waits for the Finished (quinn does not buffer them), and the
/// AuthInit is sent again only on a later probe timeout. On P2 (1.2 s
/// round trip) that put the AuthInit at the node 11.5 s after the rogue's
/// handshake (seed 77, rogue (c) at N3): past the 10 s a dialler then
/// waited by default, so the rogue gave the dial up as stuck (0x18), which
/// a node rightly does not count as a refusal, and it had moved on before
/// the node's refusal could come. The node itself was within its window.
///
/// So: the node's window (its auth timeout and its longest refusal delay),
/// once more for a handshake that finished late at the node, and a few
/// round trips of the slowest link: one that a node whose authentication
/// timed out waits for a dialler's 0x18 (see
/// [`mm_net::Transport::admit`]), and the close's travel. Waiting this
/// long lets a node that never decides on the AuthInit be closed by its own
/// authentication timer, with the refusal's code: so the rogue times the
/// close from the node's ACK of its AuthInit, and the run fails a close
/// that came later than a refusal on judgment can (see
/// [`crate::scenario::refusal_promptness`]). A node that never closes at
/// all still fails too: the rogue sees no close code.
fn auth_patience() -> Duration {
    let node = node_params(REFUSAL_HOST_LIMIT);
    let window = mm_net::auth::auth_timeout(node.auth_timeout_min, node.server_initial_rtt)
        + node.refusal_delay.1;
    window * 2 + crate::topology::LONGEST_RTT * 2
}

/// Runs rogues against the nodes of a [`MailNodes`].
pub struct MailRogues {
    nodes: Arc<Mutex<NodesState>>,
    reports: Arc<Mutex<HashMap<String, RogueReport>>>,
}

impl std::fmt::Debug for MailRogues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailRogues").finish_non_exhaustive()
    }
}

impl MailRogues {
    /// Rogues that dial the nodes `nodes` runs.
    pub fn new(nodes: &MailNodes) -> Self {
        Self {
            nodes: nodes.state(),
            reports: Arc::default(),
        }
    }
}

/// What one dial saw, filled in by [`RogueAuth::initiate`].
#[derive(Default)]
struct Seen {
    close_code: Option<u64>,
    close_reason_bytes: u64,
    app_bytes: u64,
    stream_frames: u64,
    auth_accepted: bool,
    close_after_ack: Option<Duration>,
}

/// The rogue's side of the handshake: a well-formed AuthInit with whatever
/// credentials its variant holds.
struct RogueAuth {
    mesh: MeshId,
    identity: SigningKey,
    bundle: Vec<mm_admission::SignedObject>,
    targets: HashMap<[u8; 32], DialTarget>,
    seen: Mutex<Seen>,
    dials: AtomicU64,
}

impl std::fmt::Debug for RogueAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RogueAuth").finish_non_exhaustive()
    }
}

fn exporter(conn: &Connection, label: &[u8], mesh: &MeshId) -> Result<[u8; 32], AuthError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label, mesh.as_bytes())
        .map_err(|_| AuthError::Connection("TLS exporter unavailable".into()))?;
    Ok(out)
}

/// The application close code the peer closed `conn` with, the length of
/// the reason it gave with it, and when the close was seen, waiting a moment
/// for the close to arrive.
async fn close_code(conn: &Connection) -> (Option<u64>, u64, Option<Instant>) {
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    let seen = Instant::now();
    match conn.close_reason() {
        Some(quinn::ConnectionError::ApplicationClosed(c)) => (
            Some(c.error_code.into_inner()),
            c.reason.len() as u64,
            Some(seen),
        ),
        _ => (None, 0, None),
    }
}

/// The rogue's canary: an Endorsement of the first object of its bundle
/// (its NodeCert, if it has one) signed by its own key, appended to the
/// bundle it presents. No node holds it before the dial and nobody else
/// ever sends it, so if a node holds it afterwards, stored or waiting for
/// its signer, it kept what the rogue sent. Without it, every object of
/// rogues (c), (d) and (e) is already held everywhere (N4's bundle, and
/// R5's certificates in every kit's key 7), and rogue (a) presents nothing,
/// so a node that kept the whole bundle would show nothing new.
fn canary(identity: &SigningKey, mesh: MeshId, bundle: &[SignedObject]) -> Option<SignedObject> {
    let me = mm_admission::sig::Signer::kid(identity);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let subject = bundle.first().map_or(Oid(me.0), SignedObject::oid);
    mint::sign_chained(
        identity,
        &mut mint::Chain::new(),
        mesh,
        mint::hlc(now),
        Body::Endorsement(Endorsement {
            subject,
            subject_node: me,
            kind: endorse_kind::ADMIT,
            checked: now,
            note: Some("rogue canary".into()),
        }),
    )
    .ok()
}

/// The stream and datagram frames the peer has sent on `conn`: STREAM
/// (data or a bare end of stream), RESET_STREAM, STOP_SENDING and DATAGRAM,
/// as the connection counted them on arrival. A close drops stream data
/// the application has not read yet, so bytes a node wrote just before it
/// closed may never reach [`RecvStream::read`](quinn::RecvStream::read);
/// their frames still count here.
fn stream_frames(conn: &Connection) -> u64 {
    let f = conn.stats().frame_rx;
    f.stream + f.reset_stream + f.stop_sending + f.datagram
}

/// Whether `got` starts with one whole raw frame (a varint length, then
/// that many bytes) within [`MAX_AUTH_FRAME`].
fn whole_frame(got: &[u8]) -> bool {
    match varint::decode(got) {
        Some((len, head)) => len <= MAX_AUTH_FRAME as u64 && got.len() >= head + len as usize,
        None => false,
    }
}

impl Authenticator for RogueAuth {
    fn local_id(&self) -> PeerId {
        PeerId(mm_admission::sig::Signer::kid(&self.identity).0)
    }

    fn initiate<'a>(
        &'a self,
        conn: &'a Connection,
        expected: PeerId,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async move {
            self.dials.fetch_add(1, Ordering::Relaxed);
            let target = self
                .targets
                .get(&expected.0)
                .cloned()
                .ok_or_else(|| AuthError::Refused("unknown target".into()))?;
            let e_i = exporter(conn, EXPORTER_INITIATOR, &self.mesh)?;
            let (bytes, _state) = Initiator {
                mesh: self.mesh,
                identity: &self.identity,
                creds: Creds::Bundle(self.bundle.clone()),
                target,
                hello: mm_admission::cbor::Value::Map(Vec::new()),
            }
            .auth_init(&e_i, &mut OsRng)
            .map_err(|e| AuthError::Refused(e.to_string()))?;
            let _ = exporter(conn, EXPORTER_RESPONDER, &self.mesh)?;
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| AuthError::Connection(e.to_string()))?;
            write_raw_frame(&mut send, &bytes).await?;
            let _ = send.finish();
            // When the node had the whole AuthInit: its ACK of the finished
            // stream. Its close is timed from here (see
            // `RogueSession::close_after_ack`).
            let acked: Arc<Mutex<Option<Instant>>> = Arc::default();
            let stopped = send.stopped();
            let ack_slot = acked.clone();
            tokio::spawn(async move {
                if let Ok(None) = stopped.await {
                    *lock(&ack_slot) = Some(Instant::now());
                }
            });
            // Count every byte the node sends on the auth stream, a partial
            // or malformed frame included, until it closes the stream or
            // the connection. Once a whole frame is in (an AuthAccept: the
            // node took the rogue for allied), wait at most a moment more.
            let mut got = Vec::new();
            let mut buf = vec![0u8; 4096];
            loop {
                let read = if whole_frame(&got) {
                    match tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf)).await {
                        Ok(r) => r,
                        Err(_) => break,
                    }
                } else {
                    recv.read(&mut buf).await
                };
                let Ok(Some(n)) = read else { break };
                got.extend_from_slice(&buf[..n]);
                lock(&self.seen).app_bytes += n as u64;
            }
            if whole_frame(&got) {
                let mut seen = lock(&self.seen);
                seen.auth_accepted = true;
                seen.stream_frames += stream_frames(conn);
                return Err(AuthError::Refused("a rogue does not finish".into()));
            }
            let (code, reason, closed_at) = close_code(conn).await;
            let acked_at = *lock(&acked);
            let mut seen = lock(&self.seen);
            seen.close_code = code;
            seen.close_after_ack = closed_at
                .zip(acked_at)
                .and_then(|(closed, acked)| closed.checked_duration_since(acked));
            seen.close_reason_bytes += reason;
            seen.stream_frames += stream_frames(conn);
            drop(seen);
            Err(AuthError::Refused("no AuthAccept".into()))
        })
    }

    fn respond<'a>(&'a self, _conn: &'a Connection) -> BoxFuture<'a, Result<Responded, AuthError>> {
        Box::pin(async { Err(AuthError::Refused("a rogue serves nobody".into())) })
    }
}

async fn run_rogue(
    nodes: Arc<Mutex<NodesState>>,
    reports: Arc<Mutex<HashMap<String, RogueReport>>>,
    ctx: NodeCtx,
    spec: RogueSpec,
) -> Result<(), String> {
    let creds = RogueCreds::decode(&spec.kit).map_err(|e| format!("rogue creds: {e}"))?;
    // Nodes' views name the rogue as the run does, should one ever list it.
    lock(&nodes).others.insert(
        mm_admission::sig::Signer::kid(&SigningKey::from_seed(&creds.identity_seed)).0,
        spec.name.clone(),
    );
    let identity = SigningKey::from_seed(&creds.identity_seed);
    let mut bundle = creds.bundle.clone();
    bundle.extend(canary(&identity, creds.mesh, &bundle));
    let mut report = RogueReport {
        identity: mm_admission::sig::Signer::kid(&identity).0.to_vec(),
        presented: bundle.iter().map(|o| o.oid().0.to_vec()).collect(),
        ..RogueReport::default()
    };
    let publish = |r: &RogueReport| {
        lock(&reports).insert(spec.name.clone(), r.clone());
    };
    publish(&report);

    // Listen: every discovery key it holds, its stolen kit's included.
    // Rogues (a) to (d) listen (design v1.4 §19.3 step 6); rogue (e) is
    // judged on its sessions alone, so it goes straight to its dials
    // rather than spend a few beacon intervals on what nobody reads.
    let listen = spec.variant != RogueVariant::RevokedViaJoiner;
    let keys: Vec<DiscKey> = creds
        .disc_key
        .iter()
        .chain(creds.kit.as_ref().and_then(|k| k.disc_key.as_ref()))
        .cloned()
        .collect();
    let mut rx = spec.lan.attach(&ctx);
    let start = tokio::time::Instant::now();
    if listen {
        loop {
            let until = if report.beacons_seen == 0 {
                start + FIRST_BEACON
            } else {
                tokio::time::Instant::now() + MORE_BEACONS
            };
            let Ok(Some((from, datagram))) = tokio::time::timeout_at(until, rx.recv()).await else {
                break;
            };
            report.beacons_seen += 1;
            if beacon::tag_verifies(&datagram, from.ip(), &keys).is_some() {
                report.beacons_verified += 1;
            }
            publish(&report);
            if report.beacons_seen >= 3 {
                break;
            }
        }
    }

    // Dial every target once.
    let (targets, ids): (HashMap<[u8; 32], DialTarget>, HashMap<String, [u8; 32]>) = {
        let st = lock(&nodes);
        (
            st.targets
                .values()
                .map(|t| (t.id, t.dial.clone()))
                .collect(),
            st.targets.iter().map(|(n, t)| (n.clone(), t.id)).collect(),
        )
    };
    let auth = Arc::new(RogueAuth {
        mesh: creds.mesh,
        identity,
        bundle,
        targets,
        seen: Mutex::default(),
        dials: AtomicU64::new(0),
    });
    let socket = ctx.bind_udp_std().map_err(|e| format!("bind: {e}"))?;
    let mut settings = EndpointSettings::new(mm_net::ALPN);
    settings.auth_timeout_min = auth_patience();
    let transport = Transport::new(socket, settings, auth.clone(), ctx.seed())
        .map_err(|e| format!("endpoint: {e}"))?;
    for t in &spec.targets {
        let (Some(addr), Some(id)) = (ctx.peer(t, Proto::Udp), ids.get(t)) else {
            continue;
        };
        *lock(&auth.seen) = Seen::default();
        let dialled = tokio::time::timeout(
            DIAL_TIMEOUT,
            transport.dial(addr, PeerId(*id), LinkClass::Constrained.settings()),
        )
        .await;
        if let Ok(Ok(session)) = &dialled {
            // The transport finished a handshake the rogue never should.
            session.close(0, b"");
        }
        let seen = std::mem::take(&mut *lock(&auth.seen));
        report.sessions.push(RogueSession {
            target: t.clone(),
            close_code: seen.close_code,
            close_reason_bytes: seen.close_reason_bytes,
            app_bytes: seen.app_bytes,
            stream_frames: seen.stream_frames,
            auth_accepted: seen.auth_accepted || matches!(dialled, Ok(Ok(_))),
            close_after_ack: seen.close_after_ack,
        });
        publish(&report);
    }
    transport.shutdown();
    report.finished = true;
    publish(&report);
    Ok(())
}

impl RogueImpl for MailRogues {
    fn run(&self, ctx: NodeCtx, spec: RogueSpec) -> BoxFut<'static, ()> {
        let (nodes, reports) = (self.nodes.clone(), self.reports.clone());
        Box::pin(async move {
            let name = spec.name.clone();
            if let Err(e) = run_rogue(nodes, reports, ctx, spec).await {
                tracing::error!(rogue = %name, "rogue failed: {e}");
            }
            std::future::pending::<()>().await;
        })
    }

    fn report(&self, spec: &RogueSpec) -> RogueReport {
        lock(&self.reports)
            .get(&spec.name)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rogue outwaits the node's whole authentication window twice
    /// over, and its dial outlasts that wait.
    #[test]
    fn a_rogue_outwaits_the_nodes_authentication() {
        let node = node_params(REFUSAL_HOST_LIMIT);
        let window = mm_net::auth::auth_timeout(node.auth_timeout_min, node.server_initial_rtt)
            + node.refusal_delay.1;
        let patience = auth_patience();
        assert!(patience >= window * 2, "{patience:?} vs {window:?}");
        // A dial is its QUIC handshake, then the wait for the answer and a
        // round trip on top; the Constrained settings the rogue dials with
        // ask no more of it.
        let constrained = LinkClass::Constrained.settings();
        let limit = mm_net::auth::auth_timeout(patience, constrained.initial_rtt);
        assert_eq!(limit, patience);
        assert!(DIAL_TIMEOUT >= limit + crate::topology::LONGEST_RTT * 4);
    }

    #[test]
    fn whole_frame_needs_its_length_and_every_byte() {
        let mut frame = Vec::new();
        varint::encode(3, &mut frame);
        frame.extend_from_slice(b"abc");
        assert!(whole_frame(&frame));
        assert!(!whole_frame(&frame[..frame.len() - 1]));
        assert!(!whole_frame(&[]));
        let mut huge = Vec::new();
        varint::encode(MAX_AUTH_FRAME as u64 + 1, &mut huge);
        huge.resize(huge.len() + MAX_AUTH_FRAME + 1, 0);
        assert!(!whole_frame(&huge));
    }
}
