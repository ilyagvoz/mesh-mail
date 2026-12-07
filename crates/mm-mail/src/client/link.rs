//! [`HomeNode`] over `mm-net` (design §8.5 device operations): one QUIC
//! session to the home node on [`mm_net::DEVICE_ALPN`], dialled when a call
//! needs it and dropped when it fails. Calls block on the given Tokio
//! runtime, so the client runs on a thread of its own, never inside a task.
//!
//! The link also keeps the device's [`ClientDirectory`] fresh: on each new
//! session, and then every `refresh` on pull, it reads the trust feed and
//! every directory record the node holds. Lookups made while the node is
//! out of reach are answered from those records, so mail to known
//! addresses seals offline.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mm_client::{
    DirectoryRecord, EntryBody, HomeNode, IncomingMail, LogEntry, NodeError, OutgoingReceipt,
    PullPage, PullRequest, ReleaseOutcome, SentCopy, SyncState,
};
use mm_core::MessageId;
use mm_core::ids::NodeId;
use mm_core::types::AcceptReceipt;
use mm_net::cbor::Value;
use mm_net::link::LinkSettings;
use mm_net::{PeerId, Request, Response, Session, Transport};

use super::directory::ClientDirectory;
use crate::proto::{self, NodeEntry, WireEntry, kind, op, status};

/// Where and how to reach the home node.
#[derive(Clone)]
pub struct LinkConfig {
    pub home: NodeId,
    /// The home node's address now (it may change between dials).
    pub address: Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>,
    pub dial_timeout: Duration,
    pub call_timeout: Duration,
    /// How often a pull re-reads the trust feed and the directory.
    pub refresh: Duration,
    /// QUIC settings for the session (pick the class of the device's link).
    pub link: LinkSettings,
}

impl std::fmt::Debug for LinkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkConfig")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

/// The client's link to its home node.
pub struct QuicHomeNode {
    wire: Wire,
    cfg: LinkConfig,
    dir: ClientDirectory,
    refreshed: Option<Instant>,
}

/// A node's answer to one request, handed over in the same process;
/// `None` stands for a link that is down (or an answer that was lost).
pub type InProcess = Box<dyn FnMut(&Request) -> Option<Response> + Send>;

/// How requests reach the node.
enum Wire {
    Quic {
        rt: tokio::runtime::Handle,
        transport: Arc<Transport>,
        session: Option<Session>,
    },
    /// The node's service called in the same process (tests and tools):
    /// the same requests and answers, without QUIC.
    Direct(InProcess),
}

impl std::fmt::Debug for QuicHomeNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicHomeNode")
            .field("home", &self.cfg.home)
            .field("connected", &self.connected())
            .finish_non_exhaustive()
    }
}

fn unreachable(e: impl std::fmt::Display) -> NodeError {
    NodeError::Unreachable(e.to_string())
}

fn malformed(e: impl std::fmt::Display) -> NodeError {
    NodeError::Status {
        code: status::BAD_REQUEST as u16,
        detail: format!("malformed answer: {e}"),
    }
}

impl QuicHomeNode {
    pub fn new(
        rt: tokio::runtime::Handle,
        transport: Arc<Transport>,
        cfg: LinkConfig,
        dir: ClientDirectory,
    ) -> Self {
        Self {
            wire: Wire::Quic {
                rt,
                transport,
                session: None,
            },
            cfg,
            dir,
            refreshed: None,
        }
    }

    /// A link that hands each request to `node` in this process, as a
    /// session to the home node would (tests and tools).
    pub fn in_process(cfg: LinkConfig, dir: ClientDirectory, node: InProcess) -> Self {
        Self {
            wire: Wire::Direct(node),
            cfg,
            dir,
            refreshed: None,
        }
    }

    /// Whether a session is up now.
    pub fn connected(&self) -> bool {
        match &self.wire {
            Wire::Quic { session, .. } => session.as_ref().is_some_and(|s| !s.is_closed()),
            Wire::Direct(_) => true,
        }
    }

    /// Runs `fut` on the runtime and waits for it. Spawned rather than
    /// blocked on, so a runtime shutting down ends the wait as unreachable
    /// instead of panicking this thread.
    fn run<T: Send + 'static>(
        rt: &tokio::runtime::Handle,
        fut: impl std::future::Future<Output = T> + Send + 'static,
    ) -> Result<T, NodeError> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        drop(rt.spawn(async move {
            let _ = tx.send(fut.await);
        }));
        rx.recv()
            .map_err(|_| unreachable("the runtime is shutting down"))
    }

    fn session(&mut self) -> Result<(tokio::runtime::Handle, Session), NodeError> {
        let Wire::Quic {
            rt,
            transport,
            session,
        } = &mut self.wire
        else {
            return Err(unreachable("not a QUIC link"));
        };
        if let Some(s) = session
            && !s.is_closed()
        {
            return Ok((rt.clone(), s.clone()));
        }
        *session = None;
        let addr =
            (self.cfg.address)().ok_or_else(|| unreachable("no address for the home node"))?;
        let transport = transport.clone();
        let expected = PeerId(self.cfg.home.0);
        let link = self.cfg.link;
        let dial = async move { transport.dial(addr, expected, link).await };
        let dial_timeout = self.cfg.dial_timeout;
        let s = Self::run(
            rt,
            async move { tokio::time::timeout(dial_timeout, dial).await },
        )?
        .map_err(|_| unreachable("dial timed out"))?
        .map_err(unreachable)?;
        *session = Some(s.clone());
        let rt = rt.clone();
        self.refreshed = None;
        Ok((rt, s))
    }

    fn call(&mut self, op: u64, body: Value) -> Result<Value, NodeError> {
        let req = Request::new(op, body);
        let r = if let Wire::Direct(node) = &mut self.wire {
            node(&req).ok_or_else(|| unreachable("the in-process link is down"))?
        } else {
            let (rt, s) = self.session()?;
            let timeout = self.cfg.call_timeout;
            let session = s.clone();
            let resp = Self::run(&rt, async move {
                session.call(&req, mm_net::rpc::prio::MAIL, timeout).await
            })?;
            match resp {
                Ok(r) => r,
                Err(e) => {
                    s.close(mm_net::rpc::close::NORMAL, b"");
                    if let Wire::Quic { session, .. } = &mut self.wire {
                        *session = None;
                    }
                    return Err(unreachable(e));
                }
            }
        };
        match r.status {
            status::OK => Ok(r.body),
            status::CURSOR_EXPIRED => Err(NodeError::CursorExpired),
            status::RATE_LIMITED | status::BUSY => Err(NodeError::RetryAfter {
                ms: r.retry_after_ms.unwrap_or(1000),
                status: r.status as u16,
            }),
            status::STALE_KEY => {
                let records = self.records_from(&r.body).unwrap_or_default();
                Err(NodeError::StaleKeys { records })
            }
            code => Err(NodeError::Status {
                code: u16::try_from(code).unwrap_or(u16::MAX),
                detail: "refused by the home node".into(),
            }),
        }
    }

    fn records_from(&self, body: &Value) -> Result<Vec<DirectoryRecord>, NodeError> {
        let mut out = Vec::new();
        for m in proto::array_at(body, 0, "records").map_err(malformed)? {
            let Some(bytes) = m.as_bytes() else {
                continue;
            };
            match self.dir.add(bytes) {
                Ok(r) => out.push(DirectoryRecord {
                    address: r.address,
                    mailbox: mm_client::MailboxId(r.mailbox.0),
                    material: bytes.to_vec(),
                }),
                Err(why) => tracing::debug!("directory record refused: {why}"),
            }
        }
        Ok(out)
    }

    /// Reads the trust feed and every record the node holds.
    pub fn refresh(&mut self) -> Result<Vec<DirectoryRecord>, NodeError> {
        let feed = self.call(op::GET_OBJECTS, Value::map([]))?;
        let nodes: Vec<NodeEntry> = proto::array_at(&feed, 0, "nodes")
            .map_err(malformed)?
            .iter()
            .filter_map(|v| NodeEntry::from_value(v).ok())
            .collect();
        self.dir.set_nodes(&nodes);
        let body = self.call(op::LOOKUP, Value::map([(0, Value::Array(vec![]))]))?;
        let records = self.records_from(&body)?;
        self.dir.take_wanted();
        self.refreshed = Some(Instant::now());
        Ok(records)
    }

    fn refresh_if_due(&mut self) -> Result<(), NodeError> {
        let due = self
            .refreshed
            .is_none_or(|t| t.elapsed() >= self.cfg.refresh)
            || !self.dir.take_wanted().is_empty();
        if due {
            self.refresh()?;
        }
        Ok(())
    }

    fn entry(&self, v: &Value) -> Result<LogEntry, NodeError> {
        let w = WireEntry::from_value(v).map_err(malformed)?;
        let limits = self.dir.limits();
        let body = match w.kind {
            kind::INCOMING => {
                let v =
                    mm_core::cbor::decode(&w.body, limits.max_envelope_bytes).map_err(malformed)?;
                let mail =
                    mm_core::types::IncomingMail::from_value(&v, limits).map_err(malformed)?;
                let accept = mail
                    .accept
                    .parse::<AcceptReceipt>(limits)
                    .map_err(malformed)?;
                EntryBody::IncomingMail(IncomingMail {
                    msg_id: accept.body.msg_id,
                    k3_required: mail.k3_required,
                    entry: w.body,
                })
            }
            kind::STATEMENT => {
                let (statement, stamp) = proto::read_statement_body(&w.body).map_err(malformed)?;
                EntryBody::Statement { statement, stamp }
            }
            kind::READ_CAPSULE => {
                let (msg_id, capsule, stamp) =
                    proto::read_capsule_body(&w.body).map_err(malformed)?;
                EntryBody::ReadCapsule {
                    msg_id,
                    capsule,
                    stamp,
                }
            }
            kind::SENT_COPY => {
                let v =
                    mm_core::cbor::decode(&w.body, limits.max_envelope_bytes).map_err(malformed)?;
                let copy = mm_core::types::SentCopy::from_value(&v, limits).map_err(malformed)?;
                EntryBody::SentCopy(SentCopy {
                    msg_id: copy.msg_id,
                    entry: w.body,
                })
            }
            k => EntryBody::Other {
                kind: k,
                body: w.body,
            },
        };
        Ok(LogEntry {
            seq: w.seq,
            filed_hlc: w.filed_hlc,
            body,
        })
    }
}

impl HomeNode for QuicHomeNode {
    fn pull(&mut self, request: &PullRequest) -> Result<PullPage, NodeError> {
        self.refresh_if_due()?;
        let mut body = vec![
            (2, Value::Uint(u64::from(request.max_bytes))),
            (3, Value::Uint(u64::from(request.max_items))),
        ];
        if let Some(st) = &request.state {
            body.push((0, Value::bytes(st.log_epoch)));
            body.push((1, Value::Uint(st.seq)));
        }
        let r = self.call(op::PULL, Value::map(body))?;
        let entries = proto::array_at(&r, 0, "entries")
            .map_err(malformed)?
            .iter()
            .map(|v| self.entry(v))
            .collect::<Result<Vec<_>, _>>()?;
        let log_epoch: [u8; 8] = proto::fixed_at(&r, 1, "log epoch").map_err(malformed)?;
        let seq = proto::u64_at(&r, 2, "seq").map_err(malformed)?;
        let more = r.get(3).and_then(Value::as_bool).unwrap_or(false);
        let pending_epochs = r
            .get(4)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_u64().and_then(|e| u32::try_from(e).ok()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(PullPage {
            entries,
            state: SyncState { log_epoch, seq },
            more,
            pending_epochs,
        })
    }

    fn put_blob(&mut self, _root: &[u8; 32], _data: &[u8]) -> Result<(), NodeError> {
        Err(NodeError::Status {
            code: status::UNKNOWN_OP as u16,
            detail: "chunked uploads are not supported yet".into(),
        })
    }

    fn submit(&mut self, submission: &[u8]) -> Result<Vec<u8>, NodeError> {
        let r = self.call(
            op::SUBMIT,
            Value::map([(0, Value::bytes(submission.to_vec()))]),
        )?;
        proto::bytes_at(&r, 0, "receipt").map_err(malformed)
    }

    fn release(&mut self, delivery_receipts: &[Vec<u8>]) -> Result<Vec<ReleaseOutcome>, NodeError> {
        let r = self.call(
            op::RELEASE,
            Value::map([(
                0,
                Value::Array(
                    delivery_receipts
                        .iter()
                        .map(|d| Value::bytes(d.clone()))
                        .collect(),
                ),
            )]),
        )?;
        proto::array_at(&r, 0, "outcomes")
            .map_err(malformed)?
            .iter()
            .map(|o| {
                let msg_id = MessageId(proto::fixed_at(o, 0, "msg_id").map_err(malformed)?);
                let code = proto::u64_at(o, 2, "status").map_err(malformed)?;
                let result = match proto::opt_bytes_at(o, 1) {
                    Some(g) if code == status::OK => Ok(g),
                    _ => Err(u16::try_from(code).unwrap_or(u16::MAX)),
                };
                Ok(ReleaseOutcome { msg_id, result })
            })
            .collect()
    }

    fn send_receipt(&mut self, receipt: &OutgoingReceipt) -> Result<Vec<u8>, NodeError> {
        let r = self.call(
            op::SEND_RECEIPT,
            Value::map([
                (0, Value::bytes(receipt.msg_id.0)),
                (1, proto::nullable(receipt.capsule.clone())),
                (2, proto::nullable(receipt.clear.clone())),
            ]),
        )?;
        proto::bytes_at(&r, 0, "stamp").map_err(malformed)
    }

    fn lookup(&mut self, addresses: &[String]) -> Result<Vec<DirectoryRecord>, NodeError> {
        let body = Value::map([(
            0,
            Value::Array(addresses.iter().map(|a| Value::text(a.clone())).collect()),
        )]);
        match self.call(op::LOOKUP, body) {
            Ok(r) => self.records_from(&r),
            Err(e) if e.is_unreachable() => {
                let cached: Vec<DirectoryRecord> = addresses
                    .iter()
                    .filter_map(|a| self.dir.record(a))
                    .map(|r| DirectoryRecord {
                        address: r.address,
                        mailbox: mm_client::MailboxId(r.mailbox.0),
                        material: r.material,
                    })
                    .collect();
                if cached.is_empty() {
                    Err(e)
                } else {
                    Ok(cached)
                }
            }
            Err(e) => Err(e),
        }
    }

    fn ack(&mut self, device_ack: &[u8]) -> Result<(), NodeError> {
        self.call(
            op::ACK,
            Value::map([(0, Value::bytes(device_ack.to_vec()))]),
        )?;
        Ok(())
    }

    fn open_release(&mut self, read_receipt: &[u8]) -> Result<Vec<u8>, NodeError> {
        let r = self.call(
            op::OPEN_RELEASE,
            Value::map([(0, Value::bytes(read_receipt.to_vec()))]),
        )?;
        proto::bytes_at(&r, 0, "grant").map_err(malformed)
    }

    fn publish_keys(&mut self, objects: &[Vec<u8>]) -> Result<Vec<u16>, NodeError> {
        let r = self.call(
            op::PUBLISH_KEYS,
            Value::map([(
                0,
                Value::Array(objects.iter().map(|o| Value::bytes(o.clone())).collect()),
            )]),
        )?;
        let results: Vec<u16> = proto::array_at(&r, 0, "results")
            .map_err(malformed)?
            .iter()
            .map(|v| {
                v.as_u64()
                    .map(|c| u16::try_from(c).unwrap_or(u16::MAX))
                    .ok_or_else(|| malformed("a result is not a number"))
            })
            .collect::<Result<_, _>>()?;
        if results.len() != objects.len() {
            return Err(malformed("one result per object"));
        }
        Ok(results)
    }
}

/// A [`HomeNode`] for a second connection to the same mailbox, such as an
/// app window's, that never reaches the node itself: lookups come from the
/// shared directory, everything else is left to the connection that syncs.
#[derive(Debug)]
pub struct CachedNode {
    dir: ClientDirectory,
}

impl CachedNode {
    pub fn new(dir: ClientDirectory) -> Self {
        Self { dir }
    }
}

fn not_here() -> NodeError {
    NodeError::Unreachable("this connection does not sync".into())
}

impl HomeNode for CachedNode {
    fn pull(&mut self, _: &PullRequest) -> Result<PullPage, NodeError> {
        Err(not_here())
    }

    fn put_blob(&mut self, _: &[u8; 32], _: &[u8]) -> Result<(), NodeError> {
        Err(not_here())
    }

    fn submit(&mut self, _: &[u8]) -> Result<Vec<u8>, NodeError> {
        Err(not_here())
    }

    fn release(&mut self, _: &[Vec<u8>]) -> Result<Vec<ReleaseOutcome>, NodeError> {
        Err(not_here())
    }

    fn open_release(&mut self, _: &[u8]) -> Result<Vec<u8>, NodeError> {
        Err(not_here())
    }

    fn send_receipt(&mut self, _: &OutgoingReceipt) -> Result<Vec<u8>, NodeError> {
        Err(not_here())
    }

    fn lookup(&mut self, addresses: &[String]) -> Result<Vec<DirectoryRecord>, NodeError> {
        Ok(addresses
            .iter()
            .filter_map(|a| self.dir.record(a))
            .map(|r| DirectoryRecord {
                address: r.address,
                mailbox: mm_client::MailboxId(r.mailbox.0),
                material: r.material,
            })
            .collect())
    }

    fn ack(&mut self, _: &[u8]) -> Result<(), NodeError> {
        Err(not_here())
    }

    fn publish_keys(&mut self, _: &[Vec<u8>]) -> Result<Vec<u16>, NodeError> {
        Err(not_here())
    }
}
