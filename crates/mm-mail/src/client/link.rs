//! [`HomeNode`] over `mm-net` (design §8.5 device operations): one QUIC
//! session to the home node on [`mm_net::DEVICE_ALPN`], dialled when a call
//! needs it and dropped when it fails. Calls block on the given Tokio
//! runtime, so the client runs on a thread of its own, never inside a task.
//!
//! The link also keeps the device's [`ClientDirectory`] fresh: on each new
//! session, and then every `refresh` on pull, it reads the trust feed and
//! the directory: every record the node holds on LAN and WAN links, and on
//! constrained and severe links only what changed among the records the
//! device keeps, its own node's users and the addresses it wants (design
//! §12.9). Lookups made while the node is out of reach are answered from
//! those records, so mail to known addresses seals offline.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mm_client::{
    DirectoryRecord, EntryBody, HomeNode, IncomingMail, LogEntry, NodeError, OutgoingReceipt,
    PullPage, PullRequest, ReleaseOutcome, SentCopy, SyncState,
};
use mm_core::MessageId;
use mm_core::ids::NodeId;
use mm_core::types::{AcceptReceipt, Submission, Submit};
use mm_net::cbor::Value;
use mm_net::link::{LinkClass, LinkSettings};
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
    /// The digest of the trust feed last read.
    feed: Option<[u8; 8]>,
    /// A DeviceAck to send with the next Pull.
    ack: Option<Vec<u8>>,
    /// This device's recent submissions whose statements its log has not
    /// brought back yet, named in Pull key 6 so they come in brief.
    own: VecDeque<OwnSubmission>,
}

/// One of this device's submissions, as its log will file it: the kind-2
/// bodies of its Submit and of the node's SubmissionReceipt.
struct OwnSubmission {
    msg_id: MessageId,
    submit: Vec<u8>,
    receipt: Vec<u8>,
    /// Which of the two came back in brief (bit 0 Submit, bit 1 receipt).
    seen: u8,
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
            feed: None,
            ack: None,
            own: VecDeque::new(),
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
            feed: None,
            ack: None,
            own: VecDeque::new(),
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

    /// Whether directory sync is lazy on this link (design §12.9, §14.1):
    /// on constrained and severe links the device keeps only its own
    /// node's users, the addresses it has looked up, and what it asks for.
    fn lazy(&self) -> bool {
        let class = match &self.wire {
            Wire::Quic {
                session: Some(s), ..
            } if !s.is_closed() => s.link().class,
            _ => self.cfg.link.class,
        };
        matches!(class, LinkClass::Constrained | LinkClass::Severe)
    }

    /// Reads the trust feed, then the directory: on LAN and WAN links every
    /// record the node holds; on constrained and severe links only what
    /// changed among the records this device keeps, its own node's users,
    /// and the addresses it wants (design §12.9).
    pub fn refresh(&mut self) -> Result<Vec<DirectoryRecord>, NodeError> {
        self.refresh_as(true)
    }

    /// A refresh; `timed` when its interval has passed (or none was made
    /// on this session yet), not only because an address is wanted.
    fn refresh_as(&mut self, timed: bool) -> Result<Vec<DirectoryRecord>, NodeError> {
        // With no trust feed held, records cannot be checked: read all.
        let timed = timed || !self.dir.has_nodes();
        // Records the client handed back since the last refresh.
        self.dir.settle_kept();
        let mut wanted = self.dir.take_wanted();
        if timed {
            wanted.extend(self.dir.take_missed());
        }
        if !timed && wanted.is_empty() {
            return Ok(Vec::new());
        }
        let request = if !timed {
            // Only what this pass wants.
            Value::map([(
                0,
                Value::Array(wanted.iter().cloned().map(Value::text).collect()),
            )])
        } else if self.lazy() {
            self.lazy_lookup(&wanted)
        } else {
            Value::map([(0, Value::Array(vec![]))])
        };
        // A timed refresh names the trust feed it holds (key 3), and gets
        // the feed along only if it changed (design §12.9).
        let request = if timed {
            let held = self.feed.filter(|_| self.dir.has_nodes());
            match request {
                Value::Map(mut m) => {
                    m.push((
                        Value::Uint(3),
                        Value::bytes(held.map(|d| d.to_vec()).unwrap_or_default()),
                    ));
                    Value::Map(m)
                }
                other => other,
            }
        } else {
            request
        };
        let body = match self.call(op::LOOKUP, request) {
            Ok(b) => b,
            Err(e) => {
                // Asked again at the next refresh.
                for a in &wanted {
                    self.dir.want(a);
                }
                return Err(e);
            }
        };
        match body.get(1) {
            Some(Value::Bool(true)) => {}
            Some(list) => self.take_feed(list)?,
            // A node that does not know key 3 sent no feed: read it as
            // before.
            None if timed => {
                let feed = self.call(op::GET_OBJECTS, Value::map([]))?;
                self.take_feed(feed.get(0).unwrap_or(&Value::Array(vec![])))?;
            }
            None => {}
        }
        let records = self.records_from(&body)?;
        // Stored records the node did not send again are unchanged: hold
        // them now that the feed is here.
        self.dir.settle_kept();
        self.dir.missed(
            wanted
                .into_iter()
                .filter(|a| !records.iter().any(|r| r.address == *a)),
        );
        if timed {
            self.refreshed = Some(Instant::now());
        }
        Ok(records)
    }

    /// Keeps the trust feed's node list.
    fn take_feed(&mut self, list: &Value) -> Result<(), NodeError> {
        let nodes: Vec<NodeEntry> = list
            .as_array()
            .ok_or_else(|| malformed("nodes"))?
            .iter()
            .filter_map(|v| NodeEntry::from_value(v).ok())
            .collect();
        self.dir.set_nodes(&nodes);
        self.feed = Some(proto::feed_digest(list));
        Ok(())
    }

    /// The body of a lazy refresh's Lookup (design §12.9): key 0 names the
    /// held records of other nodes' users and the wanted addresses, key 2
    /// asks for this node's own users, and key 1 names the digests of the
    /// records already held, which the node leaves out of its answer.
    fn lazy_lookup(&self, wanted: &[String]) -> Value {
        let held = self.dir.records();
        // Records the client stored count as held: the node sends again
        // only those that changed. Their home is not known until they are
        // checked, so they are all named.
        let kept = self.dir.kept();
        let mut addrs: Vec<String> = held
            .iter()
            .filter(|r| r.home != self.cfg.home)
            .map(|r| r.address.clone())
            .chain(kept.iter().map(|(a, _)| a.clone()))
            .collect();
        for a in wanted {
            if !addrs.contains(a) {
                addrs.push(a.clone());
            }
        }
        let have: Vec<Value> = held
            .iter()
            .map(|r| &r.material)
            .chain(kept.iter().map(|(_, m)| m))
            .take(proto::MAX_LOOKUP_HAVE)
            .map(|m| Value::bytes(proto::record_digest(m)))
            .collect();
        Value::map([
            (
                0,
                Value::Array(addrs.into_iter().map(Value::text).collect()),
            ),
            (1, Value::Array(have)),
            (2, Value::Bool(true)),
        ])
    }

    fn refresh_if_due(&mut self) -> Result<(), NodeError> {
        let timed = self
            .refreshed
            .is_none_or(|t| t.elapsed() >= self.cfg.refresh);
        if timed || self.dir.has_wanted() {
            self.refresh_as(timed)?;
        }
        Ok(())
    }

    /// Keeps a submission's two statements as the log will file them, so
    /// the next Pull can ask for them in brief. One this link cannot read
    /// is simply not kept: its statements then come whole.
    fn remember_own(&mut self, submission: &[u8], receipt: &[u8]) {
        let Ok(s) = Submission::decode(submission, submission.len(), self.dir.limits()) else {
            return;
        };
        let Ok(submit) = s.submit.parse::<Submit>(self.dir.limits()) else {
            return;
        };
        if self.own.iter().any(|o| o.msg_id == submit.body.msg_id) {
            return;
        }
        if self.own.len() >= proto::MAX_PULL_OWN {
            self.own.pop_front();
        }
        self.own.push_back(OwnSubmission {
            msg_id: submit.body.msg_id,
            submit: proto::statement_body(&s.submit.to_bytes(), None),
            receipt: proto::statement_body(receipt, None),
            seen: 0,
        });
    }

    fn entry(&self, v: &Value, own: &[usize], seen: &mut [u8]) -> Result<LogEntry, NodeError> {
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
                // One of this device's own statements in brief: the index
                // into Pull key 6, and which of its two (design §12.1).
                let whole = match proto::read_brief_own_statement(&w.body) {
                    Some((i, which)) => {
                        let at = *own
                            .get(i)
                            .ok_or_else(|| malformed("brief statement index"))?;
                        let o = &self.own[at];
                        let (body, bit) = match which {
                            proto::OWN_SUBMIT => (&o.submit, 1),
                            proto::OWN_SUBMISSION_RECEIPT => (&o.receipt, 2),
                            _ => return Err(malformed("brief statement kind")),
                        };
                        seen[i] |= bit;
                        body.clone()
                    }
                    None => w.body,
                };
                let (statement, stamp) = proto::read_statement_body(&whole).map_err(malformed)?;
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
            kind::SENT_COPY if proto::read_brief_sent_copy(&w.body).is_some() => {
                // One of this device's own submissions, in brief: the
                // device holds the rest.
                let msg_id = proto::read_brief_sent_copy(&w.body).expect("checked");
                EntryBody::SentCopy(SentCopy {
                    msg_id,
                    entry: w.body,
                })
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
            // Pulling on from a state this device holds: the Sent copies
            // of its own submissions may come in brief (design §12.1).
            body.push((4, Value::Bool(true)));
        }
        // The most recent of this device's submissions whose statements
        // have not come back, by msg_id: those come in brief.
        let own: Vec<usize> = if request.state.is_some() {
            (0..self.own.len()).collect()
        } else {
            Vec::new()
        };
        if !own.is_empty() {
            body.push((
                6,
                Value::Array(
                    own.iter()
                        .map(|&i| Value::bytes(self.own[i].msg_id.0))
                        .collect(),
                ),
            ));
        }
        let ack = self.ack.take();
        if let Some(a) = &ack {
            body.push((5, Value::bytes(a.clone())));
        }
        let r = match self.call(op::PULL, Value::map(body)) {
            Ok(r) => r,
            Err(e) => {
                if self.ack.is_none() {
                    self.ack = ack;
                }
                return Err(e);
            }
        };
        let mut seen = vec![0u8; own.len()];
        let entries = proto::array_at(&r, 0, "entries")
            .map_err(malformed)?
            .iter()
            .map(|v| self.entry(v, &own, &mut seen))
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
        // A submission whose two statements both came back is settled.
        for (&at, bits) in own.iter().zip(&seen) {
            self.own[at].seen |= bits;
        }
        self.own.retain(|o| o.seen != 3);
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
        let receipt = proto::bytes_at(&r, 0, "receipt").map_err(malformed)?;
        self.remember_own(submission, &receipt);
        Ok(receipt)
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

    /// Keeps the DeviceAck for the next Pull, which carries it (design
    /// §12.2): an Ack call of its own costs a round trip and two packets
    /// on every sync pass.
    fn ack(&mut self, device_ack: &[u8]) -> Result<(), NodeError> {
        self.ack = Some(device_ack.to_vec());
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
