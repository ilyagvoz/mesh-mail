//! An in-memory home node. One [`FakeNode`] stands for the whole mesh: it
//! hosts every user's mailbox, so mail between users is filed at once. Each
//! device talks to it through its own [`FakeLink`].
//!
//! Switches let tests cut the link (for everyone or one user), lose the
//! reply to a request the node already carried out, compact a mailbox log
//! so cursors expire, tamper with mail, and stand in for recipients'
//! devices that sign delivery and read receipts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use super::wire::{
    self, Entry, Grant, Msg, Sealed, SelfCopy, Statement, Submission, home_of, mailbox_of,
};
use crate::crypto::{SealedBlob, StatementKind, merkle_root};
use crate::node::{
    ChunkPiece, DirectoryRecord, EntryBody, HomeNode, IncomingMail, LogEntry, ManifestPage,
    NodeError, OutgoingReceipt, PullPage, PullRequest, ReleaseOutcome, SentCopy, SyncState,
};
use crate::store::{from_cbor, to_cbor};
use crate::types::MailboxId;
use mm_core::MessageId;

const NODE: &str = "fake-node";

/// One recipient of one message: (msg_id, home node, mailbox). Mailbox ids
/// are unique only per node (design v1.4 row 34 (a)).
type Filed = ([u8; 32], [u8; 32], [u8; 16]);

/// The node operations, for fault injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    Pull,
    PutBlob,
    /// ManifestGet and ChunkGet.
    GetChunks,
    Submit,
    Release,
    OpenRelease,
    SendReceipt,
    Lookup,
    Ack,
}

/// A fault for the next call of one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The call fails before the node does anything.
    Unreachable,
    /// The node carries the call out, then the reply is lost.
    LoseReply,
    /// The node answers busy with a retry-after.
    Busy { retry_after_ms: u64 },
    /// The node refuses with this status.
    Refuse { code: u16 },
    /// The node answers status 9: a recipient's keys changed (Submit).
    StaleKeys,
    /// No fault: lets one call through, so a later fault hits a later call.
    Pass,
}

#[derive(Debug)]
struct Mailbox {
    epoch: [u8; 8],
    /// `log[i]` has seq `floor + i + 1`.
    log: Vec<LogEntry>,
    /// Entries at or below this seq were compacted away.
    floor: u64,
    reachable: bool,
    /// Stand in for this user's devices: sign delivery (and read, if asked)
    /// as soon as mail is filed.
    simulated_devices: bool,
}

#[derive(Debug, Default)]
struct State {
    mailboxes: BTreeMap<String, Mailbox>,
    reachable: bool,
    clock_ms: u64,
    receipts: HashMap<[u8; 32], Vec<u8>>,
    /// Uploaded blobs by root: their chunks.
    blobs: HashMap<[u8; 32], Vec<Vec<u8>>>,
    /// Upload calls that stop after this many chunks (resumable uploads).
    chunks_before_cut: Option<u32>,
    /// Fetched pieces served before the link drops (resumable fetches).
    pieces_before_cut: Option<u32>,
    /// Blob chunks taken in uploads, and pieces served in fetches, in all.
    chunks_taken: u32,
    pieces_served: u32,
    /// The next chunk list served has its first id altered.
    tamper_next_manifest: bool,
    /// Every piece served has its first byte altered.
    corrupt_pieces: bool,
    /// (msg_id, home node, mailbox) -> times filed.
    filed: HashMap<Filed, u32>,
    /// msg_id -> sender address.
    senders: HashMap<[u8; 32], String>,
    faults: HashMap<Op, Vec<Fault>>,
    calls: HashMap<Op, u32>,
    acks: HashMap<String, u64>,
    /// Pulls served before the link drops (for cuts mid-sync).
    pulls_before_cut: Option<u32>,
    next_epoch: u8,
    tamper_next_wrap: bool,
    tamper_next_grant: bool,
    refuse_next_release: Option<u16>,
    /// (msg_id, home node, mailbox) whose K2 was released: mailbox ids
    /// are unique only per node, so namesakes on two nodes are two keys.
    k2_released: HashSet<Filed>,
    /// (msg_id, home node, mailbox) -> the K3 grant given, the same for
    /// every repeat.
    k3_grants: HashMap<Filed, Vec<u8>>,
    /// Every OpenRelease request body, in order.
    open_requests: Vec<Vec<u8>>,
    tamper_next_k3: bool,
    /// Messages that asked for certified read.
    certified: HashSet<[u8; 32]>,
    /// Recipients whose node's acceptances have not reached their senders
    /// yet: their mail is filed, but no AcceptReceipt goes back.
    accepts_held: HashSet<String>,
}

/// The fake node. Clones share state.
#[derive(Clone, Debug)]
pub struct FakeNode {
    state: Arc<Mutex<State>>,
}

impl Default for FakeNode {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeNode {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                reachable: true,
                clock_ms: 1_800_000_000_000,
                ..State::default()
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("fake node lock")
    }

    /// Creates a mailbox and returns its directory record.
    pub fn add_user(&self, address: &str) -> DirectoryRecord {
        let mut st = self.lock();
        st.next_epoch += 1;
        let epoch = [st.next_epoch; 8];
        st.mailboxes.entry(address.to_owned()).or_insert(Mailbox {
            epoch,
            log: Vec::new(),
            floor: 0,
            reachable: true,
            simulated_devices: false,
        });
        record(address)
    }

    /// Closes a mailbox: mail for it bounces from now on (senders that
    /// looked it up before still seal to it).
    pub fn remove_user(&self, address: &str) {
        self.lock().mailboxes.remove(address);
    }

    /// A device's link to this node.
    pub fn link(&self, address: &str) -> FakeLink {
        FakeLink {
            node: self.clone(),
            address: address.to_owned(),
        }
    }

    /// Cuts or restores every link.
    pub fn set_reachable(&self, up: bool) {
        self.lock().reachable = up;
    }

    /// Cuts or restores one user's link.
    pub fn set_user_reachable(&self, address: &str, up: bool) {
        if let Some(mb) = self.lock().mailboxes.get_mut(address) {
            mb.reachable = up;
        }
    }

    /// Makes the node sign delivery and read receipts for this user's
    /// mail as if their devices were online (demo and tests).
    pub fn simulate_devices(&self, address: &str) {
        if let Some(mb) = self.lock().mailboxes.get_mut(address) {
            mb.simulated_devices = true;
        }
    }

    /// Files in `to`'s log a statement of kind `kind` about `msg_id` that
    /// `signer`'s device signs about its own mailbox, as if it had come
    /// through the mesh, and returns its bytes. For tests.
    pub fn file_device_statement(
        &self,
        to: &str,
        signer: &str,
        kind: StatementKind,
        msg_id: &MessageId,
    ) -> Vec<u8> {
        let mut st = self.lock();
        let bytes = statement(
            &mut st,
            kind,
            msg_id.0,
            Some(signer),
            Some(wire::device_kid(signer)),
            signer,
        );
        append(
            &mut st,
            to,
            EntryBody::Statement {
                statement: bytes.clone(),
                stamp: None,
            },
        );
        bytes
    }

    /// Files in `to`'s log a Bounce of `msg_id` that names no mailbox: the
    /// node `node` (as in `user@node`) bounces its whole list of the
    /// message's recipients (§11.4 step 2), and returns its bytes.
    pub fn file_list_bounce(
        &self,
        to: &str,
        node: &str,
        reason: u8,
        msg_id: &MessageId,
    ) -> Vec<u8> {
        let mut st = self.lock();
        st.clock_ms += 1;
        let bytes = Statement::sign(
            NODE,
            StatementKind::Bounce { reason },
            msg_id.0,
            None,
            Some(home_of(&format!("@{node}"))),
            None,
            st.clock_ms,
            0,
        );
        append(
            &mut st,
            to,
            EntryBody::Statement {
                statement: bytes.clone(),
                stamp: None,
            },
        );
        bytes
    }

    /// From now on `address`'s mail is filed, but its node's acceptance
    /// does not reach the sender (it is still on its way).
    pub fn hold_acceptances(&self, address: &str) {
        self.lock().accepts_held.insert(address.to_owned());
    }

    /// Queues a fault for the next call of `op`.
    pub fn inject(&self, op: Op, fault: Fault) {
        self.lock().faults.entry(op).or_default().push(fault);
    }

    /// Lets `n` more pulls through, then cuts every link.
    pub fn cut_after_pulls(&self, n: u32) {
        self.lock().pulls_before_cut = Some(n);
    }

    /// The link drops once this many more blob chunks are uploaded.
    pub fn cut_after_chunks(&self, n: u32) {
        self.lock().chunks_before_cut = Some(n);
    }

    /// The link drops once this many more fetched pieces are served.
    pub fn cut_after_pieces(&self, n: u32) {
        self.lock().pieces_before_cut = Some(n);
    }

    /// Alter (or stop altering) the first byte of every piece served.
    pub fn corrupt_pieces(&self, on: bool) {
        self.lock().corrupt_pieces = on;
    }

    /// The next page of a blob's chunk list has its first id altered.
    pub fn tamper_next_manifest(&self) {
        self.lock().tamper_next_manifest = true;
    }

    /// Blob chunks taken in uploads so far, repeats included.
    pub fn chunks_taken(&self) -> u32 {
        self.lock().chunks_taken
    }

    /// Pieces served in fetches so far, repeats included.
    pub fn pieces_served(&self) -> u32 {
        self.lock().pieces_served
    }

    /// Chunks the node holds of a blob.
    pub fn blob_chunks(&self, root: &[u8; 32]) -> usize {
        self.lock().blobs.get(root).map_or(0, Vec::len)
    }

    /// Discards the log of `address` below its end and starts a new epoch,
    /// so any existing cursor expires (§12.2).
    pub fn compact(&self, address: &str) {
        let mut st = self.lock();
        st.next_epoch += 1;
        let epoch = [st.next_epoch; 8];
        if let Some(mb) = st.mailboxes.get_mut(address) {
            // Keep incoming mail and statements (as a real resync would find
            // them in the live set), drop everything else.
            mb.epoch = epoch;
            let kept: Vec<EntryBody> = mb
                .log
                .drain(..)
                .map(|e| e.body)
                .filter(|b| matches!(b, EntryBody::IncomingMail(_) | EntryBody::Statement { .. }))
                .collect();
            mb.floor = 0;
            for (i, body) in kept.into_iter().enumerate() {
                mb.log.push(LogEntry {
                    seq: i as u64 + 1,
                    filed_hlc: 0,
                    body,
                });
            }
        }
    }

    /// The next filed mail gets a wrap its recipient cannot open.
    pub fn tamper_next_wrap(&self) {
        self.lock().tamper_next_wrap = true;
    }

    /// The next release grants a key that does not match.
    pub fn tamper_next_grant(&self) {
        self.lock().tamper_next_grant = true;
    }

    /// The next DeliveryReceipt released is refused with this status.
    pub fn refuse_next_release(&self, code: u16) {
        self.lock().refuse_next_release = Some(code);
    }

    /// The next K3 grant does not match.
    pub fn tamper_next_k3(&self) {
        self.lock().tamper_next_k3 = true;
    }

    /// Every status-2 receipt OpenRelease was called with, in order
    /// (repeats included).
    pub fn open_requests(&self) -> Vec<Vec<u8>> {
        self.lock().open_requests.clone()
    }

    /// How many times `op` was called.
    pub fn calls(&self, op: Op) -> u32 {
        self.lock().calls.get(&op).copied().unwrap_or(0)
    }

    /// How many times this message was filed for this user (should be 0
    /// or 1).
    pub fn times_filed(&self, msg_id: &MessageId, address: &str) -> u32 {
        self.lock()
            .filed
            .get(&(msg_id.0, home_of(address), mailbox_of(address)))
            .copied()
            .unwrap_or(0)
    }

    /// Distinct messages filed for a user.
    pub fn filed_for(&self, address: &str) -> usize {
        let key = (home_of(address), mailbox_of(address));
        self.lock()
            .filed
            .keys()
            .filter(|(_, h, m)| (*h, *m) == key)
            .count()
    }

    /// The highest seq a user's device acknowledged.
    pub fn acked(&self, address: &str) -> u64 {
        self.lock().acks.get(address).copied().unwrap_or(0)
    }

    /// The current end of a user's log.
    pub fn log_len(&self, address: &str) -> u64 {
        let st = self.lock();
        st.mailboxes
            .get(address)
            .map_or(0, |m| m.floor + m.log.len() as u64)
    }

    /// Files a message from `from` (who need not have a client) as if it
    /// had been submitted. For seeding demos and tests.
    pub fn deliver_from(
        &self,
        from: &str,
        to: &[&str],
        subject: &str,
        body: &str,
        read_receipt: bool,
    ) -> MessageId {
        self.deliver(from, to, subject, body, read_receipt, false)
    }

    /// As [`deliver_from`](Self::deliver_from), asking for certified read
    /// (design §11.5): the recipients' devices open it only after signing
    /// that they do.
    pub fn deliver_certified_from(
        &self,
        from: &str,
        to: &[&str],
        subject: &str,
        body: &str,
    ) -> MessageId {
        self.deliver(from, to, subject, body, true, true)
    }

    fn deliver(
        &self,
        from: &str,
        to: &[&str],
        subject: &str,
        body: &str,
        read_receipt: bool,
        certified: bool,
    ) -> MessageId {
        let mut st = self.lock();
        st.clock_ms += 60_000;
        let msg = Msg {
            from: from.to_owned(),
            to: to.iter().map(|s| (*s).to_owned()).collect(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: subject.to_owned(),
            body: body.to_owned(),
            date_ms: st.clock_ms,
            in_reply_to: None,
            read_receipt,
            certified,
            salt: wire::sha(&[subject.as_bytes(), &st.clock_ms.to_be_bytes()])[..16]
                .try_into()
                .expect("16 bytes"),
            uid: wire::sha(&[b"uid", subject.as_bytes(), &st.clock_ms.to_be_bytes()])[..16]
                .try_into()
                .expect("16 bytes"),
            attachments: Vec::new(),
        };
        let sealed = Sealed::new(&msg, 0);
        let submission = Submission {
            msg_id: sealed.msg_id(),
            recipients: to
                .iter()
                .map(|a| ((*a).to_owned(), mailbox_of(a)))
                .collect(),
            sealed,
            blobs: Vec::new(),
        };
        let msg_id = submission.msg_id;
        accept_submission(&mut st, from, &submission);
        MessageId(msg_id)
    }

    fn take_fault(st: &mut State, op: Op) -> Option<Fault> {
        let list = st.faults.get_mut(&op)?;
        if list.is_empty() {
            None
        } else {
            Some(list.remove(0))
        }
    }
}

fn record(address: &str) -> DirectoryRecord {
    DirectoryRecord {
        address: address.to_owned(),
        mailbox: MailboxId(mailbox_of(address)),
        material: to_cbor(&address),
    }
}

fn append(st: &mut State, address: &str, body: EntryBody) {
    let hlc = st.clock_ms << 16;
    if let Some(mb) = st.mailboxes.get_mut(address) {
        let seq = mb.floor + mb.log.len() as u64 + 1;
        mb.log.push(LogEntry {
            seq,
            filed_hlc: hlc,
            body,
        });
    }
}

/// A statement by `signer`, about the recipient `about` if it names one.
fn statement(
    st: &mut State,
    kind: StatementKind,
    msg_id: [u8; 32],
    about: Option<&str>,
    device: Option<[u8; 32]>,
    signer: &str,
) -> Vec<u8> {
    st.clock_ms += 1;
    Statement::sign(
        signer,
        kind,
        msg_id,
        about.map(mailbox_of),
        about.map(home_of),
        device,
        st.clock_ms,
        0,
    )
}

/// What the origin and destination nodes do with a submission (§11.3,
/// §11.4), all at once.
fn accept_submission(st: &mut State, sender: &str, sub: &Submission) -> Vec<u8> {
    let receipt = statement(st, StatementKind::Submission, sub.msg_id, None, None, NODE);
    st.receipts.insert(sub.msg_id, receipt.clone());
    st.senders.insert(sub.msg_id, sender.to_owned());
    let copy = SelfCopy {
        sealed: sub.sealed.clone(),
    };
    append(
        st,
        sender,
        EntryBody::SentCopy(SentCopy {
            msg_id: MessageId(sub.msg_id),
            entry: to_cbor(&copy),
            dests: None,
        }),
    );
    append(
        st,
        sender,
        EntryBody::Statement {
            statement: receipt.clone(),
            stamp: None,
        },
    );
    for (address, mailbox) in &sub.recipients {
        let about = Some(address.as_str());
        if !st.mailboxes.contains_key(address) {
            let bounce = statement(
                st,
                StatementKind::Bounce { reason: 2 },
                sub.msg_id,
                about,
                None,
                NODE,
            );
            append(
                st,
                sender,
                EntryBody::Statement {
                    statement: bounce,
                    stamp: None,
                },
            );
            continue;
        }
        let count = st
            .filed
            .entry((sub.msg_id, home_of(address), *mailbox))
            .or_insert(0);
        *count += 1;
        if *count > 1 {
            continue;
        }
        let accept = statement(st, StatementKind::Accept, sub.msg_id, about, None, NODE);
        let wrap_ok = !std::mem::take(&mut st.tamper_next_wrap);
        let certified = sub.sealed.decode().is_some_and(|m| m.certified);
        if certified {
            st.certified.insert(sub.msg_id);
        }
        let entry = Entry {
            msg_id: sub.msg_id,
            mailbox: *mailbox,
            sealed: sub.sealed.clone(),
            wrap_ok,
            accept: accept.clone(),
        };
        append(
            st,
            address,
            EntryBody::IncomingMail(IncomingMail {
                msg_id: MessageId(sub.msg_id),
                k3_required: certified,
                entry: to_cbor(&entry),
            }),
        );
        if !st.accepts_held.contains(address) {
            append(
                st,
                sender,
                EntryBody::Statement {
                    statement: accept,
                    stamp: None,
                },
            );
        }
        let simulated = st
            .mailboxes
            .get(address)
            .is_some_and(|m| m.simulated_devices);
        // Simulated devices sign for delivery, but never a certified open:
        // that is a person's choice.
        if simulated && !certified {
            let device = wire::device_kid(address);
            let dr = statement(
                st,
                StatementKind::Delivery,
                sub.msg_id,
                about,
                Some(device),
                address,
            );
            let rr = statement(st, StatementKind::Release, sub.msg_id, about, None, NODE);
            append(
                st,
                sender,
                EntryBody::Statement {
                    statement: dr,
                    stamp: None,
                },
            );
            append(
                st,
                sender,
                EntryBody::Statement {
                    statement: rr,
                    stamp: None,
                },
            );
            let wants_read = sub.sealed.decode().is_some_and(|m| m.read_receipt);
            if wants_read {
                let read = statement(
                    st,
                    StatementKind::Read,
                    sub.msg_id,
                    about,
                    Some(device),
                    address,
                );
                let stamp = statement(st, StatementKind::Release, sub.msg_id, about, None, NODE);
                append(
                    st,
                    sender,
                    EntryBody::ReadCapsule {
                        msg_id: MessageId(sub.msg_id),
                        capsule: read,
                        stamp,
                    },
                );
            }
        }
    }
    receipt
}

/// One device's link to the fake node.
#[derive(Clone, Debug)]
pub struct FakeLink {
    node: FakeNode,
    address: String,
}

impl FakeLink {
    /// Common checks before any call; returns the fault to apply after it.
    fn enter(&self, op: Op) -> Result<(MutexGuard<'_, State>, Option<Fault>), NodeError> {
        let mut st = self.node.lock();
        *st.calls.entry(op).or_insert(0) += 1;
        if !st.reachable
            || st
                .mailboxes
                .get(&self.address)
                .is_some_and(|m| !m.reachable)
        {
            return Err(NodeError::Unreachable("the link is down".into()));
        }
        if !st.mailboxes.contains_key(&self.address) {
            return Err(NodeError::Status {
                code: 21,
                detail: "unknown mailbox".into(),
            });
        }
        match FakeNode::take_fault(&mut st, op) {
            Some(Fault::Unreachable) => Err(NodeError::Unreachable("the link dropped".into())),
            Some(Fault::Busy { retry_after_ms }) => Err(NodeError::RetryAfter {
                ms: retry_after_ms,
                status: 11,
            }),
            Some(Fault::Refuse { code }) => Err(NodeError::Status {
                code,
                detail: "refused (injected)".into(),
            }),
            Some(Fault::StaleKeys) => Err(NodeError::StaleKeys {
                records: Vec::new(),
            }),
            other => Ok((st, other)),
        }
    }
}

fn finish<T>(fault: Option<Fault>, value: T) -> Result<T, NodeError> {
    match fault {
        Some(Fault::LoseReply) => Err(NodeError::Unreachable("the reply was lost".into())),
        _ => Ok(value),
    }
}

impl HomeNode for FakeLink {
    fn pull(&mut self, request: &PullRequest) -> Result<PullPage, NodeError> {
        let (mut st, fault) = self.enter(Op::Pull)?;
        if let Some(n) = st.pulls_before_cut {
            if n == 0 {
                st.reachable = false;
                st.pulls_before_cut = None;
                return Err(NodeError::Unreachable("the link dropped mid-sync".into()));
            }
            st.pulls_before_cut = Some(n - 1);
        }
        let mb = st.mailboxes.get(&self.address).expect("checked in enter");
        let after = match request.state {
            None => mb.floor,
            Some(s)
                if s.log_epoch != mb.epoch
                    || s.seq < mb.floor
                    || s.seq > mb.floor + mb.log.len() as u64 =>
            {
                return Err(NodeError::CursorExpired);
            }
            Some(s) => s.seq,
        };
        let start = usize::try_from(after - mb.floor).unwrap_or(usize::MAX);
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        for e in mb.log.iter().skip(start) {
            let size = entry_size(e);
            if entries.len() as u32 >= request.max_items
                || (!entries.is_empty() && bytes + size > request.max_bytes as usize)
            {
                break;
            }
            bytes += size;
            entries.push(e.clone());
        }
        let last = entries.last().map_or(after, |e| e.seq);
        let more = last < mb.floor + mb.log.len() as u64;
        let page = PullPage {
            entries,
            state: SyncState {
                log_epoch: mb.epoch,
                seq: last,
            },
            more,
            pending_epochs: Vec::new(),
        };
        finish(fault, page)
    }

    fn put_blob(&mut self, blob: &SealedBlob) -> Result<(), NodeError> {
        let (mut st, fault) = self.enter(Op::PutBlob)?;
        if merkle_root(&blob.manifest()) != blob.root {
            return Err(NodeError::Status {
                code: 8,
                detail: "manifest does not match its root".into(),
            });
        }
        // Resumes: only the chunks not held yet are sent.
        let held = st.blobs.get(&blob.root).map_or(0, Vec::len);
        for chunk in &blob.chunks[held.min(blob.chunks.len())..] {
            if let Some(n) = st.chunks_before_cut {
                if n == 0 {
                    st.chunks_before_cut = None;
                    return Err(NodeError::Unreachable("the link dropped mid-upload".into()));
                }
                st.chunks_before_cut = Some(n - 1);
            }
            st.chunks_taken += 1;
            st.blobs.entry(blob.root).or_default().push(chunk.clone());
        }
        finish(fault, ())
    }

    fn manifest_page(&mut self, root: &[u8; 32], start: u64) -> Result<ManifestPage, NodeError> {
        let (mut st, fault) = self.enter(Op::GetChunks)?;
        let tamper = std::mem::take(&mut st.tamper_next_manifest);
        let Some(chunks) = st.blobs.get(root) else {
            return Err(NodeError::Status {
                code: 5,
                detail: "not found".into(),
            });
        };
        let mut ids: Vec<[u8; 32]> = chunks
            .iter()
            .skip(usize::try_from(start).unwrap_or(usize::MAX))
            .take(64)
            .map(|c| crate::crypto::chunk_id(c))
            .collect();
        if tamper && let Some(first) = ids.first_mut() {
            first[0] ^= 1;
        }
        let total = chunks.len() as u64;
        finish(fault, ManifestPage { ids, total })
    }

    fn get_chunks(
        &mut self,
        root: &[u8; 32],
        want: &[(u64, u64)],
        on_piece: &mut dyn FnMut(ChunkPiece),
    ) -> Result<(), NodeError> {
        let (mut st, fault) = self.enter(Op::GetChunks)?;
        let Some(chunks) = st.blobs.get(root).cloned() else {
            return Err(NodeError::Status {
                code: 5,
                detail: "not found".into(),
            });
        };
        for &(index, offset) in want {
            let Some(chunk) = usize::try_from(index).ok().and_then(|i| chunks.get(i)) else {
                continue;
            };
            let mut off = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(chunk.len());
            loop {
                if let Some(n) = st.pieces_before_cut {
                    if n == 0 {
                        st.pieces_before_cut = None;
                        return Err(NodeError::Unreachable("the link dropped mid-fetch".into()));
                    }
                    st.pieces_before_cut = Some(n - 1);
                }
                let end = (off + 4096).min(chunk.len());
                st.pieces_served += 1;
                let mut data = chunk[off..end].to_vec();
                if st.corrupt_pieces {
                    data[0] ^= 1;
                }
                on_piece(ChunkPiece {
                    index,
                    offset: off as u64,
                    data,
                    last: end == chunk.len(),
                });
                off = end;
                if off >= chunk.len() {
                    break;
                }
            }
        }
        finish(fault, ())
    }

    fn submit(&mut self, submission: &[u8]) -> Result<Vec<u8>, NodeError> {
        let (mut st, fault) = self.enter(Op::Submit)?;
        let sub: Submission = from_cbor(submission).map_err(|e| NodeError::Status {
            code: 1,
            detail: e.to_string(),
        })?;
        if sub.sealed.msg_id() != sub.msg_id {
            return Err(NodeError::Status {
                code: 8,
                detail: "msg_id does not recompute".into(),
            });
        }
        let whole = |root: &[u8; 32]| {
            st.blobs.get(root).is_some_and(|chunks| {
                let ids: Vec<[u8; 32]> =
                    chunks.iter().map(|c| crate::crypto::chunk_id(c)).collect();
                merkle_root(&ids) == *root
            })
        };
        if let Some(missing) = sub.blobs.iter().find(|b| !whole(b)) {
            return Err(NodeError::Status {
                code: 20,
                detail: format!("chunks missing for {:02x}{:02x}…", missing[0], missing[1]),
            });
        }
        // The same submission gets the same receipt and is queued once.
        let receipt = match st.receipts.get(&sub.msg_id) {
            Some(r) => r.clone(),
            None => accept_submission(&mut st, &self.address, &sub),
        };
        finish(fault, receipt)
    }

    fn release(&mut self, delivery_receipts: &[Vec<u8>]) -> Result<Vec<ReleaseOutcome>, NodeError> {
        let (mut st, fault) = self.enter(Op::Release)?;
        let mut out = Vec::new();
        for dr in delivery_receipts {
            let Some(s) = Statement::verify(dr) else {
                continue;
            };
            let msg_id = MessageId(s.msg_id);
            let mine = mailbox_of(&self.address);
            let home = home_of(&self.address);
            if s.kind != StatementKind::Delivery
                || s.mailbox != Some(mine)
                || s.home != Some(home)
                || !st.filed.contains_key(&(s.msg_id, home, mine))
            {
                out.push(ReleaseOutcome {
                    msg_id,
                    result: Err(5),
                });
                continue;
            }
            if let Some(code) = st.refuse_next_release.take() {
                out.push(ReleaseOutcome {
                    msg_id,
                    result: Err(code),
                });
                continue;
            }
            let key_ok = !std::mem::take(&mut st.tamper_next_grant);
            let grant = to_cbor(&Grant {
                msg_id: s.msg_id,
                key_ok,
                which: 2,
            });
            st.k2_released.insert((s.msg_id, home, mine));
            if let Some(sender) = st.senders.get(&s.msg_id).cloned() {
                let rr = statement(
                    &mut st,
                    StatementKind::Release,
                    s.msg_id,
                    Some(self.address.as_str()),
                    None,
                    NODE,
                );
                append(
                    &mut st,
                    &sender,
                    EntryBody::Statement {
                        statement: dr.clone(),
                        stamp: None,
                    },
                );
                append(
                    &mut st,
                    &sender,
                    EntryBody::Statement {
                        statement: rr,
                        stamp: None,
                    },
                );
            }
            out.push(ReleaseOutcome {
                msg_id,
                result: Ok(grant),
            });
        }
        finish(fault, out)
    }

    fn open_release(&mut self, read_receipt: &[u8]) -> Result<Vec<u8>, NodeError> {
        let (mut st, fault) = self.enter(Op::OpenRelease)?;
        st.open_requests.push(read_receipt.to_vec());
        let mine = mailbox_of(&self.address);
        let refuse = |code: u16, detail: &str| NodeError::Status {
            code,
            detail: detail.into(),
        };
        let s = Statement::verify(read_receipt).ok_or_else(|| refuse(3, "bad signature"))?;
        if s.kind != StatementKind::CertifiedOpen
            || s.mailbox != Some(mine)
            || s.home != Some(home_of(&self.address))
        {
            return Err(refuse(1, "not a status-2 receipt of this mailbox"));
        }
        let key = (s.msg_id, home_of(&self.address), mine);
        if let Some(g) = st.k3_grants.get(&key) {
            let g = g.clone();
            return finish(fault, g);
        }
        if !st.certified.contains(&s.msg_id) {
            return Err(refuse(5, "not a certified message"));
        }
        if !st.k2_released.contains(&key) {
            return Err(refuse(5, "K2 was not released to this device"));
        }
        let key_ok = !std::mem::take(&mut st.tamper_next_k3);
        let grant = to_cbor(&Grant {
            msg_id: s.msg_id,
            key_ok,
            which: 3,
        });
        st.k3_grants.insert(key, grant.clone());
        if let Some(sender) = st.senders.get(&s.msg_id).cloned() {
            let rr = statement(
                &mut st,
                StatementKind::Release,
                s.msg_id,
                Some(self.address.as_str()),
                None,
                NODE,
            );
            for statement in [read_receipt.to_vec(), rr] {
                append(
                    &mut st,
                    &sender,
                    EntryBody::Statement {
                        statement,
                        stamp: None,
                    },
                );
            }
        }
        finish(fault, grant)
    }

    fn send_receipt(&mut self, receipt: &OutgoingReceipt) -> Result<Vec<u8>, NodeError> {
        let (mut st, fault) = self.enter(Op::SendReceipt)?;
        let stamp = statement(
            &mut st,
            StatementKind::Release,
            receipt.msg_id.0,
            Some(self.address.as_str()),
            None,
            NODE,
        );
        if let Some(sender) = st.senders.get(&receipt.msg_id.0).cloned() {
            if let Some(capsule) = &receipt.capsule {
                append(
                    &mut st,
                    &sender,
                    EntryBody::ReadCapsule {
                        msg_id: receipt.msg_id,
                        capsule: capsule.clone(),
                        stamp: stamp.clone(),
                    },
                );
            }
            if let Some(clear) = &receipt.clear {
                append(
                    &mut st,
                    &sender,
                    EntryBody::Statement {
                        statement: clear.clone(),
                        stamp: Some(stamp.clone()),
                    },
                );
            }
        }
        finish(fault, stamp)
    }

    fn lookup(&mut self, addresses: &[String]) -> Result<Vec<DirectoryRecord>, NodeError> {
        let (st, fault) = self.enter(Op::Lookup)?;
        let found = addresses
            .iter()
            .filter(|a| st.mailboxes.contains_key(*a))
            .map(|a| record(a))
            .collect();
        finish(fault, found)
    }

    fn ack(&mut self, device_ack: &[u8]) -> Result<(), NodeError> {
        let (mut st, fault) = self.enter(Op::Ack)?;
        let (who, upto, _dseq): (String, u64, u64) =
            from_cbor(device_ack).map_err(|e| NodeError::Status {
                code: 1,
                detail: e.to_string(),
            })?;
        st.acks.insert(who, upto);
        finish(fault, ())
    }
}

fn entry_size(e: &LogEntry) -> usize {
    16 + match &e.body {
        EntryBody::IncomingMail(m) => m.entry.len(),
        EntryBody::Statement { statement, stamp } => {
            statement.len() + stamp.as_ref().map_or(0, Vec::len)
        }
        EntryBody::ReadCapsule { capsule, stamp, .. } => capsule.len() + stamp.len(),
        EntryBody::SyncOp(b) | EntryBody::Other { body: b, .. } => b.len(),
        EntryBody::SentCopy(c) => c.entry.len(),
    }
}
