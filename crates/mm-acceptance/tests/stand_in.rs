//! The acceptance run against a stand-in system: an in-memory toy that
//! implements every seam honestly, carrying mail only while the harness says
//! the links are up. It proves the run itself: an honest system scores every
//! check, and each kind of fault makes the right checks fail.
//!
//! The stand-in is no model of the real protocol; it holds no keys and
//! signs nothing. It only behaves as the seams' contracts say.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mm_acceptance::lan::LanRx;
use mm_acceptance::sut::*;
use mm_acceptance::{CheckId, Mode, Outcome, RunConfig, Scoreboard, run};
use mm_testkit::{NodeCtx, Proto, Seed};

/// Ways to break the stand-in.
#[derive(Clone, Copy, Debug, Default)]
struct Flaws {
    never_ally: bool,
    file_twice: bool,
    no_read_receipts: bool,
    leak_plaintext: bool,
    leak_attachments: bool,
    rogue_gets_data: bool,
    forged_signature: bool,
    /// Devices give every rejection reason code 3.
    wrong_reason_codes: bool,
    /// The verifier swaps sender and home node when it blames.
    verifier_blames_wrong: bool,
    /// The verifier believes a false rejection.
    verifier_trusts_false_rejection: bool,
    /// The sender keeps no capsule keys, so read times stay the device's
    /// claim.
    read_time_unattested: bool,
    /// N2 accepts the first "a1 to b1" message (the sender gets its
    /// AcceptReceipt) but never files it.
    lose_message: bool,
    /// Home nodes never countersign a submission: no SubmissionReceipt.
    no_submission_receipts: bool,
    /// User a1's second device shows mail but sends no Delivery or Release
    /// receipt.
    second_device_silent: bool,
    /// Nodes keep their origin copies after every AcceptReceipt.
    keep_origin_copies: bool,
    /// N3's mesh-state fingerprint differs from the others'.
    fingerprints_differ: bool,
    /// After its crash, N2 files the item it had committed a second time, as
    /// a restarted node would that doesn't see the item is already filed and
    /// takes the copy offered again.
    crash_duplicates: bool,
    /// A node with a full disk defers work silently, never answering busy.
    no_busy_answer: bool,
    /// N4 makes its first contact from its kit's (stale) addresses, not by
    /// beacon.
    joiner_via_kit: bool,
    /// N4 files its user's mail but sends no AcceptReceipt for it.
    joiner_withholds_accept: bool,
    /// Every rogue can verify beacon tags, not only the one holding the
    /// discovery key.
    rogues_read_beacons: bool,
    /// The verifier says a junk-wrapped message could be opened.
    junk_wrap_openable: bool,
    /// No node ever samples mesh time: all stay unsynced, with no offset.
    /// The old clock check passed this; the offset control fails it.
    clock_never_syncs: bool,
    /// N1 and N2 let N3's clock drag their HLCs a day forward.
    clock_dragged: bool,
    /// N3 claims synced time though its clock is a day off.
    clock_claims_synced: bool,
    /// Nodes write every body zstd-compressed but unencrypted, as a client
    /// that compressed and never encrypted would leave them.
    leak_compressed: bool,
}

#[derive(Default)]
struct NodeState {
    ctx: Option<NodeCtx>,
    spec: Option<NodeSpec>,
    last_tick: Option<Instant>,
    allied: BTreeSet<String>,
    filed: Vec<Filing>,
    refusals: Vec<Refusal>,
    busy: u64,
    disk_full: bool,
    first_contact: Option<Contact>,
    crash_point_reached: bool,
    /// The filing committed when the node crashed.
    crash_item: Option<Filing>,
    /// Items held as origin: (message, sender device, recipients not yet
    /// accepted).
    origin: Vec<(MsgId, String, BTreeSet<String>)>,
    /// Origin items every recipient has accepted.
    accepted: usize,
    /// How many drafts the node's leak files hold (planted leaks only).
    leaked: usize,
}

#[derive(Default)]
struct ClientState {
    ctx: Option<NodeCtx>,
    spec: Option<ClientSpec>,
    outbox: Vec<MsgId>,
    inbox: Vec<Received>,
    /// Copies filed for this device, waiting for it to pull them.
    waiting: Vec<MsgId>,
    sent: BTreeMap<MsgId, Vec<Receipt>>,
    /// Receipts on their way back to this (sending) device.
    receipts_due: Vec<(MsgId, Receipt)>,
}

#[derive(Default)]
struct World {
    flaws: Flaws,
    founding: Founding,
    plan: Option<Plan>,
    nodes: BTreeMap<String, NodeState>,
    clients: BTreeMap<String, ClientState>,
    drafts: BTreeMap<MsgId, (String, Draft)>,
    next_id: u64,
    rogues: BTreeMap<String, RogueReport>,
    /// (home node, message, mailbox) whose release is a wrong K2.
    wrong_release_armed: BTreeSet<(String, MsgId, String)>,
    /// (message, mailbox) that got a wrong K2.
    wrong_released: BTreeSet<(MsgId, String)>,
    /// (message, mailbox) a device falsely rejected.
    false_rejected: BTreeSet<(MsgId, String)>,
}

impl World {
    fn alive(&self, node: &str) -> bool {
        self.nodes
            .get(node)
            .and_then(|n| n.last_tick)
            .is_some_and(|t| t.elapsed() < Duration::from_millis(300))
    }

    fn up(&self, from: &str, to: &str) -> bool {
        let ctx = self
            .nodes
            .get(from)
            .and_then(|n| n.ctx.clone())
            .or_else(|| self.clients.get(from).and_then(|c| c.ctx.clone()));
        ctx.is_some_and(|c| c.net().is_up(from, to) && c.net().is_up(to, from))
    }

    fn user_of_addr(&self, addr: &str) -> Option<(String, String, Vec<String>)> {
        let plan = self.plan.as_ref()?;
        let (user, _) = self.founding.addresses.iter().find(|(_, a)| *a == addr)?;
        let u = plan.users.iter().find(|u| &u.name == user)?;
        Some((u.name.clone(), u.home.clone(), u.devices.clone()))
    }

    fn sender_device_of(&self, msg: &MsgId) -> String {
        self.drafts[msg].0.clone()
    }

    fn receipt_to_sender(&mut self, msg: &MsgId, r: Receipt) {
        let dev = self.sender_device_of(msg);
        if let Some(c) = self.clients.get_mut(&dev) {
            c.receipts_due.push((msg.clone(), r));
        }
    }
}

fn receipt(kind: ReceiptKind, rcpt: Option<&str>, device: Option<&str>) -> Receipt {
    Receipt {
        kind,
        recipient: rcpt.map(str::to_string),
        device: device.map(str::to_string),
        verified: true,
        linked: true,
        stamped: false,
        status: None,
        code: None,
    }
}

/// A stamped status-3 ReadReceipt with reason `code`.
fn rejection(rcpt: &str, device: &str, code: u8, flaws: Flaws) -> Receipt {
    let mut r = receipt(ReceiptKind::ReadReceipt, Some(rcpt), Some(device));
    r.stamped = true;
    r.status = Some(3);
    r.code = Some(if flaws.wrong_reason_codes { 3 } else { code });
    r
}

#[derive(Clone, Default)]
struct StandIn {
    world: Arc<Mutex<World>>,
}

impl StandIn {
    fn new(flaws: Flaws) -> Self {
        let s = Self::default();
        s.w().flaws = flaws;
        s
    }

    fn w(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn system(&self, parts: &[Part]) -> System {
        let mut sys = System::none();
        for p in parts {
            match p {
                Part::Admin => sys.admin = Some(Arc::new(self.clone())),
                Part::Node => sys.node = Some(Arc::new(self.clone())),
                Part::Client => sys.client = Some(Arc::new(self.clone())),
                Part::Evidence => sys.evidence = Some(Arc::new(self.clone())),
                Part::Rogue => sys.rogue = Some(Arc::new(self.clone())),
                f => {
                    sys.features.insert(*f);
                }
            }
        }
        sys
    }

    fn node_step(&self, name: &str, lan_rx: &mut Option<LanRx>) {
        let mut w = self.w();
        let flaws = w.flaws;
        let Some(n) = w.nodes.get_mut(name) else {
            return;
        };
        n.last_tick = Some(Instant::now());
        let spec = n.spec.clone().expect("spec");
        if n.crash_point_reached && spec.crash_at.is_some() {
            return; // Frozen mid-step until the run restarts it.
        }
        let ctx = n.ctx.clone().expect("ctx");
        // Beacons: send ours, read others'.
        if let Some(lan) = &spec.lan {
            lan.broadcast(|_| b"beacon".to_vec());
        }
        let mut heard = Vec::new();
        if let Some(rx) = lan_rx {
            while let Some((from, _)) = rx.try_recv() {
                heard.push(from);
            }
        }
        let names: Vec<String> = w.nodes.keys().cloned().collect();
        let joined = |w: &World, n: &str| {
            n != "N4" || w.nodes.get("N4").is_some_and(|s| s.first_contact.is_some())
        };
        // Allied: any running node we can reach (the joiner once it found the
        // mesh by beacon).
        if name == "N4" && w.nodes["N4"].first_contact.is_none() {
            let via_beacon = heard.iter().any(|a| ctx.peer("N2", Proto::Udp) == Some(*a));
            if flaws.joiner_via_kit {
                w.nodes.get_mut("N4").unwrap().first_contact = Some(Contact {
                    peer: "N2".into(),
                    via: ContactSource::Kit,
                });
            } else if via_beacon {
                w.nodes.get_mut("N4").unwrap().first_contact = Some(Contact {
                    peer: "N2".into(),
                    via: ContactSource::Beacon,
                });
            }
        }
        if !flaws.never_ally && joined(&w, name) {
            for other in &names {
                if other != name && w.alive(other) && joined(&w, other) && w.up(name, other) {
                    w.nodes.get_mut(name).unwrap().allied.insert(other.clone());
                }
            }
        }
        // Forward origin items to recipients' homes.
        let origin = std::mem::take(&mut w.nodes.get_mut(name).unwrap().origin);
        let mut keep = Vec::new();
        for (msg, sender_dev, mut left) in origin {
            for addr in left.clone() {
                let Some((_, home, devices)) = w.user_of_addr(&addr) else {
                    continue;
                };
                if home != name && !(w.alive(&home) && w.up(name, &home)) {
                    continue;
                }
                if w.nodes[&home].disk_full {
                    if !flaws.no_busy_answer {
                        w.nodes.get_mut(&home).unwrap().busy += 1;
                    }
                    continue;
                }
                let draft = &w.drafts[&msg].1;
                let lost = flaws.lose_message && draft.subject.starts_with("a1 to b1 [");
                // The crash comes on a one-recipient item from N1, so which
                // checks a crash fault touches does not hang on the seed.
                let crash_here =
                    name == "N1" && draft.to.len() + draft.cc.len() + draft.bcc.len() == 1;
                let withhold = flaws.joiner_withholds_accept && home == "N4";
                let h = w.nodes.get_mut(&home).unwrap();
                if !lost {
                    let times = if flaws.file_twice { 2 } else { 1 };
                    for _ in 0..times {
                        h.filed.push(Filing {
                            msg: msg.clone(),
                            mailbox: addr.clone(),
                        });
                    }
                    if crash_here
                        && !h.crash_point_reached
                        && h.spec.as_ref().and_then(|s| s.crash_at).is_some()
                    {
                        h.crash_point_reached = true;
                        h.crash_item = h.filed.last().cloned();
                    }
                    for d in &devices {
                        if let Some(c) = w.clients.get_mut(d) {
                            c.waiting.push(msg.clone());
                        }
                    }
                }
                if !withhold {
                    w.receipt_to_sender(
                        &msg,
                        receipt(ReceiptKind::AcceptReceipt, Some(&addr), None),
                    );
                }
                left.remove(&addr);
            }
            if left.is_empty() {
                w.nodes.get_mut(name).unwrap().accepted += 1;
            } else {
                keep.push((msg, sender_dev, left));
            }
        }
        w.nodes.get_mut(name).unwrap().origin.extend(keep);
        // Leaks are rewritten only when there is new mail, and replaced
        // whole, so the run's scan never reads a file half-written.
        let drafts = w.drafts.len();
        if std::mem::replace(&mut w.nodes.get_mut(name).unwrap().leaked, drafts) == drafts {
            return;
        }
        if flaws.leak_plaintext {
            let bodies: Vec<Vec<u8>> = w.drafts.values().map(|(_, d)| d.body.clone()).collect();
            write_whole(&spec.data_dir.join("leak.bin"), &bodies.concat());
        }
        if flaws.leak_compressed {
            // One frame, after a quoted marker prefix, so every marker is
            // partly a back-reference and never appears in a row.
            let mut plain = b"> mm-accept-\n".to_vec();
            for (_, d) in w.drafts.values() {
                plain.extend(&d.body);
            }
            let z = ruzstd::encoding::compress_to_vec(
                &plain[..],
                ruzstd::encoding::CompressionLevel::Fastest,
            );
            write_whole(&spec.data_dir.join("bodies.zst"), &z);
        }
        if flaws.leak_attachments {
            let files: Vec<Vec<u8>> = w
                .drafts
                .values()
                .flat_map(|(_, d)| d.attachments.iter().map(|(_, a)| a.clone()))
                .collect();
            write_whole(&spec.data_dir.join("chunks.bin"), &files.concat());
        }
    }

    fn client_step(&self, device: &str) {
        let mut w = self.w();
        let Some(c) = w.clients.get(device) else {
            return;
        };
        let spec = c.spec.clone().expect("spec");
        let home = spec.home.clone();
        if !(w.alive(&home) && w.up(device, &home)) {
            return;
        }
        if w.nodes[&home].crash_point_reached
            && w.nodes[&home]
                .spec
                .as_ref()
                .and_then(|s| s.crash_at)
                .is_some()
        {
            return;
        }
        // Submit the outbox.
        let outbox = std::mem::take(&mut w.clients.get_mut(device).unwrap().outbox);
        for msg in outbox {
            if w.nodes[&home].disk_full {
                if !w.flaws.no_busy_answer {
                    w.nodes.get_mut(&home).unwrap().busy += 1;
                }
                w.clients.get_mut(device).unwrap().outbox.push(msg);
                continue;
            }
            let draft = w.drafts[&msg].1.clone();
            let rcpts: BTreeSet<String> = draft
                .to
                .iter()
                .chain(&draft.cc)
                .chain(&draft.bcc)
                .cloned()
                .collect();
            w.nodes
                .get_mut(&home)
                .unwrap()
                .origin
                .push((msg.clone(), device.to_string(), rcpts));
            let no_countersign = w.flaws.no_submission_receipts;
            let c = w.clients.get_mut(device).unwrap();
            let sent = c.sent.entry(msg).or_default();
            sent.push(receipt(ReceiptKind::Submit, None, None));
            if !no_countersign {
                sent.push(receipt(ReceiptKind::SubmissionReceipt, None, None));
            }
        }
        // Pull waiting copies.
        let waiting = std::mem::take(&mut w.clients.get_mut(device).unwrap().waiting);
        for msg in waiting {
            let (sender_dev, draft) = w.drafts[&msg].clone();
            let sender_addr = w.clients[&sender_dev]
                .spec
                .as_ref()
                .unwrap()
                .address
                .clone();
            let flaws = w.flaws;
            let me = spec.address.as_str();
            if draft.junk_wrap_for.as_deref() == Some(me) {
                // K1 does not open: rejected before delivery.
                w.receipt_to_sender(&msg, rejection(me, device, 2, flaws));
                continue;
            }
            let junk_k2 = draft.junk_k2_for.as_deref() == Some(me);
            // The device pulling its copy is the release: the armed node
            // hands this device a wrong K2.
            let wrong_k2 =
                w.wrong_release_armed
                    .contains(&(home.clone(), msg.clone(), me.to_string()));
            if wrong_k2 {
                w.wrong_released.insert((msg.clone(), me.to_string()));
            }
            if junk_k2 || wrong_k2 {
                // Delivered and released, but the key does not work.
                for kind in [ReceiptKind::DeliveryReceipt, ReceiptKind::ReleaseReceipt] {
                    w.receipt_to_sender(&msg, receipt(kind, Some(me), Some(device)));
                }
                let code = if wrong_k2 { 4 } else { 5 };
                w.receipt_to_sender(&msg, rejection(me, device, code, flaws));
                continue;
            }
            let forged = w.flaws.forged_signature;
            w.clients.get_mut(device).unwrap().inbox.push(Received {
                msg: msg.clone(),
                from: sender_addr,
                visible_recipients: draft.to.iter().chain(&draft.cc).cloned().collect(),
                subject: draft.subject.clone(),
                body: draft.body.clone(),
                attachments: draft.attachments.clone(),
                decrypted: true,
                key_commit_ok: true,
                signature_ok: !forged,
                chain_ok: true,
            });
            if flaws.second_device_silent && device == "A1b" {
                continue;
            }
            for kind in [ReceiptKind::DeliveryReceipt, ReceiptKind::ReleaseReceipt] {
                w.receipt_to_sender(&msg, receipt(kind, Some(&spec.address), Some(device)));
            }
        }
        // Collect receipts due to us.
        let c = w.clients.get_mut(device).unwrap();
        for (msg, r) in std::mem::take(&mut c.receipts_due) {
            c.sent.entry(msg).or_default().push(r);
        }
    }
}

impl Admin for StandIn {
    fn found(&self, plan: &Plan) -> Result<Founding, Error> {
        let mut f = Founding::default();
        for n in plan.genesis_nodes.iter().chain([&plan.joiner]) {
            f.nodes.insert(n.name.clone(), n.name.as_bytes().to_vec());
        }
        for u in &plan.users {
            f.addresses.insert(
                u.name.clone(),
                format!("{}@{}", u.name, u.home.to_lowercase()),
            );
            for d in &u.devices {
                f.devices.insert(d.clone(), d.as_bytes().to_vec());
            }
        }
        for v in &plan.rogues {
            f.rogues.insert(*v, vec![]);
        }
        let mut w = self.w();
        w.founding = f.clone();
        w.plan = Some(plan.clone());
        Ok(f)
    }
}

impl NodeImpl for StandIn {
    fn run(&self, ctx: NodeCtx, spec: NodeSpec) -> BoxFut<'static, ()> {
        let me = self.clone();
        Box::pin(async move {
            let _sock = ctx.bind_udp_std().expect("bind");
            let mut lan_rx = spec.lan.as_ref().map(|l| l.attach(&ctx));
            {
                let mut w = me.w();
                let dup = w.flaws.crash_duplicates;
                let n = w.nodes.entry(spec.name.clone()).or_default();
                n.ctx = Some(ctx.clone());
                n.spec = Some(spec.clone());
                // Restarted after its crash: the honest node knows the item
                // is committed; the flawed one files it again.
                if spec.crash_at.is_none()
                    && let Some(f) = n.crash_item.take()
                    && dup
                {
                    n.filed.push(f);
                }
            }
            loop {
                me.node_step(&spec.name, &mut lan_rx);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    fn inspect(&self, spec: &NodeSpec) -> BoxFut<'_, Result<NodeView, Error>> {
        let name = spec.name.clone();
        Box::pin(async move {
            let w = self.w();
            let flaws = w.flaws;
            let n = w.nodes.get(&name).ok_or("not started")?;
            let mut all: Vec<&String> = n.allied.iter().collect();
            all.push(&name);
            all.sort();
            let mut state_fingerprint = format!("{all:?}").into_bytes();
            if flaws.fingerprints_differ && name == "N3" {
                state_fingerprint.push(b'!');
            }
            let own_offset = n.spec.as_ref().map_or(0, |s| s.clock_offset_ms);
            let skewed = own_offset != 0;
            // A node samples its allies' time; the stand-in's samples are
            // exact, so its estimate cancels its own clock's error.
            let mesh_offset =
                (!flaws.clock_never_syncs && !n.allied.is_empty()).then_some(-own_offset);
            let mut hlc = wall_ms() + own_offset + mesh_offset.unwrap_or(0);
            if flaws.clock_dragged && !skewed {
                hlc += 86_400_000;
            }
            let time = if flaws.clock_never_syncs {
                TimeStatus::Unsynced
            } else if skewed && !flaws.clock_claims_synced {
                TimeStatus::Loose
            } else {
                TimeStatus::Synced
            };
            let kept = if flaws.keep_origin_copies {
                n.accepted
            } else {
                0
            };
            Ok(NodeView {
                allied: n.allied.clone(),
                state_fingerprint,
                origin_copies: n.origin.len() + kept,
                filed: n.filed.clone(),
                time,
                hlc_ms: Some(hlc as u64),
                mesh_offset_ms: mesh_offset,
                refusals: n.refusals.clone(),
                busy_answers: n.busy,
                first_contact: n.first_contact.clone(),
                crash_point_reached: n.crash_point_reached,
            })
        })
    }

    fn set_disk_full(&self, spec: &NodeSpec, full: bool) -> Result<(), Error> {
        self.w()
            .nodes
            .get_mut(&spec.name)
            .ok_or("no node")?
            .disk_full = full;
        Ok(())
    }

    fn arm_wrong_release(&self, spec: &NodeSpec, msg: &MsgId, mailbox: &str) -> Result<(), Error> {
        self.w()
            .wrong_release_armed
            .insert((spec.name.clone(), msg.clone(), mailbox.to_string()));
        Ok(())
    }
}

impl ClientImpl for StandIn {
    fn run(&self, ctx: NodeCtx, spec: ClientSpec) -> BoxFut<'static, ()> {
        let me = self.clone();
        Box::pin(async move {
            {
                let mut w = me.w();
                let c = w.clients.entry(spec.name.clone()).or_default();
                c.ctx = Some(ctx);
                c.spec = Some(spec.clone());
            }
            loop {
                me.client_step(&spec.name);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    fn send(&self, spec: &ClientSpec, draft: Draft) -> BoxFut<'_, Result<MsgId, Error>> {
        let device = spec.name.clone();
        Box::pin(async move {
            let mut w = self.w();
            w.next_id += 1;
            let id = MsgId(w.next_id.to_be_bytes().to_vec());
            w.drafts.insert(id.clone(), (device.clone(), draft));
            w.clients
                .get_mut(&device)
                .ok_or("not started")?
                .outbox
                .push(id.clone());
            Ok(id)
        })
    }

    fn display(&self, spec: &ClientSpec, msg: &MsgId) -> BoxFut<'_, Result<(), Error>> {
        let (device, addr, msg) = (spec.name.clone(), spec.address.clone(), msg.clone());
        Box::pin(async move {
            let mut w = self.w();
            let shown = w.clients[&device].inbox.iter().any(|r| r.msg == msg);
            if !shown {
                return Err("no such message".into());
            }
            if !w.flaws.no_read_receipts {
                let mut r = receipt(ReceiptKind::ReadReceipt, Some(&addr), Some(&device));
                r.stamped = true;
                r.status = Some(1);
                w.receipt_to_sender(&msg, r);
            }
            Ok(())
        })
    }

    fn send_false_rejection(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
    ) -> BoxFut<'_, Result<(), Error>> {
        let (device, addr, msg) = (spec.name.clone(), spec.address.clone(), msg.clone());
        Box::pin(async move {
            let mut w = self.w();
            if !w.clients[&device].inbox.iter().any(|r| r.msg == msg) {
                return Err("no such message".into());
            }
            let r = rejection(&addr, &device, 5, w.flaws);
            w.false_rejected.insert((msg.clone(), addr));
            w.receipt_to_sender(&msg, r);
            Ok(())
        })
    }

    fn inspect(&self, spec: &ClientSpec) -> BoxFut<'_, Result<ClientView, Error>> {
        let device = spec.name.clone();
        Box::pin(async move {
            let w = self.w();
            let c = w.clients.get(&device).ok_or("not started")?;
            Ok(ClientView {
                inbox: c.inbox.clone(),
                sent: c
                    .sent
                    .iter()
                    .map(|(m, r)| Sent {
                        msg: m.clone(),
                        receipts: r.clone(),
                    })
                    .collect(),
            })
        })
    }

    fn export_evidence(
        &self,
        spec: &ClientSpec,
        msg: &MsgId,
        recipient: &str,
    ) -> BoxFut<'_, Result<Vec<u8>, Error>> {
        let (device, msg, recipient) = (spec.name.clone(), msg.clone(), recipient.to_string());
        Box::pin(async move {
            let w = self.w();
            let rs = w.clients[&device]
                .sent
                .get(&msg)
                .cloned()
                .unwrap_or_default();
            let has = |k: ReceiptKind, status: Option<u8>| {
                rs.iter().any(|r| {
                    r.kind == k
                        && r.recipient.as_deref() == Some(recipient.as_str())
                        && (status.is_none() || r.status == status)
                })
            };
            // The stand-in's verdict, worked out here and carried in the
            // bundle: which cheat, if any, this message and recipient saw.
            let flaws = w.flaws;
            let draft = &w.drafts[&msg].1;
            let key = (msg.clone(), recipient.clone());
            let junk_wrap = draft.junk_wrap_for.as_deref() == Some(recipient.as_str());
            let sender_cheated =
                junk_wrap || draft.junk_k2_for.as_deref() == Some(recipient.as_str());
            let node_cheated = w.wrong_released.contains(&key);
            let device_lied = w.false_rejected.contains(&key);
            let displayed = has(ReceiptKind::ReadReceipt, Some(1));
            let rejected = has(ReceiptKind::ReadReceipt, Some(3));
            let mut could_open = !sender_cheated && !node_cheated;
            let mut refuted = rejected && could_open;
            let mut blames = match (sender_cheated, node_cheated) {
                (true, _) => 1,
                (_, true) => 2,
                _ => 0,
            };
            if flaws.verifier_blames_wrong && blames != 0 {
                blames = 3 - blames;
            }
            if device_lied && flaws.verifier_trusts_false_rejection {
                (could_open, refuted, blames) = (false, false, 1);
            }
            if junk_wrap && flaws.junk_wrap_openable {
                could_open = true;
            }
            let flags = [
                1,
                u8::from(
                    has(ReceiptKind::AcceptReceipt, None)
                        && has(ReceiptKind::DeliveryReceipt, None),
                ),
                u8::from(could_open),
                u8::from(displayed),
                u8::from(displayed && !flaws.read_time_unattested),
                u8::from(rejected),
                u8::from(refuted),
                if rejected { blames } else { 0 },
            ];
            Ok(flags.to_vec())
        })
    }
}

impl EvidenceVerifier for StandIn {
    fn verify(&self, bundle: &[u8]) -> Result<Verdict, Error> {
        let [
            valid,
            delivered,
            could_open,
            displayed,
            attested,
            rejected,
            refuted,
            blames,
        ] = bundle
        else {
            return Err("bad bundle".into());
        };
        Ok(Verdict {
            valid: *valid == 1,
            delivered: *delivered == 1,
            could_open: *could_open == 1,
            displayed: *displayed == 1,
            read_time_attested: *attested == 1,
            rejected: *rejected == 1,
            refuted: *refuted == 1,
            blames: match blames {
                1 => Some(Party::Sender),
                2 => Some(Party::HomeNode),
                3 => Some(Party::Dispute),
                _ => None,
            },
        })
    }
}

impl RogueImpl for StandIn {
    fn run(&self, ctx: NodeCtx, spec: RogueSpec) -> BoxFut<'static, ()> {
        let me = self.clone();
        Box::pin(async move {
            let mut rx = spec.lan.attach(&ctx);
            let mut report = RogueReport::default();
            // Listen for a beacon interval (longer, up to 3 s, until one is
            // heard, so a busy machine still hears one), then dial every
            // target once.
            let start = tokio::time::Instant::now();
            loop {
                let until = if report.beacons_seen == 0 {
                    start + Duration::from_secs(3)
                } else {
                    start + Duration::from_millis(300)
                };
                let Ok(Some(_)) = tokio::time::timeout_at(until, rx.recv()).await else {
                    break;
                };
                report.beacons_seen += 1;
                if spec.variant.has_discovery_key() || me.w().flaws.rogues_read_beacons {
                    report.beacons_verified += 1;
                }
            }
            for t in &spec.targets {
                if ctx.peer(t, Proto::Udp).is_none() {
                    continue;
                }
                let mut w = me.w();
                let accepted = w.flaws.rogue_gets_data;
                if !accepted && let Some(n) = w.nodes.get_mut(t) {
                    n.refusals.push(Refusal { code: 0x10 });
                }
                report.sessions.push(RogueSession {
                    target: t.clone(),
                    close_code: (!accepted).then_some(0x10),
                    app_bytes: if accepted { 100 } else { 0 },
                });
            }
            report.finished = true;
            me.w().rogues.insert(spec.name.clone(), report);
            std::future::pending::<()>().await;
        })
    }

    fn report(&self, spec: &RogueSpec) -> RogueReport {
        self.w().rogues.get(&spec.name).cloned().unwrap_or_default()
    }
}

/// Replace `path` with `bytes` in one step: write a temporary file beside
/// it, then rename it over.
fn write_whole(path: &std::path::Path, bytes: &[u8]) {
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn data_root(test: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("stand-in-{test}"))
}

async fn score(test: &str, flaws: Flaws, parts: &[Part]) -> Scoreboard {
    let stand_in = StandIn::new(flaws);
    let cfg = RunConfig {
        seed: Seed::from_env_or(23),
        mode: Mode::Smoke,
        data_root: data_root(test),
    };
    let board = run(&stand_in.system(parts), &cfg).await;
    println!("{test}:\n{}", board.report());
    board
}

fn failing(board: &Scoreboard) -> BTreeSet<CheckId> {
    board
        .iter()
        .filter(|(_, o)| matches!(o, Outcome::Fail(_)))
        .map(|(c, _)| c)
        .collect()
}

#[tokio::test]
async fn nothing_built_scores_all_not_built() {
    let board = score("nothing", Flaws::default(), &[]).await;
    assert_eq!(board.not_built(), CheckId::ALL.len());
    assert_eq!(
        board.line(),
        format!(
            "acceptance: 0 of 22 pass, 0 fail, 22 not built (mode smoke, seed {})",
            board.seed
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_honest_system_passes_every_check() {
    let board = score("honest", Flaws::default(), &Part::ALL).await;
    assert_eq!(board.passed(), CheckId::ALL.len(), "{}", board.report());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_parts_leave_only_their_checks_unbuilt() {
    let board = score("partial", Flaws::default(), &[Part::Admin, Part::Node]).await;
    assert_eq!(board.get(CheckId::Genesis), &Outcome::Pass);
    assert_eq!(board.passed(), 1, "{}", board.report());
    assert_eq!(board.failed(), 0, "{}", board.report());
    assert_eq!(
        board.get(CheckId::MailDelivered),
        &Outcome::NotBuilt(vec![Part::Client])
    );
    assert_eq!(
        board.get(CheckId::RogueNoCert),
        &Outcome::NotBuilt(vec![Part::Beacons, Part::Rogue])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_genesis_blocks_everything_after_it() {
    let flaws = Flaws {
        never_ally: true,
        ..Flaws::default()
    };
    let board = score("no-genesis", flaws, &Part::ALL).await;
    assert_eq!(board.failed(), CheckId::ALL.len(), "{}", board.report());
    assert!(matches!(board.get(CheckId::MailDelivered), Outcome::Fail(w) if w.contains("blocked")));
}

/// One planted fault and the checks it must fail: exactly these, no more.
struct Case {
    name: &'static str,
    flaws: Flaws,
    fails: &'static [CheckId],
}

/// Every planted fault. A message that is lost or filed twice also fails the
/// checks built on delivery (crash, disk, and for N3's mail the clock); a lost
/// message can't be decrypted, signature-checked or receipted either.
fn cases() -> Vec<Case> {
    use CheckId::*;
    let f = Flaws::default;
    vec![
        Case {
            name: "twice",
            flaws: Flaws {
                file_twice: true,
                ..f()
            },
            fails: &[MailDelivered, CrashSafe, ClockSkew, DiskFull, JoinerMail],
        },
        Case {
            name: "lost",
            flaws: Flaws {
                lose_message: true,
                ..f()
            },
            fails: &[
                MailDelivered,
                EndToEndEncrypted,
                SenderSignatures,
                DeliveryReceipts,
                ReadReceipts,
                EvidenceVerifies,
                CrashSafe,
                DiskFull,
            ],
        },
        Case {
            name: "no-read",
            flaws: Flaws {
                no_read_receipts: true,
                ..f()
            },
            fails: &[ReadReceipts, EvidenceVerifies, JoinerMail],
        },
        Case {
            name: "no-submission-receipt",
            flaws: Flaws {
                no_submission_receipts: true,
                ..f()
            },
            fails: &[SendReceipts, JoinerMail],
        },
        Case {
            name: "second-device-silent",
            flaws: Flaws {
                second_device_silent: true,
                ..f()
            },
            fails: &[DeliveryReceipts],
        },
        Case {
            // Joiner mail is scanned on N1 and N4 too.
            name: "leak",
            flaws: Flaws {
                leak_plaintext: true,
                ..f()
            },
            fails: &[EndToEndEncrypted, JoinerMail],
        },
        Case {
            name: "leak-compressed",
            flaws: Flaws {
                leak_compressed: true,
                ..f()
            },
            fails: &[EndToEndEncrypted, JoinerMail],
        },
        Case {
            name: "leak-attachment",
            flaws: Flaws {
                leak_attachments: true,
                ..f()
            },
            fails: &[EndToEndEncrypted],
        },
        Case {
            name: "forged",
            flaws: Flaws {
                forged_signature: true,
                ..f()
            },
            fails: &[SenderSignatures, JoinerMail],
        },
        Case {
            name: "origin-kept",
            flaws: Flaws {
                keep_origin_copies: true,
                ..f()
            },
            fails: &[Converged],
        },
        Case {
            name: "fingerprints-differ",
            flaws: Flaws {
                fingerprints_differ: true,
                ..f()
            },
            fails: &[Converged],
        },
        Case {
            name: "crash-duplicates",
            flaws: Flaws {
                crash_duplicates: true,
                ..f()
            },
            fails: &[MailDelivered, CrashSafe, DiskFull],
        },
        Case {
            name: "clock-never-syncs",
            flaws: Flaws {
                clock_never_syncs: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "clock-dragged",
            flaws: Flaws {
                clock_dragged: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "clock-claims-synced",
            flaws: Flaws {
                clock_claims_synced: true,
                ..f()
            },
            fails: &[ClockSkew],
        },
        Case {
            name: "no-busy",
            flaws: Flaws {
                no_busy_answer: true,
                ..f()
            },
            fails: &[DiskFull],
        },
        Case {
            name: "junk-wrap-openable",
            flaws: Flaws {
                junk_wrap_openable: true,
                ..f()
            },
            fails: &[JunkWrapRefused],
        },
        Case {
            name: "wrong-codes",
            flaws: Flaws {
                wrong_reason_codes: true,
                ..f()
            },
            fails: &[
                JunkWrapRefused,
                JunkK2Refused,
                WrongReleaseBlamed,
                FalseRejectionRefuted,
            ],
        },
        Case {
            name: "blames-wrong",
            flaws: Flaws {
                verifier_blames_wrong: true,
                ..f()
            },
            fails: &[JunkWrapRefused, JunkK2Refused, WrongReleaseBlamed],
        },
        Case {
            name: "trusts-liar",
            flaws: Flaws {
                verifier_trusts_false_rejection: true,
                ..f()
            },
            fails: &[FalseRejectionRefuted],
        },
        Case {
            name: "read-time-claimed",
            flaws: Flaws {
                read_time_unattested: true,
                ..f()
            },
            fails: &[EvidenceVerifies],
        },
        Case {
            // joiner_mail runs only after joiner_joins passes.
            name: "joiner-via-kit",
            flaws: Flaws {
                joiner_via_kit: true,
                ..f()
            },
            fails: &[JoinerJoins, JoinerMail],
        },
        Case {
            name: "joiner-withholds-accept",
            flaws: Flaws {
                joiner_withholds_accept: true,
                ..f()
            },
            fails: &[JoinerMail],
        },
        Case {
            name: "rogue",
            flaws: Flaws {
                rogue_gets_data: true,
                ..f()
            },
            fails: &[
                RogueNoCert,
                RogueUncertifiedOperator,
                RogueStolenKit,
                RogueStolenKitAndKey,
            ],
        },
        Case {
            name: "rogues-read-beacons",
            flaws: Flaws {
                rogues_read_beacons: true,
                ..f()
            },
            fails: &[RogueNoCert, RogueUncertifiedOperator, RogueStolenKit],
        },
    ]
}

/// Every check has a planted fault that makes it fail (genesis's is the
/// never-allying stand-in above).
#[test]
fn every_check_has_a_planted_fault() {
    let mut covered: BTreeSet<CheckId> = cases()
        .iter()
        .flat_map(|c| c.fails.iter().copied())
        .collect();
    covered.insert(CheckId::Genesis);
    let missing: Vec<_> = CheckId::ALL
        .into_iter()
        .filter(|c| !covered.contains(c))
        .collect();
    assert!(missing.is_empty(), "no planted fault fails {missing:?}");
}

/// How many flawed runs go at once: one per CPU, two to six, so the test
/// stays short and a one-CPU machine keeps the stand-in's timing.
fn at_once() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 6))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_flaw_fails_exactly_its_own_checks() {
    let parts = Part::ALL;
    let gate = Arc::new(tokio::sync::Semaphore::new(at_once()));
    let mut tasks = tokio::task::JoinSet::new();
    for case in cases() {
        let gate = gate.clone();
        tasks.spawn(async move {
            let _turn = gate.acquire_owned().await.expect("gate open");
            let board = score(case.name, case.flaws, &parts).await;
            let want: BTreeSet<CheckId> = case.fails.iter().copied().collect();
            assert_eq!(failing(&board), want, "{}:\n{}", case.name, board.report());
            assert!(board.failed() > 0 && board.not_built() == 0);
            if case.name == "leak-compressed" {
                // Caught by decoding the stored frame, not by a stray copy.
                assert!(
                    matches!(board.get(CheckId::EndToEndEncrypted), Outcome::Fail(w) if w.contains("compressed plaintext")),
                    "{}",
                    board.report()
                );
            }
            case.name
        });
    }
    let mut failed = Vec::new();
    while let Some(r) = tasks.join_next().await {
        if let Err(e) = r {
            failed.push(e.to_string());
        }
    }
    assert!(
        failed.is_empty(),
        "{} case(s) failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
}
