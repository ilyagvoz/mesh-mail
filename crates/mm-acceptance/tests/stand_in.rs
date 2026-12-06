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
    /// Items held as origin: (message, sender device, recipients not yet
    /// accepted).
    origin: Vec<(MsgId, String, BTreeSet<String>)>,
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
    /// (home node, mailbox) whose next release is a wrong K2.
    wrong_release_armed: BTreeSet<(String, String)>,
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
            if via_beacon {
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
                    w.nodes.get_mut(&home).unwrap().busy += 1;
                    continue;
                }
                if w.wrong_release_armed.remove(&(home.clone(), addr.clone())) {
                    w.wrong_released.insert((msg.clone(), addr.clone()));
                }
                let h = w.nodes.get_mut(&home).unwrap();
                let times = if flaws.file_twice { 2 } else { 1 };
                for _ in 0..times {
                    h.filed.push(Filing {
                        msg: msg.clone(),
                        mailbox: addr.clone(),
                    });
                }
                if h.spec.as_ref().and_then(|s| s.crash_at).is_some() {
                    h.crash_point_reached = true;
                }
                for d in &devices {
                    if let Some(c) = w.clients.get_mut(d) {
                        c.waiting.push(msg.clone());
                    }
                }
                w.receipt_to_sender(&msg, receipt(ReceiptKind::AcceptReceipt, Some(&addr), None));
                left.remove(&addr);
            }
            if !left.is_empty() {
                keep.push((msg, sender_dev, left));
            }
        }
        w.nodes.get_mut(name).unwrap().origin.extend(keep);
        if flaws.leak_plaintext {
            let bodies: Vec<Vec<u8>> = w.drafts.values().map(|(_, d)| d.body.clone()).collect();
            let _ = std::fs::write(spec.data_dir.join("leak.bin"), bodies.concat());
        }
        if flaws.leak_attachments {
            let files: Vec<Vec<u8>> = w
                .drafts
                .values()
                .flat_map(|(_, d)| d.attachments.iter().map(|(_, a)| a.clone()))
                .collect();
            let _ = std::fs::write(spec.data_dir.join("chunks.bin"), files.concat());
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
                w.nodes.get_mut(&home).unwrap().busy += 1;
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
            let c = w.clients.get_mut(device).unwrap();
            let sent = c.sent.entry(msg).or_default();
            sent.push(receipt(ReceiptKind::Submit, None, None));
            sent.push(receipt(ReceiptKind::SubmissionReceipt, None, None));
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
            let wrong_k2 = w.wrong_released.contains(&(msg.clone(), me.to_string()));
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
                let n = w.nodes.entry(spec.name.clone()).or_default();
                n.ctx = Some(ctx.clone());
                n.spec = Some(spec.clone());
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
            let n = w.nodes.get(&name).ok_or("not started")?;
            let mut all: Vec<&String> = n.allied.iter().collect();
            all.push(&name);
            all.sort();
            let skewed = n.spec.as_ref().is_some_and(|s| s.clock_offset_ms != 0);
            Ok(NodeView {
                allied: n.allied.clone(),
                state_fingerprint: format!("{all:?}").into_bytes(),
                origin_copies: n.origin.len(),
                filed: n.filed.clone(),
                time: if skewed {
                    TimeStatus::Loose
                } else {
                    TimeStatus::Synced
                },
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

    fn arm_wrong_release(&self, spec: &NodeSpec, mailbox: &str) -> Result<(), Error> {
        self.w()
            .wrong_release_armed
            .insert((spec.name.clone(), mailbox.to_string()));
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
            let sender_cheated = draft.junk_wrap_for.as_deref() == Some(recipient.as_str())
                || draft.junk_k2_for.as_deref() == Some(recipient.as_str());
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
            // Listen for a beacon interval, then dial every target once.
            let until = tokio::time::Instant::now() + Duration::from_millis(300);
            while let Ok(Some(_)) = tokio::time::timeout_at(until, rx.recv()).await {
                report.beacons_seen += 1;
                if spec.variant.has_discovery_key() {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_flaw_fails_its_own_checks() {
    let parts = Part::ALL;
    let cases: [(&str, Flaws, &[CheckId]); 10] = [
        (
            "twice",
            Flaws {
                file_twice: true,
                ..Flaws::default()
            },
            // Crash, clock and disk checks also require exactly-once filing.
            &[
                CheckId::MailDelivered,
                CheckId::CrashSafe,
                CheckId::ClockSkew,
                CheckId::DiskFull,
                CheckId::JoinerMail,
            ],
        ),
        (
            "no-read",
            Flaws {
                no_read_receipts: true,
                ..Flaws::default()
            },
            &[
                CheckId::ReadReceipts,
                CheckId::EvidenceVerifies,
                CheckId::JoinerMail,
            ],
        ),
        (
            "leak",
            Flaws {
                leak_plaintext: true,
                ..Flaws::default()
            },
            &[CheckId::EndToEndEncrypted],
        ),
        (
            "leak-attachment",
            Flaws {
                leak_attachments: true,
                ..Flaws::default()
            },
            &[CheckId::EndToEndEncrypted],
        ),
        (
            "forged",
            Flaws {
                forged_signature: true,
                ..Flaws::default()
            },
            &[CheckId::SenderSignatures, CheckId::JoinerMail],
        ),
        (
            "rogue",
            Flaws {
                rogue_gets_data: true,
                ..Flaws::default()
            },
            &[
                CheckId::RogueNoCert,
                CheckId::RogueUncertifiedOperator,
                CheckId::RogueStolenKit,
                CheckId::RogueStolenKitAndKey,
            ],
        ),
        (
            "wrong-codes",
            Flaws {
                wrong_reason_codes: true,
                ..Flaws::default()
            },
            &[
                CheckId::JunkWrapRefused,
                CheckId::JunkK2Refused,
                CheckId::WrongReleaseBlamed,
                CheckId::FalseRejectionRefuted,
            ],
        ),
        (
            "blames-wrong",
            Flaws {
                verifier_blames_wrong: true,
                ..Flaws::default()
            },
            &[
                CheckId::JunkWrapRefused,
                CheckId::JunkK2Refused,
                CheckId::WrongReleaseBlamed,
            ],
        ),
        (
            "trusts-liar",
            Flaws {
                verifier_trusts_false_rejection: true,
                ..Flaws::default()
            },
            &[CheckId::FalseRejectionRefuted],
        ),
        (
            "read-time-claimed",
            Flaws {
                read_time_unattested: true,
                ..Flaws::default()
            },
            &[CheckId::EvidenceVerifies],
        ),
    ];
    let mut tasks = tokio::task::JoinSet::new();
    for (name, flaws, expect) in cases {
        tasks.spawn(async move {
            let board = score(name, flaws, &parts).await;
            let want: BTreeSet<CheckId> = expect.iter().copied().collect();
            assert_eq!(failing(&board), want, "{name}:\n{}", board.report());
            assert!(board.failed() > 0 && board.not_built() == 0);
        });
    }
    while let Some(r) = tasks.join_next().await {
        r.unwrap();
    }
}
