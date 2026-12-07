//! Mail a person sends to their own address on their own node. The node
//! files it twice in one mailbox: the sent copy (kind 6) for the sender's
//! devices, and the incoming mail (kind 1) for the inbox. Both carry the
//! message's msg_id, so the log must not take one for a repeat of the
//! other.

use std::time::{Duration, Instant};

use mm_client::{Client, Draft, Folder, SignatureState, StatementKind};
use mm_core::types::{AcceptReceipt, IncomingMail};

use super::*;
use crate::node::store::{self, NewEntry};

/// Alice's Submission of one message to her own address.
fn seal_to_self(f: &Fixture) -> (MessageId, Vec<u8>) {
    let me = &f.alice.secrets;
    let material = f
        .core()
        .lookup(std::slice::from_ref(&me.address))
        .pop()
        .unwrap();
    let composed = Composed {
        from: me.address.clone(),
        to: vec![me.address.clone()],
        cc: vec![],
        bcc: vec![],
        subject: "a note to self".into(),
        body: "remember the milk".into(),
        in_reply_to: None,
        read_receipt: false,
        certified_read: false,
        created_ms: now_ms(),
        attachments: Vec::new(),
    };
    let keys = [DirectoryRecord {
        address: me.address.clone(),
        mailbox: mm_client::MailboxId(me.mailbox.0),
        material,
    }];
    let mut v = f
        .alice
        .crypto
        .seal(&composed, &keys, &mut *f.alice.counter.lock().unwrap())
        .unwrap();
    let v = v.remove(0);
    (v.msg_id, v.submission)
}

/// Alice's log as (seq, kind, body).
fn alice_log(f: &Fixture) -> Vec<(u64, u8, Vec<u8>)> {
    let (rows, _) = f
        .core()
        .store()
        .entries(&f.alice.mailbox(), 0, 10_000, u32::MAX)
        .unwrap();
    rows.into_iter().map(|r| (r.0, r.1, r.3)).collect()
}

/// The node keeps both copies, and the AcceptReceipt it signs names the
/// seq of the incoming copy, as filed.
#[test]
fn mail_to_oneself_is_filed_as_sent_and_as_incoming() {
    let f = Fixture::new();
    let (msg_id, submission) = seal_to_self(&f);
    Fixture::submit(f.core(), &f.alice.kid(), &submission);

    let log = alice_log(&f);
    let sent: Vec<_> = log.iter().filter(|e| e.1 == kind::SENT_COPY).collect();
    let incoming: Vec<_> = log.iter().filter(|e| e.1 == kind::INCOMING).collect();
    assert_eq!(sent.len(), 1, "the sent copy");
    assert_eq!(
        incoming.len(),
        1,
        "mail to oneself was not filed in the inbox"
    );

    let limits = &f.core().limits;
    let (seq, _, body) = incoming[0];
    let mail = IncomingMail::from_value(
        &mm_core::cbor::decode(body, limits.max_envelope_bytes).unwrap(),
        limits,
    )
    .unwrap();
    let accept = mail.accept.parse::<AcceptReceipt>(limits).unwrap().body;
    assert_eq!(accept.msg_id, msg_id);
    assert_eq!(accept.mailbox, f.alice.mailbox());
    assert_eq!(
        accept.mailbox_seq, *seq,
        "the AcceptReceipt names a seq that is not the incoming mail's"
    );
    // The acceptance is also filed for the sender, once, in the same log.
    assert_eq!(f.statements(ObjectType::AcceptReceipt), 1);
    // The device opens what was filed for it.
    f.alice
        .crypto
        .check_incoming(
            &mm_client::IncomingMail {
                msg_id,
                k3_required: mail.k3_required,
                entry: body.clone(),
            },
            &mut *f.alice.counter.lock().unwrap(),
        )
        .unwrap_or_else(|e| panic!("Alice's device refused her own mail: {e:?}"));
}

/// One of Alice's devices with the real app, over a real link to the
/// fixture's node. `device` names the device's own keys.
fn alice_app(f: &Fixture, dir: &std::path::Path, device: &str) -> Client {
    use crate::client::LinkConfig;
    let a = &f.alice.secrets;
    let secrets = if device == "alice" {
        a.clone()
    } else {
        Arc::new(DeviceSecrets {
            address: a.address.clone(),
            mailbox: a.mailbox,
            home: a.home,
            uik: SigningKey::from_seed(&a.uik.to_seed()),
            device: SigningKey::from_seed(&seed(&format!("device {device}"))),
            device_kem: KemSecretKey::from_bytes(seed(&format!("device kem {device}"))),
            device_name: format!("{device}'s phone"),
            primary: false,
            meks: vec![MailboxKey {
                epoch: 1,
                secret: KemSecretKey::from_bytes(seed("mek alice")),
            }],
        })
    };
    let home_addr = f.node.handle.local_addr().unwrap();
    let parts = {
        let _g = f._rt.enter();
        wiring::device_parts(
            f._rt.handle().clone(),
            f.mesh,
            secrets,
            now_ms(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            LinkConfig {
                home: f.core().id(),
                address: Arc::new(move || Some(home_addr)),
                dial_timeout: Duration::from_secs(5),
                call_timeout: Duration::from_secs(10),
                refresh: Duration::from_millis(500),
                link: mm_net::link::LinkClass::Lan.settings(),
            },
            7,
        )
        .unwrap()
    };
    wiring::open_client(
        &dir.join(format!("{device}.db")),
        &a.address,
        &mm_client::MemoryVault::default(),
        parts,
    )
    .unwrap()
    .0
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The same with the real app: a note to self shows in the sender's inbox,
/// opened and verified, with its receipts; and Alice's other device shows
/// it in both its inbox and its sent mail.
#[test]
fn the_real_app_s_mail_to_oneself_reaches_every_device_s_inbox() {
    let f = Fixture::new();
    let tmp = tempfile::tempdir().unwrap();
    let mut laptop = alice_app(&f, tmp.path(), "alice");
    let mut phone = alice_app(&f, tmp.path(), "alice 2");
    laptop.sync_now().unwrap();
    phone.sync_now().unwrap();

    let address = f.alice.secrets.address.clone();
    let sent_id = laptop
        .send(&Draft {
            to: address.clone(),
            subject: "a note to self".into(),
            body: "remember the milk".into(),
            read_receipt: true,
            ..Draft::default()
        })
        .unwrap();

    let opened = |c: &mut Client| -> Option<mm_client::LocalId> {
        c.sync_now().unwrap();
        c.list(Folder::Inbox)
            .unwrap()
            .iter()
            .find(|m| !m.locked)
            .map(|m| m.id)
    };
    let mut in_laptop = None;
    wait_for("the note in the laptop's inbox", || {
        in_laptop = opened(&mut laptop);
        in_laptop.is_some()
    });
    let detail = laptop.open_message(in_laptop.unwrap()).unwrap();
    assert_eq!(detail.from, address);
    assert_eq!(detail.subject, "a note to self");
    assert_eq!(detail.body, "remember the milk");
    assert_eq!(detail.signature, SignatureState::Verified);
    assert_eq!(laptop.list(Folder::Sent).unwrap().len(), 1);
    assert_eq!(laptop.list(Folder::Inbox).unwrap().len(), 1);

    let msg_id = laptop.variants(sent_id).unwrap()[0];
    let want = [
        StatementKind::Submit,
        StatementKind::Submission,
        StatementKind::Accept,
        StatementKind::Delivery,
        StatementKind::Release,
        StatementKind::Read,
    ];
    wait_for("every receipt on the laptop", || {
        laptop.sync_now().unwrap();
        let got = laptop.receipts(&msg_id).unwrap();
        want.iter().all(|k| got.iter().any(|r| r.kind == *k))
    });

    let mut in_phone = None;
    wait_for("the note in the phone's inbox", || {
        in_phone = opened(&mut phone);
        in_phone.is_some()
    });
    let on_phone = phone.open_message(in_phone.unwrap()).unwrap();
    assert_eq!(on_phone.subject, "a note to self");
    assert_eq!(on_phone.signature, SignatureState::Verified);
    let sent_on_phone = phone.list(Folder::Sent).unwrap();
    assert_eq!(sent_on_phone.len(), 1, "the phone shows the sent copy");
    assert_eq!(sent_on_phone[0].msg_id, Some(msg_id));
    assert_eq!(phone.list(Folder::Inbox).unwrap().len(), 1);
}

/// Should an entry of another kind ever hold the incoming mail's dedup key,
/// the filing fails whole: no mail is skipped while an AcceptReceipt names
/// a seq that holds none.
#[test]
fn a_taken_dedup_key_files_no_acceptance_for_missing_mail() {
    let f = Fixture::new();
    let (msg_id, submission) = f.seal();
    {
        let mut st = f.core().store();
        let tx = st.tx().unwrap();
        store::append(
            &tx,
            &[NewEntry {
                mailbox: f.bob.mailbox(),
                kind: kind::STATEMENT,
                body: vec![],
                dedup: crate::node::incoming_dedup(&msg_id),
            }],
            1,
        )
        .unwrap();
        tx.commit().unwrap();
    }
    // Whether Submit answers OK or says the local filing failed, the log
    // is what is checked here.
    let _ = f
        .core()
        .submit(&f.alice.kid(), &Value::map([(0, Value::bytes(submission))]));
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
    assert_eq!(
        f.statements(ObjectType::AcceptReceipt),
        0,
        "an acceptance was filed for mail that was not"
    );
    assert_eq!(f.core().stats().envelopes_filed, 0);
}
