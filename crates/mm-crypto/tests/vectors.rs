//! Fixed test vectors for suite 1 (design §19.4): fixed keys and inputs,
//! every derived value pinned in `vectors/suite1.txt`.
//!
//! `MM_WRITE_VECTORS=1` adds the names the file lacks and still fails if a
//! pinned value changed or a name went away; `MM_WRITE_VECTORS=replace`
//! rewrites the whole file after a deliberate change. Each new value was
//! recomputed outside this crate before it was pinned.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use mm_core::MessageId;
use mm_core::ids::{self, KeyAlg, Kid, MailboxId, MeshId, Oid, sha256};
use mm_core::object::{Seq, SignedObject, Statement};
use mm_core::params::Limits;
use mm_core::types::receipts::{ReceiptItem, ReceiptItemKind};
use mm_core::types::{
    DeviceCert, Message, Part, ReceiptRequest, Stamp, StampKind, UserCert, UserCertKind, UserRef,
    Which,
};
use mm_crypto::chain::LogHead;
use mm_crypto::keys::{DeviceKeys, MailboxKey};
use mm_crypto::seal::{Destination, OwnMailbox, Recipient, SealOptions};
use mm_crypto::sig::Signer as _;
use mm_crypto::{
    KemSecretKey, SeededRng, SigningKey, attach, body, grant, hpke, info, pad, receipt, seal, sig,
    wrap,
};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/suite1.txt");

struct V(BTreeMap<String, String>);

impl V {
    fn put(&mut self, name: &str, bytes: &[u8]) {
        assert!(
            self.0.insert(name.to_owned(), hex::encode(bytes)).is_none(),
            "{name} twice"
        );
    }
}

fn h(bytes: &[u8]) -> [u8; 32] {
    sha256(&[bytes])
}

fn compute() -> V {
    let mut v = V(BTreeMap::new());
    let limits = Limits::default();
    let mesh = MeshId([0x4d; 32]);
    let mailbox = MailboxId([0x22; 16]);
    let msg = MessageId([0x33; 32]);

    // Key ids and signed objects.
    let node = SigningKey::from_seed(&[0x11; 32]);
    let x = KemSecretKey::from_bytes([0x12; 32]);
    v.put("kid.ed25519.pk", node.public_key().as_bytes());
    v.put("kid.ed25519", &node.kid().0);
    v.put("kid.x25519.pk", &x.public_key().0);
    v.put("kid.x25519", &ids::kid(KeyAlg::X25519, &x.public_key().0).0);
    // An X-Wing key id (alg 0x03, design v1.4 row 4) over a fixed
    // 1216-byte public key of 0x5a bytes.
    let xwing_pk = [0x5a; 1216];
    assert_eq!(KeyAlg::XWing.public_key_len(), xwing_pk.len());
    v.put("kid.xwing", &ids::kid(KeyAlg::XWing, &xwing_pk).0);
    let stamp = Statement::new(
        mesh,
        node.kid(),
        1 << 16,
        Seq::None,
        Stamp {
            digest: [0x44; 32],
            msg_id: Some(msg),
            mailbox,
            kind: StampKind::Receipt,
        },
    );
    let obj = sig::sign(&node, &stamp).unwrap();
    v.put("object.stamp.body", obj.body());
    v.put("object.stamp.signature_input", &obj.signature_input());
    v.put("object.stamp.sig", obj.sig());
    v.put("object.stamp.bytes", &obj.to_bytes());
    v.put("object.stamp.oid", &obj.oid().0);

    // HPKE info strings (§4.3).
    let dev_kid = Kid([0x55; 32]);
    v.put("info.wrap1", &info::wrap1(&mesh, &mailbox, &msg));
    v.put(
        "info.rcpts",
        &info::rcpts(&mesh, &node.kid(), &msg, 3).unwrap(),
    );
    v.put(
        "info.grant.2",
        &info::grant(&mesh, &dev_kid, &msg, Which::K2),
    );
    v.put(
        "info.grant.3",
        &info::grant(&mesh, &dev_kid, &msg, Which::K3),
    );
    v.put(
        "info.grant_eph.2",
        &info::grant_eph(&dev_kid, &msg, Which::K2),
    );
    v.put(
        "info.grant_eph.3",
        &info::grant_eph(&dev_kid, &msg, Which::K3),
    );
    v.put(
        "info.rcptenv",
        &info::rcptenv(&mesh, &node.kid(), 3).unwrap(),
    );
    v.put("info.kshare", &info::kshare(&mesh, &dev_kid, 7).unwrap());
    v.put("info.rcpt", &info::rcpt(&mesh, &mailbox, &msg));
    v.put("info.op", &info::op(&mesh, &mailbox, 7).unwrap());
    v.put("info.bundle", &info::bundle(&mesh, &node.kid()));
    v.put("info.link", &info::link(&mesh, &dev_kid));
    v.put("info.auth", &info::auth(&mesh, &node.kid(), 2).unwrap());

    // Each HPKE use, with a derived ephemeral so the output is fixed.
    let ikm_e = [0x66; 32];
    for (name, info) in [
        ("wrap1", info::wrap1(&mesh, &mailbox, &msg)),
        ("rcpts", info::rcpts(&mesh, &node.kid(), &msg, 3).unwrap()),
        ("grant", info::grant(&mesh, &dev_kid, &msg, Which::K2)),
        ("kshare", info::kshare(&mesh, &dev_kid, 7).unwrap()),
        ("rcpt", info::rcpt(&mesh, &mailbox, &msg)),
        ("op", info::op(&mesh, &mailbox, 7).unwrap()),
        ("bundle", info::bundle(&mesh, &node.kid())),
        ("link", info::link(&mesh, &dev_kid)),
        ("auth", info::auth(&mesh, &node.kid(), 2).unwrap()),
        ("rcptenv", info::rcptenv(&mesh, &node.kid(), 3).unwrap()),
    ] {
        let s = hpke::seal_derived(&x.public_key(), &info, b"", b"plaintext", &ikm_e).unwrap();
        v.put(&format!("hpke.{name}.enc"), &s.enc);
        v.put(&format!("hpke.{name}.ct"), &s.ct);
    }

    // Wrap derivation, h2, h3 and wrap_hash (§11.3, §11.4).
    let mek = KemSecretKey::from_bytes([0x77; 32]);
    let cek = [0x88; 32];
    let rs = wrap::recipient_seed(&[0x99; 32], &msg, &mailbox);
    v.put("wrap.rs", rs.as_ref());
    v.put("wrap.mek", &mek.public_key().kid().0);
    let mut whs = Vec::new();
    for certified in [false, true] {
        let tag = if certified { "certified" } else { "plain" };
        let keys = wrap::RecipientKeys::derive(&rs, certified);
        let w = wrap::seal_wrap(
            &rs,
            certified,
            &cek,
            &mesh,
            &mailbox,
            &msg,
            &mek.public_key(),
        )
        .unwrap();
        v.put(&format!("wrap.{tag}.k1"), keys.k1.as_ref());
        v.put(&format!("wrap.{tag}.k2"), keys.k2.as_ref());
        if let Some(k3) = &keys.k3 {
            v.put(&format!("wrap.{tag}.k3"), k3.as_ref());
            v.put(&format!("wrap.{tag}.h3"), &w.h3().unwrap());
        }
        v.put(&format!("wrap.{tag}.enc1"), &w.enc1);
        v.put(&format!("wrap.{tag}.ct1"), &w.ct1);
        v.put(&format!("wrap.{tag}.kw"), &w.kw);
        v.put(&format!("wrap.{tag}.h2"), &w.h2());
        v.put(&format!("wrap.{tag}.wrap_hash"), &w.wrap_hash());
        assert_eq!(w.mek, mek.public_key().kid());
        whs.push(w.wrap_hash());
    }

    // The list commitments (design v1.3 §11.3 step 6): `wraps` over the two
    // wrap hashes above, a list hash over the fixed `rcpts` seal, and Submit
    // key 24 over that list hash and a second one of 0xcc bytes.
    let wraps = wrap::wraps_commitment(&whs);
    v.put("list.wraps", &wraps);
    let rcpts_info = info::rcpts(&mesh, &node.kid(), &msg, 3).unwrap();
    let rcpts_sealed =
        hpke::seal_derived(&x.public_key(), &rcpts_info, b"", b"plaintext", &ikm_e).unwrap();
    let lh = wrap::list_hash(&node.kid(), 3, 1, &wraps, &rcpts_sealed).unwrap();
    v.put("list.hash", &lh);
    v.put("list.lists", &wrap::lists_hash(&[lh, [0xcc; 32]]));

    // Release grants (§11.4, §11.5).
    let dev_kem = KemSecretKey::from_bytes([0xaa; 32]);
    let gnonce = [0xbb; 16];
    for which in [Which::K2, Which::K3] {
        let k = [which as u8; 32];
        let g = grant::seal_grant(
            &k,
            &gnonce,
            which,
            &dev_kid,
            &dev_kem.public_key(),
            &mesh,
            &msg,
        )
        .unwrap();
        let n = which as u8;
        v.put(
            &format!("grant.{n}.ikm"),
            grant::grant_ikm(&k, &gnonce, &dev_kid, &msg, which).as_ref(),
        );
        v.put(&format!("grant.{n}.enc"), &g.enc);
        v.put(&format!("grant.{n}.ct"), &g.ct);
        v.put(&format!("grant.{n}.grant_hash"), &grant::grant_hash(&g));
    }

    // Padding (§11.3, §11.5).
    v.put("pad.body.10", &h(&pad::pad_padme(&[0x01; 10], 1024)));
    v.put(
        "pad.body.2000.len",
        &(pad::padded_len(2000, 1024) as u32).to_be_bytes(),
    );
    v.put("pad.capsule.300", &h(&pad::pad512(&[0x02; 300])));

    // The whole pipeline (§11.3) with fixed keys and a seeded generator.
    let mut rng = SeededRng::from_u64(194);
    let home = SigningKey::from_seed(&[0x13; 32]);
    let uik = SigningKey::from_seed(&[0x14; 32]);
    let dev = DeviceKeys {
        signing: SigningKey::from_seed(&[0x15; 32]),
        kem: KemSecretKey::from_bytes([0x16; 32]),
    };
    let sender_mb = MailboxId([0x01; 16]);
    let st = |signer: &SigningKey, seq, b| {
        sig::sign(signer, &Statement::new(mesh, signer.kid(), 2 << 16, seq, b)).unwrap()
    };
    let user_cert = st(
        &home,
        Seq::None,
        UserCert {
            local: "alice".into(),
            mailbox: sender_mb,
            uik_pk: uik.public_key().to_bytes(),
            prev: None,
            kind: UserCertKind::NewAccount,
            rot_sig: None,
            moved: None,
        },
    );
    let device_cert = sig::sign(
        &uik,
        &Statement::new(
            mesh,
            uik.kid(),
            2 << 16,
            Seq::None,
            DeviceCert {
                device_pk: dev.signing.public_key().to_bytes(),
                kem_pk: dev.kem_public().0.to_vec(),
                name: "laptop".into(),
                primary: true,
                not_before: 0,
                not_after: u64::MAX >> 16,
                mailbox: sender_mb,
                suite: 1,
            },
        ),
    )
    .unwrap();
    let bob_mek = MailboxKey {
        epoch: 1,
        secret: KemSecretKey::from_bytes([0x17; 32]),
    };
    let dest_release = KemSecretKey::from_bytes([0x18; 32]);
    let bob = UserRef {
        addr: "bob@north".into(),
        uik: Kid([0x19; 32]),
        mailbox,
        node: node.kid(),
    };
    let message = Message {
        uid: [0x1a; 16],
        from: UserRef {
            addr: "alice@south".into(),
            uik: uik.kid(),
            mailbox: sender_mb,
            node: home.kid(),
        },
        to: vec![bob.clone()],
        cc: vec![],
        bcc: None,
        subject: "Vectors".into(),
        date: 1_780_000_000_000,
        in_reply_to: None,
        refs: vec![],
        parts: vec![Part {
            mime: mm_core::types::mail::MIME_TEXT_PLAIN.into(),
            content: b"Fixed text.".to_vec(),
        }],
        attachments: vec![],
        receipts: ReceiptRequest {
            read: true,
            certified_read: false,
        },
        device_cert,
        user_cert,
        resend_of: None,
        expires: None,
    };
    let sm: SignedObject = sig::sign(
        &dev.signing,
        &Statement::new(mesh, dev.kid(), 3 << 16, Seq::Device { dseq: 1 }, message),
    )
    .unwrap();
    v.put("pipeline.message.oid", &sm.oid().0);
    let own_mek = MailboxKey {
        epoch: 4,
        secret: KemSecretKey::from_bytes([0x1b; 32]),
    };
    let sealed = seal::seal_message(
        &mut rng,
        &mesh,
        &sm,
        &[Recipient {
            mailbox,
            uik: bob.uik,
            home: node.kid(),
            mek: bob_mek.public(),
        }],
        &[Destination {
            node: node.kid(),
            release_epoch: 3,
            release_pk: dest_release.public_key(),
        }],
        &OwnMailbox {
            mailbox: sender_mb,
            mek: own_mek.public(),
        },
        SealOptions {
            compress: false,
            certified: false,
        },
        &limits,
    )
    .unwrap();
    v.put("pipeline.cek", sealed.secrets.cek.as_ref());
    v.put("pipeline.wrap_seed", sealed.secrets.wrap_seed.as_ref());
    v.put("pipeline.body_salt", &sealed.body.body_salt);
    v.put("pipeline.key_commit", &sealed.body.key_commit);
    v.put("pipeline.sealed_body.sha256", &h(&sealed.body.sealed_body));
    v.put("pipeline.msg_id", &sealed.body.msg_id.0);
    v.put(
        "pipeline.rcpts_sealed.sha256",
        &h(&mm_core::cbor::encode(
            &sealed.dests[0].rcpts_sealed.to_value(),
        )),
    );
    v.put(
        "pipeline.self_copy.sha256",
        &h(&[
            sealed.self_copy.sealed.enc.clone(),
            sealed.self_copy.sealed.ct.clone(),
        ]
        .concat()),
    );
    let entries = mm_crypto::node::open_recipient_list(
        &dest_release,
        &mesh,
        &node.kid(),
        &sealed.msg_id(),
        3,
        &sealed.dests[0].rcpts_sealed,
        &limits,
    )
    .unwrap();
    let filing = mm_crypto::node::file_entry(&entries[0]).unwrap();
    v.put("pipeline.entry.enc1", &entries[0].enc1);
    v.put("pipeline.entry.mek", &entries[0].mek.0);
    v.put("pipeline.entry.wrap_hash", &filing.wrap_hash);
    v.put("pipeline.self_copy.mek", &sealed.self_copy.mek.0);
    // The Submission's committed list, Submit key 24 and the Envelope the
    // origin builds from them (design v1.3 rows 3, 5 and 8).
    let d0 = &sealed.dests[0];
    assert_eq!(d0.wrap_hashes, vec![filing.wrap_hash]);
    v.put("pipeline.dest.wraps", &d0.wraps);
    v.put(
        "pipeline.dest.list_hash",
        &wrap::dest_list_hash(d0).unwrap(),
    );
    let submit = seal::submit_for(&sealed, &[], 1, 1_780_100_000_000, &limits).unwrap();
    v.put("pipeline.submit.lists", &submit.lists);
    let origin = home.kid();
    let bodies = mm_crypto::node::envelope_bodies(
        &mesh,
        &origin,
        5 << 16,
        &submit,
        &sealed.body.body_salt,
        &sealed.body.key_commit,
        &sealed.body.sealed_body,
        &sealed.dests,
        &[],
    )
    .unwrap();
    assert_eq!(bodies.len(), 1);
    v.put("pipeline.envelope.body.sha256", &h(&bodies[0]));
    v.put("pipeline.envelope.eid", &ids::oid(32, &bodies[0]).0);
    // Opening: K1, then kw with K2, then the body.
    let k1 = wrap::open_k1(
        &bob_mek.secret,
        &mesh,
        &mailbox,
        &sealed.msg_id(),
        &entries[0].enc1,
        &entries[0].ct1,
    )
    .unwrap();
    let kwk = wrap::kw_key(&sealed.msg_id(), &mailbox, &k1, &entries[0].k2, None);
    let opened_cek = wrap::open_kw(&kwk, &sealed.msg_id(), &mailbox, &entries[0].kw).unwrap();
    let opened = body::open_body(
        &opened_cek,
        &sealed.body.body_salt,
        &sealed.body.key_commit,
        &sealed.body.sealed_body,
        &limits,
    )
    .unwrap();
    assert_eq!(opened, sm);

    // A capsule and the key and nonce disclosed in evidence (§11.5, §11.7).
    let rr = sig::sign(
        &dev.signing,
        &Statement::new(
            mesh,
            dev.kid(),
            4 << 16,
            Seq::Device { dseq: 2 },
            receipt::displayed(msg, Oid([0x1c; 32]), Oid([0x1d; 32])),
        ),
    )
    .unwrap();
    let capsule =
        receipt::seal_capsule(&mut rng, &own_mek.public(), &mesh, &sender_mb, &msg, &rr).unwrap();
    let (_, key) =
        receipt::open_capsule(&own_mek.secret, &mesh, &sender_mb, &msg, &capsule, &limits).unwrap();
    v.put("capsule.sha256", &h(&capsule));
    v.put("capsule.key", &key.key);
    v.put("capsule.nonce", &key.nonce);

    // A sealed, padded ReceiptEnvelope payload (design v1.4 row 1): one
    // statement item, padded to the 1280-byte floor and sealed to the
    // destination's release key with a fresh generator (seed 1280), whose
    // first 32 bytes are the ephemeral key's ikm.
    let items = [ReceiptItem {
        msg_id: msg,
        kind: ReceiptItemKind::Statement,
        data: obj.to_bytes(),
        stamp: None,
        mailbox: Some(mailbox),
    }];
    let list = mm_core::cbor::encode(&ReceiptItem::list_value(&items));
    v.put("rcptenv.items.sha256", &h(&list));
    v.put(
        "rcptenv.padded.sha256",
        &h(&pad::pad_padme(&list, limits.min_padded_receipts)),
    );
    let mut env_rng = SeededRng::from_u64(1280);
    let sealed_items = mm_crypto::node::seal_receipt_items(
        &mut env_rng,
        &mesh,
        &node.kid(),
        3,
        &dest_release.public_key(),
        &items,
        &limits,
    )
    .unwrap();
    assert_eq!(sealed_items.ct.len(), 1280 + 16);
    v.put("rcptenv.enc", &sealed_items.enc);
    v.put("rcptenv.ct.sha256", &h(&sealed_items.ct));
    let back = mm_crypto::node::open_receipt_items(
        &dest_release,
        &mesh,
        &node.kid(),
        3,
        &sealed_items,
        &limits,
    )
    .unwrap();
    assert_eq!(back, items);

    // Attachment STREAM and Merkle root (§11.6).
    let data: Vec<u8> = (0..40_000u32).map(|i| (i % 253) as u8).collect();
    let att = attach::encrypt(
        &mut rng,
        "f.bin",
        "application/octet-stream",
        &data,
        16 * 1024,
        false,
    )
    .unwrap();
    v.put("attachment.key", &att.reference.key);
    v.put("attachment.nonce_prefix", &att.reference.nonce_prefix);
    v.put("attachment.chunk0.sha256", &h(&att.chunks[0]));
    v.put("attachment.root", &att.reference.root);

    // Evidence log head.
    let head = [Oid([1; 32]), Oid([2; 32]), Oid([3; 32])]
        .iter()
        .fold(LogHead::EMPTY, |hd, o| hd.next(o));
    v.put("elog.head.3", &head.hash);
    v
}

fn render(v: &V) -> String {
    let mut s = String::from("# Mesh Mail suite-1 test vectors (design §19.4). name = hex\n");
    for (k, val) in &v.0 {
        let _ = writeln!(s, "{k} = {val}");
    }
    s
}

/// The pinned file's `name = hex` lines.
fn parse(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, val) = l.split_once(" = ").expect("a `name = hex` line");
            (k.to_owned(), val.to_owned())
        })
        .collect()
}

/// What differs between the computed and the pinned vectors: changed
/// values, names the file lacks, and names only the file has.
fn diff(got: &V, want: &BTreeMap<String, String>) -> (Vec<String>, Vec<String>, Vec<String>) {
    let changed = got
        .0
        .iter()
        .filter(|(k, val)| want.get(*k).is_some_and(|w| w != *val))
        .map(|(k, _)| k.clone())
        .collect();
    let new = got
        .0
        .keys()
        .filter(|k| !want.contains_key(*k))
        .cloned()
        .collect();
    let gone = want
        .keys()
        .filter(|k| !got.0.contains_key(*k))
        .cloned()
        .collect();
    (changed, new, gone)
}

#[test]
fn suite1_vectors() {
    let got = compute();
    let mode = std::env::var("MM_WRITE_VECTORS").ok();
    if mode.as_deref() == Some("replace") {
        std::fs::create_dir_all(std::path::Path::new(FILE).parent().unwrap()).unwrap();
        std::fs::write(FILE, render(&got)).unwrap();
        return;
    }
    let want = parse(
        &std::fs::read_to_string(FILE)
            .unwrap_or_default()
            .replace("\r\n", "\n"),
    );
    let (changed, new, gone) = diff(&got, &want);
    assert!(
        changed.is_empty() && gone.is_empty(),
        "pinned vectors changed: {changed:?}; gone: {gone:?} \
         (MM_WRITE_VECTORS=replace rewrites the file after a deliberate change)"
    );
    if mode.is_some() {
        // Only names the file lacks are added; every pinned value was
        // compared above.
        std::fs::create_dir_all(std::path::Path::new(FILE).parent().unwrap()).unwrap();
        std::fs::write(FILE, render(&got)).unwrap();
        return;
    }
    assert!(new.is_empty(), "vectors not pinned yet: {new:?}");
}

/// The compare mode itself: a changed value or a missing name is reported,
/// and a new name is told apart from both.
#[test]
fn vector_compare_mode_reports_changes() {
    let mut got = V(BTreeMap::new());
    got.put("a", &[1]);
    got.put("b", &[2]);
    got.put("c", &[3]);
    let want = parse("# header\na = 01\nb = ff\nd = 04\n");
    let (changed, new, gone) = diff(&got, &want);
    assert_eq!(changed, vec!["b".to_owned()]);
    assert_eq!(new, vec!["c".to_owned()]);
    assert_eq!(gone, vec!["d".to_owned()]);
}
