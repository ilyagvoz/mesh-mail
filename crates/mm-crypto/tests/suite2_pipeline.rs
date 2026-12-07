//! Suite 2 (X-Wing) through the whole mail pipeline (design v1.4 §4.4,
//! §11, §12.5, §12.6, row 24): sealing to suite-2 MEKs and release
//! keys, filing, the acceptance's ReceiptEnvelope, delivery, the K2 and K3
//! grants, opening, the read-receipt capsule, the sender's self copy and
//! rebuild, key shares, link bundles, and the evidence checker with its
//! re-seal and grant checks (rows 30 to 32's renewed certificates and
//! undated deliveries included), all with suite-2 keys; and the rules
//! suite 2 adds: one suite per message, the namesake fix (§11.3 step 5's
//! open item), code 2 for a crafted `enc1`, and keys refused at
//! publication.
//!
//! Built only with the `suite2` feature:
//! `cargo test -p mm-crypto --features suite2 --test suite2_pipeline`
//! (with `suite2-xcheck`, the wraps and grants are also opened with the
//! independent `hpke` crate).

#![cfg(feature = "suite2")]

use std::cell::Cell;

use mm_core::MessageId;
use mm_core::cbor::Map;
use mm_core::ids::{KeyAlg, Kid, MailboxId, MeshId, NodeId, Oid};
use mm_core::object::{Body, Seq, SignedObject, Statement};
use mm_core::params::Limits;
use mm_core::types::mail::MIME_TEXT_PLAIN;
use mm_core::types::{
    AcceptReceipt, Bounce, CommittedWraps, DeliveryReceipt, DeviceCert, DisclosedCapsule,
    DisclosedWrap, Envelope, EvidenceBundle, Grant, IncomingMail, KeyBundle, Message, Part,
    ReadReceipt, ReadStatus, ReceiptItem, ReceiptItemKind, ReceiptRequest, RecipientEntry,
    RejectCode, ReleaseReceipt, Stamp, StampKind, SubmissionDest, SubmissionDests,
    SubmissionReceipt, Submit, UserCert, UserCertKind, UserRef, Which,
};
use mm_crypto::evidence::{self, Blame, Check, Content, GrantCert, ReadTime, Verdict};
use mm_crypto::kem::{AnyKemPublicKey, AnyKemSecretKey, KemPublic, KemSecret};
use mm_crypto::keys::{self, DeviceKeys, MailboxKey};
use mm_crypto::node::{self, EnvelopeRef};
use mm_crypto::open::{self, Accepted, DeviceContext, Opened, OwnKem};
use mm_crypto::receipt;
use mm_crypto::seal::{self, Destination, OwnMailbox, Recipient, SealOptions, SenderSecrets};
use mm_crypto::sig::{self, Signer, SigningKey, Verified};
use mm_crypto::suite::{Suite, suite2};
use mm_crypto::{CryptoError, SecureRng, SeededRng, StaticDirectory, trust, wrap};
use zeroize::Zeroizing;

type Pk = AnyKemPublicKey;
type Sk = AnyKemSecretKey;

const T0_MS: u64 = 1_780_000_000_000;
const DAY_MS: u64 = 86_400_000;

const A: usize = 0; // on node 0
const B: usize = 1; // on node 1
const C: usize = 2; // on node 2

fn hlc(ms: u64) -> u64 {
    ms << 16
}

/// The suites of the keys a world's nodes, mailboxes and devices hold.
#[derive(Clone, Copy, Debug)]
struct Suites {
    release: Suite,
    mek: Suite,
    device: Suite,
}

const ALL_TWO: Suites = Suites {
    release: Suite::Two,
    mek: Suite::Two,
    device: Suite::Two,
};

struct Node {
    signing: SigningKey,
    release: Sk,
    release_epoch: u64,
}

impl Node {
    fn id(&self) -> NodeId {
        self.signing.kid()
    }
}

struct Device {
    keys: DeviceKeys<Sk>,
    cert: SignedObject,
    dseq: Cell<u64>,
}

struct User {
    local: String,
    mailbox: MailboxId,
    uik: SigningKey,
    home: usize,
    user_cert: SignedObject,
    devices: Vec<Device>,
    mek: MailboxKey<Sk>,
    bundle: SignedObject,
}

struct World {
    mesh: MeshId,
    limits: Limits,
    rng: SeededRng,
    nodes: Vec<Node>,
    users: Vec<User>,
    dir: StaticDirectory,
    now: Cell<u64>,
    suites: Suites,
}

/// Everything one test message leaves behind.
struct Sent {
    msg_id: MessageId,
    suite: Suite,
    secrets: SenderSecrets,
    submit: SignedObject,
    submit_body: Submit,
    envelopes: Vec<SignedObject>,
    submission_receipt: SignedObject,
    dests: Vec<SubmissionDest>,
    list_hashes: Vec<[u8; 32]>,
    self_copy: mm_core::types::SelfCopy,
    body_salt: [u8; 32],
    key_commit: [u8; 32],
    sealed_body: Vec<u8>,
}

struct Filed {
    entry: IncomingMail,
    k2: Zeroizing<[u8; 32]>,
    k3: Option<Zeroizing<[u8; 32]>>,
    envelope: SignedObject,
}

struct Delivered {
    accepted: Accepted,
    delivery: Verified<DeliveryReceipt>,
}

fn honest(_: &mut RecipientEntry) {}

fn read_req(certified: bool) -> ReceiptRequest {
    ReceiptRequest {
        read: true,
        certified_read: certified,
    }
}

impl World {
    fn new(seed: u64, nodes: usize, users_per_node: usize, suites: Suites) -> Self {
        let mut rng = SeededRng::from_u64(seed);
        let mesh = MeshId(rng.bytes());
        let mut w = World {
            mesh,
            limits: Limits::default(),
            rng,
            nodes: vec![],
            users: vec![],
            dir: StaticDirectory::new(),
            now: Cell::new(T0_MS),
            suites,
        };
        for i in 0..nodes {
            let n = Node {
                signing: SigningKey::generate(&mut w.rng),
                release: Sk::generate(suites.release, &mut w.rng),
                release_epoch: 3,
            };
            w.dir.ally(n.signing.public_key(), 0, u64::MAX);
            w.dir.name_node(n.id(), &format!("node{i}"), 0, u64::MAX);
            w.nodes.push(n);
        }
        for home in 0..nodes {
            for i in 0..users_per_node {
                let mailbox = MailboxId(w.rng.bytes());
                w.add_user(&format!("user{i}"), home, 1, mailbox);
            }
        }
        w
    }

    fn tick(&self) -> u64 {
        self.now.set(self.now.get() + 1000);
        hlc(self.now.get())
    }

    fn sign_plain<B: Body>(&self, key: &SigningKey, body: B) -> SignedObject {
        let st = Statement::new(self.mesh, key.kid(), self.tick(), Seq::None, body);
        sig::sign(key, &st).unwrap()
    }

    fn sign_device<B: Body>(&self, dev: &Device, body: B) -> SignedObject {
        let dseq = dev.dseq.get() + 1;
        dev.dseq.set(dseq);
        let st = Statement::new(
            self.mesh,
            dev.keys.kid(),
            self.tick(),
            Seq::Device { dseq },
            body,
        );
        sig::sign(&dev.keys.signing, &st).unwrap()
    }

    fn add_user(&mut self, local: &str, home: usize, devices: usize, mailbox: MailboxId) -> usize {
        let uik = SigningKey::generate(&mut self.rng);
        let user_cert = self.sign_plain(
            &self.nodes[home].signing,
            UserCert {
                local: local.to_owned(),
                mailbox,
                uik_pk: uik.public_key().to_bytes(),
                prev: None,
                kind: UserCertKind::NewAccount,
                rot_sig: None,
                moved: None,
            },
        );
        self.dir
            .set_uik(self.nodes[home].id(), mailbox, uik.kid(), 0, u64::MAX);
        let mek = MailboxKey {
            epoch: 1,
            secret: Sk::generate(self.suites.mek, &mut self.rng),
        };
        let bundle = self.sign_plain(
            &uik,
            KeyBundle {
                epoch: 1,
                suite: mek.secret.suite().code(),
                mek_pk: mek.public().key_bytes().to_vec(),
                not_before: T0_MS - DAY_MS,
                not_after: T0_MS + 60 * DAY_MS,
            },
        );
        let mut user = User {
            local: local.to_owned(),
            mailbox,
            uik,
            home,
            user_cert,
            devices: vec![],
            mek,
            bundle,
        };
        for d in 0..devices {
            let keys = DeviceKeys {
                signing: SigningKey::generate(&mut self.rng),
                kem: Sk::generate(self.suites.device, &mut self.rng),
            };
            let cert = self.sign_plain(
                &user.uik,
                DeviceCert {
                    device_pk: keys.signing.public_key().to_bytes(),
                    kem_pk: keys.kem_public().key_bytes().to_vec(),
                    name: format!("device {d}"),
                    primary: d == 0,
                    not_before: T0_MS - DAY_MS,
                    not_after: T0_MS + 365 * DAY_MS,
                    mailbox,
                    suite: keys.kem.suite().code(),
                },
            );
            user.devices.push(Device {
                keys,
                cert,
                dseq: Cell::new(0),
            });
        }
        self.users.push(user);
        self.users.len() - 1
    }

    fn user_ref(&self, u: usize) -> UserRef {
        let user = &self.users[u];
        UserRef {
            addr: format!("{}@node{}", user.local, user.home),
            uik: user.uik.kid(),
            mailbox: user.mailbox,
            node: self.nodes[user.home].id(),
        }
    }

    fn device_ctx(&self, u: usize, d: usize) -> DeviceContext<Pk> {
        let user = &self.users[u];
        let dev = &user.devices[d];
        DeviceContext {
            mesh: self.mesh,
            mailbox: user.mailbox,
            uik: user.uik.kid(),
            device: dev.keys.kid(),
            device_kem: dev.keys.kem_public(),
            home_key: self.nodes[user.home].signing.public_key(),
            limits: self.limits,
        }
    }

    fn compose(
        &self,
        from: usize,
        to: &[usize],
        text: &str,
        receipts: ReceiptRequest,
    ) -> SignedObject {
        let u = &self.users[from];
        let msg = Message {
            uid: [7; 16],
            from: self.user_ref(from),
            to: to.iter().map(|&t| self.user_ref(t)).collect(),
            cc: vec![],
            bcc: None,
            subject: "Hello".to_owned(),
            date: T0_MS,
            in_reply_to: None,
            refs: vec![],
            parts: vec![Part {
                mime: MIME_TEXT_PLAIN.to_owned(),
                content: text.as_bytes().to_vec(),
            }],
            attachments: vec![],
            receipts,
            device_cert: u.devices[0].cert.clone(),
            user_cert: u.user_cert.clone(),
            resend_of: None,
            expires: None,
        };
        self.sign_device(&u.devices[0], msg)
    }

    fn recipient(&self, u: usize) -> Recipient<Pk> {
        let user = &self.users[u];
        Recipient {
            mailbox: user.mailbox,
            uik: user.uik.kid(),
            home: self.nodes[user.home].id(),
            mek: user.mek.public(),
        }
    }

    fn destinations(&self) -> Vec<Destination<Pk>> {
        self.nodes
            .iter()
            .map(|n| Destination {
                node: n.id(),
                release_epoch: n.release_epoch,
                release_pk: n.release.public(),
            })
            .collect()
    }

    fn own(&self, u: usize) -> OwnMailbox<Pk> {
        OwnMailbox {
            mailbox: self.users[u].mailbox,
            mek: self.users[u].mek.public(),
        }
    }

    /// Seals, submits and has the origin sign the Envelopes. `tamper` is
    /// applied to each entry before its list is sealed, and the list
    /// commits to what it seals (a no-op for an honest sender).
    fn submit(
        &mut self,
        from: usize,
        sm: &SignedObject,
        rcpts: &[usize],
        options: SealOptions,
        mut tamper: impl FnMut(&mut RecipientEntry),
    ) -> Sent {
        let mesh = self.mesh;
        let limits = self.limits;
        let recipients: Vec<Recipient<Pk>> = rcpts.iter().map(|&r| self.recipient(r)).collect();
        let dests = self.destinations();
        let own = self.own(from);
        let mut sealed = seal::seal_message(
            &mut self.rng,
            &mesh,
            sm,
            &recipients,
            &dests,
            &own,
            options,
            &limits,
        )
        .unwrap();
        let suite = seal::message_suite(&recipients, &own).unwrap();
        let msg_id = sealed.msg_id();
        // Re-seal the lists with the tampered entries (a no-op tamper gives
        // equivalent lists).
        let mut new_dests = Vec::new();
        for dest in &dests {
            let mut entries: Vec<RecipientEntry> = recipients
                .iter()
                .filter(|r| r.home == dest.node)
                .map(|r| {
                    seal::recipient_entry(
                        &sealed.secrets.wrap_seed,
                        &sealed.secrets.cek,
                        options.certified,
                        &mesh,
                        &msg_id,
                        r,
                    )
                    .unwrap()
                })
                .collect();
            if entries.is_empty() {
                continue;
            }
            entries.iter_mut().for_each(&mut tamper);
            new_dests.extend(
                seal::seal_recipient_lists(&mut self.rng, &mesh, dest, &msg_id, &entries, &limits)
                    .unwrap(),
            );
        }
        sealed.dests = new_dests;
        let list_hashes = sealed.list_hashes().unwrap();

        let ttl = T0_MS + 30 * DAY_MS;
        let submit_body = seal::submit_for(&sealed, &[], 1, ttl, &limits).unwrap();
        let sender = &self.users[from];
        let submit = self.sign_device(&sender.devices[0], submit_body.clone());
        let submission =
            seal::submission(submit.clone(), &sealed, vec![], 1, ttl, &limits).unwrap();

        // The origin node.
        let origin = &self.nodes[sender.home];
        let SubmissionDests::Inline(sd) = &submission.dests else {
            unreachable!()
        };
        node::check_submission(&submission, &submit_body, sd, &limits).unwrap();
        let envelope_hlc = self.tick();
        let envs = node::envelopes(
            &submit_body,
            &submission.body_salt,
            &submission.key_commit,
            &submission.sealed_body,
            sd,
            &submission.attachments,
        );
        let envelopes: Vec<SignedObject> =
            node::envelope_statements(&mesh, &origin.id(), envelope_hlc, envs)
                .iter()
                .map(|st| sig::sign(&origin.signing, st).unwrap())
                .collect();
        let submission_receipt = self.sign_plain(
            &origin.signing,
            SubmissionReceipt {
                submit: submit.oid(),
                msg_id,
                eids: envelopes.iter().map(SignedObject::oid).collect(),
                sender_mailbox: sender.mailbox,
                device: sender.devices[0].keys.kid(),
                envelope_hlc,
            },
        );
        Sent {
            msg_id,
            suite,
            secrets: sealed.secrets,
            submit,
            submit_body,
            envelopes,
            submission_receipt,
            dests: sd.clone(),
            list_hashes,
            self_copy: submission.self_copy.clone(),
            body_salt: submission.body_salt,
            key_commit: submission.key_commit,
            sealed_body: submission.sealed_body.clone(),
        }
    }

    /// The destination node opens every Envelope addressed to it with its
    /// release key and files user `u`'s entry; the Envelope's Bounce when
    /// its list fails the commitment check.
    fn file(&self, sent: &Sent, u: usize) -> Result<Filed, SignedObject> {
        let user = &self.users[u];
        let n = &self.nodes[user.home];
        for env_obj in &sent.envelopes {
            let signer = env_obj.header(&self.limits).unwrap().signer;
            let origin = self.nodes.iter().find(|x| x.id() == signer).unwrap();
            let env = sig::verify::<Envelope>(
                env_obj,
                &origin.signing.public_key(),
                &self.mesh,
                &self.limits,
            )
            .unwrap();
            let e = env.body();
            if e.dest != n.id() {
                continue;
            }
            assert_eq!(e.suite, n.release.suite().code(), "the list's suite");
            assert_eq!(e.rcpts_sealed.enc.len(), n.release.suite().enc_len());
            let entries = node::open_recipient_list(
                &n.release,
                &self.mesh,
                &n.id(),
                &e.msg_id,
                e.release_epoch,
                &e.rcpts_sealed,
                &self.limits,
            )
            .unwrap();
            let Some(entry) = entries.iter().find(|x| x.mailbox == user.mailbox) else {
                continue;
            };
            if let Err(b) = node::check_wraps(&entries, &e.wraps) {
                return Err(self.sign_plain(
                    &n.signing,
                    Bounce {
                        msg_id: e.msg_id,
                        eid: env.oid(),
                        mailbox: None,
                        reason: b.reason(),
                        detail: Map::new(),
                    },
                ));
            }
            let filing = node::file_entry(entry).unwrap();
            let accept = self.sign_plain(
                &n.signing,
                AcceptReceipt {
                    eid: env.oid(),
                    msg_id: e.msg_id,
                    mailbox: user.mailbox,
                    wrap_hash: filing.wrap_hash,
                    origin: env.header().signer,
                    envelope_hlc: env.header().hlc,
                    mailbox_seq: 1,
                },
            );
            return Ok(Filed {
                entry: IncomingMail {
                    accept,
                    body_salt: e.body_salt,
                    key_commit: e.key_commit,
                    sealed_body: e.body.clone(),
                    mek: entry.mek,
                    enc1: entry.enc1.clone(),
                    ct1: entry.ct1.clone(),
                    kw: entry.kw,
                    attachments: vec![],
                    k3_required: filing.h3.is_some(),
                    origin: env.header().signer,
                    h2: filing.h2,
                    h3: filing.h3,
                },
                k2: Zeroizing::new(entry.k2),
                k3: entry.k3.map(Zeroizing::new),
                envelope: env_obj.clone(),
            });
        }
        panic!("no entry for this user");
    }

    /// The acceptance travels back to the origin in a ReceiptEnvelope
    /// sealed to the origin's release key (§11.7); the origin opens it and
    /// counts it.
    fn acceptance_reaches_origin(&mut self, sent: &Sent, filed: &Filed, u: usize) -> bool {
        let dest_node = &self.nodes[self.users[u].home];
        let origin_ix = self
            .nodes
            .iter()
            .position(|n| n.id() == filed.entry.origin)
            .unwrap();
        let item = ReceiptItem {
            msg_id: sent.msg_id,
            kind: ReceiptItemKind::Statement,
            data: filed.entry.accept.to_bytes(),
            stamp: None,
            mailbox: None,
        };
        let origin = &self.nodes[origin_ix];
        let sealed = node::seal_receipt_items(
            &mut self.rng,
            &self.mesh,
            &origin.id(),
            origin.release_epoch,
            &origin.release.public(),
            &[item],
            &self.limits,
        )
        .unwrap();
        assert_eq!(sealed.enc.len(), origin.release.suite().enc_len());
        let items = node::open_receipt_items(
            &origin.release,
            &self.mesh,
            &origin.id(),
            origin.release_epoch,
            &sealed,
            &self.limits,
        )
        .unwrap();
        let env_ref = EnvelopeRef::of(&filed.envelope, &self.limits).unwrap();
        node::acceptance(
            &items,
            &env_ref,
            &dest_node.signing.public_key(),
            &self.mesh,
            &self.limits,
        )
        .answered()
    }

    fn deliver(&mut self, filed: &Filed, u: usize, d: usize) -> Result<Delivered, RejectCode> {
        let ctx = self.device_ctx(u, d);
        let held = vec![self.users[u].mek.clone()];
        let accepted = open::check_entry(&ctx, &filed.entry, &held)?;
        let nonce: [u8; 16] = self.rng.bytes();
        let body = open::delivery_receipt(&accepted, nonce);
        let obj = self.sign_device(&self.users[u].devices[d], body);
        let delivery = sig::verify::<DeliveryReceipt>(
            &obj,
            &self.users[u].devices[d].keys.signing.public_key(),
            &self.mesh,
            &self.limits,
        )
        .unwrap();
        Ok(Delivered { accepted, delivery })
    }

    fn verified_cert(&self, u: usize, cert: &SignedObject) -> Verified<DeviceCert> {
        sig::verify::<DeviceCert>(
            cert,
            &self.users[u].uik.public_key(),
            &self.mesh,
            &self.limits,
        )
        .unwrap()
    }

    /// The home node's release of `key` against `predecessor`, sealed to
    /// the device's current certificate.
    fn release(
        &self,
        u: usize,
        d: usize,
        delivered: &Delivered,
        which: Which,
        key: &[u8; 32],
        predecessor: Oid,
    ) -> Grant {
        let user = &self.users[u];
        let dev = &user.devices[d];
        let n = &self.nodes[user.home];
        let cert = self.verified_cert(u, &dev.cert);
        let r = node::release_grant(
            key,
            which,
            delivered.delivery.body(),
            &dev.keys.kid(),
            &cert,
            &self.mesh,
        )
        .unwrap();
        assert_eq!(r.grant.enc.len(), dev.keys.kem.suite().enc_len());
        let rr: ReleaseReceipt = node::release_receipt(
            predecessor,
            delivered.delivery.body(),
            dev.keys.kid(),
            which,
            &r,
        );
        Grant {
            msg_id: delivered.delivery.body().msg_id,
            mailbox: user.mailbox,
            which,
            enc: r.grant.enc.clone(),
            ct: r.grant.ct.clone(),
            release: self.sign_plain(&n.signing, rr),
        }
    }

    /// A DeviceCert for user `u`'s device `d` with the KEM key `kem` and
    /// the given validity, signed by the user's UIK: a renewal.
    fn cert_for(
        &self,
        u: usize,
        d: usize,
        kem: &Sk,
        not_before: u64,
        not_after: u64,
    ) -> SignedObject {
        let user = &self.users[u];
        self.sign_plain(
            &user.uik,
            DeviceCert {
                device_pk: user.devices[d].keys.signing.public_key().to_bytes(),
                kem_pk: kem.public().key_bytes().to_vec(),
                name: format!("device {d}"),
                primary: d == 0,
                not_before,
                not_after,
                mailbox: user.mailbox,
                suite: kem.suite().code(),
            },
        )
    }

    /// The home node's release at `at` of `key`, sealed to `kem` whatever
    /// `cert` its ReleaseReceipt carries: `release_grant` to `cert` when
    /// `kem` is `cert`'s key (an honest node), a faulty node otherwise.
    #[allow(clippy::too_many_arguments)]
    fn release_at(
        &self,
        at: u64,
        u: usize,
        delivered: &Delivered,
        which: Which,
        key: &[u8; 32],
        predecessor: Oid,
        cert: &SignedObject,
        kem: &Pk,
    ) -> Grant {
        self.now.set(at);
        let user = &self.users[u];
        let dev = &user.devices[0];
        let body = delivered.delivery.body();
        let honest = node::release_grant(
            key,
            which,
            body,
            &dev.keys.kid(),
            &self.verified_cert(u, cert),
            &self.mesh,
        )
        .unwrap();
        let grant = if honest.grant.enc.len() == kem.suite().enc_len()
            && cert.parse::<DeviceCert>(&self.limits).unwrap().body.kem_pk == kem.key_bytes()
        {
            honest.grant
        } else {
            mm_crypto::grant::seal_grant(
                key,
                &body.nonce,
                which,
                &dev.keys.kid(),
                kem,
                &self.mesh,
                &body.msg_id,
            )
            .unwrap()
        };
        let release = node::Release {
            grant_hash: mm_crypto::grant::grant_hash(&grant),
            grant,
            cert: cert.clone(),
        };
        let rr = node::release_receipt(predecessor, body, dev.keys.kid(), which, &release);
        Grant {
            msg_id: body.msg_id,
            mailbox: user.mailbox,
            which,
            enc: release.grant.enc.clone(),
            ct: release.grant.ct.clone(),
            release: self.sign_plain(&self.nodes[user.home].signing, rr),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_grant(
        &self,
        filed: &Filed,
        u: usize,
        d: usize,
        delivered: &Delivered,
        which: Which,
        predecessor: Oid,
        g: &Grant,
    ) -> Result<Zeroizing<[u8; 32]>, RejectCode> {
        let ctx = self.device_ctx(u, d);
        let dev = &self.users[u].devices[d];
        let cert = dev.cert.oid();
        open::check_grant(
            &ctx,
            &[OwnKem {
                cert,
                secret: dev.keys.kem.clone(),
            }],
            &filed.entry,
            &delivered.delivery,
            predecessor,
            which,
            g,
            Some(&cert),
        )
        .map(|g| g.key)
    }

    fn open_mail(
        &self,
        filed: &Filed,
        u: usize,
        d: usize,
        delivered: &Delivered,
        k2: &[u8; 32],
        k3: Option<&[u8; 32]>,
    ) -> Result<Opened, RejectCode> {
        let ctx = self.device_ctx(u, d);
        open::open_mail(&ctx, &filed.entry, &delivered.accepted, k2, k3, &self.dir)
    }

    /// A signed status-3 rejection embedding `releases`, and its Stamp.
    fn reject(
        &self,
        filed: &Filed,
        u: usize,
        d: usize,
        delivery: Option<Oid>,
        code: u64,
        releases: Vec<SignedObject>,
    ) -> (SignedObject, SignedObject) {
        let user = &self.users[u];
        let msg_id = filed
            .entry
            .accept
            .parse::<AcceptReceipt>(&self.limits)
            .unwrap()
            .body
            .msg_id;
        let rr = ReadReceipt {
            msg_id,
            message: None,
            delivery,
            status: ReadStatus::Rejected,
            reason: Some(code),
            accept: Some(filed.entry.accept.oid()),
            releases: delivery.is_some().then_some(releases),
        };
        let obj = self.sign_device(&user.devices[d], rr);
        let stamp = self.stamp(u, &obj.to_bytes(), msg_id);
        (obj, stamp)
    }

    fn stamp(&self, u: usize, bytes: &[u8], msg_id: MessageId) -> SignedObject {
        let user = &self.users[u];
        self.sign_plain(
            &self.nodes[user.home].signing,
            Stamp {
                digest: receipt::digest(bytes),
                msg_id: Some(msg_id),
                mailbox: user.mailbox,
                kind: StampKind::Receipt,
            },
        )
    }

    /// A status-1 receipt sealed to the sender's MEK, its Stamp, and what
    /// the sender keeps after opening it.
    #[allow(clippy::too_many_arguments)]
    fn read_receipt(
        &mut self,
        sent: &Sent,
        from: usize,
        u: usize,
        d: usize,
        delivered: &Delivered,
        opened: &Opened,
    ) -> (DisclosedCapsule, SignedObject) {
        let body = receipt::displayed(sent.msg_id, opened.message_oid(), delivered.delivery.oid());
        let obj = self.sign_device(&self.users[u].devices[d], body);
        let sender_mek = self.users[from].mek.public();
        let sender_mailbox = self.users[from].mailbox;
        let capsule = receipt::seal_capsule(
            &mut self.rng,
            &sender_mek,
            &self.mesh,
            &sender_mailbox,
            &sent.msg_id,
            &obj,
        )
        .unwrap();
        assert_eq!(
            capsule.len(),
            sender_mek.suite().enc_len() + 512 + 16,
            "enc ‖ ct, enc of the MEK suite's length"
        );
        let stamp = self.stamp(u, &capsule, sent.msg_id);
        let (got, key) = receipt::open_capsule(
            &self.users[from].mek.secret,
            &self.mesh,
            &sender_mailbox,
            &sent.msg_id,
            &capsule,
            &self.limits,
        )
        .unwrap();
        assert_eq!(got, obj);
        (
            DisclosedCapsule {
                digest: receipt::digest(&capsule),
                capsule,
                key: key.key,
                nonce: key.nonce,
            },
            stamp,
        )
    }

    /// An evidence file for `sent`, as user `from`'s client exports it,
    /// disclosing the CEK and the wrap secrets of `rcpts`, each `rs` as the
    /// message's suite derives it (bound to the home node in suite 2).
    fn evidence(
        &self,
        from: usize,
        sent: &Sent,
        rcpts: &[usize],
        statements: Vec<SignedObject>,
        capsules: Vec<DisclosedCapsule>,
    ) -> EvidenceBundle {
        let sender = &self.users[from];
        let mut certificates = vec![sender.user_cert.clone(), sender.devices[0].cert.clone()];
        let mut wraps = vec![];
        for &r in rcpts {
            let u = &self.users[r];
            certificates.push(u.user_cert.clone());
            certificates.extend(u.devices.iter().map(|d| d.cert.clone()));
            certificates.push(u.bundle.clone());
            wraps.push(DisclosedWrap {
                mailbox: u.mailbox,
                rs: *sent.secrets.recipient_seed_in(
                    sent.suite,
                    &sent.msg_id,
                    &self.nodes[u.home].id(),
                    &u.mailbox,
                ),
                key_bundle: u.bundle.oid(),
            });
        }
        let mut all = vec![sent.submit.clone(), sent.submission_receipt.clone()];
        all.extend(statements);
        EvidenceBundle {
            statements: all,
            certificates,
            revocations: vec![],
            envelopes: sent.envelopes.iter().map(|e| e.body().to_vec()).collect(),
            sealed_body: vec![],
            cek: Some(*sent.secrets.cek),
            wraps,
            capsules,
            list_hashes: Some(sent.list_hashes.clone()),
            committed: sent
                .envelopes
                .iter()
                .zip(&sent.dests)
                .map(|(e, d)| CommittedWraps {
                    eid: e.oid(),
                    wrap_hashes: d.wrap_hashes.clone(),
                })
                .collect(),
        }
    }

    fn check(&self, bundle: &EvidenceBundle) -> evidence::Report {
        // The file survives its own encoding.
        let bytes = bundle.to_bytes();
        let decoded = EvidenceBundle::decode(&bytes, 1 << 24, &self.limits).unwrap();
        assert_eq!(&decoded, bundle);
        evidence::verify(&decoded, &self.mesh, &self.dir, &self.limits).unwrap()
    }
}

/// The whole pipeline in suite 2, with certified read: A on node 0 writes
/// to B on node 1 and C on node 2. Every key is an X-Wing key: the release
/// keys, the MEKs (the sender's self copy included) and the device KEM
/// keys. The message is sealed, filed, accepted (the acceptance travelling
/// back sealed to the origin's suite-2 release key), delivered, granted K2
/// and then K3 after the certified open, opened, and read; the sender
/// opens the read-receipt capsule and its self copy, rebuilds the
/// Envelopes, and exports an evidence file whose every check passes.
#[test]
fn a_suite_2_message_goes_end_to_end_with_receipts_and_evidence() {
    let mut w = World::new(0x5e2, 3, 1, ALL_TWO);
    let sm = w.compose(A, &[B, C], "Hello in suite 2", read_req(true));
    let sent = w.submit(
        A,
        &sm,
        &[B, C],
        SealOptions {
            compress: true,
            certified: true,
        },
        honest,
    );
    assert_eq!(sent.suite, Suite::Two);
    assert_eq!(sent.envelopes.len(), 2);
    for env in &sent.envelopes {
        let e = env.parse::<Envelope>(&w.limits).unwrap().body;
        assert_eq!(e.suite, 2);
        assert_eq!(e.rcpts_sealed.enc.len(), suite2::ENC_LEN);
    }
    // The self copy is sealed to A's suite-2 MEK and opens on A's devices.
    assert_eq!(sent.self_copy.mek, w.users[A].mek.kid());
    assert_eq!(sent.self_copy.sealed.enc.len(), suite2::ENC_LEN);
    let again = seal::open_self_copy(
        &w.users[A].mek.secret,
        &w.mesh,
        &w.users[A].mailbox,
        &sent.msg_id,
        &sent.self_copy.sealed,
    )
    .unwrap();
    assert_eq!(*again.cek, *sent.secrets.cek);
    assert_eq!(*again.wrap_seed, *sent.secrets.wrap_seed);
    // The sender's devices rebuild the Envelopes the origin signed.
    let sr = sent
        .submission_receipt
        .parse::<SubmissionReceipt>(&w.limits)
        .unwrap();
    let bodies = seal::rebuild_envelopes(
        &w.mesh,
        &sent.submit_body,
        &sr.header.signer,
        sr.body.envelope_hlc,
        &sent.body_salt,
        &sent.key_commit,
        &sent.sealed_body,
        &sent.dests,
        &[],
        &sr.body.eids,
    )
    .unwrap();
    assert_eq!(bodies.len(), 2);
    assert_eq!(
        seal::check_sent_dests(&sent.submit_body, &sent.dests).unwrap(),
        sent.list_hashes
    );

    let mut statements = vec![];
    let mut capsules = vec![];
    for u in [B, C] {
        let filed = w.file(&sent, u).unwrap();
        assert_eq!(filed.entry.enc1.len(), suite2::ENC_LEN);
        assert_eq!(filed.entry.mek, w.users[u].mek.kid());
        assert!(filed.entry.k3_required);
        assert!(w.acceptance_reaches_origin(&sent, &filed, u));
        let delivered = w.deliver(&filed, u, 0).unwrap();
        let g2 = w.release(
            u,
            0,
            &delivered,
            Which::K2,
            &filed.k2,
            delivered.delivery.oid(),
        );
        let k2 = w
            .check_grant(
                &filed,
                u,
                0,
                &delivered,
                Which::K2,
                delivered.delivery.oid(),
                &g2,
            )
            .unwrap();
        // Without K3 the message does not open.
        assert_eq!(
            w.open_mail(&filed, u, 0, &delivered, &k2, None)
                .unwrap_err(),
            RejectCode::GrantMismatch
        );
        let certified_open = w.sign_device(
            &w.users[u].devices[0],
            receipt::certified_open(sent.msg_id, delivered.delivery.oid()),
        );
        let g3 = w.release(
            u,
            0,
            &delivered,
            Which::K3,
            filed.k3.as_ref().unwrap(),
            certified_open.oid(),
        );
        let k3 = w
            .check_grant(
                &filed,
                u,
                0,
                &delivered,
                Which::K3,
                certified_open.oid(),
                &g3,
            )
            .unwrap();
        let opened = w
            .open_mail(&filed, u, 0, &delivered, &k2, Some(&k3))
            .unwrap();
        assert_eq!(opened.message, sm);
        assert_eq!(
            opened.sender.message.body().parts[0].content,
            b"Hello in suite 2"
        );
        let (capsule, stamp) = w.read_receipt(&sent, A, u, 0, &delivered, &opened);
        statements.extend([
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g2.release.clone(),
            certified_open,
            g3.release.clone(),
            stamp,
        ]);
        capsules.push(capsule);
    }
    let report = w.check(&w.evidence(A, &sent, &[B, C], statements, capsules));
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(matches!(
        report.content,
        Content::Verified {
            certified: true,
            ..
        }
    ));
    assert!(report.sender.as_ref().unwrap().accepted_by.is_some());
    for u in [B, C] {
        let r = report.recipient(&w.users[u].mailbox).unwrap();
        assert_eq!(r.origin, Check::Passed);
        assert_eq!(r.commitment, Check::Passed);
        assert_eq!(r.reseal, Check::Passed);
        assert_eq!(r.addressed, Check::Passed);
        assert!(r.rejections.is_empty());
        let d = &r.devices[0];
        assert_eq!(d.grant, Check::Passed);
        assert_eq!(d.certified_grant, Some(Check::Passed));
        assert!(d.certified_open_at.is_some());
        assert!(d.signer_valid);
        assert!(d.could_open);
        assert!(
            matches!(d.read, Some(ReadTime::Attested { .. })),
            "{:?}",
            d.read
        );
    }
    let summary = report.summary();
    assert!(summary.contains("could open: yes"), "{summary}");
    assert!(summary.contains("stamped by the home node"), "{summary}");
}

/// The suites mix where the design lets them: a suite-2 message (MEKs and
/// release keys of suite 2) to devices whose certificates are of suite 1,
/// whose grants are therefore of suite 1 (§12.6: grants use the device's
/// suite), and the reverse, a suite-1 message to suite-2 devices. Both go
/// end to end and every evidence check passes.
#[test]
fn grants_follow_the_device_suite_whatever_the_message_suite() {
    for suites in [
        Suites {
            release: Suite::Two,
            mek: Suite::Two,
            device: Suite::One,
        },
        Suites {
            release: Suite::One,
            mek: Suite::One,
            device: Suite::Two,
        },
    ] {
        let mut w = World::new(0x5e3, 2, 1, suites);
        let sm = w.compose(A, &[B], "mixed", read_req(false));
        let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
        assert_eq!(sent.suite, suites.mek);
        let filed = w.file(&sent, B).unwrap();
        assert_eq!(filed.entry.enc1.len(), suites.mek.enc_len());
        let delivered = w.deliver(&filed, B, 0).unwrap();
        let g = w.release(
            B,
            0,
            &delivered,
            Which::K2,
            &filed.k2,
            delivered.delivery.oid(),
        );
        assert_eq!(g.enc.len(), suites.device.enc_len());
        let k2 = w
            .check_grant(
                &filed,
                B,
                0,
                &delivered,
                Which::K2,
                delivered.delivery.oid(),
                &g,
            )
            .unwrap();
        let opened = w.open_mail(&filed, B, 0, &delivered, &k2, None).unwrap();
        let (capsule, stamp) = w.read_receipt(&sent, A, B, 0, &delivered, &opened);
        let st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
            g.release.clone(),
            stamp,
        ];
        let report = w.check(&w.evidence(A, &sent, &[B], st, vec![capsule]));
        assert!(
            report.problems.is_empty(),
            "{suites:?}: {:?}",
            report.problems
        );
        let r = report.recipient(&w.users[B].mailbox).unwrap();
        assert_eq!(r.reseal, Check::Passed, "{suites:?}");
        assert_eq!(r.devices[0].grant, Check::Passed, "{suites:?}");
        assert!(r.devices[0].could_open, "{suites:?}");
        assert!(matches!(r.devices[0].read, Some(ReadTime::Attested { .. })));
    }
}

/// The checks that weigh a rejection hold in suite 2 as in suite 1: a false
/// code 2 against a good message is refuted by the re-seal; a junk wrap from
/// the sender is code 2 and stands against the sender; a wrong K2 from the
/// home node is code 4 and stands against the node; and a file that names a
/// bundle of another suite than the Envelope's fails the re-seal. These are
/// the suite-2 builds' counterparts of the tests that a build without suite
/// 2 runs on a suite-2 message it cannot re-seal (`review_followups.rs`).
#[test]
fn rejections_are_weighed_in_suite_2() {
    // A false code 2: the re-seal passes, so the rejection is refuted.
    let mut w = World::new(0x5e4, 2, 1, ALL_TWO);
    let sm = w.compose(A, &[B], "good", read_req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B).unwrap();
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2, vec![]);
    let file = w.evidence(
        A,
        &sent,
        &[B],
        vec![filed.entry.accept.clone(), rej, stamp],
        vec![],
    );
    let report = w.check(&file);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.reseal, Check::Passed);
    assert_eq!(r.rejections[0].verdict, Verdict::Refuted);

    // The same file naming a suite-1 bundle of B's: not the Envelope's
    // suite, so the re-seal fails and the rejection stands against the
    // sender.
    let s1 = mm_crypto::KemSecretKey::generate(&mut w.rng);
    let bundle1 = w.sign_plain(
        &w.users[B].uik,
        KeyBundle {
            epoch: 1,
            suite: 1,
            mek_pk: s1.public_key().0.to_vec(),
            not_before: T0_MS - DAY_MS,
            not_after: T0_MS + 60 * DAY_MS,
        },
    );
    let mut file1 = file.clone();
    file1.wraps[0].key_bundle = bundle1.oid();
    file1.certificates.push(bundle1);
    let report = w.check(&file1);
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(
        r.reseal,
        Check::Failed("the named KeyBundle is not of the Envelope's suite")
    );
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));

    // A junk wrap from the sender: the device cannot open K1 (code 2) and
    // the re-seal fails, so the rejection stands against the sender.
    let mut w = World::new(0x5e5, 2, 1, ALL_TWO);
    let sm = w.compose(A, &[B], "junk wrap", read_req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), |e| e.ct1[0] ^= 1);
    let filed = w.file(&sent, B).unwrap();
    assert_eq!(
        w.deliver(&filed, B, 0).err(),
        Some(RejectCode::K1DoesNotOpen)
    );
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2, vec![]);
    let report = w.check(&w.evidence(
        A,
        &sent,
        &[B],
        vec![filed.entry.accept.clone(), rej, stamp],
        vec![],
    ));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(r.reseal.failed(), "{:?}", r.reseal);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));

    // A wrong K2 from the home node: the grant check fails on the device
    // (code 4) and in the file, against the node.
    let mut w = World::new(0x5e6, 2, 1, ALL_TWO);
    let sm = w.compose(A, &[B], "wrong k2", read_req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B).unwrap();
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let wrong = w.release(B, 0, &delivered, Which::K2, &[0x77; 32], pred);
    assert_eq!(
        w.check_grant(&filed, B, 0, &delivered, Which::K2, pred, &wrong)
            .unwrap_err(),
        RejectCode::GrantMismatch
    );
    let (rej, stamp) = w.reject(&filed, B, 0, Some(pred), 4, vec![wrong.release.clone()]);
    let st = vec![
        filed.entry.accept.clone(),
        delivered.delivery.object().clone(),
        wrong.release.clone(),
        rej,
        stamp,
    ];
    let report = w.check(&w.evidence(A, &sent, &[B], st, vec![]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.reseal, Check::Passed);
    assert!(r.devices[0].grant.failed(), "{:?}", r.devices[0].grant);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}

/// From the Architect's look at pull request #15: a
/// suite-2 `enc1` whose X25519 part has small order makes X-Wing refuse to
/// decapsulate ([`CryptoError::NonContributory`]), not fail the AEAD; the
/// device still reports it as code 2, "could not open", and the rejection
/// stands against the sender, who sealed it.
#[test]
fn a_small_order_enc1_is_code_2_and_stands_against_the_sender() {
    let mut w = World::new(0x5e7, 2, 1, ALL_TWO);
    let sm = w.compose(A, &[B], "crafted", read_req(false));
    // The ML-KEM ciphertext is 1088 bytes; the X25519 ephemeral follows.
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), |e| {
        e.enc1[1088..].fill(0);
    });
    let filed = w.file(&sent, B).unwrap();
    // The decapsulation itself refuses the small-order point...
    let sealed = mm_core::types::Sealed {
        enc: filed.entry.enc1.clone(),
        ct: filed.entry.ct1.clone(),
    };
    assert_eq!(
        w.users[B]
            .mek
            .secret
            .open(&sealed, b"any", b"")
            .unwrap_err(),
        CryptoError::NonContributory
    );
    // ...and the device reports code 2.
    assert_eq!(
        w.deliver(&filed, B, 0).err(),
        Some(RejectCode::K1DoesNotOpen)
    );
    let (rej, stamp) = w.reject(&filed, B, 0, None, 2, vec![]);
    let report = w.check(&w.evidence(
        A,
        &sent,
        &[B],
        vec![filed.entry.accept.clone(), rej, stamp],
        vec![],
    ));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(r.reseal.failed(), "{:?}", r.reseal);
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Sender));
}

/// Rows 30 to 32 with suite-2 device certificates. B's device signs its
/// DeliveryReceipt, is out of reach three hours and renews to C2, a new
/// X-Wing key valid only from then; the honest node seals K2 and K3 to C2,
/// and its receipts carry C2. The device opens them with C2's key; a file
/// that leaves C2 out of its certificates still checks each grant against
/// the carried C2 and names it (row 31); a file without the which-2
/// receipt leaves the grants not checked and a false code 4 in dispute,
/// never against the honest node (row 32). A node that names C1 and seals
/// to C2's key is refused by the device and blamed in the file.
#[test]
fn renewed_suite_2_certificates_keep_the_honest_node_clear() {
    const MIN_MS: u64 = 60_000;
    const HOUR_MS: u64 = 3_600_000;
    let mut w = World::new(0x5f2, 3, 1, ALL_TWO);
    let sm = w.compose(A, &[B], "renewed", read_req(true));
    let certified = SealOptions {
        compress: false,
        certified: true,
    };
    let sent = w.submit(A, &sm, &[B], certified, honest);
    w.now.set(T0_MS);
    let filed = w.file(&sent, B).unwrap();
    w.now.set(T0_MS + MIN_MS);
    let delivered = w.deliver(&filed, B, 0).unwrap();
    let pred = delivered.delivery.oid();
    let k3 = **filed.k3.as_ref().unwrap();

    let kem2 = Sk::generate(Suite::Two, &mut w.rng);
    let t = T0_MS + 3 * HOUR_MS;
    let c1 = w.users[B].devices[0].cert.clone();
    let c2 = w.cert_for(B, 0, &kem2, t - 1000, t + 365 * DAY_MS);
    let g2 = w.release_at(
        t,
        B,
        &delivered,
        Which::K2,
        &filed.k2,
        pred,
        &c2,
        &kem2.public(),
    );
    w.now.set(t + MIN_MS);
    let open = w.sign_device(
        &w.users[B].devices[0],
        receipt::certified_open(sent.msg_id, pred),
    );
    let g3 = w.release_at(
        t + 2 * MIN_MS,
        B,
        &delivered,
        Which::K3,
        &k3,
        open.oid(),
        &c2,
        &kem2.public(),
    );
    assert_eq!(g2.enc.len(), Suite::Two.enc_len());

    // The device opens both with C2's key, the K3 grant with the K2
    // grant's certificate.
    let ctx = w.device_ctx(B, 0);
    let own = [
        OwnKem {
            cert: c1.oid(),
            secret: w.users[B].devices[0].keys.kem.clone(),
        },
        OwnKem {
            cert: c2.oid(),
            secret: kem2.clone(),
        },
    ];
    let granted = open::check_grant(
        &ctx,
        &own,
        &filed.entry,
        &delivered.delivery,
        pred,
        Which::K2,
        &g2,
        None,
    )
    .unwrap();
    assert_eq!(granted.cert, c2.oid());
    assert_eq!(*granted.key, *filed.k2);
    let granted3 = open::check_grant(
        &ctx,
        &own,
        &filed.entry,
        &delivered.delivery,
        open.oid(),
        Which::K3,
        &g3,
        Some(&c2.oid()),
    )
    .unwrap();
    assert_eq!(*granted3.key, k3);

    let file = |w: &World, more: &[SignedObject]| {
        let mut st = vec![
            filed.entry.accept.clone(),
            delivered.delivery.object().clone(),
        ];
        st.extend(more.iter().cloned());
        let f = w.evidence(A, &sent, &[B], st, vec![]);
        assert!(
            !f.certificates.contains(&c2),
            "C2 travels in the receipts alone"
        );
        f
    };
    let device = |w: &World, f: &EvidenceBundle| {
        w.check(f).recipient(&w.users[B].mailbox).unwrap().devices[0].clone()
    };

    // The full file: both grants check against the carried C2.
    let d = device(
        &w,
        &file(&w, &[g2.release.clone(), open.clone(), g3.release.clone()]),
    );
    assert_eq!(d.grant, Check::Passed);
    assert_eq!(d.certified_grant, Some(Check::Passed));
    assert!(d.could_open);
    assert_eq!(
        d.grant_certs,
        vec![
            GrantCert {
                which: Which::K2,
                cert: c2.oid()
            },
            GrantCert {
                which: Which::K3,
                cert: c2.oid()
            },
        ]
    );

    // Without the which-2 receipt the delivery is undated: not checked,
    // and a false code 4 is a dispute.
    let partial = [open.clone(), g3.release.clone()];
    let d = device(&w, &file(&w, &partial));
    assert_eq!(
        d.grant,
        Check::NotChecked("no matching ReleaseReceipt in the file")
    );
    assert_eq!(
        d.certified_grant,
        Some(Check::NotChecked(
            "the which-2 ReleaseReceipt that dates the first release is not in the file"
        ))
    );
    assert!(!d.could_open);
    w.now.set(t + 3 * MIN_MS);
    let (rej, stamp) = w.reject(&filed, B, 0, Some(pred), 4, vec![g3.release.clone()]);
    let mut st = partial.to_vec();
    st.extend([rej, stamp]);
    let report = w.check(&file(&w, &st));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::Dispute));

    // A node that names C1 and seals K2 to C2's key: the device opens with
    // the carried certificate's key alone, and the file blames the node.
    let bad = w.release_at(
        t,
        B,
        &delivered,
        Which::K2,
        &filed.k2,
        pred,
        &c1,
        &kem2.public(),
    );
    assert_eq!(
        open::check_grant(
            &ctx,
            &own,
            &filed.entry,
            &delivered.delivery,
            pred,
            Which::K2,
            &bad,
            None
        )
        .err(),
        Some(RejectCode::GrantMismatch)
    );
    let (rej, stamp) = w.reject(&filed, B, 0, Some(pred), 4, vec![bad.release.clone()]);
    let report = w.check(&file(&w, &[bad.release.clone(), rej, stamp]));
    let r = report.recipient(&w.users[B].mailbox).unwrap();
    assert!(r.devices[0].grant.failed(), "{:?}", r.devices[0].grant);
    assert!(r.devices[0].grant_certs.is_empty());
    assert_eq!(r.rejections[0].verdict, Verdict::Stands(Blame::HomeNode));
}

/// The namesake fix (§11.3 step 5's open item): mailbox ids are unique only per
/// node, so two recipients may share one. In suite 2 their `rs` binds the
/// home node, so their K1, K2, K3 and `eseed` differ, and one's released K2
/// does not open the other's `kw`. In suite 1 they still share `rs` (the
/// open item, kept so that suite-1 bytes do not move).
#[test]
fn namesake_recipients_on_two_nodes_share_nothing_in_suite_2() {
    let mut w = World::new(0x5e8, 3, 0, ALL_TWO);
    let shared = MailboxId([0x42; 16]);
    let a = w.add_user("alice", 0, 1, MailboxId([0x41; 16]));
    let b1 = w.add_user("bob", 1, 1, shared);
    let b2 = w.add_user("bob", 2, 1, shared);
    let sm = w.compose(a, &[b1, b2], "two bobs", read_req(true));
    let sent = w.submit(
        a,
        &sm,
        &[b1, b2],
        SealOptions {
            compress: false,
            certified: true,
        },
        honest,
    );
    let (n1, n2) = (w.nodes[1].id(), w.nodes[2].id());
    let rs1 = sent
        .secrets
        .recipient_seed_in(Suite::Two, &sent.msg_id, &n1, &shared);
    let rs2 = sent
        .secrets
        .recipient_seed_in(Suite::Two, &sent.msg_id, &n2, &shared);
    assert_ne!(*rs1, *rs2);
    // Suite 1 binds the mailbox alone, as before.
    assert_eq!(
        *sent
            .secrets
            .recipient_seed_in(Suite::One, &sent.msg_id, &n1, &shared),
        *sent.secrets.recipient_seed(&sent.msg_id, &shared)
    );
    assert_eq!(
        *sent
            .secrets
            .recipient_seed_in(Suite::One, &sent.msg_id, &n1, &shared),
        *sent
            .secrets
            .recipient_seed_in(Suite::One, &sent.msg_id, &n2, &shared)
    );
    // Different K2, K3 and ephemeral randomness.
    let f1 = w.file(&sent, b1).unwrap();
    let f2 = w.file(&sent, b2).unwrap();
    assert_ne!(*f1.k2, *f2.k2);
    assert_ne!(**f1.k3.as_ref().unwrap(), **f2.k3.as_ref().unwrap());
    assert_ne!(f1.entry.enc1, f2.entry.enc1);
    // The ML-KEM parts differ too (the same `eseed` would repeat ML-KEM's
    // `m` across two keys; row 24).
    assert_ne!(f1.entry.enc1[..1088], f2.entry.enc1[..1088]);
    // Each opens for its own recipient...
    let d1 = w.deliver(&f1, b1, 0).unwrap();
    let d2 = w.deliver(&f2, b2, 0).unwrap();
    // ...and B1's released K2 and K3 do not open B2's entry.
    let kwk = wrap::kw_key(
        &sent.msg_id,
        &shared,
        &d2_k1(&w, &f2, b2),
        &f1.k2,
        f1.k3.as_deref(),
    );
    assert_eq!(
        wrap::open_kw(&kwk, &sent.msg_id, &shared, &f2.entry.kw),
        Err(CryptoError::DecryptFailed)
    );
    // The evidence file tells them apart and passes for both.
    let mut st = vec![];
    for (u, f, d) in [(b1, &f1, &d1), (b2, &f2, &d2)] {
        let g2 = w.release(u, 0, d, Which::K2, &f.k2, d.delivery.oid());
        st.extend([
            f.entry.accept.clone(),
            d.delivery.object().clone(),
            g2.release,
        ]);
    }
    let report = w.check(&w.evidence(a, &sent, &[b1, b2], st, vec![]));
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let both = report.recipients_for(&shared).collect::<Vec<_>>();
    assert_eq!(both.len(), 2);
    for r in both {
        assert_eq!(r.reseal, Check::Passed);
        assert_eq!(r.devices[0].grant, Check::Passed);
    }
}

/// The sealer's side of the namesake rule: one recipient named twice is
/// refused in either suite, and two namesakes on different nodes are
/// refused in suite 1, where they would share `rs`.
#[test]
fn namesakes_are_refused_only_where_they_would_share_rs() {
    let one = Suites {
        release: Suite::One,
        mek: Suite::One,
        device: Suite::One,
    };
    let named_twice = CryptoError::Invalid("a mailbox is named twice");
    for (seed, suites) in [(0x5f0, one), (0x5f1, ALL_TWO)] {
        let mut w = World::new(seed, 3, 0, suites);
        let shared = MailboxId([0x42; 16]);
        let a = w.add_user("alice", 0, 1, MailboxId([0x41; 16]));
        let b1 = w.add_user("bob", 1, 1, shared);
        let b2 = w.add_user("bob", 2, 1, shared);
        let sm = w.compose(a, &[b1, b2], "two bobs", read_req(false));
        let (mesh, limits) = (w.mesh, w.limits);
        let dests = w.destinations();
        let own = w.own(a);
        let twice = [w.recipient(b1), w.recipient(b1)];
        let namesakes = [w.recipient(b1), w.recipient(b2)];
        let mut seal = |r: &[Recipient<Pk>]| {
            seal::seal_message(
                &mut w.rng,
                &mesh,
                &sm,
                r,
                &dests,
                &own,
                SealOptions::default(),
                &limits,
            )
        };
        assert_eq!(seal(&twice).unwrap_err(), named_twice);
        match suites.mek {
            Suite::One => assert_eq!(seal(&namesakes).unwrap_err(), named_twice),
            _ => assert_eq!(seal(&namesakes).unwrap().wrap_hashes.len(), 2),
        }
    }
}

/// K1 of B2's entry, as its device opens it.
fn d2_k1(w: &World, f: &Filed, u: usize) -> [u8; 32] {
    let user = &w.users[u];
    *wrap::open_k1(
        &user.mek.secret,
        &w.mesh,
        &user.mailbox,
        &f.entry
            .accept
            .parse::<AcceptReceipt>(&w.limits)
            .unwrap()
            .body
            .msg_id,
        &f.entry.enc1,
        &f.entry.ct1,
    )
    .unwrap()
}

/// A message is sealed in one suite (§4.4): recipients with MEKs of two
/// suites, a destination with no release key of the message's suite, and
/// a suite-2 message whose self copy would be of suite 1 are refused
/// before anything is sealed.
#[test]
fn a_message_is_sealed_in_one_suite() {
    let mut w = World::new(0x5e9, 2, 1, ALL_TWO);
    let mesh = w.mesh;
    let limits = w.limits;
    let sm = w.compose(A, &[B], "one suite", read_req(false));
    let s1_mek: Pk = Sk::generate(Suite::One, &mut w.rng).public();
    let s1_release: Pk = Sk::generate(Suite::One, &mut w.rng).public();
    let mut extra = w.recipient(B);
    extra.mailbox = MailboxId([9; 16]);
    extra.mek = s1_mek.clone();
    let to_b = [w.recipient(B)];
    let mixed = vec![to_b[0].clone(), extra];
    let own = w.own(A);
    let dests = w.destinations();
    let refused =
        |w: &mut World, r: &[Recipient<Pk>], d: &[Destination<Pk>], o: &OwnMailbox<Pk>| {
            seal::seal_message(
                &mut w.rng,
                &mesh,
                &sm,
                r,
                d,
                o,
                SealOptions::default(),
                &limits,
            )
            .unwrap_err()
        };
    assert_eq!(
        refused(&mut w, &mixed, &dests, &own),
        CryptoError::Invalid(
            "the recipients' MEKs are of different suites (seal the message in one suite)"
        )
    );
    let s1_dests: Vec<Destination<Pk>> = dests
        .iter()
        .map(|d| Destination {
            release_pk: s1_release.clone(),
            ..d.clone()
        })
        .collect();
    assert_eq!(
        refused(&mut w, &to_b, &s1_dests, &own),
        CryptoError::Invalid("no release key of the message's suite for a recipient's home node")
    );
    let weak_own = OwnMailbox {
        mailbox: own.mailbox,
        mek: s1_mek,
    };
    assert_eq!(
        refused(&mut w, &to_b, &dests, &weak_own),
        CryptoError::Invalid("the self copy would be of a weaker suite than the message")
    );
    // A destination that lists release keys of both suites is sealed to
    // the one of the message's suite.
    let mut both = s1_dests.clone();
    both.extend(dests.iter().cloned());
    let sealed = seal::seal_message(
        &mut w.rng,
        &mesh,
        &sm,
        &to_b,
        &both,
        &own,
        SealOptions::default(),
        &limits,
    )
    .unwrap();
    assert_eq!(sealed.dests[0].suite, 2);
}

/// From the Architect's look at pull request #15: an
/// X-Wing key whose X25519 part has small order, or whose ML-KEM part is
/// not canonical, is refused when a KeyBundle or DeviceCert is verified,
/// so no sender ever holds a suite-2 key it cannot seal to.
#[test]
fn suite_2_keys_that_cannot_be_sealed_to_are_refused_at_publication() {
    let mut w = World::new(0x5ea, 1, 1, ALL_TWO);
    let user = trust::verify_user_cert(&w.users[A].user_cert, &w.mesh, &w.dir, &w.limits).unwrap();
    let good = w.users[A].mek.public().key_bytes().to_vec();
    let mut small = good.clone();
    small[1184..].fill(0);
    let mut one = good.clone();
    one[1184..].fill(0);
    one[1184] = 1;
    let mut not_canonical = good.clone();
    not_canonical[0] = 0xff;
    not_canonical[1] |= 0x0f;
    let bundle = |w: &World, key: &[u8]| {
        w.sign_plain(
            &w.users[A].uik,
            KeyBundle {
                epoch: 2,
                suite: 2,
                mek_pk: key.to_vec(),
                not_before: T0_MS,
                not_after: T0_MS + DAY_MS,
            },
        )
    };
    assert!(trust::verify_key_bundle(&bundle(&w, &good), &user, &w.mesh, &w.limits).is_ok());
    for bad in [&small, &one, &not_canonical] {
        assert_eq!(
            trust::verify_key_bundle(&bundle(&w, bad), &user, &w.mesh, &w.limits).unwrap_err(),
            CryptoError::BadPublicKey
        );
    }
    let cert = |w: &mut World, key: &[u8]| {
        let signing = SigningKey::generate(&mut w.rng);
        w.sign_plain(
            &w.users[A].uik,
            DeviceCert {
                device_pk: signing.public_key().to_bytes(),
                kem_pk: key.to_vec(),
                name: "new".to_owned(),
                primary: false,
                not_before: T0_MS,
                not_after: T0_MS + DAY_MS,
                mailbox: w.users[A].mailbox,
                suite: 2,
            },
        )
    };
    let ok = cert(&mut w, &good);
    let d = trust::verify_device_cert(&ok, &user, &w.mesh, &w.limits).unwrap();
    assert_eq!(d.kem.as_ref().map(KemPublic::suite), Some(Suite::Two));
    for bad in [&small, &one, &not_canonical] {
        let c = cert(&mut w, bad);
        assert_eq!(
            trust::verify_device_cert(&c, &user, &w.mesh, &w.limits).unwrap_err(),
            CryptoError::BadPublicKey
        );
    }
    // The key id of a suite-2 key has the X-Wing alg (§3.4).
    assert_eq!(
        w.users[A].mek.kid(),
        mm_core::ids::kid(KeyAlg::XWing, &good)
    );
}

/// Key shares (§12.5) and link bundles (§12.6) in suite 2: a suite-2 MEK
/// shared to a suite-2 device, opened against the bundle it belongs to; a
/// share is never read as another bundle's key; a suite-2 MEK is never
/// shared to a suite-1 device (design v1.4 row 34 (b), and see
/// `a_suite_2_mek_is_never_sealed_to_a_suite_1_device`); and a link bundle
/// sealed to a new suite-2 device opens only there and only on its channel.
#[test]
fn key_shares_and_link_bundles_in_suite_2() {
    let mut w = World::new(0x5eb, 1, 1, ALL_TWO);
    let mesh = w.mesh;
    let mek = w.users[A].mek.clone();
    let kb = w.users[A]
        .bundle
        .parse::<KeyBundle>(&w.limits)
        .unwrap()
        .body;
    for device_suite in [Suite::Two, Suite::One] {
        let to = DeviceKeys {
            signing: SigningKey::generate(&mut w.rng),
            kem: Sk::generate(device_suite, &mut w.rng),
        };
        let shared = keys::seal_key_share(&mut w.rng, &to.kem_public(), &mesh, &to.kid(), &mek);
        if device_suite == Suite::One {
            // Row 34 (b): a suite-1 device gets no suite-2 MEK.
            assert_eq!(
                shared.unwrap_err(),
                CryptoError::WeakerKey { secret: 2, to: 1 }
            );
            continue;
        }
        let sealed = shared.unwrap();
        assert_eq!(sealed.enc.len(), device_suite.enc_len());
        let got = keys::open_key_share_for(&to.kem, &sealed, &mesh, &to.kid(), &kb).unwrap();
        assert_eq!(got.public(), mek.public());
        assert_eq!(got.kid(), mek.kid());
        // Bound to the device, and read only as the named bundle's key.
        assert!(keys::open_key_share_for(&to.kem, &sealed, &mesh, &Kid([0; 32]), &kb).is_err());
        let other = KeyBundle {
            mek_pk: Sk::generate(Suite::Two, &mut w.rng)
                .public()
                .key_bytes()
                .to_vec(),
            ..kb.clone()
        };
        assert_eq!(
            keys::open_key_share_for(&to.kem, &sealed, &mesh, &to.kid(), &other).unwrap_err(),
            CryptoError::Mismatch("the shared key is not the bundle's")
        );
        let as_suite_1 = KeyBundle {
            suite: 1,
            mek_pk: vec![0; 32],
            ..kb.clone()
        };
        assert!(keys::open_key_share_for(&to.kem, &sealed, &mesh, &to.kid(), &as_suite_1).is_err());
    }

    let new_device = DeviceKeys {
        signing: SigningKey::generate(&mut w.rng),
        kem: Sk::generate(Suite::Two, &mut w.rng),
    };
    let channel = [1, 2, 3, 4, 5, 6];
    let bundle = b"DeviceCert, UIK, MEKs, snapshot and history keys".to_vec();
    let sealed = keys::seal_link_bundle(
        &mut w.rng,
        &new_device.kem_public(),
        &mesh,
        &new_device.kid(),
        &channel,
        &bundle,
    )
    .unwrap();
    assert_eq!(sealed.enc.len(), suite2::ENC_LEN);
    let opened =
        keys::open_link_bundle(&new_device.kem, &sealed, &mesh, &new_device.kid(), &channel)
            .unwrap();
    assert_eq!(opened.as_slice(), bundle.as_slice());
    assert!(
        keys::open_link_bundle(&new_device.kem, &sealed, &mesh, &new_device.kid(), &[0; 6])
            .is_err()
    );
    assert!(
        keys::open_link_bundle(&new_device.kem, &sealed, &mesh, &Kid([0; 32]), &channel).is_err()
    );
}

/// Design v1.4 row 34 (b): a private key is never sealed to a weaker key
/// than its own suite. Whoever records a suite-2 MEK sealed to a suite-1
/// device key and later breaks X25519 would read every suite-2 message of
/// that epoch, so `seal_key_share` refuses it, whatever the MEK's type; a
/// suite-1 MEK still goes to a device of either suite. On the opening side,
/// a suite-1 device refuses a share that names a suite-2 bundle before it
/// opens it, even one a sender sealed by hand around the check.
#[test]
fn a_suite_2_mek_is_never_sealed_to_a_suite_1_device() {
    let mut rng = SeededRng::from_u64(0x5e34);
    let mesh = MeshId([0x34; 32]);
    let device = |suite, rng: &mut SeededRng| DeviceKeys {
        signing: SigningKey::generate(rng),
        kem: Sk::generate(suite, rng),
    };
    let one = device(Suite::One, &mut rng);
    let two = device(Suite::Two, &mut rng);
    let mek2 = MailboxKey {
        epoch: 9,
        secret: Sk::generate(Suite::Two, &mut rng),
    };
    let mek1 = MailboxKey::generate(&mut rng, 9);

    // Sealing: refused for the suite-1 device, through the suite-generic
    // key types and through the concrete suite-1 public key alike.
    let refused = CryptoError::WeakerKey { secret: 2, to: 1 };
    assert_eq!(
        keys::seal_key_share(&mut rng, &one.kem_public(), &mesh, &one.kid(), &mek2).unwrap_err(),
        refused
    );
    let AnyKemPublicKey::One(x25519) = one.kem_public() else {
        panic!("a suite-1 device key")
    };
    assert_eq!(
        keys::seal_key_share(&mut rng, &x25519, &mesh, &one.kid(), &mek2).unwrap_err(),
        refused
    );
    assert!(refused.to_string().contains("never sealed"));
    // Allowed: the same suite, or a stronger device key.
    assert!(keys::seal_key_share(&mut rng, &two.kem_public(), &mesh, &two.kid(), &mek2).is_ok());
    let kb1 = KeyBundle {
        epoch: 9,
        suite: 1,
        mek_pk: mek1.public().0.to_vec(),
        not_before: T0_MS,
        not_after: T0_MS + DAY_MS,
    };
    for to in [&one, &two] {
        let sealed =
            keys::seal_key_share(&mut rng, &to.kem_public(), &mesh, &to.kid(), &mek1).unwrap();
        let got = keys::open_key_share_for(&to.kem, &sealed, &mesh, &to.kid(), &kb1);
        assert_eq!(
            got.unwrap().public().key_bytes(),
            mek1.public().0.as_slice()
        );
    }

    // Opening: a share of a suite-2 bundle addressed to a suite-1 device,
    // sealed by hand around the check, is refused before it is opened.
    let kb2 = KeyBundle {
        epoch: 9,
        suite: 2,
        mek_pk: mek2.public().key_bytes().to_vec(),
        not_before: T0_MS,
        not_after: T0_MS + DAY_MS,
    };
    let info = mm_crypto::info::kshare(&mesh, &one.kid(), 9).unwrap();
    let rogue = one
        .kem_public()
        .seal(&mut rng, &info, b"", mek2.secret.secret_bytes().as_ref())
        .unwrap();
    assert_eq!(
        keys::open_key_share_for(&one.kem, &rogue, &mesh, &one.kid(), &kb2).unwrap_err(),
        refused
    );
    // The suite-2 device still opens its own share of the same bundle.
    let sealed =
        keys::seal_key_share(&mut rng, &two.kem_public(), &mesh, &two.kid(), &mek2).unwrap();
    let got = keys::open_key_share_for(&two.kem, &sealed, &mesh, &two.kid(), &kb2).unwrap();
    assert_eq!(got.public(), mek2.public());
}

/// A read-receipt capsule is `enc ‖ ct` with `enc` of the sender MEK's
/// suite (§11.5): 1120 bytes in suite 2. The sender opens it with its
/// suite-2 MEK; a verifier given only its key and nonce splits it by its
/// length, and a suite-1 capsule still opens as before.
#[test]
fn capsules_of_either_suite_open_with_their_disclosed_key() {
    let mut rng = SeededRng::from_u64(0x5ec);
    let limits = Limits::default();
    let (mesh, mb, mid) = (MeshId([1; 32]), MailboxId([2; 16]), MessageId([3; 32]));
    let receipt = SignedObject::from_parts(
        mm_core::object::ObjectType::ReadReceipt,
        vec![0xa0; 280],
        [5; 64],
    );
    for suite in [Suite::One, Suite::Two] {
        let mek = Sk::generate(suite, &mut rng);
        let capsule =
            receipt::seal_capsule(&mut rng, &mek.public(), &mesh, &mb, &mid, &receipt).unwrap();
        assert_eq!(capsule.len(), suite.enc_len() + 512 + 16);
        let (got, key) = receipt::open_capsule(&mek, &mesh, &mb, &mid, &capsule, &limits).unwrap();
        assert_eq!(got, receipt);
        assert_eq!(
            receipt::open_capsule_with_key(&key, &capsule, &limits).unwrap(),
            receipt
        );
        // A key of the other suite does not open it.
        let other = Sk::generate(
            if suite == Suite::One {
                Suite::Two
            } else {
                Suite::One
            },
            &mut rng,
        );
        assert!(receipt::open_capsule(&other, &mesh, &mb, &mid, &capsule, &limits).is_err());
    }
}

/// The pieces suite 2 shares with suite 1 keep their suite-1 shapes: a
/// suite-2 wrap's `ct1` and `kw` have suite 1's lengths, only `enc1`
/// differs, and the lengths alone tell a wrap's suite.
#[test]
fn wrap_lengths_tell_the_suite() {
    let mut rng = SeededRng::from_u64(0x5ed);
    let (mesh, mb, mid) = (MeshId([1; 32]), MailboxId([2; 16]), MessageId([3; 32]));
    for suite in [Suite::One, Suite::Two] {
        let mek = Sk::generate(suite, &mut rng);
        let rs = wrap::recipient_seed_in(suite, &[4; 32], &mid, &Kid([5; 32]), &mb);
        let w = wrap::seal_wrap(&rs, true, &[6; 32], &mesh, &mb, &mid, &mek.public()).unwrap();
        assert_eq!(w.enc1.len(), suite.enc_len());
        assert_eq!(w.ct1.len(), wrap::CT1_LEN);
        assert_eq!(wrap::check_wrap_lengths_any(&w.enc1, &w.ct1), Ok(suite));
        assert_eq!(w.mek, mek.public().kid());
        // Deterministic, as the verifier needs.
        let again = wrap::seal_wrap(&rs, true, &[6; 32], &mesh, &mb, &mid, &mek.public()).unwrap();
        assert_eq!(w.wrap_hash(), again.wrap_hash());
        let k1 = wrap::open_k1(&mek, &mesh, &mb, &mid, &w.enc1, &w.ct1).unwrap();
        let kwk = wrap::kw_key(&mid, &mb, &k1, &w.k2, w.k3.as_deref());
        assert_eq!(*wrap::open_kw(&kwk, &mid, &mb, &w.kw).unwrap(), [6; 32]);
    }
    assert!(wrap::check_wrap_lengths_any(&[0; 33], &[0; 48]).is_err());
    assert!(wrap::check_wrap_lengths_any(&[0; 1120], &[0; 47]).is_err());
}

/// The suite-2 wraps and grants open with the independent `hpke` crate's
/// X-Wing, given the recipient's private key.
#[cfg(feature = "suite2-xcheck")]
#[test]
fn suite_2_wraps_and_grants_open_with_the_hpke_crate() {
    use hpke::aead::ChaCha20Poly1305 as Aead;
    use hpke::kdf::HkdfSha256 as Kdf;
    use hpke::kem::XWingRejectNonContrib as Kem;
    use hpke::{Deserializable, OpModeR};

    let open = |seed: &[u8; 32], sealed: &mm_core::types::Sealed, info: &[u8]| {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(seed).unwrap();
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&sealed.enc).unwrap();
        hpke::single_shot_open::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info, &sealed.ct, b"")
            .unwrap()
    };
    let mut w = World::new(0x5ee, 2, 1, ALL_TWO);
    let sm = w.compose(A, &[B], "cross-check", read_req(false));
    let sent = w.submit(A, &sm, &[B], SealOptions::default(), honest);
    let filed = w.file(&sent, B).unwrap();
    let user = &w.users[B];
    let wrap1 = mm_crypto::info::wrap1(&w.mesh, &user.mailbox, &sent.msg_id);
    let k1 = open(
        &user.mek.secret.secret_bytes(),
        &mm_core::types::Sealed {
            enc: filed.entry.enc1.clone(),
            ct: filed.entry.ct1.clone(),
        },
        &wrap1,
    );
    let rs = sent.secrets.recipient_seed_in(
        Suite::Two,
        &sent.msg_id,
        &w.nodes[user.home].id(),
        &user.mailbox,
    );
    assert_eq!(
        k1.as_slice(),
        wrap::RecipientKeys::derive(&rs, false).k1.as_slice()
    );

    let delivered = w.deliver(&filed, B, 0).unwrap();
    let g = w.release(
        B,
        0,
        &delivered,
        Which::K2,
        &filed.k2,
        delivered.delivery.oid(),
    );
    let dev = &w.users[B].devices[0];
    let pt = open(
        &dev.keys.kem.secret_bytes(),
        &mm_core::types::Sealed {
            enc: g.enc.clone(),
            ct: g.ct.clone(),
        },
        &mm_crypto::info::grant(&w.mesh, &dev.keys.kid(), &sent.msg_id, Which::K2),
    );
    assert_eq!(&pt[..32], filed.k2.as_slice());
    assert_eq!(&pt[32..], delivered.delivery.body().nonce.as_slice());
}
