//! A small deterministic mesh for end-to-end tests: nodes, users with
//! devices and mailbox keys, and every step of a message's life as the
//! sender, the origin node, the destination node and the recipient device
//! perform it. Steps can be altered to play the faulty parties of §19.3.

#![allow(dead_code)]

use std::cell::Cell;

use mm_core::MessageId;
use mm_core::cbor::Map;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, Oid};
use mm_core::object::{Body, Seq, SignedObject, Statement};
use mm_core::params::Limits;
use mm_core::types::mail::MIME_TEXT_PLAIN;
use mm_core::types::{
    AcceptReceipt, Bounce, CommittedWraps, DeliveryReceipt, DeviceCert, DisclosedCapsule,
    DisclosedWrap, Envelope, EvidenceBundle, Grant, IncomingMail, KeyBundle, Message, Part,
    ReadReceipt, ReceiptRequest, RecipientEntry, RejectCode, ReleaseReceipt, Sealed, Stamp,
    StampKind, SubmissionDest, SubmissionReceipt, UserCert, UserCertKind, UserRef, Which,
};
use mm_crypto::body;
use mm_crypto::keys::{DeviceKeys, MailboxKey};
use mm_crypto::node;
use mm_crypto::open::{self, Accepted, DeviceContext, Opened};
use mm_crypto::receipt::{self, CapsuleKey};
use mm_crypto::seal::{self, Destination, OwnMailbox, Recipient, SealOptions, SenderSecrets};
use mm_crypto::sig::{self, Signer, SigningKey, Verified};
use mm_crypto::{KemSecretKey, SecureRng, SeededRng, StaticDirectory};
use zeroize::Zeroizing;

pub const T0_MS: u64 = 1_780_000_000_000;
pub const DAY_MS: u64 = 86_400_000;

pub fn hlc(ms: u64) -> u64 {
    ms << 16
}

pub struct Node {
    pub signing: SigningKey,
    pub release: KemSecretKey,
    pub release_epoch: u64,
}

impl Node {
    pub fn id(&self) -> NodeId {
        self.signing.kid()
    }
}

pub struct Device {
    pub keys: DeviceKeys,
    pub cert: SignedObject,
    pub dseq: Cell<u64>,
}

pub struct User {
    pub local: String,
    pub mailbox: MailboxId,
    pub uik: SigningKey,
    pub home: usize,
    pub user_cert: SignedObject,
    pub devices: Vec<Device>,
    pub mek: MailboxKey,
    pub bundle: SignedObject,
    /// Further mailbox keys the devices hold (another bundle of the same
    /// epoch, an older epoch).
    pub more_meks: Vec<MailboxKey>,
}

impl User {
    /// Every mailbox private key the user's devices hold.
    pub fn held(&self) -> Vec<MailboxKey> {
        std::iter::once(self.mek.clone())
            .chain(self.more_meks.iter().cloned())
            .collect()
    }
}

pub struct World {
    pub mesh: MeshId,
    pub limits: Limits,
    pub rng: SeededRng,
    pub nodes: Vec<Node>,
    pub users: Vec<User>,
    pub dir: StaticDirectory,
    pub now: Cell<u64>,
    /// When set, every sealed list states this suite (Submission key 4,
    /// Envelope key 24) though it is sealed in suite 1: a stand-in for a
    /// sender built with another suite, for checks that never open it.
    pub list_suite: Option<u64>,
}

/// Everything one test message leaves behind.
pub struct Sent {
    pub sm: SignedObject,
    pub msg_id: MessageId,
    pub secrets: SenderSecrets,
    pub submit: SignedObject,
    /// The Envelopes the origin signed, in the order of Submission key 4.
    pub envelopes: Vec<SignedObject>,
    pub submission_receipt: SignedObject,
    pub certified: bool,
    /// The sender's Submission key 4 (its own records: key 9 and key 10).
    pub dests: Vec<SubmissionDest>,
    pub list_hashes: Vec<[u8; 32]>,
    pub envelope_hlc: u64,
    /// The destination entries the origin built its Envelopes from, as it
    /// would write them to Sent-copy key 9 (equal to `dests` unless the
    /// origin swapped a list).
    pub origin_dests: Vec<SubmissionDest>,
}

/// What the sender's device commits to in each list's `wraps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commit {
    /// The wrap hashes of the entries it seals (an honest sender, or one
    /// whose fault the destination files).
    Sealed,
    /// The wrap hashes of the honest entries, whatever it seals (the
    /// destination refuses the Envelope: Bounce 13).
    Honest,
}

/// What a destination node filed for one recipient.
pub struct Filed {
    pub entry: IncomingMail,
    pub k2: Zeroizing<[u8; 32]>,
    pub k3: Option<Zeroizing<[u8; 32]>>,
    pub envelope: SignedObject,
}

/// A recipient device's progress on one message.
#[derive(Debug)]
pub struct Delivered {
    pub accepted: Accepted,
    pub delivery: Verified<DeliveryReceipt>,
}

impl World {
    pub fn new(seed: u64, nodes: usize, users_per_node: usize) -> Self {
        let mut rng = SeededRng::from_u64(seed);
        let mesh = MeshId(rng.bytes());
        let mut w = World {
            mesh,
            limits: Limits::default(),
            nodes: vec![],
            users: vec![],
            dir: StaticDirectory::new(),
            now: Cell::new(T0_MS),
            list_suite: None,
            rng,
        };
        for i in 0..nodes {
            let n = Node {
                signing: SigningKey::generate(&mut w.rng),
                release: KemSecretKey::generate(&mut w.rng),
                release_epoch: 3,
            };
            w.dir.ally(n.signing.public_key(), 0, u64::MAX);
            w.dir.name_node(n.id(), &format!("node{i}"), 0, u64::MAX);
            w.nodes.push(n);
        }
        for home in 0..nodes {
            for i in 0..users_per_node {
                w.add_user(&format!("user{i}"), home, 1);
            }
        }
        w
    }

    pub fn tick(&self) -> u64 {
        self.now.set(self.now.get() + 1000);
        hlc(self.now.get())
    }

    pub fn sign_plain<B: Body>(&self, key: &SigningKey, body: B) -> SignedObject {
        let st = Statement::new(self.mesh, key.kid(), self.tick(), Seq::None, body);
        sig::sign(key, &st).unwrap()
    }

    pub fn sign_device<B: Body>(&self, dev: &Device, body: B) -> SignedObject {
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

    pub fn add_user(&mut self, local: &str, home: usize, devices: usize) -> usize {
        let mailbox = MailboxId(self.rng.bytes());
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
        let mek = MailboxKey::generate(&mut self.rng, 1);
        let bundle = self.sign_plain(
            &uik,
            KeyBundle {
                epoch: 1,
                suite: 1,
                mek_pk: mek.public().0.to_vec(),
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
            more_meks: vec![],
        };
        for d in 0..devices {
            let keys = DeviceKeys::generate(&mut self.rng);
            let cert = self.sign_plain(
                &user.uik,
                DeviceCert {
                    device_pk: keys.signing.public_key().to_bytes(),
                    kem_pk: keys.kem_public().0.to_vec(),
                    name: format!("device {d}"),
                    primary: d == 0,
                    not_before: T0_MS - DAY_MS,
                    not_after: T0_MS + 365 * DAY_MS,
                    mailbox,
                    suite: 1,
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

    pub fn user_ref(&self, u: usize) -> UserRef {
        let user = &self.users[u];
        UserRef {
            addr: format!("{}@node{}", user.local, user.home),
            uik: user.uik.kid(),
            mailbox: user.mailbox,
            node: self.nodes[user.home].id(),
        }
    }

    pub fn device_ctx(&self, u: usize, d: usize) -> DeviceContext {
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

    /// Signs a Message from user `from` (device 0) to `to`.
    pub fn compose(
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

    pub fn recipient(&self, u: usize) -> Recipient {
        let user = &self.users[u];
        Recipient {
            mailbox: user.mailbox,
            uik: user.uik.kid(),
            home: self.nodes[user.home].id(),
            mek: user.mek.public(),
        }
    }

    pub fn destinations(&self) -> Vec<Destination> {
        self.nodes
            .iter()
            .map(|n| Destination {
                node: n.id(),
                release_epoch: n.release_epoch,
                release_pk: n.release.public_key(),
            })
            .collect()
    }

    /// Seals and submits `sm` to `rcpts`, with `tamper` applied to each
    /// recipient entry before the lists are sealed (the honest sender
    /// passes a no-op); each list commits to what it seals. Returns what the
    /// origin node produced.
    pub fn submit(
        &mut self,
        from: usize,
        sm: &SignedObject,
        rcpts: &[usize],
        options: SealOptions,
        tamper: impl FnMut(&mut RecipientEntry),
    ) -> Sent {
        self.submit_with(from, sm, rcpts, options, tamper, Commit::Sealed, false)
    }

    /// [`World::submit`] with the sender's commitment chosen, and an origin
    /// that may swap the first sealed list for one of its own (the same
    /// entries with a junk `kw`, and a commitment over them).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_with(
        &mut self,
        from: usize,
        sm: &SignedObject,
        rcpts: &[usize],
        options: SealOptions,
        mut tamper: impl FnMut(&mut RecipientEntry),
        commit: Commit,
        origin_swaps: bool,
    ) -> Sent {
        let mesh = self.mesh;
        let limits = self.limits;
        let recipients: Vec<Recipient> = rcpts.iter().map(|&r| self.recipient(r)).collect();
        let dests = self.destinations();
        let sender = &self.users[from];
        let own = OwnMailbox {
            mailbox: sender.mailbox,
            mek: sender.mek.public(),
        };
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
        // Re-seal the lists with the tampered entries (a no-op tamper gives
        // equivalent lists).
        let msg_id = sealed.msg_id();
        let mut new_dests = Vec::new();
        let mut sealed_entries = Vec::new();
        for dest in &dests {
            let honest: Vec<RecipientEntry> = recipients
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
            if honest.is_empty() {
                continue;
            }
            let mut entries = honest.clone();
            entries.iter_mut().for_each(&mut tamper);
            match commit {
                Commit::Sealed => {
                    let lists = seal::seal_recipient_lists(
                        &mut self.rng,
                        &mesh,
                        dest,
                        &msg_id,
                        &entries,
                        &limits,
                    )
                    .unwrap();
                    for _ in &lists {
                        sealed_entries.push((dest.clone(), entries.clone()));
                    }
                    new_dests.extend(lists);
                }
                Commit::Honest => {
                    let mut d = seal::submission_dest(
                        &mut self.rng,
                        &mesh,
                        dest,
                        &msg_id,
                        &honest,
                        &limits,
                    )
                    .unwrap();
                    d.rcpts_sealed = seal::seal_recipient_list(
                        &mut self.rng,
                        &mesh,
                        dest,
                        &msg_id,
                        &entries,
                        &limits,
                    )
                    .unwrap();
                    sealed_entries.push((dest.clone(), entries.clone()));
                    new_dests.push(d);
                }
            }
        }
        if let Some(suite) = self.list_suite {
            // The stated suite's `enc` length, the real suite-1 `enc` first.
            let enc_len = mm_crypto::suite::enc_len_of(suite).unwrap();
            for d in &mut new_dests {
                d.suite = suite;
                d.rcpts_sealed.enc.resize(enc_len, 0);
            }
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
        let mm_core::types::SubmissionDests::Inline(sd) = &submission.dests else {
            unreachable!()
        };
        node::check_submission(&submission, &submit_body, sd, &limits).unwrap();
        let mut built = sd.clone();
        if origin_swaps {
            let (dest, entries) = &sealed_entries[0];
            let mut swapped = entries.clone();
            for e in &mut swapped {
                e.kw = [0x55; 48];
            }
            built[0] =
                seal::submission_dest(&mut self.rng, &mesh, dest, &msg_id, &swapped, &limits)
                    .unwrap();
            // The swapped list states the message's suite too, as the
            // sender's lists do above.
            if let Some(suite) = self.list_suite {
                let enc_len = mm_crypto::suite::enc_len_of(suite).unwrap();
                built[0].suite = suite;
                built[0].rcpts_sealed.enc.resize(enc_len, 0);
            }
        }
        let envelope_hlc = self.tick();
        let envs = node::envelopes(
            &submit_body,
            &submission.body_salt,
            &submission.key_commit,
            &submission.sealed_body,
            &built,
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
            sm: sm.clone(),
            msg_id,
            secrets: sealed.secrets,
            submit,
            envelopes,
            submission_receipt,
            certified: options.certified,
            dests: sd.clone(),
            list_hashes,
            envelope_hlc,
            origin_dests: built,
        }
    }

    /// The sender's device rebuilds the Envelope bodies from its Submission
    /// and the SubmissionReceipt (§11.3).
    pub fn rebuild(&self, sent: &Sent) -> Result<Vec<Vec<u8>>, mm_crypto::CryptoError> {
        let e = sent.envelopes[0].parse::<Envelope>(&self.limits).unwrap();
        let sr = sent
            .submission_receipt
            .parse::<SubmissionReceipt>(&self.limits)
            .unwrap();
        let submit = sent
            .submit
            .parse::<mm_core::types::Submit>(&self.limits)
            .unwrap();
        seal::rebuild_envelopes(
            &self.mesh,
            &submit.body,
            &sr.header.signer,
            sr.body.envelope_hlc,
            &e.body.body_salt,
            &e.body.key_commit,
            &e.body.body,
            &sent.dests,
            &[],
            &sr.body.eids,
        )
    }

    /// The destination node files every entry of every Envelope addressed
    /// to it; returns the filing for user `u`.
    pub fn file(&self, sent: &Sent, u: usize) -> Filed {
        match self.file_with(sent, u, |_| {}) {
            Ok(f) => f,
            Err(b) => panic!("the destination bounced the Envelope: {b:?}"),
        }
    }

    /// Filing with `node_tamper` applied to the user's entry after the
    /// commitment check (a node that alters what it files). The Envelope's
    /// Bounce when its list fails the check (§11.4 step 2).
    pub fn file_with(
        &self,
        sent: &Sent,
        u: usize,
        mut node_tamper: impl FnMut(&mut RecipientEntry),
    ) -> Result<Filed, SignedObject> {
        let user = &self.users[u];
        let n = &self.nodes[user.home];
        for env_obj in &sent.envelopes {
            let env = sig::verify::<Envelope>(
                env_obj,
                &self
                    .nodes
                    .iter()
                    .find(|x| x.id() == env_obj.header(&self.limits).unwrap().signer)
                    .unwrap()
                    .signing
                    .public_key(),
                &self.mesh,
                &self.limits,
            )
            .unwrap();
            let e = env.body();
            if e.dest != n.id() {
                continue;
            }
            let mut rcpts_sealed = e.rcpts_sealed.clone();
            if self.list_suite.is_some() {
                rcpts_sealed.enc.truncate(32);
            }
            let entries = node::open_recipient_list(
                &n.release,
                &self.mesh,
                &n.id(),
                &e.msg_id,
                e.release_epoch,
                &rcpts_sealed,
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
            let mut entry = entry.clone();
            node_tamper(&mut entry);
            let filing = node::file_entry(&entry).unwrap();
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

    /// Device check 1 and the DeliveryReceipt.
    pub fn deliver(&mut self, filed: &Filed, u: usize, d: usize) -> Result<Delivered, RejectCode> {
        let ctx = self.device_ctx(u, d);
        let accepted = open::check_entry(&ctx, &filed.entry, &self.users[u].held())?;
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

    /// The home node's release of `key` (the escrowed one, unless a faulty
    /// node passes another) against `predecessor`.
    pub fn release(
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
        self.grant_from(u, d, delivered, which, r.grant, predecessor, &n.signing)
    }

    /// A DeviceCert of user `u`, verified under its UIK.
    pub fn verified_cert(&self, u: usize, cert: &SignedObject) -> Verified<DeviceCert> {
        sig::verify::<DeviceCert>(
            cert,
            &self.users[u].uik.public_key(),
            &self.mesh,
            &self.limits,
        )
        .unwrap()
    }

    /// A Grant around any sealed grant, with a ReleaseReceipt for its hash
    /// that carries the device's current certificate.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_from(
        &self,
        u: usize,
        d: usize,
        delivered: &Delivered,
        which: Which,
        sealed: Sealed,
        predecessor: Oid,
        signer: &SigningKey,
    ) -> Grant {
        let cert = self.users[u].devices[d].cert.clone();
        self.grant_from_cert(u, d, delivered, which, sealed, predecessor, signer, cert)
    }

    /// A Grant around any sealed grant, with a ReleaseReceipt for its hash
    /// that carries `cert` (key 23).
    #[allow(clippy::too_many_arguments)]
    pub fn grant_from_cert(
        &self,
        u: usize,
        d: usize,
        delivered: &Delivered,
        which: Which,
        sealed: Sealed,
        predecessor: Oid,
        signer: &SigningKey,
        cert: SignedObject,
    ) -> Grant {
        let dev = &self.users[u].devices[d];
        let release = node::Release {
            grant_hash: mm_crypto::grant::grant_hash(&sealed),
            grant: sealed,
            cert,
        };
        let rr: ReleaseReceipt = node::release_receipt(
            predecessor,
            delivered.delivery.body(),
            dev.keys.kid(),
            which,
            &release,
        );
        Grant {
            msg_id: delivered.delivery.body().msg_id,
            mailbox: self.users[u].mailbox,
            which,
            enc: release.grant.enc.clone(),
            ct: release.grant.ct.clone(),
            release: self.sign_plain(signer, rr),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_grant(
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
            &[open::OwnKem {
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

    pub fn open_mail(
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

    /// Who the device shows as the sender of a message it rejected.
    pub fn rejected_sender(
        &self,
        filed: &Filed,
        u: usize,
        d: usize,
        delivered: &Delivered,
        k2: &[u8; 32],
    ) -> Option<mm_crypto::trust::SenderInfo> {
        let ctx = self.device_ctx(u, d);
        open::rejected_sender(&ctx, &filed.entry, &delivered.accepted, k2, None, &self.dir)
    }

    /// A signed status-3 rejection embedding nothing, and the home node's
    /// Stamp of it.
    pub fn reject(
        &self,
        filed: &Filed,
        u: usize,
        d: usize,
        delivery: Option<Oid>,
        code: u64,
    ) -> (SignedObject, SignedObject) {
        self.reject_with(filed, u, d, delivery, code, vec![])
    }

    /// A signed status-3 rejection embedding `releases` (key 22, after
    /// delivery), and the home node's Stamp of it.
    pub fn reject_with(
        &self,
        filed: &Filed,
        u: usize,
        d: usize,
        delivery: Option<Oid>,
        code: u64,
        releases: Vec<SignedObject>,
    ) -> (SignedObject, SignedObject) {
        let user = &self.users[u];
        let rr = ReadReceipt {
            msg_id: filed
                .entry
                .accept
                .parse::<AcceptReceipt>(&self.limits)
                .unwrap()
                .body
                .msg_id,
            message: None,
            delivery,
            status: mm_core::types::ReadStatus::Rejected,
            reason: Some(code),
            accept: Some(filed.entry.accept.oid()),
            releases: delivery.is_some().then_some(releases),
        };
        let obj = self.sign_device(&user.devices[d], rr);
        let stamp = self.sign_plain(
            &self.nodes[user.home].signing,
            Stamp {
                digest: receipt::digest(&obj.to_bytes()),
                msg_id: Some(
                    filed
                        .entry
                        .accept
                        .parse::<AcceptReceipt>(&self.limits)
                        .unwrap()
                        .body
                        .msg_id,
                ),
                mailbox: user.mailbox,
                kind: StampKind::Receipt,
            },
        );
        (obj, stamp)
    }

    /// A status-1 receipt sealed to the sender, its Stamp, and what the
    /// sender keeps after opening it.
    pub fn read_receipt(
        &mut self,
        sent: &Sent,
        from: usize,
        u: usize,
        d: usize,
        delivered: &Delivered,
        opened: &Opened,
    ) -> (SignedObject, DisclosedCapsule, SignedObject) {
        let body = receipt::displayed(sent.msg_id, opened.message_oid(), delivered.delivery.oid());
        let obj = self.sign_device(&self.users[u].devices[d], body);
        let sender = &self.users[from];
        let capsule = receipt::seal_capsule(
            &mut self.rng,
            &sender.mek.public(),
            &self.mesh,
            &sender.mailbox,
            &sent.msg_id,
            &obj,
        )
        .unwrap();
        let user = &self.users[u];
        let stamp = self.sign_plain(
            &self.nodes[user.home].signing,
            Stamp {
                digest: receipt::digest(&capsule),
                msg_id: Some(sent.msg_id),
                mailbox: user.mailbox,
                kind: StampKind::Receipt,
            },
        );
        let sender = &self.users[from];
        let (got, key): (SignedObject, CapsuleKey) = receipt::open_capsule(
            &sender.mek.secret,
            &self.mesh,
            &sender.mailbox,
            &sent.msg_id,
            &capsule,
            &self.limits,
        )
        .unwrap();
        assert_eq!(got, obj);
        let disclosed = DisclosedCapsule {
            digest: receipt::digest(&capsule),
            capsule,
            key: key.key,
            nonce: key.nonce,
        };
        (obj, disclosed, stamp)
    }

    /// An evidence file for `sent`, as user `from`'s client exports it,
    /// disclosing the CEK and the wrap secrets of `rcpts`.
    pub fn evidence(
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
                rs: *sent.secrets.recipient_seed(&sent.msg_id, &u.mailbox),
                key_bundle: u.bundle.oid(),
            });
        }
        let mut all = vec![sent.submit.clone(), sent.submission_receipt.clone()];
        all.extend(statements);
        EvidenceBundle {
            statements: all,
            certificates,
            revocations: vec![],
            // The Envelope bodies the sender's device rebuilt (the same
            // bytes the origin signed, unless it swapped one).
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

    pub fn body_of(&self, sent: &Sent) -> body::SealedBody {
        let e = sent.envelopes[0]
            .parse::<Envelope>(&self.limits)
            .unwrap()
            .body;
        body::SealedBody {
            body_salt: e.body_salt,
            key_commit: e.key_commit,
            sealed_body: e.body,
            msg_id: e.msg_id,
        }
    }
}

pub fn kid_of(dev: &Device) -> Kid {
    dev.keys.kid()
}
