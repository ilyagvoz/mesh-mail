//! The desktop app's logic, driven headlessly: every test runs the real
//! client core against the in-memory test server, with sync inline.

use mm_client::testing::{FakeNode, ManualClock, Op, SeededRng, TestCrypto, unique};
use mm_client::{
    Certified, Client, ClientParts, Connectivity, DeliveryState, Draft, MemoryVault, Params,
};
use mm_desktop::{App, Message, SyncMode, View};

use iced::widget::text_editor;
use iced_test::simulator;

const ME: &str = "me@home";

struct Rig {
    node: FakeNode,
    clock: ManualClock,
    dir: std::path::PathBuf,
}

impl Rig {
    fn new() -> Self {
        let node = FakeNode::new();
        node.add_user(ME);
        for peer in ["ada@north", "ben@south"] {
            node.add_user(peer);
            node.simulate_devices(peer);
        }
        let dir =
            std::env::temp_dir().join(format!("mm-desktop-ui-{}-{}", std::process::id(), unique()));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            node,
            clock: ManualClock::new(1_800_000_000_000),
            dir,
        }
    }

    fn client(&self, vault: &MemoryVault) -> Client {
        let parts = ClientParts {
            node: Box::new(self.node.link(ME)),
            crypto: Box::new(TestCrypto::new(
                ME,
                Box::new(self.clock.clone()),
                Box::new(SeededRng::new(4)),
            )),
            clock: Box::new(self.clock.clone()),
            rng: Box::new(SeededRng::new(5)),
            params: Params::default(),
        };
        Client::open(&self.dir.join("mailbox.db"), ME, vault, parts).unwrap()
    }

    fn app(&self, vault: &MemoryVault) -> App {
        App::new(self.client(vault), SyncMode::Inline, None)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn type_body(app: &mut App, body: &str) {
    for c in body.chars() {
        let _ = app.update(Message::ComposeBody(text_editor::Action::Edit(
            text_editor::Edit::Insert(c),
        )));
    }
}

fn compose(app: &mut App, to: &str, subject: &str, body: &str) {
    let _ = app.update(Message::NewMessage);
    let _ = app.update(Message::ComposeTo(to.into()));
    let _ = app.update(Message::ComposeSubject(subject.into()));
    type_body(app, body);
}

#[test]
fn offline_compose_search_then_send_when_back() {
    let rig = Rig::new();
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    rig.node.set_reachable(false);
    let _ = app.update(Message::SyncNow);
    assert!(!app.connectivity().is_online());
    assert_eq!(app.link_label(), "Offline");

    compose(
        &mut app,
        "ada@north",
        "Ferry times",
        "Is the 16:30 still running?",
    );
    let _ = app.update(Message::Send);
    assert!(app.compose().is_none());
    assert_eq!(app.view_shown(), View::Outbox);
    assert!(
        app.status().contains("outbox") || app.status().starts_with("Offline"),
        "{}",
        app.status()
    );
    assert_eq!(app.list().len(), 1);
    assert_eq!(app.counts().1, 1);
    let detail = app.detail().unwrap();
    assert_eq!(detail.subject, "Ferry times");
    assert_eq!(detail.body, "Is the 16:30 still running?");

    let _ = app.update(Message::SearchChanged("ferry".into()));
    assert_eq!(app.list().len(), 1);
    let _ = app.update(Message::SearchChanged("bridge".into()));
    assert!(app.list().is_empty());
    let _ = app.update(Message::ClearSearch);

    rig.node.set_reachable(true);
    let _ = app.update(Message::SyncNow);
    assert_eq!(app.link_label(), "Online");
    assert_eq!(app.counts().1, 0);
    let _ = app.update(Message::ShowView(View::Sent));
    assert_eq!(app.list().len(), 1);
    // Ada's simulated device signed for it.
    let _ = app.update(Message::SyncNow);
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    let detail = app.detail().unwrap();
    assert_eq!(detail.recipients[0].state, DeliveryState::Delivered(1));
}

#[test]
fn reading_marks_seen_and_queues_a_read_receipt() {
    let rig = Rig::new();
    rig.node
        .deliver_from("ben@south", &[ME], "Schedule", "Confirm please.", true);
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    assert_eq!(app.counts().0, 1);
    let id = app.list()[0].id;
    rig.node.set_reachable(false);
    let _ = app.update(Message::Select(id));
    let d = app.detail().unwrap();
    assert_eq!(d.body, "Confirm please.");
    assert!(d.read_receipt_sent);
    assert_eq!(app.counts().0, 0);
    rig.node.set_reachable(true);
    rig.clock.advance_ms(3_600_000);
    let _ = app.update(Message::Tick);
    assert_eq!(rig.node.calls(mm_client::testing::Op::SendReceipt), 1);
}

/// A message selected while its long text is still on its way is read
/// once the text is here and it opens on screen, not before.
#[test]
fn a_message_shown_before_its_text_arrives_is_read_once_it_opens() {
    let rig = Rig::new();
    rig.node.add_user("cat@east");
    let sender_vault = MemoryVault::default();
    let mut cat = Client::open(
        &rig.dir.join("cat.db"),
        "cat@east",
        &sender_vault,
        ClientParts {
            node: Box::new(rig.node.link("cat@east")),
            crypto: Box::new(TestCrypto::new(
                "cat@east",
                Box::new(rig.clock.clone()),
                Box::new(SeededRng::new(6)),
            )),
            clock: Box::new(rig.clock.clone()),
            rng: Box::new(SeededRng::new(7)),
            params: Params::default(),
        },
    )
    .unwrap();
    let body = "a line of the long report.\n".repeat(800);
    cat.send(&Draft {
        to: ME.into(),
        subject: "Report".into(),
        body: body.clone(),
        read_receipt: true,
        ..Draft::default()
    })
    .unwrap();
    for _ in 0..5 {
        let _ = cat.sync_now();
    }

    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    // Its first piece, then the link drops: the text is not here yet.
    rig.node.cut_after_pieces(1);
    let _ = app.update(Message::SyncNow);
    let id = app.list()[0].id;
    // Selected while shut: not read yet.
    let _ = app.update(Message::Select(id));
    let d = app.detail().unwrap();
    assert!(d.locked_reason.is_some(), "{d:?}");
    assert!(!d.read_receipt_sent);
    // The next sync fetches the rest, and the message opens on screen.
    rig.clock.advance_ms(60_000);
    let _ = app.update(Message::SyncNow);
    let d = app.detail().unwrap();
    assert!(d.locked_reason.is_none(), "{d:?}");
    assert_eq!(d.body, body);
    assert!(d.read_receipt_sent, "read once shown open");
    assert_eq!(app.counts().0, 0);
}

/// A message whose text arrives while a new message is being written in
/// the reader's place is not read then: it is read once the reader shows
/// it again.
#[test]
fn a_message_that_opens_behind_the_compose_form_is_read_only_when_shown() {
    let rig = Rig::new();
    rig.node.add_user("cat@east");
    let sender_vault = MemoryVault::default();
    let mut cat = Client::open(
        &rig.dir.join("cat.db"),
        "cat@east",
        &sender_vault,
        ClientParts {
            node: Box::new(rig.node.link("cat@east")),
            crypto: Box::new(TestCrypto::new(
                "cat@east",
                Box::new(rig.clock.clone()),
                Box::new(SeededRng::new(6)),
            )),
            clock: Box::new(rig.clock.clone()),
            rng: Box::new(SeededRng::new(7)),
            params: Params::default(),
        },
    )
    .unwrap();
    let body = "a line of the long report.\n".repeat(800);
    cat.send(&Draft {
        to: ME.into(),
        subject: "Report".into(),
        body: body.clone(),
        read_receipt: true,
        ..Draft::default()
    })
    .unwrap();
    for _ in 0..5 {
        let _ = cat.sync_now();
    }

    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    rig.node.cut_after_pieces(1);
    let _ = app.update(Message::SyncNow);
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    assert!(app.detail().unwrap().locked_reason.is_some());
    // The user turns to write a new message: the reader is hidden.
    let _ = app.update(Message::NewMessage);
    rig.clock.advance_ms(60_000);
    let _ = app.update(Message::SyncNow);
    let d = app.detail().unwrap();
    assert!(app.compose().is_some());
    assert!(d.locked_reason.is_none(), "{d:?}");
    assert!(!d.read_receipt_sent, "not read while hidden");
    assert_eq!(app.counts().0, 1);
    // Back to the reader: the message is shown, and read then.
    let _ = app.update(Message::CloseCompose);
    let d = app.detail().unwrap();
    assert!(app.compose().is_none());
    assert_eq!(d.body, body);
    assert!(d.read_receipt_sent);
    assert_eq!(app.counts().0, 0);
}

#[test]
fn a_message_clicked_while_writing_is_read_only_once_shown() {
    let rig = Rig::new();
    rig.node.add_user("cat@east");
    let sender_vault = MemoryVault::default();
    let mut cat = Client::open(
        &rig.dir.join("cat.db"),
        "cat@east",
        &sender_vault,
        ClientParts {
            node: Box::new(rig.node.link("cat@east")),
            crypto: Box::new(TestCrypto::new(
                "cat@east",
                Box::new(rig.clock.clone()),
                Box::new(SeededRng::new(6)),
            )),
            clock: Box::new(rig.clock.clone()),
            rng: Box::new(SeededRng::new(7)),
            params: Params::default(),
        },
    )
    .unwrap();
    cat.send(&Draft {
        to: ME.into(),
        subject: "Lunch?".into(),
        body: "At one.".into(),
        read_receipt: true,
        ..Draft::default()
    })
    .unwrap();
    for _ in 0..5 {
        let _ = cat.sync_now();
    }

    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    let id = app.list()[0].id;
    // Writing a message: the compose form stands where the reader was.
    let _ = app.update(Message::NewMessage);
    // A click on the list selects the message; it is not on screen.
    let _ = app.update(Message::Select(id));
    let _ = app.update(Message::SyncNow);
    assert!(app.compose().is_some());
    let d = app.detail().unwrap();
    assert!(!d.read_receipt_sent, "not read while the form hides it");
    assert_eq!(app.counts().0, 1);
    // The form closes: the message is shown, and read then.
    let _ = app.update(Message::CloseCompose);
    let d = app.detail().unwrap();
    assert_eq!(d.body, "At one.");
    assert!(d.read_receipt_sent);
    assert_eq!(app.counts().0, 0);
}

#[test]
fn reply_drafts_and_validation() {
    let rig = Rig::new();
    rig.node
        .deliver_from("ada@north", &[ME], "Seeds", "Barley arrived.", false);
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    let _ = app.update(Message::Select(app.list()[0].id));
    let _ = app.update(Message::Reply);
    let c = app.compose().unwrap();
    assert_eq!(c.to, "ada@north");
    assert_eq!(c.subject, "Re: Seeds");
    assert!(c.body.text().contains("> Barley arrived."));
    assert!(c.in_reply_to.is_some());

    // A bad address is refused in the form, and nothing is queued.
    let _ = app.update(Message::ComposeTo("not an address".into()));
    let _ = app.update(Message::Send);
    let error = app.compose().unwrap().error.clone().unwrap();
    assert!(error.contains("name@server"), "{error}");

    // Saved as a draft, closed, reopened from Drafts.
    let _ = app.update(Message::ComposeTo("ada@north".into()));
    let _ = app.update(Message::SaveDraft);
    let _ = app.update(Message::CloseCompose);
    let _ = app.update(Message::ShowView(View::Drafts));
    assert_eq!(app.drafts().len(), 1);
    let id = app.drafts()[0].id.unwrap();
    let _ = app.update(Message::OpenDraft(id));
    assert_eq!(app.compose().unwrap().subject, "Re: Seeds");
    let _ = app.update(Message::Send);
    assert!(app.drafts().is_empty(), "sending removes the draft");
}

#[test]
fn work_offline_switch_stops_and_resumes_sync() {
    let rig = Rig::new();
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SetWorkOffline(true));
    assert_eq!(app.connectivity(), &Connectivity::WorkingOffline);
    compose(&mut app, "ben@south", "Later", "When you can.");
    let _ = app.update(Message::Send);
    let _ = app.update(Message::Tick);
    assert_eq!(rig.node.calls(mm_client::testing::Op::Submit), 0);
    let _ = app.update(Message::SetWorkOffline(false));
    assert_eq!(rig.node.calls(mm_client::testing::Op::Submit), 1);
    assert_eq!(app.counts().1, 0);
}

#[test]
fn a_restart_shows_the_same_mailbox() {
    let rig = Rig::new();
    rig.node.deliver_from(
        "ada@north",
        &[ME],
        "Kept",
        "Still here after a restart.",
        false,
    );
    let vault = MemoryVault::default();
    {
        let mut app = rig.app(&vault);
        let _ = app.update(Message::SyncNow);
        rig.node.set_reachable(false);
        compose(&mut app, "ben@south", "Queued", "before quitting");
        let _ = app.update(Message::Send);
    }
    let mut app = rig.app(&vault);
    assert_eq!(app.list().len(), 1);
    assert_eq!(app.list()[0].subject, "Kept");
    let _ = app.update(Message::ShowView(View::Outbox));
    assert_eq!(app.list()[0].subject, "Queued");
}

#[test]
fn the_view_renders_and_its_buttons_send_messages() {
    let rig = Rig::new();
    rig.node.deliver_from(
        "ada@north",
        &[ME],
        "Welcome",
        "Hello from the north.",
        false,
    );
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);

    let mut ui = simulator(app.view());
    assert!(ui.find("Online").is_ok());
    assert!(ui.find("Welcome").is_ok());
    let _ = ui.click("Compose").unwrap();
    let _ = ui.click("Outbox").unwrap();
    let messages: Vec<Message> = ui.into_messages().collect();
    assert!(matches!(messages[0], Message::NewMessage));
    assert!(matches!(messages[1], Message::ShowView(View::Outbox)));

    let _ = app.update(Message::Select(app.list()[0].id));
    let mut ui = simulator(app.view());
    assert!(ui.find("Sender's signature verified").is_ok());
    assert!(ui.find("Hello from the north.").is_ok());
}

/// A certified message (design §11.5): the reader says it waits and offers
/// the open; looking at it signs nothing. The user opens it while working
/// offline: the receipt is signed and kept, and the message opens, and its
/// read receipt goes, once the app is back online.
#[test]
fn a_certified_message_opens_with_its_button() {
    let rig = Rig::new();
    rig.node
        .deliver_certified_from("ada@north", &[ME], "Lease", "The terms, signed for.");
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    let id = app.list()[0].id;
    assert_eq!(app.list()[0].certified, Some(Certified::Waiting));
    let _ = app.update(Message::Select(id));
    assert_eq!(app.detail().unwrap().certified, Some(Certified::Waiting));
    let mut ui = simulator(app.view());
    assert!(ui.find("(certified message)").is_ok());
    assert!(ui.find("Open and sign a receipt").is_ok());
    let _ = ui.click("Open and sign a receipt").unwrap();
    let messages: Vec<Message> = ui.into_messages().collect();
    assert!(matches!(messages[0], Message::OpenCertified(m) if m == id));
    let _ = app.update(Message::SyncNow);
    assert_eq!(rig.node.calls(Op::OpenRelease), 0);

    let _ = app.update(Message::SetWorkOffline(true));
    let _ = app.update(Message::OpenCertified(id));
    let d = app.detail().unwrap();
    assert_eq!(d.certified, Some(Certified::Opening));
    assert!(d.body.is_empty());
    assert!(
        app.status().starts_with("Your receipt is signed"),
        "{}",
        app.status()
    );

    let _ = app.update(Message::SetWorkOffline(false));
    let d = app.detail().unwrap();
    assert_eq!(d.body, "The terms, signed for.");
    assert!(d.read_receipt_sent, "shown, but no read receipt");
    assert_eq!(rig.node.open_requests().len(), 1);
    let mut ui = simulator(app.view());
    assert!(ui.find("The terms, signed for.").is_ok());
}

/// A certified message whose key arrives while the compose form covers
/// the reader is not shown yet, so its status-1 receipt waits until it is.
#[test]
fn a_certified_message_is_signed_as_read_only_once_on_screen() {
    let rig = Rig::new();
    rig.node
        .deliver_certified_from("ada@north", &[ME], "Lease", "The terms.");
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    let _ = app.update(Message::SetWorkOffline(true));
    let _ = app.update(Message::OpenCertified(id));
    let _ = app.update(Message::NewMessage);
    let _ = app.update(Message::SetWorkOffline(false));
    let d = app.detail().unwrap();
    assert_eq!(d.certified, Some(Certified::Opened));
    assert!(
        !d.read_receipt_sent,
        "signed as read behind the compose form"
    );
    let _ = app.update(Message::CloseCompose);
    assert!(app.detail().unwrap().read_receipt_sent);
}

/// Renders the main screens to PNG files under `target/screenshots`, for
/// the pull request and for a look without a display.
#[test]
fn screenshots() {
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/screenshots");
    std::fs::create_dir_all(&out).unwrap();
    let rig = Rig::new();
    rig.node.deliver_from(
        "ada@north",
        &[ME],
        "Welcome to Mesh Mail",
        "Everything here works with no network.\n\nRead, write and search while offline: new mail waits in the Outbox and goes out when your server is reachable again.",
        false,
    );
    rig.node.deliver_from(
        "ben@south",
        &[ME],
        "River crossing schedule",
        "The ferry runs at 07:00 and 16:30 until the bridge reopens.",
        true,
    );
    rig.node.deliver_from(
        "ada@north",
        &[ME, "ben@south"],
        "Seed order",
        "Barley, rye and two sacks of field beans.",
        false,
    );
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    compose(
        &mut app,
        "ben@south",
        "Re: River crossing schedule",
        "Got it, thanks. I will take the 16:30.",
    );
    let _ = app.update(Message::ComposeReadReceipt(true));
    let _ = app.update(Message::Send);
    let _ = app.update(Message::SyncNow);
    let _ = app.update(Message::ShowView(View::Inbox));
    let id = app
        .list()
        .iter()
        .find(|m| m.subject.starts_with("River"))
        .unwrap()
        .id;
    let _ = app.update(Message::Select(id));
    shot(&app, &out.join("inbox-reader.png"));

    let _ = app.update(Message::ShowView(View::Sent));
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    shot(&app, &out.join("sent-receipts.png"));

    rig.node.set_reachable(false);
    let _ = app.update(Message::SyncNow);
    compose(
        &mut app,
        "ada@north",
        "Ferry times",
        "Is the 16:30 still running on Sunday?",
    );
    let _ = app.update(Message::Send);
    shot(&app, &out.join("offline-outbox.png"));

    let _ = app.update(Message::ShowView(View::Sent));
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    let _ = app.update(Message::NewMessage);
    let _ = app.update(Message::ComposeTo("ben@south".into()));
    let _ = app.update(Message::ComposeSubject("Search works offline too".into()));
    type_body(&mut app, "Try typing in the search box while offline.");
    let _ = app.update(Message::SearchChanged("ferry".into()));
    shot(&app, &out.join("search-compose.png"));
}

fn shot(app: &App, path: &std::path::Path) {
    // The renderer's name is appended to the file name (`-tiny-skia`);
    // remove the previous image so this run writes a fresh one.
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    for entry in std::fs::read_dir(path.parent().unwrap()).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with(&stem) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    let mut ui = iced_test::Simulator::with_size(Default::default(), (1180.0, 740.0), app.view());
    let snapshot = ui.snapshot(&iced::Theme::Light).unwrap();
    // `matches_image` writes the file when none exists.
    assert!(snapshot.matches_image(path).unwrap());
}

#[test]
fn an_unfinished_message_is_kept_when_another_is_started() {
    let rig = Rig::new();
    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    compose(&mut app, "ada@north", "Half written", "I was saying");
    let _ = app.update(Message::NewMessage);
    assert_eq!(app.compose().map(|c| c.subject.as_str()), Some(""));
    assert_eq!(app.drafts().len(), 1);
    assert_eq!(app.drafts()[0].subject, "Half written");
    assert!(app.status().contains("saved in Drafts"), "{}", app.status());
    // An empty compose window is simply closed, not kept.
    let _ = app.update(Message::NewMessage);
    assert_eq!(app.drafts().len(), 1);
}

#[test]
fn the_window_and_the_sync_pass_use_separate_connections() {
    let rig = Rig::new();
    rig.node.deliver_from(
        "ben@south",
        &[ME],
        "Hello",
        "via the sync connection",
        false,
    );
    let vault = MemoryVault::default();
    let mut app = App::with_sync_client(
        rig.client(&vault),
        rig.client(&vault),
        SyncMode::Inline,
        None,
    );
    assert!(app.list().is_empty());
    let _ = app.update(Message::SyncNow);
    assert_eq!(app.list().len(), 1, "the window sees what the sync wrote");
    assert!(app.connectivity().is_online());
    compose(&mut app, "ben@south", "Re: Hello", "got it");
    let _ = app.update(Message::Send);
    assert_eq!(rig.node.calls(mm_client::testing::Op::Submit), 1);
    let _ = app.update(Message::ShowView(View::Sent));
    assert_eq!(app.list().len(), 1);
}
