//! The desktop app's logic, driven headlessly: every test runs the real
//! client core against the in-memory test server, with sync inline.

use mm_client::testing::{FakeNode, ManualClock, Op, SeededRng, TestCrypto, unique};
use mm_client::{
    Certified, Client, ClientParts, Connectivity, DeliveryState, Draft, MemoryVault, Params,
};
use mm_desktop::picker::{FilePicker, Pick};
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

/// Stands in for the system's file dialogs: answers them from a script, and
/// counts how often each opened and with what file name.
#[derive(Clone, Default)]
struct ScriptedPicker(std::sync::Arc<std::sync::Mutex<Script>>);

#[derive(Default)]
struct Script {
    open: std::collections::VecDeque<Vec<std::path::PathBuf>>,
    save: std::collections::VecDeque<Option<std::path::PathBuf>>,
    opened: usize,
    save_names: Vec<String>,
}

impl ScriptedPicker {
    fn script(&self) -> std::sync::MutexGuard<'_, Script> {
        self.0.lock().unwrap()
    }
    fn will_open(&self, paths: &[&std::path::Path]) {
        let paths = paths.iter().map(|p| p.to_path_buf()).collect();
        self.script().open.push_back(paths);
    }
    fn will_save(&self, path: Option<&std::path::Path>) {
        self.script()
            .save
            .push_back(path.map(std::path::Path::to_path_buf));
    }
}

impl FilePicker for ScriptedPicker {
    fn open_files(&self) -> Pick<Vec<std::path::PathBuf>> {
        let mut s = self.script();
        s.opened += 1;
        let answer = s.open.pop_front().expect("an answer for the open dialog");
        Box::pin(async move { answer })
    }
    fn save_file(&self, name: &str) -> Pick<Option<std::path::PathBuf>> {
        let mut s = self.script();
        s.save_names.push(name.to_owned());
        let answer = s.save.pop_front().expect("an answer for the save dialog");
        Box::pin(async move { answer })
    }
}

/// A file dialog that fails as it opens.
struct Failing;

impl FilePicker for Failing {
    fn open_files(&self) -> Pick<Vec<std::path::PathBuf>> {
        Box::pin(async { panic!("no dialog") })
    }
    fn save_file(&self, _: &str) -> Pick<Option<std::path::PathBuf>> {
        Box::pin(async { panic!("no dialog") })
    }
}

fn names(app: &App) -> Vec<String> {
    app.compose()
        .unwrap()
        .attachments
        .iter()
        .map(|a| a.name.clone())
        .collect()
}

/// Files below the rig's folder, bar the mailbox's own.
fn files_in(dir: &std::path::Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

#[test]
fn files_chosen_in_the_dialog_are_attached_sent_and_saved_where_chosen() {
    let rig = Rig::new();
    let vault = MemoryVault::default();
    let picker = ScriptedPicker::default();
    let mut app = rig.app(&vault).with_picker(picker.clone());
    let src = rig.dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let notes = src.join("notes.txt");
    let plan = src.join("harbour plan.pdf");
    let typed = src.join("typed.csv");
    std::fs::write(&notes, b"low tide at 06:10").unwrap();
    std::fs::write(&plan, vec![7u8; 30_000]).unwrap();
    std::fs::write(&typed, b"a,b\n1,2\n").unwrap();

    compose(&mut app, "ada@north", "Plans", "The plans are attached.");
    // Two files and one that is gone by the time it is read: the two are
    // added, and the third is named in the error.
    picker.will_open(&[&notes, &plan, &src.join("gone.bin")]);
    let _ = app.update(Message::ChooseAttachments);
    assert!(!app.picking());
    assert_eq!(names(&app), ["notes.txt", "harbour plan.pdf"]);
    assert_eq!(
        app.compose().unwrap().attachments[1].mime,
        "application/pdf"
    );
    let error = app.compose().unwrap().error.clone().unwrap();
    assert!(error.contains("gone.bin"), "{error}");
    assert!(!error.contains("notes.txt"), "{error}");

    // A cancelled dialog (or none that could open) adds nothing, and names
    // the other way to attach.
    picker.will_open(&[]);
    let _ = app.update(Message::ChooseAttachments);
    assert_eq!(names(&app).len(), 2);
    assert!(
        app.status().contains("type the file's path"),
        "{}",
        app.status()
    );

    // Typing a path still works, beside the dialog.
    let _ = app.update(Message::ComposeAttachPath(typed.display().to_string()));
    let _ = app.update(Message::AttachFile);
    assert_eq!(names(&app), ["notes.txt", "harbour plan.pdf", "typed.csv"]);
    assert_eq!(app.compose().unwrap().attach_path, "");
    assert_eq!(picker.script().opened, 2);

    let _ = app.update(Message::Send);
    let _ = app.update(Message::SyncNow);
    let _ = app.update(Message::ShowView(View::Sent));
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    let shown: Vec<_> = app
        .detail()
        .unwrap()
        .attachments
        .iter()
        .map(|a| (a.index, a.name.clone()))
        .collect();
    assert_eq!(shown.len(), 3, "{shown:?}");
    let plan_index = shown
        .iter()
        .find(|(_, n)| n == "harbour plan.pdf")
        .unwrap()
        .0;

    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/screenshots");
    std::fs::create_dir_all(&out).unwrap();
    shot(&app, &out.join("reader-attachments.png"));

    // The reader offers "Save as…" for each file.
    let mut ui = simulator(app.view());
    let _ = ui.click("Save as…").unwrap();
    assert!(
        ui.into_messages()
            .any(|m| matches!(m, Message::SaveAttachmentAs(..)))
    );

    // Saved where the dialog says, under the name it was offered.
    let out = rig.dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let target = out.join("plan copy.pdf");
    picker.will_save(Some(&target));
    let _ = app.update(Message::SaveAttachmentAs(id, plan_index));
    assert!(!app.picking());
    assert_eq!(picker.script().save_names, ["harbour plan.pdf"]);
    assert_eq!(std::fs::read(&target).unwrap(), vec![7u8; 30_000]);
    assert!(app.status().starts_with("Saved "), "{}", app.status());
    assert!(app.status().contains("plan copy.pdf"), "{}", app.status());

    // Cancelled (or no dialog could open): nothing written, and the other
    // way to save is named.
    picker.will_save(None);
    let _ = app.update(Message::SaveAttachmentAs(id, plan_index));
    assert!(
        app.status().contains("Save to Downloads"),
        "{}",
        app.status()
    );
    assert_eq!(files_in(&out), ["plan copy.pdf"]);

    // Over a file that is there (the dialog asked the user first): it is
    // replaced whole, and no unfinished copy is left beside it.
    std::fs::write(
        &target,
        b"an older, longer file than the one saved over it......",
    )
    .unwrap();
    let notes_index = shown.iter().find(|(_, n)| n == "notes.txt").unwrap().0;
    picker.will_save(Some(&target));
    let _ = app.update(Message::SaveAttachmentAs(id, notes_index));
    assert_eq!(std::fs::read(&target).unwrap(), b"low tide at 06:10");
    assert_eq!(files_in(&out), ["plan copy.pdf"]);

    // Into a folder that is not there: an error, and no file.
    picker.will_save(Some(&out.join("missing").join("x.pdf")));
    let _ = app.update(Message::SaveAttachmentAs(id, plan_index));
    assert!(
        app.status().starts_with("Could not save"),
        "{}",
        app.status()
    );
    assert_eq!(files_in(&out), ["plan copy.pdf"]);

    // Under a name as long as the file system allows (255 bytes).
    let long = format!("{}.pdf", "p".repeat(251));
    picker.will_save(Some(&out.join(&long)));
    let _ = app.update(Message::SaveAttachmentAs(id, plan_index));
    assert!(app.status().starts_with("Saved "), "{}", app.status());
    assert_eq!(std::fs::read(out.join(&long)).unwrap(), vec![7u8; 30_000]);
    std::fs::remove_file(out.join(&long)).unwrap();

    // Onto a folder: an error, and the unfinished copy is taken away.
    std::fs::create_dir_all(out.join("a folder")).unwrap();
    picker.will_save(Some(&out.join("a folder")));
    let _ = app.update(Message::SaveAttachmentAs(id, plan_index));
    assert!(
        app.status().starts_with("Could not save"),
        "{}",
        app.status()
    );
    assert_eq!(files_in(&out), ["a folder", "plan copy.pdf"]);
    assert!(files_in(&out.join("a folder")).is_empty());
    assert_eq!(picker.script().save_names.len(), 6);

    // While a save dialog is open, no other dialog opens.
    let mut app =
        App::new(rig.client(&vault), SyncMode::Background, None).with_picker(picker.clone());
    let _ = app.update(Message::ShowView(View::Sent));
    let _ = app.update(Message::Select(id));
    picker.will_save(None);
    let _ = app.update(Message::SaveAttachmentAs(id, plan_index));
    assert!(app.picking());
    let mut ui = simulator(app.view());
    assert!(ui.click("Save as…").is_ok());
    assert_eq!(ui.into_messages().count(), 0);
    let _ = app.update(Message::SaveAttachmentAs(id, plan_index));
    let _ = app.update(Message::NewMessage);
    let _ = app.update(Message::ChooseAttachments);
    assert_eq!(picker.script().save_names.len(), 7);
    assert_eq!(picker.script().opened, 2);
    let _ = app.update(Message::SaveAttachmentTo(id, plan_index, None));
    assert!(!app.picking());
}

#[test]
fn one_file_dialog_at_a_time_and_none_without_a_message() {
    let rig = Rig::new();
    let vault = MemoryVault::default();
    let picker = ScriptedPicker::default();
    let mut app =
        App::new(rig.client(&vault), SyncMode::Background, None).with_picker(picker.clone());
    let file = rig.dir.join("chart.png");
    std::fs::write(&file, b"\x89PNG").unwrap();

    // No message being written: no dialog.
    let _ = app.update(Message::ChooseAttachments);
    assert_eq!(picker.script().opened, 0);

    let _ = app.update(Message::NewMessage);
    picker.will_open(&[&file]);
    picker.will_open(&[&file]);
    let _ = app.update(Message::ChooseAttachments);
    assert!(app.picking());
    // While it is open, the button is off and a second press opens nothing.
    let mut ui = simulator(app.view());
    assert!(ui.click("Choose files…").is_ok());
    assert_eq!(ui.into_messages().count(), 0);
    let _ = app.update(Message::ChooseAttachments);
    assert_eq!(picker.script().opened, 1);

    // Its answer attaches the file and frees the button.
    let form = app.compose().unwrap().form();
    let _ = app.update(Message::AttachmentsChosen(form, vec![file.clone()]));
    assert!(!app.picking());
    assert_eq!(names(&app), ["chart.png"]);
    let mut ui = simulator(app.view());
    let _ = ui.click("Choose files…").unwrap();
    assert!(matches!(
        ui.into_messages().next(),
        Some(Message::ChooseAttachments)
    ));

    // A message closed while its dialog was open gets nothing, and says so.
    let form = app.compose().unwrap().form();
    let _ = app.update(Message::ChooseAttachments);
    let _ = app.update(Message::CloseCompose);
    let _ = app.update(Message::AttachmentsChosen(form, vec![file.clone()]));
    assert!(app.compose().is_none());
    assert!(!app.picking());
    assert!(
        app.status().contains("nothing was attached"),
        "{}",
        app.status()
    );

    // Nor does another message started while the dialog was open, such as
    // a reply to someone else: the files never reach its recipients.
    let _ = app.update(Message::NewMessage);
    let first = app.compose().unwrap().form();
    let _ = app.update(Message::ComposeTo("ada@north".into()));
    picker.will_open(&[&file]);
    let _ = app.update(Message::ChooseAttachments);
    assert!(app.picking());
    let _ = app.update(Message::NewMessage);
    let _ = app.update(Message::ComposeTo("ben@south".into()));
    assert_ne!(app.compose().unwrap().form(), first);
    let _ = app.update(Message::AttachmentsChosen(first, vec![file.clone()]));
    assert!(names(&app).is_empty());
    assert_eq!(app.compose().unwrap().to, "ben@south");
    assert!(
        app.status().contains("nothing was attached"),
        "{}",
        app.status()
    );
    // The first message, kept in Drafts, has no file either.
    assert_eq!(app.drafts().len(), 1);
    assert!(app.drafts()[0].attachments.is_empty());

    // A dialog that fails outright frees its button too.
    let mut app = App::new(rig.client(&vault), SyncMode::Inline, None).with_picker(Failing);
    let _ = app.update(Message::NewMessage);
    let _ = app.update(Message::ChooseAttachments);
    assert!(!app.picking());
    assert!(
        app.status().contains("type the file's path"),
        "{}",
        app.status()
    );
}

/// On a slow link a large file waits for the user (design §14.1): the
/// reader shows its size on a Download button, and the file comes once
/// it is pressed.
#[test]
fn a_large_file_on_a_slow_link_waits_for_its_download_button() {
    let rig = Rig::new();
    rig.node
        .set_user_link_speed(ME, mm_client::LinkSpeed::Constrained);
    // Ada sends a file larger than a slow link fetches unasked.
    let ada_vault = MemoryVault::default();
    let mut ada = Client::open(
        &rig.dir.join("ada.db"),
        "ada@north",
        &ada_vault,
        ClientParts {
            node: Box::new(rig.node.link("ada@north")),
            crypto: Box::new(TestCrypto::new(
                "ada@north",
                Box::new(rig.clock.clone()),
                Box::new(SeededRng::new(6)),
            )),
            clock: Box::new(rig.clock.clone()),
            rng: Box::new(SeededRng::new(7)),
            params: Params::default(),
        },
    )
    .unwrap();
    let survey: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    ada.send(&Draft {
        to: ME.into(),
        subject: "Survey".into(),
        body: "The survey is attached.".into(),
        attachments: vec![mm_client::Attachment {
            name: "survey.bin".into(),
            mime: "application/octet-stream".into(),
            data: survey.clone(),
        }],
        ..Draft::default()
    })
    .unwrap();
    for _ in 0..4 {
        ada.sync_now().unwrap();
    }

    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    let fetch = app.detail().unwrap().attachments[0].download_bytes;
    assert!(fetch >= 300_000, "{fetch}");
    let label = format!("Download ({})", mm_desktop::format::size(fetch));
    let mut ui = simulator(app.view());
    assert!(ui.find("not downloaded: your connection is slow").is_ok());
    let _ = ui.click(label.as_str()).unwrap();
    let pressed: Vec<Message> = ui.into_messages().collect();
    assert!(
        matches!(pressed[..], [Message::DownloadAttachment(i, 0)] if i == id),
        "{pressed:?}"
    );
    assert!(app.detail().unwrap().attachments[0].state != mm_client::AttachmentState::Ready);

    let _ = app.update(Message::DownloadAttachment(id, 0));
    let _ = app.update(Message::SyncNow);
    assert_eq!(
        app.detail().unwrap().attachments[0].state,
        mm_client::AttachmentState::Ready
    );
    let mut ui = simulator(app.view());
    assert!(ui.find("Save as…").is_ok());
    assert!(ui.find(label.as_str()).is_err());
    assert_eq!(app.status(), "Up to date.");
}

/// A copy of my own sent mail, sent from another device, whose text is
/// too long for a slow link to fetch unasked, has its Download button too.
#[test]
fn a_long_sent_copy_on_a_slow_link_has_its_download_button() {
    let rig = Rig::new();
    rig.node
        .set_user_link_speed(ME, mm_client::LinkSpeed::Constrained);
    let laptop_vault = MemoryVault::default();
    let mut laptop = Client::open(
        &rig.dir.join("laptop.db"),
        ME,
        &laptop_vault,
        ClientParts {
            node: Box::new(rig.node.link(ME)),
            crypto: Box::new(TestCrypto::new(
                ME,
                Box::new(rig.clock.clone()),
                Box::new(SeededRng::new(8)),
            )),
            clock: Box::new(rig.clock.clone()),
            rng: Box::new(SeededRng::new(9)),
            params: Params::default(),
        },
    )
    .unwrap();
    let body: String = (0..1_200_000u32)
        .map(|i| char::from(b'a' + (i * 7 % 26) as u8))
        .collect();
    laptop
        .send(&Draft {
            to: "ada@north".into(),
            subject: "Minutes".into(),
            body: body.clone(),
            ..Draft::default()
        })
        .unwrap();
    for _ in 0..4 {
        laptop.sync_now().unwrap();
    }

    let vault = MemoryVault::default();
    let mut app = rig.app(&vault);
    let _ = app.update(Message::SyncNow);
    let _ = app.update(Message::ShowView(View::Sent));
    let id = app.list()[0].id;
    let _ = app.update(Message::Select(id));
    let waits = app.detail().unwrap().body_waits.clone().unwrap();
    assert!(app.detail().unwrap().locked_reason.is_none());
    let label = format!(
        "Download the text ({})",
        mm_desktop::format::size(waits.download_bytes)
    );
    let mut ui = simulator(app.view());
    assert!(ui.find("still being fetched").is_err());
    let _ = ui.click(label.as_str()).unwrap();
    let pressed: Vec<Message> = ui.into_messages().collect();
    assert!(
        matches!(pressed[..], [Message::DownloadAttachment(i, n)] if i == id && n == waits.index),
        "{pressed:?}"
    );

    let _ = app.update(Message::DownloadAttachment(id, waits.index));
    let _ = app.update(Message::SyncNow);
    let d = app.detail().unwrap();
    assert!(d.body_waits.is_none(), "{d:?}");
    assert_eq!(d.body, body);
}
