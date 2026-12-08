//! The native Mesh Mail desktop app (Windows, macOS, Linux), built with iced
//! on top of `mm-client`.
//!
//! The app is a view over the client core: every list, message and status
//! it shows comes from [`mm_client::Client`], which keeps the whole mailbox
//! on this computer. Reading, writing and searching never wait for the
//! network; sending queues in the outbox, and a background sync moves mail
//! whenever the home node is reachable.
//!
//! All UI logic lives in [`App::update`], which the tests drive headlessly.

pub mod demo;
pub mod format;
pub mod picker;
pub mod vault;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use iced::font::Weight;
use iced::widget::{
    button, checkbox, column, container, row, rule, scrollable, space, text, text_editor,
    text_input,
};
use iced::{Element, Fill, Font, Subscription, Task, Theme};
use mm_client::{
    Attachment, AttachmentState, AttachmentSummary, Certified, Client, Connectivity, DeliveryState,
    Draft, DraftId, Folder, LocalId, MessageDetail, MessageSummary, Oid, OutboxState, Params,
    SignatureState, SyncReport,
};
use picker::{FilePicker, Pick, SystemPicker};

/// The window title.
pub const TITLE: &str = "Mesh Mail";

/// How often the background sync runs.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(5);

const BOLD: Font = Font {
    weight: Weight::Bold,
    ..Font::DEFAULT
};

/// What the left column shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Inbox,
    Sent,
    Outbox,
    Drafts,
}

impl View {
    fn folder(self) -> Option<Folder> {
        match self {
            Self::Inbox => Some(Folder::Inbox),
            Self::Sent => Some(Folder::Sent),
            Self::Outbox => Some(Folder::Outbox),
            Self::Drafts => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::Sent => "Sent",
            Self::Outbox => "Outbox",
            Self::Drafts => "Drafts",
        }
    }
}

/// How sync runs: on a background thread (the app), or inline so tests are
/// deterministic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMode {
    Background,
    Inline,
}

/// The result of a sync pass, as the UI receives it.
pub type SyncOutcome = Result<SyncReport, String>;

/// What a finished sync pass hands back to the UI.
#[derive(Clone, Debug)]
pub struct SyncDone {
    pub outcome: SyncOutcome,
    /// The link state the pass left behind.
    pub connectivity: Connectivity,
}

/// The message being written.
#[derive(Debug)]
pub struct Compose {
    pub draft_id: Option<DraftId>,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub body: text_editor::Content,
    pub read_receipt: bool,
    /// Certified read (design §11.5): recipients sign that they open it
    /// before they can read it.
    pub certified_read: bool,
    pub in_reply_to: Option<Oid>,
    /// Files to send, read from disk when attached.
    pub attachments: Vec<Attachment>,
    /// The path typed in the attach field, the way to attach where no file
    /// dialog can open.
    pub attach_path: String,
    pub error: Option<String>,
    /// Tells this form from any other opened in this run, so a file
    /// dialog's answer goes only to the form it was opened for.
    form: u64,
}

/// A new form's tag.
fn next_form() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Compose {
    fn blank() -> Self {
        Self {
            draft_id: None,
            to: String::new(),
            cc: String::new(),
            bcc: String::new(),
            subject: String::new(),
            body: text_editor::Content::new(),
            read_receipt: false,
            certified_read: false,
            in_reply_to: None,
            attachments: Vec::new(),
            attach_path: String::new(),
            error: None,
            form: next_form(),
        }
    }

    fn from_draft(d: &Draft) -> Self {
        Self {
            draft_id: d.id,
            to: d.to.clone(),
            cc: d.cc.clone(),
            bcc: d.bcc.clone(),
            subject: d.subject.clone(),
            body: text_editor::Content::with_text(&d.body),
            read_receipt: d.read_receipt,
            certified_read: d.certified_read,
            in_reply_to: d.in_reply_to,
            attachments: d.attachments.clone(),
            attach_path: String::new(),
            error: None,
            form: next_form(),
        }
    }

    /// This form's tag, which [`Message::AttachmentsChosen`] carries.
    pub fn form(&self) -> u64 {
        self.form
    }

    /// The draft as typed. The editor always ends its text with a newline;
    /// that one is not part of the message.
    pub fn to_draft(&self) -> Draft {
        let mut body = self.body.text();
        if body.ends_with('\n') {
            body.pop();
        }
        Draft {
            id: self.draft_id,
            to: self.to.clone(),
            cc: self.cc.clone(),
            bcc: self.bcc.clone(),
            subject: self.subject.clone(),
            body,
            in_reply_to: self.in_reply_to,
            read_receipt: self.read_receipt,
            certified_read: self.certified_read,
            updated_ms: 0,
            attachments: self.attachments.clone(),
        }
    }

    /// Reads the file at `attach_path` and adds it.
    fn attach(&mut self) {
        let path = PathBuf::from(self.attach_path.trim());
        if path.as_os_str().is_empty() {
            return;
        }
        match self.add_file(&path) {
            Ok(()) => self.attach_path.clear(),
            Err(e) => self.error = Some(e),
        }
    }

    /// Reads the files chosen in the file dialog and adds each one that
    /// can be read; says which could not.
    fn attach_chosen(&mut self, paths: &[PathBuf]) {
        let problems: Vec<String> = paths
            .iter()
            .filter_map(|path| self.add_file(path).err())
            .collect();
        if !problems.is_empty() {
            self.error = Some(problems.join("\n"));
        }
    }

    /// Reads the file at `path` and adds it.
    fn add_file(&mut self, path: &Path) -> Result<(), String> {
        // A regular file within the message limit, read only then: a device
        // or a pipe would hang the window, and a huge file fill memory.
        let fits = std::fs::metadata(path).and_then(|m| {
            if !m.is_file() {
                Err(std::io::Error::other("it is not a regular file"))
            } else if m.len() > Params::default().max_message_bytes as u64 {
                Err(std::io::Error::other(format!(
                    "it is {}, over the {} a message may carry",
                    format::size(m.len()),
                    format::size(Params::default().max_message_bytes as u64)
                )))
            } else {
                Ok(())
            }
        });
        match fits.and_then(|()| std::fs::read(path)) {
            Ok(data) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file".into());
                let mime = format::mime_for(&name).to_owned();
                self.attachments.push(Attachment { name, mime, data });
                Ok(())
            }
            Err(e) => Err(format!("Could not read {}: {e}", path.display())),
        }
    }
}

/// Things the user (or the sync timer) can do.
#[derive(Clone, Debug)]
pub enum Message {
    ShowView(View),
    Select(LocalId),
    /// The user opens a certified message: this signs the receipt the
    /// sender gets (design §11.5).
    OpenCertified(LocalId),
    SearchChanged(String),
    ClearSearch,
    NewMessage,
    Reply,
    OpenDraft(DraftId),
    ComposeTo(String),
    ComposeCc(String),
    ComposeBcc(String),
    ComposeSubject(String),
    ComposeBody(text_editor::Action),
    ComposeReadReceipt(bool),
    ComposeAttachPath(String),
    /// Adds the file whose path was typed.
    AttachFile,
    /// Opens the system's dialog to choose files to attach.
    ChooseAttachments,
    /// The files chosen in that dialog (none if it was cancelled), for the
    /// form with that tag ([`Compose::form`]).
    AttachmentsChosen(u64, Vec<PathBuf>),
    RemoveAttachment(usize),
    /// Saves a received or sent file to the Downloads folder.
    SaveAttachment(LocalId, u32),
    /// Opens the system's dialog to choose where to save a file.
    SaveAttachmentAs(LocalId, u32),
    /// Fetches a received file, or a long text, that waits for the user's
    /// ask because the link is slow (design §14.1).
    DownloadAttachment(LocalId, u32),
    /// Where that dialog said to save it (`None` if it was cancelled).
    SaveAttachmentTo(LocalId, u32, Option<PathBuf>),
    ComposeCertified(bool),
    SaveDraft,
    Send,
    CloseCompose,
    SetWorkOffline(bool),
    SyncNow,
    Tick,
    Synced(SyncDone),
}

/// App state.
pub struct App {
    client: Arc<Mutex<Client>>,
    sync_client: Arc<Mutex<Client>>,
    mode: SyncMode,
    address: String,
    view: View,
    search: String,
    list: Vec<MessageSummary>,
    drafts: Vec<Draft>,
    selected: Option<LocalId>,
    detail: Option<MessageDetail>,
    compose: Option<Compose>,
    unseen: usize,
    waiting: usize,
    connectivity: Connectivity,
    work_offline: bool,
    syncing: bool,
    /// A sync the user asked for while one was running: `Some(now)`.
    sync_again: Option<bool>,
    status: String,
    notice: Option<String>,
    /// Opens the file dialogs.
    picker: Arc<dyn FilePicker>,
    /// A file dialog is open: no second one opens until it is answered.
    picking: bool,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("address", &self.address)
            .field("view", &self.view)
            .field("selected", &self.selected)
            .field("connectivity", &self.connectivity)
            .finish_non_exhaustive()
    }
}

impl App {
    /// An app over `client`, which also syncs. `notice` is shown in a
    /// banner (for example, that the database key is not in a keychain).
    /// Suits [`SyncMode::Inline`]; in the background, use
    /// [`with_sync_client`](Self::with_sync_client) so the window never
    /// waits on the network.
    pub fn new(client: Client, mode: SyncMode, notice: Option<String>) -> Self {
        let client = Arc::new(Mutex::new(client));
        Self::build(Arc::clone(&client), client, mode, notice)
    }

    /// An app whose window reads and writes through `client` while a second
    /// connection to the same mailbox, `sync_client`, talks to the server.
    /// A sync pass holds only `sync_client`, so typing, reading and sending
    /// never wait for the network; the database serialises the two.
    pub fn with_sync_client(
        client: Client,
        sync_client: Client,
        mode: SyncMode,
        notice: Option<String>,
    ) -> Self {
        Self::build(
            Arc::new(Mutex::new(client)),
            Arc::new(Mutex::new(sync_client)),
            mode,
            notice,
        )
    }

    fn build(
        client: Arc<Mutex<Client>>,
        sync_client: Arc<Mutex<Client>>,
        mode: SyncMode,
        notice: Option<String>,
    ) -> Self {
        let address = lock(&client).address().to_owned();
        let mut app = Self {
            client,
            sync_client,
            mode,
            address,
            view: View::Inbox,
            search: String::new(),
            list: Vec::new(),
            drafts: Vec::new(),
            selected: None,
            detail: None,
            compose: None,
            unseen: 0,
            waiting: 0,
            connectivity: Connectivity::Unknown,
            work_offline: false,
            syncing: false,
            sync_again: None,
            status: "Your mailbox is on this computer.".to_owned(),
            notice,
            picker: Arc::new(SystemPicker),
            picking: false,
        };
        app.refresh();
        app
    }

    /// The same app, with `picker` in place of the system's file dialogs
    /// (the tests answer them this way).
    #[must_use]
    pub fn with_picker(mut self, picker: impl FilePicker + 'static) -> Self {
        self.picker = Arc::new(picker);
        self
    }

    fn client(&self) -> MutexGuard<'_, Client> {
        lock(&self.client)
    }

    /// Waits for a file dialog's answer (inline in tests, else without
    /// holding up the window) and hands it on as a message.
    fn await_pick<T: Default + Send + 'static>(
        &mut self,
        pick: Pick<T>,
        answer: impl Fn(T) -> Message + Send + 'static,
    ) -> Task<Message> {
        self.picking = true;
        // A dialog that fails outright answers as if cancelled, so the
        // buttons it greys out come back.
        let pick = async move {
            use iced::futures::FutureExt as _;
            std::panic::AssertUnwindSafe(pick)
                .catch_unwind()
                .await
                .unwrap_or_default()
        };
        match self.mode {
            SyncMode::Inline => {
                let picked = iced::futures::executor::block_on(pick);
                self.update(answer(picked))
            }
            SyncMode::Background => Task::perform(pick, answer),
        }
    }

    // ----- Read-only accessors (for tests) -------------------------------

    pub fn view_shown(&self) -> View {
        self.view
    }
    pub fn list(&self) -> &[MessageSummary] {
        &self.list
    }
    pub fn drafts(&self) -> &[Draft] {
        &self.drafts
    }
    pub fn detail(&self) -> Option<&MessageDetail> {
        self.detail.as_ref()
    }
    pub fn compose(&self) -> Option<&Compose> {
        self.compose.as_ref()
    }
    pub fn status(&self) -> &str {
        &self.status
    }
    /// Whether a file dialog is open.
    pub fn picking(&self) -> bool {
        self.picking
    }
    pub fn connectivity(&self) -> &Connectivity {
        &self.connectivity
    }
    pub fn counts(&self) -> (usize, usize) {
        (self.unseen, self.waiting)
    }

    /// The online/offline indicator's words.
    pub fn link_label(&self) -> &'static str {
        match &self.connectivity {
            Connectivity::Online { .. } => "Online",
            Connectivity::Offline { .. } => "Offline",
            Connectivity::WorkingOffline => "Working offline",
            Connectivity::Unknown => "Connecting",
        }
    }

    /// Reloads everything shown from the client.
    fn refresh(&mut self) {
        let reader_shown = self.compose.is_none();
        let result = (|| -> Result<(), mm_client::ClientError> {
            let mut client = self.client();
            // While the reader is on screen (no message being written in
            // its place), the selected message is shown: one that was still
            // shut when it was selected (its key or its text on the way) is
            // read once it opens, so it is marked seen and, if asked,
            // receipted then, and not while it is hidden. Opening an open
            // message again changes nothing. First, so the list and the
            // counts below show what it marks.
            let detail = match self.selected {
                Some(id) if reader_shown => {
                    client.open_message(id).or_else(|_| client.message(id)).ok()
                }
                Some(id) => client.message(id).ok(),
                None => None,
            };
            let list = if self.search.trim().is_empty() {
                match self.view.folder() {
                    Some(folder) => client.list(folder)?,
                    None => Vec::new(),
                }
            } else {
                client.search(&self.search)?
            };
            let drafts = client.drafts()?;
            let (unseen, waiting) = client.counts()?;
            drop(client);
            self.list = list;
            self.drafts = drafts;
            self.unseen = unseen;
            self.waiting = waiting;
            self.detail = detail;
            Ok(())
        })();
        if let Err(e) = result {
            self.status = format!("Could not read the local mailbox: {e}");
        }
    }

    /// Starts a sync pass (on a thread pool, or inline in tests).
    fn start_sync(&mut self, now: bool) -> Task<Message> {
        if self.work_offline {
            return Task::none();
        }
        if self.syncing {
            // Not dropped: it runs as soon as the current pass ends.
            self.sync_again = Some(self.sync_again.unwrap_or(false) || now);
            return Task::none();
        }
        let run = move |client: &Mutex<Client>| -> SyncDone {
            // A panic in a pass becomes an error, so the app never stays
            // "syncing" for good.
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut c = lock(client);
                let result = if now { c.sync_now() } else { c.sync() };
                (result.map_err(|e| e.to_string()), c.connectivity().clone())
            }));
            match ran {
                Ok((outcome, connectivity)) => SyncDone {
                    outcome,
                    connectivity,
                },
                Err(_) => SyncDone {
                    outcome: Err("the sync stopped unexpectedly; it will try again".into()),
                    connectivity: Connectivity::Unknown,
                },
            }
        };
        match self.mode {
            SyncMode::Inline => {
                let done = run(&self.sync_client);
                self.update(Message::Synced(done))
            }
            SyncMode::Background => {
                self.syncing = true;
                let client = Arc::clone(&self.sync_client);
                Task::perform(async move { run(&client) }, Message::Synced)
            }
        }
    }

    /// Saves the message being written as a draft before something else
    /// takes its place, so nothing typed is lost.
    fn keep_compose(&mut self) {
        let Some(compose) = &self.compose else {
            return;
        };
        let draft = compose.to_draft();
        let empty = draft.to.trim().is_empty()
            && draft.cc.trim().is_empty()
            && draft.bcc.trim().is_empty()
            && draft.subject.trim().is_empty()
            && draft.body.trim().is_empty()
            && draft.attachments.is_empty();
        if empty {
            return;
        }
        let saved = self.client().save_draft(&draft);
        self.status = match saved {
            Ok(_) => "Your unfinished message was saved in Drafts.".into(),
            Err(e) => format!("Could not save your unfinished message: {e}"),
        };
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let mut task = Task::none();
        match message {
            Message::ShowView(view) => {
                self.view = view;
                self.search.clear();
                self.selected = None;
            }
            Message::Select(id) => {
                self.selected = Some(id);
                // Showing a message marks it seen and, if asked, queues a
                // read receipt; both work offline. While a message being
                // written hides the reader, it is only selected: it opens
                // when the reader shows it again (see `refresh`).
                if self.compose.is_none() {
                    let shown = self.client().open_message(id);
                    match shown {
                        Ok(_) => task = self.start_sync(false),
                        Err(e) => self.status = format!("Could not open the message: {e}"),
                    }
                }
            }
            Message::OpenCertified(id) => {
                self.selected = Some(id);
                // Signed and kept on this computer at once; the key comes
                // with the next sync that reaches the server.
                let opened = self.client().open_certified(id);
                match opened {
                    Ok(d) if d.certified == Some(Certified::Opening) => {
                        self.status = if self.connectivity.is_online() {
                            "Opening the certified message…".into()
                        } else {
                            "Your receipt is signed. The message opens when your server is reachable."
                                .into()
                        };
                        task = self.start_sync(true);
                    }
                    Ok(d) => {
                        self.status = match d.locked_reason {
                            Some(why) => format!("The message cannot be opened: {why}"),
                            None => String::new(),
                        }
                    }
                    Err(e) => self.status = format!("Could not open the message: {e}"),
                }
            }
            Message::SearchChanged(query) => self.search = query,
            Message::ClearSearch => self.search.clear(),
            Message::NewMessage => {
                self.keep_compose();
                self.compose = Some(Compose::blank());
            }
            Message::Reply => {
                self.keep_compose();
                if let Some(d) = &self.detail {
                    self.compose = Some(Compose {
                        to: d.from.clone(),
                        subject: format::reply_subject(&d.subject),
                        body: text_editor::Content::with_text(&format::quote(
                            &d.from, d.date_ms, &d.body,
                        )),
                        in_reply_to: d.oid,
                        ..Compose::blank()
                    });
                }
            }
            Message::OpenDraft(id) => {
                self.keep_compose();
                let drafts = self.client().drafts().unwrap_or_default();
                self.drafts = drafts;
                if let Some(d) = self.drafts.iter().find(|d| d.id == Some(id)) {
                    self.compose = Some(Compose::from_draft(d));
                }
            }
            Message::ComposeTo(v) => self.edit(|c| c.to = v),
            Message::ComposeCc(v) => self.edit(|c| c.cc = v),
            Message::ComposeBcc(v) => self.edit(|c| c.bcc = v),
            Message::ComposeSubject(v) => self.edit(|c| c.subject = v),
            Message::ComposeBody(action) => self.edit(|c| c.body.perform(action)),
            Message::ComposeReadReceipt(on) => self.edit(|c| c.read_receipt = on),
            Message::ComposeAttachPath(v) => self.edit(|c| c.attach_path = v),
            Message::AttachFile => self.edit(Compose::attach),
            Message::ChooseAttachments => {
                if let Some(form) = self.compose.as_ref().map(Compose::form)
                    && !self.picking
                {
                    let pick = self.picker.open_files();
                    task =
                        self.await_pick(pick, move |paths| Message::AttachmentsChosen(form, paths));
                }
            }
            Message::AttachmentsChosen(form, paths) => {
                self.picking = false;
                // The dialog does not hold the window: while it was open,
                // the user may have closed the message, or opened a reply
                // to someone else. Files go only to the message they were
                // chosen for, never to another one's recipients.
                let same_form = self.compose.as_ref().is_some_and(|c| c.form == form);
                if !same_form {
                    if !paths.is_empty() {
                        self.status = "The message the files were chosen for was closed, \
                                       so nothing was attached."
                            .into();
                    }
                } else if paths.is_empty() {
                    // A cancel, or a system with no file dialog to show (on
                    // Linux: no desktop portal or zenity).
                    self.status = "No file was attached. If no window opened to choose one, \
                                   type the file's path instead."
                        .into();
                } else {
                    self.edit(|c| c.attach_chosen(&paths));
                }
            }
            Message::RemoveAttachment(i) => self.edit(|c| {
                if i < c.attachments.len() {
                    c.attachments.remove(i);
                }
            }),
            Message::SaveAttachment(id, index) => {
                let file = self.client().attachment(id, index);
                self.status = match file {
                    Ok(a) => match save_to_downloads(&a) {
                        Ok(path) => format!("Saved {}.", path.display()),
                        Err(e) => {
                            format!("Could not save {}: {e}", format::shown_name(&a.name))
                        }
                    },
                    Err(e) => format!("Could not save the file: {e}"),
                };
            }
            Message::DownloadAttachment(id, index) => {
                // Kept on this computer: the fetch goes on with each sync,
                // over dropped links and restarts, until the file is here.
                let asked = self.client().request_attachment(id, index);
                match asked {
                    Ok(()) => {
                        self.status = if self.connectivity.is_online() {
                            "Downloading…".into()
                        } else {
                            "Offline: it downloads when your server is reachable.".into()
                        };
                        task = self.start_sync(true);
                    }
                    Err(e) => self.status = format!("Could not download the file: {e}"),
                }
            }
            Message::SaveAttachmentAs(id, index) => {
                if !self.picking {
                    let name = self
                        .detail
                        .as_ref()
                        .filter(|d| d.id == id)
                        .and_then(|d| d.attachments.iter().find(|a| a.index == index))
                        .map_or_else(|| "attachment".to_owned(), |a| format::file_name(&a.name));
                    let pick = self.picker.save_file(&name);
                    task = self
                        .await_pick(pick, move |path| Message::SaveAttachmentTo(id, index, path));
                }
            }
            Message::SaveAttachmentTo(id, index, path) => {
                self.picking = false;
                // Read only now: nothing is held while the dialog is open.
                // No answer is a cancel, or a system with no file dialog
                // to show (on Linux: no desktop portal or zenity).
                let file = path.as_ref().map(|_| self.client().attachment(id, index));
                self.status = match (path, file) {
                    (Some(path), Some(Ok(a))) => match save_to(&a.data, &path) {
                        Ok(()) => format!("Saved {}.", path.display()),
                        Err(e) => format!("Could not save {}: {e}", path.display()),
                    },
                    (_, Some(Err(e))) => format!("Could not save the file: {e}"),
                    _ => "Nothing was saved. If no window opened to choose where, \
                          use Save to Downloads."
                        .into(),
                };
            }
            Message::ComposeCertified(on) => self.edit(|c| c.certified_read = on),
            Message::SaveDraft => {
                if let Some(compose) = &self.compose {
                    let draft = compose.to_draft();
                    let saved = self.client().save_draft(&draft);
                    match saved {
                        Ok(id) => {
                            self.edit(|c| c.draft_id = Some(id));
                            self.status = "Draft saved on this computer.".into();
                        }
                        Err(e) => self.edit(|c| c.error = Some(e.to_string())),
                    }
                }
            }
            Message::Send => {
                if let Some(compose) = &self.compose {
                    let draft = compose.to_draft();
                    let sent = self.client().send(&draft);
                    match sent {
                        Ok(id) => {
                            self.compose = None;
                            self.view = View::Outbox;
                            self.search.clear();
                            self.selected = Some(id);
                            self.status = if self.connectivity.is_online() {
                                "Sending…".into()
                            } else {
                                "Saved in the outbox. It goes out when your server is reachable."
                                    .into()
                            };
                            task = self.start_sync(true);
                        }
                        Err(e) => self.edit(|c| c.error = Some(e.to_string())),
                    }
                }
            }
            Message::CloseCompose => self.compose = None,
            Message::SetWorkOffline(offline) => {
                // A pass already under way finishes; no new one starts.
                self.client().set_work_offline(offline);
                self.connectivity = if offline {
                    Connectivity::WorkingOffline
                } else {
                    Connectivity::Unknown
                };
                self.status = if offline {
                    "Working offline: nothing is sent or fetched until you switch back.".into()
                } else {
                    "Back online: checking your server.".into()
                };
                self.work_offline = offline;
                if !offline {
                    task = self.start_sync(true);
                }
            }
            Message::SyncNow => task = self.start_sync(true),
            Message::Tick => task = self.start_sync(false),
            Message::Synced(SyncDone {
                outcome,
                connectivity,
            }) => {
                self.syncing = false;
                if !self.work_offline {
                    self.connectivity = connectivity;
                }
                match outcome {
                    Ok(report) => {
                        if let Some(error) = report.error {
                            self.status = format!("Offline: {error}");
                        } else if report.attempted {
                            let mut parts = Vec::new();
                            if report.submitted > 0 {
                                parts.push(format!("{} sent", report.submitted));
                            }
                            if report.opened > 0 {
                                parts.push(format!("{} new", report.opened));
                            }
                            if !parts.is_empty() {
                                self.status = format!("Synced: {}.", parts.join(", "));
                            } else if self.status.starts_with("Offline")
                                || self.status.starts_with("Downloading")
                                || self.status.starts_with("Back online")
                                || self.status.starts_with("Sending")
                            {
                                self.status = "Up to date.".into();
                            }
                            if report.more {
                                task = self.start_sync(true);
                            }
                        }
                    }
                    Err(e) => self.status = format!("Sync failed: {e}"),
                }
                if !self.syncing
                    && let Some(now) = self.sync_again.take()
                {
                    task = self.start_sync(now);
                }
            }
        }
        self.refresh();
        task
    }

    fn edit(&mut self, f: impl FnOnce(&mut Compose)) {
        if let Some(c) = &mut self.compose {
            c.error = None;
            f(c);
        }
    }

    /// The background sync timer.
    pub fn subscription(&self) -> Subscription<Message> {
        match self.mode {
            SyncMode::Background => Subscription::run(ticker),
            SyncMode::Inline => Subscription::none(),
        }
    }

    // ----- View ---------------------------------------------------------

    pub fn view(&self) -> Element<'_, Message> {
        let main = row![
            self.sidebar(),
            rule::vertical(1),
            self.message_list(),
            rule::vertical(1),
            self.right_pane(),
        ]
        .height(Fill);
        let mut page = column![self.top_bar(), rule::horizontal(1)];
        if let Some(notice) = &self.notice {
            page = page.push(
                container(text(notice.as_str()).size(13))
                    .padding([6, 12])
                    .width(Fill)
                    .style(container::warning),
            );
        }
        page.push(main)
            .push(rule::horizontal(1))
            .push(container(text(self.status.as_str()).size(13)).padding([6, 12]))
            .into()
    }

    fn top_bar(&self) -> Element<'_, Message> {
        let badge_style: fn(&Theme) -> container::Style = match &self.connectivity {
            Connectivity::Online { .. } => container::success,
            Connectivity::Offline { .. } => container::danger,
            Connectivity::WorkingOffline => container::warning,
            Connectivity::Unknown => container::secondary,
        };
        let badge = container(text(self.link_label()).size(13).font(BOLD))
            .padding([4, 10])
            .style(badge_style);
        let search = text_input("Search all mail on this computer", &self.search)
            .on_input(Message::SearchChanged)
            .padding(8)
            .width(Fill);
        let mut bar = row![text(TITLE).size(22).font(BOLD), search,]
            .spacing(12)
            .align_y(iced::Center);
        if !self.search.is_empty() {
            bar = bar.push(
                button("Clear")
                    .on_press(Message::ClearSearch)
                    .style(button::text),
            );
        }
        let sync = button("Sync now").style(button::secondary);
        bar.push(badge)
            .push(
                checkbox(self.work_offline)
                    .label("Work offline")
                    .on_toggle(Message::SetWorkOffline),
            )
            .push(if self.work_offline {
                sync
            } else {
                sync.on_press(Message::SyncNow)
            })
            .push(
                button("Compose")
                    .on_press(Message::NewMessage)
                    .style(button::primary),
            )
            .padding([10, 12])
            .into()
    }

    fn sidebar(&self) -> Element<'_, Message> {
        let entry = |view: View, count: usize| {
            let label = if count > 0 {
                format!("{}  ({count})", view.label())
            } else {
                view.label().to_owned()
            };
            let style = if self.view == view && self.search.is_empty() {
                button::primary
            } else {
                button::text
            };
            button(text(label))
                .on_press(Message::ShowView(view))
                .style(style)
                .width(Fill)
        };
        column![
            entry(View::Inbox, self.unseen),
            entry(View::Sent, 0),
            entry(View::Outbox, self.waiting),
            entry(View::Drafts, self.drafts.len()),
            space::vertical(),
            text("Signed in as").size(12),
            text(self.address.as_str()).size(13).font(BOLD),
        ]
        .spacing(4)
        .padding(10)
        .width(170)
        .into()
    }

    fn message_list(&self) -> Element<'_, Message> {
        let heading = if self.search.trim().is_empty() {
            self.view.label().to_owned()
        } else {
            format!("Search: {} found", self.list.len())
        };
        let mut items = column![text(heading).size(16).font(BOLD)].spacing(6);
        if self.view == View::Drafts && self.search.trim().is_empty() {
            if self.drafts.is_empty() {
                items = items.push(text("No drafts.").size(13));
            }
            for d in &self.drafts {
                let title = if d.subject.is_empty() {
                    "(no subject)"
                } else {
                    d.subject.as_str()
                };
                let to = if d.to.is_empty() {
                    "(no recipient)"
                } else {
                    d.to.as_str()
                };
                if let Some(id) = d.id {
                    items = items.push(
                        button(column![text(title).font(BOLD), text(to).size(12)])
                            .on_press(Message::OpenDraft(id))
                            .style(button::subtle)
                            .width(Fill),
                    );
                }
            }
        } else {
            if self.list.is_empty() {
                items = items.push(
                    text(if self.search.trim().is_empty() {
                        "Nothing here."
                    } else {
                        "No mail matches."
                    })
                    .size(13),
                );
            }
            for m in &self.list {
                items = items.push(self.list_row(m));
            }
        }
        container(scrollable(items.padding(10)).height(Fill))
            .width(360)
            .into()
    }

    fn list_row<'a>(&'a self, m: &'a MessageSummary) -> Element<'a, Message> {
        let who =
            text(m.counterpart.as_str())
                .size(14)
                .font(if m.seen { Font::DEFAULT } else { BOLD });
        let date = text(format::datetime(m.date_ms)).size(11);
        let subject = if matches!(m.certified, Some(Certified::Waiting | Certified::Opening)) {
            "(certified message)"
        } else if m.locked {
            "(locked message)"
        } else if m.subject.is_empty() {
            "(no subject)"
        } else {
            m.subject.as_str()
        };
        let mut col = column![
            row![who, space::horizontal(), date].spacing(6),
            text(subject)
                .size(13)
                .font(if m.seen { Font::DEFAULT } else { BOLD }),
        ]
        .spacing(2);
        if let Some(state) = &m.delivery {
            col = col.push(state_text(state).size(11));
        } else if !m.snippet.is_empty() {
            col = col.push(text(m.snippet.as_str()).size(11));
        }
        if let SignatureState::Invalid(_) = m.signature {
            col = col.push(text("Signature invalid").size(11).style(text::danger));
        }
        let style: fn(&Theme, button::Status) -> button::Style = if self.selected == Some(m.id) {
            selected_row
        } else {
            button::subtle
        };
        button(col)
            .on_press(Message::Select(m.id))
            .style(style)
            .width(Fill)
            .into()
    }

    fn right_pane(&self) -> Element<'_, Message> {
        let content: Element<'_, Message> = if let Some(compose) = &self.compose {
            self.compose_form(compose)
        } else if let Some(d) = &self.detail {
            self.reader(d)
        } else {
            container(text("Select a message, or press Compose.").size(14))
                .center(Fill)
                .into()
        };
        container(content)
            .width(Fill)
            .height(Fill)
            .padding(16)
            .into()
    }

    fn reader<'a>(&'a self, d: &'a MessageDetail) -> Element<'a, Message> {
        let mut header = column![
            text(if d.subject.is_empty() {
                "(no subject)"
            } else {
                d.subject.as_str()
            })
            .size(20)
            .font(BOLD),
            text(format!("From: {}", d.from)).size(13),
        ]
        .spacing(4);
        if !d.to.is_empty() {
            header = header.push(text(format!("To: {}", d.to.join(", "))).size(13));
        }
        if !d.cc.is_empty() {
            header = header.push(text(format!("Cc: {}", d.cc.join(", "))).size(13));
        }
        header = header.push(text(format!("{} UTC", format::datetime(d.date_ms))).size(12));
        // Mail this user sent is signed by this device when sealed; the
        // signature line is about received mail.
        if d.folder == Folder::Inbox {
            let signature = match &d.signature {
                SignatureState::Verified => {
                    text("Sender's signature verified").style(text::success)
                }
                SignatureState::Unverified(why) => {
                    text(format!("Signature not verified yet: {why}")).style(text::warning)
                }
                SignatureState::Invalid(why) => {
                    text(format!("Signature invalid: {why}")).style(text::danger)
                }
            };
            header = header.push(signature.size(13));
        }
        if d.folder == Folder::Inbox && d.read_receipt_requested {
            header = header.push(
                text(if d.read_receipt_sent {
                    "The sender asked for a read receipt; it has been signed and queued."
                } else {
                    "The sender asked for a read receipt."
                })
                .size(12),
            );
        }
        let mut page = column![header].spacing(12);
        if let Some(outbox) = &d.outbox {
            let line = match outbox {
                OutboxState::AwaitingKeys { missing } => format!(
                    "Waiting for the keys of {} (they are fetched when your server is reachable)",
                    missing.join(", ")
                ),
                OutboxState::Sealed => {
                    "Signed and encrypted; waiting on this computer for your server".into()
                }
                OutboxState::Submitted => "Taken by your server".into(),
                OutboxState::Failed(why) => format!("Could not be sent: {why}"),
            };
            let mut receipts = column![text(line).size(13).font(BOLD)].spacing(2);
            for r in &d.recipients {
                receipts = receipts.push(
                    row![
                        text(r.address.as_str()).size(13).width(200),
                        state_text(&r.state).size(13)
                    ]
                    .spacing(8),
                );
                // Receipts this computer holds for the recipient and does
                // not count, and why (design v1.4 row 38).
                for why in &r.not_counted {
                    receipts =
                        receipts.push(text(why.as_str()).size(12).style(text::warning).width(Fill));
                }
            }
            // Those that name no one recipient, under their own heading so
            // they don't read as the last recipient's.
            if !d.not_counted.is_empty() {
                receipts = receipts.push(text("For this message:").size(12));
            }
            for why in &d.not_counted {
                receipts =
                    receipts.push(text(why.as_str()).size(12).style(text::warning).width(Fill));
            }
            page = page.push(
                container(receipts)
                    .padding(8)
                    .style(container::bordered_box),
            );
        }
        if let Some(why) = &d.problem {
            page = page.push(
                text(format!("Not sent yet: {why}"))
                    .size(13)
                    .style(text::danger),
            );
        }
        if !d.attachments.is_empty() {
            let mut files = column![].spacing(4);
            for a in &d.attachments {
                let state = match &a.state {
                    AttachmentState::Ready => String::new(),
                    AttachmentState::Fetching {
                        chunks_held,
                        chunks,
                    } => {
                        let mut s = format!("fetching, {chunks_held} of {chunks} parts here");
                        if let Some(note) = &a.note {
                            s.push_str(&format!(" ({note})"));
                        }
                        s
                    }
                    AttachmentState::OnRequest {
                        chunks_held,
                        chunks,
                    } => {
                        let mut s = "not downloaded: your connection is slow".to_owned();
                        if *chunks_held > 0 {
                            s.push_str(&format!(" ({chunks_held} of {chunks} parts here)"));
                        }
                        s
                    }
                    AttachmentState::Failed(why) => format!("cannot be opened: {why}"),
                };
                let mut line = row![
                    text(format!(
                        "{} ({})",
                        format::shown_name(&a.name),
                        format::size(a.size)
                    ))
                    .size(13),
                    text(state).size(12),
                ]
                .spacing(8)
                .align_y(iced::Center);
                if matches!(a.state, AttachmentState::OnRequest { .. }) {
                    line = line.push(
                        button(text(format!(
                            "Download ({})",
                            format::size(a.download_bytes)
                        )))
                        .on_press(Message::DownloadAttachment(d.id, a.index))
                        .style(button::secondary),
                    );
                }
                if a.state == AttachmentState::Ready {
                    line = line
                        .push(
                            button("Save as…")
                                .on_press_maybe(
                                    (!self.picking)
                                        .then_some(Message::SaveAttachmentAs(d.id, a.index)),
                                )
                                .style(button::secondary),
                        )
                        .push(
                            button("Save to Downloads")
                                .on_press(Message::SaveAttachment(d.id, a.index))
                                .style(button::text),
                        );
                }
                files = files.push(line);
            }
            page = page.push(container(files).padding(8).style(container::bordered_box));
        }
        if let Some(why) = &d.locked_reason {
            page = page.push(text(why.as_str()).style(text::warning));
            if d.certified == Some(Certified::Waiting) {
                page = page.push(
                    button("Open and sign a receipt")
                        .on_press(Message::OpenCertified(d.id))
                        .style(button::primary),
                );
            }
            if let Some(b) = &d.body_waits {
                page = page.push(download_text_button(d.id, b));
            }
        } else if let Some(b) = &d.body_waits {
            // A copy of your own sent mail has no locked reason, but its
            // long text waits for the ask all the same on a slow link.
            page = page
                .push(rule::horizontal(1))
                .push(
                    text(
                        "The text is long and your connection is slow, so it is \
                         fetched only when you ask for it.",
                    )
                    .style(text::warning),
                )
                .push(download_text_button(d.id, b));
        } else if d.body_pending {
            page = page.push(rule::horizontal(1)).push(
                text("The text is long and is still being fetched from your server.")
                    .style(text::warning),
            );
        } else {
            page = page
                .push(rule::horizontal(1))
                .push(scrollable(text(d.body.as_str()).size(14)).height(Fill));
        }
        if d.folder == Folder::Inbox && d.locked_reason.is_none() {
            page = page.push(
                button("Reply")
                    .on_press(Message::Reply)
                    .style(button::primary),
            );
        }
        page.into()
    }

    fn compose_form<'a>(&'a self, c: &'a Compose) -> Element<'a, Message> {
        let field = |label: &'a str, value: &'a str, on: fn(String) -> Message| {
            row![
                text(label).size(13).width(60),
                text_input("", value).on_input(on).padding(6).width(Fill),
            ]
            .spacing(8)
            .align_y(iced::Center)
        };
        let mut form = column![
            text(if c.draft_id.is_some() {
                "Edit draft"
            } else {
                "New message"
            })
            .size(18)
            .font(BOLD),
            field("To", &c.to, Message::ComposeTo),
            field("Cc", &c.cc, Message::ComposeCc),
            field("Bcc", &c.bcc, Message::ComposeBcc),
            field("Subject", &c.subject, Message::ComposeSubject),
            text_editor(&c.body)
                .on_action(Message::ComposeBody)
                .placeholder("Write your message")
                .height(Fill)
                .padding(8),
            checkbox(c.read_receipt)
                .label("Ask for a read receipt")
                .on_toggle(Message::ComposeReadReceipt),
            checkbox(c.certified_read)
                .label("Certified: recipients must sign that they open it before they can read it")
                .on_toggle(Message::ComposeCertified),
            row![
                text("Attach").size(13).width(60),
                button("Choose files…")
                    .on_press_maybe((!self.picking).then_some(Message::ChooseAttachments))
                    .style(button::secondary),
                text_input("or type the path of a file", &c.attach_path)
                    .on_input(Message::ComposeAttachPath)
                    .on_submit(Message::AttachFile)
                    .padding(6)
                    .width(Fill),
                button("Add")
                    .on_press(Message::AttachFile)
                    .style(button::secondary),
            ]
            .spacing(8)
            .align_y(iced::Center),
        ]
        .spacing(8);
        for (i, a) in c.attachments.iter().enumerate() {
            form = form.push(
                row![
                    text(format!(
                        "{} ({})",
                        format::shown_name(&a.name),
                        format::size(a.data.len() as u64)
                    ))
                    .size(13),
                    button("Remove")
                        .on_press(Message::RemoveAttachment(i))
                        .style(button::text),
                ]
                .spacing(8)
                .align_y(iced::Center),
            );
        }
        if let Some(error) = &c.error {
            form = form.push(text(error.as_str()).style(text::danger).size(13));
        }
        form.push(
            row![
                button("Send").on_press(Message::Send).style(button::primary),
                button("Save draft").on_press(Message::SaveDraft).style(button::secondary),
                space::horizontal(),
                button("Close").on_press(Message::CloseCompose).style(button::text),
            ]
            .spacing(8),
        )
        .push(
            text("Sending works offline: the message waits in the Outbox until your server is reachable.")
                .size(12),
        )
        .into()
    }
}

/// A list row that is selected: the theme's soft primary colour.
fn selected_row(theme: &Theme, status: button::Status) -> button::Style {
    let palette = theme.extended_palette();
    button::Style {
        background: Some(palette.primary.weak.color.into()),
        text_color: palette.primary.weak.text,
        ..button::subtle(theme, status)
    }
}

/// The button that asks for a message's long text, which waits on a slow
/// link (design §14.1).
fn download_text_button<'a>(id: LocalId, body: &AttachmentSummary) -> Element<'a, Message> {
    button(text(format!(
        "Download the text ({})",
        format::size(body.download_bytes)
    )))
    .on_press(Message::DownloadAttachment(id, body.index))
    .style(button::primary)
    .into()
}

fn state_text<'a>(state: &DeliveryState) -> iced::widget::Text<'a> {
    let t = text(state.to_string());
    match state {
        DeliveryState::Read | DeliveryState::Delivered(_) => t.style(text::success),
        DeliveryState::Failed(_) => t.style(text::danger),
        DeliveryState::Waiting | DeliveryState::Held(_) => t.style(text::warning),
        DeliveryState::Sent | DeliveryState::Accepted => t.style(text::primary),
    }
}

/// Emits [`Message::Tick`] every [`SYNC_INTERVAL`] from a plain thread, so
/// no async runtime is needed.
fn ticker() -> impl iced::futures::Stream<Item = Message> {
    let (tx, rx) = iced::futures::channel::mpsc::unbounded();
    std::thread::spawn(move || {
        while tx.unbounded_send(Message::Tick).is_ok() {
            std::thread::sleep(SYNC_INTERVAL);
        }
    });
    rx
}

/// Writes a file into the user's Downloads folder, under a name not taken
/// yet, and returns where.
fn save_to_downloads(a: &Attachment) -> std::io::Result<std::path::PathBuf> {
    let dir = picker::downloads_dir();
    std::fs::create_dir_all(&dir)?;
    let name = format::file_name(&a.name);
    // A new file only: never one already there, nor through a link left in
    // Downloads (create_new fails on both, and the next name is tried).
    for n in 0..1000 {
        let path = if n == 0 {
            dir.join(&name)
        } else {
            dir.join(format!("{n} {name}"))
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write as _;
                let written = f.write_all(&a.data).and_then(|()| f.sync_all());
                drop(f);
                // A cut-off file must not stay behind under the real name.
                if let Err(e) = written {
                    let _ = std::fs::remove_file(&path);
                    return Err(e);
                }
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(
        "too many files of that name in Downloads",
    ))
}

/// Writes `data` to `path`, which the user chose in the save dialog (that
/// dialog has already asked before replacing a file). The bytes go to a new
/// file beside it first and take its name only once all are written, so a
/// failed save never leaves a cut-off file, nor spoils the one it replaces.
fn save_to(data: &[u8], path: &Path) -> std::io::Result<()> {
    use std::io::Write as _;
    if path.file_name().is_none() {
        return Err(std::io::Error::other("no file name was given"));
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    for n in 0..100 {
        // A short name of its own: one built from the target's could pass
        // the file system's limit where the target's name does not.
        let part = dir.join(format!(".mesh-mail-{}-{n}.part", std::process::id()));
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let written = f.write_all(data).and_then(|()| f.sync_all());
        drop(f);
        let saved = written.and_then(|()| std::fs::rename(&part, path));
        if saved.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        return saved;
    }
    Err(std::io::Error::other(
        "too many unfinished saves of that name",
    ))
}

/// Locks a client. A panic inside a sync pass must not lock the user out
/// of their local mailbox, so a poisoned lock is taken over.
fn lock(client: &Mutex<Client>) -> MutexGuard<'_, Client> {
    client
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
