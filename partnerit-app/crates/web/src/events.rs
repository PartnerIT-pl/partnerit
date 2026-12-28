//! What a page session tells its owner. Some events are questions with an `id`: the page waits until the owner answers
//! with the matching `WebSession::answer_*` call. When the owner cannot be told (its queue is full or gone), the
//! library answers the safe way itself: a navigation and a certificate are refused, a dialog is dismissed, an
//! authentication is cancelled.

use crate::dom::{FrameKind, ShadowKind};
use crate::error::SecretKind;
use serde::Serialize;
use std::path::PathBuf;

/// Events the owner may have unread before the library answers questions itself.
pub const EVENT_QUEUE: usize = 256;

/// A tab (a page target).
pub type TabId = String;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionEvent {
    /// A tab was opened: by the page (`target=_blank`, `window.open`; `opener` is set) or by [`crate::WebSession::new_tab`].
    /// A tab opened by the page arrives paused and is resumed after the library has set it up, so its first document
    /// request is held like any other.
    TabOpened { tab: TabId, opener: Option<TabId>, url: String },
    TabClosed { tab: TabId },
    /// The tab's address or title changed.
    TabChanged { tab: TabId, url: String, title: String },
    /// A document request (a top-level page or a frame). `question` is true when the origin is new to the session:
    /// the request is held until [`crate::WebSession::answer_navigation`]. Otherwise the request has already gone on
    /// (the origin was allowed before) and the event is for the record.
    Navigation(NavigationRequest),
    /// A script dialog opened. Input that waits for the page would block until it is answered
    /// ([`crate::WebSession::answer_dialog`]); the library's input calls refuse with `dialog_open` meanwhile.
    Dialog(DialogInfo),
    DialogClosed { tab: TabId },
    /// The server asks for HTTP authentication. Answer with [`crate::WebSession::answer_auth`].
    Auth(AuthRequest),
    /// The page opened a file chooser. Answer with [`crate::WebSession::answer_file_chooser`].
    FileChooser(FileChooserRequest),
    /// A download started into the session's download directory. [`crate::WebSession::cancel_download`] stops it.
    DownloadStarted { id: String, tab: Option<TabId>, url: String, suggested_name: String },
    /// A download ended: `path` is the saved file when it completed, `size` the bytes received. For a browser on the
    /// operator's computer `path` is `None`: the file is `<id>` in the window's download directory of the session.
    DownloadFinished { id: String, completed: bool, path: Option<PathBuf>, size: u64 },
    /// A certificate the browser does not trust. The browser's warning page is never shown: the request waits for
    /// [`crate::WebSession::answer_certificate`]. A decision is remembered for the origin and the fingerprint. When nobody
    /// decided, [`crate::WebSession::leave_certificate`] ends the wait.
    Certificate(CertificateQuestion),
    /// The tab's renderer crashed.
    Crashed { tab: TabId },
    /// The browser ended (the last event).
    BrowserEnded { code: &'static str },
}

/// Why a document is requested, where the browser says (`Page.frameRequestedNavigation`), or the library's own call.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NavigationRequest {
    /// The question's id (also present when `question` is false, for the record).
    pub id: u64,
    pub tab: TabId,
    pub url: String,
    pub origin: String,
    /// The tab's own document (not a frame). (A frame's first request is held in its parent before the browser
    /// decides whether it gets a process of its own, so no frame kind is given here.)
    pub top_level: bool,
    pub frame_id: String,
    /// `api` (this library's navigate, back, reload), `redirect`, or the browser's reason (`anchorClick`,
    /// `scriptInitiated`, `formSubmissionPost`, `metaTagRefresh`, `reload`, …); `None` when unknown.
    pub cause: Option<String>,
    /// Whether this request is a redirect hop of an earlier one.
    pub redirect: bool,
    /// Whether the origin is new to the session and the request waits for an answer.
    pub question: bool,
    /// The origin was refused earlier in this session, and so was this request with it: it never left the browser.
    pub refused: bool,
    /// The question about the origin ended without a decision and no navigation was asked for since: this request was
    /// refused without a new question.
    pub unanswered: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DialogInfo {
    pub tab: TabId,
    /// One more for each dialog of the session.
    pub number: u64,
    /// `alert`, `confirm`, `prompt`, `beforeunload`.
    pub kind: String,
    pub message: String,
    pub default_prompt: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuthRequest {
    pub id: u64,
    pub tab: TabId,
    /// The URL as origin and path (no query).
    pub url: String,
    pub origin: String,
    /// `basic`, `digest`, `ntlm`, `negotiate`.
    pub scheme: String,
    pub realm: String,
    /// The challenge came from a proxy.
    pub proxy: bool,
    /// The tab's own document asks, not something that a page loads.
    pub document: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FileChooserRequest {
    pub id: u64,
    pub tab: TabId,
    pub multiple: bool,
    /// The file input's reference, when it is known.
    pub reference: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CertificateQuestion {
    pub id: u64,
    /// The URL as origin and path.
    pub url: String,
    pub origin: String,
    /// The browser's error (`ERR_CERT_AUTHORITY_INVALID`, `ERR_CERT_COMMON_NAME_INVALID`, …).
    pub error: String,
    /// SHA-256 of the server's certificate as this application's own connection saw it (`AA:BB:…`); `None` when that
    /// connection failed. A question without a fingerprint cannot be remembered.
    pub fingerprint: Option<String>,
    /// Whether the server proved that it holds the certificate's key. Without it a certificate accepted earlier must not be
    /// accepted by itself: anybody can show a copy of it.
    pub proved: bool,
}

/// How to answer an HTTP authentication.
#[derive(Debug, Clone, PartialEq)]
pub enum AuthAnswer {
    /// The user's credentials, from the window's question. Not stored by the library.
    Provide { username: String, password: String },
    Cancel,
}

/// A password or one-time-code field found on the page.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SecretField {
    pub reference: String,
    pub kind: SecretKind,
    pub frame: FrameKind,
    pub shadow: Option<ShadowKind>,
}

/// An element as the tool layer gates and records it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ElementInfo {
    pub reference: String,
    pub tab: TabId,
    /// The accessibility role (`button`, `link`, `textbox`, …).
    pub role: String,
    /// The accessible name.
    pub name: String,
    /// The element's tag, lowercase.
    pub tag: String,
    pub secret: Option<SecretKind>,
    /// The user edited it while in control (its value stays out of snapshots).
    pub edited_by_user: bool,
    /// The whole name when `name` leaves out what the user typed or a secret they gave. Only for the gate's decision: never to be shown to an
    /// agent or recorded.
    #[serde(skip)]
    pub(crate) judged: Option<String>,
}

impl ElementInfo {
    /// The name the gate judges: with what the user typed into a field the name is made of. Never to be shown to an agent
    /// or recorded.
    pub fn judged_name(&self) -> &str {
        self.judged.as_deref().unwrap_or(&self.name)
    }
}

/// What an input would act on (`activation.rs`): the element it is given to and the elements it activates besides. The gate
/// judges all of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Activation {
    /// The element of the reference, or the focused one; `None` when a key goes to a document only.
    pub element: Option<ElementInfo>,
    /// Then the reference of that document's `<body>`: the document may be a frame's, of another site than the tab's
    /// (job-2jwa). `None` with an element.
    pub document: Option<String>,
    /// The control under the point of a click, the link around it, the field of a label; the default button of the form for
    /// Enter, the active option of a list. Also an element without an interactive role under the point that shows what no other
    /// name here says: it may have a click handler.
    pub also: Vec<ElementInfo>,
}

impl Activation {
    /// Every element the input acts on, the given one first.
    pub fn all(&self) -> impl Iterator<Item = &ElementInfo> {
        self.element.iter().chain(&self.also)
    }

    /// Whether another reading is about the same elements under the same names.
    pub fn same_as(&self, other: &Activation) -> bool {
        let key = |e: &ElementInfo| (e.reference.clone(), e.tab.clone(), e.role.clone(), e.judged_name().to_owned(), e.tag.clone());
        self.document == other.document && self.element.as_ref().map(key) == other.element.as_ref().map(key) && self.also.iter().map(key).eq(other.also.iter().map(key))
    }
}

/// What a field is and where, read when the user is asked for its value: [`crate::WebSession::fill_secret`] puts the
/// answer only into a field that is still the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct FieldState {
    pub tag: String,
    /// The `type` in effect (`password`, `text`).
    pub input_type: String,
    pub autocomplete: String,
    /// The origin of the field's own document: a frame's, not the tab's. `null` for a sandboxed document. Where the
    /// browser gives no world of our own ([`FieldState::isolated`]), the same as `site`.
    pub origin: String,
    /// The origin of the document's address, also for a sandboxed one: where its script came from. A document without
    /// such an address has the address's scheme (`about:srcdoc`, `data:`).
    pub site: String,
    /// The document is the tab's own page, not a frame in it.
    pub top: bool,
    /// Read in a world of our own, where the page's scripts cannot answer instead of the browser.
    pub isolated: bool,
}

/// What an input call did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActionOutcome {
    pub element: Option<ElementInfo>,
    /// A script dialog the action opened; the page waits for its answer.
    pub dialog: Option<DialogInfo>,
}

/// The result of a navigation, back or reload.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Navigated {
    pub tab: TabId,
    pub url: String,
    pub title: String,
    /// The load event came within the time given.
    pub loaded: bool,
    /// The browser's network error (`net::ERR_CONNECTION_REFUSED`, `net::ERR_CERT_AUTHORITY_INVALID`, …).
    pub error: Option<String>,
    /// The origin whose certificate was not accepted, when that ended the load (`error` is then only `net::ERR_ABORTED`;
    /// going back gives no error at all).
    pub refused_certificate: Option<String>,
    /// A dialog (`beforeunload`) holds the navigation.
    pub dialog: Option<DialogInfo>,
}

/// A tab as listed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TabInfo {
    pub tab: TabId,
    pub url: String,
    pub title: String,
    pub opener: Option<TabId>,
}

/// A page as text.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Snapshot {
    pub tab: TabId,
    pub url: String,
    pub title: String,
    pub text: String,
    /// Lines with a reference.
    pub elements: usize,
    /// Password and one-time-code fields on the page (values never shown).
    pub secret_fields: usize,
    /// Fields edited by the user (values not shown).
    pub edited_fields: usize,
    /// The elements that would show a secret the user gave.
    #[serde(skip)]
    pub(crate) shows_secret: Vec<(String, u64, i64)>,
}

/// An option of a `<select>`.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct SelectOption {
    pub label: String,
    pub value: String,
    pub selected: bool,
    pub disabled: bool,
}

/// A `<select>`'s options, for the window to draw its own list (the open list is not in the screencast).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SelectInfo {
    pub reference: String,
    pub multiple: bool,
    pub options: Vec<SelectOption>,
    /// The element's box in frame pixels (x, y, width, height), where the list is drawn.
    pub bounds: Option<(f64, f64, f64, f64)>,
}

/// How to choose an option.
#[derive(Debug, Clone, PartialEq)]
pub enum OptionChoice {
    Index(usize),
    Value(String),
    Label(String),
}

/// Why a session ended: the same kinds of ends as the RDP and VNC libraries have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndReason {
    /// [`crate::WebSession::close`] was called: the person ended it.
    ClientDisconnect,
    /// The agent closed the session it opened.
    AgentDisconnect,
    /// The application ended it for a reason of its own: the caller's stable code, which readers match on, and its text,
    /// which they only show.
    Application { code: &'static str, text: String },
    /// The browser ended by itself (crashed, killed, or its pipe broke).
    BrowserExited,
}

impl EndReason {
    /// The code in the desktop view's table (`desktop_view.rs`).
    pub fn code(&self) -> &'static str {
        match self {
            EndReason::ClientDisconnect => "client_disconnected",
            EndReason::AgentDisconnect => "agent_disconnected",
            EndReason::Application { code, .. } => code,
            EndReason::BrowserExited => "browser_ended",
        }
    }
    pub fn message(&self) -> String {
        match self {
            EndReason::ClientDisconnect => "closed by the user".into(),
            EndReason::AgentDisconnect => "closed by the agent".into(),
            EndReason::Application { text, .. } => text.clone(),
            EndReason::BrowserExited => "the browser ended".into(),
        }
    }
}
