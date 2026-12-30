//! The console sessions of the agents and of the person, and what an agent does in them.
//!
//! The structure is the VNC tools' (`partnerit-vnc-tools`): one lease per session, the person's custody, the workspace gate,
//! the approval gate. The terminal is a core's own (`partnerit_term_proto::TermSession` drives it), so the window attaches to
//! it as to an SSH session.
//!
//! What is different from both:
//! - No exit code and no marker. After an input the call waits for a recognised prompt or for silence, and says which
//!   ([`Ended`]).
//! - A password question of the device goes to the person ([`ConsoleResponder`]) and the answer goes to the wire, while every
//!   input of an agent is refused.
//! - Long answers are paged through with Space.
//! - A full-screen program (a switch's menu, a boot manager, `top` behind a serial port) has no last line that ends an answer: the
//!   call waits until the screen is still and returns it as a text screenshot, as the SSH tools do
//!   (`partnerit_tool_common::screenshot`). Its page says nothing of who may read it, so a conversation gets only a page that
//!   began after it got the console ([`Reader::since`]).
//! - An entry of a menu is judged by its words, typed or highlighted (`partnerit_tool_common::menu`).

use crate::guard::{self, At};
use crate::prompt::{self, PromptKind, Waits};
use crate::rules;
use crate::serial::{self, Line, LineRequest};
use crate::transport::{self, End, Far, Wire};
use partnerit_approvals::operator::{self, refusal_text, NO_OPERATOR_WINDOW};
use partnerit_approvals::Approvals;
use partnerit_audit::{Event, HeldMenu, Writer};
use partnerit_core_client::{AttachOptions, Client, OWNER_LABEL};
use partnerit_credentials::Secret;
use partnerit_desktop_tools::ctx::{event, record, record_with};
use partnerit_desktop_tools::gate::{Gate, GateCall, NoExecutors, SecretCall};
use partnerit_desktop_tools::guard::{bare_secret, written, Block, ANY_SHELL};
use partnerit_desktop_tools::lease::{LeaseBook, Ticket};
use partnerit_desktop_tools::shield::{Shield, SinkSlot};
use partnerit_desktop_tools::{code, now_ms, same_host, shown, valid_session_name, DesktopCtx, Fail, Transport};
use partnerit_gate::report::{Note, UnmeasuredAction};
use partnerit_gate::HoldItem;
use partnerit_identity::ConversationId;
use partnerit_lease::{Consent, LeaseError, ReleaseOutcome};
use partnerit_pty::server::Core;
use partnerit_secrets::IncidentSink;
use partnerit_term_proto::{Baseline, Before, ModelStatus, PreSendCheck, ScreenModel, ScreenView, SendRequest, SessionConfig, TermError, TermSession, TypedInput};
use partnerit_tool_common::attempt::Attempt;
use partnerit_tool_common::limits::{missing, out_of_range};
use partnerit_tool_common::menu::{self, Selected};
use partnerit_tool_common::screenshot;
use partnerit_tool_common::workspace::{Address, GateSlot, Passage, SessionStanding, Unanswered, WorkspaceGate, ANSWER_LIMIT};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

mod person;
pub use person::{InputError, PersonInfo, PersonOpen, PersonOpened};

/// The word of the sessions' family: leases, hand-over, workspaces, holds.
pub const PROTOCOL: &str = "console";
pub const TELNET_PORT: u16 = 23;
/// Consoles open at once: each has a terminal with its history.
pub const MAX_SESSIONS: usize = 32;
/// Longest wait for another call on the same session.
const LOCK_WAIT: Duration = Duration::from_secs(180);
/// The most characters of one `send`.
const MAX_TEXT: usize = 16 * 1024;
/// The most lines of output in one result.
pub const MAX_LINES: i64 = 1000;
const DEFAULT_LINES: i64 = 300;
/// How many pages of `--More--` one call goes through.
pub const MAX_PAGES: i64 = 100;
const DEFAULT_PAGES: i64 = 10;
/// A prompt with the name seen before ends the answer after this much silence, another recognised line after the longer one:
/// a device draws them in pieces.
const KNOWN_QUIET: Duration = Duration::from_millis(150);
const NEW_QUIET: Duration = Duration::from_millis(500);
/// A full-screen program's page that never rests (a clock, a counter) is shown after this long. Over a serial line a page takes
/// long: 50 rows of 160 characters at 9600 baud about eight seconds.
const SETTLE: Duration = Duration::from_secs(2);
const SETTLE_SERIAL: Duration = Duration::from_secs(10);
/// The lines above the screen in which a secret that goes on on it is found, as for the SSH tools.
const LEAD_LINES: usize = 1000;
/// How often a password is asked for in one call: the device asks again after a wrong one.
const PASSWORD_ROUNDS: usize = 3;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---------------------------------------------------------------------------------------------------------------
// Settings and answers

/// How a console is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface {
    Telnet,
    Serial,
}

impl Interface {
    /// `telnet` or `serial`: the word of the tools, the records and the knowledge base.
    pub fn as_str(self) -> &'static str {
        match self {
            Interface::Telnet => "telnet",
            Interface::Serial => "serial",
        }
    }

    /// Whether what is typed travels readable over a network.
    pub fn over_network(self) -> bool {
        self == Interface::Telnet
    }
}

/// What to open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    Telnet { host: String, port: u16 },
    Serial { port: String, line: Line },
}

impl Destination {
    /// A Telnet server, checked.
    pub fn telnet(host: &str, port: Option<i64>) -> Result<Destination, Fail> {
        let host = host.trim().trim_start_matches('[').trim_end_matches(']');
        let name = host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) && !host.starts_with(['-', '.']) && !host.is_empty();
        if !name && host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(Fail::usage(format!("`host` is '{}': it has to be the DNS name or the IP address of the device. Nothing was done. Ask the user for the host.", shown(host))));
        }
        let port = match port {
            None => TELNET_PORT,
            Some(p) => u16::try_from(p).ok().filter(|p| *p > 0).ok_or_else(|| Fail::usage(out_of_range("port", p, 1, 65535, "", "a TCP port number has to fit in 16 bits and 0 is not a port to connect to", "Ask the user for the port, or leave it out for 23. A console server has a port of its own for each device.")))?,
        };
        Ok(Destination::Telnet { host: host.to_string(), port })
    }

    /// A serial port with its settings, checked. Whether there is such a port shows when it is opened.
    pub fn serial(port: &str, line: &LineRequest) -> Result<Destination, Fail> {
        if port.trim().is_empty() || port.len() > 512 || port.chars().any(char::is_control) {
            return Err(Fail::usage(missing("port", "the serial port of the core's computer to open", "Take a name from the `ports` of tmux_console_list.")));
        }
        Ok(Destination::Serial { port: port.trim().to_string(), line: line.line().map_err(Fail::usage)? })
    }

    pub fn interface(&self) -> Interface {
        match self {
            Destination::Telnet { .. } => Interface::Telnet,
            Destination::Serial { .. } => Interface::Serial,
        }
    }

    /// `host:port`, or the port's name.
    pub fn label(&self) -> String {
        match self {
            Destination::Telnet { host, port } if host.contains(':') => format!("[{host}]:{port}"),
            Destination::Telnet { host, port } => format!("{host}:{port}"),
            Destination::Serial { port, .. } => port.clone(),
        }
    }

    /// The host of the records and of the sessions' names: the server, or the last part of the port's name.
    fn host(&self) -> String {
        match self {
            Destination::Telnet { host, .. } => host.clone(),
            Destination::Serial { port, .. } => port.rsplit(['/', '\\']).next().unwrap_or(port).to_string(),
        }
    }

    /// The name of a session without `ai-` or `user-`.
    fn base_name(&self, label: Option<&str>) -> String {
        let clean = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).take(40).collect::<String>().trim_matches('-').to_string();
        let first = |s: &str| if s.parse::<std::net::IpAddr>().is_ok() { s.to_string() } else { s.split('.').next().unwrap_or(s).to_string() };
        let base = label.map(|l| clean(&first(l))).filter(|l| !l.is_empty()).unwrap_or_else(|| match self {
            Destination::Telnet { host, .. } => clean(&first(host)),
            // The names under `by-id` repeat what the adapter says of itself; its serial number tells it from another one.
            Destination::Serial { .. } => {
                let h = self.host();
                let id = h.trim_start_matches("usb-").split("-if").next().unwrap_or(&h);
                clean(&id.chars().skip(id.chars().count().saturating_sub(24)).collect::<String>())
            }
        });
        match self {
            Destination::Telnet { port: TELNET_PORT, .. } => format!("{base}-telnet"),
            Destination::Telnet { port, .. } => format!("{base}-telnet-{port}"),
            Destination::Serial { .. } => format!("{base}-serial"),
        }
    }

    /// The way in as the workspace gate compares it.
    fn address(&self, account: Option<&str>) -> Address {
        match self {
            Destination::Telnet { .. } => Address::new(self.label(), account),
            Destination::Serial { .. } => Address::new(self.host(), None),
        }
    }

    fn same(&self, other: &Destination) -> bool {
        match (self, other) {
            (Destination::Telnet { host: a, port: p }, Destination::Telnet { host: b, port: q }) => p == q && same_host(a, b),
            (Destination::Serial { port: a, .. }, Destination::Serial { port: b, .. }) => a == b,
            _ => false,
        }
    }
}

/// The device's password question for the person's window.
#[derive(Debug, Clone)]
pub struct PasswordRequest {
    pub session: String,
    pub interface: Interface,
    /// `host:port` or the serial port.
    pub target: String,
    /// The account that was typed before it, when the agent named one.
    pub account: Option<String>,
    /// The device's own words (`Password:`), from an untrusted device.
    pub prompt: String,
}

pub type PasswordAnswer = partnerit_desktop_tools::PasswordAnswer<Secret>;
pub type PasswordFuture = partnerit_desktop_tools::PasswordFuture<Secret>;

/// Whoever answers a device's password question: the application's window, or the test driver's script.
pub trait ConsoleResponder: Send + Sync {
    fn password(&self, req: PasswordRequest) -> PasswordFuture;
    /// Whether an operator window is attached; see the VNC tools' `VncResponder`.
    fn operator_attached(&self) -> bool {
        true
    }
    /// The question of `session` is over without an answer: the session ended or the person took it.
    fn withdraw(&self, _session: &str) {}
}

/// Settings of the console layer. Set by the application (and by tests); never from tool parameters.
#[derive(Clone)]
pub struct ConsoleSettings {
    pub lease_ttl: Duration,
    pub connect_timeout: Duration,
    /// Silence that ends an answer whose end is not recognised.
    pub silence: Duration,
    /// Columns and rows of an agent's console. Wide and high: a device that takes its page from it pages less.
    pub size: (u16, u16),
    pub user_id: Option<String>,
    /// For the tests: a path that is opened without a look at the list of ports (their pseudo-terminals are in none).
    pub any_device: bool,
}

impl Default for ConsoleSettings {
    fn default() -> ConsoleSettings {
        ConsoleSettings { lease_ttl: partnerit_lease::DEFAULT_TTL, connect_timeout: Duration::from_secs(10), silence: Duration::from_secs(3), size: (160, 50), user_id: None, any_device: false }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Sessions

/// One console.
pub struct ConsoleSession {
    pub(crate) ctx: Arc<DesktopCtx>,
    pub to: Destination,
    /// The device file of a serial port.
    pub device: Option<String>,
    pub address: String,
    pub(crate) term: TermSession,
    wire: Wire,
    /// The account to type at the device's login question.
    account: Option<String>,
    judge: Arc<Judge>,
    paused: AtomicBool,
    paused_by: Mutex<Option<(String, u64)>>,
    action: tokio::sync::Mutex<()>,
    created_ms: u64,
    /// What an agent has read.
    reader: Mutex<Option<Reader>>,
    /// The line of a password question the person did not answer: it is not asked again.
    declined: Mutex<Option<u64>>,
    account_typed: AtomicBool,
    pub(crate) person: Option<person::PersonState>,
    passage: Passage,
}

/// Who reads a console.
struct Reader {
    who: ConversationId,
    /// The line their next output begins with.
    next: u64,
    /// The first line that is theirs: what stands above it was there before they got the console.
    first: u64,
    /// The terminal when they got it. `None`: they opened the console, and everything on it is theirs.
    since: Option<Baseline>,
}

impl Reader {
    fn opened(who: &ConversationId) -> Reader {
        Reader { who: who.clone(), next: 0, first: 0, since: None }
    }

    fn since(who: &ConversationId, b: Baseline) -> Reader {
        Reader { who: who.clone(), next: b.line, first: b.line, since: Some(b) }
    }

    /// The first line of theirs from `from` on, as the terminal is now. Line numbers count from another place after a full-screen
    /// program that was on the screen when they got the console has left, or after a repaint: then what can be told to be
    /// theirs begins at the cursor's line.
    fn readable(&mut self, from: u64, m: &ScreenModel) -> u64 {
        if let Some(b) = self.since {
            if b.generation != m.generation() || b.page.is_some() && b.page != m.page() {
                let line = m.first_line_after_repaint().filter(|_| b.generation != m.generation()).unwrap_or(m.line_now());
                let repainted = b.generation != m.generation();
                // What the page left on the alternate screen stays older than they are.
                let alternate_pages = if repainted { m.alternate_pages() } else { b.alternate_pages };
                *self = Reader::since(&self.who, Baseline { generation: m.generation(), line, page: m.page().filter(|_| repainted), alternate_pages });
            }
        }
        from.max(self.first)
    }
}

/// The guard's memory of one session, which the check right before the typing shares.
#[derive(Default)]
struct Judge {
    /// The last prompt: its kind and its name.
    prompt: Mutex<Option<(PromptKind, String)>>,
    /// The last thing the cursor stood at was no recognised prompt ([`At::unrecognised`]).
    unrecognised: AtomicBool,
    /// Whose command was approved, from the command until the next prompt, the next input that answers no question of the device
    /// ([`Judge::before_typing`]) or a change of the control: the answers to its questions belong to that approval.
    approved: Mutex<Option<ConversationId>>,
    /// The running call has an approval for what it types.
    permit: AtomicBool,
    /// The running call types a key that runs the line without being Enter.
    ends: AtomicBool,
    /// What the input selects in the menu on the screen ([`ConsoleSession::selects`]). Set once, when the session is there.
    menu: OnceLock<MenuCheck>,
    /// The menu entry that the running call was judged with.
    entry: Mutex<Option<String>>,
}

type MenuCheck = Box<dyn Fn(&TypedInput) -> Option<Selected> + Send + Sync>;

impl Judge {
    /// `who`: who types. The check right before the typing asks only about the line, and names nobody.
    fn at(&self, question: Option<String>, who: Option<&ConversationId>) -> At {
        let approved = who.is_some() && lock(&self.approved).as_ref() == who;
        At { prompt: lock(&self.prompt).as_ref().map(|p| p.0), unrecognised: self.unrecognised.load(Ordering::SeqCst), question, approved }
    }

    /// An input is about to be typed. One that needed no approval ends the last one, unless it answers what the device asks: at a
    /// prompt that is not recognised nothing else tells that the approved command has ended, and what is typed there may be the next
    /// command, whose questions nobody approved. `turns_a_page`: a single key at a page of the command's output.
    fn before_typing(&self, approved: bool, waits: &Waits, turns_a_page: bool) {
        if !approved && *waits != Waits::Question && !(*waits == Waits::Pager && turns_a_page) {
            self.end_approval();
        }
    }

    /// The control changed, or another input than an answer follows: what the device asks now may have another cause than the
    /// approved command.
    fn end_approval(&self) {
        *lock(&self.approved) = None;
    }
}

/// The last check, in one step with the typing: the device can write to the line between the judgement and the keys.
struct LastCheck(Arc<Judge>);

impl PreSendCheck for LastCheck {
    fn check(&self, req: &SendRequest<'_>) -> Result<(), String> {
        // Also with an approval: it is for the entry that was highlighted then.
        if let Some(now) = req.typed.and_then(|t| self.0.menu.get()?(t)) {
            if lock(&self.0.entry).as_ref() != Some(&now.says) {
                return Err("the menu on the device's console changed while the call was being prepared, and what the keys would choose now needs the user's approval. Nothing was sent. Read the console and call again.".into());
            }
        }
        if self.0.permit.load(Ordering::SeqCst) {
            return Ok(());
        }
        let Some(t) = req.typed else { return Ok(()) };
        match guard::typed(t, self.0.ends.load(Ordering::SeqCst), &self.0.at(None, None)) {
            None => Ok(()),
            Some(_) => Err("the line on the device's console changed while the call was being prepared, and what Enter would run now needs the user's approval. Nothing was sent. Read the console and call again.".into()),
        }
    }
}

impl ConsoleSession {
    pub fn name(&self) -> String {
        self.ctx.name()
    }

    pub fn id(&self) -> u64 {
        self.ctx.id
    }

    pub fn interface(&self) -> Interface {
        self.to.interface()
    }

    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    fn server(&self) -> String {
        match &self.to {
            Destination::Telnet { .. } => format!("Telnet {} ({})", self.to.label(), self.name()),
            Destination::Serial { .. } => format!("serial port {} ({})", self.to.label(), self.name()),
        }
    }

    pub fn end(&self) -> Option<End> {
        self.wire.end()
    }

    fn end_text(&self) -> Option<String> {
        self.wire.end().map(|e| e.text)
    }

    /// What the device waits for now; a prompt is remembered.
    fn waits(&self) -> Waits {
        self.term.with_model(|m| self.waits_on(m))
    }

    fn waits_on(&self, m: &ScreenModel) -> Waits {
        let (before, after) = m.cursor_line();
        if !after.trim().is_empty() || m.alternate_screen() || !m.is_live() {
            return Waits::Unknown;
        }
        match prompt::read(&before) {
            // The last row of a page that a program draws on the main screen. Its questions stay questions: many a device asks for
            // the login and the password on a page of its own.
            Waits::Prompt(_) | Waits::Pager if m.full_screen() => Waits::Unknown,
            // `All data will be erased. Press any key to continue` is no page to turn.
            Waits::Pager if prompt::asks_for_a_key(&before) && rules::dangerous_question(&self.around(m)) => Waits::Question,
            w => w,
        }
    }

    /// The cursor's line with the lines above it that belong to it: at most three, and none from before the line with the last
    /// prompt, where an earlier question of another command may still stand.
    fn around(&self, m: &ScreenModel) -> String {
        let name = lock(&self.judge.prompt).as_ref().map(|p| p.1.clone()).filter(|n| !n.is_empty());
        let l = m.lines_from(m.line_now().saturating_sub(3)).0;
        let from = name.and_then(|n| l.iter().rposition(|l| prompt::stem(l) == n && prompt::after_prompt(l).is_some())).unwrap_or(0);
        l[from..].iter().filter(|l| !l.trim().is_empty()).cloned().collect::<Vec<_>>().join("\n")
    }

    /// The prompt's name when the cursor stands at one.
    fn stem(&self) -> String {
        self.term.with_model(|m| prompt::stem(&m.cursor_line().0))
    }

    fn note_prompt(&self, w: &Waits) {
        if let Waits::Prompt(k) = w {
            *lock(&self.judge.prompt) = Some((*k, self.stem()));
            self.judge.end_approval();
        }
        // A line that an agent is typing is not recognised either, and says nothing about the prompt in front of it.
        if *w != Waits::Unknown || self.term.typed_keys::<&str>(&[]).pending().is_empty() {
            self.judge.unrecognised.store(*w == Waits::Unknown, Ordering::SeqCst);
        }
    }

    /// The question the cursor stands at, with what is [`ConsoleSession::around`] it.
    fn question(&self) -> Option<String> {
        self.term.with_model(|m| (self.waits_on(m) == Waits::Question).then(|| self.around(m)))
    }

    fn line_now(&self) -> u64 {
        self.term.with_model(|m| m.line_now())
    }

    fn full_screen(&self) -> bool {
        self.term.with_model(|m| m.full_screen())
    }

    /// The screen with the rows marked that the reader may not see.
    fn seen(&self, lead: usize) -> Result<ScreenView, TermError> {
        let since = {
            let mut r = lock(&self.reader);
            let r = r.as_mut().ok_or(TermError::ScreenUnknown)?;
            self.term.with_model(|m| r.readable(0, m));
            r.since
        };
        match since {
            None => self.term.view(lead, None),
            Some(b) => self.term.view_since(lead, b),
        }
    }

    /// The risky entry that `typed` selects in the menu on the screen. At a prompt there is no menu.
    fn selects(&self, typed: &TypedInput) -> Option<Selected> {
        if matches!(self.waits(), Waits::Prompt(_)) {
            return None;
        }
        let mut view = self.term.with_model(|m| m.view(0));
        let seen = self.seen(0).ok();
        for (i, r) in view.screen.iter_mut().enumerate() {
            r.hidden = seen.as_ref().and_then(|s| s.screen.get(i)).is_none_or(|s| s.hidden);
        }
        let lines = view.screen.iter().map(|r| if r.hidden { String::new() } else { r.text.clone() }).collect();
        menu::selects(&menu::Screen { lines, view }, typed)
    }
}

/// What the screen shows, to tell a change.
type Sight = (u64, u64, String, String);

fn sight(m: &ScreenModel) -> Sight {
    let (before, after) = m.cursor_line();
    // A device that writes a line without end changes its end.
    let cut = before.char_indices().rev().nth(300).map_or(0, |(i, _)| i);
    // A page changes anywhere, and a menu maybe only in its colours.
    let after = if m.full_screen() { Some(m.view(0)).map(|v| format!("{} {:?}", v.text, v.highlights)).unwrap_or_default() } else { after };
    (m.generation(), m.line_now(), format!("{}:{}", before.len(), &before[cut..]), after)
}

/// How the wait for an answer ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ended {
    /// `prompt`, `pager`, `question`, `login`, `password`, `full_screen_program`, `silence`, `timeout`, `closed`.
    how: &'static str,
    /// Whether the device certainly finished: its known prompt came, or a line that waits for an answer.
    certain: bool,
}

/// What a call gives back of the console.
struct Followed {
    ended: Ended,
    output: Vec<String>,
    notes: Vec<String>,
    /// The person was asked for a password: `provided`, `cancelled`, `no_operator_window`.
    password: Option<&'static str>,
}

/// How long and how far a call follows the device.
#[derive(Clone, Copy)]
struct Follow {
    deadline: Instant,
    pages: i64,
    /// Whether something has to change first (after an input).
    after_input: bool,
}

/// A session as listed for an agent or the sessions panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub name: String,
    pub id: u64,
    /// The fixed audit key (`console-<uid>`): what a held call's `session` carries.
    pub key: String,
    pub interface: &'static str,
    /// `host:port`, or the name of the serial port.
    pub target: String,
    /// The device file of a serial port.
    pub device: Option<String>,
    /// The settings of a serial line: `9600 8N1`.
    pub line: Option<String>,
    /// The terminal the window attaches to.
    pub address: String,
    /// `READY`, `PAUSED`, `ENDED`.
    pub state: &'static str,
    pub encrypted: bool,
    pub holder: Option<ConversationId>,
    pub idle_secs: u64,
    pub created_ms: u64,
    pub paused_by: Option<String>,
    pub paused_since_ms: Option<u64>,
    pub account: Option<String>,
    pub person: Option<PersonInfo>,
}

/// All consoles of this core.
pub struct ConsoleManager {
    me: Weak<ConsoleManager>,
    pty: Arc<Core>,
    client: Client,
    audit: Arc<Writer>,
    responder: Arc<dyn ConsoleResponder>,
    settings: ConsoleSettings,
    book: LeaseBook,
    sessions: Mutex<Vec<Arc<ConsoleSession>>>,
    ended: Mutex<HashMap<String, (String, Option<ConversationId>)>>,
    workspace_gate: GateSlot,
    next_id: AtomicU64,
    connect_lock: tokio::sync::Mutex<()>,
    gate: Gate,
    incidents: Arc<SinkSlot>,
    watchers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

/// What one call wants of the end of an answer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Wanted {
    /// Longest wait, seconds.
    pub wait: Option<i64>,
    /// Pages of `--More--`.
    pub pages: Option<i64>,
    /// Lines of output.
    pub lines: Option<i64>,
    /// The text screenshot, also when no full-screen program runs.
    pub as_shown: bool,
}

impl Wanted {
    fn follow(&self, default_wait: u64) -> Result<Follow, Fail> {
        let wait = match self.wait {
            None => default_wait,
            Some(w) if (0..=600).contains(&w) => w as u64,
            Some(w) => return Err(Fail::usage(out_of_range("wait_seconds", w, 0, 600, "seconds", "a call may not wait longer than ten minutes", "Call tmux_console_read again to go on waiting."))),
        };
        let pages = match self.pages {
            None => DEFAULT_PAGES,
            Some(p) if (0..=MAX_PAGES).contains(&p) => p,
            Some(p) => return Err(Fail::usage(out_of_range("pages", p, 0, MAX_PAGES, "pages", "a longer answer would not fit one result", "Go on with tmux_console_read, or filter the output on the device (| include, | match)."))),
        };
        Ok(Follow { deadline: Instant::now() + Duration::from_secs(wait), pages, after_input: false })
    }

    fn lines(&self) -> Result<usize, Fail> {
        match self.lines {
            None => Ok(DEFAULT_LINES as usize),
            Some(l) if (1..=MAX_LINES).contains(&l) => Ok(l as usize),
            Some(l) => Err(Fail::usage(out_of_range("lines", l, 1, MAX_LINES, "lines", "a longer answer would not fit one result", "Read it in parts, or filter the output on the device."))),
        }
    }
}

impl ConsoleManager {
    /// `pty` is the core's terminals and `client` the services' connection to them (in this process).
    pub fn new(pty: Arc<Core>, client: Client, audit: Arc<Writer>, responder: Arc<dyn ConsoleResponder>, settings: ConsoleSettings) -> Arc<ConsoleManager> {
        let incidents = SinkSlot::new(Arc::new(partnerit_secrets::AuditSink::new(audit.clone())));
        Arc::new_cyclic(|me| ConsoleManager {
            me: me.clone(),
            pty,
            client,
            audit,
            responder,
            book: LeaseBook::new(settings.lease_ttl),
            settings,
            sessions: Mutex::default(),
            ended: Mutex::default(),
            workspace_gate: GateSlot::default(),
            next_id: AtomicU64::new(1),
            connect_lock: tokio::sync::Mutex::new(()),
            gate: Gate::new(),
            incidents,
            watchers: Mutex::default(),
        })
    }

    /// Connects the approval gate. Without it a call that needs the user's approval is refused, fail closed.
    pub fn set_approvals(&self, approvals: Arc<Approvals>) -> bool {
        self.gate.set(approvals)
    }

    pub fn set_incident_sink(&self, sink: Arc<dyn IncidentSink>) {
        self.incidents.set(sink);
    }

    pub fn set_workspace_gate(&self, gate: Arc<dyn WorkspaceGate>) -> bool {
        self.workspace_gate.set(gate)
    }

    fn all(&self) -> Vec<Arc<ConsoleSession>> {
        lock(&self.sessions).clone()
    }

    fn by_name(&self, name: &str) -> Option<Arc<ConsoleSession>> {
        self.all().into_iter().find(|s| s.name() == name)
    }

    fn by_id(&self, id: u64) -> Option<Arc<ConsoleSession>> {
        self.all().into_iter().find(|s| s.id() == id)
    }

    /// The named session, for the window.
    pub fn session(&self, name: &str) -> Option<Arc<ConsoleSession>> {
        self.by_name(name)
    }

    fn shield(&self, s: &ConsoleSession, who: &ConversationId, tool: &'static str) -> Shield {
        let (w, wh) = s.ctx.incident_parties(Some(who));
        Shield::new(Some(s.ctx.clone()), w, wh, tool)
    }

    fn done(&self, mut sh: Shield, r: Result<Value, Fail>) -> Result<Value, Fail> {
        let r = sh.result(r);
        sh.finish(&self.incidents);
        r
    }

    // ---- leases

    fn lease(&self, s: &ConsoleSession, who: &ConversationId, reservation: Duration) -> Result<Ticket<'_>, Fail> {
        let ttl = self.settings.lease_ttl.as_secs();
        let ticket = self
            .book
            .acquire(&self.audit, &s.ctx, who, reservation, |prev| {
                format!(
                    "NOTE: took over console '{}' from another conversation ({}): it released the session or was idle for more than {ttl} s. The device is in the mode IT left (a configuration mode, a privileged login, a half-typed line). Read the console and find out the state first.",
                    s.name(),
                    prev.id8()
                )
            })
            .map_err(|e| self.busy(s, who, e))?;
        // The approval of the conversation that had the console before does not come back with it either.
        let mut approved = lock(&s.judge.approved);
        if approved.as_ref().is_some_and(|a| a != who) {
            *approved = None;
        }
        drop(approved);
        Ok(ticket)
    }

    fn busy(&self, s: &ConsoleSession, who: &ConversationId, e: LeaseError) -> Fail {
        let (holder, idle_secs, requester_lost_it) = match e {
            LeaseError::HeldByOther { holder, idle_secs, requester_lost_it } => (holder, idle_secs, requester_lost_it),
            LeaseError::HeldByPerson { delegated_to, requester_lost_it, .. } => return self.person_refused(s, who, delegated_to, requester_lost_it),
        };
        record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "console_lease_refused", json!({"holder": holder, "idle_secs": idle_secs}));
        let ttl = self.settings.lease_ttl.as_secs();
        let first = if requester_lost_it {
            format!("This conversation LOST console '{}' to another agent conversation ({holder}), after {ttl} s of idle time of this conversation or by the user's takeover. NOTHING was sent.", s.name())
        } else {
            format!("Console '{}' is held by another agent conversation ({holder}). NOTHING was sent to the device.", s.name())
        };
        Fail::new(
            code::NOT_OWNER,
            "held_by_other_conversation",
            format!(
                "session={} state=HELD_BY_AGENT owner={holder} idle={idle_secs}s\n{first}\nDo not fight for the session; ask the user what to do next:\n  - wait: the session becomes free after {ttl} s of idle time of the other conversation (or when it releases it)\n  - take over: only the user can do that, in the application's sessions panel (the other conversation then loses the session)\nA serial port and many consoles take one user at a time: do not open a second connection.",
                s.name()
            ),
        )
        .with("session", json!(s.name()))
        .with("state", json!("HELD_BY_AGENT"))
        .with("holder", json!(holder))
        .with("idle_secs", json!(idle_secs))
    }

    /// The user's takeover from the sessions panel. Not a tool. Returns the previous holder.
    pub fn takeover(&self, name: &str, who: &ConversationId, consent: Consent) -> Result<Option<ConversationId>, LeaseError> {
        let Some(s) = self.by_name(name) else { return Ok(None) };
        let acq = self.book.leases().takeover(&s.id(), who, consent, 0)?;
        s.term.end_turn();
        s.judge.end_approval();
        s.ctx.set_actor(who);
        if acq.forced || acq.previous_holder.is_some() {
            event(&self.audit, &s.ctx, Event::LeaseTakenOver { from: acq.previous_holder.clone() });
        }
        Ok(acq.previous_holder)
    }

    // ---- choosing a session

    fn setup_instructions() -> &'static str {
        "Ask the user which device it is: for Telnet the host and the port, for a serial port the name (tmux_console_list shows the ports) and the speed. NEVER ask for a password. Then call tmux_console_connect."
    }

    fn resolve(&self, who: &ConversationId, name: Option<&str>) -> Result<Arc<ConsoleSession>, Fail> {
        // An agent in a workspace: a session it may not use is not there, with the words of a name that does not exist.
        let gated = self.workspace_gate.of(who).is_some();
        let all: Vec<_> = if gated { self.all().into_iter().filter(|s| self.workspace_gate.usable(who, PROTOCOL, &s.name())).collect() } else { self.all() };
        if let Some(n) = name {
            if let Some(s) = all.iter().find(|s| s.name() == n) {
                return Ok(s.clone());
            }
            let ended = lock(&self.ended).get(n).filter(|(_, opener)| !gated || opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
            let msg = match ended {
                Some(why) => format!("Console '{}' has ended: {why}. {}", shown(n), Self::setup_instructions()),
                None => format!(
                    "There is no console '{}'. Consoles: {}. {}",
                    shown(n),
                    if all.is_empty() { "none".into() } else { all.iter().map(|s| s.name()).collect::<Vec<_>>().join(", ") },
                    Self::setup_instructions()
                ),
            };
            return Err(Fail::new(code::NOT_AVAILABLE, "no_session", msg));
        }
        let mine: Vec<_> = all.iter().filter(|s| self.book.leases().describe(&s.id(), who).is_this_conversation()).cloned().collect();
        if mine.len() == 1 {
            return Ok(mine[0].clone());
        }
        // The person's sessions are not "the only session there is"; one that was taken back is still the one the caller means
        // when there is no other, and its lease check says so (as in the other families).
        let lost = all.iter().find(|s| s.person.is_some() && self.book.leases().taken_back_from(&s.id(), who)).cloned();
        let all: Vec<_> = all.into_iter().filter(|s| self.visible_to(s, who)).collect();
        match all.len() {
            0 => lost.ok_or_else(|| Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no open console. {}", Self::setup_instructions()))),
            1 => Ok(all[0].clone()),
            _ => Err(Fail::new(
                code::BUSY,
                "several_sessions",
                format!(
                    "Several consoles are open; name one in the `session` parameter (do not take one held by another conversation): {}",
                    all.iter().map(|s| format!("{} [{}]", s.name(), self.book.leases().describe(&s.id(), who))).collect::<Vec<_>>().join(", ")
                ),
            )),
        }
    }

    fn connected(&self, s: &ConsoleSession) -> Result<(), Fail> {
        match s.end_text() {
            None => Ok(()),
            Some(r) => Err(Fail::new(code::NOT_AVAILABLE, "session_ended", format!("Console '{}' has ended ({r}). Nothing was sent. {}", s.name(), Self::setup_instructions()))),
        }
    }

    fn not_paused(&self, s: &ConsoleSession) -> Result<(), Fail> {
        if s.paused() {
            return Err(Fail::new(code::BUSY, "paused", "The agent is paused: the user has control of the console. Nothing was sent. Wait; the user hands control back in the application.")
                .with("session", json!(s.name()))
                .pending(format!("NOT DONE — the user has control of console '{}'.", s.name()), None));
        }
        Ok(())
    }

    fn still(&self, s: &ConsoleSession, who: &ConversationId) -> Result<(), Fail> {
        self.book.leases().check(&s.id(), who).map_err(|e| self.busy(s, who, e))?;
        self.connected(s)
    }

    async fn action<'a>(&self, s: &'a ConsoleSession) -> Result<tokio::sync::MutexGuard<'a, ()>, Fail> {
        if s.term.input_held() {
            return Err(password_open(s));
        }
        match tokio::time::timeout(LOCK_WAIT, s.action.lock()).await {
            Ok(g) => Ok(g),
            Err(_) => Err(Fail::new(
                code::BUSY,
                "locked",
                format!("Another call works with console '{}' for more than {} s, and only one at a time may. Nothing was done. Call again later.", s.name(), LOCK_WAIT.as_secs()),
            )),
        }
    }

    fn term_fail(&self, s: &ConsoleSession, e: TermError) -> Fail {
        let f = match e {
            TermError::TerminalGone { .. } => Fail::new(code::NOT_AVAILABLE, "session_ended", format!("Console '{}' has ended ({}).", s.name(), s.end_text().unwrap_or_else(|| "its terminal is closed".into()))),
            TermError::InputHeld => return password_open(s),
            TermError::TurnOver => Fail::new(code::BUSY, "paused", "The user took the console while the call was running; the rest was not sent. Wait for the user.").pending(format!("NOT DONE — the user has control of console '{}'.", s.name()), None),
            TermError::LineUnknown { .. } => Fail::new(code::BUSY, "line_not_seen", "REFUSED: an editing key (Tab, an arrow, C-w, ...) can put text on the line that nobody typed, so the line has to be seen before Enter runs it. NOTHING was sent. Send the keys without Enter, look at the returned `current_line`, then send Enter in a call of its own.")
                .pending("NOT SENT — Enter would run a line the application has not seen yet.", None),
            TermError::Blocked { reason, .. } => Fail::new(code::BLOCKED, "blocked", reason),
            TermError::Usage(m) => Fail::usage(m),
            other => Fail::new(code::BUSY, "not_ready", other.to_string()),
        };
        f.with("session", json!(s.name()))
    }

    // ---- connect

    /// Opens a console for an agent. The person answers the device's password question in the window.
    pub async fn connect(&self, who: &ConversationId, to: Destination, account: Option<&str>, name: Option<&str>, wanted: Wanted) -> Result<Value, Fail> {
        let mut own = None;
        let r = self.connect_raw(who, &to, account, name, wanted, &mut own).await;
        let named = match &r {
            Ok(v) => v["session"].as_str().map(str::to_string),
            Err(f) => f.data["session"].as_str().map(str::to_string),
        };
        if let Some(sh) = own {
            return self.done(sh, r);
        }
        let sh = match named.and_then(|n| self.by_name(&n)) {
            Some(s) => self.shield(&s, who, "tmux_console_connect"),
            None => Shield::new(
                None,
                partnerit_secrets::Who { user: self.settings.user_id.clone(), conversation: Some(who.clone()) },
                partnerit_secrets::Where { system: Some(to.host()), host: Some(to.host()), session: None },
                "tmux_console_connect",
            ),
        };
        self.done(sh, r)
    }

    fn checked_account(account: Option<&str>) -> Result<Option<String>, Fail> {
        match account {
            Some(a) if a.is_empty() || a.len() > 104 || a.chars().any(|c| c.is_control() || c.is_whitespace()) => Err(Fail::usage(format!(
                "The account name '{}' is not accepted: it must not be empty, longer than 104 characters, or hold spaces or control characters. Nothing was done. Ask the user for the account name; never for the password.",
                shown(a)
            ))),
            a => Ok(a.map(str::to_string)),
        }
    }

    async fn connect_raw(&self, who: &ConversationId, to: &Destination, account: Option<&str>, name: Option<&str>, wanted: Wanted, sh: &mut Option<Shield>) -> Result<Value, Fail> {
        let account = Self::checked_account(account)?;
        let max = wanted.lines()?;
        // Checked before anything is done; counted from the moment the console is open.
        wanted.follow(30)?;
        let mut name = match name {
            Some(n) if valid_session_name(n) => n.to_string(),
            Some(n) => return Err(Fail::usage(format!("The session name '{}' is not accepted: it must be `ai-` followed by letters, digits, '-' or '_' (for example ai-core-switch). Nothing was done. Give another name, or leave `name` out.", shown(n)))),
            None => format!("ai-{}", to.base_name(None)),
        };
        let gated = self.workspace_gate.of(who);
        if let Some(gate) = &gated {
            gate.before_connect(who, &[to.address(account.as_deref())], PROTOCOL).await?;
        }
        let one = self.connect_lock.lock().await;
        if let Some(p) = self.person_session_to(to, who) {
            if !self.workspace_gate.usable(who, PROTOCOL, &p.name()) {
                return Err(Fail::new(code::NOT_OWNER, "person_session_open", "The person has this console open themselves. NOTHING was done. Do not look for another way into the device. Tell the person what you need."));
            }
            return Err(self.person_session_open(&p, who, "tmux_console_connect"));
        }
        let same = self.all().into_iter().find(|s| s.end().is_none() && s.person.is_none() && s.to.same(to));
        if let Some(s) = same {
            if self.workspace_gate.of(who).is_some() && !self.workspace_gate.usable(who, PROTOCOL, &s.name()) {
                return Err(Fail::new(code::BUSY, "already_connected", "This console is open already, and only one user at a time may have it. Nothing was done. Ask the user."));
            }
            return Err(Fail::new(code::BUSY, "already_connected", format!("Console '{}' to {} is open already; use it (tmux_console_read).", s.name(), s.to.label())).with("session", json!(s.name())));
        }
        if self.by_name(&name).is_some() {
            let base = name.clone();
            name = (2..).map(|i| format!("{base}-{i}")).find(|n| self.by_name(n).is_none()).expect("a free name");
        }
        let s = self.open(to, account, &name, Some(who), None, &Attempt::default(), json!({}), Passage::opened_by(who, &self.workspace_gate)).await?;
        // No lock is held while the person decides about the host or a password.
        drop(one);
        if let Some(gate) = &gated {
            self.identify(gate, &s, who).await?;
        }
        let follow = wanted.follow(30)?;
        let t = self.lease(&s, who, follow_time(&follow))?;
        *lock(&s.reader) = Some(Reader::opened(who));
        let _g = self.action(&s).await?;
        let turn = s.term.turn();
        let f = s.term.in_turn(turn, self.follow(&s, follow, 0, None)).await?;
        let sh = sh.insert(self.shield(&s, who, "tmux_console_connect"));
        let mut v = self.answer(&s, f, max, t.notes.clone(), sh, false);
        v["target"] = json!(s.to.label());
        v["interface"] = json!(s.interface().as_str());
        v["encrypted"] = json!(!s.interface().over_network());
        if let Destination::Serial { line, .. } = &s.to {
            v["line_settings"] = json!(line.to_string());
        }
        if s.interface().over_network() {
            note(&mut v, "Telnet is NOT encrypted: everything typed and shown crosses the network readable. When the device has SSH, prefer it.");
        }
        if v["output"].as_str().is_some_and(|o| o.trim().is_empty()) {
            note(&mut v, "The device has written nothing. A console often shows its prompt only after Enter: send tmux_console_keys [\"Enter\"]. Unreadable signs or silence after that mean another speed or line setting: ask the user, do not try them all.");
        }
        Ok(v)
    }

    /// Opens the wire and its terminal and puts the session on the list, for the agent's connect and the person's.
    #[allow(clippy::too_many_arguments)]
    async fn open(&self, to: &Destination, account: Option<String>, name: &str, who: Option<&ConversationId>, person: Option<(person::PersonState, (u16, u16))>, attempt: &Attempt, extra: Value, passage: Passage) -> Result<Arc<ConsoleSession>, Fail> {
        if self.all().len() >= MAX_SESSIONS {
            return Err(Fail::new(code::BUSY, "too_many_sessions", format!("{MAX_SESSIONS} consoles are open, which is the limit. Nothing was done. Close one that is not needed.")));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ctx = Arc::new(DesktopCtx::new(Transport::Console, id, name, self.settings.user_id.clone(), &to.host()));
        if let Some(w) = who {
            ctx.set_actor(w);
        }
        let mut data = json!({"interface": to.interface().as_str(), "target": to.label()});
        if let Destination::Serial { line, .. } = to {
            data["line"] = json!(line.to_string());
        }
        if let (Value::Object(d), Value::Object(e)) = (&mut data, extra) {
            d.extend(e);
        }
        record(&self.audit, &ctx, "console_connect", data.clone());
        let failed = |f: Fail| {
            let mut d = data.clone();
            d["reason"] = json!(f.kind);
            record(&self.audit, &ctx, "console_connect_failed", d);
            f.with("target", json!(to.label()))
        };
        let far = tokio::select! {
            biased;
            _ = attempt.cancelled() => return Err(failed(cancelled(to))),
            r = self.dial(to) => r.map_err(&failed)?,
        };
        let (to, device) = match &far {
            Far::Telnet(_) => (to.clone(), None),
            // The name that stays, whatever name it was opened by.
            Far::Serial(p) => (Destination::Serial { port: p.name.clone(), line: p.line }, Some(p.device.clone())),
        };
        let size = person.as_ref().map_or(self.settings.size, |p| p.1);
        let mut labels = BTreeMap::new();
        labels.insert(OWNER_LABEL.to_string(), self.client.owner().to_string());
        labels.insert("partnerit.kind".to_string(), PROTOCOL.to_string());
        labels.insert("partnerit.session".to_string(), name.to_string());
        let shown = vec![to.interface().as_str().to_string(), to.label()];
        let terminal = |e: String| Fail::new(code::BUSY, "terminal_failed", format!("The console's terminal could not be made ({e}). The connection was closed."));
        let (wire, address) = transport::start(&self.pty, far, size, labels, shown).map_err(|e| failed(terminal(e)))?;
        let judge = Arc::new(Judge::default());
        let cfg = SessionConfig {
            // The waits after an input are this module's ([`ConsoleManager::ended`]).
            keys_wait: Duration::ZERO,
            raw_wait: Duration::ZERO,
            pre_send: Arc::new(LastCheck(judge.clone())),
            ..SessionConfig::default()
        };
        let term = async {
            let (att, sub) = self.client.attach(&address, AttachOptions::new(size.0, size.1)).await.map_err(|e| e.to_string())?;
            TermSession::open(self.client.clone(), att, sub, size.0, size.1, cfg).await.map_err(|e| e.to_string())
        }
        .await;
        let term = match term {
            Ok(t) => t,
            Err(e) => {
                // Why the far end ended it, if it did, before the close says otherwise.
                let lost = wire.end().filter(|e| e.code != "ended");
                wire.close("failed", "the terminal could not be used");
                let _ = self.client.rm(&address).await;
                let f = match lost {
                    Some(end) => Fail::new(code::BUSY, "connect_failed", format!("{} answered and then the connection ended: {}. Tell the user.", to.label(), end.text)),
                    None => terminal(e),
                };
                return Err(failed(f));
            }
        };
        let s = Arc::new(ConsoleSession {
            ctx,
            to,
            device,
            address,
            term,
            wire,
            account,
            judge,
            paused: AtomicBool::new(false),
            paused_by: Mutex::default(),
            action: tokio::sync::Mutex::new(()),
            created_ms: now_ms(),
            reader: Mutex::default(),
            declined: Mutex::default(),
            account_typed: AtomicBool::new(false),
            person: person.map(|p| p.0),
            passage,
        });
        let of = Arc::downgrade(&s);
        let _ = s.judge.menu.set(Box::new(move |t| of.upgrade()?.selects(t)));
        if let Some(p) = &s.person {
            if let Some(h) = &p.host_id {
                s.ctx.set_host_id(h);
            }
            // Before the session is in the list, where an agent could take its lease first.
            self.hold_for_person(s.id(), p);
        }
        lock(&self.sessions).push(s.clone());
        lock(&self.ended).remove(name);
        self.watch_end(&s);
        event(&self.audit, &s.ctx, Event::SessionOpened { transport: PROTOCOL.into() });
        data["target"] = json!(s.to.label());
        record(&self.audit, &s.ctx, "console_connected", data);
        Ok(s)
    }

    async fn dial(&self, to: &Destination) -> Result<Far, Fail> {
        match to {
            Destination::Telnet { host, port } => {
                let limit = self.settings.connect_timeout;
                match tokio::time::timeout(limit, TcpStream::connect((host.as_str(), *port))).await {
                    Ok(Ok(s)) => Ok(Far::Telnet(s)),
                    Ok(Err(e)) => Err(Fail::new(code::BUSY, "connect_failed", format!("No Telnet connection to {}: {e}. Tell the user what failed; do not try other addresses or ports.", to.label()))),
                    Err(_) => Err(Fail::new(code::TIMEOUT, "connect_timed_out", format!("No Telnet connection to {}: no answer within {} s. The host may be off or a firewall may drop the port. Tell the user.", to.label(), limit.as_secs()))),
                }
            }
            Destination::Serial { port, line } => {
                let r = if self.settings.any_device { serial::open_device(port, std::path::Path::new(port), *line) } else { serial::open(port, *line) };
                r.map(Far::Serial).map_err(|e| {
                    let f = Fail::new(code::BUSY, e.code(), e.advice());
                    match e {
                        serial::OpenError::Denied { group: Some(g), .. } => f.with("group", json!(g)),
                        serial::OpenError::Busy { by: Some(p), .. } => f.with("program", json!(p)),
                        _ => f,
                    }
                })
            }
        }
    }

    /// The second question of an agent in a workspace: what the machine is (as in the other families).
    async fn identify(&self, gate: &Arc<dyn WorkspaceGate>, s: &Arc<ConsoleSession>, who: &ConversationId) -> Result<(), Fail> {
        let held = self.lease(s, who, ANSWER_LIMIT + Duration::from_secs(30))?;
        let unanswered = {
            let (me, s) = (self.me.clone(), s.clone());
            Unanswered::new(move || {
                if let (Some(m), Ok(rt)) = (me.upgrade(), tokio::runtime::Handle::try_current()) {
                    rt.spawn(async move { m.end_session(&s, "application", "agent_disconnected", "the call ended before the person answered").await });
                }
            })
        };
        let r = gate.identified(who, PROTOCOL, &s.name()).await;
        unanswered.answered();
        drop(held);
        match r {
            Ok(()) => {
                s.passage.pass();
                Ok(())
            }
            Err(r) => {
                self.end_session(s, "application", "host_refused", "the person did not allow the host").await;
                Err(r.into())
            }
        }
    }

    pub fn settings(&self) -> &ConsoleSettings {
        &self.settings
    }

    /// The terminal of a console, for the window's tab on it.
    pub fn terminal_handle(&self, name: &str) -> Option<partnerit_core_client::AttachedTerminal> {
        self.by_name(name).map(|s| s.term.attached().clone())
    }

    /// Who a session belongs to, for the gate.
    pub fn standing(&self, name: &str) -> Option<SessionStanding> {
        let s = self.by_name(name)?;
        Some(SessionStanding {
            opener: s.passage.opener().cloned(),
            delegate: self.person_info(&s).and_then(|p| p.delegate),
            passed: s.passage.passed(),
            address: match &s.to {
                Destination::Telnet { .. } => s.to.label(),
                Destination::Serial { .. } => s.to.host(),
            },
            account: s.account.clone(),
        })
    }

    // ---- the end

    async fn end_session(&self, s: &Arc<ConsoleSession>, by: &str, code: &'static str, why: &str) {
        record(&self.audit, &s.ctx, "console_disconnect", json!({"by": by, "reason": why, "code": code}));
        self.close(s, code, why).await;
    }

    async fn close(&self, s: &Arc<ConsoleSession>, code: &'static str, why: &str) {
        s.wire.close(code, why);
        let _ = tokio::time::timeout(Duration::from_secs(2), s.wire.wait_ended()).await;
        self.cleanup(s).await;
    }

    fn watch_end(&self, s: &Arc<ConsoleSession>) {
        let (weak, s) = (self.me.clone(), s.clone());
        let h = tokio::spawn(async move {
            s.wire.wait_ended().await;
            if let Some(m) = weak.upgrade() {
                m.cleanup(&s).await;
            }
        });
        let mut w = lock(&self.watchers);
        w.retain(|h| !h.is_finished());
        w.push(h);
    }

    /// The session leaves the list and its lease goes; `console_ended` once, with the reason.
    async fn cleanup(&self, s: &Arc<ConsoleSession>) {
        let removed = {
            let mut all = lock(&self.sessions);
            let before = all.len();
            all.retain(|x| !Arc::ptr_eq(x, s));
            before != all.len()
        };
        if !removed {
            return;
        }
        let end = s.wire.end();
        let code = end.as_ref().map_or("ended", |e| e.code);
        let reason = end.map_or_else(|| "the session was closed".into(), |e| e.text);
        lock(&self.ended).insert(s.name(), (reason.clone(), s.passage.opener().cloned()));
        event(&self.audit, &s.ctx, Event::SessionClosed { reason: reason.clone() });
        record(&self.audit, &s.ctx, "console_ended", json!({"interface": s.interface().as_str(), "code": code, "reason": reason, "after_s": now_ms().saturating_sub(s.created_ms) / 1000}));
        self.responder.withdraw(&s.name());
        self.book.leases().forget(&s.id());
        // The window's tab has its own attach and keeps what it shows.
        let _ = self.client.kill(&s.address).await;
        let _ = self.client.rm(&s.address).await;
    }

    /// Ends every console (logout, "end all", the end of the core). Returns how many were open. `code`: `login_ended`,
    /// `core_stopped` or `ended_all`.
    pub async fn end_all(&self, code: &'static str, reason: &str) -> usize {
        let all = self.all();
        for s in &all {
            self.end_session(s, "application", code, reason).await;
        }
        let watchers: Vec<_> = std::mem::take(&mut *lock(&self.watchers));
        for h in watchers {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
        all.len()
    }

    // ---- following the device

    /// Waits until the device's answer has ended, as far as that can be told.
    async fn ended(&self, s: &ConsoleSession, before: &Sight, f: &Follow) -> Ended {
        let known = lock(&s.judge.prompt).as_ref().map(|p| p.1.clone());
        let mut last = before.clone();
        let mut since = Instant::now();
        let mut changed = !f.after_input;
        loop {
            if s.wire.end().is_some() {
                // The last bytes are still on their way to the screen.
                s.term.wait_screen(Duration::from_secs(1), |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())).await;
                return Ended { how: "closed", certain: true };
            }
            let now = s.term.with_model(sight);
            if now != last {
                last = now;
                since = Instant::now();
                changed = true;
            }
            let quiet = since.elapsed();
            let w = s.waits();
            if changed && w != Waits::Unknown {
                let same = matches!(w, Waits::Prompt(_)) && known.as_ref().is_some_and(|k| *k == s.stem());
                if quiet >= if same { KNOWN_QUIET } else { NEW_QUIET } {
                    s.note_prompt(&w);
                    // A prompt with a name not seen before may be a line of the output.
                    return Ended { how: w.as_str(), certain: same || !matches!(w, Waits::Prompt(_)) };
                }
            }
            if s.full_screen() && (changed || quiet >= self.settings.silence) {
                // The cursor's line says nothing of a page: the whole screen has to rest.
                let settle = if s.interface().over_network() { SETTLE } else { SETTLE_SERIAL };
                let left = f.deadline.saturating_duration_since(Instant::now());
                let still = left.is_zero() || s.term.still(NEW_QUIET, settle.min(left)).await;
                if s.full_screen() && s.waits() == Waits::Unknown {
                    s.note_prompt(&Waits::Unknown);
                    return Ended { how: "full_screen_program", certain: still && !left.is_zero() };
                }
                continue;
            }
            if quiet >= self.settings.silence {
                return Ended { how: "silence", certain: false };
            }
            if Instant::now() >= f.deadline {
                return Ended { how: "timeout", certain: false };
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    /// Follows the device from line `from` on: turns pages, types the account at a login question, has the person answer a
    /// password question. `before`: the screen before the input, when there was one.
    async fn follow(&self, s: &ConsoleSession, mut f: Follow, mut from: u64, before: Option<Sight>) -> Result<Followed, Fail> {
        let mut output = Vec::new();
        let mut notes = Vec::new();
        let mut password = None;
        let mut rounds = 0;
        f.after_input = before.is_some();
        let mut before = before.unwrap_or_else(|| s.term.with_model(sight));
        let ended = loop {
            let ended = self.ended(s, &before, &f).await;
            before = s.term.with_model(sight);
            f.after_input = true;
            match ended.how {
                "pager" if f.pages > 0 && Instant::now() < f.deadline => {
                    f.pages -= 1;
                    self.type_own(s, b" ").await?;
                }
                "login" if s.account.is_some() && !s.account_typed.swap(true, Ordering::SeqCst) => {
                    let a = s.account.clone().unwrap_or_default();
                    self.type_own(s, format!("{a}\r").as_bytes()).await?;
                }
                "password" if rounds < PASSWORD_ROUNDS && *lock(&s.declined) != Some(s.line_now()) => {
                    rounds += 1;
                    let line = s.line_now();
                    let asked = s.term.with_model(|m| m.cursor_line().0);
                    output.extend(self.lines(s, from));
                    let outcome = self.ask_password(s).await?;
                    password = Some(outcome);
                    if outcome != "provided" {
                        *lock(&s.declined) = Some(line);
                        from = line;
                        output.pop();
                        break ended;
                    }
                    // The answer takes as long as the person needs.
                    f.deadline = f.deadline.max(Instant::now() + Duration::from_secs(20));
                    // Whatever a device echoes of a password stays on the question's line, and nobody reads that line again.
                    let next = self.ended(s, &before, &f).await;
                    let now = s.term.baseline();
                    // The menu of a device may stand where the question was. Then the echo is gone from the screen with the question,
                    // and only what is above the screen can hold it: blank rows in the menu would hide its entries from the guard.
                    let redrawn = s.term.with_model(|m| (m.full_screen() && !m.visible_lines().iter().any(|l| l.contains(asked.trim()))).then(|| m.log_total()));
                    let after = s.term.forget_before(Baseline { line: redrawn.unwrap_or(line + 1), ..now });
                    from = after.line;
                    if let Some(r) = lock(&s.reader).as_mut() {
                        // A repaint of the terminal brings the line back; the reader begins below it. A page that was theirs stays so.
                        let first = s.term.with_model(|m| r.readable(from, m));
                        let page = after.page.filter(|p| r.since.is_some_and(|b| b.page == Some(*p)));
                        let alternate_pages = r.since.map_or(0, |b| b.alternate_pages);
                        *r = Reader::since(&r.who, Baseline { line: first, page, alternate_pages, ..after });
                    }
                    if next.how == "password" {
                        notes.push("The device asked for the password again: it did not accept the first answer.".into());
                    }
                    f.after_input = false;
                }
                _ => break ended,
            }
        };
        output.extend(self.lines(s, from));
        // Under a full-screen program nothing of the lines was given.
        if !s.full_screen() {
            if let Some(r) = lock(&s.reader).as_mut() {
                r.next = s.line_now();
            }
        }
        Ok(Followed { ended, output, notes, password })
    }

    /// The lines from `from` to the cursor's, without what a pager left and what the reader may not see. A full-screen program's
    /// rows are no output: the screenshot has them.
    fn lines(&self, s: &ConsoleSession, from: u64) -> Vec<String> {
        if s.full_screen() {
            return Vec::new();
        }
        let from = {
            let mut r = lock(&s.reader);
            r.as_mut().map_or(from, |r| s.term.with_model(|m| r.readable(from, m)))
        };
        let mut l = s.term.with_model(|m| {
            let (l, first) = m.lines_from(from);
            let upto = (m.line_now() + 1).saturating_sub(first) as usize;
            l.into_iter().take(upto).collect::<Vec<_>>()
        });
        let last = l.len().saturating_sub(1);
        let mut i = 0;
        l.retain(|line| {
            i += 1;
            i > last || line.trim().len() > 40 || prompt::read(line) != Waits::Pager
        });
        l
    }

    /// Bytes of the application itself: a page, an account.
    async fn type_own(&self, s: &ConsoleSession, bytes: &[u8]) -> Result<(), Fail> {
        let e = s.term.exclusive().await.map_err(|e| self.term_fail(s, e))?;
        s.term.refuse_after_turn().and_then(|()| e.send(bytes)).map_err(|e| self.term_fail(s, e))
    }

    /// Asks the person for the password the device wants and types it. No agent's input reaches the device meanwhile.
    async fn ask_password(&self, s: &ConsoleSession) -> Result<&'static str, Fail> {
        let _hold = s.term.hold_input();
        let (line, prompt) = s.term.with_model(|m| (m.line_now(), m.cursor_line().0));
        let request = PasswordRequest {
            session: s.name(),
            interface: s.interface(),
            target: s.to.label(),
            account: s.account.clone(),
            prompt: shown(prompt.trim()),
        };
        let answer = tokio::select! {
            a = self.responder.password(request) => a,
            _ = s.wire.wait_ended() => {
                self.responder.withdraw(&s.name());
                PasswordAnswer::Cancel
            }
        };
        let done = |outcome: &'static str| {
            record(&self.audit, &s.ctx, "console_password_prompt", json!({"interface": s.interface().as_str(), "outcome": outcome}));
            Ok(outcome)
        };
        let password = match answer {
            PasswordAnswer::Password(p) => p,
            PasswordAnswer::Cancel if s.wire.end().is_some() => return done("session_ended"),
            PasswordAnswer::Cancel if self.responder.operator_attached() => return done("cancelled"),
            PasswordAnswer::Cancel => return done(NO_OPERATOR_WINDOW),
        };
        // The device may have given up waiting meanwhile, and the line now belongs to something else.
        if s.line_now() != line || s.waits() != Waits::Password {
            done("question_gone")?;
            return Err(Fail::new(code::BUSY, "password_question_gone", "The device stopped waiting for the password before the user answered, so the answer was not sent. Read the console, and repeat the step that asks for it.").with("session", json!(s.name())));
        }
        let mut bytes = Vec::with_capacity(password.expose().len() + 1);
        bytes.extend_from_slice(password.expose().as_bytes());
        bytes.push(b'\r');
        let r = self.type_own(s, &bytes).await;
        partnerit_credentials::zero_bytes(&mut bytes);
        r?;
        done("provided")
    }

    /// The result of a call that followed the device. `as_shown`: with the screenshot, whatever is on the screen.
    fn answer(&self, s: &ConsoleSession, f: Followed, max: usize, mut notes: Vec<String>, sh: &mut Shield, as_shown: bool) -> Value {
        let mut out = f.output;
        while out.last().is_some_and(|l| l.trim().is_empty()) {
            out.pop();
        }
        let left_out = out.len().saturating_sub(max);
        let page = s.full_screen();
        let shot = (page || as_shown).then(|| s.seen(LEAD_LINES));
        // The cursor's row of a page that is not theirs is not theirs either.
        let hidden = page && shot.as_ref().is_some_and(|v| v.as_ref().is_ok_and(|v| v.screen.iter().all(|r| r.hidden)));
        let current = if hidden { String::new() } else { s.term.with_model(|m| m.cursor_line().0) };
        let mut v = json!({
            "session": s.name(),
            "output": out[left_out..].join("\n"),
            "current_line": current.trim_end(),
            "ended_by": f.ended.how,
            "end_is_certain": f.ended.certain,
            "exit_code": Value::Null,
        });
        match shot {
            None => {}
            Some(_) if hidden => {
                v["full_screen"] = json!(true);
                v["screen_withheld"] = json!(true);
                notes.push("A full-screen program has the console, and its page was there before this conversation got the console (or the terminal was drawn again since), so it is not shown: its rows cannot be told from what others saw. Ask the user to look and to leave the program, or leave it with its own key when the user names one; what comes after it is shown.".into());
            }
            Some(Err(_)) => notes.push("The terminal's screen is not known at the moment: call tmux_console_read again.".into()),
            Some(Ok(view)) => {
                let (fields, red) = screenshot::fields(&view, &s.ctx.redact(&view.text));
                if let (Some(to), Value::Object(fields)) = (v.as_object_mut(), fields) {
                    to.extend(fields);
                }
                v["screen"] = json!(sh.redacted("screen", red));
            }
        }
        if left_out > 0 {
            v["lines_left_out"] = json!(left_out);
            notes.push(format!("The first {left_out} lines of the output are left out; tmux_console_read with `lines` shows more."));
        }
        if let Some(p) = f.password {
            v["password"] = json!(p);
        }
        notes.extend(f.notes);
        let advice = match f.ended.how {
            "prompt" if !f.ended.certain => Some("The last line looks like a prompt, with a name not seen before; it may also be part of the output."),
            "silence" => Some("The device has been silent and shows no known prompt: it may still be working. Look at current_line; tmux_console_read waits for more."),
            "timeout" => Some("The device was still writing when the time was up. tmux_console_read goes on."),
            "pager" => Some("The answer has more pages: tmux_console_read with `pages` goes on, tmux_console_keys [\"q\"] ends it."),
            "question" => Some("The device waits for an answer to its own question (current_line): answer with tmux_console_keys (one key, or [\"Enter\"]) or tmux_console_send, or refuse."),
            "login" => Some("The device asks for an account name: send it with tmux_console_send. The user types the password in the application's window when the device asks for it."),
            "password" => Some("The device waits for a password and the user did not give it. Do not send one. Leave the question with tmux_console_keys [\"C-c\"], or ask the user to take control and type it."),
            "full_screen_program" if hidden => None,
            "full_screen_program" => Some("A full-screen program has the console: `screen` is the page as displayed, and `highlighted` its selected entry. Press one key at a time with tmux_console_keys and look at the new screen before the next one."),
            "closed" => Some("The session has ended; this is what it showed last."),
            _ => None,
        };
        notes.extend(advice.map(str::to_string));
        if f.password == Some(NO_OPERATOR_WINDOW) {
            v[operator::FIELD] = json!("none");
            notes.push(refusal_text("The device asks for a password, which only the person types, so the question was refused."));
        }
        if !notes.is_empty() {
            v["notes"] = json!(notes);
        }
        v
    }

    /// The line `who`'s next output begins with. What was there before the conversation got the console is not its output.
    fn read_from(&self, s: &ConsoleSession, who: &ConversationId) -> u64 {
        let mut r = lock(&s.reader);
        match r.as_ref() {
            Some(r) if r.who == *who => r.next,
            _ => {
                let b = s.term.baseline();
                *r = Some(Reader::since(who, b));
                b.line
            }
        }
    }

    // ---- input

    /// The gate of one input: a bare secret is refused, a known danger is held, an approval is redeemed. `Ok(true)`: the
    /// input has an approval.
    async fn judge(&self, s: &ConsoleSession, call: &GateCall<'_>, block: Option<Block>, sh: &mut Shield) -> Result<bool, Fail> {
        if let Some(Block::Secret(rule)) = &block {
            return Err(self.gate.refuse_secret(&self.audit, call, rule));
        }
        if let Some(id) = call.approval {
            self.gate.redeem(call, id, || s.paused()).await?;
            return Ok(true);
        }
        let Some(Block::NeedsApproval { rule, risks }) = block else { return Ok(false) };
        let Some(a) = self.gate.get() else {
            return Err(self.gate.refuse_without_gate(&self.audit, call, rule, risks));
        };
        if let Some(f) = self.gate.existing(call) {
            return Err(f);
        }
        let display = written(call.text, call.shells);
        let labels = rule.iter().cloned().chain(risks.iter().cloned()).collect();
        let item = HoldItem::Unmeasured {
            session: Some(s.name()),
            server: Some(s.server()),
            title: call.origin(),
            command: display.clone(),
            action: UnmeasuredAction::TypeIntoTerminal,
            labels,
            notes: vec![Note::ConsoleUnmeasured],
        };
        let sends = s.ctx.sends();
        let report = partnerit_gate::measure_all(std::slice::from_ref(&item), &NoExecutors, a.limits()).await;
        Err(self.gate.finish_hold(a, call, sh, report, display, rule.is_some(), rule, risks, sends))
    }

    /// Sends `text` line by line, each with Enter, and waits for the device's answer to each.
    pub async fn send(&self, who: &ConversationId, name: Option<&str>, text: &str, approval: Option<&str>, wanted: Wanted) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_console_send");
        let secret = partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, "tmux_console_send", "text", text, approval, ANY_SHELL);
        let r = async {
            if text.len() > MAX_TEXT {
                return Err(Fail::usage(out_of_range("text", text.len(), 0, MAX_TEXT, "bytes", "a console takes a longer text too slowly for one call", "Send it in parts.")));
            }
            let text = text.replace("\r\n", "\n");
            let text = text.strip_suffix('\n').unwrap_or(&text);
            if let Some(c) = text.chars().find(|c| c.is_control() && *c != '\n') {
                return Err(Fail::usage(format!("`text` holds a control character (U+{:04X}): the device would take it as a key and run another line than the one that was judged. Nothing was sent. Send the text without it and press keys with tmux_console_keys.", c as u32)));
            }
            let (follow, max) = (wanted.follow(30)?, wanted.lines()?);
            let t = self.lease(&s, who, follow_time(&follow))?;
            self.connected(&s)?;
            self.not_paused(&s)?;
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            self.not_paused(&s)?;
            let turn = s.term.turn();
            s.term.settle_line().await;
            let waits = s.waits();
            s.note_prompt(&waits);
            if waits == Waits::Password {
                return Err(password_line(&s));
            }
            let lines: Vec<&str> = text.split('\n').collect();
            // `show ?` answers at the question mark: an Enter after it would run the line the device shows again.
            let help = lines.len() == 1 && text.ends_with('?') && !matches!(lock(&s.judge.prompt).as_ref().map(|p| p.0), Some(PromptKind::Posix | PromptKind::PowerShell)) && waits != Waits::Question;
            let at = s.judge.at(s.question(), Some(who));
            let first = s.term.typed_raw(lines[0]);
            let entry = if help { None } else { s.selects(&first) };
            // A question takes an answer, everything else a command.
            let block = bare_secret(text, ANY_SHELL).or_else(|| if help { None } else { guard::answer(lines[0], &at).or_else(|| guard::typed(&first, true, &at)).or_else(|| guard::lines(&lines[1..].join("\n"), &at)) });
            let judged = match first.continued() {
                Some(l) => format!("{l}{}", lines[1..].iter().map(|l| format!("\n{l}")).collect::<String>()),
                None if text.is_empty() => format!("<Enter> at: {}", at.question.as_deref().unwrap_or("the prompt")),
                None => match (&at.question, &block) {
                    (Some(q), Some(_)) => format!("{text} (the answer to: {q})"),
                    _ => text.to_string(),
                },
            };
            let menu = entry.as_ref().map(|e| e.held(|t| s.ctx.redact(t).text));
            let (block, judged) = with_entry(block, judged, menu.as_ref());
            let call = GateCall { transport: Transport::Console, ctx: &s.ctx, who, tool: "send", field: "text", text: &judged, sent: Some(text), approval, what: "sent", shells: ANY_SHELL, secret: secret.as_ref(), menu: menu.as_ref() };
            let approved = self.judge(&s, &call, block, &mut sh).await?;
            s.judge.before_typing(approved, &waits, false);
            *lock(&s.judge.entry) = entry.map(|e| e.says);
            let mut notes = t.notes.clone();
            if s.interface().over_network() && lines.iter().any(|l| rules::may_cut_the_path(l)) {
                notes.push("This line can take an interface or an address down. The console runs over the network: if it uses that path, the session ends here.".into());
            }
            s.ctx.note_send();
            if let Some(w) = &secret {
                w.ran();
            }
            let from = self.read_from(&s, who);
            let sent = s.term.in_turn(turn, self.type_lines(&s, &lines, help, approved.then_some(who), from, follow)).await;
            let (f, unsent) = sent?;
            record(&self.audit, &s.ctx, "console_send", json!({"interface": s.interface().as_str(), "text": written(text, ANY_SHELL), "lines": lines.len() - unsent.len(), "ended_by": f.ended.how, "approval": approval}));
            let mut v = self.answer(&s, f, max, notes, &mut sh, false);
            if !unsent.is_empty() {
                v["lines_not_sent"] = json!(unsent.len());
                note(&mut v, "The rest of the lines was not sent, because the device did not come back to its prompt after the line before them. Look at current_line first.");
            }
            if help {
                note(&mut v, "The device showed its help and keeps the line without the question mark. Clear it with tmux_console_keys [\"C-u\"] (or [\"C-c\"]) before another command.");
            }
            if let Some(id) = approval {
                v["approval"] = json!(id);
            }
            Ok(v)
        }
        .await;
        let r = SecretCall::answer(secret, r);
        self.done(sh, r)
    }

    /// Types the lines one after another; stops before the next one unless the device is back at a prompt.
    async fn type_lines(&self, s: &ConsoleSession, lines: &[&str], help: bool, approved: Option<&ConversationId>, from: u64, follow: Follow) -> Result<(Followed, Vec<String>), Fail> {
        s.judge.permit.store(approved.is_some(), Ordering::SeqCst);
        let _permit = Reset(&s.judge.permit);
        let mut all: Option<Followed> = None;
        let mut from = from;
        for (i, l) in lines.iter().enumerate() {
            if i > 0 {
                // An answer that stands in an approved text belongs to it.
                let w = s.waits();
                let go = matches!(w, Waits::Prompt(_)) || (approved.is_some() && w == Waits::Question);
                if !go || s.paused() || s.wire.end().is_some() {
                    return Ok((all.expect("a line was sent"), lines[i..].iter().map(|l| l.to_string()).collect()));
                }
            }
            if let Some(who) = approved {
                *lock(&s.judge.approved) = Some(who.clone());
            }
            let before = s.term.with_model(sight);
            let r = if help { s.term.keys(&[*l], None).await } else { s.term.send_raw(l, None).await };
            r.map_err(|e| self.term_fail(s, e))?;
            let f = self.follow(s, follow, from, Some(before)).await?;
            from = s.line_now() + 1;
            all = Some(match all.take() {
                None => f,
                Some(mut a) => {
                    a.output.extend(f.output);
                    a.notes.extend(f.notes);
                    Followed { ended: f.ended, output: a.output, notes: a.notes, password: f.password.or(a.password) }
                }
            });
        }
        Ok((all.expect("at least one line"), Vec::new()))
    }

    /// Presses keys: named ones (`Enter`, `C-c`, `Tab`, `Up`), text as it is, or `Break` alone.
    pub async fn keys(&self, who: &ConversationId, name: Option<&str>, names: &[String], approval: Option<&str>, wanted: Wanted) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_console_keys");
        let text = names.join(" ");
        let secret = partnerit_desktop_tools::gate::watch(&s.ctx, &self.incidents, who, "tmux_console_keys", "keys", &text, approval, ANY_SHELL);
        let r = async {
            if names.is_empty() {
                return Err(partnerit_desktop_tools::tool::missing_keys("Enter, Tab, C-c, C-z, C-u, Up, Down, Space, BSpace, Escape, Break, or text"));
            }
            let is_break = |k: &String| k.eq_ignore_ascii_case("break");
            if names.len() > 1 && names.iter().any(is_break) {
                return Err(Fail::usage("`Break` was given together with other keys: it is no key but a signal of the line, and the device has to be read after it. Nothing was sent. Give it alone."));
            }
            let brk = is_break(&names[0]);
            let (follow, max) = (wanted.follow(15)?, wanted.lines()?);
            let t = self.lease(&s, who, follow_time(&follow))?;
            self.connected(&s)?;
            self.not_paused(&s)?;
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            self.not_paused(&s)?;
            let turn = s.term.turn();
            s.term.settle_line().await;
            let waits = s.waits();
            s.note_prompt(&waits);
            if waits == Waits::Password && !brk && !names.iter().all(|k| matches!(k.as_str(), "C-c" | "C-d" | "C-z")) {
                return Err(password_line(&s));
            }
            let mut at = s.judge.at(s.question(), Some(who));
            // What the device gets counts, not how a key is written: `C-m` is Enter, and a text may hold a control character.
            let bytes = |k: &str| partnerit_term_proto::keys::key_bytes(k, false);
            let sent: Vec<u8> = names.iter().flat_map(|k| bytes(k)).collect();
            // Behind the answer's Enter stands the next line, typed ahead: maybe another command and the answer to it.
            at.approved &= !sent.trim_ascii_end().iter().any(|b| matches!(b, b'\r' | b'\n'));
            // `C-z` runs the line and leaves the configuration mode on IOS.
            let ctrl_z = |b: &[u8]| b.contains(&0x1a);
            let runs = ctrl_z(&sent);
            let as_enter: Vec<String> = names.iter().map(|k| if k.contains('\u{1a}') { k.replace('\u{1a}', "\r") } else if ctrl_z(&bytes(k)) { "Enter".into() } else { k.clone() }).collect();
            let typed = s.term.typed_keys(&as_enter);
            let entry = if brk { None } else { s.selects(&s.term.typed_keys(names)) };
            let literal: String = names.iter().filter(|k| *k != "Enter").map(String::as_str).collect();
            let block = if brk { guard::break_signal() } else { bare_secret(&literal, ANY_SHELL).or_else(|| guard::answer(&String::from_utf8_lossy(&sent), &at)).or_else(|| guard::typed(&typed, runs, &at)) };
            let judged = match (brk, &at.question) {
                (true, _) => "BREAK signal".to_string(),
                (_, Some(q)) => format!("{} (the answer to: {q})", typed.shown()),
                _ => typed.continued().unwrap_or_else(|| match typed.readings().iter().find(|r| guard::lines(&r.text, &at).is_some()) {
                    Some(r) if !matches!(r.before, Before::Nothing) => format!("{} (on the line: {})", typed.shown(), r.text),
                    _ => typed.shown().to_string(),
                }),
            };
            let menu = entry.as_ref().map(|e| e.held(|t| s.ctx.redact(t).text));
            let (block, judged) = with_entry(block, judged, menu.as_ref());
            let call = GateCall { transport: Transport::Console, ctx: &s.ctx, who, tool: "keys", field: "keys", text: &judged, sent: Some(&text), approval, what: "sent", shells: ANY_SHELL, secret: secret.as_ref(), menu: menu.as_ref() };
            let approved = self.judge(&s, &call, block, &mut sh).await?;
            s.judge.before_typing(approved, &waits, sent.len() == 1);
            *lock(&s.judge.entry) = entry.map(|e| e.says);
            s.ctx.note_send();
            if let Some(w) = &secret {
                w.ran();
            }
            let from = self.read_from(&s, who);
            let before = s.term.with_model(sight);
            let f = s
                .term
                .in_turn(turn, async {
                    s.judge.permit.store(approved, Ordering::SeqCst);
                    s.judge.ends.store(runs, Ordering::SeqCst);
                    let _reset = (Reset(&s.judge.permit), Reset(&s.judge.ends));
                    if approved {
                        *lock(&s.judge.approved) = Some(who.clone());
                    }
                    if brk {
                        s.term.refuse_after_turn().map_err(|e| self.term_fail(&s, e))?;
                        s.wire.send_break().await.map_err(|e| Fail::new(code::BUSY, "break_failed", format!("The BREAK was not sent: {e}.")))?;
                    } else {
                        s.term.keys(names, None).await.map_err(|e| self.term_fail(&s, e))?;
                    }
                    self.follow(&s, follow, from, Some(before)).await
                })
                .await?;
            record(&self.audit, &s.ctx, "console_keys", json!({"interface": s.interface().as_str(), "keys": written(&text, ANY_SHELL), "ended_by": f.ended.how, "approval": approval}));
            let mut v = self.answer(&s, f, max, t.notes.clone(), &mut sh, false);
            if let Some(id) = approval {
                v["approval"] = json!(id);
            }
            Ok(v)
        }
        .await;
        let r = SecretCall::answer(secret, r);
        self.done(sh, r)
    }

    /// Reads what the device wrote since the last call of this conversation, waiting for its end; with `lines`, that many
    /// of the last lines the conversation may see.
    pub async fn read(&self, who: &ConversationId, name: Option<&str>, wanted: Wanted) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let mut sh = self.shield(&s, who, "tmux_console_read");
        let r = async {
            let (follow, max) = (wanted.follow(5)?, wanted.lines()?);
            let t = self.lease(&s, who, follow_time(&follow))?;
            self.connected(&s)?;
            let turn = s.term.turn();
            // Reading waits for nobody: while the user has the console, what is on it is all.
            if s.term.input_held() {
                return Err(password_open(&s));
            }
            if s.paused() {
                // Not beside a call that still runs: it may be about to take a password's line off the screen.
                let _g = s.action.try_lock().map_err(|_| password_open(&s))?;
                let from = self.read_from(&s, who);
                let f = Followed { ended: Ended { how: "not_waited", certain: false }, output: self.lines(&s, from), notes: Vec::new(), password: None };
                let mut v = self.answer(&s, f, max, t.notes.clone(), &mut sh, wanted.as_shown);
                v["control"] = json!("user");
                return Ok(v);
            }
            let _g = self.action(&s).await?;
            self.still(&s, who)?;
            let mut from = self.read_from(&s, who);
            if wanted.lines.is_some() {
                // Nothing older than what this conversation got the console with.
                let first = lock(&s.reader).as_ref().map_or(from, |r| r.first);
                from = from.min(s.line_now().saturating_sub(max as u64)).max(first);
            }
            let f = s.term.in_turn(turn, self.follow(&s, follow, from, None)).await?;
            if wanted.as_shown {
                s.term.still(NEW_QUIET, SETTLE).await;
            }
            Ok(self.answer(&s, f, max, t.notes.clone(), &mut sh, wanted.as_shown))
        }
        .await;
        self.done(sh, r)
    }

    // ---- lists, release, disconnect

    /// The ports of this computer and the consoles, for an agent.
    pub fn list_for(&self, who: &ConversationId) -> Value {
        let sessions: Vec<Value> = self
            .list()
            .into_iter()
            .filter(|i| self.workspace_gate.usable(who, PROTOCOL, &i.name))
            .map(|i| {
                if let Some(p) = &i.person {
                    if p.delegate.as_ref() != Some(who) {
                        return json!({"session": i.name, "owner": "person", "interface": i.interface, "target": i.target, "state": "HELD_BY_PERSON", "request": "session_request"});
                    }
                    return json!({"session": i.name, "owner": "person", "interface": i.interface, "target": i.target, "state": i.state, "lease": "this conversation (handed over by the person)"});
                }
                let lease = match &i.holder {
                    None => "free".to_string(),
                    Some(h) if h == who => "this conversation".to_string(),
                    Some(h) => format!("HELD: other conversation {}, idle {}s", h.id8(), i.idle_secs),
                };
                json!({"session": i.name, "interface": i.interface, "target": i.target, "line_settings": i.line, "state": i.state, "lease": lease})
            })
            .collect();
        json!({
            "sessions": sessions,
            "ports": serial::list(),
            "note": "`ports` are the serial ports of the computer the core runs on, with what the system says about each; which device is behind one only the user knows. A session of another conversation or of the person is not yours: ask the user, or session_request (protocol \"console\") for the person's.",
        })
    }

    /// Every console with its owner and state, for the sessions panel.
    pub fn list(&self) -> Vec<SessionInfo> {
        self.all()
            .into_iter()
            .map(|s| {
                let holder = self.book.leases().holder(&s.id());
                let paused_by = if s.paused() { lock(&s.paused_by).clone() } else { None };
                SessionInfo {
                    name: s.name(),
                    id: s.id(),
                    key: s.ctx.session_key(),
                    interface: s.interface().as_str(),
                    target: s.to.label(),
                    device: s.device.clone(),
                    line: match &s.to {
                        Destination::Serial { line, .. } => Some(line.to_string()),
                        Destination::Telnet { .. } => None,
                    },
                    address: s.address.clone(),
                    state: if s.end().is_some() {
                        "ENDED"
                    } else if s.paused() {
                        "PAUSED"
                    } else {
                        "READY"
                    },
                    encrypted: !s.interface().over_network(),
                    idle_secs: holder.as_ref().map(|h| h.idle_secs).unwrap_or(0),
                    holder: holder.map(|h| h.holder),
                    created_ms: s.created_ms,
                    paused_by: paused_by.clone().map(|p| p.0),
                    paused_since_ms: paused_by.map(|p| p.1),
                    account: s.account.clone(),
                    person: self.person_info(&s),
                }
            })
            .collect()
    }

    pub fn release(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        match self.book.leases().release(&s.id(), who) {
            ReleaseOutcome::Released => {
                s.judge.end_approval();
                s.ctx.set_actor(who);
                event(&self.audit, &s.ctx, Event::LeaseReleased {});
                Ok(json!({"session": s.name(), "lease": "released"}))
            }
            ReleaseOutcome::ReturnedToPerson => {
                s.ctx.set_actor(who);
                self.back_with_person(&s);
                record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "session_returned", json!({"reason": "released", "from": who.as_str()}));
                Ok(json!({"session": s.name(), "lease": "released; the session is back with the person"}))
            }
            ReleaseOutcome::NotHolder { state } => Ok(json!({"session": s.name(), "lease": format!("not held by this conversation ({state})")})),
        }
    }

    /// Closes the console. Refused while another conversation holds it.
    pub async fn disconnect(&self, who: &ConversationId, name: Option<&str>) -> Result<Value, Fail> {
        let s = match self.resolve(who, name) {
            Ok(s) => s,
            // The session this conversation opened has ended already: the purpose of the call is met.
            Err(f) if f.kind == "no_session" => {
                let Some(n) = name else { return Err(f) };
                let ended = lock(&self.ended).get(n).filter(|(_, opener)| opener.as_ref() == Some(who)).map(|(why, _)| why.clone());
                let Some(why) = ended else { return Err(f) };
                return Ok(json!({"session": n, "state": "DISCONNECTED", "already_closed": true, "message": format!("Console '{n}' was already closed ({why}); nothing more to do.")}));
            }
            Err(f) => return Err(f),
        };
        {
            let _t = self.lease(&s, who, Duration::ZERO)?;
        }
        if s.person.is_some() {
            record_with(&self.audit, &s.ctx.context_for(who), &s.name(), "console_person_refused", json!({"tool": "tmux_console_disconnect", "taken_back": false, "delegated": true}));
            return Err(Fail::new(
                code::NOT_OWNER,
                "person_session",
                format!("Console '{}' belongs to the person, who handed it to this conversation: an agent does not end it. NOTHING was done. When you are done, give it back with tmux_console_release; the person ends it.", s.name()),
            )
            .with("session", json!(s.name())));
        }
        let at = s.stem();
        self.end_session(&s, "agent", "agent_disconnected", "disconnected by the agent").await;
        let left = if at.is_empty() { "" } else { " A device does not log out by itself when the line is closed: whoever opens it next finds the login and the mode it was left in." };
        Ok(json!({"session": s.name(), "state": "DISCONNECTED", "message": format!("The console is closed.{left}")}))
    }

    // ---- the window

    /// The user takes the console: agents' input stops at once.
    pub fn pause_by_user(&self, name: &str, by: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        if s.paused.swap(true, Ordering::SeqCst) {
            return false;
        }
        s.term.end_turn();
        s.judge.end_approval();
        *lock(&s.paused_by) = Some((by.to_string(), now_ms()));
        self.responder.withdraw(&s.name());
        record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "console_paused", json!({"by": "user", "user": by}));
        true
    }

    pub fn resume_by_user(&self, name: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        if !s.paused.swap(false, Ordering::SeqCst) {
            return false;
        }
        s.judge.end_approval();
        *lock(&s.paused_by) = None;
        record_with(&self.audit, &s.ctx.audit_context(), &s.name(), "console_resumed", json!({"by": "user"}));
        true
    }

    pub async fn disconnect_by_user(&self, name: &str, by: &str) -> bool {
        let Some(s) = self.by_name(name) else { return false };
        let ctx = if s.person.is_some() { s.ctx.user_context() } else { s.ctx.audit_context() };
        record_with(&self.audit, &ctx, &s.name(), "console_disconnect", json!({"by": "user", "user": by}));
        self.close(&s, "client_disconnected", "disconnected by the user").await;
        true
    }

    /// A BREAK from the window's button. The person's own hand, so nothing is held.
    pub async fn break_by_user(&self, name: &str) -> Result<(), Fail> {
        let s = self.by_name(name).ok_or_else(|| Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no console '{}'.", shown(name))))?;
        self.window_input_allowed(s.id()).map_err(|e| Fail::new(code::BUSY, e.code(), "The person does not have this console now."))?;
        s.ctx.note_send();
        s.judge.end_approval();
        s.term.line_changed_by_person();
        s.wire.send_break().await.map_err(|e| Fail::new(code::BUSY, "break_failed", format!("The BREAK was not sent: {e}.")))?;
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "console_break", json!({"interface": s.interface().as_str(), "by": "user"}));
        Ok(())
    }
}

/// Puts a flag back when the call ends, however it ends.
struct Reset<'a>(&'a AtomicBool);

impl Drop for Reset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn follow_time(f: &Follow) -> Duration {
    // And the time the person needs for a password; the ticket ends the reservation with the call.
    f.deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(180)
}

fn cancelled(to: &Destination) -> Fail {
    Fail::new(code::BUSY, "cancelled", format!("The connection to {} was cancelled.", to.label()))
}

/// The judgement with the menu entry that the input selects. The entry's words go into the text that the approval is for, so an
/// approval of `Enter` on one entry is none for another. An answer that belongs to an approved command is judged too: the
/// command did not say which entry of its menu would be chosen.
fn with_entry(block: Option<Block>, judged: String, entry: Option<&HeldMenu>) -> (Option<Block>, String) {
    let Some(entry) = entry else { return (block, judged) };
    let says = entry.says.clone();
    let judged = format!("{judged} ({says})");
    let block = match block {
        Some(Block::NeedsApproval { rule, mut risks }) => {
            risks.push(says);
            Block::NeedsApproval { rule, risks }
        }
        Some(secret) => secret,
        None => Block::NeedsApproval { rule: None, risks: vec![says] },
    };
    (Some(block), judged)
}

fn password_open(s: &ConsoleSession) -> Fail {
    Fail::new(code::BUSY, "password_question_open", "The user is answering the device's password question. Nothing was sent, and nothing may be until it is answered. Wait for the call that asked.")
        .with("session", json!(s.name()))
        .pending("NOT SENT — the user is answering a password question of this device.", None)
}

fn password_line(s: &ConsoleSession) -> Fail {
    Fail::new(
        code::BLOCKED,
        "password_prompt",
        "The device waits for a password. An agent never types one, and anything else would be taken as a wrong password. NOTHING was sent. tmux_console_read asks the user for it in the application's window (once for each question); tmux_console_keys [\"C-c\"] leaves the question.",
    )
    .with("session", json!(s.name()))
}

fn note(v: &mut Value, text: &str) {
    match v["notes"].as_array_mut() {
        Some(n) => n.push(json!(text)),
        None => v["notes"] = json!([text]),
    }
}
