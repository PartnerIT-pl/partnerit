//! The agent's request for a session the person opened (design job-w646.1, 7.2; job-w646.4): the MCP tool
//! `session_request`, the hand-over question in the window and its audit records.
//!
//! One tool serves every protocol: [`HandOver`] knows the person-session families (`partnerit_tool_common::person::
//! PersonSessions`, one per manager: `ssh` now, `rdp`, `vnc` and `web` when their packages add them with
//! [`HandOver::add_family`]) and dispatches by the tool's `protocol`. A hand-over always starts with this request
//! (owner's decision 3 of 2026-12-15): the window has no command that hands a person session over by itself.
//!
//! # The tool `session_request {protocol, session, purpose, share_lines?, timeout_s?}`
//!
//! Blocking, like `tmux_web_ask_user`: the call returns when the person answers, the time runs out (default 300 s, at
//! most 900 s), the session ends, or the request is closed elsewhere (the conversation ended). Steps:
//! 1. Checks that need no person: the protocol, the purpose (required), the person session (refused with
//!    `no_person_session`, `already_handed_to_you`, `handed_to_other_conversation`), and this conversation's open
//!    question for the same session (`request_open`).
//! 2. No window attached: refused at once with `no_operator_window` (never asked; the refused step is listed for the
//!    next window).
//! 3. The lease request ([`PersonSessions::request`]), the record `session_handover_requested`, and the question in
//!    the queue `sessions-prompts`.
//! 4. The answer: Hand over runs [`PersonSessions::hand_over`] with the person's `shareLines` (the readiness check of
//!    design 7.4); Refuse, the time running out, the session ending or the window detaching close the request
//!    ([`PersonSessions::withdraw_request`]). The record `session_handover_answered` and the event
//!    `session-handover-outcome` follow in every case.
//!
//! The result: `granted` is a success (`{outcome, protocol, session, target, share_lines, notes, message}`); every
//! other outcome is a tool error `{error: <outcome>, exit_code, message, ...}` with the codes of the SSH tools:
//! `refused` 10, `timed_out` 5, `not_ready` 4 (`reason`: the readiness check's fixed English text), `session_ended` 3,
//! `withdrawn` 10, `no_operator_window` 6, `request_open` 9, `no_person_session` 3, `handed_to_other_conversation` 10,
//! `already_handed_to_you` 7, `invalid_argument` 7. Deliberate addition to the design's outcomes: `withdrawn`, when the
//! request was closed outside the question (the conversation's launch ended and returned its sessions).
//!
//! The agent's `purpose` is the agent's text: it is redacted for secrets before the window shows it, and the window
//! shows it as the agent's words. The person's answer is a choice and a number, never free text, so nothing the person
//! typed reaches the tool result (CLAUDE.md, "User text never goes into a tool-result block").
//!
//! # Contract with the page
//!
//! - Event `sessions-prompts`, payload [`HandoverPromptsView`] `{questions: [HandoverQuestionView]}`: the whole queue,
//!   oldest first, after every change (a question added, answered, timed out, its session ended, the window
//!   detached). Several questions may be open (two conversations, two sessions).
//! - Command `sessions_prompts_pending()` -> [`HandoverPromptsView`]: the queue now.
//! - Command `sessions_prompt_answer({id, choice, shareLines?})`: `choice` `grant` (Hand over) or `refuse`;
//!   `shareLines` (0..=[`MAX_SHARE_LINES`], only with `grant`, absent or 0 by default: owner's decision 7) lets the
//!   agent see that many terminal lines from before the hand-over (SSH; ignored for the other protocols). Errors
//!   (`ApiError` codes): `prompt_not_found` (answered already, timed out, the session ended), `prompt_answer_kind`
//!   (`shareLines` with `refuse`), `services_not_running`. The command returns at once; the result of a grant (the
//!   readiness check may fail) comes as the event below.
//! - Event `session-handover-outcome`, payload [`HandoverOutcomeView`] `{id, protocol, session, conversation,
//!   outcome, reason?}`, once per question when it ends: `outcome` as in the result above; `reason` only for
//!   `not_ready` (fixed English text from the protocol's readiness check, such as "text on the command line (typed
//!   since the last Enter): ..."), which the window shows so the person can fix the terminal.
//!
//! [`HandoverQuestionView`] fields: `id`; `kind` `session_handover`; `protocol` (`ssh`, `rdp`, `vnc`, `web`, `console`);
//! `session` (`user-<host>`); `target` (as the family labels it: `account@host:port` for SSH); `host_id` (the registry
//! host it was opened from, or absent); `conversation` (the asking conversation's full identifier); `asker`
//! (`{kind, id, cli, terminal}` as the sessions rows' holders: `agent` with the CLI and the tab of a launch of this
//! window, `selftest`, or `other`; `id` the short identifier); `purpose` (the agent's words, redacted); `inherits`
//! (`shell` for SSH: the account, also after `su` or `sudo`, the directory and the running programs; `desktop` for RDP
//! and VNC; `console` for a device's console; `page` for web: the window says it in its own words); `share_lines_asked` (the lines the agent asked to
//! see, 0 when none; the window's control still starts at 0); `share_lines_max`; `asked_at_ms` and `expires_at_ms`;
//! `outside` (only when the agent runs in a workspace and the session's host is not in it:
//! `{agent_workspace, hosts}`, [`OutsideView`]; Hand over then also lets the agent use that host until it ends).
//!
//! The queue also carries the questions of [`crate::workspace_gate`] (`kind` `workspace_connect`, answers `allow` and
//! `refuse`), in one order with these.
//!
//! # The link
//!
//! The core asks each question once as a link question of kind `session_handover` with the view as its payload
//! (`partnerit-core`'s `link_ui.rs`); the window's `sessions_prompt_answer` becomes its answer with the `choice`
//! (`grant` or `refuse`). A grant with `shareLines` above 0 goes as the command itself over `ui.call`, since the link's
//! answer has no field for a number (as a web answer with an account). Only the window's authenticated link reaches
//! either, so an agent cannot answer its own request.
//!
//! # Audit records
//!
//! - `session_handover_requested` {protocol, session, purpose (redacted), share_lines_asked}: the conversation called
//!   the tool and passed the checks of step 1.
//! - `session_handover_answered` {protocol, session, outcome, after_s, share_lines, reason?}: the question ended.
//!   For a grant it comes after the family's `session_handed_over` (the outcome is known only after the readiness
//!   check): the order is requested, handed over, answered. Deliberate difference from the design's test order
//!   (requested, answered, handed over), which its own table contradicts for `not_ready`.
//!
//! Both name the conversation and the user. Not recorded: the window's key and transport (the answer reaches the
//! services without them, as `session_taken_back` does).

use crate::error::ApiError;
use crate::operator::{OperatorSlot, NO_OPERATOR_TEXT, NO_OPERATOR_WINDOW};
use crate::sessions::HolderView;
use crate::ui::{self, QuestionQueue, UiPort};
use crate::workspace_gate::{ConnectQuestionView, OutsideView, WindowGate};
use partnerit_approvals::operator::AGENT_ADVICE;
use partnerit_approvals::Operator;
use partnerit_audit::{Context, Event, Writer};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CallContext, Registry, RegistryError, ToolError, ToolHandler, ToolOutput, ToolSpec};
use partnerit_tool_common::person::{HandOverError, PersonSessions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

/// The tool's name.
pub const TOOL: &str = "session_request";
/// The event that carries the queue to the page.
pub const EVENT: &str = "sessions-prompts";
/// The event that tells the page how a question ended.
pub const OUTCOME_EVENT: &str = "session-handover-outcome";
/// The kind of the question on the link and in the view.
pub const KIND: &str = "session_handover";
/// The wait without `timeout_s`.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(300);
/// The longest wait (`tmux_web_ask_user`'s limit).
pub const MAX_WAIT: Duration = Duration::from_secs(900);
/// The most earlier terminal lines the person may share, and the agent may ask for.
pub const MAX_SHARE_LINES: u32 = 1000;
/// The longest purpose kept, in characters.
const MAX_PURPOSE: usize = 600;
/// How often a waiting request looks whether its session and its request still exist.
const WATCH_EVERY: Duration = Duration::from_millis(500);

/// The protocols the tool knows (a family may not be registered yet).
const PROTOCOLS: [&str; 5] = ["ssh", "rdp", "vnc", "web", "console"];

// The exit codes of the SSH tools (`partnerit_term_proto::exit_code`), so a refusal reads the same in every tool.
const NO_TERMINAL: i32 = 3;
const NOT_READY: i32 = 4;
const TIMEOUT: i32 = 5;
const BLOCKED: i32 = 6;
const USAGE: i32 = 7;
const LOCKED: i32 = 9;
const NOT_OWNER: i32 = 10;

/// One open question as the page shows it. Public data only; `purpose` is the agent's redacted text.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HandoverQuestionView {
    pub id: u64,
    pub kind: &'static str,
    pub protocol: &'static str,
    pub session: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub conversation: String,
    pub asker: HolderView,
    pub purpose: String,
    pub inherits: &'static str,
    pub share_lines_asked: u32,
    pub share_lines_max: u32,
    pub asked_at_ms: u64,
    pub expires_at_ms: u64,
    /// Milliseconds left before the call gives up when this was sent (`expires_at_ms` less the core's clock now): the
    /// window counts down from its receipt and needs no clock of the core's.
    #[serde(rename = "answerWithinMs")]
    pub answer_within_ms: Option<u64>,
    /// The agent's workspace and the session's host, when the host is outside it ([`crate::workspace_gate`]): a yes then
    /// also lets the agent use the host until it ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outside: Option<OutsideView>,
}

/// A question of the queue; `kind` tells them apart.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum SessionsQuestionView {
    /// [`KIND`]
    HandOver(HandoverQuestionView),
    /// [`crate::workspace_gate::KIND`]
    Connect(ConnectQuestionView),
}

impl SessionsQuestionView {
    pub fn id(&self) -> u64 {
        match self {
            SessionsQuestionView::HandOver(q) => q.id,
            SessionsQuestionView::Connect(q) => q.id,
        }
    }
}

/// The whole queue, as the page gets it.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct HandoverPromptsView {
    pub questions: Vec<SessionsQuestionView>,
}

/// How one question ended, for the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandoverOutcomeView {
    pub id: u64,
    pub protocol: &'static str,
    pub session: String,
    /// The short identifier of the asking conversation.
    pub conversation: String,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The person's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoverChoice {
    /// Hand the session over.
    Grant,
    /// Allow the host of a `workspace_connect` question.
    Allow,
    Refuse,
}

/// Why an answer was not taken (the codes of the other queues).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerError {
    NotFound,
    WrongKind,
}

impl AnswerError {
    pub fn code(self) -> &'static str {
        match self {
            AnswerError::NotFound => "prompt_not_found",
            AnswerError::WrongKind => "prompt_answer_kind",
        }
    }
}

/// What ends a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reply {
    Grant(u32),
    Refuse,
    NoWindow,
}

struct Open {
    view: HandoverQuestionView,
    who: ConversationId,
    reply: Option<oneshot::Sender<Reply>>,
}

#[derive(Default)]
struct State {
    next: u64,
    open: BTreeMap<u64, Open>,
}

/// Who the asking conversation is, for the question: the sessions rows' holder (`sessions.rs`).
pub type Asker = Arc<dyn Fn(&ConversationId) -> Option<HolderView> + Send + Sync>;

/// The hand-over requests of one core: the families, the queue and the records.
pub struct HandOver {
    families: RwLock<Vec<Weak<dyn PersonSessions>>>,
    audit: Arc<Writer>,
    user: Option<String>,
    ui: Arc<dyn UiPort>,
    operator: OperatorSlot,
    asker: OnceLock<Asker>,
    /// Its questions are in this queue too. It holds this object.
    gate: OnceLock<Weak<WindowGate>>,
    state: Mutex<State>,
}

/// A refusal of the tool: the kind, the exit code, the text for the agent and extra fields.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub kind: &'static str,
    pub code: i32,
    pub message: String,
    pub data: Map<String, Value>,
}

impl Refusal {
    fn new(kind: &'static str, code: i32, message: impl Into<String>) -> Refusal {
        Refusal { kind, code, message: message.into(), data: Map::new() }
    }

    fn with(mut self, k: &str, v: Value) -> Refusal {
        self.data.insert(k.into(), v);
        self
    }

    /// The tool's error text: a JSON object as the SSH tools write it.
    pub fn to_json(&self) -> Value {
        let mut v = json!({"error": self.kind, "exit_code": self.code, "message": self.message});
        for (k, x) in &self.data {
            v[k] = x.clone();
        }
        v
    }
}

/// The arguments of one request.
#[derive(Debug, Clone, Default)]
pub struct RequestArgs {
    pub protocol: String,
    pub session: String,
    pub purpose: String,
    pub share_lines: u32,
    pub wait: Option<Duration>,
    /// The caller's CLI, for the question when the conversation is not a launch of this window.
    pub cli: Option<&'static str>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn inherits(protocol: &str) -> &'static str {
    match protocol {
        "ssh" => "shell",
        "web" => "page",
        "console" => "console",
        _ => "desktop",
    }
}

/// The tools of a protocol that list its sessions and give one back, for the texts.
fn list_tool(protocol: &str) -> String {
    format!("tmux_{protocol}_sessions")
}

fn release_tool(protocol: &str) -> String {
    format!("tmux_{protocol}_release")
}

/// The first `max` characters, and `…` when there were more.
pub(crate) fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &text[..i]),
        None => text.to_string(),
    }
}

impl HandOver {
    /// The hand-over requests, writing to `audit` as `user` and asking through `ui`.
    pub fn new(audit: Arc<Writer>, user: Option<String>, ui: Arc<dyn UiPort>) -> Arc<HandOver> {
        Arc::new(HandOver {
            families: RwLock::new(Vec::new()),
            audit,
            user,
            ui,
            operator: OperatorSlot::default(),
            asker: OnceLock::new(),
            gate: OnceLock::new(),
            state: Mutex::default(),
        })
    }

    /// Whether a window is attached (once; without one set, the queue behaves as attached).
    pub fn set_operator(&self, operator: Arc<Operator>) {
        self.operator.set(operator);
    }

    /// Who the asking conversation is (once).
    pub fn set_asker(&self, asker: Asker) {
        let _ = self.asker.set(asker);
    }

    /// The workspace gate, whose questions join the queue (once).
    pub(crate) fn set_gate(&self, gate: Weak<WindowGate>) {
        let _ = self.gate.set(gate);
    }

    fn gate(&self) -> Option<Arc<WindowGate>> {
        self.gate.get().and_then(Weak::upgrade)
    }

    pub(crate) fn operator(&self) -> &OperatorSlot {
        &self.operator
    }

    /// The number of the next question of the queue.
    pub(crate) fn next_id(&self) -> u64 {
        let mut st = self.lock();
        st.next += 1;
        st.next
    }

    /// Who the conversation is, for a question.
    pub(crate) fn holder(&self, who: &ConversationId, cli: Option<&'static str>) -> HolderView {
        self.asker.get().and_then(|f| f(who)).unwrap_or_else(|| HolderView { kind: "other", id: who.short().to_string(), cli, terminal: None, workspace: None })
    }

    /// Adds a protocol's person sessions. A family added again for the same protocol replaces the earlier one.
    pub fn add_family(&self, family: Weak<dyn PersonSessions>) {
        let Some(p) = family.upgrade().map(|f| f.protocol()) else { return };
        let mut fs = self.families.write().unwrap_or_else(|e| e.into_inner());
        fs.retain(|f| f.upgrade().is_some_and(|f| f.protocol() != p));
        fs.push(family);
    }

    /// The person takes session `name` of `protocol` back from the conversation it was handed to (the window's
    /// `session_take_back`); the family records `session_taken_back`. `None` when no family serves the protocol.
    pub fn take_back(&self, protocol: &str, name: &str, by: &str) -> Option<Result<ConversationId, partnerit_lease::CustodyError>> {
        self.family(protocol).map(|f| f.take_back(name, by))
    }

    fn family(&self, protocol: &str) -> Option<Arc<dyn PersonSessions>> {
        self.families.read().unwrap_or_else(|e| e.into_inner()).iter().filter_map(Weak::upgrade).find(|f| f.protocol() == protocol)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The queue now.
    pub fn view(&self) -> HandoverPromptsView {
        let mut questions: Vec<SessionsQuestionView> = self.lock().open.values().map(|o| SessionsQuestionView::HandOver(HandoverQuestionView { answer_within_ms: Some(o.view.expires_at_ms.saturating_sub(now_ms())), ..o.view.clone() })).collect();
        questions.extend(self.gate().iter().flat_map(|g| g.questions()).map(SessionsQuestionView::Connect));
        questions.sort_by_key(SessionsQuestionView::id);
        HandoverPromptsView { questions }
    }

    pub(crate) fn emit_queue(&self) {
        let view = self.view();
        ui::questions(&*self.ui, QuestionQueue::Sessions, view);
    }

    fn record(&self, who: &ConversationId, host_id: Option<String>, kind: &str, data: Value) {
        let ctx = Context { user_id: self.user.clone(), conversation: Some(who.clone()), host_id, ..Context::default() };
        let _ = self.audit.append(&ctx, Event::Unknown { kind: kind.into(), data });
    }

    /// The person's answer to question `id`: `grant` or `refuse` for a hand-over, `allow` or `refuse` for a
    /// `workspace_connect`. `share_lines` only with `grant`.
    pub fn answer(&self, id: u64, choice: HandoverChoice, share_lines: Option<u32>) -> Result<(), AnswerError> {
        if !self.lock().open.contains_key(&id) {
            return self.gate().ok_or(AnswerError::NotFound)?.answer(id, choice, share_lines);
        }
        if choice == HandoverChoice::Allow {
            return Err(AnswerError::WrongKind);
        }
        if choice == HandoverChoice::Refuse && share_lines.is_some_and(|n| n > 0) {
            return Err(AnswerError::WrongKind);
        }
        let reply = {
            let mut st = self.lock();
            let open = st.open.remove(&id).ok_or(AnswerError::NotFound)?;
            open.reply
        };
        if let Some(tx) = reply {
            let r = match choice {
                HandoverChoice::Grant => Reply::Grant(share_lines.unwrap_or(0).min(MAX_SHARE_LINES)),
                HandoverChoice::Refuse | HandoverChoice::Allow => Reply::Refuse,
            };
            let _ = tx.send(r);
        }
        self.emit_queue();
        Ok(())
    }

    /// The window detached and no other took its place: every open question ends with `no_operator_window`.
    pub fn refuse_open(&self) {
        if let Some(gate) = self.gate() {
            gate.refuse_open();
        }
        let replies: Vec<oneshot::Sender<Reply>> = std::mem::take(&mut self.lock().open).into_values().filter_map(|o| o.reply).collect();
        if replies.is_empty() {
            return;
        }
        for tx in replies {
            let _ = tx.send(Reply::NoWindow);
        }
        self.emit_queue();
    }

    /// Removes question `id` when it is still open (it timed out, its session ended, the call was dropped).
    fn drop_question(&self, id: u64) {
        let removed = self.lock().open.remove(&id).is_some();
        if removed {
            self.emit_queue();
        }
    }

    /// `session_request`: see the module.
    pub async fn request(self: &Arc<Self>, who: &ConversationId, a: RequestArgs) -> Result<Value, Refusal> {
        // ---- 1. what needs no person
        let Some(protocol) = PROTOCOLS.iter().copied().find(|p| *p == a.protocol) else {
            return Err(Refusal::new("invalid_argument", USAGE, format!("`protocol` is {:?}, but the accepted values are ssh, rdp, vnc, web and console (Telnet and serial ports): the person's sessions exist only in these five kinds. Nothing was asked of the person. Call again with one of them.", a.protocol)));
        };
        let name = a.session.trim().to_string();
        if name.is_empty() {
            return Err(Refusal::new("invalid_argument", USAGE, format!("Parameter `session` is required: it names the person's session you want, as {} lists it, and the person cannot be asked about a session that is not named. Nothing was asked of the person. Give the name and call again.", list_tool(protocol))));
        }
        let purpose = cut(&partnerit_secrets::redact(a.purpose.trim()).text, MAX_PURPOSE);
        if purpose.is_empty() {
            return Err(Refusal::new("invalid_argument", USAGE, "Parameter `purpose` is required: the person decides from it whether to hand the session over, so say in one or two sentences what you need it for. Nothing was asked of the person. Give a purpose and call again."));
        }
        let wait = a.wait.unwrap_or(DEFAULT_WAIT);
        if wait.is_zero() || wait > MAX_WAIT {
            return Err(Refusal::new("invalid_argument", USAGE, format!(
                    "`timeout_s` is {} seconds, the allowed range is 1 to {} seconds: the call waits for the person's answer, and a longer wait would hold the conversation up. Nothing was asked of the person. Call again with a shorter timeout; the request is not repeated by a retry once it is open.",
                    wait.as_secs(),
                    MAX_WAIT.as_secs()
                )));
        }
        let asked_lines = if protocol == "ssh" { a.share_lines.min(MAX_SHARE_LINES) } else { 0 };
        let no_session = || {
            Refusal::new(
                "no_person_session",
                NO_TERMINAL,
                format!("There is no session '{name}' of the person ({protocol}). {} lists the person's sessions with owner \"person\".", list_tool(protocol)),
            )
            .with("session", json!(name))
        };
        let family = self.family(protocol).ok_or_else(no_session)?;
        let mut ps = family.person_session(&name).ok_or_else(no_session)?;
        if let (Some(id), Some(gate)) = (ps.host_id.as_mut(), self.gate()) {
            *id = gate.current_host(id);
        }
        match &ps.delegate {
            Some(d) if d == who => {
                return Err(Refusal::new(
                    "already_handed_to_you",
                    USAGE,
                    format!("The person already handed session '{name}' to you, so there is nothing to ask. Nothing was asked of the person. Use it, and give it back with {} when you are done.", release_tool(protocol)),
                )
                .with("session", json!(name)));
            }
            Some(_) => {
                return Err(Refusal::new(
                    "handed_to_other_conversation",
                    NOT_OWNER,
                    format!("The person handed session '{name}' to another conversation, and a session serves one conversation at a time. Nothing was asked of the person. Do not ask again in a loop and do not look for another way into the host; tell the person what you need."),
                )
                .with("session", json!(name)));
            }
            None => {}
        }
        let request_open = || {
            Refusal::new("request_open", LOCKED, format!("Your earlier request for session '{name}' is still open: the person has not answered it yet. Do not ask again."))
                .with("session", json!(name))
        };
        if self.lock().open.values().any(|o| &o.who == who && o.view.protocol == protocol && o.view.session == name) {
            return Err(request_open());
        }
        let requested = json!({"protocol": protocol, "session": name, "purpose": purpose, "share_lines_asked": asked_lines});

        // ---- 2. nobody to ask
        if !self.operator.attached() {
            self.record(who, ps.host_id.clone(), "session_handover_requested", requested);
            self.record(who, ps.host_id.clone(), "session_handover_answered", json!({"protocol": protocol, "session": name, "outcome": NO_OPERATOR_WINDOW, "after_s": 0, "share_lines": 0}));
            self.operator.refuse(KIND, &name, Some(who.as_str()), &format!("hand the person's {protocol} session {name} over to an agent"));
            return Err(Refusal::new(NO_OPERATOR_WINDOW, BLOCKED, format!("Your request for session '{name}' was not shown: {NO_OPERATOR_TEXT}. {AGENT_ADVICE}"))
                .with("session", json!(name))
                .with(partnerit_approvals::operator::FIELD, json!("none")));
        }

        // ---- 3. the request and the question
        match family.request(&name, who) {
            Ok(()) => {}
            Err(partnerit_lease::CustodyError::RequestOpen) => return Err(request_open()),
            Err(partnerit_lease::CustodyError::NoHold) => return Err(no_session()),
            Err(e) => return Err(Refusal::new("handed_to_other_conversation", NOT_OWNER, format!("Session '{name}' cannot be asked for now: {e}. Nothing was asked of the person. Do not ask again in a loop; tell the person what you need.")).with("session", json!(name))),
        }
        self.record(who, ps.host_id.clone(), "session_handover_requested", requested);
        let asker = self.holder(who, a.cli);
        let asked_at_ms = now_ms();
        let view = HandoverQuestionView {
            id: 0,
            kind: KIND,
            protocol,
            session: name.clone(),
            target: ps.target.clone(),
            host_id: ps.host_id.clone(),
            conversation: who.as_str().to_string(),
            asker,
            purpose,
            inherits: inherits(protocol),
            share_lines_asked: asked_lines,
            share_lines_max: if protocol == "ssh" { MAX_SHARE_LINES } else { 0 },
            asked_at_ms,
            expires_at_ms: asked_at_ms + wait.as_millis() as u64,
            answer_within_ms: None,
            outside: self.gate().and_then(|g| g.outside_of_session(who, protocol, &name, ps.host_id.as_deref())),
        };
        // The hosts outside the agent's workspace that the person is shown: a yes is about these.
        let shown: Vec<String> = view.outside.iter().flat_map(|o| &o.hosts).map(|h| h.id.clone()).collect();
        let (tx, mut rx) = oneshot::channel();
        let id = {
            let mut st = self.lock();
            st.next += 1;
            let id = st.next;
            st.open.insert(id, Open { view: HandoverQuestionView { id, ..view }, who: who.clone(), reply: Some(tx) });
            id
        };
        self.emit_queue();
        // Closes the question and the request when the call is dropped before it ends (the conversation's connection
        // closed): nothing is left open in the window or the lease, and the request has its outcome in the audit log and in
        // the window like any other.
        struct Asked<'a> {
            me: &'a HandOver,
            family: &'a Arc<dyn PersonSessions>,
            name: &'a str,
            who: &'a ConversationId,
            host_id: Option<String>,
            protocol: &'static str,
            id: u64,
            started: Instant,
            settled: bool,
        }
        impl Drop for Asked<'_> {
            fn drop(&mut self) {
                if !self.settled {
                    self.me.drop_question(self.id);
                    self.family.withdraw_request(self.name, self.who);
                    let reason = "the agent's call ended before the answer";
                    let answered = json!({"protocol": self.protocol, "session": self.name, "outcome": "withdrawn", "after_s": self.started.elapsed().as_secs(), "share_lines": 0, "reason": reason});
                    self.me.record(self.who, self.host_id.take(), "session_handover_answered", answered);
                    let outcome = HandoverOutcomeView { id: self.id, protocol: self.protocol, session: self.name.to_string(), conversation: self.who.short().to_string(), outcome: "withdrawn", reason: Some(reason.into()) };
                    ui::emit(&*self.me.ui, OUTCOME_EVENT, outcome);
                }
            }
        }
        let started = Instant::now();
        let mut asked = Asked { me: self, family: &family, name: &name, who, host_id: ps.host_id.clone(), protocol, id, started, settled: false };

        // ---- 4. the answer
        let deadline = tokio::time::Instant::now() + wait;
        enum End {
            Reply(Reply),
            Timeout,
            Ended,
            Withdrawn,
        }
        let end = loop {
            tokio::select! {
                r = &mut rx => break r.map(End::Reply).unwrap_or(End::Withdrawn),
                _ = tokio::time::sleep_until(deadline) => break End::Timeout,
                _ = tokio::time::sleep(WATCH_EVERY) => match family.person_session(&name) {
                    None => break End::Ended,
                    Some(p) if !p.requests.contains(who) => break End::Withdrawn,
                    Some(_) => {}
                },
            }
        };
        self.drop_question(id);
        let mut share_lines = 0;
        let mut reason = None;
        let mut handed = None;
        let outcome: &'static str = match end {
            End::Reply(Reply::Grant(n)) => match family.hand_over(&name, who, n).await {
                Ok(h) => {
                    share_lines = n;
                    handed = Some(h);
                    if let Some(gate) = self.gate() {
                        gate.handed_over(who, protocol, &name, ps.host_id.as_deref(), &shown, started.elapsed());
                    }
                    "granted"
                }
                Err(HandOverError::NotReady(why)) => {
                    reason = Some(why);
                    "not_ready"
                }
                Err(HandOverError::Ended) | Err(HandOverError::Custody(partnerit_lease::CustodyError::NoHold)) => "session_ended",
                Err(HandOverError::Custody(partnerit_lease::CustodyError::Delegated { .. })) => {
                    reason = Some("the session was handed to another conversation meanwhile".into());
                    "not_ready"
                }
                Err(HandOverError::Custody(_)) => "withdrawn",
            },
            End::Reply(Reply::Refuse) => "refused",
            End::Reply(Reply::NoWindow) => NO_OPERATOR_WINDOW,
            End::Timeout => "timed_out",
            End::Ended => "session_ended",
            End::Withdrawn => "withdrawn",
        };
        if handed.is_none() {
            family.withdraw_request(&name, who);
        }
        asked.settled = true;
        let mut answered = json!({"protocol": protocol, "session": name, "outcome": outcome, "after_s": started.elapsed().as_secs(), "share_lines": share_lines});
        if let Some(r) = &reason {
            answered["reason"] = json!(r);
        }
        self.record(who, ps.host_id.clone(), "session_handover_answered", answered);
        if outcome == NO_OPERATOR_WINDOW {
            self.operator.refuse(KIND, &name, Some(who.as_str()), &format!("hand the person's {protocol} session {name} over to an agent"));
        }
        ui::emit(
            &*self.ui,
            OUTCOME_EVENT,
            HandoverOutcomeView { id, protocol, session: name.clone(), conversation: who.short().to_string(), outcome, reason: reason.clone() },
        );

        if let Some(h) = handed {
            return Ok(json!({
                "outcome": "granted", "protocol": protocol, "session": name, "target": ps.target, "share_lines": share_lines,
                "notes": h.notes,
                "message": format!(
                    "The person handed you session '{name}'. It is yours until you give it back with {}, your conversation ends, or the person takes it back. Never disconnect it.",
                    release_tool(protocol)
                ),
            }));
        }
        let twin = if protocol == "ssh" {
            " Do not open a session of your own to this host unless the person tells you to (then tmux_ssh_connect with twin true)."
        } else if protocol == "web" {
            ""
        } else {
            " Do not open a session of your own to this host: a second desktop connection would take over or block the person's."
        };
        let refusal = match outcome {
            "refused" => Refusal::new("refused", NOT_OWNER, format!("The person refused to hand over session '{name}'. Do not ask again for it and do not look for another way into the host; continue without it, or tell the person what you need.{twin}")),
            "timed_out" => Refusal::new("timed_out", TIMEOUT, format!("The person did not answer within {} s; the request is closed. Do not ask again in a loop; continue without the session, or tell the person what you need.{twin}", wait.as_secs())),
            "not_ready" => Refusal::new(
                "not_ready",
                NOT_READY,
                format!(
                    "The person agreed, but session '{name}' was not ready ({}); it stays with the person. Ask again only after the person says it is ready.",
                    reason.clone().unwrap_or_default()
                ),
            )
            .with("reason", json!(reason)),
            "session_ended" => Refusal::new("session_ended", NO_TERMINAL, format!("Session '{name}' ended while the person was being asked, so there is nothing left to hand over. Nothing was handed over. Ask the person to open the session again, then request it anew.")),
            NO_OPERATOR_WINDOW => Refusal::new(NO_OPERATOR_WINDOW, BLOCKED, format!("The window detached before the person answered: {NO_OPERATOR_TEXT}. {AGENT_ADVICE}")).with(partnerit_approvals::operator::FIELD, json!("none")),
            _ => Refusal::new("withdrawn", NOT_OWNER, format!("Your request for session '{name}' was closed before the person answered (the question was withdrawn, for example because the session changed hands or the window closed it). Nothing was handed over. Ask again once if you still need the session; do not ask in a loop.")),
        };
        Err(refusal.with("outcome", json!(outcome)).with("session", json!(name)))
    }
}

fn str_arg<'a>(a: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str)
}

fn uint_arg(a: &Map<String, Value>, k: &str, max: u64) -> Result<Option<u64>, Refusal> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_i64() {
            Some(n) if n >= 0 && (n as u64) <= max => Ok(Some(n as u64)),
            _ => Err(Refusal::new("invalid_argument", USAGE, format!("`{k}` is not a whole number from 0 to {max}: it is a count (or seconds) that the application can only take within that range, to keep the request small. Nothing was asked of the person. Call again with a number in the range."))),
        },
    }
}

/// The tool's description for the agents.
pub const DESCRIPTION: &str = "Ask the person to hand you a session they opened themselves: the *_sessions tools (tmux_ssh_sessions and the others) list it with owner \"person\" and state HELD_BY_PERSON. The person sees your `purpose` in the application and answers Hand over or Refuse; the call waits for the answer (default 300 s, `timeout_s` at most 900). Result: outcome granted, and the session is yours as it is now (the person's account, also after su or sudo, the directory and the running programs): check where you are, use it with the protocol's tools and its name, give it back with the protocol's release tool when done, never disconnect it. Any other outcome is an error: refused, timed_out, not_ready (the person agreed but the session was not ready, for example a program was running; it stays with the person), session_ended, and at once no_operator_window (nobody is at the application's window) or request_open (your earlier request is still open). Ask once and accept a refusal: never ask again in a loop and never look for another way into the host. `share_lines` (SSH) asks to also see that many terminal lines from before the hand-over; the person decides, and shares none by default. Do not put a secret in the purpose.";

/// Registers `session_request` on `registry`.
pub fn register_tool(registry: &Registry, handover: &Arc<HandOver>) -> Result<(), RegistryError> {
    let h = handover.clone();
    let handler: ToolHandler = Arc::new(move |ctx: CallContext, args: Map<String, Value>| {
        let h = h.clone();
        Box::pin(async move {
            let r = async {
                let a = RequestArgs {
                    protocol: str_arg(&args, "protocol").unwrap_or_default().to_string(),
                    session: str_arg(&args, "session").unwrap_or_default().to_string(),
                    purpose: str_arg(&args, "purpose").unwrap_or_default().to_string(),
                    share_lines: uint_arg(&args, "share_lines", u64::from(MAX_SHARE_LINES))?.unwrap_or(0) as u32,
                    wait: uint_arg(&args, "timeout_s", MAX_WAIT.as_secs())?.map(Duration::from_secs),
                    cli: Some(ctx.cli.as_str()),
                };
                h.request(&ctx.conversation, a).await
            }
            .await;
            match r {
                Ok(v) => Ok(ToolOutput::text(serde_json::to_string_pretty(&v).unwrap_or_default())),
                Err(f) => Err(ToolError::new(f.kind, serde_json::to_string_pretty(&f.to_json()).unwrap_or_default())),
            }
        })
    });
    registry.register(
        ToolSpec {
            name: TOOL.into(),
            description: DESCRIPTION.into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "protocol": {"type": "string", "enum": PROTOCOLS, "description": "ssh, rdp, vnc, web or console: the family of the session (an SSH and an RDP session may share a name)"},
                    "session": {"type": "string", "description": "The person's session as the *_sessions tool lists it, for example user-web01"},
                    "purpose": {"type": "string", "description": "What you need the session for, in one or two sentences; the person reads it"},
                    "share_lines": {"type": "integer", "description": "SSH: ask to also see this many terminal lines from before the hand-over (the person decides; none by default)"},
                    "timeout_s": {"type": "integer", "description": "Longest wait for the person's answer, seconds (default 300, at most 900)"},
                },
                "required": ["protocol", "session", "purpose"],
                "additionalProperties": false,
            }),
            reach: partnerit_mcp::Reach::Connects,
        },
        handler,
    )
}

// ---- the services' commands

/// `sessions_prompts_pending`: the queue now (empty while the services do not run).
pub fn sessions_prompts_pending(services: &Arc<crate::services::Services>) -> HandoverPromptsView {
    services.running().map(|r| r.handover.view()).unwrap_or_default()
}

/// `sessions_prompt_answer`: the person's answer to a hand-over question.
pub fn sessions_prompt_answer(services: &Arc<crate::services::Services>, id: u64, choice: HandoverChoice, share_lines: Option<u32>) -> Result<(), ApiError> {
    let r = services.require()?;
    r.handover.answer(id, choice, share_lines).map_err(|e| ApiError::new(e.code()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_audit::{SystemClock, WriterConfig};
    use partnerit_lease::CustodyError;
    use partnerit_tool_common::person::{HandOverFuture, HandedOver, PersonSession};
    use serde_json::value::RawValue;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// One person session in memory: the request list, the delegate, and what the readiness check answers.
    #[derive(Default)]
    struct FakeFamily {
        state: Mutex<FakeState>,
    }

    #[derive(Default)]
    struct FakeState {
        exists: bool,
        requests: Vec<ConversationId>,
        delegate: Option<ConversationId>,
        not_ready: Option<String>,
        shared: Option<u32>,
    }

    impl FakeFamily {
        fn with_session() -> Arc<FakeFamily> {
            let f = Arc::new(FakeFamily::default());
            f.state.lock().unwrap().exists = true;
            f
        }
        fn st(&self) -> MutexGuard<'_, FakeState> {
            self.state.lock().unwrap()
        }
    }

    impl PersonSessions for FakeFamily {
        fn protocol(&self) -> &'static str {
            "ssh"
        }
        fn person_session(&self, name: &str) -> Option<PersonSession> {
            let s = self.st();
            (s.exists && name == "user-web01").then(|| PersonSession {
                name: name.into(),
                target: "admin@web01.example.test:22".into(),
                host_id: Some("h-test".into()),
                delegate: s.delegate.clone(),
                requests: s.requests.clone(),
            })
        }
        fn request(&self, name: &str, who: &ConversationId) -> Result<(), CustodyError> {
            if self.person_session(name).is_none() {
                return Err(CustodyError::NoHold);
            }
            let mut s = self.st();
            if s.requests.contains(who) {
                return Err(CustodyError::RequestOpen);
            }
            s.requests.push(who.clone());
            Ok(())
        }
        fn withdraw_request(&self, _name: &str, who: &ConversationId) {
            self.st().requests.retain(|r| r != who);
        }
        fn hand_over<'a>(&'a self, _name: &'a str, who: &'a ConversationId, share_lines: u32) -> HandOverFuture<'a> {
            Box::pin(async move {
                let mut s = self.st();
                if !s.requests.contains(who) {
                    return Err(HandOverError::Custody(CustodyError::NotRequested));
                }
                s.requests.retain(|r| r != who);
                if let Some(d) = &s.delegate {
                    return Err(HandOverError::Custody(CustodyError::Delegated { to: d.id8().to_owned(), to_requester: d == who }));
                }
                if let Some(why) = s.not_ready.clone() {
                    return Err(HandOverError::NotReady(why));
                }
                s.delegate = Some(who.clone());
                s.shared = Some(share_lines);
                Ok(HandedOver { baseline: 7, notes: vec!["The person handed you session 'user-web01'.".into()] })
            })
        }
        fn take_back(&self, _name: &str, _by: &str) -> Result<ConversationId, CustodyError> {
            self.st().delegate.take().ok_or(CustodyError::NotDelegated)
        }
        fn release_to_person(&self, who: &ConversationId) -> Vec<String> {
            let mut s = self.st();
            s.requests.retain(|r| r != who);
            if s.delegate.as_ref() == Some(who) {
                s.delegate = None;
                return vec!["user-web01".into()];
            }
            Vec::new()
        }
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(String, Value)>>);

    impl UiPort for Recorder {
        fn emit(&self, event: &str, payload: &RawValue) {
            self.0.lock().unwrap().push((event.to_string(), serde_json::from_str(payload.get()).unwrap()));
        }
    }

    impl Recorder {
        fn events(&self, name: &str) -> Vec<Value> {
            self.0.lock().unwrap().iter().filter(|(e, _)| e == name).map(|(_, v)| v.clone()).collect()
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        ui: Arc<Recorder>,
        family: Arc<FakeFamily>,
        _family_dyn: Arc<dyn PersonSessions>,
        here: Arc<AtomicBool>,
        h: Arc<HandOver>,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = Arc::new(Writer::open(&path, WriterConfig { device_id: "device-test-handover".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let ui = Arc::new(Recorder::default());
        let h = HandOver::new(audit.clone(), Some("user-test".into()), ui.clone());
        let (operator, here) = crate::operator::switchable();
        operator.set_audit(Some((audit, Some("user-test".into()))));
        h.set_operator(operator);
        let family = FakeFamily::with_session();
        let family_dyn: Arc<dyn PersonSessions> = family.clone();
        h.add_family(Arc::downgrade(&family_dyn));
        Fixture { _dir: dir, path, ui, family, _family_dyn: family_dyn, here, h }
    }

    impl Fixture {
        fn records(&self) -> Vec<(String, Value, Option<String>)> {
            std::fs::read_to_string(&self.path)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .map(|r| (r["kind"].as_str().unwrap_or("").to_string(), r["data"].clone(), r["conversation"].as_str().map(str::to_string)))
                .collect()
        }
        fn kinds(&self) -> Vec<String> {
            self.records().into_iter().map(|r| r.0).filter(|k| k.starts_with("session_handover") || k == "operator_step_refused").collect()
        }
        fn answered(&self) -> Vec<Value> {
            self.records().into_iter().filter(|r| r.0 == "session_handover_answered").map(|r| r.1).collect()
        }
        /// The first open question, waiting for it to appear.
        async fn question(&self) -> HandoverQuestionView {
            for _ in 0..200 {
                if let Some(SessionsQuestionView::HandOver(q)) = self.h.view().questions.first() {
                    return q.clone();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("no question was asked")
        }
    }

    fn conv(n: &str) -> ConversationId {
        ConversationId::native(&format!("conv-handover-{n}-0000000000000000")).unwrap()
    }

    fn args(purpose: &str) -> RequestArgs {
        RequestArgs { protocol: "ssh".into(), session: "user-web01".into(), purpose: purpose.into(), share_lines: 20, wait: Some(Duration::from_secs(30)), cli: Some("claude") }
    }

    fn spawn(f: &Fixture, who: &ConversationId, a: RequestArgs) -> tokio::task::JoinHandle<Result<Value, Refusal>> {
        let (h, who) = (f.h.clone(), who.clone());
        tokio::spawn(async move { h.request(&who, a).await })
    }

    #[tokio::test]
    async fn handover_granted_moves_the_session_and_records_request_hand_over_and_answer() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("check the uptime of web01"));
        let q = f.question().await;
        assert_eq!((q.kind, q.protocol, q.session.as_str(), q.inherits), ("session_handover", "ssh", "user-web01", "shell"));
        assert_eq!((q.target.as_str(), q.host_id.as_deref(), q.conversation.as_str()), ("admin@web01.example.test:22", Some("h-test"), c1.as_str()));
        assert_eq!((q.asker.kind, q.asker.cli, q.share_lines_asked, q.share_lines_max), ("other", Some("claude"), 20, MAX_SHARE_LINES));
        assert_eq!(q.purpose, "check the uptime of web01");
        assert!(q.expires_at_ms >= q.asked_at_ms + 30_000);
        assert_eq!(f.family.st().requests, vec![c1.clone()], "the lease request is open while asked");
        // The window answers; the person shares nothing by default.
        f.h.answer(q.id, HandoverChoice::Grant, None).unwrap();
        let v = call.await.unwrap().unwrap();
        assert_eq!((v["outcome"].as_str(), v["share_lines"].as_u64()), (Some("granted"), Some(0)));
        assert!(v["message"].as_str().unwrap().contains("tmux_ssh_release"), "{v}");
        assert_eq!(f.family.st().delegate.as_ref(), Some(&c1));
        assert_eq!(f.family.st().shared, Some(0));
        assert!(f.h.view().questions.is_empty());
        assert_eq!(f.kinds(), ["session_handover_requested", "session_handover_answered"]);
        let recs = f.records();
        assert!(recs.iter().filter(|r| r.0.starts_with("session_handover")).all(|r| r.2.as_deref() == Some(c1.as_str())), "both name the conversation");
        assert_eq!(f.answered()[0]["outcome"], "granted");
        // The page saw the question come and go, and the outcome.
        let queues = f.ui.events(EVENT);
        assert_eq!(queues.first().unwrap()["questions"].as_array().unwrap().len(), 1);
        assert_eq!(queues.last().unwrap()["questions"].as_array().unwrap().len(), 0);
        let outcomes = f.ui.events(OUTCOME_EVENT);
        assert_eq!((outcomes.len(), outcomes[0]["outcome"].as_str()), (1, Some("granted")));
        // A second request of the same conversation now: the session is already its own.
        let e = f.h.request(&c1, args("again")).await.unwrap_err();
        assert_eq!(e.kind, "already_handed_to_you");
        // Another conversation is refused at once while it is handed over.
        let e = f.h.request(&conv("two"), args("me too")).await.unwrap_err();
        assert_eq!((e.kind, e.code), ("handed_to_other_conversation", 10));
    }

    #[tokio::test]
    async fn handover_shared_lines_reach_the_family_and_refuse_takes_none() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("read the log"));
        let q = f.question().await;
        assert_eq!(f.h.answer(q.id, HandoverChoice::Refuse, Some(5)), Err(AnswerError::WrongKind), "share lines only with a grant");
        assert_eq!(f.h.answer(q.id, HandoverChoice::Allow, None), Err(AnswerError::WrongKind), "allow is for a host, not for a session");
        f.h.answer(q.id, HandoverChoice::Grant, Some(50_000)).unwrap();
        let v = call.await.unwrap().unwrap();
        assert_eq!(v["share_lines"].as_u64(), Some(u64::from(MAX_SHARE_LINES)), "clamped");
        assert_eq!(f.family.st().shared, Some(MAX_SHARE_LINES));
        assert_eq!(f.h.answer(q.id, HandoverChoice::Grant, None), Err(AnswerError::NotFound));
    }

    #[tokio::test]
    async fn handover_refused_closes_the_request() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("restart nginx"));
        let q = f.question().await;
        f.h.answer(q.id, HandoverChoice::Refuse, None).unwrap();
        let e = call.await.unwrap().unwrap_err();
        assert_eq!((e.kind, e.code), ("refused", 10));
        assert!(e.message.contains("twin true") && e.message.contains("Do not ask again"), "{}", e.message);
        assert!(f.family.st().requests.is_empty() && f.family.st().delegate.is_none());
        assert_eq!(f.kinds(), ["session_handover_requested", "session_handover_answered"]);
        assert_eq!(f.answered()[0]["outcome"], "refused");
        assert_eq!(f.ui.events(OUTCOME_EVENT)[0]["outcome"], "refused");
    }

    #[tokio::test]
    async fn handover_timed_out_closes_the_question_and_the_request() {
        let f = fixture();
        let c1 = conv("one");
        let a = RequestArgs { wait: Some(Duration::from_secs(1)), ..args("look at disk usage") };
        let e = f.h.request(&c1, a).await.unwrap_err();
        assert_eq!((e.kind, e.code), ("timed_out", 5));
        assert!(f.h.view().questions.is_empty());
        assert!(f.family.st().requests.is_empty());
        assert_eq!(f.answered()[0]["outcome"], "timed_out");
    }

    #[tokio::test]
    async fn handover_without_a_window_is_refused_at_once_and_never_asked() {
        let f = fixture();
        f.here.store(false, Ordering::SeqCst);
        let c1 = conv("one");
        let started = Instant::now();
        let e = f.h.request(&c1, args("check the uptime")).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!((e.kind, e.code), (NO_OPERATOR_WINDOW, 6));
        assert_eq!(e.to_json()["operator_window"], "none");
        assert!(f.ui.events(EVENT).is_empty(), "no question was put in the queue");
        assert!(f.family.st().requests.is_empty(), "no lease request was opened");
        assert_eq!(f.kinds(), ["session_handover_requested", "session_handover_answered", "operator_step_refused"]);
        assert_eq!(f.answered()[0]["outcome"], NO_OPERATOR_WINDOW);
    }

    #[tokio::test]
    async fn handover_open_questions_end_when_the_window_detaches() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("check the uptime"));
        f.question().await;
        f.here.store(false, Ordering::SeqCst);
        f.h.refuse_open();
        let e = call.await.unwrap().unwrap_err();
        assert_eq!(e.kind, NO_OPERATOR_WINDOW);
        assert!(f.family.st().requests.is_empty());
    }

    #[tokio::test]
    async fn handover_a_second_request_of_the_same_conversation_is_refused_while_one_is_open() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("first"));
        let q = f.question().await;
        let e = f.h.request(&c1, args("second")).await.unwrap_err();
        assert_eq!((e.kind, e.code), ("request_open", 9));
        // Another conversation may ask at the same time: two questions.
        let c2 = conv("two");
        let other = spawn(&f, &c2, args("mine"));
        for _ in 0..200 {
            if f.h.view().questions.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(f.h.view().questions.len(), 2);
        f.h.answer(q.id, HandoverChoice::Grant, None).unwrap();
        call.await.unwrap().unwrap();
        // The other one's grant comes too late: the session went to the first.
        let q2 = f.h.view().questions[0].clone();
        f.h.answer(q2.id(), HandoverChoice::Grant, None).unwrap();
        let e = other.await.unwrap().unwrap_err();
        assert_eq!(e.kind, "not_ready");
        assert_eq!(e.data["reason"], "the session was handed to another conversation meanwhile");
    }

    #[tokio::test]
    async fn handover_the_session_ending_while_asked_ends_the_question() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("check"));
        f.question().await;
        f.family.st().exists = false;
        let e = call.await.unwrap().unwrap_err();
        assert_eq!((e.kind, e.code), ("session_ended", 3));
        assert!(f.h.view().questions.is_empty());
        assert_eq!(f.answered()[0]["outcome"], "session_ended");
    }

    #[tokio::test]
    async fn handover_the_conversation_ending_while_asked_withdraws_the_question() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("check"));
        f.question().await;
        f.family.release_to_person(&c1);
        let e = call.await.unwrap().unwrap_err();
        assert_eq!(e.kind, "withdrawn");
        assert!(f.h.view().questions.is_empty());
    }

    #[tokio::test]
    async fn handover_not_ready_returns_the_reason_and_keeps_the_session_with_the_person() {
        let f = fixture();
        f.family.st().not_ready = Some("text on the command line (typed since the last Enter)".into());
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("check"));
        let q = f.question().await;
        f.h.answer(q.id, HandoverChoice::Grant, None).unwrap();
        let e = call.await.unwrap().unwrap_err();
        assert_eq!((e.kind, e.code), ("not_ready", 4));
        assert_eq!(e.data["reason"], "text on the command line (typed since the last Enter)");
        assert!(f.family.st().delegate.is_none() && f.family.st().requests.is_empty());
        let a = &f.answered()[0];
        assert_eq!((a["outcome"].as_str(), a["reason"].as_str()), (Some("not_ready"), Some("text on the command line (typed since the last Enter)")));
        assert_eq!(f.ui.events(OUTCOME_EVENT)[0]["reason"], "text on the command line (typed since the last Enter)");
    }

    #[tokio::test]
    async fn handover_checks_its_arguments_and_the_session_before_asking() {
        // The window says in its own words what a console's agent gets.
        assert_eq!(PROTOCOLS.map(inherits), ["shell", "desktop", "desktop", "page", "console"]);
        let f = fixture();
        let c1 = conv("one");
        let e = f.h.request(&c1, RequestArgs { protocol: "telnet".into(), ..args("x") }).await.unwrap_err();
        assert_eq!((e.kind, e.code), ("invalid_argument", 7));
        // Owner's request, 2026-12-17: the value that came, what is accepted, why, and that the person was not asked.
        assert!(e.message.contains("\"telnet\"") && e.message.contains("ssh, rdp, vnc, web and console") && e.message.contains("only in these five kinds") && e.message.contains("Nothing was asked of the person"), "{}", e.message);
        let e = f.h.request(&c1, RequestArgs { wait: Some(Duration::from_secs(5000)), ..args("x") }).await.unwrap_err();
        assert!(e.message.contains("`timeout_s` is 5000 seconds") && e.message.contains("1 to 900 seconds") && e.message.contains("hold the conversation up") && e.message.contains("Nothing was asked"), "{}", e.message);
        let e = f.h.request(&c1, args("   ")).await.unwrap_err();
        assert_eq!(e.kind, "invalid_argument");
        let e = f.h.request(&c1, RequestArgs { session: "user-db01".into(), ..args("x") }).await.unwrap_err();
        assert_eq!((e.kind, e.code), ("no_person_session", 3));
        assert!(e.message.contains("tmux_ssh_sessions"));
        // A protocol whose family is not registered (RDP before its package) has no person sessions.
        let e = f.h.request(&c1, RequestArgs { protocol: "rdp".into(), ..args("x") }).await.unwrap_err();
        assert_eq!(e.kind, "no_person_session");
        assert!(f.records().iter().all(|r| !r.0.starts_with("session_handover")), "nothing was requested");
    }

    #[tokio::test]
    async fn handover_purpose_is_redacted_before_the_window_and_the_audit_see_it() {
        let f = fixture();
        let c1 = conv("one");
        let secret = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        let call = spawn(&f, &c1, args(&format!("use the token {secret} to deploy")));
        let q = f.question().await;
        assert!(!q.purpose.contains(&secret) && q.purpose.contains("[REDACTED:"), "{}", q.purpose);
        f.h.answer(q.id, HandoverChoice::Refuse, None).unwrap();
        let _ = call.await;
        let log = std::fs::read_to_string(&f.path).unwrap();
        assert!(!log.contains(&secret));
    }

    #[tokio::test]
    async fn handover_a_dropped_call_leaves_no_question_and_no_request() {
        let f = fixture();
        let c1 = conv("one");
        let call = spawn(&f, &c1, args("check"));
        f.question().await;
        call.abort();
        let _ = call.await;
        assert!(f.h.view().questions.is_empty());
        assert!(f.family.st().requests.is_empty());
        let log = std::fs::read_to_string(&f.path).unwrap();
        let answered: Vec<Value> = log.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|r| r["kind"] == "session_handover_answered").collect();
        assert_eq!((answered.len(), answered[0]["data"]["outcome"].as_str()), (1, Some("withdrawn")), "{log}");
    }

    #[tokio::test]
    async fn handover_tool_registers_with_its_schema() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(&dir.path().join("a.jsonl"), WriterConfig { device_id: "device-test-handover-tool".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let host = partnerit_mcp::Host::new(partnerit_mcp::HostConfig { app_version: "0".into(), user_id: None }, audit);
        register_tool(host.registry(), &f.h).unwrap();
        let spec = host.registry().specs().into_iter().find(|s| s.name == TOOL).unwrap();
        assert_eq!(spec.input_schema["required"], json!(["protocol", "session", "purpose"]));
        assert!(spec.description.contains("HELD_BY_PERSON") && spec.description.contains("no_operator_window"));
    }

    #[tokio::test]
    async fn handover_take_back_goes_to_the_family_of_the_protocol() {
        let f = fixture();
        assert!(f.h.take_back("rdp", "user-web01", "user-test").is_none(), "no family serves rdp here");
        assert_eq!(f.h.take_back("ssh", "user-web01", "user-test"), Some(Err(CustodyError::NotDelegated)));
        f.family.st().delegate = Some(conv("c3"));
        assert_eq!(f.h.take_back("ssh", "user-web01", "user-test"), Some(Ok(conv("c3"))));
    }
}
