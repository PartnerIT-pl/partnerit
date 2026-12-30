//! Audit records of the SSH sessions: the counterpart of `log_event` of `tmux.sh` in the application's chained log
//! (`partnerit-audit`).
//!
//! `partnerit-audit` has typed events for leases and session start and end; everything else is written as a custom kind
//! (`Event::Unknown`, every string in it goes through the writer's redactor), as the other tool crates do:
//!
//! | kind | the original's label | data |
//! |---|---|---|
//! | `ssh_connect` | `POŁĄCZENIE` | session, target, port |
//! | `ssh_connected` | `WYNIK połączono`, `CEL` | session, target, port, identity; for a login that ended in a menu or another program (job-8wgj) `without_shell` and `showing` in place of the identity, and a second record with it when a shell is found |
//! | `ssh_prompt_proven` | — | session, shell: an unusual prompt was tested and a shell answered (`tmux_ssh_prompt`); not the prompt |
//! | `ssh_connect_failed` | `WYNIK połączenie nieudane` | session, target, port, reason, last line |
//! | `session_opened` / `session_closed` | `SESJA-START` / `SESJA-KONIEC` | transport, reason |
//! | `ssh_command_sent` | `RUN`, `KLAWISZE`, `SUROWE`, `START-ZADANIA` | session, send kind, text (redacted), internal |
//! | `ssh_command_result` | `WYNIK rc=… linii=…` | session, exit code, lines |
//! | (both, added in 4.2) | — | plus `tool` and `label` for a command another layer sent for an agent (`kb_collect`, the collector id) |
//! | `ssh_command_blocked` | `BLOKADA` | session, send kind, category, rule; the command, redacted |
//! | `ssh_refused` | `ODMOWA` | session, reason |
//! | `ssh_terminal_dirty` / `ssh_terminal_clean` | `PANEL-BRUDNY` / `PANEL-CZYSTY` | session, reason |
//! | `ssh_shell` | `POWŁOKA` | session, message |
//! | `ssh_su` | `SU`, `WYNIK su` | session, account, outcome (never the password) |
//! | `askpass_prompt` | — | session, prompt kind, outcome, fingerprint, reason (only for outcome `rejected`: `other_user`, `unknown_peer`, `other_executable`, `malformed` or `bad_token`; never the answer, the token or the prompt) |
//! | `lease_acquired` / `lease_released` / `lease_taken_over` | `PRZEJĘCIE`, `ZWOLNIENIE` | (typed events) |
//! | `ssh_lease_refused` | `ODMOWA sesja zajęta` | session, holder (8 characters) |
//! | `ssh_session_paused` / `ssh_session_resumed` | `✋ wstrzymaj` / `🤖 wznów` of `ai-sesje` | session, by (the user; no conversation) |
//! | `ssh_paused_refused` | — | session, tool (the agent's call that was refused because the user paused the session) |
//!
//! Every record carries the acting conversation and the session key `ssh-<uid>` (unique to the session and fixed for
//! its life; its name can change once, after login).

use crate::askpass::{AskpassEvent, AskpassObserver};
use crate::guard::GUARD_PREFIX;
use partnerit_audit::{Context, Event, Writer};
use partnerit_classify::{secret_output, Dialect, SecretOutput};
use partnerit_identity::ConversationId;
use partnerit_tool_common::recent::Recent;
use partnerit_term_proto::{Observer, SendKind, SessionEvent, TypedInput};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// The last command typed into a session by an agent, for the sessions panel: the redacted text (the same text the audit
/// record holds, cut to [`LAST_COMMAND_CHARS`]), who sent it, when, and the exit code once it returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastCommand {
    /// The send kind (`run`, `start`, `keys`, `raw`, ...), as the audit record names it.
    pub kind: String,
    pub text: String,
    pub conversation: Option<ConversationId>,
    pub at_ms: u64,
    /// `None` while it runs, or for a send that has no result (`keys`, `send_raw`).
    pub exit_code: Option<i32>,
}

/// Longest summary of a command in [`LastCommand`] and the job bar.
pub const LAST_COMMAND_CHARS: usize = 200;

pub(crate) fn summary(text: &str) -> String {
    let one: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > LAST_COMMAND_CHARS {
        let mut cut: String = one.chars().take(LAST_COMMAND_CHARS).collect();
        cut.push_str("...");
        cut
    } else {
        one
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// What audit records of one session need: its fixed id, its current name, the conversation acting on it.
pub struct SessionCtx {
    pub id: u64,
    /// The unique part of the session key ([`partnerit_audit::new_session_uid`]), drawn once when the session is made.
    uid: String,
    name: Mutex<String>,
    actor: Mutex<Option<ConversationId>>,
    /// The application's own probes (identity after login, `su` checks): recorded as internal.
    internal: AtomicBool,
    /// Set while the application sends a read-only command on its own ([`crate::SshManager::run_labelled`]): the send
    /// is recorded like any other, but not counted in `sends` (job-hge).
    uncounted: AtomicBool,
    user_id: Option<String>,
    /// A one-shot permit for exactly one text of one send kind, left by the manager after the approval gate redeemed
    /// the user's approval for it; the guard consumes it ([`crate::guard::SshGuard`]).
    permit: Mutex<Option<(SendKind, String)>>,
    /// Counts what was typed into the session that is not the application's own internal line: every `run`,
    /// `start`, `stop`, `keys`, `send_raw` and `su`, by any conversation. A held command's approval is valid only while
    /// this is unchanged (the manager's `approval_gate`); what the user types in the visible terminal is not seen
    /// here, and is caught by reading the working directory again.
    sends: AtomicU64,
    /// The host the session is connected to (the target's host name or address), for incidents.
    host: String,
    /// Numbers the secrets redacted from this session's tool results (work package 6.2): one context for the
    /// session's life, so the same secret keeps its number ([`crate::shield`]).
    redaction: Mutex<partnerit_secrets::RedactionContext>,
    /// The last non-internal send, for the sessions panel.
    last: Mutex<Option<LastCommand>>,
    /// Added in work package 4.2: a command another layer of the application sends on an agent's behalf
    /// ([`crate::SshManager::run_labelled`]) carries the calling tool and a label (the collector id) into its
    /// `ssh_command_sent` and `ssh_command_result` records. Set for exactly one text; taken by the `Sent` event of
    /// that text, and the next `Result` belongs to it (one exchange at a time per terminal). Records of every other
    /// command are unchanged.
    label: Mutex<Option<(String, CommandLabel)>>,
    pending_result_label: Mutex<Option<CommandLabel>>,
    /// Added in job-5d5.6: reads the terminal's text a cut is taken from (the screen and the history above it), for the
    /// records the terminal protocol writes through the observer (the refusal on a busy terminal quotes its last
    /// line). Set once the session exists; unset for the tunnels of other layers.
    screen: OnceLock<ScreenSource>,
    /// The secrets (rule, correlation key) for which an incident of this session was already recorded, by a tool
    /// result ([`crate::shield::Shield`]) or by a cut of the terminal ([`crate::shield::cut_tail`]): one detected
    /// secret is one incident for the session's life, whichever path sees it first (job-5d5.8). Bounded ([`Recent`]).
    reported: Mutex<Recent<(String, partnerit_secrets::CorrelationKey)>>,
    /// The commands with a secret that this session reported.
    commands: partnerit_tool_common::command::CommandLog,
    /// The calls that are about to send a secret: the send kind, the text and the flag the observer sets when it goes out.
    awaited: Mutex<Vec<(SendKind, String, Arc<AtomicBool>)>>,
    /// What the last command typed into the session prints, when that is a secret: a full-screen program hides the line
    /// that says so (job-cdhm).
    prints: Mutex<Option<SecretOutput>>,
}

/// Where the observer reads the terminal's text from, and where a cut's incident goes.
pub(crate) struct ScreenSource {
    pub(crate) read: Box<dyn Fn() -> Option<Vec<String>> + Send + Sync>,
    pub(crate) sink: Arc<crate::shield::SinkSlot>,
    /// The lines of a menu that may be on the screen ([`crate::manager::SshSession`]'s `menu_lines`).
    pub(crate) menu: Box<dyn Fn() -> Option<(Vec<String>, bool)> + Send + Sync>,
    /// While a full-screen program shows (a pager, `watch`): how many lines its page has, without empty ones at the end.
    pub(crate) page: Box<dyn Fn() -> Option<usize> + Send + Sync>,
    pub(crate) jobs: Arc<JobOutputs>,
    /// The session's server ([`JobOutputs::add`]).
    pub(crate) server: String,
}

impl ScreenSource {
    fn read_by(&self, command: &str) -> Option<SecretOutput> {
        self.jobs.read_by(&self.server, command)
    }
}

/// The background jobs whose command prints a secret, by their id (job-cdhm): the command that reads their log does not say so.
/// In memory only, so a job started before a restart of the core is not known here.
#[derive(Default)]
pub(crate) struct JobOutputs(Mutex<Vec<JobOutput>>);

struct JobOutput {
    job: String,
    server: String,
    of: SecretOutput,
}

impl JobOutputs {
    /// `server`: host and port, for every session on it.
    pub(crate) fn add(&self, job: &str, server: &str, command: &str) {
        if let Some(of) = secret_output(command, Dialect::Posix) {
            self.0.lock().unwrap_or_else(|p| p.into_inner()).push(JobOutput { job: job.to_string(), server: server.to_string(), of });
        }
    }

    /// What the log of `job` holds.
    pub(crate) fn of(&self, job: &str) -> Option<SecretOutput> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).iter().find(|o| o.job == job).map(|o| o.of.clone())
    }

    /// What a command on `server` prints that names the log of such a job, there also by a pattern. Not the application's own line that starts
    /// the job: it writes the log.
    pub(crate) fn read_by(&self, server: &str, command: &str) -> Option<SecretOutput> {
        let named = |o: &JobOutput| {
            (command.contains(&format!("{}.log", o.job)) || (o.server == server && names_by_pattern(command, &o.job))) && !partnerit_term_proto::starts_job(command, &o.job)
        };
        self.0.lock().unwrap_or_else(|p| p.into_inner()).iter().find(|o| named(o)).map(|o| o.of.clone())
    }
}

/// Whether a word of `command` is a pattern of file names that the log of `job` may match: its fixed start is a start of the
/// name (`*.log`, `job-1*`). In another directory it matches other files, so one that says nothing of a job (`*`, `*.txt`)
/// counts only when the command names a directory of jobs, in the pattern's path or before it (`cd ~/.ai-jobs && cat *`).
///
/// Not seen: such a pattern after a `cd` of an earlier command. To count every `*` would hide the whole output of
/// `grep -n error *` or `select count(*)` for the rest of the session.
fn names_by_pattern(command: &str, job: &str) -> bool {
    let log = format!("{job}.log");
    let words = || command.split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '"' | '\''));
    let in_jobs = words().any(|w| w.trim_end_matches('/').ends_with("jobs"));
    words().any(|w| {
        let (dir, name) = w.rsplit_once('/').map_or(("", w), |(d, n)| (d, n));
        let Some(fixed) = name.find(['*', '?', '[']) else { return false };
        let end = name.rsplit(['*', '?', ']']).next().unwrap_or("");
        log.starts_with(&name[..fixed]) && log.ends_with(end) && (fixed > 3 || dir.ends_with("jobs") || (dir.is_empty() && (in_jobs || end.ends_with(".log"))))
    })
}

/// The tool and label of a command sent on an agent's behalf by another layer (work package 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLabel {
    /// The tool the agent called (`kb_collect`).
    pub tool: String,
    /// What the command is for (`linux.identity`).
    pub label: String,
}

impl SessionCtx {
    /// A new session's context. It binds the session's key to its server, so every record of the session, by any
    /// crate, carries the host and the port (`partnerit_audit::server`). The port is stored when it is not 22.
    pub(crate) fn new(id: u64, name: &str, user_id: Option<String>, host: &str, port: u16) -> SessionCtx {
        let ctx = SessionCtx::with_uid(id, partnerit_audit::new_session_uid(), name, user_id, host);
        let address = if port == 22 { host.to_string() } else { format!("{host}:{port}") };
        partnerit_audit::server::bind_session(&ctx.session_key(), &address);
        ctx
    }

    /// A context of an existing session (same key), for a record written on behalf of someone else.
    pub(crate) fn with_uid(id: u64, uid: String, name: &str, user_id: Option<String>, host: &str) -> SessionCtx {
        SessionCtx {
            id,
            uid,
            name: Mutex::new(name.to_string()),
            actor: Mutex::new(None),
            internal: AtomicBool::new(false),
            uncounted: AtomicBool::new(false),
            user_id,
            permit: Mutex::new(None),
            sends: AtomicU64::new(0),
            host: host.to_string(),
            redaction: Mutex::new(partnerit_secrets::RedactionContext::new()),
            last: Mutex::new(None),
            label: Mutex::new(None),
            pending_result_label: Mutex::new(None),
            screen: OnceLock::new(),
            reported: Mutex::default(),
            commands: Default::default(),
            awaited: Mutex::new(Vec::new()),
            prints: Mutex::new(None),
        }
    }

    /// Sets where the observer reads the terminal's text (once; see the field).
    pub(crate) fn set_screen(&self, source: ScreenSource) {
        let _ = self.screen.set(source);
    }

    /// The last `n` non-blank lines of the terminal, cut from its redacted text ([`crate::shield::cut_tail`]); `None`
    /// when no screen source is set.
    pub(crate) fn shown_tail(&self, field: &str, n: usize) -> Option<Vec<String>> {
        let source = self.screen.get()?;
        let lines = (source.read)()?;
        Some(crate::shield::cut_tail(self, &source.sink, field, &lines, n))
    }

    /// The risky entry that `typed` selects in the menu on the screen (`menu.rs`).
    pub(crate) fn selects(&self, typed: &TypedInput) -> Option<crate::menu::Selected> {
        let (lines, full_screen) = (self.screen.get()?.menu)()?;
        crate::menu::selects(&lines, full_screen, typed)
    }

    /// `true` the first time this session reports this secret, by any path; `false` after.
    pub(crate) fn first_report(&self, rule: &str, key: &partnerit_secrets::CorrelationKey) -> bool {
        if self.commands.known(key) {
            return false;
        }
        self.reported.lock().unwrap_or_else(|p| p.into_inner()).insert((rule.to_string(), key.clone()))
    }

    /// Sets `flag` when `text` is sent.
    pub(crate) fn await_send(&self, kind: SendKind, text: &str, flag: Arc<AtomicBool>) {
        let mut a = self.awaited.lock().unwrap_or_else(|p| p.into_inner());
        // A call that ended without sending dropped its flag.
        a.retain(|(_, _, f)| Arc::strong_count(f) > 1);
        a.push((kind, text.to_string(), flag));
    }

    fn note_awaited(&self, kind: SendKind, text: &str) {
        let mut a = self.awaited.lock().unwrap_or_else(|p| p.into_inner());
        a.retain(|(_, _, f)| Arc::strong_count(f) > 1);
        if let Some(i) = a.iter().position(|(k, t, _)| *k == kind && t == text) {
            a.remove(i).2.store(true, Ordering::SeqCst);
        }
    }

    /// Labels the next `Sent` event of exactly `text` (see the field); `None` clears it.
    pub(crate) fn set_label(&self, label: Option<(String, CommandLabel)>) {
        let clear = label.is_none();
        *self.label.lock().unwrap_or_else(|p| p.into_inner()) = label;
        if clear {
            *self.pending_result_label.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
    }

    fn take_label_for(&self, text: &str) -> Option<CommandLabel> {
        let mut l = self.label.lock().unwrap_or_else(|p| p.into_inner());
        if l.as_ref().is_some_and(|(t, _)| t == text) {
            let (_, label) = l.take()?;
            *self.pending_result_label.lock().unwrap_or_else(|p| p.into_inner()) = Some(label.clone());
            return Some(label);
        }
        None
    }

    fn take_result_label(&self) -> Option<CommandLabel> {
        self.pending_result_label.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    /// The last command an agent typed into the session (not the application's own lines).
    pub fn last_command(&self) -> Option<LastCommand> {
        self.last.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// `written`: the text as the records have it.
    fn note_last(&self, kind: &str, written: &str) {
        let actor = self.actor.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let text = summary(written);
        *self.last.lock().unwrap_or_else(|p| p.into_inner()) = Some(LastCommand { kind: kind.to_string(), text, conversation: actor, at_ms: now_ms(), exit_code: None });
    }

    fn note_last_result(&self, exit_code: i32) {
        if let Some(l) = self.last.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
            l.exit_code = Some(exit_code);
        }
    }

    /// Redacts `text` with the session's numbering.
    pub(crate) fn redact(&self, text: &str) -> partnerit_secrets::Redaction {
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).redact(text)
    }

    /// Redacts the output of `command`: also the values that only the command tells (job-cdhm).
    pub(crate) fn redact_output(&self, command: &str, output: &str) -> partnerit_secrets::Redaction {
        let known = || self.screen.get().and_then(|s| s.read_by(command));
        match secret_output(command, Dialect::Posix).or_else(known) {
            Some(of) => self.redact_as(&of, output),
            None => self.redact(output),
        }
    }

    /// Redacts the output of a command that prints `of`.
    pub(crate) fn redact_as(&self, of: &SecretOutput, output: &str) -> partnerit_secrets::Redaction {
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).redact_output(output, of)
    }

    /// Redacts the terminal's text, where the commands stand in front of their output; under a full-screen program the last
    /// command typed says what it is.
    pub(crate) fn redact_screen(&self, text: &str) -> partnerit_secrets::Redaction {
        let source = self.screen.get();
        let prints = self.prints.lock().unwrap_or_else(|p| p.into_inner()).clone();
        // The page is the end of the text; above it is the terminal's history.
        let page = prints.as_ref().and_then(|of| {
            let shown = (source?.page)()?;
            let lines: Vec<&str> = text.trim_end().split_inclusive('\n').collect();
            Some((lines[..lines.len().saturating_sub(shown)].iter().map(|l| l.len()).sum::<usize>(), of))
        });
        let known = |command: &str| source.and_then(|s| s.read_by(command));
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).redact_screen(text, &known, page)
    }

    /// Keeps what a typed command prints ([`SessionCtx::prints`]). `keys` and raw text are read as the terminal receives them
    /// ([`TypedInput::readings`]): every line they run, whichever key ends it, also the end of one that earlier calls typed.
    /// Keys that end no line run nothing. What is sent to a full-screen program may be its keys or, once they closed it, a
    /// command: it adds a finding and does not take one away.
    fn note_prints(&self, kind: SendKind, text: &str, typed: Option<&TypedInput>) {
        let screen = self.screen.get();
        let printed = |t: &str| secret_output(t, Dialect::Posix).or_else(|| screen.and_then(|s| s.read_by(t)));
        let prints = match typed {
            Some(t) if !t.ends_a_line() => return,
            Some(t) => t.readings().iter().find_map(|r| printed(&r.text)),
            // The output of a job goes to its log.
            None if kind == SendKind::Start => None,
            None => printed(text),
        };
        if prints.is_none() && typed.is_some() && screen.is_some_and(|s| (s.page)().is_some()) {
            return;
        }
        *self.prints.lock().unwrap_or_else(|p| p.into_inner()) = prints;
    }

    /// The correlation key of a part of a refused text, in the session's context (not numbered).
    pub(crate) fn correlation_of(&self, text: &str, range: std::ops::Range<usize>) -> Option<partnerit_secrets::CorrelationKey> {
        self.redaction.lock().unwrap_or_else(|p| p.into_inner()).correlation_of(text, range)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// Who and where, for an incident of this session.
    pub(crate) fn incident_parties(&self, who: Option<&ConversationId>) -> (partnerit_secrets::Who, partnerit_secrets::Where) {
        let conversation = match who {
            Some(c) => Some(c.clone()),
            None => self.audit_context().conversation,
        };
        (
            partnerit_secrets::Who { user: self.user_id.clone(), conversation },
            // The system registry is not consulted here: the host label stands for the system (incident.rs).
            partnerit_secrets::Where { system: Some(self.host.clone()), host: Some(self.host.clone()), session: Some(self.session_key()) },
        )
    }

    pub fn name(&self) -> String {
        self.name.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn rename(&self, name: &str) {
        *self.name.lock().unwrap_or_else(|p| p.into_inner()) = name.to_string();
    }

    pub(crate) fn set_actor(&self, who: &ConversationId) {
        *self.actor.lock().unwrap_or_else(|p| p.into_inner()) = Some(who.clone());
    }

    pub(crate) fn set_internal(&self, on: bool) {
        self.internal.store(on, Ordering::SeqCst);
    }

    /// While on, sends are not counted (see the field `uncounted`).
    pub(crate) fn set_uncounted(&self, on: bool) {
        self.uncounted.store(on, Ordering::SeqCst);
    }

    /// Counts one non-internal send (see the field).
    pub(crate) fn note_send(&self) {
        self.sends.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn sends(&self) -> u64 {
        self.sends.load(Ordering::SeqCst)
    }

    pub(crate) fn set_permit(&self, permit: Option<(SendKind, String)>) {
        *self.permit.lock().unwrap_or_else(|p| p.into_inner()) = permit;
    }

    /// Takes the permit when it is for exactly this kind and text (for `keys` and `send_raw`: `TypedInput::exact_after`).
    pub(crate) fn take_permit(&self, kind: SendKind, text: &str) -> bool {
        let mut p = self.permit.lock().unwrap_or_else(|p| p.into_inner());
        if p.as_ref().is_some_and(|(k, t)| *k == kind && t == text) {
            *p = None;
            return true;
        }
        false
    }

    /// `ssh-<uid>`: unique for the session and fixed for its life, also across a rename and a restart of the
    /// application's numbering (job-8vg.51).
    pub fn session_key(&self) -> String {
        format!("ssh-{}", self.uid)
    }

    /// The unique part of [`SessionCtx::session_key`].
    pub(crate) fn uid(&self) -> &str {
        &self.uid
    }

    pub fn audit_context(&self) -> Context {
        Context {
            user_id: self.user_id.clone(),
            conversation: self.actor.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|c| c.clone()),
            session_key: Some(self.session_key()),
            ..Context::default()
        }
    }
}

/// Writes one custom record for a session; `data` gets the session's name.
pub(crate) fn record(audit: &Writer, ctx: &SessionCtx, kind: &str, mut data: Value) {
    if let Value::Object(m) = &mut data {
        m.insert("session".into(), json!(ctx.name()));
    }
    let _ = audit.append(&ctx.audit_context(), Event::Unknown { kind: kind.into(), data });
}

/// Writes a custom record for a session as the user did it: no conversation, only the user.
pub(crate) fn record_by_user(audit: &Writer, ctx: &SessionCtx, kind: &str, mut data: Value) {
    if let Value::Object(m) = &mut data {
        m.insert("session".into(), json!(ctx.name()));
    }
    let mut c = ctx.audit_context();
    c.conversation = None;
    let _ = audit.append(&c, Event::Unknown { kind: kind.into(), data });
}

/// Writes a typed event for a session.
pub(crate) fn event(audit: &Writer, ctx: &SessionCtx, e: Event) {
    let _ = audit.append(&ctx.audit_context(), e);
}

/// How `partnerit-term-proto` words the refusal on a busy terminal, before the quoted last line.
const BUSY_PREFIX: &str = "terminal busy with a prompt: ";

/// The [`Observer`] of one session.
pub struct AuditObserver {
    pub(crate) audit: Arc<Writer>,
    pub(crate) ctx: Arc<SessionCtx>,
}

impl Observer for AuditObserver {
    fn event(&self, ev: &SessionEvent<'_>) {
        let internal = self.ctx.internal.load(Ordering::SeqCst);
        match ev {
            SessionEvent::Sent { kind, text, line, typed } => {
                // The application's own lines (and the uncounted reads of `run_labelled`) are always `run`s, typed
                // under the session's operation lock that also covers the marks (job-4lj.137). `keys` and `send_raw`
                // may be typed without that lock (the rescue tools), so a mark set by another call's helper must not
                // label them: they are always the agent's, and always counted.
                let is_run = *kind == SendKind::Run;
                let internal = internal && is_run;
                if !internal {
                    if !(is_run && self.ctx.uncounted.load(Ordering::SeqCst)) {
                        self.ctx.note_send();
                    }
                    self.ctx.note_last(crate::guard::kind_name(*kind), &crate::guard::written_input(text, *line));
                    self.ctx.note_prints(*kind, text, *typed);
                }
                self.ctx.note_awaited(*kind, text);
                let mut data = json!({"send": crate::guard::kind_name(*kind), "text": crate::guard::written_input(text, *line), "internal": internal});
                if let Some(l) = self.ctx.take_label_for(text) {
                    data["tool"] = json!(l.tool);
                    data["label"] = json!(l.label);
                }
                record(&self.audit, &self.ctx, "ssh_command_sent", data)
            }
            SessionEvent::Result { exit_code, lines } => {
                if !internal {
                    self.ctx.note_last_result(*exit_code);
                }
                let mut data = json!({"exit_code": exit_code, "lines": lines, "internal": internal});
                if let Some(l) = self.ctx.take_result_label() {
                    data["tool"] = json!(l.tool);
                    data["label"] = json!(l.label);
                }
                record(&self.audit, &self.ctx, "ssh_command_result", data)
            }
            // A guard refusal was recorded by the guard, with its rule.
            SessionEvent::Refused { reason } if reason.starts_with(GUARD_PREFIX) => {}
            // The refusal on a busy terminal quotes the terminal's last line (`partnerit-term-proto`): a line cut out of a
            // larger text, so it is taken from the redacted screen instead (job-5d5.6). The protocol calls the observer
            // without holding the screen model's lock, so reading the screen here cannot deadlock.
            SessionEvent::Refused { reason } => {
                let quoted = reason.strip_prefix(BUSY_PREFIX).filter(|l| !l.trim().is_empty());
                let reason = match quoted.and_then(|_| self.ctx.shown_tail("reason", 1)) {
                    Some(mut last) => format!("{BUSY_PREFIX}{}", last.pop().unwrap_or_default()),
                    None => reason.to_string(),
                };
                record(&self.audit, &self.ctx, "ssh_refused", json!({"reason": reason}))
            }
            SessionEvent::Dirty { reason } => record(&self.audit, &self.ctx, "ssh_terminal_dirty", json!({"reason": reason})),
            SessionEvent::Clean => record(&self.audit, &self.ctx, "ssh_terminal_clean", json!({})),
            SessionEvent::Shell { message } => record(&self.audit, &self.ctx, "ssh_shell", json!({"message": message})),
        }
    }
}

/// Records askpass events (never an answer).
pub struct AskpassAudit {
    pub(crate) audit: Arc<Writer>,
    pub(crate) user_id: Option<String>,
}

impl AskpassAudit {
    pub fn new(audit: Arc<Writer>, user_id: Option<String>) -> AskpassAudit {
        AskpassAudit { audit, user_id }
    }
}

impl AskpassObserver for AskpassAudit {
    fn event(&self, ev: &AskpassEvent) {
        let ctx = Context { user_id: self.user_id.clone(), conversation: ev.conversation.as_deref().and_then(|c| partnerit_audit::ConversationId::native(c).ok()), ..Context::default() };
        let data = json!({
            "session": ev.session, "launch": ev.launch, "kind": ev.kind.map(|k| k.as_str()), "outcome": ev.outcome,
            "fingerprint": ev.fingerprint, "reason": ev.reason,
        });
        let _ = self.audit.append(&ctx, Event::Unknown { kind: "askpass_prompt".into(), data });
    }
}

impl partnerit_tool_common::command::CommandCtx for SessionCtx {
    fn command_log(&self) -> &partnerit_tool_common::command::CommandLog {
        &self.commands
    }

    fn correlation_of(&self, text: &str, range: std::ops::Range<usize>) -> Option<partnerit_secrets::CorrelationKey> {
        SessionCtx::correlation_of(self, text, range)
    }

    fn parties(&self, who: Option<&ConversationId>) -> (partnerit_secrets::Who, partnerit_secrets::Where) {
        self.incident_parties(who)
    }
}

/// The lease bookkeeping of `partnerit-tool-common` keys a session by its fixed id and names the acting conversation in
/// its records (job-yd4.9 (2)).
impl partnerit_tool_common::lease::LeaseCtx for SessionCtx {
    fn lease_id(&self) -> u64 {
        self.id
    }

    fn set_actor(&self, who: &ConversationId) {
        SessionCtx::set_actor(self, who)
    }

    fn audit_context(&self) -> Context {
        SessionCtx::audit_context(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session that prints new values without an end keeps the newest of them; one seen again after so many others is one
    /// more incident.
    #[test]
    fn what_a_session_reported_is_bounded() {
        use partnerit_tool_common::recent::MAX_REMEMBERED;
        let ctx = SessionCtx::with_uid(1, "uid-fake".into(), "ai-fake", None, "a.example.test");
        let key = |n: usize| {
            let t = format!("Fk9Q-EXAMPLE-{n}");
            ctx.redaction.lock().unwrap().correlation_of(&t, 0..t.len()).unwrap()
        };
        let first = key(0);
        assert!(ctx.first_report("rule.a", &first) && !ctx.first_report("rule.a", &first) && ctx.first_report("rule.b", &first));
        for n in 1..MAX_REMEMBERED + 10 {
            assert!(ctx.first_report("rule.a", &key(n)));
        }
        assert_eq!(ctx.reported.lock().unwrap().len(), MAX_REMEMBERED);
        assert!(!ctx.first_report("rule.a", &key(MAX_REMEMBERED + 9)) && ctx.first_report("rule.a", &first));
    }

    #[test]
    fn a_job_s_log_is_known_by_its_name_or_a_pattern_that_means_it() {
        let jobs = JobOutputs::default();
        jobs.add("job-1a2b", "a.example.test:22", "kubectl get secret db -o jsonpath={.data.p} | base64 -d");
        let reads = |c: &str| jobs.read_by("a.example.test:22", c).is_some();
        for c in ["cat *.log", "tail job-1*", "cat ~/.ai-jobs/*", "cat /home/x/.ai-jobs/*.log", "cd ~/.ai-jobs && cat *", "(cd ~/.ai-jobs/; tail -n 5 j*)", "cat job-1a2b.log", "cat /srv/copy/job-1*"] {
            assert!(reads(c), "{c}");
        }
        for c in ["mysql -e \"select count(*) from users\"", "grep -n error *", "wc -l *", "ls -d *", "cat *g", "cat /var/log/*.log", "cat *.txt", "ls ?*", "cat ~/.ai-jobs/x.txt"] {
            assert!(!reads(c), "{c}");
        }
        // The pattern matches files of its own server; a name is the job's anywhere.
        assert!(jobs.read_by("b.example.test:22", "cat *.log").is_none() && jobs.read_by("b.example.test:22", "cat job-1a2b.log").is_some());
    }
}
