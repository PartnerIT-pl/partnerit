//! The person's own SSH sessions (design job-w646.1, sections 6 and 7; job-w646.3): a session the person opens from
//! the window, held in the person's custody (`partnerit_lease::Leases::hold_for_person`), not by a conversation.
//!
//! - [`SshManager::open_person`] starts `ssh` as `tmux_ssh_connect` does (the same options, the askpass questions in
//!   the window), named `user-<host>` (the owner's decision 11), with a person hold and no lease. Nothing is typed at
//!   login: no shell probe and no `:`, so any shell works (fish and tcsh too). The session counts as logged in at the
//!   first prompt the patterns recognise, when `ssh` has said that the login is over and a menu or another program waits (job-x81d;
//!   `screen.rs`), or when the person first types (best effort); the host-key fingerprints are
//!   read then, and the application's [`PersonHook`] records what it may (design 6.2: without the probe there is no
//!   machine name, so the registry is not asked to observe the host until the hand-over).
//! - The window's input ([`SshManager::window_input`]) passes while the person holds the session (or has paused the
//!   agent it handed it to), and keeps the flag "typed since the last line end" for the readiness check: set by every
//!   byte, cleared by CR, LF, Ctrl-C and Ctrl-U. The window's size follows the tab while the person holds the session
//!   ([`SshManager::window_resize`]) and freezes while it is handed over.
//! - [`PersonSessions`] for the hand-over tool: the hand-over stops the person's input, checks that the terminal is
//!   clean, at a free prompt and with an empty command line, then runs the shell probe (where fish or tcsh is found),
//!   moves the custody and the lease with a fresh baseline (or `share_lines` lines above the prompt, the person's
//!   choice), moves the count of sends so that an approval measured earlier is withdrawn, and records the host fully.
//!   At a menu there is no shell to probe: nothing is typed, the agent gets the session in the state `NO_SHELL`, and its first
//!   call that finds a shell there finishes the login.
//!   Take back and the conversation's end return the session to the person.
//! - The session's end is recorded without the screen's last line (design 6.3), and the session leaves the list.
//!
//! Deliberate differences from the original (`tmux.sh`), whose sessions are all held by conversations and where a
//! person's own tmux session is never adopted: the person holds these sessions in the lease library from the start;
//! the login types nothing; the probe runs at the hand-over.

use super::*;
use crate::audit::{event, record, record_by_user};
use partnerit_lease::CustodyError;
use partnerit_systems::Fingerprint;
use partnerit_tool_common::attempt::Attempt;
use partnerit_tool_common::person::{HandOverError, HandOverFuture, HandedOver, PersonSession, PersonSessions};
use std::sync::Weak;

/// What [`SshManager::open_person`] needs.
#[derive(Debug, Clone)]
pub struct PersonOpen {
    pub target: Target,
    /// The window's signed-in user: the person who holds the session.
    pub by: String,
    /// The registry host the session was opened from, when it was (an id of this core's registry, or of the core whose
    /// Systems view the person used: the hook decides what it may record).
    pub host_id: Option<String>,
    /// The name part of `user-<host>`: the registry's machine name when the window knows it; else the target's host.
    pub label: Option<String>,
    /// The host-key fingerprints the host is expected to have (`SHA256:<digest>`, from the registry's record). A
    /// login with other keys is a warning for the person, never a refusal (design 5).
    pub expect: Vec<String>,
    /// The size of the window's tab.
    pub cols: u16,
    pub rows: u16,
    /// Learns the session's name before `ssh` asks anything. The login is followed, and a cancel carried out, by the
    /// caller: the session exists as soon as `ssh` runs, and ending it ends the attempt.
    pub attempt: Attempt,
}

/// A person session that was started (the login goes on in the terminal and in the window's questions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonOpened {
    pub session: String,
    /// The terminal's address on the core, for the window's view of it.
    pub terminal: String,
    pub id: u64,
    pub cols: u16,
    pub rows: u16,
}

/// The custody of a person session, as the sessions panel shows it (design 6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonInfo {
    /// The person who holds the session.
    pub by: String,
    pub host_id: Option<String>,
    /// The conversation the person handed the session to.
    pub delegate: Option<ConversationId>,
    /// Conversations that asked for the session and have no answer yet, oldest first.
    pub requests: Vec<ConversationId>,
    /// The host's key is not among the expected fingerprints ("this is not the host you chose").
    pub host_differs: bool,
    /// What the key of this connection says about the chosen host; `None` before it was read, and when no key is recorded
    /// to compare it with.
    pub host_key: Option<HostKey>,
    /// The login finished (a prompt was seen, or the person typed).
    pub logged_in: bool,
    /// A prompt was seen, or a menu after `ssh`'s own word that the login is over, which proves the login; the
    /// person's typing alone does not (as in [`PersonHook::logged_in`]).
    pub prompt_seen: bool,
}

/// How the host's key of a person session compares with the keys recorded for the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKey {
    Expected,
    Differs,
    /// No key of this connection is known: none was accepted in it and the known-hosts files gave none, so `ssh` may have
    /// accepted one without a question.
    Unverified,
}

impl HostKey {
    pub fn as_str(self) -> &'static str {
        match self {
            HostKey::Expected => "expected",
            HostKey::Differs => "differs",
            HostKey::Unverified => "unverified",
        }
    }
}

/// What the application records when a person session logs in or is handed over (the system registry and the
/// knowledge base live in other crates). Called from the SSH layer's own tasks; an implementation does its slow work
/// in a task of its own and never types into the session.
pub trait PersonHook: Send + Sync {
    /// The session logged in: its fingerprints are read ([`SshManager::person_fingerprints`]); no machine name is known.
    /// `prompt_seen` is false when only the person's typing ended the wait for the login (their shell's prompt is not
    /// recognised, or `ssh` still waits for an answer); it is called again with true when a prompt, or a menu that the login ended
    /// in, is seen later. What needs a successful login (a new host in the registry) waits for true.
    fn logged_in(&self, session: &str, prompt_seen: bool);
    /// The session was handed over: its host evidence, with the machine name the probe read, is set
    /// ([`SshManager::host_evidence`]), so the registry may observe it.
    fn handed_over(&self, session: &str);
}

/// Why the window's input or size did not reach a session's terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowInputError {
    /// No such session.
    NoSession,
    /// An agent's session the person has not paused (work package 1.9).
    NotPaused,
    /// The person handed this session to an agent: take it back, or pause the agent, to type.
    HandedOver,
    /// A hand-over of the session is being checked right now.
    HandingOver,
    /// The terminal has ended.
    Ended(String),
}

impl WindowInputError {
    /// The window's error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoSession => "no_session",
            Self::NotPaused => "session_not_paused",
            Self::HandedOver => "session_handed_over",
            Self::HandingOver => "session_handing_over",
            Self::Ended(_) => "session_ended",
        }
    }
}

/// The input side of a person session, under one lock with the hand-over's first step.
#[derive(Debug, Default)]
struct InputState {
    /// Text typed since the last line end (design 7.4).
    typed: bool,
    /// The person has typed at all (the login's best-effort end).
    typed_any: bool,
    /// A hand-over is being checked: the person's input stops.
    handing_over: bool,
}

/// The person's part of an [`SshSession`].
pub(crate) struct PersonState {
    by: String,
    host_id: Option<String>,
    expect: Vec<String>,
    input: Mutex<InputState>,
    fingerprints: Mutex<Option<Vec<Fingerprint>>>,
    host_key: Mutex<Option<HostKey>>,
    logged_in: AtomicBool,
    prompt_seen: AtomicBool,
    /// Set by a hand-over: the delegate's next sending call says whose shell state it is.
    handed_notice: AtomicBool,
}

impl PersonState {
    fn input(&self) -> std::sync::MutexGuard<'_, InputState> {
        self.input.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The flag "typed since the last line end" after `data` (design 7.4): every byte sets it, CR, LF, Ctrl-C and Ctrl-U
/// clear it, so the last such byte of a frame decides. A history recall with the arrow keys sets it (the safe side).
pub(crate) fn typed_after(mut typed: bool, data: &[u8]) -> bool {
    for &b in data {
        typed = !matches!(b, b'\r' | b'\n' | 0x03 | 0x15);
    }
    typed
}

/// `user-<host>`: the label's first DNS part, or the target's host as the agents' names have it (`ai-<host>[-port]`
/// with `user-` in front, the owner's decision 11).
fn name_base(target: &Target, label: Option<&str>) -> String {
    let from_label = label.map(|l| {
        let first = l.split('.').next().unwrap_or(l);
        first.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect::<String>()
    });
    match from_label.filter(|l| !l.trim_matches('-').is_empty()) {
        Some(l) => format!("user-{l}"),
        None => format!("user-{}", target.temporary_name().trim_start_matches("ai-")),
    }
}

/// The readiness check's words for a terminal error of the probe. Never the error's own text: it may quote the
/// person's screen.
fn probe_not_ready(e: &TermError) -> String {
    match e {
        TermError::UnsupportedShell | TermError::PromptNotProven { .. } => {
            "the shell is not one the agents' tools work with (fish, csh or tcsh?): type bash or sh first, then grant again".into()
        }
        TermError::Timeout { .. } => "the shell did not answer the application's check in time".into(),
        TermError::NotReady { .. } | TermError::Dirty { .. } => "a program is running (the terminal is not at a free shell prompt)".into(),
        other => format!("the application's check of the shell failed ({})", Fail::from_term(other).kind),
    }
}

impl SshSession {
    /// The lines after the baseline of the conversation the person handed the session to (none without one): what a
    /// shown cut of a person session is taken from. The same rules as `partnerit_term_proto`'s reads of a person-origin
    /// session: after a repaint only the lines written since it.
    pub(crate) fn person_lines(&self) -> Vec<String> {
        let Some(b) = self.baseline.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|(_, b)| *b) else { return Vec::new() };
        // The rows of the alternate screen have no line numbers.
        if self.term.with_model(|m| m.alternate_screen()) {
            return self.term.view_since(0, b).map(|v| v.screen.into_iter().filter(|r| !r.hidden).map(|r| r.text).collect()).unwrap_or_default();
        }
        self.term.with_model(|m| {
            let from = if b.generation == m.generation() { Some(b.line) } else { m.first_line_after_repaint() };
            from.map(|f| m.lines_from(f.max(m.oldest_line())).0).unwrap_or_default()
        })
    }
}

impl SshManager {
    /// Attaches what records a person session's host (job-w646.3). Returns `false` when one was already set.
    pub fn set_person_hook(&self, hook: Arc<dyn PersonHook>) -> bool {
        self.person_hook.set(hook).is_ok()
    }

    fn by_id(&self, id: u64) -> Option<Arc<SshSession>> {
        self.all().into_iter().find(|s| s.id() == id)
    }

    /// Opens the person's own SSH session (see the module). The result names the session and its terminal at once; the
    /// login goes on (the person answers `ssh`'s questions in the window and sees the terminal). Refused only when `ssh`
    /// cannot start or ends before the terminal is attached (`connect_failed`, as for an agent).
    pub async fn open_person(&self, o: PersonOpen) -> Result<PersonOpened, Fail> {
        self.ensure_ssh_client().await?;
        let guard = self.connect_lock.lock().await;
        let base = name_base(&o.target, o.label.as_deref());
        let mut name = base.clone();
        let mut i = 2;
        while self.by_name(&name).is_some() {
            name = format!("{base}-{i}");
            i += 1;
        }
        o.attempt.named(&name);
        let (cols, rows) = (o.cols.clamp(2, 1000), o.rows.clamp(1, 1000));
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // No actor: the records of the open name the person, no conversation (design 6.3).
        let ctx = Arc::new(SessionCtx::new(id, &name, self.settings.user_id.clone(), &o.target.host, o.target.port));
        if let Some(h) = &o.host_id {
            partnerit_audit::server::bind_host_id(&ctx.session_key(), h);
        }
        let launch = self.askpass.register(&name, &format!("ssh {} port {} (your own session)", o.target.destination(), o.target.port));
        let mut extra = json!({"opened_by": "user", "by": o.by});
        if let Some(h) = &o.host_id {
            extra["host_id"] = json!(h);
        }
        let (term, address, launch) =
            self.launch_ssh_sized(&ctx, &o.target, &name, id, "ssh", &screen::VERBOSE.map(String::from), launch, "ssh_connect", "ssh_connect_failed", (cols, rows), extra).await?;
        let cancelled = launch.watch_cancelled();
        let no_operator = launch.no_operator_flag();
        let questions = launch.questions();
        term.mark_person_origin();
        let s = Arc::new(SshSession {
            ctx,
            target: o.target.clone(),
            term,
            address: address.clone(),
            launch: Mutex::new(Some(launch)),
            questions,
            phase: Mutex::new(Phase::Connecting),
            auto_name: false,
            identity: Mutex::new(None),
            evidence: Mutex::new(None),
            baseline: Mutex::new(None),
            created_ms: now_ms(),
            paused: Mutex::new(None),
            resumed_notice: AtomicBool::new(false),
            person_inputs: AtomicU64::new(0),
            inputs_at_pause: AtomicU64::new(0),
            ops: tokio::sync::Mutex::new(()),
            no_shell: AtomicBool::new(false),
            told_opened: AtomicBool::new(false),
            judged_unnamed: Mutex::default(),
            person: Some(PersonState {
                by: o.by.clone(),
                host_id: o.host_id.clone(),
                expect: o.expect.clone(),
                input: Mutex::new(InputState::default()),
                fingerprints: Mutex::new(None),
                host_key: Mutex::new(None),
                logged_in: AtomicBool::new(false),
                prompt_seen: AtomicBool::new(false),
                handed_notice: AtomicBool::new(false),
            }),
            passage: partnerit_tool_common::workspace::Passage::of_person(),
            finishing: tokio::sync::Mutex::new(()),
            asking: Default::default(),
        });
        let weak = Arc::downgrade(&s);
        s.ctx.set_screen(crate::audit::ScreenSource { read: Box::new(move || weak.upgrade().map(|s| s.screen_lines())), sink: self.incidents.clone(), page: super::page_lines(&s), menu: super::menu_source(&s), jobs: self.job_outputs.clone(), server: s.server() });
        // A new key: no lease exists for it, so the hold cannot be refused.
        let _ = self.book.leases().hold_for_person(&s.id(), &o.by);
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).push(s.clone());
        self.ended.lock().unwrap_or_else(|p| p.into_inner()).remove(&name);
        drop(guard);
        self.watch_end(&s);
        tokio::spawn(watch(self.me.clone(), s.clone(), cancelled, no_operator));
        Ok(PersonOpened { session: name, terminal: address, id, cols, rows })
    }

    /// The names of a target and its host-key fingerprints as `ssh` accepted them (read from the known-hosts files, see the
    /// `evidence` module); no fingerprints when they cannot be read.
    async fn known_host(&self, target: &Target) -> crate::evidence::Known {
        let (program, options, env) = (self.settings.program.clone(), self.ssh_options(target), self.settings.env.clone());
        let (destination, host_name, port) = (target.destination(), target.host.clone(), target.port);
        tokio::task::spawn_blocking(move || crate::evidence::read_known(&program, &options, &env, &destination, &host_name, port)).await.unwrap_or_default()
    }

    /// Reads the fingerprints of the session's host and compares them with the expected ones. What is kept is the evidence of
    /// this connection: the key the person accepted in it for this host (not for a jump host), else the
    /// keys `ssh` had for the name.
    async fn read_person_fingerprints(&self, s: &SshSession, p: &PersonState) -> (Vec<String>, bool) {
        let crate::evidence::Known { names, keys: known } = self.known_host(&s.target).await;
        let accepted = s.launch.lock().unwrap_or_else(|x| x.into_inner()).as_ref().and_then(|l| l.accepted_key(&names));
        let compared = compared_key(&p.expect, accepted.as_deref(), &known);
        *p.host_key.lock().unwrap_or_else(|x| x.into_inner()) = compared;
        let fingerprints = of_connection(accepted.as_deref(), known);
        let shown = fingerprints.iter().map(|f| f.to_string()).collect();
        *p.fingerprints.lock().unwrap_or_else(|x| x.into_inner()) = Some(fingerprints);
        (shown, compared == Some(HostKey::Differs))
    }

    /// The login of a person session finished: the fingerprints are read and compared with the expected ones, the
    /// login is recorded and the hook is told. Once per session.
    /// `prompt_seen` as in [`PersonHook::logged_in`].
    async fn person_logged_in(&self, s: &Arc<SshSession>, prompt_seen: bool) {
        let Some(p) = &s.person else { return };
        if prompt_seen {
            p.prompt_seen.store(true, Ordering::SeqCst);
        }
        if p.logged_in.swap(true, Ordering::SeqCst) {
            return;
        }
        let (shown, differs) = self.read_person_fingerprints(s, p).await;
        s.told_opened.store(true, Ordering::SeqCst);
        let without_shell = s.without_shell();
        if s.phase() == Phase::Connecting && !without_shell {
            s.set_phase(Phase::Ready);
        }
        event(&self.audit, &s.ctx, Event::SessionOpened { transport: "ssh".into() });
        let mut data = json!({"target": s.target.destination(), "port": s.target.port, "opened_by": "user", "host_fingerprints": shown, "host_differs": differs});
        if let Some(h) = &p.host_id {
            data["host_id"] = json!(h);
        }
        if without_shell {
            data["without_shell"] = json!(true);
        }
        record(&self.audit, &s.ctx, "ssh_connected", data);
        if let Some(h) = self.person_hook.get() {
            h.logged_in(&s.name(), prompt_seen);
        }
    }

    /// The login is proved after the person's typing had ended the wait for it.
    async fn person_proved(&self, s: &Arc<SshSession>) {
        // Read before the host key was accepted, they were empty.
        if let Some(p) = &s.person {
            self.read_person_fingerprints(s, p).await;
            p.prompt_seen.store(true, Ordering::SeqCst);
        }
        if let Some(h) = self.person_hook.get() {
            h.logged_in(&s.name(), true);
        }
    }

    /// The fingerprints a person session's host presented, once its login finished.
    pub fn person_fingerprints(&self, session: &str) -> Option<Vec<Fingerprint>> {
        let s = self.by_name(session)?;
        let fingerprints = s.person.as_ref()?.fingerprints.lock().unwrap_or_else(|p| p.into_inner()).clone();
        fingerprints
    }

    /// The custody of `s` for the session lists; `None` for an agent's session.
    pub(crate) fn person_info(&self, s: &SshSession) -> Option<PersonInfo> {
        let p = s.person.as_ref()?;
        let hold = self.book.leases().person_hold(&s.id());
        let host_key = *p.host_key.lock().unwrap_or_else(|x| x.into_inner());
        Some(PersonInfo {
            by: hold.as_ref().map(|h| h.by.clone()).unwrap_or_else(|| p.by.clone()),
            host_id: p.host_id.clone(),
            delegate: hold.as_ref().and_then(|h| h.delegate.clone()),
            requests: hold.map(|h| h.requests).unwrap_or_default(),
            host_differs: host_key == Some(HostKey::Differs),
            host_key,
            logged_in: p.logged_in.load(Ordering::SeqCst),
            prompt_seen: p.prompt_seen.load(Ordering::SeqCst),
        })
    }

    /// A person session to the same host and port as `target` (any account) that is not handed to `who`.
    pub(crate) fn person_session_to(&self, target: &Target, who: &ConversationId) -> Option<Arc<SshSession>> {
        self.all().into_iter().find(|s| {
            s.person.is_some()
                && s.target.host.eq_ignore_ascii_case(&target.host)
                && s.target.port == target.port
                && !self.book.leases().describe(&s.id(), who).is_this_conversation()
        })
    }

    /// An agent's connect met the person's session to the same host (design 7.1): nothing was connected.
    pub(crate) fn person_session_open(&self, s: &SshSession, who: &ConversationId) -> Fail {
        let delegated = self.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_some());
        record(&self.audit, &s.ctx_for(who), "ssh_person_refused", json!({"tool": "tmux_ssh_connect", "taken_back": false, "delegated": delegated}));
        let n = s.name();
        Fail::new(
            code::NOT_OWNER,
            "person_session_open",
            format!(
                "session={n} state=HELD_BY_PERSON\nThe person has session '{n}' open to this host. NOTHING was connected. Do not look for another way into this host. If you need that session, ask the person once with session_request (protocol \"ssh\", session \"{n}\", and your purpose) and accept a refusal. Connect a separate session of your own (tmux_ssh_connect with twin true) only when the person says so."
            ),
        )
        .with("session", json!(n))
        .with("state", json!("HELD_BY_PERSON"))
        .with("request", json!("session_request"))
    }

    /// The session came back to the person (take back, release, the conversation's end): the delegate's baseline and a
    /// pause end, the shell is detected again at the next hand-over, and the count of sends moves (an approval
    /// measured for the delegate is withdrawn).
    pub(crate) fn back_with_person(&self, s: &SshSession) {
        *s.baseline.lock().unwrap_or_else(|p| p.into_inner()) = None;
        *s.paused.lock().unwrap_or_else(|p| p.into_inner()) = None;
        if let Some(p) = &s.person {
            p.handed_notice.store(false, Ordering::SeqCst);
        }
        s.ctx.note_send();
        s.term.end_turn();
        s.term.forget_shell();
    }

    /// The note a delegate's next sending call carries after a hand-over (design 7.3), once.
    pub(crate) fn handed_note(&self, s: &SshSession) -> Option<String> {
        let p = s.person.as_ref()?;
        p.handed_notice.swap(false, Ordering::SeqCst).then(|| {
            format!(
                "NOTE: the person handed you session '{}'. The shell state is theirs: check the directory and the account before you start. Give it back with tmux_ssh_release when you are done; an agent never disconnects it.",
                s.name()
            )
        })
    }

    /// The person's custody check of the window's input, with the lock held: `Ok` when the input may pass.
    fn person_input_allowed(&self, s: &SshSession, g: &InputState) -> Result<(), WindowInputError> {
        if s.paused().is_some() {
            return Ok(());
        }
        if g.handing_over {
            return Err(WindowInputError::HandingOver);
        }
        match self.book.leases().person_hold(&s.id()) {
            None => Err(WindowInputError::Ended("the session has ended".into())),
            Some(h) if h.delegate.is_some() => Err(WindowInputError::HandedOver),
            Some(_) => Ok(()),
        }
    }

    /// Whether the window's typed input may reach session `id`'s terminal now: an agent's session only while the person
    /// has paused it (work package 1.9); a person session while the person holds it and no hand-over is being checked,
    /// or while the person has paused the agent it was handed to (design 6.2, 7.6).
    pub fn window_input_allowed(&self, id: u64) -> Result<(), WindowInputError> {
        let s = self.by_id(id).ok_or(WindowInputError::NoSession)?;
        match &s.person {
            None if s.paused().is_some() => Ok(()),
            None => Err(WindowInputError::NotPaused),
            Some(p) => self.person_input_allowed(&s, &p.input()),
        }
    }

    /// The window's typed input for session `id` (see [`SshManager::window_input_allowed`]), in frames of at most
    /// `frame` bytes. For a person session the check, the send and the typed-text flag are one step under the lock the
    /// hand-over's first step takes, so nothing typed after a hand-over started reaches the terminal.
    pub fn window_input(&self, id: u64, data: &[u8], frame: usize) -> Result<(), WindowInputError> {
        let s = self.by_id(id).ok_or(WindowInputError::NoSession)?;
        let send = |s: &SshSession| -> Result<(), WindowInputError> {
            // Counted before it is on the screen ([`SshManager::in_turn`]).
            s.person_inputs.fetch_add(1, Ordering::SeqCst);
            for piece in data.chunks(frame.max(1)) {
                s.term.attached().send_input(piece).map_err(|e| WindowInputError::Ended(e.to_string()))?;
            }
            Ok(())
        };
        match &s.person {
            None if s.paused().is_some() => send(&s),
            None => Err(WindowInputError::NotPaused),
            Some(p) => {
                let mut g = p.input();
                self.person_input_allowed(&s, &g)?;
                send(&s)?;
                g.typed = typed_after(g.typed, data);
                g.typed_any |= !data.is_empty();
                Ok(())
            }
        }
    }

    /// The window's size for session `id`: a person session follows the tab (the terminal and the screen model
    /// together) while the person holds it; `Ok(false)` changes nothing (an agent's session keeps the SSH layer's size,
    /// and a person session's size is frozen while it is handed over or a hand-over is being checked).
    pub fn window_resize(&self, id: u64, cols: u16, rows: u16) -> Result<bool, WindowInputError> {
        let s = self.by_id(id).ok_or(WindowInputError::NoSession)?;
        let Some(p) = &s.person else { return Ok(false) };
        let g = p.input();
        if g.handing_over || self.book.leases().person_hold(&s.id()).is_none_or(|h| h.delegate.is_some()) {
            return Ok(false);
        }
        s.term.resize(cols, rows).map_err(|e| WindowInputError::Ended(e.to_string()))?;
        drop(g);
        Ok(true)
    }

    /// The size of a session's terminal now.
    pub fn terminal_size(&self, name: &str) -> Option<(u16, u16)> {
        self.by_name(name).map(|s| s.term.attached().size())
    }

    /// The hand-over (design 7.4), see [`PersonSessions::hand_over`].
    async fn hand_over_person(&self, name: &str, who: &ConversationId, share_lines: u32) -> Result<HandedOver, HandOverError> {
        let s = self.by_name(name).ok_or(HandOverError::Ended)?;
        let p = s.person.as_ref().ok_or(HandOverError::Custody(CustodyError::NoHold))?;
        let id = s.id();
        let hold = self.book.leases().person_hold(&id).ok_or(HandOverError::Ended)?;
        if let Some(d) = &hold.delegate {
            return Err(HandOverError::Custody(CustodyError::Delegated { to: d.id8().to_owned(), to_requester: d == who }));
        }
        if !hold.requests.contains(who) {
            return Err(HandOverError::Custody(CustodyError::NotRequested));
        }
        let r = self.hand_over_checked(&s, p, who, share_lines).await;
        if r.is_err() {
            // The session stays with the person and the request is closed (the trait's contract).
            self.book.leases().withdraw_request(&id, who);
        }
        r
    }

    async fn hand_over_checked(&self, s: &Arc<SshSession>, p: &PersonState, who: &ConversationId, share_lines: u32) -> Result<HandedOver, HandOverError> {
        if s.phase() == Phase::Closed || s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_))) {
            return Err(HandOverError::Ended);
        }
        let _op = self.operation(s).await.map_err(|_| HandOverError::NotReady("another operation on the session is still running".into()))?;
        // 1. The person's input stops: the custody check of `window_input` fails from here on. A frame already sent
        //    was typed before the person's answer.
        let typed = {
            let mut g = p.input();
            g.handing_over = true;
            g.typed
        };
        struct Reopen<'a>(&'a PersonState);
        impl Drop for Reopen<'_> {
            fn drop(&mut self) {
                self.0.input().handing_over = false;
            }
        }
        let _reopen = Reopen(p);
        // 2. The terminal: live, clean, at a free prompt, and the person's command line empty. The prompt check alone
        //    takes `$ echo $` for a free prompt, so the flag decides about typed text.
        if typed {
            return Err(HandOverError::NotReady(
                "text on the command line (typed since the last Enter): clear it with Ctrl-U or finish the command, then grant again".into(),
            ));
        }
        if s.paused().is_some() {
            return Err(HandOverError::NotReady("the session is paused".into()));
        }
        // The person had the terminal: a mark left by an earlier failure is lifted when the terminal is back at a prompt.
        let _ = s.term.clear_dirty_if_clean();
        if s.term.dirty().is_some() {
            return Err(HandOverError::NotReady("a program is running (the terminal is not at a free shell prompt)".into()));
        }
        if s.term.with_model(|m| m.full_screen()) {
            return Err(HandOverError::NotReady("a full-screen program is running".into()));
        }
        let at_a_menu = s.term.pane_state().state != PaneState::Free && s.without_shell();
        if let Some(why) = s.not_waiting().filter(|_| at_a_menu) {
            return Err(HandOverError::NotReady(why.into()));
        }
        if s.term.pane_state().state != PaneState::Free && !at_a_menu {
            let why = if s.phase() == Phase::Connecting { "the login has not finished" } else { "a program is running (the terminal is not at a free shell prompt)" };
            return Err(HandOverError::NotReady(why.into()));
        }
        self.person_logged_in(s, true).await;
        // The shell probe and `:` as the application's internal lines: this is where fish or tcsh is found.
        let before = s.term.baseline();
        s.term.forget_shell();
        // At a menu the line would be an answer.
        let identity = if at_a_menu {
            None
        } else {
            s.ctx.set_internal(true);
            let probed = async {
                s.term.shell().await?;
                s.term.run(":", RunOptions::default()).await
            }
            .await;
            s.ctx.set_internal(false);
            match probed {
                Ok(o) => Some(o.identity),
                Err(TermError::TerminalGone { .. }) => return Err(HandOverError::Ended),
                Err(e) => return Err(HandOverError::NotReady(probe_not_ready(&e))),
            }
        };
        if let Some(i) = &identity {
            s.note_identity(i);
            // The menu before it may be the last thing that `watch` has seen.
            s.opened();
        }
        let machine = identity.as_deref().and_then(|i| i.split_once('@')).map(|(_, h)| h.to_string()).filter(|h| !h.is_empty());
        let fingerprints = p.fingerprints.lock().unwrap_or_else(|x| x.into_inner()).clone().unwrap_or_default();
        *s.evidence.lock().unwrap_or_else(|x| x.into_inner()) = Some(partnerit_systems::Evidence::new(&s.target.host, s.target.port, machine.as_deref(), fingerprints));
        // 3. The custody and the lease move, with the baseline at the cursor after the probe, or `share_lines` lines
        //    above the prompt the probe was typed at (the person's choice; the probe's own lines are then shown too).
        let after = s.term.baseline();
        let baseline = if share_lines > 0 && before.generation == after.generation {
            Baseline { line: before.line.saturating_sub(u64::from(share_lines)), ..after }
        } else {
            after
        };
        let baseline = s.term.forget_before(baseline);
        self.book.hand_over(&*s.ctx, who, baseline.line).map_err(HandOverError::Custody)?;
        *s.baseline.lock().unwrap_or_else(|x| x.into_inner()) = Some((who.clone(), baseline));
        // An approval measured before the hand-over no longer matches the session.
        s.ctx.note_send();
        p.handed_notice.store(true, Ordering::SeqCst);
        // 4. The record (the actor is now `who`) and the registry.
        record(&self.audit, &s.ctx, "session_handed_over", json!({"to": who.as_str(), "how": "request", "share_lines": share_lines, "baseline_line": baseline.line}));
        if let Some(h) = self.person_hook.get() {
            h.handed_over(&s.name());
        }
        let mut notes = vec![match &identity {
            Some(i) => format!(
                "The person handed you session '{}' ({i}). The shell state is theirs: check the directory and the account before you start. Give it back with tmux_ssh_release when you are done; an agent never disconnects it.",
                s.name()
            ),
            None => format!(
                "The person handed you session '{}'. Its login ended in a menu or another program of the server, not in a shell (state NO_SHELL): read it with tmux_ssh_capture and answer with tmux_ssh_send_raw or tmux_ssh_keys. {} When the menu starts csh or tcsh, tmux_ssh_run does not work in it, and the application starts no other shell in a session of the person: with their agreement start /bin/sh there with tmux_ssh_send_raw, and leave it with `exit` before you give the session back. Give the session back with tmux_ssh_release when you are done; an agent never disconnects it.",
                s.name(),
                // pfSense logs out on an empty answer.
                if share_lines > 0 { "" } else { "The menu that was on the screen before is not shown to you: ask the person to hand the session over again with its last lines shared. Do not press Enter to see it: with some menus an empty answer logs out." }
            ),
        }];
        if share_lines > 0 {
            notes.push(format!("The person let you see up to {share_lines} lines from before the hand-over: read them with tmux_ssh_capture."));
        }
        Ok(HandedOver { baseline: baseline.line, notes })
    }
}

impl PersonSessions for SshManager {
    fn protocol(&self) -> &'static str {
        "ssh"
    }

    fn person_session(&self, name: &str) -> Option<PersonSession> {
        let s = self.by_name(name)?;
        let info = self.person_info(&s)?;
        Some(PersonSession { name: s.name(), target: s.target.label(), host_id: info.host_id, delegate: info.delegate, requests: info.requests })
    }

    fn request(&self, name: &str, who: &ConversationId) -> Result<(), CustodyError> {
        let s = self.by_name(name).filter(|s| s.person.is_some()).ok_or(CustodyError::NoHold)?;
        self.book.leases().request(&s.id(), who)
    }

    fn withdraw_request(&self, name: &str, who: &ConversationId) {
        if let Some(s) = self.by_name(name) {
            self.book.leases().withdraw_request(&s.id(), who);
        }
    }

    fn hand_over<'a>(&'a self, name: &'a str, who: &'a ConversationId, share_lines: u32) -> HandOverFuture<'a> {
        Box::pin(self.hand_over_person(name, who, share_lines))
    }

    fn take_back(&self, name: &str, by: &str) -> Result<ConversationId, CustodyError> {
        let s = self.by_name(name).filter(|s| s.person.is_some()).ok_or(CustodyError::NoHold)?;
        let former = self.book.leases().take_back(&s.id(), by)?;
        self.back_with_person(&s);
        record_by_user(&self.audit, &s.ctx, "session_taken_back", json!({"from": former.as_str(), "by": by}));
        Ok(former)
    }

    fn release_to_person(&self, who: &ConversationId) -> Vec<String> {
        let ids = self.book.leases().return_all(who);
        let mut names = Vec::new();
        for id in ids {
            let Some(s) = self.by_id(id) else { continue };
            self.back_with_person(&s);
            record(&self.audit, &s.ctx_for(who), "session_returned", json!({"reason": "conversation_ended", "from": who.as_str()}));
            names.push(s.name());
        }
        names
    }
}

/// What the key of the connection says about the host the person chose. The known-hosts files hold every key of the name: a
/// key the person accepted now is the one of this connection, and a key that `ssh` found there is one of the listed.
fn compared_key(expect: &[String], accepted: Option<&str>, known: &[Fingerprint]) -> Option<HostKey> {
    let expected = |f: &str| expect.iter().any(|e| e == f);
    let same = match accepted {
        None if known.is_empty() => return Some(HostKey::Unverified),
        _ if expect.is_empty() => return None,
        Some(f) => expected(f),
        None => known.iter().any(|f| expected(&f.value)),
    };
    Some(if same { HostKey::Expected } else { HostKey::Differs })
}

/// The keys that are evidence of the machine this connection reached. An older key of the same name beside the one accepted
/// now belongs to the machine that was there before: with it the new key would be recorded for that one.
fn of_connection(accepted: Option<&str>, mut known: Vec<Fingerprint>) -> Vec<Fingerprint> {
    if let Some(a) = accepted {
        known.retain(|f| f.value == a);
    }
    known
}

/// Follows a person session: its login (the first prompt, the person's first typing, or the failure), then its end.
async fn watch(me: Weak<SshManager>, s: Arc<SshSession>, mut cancelled: tokio::sync::watch::Receiver<bool>, no_operator: Arc<AtomicBool>) {
    enum Out {
        Ready,
        /// The login is over, and a program waits instead of a shell.
        Program,
        Closed,
        Cancelled,
        PasswordChange,
    }
    let typed_any = || s.person.as_ref().is_some_and(|p| p.input().typed_any);
    let mut prompt_seen = true;
    // Only looks: nothing is typed, and the person's keys go their own way ([`SshManager::window_input`]).
    let program = s.program_waits();
    tokio::pin!(program);
    let out = loop {
        let step = tokio::select! {
            r = s.term.wait_screen(Duration::from_millis(500), |m| match m.status() {
                ModelStatus::Closed(_) => Some(Out::Closed),
                ModelStatus::Live if s.term.is_free_now(m) => Some(Out::Ready),
                // As in `connect_raw`: the forced change of an expired password is never typed into.
                ModelStatus::Live if password_change_screen(&model_tail(m, 8)) => Some(Out::PasswordChange),
                _ => None,
            }) => r,
            // The channel also ends when the launch is dropped (after ssh exited): that is not a cancel.
            _ = async {
                if cancelled.wait_for(|c| *c).await.is_err() {
                    std::future::pending::<()>().await;
                }
            } => Some(Out::Cancelled),
            _ = &mut program => Some(Out::Program),
        };
        match step {
            Some(o) => break o,
            None if typed_any() => {
                prompt_seen = false;
                break Out::Ready;
            }
            None => {}
        }
    };
    {
        let Some(m) = me.upgrade() else { return };
        match out {
            Out::Ready => m.person_logged_in(&s, prompt_seen).await,
            Out::Program => {
                s.set_without_shell();
                m.person_logged_in(&s, true).await;
            }
            Out::Closed | Out::Cancelled | Out::PasswordChange => {
                let was_cancel = matches!(out, Out::Cancelled) || *cancelled.borrow();
                let changing = matches!(out, Out::PasswordChange);
                if was_cancel || changing {
                    let _ = m.client.kill(&s.address).await;
                    s.term.wait_screen(Duration::from_secs(5), |x| matches!(x.status(), ModelStatus::Closed(_)).then_some(())).await;
                }
                let reason = if changing {
                    "password_change_required"
                } else if was_cancel && no_operator.load(Ordering::SeqCst) {
                    NO_OPERATOR_REASON
                } else if was_cancel {
                    "cancelled_by_user"
                } else {
                    ssh_error_reason(&s.tail(REASON_LINES))
                };
                // Only if the person did not close it meanwhile (disconnect, end all).
                if m.by_id(s.id()).is_some() {
                    let _ = m.connect_failure(&s, reason).await;
                }
                return;
            }
        }
    }
    const LONG: Duration = Duration::from_secs(365 * 86_400);
    if !prompt_seen {
        // Typing is no proof of a login (the person may type while the password is still asked): the first prompt is, or a program
        // that waits after `ssh` has said that the login is over.
        let seen = tokio::select! {
            r = s.term.wait_screen(LONG, |m| match m.status() {
                ModelStatus::Closed(_) => Some(false),
                ModelStatus::Live if s.term.is_free_now(m) => Some(true),
                _ => None,
            }) => r == Some(true),
            _ = &mut program => {
                s.set_without_shell();
                true
            }
        };
        if seen {
            let Some(m) = me.upgrade() else { return };
            m.person_proved(&s).await;
        }
    }
    // The menu's entry for a shell. An agent that has the session finishes the login with its own call (`finish_login`), which also
    // learns the machine's name.
    while s.without_shell() {
        let free = s.term.wait_screen(Duration::from_secs(1), |m| match m.status() {
            ModelStatus::Closed(_) => Some(false),
            ModelStatus::Live if s.term.is_free_now(m) => Some(true),
            _ => None,
        });
        match free.await {
            Some(false) => break,
            Some(true) => {
                // A page that is being drawn may end in a line like a prompt for a moment.
                if !s.term.still(screen::STILL, screen::SETTLE).await || !s.term.with_model(|m| s.term.is_free_now(m)) {
                    continue;
                }
                let Some(m) = me.upgrade() else { return };
                if m.book.leases().person_hold(&s.id()).is_some_and(|h| h.delegate.is_none()) {
                    s.opened();
                } else {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
            None => {}
        }
    }
    s.term.wait_screen(LONG, |m| matches!(m.status(), ModelStatus::Closed(_)).then_some(())).await;
    let Some(m) = me.upgrade() else { return };
    if m.by_id(s.id()).is_some() {
        // Without the screen's last line: it is the person's screen (design 6.3).
        record(&m.audit, &s.ctx, "ssh_connection_ended", json!({"opened_by": "user"}));
        m.close_session(&s, "the SSH connection ended").await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The known-hosts files may hold the expected key beside the one just accepted: the accepted one counts.
    #[test]
    fn the_host_is_told_by_the_key_accepted_now() {
        let key = |v: &str| Fingerprint::new(partnerit_systems::FingerprintKind::SshHostKey, "ED25519", v).unwrap();
        let (expected, other) = (key("SHA256:expected"), key("SHA256:other"));
        let e = [expected.value.clone()];
        assert_eq!(compared_key(&e, Some("SHA256:other"), &[expected.clone(), other.clone()]), Some(HostKey::Differs));
        assert_eq!(compared_key(&e, Some("SHA256:expected"), &[expected.clone(), other.clone()]), Some(HostKey::Expected));
        assert_eq!(compared_key(&e, None, &[expected.clone(), other.clone()]), Some(HostKey::Expected), "an old key of the host is not another host");
        assert_eq!(compared_key(&e, None, std::slice::from_ref(&other)), Some(HostKey::Differs));
        assert_eq!(compared_key(&[], Some("SHA256:other"), std::slice::from_ref(&other)), None, "nothing is recorded to compare it with");
        // No key of this connection is known at all.
        assert_eq!(compared_key(&e, None, &[]), Some(HostKey::Unverified));
        assert_eq!(compared_key(&[], None, &[]), Some(HostKey::Unverified));
    }

    /// The old key of the name is no evidence of the machine whose key was accepted now.
    #[test]
    fn only_the_key_accepted_now_is_evidence_of_the_machine() {
        let key = |v: &str| Fingerprint::new(partnerit_systems::FingerprintKind::SshHostKey, "ED25519", v).unwrap();
        let (old, new) = (key("SHA256:old"), key("SHA256:new"));
        assert_eq!(of_connection(Some("SHA256:new"), vec![old.clone(), new.clone()]), [new.clone()]);
        assert_eq!(of_connection(Some("SHA256:new"), vec![old.clone()]), []);
        assert_eq!(of_connection(None, vec![old.clone(), new.clone()]), [old, new]);
    }

    #[test]
    fn the_typed_flag_is_set_by_any_byte_and_cleared_by_a_line_end_ctrl_c_or_ctrl_u() {
        assert!(typed_after(false, b"ls"));
        assert!(!typed_after(true, b"\r"));
        assert!(!typed_after(true, b"\n"));
        assert!(!typed_after(true, b"\x03"));
        assert!(!typed_after(true, b"\x15"));
        assert!(!typed_after(false, b"uptime\r"), "a whole command with its Enter leaves the line empty");
        assert!(typed_after(false, b"ls\rfoo"), "text after the line end");
        assert!(typed_after(false, b"\x1b[A"), "a history recall counts as text (the safe side)");
        assert!(typed_after(true, b""), "an empty frame changes nothing");
        assert!(!typed_after(false, b""));
    }

    #[test]
    fn person_sessions_are_named_user_and_the_host() {
        let t = |s: &str, p: i64| Target::parse(s, Some(p)).unwrap();
        assert_eq!(name_base(&t("admin@web01.example.test", 22), None), "user-web01");
        assert_eq!(name_base(&t("admin@web01.example.test", 2222), None), "user-web01-2222");
        assert_eq!(name_base(&t("admin@10.0.5.7", 22), None), "user-10-0-5-7");
        assert_eq!(name_base(&t("admin@10.0.5.7", 22), Some("db01.example.test")), "user-db01");
        assert_eq!(name_base(&t("admin@10.0.5.7", 22), Some("Web Server")), "user-Web-Server");
        assert_eq!(name_base(&t("admin@10.0.5.7", 22), Some("...")), "user-10-0-5-7", "a label without a usable part falls back to the target");
    }

    #[test]
    fn a_failed_probe_never_quotes_the_terminal() {
        let report = partnerit_term_proto::PaneReport {
            state: PaneState::NotAtPrompt,
            alternate_screen: false,
            last_line: "fake-person-secret-line".into(),
            foreground: None,
        };
        let t = probe_not_ready(&TermError::NotReady { report });
        assert!(!t.contains("fake-person-secret-line"), "{t}");
        assert!(probe_not_ready(&TermError::UnsupportedShell).contains("bash"));
    }
}
