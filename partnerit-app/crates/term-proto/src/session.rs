//! One guarded terminal: port of the flow of `cmd_run` (`tmux.sh:1119-1140`) with `pane_exec` (888-965),
//! `read_meta_or_die` (975-1007), the dirty mark (720-762), `require_free_prompt` (764-773), shell detection
//! (1009-1101), `screen_tail`/`cmd_capture` (1639-1709), `cmd_keys` (1711) and `cmd_send_raw` (1725).
//!
//! A [`TermSession`] owns one [`Subscription`] of the terminal's single attach and a task that feeds every byte
//! into the [`ScreenModel`]. tmux kept that state for the original (`capture-pane`, `#{alternate_on}`, the line
//! counter); here the model does. Everything typed goes through [`AttachedTerminal::send_input`].
//!
//! When the model has no screen (a late subscription, or the stream lagged) the session asks for a paint for its
//! own subscription only ([`partnerit_core_client::Subscription::repaint`]), never for a re-attach of the shared channel:
//! another viewer of the terminal must not be disturbed by it, nor disturb a command running here (job-8vg.52).
//!
//! Deliberate differences from the original, each also noted where it happens:
//! * the lock is taken for the whole operation, not only around `pane_exec`, so checks and typing cannot interleave
//!   with another operation of this process;
//! * there are no sleeps: `sleep 0.1` after `C-u` is not needed because input arrives in order on one stream, and
//!   the fixed waits after `keys` (1 s) and `send-raw` (0.8 s) become "until the shell shows a free prompt, at most
//!   that long";
//! * after the end marker the session waits, briefly and without failing, for the shell's prompt, so that the next
//!   call does not see the prompt still being drawn (the original's next call was a new process, which took
//!   longer than that);
//! * the end marker counts only once its line is complete (the cursor has moved past it);
//! * every internal exchange (job templates, probes) is checked for the dirty mark and a free prompt, not only
//!   `run`; the original's `wait`, `follow` and the job-ownership check typed without those checks;
//! * a timeout or protocol failure while silencing the shell history marks the terminal dirty like every other
//!   one (the original only warned there, against its own rule);
//! * `keys` and `send-raw` wait for the screen to change from what it showed before the input, not for any byte
//!   of the stream, and a `send-raw` whose input the terminal has not shown yet holds back the next command (see
//!   [`TermSession::send_raw`]; job-8vg.33);
//! * the pre-send check of `keys` and `send-raw` sees what the terminal receives and the unfinished line it continues, and
//!   a line that editing keys changed is not ended before it was seen (see [`crate::typed`]; job-dgyu);
//! * `keys` and `send-raw` are refused while a credential is being typed (see [`TermSession::hold_input`]; job-hhrb).

use crate::detect::{classify_screen, ForegroundInfo, PaneReport, PaneState, PromptPatterns};
use crate::error::{NoObserver, Observer, PreSendCheck, SendKind, SendRequest, SessionEvent, TermError, AllowAll};
use crate::protocol::{extract, new_id, wrap_command, Markers, Parsed, ProtoError};
use crate::screen::{ModelStatus, ScreenModel, ScreenOptions};
use crate::view::{Highlight, ScreenView};
use crate::shell::{parse_version, shell_key, ShellInfo, ShellKind, PROBE, SILENCE_HISTORY};
use crate::typed::{read, too_many_keys, Input, OnScreen, TypedInput, TypedLine, MAX_KEYS};
use partnerit_core_client::{AttachedTerminal, Client, Output, Repainter, Subscription};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// Settings of one session. The defaults are the original's.
#[derive(Clone)]
pub struct SessionConfig {
    /// A line of the output that says that the login is over ([`TermSession::login_seen`]).
    pub login_line: Option<regex::bytes::Regex>,
    /// Replaces the free-prompt expression (`AI_TMUX_PROMPT_RE`).
    pub prompt_re: Option<String>,
    /// Time limit of `run` (`AI_TMUX_TIMEOUT`, 100 s).
    pub default_timeout: Duration,
    /// Longest wait for the terminal's lock (`AI_TMUX_LOCK_WAIT`, 300 s).
    pub lock_wait: Duration,
    /// Time limit of the shell probe and of `unset HISTFILE` (15 s).
    pub probe_timeout: Duration,
    /// Time limit of the job templates (30 s or 60 s in the original; one value here: 60 s).
    pub job_timeout: Duration,
    /// After the end marker: longest wait for the shell's prompt (not an error when it does not come).
    pub prompt_wait: Duration,
    /// Grace before refusing a terminal that is not at a free prompt, for a prompt still being drawn.
    pub free_prompt_grace: Duration,
    /// After `keys` (the original slept 1 s).
    pub keys_wait: Duration,
    /// After `send-raw` (the original slept 0.8 s).
    pub raw_wait: Duration,
    /// Longest wait, before a command is typed, for the terminal to show a reaction to the last `send-raw` (see
    /// [`TermSession::send_raw`]).
    pub raw_echo_wait: Duration,
    /// Longest wait for the first repaint.
    pub ready_wait: Duration,
    pub screen: ScreenOptions,
    /// Directory of background jobs on the far side, expanded there (`AI_TMUX_REMOTE_JOBS_DIR`, `$HOME/.ai-jobs`).
    pub jobs_dir: String,
    /// Poll interval of `wait` and `follow` (`AI_TMUX_POLL`, 10 s).
    pub poll: Duration,
    pub pre_send: Arc<dyn PreSendCheck>,
    pub observer: Arc<dyn Observer>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig {
            login_line: None,
            prompt_re: None,
            default_timeout: Duration::from_secs(100),
            lock_wait: Duration::from_secs(300),
            probe_timeout: Duration::from_secs(15),
            job_timeout: Duration::from_secs(60),
            prompt_wait: Duration::from_secs(2),
            free_prompt_grace: Duration::from_millis(250),
            keys_wait: Duration::from_secs(1),
            raw_wait: Duration::from_millis(800),
            raw_echo_wait: Duration::from_secs(5),
            ready_wait: Duration::from_secs(10),
            screen: ScreenOptions::default(),
            jobs_dir: "$HOME/.ai-jobs".into(),
            poll: Duration::from_secs(10),
            pre_send: Arc::new(AllowAll),
            observer: Arc::new(NoObserver),
        }
    }
}

/// A point in the terminal's output (the lease's "baseline line" in the original).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Baseline {
    pub generation: u64,
    pub line: u64,
    /// The full-screen program that was on the screen then ([`ScreenModel::page`]): lines say nothing about its rows.
    pub page: Option<u64>,
    /// How many full-screen programs had taken the alternate screen: what one of them drew there may be shown again by a later one.
    pub alternate_pages: u64,
}

impl Baseline {
    fn now(m: &ScreenModel) -> Baseline {
        Baseline { generation: m.generation(), line: m.line_now(), page: m.page(), alternate_pages: m.alternate_pages() }
    }
}

/// Options of one `run`.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// `-t`: time limit; the session's default when `None`.
    pub timeout: Option<Duration>,
    /// `--force`: passed to the pre-send check.
    pub force: bool,
}

/// What a command returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// Only the command's output: each line followed by `\n`.
    pub output: String,
    pub lines: usize,
    /// The command's own exit code.
    pub exit_code: i32,
    /// The shell that ran it.
    pub shell: ShellKind,
    /// `<uid>:<user>@<host>` read in the shell after the command.
    pub identity: String,
    /// Remarks for the agent that the original wrote to stderr (detected shell, shell changed).
    pub notes: Vec<String>,
}

/// Result of [`TermSession::clear_dirty_if_clean`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirtyClear {
    /// There was no mark.
    NotDirty,
    /// The terminal is back at a shell prompt: the mark was lifted.
    Cleared,
    /// The terminal still looks busy: the mark stays.
    StillBusy,
}

impl DirtyClear {
    pub fn message(self) -> Option<&'static str> {
        match self {
            DirtyClear::NotDirty => None,
            DirtyClear::Cleared => Some("The terminal is unblocked: commands will pass again."),
            DirtyClear::StillBusy => Some("NOTE: the terminal still looks busy; the block stays."),
        }
    }
}

/// What `keys` and `send-raw` return: the screen after the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputOutput {
    pub alternate_screen: bool,
    /// The last lines of the terminal (15 after keys, 20 after raw text), as `capture`.
    pub screen: String,
    pub dirty: DirtyClear,
}

impl InputOutput {
    /// The text the original printed after `keys`: `(alternate_screen=0|1)` and the screen.
    pub fn keys_text(&self) -> String {
        format!("(alternate_screen={})\n{}", self.alternate_screen as u8, self.screen)
    }
}

pub(crate) struct Shared {
    model: Mutex<ScreenModel>,
    changed: watch::Sender<u64>,
}

struct State {
    /// `<time> | <reason>` as the original's dirty file.
    dirty: Option<String>,
    /// (shell key, detected shell).
    shell: Option<(String, ShellInfo)>,
    /// The screen just before the last `send-raw`, while the terminal has not shown any change since.
    pending_raw: Option<Snapshot>,
}

/// What the screen showed at one moment: its visible text and the cursor. A repaint that shows the same is the same.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    lines: Vec<String>,
    cursor: (u16, u16),
}

impl Snapshot {
    fn of(m: &ScreenModel) -> Snapshot {
        Snapshot { lines: m.visible_lines(), cursor: m.cursor() }
    }

    /// The screen is no longer the one recorded: the terminal has reacted to something since.
    fn differs(&self, m: &ScreenModel) -> bool {
        m.cursor() != self.cursor || m.visible_lines() != self.lines
    }
}

/// How an exchange failed, before it is turned into a [`TermError`].
enum ExecFail {
    /// Nothing was typed ([`TermError::TurnOver`]).
    TurnOver,
    Timeout,
    /// The shell said that it does not know the syntax.
    Refused,
    Proto(String),
    Gone(String),
}

/// See the module documentation.
pub struct TermSession {
    client: Client,
    attached: AttachedTerminal,
    address: String,
    shared: Arc<Shared>,
    state: Mutex<State>,
    lock: tokio::sync::Mutex<()>,
    /// Taken for every byte this session types: a check and the typing it allows are one step ([`InputGate`]).
    input: Mutex<InputGate>,
    patterns: PromptPatterns,
    learned: Mutex<proof::Learned>,
    pub(crate) cfg: SessionConfig,
    pump: tokio::task::JoinHandle<()>,
    repainter: Repainter,
    /// The person opened the session (design job-w646.1, 6.2): reads never show lines from before the reader's
    /// baseline, not even in the fallbacks (see [`TermSession::mark_person_origin`]).
    person_origin: AtomicBool,
}

impl Drop for TermSession {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

/// Holds the terminal's lock for one operation.
pub(crate) struct Locked<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

tokio::task_local! {
    /// The turn the current call began in ([`TermSession::in_turn`]).
    static TURN: u64;
}

/// What decides, at the moment of typing, whether `keys` and `send-raw` may type, and what their input means.
#[derive(Default)]
struct InputGate {
    /// How many [`InputHold`]s exist.
    held: u32,
    /// Counts the times the terminal went from one user of it to another ([`TermSession::end_turn`]).
    turn: u64,
    /// What `keys` and `send-raw` typed since the last line end ([`crate::typed`]).
    line: TypedLine,
    /// The prompt that stood on the cursor's line before the first text of `line` was typed.
    prompt: Option<String>,
    /// The last prompt at which `line` was empty: a line that a shell brings back by itself stands right of it.
    last_prompt: Option<String>,
    /// Set while `line` is unknown.
    edit: Option<LineEdit>,
    /// When `keys` or `send-raw` last typed.
    typed_at: Option<tokio::time::Instant>,
    /// The last of these inputs, while the screen may not show what it did.
    unseen: Option<Unseen>,
}

impl InputGate {
    fn turn_over(&self) -> bool {
        TURN.try_with(|t| *t != self.turn).unwrap_or(false)
    }
}

/// How long the screen must stay as it is before the line on it is taken for the whole reaction to the earlier keys.
const LINE_QUIET: Duration = Duration::from_millis(150);
/// Longest wait for that: a program may write all the time.
const LINE_SETTLE: Duration = Duration::from_secs(1);

/// How long an input that changed nothing on the screen is taken for one whose effect is still on its way. Longer than a call of
/// `keys` waits, so it counts for calls that were sent together, over a link slower than [`LINE_QUIET`]; after that the key had no
/// effect (`Down` on the last entry).
const UNSEEN: Duration = Duration::from_secs(3);

/// See [`TypedInput::earlier_unseen`].
struct Unseen {
    /// The screen before the input.
    before: Snapshot,
    /// The selection of a menu is often a change of colours only.
    highlights: Vec<Highlight>,
    at: tokio::time::Instant,
    /// The input before it was not seen either: one change of the screen may be the effect of that one alone.
    several: bool,
}

impl Unseen {
    fn waits(&self, m: &ScreenModel) -> bool {
        self.at.elapsed() < UNSEEN && (self.several || !self.before.differs(m) && self.highlights == m.highlights().0)
    }
}

/// Longest part of the screen judged as one edited line, in lines.
const MAX_EDITED_LINES: usize = 200;

/// The editing keys that made the typed line unknown.
#[derive(Clone)]
struct LineEdit {
    /// The screen before the last call with such a key.
    before: Snapshot,
    /// The screen has changed since then.
    shown: bool,
    /// Where the line began to change.
    generation: u64,
    line: u64,
    /// How a terminal without a line editor shows the keys.
    echoes: Vec<String>,
}

/// While it exists, `keys` and `send-raw` are refused with [`TermError::InputHeld`]; see [`TermSession::hold_input`].
pub struct InputHold<'a>(&'a TermSession);

impl Drop for InputHold<'_> {
    fn drop(&mut self) {
        self.0.input().held -= 1;
    }
}

/// The terminal's lock held by the layer above, and with it every other input; see [`TermSession::exclusive`]. Released
/// when dropped.
pub struct Exclusive<'a> {
    hold: InputHold<'a>,
    #[allow(dead_code)]
    lock: Locked<'a>,
}

impl Exclusive<'_> {
    /// Types the holder's own bytes: whole lines, from an empty one (the first starts with `C-u`). What `keys` and
    /// `send_raw` left on the line before is gone with it.
    pub fn send(&self, bytes: &[u8]) -> Result<(), TermError> {
        let s = self.hold.0;
        let mut gate = s.input();
        gate.line = TypedLine::default();
        gate.edit = None;
        s.attached.send_input(bytes).map_err(|e| TermError::TerminalGone { reason: e.to_string() })
    }
}

fn utc_now() -> String {
    let s = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = (s / 86_400, s % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

async fn pump(shared: Arc<Shared>, repainter: Repainter, mut sub: Subscription) {
    let mut asked = false;
    loop {
        let item = sub.recv().await;
        let mut ask = false;
        let mut end = false;
        {
            let mut m = shared.model.lock().unwrap();
            match item {
                Some(Output::Repaint(p)) => {
                    m.repaint(&p);
                    asked = false;
                }
                Some(Output::Data(b)) => {
                    // Bytes without a known screen are useless: ask for a repaint once.
                    if !m.feed(&b) {
                        ask = !asked;
                    }
                }
                Some(Output::Lagged) => {
                    m.mark_lagged();
                    ask = !asked;
                }
                Some(Output::Closed(r)) => {
                    m.mark_closed(r.reason);
                    end = true;
                }
                None => {
                    m.mark_closed("subscription_ended");
                    end = true;
                }
            }
        }
        if ask {
            asked = true;
            // This subscription's own paint (a private channel): the other subscribers are not affected.
            let r = repainter.clone();
            tokio::spawn(async move {
                let _ = r.repaint().await;
            });
        }
        shared.changed.send_modify(|g| *g = g.wrapping_add(1));
        if end {
            return;
        }
    }
}

impl TermSession {
    /// Takes over one subscription of `attached` (the first one, which starts with the paint, or a later one, for
    /// which a paint of its own is requested). `cols` x `rows` is the terminal's size as attached.
    pub async fn open(client: Client, attached: AttachedTerminal, sub: Subscription, cols: u16, rows: u16, cfg: SessionConfig) -> Result<TermSession, TermError> {
        let patterns = PromptPatterns::new(cfg.prompt_re.as_deref()).map_err(|e| TermError::Usage(format!("the prompt expression does not compile: {e}")))?;
        let (changed, _) = watch::channel(0u64);
        let mut model = ScreenModel::new(cols, rows, cfg.screen.clone());
        if let Some(line) = &cfg.login_line {
            model.watch_for(line.clone());
        }
        let shared = Arc::new(Shared { model: Mutex::new(model), changed });
        let repainter = sub.repainter();
        let pump = tokio::spawn(pump(shared.clone(), repainter.clone(), sub));
        let s = TermSession {
            client,
            address: attached.terminal().to_string(),
            attached,
            shared,
            state: Mutex::new(State { dirty: None, shell: None, pending_raw: None }),
            lock: tokio::sync::Mutex::new(()),
            input: Mutex::new(InputGate::default()),
            patterns,
            learned: Mutex::default(),
            cfg,
            pump,
            repainter,
            person_origin: AtomicBool::new(false),
        };
        let settled = |m: &ScreenModel| (!matches!(m.status(), ModelStatus::Unknown)).then_some(());
        if s.wait_model(Duration::from_millis(200), settled).await.is_none() {
            let _ = s.repainter.repaint().await;
            s.wait_model(s.cfg.ready_wait, settled).await;
        }
        Ok(s)
    }

    /// The terminal's address on the core (`t7`).
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn attached(&self) -> &AttachedTerminal {
        &self.attached
    }

    /// Read access to the screen model.
    pub fn with_model<R>(&self, f: impl FnOnce(&ScreenModel) -> R) -> R {
        f(&self.shared.model.lock().unwrap())
    }

    /// Marks the session as opened by the person (design job-w646.1, 6.2 and 7.5). From then on `capture` and the
    /// screen after `keys` and `send-raw` never return a line from before the given baseline: the earlier screen is
    /// the person's, also after a hand-over. The mark is never lifted.
    pub fn mark_person_origin(&self) {
        self.person_origin.store(true, Ordering::SeqCst);
    }

    /// Whether [`TermSession::mark_person_origin`] was called.
    pub fn is_person_origin(&self) -> bool {
        self.person_origin.load(Ordering::SeqCst)
    }

    /// The current point in the output, for [`TermSession::capture`].
    pub fn baseline(&self) -> Baseline {
        self.with_model(Baseline::now)
    }

    /// The point after everything the person typed and saw: the free prompt they left, or below the line they left unfinished.
    pub fn baseline_after_person(&self) -> Baseline {
        self.with_model(|m| Baseline { line: m.line_now() + u64::from(!self.is_free(m)), ..Baseline::now(m) })
    }

    /// Takes what stands above `b` out of the text this session can return ([`ScreenModel::forget_before`]); the result is
    /// `b` as the lines are numbered after that.
    pub fn forget_before(&self, b: Baseline) -> Baseline {
        let mut m = self.shared.model.lock().unwrap();
        if m.generation() != b.generation {
            return b;
        }
        Baseline { line: m.forget_before(b.line), ..b }
    }

    /// Resizes the terminal and the model together.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), TermError> {
        self.attached.resize(cols, rows).map_err(|e| TermError::TerminalGone { reason: e.to_string() })?;
        self.shared.model.lock().unwrap().resize(cols, rows);
        Ok(())
    }

    /// Waits until `f` gives a value or the time is up (then `f` is asked one last time).
    pub(crate) async fn wait_model<T>(&self, timeout: Duration, mut f: impl FnMut(&ScreenModel) -> Option<T>) -> Option<T> {
        let mut rx = self.shared.changed.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(v) = f(&self.shared.model.lock().unwrap()) {
                return Some(v);
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return f(&self.shared.model.lock().unwrap()),
            }
        }
    }

    // ---- state of the screen

    /// Port of `pane_awaiting_input`, on the current screen.
    pub fn pane_state(&self) -> PaneReport {
        self.with_model(|m| {
            let last_line = m.last_nonblank_line();
            PaneReport { state: self.state_of(m), alternate_screen: m.alternate_screen(), last_line, foreground: None }
        })
    }

    /// [`TermSession::pane_state`] with the foreground process from `terminal.get` added as data.
    pub async fn pane_report(&self) -> Result<PaneReport, TermError> {
        let t = self.client.get(&self.address).await.map_err(|e| TermError::TerminalGone { reason: e.to_string() })?;
        let mut r = self.pane_state();
        r.foreground = t.foreground.map(|f| ForegroundInfo { pid: f.pid, name: f.name, argv: f.argv });
        Ok(r)
    }

    /// The state of the screen: the general rules, then the prompts this session has proven ([`proof`]).
    fn state_of(&self, m: &ScreenModel) -> PaneState {
        match classify_screen(m, &self.patterns) {
            s @ (PaneState::NotAtPrompt | PaneState::InteractivePrompt) if self.shows_learned(m, s == PaneState::InteractivePrompt) => PaneState::Free,
            s => s,
        }
    }

    fn is_free(&self, m: &ScreenModel) -> bool {
        m.is_live() && self.state_of(m) == PaneState::Free
    }

    /// Whether the last line matches the question patterns.
    pub fn is_question(&self, m: &ScreenModel) -> bool {
        self.state_of(m) == PaneState::InteractivePrompt
    }

    /// Whether the line of [`SessionConfig::login_line`] has come.
    pub fn login_seen(&self) -> bool {
        self.with_model(|m| m.watched_seen())
    }

    /// The dirty mark, `<time> | <reason>`, if set.
    pub fn dirty(&self) -> Option<String> {
        self.state.lock().unwrap().dirty.clone()
    }

    /// Port of `mark_dirty`: after a timeout or a protocol failure nothing more is typed until the terminal is
    /// checked. A list of prompt patterns can never be complete; this mark covers every prompt it misses.
    pub fn mark_dirty(&self, reason: &str) {
        self.state.lock().unwrap().dirty = Some(format!("{} | {reason}", utc_now()));
        self.cfg.observer.event(&SessionEvent::Dirty { reason });
    }

    /// Port of `clear_dirty_if_clean`: lifts the mark only when the terminal is back at a free prompt.
    pub fn clear_dirty_if_clean(&self) -> DirtyClear {
        if self.dirty().is_none() {
            return DirtyClear::NotDirty;
        }
        if self.pane_state().state != PaneState::Free {
            return DirtyClear::StillBusy;
        }
        {
            // The lift is the deliberate re-check of the terminal, so it also ends the wait for a reaction to the last
            // `send-raw`. Without this a raw input that leaves the screen identical (Enter on a screen full of empty
            // prompts) would mark the terminal dirty again before every command, with no way out through `C-u`.
            let mut st = self.state.lock().unwrap();
            st.dirty = None;
            st.pending_raw = None;
        }
        self.cfg.observer.event(&SessionEvent::Clean);
        DirtyClear::Cleared
    }

    // ---- checks (require_*)

    pub(crate) async fn lock(&self) -> Result<Locked<'_>, TermError> {
        match tokio::time::timeout(self.cfg.lock_wait, self.lock.lock()).await {
            Ok(g) => Ok(Locked(g)),
            Err(_) => Err(TermError::Locked { secs: self.cfg.lock_wait.as_secs() }),
        }
    }

    /// The terminal exists and its screen is known (`session_exists` of `require_ready`).
    pub(crate) async fn require_live(&self) -> Result<(), TermError> {
        let st = self.wait_model(self.cfg.ready_wait, |m| (!matches!(m.status(), ModelStatus::Unknown)).then(|| m.status().clone())).await;
        match st {
            Some(ModelStatus::Live) => Ok(()),
            Some(ModelStatus::Closed(r)) => Err(TermError::TerminalGone { reason: r }),
            _ => Err(TermError::ScreenUnknown),
        }
    }

    /// Port of `require_clean_pane`.
    pub(crate) fn require_clean(&self) -> Result<(), TermError> {
        match self.dirty() {
            Some(reason) => {
                self.cfg.observer.event(&SessionEvent::Refused { reason: "terminal in an unknown state" });
                Err(TermError::Dirty { reason })
            }
            None => Ok(()),
        }
    }

    /// Drops the record of the last `send-raw` once the screen shows any change since it.
    fn settle_pending_raw(&self, m: &ScreenModel) {
        let mut st = self.state.lock().unwrap();
        if st.pending_raw.as_ref().is_some_and(|p| p.differs(m)) {
            st.pending_raw = None;
        }
    }

    /// Port of `require_free_prompt`, with a short grace for a prompt still being drawn.
    ///
    /// Difference (job-8vg.33): when the last `send-raw` has not changed the screen yet, the free prompt on it may be the
    /// one from before that input: the echo of `read x` has not arrived, and a command typed now would go to `read`.
    /// The check then waits for any reaction, at most [`SessionConfig::raw_echo_wait`], and looks again; a terminal
    /// that shows none is marked dirty (unknown state) and nothing is typed. The original had the same race after its
    /// fixed 0.8 s sleep; it only had a new process start in between.
    pub(crate) async fn require_free_prompt(&self) -> Result<(), TermError> {
        if self.wait_model(self.cfg.free_prompt_grace, |m| self.is_free(m).then_some(())).await.is_some() {
            let pending = self.state.lock().unwrap().pending_raw.clone();
            let Some(p) = pending else { return Ok(()) };
            if self.with_model(|m| p.differs(m)) {
                self.with_model(|m| self.settle_pending_raw(m));
                return Ok(());
            }
            if self.wait_model(self.cfg.raw_echo_wait, |m| p.differs(m).then_some(())).await.is_none() {
                self.mark_dirty("send-raw: the terminal showed no reaction to the last raw input");
                let reason = self.dirty().unwrap_or_default();
                self.cfg.observer.event(&SessionEvent::Refused { reason: "the terminal has not shown the last raw input yet" });
                return Err(TermError::Dirty { reason });
            }
            self.with_model(|m| self.settle_pending_raw(m));
            // The terminal has reacted: judge the screen as it is now.
            if self.wait_model(self.cfg.free_prompt_grace, |m| self.is_free(m).then_some(())).await.is_some() {
                return Ok(());
            }
        }
        let report = self.pane_state();
        self.cfg.observer.event(&SessionEvent::Refused { reason: &format!("terminal busy with a prompt: {}", report.last_line) });
        Err(TermError::NotReady { report })
    }

    fn check_send(&self, kind: SendKind, text: &str, force: bool) -> Result<(), TermError> {
        self.check_request(&SendRequest { kind, text, typed: None, force })
    }

    fn check_request(&self, req: &SendRequest<'_>) -> Result<(), TermError> {
        self.cfg.pre_send.check(req).map_err(|reason| {
            self.cfg.observer.event(&SessionEvent::Refused { reason: &reason });
            TermError::Blocked { reason }
        })
    }

    // ---- the protocol

    /// Port of `pane_exec`: one round of the marker protocol. The caller holds the lock and has checked the
    /// terminal.
    async fn pane_exec(&self, lock: &Locked<'_>, cmd: &str, timeout: Duration) -> Result<Parsed, ExecFail> {
        self.pane_exec_or(lock, cmd, timeout, |_| false).await
    }

    /// [`TermSession::pane_exec`] that ends with [`ExecFail::Refused`] at a complete line that `refuses`.
    async fn pane_exec_or(&self, _lock: &Locked<'_>, cmd: &str, timeout: Duration, refuses: fn(&str) -> bool) -> Result<Parsed, ExecFail> {
        let markers = Markers::new(&new_id());
        let (generation, base) = self.with_model(|m| (m.generation(), m.line_now()));
        let send = |b: &[u8]| self.attached.send_input(b).map_err(|e| ExecFail::Gone(e.to_string()));
        // Clear the line buffer: a stray character (a `keys q` sent after the pager had already closed) would
        // stick to our text and quietly break the protocol.
        let mut text = wrap_command(cmd, &markers.id).into_bytes();
        text.push(b'\r');
        {
            // No `keys` or `send-raw` between the two; and nothing of what they typed is left after them.
            let mut gate = self.input();
            if gate.turn_over() {
                return Err(ExecFail::TurnOver);
            }
            send(b"\x15")?;
            send(&text)?;
            gate.line = TypedLine::default();
            gate.edit = None;
        }

        // Lines on the screen are always scanned again: a command may clear the screen or move the cursor up, so
        // the cursor's line number can go back below `base`. Only lines that left the screen are final.
        let mut scan_from = base.min(self.with_model(|m| m.log_total()));
        let found = self
            .wait_model(timeout, |m| {
                if m.generation() != generation || !m.is_live() {
                    return Some(Err(match m.status() {
                        ModelStatus::Closed(r) => ExecFail::Gone(r.clone()),
                        _ => ExecFail::Proto("the screen model lost track of the output (the stream fell behind or was repainted).".into()),
                    }));
                }
                let now = m.line_now();
                let (lines, first) = m.line_starts_from(scan_from);
                for (i, l) in lines.iter().enumerate() {
                    let abs = first + i as u64;
                    if abs >= now {
                        break; // only complete lines: the cursor has moved past the marker line
                    }
                    if markers.is_end(l) {
                        return Some(Ok(abs));
                    }
                    if abs >= base && refuses(l) {
                        return Some(Err(ExecFail::Refused));
                    }
                }
                // Lines that have left the screen do not change any more.
                scan_from = scan_from.max(m.log_total().min(now));
                None
            })
            .await;
        let end = match found {
            None => return Err(ExecFail::Timeout),
            Some(Err(e)) => return Err(e),
            Some(Ok(end)) => end,
        };
        // The start marker is searched from the line where typing began, or from the end marker's line when the
        // screen was cleared in between (then it is gone, as it is from tmux's history after `clear`).
        let (mut lines, first) = self.with_model(|m| m.lines_from(base.min(end)));
        lines.truncate((end + 1).saturating_sub(first) as usize);
        let parsed = match extract(&lines, &markers) {
            Ok(p) => p,
            Err(ProtoError::NoBegin) => return Err(ExecFail::Proto("the start marker did not arrive.".into())),
            Err(ProtoError::NoEnd) => return Err(ExecFail::Proto("the end marker disappeared.".into())),
        };
        // Give the shell a moment to draw its prompt, so the next call does not refuse a prompt in progress.
        self.wait_model(self.cfg.prompt_wait, |m| self.is_free(m).then_some(())).await;
        Ok(parsed)
    }

    /// Port of `read_meta_or_die`'s failure branches: what a failed exchange means for the terminal.
    fn exec_error(&self, f: ExecFail, what: &str) -> TermError {
        match f {
            ExecFail::TurnOver => TermError::TurnOver,
            ExecFail::Timeout | ExecFail::Refused => {
                self.mark_dirty("timeout: the command did not return to the prompt");
                TermError::Timeout { what: what.to_string(), blocked: true }
            }
            ExecFail::Proto(reason) => {
                self.mark_dirty("broken marker protocol: unknown content in the input buffer");
                TermError::Protocol { reason }
            }
            // `*)` of read_meta_or_die: no status (the session disappeared during the command), code 8.
            ExecFail::Gone(reason) => TermError::Protocol { reason: format!("no result: the terminal ended during the command ({reason}).") },
        }
    }

    /// The checks of every exchange, then the exchange.
    pub(crate) async fn exec_checked(&self, lock: &Locked<'_>, cmd: &str, timeout: Duration) -> Result<Parsed, TermError> {
        self.require_live().await?;
        self.require_clean()?;
        self.require_free_prompt().await?;
        let p = self
            .pane_exec(lock, cmd, timeout)
            .await
            .map_err(|f| self.exec_error(f, &format!("the command did not return to the prompt within {} s.", timeout.as_secs())))?;
        Ok(p)
    }

    // ---- the shell

    async fn current_shell_key(&self) -> Result<String, TermError> {
        let t = self.client.get(&self.address).await.map_err(|e| TermError::TerminalGone { reason: e.to_string() })?;
        if !t.is_live() {
            return Err(TermError::TerminalGone { reason: t.reason.unwrap_or_else(|| "finished".into()) });
        }
        Ok(shell_key(&t.address, t.created_ms, t.pid))
    }

    /// Port of `require_shell` with `detect_shell` and `silence_history`. Returns notes for the agent.
    pub(crate) async fn require_shell(&self, lock: &Locked<'_>) -> Result<Vec<String>, TermError> {
        let key = self.current_shell_key().await?;
        let mut notes = Vec::new();
        if self.at_csh_prompt().is_none() && self.state.lock().unwrap().has_shell(&key) {
            return Ok(notes);
        }
        self.require_live().await?;
        self.require_clean()?;
        self.require_free_prompt().await?;
        // Back at the outer csh, after `exit` in the shell inside it.
        notes.extend(self.enter_from_csh(lock).await?);
        let shown = self.with_model(|m| m.waiting_line());
        let mut answered = self.pane_exec_or(lock, PROBE, self.cfg.probe_timeout, proof::csh_refuses).await;
        if matches!(answered, Err(ExecFail::Refused)) {
            if let Some(more) = self.after_csh_refusal(lock).await? {
                notes.extend(more);
                answered = self.pane_exec(lock, PROBE, self.cfg.probe_timeout).await;
            }
        }
        let parsed = match answered {
            Ok(p) => p,
            Err(ExecFail::Gone(r)) => return Err(TermError::TerminalGone { reason: r }),
            Err(ExecFail::TurnOver) => return Err(TermError::TurnOver),
            Err(_) => {
                self.mark_dirty("shell detection failed: probably fish/csh/tcsh");
                return Err(TermError::UnsupportedShell);
            }
        };
        {
            let mut told = parsed.output.lines().skip(1);
            self.learn(shown, told.next().unwrap_or_default(), told.next().unwrap_or_default());
            self.keep_forms_of(&parsed.identity, false);
        }
        let info = ShellInfo { kind: ShellKind::from_marker(&parsed.shell), version: parse_version(&parsed.output) };
        notes.push(format!("Shell of the session: {} {}", info.kind.name(), info.version));
        self.cfg.observer.event(&SessionEvent::Shell { message: &format!("detected: {} {}", info.kind.name(), info.version) });
        let kind = info.kind.clone();
        self.state.lock().unwrap().shell = Some((key, info));
        if kind.has_histfile() {
            match self.pane_exec(lock, SILENCE_HISTORY, self.cfg.probe_timeout).await {
                Ok(_) => self.cfg.observer.event(&SessionEvent::Shell { message: "silenced the session history (unset HISTFILE)" }),
                Err(f) => {
                    notes.push("NOTE: could not silence the session history (unset HISTFILE); skipping.".into());
                    return Err(self.exec_error(f, "unset HISTFILE did not return to the prompt."));
                }
            }
        }
        Ok(notes)
    }

    /// Port of `note_shell_change`: did the same shell run the command as the one detected at the start?
    fn note_shell_change(&self, now: &str) -> Option<String> {
        if now.is_empty() {
            return None;
        }
        let kind = ShellKind::from_marker(now);
        let mut st = self.state.lock().unwrap();
        let (key, prev) = match &st.shell {
            Some((k, i)) => (k.clone(), Some(i.kind.clone())),
            None => (String::new(), None),
        };
        if prev.as_ref() == Some(&kind) {
            return None;
        }
        st.shell = Some((key, ShellInfo { kind: kind.clone(), version: "-".into() }));
        drop(st);
        let prev = prev?;
        let msg = format!("NOTE: the shell changed during the session: {} -> {} (sudo -i / su / ssh hop?).", prev.name(), kind.name());
        self.cfg.observer.event(&SessionEvent::Shell { message: &msg });
        Some(msg)
    }

    /// The shell of this terminal, detecting it first if needed (as before the first command).
    pub async fn shell(&self) -> Result<ShellInfo, TermError> {
        let lock = self.lock().await?;
        self.require_live().await?;
        self.require_shell(&lock).await?;
        Ok(self.state.lock().unwrap().shell.as_ref().map(|(_, i)| i.clone()).expect("detected"))
    }

    /// The cached detection, without probing.
    pub fn cached_shell(&self) -> Option<ShellInfo> {
        self.state.lock().unwrap().shell.as_ref().map(|(_, i)| i.clone())
    }

    // ---- hooks for the layer above (added in 1.6b for `su` in `partnerit-ssh`)

    /// Exclusive use of the terminal for a sequence the layer above types itself (the `su` password exchange of
    /// `cmd_su`, which the original ran under the panel's `flock`): holds the lock every typing operation of this
    /// session takes, so no `run`, job command or probe interleaves with it, and holds back `keys` and `send_raw`
    /// ([`TermSession::hold_input`]).
    ///
    /// Deliberate difference from the original (job-hhrb): there `keys` and `send-raw` stayed usable during the
    /// exchange, so an agent's parallel call could end the program that asks for the password and put another prompt in
    /// its place before the person had answered.
    pub async fn exclusive(&self) -> Result<Exclusive<'_>, TermError> {
        let lock = self.lock().await?;
        Ok(Exclusive { hold: self.hold_input(), lock })
    }

    /// Refuses `keys` and `send_raw` of every caller while the returned value lives (a credential is about to be
    /// typed). It waits for nothing: an input that was being typed is out when this returns, and later ones are refused
    /// before a byte is sent, because the check and the send are one step.
    ///
    /// An exchange takes it before its first own command, not only with [`TermSession::exclusive`]: whatever `keys` or
    /// `send_raw` typed earlier reaches the terminal before that command, so when the command's markers come back, a
    /// shell has read all of it and no earlier input is still on its way to the prompt that asks for the credential.
    ///
    /// Not held back: the person, whose input does not go through this session (the window writes to the terminal
    /// itself), and the holder's own bytes ([`Exclusive::send`]). An ordinary command that hangs does not hold the
    /// input either, so `keys` and `send_raw` stay the rescue tools there.
    pub fn hold_input(&self) -> InputHold<'_> {
        self.input().held += 1;
        InputHold(self)
    }

    /// The current turn, for [`TermSession::in_turn`].
    pub fn turn(&self) -> u64 {
        self.input().turn
    }

    /// The terminal goes to somebody else (the person paused the agents or took the session back): every call that began
    /// before types nothing more. An input that was being typed is out when this returns.
    pub fn end_turn(&self) {
        self.input().turn += 1;
    }

    /// Runs `call`, which began in `turn`: what it would type after the turn's end is refused with [`TermError::TurnOver`],
    /// in one step with the typing. The checks of the layer above come before the waits (for the lock, a free prompt, a
    /// background job), and the person may take the terminal during any of them.
    ///
    /// Deliberate difference from the original, where the person's pause was only a request to the agents.
    pub async fn in_turn<T>(&self, turn: u64, call: impl Future<Output = T>) -> T {
        TURN.scope(turn, call).await
    }

    fn refuse_turn_over(&self, gate: &InputGate) -> Result<(), TermError> {
        if !gate.turn_over() {
            return Ok(());
        }
        self.cfg.observer.event(&SessionEvent::Refused { reason: "the user took the terminal over while the call was waiting" });
        Err(TermError::TurnOver)
    }

    /// [`TermError::TurnOver`] for a sequence the layer above types itself, before its first byte.
    pub fn refuse_after_turn(&self) -> Result<(), TermError> {
        self.refuse_turn_over(&self.input())
    }

    /// Whether `keys` and `send_raw` are refused now.
    pub fn input_held(&self) -> bool {
        self.input().held > 0
    }

    /// The refusal of [`TermSession::hold_input`], for a caller that wants it before its own checks.
    pub fn refuse_if_held(&self) -> Result<(), TermError> {
        self.refuse_held(&self.input())
    }

    fn refuse_held(&self, gate: &InputGate) -> Result<(), TermError> {
        if gate.held == 0 {
            return Ok(());
        }
        self.cfg.observer.event(&SessionEvent::Refused { reason: "the terminal is held for a password the user types" });
        Err(TermError::InputHeld)
    }

    fn input(&self) -> std::sync::MutexGuard<'_, InputGate> {
        self.input.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Forgets the detected shell: the next command detects it again and silences its history. For a new shell in the
    /// same terminal that the shell key cannot see (after `su -` the `ssh` process is the same; `cmd_su` silenced the
    /// new shell's history itself).
    pub fn forget_shell(&self) {
        self.state.lock().unwrap().shell = None;
    }

    /// Waits until `f` gives a value for the screen model, at most `timeout`; `None` when it never did.
    pub async fn wait_screen<T>(&self, timeout: Duration, f: impl FnMut(&ScreenModel) -> Option<T>) -> Option<T> {
        self.wait_model(timeout, f).await
    }

    /// Whether the screen shows a free shell prompt (the negation of `pane_awaiting_input` on a live screen).
    pub fn is_free_now(&self, m: &ScreenModel) -> bool {
        self.is_free(m)
    }

    // ---- commands

    /// Port of `cmd_run`: refuses unless the terminal is at a free prompt and clean, then types `cmd` with the
    /// marker protocol and returns its output and exit code.
    pub async fn run(&self, cmd: &str, opts: RunOptions) -> Result<RunOutput, TermError> {
        if cmd.trim().is_empty() {
            return Err(TermError::Usage("`command` is empty: run needs a command to type into the terminal. Nothing was sent. Give the command line.".into()));
        }
        refuse_control_characters(cmd)?;
        self.check_send(SendKind::Run, cmd, opts.force)?;
        let lock = self.lock().await?;
        self.require_live().await?;
        self.require_clean()?;
        self.require_free_prompt().await?;
        let mut notes = self.require_shell(&lock).await?;
        self.refuse_after_turn()?;
        self.cfg.observer.event(&SessionEvent::Sent { kind: SendKind::Run, text: cmd, line: None, typed: None });
        let p = self.exec_checked(&lock, cmd, opts.timeout.unwrap_or(self.cfg.default_timeout)).await?;
        let changed = self.note_shell_change(&p.shell);
        self.keep_forms_of(&p.identity, changed.is_some());
        notes.extend(changed);
        self.cfg.observer.event(&SessionEvent::Result { exit_code: p.exit_code, lines: p.lines });
        Ok(RunOutput { output: p.output, lines: p.lines, exit_code: p.exit_code, shell: ShellKind::from_marker(&p.shell), identity: p.identity, notes })
    }

    /// An internal exchange with the session's checks, shell detection and shell-change notes (job templates).
    pub(crate) async fn exec_internal(&self, lock: &Locked<'_>, cmd: &str) -> Result<Parsed, TermError> {
        self.require_shell(lock).await?;
        let p = self.exec_checked(lock, cmd, self.cfg.job_timeout).await?;
        let changed = self.note_shell_change(&p.shell);
        self.keep_forms_of(&p.identity, changed.is_some());
        Ok(p)
    }

    /// Port of `screen_tail` (`cmd_capture`): the last `n` lines of the terminal, only those after `baseline` when
    /// one is given (the lease's baseline line in the original). Nothing is typed.
    ///
    /// Difference: trailing blank lines are dropped also without a baseline (the original printed the bottom of
    /// the screen as it was, blank rows included). For a session the person opened, the fallbacks that return lines
    /// from before the baseline are replaced (see `person_tail`).
    pub fn capture(&self, n: usize, baseline: Option<Baseline>) -> Result<String, TermError> {
        self.with_model(|m| match m.status() {
            ModelStatus::Closed(r) => Err(TermError::TerminalGone { reason: r.clone() }),
            ModelStatus::Unknown => Err(TermError::ScreenUnknown),
            ModelStatus::Live => Ok(screen_tail(m, n, baseline, self.is_person_origin())),
        })
    }

    /// The screen as it is shown ([`crate::view`]), with `lead` lines of the history above it for the search for secrets. The
    /// rows that `baseline` does not let the reader have are marked [`crate::ScreenRow::hidden`], and nothing in them is
    /// highlighted.
    ///
    /// On the main screen those are the rows of earlier lines. A full-screen program's page has no line numbers: it is shown whole,
    /// also when it was there at the baseline, because it is what runs now; but not in a session with a person's earlier
    /// screen (see `person_tail`), where a page from before the baseline is the person's.
    pub fn view(&self, lead: usize, baseline: Option<Baseline>) -> Result<ScreenView, TermError> {
        self.view_for(lead, baseline, self.is_person_origin())
    }

    /// [`TermSession::view`] for a reader who must get nothing from before `baseline`, whoever drew it: a full-screen program's page
    /// that was there then is hidden as a whole.
    pub fn view_since(&self, lead: usize, baseline: Baseline) -> Result<ScreenView, TermError> {
        self.view_for(lead, Some(baseline), true)
    }

    fn view_for(&self, lead: usize, baseline: Option<Baseline>, person: bool) -> Result<ScreenView, TermError> {
        self.with_model(|m| {
            match m.status() {
                ModelStatus::Closed(r) => return Err(TermError::TerminalGone { reason: r.clone() }),
                ModelStatus::Unknown => return Err(TermError::ScreenUnknown),
                ModelStatus::Live => {}
            }
            let mut v = m.view(lead);
            let same = baseline.filter(|b| b.generation == m.generation());
            let from = if m.full_screen() && !person {
                0
            } else if m.alternate_screen() {
                // Its rows have no line numbers: all of the page or nothing.
                if later_alternate(m, same) { 0 } else { u64::MAX }
            } else if m.full_screen() && m.page_is_clean(0) {
                if same.is_none_or(|b| b.page == m.page()) { u64::MAX } else { 0 }
            } else {
                match (same, baseline) {
                    (Some(b), _) => b.line,
                    (None, Some(_)) if person => m.first_line_after_repaint().unwrap_or(u64::MAX),
                    (None, None) if person => u64::MAX,
                    _ => 0,
                }
            };
            for r in &mut v.screen {
                r.hidden = r.line < from;
            }
            let rows = &v.screen;
            v.highlights.retain(|h| !rows[usize::from(h.row) - 1].hidden);
            Ok(v)
        })
    }

    async fn after_input(&self, before: &Snapshot, wait: Duration, n: usize, baseline: Option<Baseline>) -> InputOutput {
        // Until the screen has changed from what it showed before the input and shows a free prompt, at most `wait`
        // (the original slept that long). Not "until any byte arrives": late bytes of the previous prompt (a redraw, a
        // mode switch) would end the wait on the old screen, before the input's echo (job-8vg.33).
        self.wait_model(wait, |m| (before.differs(m) && self.is_free(m)).then_some(())).await;
        if let Some(e) = &mut self.input().edit {
            e.shown |= self.with_model(|m| e.before.differs(m));
        }
        let (alternate_screen, screen) = self.with_model(|m| {
            self.settle_pending_raw(m);
            (m.alternate_screen(), screen_tail(m, n, baseline, self.is_person_origin()))
        });
        InputOutput { alternate_screen, screen, dirty: self.clear_dirty_if_clean() }
    }

    /// Waits until the terminal has shown the whole reaction to what earlier calls typed, as far as that can be told: the
    /// screen has not changed for [`LINE_QUIET`]. A shell draws a line in pieces (after `Home` and a letter first the
    /// cursor moves, then the letter comes), so a line read at the first change may lack what Enter would run. Returns at
    /// once when nothing is on the line and the last input is older than [`LINE_SETTLE`]. For a caller that reads
    /// [`TermSession::typed_keys`] before the call; `keys` and `send_raw` wait themselves.
    pub async fn settle_line(&self) {
        {
            let gate = self.input();
            if gate.line.is_empty() && gate.typed_at.is_none_or(|t| t.elapsed() >= LINE_SETTLE) {
                return;
            }
        }
        let mut rx = self.shared.changed.subscribe();
        let deadline = tokio::time::Instant::now() + LINE_SETTLE;
        while tokio::time::Instant::now() < deadline {
            if !matches!(tokio::time::timeout(LINE_QUIET, rx.changed()).await, Ok(Ok(()))) {
                return;
            }
        }
    }

    /// What [`TermSession::keys`] would type now, as the terminal receives it: for checks before the call.
    pub fn typed_keys<S: AsRef<str>>(&self, names: &[S]) -> TypedInput {
        self.reading(&self.line_gate(), |m| Input::keys(names, m.application_cursor())).0
    }

    /// What [`TermSession::send_raw`] would type now; see [`TermSession::typed_keys`].
    pub fn typed_raw(&self, text: &str) -> TypedInput {
        self.reading(&self.line_gate(), |_| Input::raw(text)).0
    }

    /// The person typed into the terminal, which this session does not see: the line there may hold their text, so the
    /// next line end of `keys` or `send_raw` is judged on the screen.
    pub fn line_changed_by_person(&self) {
        let mut gate = self.input();
        gate.line.unknown = true;
        gate.prompt = None;
        gate.edit = Some(self.with_model(|m| LineEdit { before: Snapshot::of(m), shown: true, generation: m.generation(), line: m.line_now(), echoes: Vec::new() }));
    }

    /// The input gate, with what the screen says now about the line before the next input.
    fn line_gate(&self) -> std::sync::MutexGuard<'_, InputGate> {
        let mut gate = self.input();
        self.with_model(|m| {
            let shown = self.prompt_shown(m);
            let (before, after) = m.cursor_line();
            if gate.line.is_empty() {
                // zsh brings a line back that `push-line` put aside: nobody typed it at this prompt.
                let brought_back = shown.is_none() && !m.full_screen() && gate.last_prompt.as_ref().is_some_and(|p| !p.is_empty() && before.strip_prefix(p.as_str()).is_some_and(|rest| !(rest.to_string() + &after).trim().is_empty()));
                if brought_back {
                    gate.line.unknown = true;
                    gate.edit = Some(LineEdit { before: Snapshot::of(m), shown: true, generation: m.generation(), line: m.line_now(), echoes: Vec::new() });
                }
                gate.prompt = shown;
                if gate.prompt.is_some() {
                    gate.last_prompt = gate.prompt.clone();
                }
            } else if m.full_screen() {
                // A program inside took what was typed (`q`), and its shell shows a prompt again. A sign alone may be text, and so
                // may what ends with the typed text (`…$ ls #`).
                let of_a_shell = |p: &String| !gate.line.unknown && !gate.line.ends(p) && p.trim().chars().count() > 1 && !gate.prompt.as_ref().is_some_and(|old| p.starts_with(old.as_str()));
                if let Some(p) = shown.filter(of_a_shell) {
                    gate.prompt = Some(p);
                }
            }
        });
        gate
    }

    fn reading(&self, gate: &InputGate, input: impl FnOnce(&ScreenModel) -> Input) -> (TypedInput, TypedLine, Vec<String>, Snapshot) {
        self.with_model(|m| {
            let input = input(m);
            let (mut typed, left) = read(&gate.line, &input, &self.line_on_screen(m, gate));
            typed.unseen = gate.unseen.as_ref().is_some_and(|u| u.waits(m));
            (typed, left, input.echoes(), Snapshot::of(m))
        })
    }

    /// The prompt on the screen, when the cursor stands at one and nothing is right of it: of the shell, or of a shell inside
    /// a full-screen program (tmux on the server).
    fn prompt_shown(&self, m: &ScreenModel) -> Option<String> {
        if m.full_screen() {
            let (before, after) = m.cursor_line();
            return Some(before).filter(|b| after.trim().is_empty() && ends_like_a_prompt(b));
        }
        self.is_free(m).then(|| m.prompt_line().trim_end().to_string())
    }

    /// The line the cursor is on, as far as the screen can tell it.
    fn line_on_screen(&self, m: &ScreenModel, gate: &InputGate) -> OnScreen {
        let (before, after) = m.cursor_line();
        let prompt = self.prompt_shown(m);
        if m.full_screen() && !ends_like_a_prompt(&before) && !gate.prompt.as_ref().is_some_and(|p| before.starts_with(p.as_str())) {
            return OnScreen::Program { before, after };
        }
        let Some(e) = &gate.edit else { return OnScreen::NotShown };
        // A program that reads no line editor's keys echoes them in caret form: a shell will read them later, and what they
        // do then is not on the screen yet.
        let unread = e.echoes.iter().any(|c| before.contains(c.as_str()) || after.contains(c.as_str()));
        if !m.is_live() || m.generation() != e.generation || !(e.shown || e.before.differs(m)) || unread {
            return OnScreen::NotShown;
        }
        // The same prompt as before the typing began. A line only shaped like a prompt (`rm -rf x #`) is judged as text.
        // The cursor stands right of it, and no row above belongs to the same line.
        if prompt.as_ref().is_some_and(|p| Some(p) == gate.prompt.as_ref() && before.trim_end().ends_with(p.trim_end())) && !gate.line.several_rows {
            return OnScreen::Empty;
        }
        let from = e.line.min(m.line_now());
        let above = m.lines_from(from).0;
        if from < m.oldest_line() || above.len() > MAX_EDITED_LINES + usize::from(m.size().1) {
            return OnScreen::NotShown;
        }
        let above = above.into_iter().take((m.line_now() - from) as usize).collect();
        OnScreen::Line { above, before, after }
    }

    /// Checks and types one input of `keys` or `send-raw`, in one step: what the pre-send check judges is what the
    /// terminal receives, after whatever another call typed before it. Returns the screen before the input.
    fn type_input(&self, kind: SendKind, input: impl FnOnce(&ScreenModel) -> Input) -> Result<Snapshot, TermError> {
        let mut gate = self.line_gate();
        self.refuse_held(&gate)?;
        self.refuse_turn_over(&gate)?;
        let (typed, left, echoes, before) = self.reading(&gate, input);
        self.refuse_unknown(&typed)?;
        self.check_request(&SendRequest { kind, text: typed.shown(), typed: Some(&typed), force: false })?;
        self.cfg.observer.event(&SessionEvent::Sent { kind, text: typed.shown(), line: typed.continued().as_deref(), typed: Some(&typed) });
        if kind == SendKind::Raw {
            self.state.lock().unwrap().pending_raw = Some(before.clone());
        }
        let highlights = self.with_model(|m| m.highlights().0);
        self.attached.send_input(&typed.bytes).map_err(|e| TermError::TerminalGone { reason: e.to_string() })?;
        let at = tokio::time::Instant::now();
        gate.typed_at = Some(at);
        gate.unseen = Some(Unseen { before: before.clone(), highlights, at, several: typed.unseen });
        gate.line = left;
        if !gate.line.unknown {
            gate.edit = None;
        } else if !echoes.is_empty() || gate.edit.is_none() {
            let (generation, line) = self.with_model(|m| (m.generation(), m.line_now()));
            let (old_line, mut all) = match gate.edit.take() {
                Some(e) => (e.line, e.echoes),
                None => (line, Vec::new()),
            };
            all.extend(echoes);
            all.sort();
            all.dedup();
            gate.edit = Some(LineEdit { before: before.clone(), shown: false, generation, line: line.min(old_line), echoes: all });
        }
        Ok(before)
    }

    /// The refusal of a line end whose line is not known ([`crate::typed`]).
    pub fn refuse_unknown(&self, typed: &TypedInput) -> Result<(), TermError> {
        let Some(why) = typed.unknown() else { return Ok(()) };
        self.cfg.observer.event(&SessionEvent::Refused { reason: "Enter on a line that editing keys changed and the application has not seen" });
        Err(TermError::LineUnknown { why })
    }

    /// Port of `cmd_keys`: named keys (`C-c`, `q`, `Enter`, ...), then the screen. The rescue tool: it does not
    /// check the prompt and does not take the lock, and it lifts the dirty mark once the terminal is back at a
    /// shell prompt. Refused while a credential is being typed ([`TermSession::hold_input`]).
    pub async fn keys<S: AsRef<str>>(&self, names: &[S], baseline: Option<Baseline>) -> Result<InputOutput, TermError> {
        if names.is_empty() {
            return Err(TermError::Usage("`keys` is empty: at least one key is needed (for example C-c, q, Enter). Nothing was sent. Give the keys to press.".into()));
        }
        if names.len() > MAX_KEYS {
            return Err(TermError::Usage(too_many_keys(names.len())));
        }
        self.require_live().await?;
        self.settle_line().await;
        let before = self.type_input(SendKind::Keys, |m| Input::keys(names, m.application_cursor()))?;
        Ok(self.after_input(&before, self.cfg.keys_wait, 15, baseline).await)
    }

    /// Port of `cmd_send_raw`: `text` and Enter without markers, deliberately without the free-prompt check: it
    /// answers prompts (`y`, `yes`). Never for credentials: those the user types.
    ///
    /// It returns once the screen has changed and shows a free prompt, or after [`SessionConfig::raw_wait`] (the
    /// original slept 0.8 s and returned the screen as it was). It does not wait longer for the echo: input that
    /// shows nothing (a key a program ignores) would make every call wait for nothing, and the returned screen is only
    /// a view. What must not race is the next command, so the screen before the input is remembered and
    /// [`TermSession::run`] (every exchange) waits for the terminal to show a reaction before it trusts a free prompt
    /// (job-8vg.33). `keys` is not remembered that way: `C-u` at an empty prompt changes nothing on the screen and is
    /// the documented way to lift the dirty mark before the next command.
    pub async fn send_raw(&self, text: &str, baseline: Option<Baseline>) -> Result<InputOutput, TermError> {
        self.require_live().await?;
        self.settle_line().await;
        let before = self.type_input(SendKind::Raw, |_| Input::raw(text))?;
        Ok(self.after_input(&before, self.cfg.raw_wait, 20, baseline).await)
    }
}

#[path = "proof.rs"]
mod proof;
pub use proof::{Proof, PLAIN_SHELL};

/// The text left of the cursor on a full-screen program's line, when a shell runs in it.
fn ends_like_a_prompt(before: &str) -> bool {
    static PROMPT_END: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"[#$%>\x{276f}\x{bb}]\s+$").expect("prompt end"));
    PROMPT_END.is_match(before)
}

/// `run` types its command into the shell's line editor, where a control character is a key: Backspace and `C-u` take back what
/// stands before them, Tab completes. What runs would not be the text that was judged and approved, so it is refused.
/// Deliberate difference from the original, which typed them.
pub fn refuse_control_characters(cmd: &str) -> Result<(), TermError> {
    let Some(c) = cmd.chars().find(|c| c.is_control() && *c != '\n') else { return Ok(()) };
    Err(TermError::Usage(format!(
        "`command` holds the control character U+{:04X}{}. The command is typed into the shell like keys, so that character would change the line instead of being part of it. Nothing was sent. Write it as an escape (for example printf '\\t', or $'\\t' in bash), use spaces, or start the command with tmux_ssh_start, which sends it as it is.",
        c as u32,
        if c == '\t' { " (a tab)" } else { "" }
    )))
}

fn is_blank(l: &str) -> bool {
    l.trim().is_empty()
}

fn tail(lines: &[String], n: usize) -> String {
    let end = lines.iter().rposition(|l| !is_blank(l)).map(|i| i + 1).unwrap_or(0);
    let start = end.saturating_sub(n);
    lines[start..end].iter().map(|l| format!("{l}\n")).collect()
}

/// Whether nothing on the alternate screen is from before the baseline, which is `None` when none applies.
fn later_alternate(m: &ScreenModel, same: Option<Baseline>) -> bool {
    same.is_some_and(|b| m.page_is_clean(b.alternate_pages))
}

/// What a read of a person session shows in place of the lines it may not show.
const PERSON_EARLIER: &str = "(the earlier screen belongs to the person; omitted)\n";

fn screen_tail(m: &ScreenModel, n: usize, baseline: Option<Baseline>, person: bool) -> String {
    if person {
        return person_tail(m, n, baseline);
    }
    match baseline {
        Some(b) if b.generation == m.generation() && b.line >= m.oldest_line() => {
            let (lines, _) = m.lines_from(b.line);
            let kept = lines.iter().rposition(|l| !is_blank(l)).map(|i| i + 1).unwrap_or(0);
            let mut out = String::new();
            if kept < n && b.line > 0 {
                out.push_str("(earlier lines of the terminal predate the baseline; omitted)\n");
            }
            out.push_str(&tail(&lines, n));
            out
        }
        Some(b) if b.generation == m.generation() => {
            let (lines, _) = m.lines_from(m.log_total().saturating_sub(n as u64));
            format!("(note: the terminal history reached its limit; some lines may predate the baseline)\n{}", tail(&lines, n))
        }
        // Another generation: the screen was repainted since the baseline, so only the current screen is known
        // to be later (the original's "history cleared" case).
        Some(_) => tail(&m.visible_lines(), n),
        None => {
            let (lines, _) = m.lines_from(m.log_total().saturating_sub(n as u64));
            tail(&lines, n)
        }
    }
}

/// `screen_tail` for a session the person opened (design job-w646.1, 7.5): never a line from before the baseline.
///
/// Deliberate difference from the original's fallbacks (job-w646.2), which return lines that may predate the
/// baseline; on a person session those are the person's screen:
/// - the history limit was reached: line numbers are absolute within a generation and the log drops its oldest lines
///   first, so every line still kept is later than a baseline older than the log; they are shown, from the baseline
///   on, as in the ordinary case;
/// - the screen was repainted since the baseline (another generation): only the lines written after that repaint are
///   known to be later ([`ScreenModel::first_line_after_repaint`]); when the stream lagged and was not repainted yet,
///   nothing is;
/// - no baseline (the reader never got the session): nothing.
///
/// What is left out is replaced by one line saying the earlier screen belongs to the person.
fn person_tail(m: &ScreenModel, n: usize, baseline: Option<Baseline>) -> String {
    if m.alternate_screen() && !later_alternate(m, baseline.filter(|b| b.generation == m.generation())) {
        return PERSON_EARLIER.to_string();
    }
    let from = match baseline {
        _ if m.alternate_screen() => Some(m.log_total()),
        Some(b) if b.generation == m.generation() => Some(b.line),
        Some(_) => m.first_line_after_repaint(),
        None => None,
    };
    let Some(from) = from else { return PERSON_EARLIER.to_string() };
    let (lines, _) = m.lines_from(from);
    let kept = lines.iter().rposition(|l| !is_blank(l)).map(|i| i + 1).unwrap_or(0);
    let mut out = String::new();
    if kept < n && from > 0 {
        out.push_str(PERSON_EARLIER);
    }
    out.push_str(&tail(&lines, n));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_tail_with_and_without_baseline() {
        let mut m = ScreenModel::new(20, 4, ScreenOptions::default());
        m.repaint(b"old1\r\nold2\r\n$ ");
        let b = Baseline::now(&m);
        m.feed(b"run\r\nout1\r\nout2\r\n$ ");
        assert_eq!(screen_tail(&m, 30, Some(b), false), "(earlier lines of the terminal predate the baseline; omitted)\n$ run\nout1\nout2\n$ \n");
        assert_eq!(screen_tail(&m, 2, Some(b), false), "out2\n$ \n");
        assert_eq!(screen_tail(&m, 30, None, false), "old1\nold2\n$ run\nout1\nout2\n$ \n");
        // A repaint since the baseline: only the screen.
        let old = Baseline { generation: m.generation() - 1, line: 0, page: None, alternate_pages: 0 };
        assert_eq!(screen_tail(&m, 30, Some(old), false), "$ run\nout1\nout2\n$ \n");
    }

    #[test]
    fn a_person_session_shows_nothing_from_before_the_baseline() {
        let mut m = ScreenModel::new(20, 4, ScreenOptions::default());
        m.repaint(b"secret1\r\nsecret2\r\n$ ");
        let b = Baseline::now(&m);
        m.feed(b"run\r\nout1\r\n$ ");
        // The ordinary case: as for an agent session, with the person's note.
        assert_eq!(screen_tail(&m, 30, Some(b), true), "(the earlier screen belongs to the person; omitted)\n$ run\nout1\n$ \n");
        assert_eq!(screen_tail(&m, 2, Some(b), true), "out1\n$ \n");
        // No baseline: nothing of the screen (an agent session shows the tail).
        assert_eq!(screen_tail(&m, 30, None, true), "(the earlier screen belongs to the person; omitted)\n");
        assert!(screen_tail(&m, 30, None, false).contains("secret1"));
    }

    #[test]
    fn a_page_from_before_the_baseline_is_not_read_when_it_is_shown_again() {
        let mut m = ScreenModel::new(20, 4, ScreenOptions::default());
        m.repaint(b"$ less\r\n");
        m.feed(b"\x1b[?1049h\x1b[Hsecret1\r\nsecret2\r\nsecret3");
        let mut b = Baseline::now(&m);
        b.line = m.forget_before(b.line);
        for more in [b"".as_slice(), b"\x1b[?1049l$ ", b"\x1b[?47h"] {
            m.feed(more);
            assert!(!person_tail(&m, 30, Some(b)).contains("secret"), "{more:?}");
        }
        m.feed(b"\x1b[?47l\x1b[?1049h\x1b[2;1Hmine");
        assert!(person_tail(&m, 30, Some(b)).contains("mine"));
    }

    #[test]
    fn a_person_session_after_the_history_limit_shows_only_later_lines() {
        let mut m = ScreenModel::new(20, 3, ScreenOptions { log_max_lines: 3, log_max_bytes: 1 << 20 });
        m.repaint(b"secret1\r\nsecret2\r\n$ ");
        let b = Baseline::now(&m);
        for i in 0..10 {
            m.feed(format!("out{i}\r\n").as_bytes());
        }
        m.feed(b"$ ");
        assert!(b.line < m.oldest_line(), "the baseline fell out of the log");
        let agent = screen_tail(&m, 30, Some(b), false);
        assert!(agent.starts_with("(note: the terminal history reached its limit"));
        let person = screen_tail(&m, 30, Some(b), true);
        assert!(!person.contains("secret"), "{person}");
        assert!(person.ends_with("out9\n$ \n"), "{person}");
        // Every line shown is numbered after the baseline.
        assert!(m.oldest_line() > b.line);
    }

    #[test]
    fn a_person_session_after_a_repaint_shows_only_what_came_after_it() {
        let mut m = ScreenModel::new(20, 5, ScreenOptions::default());
        m.repaint(b"secret1\r\n$ ");
        let b = Baseline::now(&m);
        m.feed(b"run\r\nout1\r\n$ ");
        // The core repaints (a new subscription): the paint holds the person's earlier screen too.
        m.repaint(b"secret1\r\n$ run\r\nout1\r\n$ ");
        let agent = screen_tail(&m, 30, Some(b), false);
        assert!(agent.contains("secret1"), "the original's fallback shows the whole screen: {agent}");
        assert_eq!(screen_tail(&m, 30, Some(b), true), "(the earlier screen belongs to the person; omitted)\n");
        m.feed(b"ls\r\nfile1\r\n$ ");
        assert_eq!(screen_tail(&m, 30, Some(b), true), "(the earlier screen belongs to the person; omitted)\nfile1\n$ \n");
        // A paint with text below the cursor: only lines past its bottom row are later.
        m.repaint(b"secret1\r\nsecret2\r\nsecret3\x1b[1;1H");
        assert_eq!(m.first_line_after_repaint(), Some(5));
        assert!(!screen_tail(&m, 30, Some(b), true).contains("secret"));
        // The stream lagged and was not repainted yet: nothing is known to be later.
        m.mark_lagged();
        assert_eq!(m.first_line_after_repaint(), None);
        assert_eq!(screen_tail(&m, 30, Some(b), true), "(the earlier screen belongs to the person; omitted)\n");
    }

    #[test]
    fn utc_format() {
        let s = utc_now();
        assert_eq!(s.len(), 20);
        assert!(s.ends_with('Z') && s.as_bytes()[10] == b'T');
    }
}
