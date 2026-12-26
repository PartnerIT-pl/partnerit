//! What the application knows of the PowerShell worker of one session, for the person: its state, the commands it ran and
//! the passwords the person put into it (job-0mrf). The file protocol itself is in [`crate::worker`]. An addition to
//! the original (`rdp.sh`), whose user looked at the worker's own window.
//!
//! # State
//!
//! [`PowerShell::status`] reads the generation's heartbeat once (a local file of this computer), so the sessions panel can
//! ask every second. A worker that ended says so in its last heartbeat ([`State::Ended`]); a killed one only stops, which
//! looks the same as one that hangs ([`State::NotAnswering`]).
//!
//! # Commands
//!
//! Every job is an [`Entry`] in memory: who ran it, the command and the output as the PowerShell log has them (redacted),
//! the end. Each change gets a number, so a reader asks for what changed after the last number it saw
//! ([`PowerShell::page`]). The jobs of the application itself (the approval gate's measurement, the scripts below) are
//! not listed, only shown as what keeps the worker busy. The person's commands are here and nowhere else: not in the log
//! on the drive, which the agents' commands can read, and their files are removed when they end.
//!
//! # Whose turn
//!
//! A job is written under the lock that [`PowerShell::sweep`] takes, after the caller's check of who has control. Whoever
//! changes the control changes it first and sweeps then, so a job of the other side is either refused or taken out of
//! the queue; one that already runs goes on to its end.
//!
//! # Passwords
//!
//! [`PowerShell::set_password`]: the worker makes an RSA key pair and prints the public key, this side encrypts the password
//! with it (OAEP), and the worker decrypts it into a SecureString. The key pair is made for one password and destroyed
//! with it, not kept for the worker's life: what is on the drive cannot be decrypted later or sent again, also not by an
//! agent's command in the same PowerShell, and a worker that never gets a password does not spend a second on a key.
//! OAEP with SHA-1 because the .NET Framework's `RSACryptoServiceProvider` has no other, on every Windows that has PowerShell 5.1; OAEP does not
//! need a collision-free hash.
//!
//! What this protects: the password is in clear text in no file of the drive, no job script, log, audit record, event,
//! error or tool result, and not on the wire beyond the RDP connection's own encryption.
//!
//! What it does not protect against: another program of the same Windows account in the session. It can write the drive,
//! so it can put its own public key in the place of the worker's and read the password (the worker then fails to decrypt
//! the value, unless the program passes it on, and the person is told), and it can read the worker's memory. An administrator of
//! the server can do the same. A SecureString is no protection from the account that owns it either. Nor against the
//! person's own commands: a password that a command wrote to a file or to another program stays there.
//!
//! Before an agent's job runs, the passwords go. Once the person ran a command while one was set, only a new worker is
//! without it: a used PSCredential keeps a copy of its own (`GetNetworkCredential` stores it in the object), and any
//! variable, splatted table or default parameter may refer to such an object. The jobs of the new generation cannot reach the
//! old process. When no command ran, nothing but the variables refers to the SecureStrings:
//! [`PowerShell::forget_passwords`] disposes them and removes the variables, and the PowerShell stays. When the worker does
//! not confirm that, it is replaced as well.

use crate::worker::{self, Beat, Share};
use partnerit_desktop_tools::shield::cut_redacted;
use partnerit_desktop_tools::{code, Fail};
use partnerit_identity::ConversationId;
use partnerit_rdp::Secret;
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// The most commands kept of one session.
pub const MAX_ENTRIES: usize = 200;
/// The most of one command's output that is kept for the view.
pub const MAX_ENTRY_OUTPUT: usize = 64 * 1024;
/// The most of a command's text that is kept for the view.
pub const MAX_ENTRY_COMMAND: usize = 16 * 1024;
/// The most text of all commands together; the oldest go first.
const MAX_KEPT: usize = 4 * 1024 * 1024;
/// The most text of one [`Page`], which travels in one answer of the core.
const MAX_PAGE: usize = 512 * 1024;
/// The most entries of one page, and how many without a wish.
pub const MAX_PAGE_ENTRIES: usize = MAX_ENTRIES;
const PAGE_ENTRIES: usize = 50;
/// The person's commands that wait or run at one time.
pub const MAX_PERSON_JOBS: usize = 20;
/// The key of one password, in bytes of its modulus, and the longest password it takes (OAEP with SHA-1).
const KEY_BYTES: usize = 384;
pub const MAX_PASSWORD_BYTES: usize = KEY_BYTES - 2 * 20 - 2;
/// How long the application's own scripts may take. Making the key is the slow part (about a second).
const OWN_JOB_WAIT: Duration = Duration::from_secs(20);

/// The owners of the jobs that are not an agent's (`<id>.wl`). With a space, which no conversation's identifier has:
/// `tmux_rdp_read` gives an agent only the files of its own jobs.
pub(crate) const PERSON_OWNER: &str = "the person";
const APPLICATION_OWNER: &str = "the application";

const KEY_PS1: &str = include_str!("../resources/key.ps1");
const PASSWORD_PS1: &str = include_str!("../resources/password.ps1");
const CLEAN_PS1: &str = include_str!("../resources/clean.ps1");

/// Who ran a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    Agent(ConversationId),
    /// The window's signed-in user.
    Person(String),
    /// The application itself: the approval gate's measurement, the scripts of a password.
    Application,
}

/// For whom a job runs: with whose control it may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Agents,
    Person,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Command,
    /// A password set in a variable; the command is the variable's name.
    Password,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    Waiting,
    Running,
    Done,
    /// The time limit passed. With `ran` the command may still be running.
    TimedOut,
    /// Taken out of the queue before it started.
    NotRun,
    /// Its PowerShell ended or was replaced while the command ran.
    Unknown,
}

impl EntryState {
    pub fn as_str(self) -> &'static str {
        match self {
            EntryState::Waiting => "waiting",
            EntryState::Running => "running",
            EntryState::Done => "done",
            EntryState::TimedOut => "timed_out",
            EntryState::NotRun => "not_run",
            EntryState::Unknown => "unknown",
        }
    }
}

/// What became of the PowerShell of a command whose end nobody saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lost {
    /// It said that it ended: the command does not go on.
    Ended,
    /// It had stopped answering when a new one took its place: killed, or only slow and then it still finishes the command.
    Silent,
    /// A new one took its place while it worked: it finishes the command.
    Replaced,
}

/// One command of the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its place in the session, from 1.
    pub number: u64,
    /// The number of its last change ([`PowerShell::page`]).
    pub changed: u64,
    pub job: String,
    pub by: By,
    /// The tool and the label of another layer's command (the knowledge base's collectors).
    pub label: Option<(String, String)>,
    pub kind: Kind,
    /// As the PowerShell log has it: secrets replaced.
    pub command: String,
    pub command_cut: bool,
    pub state: EntryState,
    /// The worker took it.
    pub ran: bool,
    pub at_ms: u64,
    pub started_ms: Option<u64>,
    pub ended_ms: Option<u64>,
    pub exit_code: Option<i32>,
    /// As the PowerShell log has it: secrets replaced. `None` before the end and when the worker wrote none.
    pub output: Option<String>,
    /// The size of the whole output when `output` is a part of it.
    pub output_cut_from: Option<u64>,
    side: Side,
    listed: bool,
    /// With [`EntryState::Unknown`]: what became of its PowerShell.
    lost: Lost,
}

impl Entry {
    fn open(&self) -> bool {
        matches!(self.state, EntryState::Waiting | EntryState::Running)
    }

    fn size(&self) -> usize {
        self.command.len() + self.output.as_ref().map_or(0, String::len)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The application was told not to use a worker.
    Disabled,
    NotStarted,
    Starting,
    Idle,
    Busy,
    /// It ended: stopped, or its window was closed.
    Ended,
    /// Its heartbeat stopped: it hangs, was killed, or the drive does not answer.
    NotAnswering,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Disabled => "disabled",
            State::NotStarted => "not_started",
            State::Starting => "starting",
            State::Idle => "idle",
            State::Busy => "busy",
            State::Ended => "ended",
            State::NotAnswering => "not_answering",
        }
    }
}

/// What keeps the worker busy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Busy {
    pub job: String,
    pub since_ms: u64,
    /// `None` when the application knows no such job.
    pub by: Option<By>,
    pub label: Option<(String, String)>,
    pub command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// Since when, as this side noticed it.
    pub since_ms: u64,
    /// `ended`: `stopped` (asked to) or `closed`; `not_started`: `no_drive` (the server refused the drive),
    /// `not_entered` (its line was never entered, so nothing ran: [`worker::WorkerState::NotEntered`]) or
    /// `no_heartbeat` (it was started and did not report).
    pub reason: Option<&'static str>,
    pub busy: Option<Busy>,
}

/// The commands of [`PowerShell::page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub entries: Vec<Entry>,
    /// What to pass as `after` next.
    pub next: u64,
    /// There are more changes than this page took: ask again with `next`.
    pub more: bool,
    /// Entries older than the oldest of a first page: more are kept than were asked for, or the oldest are gone.
    pub earlier: bool,
}

/// A job to submit.
pub(crate) struct Job<'a> {
    pub id: &'a str,
    pub by: By,
    pub side: Side,
    pub label: Option<(&'a str, &'a str)>,
    pub kind: Kind,
    /// The command as the log will have it.
    pub shown: &'a str,
    pub listed: bool,
}

impl<'a> Job<'a> {
    fn own(id: &'a str, side: Side, shown: &'a str) -> Job<'a> {
        Job { id, by: By::Application, side, label: None, kind: Kind::Command, shown, listed: false }
    }
}

/// The caller's check of who has control, made under the lock.
pub(crate) type Check<'a> = &'a (dyn Fn() -> Result<(), Fail> + Send + Sync);

#[derive(Default)]
struct Inner {
    generation: Option<String>,
    starting: bool,
    /// The line of this generation was not entered: the session's picture did not show what the start needs.
    not_entered: bool,
    stopped: bool,
    /// When a fresh heartbeat of this generation was last read.
    seen: Option<Instant>,
    state: Option<(State, u64)>,
    busy: Option<(String, u64)>,
    entries: VecDeque<Entry>,
    /// Entries that were dropped to keep the list bounded.
    dropped: bool,
    number: u64,
    changed: u64,
    /// The variables in which this generation's worker may have a password.
    passwords: BTreeSet<String>,
    /// The person ran a command while one of them was set: what refers to it now is not known.
    passwords_used: bool,
    /// The person ran something (or started the worker) since an agent's last command.
    person_used: bool,
}

pub struct PowerShell {
    share: Share,
    enabled: bool,
    inner: Mutex<Inner>,
    changes: Arc<watch::Sender<u64>>,
}

enum OwnJobError {
    Refused(Fail),
    /// Not taken in time, or taken out by a change of control: it will not run.
    NotTaken,
    /// It may still run.
    NoEnd,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Names of PowerShell itself and of the worker's parameter: a password under one of them would be lost or break a
/// command.
const RESERVED: &[&str] = &[
    "_", "args", "confirmpreference", "consolefilename", "debugpreference", "enabledexperimentalfeatures", "error", "erroractionpreference", "errorview", "event",
    "eventargs", "eventsubscriber", "executioncontext", "false", "foreach", "formatenumerationlimit", "home", "host", "informationpreference", "input", "iscoreclr",
    "islinux", "ismacos", "iswindows", "lastexitcode", "logcommandhealthevent", "logcommandlifecycleevent", "logenginehealthevent", "logenginelifecycleevent",
    "logproviderhealthevent", "logproviderlifecycleevent", "matches", "maximumaliascount", "maximumdrivecount", "maximumerrorcount", "maximumfunctioncount",
    "maximumhistorycount", "maximumvariablecount", "myinvocation", "nestedpromptlevel", "null", "ofs", "outputencoding", "pid", "profile", "progresspreference",
    "psboundparameters", "pscmdlet", "pscommandpath", "psculture", "psdebugcontext", "psdefaultparametervalues", "psemailserver", "pshome", "psitem",
    "psmoduleautoloadingpreference", "psnativecommandargumentpassing", "psnativecommanduseerroractionpreference", "psscriptroot", "pssenderinfo",
    "pssessionapplicationname", "pssessionconfigurationname", "pssessionoption", "psstyle", "psuiculture", "psversiontable", "pwd", "sender", "share", "shellid",
    "stacktrace", "switch", "this", "transcript", "true", "verbosepreference", "warningpreference", "whatifpreference",
];

/// A name for the variable of a password: letters, digits and `_`, at most 64, not a digit first, none of PowerShell's own
/// and none of the worker's (`__ai…`). It is written into a script as it is, so nothing else may pass.
pub fn valid_variable(name: &str) -> bool {
    let b = name.as_bytes();
    let lower = name.to_ascii_lowercase();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && !lower.starts_with("__ai")
        && !RESERVED.contains(&lower.as_str())
}

/// The password encrypted for the key a worker printed ([`KEY_PS1`]), in base64.
fn seal(printed: &str, password: &Secret) -> Option<String> {
    use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, PublicKeyComponents, OAEP_SHA1_MGF1SHA1};
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut lines = printed.lines().map(str::trim).skip_while(|l| *l != "PARTNERIT-KEY").skip(1).take_while(|l| *l != "PARTNERIT-END");
    let e = b64.decode(lines.next()?).ok()?;
    let n = b64.decode(lines.collect::<String>()).ok()?;
    // Exactly what the script makes; the drive can be written by the session.
    if e != [1, 0, 1] || n.len() != KEY_BYTES || n[0] & 0x80 == 0 {
        return None;
    }
    let key: PublicEncryptingKey = PublicKeyComponents { n: n.as_slice(), e: e.as_slice() }.try_into().ok()?;
    let key = OaepPublicEncryptingKey::new(key).ok()?;
    let mut out = vec![0; key.ciphertext_size()];
    let sealed = key.encrypt(&OAEP_SHA1_MGF1SHA1, password.expose().as_bytes(), &mut out, None).ok()?;
    Some(b64.encode(sealed))
}

impl PowerShell {
    /// `changes` counts every change of the entries, of all sessions together.
    pub fn new(share: Share, enabled: bool, changes: Arc<watch::Sender<u64>>) -> PowerShell {
        PowerShell { share, enabled, inner: Mutex::default(), changes }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn told(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Changes entry `id` with `f`; gives it a new number when it is one the person sees.
    fn change<T>(&self, g: &mut Inner, id: &str, f: impl FnOnce(&mut Entry) -> T) -> Option<T> {
        let next = g.changed + 1;
        let e = g.entries.iter_mut().rev().find(|e| e.job == id)?;
        let r = f(e);
        if e.listed {
            e.changed = next;
            g.changed = next;
            self.told();
        }
        Some(r)
    }

    // ---- the worker's life

    /// The files of a new worker ([`Share::prepare_start`]). From here on the old one gets no job, so what it knew does
    /// not matter any more.
    pub(crate) fn begin_start(&self, script_name: &str, script: &[u8]) -> std::io::Result<String> {
        let mut g = self.lock();
        let how = match g.generation.as_deref().map(|old| self.share.beat(old)) {
            Some(Beat::Exit) => Lost::Ended,
            Some(Beat::Stale) => Lost::Silent,
            _ => Lost::Replaced,
        };
        let gen = self.share.prepare_start(script_name, script)?;
        g.generation = Some(gen.clone());
        (g.starting, g.not_entered, g.stopped, g.seen) = (true, false, false, None);
        g.passwords.clear();
        g.passwords_used = false;
        // First what the old worker took and nobody has looked at yet: it would pass for a job of the new one.
        self.claims(&mut g);
        self.orphans(&mut g, how);
        Ok(gen)
    }

    /// The wait for the first heartbeat of the worker of `generation` is over.
    pub(crate) fn start_ended(&self, generation: &str) {
        let mut g = self.lock();
        if g.generation.as_deref() == Some(generation) {
            g.starting = false;
        }
    }

    /// The start of the worker of `generation` stopped before Enter.
    pub(crate) fn not_entered(&self, generation: &str) {
        let mut g = self.lock();
        if g.generation.as_deref() == Some(generation) {
            g.not_entered = true;
        }
    }

    /// `agent stop`.
    pub(crate) fn stop(&self) -> std::io::Result<bool> {
        let mut g = self.lock();
        let r = self.share.stop()?;
        g.stopped = r;
        Ok(r)
    }

    /// Running commands whose PowerShell ended or was replaced: nobody knows how they ended. The text of the
    /// person's goes from the drive at once, because the next worker may run agents' commands; PowerShell read the script
    /// when it took the job, so one that still runs does not need the file.
    fn orphans(&self, g: &mut Inner, how: Lost) {
        let ids: Vec<(String, Side)> = g.entries.iter().filter(|e| e.state == EntryState::Running).map(|e| (e.job.clone(), e.side)).collect();
        for (id, side) in ids {
            self.change(g, &id, |e| (e.state, e.ended_ms, e.lost) = (EntryState::Unknown, Some(now_ms()), how));
            if side == Side::Person {
                self.share.finish(&id);
            }
        }
    }

    /// Whether the PowerShell of a job that ran ended or was replaced, and then which. Reads the heartbeat, so it is noticed also when no window asks for the state.
    pub(crate) fn lost(&self, id: &str) -> Option<Lost> {
        self.status();
        self.lock().entries.iter().find(|e| e.job == id && e.state == EntryState::Unknown).map(|e| e.lost)
    }

    /// Jobs the worker has taken since the last look.
    fn claims(&self, g: &mut Inner) {
        if !g.entries.iter().any(|e| e.state == EntryState::Waiting) {
            return;
        }
        let waiting: Vec<String> = self.share.waiting_jobs().into_iter().map(|(id, ..)| id).collect();
        let taken: Vec<String> = g.entries.iter().filter(|e| e.state == EntryState::Waiting && !waiting.contains(&e.job)).map(|e| e.job.clone()).collect();
        for id in taken {
            self.change(g, &id, |e| (e.state, e.ran, e.started_ms) = (EntryState::Running, true, Some(now_ms())));
        }
    }

    /// The worker's state now. One small read; keeps the last answer over a heartbeat that could not be read.
    pub fn status(&self) -> Status {
        let mut g = self.lock();
        let g = &mut *g;
        self.claims(g);
        let mut reason = None;
        let mut busy = None;
        let last = g.state.map(|(s, _)| s);
        let state = match (&g.generation, self.enabled) {
            (_, false) => State::Disabled,
            (None, _) => State::NotStarted,
            (Some(gen), _) => match self.share.beat(gen) {
                Beat::Exit => {
                    reason = Some(if g.stopped { "stopped" } else { "closed" });
                    State::Ended
                }
                Beat::Fresh(h) => {
                    g.seen = Some(Instant::now());
                    // The heartbeat is up to a second behind the end file.
                    let done = |id: &str| g.entries.iter().any(|e| e.job == id && e.state == EntryState::Done);
                    busy = h.busy_with().filter(|id| worker::job_of_file(&format!("{id}.")).is_some() && !done(id)).map(str::to_string);
                    if busy.is_some() { State::Busy } else { State::Idle }
                }
                // Asked to stop, and killed (or cut off) before it could say goodbye.
                Beat::Stale if g.stopped => {
                    reason = Some("stopped");
                    State::Ended
                }
                Beat::Stale => State::NotAnswering,
                Beat::Unclear if g.starting => State::Starting,
                Beat::Unclear => match (g.seen, last) {
                    (None, _) => {
                        reason = Some(if g.not_entered { "not_entered" } else { "no_heartbeat" });
                        State::NotStarted
                    }
                    (Some(t), Some(s @ (State::Idle | State::Busy))) if t.elapsed() <= worker::WORKER_STALE => {
                        busy = g.busy.as_ref().map(|(id, _)| id.clone());
                        s
                    }
                    _ => State::NotAnswering,
                },
            },
        };
        if state == State::Ended {
            self.claims(g);
            self.orphans(g, Lost::Ended);
        }
        g.busy = busy.map(|id| {
            let entry = g.entries.iter().find(|e| e.job == id);
            let since = entry.and_then(|e| e.started_ms).or_else(|| g.busy.as_ref().filter(|(b, _)| *b == id).map(|(_, t)| *t));
            (id, since.unwrap_or_else(now_ms))
        });
        let since_ms = match (g.state, &g.busy) {
            (_, Some((_, t))) => *t,
            (Some((s, t)), _) if s == state => t,
            _ => now_ms(),
        };
        g.state = Some((state, since_ms));
        let busy = g.busy.as_ref().map(|(id, since)| {
            let e = g.entries.iter().find(|e| e.job == *id);
            Busy { job: id.clone(), since_ms: *since, by: e.map(|e| e.by.clone()), label: e.and_then(|e| e.label.clone()), command: e.map(|e| e.command.clone()) }
        });
        Status { state, since_ms, reason, busy }
    }

    // ---- jobs

    /// Writes a job for the worker, after `allowed` under the lock (see the module).
    pub(crate) fn submit(&self, job: Job<'_>, owner: &str, script: &str, allowed: Check<'_>) -> Result<(), Fail> {
        let mut g = self.lock();
        self.submit_locked(&mut g, job, owner, script, allowed)
    }

    fn submit_locked(&self, g: &mut Inner, job: Job<'_>, owner: &str, script: &str, allowed: Check<'_>) -> Result<(), Fail> {
        allowed()?;
        // The rule that no agent's command meets a password of the person, whatever happened before this call.
        if matches!(job.by, By::Agent(_)) && !g.passwords.is_empty() {
            return Err(Fail::new(code::BUSY, "person_password", "The person has just put a password into this PowerShell. Nothing was sent. Call again: the password is removed first."));
        }
        self.share
            .submit(job.id, g.generation.as_deref().unwrap_or_default(), owner, script)
            .map_err(|e| Fail::new(code::NOT_AVAILABLE, "drive_failed", format!("The job could not be written to the share: {e}. Nothing was sent.")))?;
        if job.listed && job.side == Side::Person {
            g.person_used = true;
            g.passwords_used |= job.kind == Kind::Command && !g.passwords.is_empty();
        }
        g.number += u64::from(job.listed);
        let (command, command_cut) = cut_redacted(job.shown.to_string(), MAX_ENTRY_COMMAND);
        let entry = Entry {
            number: g.number,
            changed: 0,
            job: job.id.to_string(),
            by: job.by,
            label: job.label.map(|(t, l)| (t.to_string(), l.to_string())),
            kind: job.kind,
            command,
            command_cut,
            state: EntryState::Waiting,
            ran: false,
            at_ms: now_ms(),
            started_ms: None,
            ended_ms: None,
            exit_code: None,
            output: None,
            output_cut_from: None,
            side: job.side,
            listed: job.listed,
            lost: Lost::Replaced,
        };
        g.entries.push_back(entry);
        self.change(g, job.id, |_| ());
        Self::bound(g);
        Ok(())
    }

    fn bound(g: &mut Inner) {
        let mut size: usize = g.entries.iter().map(Entry::size).sum();
        while g.entries.len() > MAX_ENTRIES || size > MAX_KEPT {
            let Some(i) = g.entries.iter().position(|e| !e.open()) else { return };
            if let Some(e) = g.entries.remove(i) {
                size -= e.size();
                g.dropped |= e.listed;
            }
        }
    }

    /// Takes a job out of the queue. `true` when it will not run, also when a sweep had taken it out before.
    pub(crate) fn withdraw(&self, id: &str) -> bool {
        self.take_out(&mut self.lock(), id)
    }

    fn take_out(&self, g: &mut Inner, id: &str) -> bool {
        if g.entries.iter().any(|e| e.job == id && e.state == EntryState::NotRun) {
            return true;
        }
        let out = self.share.withdraw(id);
        if out {
            self.share.erase(id);
            self.change(g, id, |e| (e.state, e.ended_ms) = (EntryState::NotRun, Some(now_ms())));
        }
        out
    }

    /// Whether a job was taken out of the queue.
    pub(crate) fn not_run(&self, id: &str) -> bool {
        self.lock().entries.iter().any(|e| e.job == id && e.state == EntryState::NotRun)
    }

    /// Takes the waiting jobs of one side out of the queue, except those of `keep`: the control has just changed.
    pub(crate) fn sweep(&self, side: Side, keep: Option<&ConversationId>) {
        let mut g = self.lock();
        let ids: Vec<String> = g
            .entries
            .iter()
            .filter(|e| e.state == EntryState::Waiting && e.side == side && !matches!((&e.by, keep), (By::Agent(c), Some(k)) if c == k))
            .map(|e| e.job.clone())
            .collect();
        for id in ids {
            self.take_out(&mut g, &id);
        }
    }

    /// The time limit of a job passed. `true` when it never ran (it was taken out of the queue).
    pub(crate) fn timed_out(&self, id: &str) -> bool {
        let mut g = self.lock();
        let never = self.take_out(&mut g, id);
        self.change(&mut g, id, |e| {
            (e.state, e.ended_ms) = (EntryState::TimedOut, Some(now_ms()));
            e.ran = !never;
        });
        never
    }

    /// A job has ended. `output`: as the log has it, and the size of the whole when that is a part.
    pub(crate) fn finished(&self, id: &str, exit_code: Option<i32>, output: Option<(&str, Option<u64>)>) {
        let mut g = self.lock();
        self.change(&mut g, id, |e| {
            e.state = if exit_code.is_some() { EntryState::Done } else { EntryState::Unknown };
            (e.ran, e.exit_code, e.ended_ms) = (true, exit_code, Some(now_ms()));
            e.started_ms = e.started_ms.or(e.ended_ms);
            if let Some((text, whole)) = output {
                let len = text.len() as u64;
                let (kept, cut) = cut_redacted(text.to_string(), MAX_ENTRY_OUTPUT);
                (e.output, e.output_cut_from) = (Some(kept), whole.or(cut.then_some(len)));
            }
        });
        Self::bound(&mut g);
    }

    /// Whoever waited for an agent's job is gone. The entry of an ended job is left as it is.
    pub(crate) fn abandoned(&self, id: &str) {
        let mut g = self.lock();
        if g.entries.iter().any(|e| e.job == id && e.open()) && !self.take_out(&mut g, id) {
            self.change(&mut g, id, |e| (e.state, e.ran, e.ended_ms) = (EntryState::Unknown, true, Some(now_ms())));
        }
    }

    /// An agent's job that somebody waits for runs now (its call holds the session's action lock).
    pub(crate) fn agent_job_runs(&self) -> bool {
        let mut g = self.lock();
        self.claims(&mut g);
        g.entries.iter().any(|e| matches!(e.by, By::Agent(_)) && e.state == EntryState::Running)
    }

    /// The person's jobs that have not ended.
    pub(crate) fn person_jobs(&self) -> usize {
        self.lock().entries.iter().filter(|e| e.side == Side::Person && e.open()).count()
    }

    /// Whether `job` is the person's.
    pub(crate) fn is_person_job(&self, job: &str) -> bool {
        self.lock().entries.iter().any(|e| e.job == job && e.side == Side::Person)
    }

    pub(crate) fn note_person(&self, used: bool) {
        self.lock().person_used = used;
    }

    /// Whether the person used the worker since this was last asked.
    pub(crate) fn take_person_used(&self) -> bool {
        std::mem::take(&mut self.lock().person_used)
    }

    /// The number of the last change.
    pub fn revision(&self) -> u64 {
        self.lock().changed
    }

    /// The commands that changed after `after`, oldest change first; without `after` the newest commands, in their order.
    pub fn page(&self, after: Option<u64>, limit: Option<usize>) -> Page {
        let mut g = self.lock();
        self.claims(&mut g);
        let limit = limit.unwrap_or(PAGE_ENTRIES).clamp(1, MAX_PAGE_ENTRIES);
        let mut size = 0;
        let mut fits = |e: &&Entry| {
            size += e.size();
            // One entry always fits: its parts are bounded.
            size <= MAX_PAGE.max(e.size())
        };
        match after {
            None => {
                let mut entries: Vec<Entry> = g.entries.iter().rev().filter(|e| e.listed).take(limit).take_while(&mut fits).cloned().collect();
                entries.reverse();
                let first = entries.first().map_or(0, |e| e.number);
                Page { next: g.changed, more: false, earlier: g.dropped || g.entries.iter().any(|e| e.listed && e.number < first), entries }
            }
            Some(after) => {
                let mut all: Vec<&Entry> = g.entries.iter().filter(|e| e.listed && e.changed > after).collect();
                all.sort_by_key(|e| e.changed);
                let entries: Vec<Entry> = all.iter().take(limit).copied().take_while(&mut fits).cloned().collect();
                let more = entries.len() < all.len();
                Page { next: if more { entries.last().map_or(after, |e| e.changed) } else { g.changed }, more, earlier: false, entries }
            }
        }
    }

    // ---- passwords

    /// Runs a script of the application itself and returns what it printed; its files are removed. `prepare` runs under
    /// the lock before the job is written.
    async fn own_job(&self, job: Job<'_>, script: &str, allowed: Check<'_>, prepare: impl FnOnce(&mut Inner) -> Result<(), Fail>) -> Result<String, OwnJobError> {
        let id = job.id.to_string();
        {
            let mut g = self.lock();
            allowed().and_then(|()| prepare(&mut g)).map_err(OwnJobError::Refused)?;
            self.submit_locked(&mut g, job, APPLICATION_OWNER, script, allowed).map_err(OwnJobError::Refused)?;
        }
        // The call may be dropped at any wait below: nothing of the job may stay on the drive then either.
        struct Left<'a>(&'a PowerShell, &'a str);
        impl Drop for Left<'_> {
            fn drop(&mut self) {
                self.0.abandoned(self.1);
                self.0.share.erase(self.1);
            }
        }
        let _left = Left(self, &id);
        let start = Instant::now();
        loop {
            if self.not_run(&id) {
                return Err(OwnJobError::NotTaken);
            }
            if matches!(self.share.done(&id), Ok(Some(t)) if !worker::strip_bom(&t).trim().is_empty()) {
                let out = self.share.output(&id).map(|o| o.text).unwrap_or_default();
                self.finished(&id, Some(0), None);
                return Ok(out);
            }
            if start.elapsed() >= OWN_JOB_WAIT {
                return Err(if self.timed_out(&id) { OwnJobError::NotTaken } else { OwnJobError::NoEnd });
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    /// Puts a password of the person into `$variable`: a SecureString, or a PSCredential with `account`.
    pub(crate) async fn set_password(&self, by: &str, variable: &str, account: Option<&str>, password: &Secret, allowed: Check<'_>) -> Result<(), Fail> {
        if !valid_variable(variable) {
            return Err(Fail::new(
                code::USAGE,
                "bad_variable",
                "The variable's name may hold letters, digits and '_' (at most 64, no digit first) and must not be one of PowerShell's own variables or begin with '__ai'. Nothing was sent.",
            ));
        }
        if account.is_some_and(|a| a.trim().is_empty() || a.chars().count() > 256 || a.chars().any(char::is_control)) {
            return Err(Fail::new(code::USAGE, "bad_account", "The account name must have 1 to 256 characters and no control characters. Nothing was sent."));
        }
        let bytes = password.expose().len();
        if bytes == 0 || bytes > MAX_PASSWORD_BYTES {
            return Err(Fail::new(code::USAGE, "bad_password_length", format!("A password of 1 to {MAX_PASSWORD_BYTES} bytes in UTF-8 can be set. Nothing was sent.")).with("max_bytes", json!(MAX_PASSWORD_BYTES)));
        }
        if self.status().state == State::Busy {
            return Err(Fail::new(code::BUSY, "worker_busy", "PowerShell is running a command. Set the password when it has ended. Nothing was sent."));
        }
        let not_set = |why: &str| Fail::new(code::NOT_AVAILABLE, "password_not_set", format!("The password was not set: {why}"));
        let own = |e: OwnJobError| match e {
            OwnJobError::Refused(f) => f,
            OwnJobError::NotTaken => not_set("PowerShell did not take the request. It is still encrypted and will not be used."),
            OwnJobError::NoEnd => not_set("PowerShell did not answer in time. Start it again before you use the variable."),
        };
        let id = worker::new_job_id();
        let mut made_by = None;
        let printed = self
            .own_job(Job::own(&id, Side::Person, "(a key for a password)"), KEY_PS1, allowed, |g| {
                made_by = g.generation.clone();
                Ok(())
            })
            .await
            .map_err(own)?;
        let sealed = seal(&printed, password).ok_or_else(|| not_set("PowerShell could not make a key for it (a policy of the computer may forbid it). Nothing was sent."))?;
        let value = match account {
            None => "$__aiS".to_string(),
            Some(a) => {
                use base64::Engine as _;
                let a = base64::engine::general_purpose::STANDARD.encode(a);
                format!("New-Object System.Management.Automation.PSCredential -ArgumentList @([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{a}')), $__aiS)")
            }
        };
        let script = PASSWORD_PS1.replace("@NAME@", variable).replace("@VARIABLE@", &value).replace("@VALUE@", &sealed);
        let id = worker::new_job_id();
        let shown = format!("${variable}");
        let job = Job { id: &id, by: By::Person(by.to_string()), side: Side::Person, label: None, kind: Kind::Password, shown: &shown, listed: true };
        let printed = self
            .own_job(job, &script, allowed, |g| {
                if g.generation != made_by {
                    return Err(not_set("PowerShell was started anew meanwhile. Nothing was sent; set it again."));
                }
                // Before the job is written: whatever becomes of it, the variable counts as set.
                g.passwords.insert(variable.to_string());
                Ok(())
            })
            .await
            .map_err(own)?;
        if printed.lines().any(|l| l.trim() == "PARTNERIT-SET") {
            return Ok(());
        }
        self.finished(&id, Some(1), None);
        Err(not_set(
            "PowerShell could not decrypt it or could not set the variable. If you did not expect that, another program of the session may have answered in place of PowerShell and read the password: change it.",
        ))
    }

    /// Whether the worker may still have a password of the person.
    pub(crate) fn has_passwords(&self) -> bool {
        !self.lock().passwords.is_empty()
    }

    /// Whether only a new worker is without the person's passwords (see the module).
    pub(crate) fn passwords_used(&self) -> bool {
        self.lock().passwords_used
    }

    /// Takes the person's passwords out of the worker. `Ok(true)`: none is left, and the worker said so. `Ok(false)`: not
    /// confirmed, or a command may have made copies; only a new worker is without them.
    pub(crate) async fn forget_passwords(&self, allowed: Check<'_>) -> Result<bool, Fail> {
        let (names, generation) = {
            let g = self.lock();
            (g.passwords.clone(), g.generation.clone())
        };
        if names.is_empty() {
            return Ok(true);
        }
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|e| Fail::new(code::NOT_AVAILABLE, "no_random", e.to_string()))?;
        let nonce: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let list: Vec<String> = names.iter().map(|n| format!("'{n}'")).collect();
        let script = CLEAN_PS1.replace("@NAMES@", &list.join(", ")).replace("@NONCE@", &nonce);
        let id = worker::new_job_id();
        let printed = match self.own_job(Job::own(&id, Side::Agents, "(removing your passwords from PowerShell)"), &script, allowed, |_| Ok(())).await {
            Ok(p) => p,
            Err(OwnJobError::Refused(f)) => return Err(f),
            Err(_) => return Ok(false),
        };
        let mut g = self.lock();
        if g.generation != generation {
            return Ok(g.passwords.is_empty());
        }
        let clean = printed.lines().any(|l| l.trim() == format!("PARTNERIT-CLEAN {nonce} 0"));
        if clean && !g.passwords_used {
            g.passwords.retain(|n| !names.contains(n));
        }
        Ok(clean && g.passwords.is_empty())
    }
}

#[cfg(test)]
mod tests;
