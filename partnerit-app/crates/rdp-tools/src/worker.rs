//! The PowerShell worker's file protocol over the redirected drive: port of `worker_alive`, `worker_start`,
//! `worker_busy`, `worker_describe`, the file part of `cmd_exec` and `cmd_read`, and the PowerShell log of `rdp.sh`,
//! with `agent.ps1` as a resource of this crate ([`AGENT_PS1`]).
//!
//! The drive is a directory of this workstation that the RDP client redirects as `\\tsclient\ai`, so this side reads
//! and writes plain local files; only the session side goes through the redirection.
//!
//! ```text
//! application                                   worker (agent.ps1, in the session)
//!   <id>.tmp  --rename-->  queue/<id>.<generation>.job
//!   append "<id> <generation>\n" to queue.txt -> reads the new ledger lines (every 300 ms; listing every 5 s)
//!                                               rename queue/<id>.<generation>.job -> queue/<id>.ps1 (claims it)
//!                                               heartbeat agent.alive "<epoch> <gen> <pid> busy:<id>"
//!                                               . queue/<id>.ps1 *>&1 | Out-String -Width 300 > <id>.out (UTF-8, BOM)
//!   waits for <id>.done  <------------------    exit code > <id>.done (UTF-8, BOM)
//!   removes queue/<id>.ps1, reads <id>.out, appends the PowerShell log <created>.log
//! ```
//!
//! Deliberate differences from the original, each also noted where it happens:
//! - The protocol's names are English: `queue/`, `queue.txt`, heartbeat states `idle`, `busy:<id>`, `exit` (the
//!   original: `kolejka/`, `kolejka.txt`, `wolny`, `zajety:<id>`, `koniec`). Both sides are this crate's.
//! - Job ids are `x<epoch seconds><counter>`: the original's `x<epoch><pid>` relied on one process per exec; here one
//!   process serves every exec, so a counter keeps the ids unique (still `x` and digits, as `read`'s owner check
//!   expects).
//! - A new worker start overwrites `agent.alive` with an "exit" heartbeat instead of deleting it: on xrdp a file the
//!   session writes must not be deleted by the client, or the session's next writes fail for up to 5 s (spike,
//!   "Heartbeat pitfall"). [`alive`] treats it as not running, as a missing file was.
//! - The exit code is read once `<id>.done` has content, up to [`DONE_CONTENT_WAIT`]: on Windows the file exists
//!   before its content (spike pitfall 14); the original read it at once and took an empty file as 0.
//! - A job names the generation of the worker it is for, and a worker takes only its own (the original's worker took any
//!   job, also one queued for its successor in the up to 3 s before it noticed that it had to end). A PowerShell that is
//!   replaced because a password of the person may still be in it ([`crate::powershell`]) must not run an agent's
//!   command first. Jobs that wait when a new worker is started are given to it ([`Share::prepare_start`]).
//! - The generation is watched by the worker's heartbeat thread, not by its main loop: a worker that hangs on a command
//!   and was replaced stops writing the heartbeat, which until then alternated with the new worker's.
//! - The PowerShell log gets the redacted output (the caller passes it); the original appended the raw output.
//! - The start step is a strategy ([`WorkerStart`]): Win+R and the PowerShell line on Windows, as the original; a
//!   test's own steps and script for the stand-in worker of the xrdp container.

use std::fs;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `agent.ps1`, in English, with the same behaviour as the original.
pub const AGENT_PS1: &str = include_str!("../resources/agent.ps1");
/// The share as the session sees it (the drive name is [`partnerit_rdp::DEFAULT_DRIVE_NAME`]).
pub const SHARE: &str = r"\\tsclient\ai";
/// The worker script's name on the share.
pub const AGENT_FILE: &str = "agent.ps1";
/// The generation file: the number of the current worker; `stop` ends every worker.
pub const GEN_FILE: &str = "agent.gen";
/// The heartbeat file.
pub const ALIVE_FILE: &str = "agent.alive";
/// The queue directory: `<id>.job` waits, `<id>.ps1` is claimed.
pub const QUEUE_DIR: &str = "queue";
/// The ledger of job ids, appended after the job file exists.
pub const LEDGER_FILE: &str = "queue.txt";
pub const JOB_EXT: &str = "job";
pub const CLAIMED_EXT: &str = "ps1";
pub const OUT_EXT: &str = "out";
pub const DONE_EXT: &str = "done";
/// The owner of a job's files (`x<id>.wl`): the conversation that ran it.
pub const OWNER_EXT: &str = "wl";
/// Heartbeat states.
pub const STATE_IDLE: &str = "idle";
pub const STATE_BUSY: &str = "busy:";
pub const STATE_EXIT: &str = "exit";
/// The line typed into Win+R (`WORKER_RUN_LINE`).
pub const WINDOWS_RUN_LINE: &str = r"powershell -ExecutionPolicy Bypass -WindowStyle Minimized -File \\tsclient\ai\agent.ps1";
/// A heartbeat older than this means the worker is not running (`WORKER_STALE`).
pub const WORKER_STALE: Duration = Duration::from_secs(5);
/// See the module: how long an existing but empty `<id>.done` is waited for.
pub const DONE_CONTENT_WAIT: Duration = Duration::from_secs(2);
/// The first lines of every job script, and its last line (`cmd_exec`).
pub const JOB_PREAMBLE: [&str; 2] = ["$ErrorActionPreference = \"Continue\"", "$ProgressPreference = \"SilentlyContinue\""];
/// `$?` comes first; `$LASTEXITCODE` is asked for before it is read, because it does not exist until a program has run
/// and a job may have left `Set-StrictMode` in the worker's scope (job-dnhf).
pub const JOB_EPILOGUE: &str = "$global:__airc = if ($?) { 0 } elseif (Get-Variable -Name LASTEXITCODE -ErrorAction Ignore | Where-Object Value) { $LASTEXITCODE } else { 1 }";
/// UTF-8 byte order mark: Windows PowerShell 5.1 reads a `.ps1` without it in the ANSI code page (the original's
/// incident of 2026-10-15: a non-ASCII letter broke the script).
pub const BOM: &str = "\u{feff}";

/// The largest generation, heartbeat, end or owner file that is read. Every file of the share can be written by the
/// session, that is by the server, so none is read whole on trust. The real ones are one line of under 200 bytes.
const SMALL_FILE_MAX: usize = 4096;
/// The most of one command's output that is read: 80 times what a tool result shows
/// ([`crate::manager::MAX_OUTPUT_BYTES`]). The rest matters only for the PowerShell log, which gets the output read here.
pub const OUTPUT_READ_MAX: usize = 16 * 1024 * 1024;

/// At most `max` bytes from the start of a file, and the file's size when there is more.
fn read_start(path: &Path, max: usize) -> io::Result<(Vec<u8>, Option<u64>)> {
    let mut f = fs::File::open(path)?;
    let mut b = Vec::new();
    io::Read::by_ref(&mut f).take(max as u64 + 1).read_to_end(&mut b)?;
    let more = b.len() > max;
    b.truncate(max);
    let size = if more { Some(f.metadata()?.len().max(max as u64 + 1)) } else { None };
    Ok((b, size))
}

/// At most the last `max` bytes of a file, and whether there is more before them.
pub fn read_end(path: &Path, max: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut f = fs::File::open(path)?;
    let from = f.metadata()?.len().saturating_sub(max as u64);
    f.seek(io::SeekFrom::Start(from))?;
    let mut b = Vec::new();
    f.take(max as u64).read_to_end(&mut b)?;
    Ok((b, from > 0))
}

/// One of the worker's one-line files. A larger one is not a file of the worker: an error, never a part of it.
fn read_small(path: &Path) -> io::Result<String> {
    match read_start(path, SMALL_FILE_MAX)? {
        (_, Some(_)) => Err(io::Error::new(io::ErrorKind::FileTooLarge, format!("larger than {SMALL_FILE_MAX} bytes"))),
        (b, None) => String::from_utf8(b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
    }
}

/// What a command printed ([`Share::output`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub text: String,
    /// The size of the whole output file when `text` is only its first [`OUTPUT_READ_MAX`] bytes.
    pub cut_from: Option<u64>,
}

/// The worker files of one session's share directory.
#[derive(Debug, Clone)]
pub struct Share {
    pub dir: PathBuf,
}

static NEXT_JOB: AtomicU64 = AtomicU64::new(1);

/// Creates one directory only this user may open (mode 0700). Windows has no mode bits: the directory keeps the access
/// it inherits from the user's profile (job-8vg.26).
fn private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    fs::create_dir(dir)
}

fn epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A new worker generation: `<epoch seconds>-<8 hex digits>` (job-yd4.9 (4)).
///
/// Deliberate difference: the original's generation was the epoch seconds alone (`date +%s`), so two worker starts in
/// one second (a start retried at once after a failed one) shared it, and the old worker did not see that it had to
/// end. The random part makes each start's generation distinct; a process-wide counter is the fallback when the
/// system's random source fails, which still separates starts of this process. The length is fixed (10 + 1 + 8), as
/// `agent.ps1`'s heartbeat writes the fields `<epoch> <generation>` in place and relies on a fixed length.
pub fn new_generation() -> String {
    static NEXT_GEN: AtomicU64 = AtomicU64::new(1);
    let mut b = [0u8; 4];
    let tail = match getrandom::fill(&mut b) {
        Ok(()) => u32::from_be_bytes(b),
        Err(_) => NEXT_GEN.fetch_add(1, Ordering::Relaxed) as u32,
    };
    format!("{:010}-{tail:08x}", epoch_secs())
}

/// A new job id: `x`, then digits only.
pub fn new_job_id() -> String {
    format!("x{}{:04}", epoch_secs(), NEXT_JOB.fetch_add(1, Ordering::Relaxed) % 10_000)
}

/// The id of a command of the person: one digit longer, which is how `agent.ps1` tells it from an agent's. PowerShell keeps the
/// text of a failed command in `$Error`; the worker clears that before the next command that is not the person's.
pub fn new_person_job_id() -> String {
    new_job_id() + "0"
}

/// Whether `g` has the form of [`new_generation`]. The generation is a part of the job files' names, so nothing else is
/// taken for one (the session can write the generation file).
pub fn is_generation(g: &str) -> bool {
    g.len() == 19 && g.bytes().enumerate().all(|(i, b)| if i == 10 { b == b'-' } else if i < 10 { b.is_ascii_digit() } else { matches!(b, b'0'..=b'9' | b'a'..=b'f') })
}

/// Whether `name` is a job file name `x<digits>.<ext>` (`read`'s owner check, the original's `x[0-9]*.*`).
pub fn job_of_file(name: &str) -> Option<&str> {
    let (stem, _) = name.split_once('.')?;
    let digits = stem.strip_prefix('x')?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(stem)
}

/// The job script as the worker dot-sources it: BOM, preamble, the command, the exit-code line, CRLF line ends.
pub fn job_script(command: &str) -> String {
    let mut s = String::from(BOM);
    for l in JOB_PREAMBLE.iter().copied().chain([command, JOB_EPILOGUE]) {
        s.push_str(l);
        s.push_str("\r\n");
    }
    s
}

/// Text written by PowerShell's `Out-File -Encoding utf8` without the BOM.
pub fn strip_bom(s: &str) -> &str {
    s.strip_prefix(BOM).unwrap_or(s)
}

/// The exit code of `<id>.done`: its digits and minus signs (`tr -dc '0-9-'`); empty means 0, as in the original.
pub fn parse_done(text: &str) -> i32 {
    let digits: String = strip_bom(text).chars().filter(|c| c.is_ascii_digit() || *c == '-').collect();
    digits.parse().unwrap_or(0)
}

/// One heartbeat: `<epoch_s> <gen> <pid> <state>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub epoch: u64,
    pub generation: String,
    pub pid: String,
    pub state: String,
}

impl Heartbeat {
    pub fn parse(line: &str) -> Option<Heartbeat> {
        let mut it = line.split_whitespace();
        let epoch = it.next()?.parse().ok()?;
        Some(Heartbeat { epoch, generation: it.next()?.to_string(), pid: it.next().unwrap_or_default().to_string(), state: it.next().unwrap_or_default().to_string() })
    }

    /// The job the worker is busy with (`worker_busy`).
    pub fn busy_with(&self) -> Option<&str> {
        self.state.strip_prefix(STATE_BUSY).filter(|s| !s.is_empty())
    }
}

/// What [`Share::alive`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerState {
    /// Never started in this session (no generation file).
    NotStarted,
    /// Started, but no fresh heartbeat of the current generation.
    NotRunning,
    /// The start stopped before Enter: the session's picture did not show what it needs. The reason, for the caller.
    NotEntered(String),
    Running(Heartbeat),
}

impl WorkerState {
    /// `worker_describe`, in English.
    pub fn describe(&self) -> String {
        match self {
            WorkerState::Running(h) => {
                format!("running(generation={},pid={}{})", h.generation, h.pid, h.busy_with().map(|j| format!(",busy:{j}")).unwrap_or_default())
            }
            WorkerState::NotRunning => "NOT RUNNING(start it: tmux_rdp_worker action start)".into(),
            WorkerState::NotEntered(why) => format!("NOT RUNNING({why})"),
            WorkerState::NotStarted => "not started".into(),
        }
    }

    pub fn running(&self) -> bool {
        matches!(self, WorkerState::Running(_))
    }

    /// The kind of the failure of a start that ended in this state. `worker_not_entered`: nothing ran, because the line that starts PowerShell
    /// was not entered; `worker_not_started`: it was, and PowerShell did not report.
    pub fn start_failure(&self) -> &'static str {
        match self {
            WorkerState::NotEntered(_) => "worker_not_entered",
            _ => "worker_not_started",
        }
    }
}

/// What one reading of the heartbeat file says about the worker of one generation ([`Share::beat`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Beat {
    /// A heartbeat of at most [`WORKER_STALE`].
    Fresh(Heartbeat),
    /// The worker's last heartbeat is older.
    Stale,
    /// The worker said that it ended.
    Exit,
    /// No file, an empty one, or another generation's heartbeat: the next reading tells more.
    Unclear,
}

impl Share {
    pub fn new(dir: impl Into<PathBuf>) -> Share {
        Share { dir: dir.into() }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn queue(&self) -> PathBuf {
        self.dir.join(QUEUE_DIR)
    }

    /// The script of a job a worker has claimed.
    pub fn claimed_file(&self, id: &str) -> PathBuf {
        self.queue().join(format!("{id}.{CLAIMED_EXT}"))
    }

    /// The file of a waiting job: `<id>.<generation>.job`.
    pub(crate) fn waiting_file(&self, id: &str, generation: &str) -> PathBuf {
        self.queue().join(format!("{id}.{generation}.{JOB_EXT}"))
    }

    /// The waiting jobs: id, generation and file.
    pub fn waiting_jobs(&self) -> Vec<(String, String, PathBuf)> {
        let Ok(dir) = fs::read_dir(self.queue()) else { return Vec::new() };
        dir.filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let (id, generation) = name.strip_suffix(JOB_EXT)?.strip_suffix('.')?.split_once('.')?;
                is_generation(generation).then(|| (id.to_string(), generation.to_string(), e.path()))
            })
            .collect()
    }

    fn waiting_path(&self, id: &str) -> Option<PathBuf> {
        self.waiting_jobs().into_iter().find(|(i, ..)| i == id).map(|(.., p)| p)
    }

    pub fn result_file(&self, id: &str, ext: &str) -> PathBuf {
        self.dir.join(format!("{id}.{ext}"))
    }

    /// `worker_alive`: up to eight reads 150 ms apart (the worker rewrites the file every second), the generation must
    /// be the current one, and the file must be at most [`WORKER_STALE`] old.
    pub async fn alive(&self) -> WorkerState {
        let gen = match read_small(&self.path(GEN_FILE)) {
            Ok(g) => g.trim().to_string(),
            Err(_) => return WorkerState::NotStarted,
        };
        // Another generation's heartbeat is read again like an empty file: a worker that hangs on a command writes its own
        // for up to 3 s after it was replaced.
        let mut beat = None;
        for i in 0..8 {
            match read_small(&self.path(ALIVE_FILE)) {
                Err(_) => return WorkerState::NotRunning,
                Ok(t) => {
                    if let Some(h) = Heartbeat::parse(t.lines().next().unwrap_or_default()).filter(|h| h.generation == gen) {
                        beat = Some(h);
                        break;
                    }
                }
            }
            if i < 7 {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
        let Some(h) = beat else { return WorkerState::NotRunning };
        if h.epoch == 0 {
            return WorkerState::NotRunning;
        }
        let fresh = self.beat_is_fresh();
        if fresh {
            WorkerState::Running(h)
        } else {
            WorkerState::NotRunning
        }
    }

    fn beat_is_fresh(&self) -> bool {
        fs::metadata(self.path(ALIVE_FILE))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| SystemTime::now().duration_since(m).ok())
            .is_some_and(|age| age <= WORKER_STALE)
    }

    /// One reading of the heartbeat for the worker of `generation`, without waiting (the state in the sessions panel is
    /// read every second; [`Share::alive`] is for a call that is about to send a job).
    pub fn beat(&self, generation: &str) -> Beat {
        let Some(h) = read_small(&self.path(ALIVE_FILE)).ok().and_then(|t| Heartbeat::parse(t.lines().next().unwrap_or_default())) else { return Beat::Unclear };
        if h.generation != generation {
            return Beat::Unclear;
        }
        match h.epoch {
            // Written by [`Share::prepare_start`], not by a worker.
            0 if h.pid == "0" => Beat::Unclear,
            0 => Beat::Exit,
            _ if self.beat_is_fresh() => Beat::Fresh(h),
            _ => Beat::Stale,
        }
    }

    /// The first part of `worker_start`: the queue (0700), the ledger, the worker script, a new generation, and the
    /// heartbeat overwritten with an "exit" beat (see the module). Jobs that still wait are given to the new generation
    /// (its worker finds them in the listing); the old worker does not take them any more. Returns the generation.
    pub fn prepare_start(&self, script_name: &str, script: &[u8]) -> io::Result<String> {
        let q = self.queue();
        if !q.exists() {
            private_dir(&q)?;
        }
        #[cfg(unix)]
        let _ = fs::set_permissions(&q, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        if !self.path(LEDGER_FILE).exists() {
            fs::write(self.path(LEDGER_FILE), b"")?;
        }
        fs::write(self.path(script_name), script)?;
        let gen = new_generation();
        fs::write(self.path(GEN_FILE), format!("{gen}\n"))?;
        if self.path(ALIVE_FILE).exists() {
            fs::write(self.path(ALIVE_FILE), format!("0000000000 {gen} 0 {STATE_EXIT}\n"))?;
        }
        for (id, _, file) in self.waiting_jobs() {
            let _ = fs::rename(file, self.waiting_file(&id, &gen));
        }
        Ok(gen)
    }

    /// `agent stop`: every worker ends after its current job.
    pub fn stop(&self) -> io::Result<bool> {
        if !self.path(GEN_FILE).exists() {
            return Ok(false);
        }
        fs::write(self.path(GEN_FILE), "stop\n")?;
        Ok(true)
    }

    /// Writes a job: the owner file, the script as `<id>.tmp`, renamed into the queue, then the id appended to the
    /// ledger (only after the file exists: the worker that sees the id finds the file). `generation`: the worker it is for.
    pub fn submit(&self, id: &str, generation: &str, owner: &str, command: &str) -> io::Result<()> {
        if !is_generation(generation) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no worker was started"));
        }
        let _ = fs::remove_file(self.result_file(id, DONE_EXT));
        let _ = fs::remove_file(self.result_file(id, OUT_EXT));
        fs::write(self.result_file(id, OWNER_EXT), owner)?;
        let tmp = self.result_file(id, "tmp");
        fs::write(&tmp, job_script(command))?;
        if !self.queue().exists() {
            private_dir(&self.queue())?;
        }
        fs::rename(&tmp, self.waiting_file(id, generation))?;
        let mut ledger = fs::OpenOptions::new().create(true).append(true).open(self.path(LEDGER_FILE))?;
        ledger.write_all(format!("{id} {generation}\n").as_bytes())?;
        Ok(())
    }

    /// The job is still waiting (not claimed).
    pub fn waiting(&self, id: &str) -> bool {
        self.waiting_path(id).is_some()
    }

    /// Removes a job that was not claimed (`rm -f queue/<id>.<generation>.job`). `true` when it was still waiting.
    pub fn withdraw(&self, id: &str) -> bool {
        self.waiting_path(id).is_some_and(|p| fs::remove_file(p).is_ok())
    }

    /// `<id>.done` with content, if it is there (see [`DONE_CONTENT_WAIT`] for an empty one).
    /// An error only when the file is not one the worker writes ([`SMALL_FILE_MAX`]): the exit code is then unknown,
    /// and must not be read as 0 like an empty file's.
    pub fn done(&self, id: &str) -> io::Result<Option<String>> {
        match read_small(&self.result_file(id, DONE_EXT)) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == io::ErrorKind::FileTooLarge => Err(e),
            Err(_) => Ok(None),
        }
    }

    pub fn done_exists(&self, id: &str) -> bool {
        self.result_file(id, DONE_EXT).exists()
    }

    /// The output (`<id>.out` without the BOM, CRLF line ends as LF); `None` when there is no output file. Bytes that
    /// are not UTF-8 are replaced. Deliberate difference: the original printed the CRs of `Out-File`; a tool result is
    /// JSON, where they would show as `\r`. At most the first [`OUTPUT_READ_MAX`] bytes, up to a line end where there is
    /// one, so that a secret is not cut in two; [`Output::cut_from`] says so.
    pub fn output(&self, id: &str) -> Option<Output> {
        let (mut b, cut_from) = read_start(&self.result_file(id, OUT_EXT), OUTPUT_READ_MAX).ok()?;
        if let Some(end) = cut_from.and_then(|_| b.iter().rposition(|&c| c == b'\n')) {
            b.truncate(end + 1);
        }
        Some(Output { text: strip_bom(&String::from_utf8_lossy(&b)).replace("\r\n", "\n"), cut_from })
    }

    /// After the result: the claimed script is removed (the worker leaves it).
    pub fn finish(&self, id: &str) {
        let _ = fs::remove_file(self.claimed_file(id));
    }

    /// Removes every file of a job that is not an agent's: the agents' own commands could read what is left on the drive.
    pub fn erase(&self, id: &str) {
        self.finish(id);
        for ext in [OUT_EXT, DONE_EXT, OWNER_EXT] {
            let _ = fs::remove_file(self.result_file(id, ext));
        }
    }

    /// The owner of a job's files (`x<id>.wl`).
    pub fn owner_of(&self, job: &str) -> Option<String> {
        read_small(&self.result_file(job, OWNER_EXT)).ok()
    }
}

/// The PowerShell log of one session on its share: `<YYYY-MM-DD_HH-MM-SS of the session's creation>.log`.
pub fn ps_log_name(created: time::OffsetDateTime) -> String {
    let f = time::macros::format_description!("[year]-[month]-[day]_[hour]-[minute]-[second]");
    format!("{}.log", created.format(&f).unwrap_or_else(|_| created.unix_timestamp().to_string()))
}

/// One entry of the PowerShell log: `===== <time> | <owner8> | exec <id> | rc=<rc> =====`, `PS> <command>`, the
/// output, an empty line.
///
/// The command is given with its secrets replaced (`guard::written`), like the output: since 2026-12-17 a command with a secret
/// runs, and the log is a file. A secret split across several commands (`$t = 'ghp_…'`,
/// then `$t += '…'`) is recognised in none of them and stays in the log in parts, as it went to the session in parts.
/// Rewriting the log cannot help: the parts are ordinary text one by one, and the log is the user's faithful record
/// of what ran. What limits the exposure: the log lives in the session's private drive directory (mode 0700, removed
/// with the session); `tmux_rdp_read` of the log redacts the conversation's entries as one text, which still does
/// not join parts that are separate commands.
pub fn ps_log_entry(at: &str, owner8: &str, id: &str, rc: &str, command: &str, output: &str) -> String {
    let mut s = format!("===== {at} | {owner8} | exec {id} | rc={rc} =====\nPS> {command}\n{output}");
    if !output.is_empty() && !output.ends_with('\n') {
        s.push('\n');
    }
    s.push('\n');
    s
}

/// The entries of one conversation (`cmd_read` of the log: an entry is shown when its header names the conversation).
pub fn ps_log_of(log: &str, owner8: &str) -> String {
    let me = format!("| {owner8} |");
    let mut show = false;
    let mut out = String::new();
    for line in strip_bom(log).split_inclusive('\n') {
        if line.starts_with("===== ") {
            show = line.contains(&me);
        }
        if show {
            out.push_str(line);
        }
    }
    out
}

/// The last `n` lines of `text`.
pub fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = lines[lines.len().saturating_sub(n)..].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// One step of starting the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartStep {
    /// A key combination, in the names of [`crate::keys`] (`super+r`).
    Keys(String),
    /// Text typed as Unicode key events.
    Text(String),
    /// This line entered in the Run box, once the session's picture shows that the box is there
    /// (`partnerit_rdp::type_into_run_box`).
    RunBox(String),
    /// A left click at desktop coordinates (to focus a window).
    Click(u16, u16),
    Wait(Duration),
}

/// How the worker is started in the session (`worker_start`). The steps run under the session's action lock, after
/// the script is on the share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerStart {
    /// The PowerShell line in the Run box (Win+R); the script is [`AGENT_PS1`].
    ///
    /// Deliberate difference: the original presses Win+R, waits a second and types blind. In a session whose shell does
    /// not answer, the line and Enter went into the program in front (job-28ir), so nothing is typed before the box is
    /// seen.
    WindowsRun,
    /// A test's own worker (the xrdp container's stand-in): its script file on the share and the steps that start it.
    Custom { script_name: String, script: Vec<u8>, steps: Vec<StartStep> },
    /// No worker (`exec` then reports that the worker is not running).
    Disabled,
}

impl WorkerStart {
    pub fn script(&self) -> Option<(&str, &[u8])> {
        match self {
            WorkerStart::WindowsRun => Some((AGENT_FILE, AGENT_PS1.as_bytes())),
            WorkerStart::Custom { script_name, script, .. } => Some((script_name, script)),
            WorkerStart::Disabled => None,
        }
    }

    pub fn steps(&self) -> Vec<StartStep> {
        match self {
            WorkerStart::WindowsRun => vec![StartStep::RunBox(WINDOWS_RUN_LINE.into())],
            WorkerStart::Custom { steps, .. } => steps.clone(),
            WorkerStart::Disabled => Vec::new(),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            WorkerStart::WindowsRun => "Win+R",
            WorkerStart::Custom { .. } => "custom",
            WorkerStart::Disabled => "disabled",
        }
    }
}

/// Is `path` inside `dir` (both resolved)? For `read` and `put`.
pub fn inside(dir: &Path, path: &Path) -> bool {
    match (dir.canonicalize(), path.canonicalize()) {
        (Ok(d), Ok(p)) => p.starts_with(d) && p != dir,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_ps1_uses_the_same_names_and_markers() {
        let s = AGENT_PS1;
        assert!(s.starts_with(BOM), "agent.ps1 starts with a UTF-8 BOM, as Windows PowerShell 5.1 needs");
        assert!(s.is_ascii() || s[BOM.len()..].is_ascii(), "the worker script is ASCII after its BOM");
        for (name, needle) in [
            ("share", format!("$Share = '{SHARE}'")),
            ("queue", format!("Join-Path $__aiShare '{QUEUE_DIR}'")),
            ("ledger", format!("Join-Path $__aiShare '{LEDGER_FILE}'")),
            ("generation", format!("Join-Path $__aiShare '{GEN_FILE}'")),
            ("heartbeat", format!("Join-Path $__aiShare '{ALIVE_FILE}'")),
            ("busy", format!("\"{STATE_BUSY}$($sync.job)\"")),
            ("idle", format!("'{STATE_IDLE}'")),
            ("exit", format!("$($sync.pid) {STATE_EXIT}`n")),
            ("job", format!("\"$__aiId.$__aiGen.{JOB_EXT}\"")),
            ("claimed", format!("\"$__aiId.{CLAIMED_EXT}\"")),
            ("output", format!("\"$__aiId.{OUT_EXT}\"")),
            ("done", format!("\"$__aiId.{DONE_EXT}\"")),
            ("listing", format!("-Filter \"*.$__aiGen.{JOB_EXT}\"")),
            ("exit code", "$global:__airc = 1".to_string()),
            ("result", "Out-String -Width 300 | Out-File $__aiOut -Encoding utf8".to_string()),
        ] {
            assert!(s.contains(&needle), "agent.ps1 lacks the {name}: {needle}");
        }
        assert!(WINDOWS_RUN_LINE.ends_with(&format!(r"{SHARE}\{AGENT_FILE}")));
        // The job's epilogue sets the variable the worker writes to .done.
        assert!(JOB_EPILOGUE.starts_with("$global:__airc ="));
        assert_eq!(partnerit_rdp::DEFAULT_DRIVE_NAME, "ai");
        assert!(SHARE.ends_with(partnerit_rdp::DEFAULT_DRIVE_NAME));
    }

    /// Parsed with `pwsh` when it is installed (never installed by the tests).
    #[test]
    fn agent_ps1_parses_when_pwsh_is_installed() {
        let Ok(out) = std::process::Command::new("pwsh").arg("-v").output() else {
            println!("SKIP: pwsh is not installed");
            return;
        };
        if !out.status.success() {
            println!("SKIP: pwsh does not run");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("agent.ps1");
        fs::write(&f, AGENT_PS1).unwrap();
        let check = format!(
            "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{}', [ref]$null, [ref]$e); if ($e.Count) {{ $e; exit 1 }}",
            f.display()
        );
        let out = std::process::Command::new("pwsh").args(["-NoProfile", "-Command", &check]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    }

    #[test]
    fn job_script_has_bom_preamble_command_and_epilogue_with_crlf() {
        let s = job_script("Get-Date");
        assert_eq!(
            s,
            "\u{feff}$ErrorActionPreference = \"Continue\"\r\n$ProgressPreference = \"SilentlyContinue\"\r\nGet-Date\r\n$global:__airc = if ($?) { 0 } elseif (Get-Variable -Name LASTEXITCODE -ErrorAction Ignore | Where-Object Value) { $LASTEXITCODE } else { 1 }\r\n"
        );
    }

    #[test]
    fn done_and_heartbeat_and_ids() {
        assert_eq!(parse_done("\u{feff}3\r\n"), 3);
        assert_eq!(parse_done("-1\r\n"), -1);
        assert_eq!(parse_done(""), 0);
        let h = Heartbeat::parse("1733650000 1733649990 4242 busy:x17336500000001\n").unwrap();
        assert_eq!(h.busy_with(), Some("x17336500000001"));
        assert_eq!(Heartbeat::parse("0000000000 1 2 exit").unwrap().epoch, 0);
        // Two generations made in the same second differ, have the same length and parse back from a heartbeat.
        let (a, b) = (new_generation(), new_generation());
        assert!(a != b && a.len() == 19 && b.len() == 19 && !a.contains(char::is_whitespace), "{a} {b}");
        assert_eq!(Heartbeat::parse(&format!("1765000000 {a} 42 idle")).unwrap().generation, a);
        assert!(Heartbeat::parse("").is_none());
        let a = new_job_id();
        let b = new_job_id();
        assert_ne!(a, b);
        let p = new_person_job_id();
        assert!(a.len() == 15 && p.len() == 16 && job_of_file(&format!("{p}.out")) == Some(p.as_str()), "agent.ps1 compares with 15");
        assert!(is_generation(&new_generation()) && !is_generation("stop") && !is_generation("1765000000-ABCDEF01") && !is_generation("1765000000/../../x"));
        assert_eq!(job_of_file(&format!("{a}.out")), Some(a.as_str()));
        assert_eq!(job_of_file("xabc.out"), None);
        assert_eq!(job_of_file("notes.txt"), None);
    }

    #[test]
    fn the_log_shows_only_this_conversations_entries() {
        let mut log = String::from(BOM);
        log.push_str(&ps_log_entry("t1", "aaaaaaaa", "x1", "0", "Get-Date", "today"));
        log.push_str(&ps_log_entry("t2", "bbbbbbbb", "x2", "1", "Get-Item q", "secret of b\n"));
        log.push_str(&ps_log_entry("t3", "aaaaaaaa", "x3", "0", "hostname", ""));
        let mine = ps_log_of(&log, "aaaaaaaa");
        assert!(mine.contains("PS> Get-Date\ntoday\n\n"));
        assert!(mine.contains("exec x3"));
        assert!(!mine.contains("secret of b"));
        let created = time::macros::datetime!(2026-12-08 10:05:09 UTC);
        assert_eq!(ps_log_name(created), "2026-12-08_10-05-09.log");
    }

    /// No key and no text of its own: everything goes through the checked Run box.
    #[test]
    fn windows_start_is_the_line_in_the_run_box() {
        assert_eq!(
            WorkerStart::WindowsRun.steps(),
            vec![StartStep::RunBox(r"powershell -ExecutionPolicy Bypass -WindowStyle Minimized -File \\tsclient\ai\agent.ps1".into())]
        );
        assert_eq!(WorkerStart::WindowsRun.script().unwrap().0, "agent.ps1");
    }

    /// A file of `size` bytes that takes no space on the disk (a hole after `start`), as the session can make one.
    fn huge(path: &Path, start: &str, size: u64) {
        fs::write(path, start).unwrap();
        fs::OpenOptions::new().write(true).open(path).unwrap().set_len(size).unwrap();
    }

    /// The session can write every file of the share. Files of 1 TiB: reading one whole would end the test.
    #[tokio::test]
    async fn files_of_any_size_are_read_in_bounds() {
        // Sparse on Linux; Windows takes the whole size from the disk.
        const SIZE: u64 = if cfg!(windows) { 1 << 28 } else { 1 << 40 };
        let dir = tempfile::tempdir().unwrap();
        let share = Share::new(dir.path());
        let gen = share.prepare_start(AGENT_FILE, AGENT_PS1.as_bytes()).unwrap();
        let beat = format!("{} {gen} 77 idle\n", epoch_secs());
        fs::write(share.path(ALIVE_FILE), &beat).unwrap();
        assert!(share.alive().await.running());
        huge(&share.path(ALIVE_FILE), &beat, SIZE);
        assert_eq!(share.alive().await, WorkerState::NotRunning);
        fs::write(share.path(ALIVE_FILE), &beat).unwrap();
        huge(&share.path(GEN_FILE), &format!("{gen}\n"), SIZE);
        assert!(!share.alive().await.running());

        let id = new_job_id();
        share.submit(&id, &gen, "conv-a", "Get-Date").unwrap();
        assert_eq!(share.done(&id).unwrap(), None);
        fs::write(share.result_file(&id, DONE_EXT), "0\r\n").unwrap();
        assert_eq!(share.done(&id).unwrap().as_deref(), Some("0\r\n"));
        huge(&share.result_file(&id, DONE_EXT), "0\r\n", SIZE);
        assert!(share.done(&id).is_err(), "an unknown exit code is not 0");
        huge(&share.result_file(&id, OWNER_EXT), "conv-a", SIZE);
        assert_eq!(share.owner_of(&id), None);

        fs::write(share.result_file(&id, OUT_EXT), "\u{feff}one\r\ntwo\r\n").unwrap();
        assert_eq!(share.output(&id), Some(Output { text: "one\ntwo\n".into(), cut_from: None }));
        huge(&share.result_file(&id, OUT_EXT), "one\r\ntwo\r\nthree", SIZE);
        assert_eq!(share.output(&id), Some(Output { text: "one\ntwo\n".into(), cut_from: Some(SIZE) }));
        huge(&share.path("x.log"), "start", SIZE);
        let (end, more) = read_end(&share.path("x.log"), 100).unwrap();
        assert_eq!((end.len(), more), (100, true));
        assert_eq!(read_end(&share.path(QUEUE_DIR).join("none"), 100).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn the_file_protocol_on_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let share = Share::new(dir.path());
        assert_eq!(share.alive().await, WorkerState::NotStarted);
        assert_eq!((WorkerState::NotEntered("x".into()).start_failure(), WorkerState::NotRunning.start_failure()), ("worker_not_entered", "worker_not_started"));
        let gen = share.prepare_start(AGENT_FILE, AGENT_PS1.as_bytes()).unwrap();
        assert_eq!(share.alive().await, WorkerState::NotRunning);
        fs::write(share.path(ALIVE_FILE), format!("{} {gen} 77 idle\n", epoch_secs())).unwrap();
        assert!(share.alive().await.running());
        // Another generation's heartbeat does not count.
        fs::write(share.path(ALIVE_FILE), format!("{} 1 77 idle\n", epoch_secs())).unwrap();
        assert_eq!(share.alive().await, WorkerState::NotRunning);
        // A new start overwrites the heartbeat instead of deleting it.
        let gen = share.prepare_start(AGENT_FILE, AGENT_PS1.as_bytes()).unwrap();
        assert!(fs::read_to_string(share.path(ALIVE_FILE)).unwrap().starts_with("0000000000 "));
        let id = new_job_id();
        assert!(share.submit(&id, "../stop", "conv-a", "Get-Date").is_err() && !share.waiting(&id));
        share.submit(&id, &gen, "conv-a", "Get-Date").unwrap();
        assert!(share.waiting(&id));
        assert_eq!(fs::read_to_string(share.path(LEDGER_FILE)).unwrap(), format!("{id} {gen}\n"));
        assert_eq!(share.owner_of(&id).as_deref(), Some("conv-a"));
        assert!(!share.result_file(&id, "tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(share.queue()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // A new worker gets the job that still waits; its name does not fit the old one any more.
        let next = share.prepare_start(AGENT_FILE, AGENT_PS1.as_bytes()).unwrap();
        assert_eq!(share.waiting_jobs().into_iter().map(|(i, g, _)| (i, g)).collect::<Vec<_>>(), [(id.clone(), next)]);
        assert!(share.withdraw(&id));
        assert!(!share.withdraw(&id));
        assert!(share.stop().unwrap());
        assert_eq!(fs::read_to_string(share.path(GEN_FILE)).unwrap(), "stop\n");
    }
}
