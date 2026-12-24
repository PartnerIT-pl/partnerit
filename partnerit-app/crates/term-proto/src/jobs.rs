//! Background jobs: port of `remote_start`, `cmd_start`, `job_status`, `cmd_jobs`, `cmd_log`, `cmd_wait`,
//! `cmd_follow`, `cmd_stop`, `cmd_clean` and `job_owned` (`tmux.sh:1660-1671`, `1919-2129`).
//!
//! The model is the original's, and so is everything on the far side, so a server sees the same files and
//! commands: the command travels base64-encoded (no quoting problems), lands in `<dir>/<id>.sh` and starts under
//! `setsid nohup bash`, so it survives a dropped connection and a closed terminal. The state is in files next to
//! it: `<id>.pid` (PID = process group), `<id>.log` (stdout and stderr), `<id>.rc` (exit code once finished) and
//! `<id>.wl` (the owning conversation's full identifier). `<dir>` is `$HOME/.ai-jobs` unless configured, expanded
//! on the far side. Templates never contain `exit`: they run in the user's login shell.
//!
//! Ownership: every operation on a job first reads `<id>.wl`; a job of another conversation is refused with code 10
//! and its results never reach this conversation. `jobs` and `clean` only count or touch the caller's own jobs.
//!
//! Deliberate difference: the status words the templates print are English (`FINISHED rc=0 time=3s`, `RUNNING
//! pid=..`, `INTERRUPTED`, `UNKNOWN`, `KILLED`, `NO JOB`, `removed`, `log_lines=`) instead of the original's Polish
//! (`ZAKONCZONE rc=0 czas=3s`, `DZIALA`, `PRZERWANE`, `NIEZNANE`, `UBITE`, `BRAK ZADANIA`, `usunieto`,
//! `linii_logu=`), because they are returned to the agent. The files they read are the same.
//!
//! Two more deliberate differences, both found by the shell matrix (`tests/shells.rs`):
//! * the templates run in the user's login shell, so their helper variables stay there after the call. The
//!   original's `S`, `o`, `f`, `j`, `s` and `p` overwrote a user's own variables of those names and stayed in the
//!   session; here they are named `__ai_*` (as the original's `__ai_t0`) and unset at the end of the template;
//! * `start` checks for `bash` first. The original requires bash on the server (`SKILL.md`), and without it the start
//!   template still ended with code 0 after `& sleep 0.5`: it handed out the id of a job that never ran, whose status
//!   was then `UNKNOWN`. Here the start fails with the reason (BusyBox systems often have no bash).

use crate::error::{SendKind, SessionEvent, TermError};
use crate::protocol::new_id;
use crate::session::TermSession;
use partnerit_identity::ConversationId;
use std::time::Duration;

/// Longest base64 text of a job command typed in one line (`cmd_start`).
pub const MAX_B64: usize = 8000;
/// Lines and columns read per `follow` poll (`head -n 400 | cut -c1-400`): a log larger than the history used to
/// push the start marker out.
pub const FOLLOW_CHUNK_LINES: usize = 400;

/// Deliberate difference from the original: the directory is closed to other accounts of the server, because the files hold
/// the command and all it prints. Not by a `umask`: it would reach the job, whose own files are the user's matter.
const START_TPL: &str = r#"command -v bash >/dev/null 2>&1 || { printf "%s\n" "bash was not found on the server: background jobs run in bash, so nothing was started. Run the work with run, or ask the user to install bash."; false; } && mkdir -p "@JOBS@" && chmod 700 "@JOBS@" && printf %s "@WL@" > "@JOBS@/@ID@.wl" && printf %s "@B64@" | base64 -d > "@JOBS@/@ID@.sh" && { __ai_S=setsid; command -v setsid >/dev/null 2>&1 || __ai_S=""; $__ai_S nohup bash -c 'printf "%s\n" $$ > "@JOBS@/@ID@.pid"; bash "@JOBS@/@ID@.sh"; printf %s $? > "@JOBS@/@ID@.rc"' > "@JOBS@/@ID@.log" 2>&1 < /dev/null & unset __ai_S; sleep 0.5; }"#;

/// `JOB_STATUS_TPL`: one status line. A finished job carries `time=<s>` measured on the far side (mtime of
/// `<id>.pid` at start to mtime of `<id>.rc` at the end, one clock; GNU or BSD `stat`).
/// Deliberate difference: the result file is looked for again when the process is gone. A job that ends between the two
/// looks was called interrupted.
const STATUS_TPL: &str = r#"if [ -f "@JOBS@/@ID@.rc" ]; then __ai_t0=$(stat -c %Y "@JOBS@/@ID@.pid" 2>/dev/null || stat -f %m "@JOBS@/@ID@.pid" 2>/dev/null); __ai_t1=$(stat -c %Y "@JOBS@/@ID@.rc" 2>/dev/null || stat -f %m "@JOBS@/@ID@.rc" 2>/dev/null); if [ -n "$__ai_t0" ] && [ -n "$__ai_t1" ]; then printf "FINISHED rc=%s time=%ss\n" "$(cat "@JOBS@/@ID@.rc")" "$((__ai_t1 - __ai_t0))"; else printf "FINISHED rc=%s\n" "$(cat "@JOBS@/@ID@.rc")"; fi; unset __ai_t0 __ai_t1; elif [ -f "@JOBS@/@ID@.pid" ] && kill -0 "$(cat "@JOBS@/@ID@.pid")" 2>/dev/null; then printf "RUNNING pid=%s\n" "$(cat "@JOBS@/@ID@.pid")"; elif [ -s "@JOBS@/@ID@.rc" ]; then printf "FINISHED rc=%s\n" "$(cat "@JOBS@/@ID@.rc")"; elif [ -f "@JOBS@/@ID@.pid" ]; then printf "INTERRUPTED\n"; else printf "UNKNOWN\n"; fi"#;

/// `cmd_jobs`: no GNU-isms (`find -printf`, `stat -c` alone), the far side may be FreeBSD.
const JOBS_TPL: &str = r#"__ai_o=0; if [ -d "@JOBS@" ]; then for __ai_f in "@JOBS@"/*.pid; do [ -e "$__ai_f" ] || continue; __ai_j="${__ai_f##*/}"; __ai_j="${__ai_j%.pid}"; [ "$(cat "@JOBS@/$__ai_j.wl" 2>/dev/null)" = "@WL@" ] || { __ai_o=$((__ai_o+1)); continue; }; if [ -f "@JOBS@/$__ai_j.rc" ]; then __ai_t0=$(stat -c %Y "@JOBS@/$__ai_j.pid" 2>/dev/null || stat -f %m "@JOBS@/$__ai_j.pid" 2>/dev/null); __ai_t1=$(stat -c %Y "@JOBS@/$__ai_j.rc" 2>/dev/null || stat -f %m "@JOBS@/$__ai_j.rc" 2>/dev/null); if [ -n "$__ai_t0" ] && [ -n "$__ai_t1" ]; then __ai_s=$(printf "FINISHED rc=%s time=%ss" "$(cat "@JOBS@/$__ai_j.rc")" "$((__ai_t1 - __ai_t0))"); else __ai_s="FINISHED rc=$(cat "@JOBS@/$__ai_j.rc")"; fi; unset __ai_t0 __ai_t1; elif kill -0 "$(cat "@JOBS@/$__ai_j.pid")" 2>/dev/null; then __ai_s="RUNNING pid=$(cat "@JOBS@/$__ai_j.pid")"; elif [ -s "@JOBS@/$__ai_j.rc" ]; then __ai_s="FINISHED rc=$(cat "@JOBS@/$__ai_j.rc")"; else __ai_s="INTERRUPTED"; fi; printf "%s %s %s log_lines=%s\n" "$__ai_j" "$__ai_s" "$( { stat -c %y "@JOBS@/$__ai_j.log" 2>/dev/null || stat -f %Sm -t "%F %T" "@JOBS@/$__ai_j.log" 2>/dev/null; } | cut -d. -f1)" "$(wc -l < "@JOBS@/$__ai_j.log" 2>/dev/null | tr -d " ")"; done; [ "$__ai_o" -gt 0 ] && printf "(+%s jobs of other conversations - not shown)\n" "$__ai_o"; else printf "NO JOBS (the jobs directory does not exist)\n"; fi; unset __ai_o __ai_f __ai_j __ai_s"#;

const OWNED_TPL: &str = r#"cat "@JOBS@/@ID@.wl" 2>/dev/null; printf "\n""#;

const LOG_TPL: &str = r#"tail -n @N@ "@JOBS@/@ID@.log" 2>&1; printf -- "--- status: "; "#;

const FOLLOW_TPL: &str = r#"tail -n +@N@ "@JOBS@/@ID@.log" 2>/dev/null | head -n 400 | cut -c1-400; printf "\n__AISTAT__ "; "#;

/// `cmd_stop`: under `setsid` the job's bash leads its process group (PID = PGID), so the whole tree is ended.
const STOP_TPL: &str = r#"if [ -f "@JOBS@/@ID@.pid" ]; then __ai_p="$(cat "@JOBS@/@ID@.pid")"; kill -TERM -"$__ai_p" 2>/dev/null || kill -TERM "$__ai_p" 2>/dev/null; sleep 2; kill -KILL -"$__ai_p" 2>/dev/null; printf "KILLED %s\n" "$__ai_p"; else printf "NO JOB @ID@\n"; fi; unset __ai_p"#;

const CLEAN_TPL: &str = r#"if [ -d "@JOBS@" ]; then for __ai_f in "@JOBS@"/*.rc; do [ -e "$__ai_f" ] || continue; __ai_j="${__ai_f##*/}"; __ai_j="${__ai_j%.rc}"; [ "$(cat "@JOBS@/$__ai_j.wl" 2>/dev/null)" = "@WL@" ] || continue; rm -f "@JOBS@/$__ai_j.wl"; rm -f "@JOBS@/$__ai_j.sh" "@JOBS@/$__ai_j.log" "@JOBS@/$__ai_j.pid" "@JOBS@/$__ai_j.rc"; printf "removed %s\n" "$__ai_j"; done; else printf "NO JOBS\n"; fi; unset __ai_f __ai_j"#;

/// State of one job as the status template reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobState {
    Running { pid: u32 },
    Finished { exit_code: i32, secs: Option<u64> },
    /// The process is gone without an exit code (killed, machine restarted).
    Interrupted,
    /// No files of this job.
    Unknown,
}

impl JobState {
    /// Reads `RUNNING pid=..`, `FINISHED rc=.. [time=..s]`, `INTERRUPTED`, `UNKNOWN`.
    pub fn parse(line: &str) -> Option<JobState> {
        let mut w = line.split_whitespace();
        match w.next()? {
            "RUNNING" => Some(JobState::Running { pid: w.next()?.strip_prefix("pid=")?.parse().ok()? }),
            "FINISHED" => {
                let exit_code = w.next()?.strip_prefix("rc=")?.parse().ok()?;
                let secs = w.next().and_then(|t| t.strip_prefix("time=")).and_then(|t| t.strip_suffix('s')).and_then(|t| t.parse().ok());
                Some(JobState::Finished { exit_code, secs })
            }
            "INTERRUPTED" => Some(JobState::Interrupted),
            "UNKNOWN" => Some(JobState::Unknown),
            _ => None,
        }
    }

    /// The status line, as the template prints it.
    pub fn text(&self) -> String {
        match self {
            JobState::Running { pid } => format!("RUNNING pid={pid}"),
            JobState::Finished { exit_code, secs: Some(s) } => format!("FINISHED rc={exit_code} time={s}s"),
            JobState::Finished { exit_code, secs: None } => format!("FINISHED rc={exit_code}"),
            JobState::Interrupted => "INTERRUPTED".into(),
            JobState::Unknown => "UNKNOWN".into(),
        }
    }

    pub fn is_final(&self) -> bool {
        !matches!(self, JobState::Running { .. })
    }

    /// What `wait` returned: the job's exit code, 1 for an interrupted or unknown job.
    pub fn exit_code(&self) -> i32 {
        match self {
            JobState::Finished { exit_code, .. } => *exit_code,
            _ => 1,
        }
    }
}

/// One line of `jobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobEntry {
    pub id: String,
    pub state: JobState,
    /// Modification time of the log, `YYYY-MM-DD HH:MM:SS` on the far side.
    pub log_modified: String,
    pub log_lines: Option<u64>,
}

/// Result of `jobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobList {
    pub entries: Vec<JobEntry>,
    /// Jobs of other conversations: counted, not shown.
    pub others: u32,
    /// The jobs directory does not exist.
    pub no_directory: bool,
    /// The text as printed on the far side.
    pub text: String,
}

/// Result of `log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobLog {
    /// The last lines of the log and the status line (`--- status: ...`).
    pub text: String,
    pub state: Option<JobState>,
}

/// How `follow` ended. The original printed it as the last line, `__AIJOB__ <id> <state>`: silence never means
/// success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowEnd {
    /// Finished, interrupted or unknown.
    Ended(JobState),
    /// Could not follow (`BLAD` in the original): the job may still run.
    Error { exit_code: i32, message: String },
}

impl FollowEnd {
    /// The final event line of the original (`__AIJOB__ <id> <state>`, `ERROR` for `BLAD`).
    pub fn event_line(&self, id: &str) -> String {
        match self {
            FollowEnd::Ended(s) => format!("__AIJOB__ {id} {}", s.text()),
            FollowEnd::Error { message, .. } => format!("__AIJOB__ {id} ERROR {message}"),
        }
    }

    /// 0 for a finished job, 1 for an interrupted or unknown one or a lost terminal, 10 for a foreign job.
    pub fn exit_code(&self) -> i32 {
        match self {
            FollowEnd::Ended(JobState::Finished { .. }) => 0,
            FollowEnd::Ended(_) => 1,
            FollowEnd::Error { exit_code, .. } => *exit_code,
        }
    }
}

/// `job-<hex>`: the only accepted form of a job id (the original's `^job-[0-9a-f]+$`).
pub fn valid_job_id(id: &str) -> bool {
    id.strip_prefix("job-").is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// The form in which a job's command stands in the line typed into the terminal.
pub fn payload(cmd: &str) -> String {
    base64(format!("{cmd}\n").as_bytes())
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// `rj`: puts the jobs directory into a template. A placeholder, not interpolation: `$HOME` must expand on the far
/// side.
/// The id of a job that is about to be started.
pub fn new_job_id() -> String {
    format!("job-{}", new_id())
}

/// Whether `line` is the line this module types to start `job`: it names the job's log because it writes it. A command
/// that only mentions the job's files is not one.
pub fn starts_job(line: &str, job: &str) -> bool {
    line.contains(&START_TPL[..START_TPL.find("; }").unwrap_or(0)]) && line.contains(&format!("/{job}.wl\" && printf %s \""))
}

fn fill(tpl: &str, dir: &str, pairs: &[(&str, &str)]) -> String {
    let mut s = tpl.to_string();
    for (k, v) in pairs {
        s = s.replace(k, v);
    }
    s.replace("@JOBS@", dir)
}

/// The output without the trailing newlines (what `$(...)` and `head -1 | tr -d '\r'` saw).
fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").replace('\r', "")
}

impl TermSession {
    fn status_tpl(&self, id: &str) -> String {
        fill(STATUS_TPL, &self.cfg.jobs_dir, &[("@ID@", id)])
    }

    /// Port of `job_owned`/`require_job_owned`: refuses with code 10 unless `<id>.wl` names `owner`.
    async fn require_job_owned(&self, lock: &crate::session::Locked<'_>, owner: &ConversationId, id: &str) -> Result<(), TermError> {
        if !valid_job_id(id) {
            return Err(TermError::Usage(format!("`job` is '{id}', but a job id looks like job- and hexadecimal digits (as tmux_ssh_start returned it): jobs are looked up by id on the server. Nothing was done. Take the id from tmux_ssh_jobs.")));
        }
        let p = self.exec_internal(lock, &fill(OWNED_TPL, &self.cfg.jobs_dir, &[("@ID@", id)])).await?;
        if first_line(&p.output) == owner.as_str() {
            Ok(())
        } else {
            Err(TermError::NotOwner { job: id.to_string() })
        }
    }

    /// Port of `cmd_start`: starts `cmd` in the background and returns the job id.
    pub async fn job_start(&self, owner: &ConversationId, cmd: &str, force: bool) -> Result<String, TermError> {
        let id = new_job_id();
        self.job_start_as(owner, &id, cmd, force).await.map(|()| id)
    }

    /// [`TermSession::job_start`] with an id made before ([`new_job_id`]): the job may run although the start ended with an
    /// error (a timeout), and then only the caller knows which command its log belongs to.
    pub async fn job_start_as(&self, owner: &ConversationId, id: &str, cmd: &str, force: bool) -> Result<(), TermError> {
        if cmd.trim().is_empty() {
            return Err(TermError::Usage("`command` is empty: start needs a command to run in the background. Nothing was started. Give the command line.".into()));
        }
        self.cfg.pre_send.check(&crate::error::SendRequest { kind: SendKind::Start, text: cmd, typed: None, force }).map_err(|reason| {
            self.cfg.observer.event(&SessionEvent::Refused { reason: &reason });
            TermError::Blocked { reason }
        })?;
        let b64 = payload(cmd);
        if b64.len() > MAX_B64 {
            return Err(TermError::Usage(format!(
                "the command is too long to send in one line ({} bytes after base64, the most is {MAX_B64}): the terminal takes the command as one line and a longer one would be cut or garbled on the way. Nothing was started. Put it in a script on the far side and start \"bash /path/script.sh\".",
                b64.len()
            )));
        }
        let lock = self.lock().await?;
        self.refuse_after_turn()?;
        self.cfg.observer.event(&SessionEvent::Sent { kind: SendKind::Start, text: cmd, line: None, typed: None });
        let tpl = fill(START_TPL, &self.cfg.jobs_dir, &[("@B64@", &b64), ("@WL@", owner.as_str()), ("@ID@", id)]);
        let p = self.exec_internal(&lock, &tpl).await?;
        if p.exit_code != 0 {
            return Err(TermError::JobStartFailed { rc: p.exit_code, output: p.output });
        }
        Ok(())
    }

    /// Port of `cmd_jobs`: the caller's jobs and their state; other conversations' jobs only counted.
    pub async fn jobs(&self, owner: &ConversationId) -> Result<JobList, TermError> {
        let lock = self.lock().await?;
        let p = self.exec_internal(&lock, &fill(JOBS_TPL, &self.cfg.jobs_dir, &[("@WL@", owner.as_str())])).await?;
        let mut list = JobList { entries: Vec::new(), others: 0, no_directory: false, text: p.output.clone() };
        for line in p.output.lines() {
            if let Some(n) = line.strip_prefix("(+").and_then(|r| r.split_whitespace().next()) {
                list.others = n.parse().unwrap_or(0);
                continue;
            }
            if line.starts_with("NO JOBS") {
                list.no_directory = true;
                continue;
            }
            // "<job> <STATE> [pid=|rc=] [time=] <date> <time> log_lines=<n>"
            let mut w = line.split_whitespace();
            let Some(id) = w.next().filter(|j| j.starts_with("job-")) else { continue };
            let rest: Vec<&str> = w.collect();
            let mut k = 1;
            if rest.get(1).is_some_and(|s| s.starts_with("pid=") || s.starts_with("rc=")) {
                k = 2;
                if rest.get(2).is_some_and(|s| s.starts_with("time=")) {
                    k = 3;
                }
            }
            let Some(state) = JobState::parse(&rest[..k.min(rest.len())].join(" ")) else { continue };
            let log_lines = rest.last().and_then(|s| s.strip_prefix("log_lines=")).and_then(|n| n.parse().ok());
            let modified = rest[k.min(rest.len())..rest.len().saturating_sub(1)].join(" ");
            list.entries.push(JobEntry { id: id.to_string(), state, log_modified: modified, log_lines });
        }
        Ok(list)
    }

    /// Port of `cmd_log`: the last `n` lines of the job's log and its status.
    pub async fn job_log(&self, owner: &ConversationId, id: &str, n: usize) -> Result<JobLog, TermError> {
        let lock = self.lock().await?;
        self.require_job_owned(&lock, owner, id).await?;
        let n = n.to_string();
        let tpl = fill(&format!("{LOG_TPL}{STATUS_TPL}"), &self.cfg.jobs_dir, &[("@ID@", id), ("@N@", &n)]);
        let p = self.exec_internal(&lock, &tpl).await?;
        // From the last occurrence, not only at a line start: a log that ends without a newline has the status
        // glued to its last line. (The original's `sed -n 's/^--- status: //p'` missed the status then.)
        let state = p.output.rfind("--- status: ").and_then(|i| JobState::parse(p.output[i + "--- status: ".len()..].lines().next().unwrap_or("")));
        Ok(JobLog { text: p.output, state })
    }

    async fn job_status(&self, lock: &crate::session::Locked<'_>, id: &str) -> Result<JobState, TermError> {
        let p = self.exec_internal(lock, &self.status_tpl(id)).await?;
        let line = first_line(&p.output);
        JobState::parse(&line).ok_or_else(|| TermError::Protocol { reason: format!("unreadable job status: {line:?}.") })
    }

    /// Port of `cmd_wait`: polls until the job ends. `Ok` carries the final state ([`JobState::exit_code`] is
    /// what `wait` returned); a job still running after `timeout` gives [`TermError::Timeout`] (code 5).
    pub async fn job_wait(&self, owner: &ConversationId, id: &str, timeout: Option<Duration>) -> Result<JobState, TermError> {
        let timeout = timeout.unwrap_or(self.cfg.default_timeout);
        {
            let lock = self.lock().await?;
            self.require_job_owned(&lock, owner, id).await?;
        }
        let mut waited = Duration::ZERO;
        loop {
            let st = {
                let lock = self.lock().await?;
                self.job_status(&lock, id).await?
            };
            if st.is_final() {
                return Ok(st);
            }
            // The original's poll period (`sleep "$POLL"`): the job runs on the far side, there is nothing to
            // wait on but its files.
            tokio::time::sleep(self.cfg.poll).await;
            waited += self.cfg.poll;
            if waited >= timeout {
                return Err(TermError::Timeout { what: format!("({} s): job {id} is still running after the wait: {}", timeout.as_secs(), st.text()), blocked: false });
            }
        }
    }

    /// Port of `cmd_follow`: calls `on_line` for each new log line and returns how it ended. Every refusal is an
    /// end, never silence.
    pub async fn job_follow(&self, owner: &ConversationId, id: &str, mut on_line: impl FnMut(&str)) -> FollowEnd {
        let err = |e: TermError, message: String| FollowEnd::Error { exit_code: e.exit_code(), message };
        {
            let lock = match self.lock().await {
                Ok(l) => l,
                Err(e) => return err(e, "the terminal is held by another operation".into()),
            };
            match self.require_job_owned(&lock, owner, id).await {
                Ok(()) => {}
                Err(e @ TermError::NotOwner { .. }) => return err(e, "the job does not belong to this conversation".into()),
                Err(e @ TermError::TerminalGone { .. }) => return err(e, "the terminal is gone".into()),
                Err(e) => return err(e, "reading the job failed".into()),
            }
        }
        let mut next: u64 = 1;
        loop {
            let tpl = fill(&format!("{FOLLOW_TPL}{STATUS_TPL}"), &self.cfg.jobs_dir, &[("@ID@", id), ("@N@", &next.to_string())]);
            let p = {
                let lock = match self.lock().await {
                    Ok(l) => l,
                    // The original: LOCK -> sleep POLL; continue (the terminal is busy for a moment).
                    Err(_) => continue,
                };
                match self.exec_internal(&lock, &tpl).await {
                    Ok(p) => p,
                    Err(e @ TermError::TerminalGone { .. }) => return err(e, "the terminal disappeared".into()),
                    Err(e) => return err(e, "reading the log failed".into()),
                }
            };
            // sed '/^__AISTAT__ /,$d' and $(...): the lines before the status line, without trailing newlines.
            let mut new: Vec<&str> = p.output.lines().take_while(|l| !l.starts_with("__AISTAT__ ")).collect();
            while new.last().is_some_and(|l| l.is_empty()) {
                new.pop();
            }
            let st = p.output.lines().find_map(|l| l.strip_prefix("__AISTAT__ ")).and_then(JobState::parse);
            if !new.is_empty() {
                for l in &new {
                    on_line(l);
                }
                next += new.len() as u64;
                // A full chunk: there may be more. Do not announce the end before the rest is read, or the tail of
                // the log (usually with the error) would be lost.
                if new.len() >= FOLLOW_CHUNK_LINES {
                    continue;
                }
            }
            match st {
                Some(s) if s.is_final() => return FollowEnd::Ended(s),
                Some(_) => {}
                None => return FollowEnd::Error { exit_code: crate::error::exit_code::PROTOCOL, message: "unreadable job status".into() },
            }
            tokio::time::sleep(self.cfg.poll).await;
        }
    }

    /// Port of `cmd_stop`: ends the job's whole process group.
    pub async fn job_stop(&self, owner: &ConversationId, id: &str) -> Result<String, TermError> {
        let lock = self.lock().await?;
        self.require_job_owned(&lock, owner, id).await?;
        self.cfg.observer.event(&SessionEvent::Sent { kind: SendKind::Start, text: &format!("stop {id}"), line: None, typed: None });
        let p = self.exec_internal(&lock, &fill(STOP_TPL, &self.cfg.jobs_dir, &[("@ID@", id)])).await?;
        Ok(p.output)
    }

    /// Port of `cmd_clean`: removes the files of the caller's finished jobs.
    pub async fn jobs_clean(&self, owner: &ConversationId) -> Result<String, TermError> {
        let lock = self.lock().await?;
        let p = self.exec_internal(&lock, &fill(CLEAN_TPL, &self.cfg.jobs_dir, &[("@WL@", owner.as_str())])).await?;
        Ok(p.output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `kill` stands for a job that writes its result and ends just before it is looked for.
    #[cfg(unix)]
    #[test]
    fn a_job_that_ends_during_the_check_is_finished() {
        let dir = std::env::temp_dir().join(format!("partnerit-job-race-{}", std::process::id()));
        let d = dir.display().to_string();
        for tpl in [STATUS_TPL, JOBS_TPL] {
            std::fs::create_dir_all(&dir).unwrap();
            for (name, text) in [("j.pid", "1"), ("j.wl", "me"), ("j.log", "")] {
                std::fs::write(dir.join(name), text).unwrap();
            }
            let script = format!("kill() {{ printf 3 > '{d}/j.rc'; return 1; }}\n{}", tpl.replace("@JOBS@", &d).replace("@ID@", "j").replace("@WL@", "me"));
            let out = std::process::Command::new("sh").args(["-c", &script]).output().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(text.contains("FINISHED rc=3") && !text.contains("INTERRUPTED"), "{text}");
        }
    }

    #[test]
    fn states_parse_and_print() {
        for s in ["RUNNING pid=42", "FINISHED rc=3 time=7s", "FINISHED rc=0", "INTERRUPTED", "UNKNOWN"] {
            assert_eq!(JobState::parse(s).unwrap().text(), s);
        }
        assert_eq!(JobState::parse("FINISHED rc=3 time=7s").unwrap().exit_code(), 3);
        assert_eq!(JobState::Interrupted.exit_code(), 1);
        assert!(JobState::parse("ZAKONCZONE rc=0").is_none());
    }

    #[test]
    fn job_ids() {
        assert!(valid_job_id("job-1a2b3c4d12345"));
        for bad in ["job-", "job-XYZ", "job-12;rm", "x-12", "job-1A"] {
            assert!(!valid_job_id(bad), "{bad}");
        }
    }

    #[test]
    fn base64_matches_coreutils() {
        assert_eq!(base64(b"echo hi\n"), "ZWNobyBoaQo=");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b""), "");
        assert_eq!(base64("zażółć\n".as_bytes()), "emHFvMOzxYLEhwo=");
    }

    #[test]
    fn templates_keep_the_remote_layout() {
        let t = fill(START_TPL, "$HOME/.ai-jobs", &[("@B64@", "ZWNobyBoaQo="), ("@WL@", "conv-1234"), ("@ID@", "job-ab12")]);
        assert!(t.contains(r#"printf %s "conv-1234" > "$HOME/.ai-jobs/job-ab12.wl""#));
        assert!(t.contains(r#"base64 -d > "$HOME/.ai-jobs/job-ab12.sh""#));
        assert!(t.contains(r#"> "$HOME/.ai-jobs/job-ab12.log" 2>&1 < /dev/null &"#));
        assert!(!t.contains('@'));
        for tpl in [STATUS_TPL, JOBS_TPL, STOP_TPL, CLEAN_TPL, LOG_TPL, FOLLOW_TPL, OWNED_TPL, START_TPL] {
            assert!(!tpl.contains("exit"), "templates run in the login shell and must not contain exit");
        }
    }

    #[test]
    fn follow_end_lines() {
        assert_eq!(FollowEnd::Ended(JobState::Finished { exit_code: 0, secs: Some(1) }).event_line("job-1"), "__AIJOB__ job-1 FINISHED rc=0 time=1s");
        let e = FollowEnd::Error { exit_code: 10, message: "the job does not belong to this conversation".into() };
        assert_eq!(e.exit_code(), 10);
        assert!(e.event_line("job-1").starts_with("__AIJOB__ job-1 ERROR "));
    }
}
