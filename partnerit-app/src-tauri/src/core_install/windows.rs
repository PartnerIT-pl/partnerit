//! One run of an installation on a Windows account over RDP (`core_install`): one logon with the PowerShell worker
//! (`rdp_link::WorkerSession`; the probe's connection, kept for the run, when there is one), the file put on the connection's drive, one worker job per step. A job's output
//! arrives when the job ends (the worker writes it then), so a Windows step shows its output at its end. The run's
//! connection goes to the sink while it is open, so the page can show the session; the `uac_install` job of
//! `elevated_uac` waits for the person's answer to the UAC prompt in it ([`UAC_WAIT`]).

use super::plan::{parse_windows_probe, windows_probe, Place, Step, WindowsFacts, UAC_ACCEPTED, UAC_DEADLINE_SECS};
use super::run::{Outcome, Sink};
use crate::rdp_link::{RdpLinks, RdpTarget, WorkerSession};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How long one job may take (copying, checking and extracting the `.zip`).
const JOB_LIMIT: Duration = Duration::from_secs(10 * 60);
/// The marker of the install job's own result line (`plan::windows_install`).
const MARK: &str = "partnerit-install: ";

/// The marker of the stop job's own result line (`plan::windows_stop_core`).
const STOP_MARK: &str = "partnerit-stop: ";

/// What the install job's output says: `Ok(())`, or the reason it gave.
pub fn install_result(output: &str) -> Result<(), String> {
    marked_result(output, MARK)
}

/// What the last line of `output` that starts with `mark` says.
fn marked_result(output: &str, mark: &str) -> Result<(), String> {
    for l in output.lines().rev() {
        if let Some(r) = l.trim().strip_prefix(mark) {
            return if r == "ok" { Ok(()) } else { Err(r.strip_prefix("failed ").unwrap_or(r).to_string()) };
        }
    }
    Err("the job ended without its result line".into())
}

/// The version `partnerit-core.exe --version` printed.
pub fn version_of(output: &str) -> Option<String> {
    output.lines().rev().find_map(|l| l.trim().strip_prefix("partnerit-core ").map(str::to_string))
}

/// The rest of the last line of `output` that starts with `key`, when it is not empty.
fn said(output: &str, key: &str) -> Option<String> {
    output.lines().rev().find_map(|l| l.trim().strip_prefix(key).map(str::to_string)).filter(|s| !s.is_empty())
}

/// How long the RDP probe's job may take.
const PROBE_LIMIT: Duration = Duration::from_secs(60);

/// How long the probe's connection is kept for the run (job-ds8r): the person reads the plan and may pick a file.
pub const KEPT_AFTER_PROBE: Duration = Duration::from_secs(15 * 60);
/// How long the run's connection is kept for the new core's first link (`core_register_rdp`) after the core was
/// installed for the account that signed in. The first link needs the connection's worker although the core already runs
/// ([`start_core`]): the core does not know this window's key yet, and its pairing code comes out of the session only
/// through the worker. A link that signs in again has to start another worker by typing into the Run box. So the
/// connection stays for as long as a person may leave the wizard at its last step (5 minutes until v0.3.1; the owner linked
/// a core 28 minutes after its installation, job-28ir); the wizard closes it when it ends.
pub const KEPT_AFTER_RUN: Duration = Duration::from_secs(60 * 60);

/// Where a run's connection goes when the run ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// Closed.
    Close,
    /// Kept for the new core's first link ([`KEPT_AFTER_RUN`]) when the core was installed; closed otherwise.
    KeepForLink,
}

/// The RDP probe: one logon to the account's Windows session with the worker and the read-only job
/// (`plan::windows_probe`). The account's password goes only into the RDP client. The connection is then kept for the
/// run of the same wizard (`owner`, [`KEPT_AFTER_PROBE`]), so the run does not ask for the password again (job-ds8r);
/// a failed job closes it. `stop` ends the logon or the job early (the person cancelled): a logon dropped half-way
/// withdraws its questions and closes its connection.
pub async fn probe(rdp: &Arc<RdpLinks>, owner: &str, session: &str, target: &RdpTarget, stop: impl std::future::Future<Output = ()>) -> Result<WindowsFacts, (String, Option<String>)> {
    let cancelled = || ("install_probe_cancelled".to_string(), None);
    tokio::pin!(stop);
    let ws = tokio::select! {
        r = rdp.worker_session(session, target) => r.map_err(|e| (e.code().to_string(), Some(e.to_string())))?,
        _ = &mut stop => return Err(cancelled()),
    };
    let command = windows_probe().join("\r\n");
    let job = tokio::select! {
        r = ws.run(&command, PROBE_LIMIT) => Some(r),
        _ = &mut stop => None,
    };
    let Some(job) = job else {
        ws.close().await;
        return Err(cancelled());
    };
    let facts = job.as_ref().ok().and_then(|(_, out)| parse_windows_probe(out.expose()));
    match facts {
        Some(_) => rdp.keep(owner, target, ws, KEPT_AFTER_PROBE),
        None => ws.close().await,
    }
    job.map_err(|e| (e.code().to_string(), Some(e.to_string())))?;
    facts.ok_or_else(|| ("windows_probe_incomplete".to_string(), Some("the probe's job did not run to its end".into())))
}

/// Runs the Windows steps over the connection the probe kept for `target`, or a new logon when none is kept (another
/// account, the time ran out, the wizard was closed meanwhile). `after`: whether the connection is kept for the new
/// core's link once the core is installed.
#[allow(clippy::too_many_arguments)]
pub async fn run(rdp: &Arc<RdpLinks>, owner: &str, session: &str, target: &RdpTarget, person: Option<&RdpTarget>, after: After, steps: &[Step], file: &Path, version: &str, sink: Arc<dyn Sink>, mut cancel: watch::Receiver<bool>) -> Outcome {
    let name = match file.file_name() {
        Some(n) => n.to_owned(),
        None => return Outcome::failed("file_unreadable", None, None),
    };
    // `stop_old_core` of `elevated_login` runs first, over the person's connection, which is closed after
    // it.
    for s in steps.iter().filter(|s| s.place == Place::RemoteWindows && s.kind == "stop_old_core") {
        sink.step(s.id, "running", None);
        let command = s.commands.join("\r\n");
        tokio::select! {
            _ = stop_persons_core(rdp, owner, person, &command, s.id, sink.as_ref()) => {}
            _ = cancel.changed() => return Outcome::Cancelled { step: Some(s.id) },
        }
    }
    // The administrator's logon starts after the person's connection has ended. A client Windows has one session at a time,
    // and while the person's is still connected it ends the administrator's logon after half a minute (`rdp_logon_ended`,
    // each time on the win11 VM). A Windows Server would let both stay; the person signs in again there for the link.
    if let Some(person) = person {
        rdp.close_kept_to_other(person, target).await;
    }
    let opened = tokio::select! {
        s = rdp.kept_or_worker_session(session, target) => s,
        _ = cancel.changed() => return Outcome::Cancelled { step: None },
    };
    let ws = match opened {
        Ok((ws, _)) => ws,
        Err(e) => return Outcome::failed(e.code(), None, Some(e.to_string())),
    };
    // The page may show this session to the person while it is open (the UAC prompt of `elevated_uac`).
    sink.session(Some(ws.session().clone()));
    let outcome = async {
        if let Err(e) = tokio::fs::copy(file, ws.drive().join(&name)).await {
            return Outcome::failed("file_unreadable", None, Some(e.to_string()));
        }
        let mut found = None;
        let (mut runs, mut expected) = (None, None);
        let mut uac_told = false;
        for s in steps.iter().filter(|s| s.place == Place::RemoteWindows && s.kind != "stop_old_core") {
            sink.step(s.id, "running", None);
            let command = s.commands.join("\r\n");
            let job = if s.kind == "uac_install" {
                match uac_job(&ws, &command, s.id, sink.as_ref(), &mut cancel).await {
                    UacWait::Ended(r, told) => {
                        uac_told = told;
                        r
                    }
                    UacWait::Cancelled => return Outcome::Cancelled { step: Some(s.id) },
                    UacWait::TimedOut => {
                        sink.step(s.id, "failed", None);
                        return Outcome::failed("windows_uac_timeout", Some(s.id), Some(UAC_TIMED_OUT.into()));
                    }
                }
            } else {
                tokio::select! {
                    r = ws.run(&command, JOB_LIMIT) => r,
                    _ = cancel.changed() => return Outcome::Cancelled { step: Some(s.id) },
                }
            };
            let (rc, out) = match job {
                Ok(r) => r,
                Err(e) => {
                    sink.step(s.id, "failed", None);
                    return Outcome::failed(e.code(), Some(s.id), Some(e.to_string()));
                }
            };
            for l in out.expose().lines().filter(|l| !l.trim().is_empty()) {
                sink.output(s.id, l);
            }
            let ok = match s.kind {
                "install_file" => install_result(out.expose()),
                "uac_install" => match install_result(out.expose()) {
                    Ok(()) => {
                        if !uac_told {
                            sink.uac(s.id, "accepted");
                        }
                        Ok(())
                    }
                    Err(why) => match uac_refusal(&why) {
                        Some((code, state, detail)) => {
                            sink.uac(s.id, state);
                            sink.step(s.id, "failed", Some(rc));
                            return Outcome::failed(code, Some(s.id), Some(detail));
                        }
                        None => Err(why),
                    },
                },
                "check_elevation" => match install_result(out.expose()) {
                    Ok(()) => Ok(()),
                    // Nothing was copied yet: the run ends with what the person can do about it.
                    Err(why) => {
                        sink.step(s.id, "failed", Some(rc));
                        let (code, detail) = match why.as_str() {
                            "not_administrator" => ("windows_not_administrator", "the account is not in the Administrators group"),
                            _ => ("windows_elevation_needs_consent", "the session of this administrator is not elevated (UAC): Windows raises it only through the UAC prompt on the session's screen"),
                        };
                        return Outcome::failed(code, Some(s.id), Some(detail.into()));
                    }
                },
                "verify" => {
                    found = version_of(out.expose());
                    runs = said(out.expose(), "found ");
                    expected = said(out.expose(), "expected ");
                    found.as_ref().map(|_| ()).ok_or_else(|| "partnerit-core.exe did not answer --version".to_string())
                }
                _ => Ok(()),
            };
            if let Err(why) = ok {
                sink.step(s.id, "failed", Some(rc));
                return Outcome::failed("step_failed", Some(s.id), Some(why));
            }
            sink.step(s.id, "done", Some(rc));
        }
        match found {
            // The worker would run another core first (a per-user one before the one in Program Files).
            Some(_) if runs.as_deref().map(str::to_ascii_lowercase) != expected.as_deref().map(str::to_ascii_lowercase) => {
                Outcome::Failed { code: "core_shadowed".into(), step: None, detail: runs, version: Some(version.to_string()) }
            }
            // The `.zip` of `version` was installed (its name and SHA-256 were checked) and the program answers; what
            // it reports is not the version (every binary up to v0.2.2 says the workspace's `0.1.0`).
            Some(r) => Outcome::Installed { version: version.to_string(), core_reports: Some(r), path: runs },
            None => Outcome::failed("core_not_found", None, None),
        }
    }
    .await;
    // The installation's files leave the connection's drive: a kept connection's drive then holds only the worker's.
    let _ = tokio::fs::remove_file(ws.drive().join(&name)).await;
    let _ = tokio::fs::remove_file(ws.drive().join(UAC_ACCEPTED)).await;
    let mut keep = after == After::KeepForLink && matches!(outcome, Outcome::Installed { .. });
    if keep {
        // The page's views end first (their `closed` message), then the session draws nothing again.
        sink.session(None);
        let _ = ws.session().suppress(true).await;
        let last = steps.iter().rfind(|s| s.place == Place::RemoteWindows).map_or(0, |s| s.id);
        start_core(&ws, last, sink.as_ref(), &mut cancel).await;
        // Cancelled during the start, also by a wizard that was closed: what it kept is closed already, so nobody
        // would take this connection or close it before its time.
        keep = !*cancel.borrow();
    }
    if keep {
        rdp.keep(owner, target, ws, KEPT_AFTER_RUN);
    } else {
        ws.close().await;
        // After the disconnect: a view still open ends with its `closed` message.
        sink.session(None);
    }
    outcome
}

/// The `stop_old_core` step of `elevated_login`: the person's core stops through the person's own connection, which
/// the probe kept; the administrator's logon cannot reach it. Never a new logon, which would ask for the person's
/// password again. Without that connection the step says so
/// and the run goes on: the installation then reports the file in use when the core still runs.
async fn stop_persons_core(rdp: &Arc<RdpLinks>, owner: &str, person: Option<&RdpTarget>, command: &str, id: usize, sink: &dyn Sink) {
    let kept = match person {
        Some(p) => rdp.kept_worker_session(p).await.map(|ws| (p, ws)),
        None => None,
    };
    let Some((person, ws)) = kept else {
        sink.output(id, "the connection of your account is closed, so its core was not stopped");
        sink.step(id, "skipped", None);
        return;
    };
    match ws.run(command, JOB_LIMIT).await {
        Ok((rc, out)) => report_stop(rc, out.expose(), id, sink),
        Err(e) => {
            sink.output(id, &format!("the core of your account was not stopped: {e}"));
            sink.step(id, "failed", None);
        }
    }
    rdp.keep(owner, person, ws, KEPT_AFTER_RUN);
}

/// Reports what the stop job said: what the program printed, then done, or why the core still runs.
fn report_stop(rc: i32, output: &str, id: usize, sink: &dyn Sink) {
    for l in output.lines().filter(|l| !l.trim().is_empty() && !l.trim().starts_with(STOP_MARK)) {
        sink.output(id, l);
    }
    match marked_result(output, STOP_MARK) {
        Ok(()) => sink.step(id, "done", Some(rc)),
        Err(why) => {
            sink.output(id, &format!("the core of your account was not stopped: {why}"));
            sink.step(id, "failed", Some(rc));
        }
    }
}

/// Starts the installed core in the person's session while the installation's worker is there (job-jyjg): the core
/// goes on after the connection ends, so a later link of a window it knows (the update of a registered core) attaches to it
/// and types nothing. Only in the session of the account that will link ([`After::KeepForLink`]), never in another
/// administrator's.
///
/// The installation has succeeded by now, so nothing here changes its outcome: a start that fails, or that the person
/// does not wait for, leaves the start to the link, as before. What happened goes to the output of the step `id`.
async fn start_core(ws: &WorkerSession, id: usize, sink: &dyn Sink, cancel: &mut watch::Receiver<bool>) {
    let said = tokio::select! {
        r = ws.start_core() => match r {
            Ok(()) => "partnerit-core runs in this Windows session".to_string(),
            Err(e) => format!("partnerit-core was not started ({e}); the link starts it"),
        },
        _ = cancel.changed() => "stopped waiting for the start of partnerit-core; the link starts it when it does not run".to_string(),
    };
    crate::log_file::window_log!("core install: {said}");
    sink.output(id, &said);
}

/// How long the window waits for the person's answer to the UAC prompt: a little longer than the elevated job still
/// installs after it appeared (`plan::UAC_DEADLINE_SECS`), so a Yes the window no longer waits for installs nothing.
pub const UAC_WAIT: Duration = Duration::from_secs(UAC_DEADLINE_SECS + 30);
/// Shown also where Windows is not expected to ask (`uac_prompt` `silent`), so it names both causes.
///
/// The run then disconnects, and Windows itself closes an unanswered prompt within a second of the disconnect (job-c03p,
/// seen on Windows 11 with the prompt on the secure desktop); nothing here answers it.
const UAC_TIMED_OUT: &str = "the elevated installation did not start in time (no answer to a UAC prompt, or Windows did not raise the rights); nothing was installed, and a Yes after this time installs nothing";

/// How the wait for the `uac_install` job ended.
enum UacWait {
    /// The job ended; whether the page was told the prompt was accepted.
    Ended(Result<(i32, partnerit_link::Secret), partnerit_link::HandshakeError>, bool),
    Cancelled,
    TimedOut,
}

/// Runs the `uac_install` job: the prompt is up while the worker waits in `Process.Start` with the `runas` verb; the
/// worker's file `plan::UAC_ACCEPTED` on the connection's drive says the person accepted it. Until then the wait is
/// [`UAC_WAIT`]; after it the installation's own limit.
async fn uac_job(ws: &WorkerSession, command: &str, id: usize, sink: &dyn Sink, cancel: &mut watch::Receiver<bool>) -> UacWait {
    let accepted_file = ws.drive().join(UAC_ACCEPTED);
    sink.uac(id, "waiting");
    let started = Instant::now();
    let job = ws.run(command, UAC_WAIT + JOB_LIMIT);
    tokio::pin!(job);
    let mut accepted = false;
    loop {
        tokio::select! {
            r = &mut job => return UacWait::Ended(r, accepted),
            _ = cancel.changed() => return UacWait::Cancelled,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                if !accepted && accepted_file.exists() {
                    accepted = true;
                    sink.uac(id, "accepted");
                }
                if !accepted && started.elapsed() >= UAC_WAIT {
                    sink.uac(id, "timed_out");
                    return UacWait::TimedOut;
                }
            }
        }
    }
}

/// The outcome of the `uac_install` job's own refusals (the worker's lines, `plan::windows_uac_install`): the code, the
/// UAC state for the page and the detail; `None` for a failure of the installation itself.
pub fn uac_refusal(why: &str) -> Option<(&'static str, &'static str, String)> {
    match why {
        "uac_declined" => Some(("windows_uac_declined", "declined", "the UAC prompt was answered No or closed: nothing was installed".into())),
        "uac_expired" => Some(("windows_uac_timeout", "timed_out", UAC_TIMED_OUT.into())),
        _ => why.strip_prefix("uac_unavailable").map(|rest| ("windows_uac_unavailable", "failed", format!("Windows did not start the elevated installation:{rest}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a step told the page, in order.
    #[derive(Default)]
    struct Told(std::sync::Mutex<Vec<String>>);

    impl Sink for Told {
        fn step(&self, _id: usize, state: &str, _rc: Option<i32>) {
            self.0.lock().unwrap().push(format!("step {state}"));
        }
        fn output(&self, _id: usize, line: &str) {
            self.0.lock().unwrap().push(line.to_string());
        }
        fn ask_root(&self, _kind: &'static str) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<partnerit_link::Secret>> + Send>> {
            unreachable!("a Windows run does not ask for root")
        }
    }

    /// job-vc0y: no core to stop is a step done, and a core that still runs fails it with the reason.
    #[test]
    fn the_stop_job_s_result_line_decides() {
        let told = |output: &str| {
            let sink = Told::default();
            report_stop(0, output, 2, &sink);
            sink.0.into_inner().unwrap()
        };
        assert_eq!(told("No core runs.\r\npartnerit-stop: ok\r\n"), ["No core runs.", "step done"]);
        assert_eq!(told("partnerit-stop: ok\r\n"), ["step done"]);
        let why = "the core (pid 7) did not stop within 10s (exit code 1)";
        assert_eq!(
            told(&format!("the core (pid 7) did not stop within 10s\r\npartnerit-stop: failed {why}\r\n")),
            ["the core (pid 7) did not stop within 10s".to_string(), format!("the core of your account was not stopped: {why}"), "step failed".into()]
        );
        assert_eq!(told("").last().unwrap(), "step failed", "a job that said nothing stopped nothing for certain");
    }

    #[test]
    fn the_install_job_s_result_line_decides() {
        assert_eq!(install_result("noise\npartnerit-install: ok\n"), Ok(()));
        assert_eq!(install_result("partnerit-install: failed the SHA-256 of the file does not match"), Err("the SHA-256 of the file does not match".into()));
        assert!(install_result("Expand-Archive : something").is_err());
        assert_eq!(version_of("partnerit-core 0.2.2\r\n").as_deref(), Some("0.2.2"));
    }
}
