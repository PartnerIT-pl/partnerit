//! One run of an installation on a Windows account over RDP (`core_install`): one logon with the PowerShell worker
//! (`rdp_link::WorkerSession`), the file put on the connection's drive, one worker job per step. A job's output
//! arrives when the job ends (the worker writes it then), so a Windows step shows its output at its end.

use super::plan::{Place, Step};
use super::run::{Outcome, Sink};
use crate::rdp_link::{RdpLinks, RdpTarget};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// How long one job may take (copying, checking and extracting the `.zip`).
const JOB_LIMIT: Duration = Duration::from_secs(10 * 60);
/// The marker of the install job's own result line (`plan::windows_install`).
const MARK: &str = "partnerit-install: ";

/// What the install job's output says: `Ok(())`, or the reason it gave.
pub fn install_result(output: &str) -> Result<(), String> {
    for l in output.lines().rev() {
        if let Some(r) = l.trim().strip_prefix(MARK) {
            return if r == "ok" { Ok(()) } else { Err(r.strip_prefix("failed ").unwrap_or(r).to_string()) };
        }
    }
    Err("the job ended without its result line".into())
}

/// The version `partnerit-core.exe --version` printed.
pub fn version_of(output: &str) -> Option<String> {
    output.lines().rev().find_map(|l| l.trim().strip_prefix("partnerit-core ").map(str::to_string))
}

pub async fn run(rdp: &RdpLinks, session: &str, target: &RdpTarget, steps: &[Step], file: &Path, version: &str, sink: Arc<dyn Sink>, mut cancel: watch::Receiver<bool>) -> Outcome {
    let name = match file.file_name() {
        Some(n) => n.to_owned(),
        None => return Outcome::failed("file_unreadable", None, None),
    };
    let opened = tokio::select! {
        s = rdp.worker_session(session, target) => s,
        _ = cancel.changed() => return Outcome::Cancelled { step: None },
    };
    let ws = match opened {
        Ok(ws) => ws,
        Err(e) => return Outcome::failed(e.code(), None, Some(e.to_string())),
    };
    let outcome = async {
        if let Err(e) = tokio::fs::copy(file, ws.drive().join(&name)).await {
            return Outcome::failed("file_unreadable", None, Some(e.to_string()));
        }
        let mut found = None;
        for s in steps.iter().filter(|s| s.place == Place::RemoteWindows) {
            sink.step(s.id, "running", None);
            let command = s.commands.join("\r\n");
            let job = tokio::select! {
                r = ws.run(&command, JOB_LIMIT) => r,
                _ = cancel.changed() => return Outcome::Cancelled { step: Some(s.id) },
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
                "verify" => {
                    found = version_of(out.expose());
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
            // The `.zip` of `version` was installed (its name and SHA-256 were checked) and the program answers; what
            // it reports is not the version (every binary up to v0.2.2 says the workspace's `0.1.0`).
            Some(r) => Outcome::Installed { version: version.to_string(), core_reports: Some(r) },
            None => Outcome::failed("core_not_found", None, None),
        }
    }
    .await;
    ws.close().await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_install_job_s_result_line_decides() {
        assert_eq!(install_result("noise\npartnerit-install: ok\n"), Ok(()));
        assert_eq!(install_result("partnerit-install: failed the SHA-256 of the file does not match"), Err("the SHA-256 of the file does not match".into()));
        assert!(install_result("Expand-Archive : something").is_err());
        assert_eq!(version_of("partnerit-core 0.2.2\r\n").as_deref(), Some("0.2.2"));
    }
}
