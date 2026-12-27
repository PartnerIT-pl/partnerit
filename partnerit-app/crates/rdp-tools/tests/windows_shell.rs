//! A command loop on the Windows 11 test VM for build work (job-hfs.10): one RDP session through [`RdpManager`] with the
//! worker `agent.ps1`, kept open while a developer (or an agent) drops PowerShell scripts into a directory of this
//! workstation. `#[ignore]`d, and SKIP unless both `PARTNERIT_RDP_WIN_HOST` and `PARTNERIT_RDP_WIN_SHELL_DIR` are set.
//! It is a test target, so no build of the application contains it.
//!
//! ```sh
//! PARTNERIT_RDP_WIN_HOST=<address> PARTNERIT_RDP_WIN_SHELL_DIR=<dir> \
//!   cargo test -p partnerit-rdp-tools --test windows_shell -- --ignored --nocapture
//! ```
//!
//! `PARTNERIT_RDP_WIN_SHELL_GFX=1` takes the picture through the graphics pipeline, as the window's own links do.
//!
//! Protocol of `<dir>`:
//! - `drive`: written at start, the path of the session's share on this workstation (`\\tsclient\ai` in Windows), so
//!   large files (a source archive) can be copied there directly;
//! - `in/<name>.ps1`: a script to run. It is copied to the share and run as `& \\tsclient\ai\<name>.ps1`, in name order;
//!   the file is removed when it is taken;
//! - `out/<name>.txt`: written when the job ends: the first line `rc=<exit code>`, then the output;
//! - `in/<name>.shot`: a screenshot of the whole desktop (with the coordinate grid when the file says `grid`), written
//!   to `out/<name>.png`, with `out/<name>.txt` as for a script;
//! - `in/<name>.click`: `<x> <y> [label]` in desktop pixels, a left click through `tmux_rdp_click`;
//! - `in/<name>.key`: key names separated by spaces (`Enter`, `Escape`, `Alt+y`, …) through `tmux_rdp_key`;
//! - `in/<name>.worker`: starts the worker again, when it did not start with the connection (its reason is on the standard output);
//! - `stop`: ends the loop, stops the worker and disconnects.
//!
//! Screenshots and input exist so a person-approved prompt on the VM (one UAC consent prompt, job-hfs.10) can be
//! seen and answered; a script that raises such a prompt has to start it in a detached process, since jobs run one by
//! one.
//!
//! Every script goes through the same guard and audit as `tmux_rdp_exec` (the audit log is `<dir>/audit.jsonl`).
//! Screenshots, clicks and keys go through the manager's lease and input guard, but they leave no record in that log
//! (seen 2026-12-11: only connect, worker and exec events are there); the loop prints each job on its standard output.
//! The guard sees only the `& <script>` line, not the script's content: the scripts are the developer's own, written for the VM
//! the owner named for this work. Long jobs should start a background process on Windows and be polled, since one job
//! may take at most `PARTNERIT_RDP_WIN_SHELL_TIMEOUT` seconds (default 1800).
#![cfg(target_os = "linux")]

use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_rdp::{Secret, TrustAnswer, TrustFuture};
use partnerit_rdp_tools::{CertificateRequest, PasswordAnswer, PasswordFuture, PasswordRequest, RdpManager, RdpResponder, RdpSettings};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const SESSION: &str = "ai-win11-shell";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Answers {
    password: String,
}

impl RdpResponder for Answers {
    fn certificate(&self, _req: CertificateRequest) -> TrustFuture {
        Box::pin(async { TrustAnswer::Accept })
    }

    fn password(&self, _req: PasswordRequest) -> PasswordFuture {
        let p = Secret::new(self.password.clone());
        Box::pin(async move { PasswordAnswer::Password(p) })
    }
}

/// The next script of `in/`, by name.
fn next_job(dir: &Path) -> Option<std::path::PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(dir.join("in")).ok()?.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| ["ps1", "shot", "click", "key", "worker"].iter().any(|k| e == *k))).collect();
    v.sort();
    v.into_iter().next()
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST and PARTNERIT_RDP_WIN_SHELL_DIR (see the module documentation)"]
fn windows_shell() {
    let (Some(host), Some(work)) = (env("PARTNERIT_RDP_WIN_HOST"), env("PARTNERIT_RDP_WIN_SHELL_DIR")) else {
        println!("SKIP: PARTNERIT_RDP_WIN_HOST or PARTNERIT_RDP_WIN_SHELL_DIR is not set");
        return;
    };
    let work = Path::new(&work).to_path_buf();
    std::fs::create_dir_all(work.join("in")).unwrap();
    std::fs::create_dir_all(work.join("out")).unwrap();
    let _ = std::fs::remove_file(work.join("stop"));
    let port: i64 = env("PARTNERIT_RDP_WIN_PORT").map(|p| p.parse().expect("PARTNERIT_RDP_WIN_PORT")).unwrap_or(3389);
    let user = env("PARTNERIT_RDP_WIN_USER").unwrap_or_else(|| "User".into());
    // The VM's visibly test-only password (owner's decision of 2026-12-11, see `crates/rdp/tests/windows.rs`).
    let password = env("PARTNERIT_RDP_WIN_PASSWORD").unwrap_or_else(|| "testtest".into());
    let job_timeout = Duration::from_secs(env("PARTNERIT_RDP_WIN_SHELL_TIMEOUT").map(|t| t.parse().expect("PARTNERIT_RDP_WIN_SHELL_TIMEOUT")).unwrap_or(1800));
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(
        Writer::open(work.join("audit.jsonl"), WriterConfig { device_id: "device-test-windows-shell".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap(),
    );
    let mut settings = RdpSettings::new(tmp.path().join("drives"), tmp.path().join("known_hosts"));
    settings.ready_wait = Duration::from_secs(120);
    settings.user_id = Some("user-test-windows-shell".into());
    if env("PARTNERIT_RDP_WIN_SHELL_GFX").is_some() {
        // The picture as the window's own links get it: the graphics pipeline, whose codecs lose a little.
        (settings.connect.remotefx, settings.connect.graphics_pipeline) = (false, true);
    }
    let who = ConversationId::external("conversation-test-windows-shell").unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let mgr = RdpManager::new(audit, Arc::new(Answers { password }), settings);
        let v = mgr.connect(&who, &host, Some(port), &user, None, Some(SESSION)).await.unwrap_or_else(|f| panic!("connect: {f:?}"));
        println!("connected: {v}");
        if v["worker"] != true {
            println!("the worker did not start; see the desktop with a .shot, repair it with .key and .click, then a .worker job");
        }
        let drive = mgr.session(SESSION).expect("session").drive_dir().to_path_buf();
        std::fs::write(work.join("drive"), drive.to_string_lossy().as_bytes()).unwrap();
        loop {
            if work.join("stop").exists() {
                break;
            }
            let Some(job) = next_job(&work) else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };
            let name = job.file_name().unwrap().to_string_lossy().into_owned();
            let stem = job.file_stem().unwrap().to_string_lossy().into_owned();
            let ext = job.extension().unwrap().to_string_lossy().into_owned();
            let body = std::fs::read_to_string(&job).unwrap_or_default();
            println!("job {name}");
            let text = if ext == "ps1" {
                std::fs::copy(&job, drive.join(&name)).unwrap();
                std::fs::remove_file(&job).unwrap();
                match mgr.exec(&who, Some(SESSION), &format!(r"& \\tsclient\ai\{name}"), Some(job_timeout), None).await {
                    Ok(v) => format!("rc={}\n{}", v["exit_code"], v["output"].as_str().unwrap_or_default()),
                    // Any failure of the tool (a refusal, a time limit, no worker): its code and message say which.
                    Err(f) => format!("rc=error\n{f:?}"),
                }
            } else {
                std::fs::remove_file(&job).unwrap();
                let words: Vec<String> = body.split_whitespace().map(String::from).collect();
                let r = match ext.as_str() {
                    "shot" => mgr.screenshot(&who, Some(SESSION), None, body.trim() == "grid").await.map(|(v, img)| {
                        std::fs::write(work.join("out").join(format!("{stem}.png")), &img.data).unwrap();
                        v
                    }),
                    "click" => {
                        let x = words.first().and_then(|w| w.parse().ok()).unwrap_or(-1);
                        let y = words.get(1).and_then(|w| w.parse().ok()).unwrap_or(-1);
                        let label = (words.len() > 2).then(|| words[2..].join(" "));
                        mgr.click(&who, Some(SESSION), x, y, "left", label.as_deref(), None).await
                    }
                    "worker" => mgr.worker(&who, Some(SESSION), "start").await,
                    _ => mgr.key(&who, Some(SESSION), &words, None).await,
                };
                match r {
                    Ok(v) => format!("rc=0\n{v}"),
                    Err(f) => format!("rc=error\n{f:?}"),
                }
            };
            std::fs::write(work.join("out").join(format!("{stem}.tmp")), text).unwrap();
            std::fs::rename(work.join("out").join(format!("{stem}.tmp")), work.join("out").join(format!("{stem}.txt"))).unwrap();
        }
        let _ = mgr.worker(&who, Some(SESSION), "stop").await;
        println!("ended {} session(s)", mgr.end_all("ended", "shell stopped").await);
    });
}
