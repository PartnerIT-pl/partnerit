//! The person's attempts to connect (`user_ssh_open`, `user_rdp_open`, `user_vnc_open`, `user_web_open`) while they run:
//! which session an attempt opens, so the window can show its questions in the place of the Connect dialog, and the
//! command that stops it (owner's decision of 2026-12-16, point 6; job-lt3t).
//!
//! # `attempt`
//!
//! Each of the four commands takes an optional `attempt`: an identifier the page makes (1 to 64 characters, unique for
//! each attempt). As soon as the session's name is chosen, and before anything is asked, the event [`EVENT`] says
//! `{attempt, protocol, session}`. Every question of a connection (`ssh-prompts`, `rdp-prompts`, `vnc-prompts`,
//! `web-prompts`) names its session, so the page finds the question that belongs to the attempt.
//!
//! # `user_open_cancel`
//!
//! Argument: `{attempt}`. Returns `{state}`:
//! - `cancelled`: the attempt is stopped. Its client process has ended (or is being ended: the command waits for it at
//!   most [`STOP_WAIT`]), its question is gone, no session is left and no host is recorded. An RDP or VNC command that
//!   still runs answers with its usual error of the kind `cancelled`;
//! - `finished`: the attempt had succeeded or failed before. A session it opened stays: the page shows it, or the person
//!   ends it with Disconnect;
//! - `unknown`: no such attempt. If the command that starts it arrives later (the two travel side by side), it is refused
//!   with the kind `cancelled` and connects nothing.
//!
//! An SSH attempt lasts until the first prompt of the shell, a web attempt until the page is loaded; the commands that
//! start them return earlier. This is the person's: no tool of an agent reaches it.

use crate::error::ApiError;
use crate::pty_host::Manager;
use crate::services::Services;
use partnerit_tool_common::attempt::{Attempt, AttemptState, FailOnDrop};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const EVENT: &str = "user-open-attempt";

/// How long `user_open_cancel` waits for the stopped command to end.
pub const STOP_WAIT: Duration = Duration::from_secs(10);

/// An attempt is forgotten this long after it started: nobody cancels it any more.
const KEEP: Duration = Duration::from_secs(3600);

/// What the command that ran the attempt left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    /// The command still runs.
    Running,
    Nothing,
    /// A session; for SSH its id, because a name is used again after its session ended.
    Session(Option<u64>),
}

#[derive(Clone)]
struct Entry {
    protocol: &'static str,
    attempt: Attempt,
    left: Arc<watch::Sender<Left>>,
    at: Instant,
}

#[derive(Default)]
pub struct Attempts(Mutex<HashMap<String, Entry>>);

impl Attempts {
    fn map(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, e| e.at.elapsed() < KEEP);
        m
    }

    /// The SSH session logged in. False when the person had cancelled the attempt that opened it. A session without an
    /// attempt is nobody's to cancel.
    pub(crate) fn ssh_logged_in(&self, session: &str) -> bool {
        let newest = self.map().values().filter(|e| e.protocol == "ssh" && e.attempt.session().as_deref() == Some(session)).max_by_key(|e| e.at).cloned();
        newest.is_none_or(|e| e.attempt.settle(true))
    }
}

/// One attempt while its command runs. Dropped without [`Started::keep`], it has failed and left nothing.
pub(crate) struct Started {
    pub attempt: Attempt,
    left: Arc<watch::Sender<Left>>,
    kept: bool,
}

impl Started {
    /// The command leaves a session that still connects (SSH, web) or is connected (RDP, VNC).
    pub fn keep(mut self, id: Option<u64>) {
        self.kept = true;
        self.left.send_replace(Left::Session(id));
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        if !self.kept {
            drop(FailOnDrop(self.attempt.clone()));
            self.left.send_replace(Left::Nothing);
        }
    }
}

fn refused(code: &'static str, kind: &str, detail: &str) -> ApiError {
    ApiError::with(code, json!({ "kind": kind, "detail": detail }))
}

/// The error of a command whose attempt the person stopped.
pub(crate) fn cancelled(code: &'static str) -> ApiError {
    refused(code, "cancelled", "The connection was cancelled.")
}

/// Starts the attempt `id` of a `user_*_open` command, whose error code is `code`. Without an id the attempt only
/// cannot be cancelled.
pub(crate) fn begin(services: &Arc<Services>, id: Option<&str>, protocol: &'static str, code: &'static str) -> Result<Started, ApiError> {
    let left = Arc::new(watch::channel(Left::Running).0);
    let Some(id) = id else { return Ok(Started { attempt: Attempt::new(|_| {}), left, kept: false }) };
    if id.is_empty() || id.len() > 64 {
        return Err(refused(code, "usage", "The identifier of the attempt must have 1 to 64 characters."));
    }
    let (me, name) = (Arc::downgrade(services), id.to_string());
    let attempt = Attempt::new(move |session| {
        if let Some(s) = me.upgrade() {
            crate::ui::emit(&**s.ui(), EVENT, json!({ "attempt": name, "protocol": protocol, "session": session }));
        }
    });
    let mut map = services.attempts().map();
    if let Some(e) = map.get(id) {
        // Cancelled before it started.
        return Err(if e.attempt.is_cancelled() { cancelled(code) } else { refused(code, "usage", "The identifier of the attempt is in use.") });
    }
    map.insert(id.to_string(), Entry { protocol, attempt: attempt.clone(), left: left.clone(), at: Instant::now() });
    Ok(Started { attempt, left, kept: false })
}

/// The arguments of `user_open_cancel`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserOpenCancel {
    pub attempt: String,
}

/// The result of `user_open_cancel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UserOpenCancelled {
    pub state: &'static str,
}

/// `user_open_cancel`: see the module.
pub async fn user_open_cancel(services: &Arc<Services>, manager: &Manager, a: UserOpenCancel) -> Result<UserOpenCancelled, ApiError> {
    let state = |state| Ok(UserOpenCancelled { state });
    let entry = {
        let mut map = services.attempts().map();
        match map.get(&a.attempt) {
            Some(e) => e.clone(),
            None => {
                if !a.attempt.is_empty() && a.attempt.len() <= 64 {
                    let attempt = Attempt::new(|_| {});
                    attempt.cancel();
                    map.insert(a.attempt, Entry { protocol: "", attempt, left: Arc::new(watch::channel(Left::Nothing).0), at: Instant::now() });
                }
                return state("unknown");
            }
        }
    };
    if !entry.attempt.cancel() {
        return state("finished");
    }
    // The command sees the cancel and ends what it has opened; a session it has already handed over is ended here.
    let mut left = entry.left.subscribe();
    let left = match tokio::time::timeout(STOP_WAIT, left.wait_for(|l| *l != Left::Running)).await {
        Ok(Ok(l)) => *l,
        _ => Left::Nothing,
    };
    if let (Left::Session(id), Some(session), Some(r)) = (left, entry.attempt.session(), services.running()) {
        let gone = match entry.protocol {
            "ssh" => match end_ssh(&r.ssh, &session, id, &services.user_label()).await {
                Some(terminal) => {
                    if let Ok(core) = manager.core_now() {
                        core.remove(&terminal);
                    }
                    false
                }
                None => true,
            },
            "web" => !r.web.mgr.disconnect_by_user(&session, &services.user_label()).await,
            // RDP and VNC decide the race with the cancel themselves and leave no session then.
            _ => false,
        };
        crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
        if gone {
            // It had failed, or the person ended it, before the cancel.
            return state("finished");
        }
    }
    state(if entry.attempt.state() == AttemptState::Cancelled { "cancelled" } else { "finished" })
}

/// Ends the SSH session of a cancelled attempt: `ssh` ends and its open question goes with it. Returns the address of its
/// terminal; `None` when the session had ended before (its name may be another session's by now).
pub(crate) async fn end_ssh(ssh: &Arc<partnerit_ssh::SshManager>, session: &str, id: Option<u64>, by: &str) -> Option<String> {
    let info = ssh.list().into_iter().find(|i| i.name == session && Some(i.id) == id)?;
    ssh.disconnect_by_user(session, by).await.ok()?;
    Some(info.terminal)
}

/// The error of a failed open: the person's cancel is always the kind `cancelled`, wherever it met the connection.
pub(crate) fn open_failed(started: &Started, code: &'static str, kind: &str, message: &str) -> ApiError {
    if started.attempt.is_cancelled() { cancelled(code) } else { refused(code, kind, message) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::Gate;
    use crate::ui::UiPort;
    use serde_json::value::RawValue;

    #[derive(Default)]
    struct Page(Mutex<Vec<(String, String)>>);
    impl UiPort for Page {
        fn emit(&self, event: &str, payload: &RawValue) {
            self.0.lock().unwrap().push((event.to_string(), payload.get().to_string()));
        }
    }

    fn fixture() -> (tempfile::TempDir, Arc<Page>, Arc<Services>, Arc<Manager>) {
        let dir = tempfile::tempdir().unwrap();
        let page = Arc::new(Page::default());
        let manager = Arc::new(Manager::new(Vec::new(), std::path::PathBuf::from("/")));
        let services = Services::new(crate::services::ServicesConfig {
            kube: None,
            ui: page.clone(),
            gate: Gate::new(true),
            manager: manager.clone(),
            data_dir: dir.path().join("data"),
            runtime_dir: dir.path().join("run"),
            resource_dir: None,
            program: dir.path().join("bin/partnerit-core"),
            core: crate::services::test_core(),
            standalone: true,
            hooks: Default::default(),
        });
        (dir, page, services, manager)
    }

    const CODE: &str = "user_rdp_open_failed";

    async fn stop(s: &Arc<Services>, m: &Manager, id: &str) -> &'static str {
        user_open_cancel(s, m, UserOpenCancel { attempt: id.into() }).await.unwrap().state
    }

    #[tokio::test]
    async fn a_cancel_stops_the_command_and_waits_until_it_has_ended() {
        let (_dir, page, s, m) = fixture();
        let started = begin(&s, Some("a-1"), "rdp", CODE).unwrap();
        started.attempt.named("user-web01");
        assert_eq!(page.0.lock().unwrap().as_slice(), [(EVENT.to_string(), json!({"attempt": "a-1", "protocol": "rdp", "session": "user-web01"}).to_string())]);
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let e = ended.clone();
        tokio::spawn(async move {
            started.attempt.cancelled().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            e.store(true, std::sync::atomic::Ordering::SeqCst);
            drop(started);
        });
        assert_eq!(stop(&s, &m, "a-1").await, "cancelled");
        assert!(ended.load(std::sync::atomic::Ordering::SeqCst), "the answer comes after the command ended");
        assert_eq!(begin(&s, Some("a-1"), "rdp", CODE).err().unwrap().data["kind"], "cancelled", "the identifier is not used again");
    }

    #[tokio::test]
    async fn an_ended_attempt_is_finished_and_a_cancel_that_comes_first_wins() {
        let (_dir, page, s, m) = fixture();
        let ok = begin(&s, Some("a-1"), "rdp", CODE).unwrap();
        assert_eq!(begin(&s, Some("a-1"), "rdp", CODE).err().unwrap().data["kind"], "usage");
        assert!(ok.attempt.settle(true));
        ok.keep(None);
        assert_eq!(stop(&s, &m, "a-1").await, "finished");
        drop(begin(&s, Some("a-2"), "vnc", CODE).unwrap());
        assert_eq!(stop(&s, &m, "a-2").await, "finished", "a failed one");
        assert_eq!(stop(&s, &m, "a-3").await, "unknown");
        assert_eq!(begin(&s, Some("a-3"), "web", CODE).err().unwrap().data["kind"], "cancelled");
        assert_eq!(begin(&s, Some(&"x".repeat(65)), "web", CODE).err().unwrap().data["kind"], "usage");
        assert!(page.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_login_of_a_cancelled_ssh_attempt_does_not_count() {
        let (_dir, _page, s, _m) = fixture();
        assert!(s.attempts().ssh_logged_in("user-web01"), "a session without an attempt");
        let a = begin(&s, Some("a-1"), "ssh", CODE).unwrap();
        a.attempt.named("user-web01");
        a.attempt.cancel();
        assert!(!s.attempts().ssh_logged_in("user-web01"));
        // The name is used again by a later attempt: that one decides.
        let b = begin(&s, Some("a-2"), "ssh", CODE).unwrap();
        b.attempt.named("user-web01");
        assert!(s.attempts().ssh_logged_in("user-web01"));
        assert_eq!(b.attempt.state(), AttemptState::Succeeded);
    }
}
