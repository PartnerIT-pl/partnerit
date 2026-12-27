//! RDP in the window (work package 2.3): the `tmux_rdp_*` tools of the agents on the application's own RDP client, the
//! user's questions, the view of the desktop and the sessions panel's actions.
//!
//! One [`RdpLayer`] per login, made by `services.rs` next to the SSH layer and ended with it:
//! - [`RdpManager`] (`partnerit-rdp-tools`) with the window's responder ([`WindowRdpPrompts`], `rdp_prompts.rs`: the
//!   certificate question and the password go to the page and back, never through the agent, the MCP server, a log or
//!   the audit log), [`WorkerStart::WindowsRun`] (the PowerShell worker started with Win+R, as the original
//!   `rdp.sh`), the per-session drive directories under `<runtime directory>/rdp/` (created 0700, each removed when its
//!   session ends), the known certificates in `<data directory>/rdp/known_certificates`, the question time limit
//!   [`ASK_TIMEOUT`], and the login's user for the audit records;
//! - the shared approvals of the window (held `tmux_rdp_*` input and `exec` appear in the approval panel) and the
//!   shared incident sink (secrets found in RDP results go where the SSH ones go), set by `services.rs`;
//! - `partnerit_rdp_tools::register_tools` on the host's registry, so agents in the window get the RDP tools (their
//!   instructions already describe them);
//! - the views of the page (`rdp_view.rs`);
//! - [`RdpLayer::end`] at the end of the login and when the window closes: open questions are cancelled (and every
//!   later one), the views closed, every session ended (keys released, connections closed, drive directories
//!   removed). The Windows session itself stays signed in on the server, as after `rdp.sh stop`.
//!
//! # Commands of the sessions panel (RDP rows, `kind == "rdp"`)
//!
//! All take the session's `name`; SSH and RDP sessions may share a name (`ai-<host>`), so the page calls these for RDP
//! rows and the `session_*` commands for SSH rows. Errors are `ApiError` `session_failed` with `{kind, detail}`.
//! - `rdp_session_pause({name})`: the user takes control. The agents' input and `exec` are refused until the user hands
//!   it back; keys held by the client are released; the view starts taking the user's input. The row shows `paused`
//!   with `by` (the user's label) and `since_ms`. No error when it was already paused.
//! - `rdp_session_resume({name})`: the user hands control back (the original `rdp.sh resume --czlowiek`; an agent cannot
//!   do that itself). No error when it was not paused.
//! - `rdp_session_takeover({name, conversation})`: the user gives the session's lease to one of the window's agents
//!   (`conversation` from the `agents` list), also when another conversation holds it (the original `rdp.sh takeover`
//!   needed the user's explicit consent; the click is that consent). The other conversation's next call is refused
//!   with "lost the session". Returns the short id of the previous holder, or `null`. Errors: `no_session`,
//!   `unknown_conversation` (not an agent of this window).
//! - `rdp_session_disconnect({name})`: the user ends the session, whoever holds it (the page asks for confirmation
//!   first). The views of the session get `closed`.
//!
//! The session's PowerShell for the person (its state, its commands, the person's own) is in `rdp_powershell.rs`.
//!
//! Every action is recorded in the audit log with the user (`rdp_paused`, `rdp_resumed`, `rdp_disconnect` with
//! `by: "user"`, `lease_taken_over`); the `sessions` event follows.

use crate::error::ApiError;
use crate::rdp_prompts::{self, RdpChoice, RdpPromptsView, WindowRdpPrompts, ASK_TIMEOUT};
use crate::rdp_view::Views;
use crate::services::Services;
use partnerit_audit::Writer;
use partnerit_lease::Consent;
use partnerit_rdp_tools::{Fail, RdpManager, RdpSettings, WorkerStart};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The RDP part of one login.
pub struct RdpLayer {
    pub mgr: Arc<RdpManager>,
    pub prompts: Arc<WindowRdpPrompts>,
    pub views: Views,
    /// The parent of the per-session drive directories, removed at the end.
    drive_root: PathBuf,
}

/// The settings of the window: drives under the runtime directory, known certificates under the data directory.
pub fn settings(runtime_dir: &Path, data_dir: &Path, user: Option<String>) -> RdpSettings {
    let mut s = RdpSettings::new(runtime_dir.join("rdp"), data_dir.join("rdp").join("known_certificates"));
    s.worker = WorkerStart::WindowsRun;
    s.connect.prompt_timeout = ASK_TIMEOUT;
    s.user_id = user;
    s
}

impl RdpLayer {
    /// `notify` gets the question queue after every change (the window sends it as `rdp-prompts`). The directory of
    /// the known certificates is made here (0700); the drive root is made by the manager at the first connect.
    pub fn new(audit: Arc<Writer>, settings: RdpSettings, notify: impl Fn(RdpPromptsView) + Send + Sync + 'static) -> Result<RdpLayer, String> {
        if let Some(dir) = settings.known_hosts.parent() {
            crate::services::create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let prompts = WindowRdpPrompts::new(notify);
        let drive_root = settings.drive_root.clone();
        let mgr = RdpManager::new(audit, prompts.clone(), settings);
        Ok(RdpLayer { mgr, prompts, views: Views::default(), drive_root })
    }

    /// The end of the login or of the window. Returns the number of sessions that were running.
    pub async fn end(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_all();
        self.views.close_all();
        let n = self.mgr.end_all(code, reason).await;
        let _ = std::fs::remove_dir_all(&self.drive_root);
        n
    }

    /// "End all": every session ends (each one's share directory with it) while the layer stays usable, so the
    /// question queue stays open and the drive root stays. Returns the number of sessions that were running.
    pub async fn end_sessions(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_open();
        self.views.close_all();
        self.mgr.end_all(code, reason).await
    }
}

pub fn failed(f: Fail) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": f.kind, "detail": f.message }))
}

pub(crate) fn emit_rows(services: &Services) {
    if let Some(r) = services.running() {
        crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    }
}

// ---- the questions

/// The open RDP questions (the page reads them once, then follows `rdp-prompts`).
pub fn rdp_prompts_pending(services: &Arc<Services>) -> RdpPromptsView {
    services.running().map(|r| r.rdp.prompts.view()).unwrap_or_default()
}

/// The user's answer to an RDP question.
pub fn rdp_prompt_answer(services: &Arc<Services>, id: u64, choice: RdpChoice, value: Option<rdp_prompts::Password>) -> Result<(), ApiError> {
    let r = services.require()?;
    r.rdp.prompts.answer(id, choice, value).map_err(|e| ApiError::new(e.code()))
}

// ---- the sessions panel

pub async fn rdp_session_pause(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.rdp.mgr.session(&name).is_none() {
        return Err(crate::rdp_view::no_session(&name));
    }
    r.rdp.mgr.pause_by_user(&name, &services.user_label()).await;
    emit_rows(&services);
    Ok(())
}

pub async fn rdp_session_resume(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.rdp.mgr.session(&name).is_none() {
        return Err(crate::rdp_view::no_session(&name));
    }
    r.rdp.mgr.resume_by_user(&name);
    emit_rows(&services);
    Ok(())
}

pub async fn rdp_session_takeover(services: &Arc<Services>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    let r = services.require()?;
    if r.rdp.mgr.session(&name).is_none() {
        return Err(crate::rdp_view::no_session(&name));
    }
    let who = r.agents.conversation_id(&conversation).ok_or_else(|| {
        ApiError::with("session_failed", json!({ "kind": "unknown_conversation", "detail": "The conversation is not an agent of this window." }))
    })?;
    let previous = r
        .rdp
        .mgr
        .takeover(&name, &who, Consent::Granted)
        .map_err(|e| ApiError::with("session_failed", json!({ "kind": "takeover_refused", "detail": format!("{e:?}") })))?;
    emit_rows(&services);
    Ok(previous.map(|p| p.id8().to_string()))
}

pub async fn rdp_session_disconnect(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if !r.rdp.mgr.disconnect_by_user(&name, &services.user_label()).await {
        return Err(crate::rdp_view::no_session(&name));
    }
    // The views of the session end by themselves: their forwarders send `closed` when the session's end is reported.
    emit_rows(&services);
    Ok(())
}

/// The window's RDP layer against the local xrdp test container (`tests/xrdp/`): the questions go to a fake page and
/// back, the sessions panel lists the session, the view sends the desktop, the user's input follows the pause, and the
/// end of the login ends the session. The container is named `partnerit-rdp-window-test-<pid>`, published on
/// 127.0.0.1 only, has the visibly fake account of the image, and is removed when the test ends. Without docker the
/// test prints SKIP and passes.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::rdp_view::{UserInput, FLAG_KEY, FLAG_LAST, FORMAT_JPEG, FORMAT_PALETTE, FORMAT_STORE, WINDOW};
    use crate::sessions::{rdp_rows_with, HolderView};
    use partnerit_audit::{SystemClock, WriterConfig};
    use partnerit_identity::ConversationId;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use crate::ui::{Frame, SinkClosed};

    const IMAGE: &str = "partnerit-rdp-xrdp:test";
    /// The visibly fake password of the test image (`tests/xrdp/Dockerfile`).
    const PASSWORD: &str = "test-only-fake-password";

    fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("docker").args(args).stdin(Stdio::null()).output()
    }

    struct Container {
        name: String,
        port: u16,
    }

    impl Drop for Container {
        fn drop(&mut self) {
            // Created by this test, removed by it.
            let _ = docker(&["rm", "-f", &self.name]);
        }
    }

    impl Container {
        fn start() -> Result<Container, String> {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/xrdp");
            let out = docker(&["build", "-q", "-t", IMAGE, dir.to_str().ok_or("path")?]).map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!("docker build: {}", String::from_utf8_lossy(&out.stderr)));
            }
            static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let name = format!("partnerit-rdp-window-test-{}-{}", std::process::id(), COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            let out = docker(&["run", "-d", "--name", &name, "--device", "/dev/fuse", "--cap-add", "SYS_ADMIN", "-p", "127.0.0.1::3389", IMAGE])
                .map_err(|e| e.to_string())?;
            let mut c = Container { name, port: 0 };
            if !out.status.success() {
                return Err(format!("docker run: {}", String::from_utf8_lossy(&out.stderr)));
            }
            let out = docker(&["port", &c.name, "3389/tcp"]).map_err(|e| e.to_string())?;
            let text = String::from_utf8_lossy(&out.stdout);
            c.port = text
                .lines()
                .filter_map(|l| l.strip_prefix("127.0.0.1:"))
                .find_map(|p| p.trim().parse().ok())
                .ok_or_else(|| format!("no 127.0.0.1 port in {text:?}"))?;
            Ok(c)
        }
    }

    /// The events of a window.
    #[derive(Default)]
    struct Events(Mutex<Vec<(String, String)>>);

    impl crate::ui::UiPort for Events {
        fn emit(&self, event: &str, payload: &serde_json::value::RawValue) {
            self.0.lock().unwrap().push((event.to_string(), payload.get().to_string()));
        }
    }

    fn header(m: &[u8]) -> (u8, u8, [u16; 6]) {
        let mut v = [0u16; 6];
        for (i, x) in v.iter_mut().enumerate() {
            *x = u16::from_le_bytes([m[2 + i * 2], m[3 + i * 2]]);
        }
        (m[0], m[1], v)
    }

    fn other(c: &ConversationId) -> HolderView {
        HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None }
    }

    #[test]
    fn the_window_runs_an_rdp_session_from_the_questions_to_the_end_of_the_login() {
        if docker(&["version"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return;
        }
        let container = Container::start().expect("container");
        println!("container {} on 127.0.0.1:{}", container.name, container.port);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run(&container));
    }

    /// The person's own RDP session (job-w646.5) against the xrdp container: opened in the person's custody without
    /// the PowerShell worker, the agents' tools refused (also a connect to the same server with another account), the
    /// hand-over, the person's input stopped and back, take back, release.
    #[test]
    fn the_person_holds_an_rdp_session_until_an_agent_asks_and_gets_it_back() {
        if docker(&["version"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return;
        }
        let container = Container::start().expect("container");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run_person(&container));
    }

    async fn run_person(container: &Container) {
        use partnerit_tool_common::person::PersonSessions;
        let deadline = Instant::now() + Duration::from_secs(30);
        while tokio::net::TcpStream::connect(("127.0.0.1", container.port)).await.is_err() {
            assert!(Instant::now() < deadline, "xrdp did not listen");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(
            Writer::open(&audit_path, WriterConfig { device_id: "device-test-rdp-person".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap(),
        );
        // The window's setting: the worker would start with Win+R after an agent's connect. A person's connect must
        // not start it.
        let st = settings(&dir.path().join("run"), &dir.path().join("data"), Some("user-test".into()));
        assert_ne!(st.worker, WorkerStart::Disabled);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<RdpPromptsView>();
        let layer = Arc::new(RdpLayer::new(audit.clone(), st, move |v| {
            let _ = tx.send(v);
        })
        .unwrap());
        let hold = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let page = {
            let (layer, hold) = (Arc::downgrade(&layer), hold.clone());
            tokio::spawn(async move {
                let mut answered = Vec::new();
                while let Some(v) = rx.recv().await {
                    let Some(q) = v.questions.first().cloned() else { continue };
                    if answered.contains(&q.id) {
                        continue;
                    }
                    answered.push(q.id);
                    if hold.load(std::sync::atomic::Ordering::SeqCst) {
                        continue;
                    }
                    let Some(layer) = layer.upgrade() else { return };
                    let r = if q.kind == "password" {
                        layer.prompts.answer(q.id, RdpChoice::Text, Some(serde_json::from_value(json!(PASSWORD)).unwrap()))
                    } else {
                        layer.prompts.answer(q.id, RdpChoice::Accept, None)
                    };
                    r.unwrap();
                }
            })
        };
        let mgr = &layer.mgr;
        let (a, b) = (ConversationId::native("test-window-conversation-a").unwrap(), ConversationId::native("test-window-conversation-b").unwrap());

        // 0. Cancelled while a question is open: the question goes, no session and no drive directory is left.
        let attempt = partnerit_tool_common::attempt::Attempt::new(|_| {});
        let stop = async {
            while layer.prompts.view().questions.is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(attempt.session().as_deref(), Some(layer.prompts.view().questions[0].session.as_str()), "the question belongs to the attempt");
            assert!(attempt.cancel());
        };
        let open = partnerit_rdp_tools::PersonOpen { host: "127.0.0.1".into(), port: Some(i64::from(container.port)), account: "tester".into(), by: "user-test".into(), attempt: attempt.clone(), ..Default::default() };
        let (r, ()) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(mgr.open_person(open), stop) }).await.expect("the cancel ends the command");
        assert_eq!(r.unwrap_err().kind, "cancelled");
        assert!(mgr.list().is_empty() && layer.prompts.view().questions.is_empty());
        assert!(std::fs::read_to_string(&audit_path).unwrap().contains("rdp_connect_failed"));
        hold.store(false, std::sync::atomic::Ordering::SeqCst);

        // 1. The person opens it; the expected certificate is not this server's: a warning, not a refusal.
        let o = mgr
            .open_person(partnerit_rdp_tools::PersonOpen {
                host: "127.0.0.1".into(),
                port: Some(i64::from(container.port)),
                account: "tester".into(),
                by: "user-test".into(),
                label: Some("xrdp-test.example.test".into()),
                expect: vec![format!("SHA256:{}", "0".repeat(64))],
                ..Default::default()
            })
            .await
            .expect("the person's session opens");
        let name = o.session.clone();
        assert_eq!(name, "user-xrdp-test");
        assert!(o.host_differs, "another certificate than the expected one is reported");
        assert!(mgr.user_has_control(&name));
        let row = rdp_rows_with(mgr, other).remove(0);
        let p = row.person.clone().expect("a person session's row has `person`");
        assert_eq!((p.custody, p.host_differs, row.holder.is_none()), ("yours", true, true));
        let keys = [UserInput::Key { code: "ShiftLeft".into(), down: true }, UserInput::Key { code: "ShiftLeft".into(), down: false }];
        assert_eq!(crate::rdp_view::user_input(mgr, &name, &keys).await.unwrap(), 0, "the person's input passes");

        // 2. The agents are refused, also a connect to the same server with another account.
        assert_eq!(mgr.status(&a, Some(&name)).await.unwrap_err().kind, "person_session_open");
        assert_eq!(mgr.screenshot(&a, Some(&name), None, true).await.unwrap_err().kind, "person_session_open");
        assert_eq!(mgr.log(&a, Some(&name), 10).await.unwrap_err().kind, "person_session_open");
        assert_eq!(mgr.read(&a, Some(&name), "x.txt").await.unwrap_err().kind, "person_session_open");
        assert_eq!(mgr.pause(&a, Some(&name)).await.unwrap_err().kind, "person_session_open");
        assert_eq!(mgr.status(&a, None).await.unwrap_err().kind, "no_session");
        let f = mgr.connect(&a, "127.0.0.1", Some(i64::from(container.port)), "other", None, None).await.unwrap_err();
        assert_eq!(f.kind, "person_session_open", "{}", f.message);
        assert_eq!(mgr.sessions(&a)["sessions"][0]["state"], "HELD_BY_PERSON");
        assert!(mgr.takeover(&name, &a, partnerit_lease::Consent::Granted).is_err(), "no takeover of a person session from the panel");

        // 3. The hand-over; the person's input stops; the delegate works but does not disconnect.
        PersonSessions::request(&**mgr, &name, &a).unwrap();
        let h = PersonSessions::hand_over(&**mgr, &name, &a, 0).await.expect("granted");
        assert!(h.notes[0].contains("tmux_rdp_worker"), "the delegate is told how to start the worker: {:?}", h.notes);
        assert_eq!(crate::rdp_view::user_input(mgr, &name, &keys).await.unwrap_err().data["kind"], "session_handed_over");
        mgr.screenshot(&a, Some(&name), None, false).await.expect("the delegate's screenshot");
        assert_eq!(mgr.status(&b, Some(&name)).await.unwrap_err().kind, "person_session_open");
        assert_eq!(mgr.disconnect(&a, Some(&name)).await.unwrap_err().kind, "person_session");

        // 4. Take back, then a second hand-over and the delegate's release.
        assert_eq!(PersonSessions::take_back(&**mgr, &name, "user-test").unwrap(), a);
        assert!(mgr.status(&a, Some(&name)).await.unwrap_err().message.contains("took RDP session"));
        assert_eq!(crate::rdp_view::user_input(mgr, &name, &keys).await.unwrap(), 0);
        PersonSessions::request(&**mgr, &name, &a).unwrap();
        PersonSessions::hand_over(&**mgr, &name, &a, 0).await.expect("granted again");
        assert!(mgr.release(&a, Some(&name)).unwrap()["lease"].as_str().unwrap().contains("back with the person"));
        assert!(mgr.user_has_control(&name));

        // 5. The person disconnects.
        assert!(mgr.disconnect_by_user(&name, "user-test").await);
        assert!(mgr.list().is_empty());
        layer.end("login_ended", "the test ended").await;
        page.abort();

        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_text.contains(PASSWORD), "the audit log has no password");
        assert!(!audit_text.contains("rdp_worker"), "the person's connect started no worker");
        let connected: Vec<&str> = audit_text.lines().filter(|l| l.contains("\"rdp_connected\"")).collect();
        assert!(connected.len() == 1 && connected[0].contains("\"opened_by\":\"user\"") && !connected[0].contains(a.as_str()), "{connected:?}");
        for kind in ["rdp_person_refused", "session_handed_over", "session_taken_back", "session_returned"] {
            assert!(audit_text.contains(&format!("\"{kind}\"")), "the audit log records {kind}");
        }
    }

    async fn run(container: &Container) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while tokio::net::TcpStream::connect(("127.0.0.1", container.port)).await.is_err() {
            assert!(Instant::now() < deadline, "xrdp did not listen");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;

        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let audit = Arc::new(
            Writer::open(&audit_path, WriterConfig { device_id: "device-test-rdp-window".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock))
                .unwrap(),
        );
        let runtime = dir.path().join("run");
        let mut st = settings(&runtime, &dir.path().join("data"), Some("user-test".into()));
        // xrdp has no Windows to start `agent.ps1` in: the stand-in of the worker, typed into the session's terminal.
        st.worker = WorkerStart::Custom {
            script_name: "standin-worker.sh".into(),
            script: std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/xrdp/standin-worker.sh")).unwrap(),
            steps: vec![
                partnerit_rdp_tools::StartStep::Click(300, 200),
                partnerit_rdp_tools::StartStep::Keys("ctrl+u".into()),
                partnerit_rdp_tools::StartStep::Text("nohup sh ~/thinclient_drives/ai/standin-worker.sh >/dev/null 2>&1 &\n".into()),
            ],
        };

        // The fake page: everything it was told, and its answers (accept the certificate, type the password).
        let told = Arc::new(Mutex::new(Vec::<String>::new()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<RdpPromptsView>();
        let layer = {
            let told = told.clone();
            Arc::new(
                RdpLayer::new(audit.clone(), st, move |v| {
                    told.lock().unwrap().push(serde_json::to_string(&v).unwrap());
                    let _ = tx.send(v);
                })
                .unwrap(),
            )
        };
        let asked = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let page = {
            let (layer, asked) = (Arc::downgrade(&layer), asked.clone());
            tokio::spawn(async move {
                let mut answered = Vec::new();
                while let Some(v) = rx.recv().await {
                    let Some(q) = v.questions.first().cloned() else { continue };
                    if answered.contains(&q.id) {
                        continue;
                    }
                    answered.push(q.id);
                    asked.lock().unwrap().push(q.kind);
                    let Some(layer) = layer.upgrade() else { return };
                    let r = if q.kind == "password" {
                        assert_eq!((q.account.as_deref(), q.domain.as_deref()), (Some("tester"), None));
                        layer.prompts.answer(q.id, RdpChoice::Text, Some(serde_json::from_value(json!(PASSWORD)).unwrap()))
                    } else {
                        layer.prompts.answer(q.id, RdpChoice::Accept, None)
                    };
                    r.unwrap();
                }
            })
        };

        // 1. The agent connects; the window answers.
        let who = ConversationId::native("test-window-conversation-a").unwrap();
        let v = layer.mgr.connect(&who, "127.0.0.1", Some(i64::from(container.port)), "tester", None, None).await.expect("connect");
        let name = v["session"].as_str().unwrap().to_string();
        assert_eq!(*asked.lock().unwrap(), ["certificate_unknown", "password"], "the certificate first, then the password");
        assert!(dir.path().join("data/rdp/known_certificates").is_file(), "the accepted certificate is remembered");
        let told_text = told.lock().unwrap().join("\n");
        assert!(told_text.contains("certificate_unknown") && !told_text.contains(PASSWORD), "the page is told the questions, never the answer");
        assert!(!v.to_string().contains(PASSWORD), "the tool result has no password");

        // 2. The sessions panel.
        let rows = rdp_rows_with(&layer.mgr, other);
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = &rows[0];
        assert_eq!((row.kind, row.name.as_str(), row.state, row.phase, row.account.as_str()), ("rdp", name.as_str(), "READY", "ready", "tester"));
        assert_eq!(row.target, format!("127.0.0.1:{}", container.port));
        assert_eq!(row.holder.as_ref().map(|h| h.id.as_str()), Some(who.id8()), "the connecting conversation holds it");
        let desktop = row.desktop.clone().expect("an RDP row has the desktop size");
        assert!(desktop.width > 0 && desktop.height > 0);
        assert!(row.paused.is_none() && row.jobs.is_empty() && row.last_command.is_none());

        // 2a. The session's PowerShell (`rdp_powershell.rs`): in the row, its commands in pages, and an event without texts.
        assert_eq!(v["worker"], true, "{v}");
        let ps = |mgr: &RdpManager| serde_json::to_value(rdp_rows_with(mgr, other).remove(0).powershell).unwrap();
        let idle = ps(&layer.mgr);
        assert!(idle["state"] == "idle" && idle["busy"].is_null() && idle["reason"].is_null() && idle["since_ms"].is_u64(), "{idle}");
        let events = Arc::new(Events::default());
        let (port, mut seen): (Arc<dyn crate::ui::UiPort>, _) = (events.clone(), Default::default());
        crate::rdp_powershell::emit_changes(&port, &layer.mgr, &mut seen);
        assert!(events.0.lock().unwrap().is_empty(), "nothing ran yet");
        let running = {
            let (mgr, who) = (layer.mgr.clone(), who.clone());
            tokio::spawn(async move { mgr.exec(&who, None, "sleep 3; echo hello", None, None).await })
        };
        let asked_at = Instant::now();
        let mut busy = ps(&layer.mgr);
        while busy["state"] != "busy" && asked_at.elapsed() < Duration::from_secs(15) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            busy = ps(&layer.mgr);
        }
        println!("busy after {:?}", asked_at.elapsed());
        println!("row while busy: {busy}");
        assert_eq!((&busy["state"], &busy["busy"]["by"]["kind"], &busy["busy"]["by"]["agent"]["id"], &busy["busy"]["command"]), (&json!("busy"), &json!("agent"), &json!(who.id8()), &json!("sleep 3; echo hello")));
        running.await.unwrap().unwrap();
        crate::rdp_powershell::emit_changes(&port, &layer.mgr, &mut seen);
        crate::rdp_powershell::emit_changes(&port, &layer.mgr, &mut seen);
        let told: Vec<serde_json::Value> = events.0.lock().unwrap().iter().map(|(n, p)| (assert_eq!(n, "rdp-powershell"), serde_json::from_str(p).unwrap()).1).collect();
        let page_now = serde_json::to_value(crate::rdp_powershell::page_with(&layer.mgr, &name, None, None, other).unwrap()).unwrap();
        println!("page: {page_now}");
        assert_eq!(told, [json!({"name": name, "revision": page_now["next"]})], "one event for all that changed");
        let e = &page_now["entries"][0];
        assert_eq!((&e["number"], &e["state"], &e["exit_code"], &e["kind"], &e["tool"]), (&json!(1), &json!("done"), &json!(0), &json!("command"), &json!(null)));
        assert!(e["output"].as_str().unwrap().contains("hello") && page_now["earlier"] == false && page_now["powershell"]["state"].is_string());
        assert_eq!(crate::rdp_powershell::page_with(&layer.mgr, "ai-none", None, None, other).unwrap_err().data["kind"], "no_session");

        // 3. The view: at most WINDOW updates unacknowledged, then the whole desktop once the page acknowledges.
        let msgs = Arc::new(Mutex::new(Vec::<Frame>::new()));
        let ch = {
            let msgs = msgs.clone();
            Arc::new(move |m: Frame| -> Result<(), SinkClosed> {
                msgs.lock().unwrap().push(m);
                Ok(())
            })
        };
        let s = layer.mgr.session(&name).unwrap();
        let opened_at = Instant::now();
        let opened = layer.views.open(s.rdp().clone(), s.paused(), ch);
        assert_eq!((opened.control, opened.width, opened.height), ("agent", desktop.width, desktop.height));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let raw_of = |m: &Frame| if let Frame::Raw(b) = m { Some(b.clone()) } else { None };
        assert!(msgs.lock().unwrap().iter().filter_map(raw_of).filter(|m| m[1] & FLAG_LAST != 0).count() <= WINDOW, "the window bounds the unacknowledged updates");
        let full = u64::from(desktop.width) * u64::from(desktop.height);
        let (mut acked, mut area, mut bytes, mut jpeg, mut palette) = (0usize, 0u64, 0usize, 0usize, 0usize);
        let deadline = Instant::now() + Duration::from_secs(20);
        while area < full {
            assert!(Instant::now() < deadline, "the whole desktop did not arrive: {area} of {full} pixels");
            let new: Vec<Vec<u8>> = msgs.lock().unwrap().iter().filter_map(raw_of).skip(acked).collect();
            for m in &new {
                let (format, _flags, [x, y, w, h, dw, dh]) = header(m);
                assert_eq!((dw, dh), (desktop.width, desktop.height));
                assert!(u32::from(x) + u32::from(w) <= u32::from(dw) && u32::from(y) + u32::from(h) <= u32::from(dh));
                // The first update is a key: pictures of the whole desktop, then the blocks the page keeps. Later
                // updates in the same batch may copy or reference; only the pictures count towards the desktop.
                if acked == 0 && std::ptr::eq(m, &new[0]) {
                    assert_eq!(m[1] & FLAG_KEY, FLAG_KEY, "the first update is a key");
                }
                bytes += m.len();
                match format {
                    FORMAT_JPEG => jpeg += 1,
                    FORMAT_PALETTE => palette += 1,
                    f => {
                        assert!((FORMAT_JPEG..=FORMAT_STORE).contains(&f), "format {f}");
                        continue;
                    }
                }
                area += u64::from(w) * u64::from(h);
            }
            acked += new.len();
            // The window counts updates: the rectangles up to the one flagged last.
            layer.views.ack(opened.view, new.iter().filter(|m| m[1] & FLAG_LAST != 0).count() as u32);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        println!("view: whole desktop {}x{} in {:?}, {acked} messages ({jpeg} JPEG, {palette} palette), {bytes} bytes", desktop.width, desktop.height, opened_at.elapsed());
        {
            let msgs = msgs.lock().unwrap();
            let Frame::Json(first) = &msgs[0] else { panic!("the size comes first") };
            assert_eq!(*first, format!(r#"{{"type":"size","width":{},"height":{}}}"#, desktop.width, desktop.height));
            assert!(msgs.iter().filter_map(raw_of).any(|b| b[1] == FLAG_LAST), "an update ends with the last-rectangle flag");
        }
        // The cost of a key picture of the whole desktop (the codec is optimised in debug builds as well).
        let frame = s.rdp().frame();
        let mut enc = partnerit_picture::Encoder::new(frame.width, frame.height);
        enc.paint_frame(&frame.rgba);
        let t = Instant::now();
        let whole = enc.encode(65);
        println!("key picture of the whole desktop: {} bytes ({} JPEG) in {:?}", whole.bytes, whole.jpeg_bytes, t.elapsed());

        // 4. The user's input follows the pause; the agent's input is refused meanwhile.
        let keys = [UserInput::Key { code: "ShiftLeft".into(), down: true }, UserInput::Key { code: "ShiftLeft".into(), down: false }];
        let refused = crate::rdp_view::user_input(&layer.mgr, &name, &keys).await.unwrap_err();
        assert_eq!(refused.data["kind"], "not_paused", "view only while the agents have control");
        assert!(layer.mgr.pause_by_user(&name, "user-test").await);
        let row = rdp_rows_with(&layer.mgr, other).remove(0);
        assert_eq!(row.state, "PAUSED");
        assert_eq!(row.paused.as_ref().map(|p| p.by.as_str()), Some("user-test"));
        assert!(layer.mgr.type_text(&who, Some(&name), "x", None).await.is_err(), "the agent cannot type while the user has control");
        let move_and_key = [UserInput::Move { x: 300, y: 200 }, keys[0].clone(), keys[1].clone(), UserInput::Key { code: "Unidentified".into(), down: true }];
        assert_eq!(crate::rdp_view::user_input(&layer.mgr, &name, &move_and_key).await.unwrap(), 1, "one unknown key skipped");
        assert_eq!((s.rdp().pointer().x, s.rdp().pointer().y), (300, 200), "the user's move reached the session");
        assert!(layer.mgr.resume_by_user(&name));
        let row = rdp_rows_with(&layer.mgr, other).remove(0);
        assert!(row.state == "READY" && row.paused.is_none());

        // 5. The user gives the session to another conversation.
        let who2 = ConversationId::native("test-window-conversation-b").unwrap();
        let previous = layer.mgr.takeover(&name, &who2, Consent::Granted).unwrap();
        assert_eq!(previous.as_ref(), Some(&who));
        let row = rdp_rows_with(&layer.mgr, other).remove(0);
        assert_eq!(row.holder.map(|h| h.id), Some(who2.id8().to_string()));

        // 6. The end of the login ends everything.
        assert_eq!(layer.views.count(), 1);
        assert_eq!(layer.end("login_ended", "the user logged out").await, 1, "one session was running");
        assert!(layer.mgr.list().is_empty() && rdp_rows_with(&layer.mgr, other).is_empty());
        assert_eq!(layer.views.count(), 0);
        assert!(!runtime.join("rdp").exists(), "the drive directories are gone");
        assert!(s.rdp().end_reason().is_some());
        let deadline = Instant::now() + Duration::from_secs(15);
        while partnerit_rdp::live_session_tasks() > 0 {
            assert!(Instant::now() < deadline, "a session task is still running");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        page.abort();

        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_text.contains(PASSWORD), "the audit log has no password");
        for kind in ["rdp_certificate_prompt", "rdp_password_prompt", "rdp_paused", "rdp_resumed"] {
            assert!(audit_text.contains(kind), "the audit log records {kind}");
        }
    }
}
