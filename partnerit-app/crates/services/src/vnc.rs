//! VNC in the window (work package 3.3): the `tmux_vnc_*` tools of the agents on the application's own VNC client, the
//! user's question, the view of the desktop and the sessions panel's actions. The counterpart of `rdp.rs`.
//!
//! One [`VncLayer`] per login, made by `services.rs` next to the SSH and RDP layers:
//! - [`VncManager`] (`partnerit-vnc-tools`) with the window's responder ([`WindowVncPrompts`], `vnc_prompts.rs`: the
//!   password goes to the page and back, never through the agent, the MCP server, a log or the audit log) and the
//!   login's user for the audit records;
//! - the shared approvals of the window (held `tmux_vnc_*` input appears in the approval panel, with `origin.kind ==
//!   "vnc"`), the shared incident sink, and the SSH manager as the opener of tunnels (`via` of `tmux_vnc_connect`), set
//!   by `services.rs`;
//! - `partnerit_vnc_tools::register_tools` on the host's registry, so agents in the window get the VNC tools (their
//!   instructions already describe them);
//! - the views of the page (`vnc_view.rs`);
//! - [`VncLayer::end`] at the end of the login and when the window closes: open questions are cancelled (and every
//!   later one), the views closed, every session ended (keys released, connections closed, tunnels closed). It runs
//!   BEFORE the SSH layer's end, because a tunnel is an `ssh` process of the SSH layer: a session that ends first
//!   closes its tunnel itself and the record `vnc_ended` names the end of the login as the reason, not a dying tunnel.
//!   The desktop itself keeps running on the server.
//!
//! # Life of a session as the window sees it
//!
//! 1. The agent calls `tmux_vnc_connect` (`host`/`port`/`display`, optionally `via`). With `via`, the SSH layer opens
//!    the tunnel first (its questions are the usual `ssh-prompts`; a `tunnel` row appears in the sessions panel as soon
//!    as the forward is up, see `sessions.rs`). Then the client asks for the password: a `vnc-prompts` question
//!    (`vnc_prompts.rs`). The user answers, or cancels (the agent is told the window was closed).
//! 2. The session appears as a `vnc` row (and, when tunnelled, the `tunnel` row of the same name). Agents work through
//!    the tools; the page may open the view (`vnc_view_open`) at any time.
//! 3. The user may take control (`vnc_session_pause`: the agents' input is refused, held keys are released, the view
//!    takes the user's input), hand it back (`vnc_session_resume`), give the session to an agent conversation
//!    (`vnc_session_takeover`) or end it (`vnc_session_disconnect`: the tunnel closes with it).
//! 4. The session ends by itself when the server or the network ends it, or when its tunnel dies: the views get `closed`,
//!    the rows leave the list, and the agent's next call is told why.
//! 5. At the end of the login or of the window everything above ends, VNC first, then SSH.
//!
//! # Commands of the sessions panel (VNC rows, `kind == "vnc"`)
//!
//! All take the session's `name` (`ai-<host>-vnc-<port>`; SSH, RDP and VNC sessions may share a name, so the page calls
//! these for VNC rows only). Errors are `ApiError` `session_failed` with `{kind, detail}`. Tunnel rows have no commands:
//! they end with their session.
//! - `vnc_session_pause({name})`: the user takes control. The agents' input is refused until the user hands it back; keys
//!   held by the client are released; the view starts taking the user's input. The row shows `PAUSED` with `paused.by`
//!   (the user's label, or `agent` when an agent paused itself) and `paused.since_ms`. No error when it was already
//!   paused.
//! - `vnc_session_resume({name})`: the user hands control back. No error when it was not paused.
//! - `vnc_session_takeover({name, conversation})`: the user gives the session's lease to one of the window's agents
//!   (`conversation` from the `agents` list), also when another conversation holds it. The other conversation's next call
//!   is refused with "lost the session". Returns the short id of the previous holder, or `null`. Errors: `no_session`,
//!   `unknown_conversation`.
//! - `vnc_session_disconnect({name})`: the user ends the session, whoever holds it (the page asks for confirmation first),
//!   and its tunnel. The views of the session get `closed`.
//!
//! Every action is recorded in the audit log with the user (`vnc_paused`, `vnc_resumed`, `vnc_disconnect` with
//! `by: "user"`, `lease_taken_over`); the `sessions` event follows.
//!
//! Questions: `vnc_prompts_pending` and `vnc_prompt_answer`, event `vnc-prompts` (`vnc_prompts.rs`). View:
//! `vnc_view_open`, `vnc_view_ack`, `vnc_view_close`, `vnc_view_input` (`vnc_view.rs`).

use crate::error::ApiError;
use crate::services::Services;
use crate::vnc_prompts::{self, VncChoice, VncPromptsView, WindowVncPrompts};
use crate::desktop_view::Views;
use partnerit_audit::Writer;
use partnerit_lease::Consent;
use partnerit_vnc_tools::{Fail, VncManager, VncSettings};
use serde_json::json;
use std::sync::Arc;

/// The VNC part of one login.
pub struct VncLayer {
    pub mgr: Arc<VncManager>,
    pub prompts: Arc<WindowVncPrompts>,
    pub views: Views,
}

/// The settings of the window: the library's defaults and the login's user.
pub fn settings(user: Option<String>) -> VncSettings {
    VncSettings { user_id: user, ..VncSettings::default() }
}

impl VncLayer {
    /// `notify` gets the question queue after every change (the window sends it as `vnc-prompts`).
    pub fn new(audit: Arc<Writer>, settings: VncSettings, notify: impl Fn(VncPromptsView) + Send + Sync + 'static) -> VncLayer {
        let prompts = WindowVncPrompts::new(notify);
        let mgr = VncManager::new(audit, prompts.clone(), settings);
        VncLayer { mgr, prompts, views: Views::default() }
    }

    /// The end of the login or of the window. Returns the number of sessions that were running.
    pub async fn end(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_all();
        self.views.close_all();
        self.mgr.end_all(code, reason).await
    }

    /// "End all": every session (and its tunnel) ends while the layer stays usable, so the question queue stays open.
    /// Returns the number of sessions that were running.
    pub async fn end_sessions(&self, code: &'static str, reason: &str) -> usize {
        self.prompts.cancel_open();
        self.views.close_all();
        self.mgr.end_all(code, reason).await
    }
}

pub fn failed(f: Fail) -> ApiError {
    ApiError::with("session_failed", json!({ "kind": f.kind, "detail": f.message }))
}

fn emit_rows(services: &Services) {
    if let Some(r) = services.running() {
        crate::sessions::emit(services.ui(), crate::sessions::rows_of(&r));
    }
}

// ---- the question

/// The open VNC questions (the page reads them once, then follows `vnc-prompts`).
pub fn vnc_prompts_pending(services: &Arc<Services>) -> VncPromptsView {
    services.running().map(|r| r.vnc.prompts.view()).unwrap_or_default()
}

/// The user's answer to a VNC question.
pub fn vnc_prompt_answer(services: &Arc<Services>, id: u64, choice: VncChoice, value: Option<vnc_prompts::Password>) -> Result<(), ApiError> {
    let r = services.require()?;
    r.vnc.prompts.answer(id, choice, value).map_err(|e| ApiError::new(e.code()))
}

// ---- the sessions panel

pub async fn vnc_session_pause(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.vnc.mgr.session(&name).is_none() {
        return Err(crate::vnc_view::no_session(&name));
    }
    r.vnc.mgr.pause_by_user(&name, &services.user_label()).await;
    emit_rows(&services);
    Ok(())
}

pub async fn vnc_session_resume(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if r.vnc.mgr.session(&name).is_none() {
        return Err(crate::vnc_view::no_session(&name));
    }
    r.vnc.mgr.resume_by_user(&name);
    emit_rows(&services);
    Ok(())
}

pub async fn vnc_session_takeover(services: &Arc<Services>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    let r = services.require()?;
    if r.vnc.mgr.session(&name).is_none() {
        return Err(crate::vnc_view::no_session(&name));
    }
    let who = r.agents.conversation_id(&conversation).ok_or_else(|| {
        ApiError::with("session_failed", json!({ "kind": "unknown_conversation", "detail": "The conversation is not an agent of this window." }))
    })?;
    let previous = r
        .vnc
        .mgr
        .takeover(&name, &who, Consent::Granted)
        .map_err(|e| ApiError::with("session_failed", json!({ "kind": "takeover_refused", "detail": format!("{e:?}") })))?;
    emit_rows(&services);
    Ok(previous.map(|p| p.id8().to_string()))
}

pub async fn vnc_session_disconnect(services: &Arc<Services>, name: String) -> Result<(), ApiError> {
    let r = services.require()?;
    if !r.vnc.mgr.disconnect_by_user(&name, &services.user_label()).await {
        return Err(crate::vnc_view::no_session(&name));
    }
    // The views of the session end by themselves: their forwarders send `closed` when the session's end is reported.
    emit_rows(&services);
    Ok(())
}

/// The window's VNC layer against the local TigerVNC test containers (`tests/vnc/`, `tests/vnc-ssh/`): the question goes to
/// a fake page and back, the sessions panel lists the session, the view sends the desktop with its flow control, the
/// user's input follows the pause, a session through a real SSH tunnel (the SSH layer, the window's SSH questions) ends
/// before the SSH layer at the end of the login, and nothing is left. The containers are named
/// `partnerit-vnc-window-test-<pid>-<n>`, published on 127.0.0.1 only, have the visibly fake passwords of the images, and
/// are stopped (they run with `--rm`) when the test ends. Without docker the tests print SKIP and pass.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use super::*;
    use crate::desktop_view::{FLAG_KEY, FLAG_LAST, FORMAT_JPEG, FORMAT_PALETTE, FORMAT_STORE, WINDOW};
    use crate::sessions::{tunnel_rows, vnc_rows_with, HolderView};
    use crate::vnc_view::VncInput;
    use partnerit_audit::{SystemClock, WriterConfig};
    use partnerit_identity::ConversationId;
    use partnerit_vnc_tools::Via;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use crate::ui::{Frame, SinkClosed};

    const VNC_IMAGE: &str = "partnerit-vnc-tigervnc:test";
    const SSH_IMAGE: &str = "partnerit-vnc-ssh:test";
    /// The visibly fake VNC password of the test images (`tests/vnc/Dockerfile`); the server uses its first 8 bytes.
    const PASSWORD: &str = "test-only-fake-vnc-pw";
    /// The visibly fake SSH password of the account `tester` (`tests/vnc-ssh/Dockerfile`).
    pub(crate) const SSH_PASSWORD: &str = "test-only-fake-ssh-pw";
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("docker").args(args).stdin(Stdio::null()).output()
    }

    fn docker_ready(test: &str) -> bool {
        if docker(&["version", "--format", "{{.Server.Version}}"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP {test}: docker is not available");
            return false;
        }
        true
    }

    /// Builds `tests/<dir>` as `image` (cheap when fresh).
    fn build(image: &str, dir: &str) -> Result<(), String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests").join(dir);
        let out = docker(&["build", "-q", "-t", image, path.to_str().ok_or("path")?]).map_err(|e| e.to_string())?;
        if out.status.success() { Ok(()) } else { Err(format!("docker build {dir}: {}", String::from_utf8_lossy(&out.stderr))) }
    }

    /// A container of one of the test images, stopped (and so removed, it runs with `--rm`) when dropped.
    struct Container {
        name: String,
    }

    impl Drop for Container {
        fn drop(&mut self) {
            let _ = docker(&["stop", "-t", "1", &self.name]);
        }
    }

    impl Container {
        fn start(image: &str, ports: &[&str]) -> Result<Container, String> {
            let name = format!("partnerit-vnc-window-test-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed));
            let mut args = vec!["run", "--rm", "-d", "--name", &name];
            let publish: Vec<String> = ports.iter().map(|p| format!("127.0.0.1::{p}")).collect();
            for p in &publish {
                args.extend(["-p", p]);
            }
            args.push(image);
            let out = docker(&args).map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!("docker run: {}", String::from_utf8_lossy(&out.stderr)));
            }
            Ok(Container { name })
        }

        fn port(&self, container_port: u16) -> Result<u16, String> {
            let out = docker(&["port", &self.name, &format!("{container_port}/tcp")]).map_err(|e| e.to_string())?;
            let text = String::from_utf8_lossy(&out.stdout);
            text.lines()
                .filter_map(|l| l.strip_prefix("127.0.0.1:"))
                .find_map(|p| p.trim().parse().ok())
                .ok_or_else(|| format!("no 127.0.0.1 port in {text:?}"))
        }

        /// A shell command in the container as the desktop's user, on display :1.
        fn user(&self, script: &str) -> String {
            let out = docker(&["exec", "-u", "tester", "-e", "DISPLAY=:1", "-e", "HOME=/home/tester", &self.name, "sh", "-c", script]);
            out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
        }
    }

    async fn listening(port: u16, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            assert!(Instant::now() < deadline, "{what} did not listen");
            tokio::time::sleep(Duration::from_millis(250)).await;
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

    fn audit_writer(dir: &Path) -> (Arc<Writer>, PathBuf) {
        let path = dir.join("audit.jsonl");
        let w = Writer::open(&path, WriterConfig { device_id: "device-test-vnc-window".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap();
        (Arc::new(w), path)
    }

    /// The fake page of the VNC question: everything it was told, what it was asked, and its answers (the password, or
    /// a cancel while `cancel` is set).
    struct Page {
        told: Arc<Mutex<Vec<String>>>,
        asked: Arc<Mutex<Vec<(&'static str, Option<String>, String)>>>,
        cancel: Arc<AtomicBool>,
        /// The page shows the question and nobody answers.
        hold: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    fn layer_with_page(audit: Arc<Writer>) -> (Arc<VncLayer>, Page) {
        let told = Arc::new(Mutex::new(Vec::<String>::new()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<VncPromptsView>();
        let layer = {
            let told = told.clone();
            Arc::new(VncLayer::new(audit, settings(Some("user-test".into())), move |v| {
                told.lock().unwrap().push(serde_json::to_string(&v).unwrap());
                let _ = tx.send(v);
            }))
        };
        let asked = Arc::new(Mutex::new(Vec::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let hold = Arc::new(AtomicBool::new(false));
        let task = {
            let (layer, asked, cancel, hold) = (Arc::downgrade(&layer), asked.clone(), cancel.clone(), hold.clone());
            tokio::spawn(async move {
                let mut answered = Vec::new();
                while let Some(v) = rx.recv().await {
                    let Some(q) = v.questions.first().cloned() else { continue };
                    if answered.contains(&q.id) {
                        continue;
                    }
                    answered.push(q.id);
                    asked.lock().unwrap().push((q.kind, q.via.clone(), q.target.clone()));
                    if hold.load(Ordering::SeqCst) {
                        continue;
                    }
                    let Some(layer) = layer.upgrade() else { return };
                    let r = if cancel.load(Ordering::SeqCst) {
                        layer.prompts.answer(q.id, VncChoice::Cancel, None)
                    } else {
                        layer.prompts.answer(q.id, VncChoice::Text, Some(serde_json::from_value(json!(PASSWORD)).unwrap()))
                    };
                    r.unwrap();
                }
            })
        };
        (layer, Page { told, asked, cancel, hold, task })
    }

    async fn nothing_left(layer: &VncLayer) {
        assert!(layer.mgr.list().is_empty());
        assert_eq!(layer.views.count(), 0);
        assert!(layer.prompts.view().questions.is_empty());
        let deadline = Instant::now() + Duration::from_secs(15);
        while partnerit_vnc::live_session_tasks() > 0 {
            assert!(Instant::now() < deadline, "a session task is still running");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    #[test]
    fn the_window_runs_a_vnc_session_from_the_question_to_the_end_of_the_login() {
        if !docker_ready("the direct VNC session") {
            return;
        }
        build(VNC_IMAGE, "vnc").expect("image");
        let container = Container::start(VNC_IMAGE, &["5901", "5902"]).expect("container");
        let (auth, none) = (container.port(5901).unwrap(), container.port(5902).unwrap());
        println!("container {} on 127.0.0.1:{auth} (VNC authentication) and :{none} (none)", container.name);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run_direct(&container, auth, none));
    }

    async fn run_direct(container: &Container, auth: u16, none: u16) {
        listening(auth, "the VNC server").await;
        listening(none, "the VNC server without authentication").await;
        // The server paints its desktop a moment after it listens.
        tokio::time::sleep(Duration::from_secs(2)).await;

        let dir = tempfile::tempdir().unwrap();
        let (audit, audit_path) = audit_writer(dir.path());
        let (layer, page) = layer_with_page(audit);
        let who = ConversationId::native("test-window-conversation-a").unwrap();

        // 1. The user cancels the question: the attempt fails, nothing is left of it.
        page.cancel.store(true, Ordering::SeqCst);
        let f = layer.mgr.connect(&who, Some("127.0.0.1"), Some(i64::from(auth)), None, None, None, None).await.unwrap_err();
        assert_eq!(f.kind, "cancelled", "{}", f.message);
        assert!(layer.mgr.list().is_empty());
        page.cancel.store(false, Ordering::SeqCst);

        // 2. The agent connects; the window answers. The password is in no tool result and no page event.
        let v = layer.mgr.connect(&who, Some("127.0.0.1"), Some(i64::from(auth)), None, None, None, None).await.expect("connect");
        let name = v["session"].as_str().unwrap().to_string();
        assert_eq!(page.asked.lock().unwrap().last(), Some(&("password", None, format!("127.0.0.1:{auth}"))));
        assert_eq!(page.asked.lock().unwrap().len(), 2, "one question for the cancelled attempt, one for this");
        let told = page.told.lock().unwrap().join("\n");
        assert!(told.contains("\"password\"") && !told.contains(PASSWORD) && !told.contains("test-onl"), "the page is told the question, never the answer");
        assert!(!v.to_string().contains(PASSWORD), "the tool result has no password");
        assert_eq!((v["encrypted"].as_bool(), v["security"].as_str()), (Some(false), Some("VNC authentication")));

        // 3. The sessions panel.
        let rows = vnc_rows_with(&layer.mgr, other);
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = &rows[0];
        assert_eq!((row.kind, row.name.as_str(), row.state, row.phase, row.account.as_str()), ("vnc", name.as_str(), "READY", "ready", ""));
        assert_eq!(row.target, format!("127.0.0.1:{auth}"));
        assert_eq!(row.holder.as_ref().map(|h| h.id.as_str()), Some(who.id8()), "the connecting conversation holds it");
        let desktop = row.desktop.clone().expect("a VNC row has the desktop size");
        assert!(desktop.width > 0 && desktop.height > 0);
        let vnc = row.vnc.clone().expect("a VNC row says how it is protected");
        assert_eq!((vnc.tunnelled, vnc.via.as_deref(), vnc.security), (false, None, "VNC authentication"));
        assert!(row.paused.is_none() && row.jobs.is_empty() && row.last_command.is_none() && row.tunnel.is_none());

        // 4. The view: at most WINDOW updates unacknowledged, then the whole desktop once the page acknowledges.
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
        let opened = layer.views.open(crate::desktop_view::VncSource::new(s.clone()), s.paused(), ch);
        assert_eq!((opened.control, opened.width, opened.height), ("agent", desktop.width, desktop.height));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let raw_of = |m: &Frame| if let Frame::Raw(b) = m { Some(b.clone()) } else { None };
        assert!(msgs.lock().unwrap().iter().filter_map(raw_of).filter(|m| m[1] & FLAG_LAST != 0).count() <= WINDOW, "the window bounds the unacknowledged updates");
        let full = u64::from(desktop.width) * u64::from(desktop.height);
        let (mut acked, mut area, mut bytes, mut jpeg, mut palette) = (0usize, 0u64, 0usize, 0usize, 0usize);
        let deadline = Instant::now() + Duration::from_secs(30);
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

        // 5. The user's input follows the pause; the agent's input is refused meanwhile.
        let click = [VncInput::Move { x: 300, y: 200 }, VncInput::Button { button: "left".into(), down: true }, VncInput::Button { button: "left".into(), down: false }];
        let refused = crate::vnc_view::user_input(&layer.mgr, &name, &click).await.unwrap_err();
        assert_eq!(refused.data["kind"], "not_paused", "view only while the agents have control");
        assert!(layer.mgr.pause_by_user(&name, "user-test").await);
        assert!(!layer.mgr.pause_by_user(&name, "someone-else").await, "already paused: nothing changes");
        let row = vnc_rows_with(&layer.mgr, other).remove(0);
        assert_eq!(row.state, "PAUSED");
        assert_eq!(row.paused.as_ref().map(|p| p.by.as_str()), Some("user-test"));
        assert!(layer.mgr.type_text(&who, Some(&name), "x", None).await.is_err(), "the agent cannot type while the user has control");
        assert_eq!(crate::vnc_view::user_input(&layer.mgr, &name, &click).await.unwrap(), 0);
        assert_eq!((s.vnc().pointer().x, s.vnc().pointer().y), (300, 200), "the user's move reached the session");
        // What the user types reaches the desktop's terminal (the file is written by the shell that read the keys).
        let mark = format!("partnerit-user-typed-{}", std::process::id());
        let deadline = Instant::now() + Duration::from_secs(40);
        let mut typed = false;
        while !typed && Instant::now() < deadline {
            let keys = [
                click[0].clone(),
                click[1].clone(),
                click[2].clone(),
                VncInput::Combo { name: "ctrl+u".into() },
                VncInput::Text { text: format!("printf %s {mark} > /tmp/partnerit-vnc/user.txt\n") },
            ];
            crate::vnc_view::user_input(&layer.mgr, &name, &keys).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            typed = container.user("cat /tmp/partnerit-vnc/user.txt 2>/dev/null") == mark;
        }
        assert!(typed, "what the user typed in the view never reached the terminal of the desktop");
        assert!(layer.mgr.resume_by_user(&name));
        let row = vnc_rows_with(&layer.mgr, other).remove(0);
        assert!(row.state == "READY" && row.paused.is_none());
        assert_eq!(crate::vnc_view::user_input(&layer.mgr, &name, &click).await.unwrap_err().data["kind"], "not_paused", "view only again");

        // 6. The user gives the session to another conversation.
        let who2 = ConversationId::native("test-window-conversation-b").unwrap();
        let previous = layer.mgr.takeover(&name, &who2, Consent::Granted).unwrap();
        assert_eq!(previous.as_ref(), Some(&who));
        let row = vnc_rows_with(&layer.mgr, other).remove(0);
        assert_eq!(row.holder.map(|h| h.id), Some(who2.id8().to_string()));

        // 7. A server without authentication asks nothing, and the user ends its session.
        let before = page.asked.lock().unwrap().len();
        let v2 = layer.mgr.connect(&who2, Some("127.0.0.1"), Some(i64::from(none)), None, None, None, None).await.expect("connect without authentication");
        let name2 = v2["session"].as_str().unwrap().to_string();
        assert_eq!(page.asked.lock().unwrap().len(), before, "no question for a server without a password");
        let rows = vnc_rows_with(&layer.mgr, other);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.iter().find(|r| r.name == name2).and_then(|r| r.vnc.as_ref()).map(|v| v.security), Some("None"));
        assert!(layer.mgr.disconnect_by_user(&name2, "user-test").await);
        assert!(!layer.mgr.disconnect_by_user(&name2, "user-test").await, "already gone");
        assert_eq!(vnc_rows_with(&layer.mgr, other).len(), 1);
        assert!(layer.mgr.session(&name2).is_none());

        // 8. The end of the login ends everything.
        assert_eq!(layer.views.count(), 1);
        assert_eq!(layer.end("login_ended", "the user logged out").await, 1, "one session was running");
        assert!(vnc_rows_with(&layer.mgr, other).is_empty());
        assert!(s.vnc().end_reason().is_some());
        nothing_left(&layer).await;
        // A question after the end is cancelled at once.
        let f = layer.mgr.connect(&who, Some("127.0.0.1"), Some(i64::from(auth)), None, None, None, None).await.unwrap_err();
        assert_eq!(f.kind, "cancelled", "{}", f.message);
        page.task.abort();

        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_text.contains(PASSWORD) && !audit_text.contains("test-onl"), "the audit log has no password");
        for kind in ["vnc_password_prompt", "vnc_paused", "vnc_resumed", "vnc_disconnect", "vnc_ended"] {
            assert!(audit_text.contains(kind), "the audit log records {kind}");
        }
        assert!(audit_text.contains("the user logged out"), "the end of the login is the reason of the end");
    }

    // ---- through a real SSH tunnel

    /// The SSH layer of the window against the container, as `services.rs` builds it: the pseudo-terminals in this
    /// process, the askpass endpoint answering through the window's `WindowPrompts`, and a fake page that answers the
    /// SSH questions.
    // Shared with the tunnelled web session's test (`web_tunnel.rs`).
    pub(crate) struct SshSide {
        pub(crate) mgr: Arc<partnerit_ssh::SshManager>,
        pub(crate) client: partnerit_core_client::Client,
        pub(crate) pty: Arc<partnerit_pty::server::Core>,
        pub(crate) askpass: Arc<partnerit_ssh::askpass::AskpassService>,
        pub(crate) page: tokio::task::JoinHandle<()>,
        pub(crate) told: Arc<Mutex<Vec<String>>>,
        pub(crate) dir: tempfile::TempDir,
    }

    pub(crate) async fn ssh_side(audit: Arc<Writer>) -> SshSide {
        use partnerit_core_client::{EnvPolicy, InProcessTransport};
        use partnerit_ssh::askpass::{AskpassConfig, AskpassService};
        let app_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        // The program `ssh` runs in askpass mode: the example `askpass_program` of partnerit-ssh in `target/debug`
        // (a test executable cannot run in askpass mode itself), built when stale. The core uses its own executable.
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let st = Command::new(cargo)
            .args(["build", "-q", "-p", "partnerit-ssh", "--example", "askpass_program"])
            .current_dir(&app_dir)
            .status()
            .expect("cargo build --example askpass_program");
        assert!(st.success(), "building the example askpass_program failed");
        let target = std::env::var("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|_| app_dir.join("target"));
        let program = target.join("debug/examples/askpass_program");
        assert!(program.is_file(), "{} missing", program.display());
        // In /tmp: the askpass socket's path is limited to about 100 bytes.
        let dir = tempfile::Builder::new().prefix("partnerit-test-").tempdir_in("/tmp").unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let env = EnvPolicy::private(dir.path()).unwrap().vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
        let pty = partnerit_pty::server::Core::with_environment(env, "/".into());
        let serving = pty.clone();
        let transport = InProcessTransport::new(move |d| {
            tokio::spawn(serving.clone().serve_connection(d.read, d.write));
        });
        let client = partnerit_core_client::Client::connect(Arc::new(transport), format!("partnerit-test-owner-{}", std::process::id()), Default::default())
            .await
            .expect("connect to the private core");

        // The window's own queue of SSH questions and a fake page that answers them.
        let told = Arc::new(Mutex::new(Vec::<String>::new()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<crate::prompts::PromptsView>();
        let prompts = Arc::new({
            let told = told.clone();
            crate::prompts::WindowPrompts::new(move |v| {
                told.lock().unwrap().push(serde_json::to_string(&v).unwrap());
                let _ = tx.send(v);
            })
        });
        let page = {
            let prompts = prompts.clone();
            tokio::spawn(async move {
                let mut answered = Vec::new();
                while let Some(v) = rx.recv().await {
                    let Some(q) = v.questions.first().cloned() else { continue };
                    if answered.contains(&q.id) {
                        continue;
                    }
                    answered.push(q.id);
                    let r = if q.yes_no {
                        prompts.answer(q.id, crate::prompts::Choice::Yes, None)
                    } else {
                        prompts.answer(q.id, crate::prompts::Choice::Text, Some(serde_json::from_value(json!(SSH_PASSWORD)).unwrap()))
                    };
                    r.unwrap();
                }
            })
        };
        let askpass = AskpassService::start(
            AskpassConfig { dir: dir.path().join("ap"), program, ask_timeout: Duration::from_secs(60) },
            prompts,
            Arc::new(partnerit_ssh::audit::AskpassAudit::new(audit.clone(), Some("user-test".into()))),
        )
        .unwrap();
        let mut s = partnerit_ssh::SshSettings::from_environment();
        s.env = Default::default();
        s.env.insert("HOME".into(), home.to_string_lossy().into_owned());
        s.env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
        s.env.insert("LANG".into(), "C.UTF-8".into());
        s.env.insert("TERM".into(), "xterm-256color".into());
        let kh = home.join("known_hosts");
        s.extra_args = [
            "-F", "/dev/null", "-o", &format!("UserKnownHostsFile={}", kh.display()), "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=ask",
            "-o", "IdentityAgent=none", "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        s.connect_wait = Duration::from_secs(30);
        s.term.default_timeout = Duration::from_secs(20);
        s.term.poll = Duration::from_millis(300);
        s.user_id = Some("user-test".into());
        let mgr = partnerit_ssh::SshManager::new(client.clone(), askpass.clone(), audit, s);
        SshSide { mgr, client, pty, askpass, page, told, dir }
    }

    /// The container's address on docker's bridge network: a VNC server that is not on a loopback address.
    fn bridge_address(container: &Container) -> Option<String> {
        let out = docker(&["inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", &container.name]).ok()?;
        String::from_utf8_lossy(&out.stdout).split_whitespace().next().map(str::to_string)
    }

    /// The person's own VNC session (job-w646.5) against the TigerVNC container: opened in the person's custody, the
    /// agents' tools refused, the hand-over and its readiness, the person's input stopped and back, take back, release,
    /// the end of a conversation; and an agent's direct connection to an address that is not loopback (the owner's
    /// decision 5 of 2026-12-15).
    #[test]
    fn the_person_holds_a_vnc_session_until_an_agent_asks_and_gets_it_back() {
        if !docker_ready("the person's VNC session") {
            return;
        }
        build(VNC_IMAGE, "vnc").expect("image");
        let container = Container::start(VNC_IMAGE, &["5901", "5902"]).expect("container");
        let auth = container.port(5901).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run_person(&container, auth));
    }

    async fn run_person(container: &Container, auth: u16) {
        use partnerit_tool_common::person::{HandOverError, PersonSessions};
        listening(auth, "the VNC server").await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let dir = tempfile::tempdir().unwrap();
        let (audit, audit_path) = audit_writer(dir.path());
        let (layer, page) = layer_with_page(audit);
        let (a, b) = (ConversationId::native("test-window-conversation-a").unwrap(), ConversationId::native("test-window-conversation-b").unwrap());
        let mgr = &layer.mgr;

        // 0. Cancelled while the password is asked: the question goes, no session and no task is left.
        page.hold.store(true, Ordering::SeqCst);
        let attempt = partnerit_tool_common::attempt::Attempt::new(|_| {});
        let open = |attempt| partnerit_vnc_tools::PersonOpen { host: Some("127.0.0.1".into()), port: Some(i64::from(auth)), by: "user-test".into(), attempt, ..Default::default() };
        let stop = async {
            while layer.prompts.view().questions.is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(attempt.session().as_deref(), Some(layer.prompts.view().questions[0].session.as_str()), "the question belongs to the attempt");
            assert!(attempt.cancel());
        };
        let (r, ()) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(mgr.open_person(open(attempt.clone())), stop) }).await.expect("the cancel ends the command");
        assert_eq!(r.unwrap_err().kind, "cancelled");
        nothing_left(&layer).await;
        page.hold.store(false, Ordering::SeqCst);

        // 1. The person opens it: no lease, the person's custody, the view starts in the person's control.
        let o = mgr
            .open_person(partnerit_vnc_tools::PersonOpen { host: Some("127.0.0.1".into()), port: Some(i64::from(auth)), by: "user-test".into(), ..Default::default() })
            .await
            .expect("the person's session opens");
        let name = o.session.clone();
        assert_eq!(name, format!("user-127-0-0-1-vnc-{auth}"));
        assert_eq!((o.route.as_str(), o.encrypted, o.security), ("direct (loopback)", false, "VNC authentication"));
        assert!(mgr.user_has_control(&name), "the person controls a session they hold");
        let row = vnc_rows_with(mgr, other).remove(0);
        let p = row.person.clone().expect("a person session's row has `person`");
        assert_eq!((p.custody, p.by.as_str(), p.requests, p.logged_in), ("yours", "user-test", 0, true));
        assert!(row.holder.is_none(), "no conversation holds it");

        // 2. The person's input passes; an agent's tools are refused, nothing is read.
        let click = [VncInput::Move { x: 10, y: 10 }];
        assert_eq!(crate::vnc_view::user_input(mgr, &name, &click).await.unwrap(), 0, "the person's input passes while they hold it");
        let f = mgr.status(&a, Some(&name)).await.unwrap_err();
        assert_eq!((f.kind, f.data["state"].as_str()), ("person_session_open", Some("HELD_BY_PERSON")));
        assert_eq!(mgr.screenshot(&a, Some(&name), None, true).await.unwrap_err().kind, "person_session_open");
        assert_eq!(mgr.pause(&a, Some(&name)).await.unwrap_err().kind, "person_session_open", "an agent cannot pause the person's session");
        assert_eq!(mgr.status(&a, None).await.unwrap_err().kind, "no_session", "without a name the person's session is not picked");
        let f = mgr.connect(&a, Some("127.0.0.1"), Some(i64::from(auth)), None, None, None, None).await.unwrap_err();
        assert_eq!(f.kind, "person_session_open", "no agent connection to the person's desktop: {}", f.message);
        let listed = mgr.sessions(&a);
        assert_eq!(listed["sessions"][0], json!({"session": name, "owner": "person", "target": format!("127.0.0.1:{auth}"), "host": "127.0.0.1", "state": "HELD_BY_PERSON", "request": "session_request"}));
        assert_eq!(page.asked.lock().unwrap().len(), 2, "the refused connect asked nothing");

        // 3. The hand-over answers a request; the person's input stops; the delegate works and cannot disconnect.
        assert!(matches!(PersonSessions::hand_over(&**mgr, &name, &a, 0).await, Err(HandOverError::Custody(_))), "no hand-over without a request");
        PersonSessions::request(&**mgr, &name, &a).unwrap();
        assert_eq!(vnc_rows_with(mgr, other)[0].person.as_ref().map(|p| p.custody), Some("requested"));
        let h = PersonSessions::hand_over(&**mgr, &name, &a, 40).await.expect("granted");
        assert!(h.notes[0].contains("tmux_vnc_release"), "{:?}", h.notes);
        assert!(!mgr.user_has_control(&name));
        assert_eq!(crate::vnc_view::user_input(mgr, &name, &click).await.unwrap_err().data["kind"], "session_handed_over");
        mgr.screenshot(&a, Some(&name), None, false).await.expect("the delegate's screenshot");
        mgr.status(&a, None).await.expect("without a name the delegate finds its session");
        assert_eq!(mgr.status(&b, Some(&name)).await.unwrap_err().kind, "person_session_open", "another conversation is refused");
        assert_eq!(mgr.disconnect(&a, Some(&name)).await.unwrap_err().kind, "person_session", "the delegate does not end the person's connection");
        let row = vnc_rows_with(mgr, other).remove(0);
        assert_eq!(row.person.as_ref().and_then(|p| p.delegate.as_ref()).map(|d| d.id.as_str()), Some(a.id8()));
        assert_eq!(row.holder.as_ref().map(|h| h.id.as_str()), Some(a.id8()));
        // The person takes control for a moment (the pause), then hands it back to the delegate.
        assert!(mgr.pause_by_user(&name, "user-test").await);
        assert_eq!(crate::vnc_view::user_input(mgr, &name, &click).await.unwrap(), 0, "the person's input passes while they paused the delegate");
        assert!(mgr.resume_by_user(&name));

        // 4. Take back: the delegate's next call is refused and says so; the person's input works again.
        assert_eq!(PersonSessions::take_back(&**mgr, &name, "user-test").unwrap(), a);
        let f = mgr.screenshot(&a, Some(&name), None, false).await.unwrap_err();
        assert!(f.kind == "person_session_open" && f.message.contains("took VNC session"), "{}", f.message);
        assert_eq!(crate::vnc_view::user_input(mgr, &name, &click).await.unwrap(), 0);

        // 5. A second hand-over, then the delegate releases: back with the person.
        PersonSessions::request(&**mgr, &name, &a).unwrap();
        PersonSessions::hand_over(&**mgr, &name, &a, 0).await.expect("granted again");
        let r = mgr.release(&a, Some(&name)).unwrap();
        assert!(r["lease"].as_str().unwrap().contains("back with the person"), "{r}");
        assert!(mgr.user_has_control(&name));
        // 6. A third, then the conversation ends.
        PersonSessions::request(&**mgr, &name, &b).unwrap();
        PersonSessions::hand_over(&**mgr, &name, &b, 0).await.expect("granted to the second conversation");
        assert_eq!(PersonSessions::release_to_person(&**mgr, &b), vec![name.clone()]);
        assert_eq!(vnc_rows_with(mgr, other)[0].person.as_ref().map(|p| p.custody), Some("yours"));

        // 7. The owner's decision 5: an agent connects directly to an address that is not loopback (the container on
        //    docker's bridge), through this core, and is told that it is not encrypted.
        if let Some(ip) = bridge_address(container) {
            let v = mgr.connect(&a, Some(&ip), Some(5901), None, None, None, None).await.expect("a direct connection to a non-loopback address");
            assert_eq!((v["route"].as_str(), v["encrypted"].as_bool()), (Some("direct (not encrypted)"), Some(false)));
            assert!(v["facts"].to_string().contains("NOT encrypted"), "{v}");
            mgr.disconnect(&a, v["session"].as_str()).await.unwrap();
        } else {
            println!("SKIP the direct non-loopback connection: no bridge address");
        }

        // 8. The person disconnects.
        assert!(mgr.disconnect_by_user(&name, "user-test").await);
        assert!(mgr.list().is_empty());
        nothing_left(&layer).await;
        page.task.abort();

        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_text.contains(PASSWORD) && !audit_text.contains("test-onl"), "the audit log has no password");
        let lines: Vec<serde_json::Value> = audit_text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        let of = |kind: &str| lines.iter().filter(|l| l.to_string().contains(&format!("\"{kind}\""))).cloned().collect::<Vec<_>>();
        let opened = of("vnc_connected");
        assert!(opened.iter().any(|l| l.to_string().contains("\"opened_by\":\"user\"") && !l.to_string().contains(a.as_str())), "the open names the person, no conversation: {opened:?}");
        for kind in ["vnc_person_refused", "session_handed_over", "session_taken_back", "session_returned"] {
            assert!(!of(kind).is_empty(), "the audit log records {kind}");
        }
        assert_eq!(of("session_returned").len(), 2, "the release and the end of the conversation");
        assert!(of("vnc_connect").iter().any(|l| l.to_string().contains("direct_unencrypted")) || bridge_address(container).is_none());
    }

    #[test]
    fn a_tunnelled_vnc_session_ends_before_the_ssh_layer_at_the_end_of_the_login() {
        if !docker_ready("the tunnelled VNC session") {
            return;
        }
        build(VNC_IMAGE, "vnc").expect("image");
        build(SSH_IMAGE, "vnc-ssh").expect("image");
        let container = Container::start(SSH_IMAGE, &["22"]).expect("container");
        let ssh_port = container.port(22).unwrap();
        println!("container {} on 127.0.0.1:{ssh_port} (sshd; the VNC server is on its loopback only)", container.name);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(run_tunnelled(&container, ssh_port));
    }

    async fn run_tunnelled(container: &Container, ssh_port: u16) {
        use std::io::Read;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let banner = std::net::TcpStream::connect(("127.0.0.1", ssh_port)).ok().and_then(|mut c| {
                c.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
                let mut b = [0u8; 4];
                c.read_exact(&mut b).ok()?;
                Some(b)
            });
            if banner == Some(*b"SSH-") {
                break;
            }
            assert!(Instant::now() < deadline, "sshd did not answer");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // The VNC server inside starts a moment after sshd.
        let deadline = Instant::now() + Duration::from_secs(60);
        while !container.user("xdpyinfo >/dev/null 2>&1 && echo up").contains("up") {
            assert!(Instant::now() < deadline, "the desktop in the container did not start");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let dir = tempfile::tempdir().unwrap();
        let (audit, audit_path) = audit_writer(dir.path());
        let ssh = ssh_side(audit.clone()).await;
        let (layer, page) = layer_with_page(audit);
        assert!(layer.mgr.set_tunnels(ssh.mgr.clone()));
        let who = ConversationId::native("test-window-conversation-a").unwrap();

        // The agent connects through the tunnel: the SSH questions (host key, password) and then the VNC question go to
        // the page.
        let via = Via { target: "tester@127.0.0.1".into(), port: Some(i64::from(ssh_port)) };
        let v = layer.mgr.connect(&who, None, None, Some(1), Some(via), None, None).await.expect("connect through the tunnel");
        let name = v["session"].as_str().unwrap().to_string();
        let ssh_end = format!("tester@127.0.0.1:{ssh_port}");
        assert_eq!(page.asked.lock().unwrap().as_slice(), [("password", Some(ssh_end.clone()), "localhost:5901".to_string())], "the VNC question names the tunnel's SSH end");
        let ssh_told = ssh.told.lock().unwrap().join("\n");
        assert!(ssh_told.contains("host_key_unknown") && ssh_told.contains("\"password\""), "the SSH questions went to the window's queue");
        let all_told = format!("{ssh_told}\n{}", page.told.lock().unwrap().join("\n"));
        assert!(!all_told.contains(PASSWORD) && !all_told.contains(SSH_PASSWORD), "no answer is in what the page was told");
        assert!(!v.to_string().contains(PASSWORD) && !v.to_string().contains(SSH_PASSWORD), "no password in the tool result");
        assert_eq!(v["encrypted"], true);

        // The panel: the VNC row says it is tunnelled, and the tunnel has a row of its own with the same name.
        let rows = vnc_rows_with(&layer.mgr, other);
        assert_eq!(rows.len(), 1);
        let vnc = rows[0].vnc.clone().unwrap();
        assert_eq!((vnc.tunnelled, vnc.via.as_deref()), (true, Some(ssh_end.as_str())));
        let tunnels = tunnel_rows(&ssh.mgr, |_| false);
        assert_eq!(tunnels.len(), 1, "{tunnels:?}");
        let t = &tunnels[0];
        assert_eq!((t.kind, t.name.as_str(), t.state, t.phase, t.target.as_str(), t.account.as_str(), t.host.as_str()), ("tunnel", name.as_str(), "OPEN", "ready", ssh_end.as_str(), "tester", "127.0.0.1"));
        let tv = t.tunnel.clone().unwrap();
        // job-rrg.3: the local end is a Unix socket in the private directory, not a port on 127.0.0.1.
        assert!(tv.local.starts_with('/') && tv.local.contains("/ap/tunnel-") && tv.local.ends_with(".sock") && tv.remote == "localhost:5901", "{tv:?}");
        assert!(t.holder.is_none() && t.desktop.is_none() && t.vnc.is_none());

        // The view works through the tunnel.
        let s = layer.mgr.session(&name).unwrap();
        let got = Arc::new(Mutex::new(0usize));
        let ch = {
            let got = got.clone();
            Arc::new(move |m: Frame| -> Result<(), SinkClosed> {
                if matches!(m, Frame::Raw(_)) {
                    *got.lock().unwrap() += 1;
                }
                Ok(())
            })
        };
        let opened = layer.views.open(s.vnc().clone(), false, ch);
        let deadline = Instant::now() + Duration::from_secs(20);
        while *got.lock().unwrap() == 0 {
            assert!(Instant::now() < deadline, "no frame through the tunnel");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        layer.views.ack(opened.view, 1);

        // The end of the login: VNC first. When it returns, the session and its tunnel are gone while the SSH layer has
        // not been asked to end anything yet.
        assert_eq!(ssh.mgr.forwards().len(), 1, "the tunnel is open before the end");
        assert_eq!(layer.end("login_ended", "the user logged out").await, 1);
        assert!(ssh.mgr.forwards().is_empty(), "the VNC layer closed the tunnel before the SSH layer ended");
        assert!(tunnel_rows(&ssh.mgr, |_| false).is_empty());
        assert!(layer.mgr.list().is_empty());
        nothing_left(&layer).await;
        // Then the SSH layer's end finds nothing of the tunnel to end.
        ssh.mgr.end_all("the user logged out").await;
        assert_eq!(ssh.client.list_owned(true).await.unwrap().len(), 0, "no terminal left in the core");
        page.task.abort();
        ssh.page.abort();

        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_text.contains(PASSWORD) && !audit_text.contains("test-onl") && !audit_text.contains(SSH_PASSWORD), "the audit log has no password");
        let ended: Vec<&str> = audit_text.lines().filter(|l| l.contains("vnc_ended")).collect();
        assert_eq!(ended.len(), 1);
        assert!(ended[0].contains("the user logged out") && !ended[0].contains("tunnel ended"), "the end of the login is the reason, not a dying tunnel: {}", ended[0]);
        assert!(audit_text.contains("ssh_forward_closed") && audit_text.lines().filter(|l| l.contains("ssh_forward_closed")).all(|l| l.contains("the user logged out")));

        // Nothing of this test is left: no ssh or askpass process names its state directory.
        let SshSide { mgr, client, pty, askpass, dir: ssh_dir, .. } = ssh;
        drop(mgr);
        assert_eq!(askpass.launches(), 0, "askpass launches left");
        drop(askpass);
        drop(client);
        pty.shutdown().await;
        pty.flush(Duration::from_secs(5)).await;
        let needle = ssh_dir.path().to_string_lossy().into_owned();
        let mut left = Vec::new();
        for _ in 0..50 {
            left = std::fs::read_dir("/proc")
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()).is_some_and(|p| p != std::process::id()))
                .filter(|e| ["cmdline", "environ"].iter().any(|f| std::fs::read(e.path().join(f)).map(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes())).unwrap_or(false)))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            if left.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(left.is_empty(), "processes of this test left: {left:?}");
    }
}
