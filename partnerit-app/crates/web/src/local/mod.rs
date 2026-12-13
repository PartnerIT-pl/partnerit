//! The window's side of the opt-in local-browser mode (plan: "Where the browser of a web session runs"; spike 9.19a):
//! the browser of a web session runs on the operator's computer, every connection it makes goes through the core, and
//! the core stays the DevTools client. Built with the `window` feature, for the window (`src-tauri`) and the headless
//! test window.
//!
//! - [`LocalBrowser::start`]: a Chromium-family browser on `--remote-debugging-pipe` (never a debugging port) with a
//!   fresh profile, its only way out the session's proxy ([`proxy`]): `--proxy-server=http://127.0.0.1:<port>`,
//!   `--proxy-bypass-list=<-loopback>` (so `localhost` goes to the core too), `--disable-quic`, and
//!   `--webrtc-ip-handling-policy=disable_non_proxied_udp` together with the profile preference
//!   `webrtc.ip_handling_policy` (the spike found the plan's `--force-…` spelling ignored).
//! - [`Bridge`]: the browser's pipe on one side, the core's stream on the other (`relay.open {target: "cdp"}`, attached
//!   and detached as the link comes and goes). From the core only what the gate passes reaches the pipe
//!   ([`gate`]); a refused command is answered with an error at once. From the browser everything is forwarded but
//!   the window's own proxy challenge, which the window answers itself, and the answers to the window's own calls.
//!   While no stream is attached the browser's messages wait (at most [`BUFFER_LIMIT`] bytes; the screencast's
//!   pictures are dropped); more than that ends the session.
//! - The session's directory holds `downloads/` (the only place the browser saves to) and `staging/` (the only place
//!   a page's file chooser is answered from); both go with the session.
//! - The link's side ([`host`]): the core asks the window to start a browser (the window's own link question
//!   [`host::BROWSER_QUESTION`]); the window opens the streams.

pub mod gate;
pub mod host;
pub mod proxy;

use crate::browser::{self, BrowserExe, LaunchOptions};
use crate::error::{Result, WebError};
use crate::framing::{encode, Framer};
use gate::{EventAction, Gate, WINDOW_IDS};
use proxy::{Credential, LocalProxy, Opener};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};

/// The most bytes of the browser's messages held while the core's stream is detached.
pub const BUFFER_LIMIT: usize = 16 * 1024 * 1024;

/// The switches of the local mode, after those of every start (`browser.rs`). `port` is the session's proxy.
pub fn local_switches(port: u16) -> Vec<String> {
    vec![
        format!("--proxy-server=http://127.0.0.1:{port}"),
        "--proxy-bypass-list=<-loopback>".into(),
        "--disable-quic".into(),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
    ]
}

/// The profile's preferences: those of every start, and the WebRTC policy as a second line behind the switch.
pub fn local_preferences() -> String {
    let mut v: Value = serde_json::from_str(browser::PREFERENCES).expect("the preferences are JSON");
    v["webrtc"] = json!({"ip_handling_policy": "disable_non_proxied_udp"});
    v.to_string()
}

/// How the window starts the browsers of local sessions.
#[derive(Debug, Clone)]
pub struct LocalOptions {
    /// A configured browser; `None` finds one.
    pub executable: Option<PathBuf>,
    /// The window's directory for local sessions (made with mode 0700): profiles under `profiles/`, each session's
    /// downloads and staged files under `sessions/<token>/`.
    pub root: PathBuf,
    /// Headless: only the test window. The person's window shows the browser.
    pub headless: bool,
    /// More switches (the test window's container needs `--no-sandbox`); never set by the person's window.
    pub extra_switches: Vec<String>,
}

impl LocalOptions {
    pub fn new(root: impl Into<PathBuf>) -> LocalOptions {
        LocalOptions { executable: None, root: root.into(), headless: false, extra_switches: Vec::new() }
    }
}

struct BridgeState {
    out: Option<(u64, mpsc::UnboundedSender<Vec<u8>>)>,
    generation: u64,
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
    /// The proxy challenges already answered (a second challenge of the same request is cancelled, not looped).
    answered: HashSet<String>,
    ended: bool,
}

/// The browser's pipe and the core's stream of one session.
pub struct Bridge {
    st: Mutex<BridgeState>,
    to_pipe: Mutex<Option<std::sync::mpsc::Sender<Vec<u8>>>>,
    gate: Gate,
    credential: Arc<Credential>,
    next_id: AtomicU64,
    ended: watch::Sender<bool>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn record(v: &Value) -> Vec<u8> {
    encode(v)
}

impl Bridge {
    fn new(gate: Gate, credential: Arc<Credential>, to_pipe: std::sync::mpsc::Sender<Vec<u8>>) -> Arc<Bridge> {
        Arc::new(Bridge {
            st: Mutex::new(BridgeState { out: None, generation: 0, held: VecDeque::new(), held_bytes: 0, answered: HashSet::new(), ended: false }),
            to_pipe: Mutex::new(Some(to_pipe)),
            gate,
            credential,
            next_id: AtomicU64::new(WINDOW_IDS),
            ended: watch::channel(false).0,
        })
    }

    /// The core's stream attaches: the records for the core come out of the returned receiver (the held ones first).
    /// `None` once the session has ended.
    pub fn attach(&self) -> Option<(u64, mpsc::UnboundedReceiver<Vec<u8>>)> {
        let mut st = lock(&self.st);
        if st.ended {
            return None;
        }
        st.generation += 1;
        let (tx, rx) = mpsc::unbounded_channel();
        for r in std::mem::take(&mut st.held) {
            let _ = tx.send(r);
        }
        st.held_bytes = 0;
        st.out = Some((st.generation, tx));
        Some((st.generation, rx))
    }

    /// The stream of generation `generation` ended.
    pub fn detach(&self, generation: u64) {
        let mut st = lock(&self.st);
        if st.out.as_ref().is_some_and(|(g, _)| *g == generation) {
            st.out = None;
        }
    }

    /// Whether the session has ended (the browser exited, or the core ended it).
    pub fn is_ended(&self) -> bool {
        lock(&self.st).ended
    }

    /// Waits until the session ends.
    pub async fn wait_ended(&self) {
        let mut rx = self.ended.subscribe();
        let _ = rx.wait_for(|e| *e).await;
    }

    fn end(&self) {
        let mut st = lock(&self.st);
        st.ended = true;
        st.out = None;
        st.held.clear();
        drop(st);
        lock(&self.to_pipe).take();
        self.ended.send_replace(true);
    }

    fn to_browser(&self, v: &Value) {
        if let Some(tx) = lock(&self.to_pipe).as_ref() {
            let _ = tx.send(record(v));
        }
    }

    fn own_call(&self, method: &str, params: Value, session: Option<&str>) {
        // Within the window's range: [WINDOW_IDS, i32::MAX] (gate.rs).
        let n = self.next_id.fetch_add(1, Ordering::Relaxed) - WINDOW_IDS;
        let id = WINDOW_IDS + n % (i32::MAX as u64 - WINDOW_IDS + 1);
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        self.to_browser(&m);
    }

    fn to_core(&self, mut rec: Vec<u8>, droppable: bool) {
        let mut st = lock(&self.st);
        if st.ended {
            return;
        }
        if let Some((_, tx)) = &st.out {
            match tx.send(rec) {
                Ok(()) => return,
                Err(e) => rec = e.0,
            }
            st.out = None;
        }
        if droppable {
            return;
        }
        st.held_bytes += rec.len();
        st.held.push_back(rec);
        if st.held_bytes > BUFFER_LIMIT {
            drop(st);
            tracing::warn!("the core's stream stayed away too long: the local browser's session ends");
            self.end();
        }
    }

    /// A record from the core's stream of generation `generation`.
    pub fn from_core(&self, generation: u64, raw: &[u8]) {
        if !lock(&self.st).out.as_ref().is_some_and(|(g, _)| *g == generation) {
            return;
        }
        let Ok(msg) = serde_json::from_slice::<Value>(raw) else {
            tracing::warn!(bytes = raw.len(), "the core sent a record that is not JSON");
            return;
        };
        if let Some(c) = msg.get("partnerit") {
            self.control(c);
            return;
        }
        match self.gate.check(&msg) {
            Ok(m) => self.to_browser(&m),
            Err(why) => {
                let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or_default();
                tracing::info!(method, "the window refused a command of the core");
                self.to_core(record(&gate::refusal_answer(&msg, &why)), false);
            }
        }
    }

    /// The core's own requests to the window, never forwarded to the browser.
    fn control(&self, c: &Value) {
        if let Some(guid) = c.get("remove_download").and_then(Value::as_str) {
            if !guid.is_empty() && guid.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
                let _ = std::fs::remove_file(self.gate.download_dir().join(guid));
            }
        }
    }

    /// A record from the browser's pipe.
    fn from_browser(&self, raw: Vec<u8>) {
        let Ok(msg) = serde_json::from_slice::<Value>(&raw) else { return };
        if msg.get("id").and_then(Value::as_u64).is_some_and(|id| id >= WINDOW_IDS) {
            return;
        }
        match gate::on_event(&msg) {
            EventAction::AnswerProxy { request, session } => {
                let again = !lock(&self.st).answered.insert(request.clone());
                let response = if again {
                    json!({"response": "CancelAuth"})
                } else {
                    json!({"response": "ProvideCredentials", "username": self.credential.username, "password": self.credential.password})
                };
                self.own_call("Fetch.continueWithAuth", json!({"requestId": request, "authChallengeResponse": response}), session.as_deref());
                return;
            }
            EventAction::CloseTarget(target) => self.own_call("Target.closeTarget", json!({"targetId": target}), None),
            EventAction::Forward => {}
        }
        let droppable = msg.get("method").and_then(Value::as_str) == Some("Page.screencastFrame");
        let mut rec = raw;
        rec.push(0);
        self.to_core(rec, droppable);
    }
}

/// The browser of one local session on this computer.
pub struct LocalBrowser {
    session: String,
    token: String,
    exe: BrowserExe,
    pid: u32,
    profile: PathBuf,
    dir: PathBuf,
    bridge: Arc<Bridge>,
    _proxy: LocalProxy,
    staged: AtomicU64,
}

impl std::fmt::Debug for LocalBrowser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalBrowser").field("session", &self.session).field("pid", &self.pid).finish()
    }
}

fn private_dir(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl LocalBrowser {
    /// Starts the proxy and the browser of session `session` (`token` names it on the link). `opener` opens the
    /// proxy's relay streams.
    pub async fn start(opts: &LocalOptions, session: &str, token: &str, opener: Opener) -> Result<Arc<LocalBrowser>> {
        if !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || token.is_empty() {
            return Err(WebError::LaunchFailed("bad session token".into()));
        }
        let io = |e: std::io::Error| WebError::Io(e.to_string());
        let dir = opts.root.join("sessions").join(token);
        private_dir(&dir.join("downloads")).map_err(io)?;
        private_dir(&dir.join("staging")).map_err(io)?;
        let credential = Arc::new(Credential::random().map_err(io)?);
        let proxy = LocalProxy::start(credential.clone(), opener).await.map_err(io)?;
        let mut launch = LaunchOptions::new(opts.root.join("profiles"));
        launch.executable = opts.executable.clone();
        let mut extra = local_switches(proxy.port());
        extra.extend(opts.extra_switches.iter().cloned());
        let started = match browser::start(&launch, &extra, opts.headless, &local_preferences()) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        let gate = Gate::new(&dir.join("downloads"), &dir.join("staging"));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let bridge = Bridge::new(gate, credential, tx);
        let mut to_browser = started.to_browser;
        std::thread::Builder::new()
            .name("partnerit-web-local-w".into())
            .spawn(move || {
                while let Ok(rec) = rx.recv() {
                    if to_browser.write_all(&rec).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| WebError::LaunchFailed(e.to_string()))?;
        let reader_bridge = bridge.clone();
        let mut from_browser = started.from_browser;
        std::thread::Builder::new()
            .name("partnerit-web-local-r".into())
            .spawn(move || {
                let mut framer = Framer::default();
                let mut chunk = vec![0u8; 1 << 16];
                loop {
                    let n = match from_browser.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let Ok(records) = framer.push(&chunk[..n]) else { break };
                    for r in records {
                        reader_bridge.from_browser(r);
                    }
                }
                reader_bridge.end();
            })
            .map_err(|e| WebError::LaunchFailed(e.to_string()))?;
        let mut exited = started.exited;
        let watcher = bridge.clone();
        tokio::spawn(async move {
            let _ = exited.wait_for(|e| *e).await;
            watcher.end();
        });
        Ok(Arc::new(LocalBrowser {
            session: session.to_string(),
            token: token.to_string(),
            exe: started.exe,
            pid: started.pid,
            profile: started.profile,
            dir,
            bridge,
            _proxy: proxy,
            staged: AtomicU64::new(0),
        }))
    }

    pub fn session(&self) -> &str {
        &self.session
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn executable(&self) -> &BrowserExe {
        &self.exe
    }
    pub fn bridge(&self) -> &Arc<Bridge> {
        &self.bridge
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Copies a file the person chose into the session's staging directory; the answer for the page's file chooser
    /// is the returned path, relative to that directory (`web_files_answer` takes it as an upload id).
    pub fn stage(&self, src: &Path) -> std::io::Result<String> {
        let name = src.file_name().and_then(|n| n.to_str()).filter(|n| !n.is_empty()).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let n = self.staged.fetch_add(1, Ordering::Relaxed) + 1;
        let dir = self.dir.join("staging").join(n.to_string());
        private_dir(&dir)?;
        std::fs::copy(src, dir.join(name))?;
        Ok(format!("{n}/{name}"))
    }

    /// The file of a finished download (`id`, the browser's guid), in the session's download directory.
    pub fn download(&self, id: &str) -> Option<PathBuf> {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
        let p = self.dir.join("downloads").join(id);
        p.is_file().then_some(p)
    }

    /// Ends the browser and removes the session's profile, downloads and staged files.
    pub fn close(&self) {
        self.bridge.end();
        browser::kill_group(self.pid);
        let (profile, dir) = (self.profile.clone(), self.dir.clone());
        let _ = std::thread::Builder::new().name("partnerit-web-local-cleanup".into()).spawn(move || {
            let _ = browser::remove_profile(&profile);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}

impl Drop for LocalBrowser {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge() -> (tempfile::TempDir, Arc<Bridge>, std::sync::mpsc::Receiver<Vec<u8>>) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("downloads")).unwrap();
        std::fs::create_dir_all(d.path().join("staging")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let b = Bridge::new(Gate::new(&d.path().join("downloads"), &d.path().join("staging")), Arc::new(Credential::new("partnerit", "test-only-value")), tx);
        (d, b, rx)
    }

    fn json_of(rec: &[u8]) -> Value {
        serde_json::from_slice(rec.strip_suffix(&[0]).unwrap_or(rec)).unwrap()
    }

    #[tokio::test]
    async fn commands_pass_the_gate_and_refusals_answer_at_once() {
        let (_d, b, pipe) = bridge();
        let (g, mut core) = b.attach().unwrap();
        b.from_core(g, br#"{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"},"sessionId":"S"}"#);
        let a = json_of(&core.recv().await.unwrap());
        assert_eq!((a["id"].as_u64(), a["error"]["code"].as_i64()), (Some(1), Some(-32000)));
        assert!(pipe.try_recv().is_err(), "nothing reached the browser");
        b.from_core(g, br#"{"id":2,"method":"Page.navigate","params":{"url":"http://a.test/"}}"#);
        assert_eq!(json_of(&pipe.try_recv().unwrap())["method"], "Page.navigate");
    }

    #[tokio::test]
    async fn the_window_answers_its_proxy_and_keeps_it_from_the_core() {
        let (_d, b, pipe) = bridge();
        let (_g, mut core) = b.attach().unwrap();
        let challenge = br#"{"method":"Fetch.authRequired","sessionId":"S","params":{"requestId":"r1","authChallenge":{"source":"Proxy","scheme":"basic"}}}"#;
        b.from_browser(challenge.to_vec());
        let answer = json_of(&pipe.try_recv().unwrap());
        assert_eq!(answer["method"], "Fetch.continueWithAuth");
        assert!(answer["id"].as_u64().unwrap() >= WINDOW_IDS);
        assert_eq!(answer["params"]["authChallengeResponse"]["username"], "partnerit");
        // The answer to the window's own call is not forwarded, nor is the challenge.
        b.from_browser(format!(r#"{{"id":{},"result":{{}}}}"#, answer["id"]).into_bytes());
        // A second challenge of the same request is cancelled, not answered again.
        b.from_browser(challenge.to_vec());
        assert_eq!(json_of(&pipe.try_recv().unwrap())["params"]["authChallengeResponse"]["response"], "CancelAuth");
        b.from_browser(br#"{"method":"Page.loadEventFired","params":{}}"#.to_vec());
        let first = json_of(&core.recv().await.unwrap());
        assert_eq!(first["method"], "Page.loadEventFired", "the first record the core gets: {first}");
    }

    #[tokio::test]
    async fn messages_wait_while_detached_and_the_old_stream_is_ignored() {
        let (_d, b, pipe) = bridge();
        let (g1, _c1) = b.attach().unwrap();
        b.detach(g1);
        b.from_browser(br#"{"method":"Page.loadEventFired","params":{}}"#.to_vec());
        b.from_browser(br#"{"method":"Page.screencastFrame","params":{}}"#.to_vec());
        b.from_core(g1, br#"{"id":3,"method":"Page.reload","params":{}}"#);
        assert!(pipe.try_recv().is_err(), "a detached stream's commands are dropped");
        let (_g2, mut c2) = b.attach().unwrap();
        assert_eq!(json_of(&c2.recv().await.unwrap())["method"], "Page.loadEventFired");
        assert!(c2.try_recv().is_err(), "the picture was dropped while detached");
    }

    #[tokio::test]
    async fn the_core_removes_a_refused_download() {
        let (d, b, pipe) = bridge();
        std::fs::write(d.path().join("downloads/g-1"), b"x").unwrap();
        let (g, _c) = b.attach().unwrap();
        b.from_core(g, br#"{"partnerit":{"remove_download":"../../secret"}}"#);
        b.from_core(g, br#"{"partnerit":{"remove_download":"g-1"}}"#);
        assert!(!d.path().join("downloads/g-1").exists());
        assert!(pipe.try_recv().is_err(), "a control record never reaches the browser");
    }

    #[test]
    fn the_local_switches_and_preferences() {
        let s = local_switches(4242);
        assert!(s.contains(&"--proxy-server=http://127.0.0.1:4242".to_string()));
        assert!(s.contains(&"--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));
        assert!(!s.iter().any(|x| x.contains("force-webrtc") || x.contains("remote-debugging-port")));
        let p: Value = serde_json::from_str(&local_preferences()).unwrap();
        assert_eq!(p["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp");
        assert_eq!(p["credentials_enable_service"], false);
    }
}
