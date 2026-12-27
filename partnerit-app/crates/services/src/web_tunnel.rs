//! The SSH tunnels of the web sessions' `via` (job-vygv): the web tools' opener ([`partnerit_web_tools::tunnel::Tunnels`])
//! on the SSH layer's `SshManager::open_forward`, as `partnerit-vnc-tools`' `tunnel.rs` does for VNC. A wrapper here
//! rather than an implementation in either crate: neither the web tools nor the SSH layer depends on the other, and the
//! services hold both.
//!
//! The forward is named after the web session, so the sessions panel shows its `tunnel` row with the session; its
//! records (`ssh_forward_opened`, `ssh_forward_failed`, `ssh_forward_closed`) are the SSH layer's.

use partnerit_desktop_tools::Fail;
use partnerit_identity::ConversationId;
use partnerit_ssh::{Forward, LocalEnd as SshEnd, SshManager, Target};
use partnerit_tool_common::attempt::Attempt;
use partnerit_web::route::LocalEnd;
use partnerit_web_tools::tunnel::{BoxFuture, Tunnel, Tunnels};
use serde_json::Value;
use std::sync::Arc;

/// The web tools' tunnel opener on the SSH layer.
pub struct SshTunnels(pub Arc<SshManager>);

/// One SSH forward as a web session's tunnel.
struct SshTunnel(Forward);

fn fail(f: partnerit_ssh::Fail) -> Fail {
    Fail { code: f.code, kind: f.kind, message: f.message, data: if f.data.is_object() { f.data } else { Value::Null }, pending: f.pending }
}

impl Tunnels for SshTunnels {
    fn open<'a>(&'a self, who: &'a ConversationId, ssh_target: &'a str, ssh_port: Option<i64>, remote_host: &'a str, remote_port: u16, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async move {
            let target = Target::parse(ssh_target, ssh_port).map_err(fail)?;
            let f = self.0.open_forward(who, target, remote_host, remote_port, name, attempt).await.map_err(fail)?;
            Ok(Box::new(SshTunnel(f)) as Box<dyn Tunnel>)
        })
    }

    fn open_for_person<'a>(&'a self, ssh_target: &'a str, ssh_port: Option<i64>, remote_host: &'a str, remote_port: u16, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async move {
            let target = Target::parse(ssh_target, ssh_port).map_err(fail)?;
            let f = self.0.open_forward_for_person(target, remote_host, remote_port, name, attempt).await.map_err(fail)?;
            Ok(Box::new(SshTunnel(f)) as Box<dyn Tunnel>)
        })
    }
}

impl Tunnel for SshTunnel {
    fn local_end(&self) -> LocalEnd {
        match self.0.local_end() {
            SshEnd::Unix(p) => LocalEnd::Unix(p.clone()),
            SshEnd::Tcp(port) => LocalEnd::Tcp(*port),
        }
    }
    fn kind(&self) -> &'static str {
        "ssh"
    }
    fn through(&self) -> String {
        self.0.target().label()
    }
    fn remote(&self) -> String {
        self.0.remote()
    }
    fn host_fingerprints(&self) -> Vec<String> {
        self.0.host_fingerprints().to_vec()
    }
    fn ended(&self) -> Option<String> {
        self.0.ended()
    }
    fn wait_ended(&self) -> BoxFuture<'_, String> {
        Box::pin(self.0.wait_ended())
    }
    fn close<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(self.0.close(reason))
    }
}

/// A tunnelled web session end to end (job-vygv), as an agent opens it: the test image `tests/web-ssh` runs `sshd` with
/// a panel on its own loopback only (only port 22 is published, so the panel is reachable through an SSH forward only),
/// and `panel.internal.example.test` resolves to that loopback inside the container alone. `tmux_web_open` with `via`
/// goes through the MCP host as an agent's call does; the SSH questions are answered by the SSH layer's fake page, the
/// certificate question by the web layer's. The container is `partnerit-web-ssh-test-<pid>-<n>` on 127.0.0.1 with the
/// image's visibly fake password, removed when the test ends. Without docker or a browser the test prints SKIP and passes.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::sessions::{tunnel_rows, web_rows_with, HolderView};
    use crate::vnc::tests::{ssh_side, SshSide, SSH_PASSWORD};
    use crate::web::WebLayer;
    use crate::web_prompts::{WebChoice, WebPromptsView};
    use partnerit_audit::{SystemClock, Writer, WriterConfig};
    use partnerit_kb_tools::SessionSource;
    use serde_json::json;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const IMAGE: &str = "partnerit-web-ssh:test";
    const PANEL: &str = "panel.internal.example.test";

    fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("docker").args(args).stdin(Stdio::null()).output()
    }

    struct Container {
        name: String,
    }

    impl Drop for Container {
        fn drop(&mut self) {
            // Created by this test, removed by it.
            let _ = docker(&["rm", "-f", &self.name]);
        }
    }

    fn other(c: &ConversationId) -> HolderView {
        HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None }
    }

    #[test]
    fn an_agent_opens_a_panel_through_an_ssh_tunnel_and_the_page_keeps_its_name() {
        if let Err(e) = partnerit_web::find_browser(None) {
            println!("SKIP: no browser: {e}");
            return;
        }
        if docker(&["version", "--format", "{{.Server.Version}}"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return;
        }
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/web-ssh");
        let out = docker(&["build", "-q", "-t", IMAGE, dir.to_str().unwrap()]).unwrap();
        assert!(out.status.success(), "docker build: {}", String::from_utf8_lossy(&out.stderr));
        let name = format!("partnerit-web-ssh-test-{}-{}", std::process::id(), 0);
        let host = format!("{PANEL}:127.0.0.1");
        let out = docker(&["run", "--rm", "-d", "--name", &name, "--add-host", &host, "-p", "127.0.0.1::22", IMAGE]).unwrap();
        assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
        let container = Container { name };
        let port = String::from_utf8_lossy(&docker(&["port", &container.name, "22/tcp"]).unwrap().stdout)
            .lines()
            .find_map(|l| l.strip_prefix("127.0.0.1:").and_then(|p| p.trim().parse::<u16>().ok()))
            .expect("the published SSH port");
        println!("container {} on 127.0.0.1:{port} (sshd; the panel is on its loopback only)", container.name);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(3).enable_all().build().unwrap();
        rt.block_on(run(port));
        drop(container);
    }

    async fn run(ssh_port: u16) {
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
        let tmp = tempfile::tempdir().unwrap();
        let audit_path = tmp.path().join("audit.jsonl");
        let audit = Arc::new(Writer::open(&audit_path, WriterConfig { device_id: "device-test-web-tunnel".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
        let ssh = ssh_side(audit.clone()).await;

        // The web layer with a fake page that accepts the panel's self-signed certificate (and nothing else is expected).
        let mut st = crate::web::settings(&tmp.path().join("run"), &tmp.path().join("data"), Some("user-test".into()));
        st.question_timeout = Duration::from_secs(30);
        let asked = Arc::new(Mutex::new(Vec::<(String, String, Option<String>)>::new()));
        let ends = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WebPromptsView>();
        let layer = Arc::new(WebLayer::new(audit.clone(), st, move |v| {
            let _ = tx.send(v);
        })
        .unwrap());
        let page = {
            let (layer, asked, ends) = (Arc::downgrade(&layer), asked.clone(), ends.clone());
            tokio::spawn(async move {
                let mut answered = Vec::new();
                while let Some(v) = rx.recv().await {
                    for q in v.questions {
                        if answered.contains(&q.id) {
                            continue;
                        }
                        answered.push(q.id);
                        asked.lock().unwrap().push((q.kind.to_string(), q.origin.clone(), q.fingerprint.clone()));
                        let Some(layer) = layer.upgrade() else { return };
                        // An address that does not say where its tunnel ends is allowed here.
                        let choice = match (q.kind, q.tunnel) {
                            ("certificate", _) => WebChoice::Accept,
                            ("origin", Some(t)) => {
                                ends.lock().unwrap().push((q.origin, t.remote));
                                WebChoice::Allow
                            }
                            _ => WebChoice::Refuse,
                        };
                        let _ = layer.prompts.answer(q.id, choice, None, None);
                    }
                }
            })
        };
        assert!(layer.mgr.set_tunnels(Arc::new(SshTunnels(ssh.mgr.clone()))));
        let host = partnerit_mcp::Host::new(partnerit_mcp::HostConfig { app_version: "test".into(), user_id: Some("user-test".into()) }, audit.clone());
        partnerit_web_tools::register_tools(host.registry(), &layer.mgr).unwrap();
        let who = ConversationId::native("test-window-web-tunnel-a").unwrap();
        let call = |tool: &'static str, args: serde_json::Value| {
            let (host, who) = (&host, &who);
            async move { host.call_tool_direct(who, partnerit_mcp::CliKind::Claude, tool, args.as_object().cloned()).await }
        };
        let ssh_end = format!("tester@127.0.0.1:{ssh_port}");

        // 1. HTTPS by the panel's own name, which resolves only on the SSH host: the tunnel carries it, the browser keeps
        //    the name for TLS (the certificate question names it and has the fingerprint read through the tunnel) and for
        //    the Host header.
        let url = format!("https://{PANEL}:8443/");
        let (text, is_error) = call("tmux_web_open", json!({"url": url, "purpose": "read the tunnelled test panel", "name": "ai-panel", "via": {"target": "tester@127.0.0.1", "port": ssh_port}})).await;
        assert!(!is_error, "{text}");
        assert!(!text.contains(SSH_PASSWORD), "no password in the tool result");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"text": text}));
        assert_eq!(v["tunnel"]["via"], json!(ssh_end), "{text}");
        assert_eq!(v["tunnel"]["remote"], json!(format!("{PANEL}:8443")), "{text}");
        let ssh_told = ssh.told.lock().unwrap().join("\n");
        assert!(ssh_told.contains("host_key_unknown") && ssh_told.contains("\"password\""), "the SSH questions went to the window: {ssh_told}");
        let (text, is_error) = call("tmux_web_snapshot", json!({"session": "ai-panel"})).await;
        assert!(!is_error, "{text}");
        assert!(text.contains(&format!("Host: {PANEL}:8443")), "the page saw its own name in the Host header: {text}");
        assert!(text.contains(&format!("SNI: {PANEL}")), "the TLS server name is the panel's: {text}");
        {
            let asked = asked.lock().unwrap();
            let cert = asked.iter().find(|(k, ..)| k == "certificate").unwrap_or_else(|| panic!("a certificate question: {asked:?}"));
            assert_eq!(cert.1, format!("https://{PANEL}:8443"), "the question names the panel's origin");
            assert!(cert.2.as_deref().is_some_and(|f| f.len() == 95), "its fingerprint was read through the tunnel: {cert:?}");
            assert!(asked.iter().all(|(k, ..)| k == "certificate"), "no other question: {asked:?}");
        }

        // 2. The sessions panel: the web row names the tunnel, and the tunnel has its own row with the session's name.
        let rows = web_rows_with(&layer.mgr, other);
        let web = rows.iter().find(|r| r.name == "ai-panel").and_then(|r| r.web.clone()).expect("the web row");
        assert_eq!((web.via.as_deref(), web.via_remote.as_deref()), (Some(ssh_end.as_str()), Some(format!("{PANEL}:8443").as_str())));
        let tunnels = tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n));
        assert_eq!(tunnels.len(), 1, "{tunnels:?}");
        assert_eq!((tunnels[0].name.as_str(), tunnels[0].target.as_str(), tunnels[0].state), ("ai-panel", ssh_end.as_str(), "OPEN"));
        // The knowledge base's way in names the SSH end.
        let way = crate::kb_sources::WebSource(Arc::downgrade(&layer.mgr)).connection("ai-panel").expect("the way in");
        assert_eq!((way.url.as_deref(), way.via.as_deref()), (Some(format!("https://{PANEL}:8443").as_str()), Some(ssh_end.as_str())));

        // The workspace gate sees the SSH host by the key `ssh` accepted, as for an SSH session through it (job-qmik).
        let open = crate::workspace_gate::OpenSessions { ssh: Arc::downgrade(&ssh.mgr), rdp: std::sync::Weak::new(), vnc: std::sync::Weak::new(), web: Arc::downgrade(&layer.mgr), console: std::sync::Weak::new() };
        let through = crate::workspace_gate::SessionFacts::facts(&open, "web", "ai-panel").and_then(|f| f.through).expect("the tunnel's SSH host");
        assert_eq!(through.address, ssh_end);
        let seen = through.evidence.expect("its host key");
        assert!(seen.address == format!("127.0.0.1:{ssh_port}") && !seen.fingerprints.is_empty(), "{seen:?}");

        // 3. Plain HTTP under another name, with `to`: the SSH host connects to its own 127.0.0.1:8080, the page sees the
        //    name the agent gave.
        // While its browser starts, the tunnel's row says that the session can be stopped.
        let opening = async {
            let until = Instant::now() + Duration::from_secs(30);
            loop {
                let rows = tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n));
                if let Some(t) = rows.iter().find(|t| t.name == "ai-admin") {
                    return (t.state, t.tunnel.as_ref().unwrap().session_opening);
                }
                assert!(Instant::now() < until, "the tunnel has no row");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let ((text, is_error), seen) = tokio::join!(call("tmux_web_open", json!({"url": "http://admin.internal.example.test:9999/", "purpose": "read the second tunnelled panel", "name": "ai-admin", "via": {"target": "tester@127.0.0.1", "port": ssh_port, "to": "127.0.0.1:8080"}})), opening);
        assert_eq!(seen, ("OPEN", true));
        assert!(tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n)).iter().all(|t| !t.tunnel.as_ref().unwrap().session_opening), "it is open");
        assert!(!is_error, "{text}");
        let (text, is_error) = call("tmux_web_snapshot", json!({"session": "ai-admin"})).await;
        assert!(!is_error && text.contains("Host: admin.internal.example.test:9999"), "{text}");
        assert_eq!(tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n)).len(), 2);
        assert_eq!(*ends.lock().unwrap(), [("http://admin.internal.example.test:9999".to_string(), "127.0.0.1:8080".to_string())], "asked where the tunnel of the second one ends");

        // 3b. The person's own session through a tunnel (`user_web_open`'s `via`): the tunnel is the person's, the page
        //     loads, and Disconnect ends both.
        let attempt = partnerit_tool_common::attempt::Attempt::new(|_| {});
        let via = partnerit_web_tools::WebVia { target: "tester@127.0.0.1".into(), port: Some(i64::from(ssh_port)), to: Some("127.0.0.1:8080".into()) };
        let opened = layer
            .mgr
            .open_person(partnerit_web_tools::PersonOpen { url: "http://own.internal.example.test:9999/".into(), by: "user-test".into(), attempt: attempt.clone(), via: Some(via), ..Default::default() })
            .await
            .unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message));
        let until = Instant::now() + Duration::from_secs(30);
        while attempt.state() == partnerit_tool_common::attempt::AttemptState::Running && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(attempt.state(), partnerit_tool_common::attempt::AttemptState::Succeeded, "the person's page loaded through the tunnel");
        assert!(tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n)).iter().any(|t| t.name == opened.session), "the person's tunnel has its row");
        assert!(layer.mgr.disconnect_by_user(&opened.session, "user-test").await);
        assert_eq!(tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n)).len(), 2, "the person's Disconnect closed its tunnel");

        // 4. A refusal before anything is opened: `via` without an account.
        let (text, is_error) = call("tmux_web_open", json!({"url": url, "purpose": "x", "name": "ai-bad", "via": {"target": "127.0.0.1", "port": ssh_port}})).await;
        assert!(is_error && text.contains("Nothing was opened"), "{text}");
        assert_eq!(tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n)).len(), 2);

        // 5. The agent closes the first session: its tunnel goes with it. Then the end of the login closes the second
        //    before the SSH layer is asked to end anything.
        let (text, is_error) = call("tmux_web_close", json!({"session": "ai-panel"})).await;
        assert!(!is_error, "{text}");
        let left = tunnel_rows(&ssh.mgr, |n| layer.mgr.is_opening(n));
        assert_eq!(left.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["ai-admin"], "{left:?}");
        assert_eq!(layer.end("login_ended", "the user logged out").await, 1);
        assert!(ssh.mgr.forwards().is_empty(), "the web layer closed its tunnels before the SSH layer ended");
        ssh.mgr.end_all("the user logged out").await;
        page.abort();
        ssh.page.abort();

        // 6. The audit log: the tunnels' opening and closing, the session's record names its tunnel, the agent's calls.
        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_text.contains(SSH_PASSWORD) && !audit_text.contains("test-only"), "the audit log has no password");
        let lines: Vec<serde_json::Value> = audit_text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        let of = |kind: &str| lines.iter().filter(|l| l["kind"] == kind || l["event"]["kind"] == kind || l.to_string().contains(&format!("\"{kind}\""))).cloned().collect::<Vec<_>>();
        assert_eq!(of("ssh_forward_opened").len(), 3, "{:?}", of("ssh_forward_opened"));
        let closed = of("ssh_forward_closed");
        assert_eq!(closed.len(), 3, "{closed:?}");
        assert!(closed.iter().any(|l| l.to_string().contains("closed by the agent")) && closed.iter().any(|l| l.to_string().contains("the user logged out")), "{closed:?}");
        let opened = of("web_opened");
        assert!(opened.iter().any(|l| l.to_string().contains(&format!("\"via\":\"{ssh_end}\"")) && l.to_string().contains(&format!("\"remote\":\"{PANEL}:8443\""))), "{opened:?}");
        assert!(opened.iter().any(|l| l.to_string().contains("\"opened_by\":\"user\"") && l.to_string().contains("\"remote\":\"127.0.0.1:8080\"")), "the person's session names its tunnel: {opened:?}");
        let calls: Vec<String> = of("tool_call_finished").iter().map(|l| l.to_string()).filter(|l| l.contains("tmux_web_open")).collect();
        assert_eq!(calls.len(), 3, "the three opens are recorded as the agent's calls: {calls:?}");
        let ended = of("web_ended");
        assert!(ended.len() == 3 && ended.iter().all(|l| l.to_string().contains("\"tunnelled\":true")), "{ended:?}");
        // In the order of their ends: the person's own session, the agent's close, the end of the login (job-oppf).
        let code = |l: &serde_json::Value| ["client_disconnected", "agent_disconnected", "login_ended"].into_iter().find(|c| l.to_string().contains(&format!("\"code\":\"{c}\"")));
        assert_eq!(ended.iter().map(code).collect::<Vec<_>>(), [Some("client_disconnected"), Some("agent_disconnected"), Some("login_ended")], "{ended:?}");

        // Nothing of this test is left: no ssh or askpass process names its state directory.
        let SshSide { mgr, client, pty, askpass, dir: ssh_dir, .. } = ssh;
        drop(mgr);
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
