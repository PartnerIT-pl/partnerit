//! A window with a listed key drives an SSH session of the core through its link, against the test sshd container
//! (`partnerit-app/tests/sshd`, bound to 127.0.0.1, named `partnerit-test-sshd-...`, removed at the end): the tool calls
//! go through the core's MCP host (`test_tool_call`, the `test-driver` feature), the password question comes to the
//! window as a question of the link and the answer goes back as a `Secret`. The audit records of the session name the
//! core in `data.context.core`, and the test password reaches no record.
//!
//! With no window attached nothing waits for the person: the password questions of a connect and of `su` and a command
//! the gate would hold are refused at once with `no_operator_window`, a hold still pending when the window detaches is
//! cancelled, and the next window lists the refused steps (`core_refused_steps`). "End all" (`core_end_all`) ends the
//! core's sessions while its services stay.
//!
//! An agent that works in a workspace connects to a host of another one only after the person at the window allowed it.

mod program;

use partnerit_identity::ConversationId;
use partnerit_link::{QuestionEvent, Secret, WindowKeyPair};
use partnerit_mcp::CliKind;
use partnerit_services::rt;
use partnerit_services::services::TestHooks;
use partnerit_ssh::SshSettings;
use program::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// The container's visibly fake test password.
const USER_PASSWORD: &str = "fake-ssh-password-0001";
const IMAGE: &str = "partnerit-test-sshd:local";

fn app_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../partnerit-app").canonicalize().unwrap()
}

fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("docker").args(args).stdin(Stdio::null()).output()
}

struct Sshd {
    name: String,
    port: u16,
}

impl Sshd {
    fn start() -> Option<Sshd> {
        if docker(&["version", "--format", "{{.Server.Version}}"]).map(|o| !o.status.success()).unwrap_or(true) {
            eprintln!("SKIPPED: docker is not available");
            return None;
        }
        if !docker(&["image", "inspect", IMAGE]).unwrap().status.success() {
            let o = docker(&["build", "-q", "-t", IMAGE, app_dir().join("tests/sshd").to_str().unwrap()]).unwrap();
            assert!(o.status.success(), "docker build: {}", String::from_utf8_lossy(&o.stderr));
        }
        // One container per test: the tests of this file run at the same time.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let name = format!("partnerit-test-sshd-core-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
        let o = docker(&["run", "--rm", "-d", "--name", &name, "--hostname", "partnerit-sshd-test", "-p", "127.0.0.1::22", IMAGE]).unwrap();
        assert!(o.status.success(), "docker run: {}", String::from_utf8_lossy(&o.stderr));
        let mut s = Sshd { name, port: 0 };
        let o = docker(&["port", &s.name, "22/tcp"]).unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        let port = out.lines().find(|l| l.starts_with("127.0.0.1:")).and_then(|l| l.rsplit(':').next()).and_then(|p| p.trim().parse().ok()).expect("published port");
        s.port = port;
        for _ in 0..100 {
            if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                use std::io::Read;
                c.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut b = [0u8; 4];
                if c.read_exact(&mut b).is_ok() && &b == b"SSH-" {
                    return Some(s);
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("sshd in {} did not answer", s.name);
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = docker(&["stop", "-t", "1", &self.name]);
    }
}

/// `ssh` of the test: nothing of the account's SSH configuration, keys, agent or known hosts; password only, once.
fn isolate(home: &Path) -> Arc<dyn Fn(&mut SshSettings) + Send + Sync> {
    let home = home.to_path_buf();
    Arc::new(move |s: &mut SshSettings| {
        let _ = std::fs::create_dir_all(&home);
        s.env.clear();
        s.env.insert("HOME".into(), home.to_string_lossy().into_owned());
        s.env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
        s.env.insert("LANG".into(), "C.UTF-8".into());
        s.env.insert("TERM".into(), "xterm-256color".into());
        s.extra_args = [
            "-F",
            "/dev/null",
            "-o",
            &format!("UserKnownHostsFile={}", home.join("known_hosts").display()),
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "StrictHostKeyChecking=ask",
            "-o",
            "IdentityAgent=none",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "NumberOfPasswordPrompts=1",
        ]
        .map(String::from)
        .to_vec();
        s.connect_wait = Duration::from_secs(60);
    })
}

#[test]
fn a_listed_window_runs_an_ssh_command_and_the_audit_record_names_the_core() {
    let Some(sshd) = Sshd::start() else { return };
    let home = tempfile::Builder::new().prefix("pc-home-").tempdir_in("/tmp").unwrap();
    let hooks = TestHooks { adjust_ssh: Some(isolate(home.path())), ..Default::default() };
    let core = Core::start(hooks);
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    let id = core.program().core().clone();
    rt::block_on(async {
        let (_, window, mut questions) = link(&socket, &key).await.unwrap();
        let window = Arc::new(window);
        // The person at the window: accepts the new host key, types the password.
        let answering = {
            let window = window.clone();
            let instance = id.instance.clone();
            rt::spawn(async move {
                let mut kinds = Vec::new();
                while let Some(q) = questions.recv().await {
                    let QuestionEvent::Asked(q) = q else { continue };
                    assert_eq!(q.core.as_deref(), Some(instance.as_str()));
                    kinds.push(q.kind.clone());
                    match q.kind.as_str() {
                        "host_key" => window.answer(&q.id, "yes", None).unwrap(),
                        "ssh_password" => window.answer(&q.id, "text", Some(&Secret::new(USER_PASSWORD))).unwrap(),
                        "ssh_notice" => window.answer(&q.id, "dismiss", None).unwrap(),
                        other => panic!("unexpected question {other}"),
                    }
                }
                kinds
            })
        };
        let target = "tester@127.0.0.1";
        let r = call(&window, "test_tool_call", json!({"tool": "tmux_ssh_connect", "args": {"target": target, "port": sshd.port}})).await;
        assert_eq!(r["is_error"], false, "{r}");
        let r = call(&window, "test_tool_call", json!({"tool": "tmux_ssh_run", "args": {"command": "uname -n"}})).await;
        assert_eq!(r["is_error"], false, "{r}");
        assert!(r["text"].as_str().unwrap().contains("partnerit-sshd-test"), "{r}");

        let page = call(&window, "audit_page", json!({"limit": 200})).await;
        let records = page["records"].as_array().or_else(|| page["items"].as_array()).cloned().unwrap_or_default();
        assert!(!records.is_empty(), "{page}");
        let text = page.to_string();
        assert!(!text.contains(USER_PASSWORD), "the test password reached the audit log");

        // The audit file itself: every record names the core.
        let audit_dir = core.data.join("standalone/audit");
        let file = std::fs::read_dir(&audit_dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "jsonl")).expect("an audit file");
        let body = std::fs::read_to_string(&file).unwrap();
        assert!(!body.contains(USER_PASSWORD), "the test password reached the audit file");
        let mut kinds = Vec::new();
        for line in body.lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            let c = &v["data"]["context"]["core"];
            assert_eq!(c, &json!({"instance": id.instance, "host": id.host, "account": id.account}), "{line}");
            kinds.push(v["kind"].as_str().unwrap_or("").to_string());
        }
        assert!(kinds.iter().any(|k| k.contains("ssh")), "{kinds:?}");
        window.close();
        let asked = tokio::time::timeout(Duration::from_secs(10), answering).await.unwrap().unwrap();
        assert!(asked.iter().any(|k| k == "ssh_password"), "{asked:?}");
    });
    core.stop();
    drop(sshd);
}

/// One tool call of the test conversation straight through the core's MCP host, with or without a window: the text
/// parsed as JSON (an object for every result and refusal of the SSH tools) and whether it is an error.
async fn tool(core: &Core, name: &str, args: Value) -> (Value, bool) {
    let running = core.program().services().running().expect("the services run");
    let conversation = ConversationId::native(partnerit_core::test_driver::CONVERSATION).unwrap();
    let args = args.as_object().cloned();
    let (text, is_error) = running.host.call_tool_direct(&conversation, CliKind::Claude, name, args).await;
    (serde_json::from_str(&text).unwrap_or_else(|_| json!({ "text": text })), is_error)
}

#[test]
fn without_a_window_every_step_that_needs_the_person_is_refused_at_once_and_listed_and_end_all_keeps_the_services() {
    let Some(sshd) = Sshd::start() else { return };
    let home = tempfile::Builder::new().prefix("pc-home-").tempdir_in("/tmp").unwrap();
    let hooks = TestHooks { adjust_ssh: Some(isolate(home.path())), ..Default::default() };
    let core = Core::start(hooks);
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        // A window: the person accepts the host key and types the password; a held command is only looked at.
        let (_, window, mut questions) = link(&socket, &key).await.unwrap();
        let window = Arc::new(window);
        let answering = {
            let window = window.clone();
            rt::spawn(async move {
                while let Some(q) = questions.recv().await {
                    let QuestionEvent::Asked(q) = q else { continue };
                    match q.kind.as_str() {
                        "host_key" => window.answer(&q.id, "yes", None).unwrap(),
                        "ssh_password" => window.answer(&q.id, "text", Some(&Secret::new(USER_PASSWORD))).unwrap(),
                        "ssh_notice" => window.answer(&q.id, "dismiss", None).unwrap(),
                        _ => {}
                    }
                }
            })
        };
        let listed = call(&window, "core_refused_steps", json!(null)).await;
        assert_eq!(listed, json!({"operator_window": "attached", "steps": []}));

        let target = "tester@127.0.0.1";
        let (r, err) = tool(&core, "tmux_ssh_connect", json!({"target": target, "port": sshd.port})).await;
        assert!(!err, "{r}");
        assert_eq!(r["operator_window"], "attached", "{r}");
        let (r, err) = tool(&core, "tmux_ssh_run", json!({"command": "mkdir -p /tmp/pit && touch /tmp/pit/a /tmp/pit/b"})).await;
        assert!(!err, "{r}");
        let (r, err) = tool(&core, "tmux_ssh_run", json!({"command": "rm -rf /tmp/pit"})).await;
        assert!(err && r["error"] == "held_for_approval", "held with a window: {r}");
        let approval = r["approval"].as_str().unwrap().to_string();

        // The window detaches: the pending hold is cancelled at once and the agent's wait says why.
        window.close();
        answering.abort();
        for _ in 0..100 {
            if !core.program().window_attached() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!core.program().window_attached());
        let mut waited = Value::Null;
        for _ in 0..50 {
            waited = tool(&core, "approval_wait", json!({"approval": approval})).await.0;
            if waited["state"] == "cancelled" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(waited["state"], "cancelled", "{waited}");
        assert!(waited["message"].as_str().unwrap().contains("no operator window is connected"), "{waited}");

        // No window: refused, not held, with the measured impact.
        let (r, err) = tool(&core, "tmux_ssh_run", json!({"command": "rm -rf /tmp/pit"})).await;
        assert!(err, "{r}");
        assert_eq!((r["error"].as_str(), r["operator_window"].as_str()), (Some("no_operator_window"), Some("none")), "{r}");
        assert!(r["impact"].as_str().is_some_and(|i| !i.is_empty()) && r["message"].as_str().unwrap().contains("NOTHING ran"), "{r}");
        let (r, err) = tool(&core, "tmux_ssh_run", json!({"command": "ls /tmp/pit"})).await;
        assert!(!err && r["exit_code"] == 0, "nothing was removed: {r}");

        // The sessions tool says so too; su and a new connect are refused at once.
        let (r, _) = tool(&core, "tmux_ssh_sessions", json!({})).await;
        assert_eq!(r["operator_window"], "none", "{r}");
        let started = std::time::Instant::now();
        let (r, err) = tool(&core, "tmux_ssh_su", json!({"account": "root"})).await;
        assert!(err && r["error"] == "no_operator_window" && r["operator_window"] == "none", "{r}");
        let (r, err) = tool(&core, "tmux_ssh_connect", json!({"target": target, "port": sshd.port, "twin": true})).await;
        assert!(err && r["error"] == "no_operator_window" && r["operator_window"] == "none", "{r}");
        assert!(started.elapsed() < Duration::from_secs(40), "nothing waited for the person: {:?}", started.elapsed());

        // The next window lists the refused steps, with no secret in them.
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        // It also reads how the hold ended, and a decision on it now says so instead of approving it (job-7qhx.15).
        let ended = call(&window, "approvals_ended", json!(null)).await;
        assert_eq!((ended[0]["id"].as_str(), ended[0]["state"].as_str(), ended[0]["reason"].as_str()), (Some(approval.as_str()), Some("cancelled"), Some("no_operator_window")), "{ended}");
        assert_eq!(ended[0]["asker"]["kind"], "selftest", "{ended}");
        let args = serde_json::value::to_raw_value(&json!({"id": approval, "decision": "approve"})).unwrap();
        let late = format!("{:?}", window.call("approval_decide", &args).await.unwrap_err());
        assert!(late.contains("approval_ended") && late.contains("no_operator_window"), "{late}");
        let listed = call(&window, "core_refused_steps", json!(null)).await;
        assert_eq!(listed["operator_window"], "attached");
        let kinds: Vec<&str> = listed["steps"].as_array().unwrap().iter().map(|s| s["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["approval", "approval", "su_password", "ssh_password"], "{listed}");
        assert!(listed["steps"].as_array().unwrap().iter().all(|s| s["at_ms"].as_u64().is_some() && s["summary"].as_str().is_some()));
        assert!(listed["steps"][1]["summary"].as_str().unwrap().contains("rm -rf /tmp/pit"), "{listed}");
        assert!(!listed.to_string().contains(USER_PASSWORD));

        // End all: the sessions end, the services stay.
        let ended = call(&window, "core_end_all", json!(null)).await;
        assert_eq!((ended["ssh"].as_u64(), ended["holds"].as_u64()), (Some(1), Some(0)), "{ended}");
        let (r, _) = tool(&core, "tmux_ssh_sessions", json!({})).await;
        assert_eq!(r["sessions"], json!([]), "{r}");
        assert_eq!(call(&window, "tools_status", json!(null)).await["state"], "ready");
        assert_eq!(call(&window, "core_refused_steps_clear", json!(null)).await, json!({"cleared": 4}));
        assert_eq!(call(&window, "core_refused_steps", json!(null)).await["steps"], json!([]));

        let audit_dir = core.data.join("standalone/audit");
        let file = std::fs::read_dir(&audit_dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "jsonl")).expect("an audit file");
        let body = std::fs::read_to_string(&file).unwrap();
        assert!(!body.contains(USER_PASSWORD));
        let kinds: Vec<String> = body.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["kind"].as_str().unwrap_or("").to_string()).collect();
        assert_eq!(kinds.iter().filter(|k| *k == "operator_step_refused").count(), 4, "{kinds:?}");
        assert!(kinds.iter().any(|k| k == "core_ended_all"), "{kinds:?}");
        window.close();
    });
    core.stop();
    drop(sshd);
}

/// job-7qhx.15: a command an agent's launch sends is held with the launch's CLI and tab; when the tab closes, the hold is
/// cancelled with that reason and still names the agent and the session.
#[cfg(unix)]
#[test]
fn a_held_command_names_its_agent_and_is_cancelled_when_the_agent_ends() {
    use std::os::unix::fs::PermissionsExt;
    let Some(sshd) = Sshd::start() else { return };
    let home = tempfile::Builder::new().prefix("pc-home-").tempdir_in("/tmp").unwrap();
    // A stand-in for Claude Code: it says it is logged in, and then only waits. It is the first `claude` on PATH.
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let claude = bin.join("claude");
    std::fs::write(&claude, "#!/bin/sh\nif [ \"$1\" = auth ]; then echo '{\"loggedIn\":true}'; exit 0; fi\nexec sleep 600\n").unwrap();
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("PATH", format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default()));
    let core = Core::start(TestHooks { adjust_ssh: Some(isolate(home.path())), ..Default::default() });
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, mut questions) = link(&socket, &key).await.unwrap();
        let window = Arc::new(window);
        let answering = {
            let window = window.clone();
            rt::spawn(async move {
                while let Some(q) = questions.recv().await {
                    let QuestionEvent::Asked(q) = q else { continue };
                    match q.kind.as_str() {
                        "host_key" => window.answer(&q.id, "yes", None).unwrap(),
                        "ssh_password" => window.answer(&q.id, "text", Some(&Secret::new(USER_PASSWORD))).unwrap(),
                        "ssh_notice" => window.answer(&q.id, "dismiss", None).unwrap(),
                        _ => {}
                    }
                }
            })
        };
        let launch = call(&window, "agent_start", json!({"request": {"cli": "claude", "directory": home.path(), "cols": 80, "rows": 24}})).await;
        let conversation = ConversationId::native(launch["conversation"].as_str().unwrap()).unwrap();
        let host = core.program().services().running().unwrap().host.clone();
        let tool = async |name: &str, args: Value| {
            let (text, _) = host.call_tool_direct(&conversation, CliKind::Claude, name, args.as_object().cloned()).await;
            serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "text": text }))
        };
        let r = tool("tmux_ssh_connect", json!({"target": "tester@127.0.0.1", "port": sshd.port})).await;
        assert!(r.get("error").is_none(), "{r}");
        let r = tool("tmux_ssh_run", json!({"command": "rm -rf /tmp/pit-agent"})).await;
        assert_eq!(r["error"], "held_for_approval", "{r}");

        let asker = json!({"kind": "agent", "id": conversation.short().to_string(), "cli": "claude", "terminal": launch["terminal"], "workspace": null});
        let sessions = call(&window, "sessions_list", json!(null)).await;
        assert_eq!(sessions[0]["holder"], asker, "the same form as the session row's holder: {sessions}");
        let pending = call(&window, "approvals_pending", json!(null)).await;
        assert_eq!((&pending[0]["id"], &pending[0]["asker"], &pending[0]["conversation"]), (&r["approval"], &asker, &launch["conversation"]), "{pending}");

        call(&window, "terminal_close", json!({"id": launch["terminal"]})).await;
        assert_eq!(call(&window, "agents_list", json!(null)).await, json!([]));
        assert_eq!(call(&window, "approvals_pending", json!(null)).await, json!([]));
        let ended = call(&window, "approvals_ended", json!(null)).await;
        assert_eq!(ended.as_array().unwrap().len(), 1, "{ended}");
        let e = &ended[0];
        assert_eq!((&e["id"], &e["state"], &e["reason"]), (&r["approval"], &json!("cancelled"), &json!("agent_ended")), "{ended}");
        assert_eq!((&e["asker"], &e["origin"]), (&asker, &pending[0]["origin"]), "{ended}");
        window.close();
        answering.abort();
    });
    let decisions = records(&core.data, "approval_decision");
    assert_eq!((&decisions[0]["data"]["via"], &decisions[0]["data"]["decided_by"]), (&json!("agent_ended"), &json!("application")), "{decisions:?}");
    core.stop();
    drop(sshd);
}

/// The same exchange as `win11_an_agent_in_a_workspace_asks_before_it_connects_outside` (partnerit-app/src-tauri/src/rdp_link.rs)
/// with a core on Linux.
#[test]
fn an_agent_in_a_workspace_connects_outside_only_after_the_window_allowed_it() {
    let Some(sshd) = Sshd::start() else { return };
    let home = tempfile::Builder::new().prefix("pc-home-").tempdir_in("/tmp").unwrap();
    let hooks = TestHooks { adjust_ssh: Some(isolate(home.path())), ..Default::default() };
    let core = Core::start(hooks);
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, mut questions) = link(&socket, &key).await.unwrap();
        let window = Arc::new(window);
        let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        {
            let (window, asked) = (window.clone(), asked.clone());
            rt::spawn(async move {
                while let Some(q) = questions.recv().await {
                    let QuestionEvent::Asked(q) = q else { continue };
                    asked.lock().unwrap().push(q.kind.clone());
                    let _ = match q.kind.as_str() {
                        "host_key" => window.answer(&q.id, "yes", None),
                        "ssh_password" => window.answer(&q.id, "text", Some(&Secret::new(USER_PASSWORD))),
                        "ssh_notice" => window.answer(&q.id, "dismiss", None),
                        // The question about the workspace is answered below.
                        _ => Ok(()),
                    };
                }
            });
        }
        let mut place = Vec::new();
        for name in ["Client A", "Client B"] {
            place.push(call(&window, "workspace_create", json!({ "name": name })).await["id"].as_str().unwrap().to_string());
        }
        let added = call(&window, "registry_host_add", json!({ "address": "127.0.0.1", "port": sshd.port })).await;
        let host = added["host"]["host_id"].as_str().unwrap_or_else(|| panic!("{added}")).to_string();
        call(&window, "registry_host_workspace_set", json!({ "host": host, "workspace": place[1] })).await;

        // One agent for each answer: after a refusal the same agent is not asked about for a minute.
        let connect = |workspace: String| {
            let window = window.clone();
            let args = json!({ "tool": "tmux_ssh_connect", "args": { "target": "tester@127.0.0.1", "port": sshd.port }, "workspace": workspace });
            rt::spawn(async move { call(&window, "test_tool_call", args).await })
        };
        let question = || async {
            for _ in 0..200 {
                let list = call(&window, "sessions_prompts_pending", json!({})).await;
                if let Some(q) = list.as_array().or_else(|| list["questions"].as_array()).and_then(|l| l.iter().find(|q| q["kind"] == "workspace_connect")) {
                    return q.clone();
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("no question came");
        };
        let by_ssh = || asked.lock().unwrap().iter().any(|k| k == "host_key" || k == "ssh_password");
        for (choice, workspace) in [("refuse", place[0].clone()), ("allow", call(&window, "workspace_create", json!({ "name": "Client C" })).await["id"].as_str().unwrap().to_string())] {
            asked.lock().unwrap().clear();
            let pending = connect(workspace);
            let q = question().await;
            assert_eq!((q["stage"].as_str(), q["protocol"].as_str()), (Some("address"), Some("ssh")), "{q}");
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!pending.is_finished());
            assert!(!by_ssh(), "ssh asked before the answer: {:?}", asked.lock().unwrap());
            call(&window, "sessions_prompt_answer", json!({ "id": q["id"], "choice": choice })).await;
            let r = pending.await.unwrap();
            assert_eq!(r["is_error"], choice == "refuse", "{r}");
            assert_eq!(r["text"].as_str().unwrap().contains("outside_workspace"), choice == "refuse", "{r}");
            assert_eq!(by_ssh(), choice == "allow", "{:?}", asked.lock().unwrap());
        }
        window.close();
    });
    core.stop();
    drop(sshd);
}
