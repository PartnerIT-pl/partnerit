//! A window with a listed key drives an SSH session of the core through its link, against the test sshd container
//! (`partnerit-app/tests/sshd`, bound to 127.0.0.1, named `partnerit-test-sshd-...`, removed at the end): the tool calls
//! go through the core's MCP host (`test_tool_call`, the `test-driver` feature), the password question comes to the
//! window as a question of the link and the answer goes back as a `Secret`. The audit records of the session name the
//! core in `data.context.core`, and the test password reaches no record.

mod program;

use partnerit_link::{QuestionEvent, Secret, WindowKeyPair};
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
        let name = format!("partnerit-test-sshd-core-{}", std::process::id());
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

/// Builds `partnerit-askpass` (cheap when fresh) and returns its directory: the core's helper directory.
fn helper_dir() -> PathBuf {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let st = Command::new(cargo).args(["build", "-q", "-p", "partnerit-askpass"]).current_dir(app_dir()).status().expect("cargo build partnerit-askpass");
    assert!(st.success(), "building partnerit-askpass failed");
    let target = std::env::var("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|_| app_dir().join("target"));
    let dir = target.join("debug");
    assert!(dir.join("partnerit-askpass").is_file());
    dir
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
    let core = Core::start_with(hooks, helper_dir());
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
        let audit_dir = core.data.join("audit");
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
