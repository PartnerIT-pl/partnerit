//! The MCP server and the hook endpoint through the real bridges (`mcp-bridge` and `hook-bridge`, subcommands of the
//! program; here the example `bridge_program`, which runs them as `partnerit-core` does).
//! No agent CLI is involved.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

use partnerit_audit::{Event, Filter, Record, RecordReader, SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_mcp::secret_hooks::{AllowedBy, BlockedPrompt};
use partnerit_mcp::{serve, CliKind, Decision, Host, HostConfig, PassThroughRedactor, PeerCheck, PromptQuestions, ServerHandle};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// Builds the example `bridge_program` once and returns its path: the program whose subcommands are the bridges. It goes
/// into a target directory of this test's own (a sub-directory of the shared one): in the shared directory another build
/// of the same program (the window's end-to-end script, another test run) rewrote the executable while this test was
/// starting it, and the test failed on an executable that was being replaced.
fn program() -> &'static PathBuf {
    static H: OnceLock<PathBuf> = OnceLock::new();
    H.get_or_init(|| {
        let shared = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let own = shared.join("partnerit-mcp-bridges-test");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let ok = std::process::Command::new(cargo)
            .args(["build", "--quiet", "-p", "partnerit-mcp", "--example", "bridge_program"])
            .arg("--target-dir")
            .arg(&own)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .expect("cargo build of the bridge program")
            .success();
        assert!(ok, "building the bridge program failed");
        own.join("debug/examples/bridge_program")
    })
}

struct App {
    host: Arc<Host>,
    server: Option<ServerHandle>,
    dir: tempfile::TempDir,
}

impl App {
    fn start(check: PeerCheck) -> App {
        let dir = tempfile::Builder::new().prefix("partnerit-m-").tempdir().unwrap();
        let audit = Arc::new(
            Writer::open(
                dir.path().join("audit.jsonl"),
                WriterConfig { device_id: "device-fake-test".into() },
                Arc::new(PassThroughRedactor),
                Arc::new(SystemClock),
            )
            .unwrap(),
        );
        let host = Host::new(HostConfig { app_version: "0.0.0-test".into(), user_id: Some("user-fake".into()) }, audit);
        let server = serve(host.clone(), &dir.path().join("sock"), check).unwrap();
        App { host, server: Some(server), dir }
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("sock").join(partnerit_mcp::SOCKET_NAME)
    }

    /// Registers a launch and writes its credentials like the launch directory does.
    fn launch(&self, conv: &str, cli: CliKind) -> (ConversationId, PathBuf, PathBuf) {
        let c = ConversationId::native(conv).unwrap();
        let s = self.host.register_launch(&c, cli).unwrap();
        let t = self.dir.path().join(format!("{conv}.token"));
        let k = self.dir.path().join(format!("{conv}.key"));
        std::fs::write(&t, s.mcp_token()).unwrap();
        std::fs::write(&k, s.hook_key()).unwrap();
        (c, t, k)
    }

    fn records(&self) -> Vec<Record> {
        RecordReader::collect_records(self.dir.path().join("audit.jsonl"), Filter::default()).unwrap()
    }
}

struct Bridge {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Bridge {
    fn spawn(socket: &Path, token_file: &Path) -> Bridge {
        Bridge::start(Command::new(program()).arg("mcp-bridge").arg("--socket").arg(socket).arg("--token-file").arg(token_file))
    }

    /// As a launch of Grok Build starts it.
    fn grok(socket: &Path, token_file: &Path) -> Bridge {
        Bridge::start(Command::new(program()).arg("mcp-bridge").arg("--socket").arg(socket).arg("--token-file").arg(token_file).arg("--keep-token"))
    }

    fn start(command: &mut Command) -> Bridge {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Bridge { child, stdin, stdout }
    }

    async fn send(&mut self, v: Value) {
        let mut l = v.to_string();
        l.push('\n');
        self.stdin.write_all(l.as_bytes()).await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), self.stdout.read_line(&mut line)).await.expect("answer in time").unwrap();
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("not JSON: {line:?}"))
    }

    async fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})).await;
        let v = self.recv().await;
        assert_eq!(v["id"], json!(id), "{v}");
        v
    }

    async fn handshake(&mut self) -> Value {
        let v = self
            .request(1, "initialize", json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}))
            .await;
        self.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
        v
    }

    async fn call(&mut self, id: u64, name: &str, args: Value) -> (bool, String) {
        let v = self.request(id, "tools/call", json!({"name": name, "arguments": args})).await;
        let r = &v["result"];
        assert!(r.is_object(), "{v}");
        (r["isError"] == json!(true), r["content"][0]["text"].as_str().unwrap_or_default().to_string())
    }

    /// Closes stdin and returns the exit code and stderr.
    async fn finish(mut self) -> (Option<i32>, String) {
        drop(self.stdin);
        let mut err = String::new();
        let mut e = self.child.stderr.take().unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait()).await.expect("exit in time").unwrap();
        let _ = e.read_to_string(&mut err).await;
        (status.code(), err)
    }
}

/// Margin added to the time limits of the fail-closed paths: they must not hang, but a helper process can take
/// several seconds just to start while the whole workspace is being tested.
const LOAD_MARGIN: Duration = Duration::from_secs(10);

/// Runs the hook bridge with a payload; returns stdout, the exit code and the time it took.
async fn hook(cli: &str, event: &str, socket: &Path, key: &Path, payload: &Value, deadline_ms: u64) -> (String, Option<i32>, Duration) {
    hook_with(cli, &[], event, socket, key, payload, deadline_ms).await
}

async fn hook_with(cli: &str, more: &[&str], event: &str, socket: &Path, key: &Path, payload: &Value, deadline_ms: u64) -> (String, Option<i32>, Duration) {
    // The helper program is built on first use; the time is the bridge's only, so it starts after the build.
    let program = program();
    let t = Instant::now();
    let mut child = Command::new(program)
        .args(["hook-bridge", "--cli", cli, "--event", event, "--deadline-ms", &deadline_ms.to_string()])
        .args(more)
        .arg("--socket")
        .arg(socket)
        .arg("--key-file")
        .arg(key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload.to_string().as_bytes()).await.unwrap();
    drop(stdin);
    let out = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await.expect("hook bridge ended").unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    // The event content never appears on stderr.
    assert!(!stderr.contains("FAKE-CONTENT"), "stderr leaks the event: {stderr}");
    (String::from_utf8_lossy(&out.stdout).trim().to_string(), out.status.code(), t.elapsed())
}

fn claude_pre(cmd: &str) -> Value {
    json!({"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd,"description":"FAKE-CONTENT"},"tool_use_id":"toolu_1"})
}

fn copilot_pre(cmd: &str) -> Value {
    json!({"sessionId":"s","toolName":"bash","toolArgs":{"command":cmd,"description":"FAKE-CONTENT"},"toolCallId":"c1"})
}

fn is_claude_deny(out: &str) -> bool {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    v["hookSpecificOutput"]["permissionDecision"] == json!("deny") && v["hookSpecificOutput"]["hookEventName"] == json!("PreToolUse")
}

fn is_copilot_deny(out: &str) -> bool {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    v["permissionDecision"] == json!("deny") && v["permissionDecisionReason"].is_string()
}

fn is_block(out: &str) -> bool {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    v["decision"] == json!("block") && v["reason"].is_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn socket_and_directory_modes() {
    let app = App::start(PeerCheck::default());
    let dir_mode = std::fs::metadata(app.dir.path().join("sock")).unwrap().permissions().mode() & 0o777;
    let sock_mode = std::fs::metadata(app.socket()).unwrap().permissions().mode() & 0o777;
    assert_eq!((dir_mode, sock_mode), (0o700, 0o600));
    let mut app = app;
    drop(app.server.take());
    assert!(!app.socket().exists(), "the socket is removed when the server stops");
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_list_call_and_guard_state() {
    let app = App::start(PeerCheck::default());
    let (conv, token, key) = app.launch("conv-fake-mcp-1", CliKind::Claude);
    let mut b = Bridge::spawn(&app.socket(), &token);
    let init = b.handshake().await;
    assert_eq!(init["result"]["serverInfo"]["name"], json!("partnerit"), "{init}");
    assert!(!token.exists(), "the bridge removes the token file after reading it");

    let list = b.request(2, "tools/list", json!({})).await;
    let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names, vec!["partnerit_status"]);

    // Initialised, but no session-start hook yet: not guarded.
    let (err, text) = b.call(3, "partnerit_status", json!({})).await;
    assert!(!err, "{text}");
    let s: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(s["conversation"], json!(conv.as_str()));
    assert_eq!(s["guarded"], json!(false));
    assert_eq!(s["not_guarded_because"].as_array().unwrap().len(), 1);

    // The session-start hook reports in: guarded.
    let (out, code, _) = hook("claude", "SessionStart", &app.socket(), &key, &json!({"hook_event_name":"SessionStart","source":"startup"}), 3000).await;
    assert_eq!((out.as_str(), code), ("", Some(0)));
    assert!(app.host.guard_state(&conv).unwrap().guarded());
    let (_, text) = b.call(4, "partnerit_status", json!({})).await;
    let s: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(s["guarded"], json!(true), "{text}");

    let (code, _) = b.finish().await;
    assert_eq!(code, Some(0));
    app.host.end_launch(&conv);

    let recs = app.records();
    let mine: Vec<&Record> = recs.iter().filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv.as_str())).collect();
    assert!(mine.iter().any(|r| matches!(&r.event, Event::ToolCallStarted { tool, .. } if tool == "partnerit_status")));
    assert!(mine.iter().any(|r| matches!(&r.event, Event::ToolCallFinished { tool, outcome: partnerit_audit::Outcome::Ok, .. } if tool == "partnerit_status")));
    assert!(mine.iter().any(|r| matches!(&r.event, Event::AgentLaunched { cli, guarded: true } if cli == "claude")));
    assert!(mine.iter().any(|r| matches!(&r.event, Event::AgentStopped { guarded: true, .. })));
    // Neither credential is in the log.
    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    let k = std::fs::read_to_string(&key).unwrap();
    assert!(!raw.contains(k.trim()));
    partnerit_audit::verify(app.dir.path().join("audit.jsonl")).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_names_return_naming_errors_and_the_connection_stays_usable() {
    let app = App::start(PeerCheck::default());
    let (_, token, _) = app.launch("conv-fake-mcp-2", CliKind::Copilot);
    let mut b = Bridge::spawn(&app.socket(), &token);
    b.handshake().await;
    let (err, text) = b.call(2, "partnerit_Status", json!({})).await;
    assert!(err && text.contains("Did you mean `partnerit_status`?"), "{text}");
    let (err, text) = b.call(3, "partnerit-partnerit_status", json!({})).await;
    assert!(err && text.contains("Did you mean `partnerit_status`?"), "{text}");
    let (err, text) = b.call(4, "partnerit_status", json!({"verbose": true})).await;
    assert!(err && text.contains("no parameter `verbose`") && text.contains("takes no parameters"), "{text}");
    let (err, text) = b.call(5, "partnerit_status", json!({})).await;
    assert!(!err, "{text}");
    let ping = b.request(6, "ping", json!({})).await;
    assert!(ping["result"].is_object(), "{ping}");
    b.finish().await;
    let recs = app.records();
    assert!(recs.iter().any(|r| matches!(&r.event, Event::ToolCallFinished { tool, outcome: partnerit_audit::Outcome::Error { code }, .. } if tool == "(unknown)" && code == "unknown_tool")));
}

#[tokio::test(flavor = "multi_thread")]
async fn used_or_wrong_tokens_are_refused_and_never_reach_a_tool() {
    let app = App::start(PeerCheck::default());
    let (_, token, _) = app.launch("conv-fake-mcp-3", CliKind::Claude);
    let saved = std::fs::read_to_string(&token).unwrap();
    let mut first = Bridge::spawn(&app.socket(), &token);
    first.handshake().await;

    // The same token again (the file was removed by the first bridge, so write it back).
    std::fs::write(&token, &saved).unwrap();
    let second = Bridge::spawn(&app.socket(), &token);
    let (code, err) = second.finish().await;
    assert_eq!(code, Some(1));
    assert!(err.contains("already used"), "{err}");
    assert!(!err.contains(saved.trim()), "the token is never printed");

    let wrong = app.dir.path().join("wrong.token");
    std::fs::write(&wrong, "ab".repeat(32)).unwrap();
    let (code, err) = Bridge::spawn(&app.socket(), &wrong).finish().await;
    assert_eq!(code, Some(1));
    assert!(err.contains("unknown launch token"), "{err}");

    // A raw peer with a wrong token that sends MCP traffic anyway gets the refusal and a closed connection.
    let mut s = tokio::net::UnixStream::connect(app.socket()).await.unwrap();
    let call = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"partnerit_status","arguments":{}}});
    s.write_all(format!("{}\n{}\n", json!({"v":1,"role":"mcp","token":"cd".repeat(32)}), call).as_bytes()).await.unwrap();
    let mut buf = String::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut buf)).await.unwrap().unwrap();
    assert!(buf.contains("\"ok\":false") && !buf.contains("jsonrpc"), "{buf}");

    // The first connection still works.
    let (err, _) = first.call(2, "partnerit_status", json!({})).await;
    assert!(!err);
    first.finish().await;
    let calls = app.records().iter().filter(|r| matches!(r.event, Event::ToolCallStarted { .. })).count();
    assert_eq!(calls, 1, "only the first connection reached a tool");
    let refused = app.records().iter().filter(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_REFUSED).count();
    assert_eq!(refused, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn unexpected_peer_executable_is_refused() {
    let app = App::start(PeerCheck { program: Some(PathBuf::from("/bin/true")) });
    let (_, token, key) = app.launch("conv-fake-mcp-4", CliKind::Claude);
    let (code, err) = Bridge::spawn(&app.socket(), &token).finish().await;
    assert_eq!(code, Some(1));
    assert!(err.contains("unexpected peer executable"), "{err}");
    let (out, _, _) = hook("claude", "PreToolUse", &app.socket(), &key, &claude_pre("ls"), 3000).await;
    assert!(is_claude_deny(&out), "{out}");
    // With the right executable the same launch works.
    let app2 = App::start(PeerCheck { program: Some(program().clone()) });
    let (_, token, key) = app2.launch("conv-fake-mcp-5", CliKind::Claude);
    let mut b = Bridge::spawn(&app2.socket(), &token);
    b.handshake().await;
    b.finish().await;
    let (out, _, _) = hook("claude", "PreToolUse", &app2.socket(), &key, &claude_pre("ls"), 3000).await;
    assert_eq!(out, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_bridge_with_the_application_down_exits_with_a_message() {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("t");
    std::fs::write(&token, "ab".repeat(32)).unwrap();
    // Built before the clock starts: a cold build of the helper is not the bridge's time.
    program();
    let t = Instant::now();
    let (code, err) = Bridge::spawn(&dir.path().join("absent.sock"), &token).finish().await;
    assert_eq!(code, Some(1));
    assert!(err.contains("cannot reach the PartnerIT application"), "{err}");
    // The bound only has to catch a hang: the bridge fails at once when the socket is absent, and starting the
    // process alone took several seconds on a loaded workstation (job-j8s).
    assert!(t.elapsed() < LOAD_MARGIN, "took {:?}", t.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn hook_policy_through_the_bridge() {
    let app = App::start(PeerCheck::default());
    let (conv, _, key) = app.launch("conv-fake-hook-1", CliKind::Claude);
    let s = app.socket();
    let (out, code, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("bash -c 'ssh -V'"), 3000).await;
    assert!(is_claude_deny(&out) && code == Some(0), "{out}");
    assert!(out.contains("application's MCP tools"), "{out}");
    let (out, _, _) = hook("copilot", "preToolUse", &s, &key, &copilot_pre("env ssh -V"), 3000).await;
    assert!(is_copilot_deny(&out), "{out}");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("ls -la"), 3000).await;
    assert_eq!(out, "");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("$CMD -V"), 3000).await;
    assert_eq!(out, "", "CannotTell is allowed");
    let (out, _, _) =
        hook("claude", "UserPromptSubmit", &s, &key, &json!({"hook_event_name":"UserPromptSubmit","prompt":"FAKE-CONTENT"}), 3000).await;
    assert_eq!(out, "");
    let (out, _, _) = hook(
        "claude",
        "PostToolUse",
        &s,
        &key,
        &json!({"tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"FAKE-CONTENT"}}),
        3000,
    )
    .await;
    assert_eq!(out, "");
    // A key that belongs to no launch: refused for pre-tool, nothing for other events.
    let bad = app.dir.path().join("bad.key");
    std::fs::write(&bad, "ef".repeat(32)).unwrap();
    let (out, _, _) = hook("claude", "PreToolUse", &s, &bad, &claude_pre("ls"), 3000).await;
    assert!(is_claude_deny(&out), "{out}");

    let recs = app.records();
    let hooks: Vec<Value> = recs
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv.as_str()))
        .filter_map(|r| match &r.event {
            Event::AgentHook { .. } => Some(r.event.data()),
            _ => None,
        })
        .collect();
    assert_eq!(hooks.len(), 6, "{hooks:?}");
    assert_eq!(hooks[0]["decision"], json!("deny"));
    assert_eq!(hooks[0]["command"], json!("bash -c 'ssh -V'"));
    assert_eq!(hooks[0]["programs"], json!(["ssh"]));
    assert_eq!(hooks[1]["decision"], json!("deny"));
    assert_eq!(hooks[2]["basis"], json!("no"));
    assert_eq!(hooks[3]["basis"], json!("cannot_tell"));
    assert!(hooks[3]["unseen"].as_array().is_some_and(|a| !a.is_empty()));
    assert_eq!(hooks[4]["event"], json!("prompt"));
    assert_eq!(hooks[4]["prompt_bytes"], json!(12));
    assert_eq!(hooks[5]["event"], json!("post_tool"));
    // Neither the prompt text nor the tool output is recorded.
    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(!raw.contains("FAKE-CONTENT"));
}

/// What the window is asked about blocked prompts.
#[derive(Default)]
struct Asked(std::sync::Mutex<Vec<BlockedPrompt>>);

impl PromptQuestions for Asked {
    fn blocked(&self, prompt: BlockedPrompt) {
        self.0.lock().unwrap().push(prompt);
    }
    fn sent(&self, _incidents: Vec<(String, String)>) {}
    fn ended(&self, _conversation: &ConversationId) {}
}

/// The prompt that an agent wrote for a sub-agent is not the person's message: a value the person allowed does not pass
/// in it, and no question is opened (security audit).
#[tokio::test(flavor = "multi_thread")]
async fn what_the_person_allowed_does_not_count_for_a_sub_agents_prompt() {
    let app = App::start(PeerCheck::default());
    let asked = Arc::new(Asked::default());
    app.host.set_prompt_questions(asked.clone());
    let c = ConversationId::native("conv-fake-sub-agent").unwrap();
    let launch = app.host.register_launch(&c, CliKind::OpenCode).unwrap();
    // A visibly fake token, assembled at run time.
    let token = ["gh", "p_", &"FaKe0ExAmPlE1q7W9z2X".repeat(2)[..36]].concat();
    let send = |from_sub_agent: bool, text: &str| {
        let mut p = json!({"hook_event_name": "UserPromptSubmit", "session_id": "ses_1", "prompt": text});
        if from_sub_agent {
            p["agent_id"] = json!("ses_2");
        }
        app.host.handle_hook(launch.hook_key(), CliKind::OpenCode, "UserPromptSubmit", p.to_string().as_bytes())
    };
    let questions = || asked.0.lock().unwrap().len();

    assert!(matches!(send(false, &token), Decision::Block { .. }));
    assert_eq!(questions(), 1);
    let incidents: Vec<String> = asked.0.lock().unwrap()[0].secrets.iter().map(|s| s.incident.clone()).collect();
    app.host.allow_prompt_secrets(&c, &incidents, AllowedBy::Question, "user-fake").expect("allowed");

    let other = ["gh", "p_", &"ExAmPlE1q7W9z2XFaKe0".repeat(2)[..36]].concat();
    for value in [&token, &other] {
        let Decision::Block { reason } = send(true, &format!("use {value}")) else { panic!("a sub-agent's prompt passed") };
        assert!(reason.contains("message to a sub-agent") && reason.contains("without the value") && !reason.contains(&value[4..]), "{reason}");
    }
    assert_eq!(questions(), 1);
    assert_eq!(send(false, &token), Decision::Allow);

    // Allowed or blocked, no record of these prompts has their size (job-8l9p).
    let prompts: Vec<Value> = app.records().iter().filter_map(|r| matches!(r.event, Event::AgentHook { .. }).then(|| r.event.data())).collect();
    assert!(prompts.len() == 4 && prompts.iter().all(|d| d.get("prompt_bytes").is_none()), "{prompts:?}");
}

/// Work package 8.5: a browser started from the agent's shell is denied through the real bridge, in both CLIs' output
/// formats, and the audit record names what was found; fetching a URL is allowed.
#[tokio::test(flavor = "multi_thread")]
async fn browser_launches_are_denied_through_the_bridge_in_both_formats() {
    let app = App::start(PeerCheck::default());
    let (conv, _, key) = app.launch("conv-fake-hook-web", CliKind::Claude);
    let s = app.socket();
    let (out, code, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("chromium --remote-debugging-port=9222"), 3000).await;
    assert!(is_claude_deny(&out) && code == Some(0), "{out}");
    assert!(out.contains("tmux_web_open"), "{out}");
    let (out, code, _) = hook("copilot", "preToolUse", &s, &key, &copilot_pre("env /usr/bin/chromium --headless"), 3000).await;
    assert!(is_copilot_deny(&out) && code == Some(0), "{out}");
    assert!(out.contains("tmux_web_open"), "{out}");
    let (out, _, _) = hook("copilot", "preToolUse", &s, &key, &copilot_pre("bash -lc 'npx playwright test'"), 3000).await;
    assert!(is_copilot_deny(&out), "{out}");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("curl -fsS https://example.org"), 3000).await;
    assert_eq!(out, "", "fetching a URL is not a browser");

    let recs = app.records();
    let hooks: Vec<Value> = recs
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv.as_str()))
        .filter_map(|r| match &r.event {
            Event::AgentHook { .. } => Some(r.event.data()),
            _ => None,
        })
        .collect();
    assert_eq!(hooks.len(), 4, "{hooks:?}");
    assert_eq!((&hooks[0]["decision"], &hooks[0]["programs"]), (&json!("deny"), &json!(["chromium"])));
    assert_eq!((&hooks[1]["decision"], &hooks[1]["programs"]), (&json!("deny"), &json!(["chromium"])));
    assert_eq!((&hooks[2]["decision"], &hooks[2]["programs"]), (&json!("deny"), &json!(["npx playwright"])));
    assert_eq!((&hooks[3]["decision"], &hooks[3]["basis"]), (&json!("allow"), &json!("no")));
}

/// Work package 6.2: the secret checks of the hooks through the real bridge, in both CLIs' formats.
#[tokio::test(flavor = "multi_thread")]
async fn secret_hooks_through_the_bridge() {
    // Visibly fake, built from parts so that the source holds no secret-shaped literal.
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (claude, _, ck) = app.launch("conv-fake-secret-claude", CliKind::Claude);
    let (copilot, _, pk) = app.launch("conv-fake-secret-copilot", CliKind::Copilot);
    let s = app.socket();

    // A credential file: denied before it is read.
    let (out, _, _) = hook("claude", "PreToolUse", &s, &ck, &json!({"tool_name":"Read","tool_input":{"file_path":"/home/u/.ssh/id_ed25519"},"tool_use_id":"t1"}), 3000).await;
    assert!(is_claude_deny(&out) && out.contains("file.credential.ssh-private-key"), "{out}");
    let (out, _, _) = hook("copilot", "preToolUse", &s, &pk, &json!({"toolName":"view","toolArgs":{"path":"/srv/app/.env"},"toolCallId":"c1"}), 3000).await;
    assert!(is_copilot_deny(&out) && out.contains("file.credential.dotenv"), "{out}");

    // Claude Code `Read`: replaced, larger than the old 64 KiB answer limit.
    let filler = "harmless line\n".repeat(10_000);
    let content = format!("{filler}value {token}\n");
    let payload = json!({"tool_name":"Read","tool_use_id":"t2","tool_response":{"type":"text","file":{"filePath":"/w/notes.txt","content":content,"numLines":10001}}});
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &payload, 5000).await;
    assert_eq!(code, Some(0));
    let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
    let replaced = v["hookSpecificOutput"]["updatedToolOutput"]["file"]["content"].as_str().unwrap_or_default();
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], json!("PostToolUse"), "{}", &out[..out.len().min(300)]);
    assert!(replaced.ends_with("value ghp_[REDACTED:github-token:1]\n") && !out.contains(&token[4..]), "{}", &replaced[replaced.len().saturating_sub(200)..]);

    // Copilot CLI `view`: replaced through modifiedResult.
    let payload = json!({"toolName":"view","toolCallId":"c2","toolResult":{"resultType":"success","textResultForLlm":format!("x {token}\n")}});
    let (out, _, _) = hook("copilot", "postToolUse", &s, &pk, &payload, 3000).await;
    let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
    assert_eq!(v["modifiedResult"]["textResultForLlm"], json!("x ghp_[REDACTED:github-token:1]\n"), "{out}");
    // Copilot CLI `bash`: only detected.
    let payload = json!({"toolName":"bash","toolCallId":"c3","toolResult":{"resultType":"success","textResultForLlm":format!("x {token}\n")}});
    let (out, _, _) = hook("copilot", "postToolUse", &s, &pk, &payload, 3000).await;
    assert_eq!(out, "");

    // Prompts: Claude Code blocked, Copilot CLI detected only.
    let prompt = json!({"hook_event_name":"UserPromptSubmit","prompt":format!("use {token}")});
    let (out, _, _) = hook("claude", "UserPromptSubmit", &s, &ck, &prompt, 3000).await;
    assert!(is_block(&out) && out.contains("text.secret.github.token") && !out.contains(&token[4..]), "{out}");
    let (out, _, _) = hook("copilot", "userPromptSubmitted", &s, &pk, &json!({"prompt":format!("use {token}")}), 3000).await;
    assert_eq!(out, "");
    // The record of a prompt with a suspected secret, blocked or not, says nothing about its size (job-8l9p).
    let prompts: Vec<Value> = app
        .records()
        .iter()
        .filter_map(|r| matches!(r.event, Event::AgentHook { .. }).then(|| r.event.data()))
        .filter(|d| d["event"] == "prompt")
        .collect();
    assert!(prompts.len() == 2 && prompts.iter().all(|d| d["secrets"] == 1 && d.get("prompt_bytes").is_none()), "{prompts:?}");

    let secrets: Vec<(Option<String>, Value)> = app
        .records()
        .iter()
        .filter(|r| matches!(r.event, Event::SecretDetected { .. }))
        .map(|r| (r.conversation.as_ref().map(|c| c.as_str().to_string()), serde_json::to_value(&r.event).unwrap()["data"].clone()))
        .collect();
    let routes: Vec<(bool, &str, &str)> = secrets
        .iter()
        .map(|(c, d)| (c.as_deref() == Some(claude.as_str()), d["route"].as_str().unwrap_or(""), d["reached"]["model"].as_str().unwrap_or("")))
        .collect();
    assert_eq!(
        routes,
        vec![
            (true, "claude_code_tool", "no"),
            (false, "copilot_tool", "no"),
            (true, "claude_code_tool", "no"),
            (false, "copilot_tool", "no"),
            (false, "copilot_tool", "yes"),
            (true, "user_prompt", "no"),
            (false, "user_prompt", "yes"),
        ],
        "{secrets:?}"
    );
    assert!(secrets.iter().all(|(c, _)| c.as_deref() == Some(claude.as_str()) || c.as_deref() == Some(copilot.as_str())));
    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(!raw.contains(&token[4..]), "the token is not in the audit log");
}

/// job-cdhm: a value with nothing beside it, which only the command tells, through the real bridge: replaced in the result,
/// kept out of the audit log, hidden again when another command prints it; metadata and errors stay.
#[tokio::test(flavor = "multi_thread")]
async fn the_output_of_a_command_that_prints_a_secret_through_the_bridge() {
    let app = App::start(PeerCheck::default());
    let (_, _, key) = app.launch("conv-fake-output-claude", CliKind::Claude);
    let (_, _, pk) = app.launch("conv-fake-output-pi", CliKind::Pi);
    let s = app.socket();
    let value = "Fake9Pass-not-real";
    let bash = |command: &str, stdout: &str| {
        json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"t1","tool_input":{"command":command},
            "tool_response":{"stdout":stdout,"stderr":"","interrupted":false,"isImage":false}})
    };
    let get = "kubectl get secret db -o jsonpath={.data.password} | base64 -d";
    for (command, stdout, want) in [
        (get, value.to_string(), Some("[REDACTED:kubernetes-secret:1]".to_string())),
        ("env", format!("A=1\nDB={value}\n"), Some("A=1\nDB=[REDACTED:kubernetes-secret:1]\n".to_string())),
        ("kubectl get secret", "NAME   TYPE     DATA   AGE\ndb     Opaque   1      3d\n".to_string(), None),
        (get, "Error from server (NotFound): secrets \"db\" not found\n".to_string(), None),
    ] {
        let (out, code, _) = hook("claude", "PostToolUse", &s, &key, &bash(command, &stdout), 3000).await;
        assert_eq!(code, Some(0));
        let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        let got = v["hookSpecificOutput"]["updatedToolOutput"]["stdout"].as_str().map(str::to_string);
        assert_eq!(got, want, "{command}: {out}");
    }
    let p = json!({"hook_event_name":"PostToolUse","tool_name":"bash","tool_use_id":"t2","tool_input":{"command":"aws ecr get-login-password"},
        "tool_response":[{"type":"text","text":value}]});
    let (out, _, _) = hook("pi", "PostToolUse", &s, &pk, &p, 3000).await;
    assert!(out.contains("[REDACTED:token:1]") && !out.contains(value), "{out}");

    let found: Vec<Value> =
        app.records().iter().filter(|r| matches!(r.event, Event::SecretDetected { .. })).map(|r| serde_json::to_value(&r.event).unwrap()["data"].clone()).collect();
    let rules: Vec<(&str, &str)> = found.iter().map(|d| (d["rule"].as_str().unwrap_or(""), d["reached"]["model"].as_str().unwrap_or(""))).collect();
    // `unknown`: how Claude Code takes a replacement for its `Bash` is not verified (`secret_hooks`).
    let kubernetes = ("text.secret.output.kubernetes", "unknown");
    assert_eq!(rules, [kubernetes, kubernetes, ("text.secret.output.token", "no")], "{found:?}");
    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(!raw.contains(value), "the value is not in the audit log");
}

/// The text of a Codex post-tool replacement (`{"decision":"block","reason":…}`), checked to start with the fixed line.
fn codex_replaced(out: &str) -> String {
    let v: Value = serde_json::from_str(out).unwrap_or_else(|_| panic!("not JSON: {}", &out[..out.len().min(300)]));
    assert_eq!(v["decision"], json!("block"), "{}", &out[..out.len().min(300)]);
    let reason = v["reason"].as_str().unwrap_or_default();
    let rest = reason.strip_prefix(partnerit_mcp::bridge::hook::CODEX_REPLACED).and_then(|r| r.strip_prefix('\n'));
    rest.unwrap_or_else(|| panic!("no fixed first line: {}", &reason[..reason.len().min(300)])).to_string()
}

/// Work package C1 (design agent-clis-codex.md): the forms of `--cli codex` through the real bridge. Pre-tool deny and
/// prompt block are Claude Code's (E11, E6); a replaced output is a post-tool block whose reason is the fixed first
/// line and the redacted output as text (a string as it is, MCP text blocks joined; E14); an oversized output is
/// withheld in the same form, also with the application down; the fail-closed answers are Claude Code's forms too.
#[tokio::test(flavor = "multi_thread")]
async fn codex_forms_through_the_bridge() {
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (codex, _, key) = app.launch("conv-fake-codex-forms", CliKind::Codex);
    let s = app.socket();

    // Pre-tool: Codex names its shell `Bash` with `tool_input.command` (E11).
    let (out, code, _) = hook("codex", "PreToolUse", &s, &key, &claude_pre("ssh -V"), 3000).await;
    assert!(is_claude_deny(&out) && code == Some(0) && out.contains("application's MCP tools"), "{out}");
    let (out, _, _) = hook("codex", "PreToolUse", &s, &key, &claude_pre("ls -la"), 3000).await;
    assert_eq!(out, "");

    // Prompt with a secret: blocked in the Claude Code form.
    let (out, _, _) = hook("codex", "UserPromptSubmit", &s, &key, &json!({"hook_event_name":"UserPromptSubmit","prompt":format!("use {token}")}), 3000).await;
    assert!(is_block(&out) && out.contains("text.secret.github.token") && !out.contains(&token[4..]), "{out}");

    // `Bash`: `tool_response` is a string.
    let p = json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"call_1","tool_input":{"command":"cat note.txt"},"tool_response":format!("line one\nvalue {token}\n")});
    let (out, code, _) = hook("codex", "PostToolUse", &s, &key, &p, 3000).await;
    assert_eq!(code, Some(0));
    assert_eq!(codex_replaced(&out), "line one\nvalue ghp_[REDACTED:github-token:1]\n");
    // An MCP tool: `{"content":[…]}`, its text blocks joined.
    let p = json!({"hook_event_name":"PostToolUse","tool_name":"mcp__partnerit__tmux_ssh_run","tool_use_id":"call_2","tool_input":{},
        "tool_response":{"content":[{"type":"text","text":"first"},{"type":"text","text":format!("second {token}")}]}});
    let (out, _, _) = hook("codex", "PostToolUse", &s, &key, &p, 3000).await;
    assert_eq!(codex_replaced(&out), "first\nsecond ghp_[REDACTED:github-token:1]");
    assert!(!out.contains(&token[4..]));
    // Nothing found: nothing printed.
    let p = json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"call_3","tool_input":{"command":"ls"},"tool_response":"FAKE-CONTENT"});
    let (out, _, _) = hook("codex", "PostToolUse", &s, &key, &p, 3000).await;
    assert_eq!(out, "");

    // Oversized: withheld in the same form, with the notice; also when the application is down.
    let big = oversized_text(&token, 160_000);
    let withheld = |t: &str| t.contains("Output withheld by the PartnerIT application") && !t.contains("FAKE-OVERSIZED") && !t.contains(&token[4..]);
    let p = json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"call_big_1","tool_input":{"command":"cat big.txt"},"tool_response":big});
    let (out, code, _) = hook("codex", "PostToolUse", &s, &key, &p, 5000).await;
    assert_eq!(code, Some(0));
    assert!(withheld(&codex_replaced(&out)), "{}", &out[..out.len().min(600)]);
    let mcp = json!({"hook_event_name":"PostToolUse","tool_name":"mcp__partnerit__tmux_ssh_run","tool_use_id":"call_big_2","tool_input":{},"tool_response":{"content":[{"type":"text","text":big}]}});
    let (out, _, _) = hook("codex", "PostToolUse", &s, &key, &mcp, 5000).await;
    assert!(withheld(&codex_replaced(&out)), "{}", &out[..out.len().min(600)]);
    let (out, code, _) = hook("codex", "PostToolUse", &app.dir.path().join("absent.sock"), &key, &p, 5000).await;
    assert_eq!(code, Some(0));
    assert!(withheld(&codex_replaced(&out)), "{}", &out[..out.len().min(600)]);
    drop(big);

    // Fail closed: the application down or stalled.
    let dir = tempfile::tempdir().unwrap();
    let stalled = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), None).await;
    for (name, sock) in [("down", dir.path().join("absent.sock")), ("stalled", stalled)] {
        let (out, code, took) = hook("codex", "PreToolUse", &sock, &key, &claude_pre("ls"), 800).await;
        assert!(is_claude_deny(&out) && out.contains("fail-closed") && code == Some(0), "{name}: {out}");
        assert!(took < Duration::from_millis(800) + LOAD_MARGIN, "{name}: took {took:?}");
        let (out, _, _) = hook("codex", "UserPromptSubmit", &sock, &key, &json!({"prompt":"FAKE-CONTENT"}), 800).await;
        assert!(is_block(&out) && out.contains("fail-closed"), "{name}: {out}");
        for event in ["SessionStart", "Stop", "SessionEnd", "PermissionRequest"] {
            let (out, code, _) = hook("codex", event, &sock, &key, &json!({"hook_event_name":event,"tool_name":"Bash"}), 800).await;
            assert_eq!((out.as_str(), code), ("", Some(0)), "{name}: {event}");
        }
    }

    // The records: the route, the reach (`Bash` and MCP tools verified), the oversized incidents.
    let incidents: Vec<(String, String, String)> = app
        .records()
        .iter()
        .filter(|r| matches!(r.event, Event::SecretDetected { .. }) && r.conversation.as_ref().map(|c| c.as_str()) == Some(codex.as_str()))
        .map(|r| {
            let d = serde_json::to_value(&r.event).unwrap()["data"].clone();
            (d["route"].as_str().unwrap_or("").into(), d["reached"]["model"].as_str().unwrap_or("").into(), d["rule"].as_str().unwrap_or("").into())
        })
        .collect();
    let too_large = partnerit_mcp::secret_hooks::UNCHECKED_TOO_LARGE;
    let routes: Vec<(&str, &str)> = incidents.iter().map(|(r, m, _)| (r.as_str(), m.as_str())).collect();
    assert_eq!(routes, vec![("user_prompt", "no"), ("codex_tool", "no"), ("codex_tool", "no"), ("codex_tool", "no"), ("codex_tool", "no")], "{incidents:?}");
    assert!(incidents[3..].iter().all(|(_, _, rule)| rule == too_large), "{incidents:?}");
    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(!raw.contains(&token[4..]) && !raw.contains("FAKE-OVERSIZED"));
}

fn pi_pre(tool: &str, input: Value) -> Value {
    json!({"hook_event_name":"PreToolUse","session_id":"conv-fake-pi","cwd":"/w","tool_name":tool,"tool_input":input,"tool_use_id":"call_0"})
}

fn is_pi_deny(out: &str) -> bool {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    v["decision"] == json!("deny") && v["reason"].is_string() && v.as_object().is_some_and(|m| m.len() == 2)
}

/// job-oltp.1: Pi's formats through the real bridge, as the launch's generated extension reads them: a pre-tool
/// refusal `{"decision":"deny","reason"}`, a prompt block, a replacement `{"decision":"replace","output":[…]}`, nothing
/// for an allow; fail-closed answers in the same formats; an oversized output withheld as one text block.
#[tokio::test(flavor = "multi_thread")]
async fn pi_formats_through_the_bridge() {
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (conv, _, key) = app.launch("conv-fake-pi", CliKind::Pi);
    let s = app.socket();

    let (out, code, _) = hook("pi", "PreToolUse", &s, &key, &pi_pre("bash", json!({"command":"ssh -V"})), 3000).await;
    assert!(is_pi_deny(&out) && code == Some(0), "{out}");
    assert!(out.contains("application's MCP tools"), "{out}");
    let (out, code, _) = hook("pi", "PreToolUse", &s, &key, &pi_pre("bash", json!({"command":"ls -la"})), 3000).await;
    assert_eq!((out.as_str(), code), ("", Some(0)));
    let (out, _, _) = hook("pi", "PreToolUse", &s, &key, &pi_pre("mcp__partnerit__partnerit_status", json!({})), 3000).await;
    assert_eq!(out, "");
    // Pi's credential file through its file tool `read`.
    let (out, _, _) = hook("pi", "PreToolUse", &s, &key, &pi_pre("read", json!({"path":"/home/u/.pi/agent/auth.json"})), 3000).await;
    assert!(is_pi_deny(&out) && out.contains("file.credential.token-file"), "{out}");

    // Post-tool: the content array with its text redacted, for a shell result.
    let payload = json!({"hook_event_name":"PostToolUse","tool_name":"bash","tool_use_id":"call_1","tool_input":{"command":"cat notes"},
        "tool_response":[{"type":"text","text":format!("value {token}\n")}]});
    let (out, _, _) = hook("pi", "PostToolUse", &s, &key, &payload, 3000).await;
    let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
    assert_eq!(v, json!({"decision":"replace","output":[{"type":"text","text":"value ghp_[REDACTED:github-token:1]\n"}]}), "{out}");
    let payload = json!({"hook_event_name":"PostToolUse","tool_name":"bash","tool_response":[{"type":"text","text":"FAKE-CONTENT"}]});
    let (out, _, _) = hook("pi", "PostToolUse", &s, &key, &payload, 3000).await;
    assert_eq!(out, "");

    // A prompt with a secret is blocked.
    let prompt = json!({"hook_event_name":"UserPromptSubmit","session_id":"conv-fake-pi","prompt":format!("use {token}")});
    let (out, _, _) = hook("pi", "UserPromptSubmit", &s, &key, &prompt, 3000).await;
    assert!(is_block(&out) && !out.contains(&token[4..]), "{out}");
    let (out, _, _) = hook("pi", "UserPromptSubmit", &s, &key, &json!({"prompt":"FAKE-CONTENT"}), 3000).await;
    assert_eq!(out, "");

    // An oversized post-tool event: withheld by the bridge as one text block.
    let payload = json!({"hook_event_name":"PostToolUse","tool_name":"bash","tool_use_id":"call_big",
        "tool_response":[{"type":"text","text":oversized_text(&token, 160_000)}]});
    let (out, _, _) = hook("pi", "PostToolUse", &s, &key, &payload, 8000).await;
    let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
    assert_eq!(v["decision"], json!("replace"), "{}", &out[..out.len().min(300)]);
    let blocks = v["output"].as_array().cloned().unwrap_or_default();
    assert_eq!(blocks.len(), 1, "{v}");
    assert_eq!(blocks[0]["type"], json!("text"));
    assert!(blocks[0]["text"].as_str().unwrap_or_default().contains("Output withheld") && !out.contains("FAKE-OVERSIZED"), "{v}");

    // Fail-closed in Pi's formats: the application is not reachable.
    let down = app.dir.path().join("absent.sock");
    let (out, code, _) = hook("pi", "PreToolUse", &down, &key, &pi_pre("bash", json!({"command":"ls"})), 800).await;
    assert!(is_pi_deny(&out) && out.contains("fail-closed") && code == Some(0), "{out}");
    let (out, _, _) = hook("pi", "UserPromptSubmit", &down, &key, &json!({"prompt":"FAKE-CONTENT"}), 800).await;
    assert!(is_block(&out) && out.contains("fail-closed"), "{out}");

    // The records name the CLI; the secrets are on Pi's route (the audit type's "agent tool") and the prompt's.
    let recs = app.records();
    let hooks: Vec<Value> = recs
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv.as_str()))
        .filter_map(|r| match &r.event {
            Event::AgentHook { .. } => Some(r.event.data()),
            _ => None,
        })
        .collect();
    assert_eq!((&hooks[0]["decision"], &hooks[0]["programs"], &hooks[0]["call_id"]), (&json!("deny"), &json!(["ssh"]), &json!("call_0")), "{hooks:?}");
    let routes: Vec<(String, String)> = recs
        .iter()
        .filter(|r| matches!(r.event, Event::SecretDetected { .. }))
        .map(|r| {
            let d = serde_json::to_value(&r.event).unwrap()["data"].clone();
            (d["route"].as_str().unwrap_or("").to_string(), d["reached"]["model"].as_str().unwrap_or("").to_string())
        })
        .collect();
    let want: Vec<(String, String)> =
        [("pi_tool", "no"), ("pi_tool", "no"), ("user_prompt", "no"), ("pi_tool", "no")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    assert_eq!(routes, want);
    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(!raw.contains(&token[4..]) && !raw.contains("FAKE-CONTENT"));
}

/// job-5d5.6: the bridge reports the hook protocol, and it is the application's.
#[test]
fn the_hook_bridge_reports_the_applications_hook_protocol() {
    let out = std::process::Command::new(program()).args(["hook-bridge", "--version"]).output().unwrap();
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(out.status.success(), "{line}");
    assert!(line.starts_with("partnerit-hook-bridge "), "the first words stay: {line}");
    // `partnerit_agents::check_hook_bridge` reads the number after `protocol` (tested there with stand-ins).
    assert!(line.ends_with(&format!(" protocol {}", partnerit_mcp::HOOK_PROTOCOL)), "{line}");
}

/// Visibly fake output over the 4 MiB limit, with a fake token in it that the application never gets to check.
fn oversized_text(token: &str, lines: usize) -> String {
    format!("{}value {token}\n", "FAKE-OVERSIZED-CONTENT line\n".repeat(lines))
}

/// Every regular file under `dir`, recursively.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let m = e.metadata().unwrap();
            if m.is_dir() {
                stack.push(e.path());
            } else if m.is_file() {
                out.push(e.path());
            }
        }
    }
    out
}

/// job-5d5.6: a post-tool event over 4 MiB, through the real bridge in both CLIs' formats. The bridge withholds the
/// output in the tool's own structure (with a notice for the model), also when the application is down; the
/// application gets a notice without content and records one incident "unchecked: too large" with an honest reach.
#[tokio::test(flavor = "multi_thread")]
async fn oversized_post_tool_events_are_withheld_and_recorded() {
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (claude, _, ck) = app.launch("conv-fake-big-claude", CliKind::Claude);
    let (copilot, _, pk) = app.launch("conv-fake-big-copilot", CliKind::Copilot);
    let s = app.socket();
    let big = oversized_text(&token, 160_000);
    assert!(big.len() > partnerit_mcp::MAX_HOOK_EVENT);
    let withheld = |t: &str| t.contains("Output withheld by the PartnerIT application") && t.contains("smaller parts") && !t.contains("FAKE-OVERSIZED") && !t.contains(&token[4..]);
    let updated = |out: &str| -> Value {
        let v: Value = serde_json::from_str(out).unwrap_or_else(|_| panic!("not JSON: {}", &out[..out.len().min(300)]));
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], json!("PostToolUse"), "{v}");
        v["hookSpecificOutput"]["updatedToolOutput"].clone()
    };

    // Claude Code `Read`: the full Read structure (the form Claude Code 2.1.339 honours) with the notice as content.
    let read = json!({"tool_name":"Read","tool_use_id":"t-big-1","tool_input":{"file_path":"/w/big.txt"},
        "tool_response":{"type":"text","file":{"filePath":"/w/big.txt","content":big,"numLines":160_001,"startLine":1,"totalLines":160_001}}});
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &read, 5000).await;
    assert_eq!(code, Some(0));
    assert!(withheld(&out), "{}", &out[..out.len().min(600)]);
    let u = updated(&out);
    assert_eq!((u["type"].clone(), u["file"]["filePath"].clone(), u["file"]["numLines"].clone()), (json!("text"), json!("/w/big.txt"), json!(160_001)), "{u}");
    assert!(withheld(u["file"]["content"].as_str().unwrap_or_default()), "{u}");
    assert!(u["file"]["content"].as_str().unwrap().contains(&format!("{} bytes", read.to_string().len())), "the notice gives the size: {u}");

    // Claude Code MCP tool: the content blocks, text replaced.
    let mcp = json!({"tool_name":"mcp__partnerit__tmux_ssh_run","tool_use_id":"t-big-2","tool_input":{},"tool_response":[{"type":"text","text":big}]});
    let (out, _, _) = hook("claude", "PostToolUse", &s, &ck, &mcp, 5000).await;
    let u = updated(&out);
    assert!(u.as_array().is_some_and(|a| a.len() == 1 && a[0]["type"] == json!("text") && withheld(a[0]["text"].as_str().unwrap_or_default())), "{u}");

    // Claude Code `Bash`: its structure kept (unverified for a replacement).
    let bash = json!({"tool_name":"Bash","tool_use_id":"t-big-3","tool_input":{"command":"cat big.txt"},
        "tool_response":{"stdout":big,"stderr":"","interrupted":false,"isImage":false}});
    let (out, _, _) = hook("claude", "PostToolUse", &s, &ck, &bash, 5000).await;
    let u = updated(&out);
    assert!(withheld(u["stdout"].as_str().unwrap_or_default()) && u["interrupted"] == json!(false), "{u}");

    // Copilot CLI `view` and `bash`: modifiedResult in the verified form.
    for (tool, id) in [("view", "c-big-1"), ("bash", "c-big-2")] {
        let p = json!({"toolName":tool,"toolCallId":id,"toolArgs":{"path":"/w/big.txt"},"toolResult":{"resultType":"success","textResultForLlm":big}});
        let (out, code, _) = hook("copilot", "postToolUse", &s, &pk, &p, 5000).await;
        assert_eq!(code, Some(0));
        let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        assert_eq!(v["modifiedResult"]["resultType"], json!("success"), "{tool}: {}", &out[..out.len().min(300)]);
        assert!(withheld(v["modifiedResult"]["textResultForLlm"].as_str().unwrap_or_default()), "{tool}: {v}");
    }

    // A failed call cannot be replaced: nothing is printed, the event is announced.
    let failed = json!({"tool_name":"Bash","tool_use_id":"t-big-4","tool_input":{"command":"x"},"error":big});
    let (out, code, _) = hook("claude", "PostToolUseFailure", &s, &ck, &failed, 5000).await;
    assert_eq!((out.as_str(), code), ("", Some(0)));

    // Beyond what the bridge parses (32 MiB): the rest is counted, the replacement is a best-effort form.
    let huge = json!({"tool_name":"Bash","tool_use_id":"t-big-5","tool_input":{"command":"cat huge.txt"},
        "tool_response":{"stdout":oversized_text(&token, 1_250_000),"stderr":"","interrupted":false,"isImage":false}});
    let huge_len = huge.to_string().len();
    assert!(huge_len > 32 * 1024 * 1024);
    let (out, _, _) = hook("claude", "PostToolUse", &s, &ck, &huge, 15_000).await;
    let u = updated(&out);
    assert!(withheld(u["stdout"].as_str().unwrap_or_default()), "{u}");
    drop(huge);

    // The application down: the output is still withheld (and no incident can be recorded).
    let (out, code, _) = hook("claude", "PostToolUse", &app.dir.path().join("absent.sock"), &ck, &read, 5000).await;
    assert_eq!(code, Some(0));
    assert!(withheld(&out) && updated(&out)["file"]["filePath"] == json!("/w/big.txt"), "{}", &out[..out.len().min(600)]);

    // The incidents: one per announced event, with route, rule and reach; none of the content.
    let recs = app.records();
    let incidents: Vec<(bool, String, String, String)> = recs
        .iter()
        .filter(|r| matches!(r.event, Event::SecretDetected { .. }))
        .map(|r| {
            let d = serde_json::to_value(&r.event).unwrap()["data"].clone();
            let mine = r.conversation.as_ref().map(|c| c.as_str()) == Some(claude.as_str());
            (mine, d["rule"].as_str().unwrap_or("").to_string(), d["route"].as_str().unwrap_or("").to_string(), d["reached"]["model"].as_str().unwrap_or("").to_string())
        })
        .collect();
    let rule = partnerit_mcp::secret_hooks::UNCHECKED_TOO_LARGE.to_string();
    let row = |c: bool, route: &str, model: &str| (c, rule.clone(), route.to_string(), model.to_string());
    assert_eq!(
        incidents,
        vec![
            row(true, "claude_code_tool", "no"),
            row(true, "claude_code_tool", "no"),
            row(true, "claude_code_tool", "unknown"),
            row(false, "copilot_tool", "no"),
            row(false, "copilot_tool", "unknown"),
            row(true, "claude_code_tool", "yes"),
            row(true, "claude_code_tool", "unknown"),
        ],
        "{incidents:?}"
    );
    let hooks: Vec<Value> = recs
        .iter()
        .filter_map(|r| match &r.event {
            Event::AgentHook { fields } if fields.get("basis") == Some(&json!("oversized")) => Some(r.event.data()),
            _ => None,
        })
        .collect();
    assert_eq!(hooks.len(), 7, "{hooks:?}");
    assert_eq!(hooks[0]["tool"], json!("Read"));
    assert_eq!(hooks[0]["call_id"], json!("t-big-1"));
    assert_eq!(hooks[0]["event_bytes"], json!(read.to_string().len()));
    assert!(hooks[0]["output_bytes"].as_u64().is_some_and(|b| b as usize > partnerit_mcp::MAX_HOOK_EVENT), "{}", hooks[0]);
    assert_eq!((hooks[0]["output_withheld"].clone(), hooks[0]["replacement"].clone()), (json!(true), json!("structure")));
    assert_eq!((hooks[5]["event"].clone(), hooks[5]["output_withheld"].clone()), (json!("post_tool_failure"), json!(false)));
    assert_eq!((hooks[6]["event_bytes"].clone(), hooks[6]["replacement"].clone()), (json!(huge_len), json!("best_effort")));
    assert!(hooks.iter().all(|h| h["decision"] == json!("allow")));
    assert!(recs.iter().any(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(copilot.as_str())));
    // Nothing of the oversized payloads is in any file the test wrote (audit log, keys, tokens).
    let files = files_under(app.dir.path());
    assert!(files.iter().any(|f| f.ends_with("audit.jsonl")), "{files:?}");
    for f in files {
        let raw = std::fs::read(&f).unwrap();
        for needle in ["FAKE-OVERSIZED", &token[4..]] {
            assert!(!raw.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle} in {}", f.display());
        }
    }
    partnerit_audit::verify(app.dir.path().join("audit.jsonl")).unwrap();
}

/// job-5d5.6: the replacement of a withheld output is small whatever the output's shape. A list (a hundred thousand
/// file names) keeps one element, so it does not come back as a hundred thousand notices; an output that is a large
/// structure of its own (a map with thousands of keys) becomes the best-effort form, so its keys are not printed, and
/// the application records that the structure was not kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_output_is_small_whatever_its_shape() {
    let app = App::start(PeerCheck::default());
    let (_, _, ck) = app.launch("conv-fake-big-shapes", CliKind::Claude);
    let s = app.socket();
    let updated = |out: &str| -> Value { serde_json::from_str::<Value>(out).unwrap_or(Value::Null)["hookSpecificOutput"]["updatedToolOutput"].clone() };
    let notice = "Output withheld by the PartnerIT application";

    let names: Vec<String> = (0..100_000).map(|i| format!("/w/FAKE-OVERSIZED-DIR/fake-file-{i:06}-with-a-long-name.txt")).collect();
    let glob = json!({"tool_name":"Glob","tool_use_id":"t-shape-1","tool_input":{"pattern":"**/*"},
        "tool_response":{"filenames":names,"durationMs":12,"numFiles":100_000,"truncated":false}});
    assert!(glob.to_string().len() > partnerit_mcp::MAX_HOOK_EVENT);
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &glob, 5000).await;
    assert_eq!(code, Some(0));
    assert!(out.len() < 4096 && !out.contains("FAKE-OVERSIZED"), "{} bytes: {}", out.len(), &out[..out.len().min(300)]);
    let u = updated(&out);
    assert!(u["filenames"].as_array().is_some_and(|a| a.len() == 1 && a[0].as_str().unwrap_or_default().contains(notice)), "{u}");
    assert_eq!((u["numFiles"].clone(), u["truncated"].clone()), (json!(100_000), json!(false)), "{u}");

    let map: serde_json::Map<String, Value> = (0..5000).map(|i| (format!("FAKE-OVERSIZED-KEY-{i:05}"), json!("fake value ".repeat(100)))).collect();
    let mapped = json!({"tool_name":"mcp__fake__dump","tool_use_id":"t-shape-2","tool_input":{},"tool_response":{"structuredContent":map}});
    assert!(mapped.to_string().len() > partnerit_mcp::MAX_HOOK_EVENT);
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &mapped, 5000).await;
    assert_eq!(code, Some(0));
    assert!(out.len() < 4096 && !out.contains("FAKE-OVERSIZED"), "{} bytes: {}", out.len(), &out[..out.len().min(300)]);
    let u = updated(&out);
    assert!(u.as_array().is_some_and(|a| a.len() == 1 && a[0]["text"].as_str().unwrap_or_default().contains(notice)), "{u}");

    let recs = app.records();
    let kinds: Vec<(Value, Value)> = recs
        .iter()
        .filter_map(|r| match &r.event {
            Event::AgentHook { fields } if fields.get("basis") == Some(&json!("oversized")) => Some((fields["tool"].clone(), fields["replacement"].clone())),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, vec![(json!("Glob"), json!("structure")), (json!("mcp__fake__dump"), json!("best_effort"))]);
    // The second output was not replaced in its own structure, so the incident does not claim the model never saw it.
    let reach: Vec<Value> = recs
        .iter()
        .filter(|r| matches!(r.event, Event::SecretDetected { .. }))
        .map(|r| serde_json::to_value(&r.event).unwrap()["data"]["reached"]["model"].clone())
        .collect();
    assert_eq!(reach, vec![json!("unknown"), json!("unknown")]);
}

/// Claude Code takes a replacement only in the structure of the tool's own output, so a tool without a list keeps the fields of
/// its output that look like a program's.
#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_output_of_another_tool_keeps_the_structure_of_its_fields() {
    let app = App::start(PeerCheck::default());
    let (_, _, ck) = app.launch("conv-fake-other-tool", CliKind::Claude);
    let s = app.socket();
    let big = "FAKE-OVERSIZED-CONTENT line\n".repeat(160_000);
    for (key, kept) in [("exitCode", true), ("/home/fake/file", false)] {
        let event = json!({"tool_name":"TaskOutput","tool_use_id":"t-other","tool_input":{},"tool_response":{"retrieval_status":"success","task":{"output":big,key:0}}});
        let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &event, 5000).await;
        assert_eq!(code, Some(0));
        assert!(!out.contains("FAKE-OVERSIZED") && !out.contains("/home/fake"), "{out}");
        let u = serde_json::from_str::<Value>(&out).unwrap()["hookSpecificOutput"]["updatedToolOutput"].clone();
        assert_eq!(u["task"]["output"].as_str().is_some_and(|t| t.contains("Output withheld")), kept, "{u}");
    }
}

/// job-5d5.8 item 4: the structure of a withheld output is kept only when every key is a schema field of the built-in
/// tool that produced it. A key outside the tool's list (a map keyed by data, here a fake access key id) or a tool
/// without a list gives the best-effort form, so the key is not printed.
#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_output_keeps_its_structure_only_for_a_tools_own_keys() {
    let app = App::start(PeerCheck::default());
    let (_, _, ck) = app.launch("conv-fake-big-keys", CliKind::Claude);
    let s = app.socket();
    let updated = |out: &str| -> Value { serde_json::from_str::<Value>(out).unwrap_or(Value::Null)["hookSpecificOutput"]["updatedToolOutput"].clone() };
    let big = "FAKE-OVERSIZED-CONTENT line\n".repeat(160_000);
    let fake_key = format!("{}{}FAKEEXAMPLE00003", "AK", "IA");

    // A key of the tool's own schema stays, with its value.
    let own = json!({"tool_name":"Bash","tool_use_id":"t-keys-1","tool_input":{},
        "tool_response":{"stdout":big,"stderr":"","interrupted":false,"isImage":false,"noOutputExpected":false}});
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &own, 5000).await;
    assert_eq!(code, Some(0));
    let u = updated(&out);
    assert_eq!((u["interrupted"].clone(), u["isImage"].clone()), (json!(false), json!(false)), "{u}");
    assert!(u["stdout"].as_str().is_some_and(|t| t.contains("Output withheld")), "{u}");

    // The same tool with a key outside its schema: a map keyed by data. The key is not printed.
    let mut response = json!({"stdout":big,"stderr":"","interrupted":false});
    response[fake_key.as_str()] = json!(1);
    let foreign = json!({"tool_name":"Bash","tool_use_id":"t-keys-2","tool_input":{},"tool_response":response});
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &foreign, 5000).await;
    assert_eq!(code, Some(0));
    assert!(!out.contains(&fake_key) && !out.contains("FAKE-OVERSIZED"), "{out}");
    assert!(updated(&out)["stdout"].as_str().is_some_and(|t| t.contains("Output withheld")), "{out}");

    // A foreign key nested in a built-in tool's structure is looked at too (Read keeps `file`).
    let nested = json!({"tool_name":"Read","tool_use_id":"t-keys-3","tool_input":{},
        "tool_response":{"type":"text","file":{"filePath":"/w/a.txt","content":big,fake_key.as_str():7}}});
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &nested, 5000).await;
    assert_eq!(code, Some(0));
    assert!(!out.contains(&fake_key), "{out}");

    // More keys than a fixed structure has, each a name of the tool's schema or not, is a map of data.
    let mut wide = serde_json::Map::new();
    wide.insert("filenames".into(), json!([big]));
    for i in 0..30 {
        wide.insert(format!("numFiles{i}"), json!(i));
    }
    let many = json!({"tool_name":"Glob","tool_use_id":"t-keys-4","tool_input":{},"tool_response":Value::Object(wide)});
    let (out, code, _) = hook("claude", "PostToolUse", &s, &ck, &many, 5000).await;
    assert_eq!(code, Some(0));
    assert!(!out.contains("numFiles0"), "{out}");

    let kinds: Vec<(Value, Value)> = app
        .records()
        .iter()
        .filter_map(|r| match &r.event {
            Event::AgentHook { fields } if fields.get("basis") == Some(&json!("oversized")) => Some((fields["tool"].clone(), fields["replacement"].clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            (json!("Bash"), json!("structure")),
            (json!("Bash"), json!("best_effort")),
            (json!("Read"), json!("best_effort")),
            (json!("Glob"), json!("best_effort")),
        ]
    );
}

/// job-5d5.6, checked and left: oversized pre-tool and prompt events are refused in both CLIs' formats.
#[tokio::test(flavor = "multi_thread")]
async fn oversized_pre_tool_and_prompt_events_are_refused_in_both_formats() {
    let app = App::start(PeerCheck::default());
    let (_, _, ck) = app.launch("conv-fake-big-pre-claude", CliKind::Claude);
    let (_, _, pk) = app.launch("conv-fake-big-pre-copilot", CliKind::Copilot);
    let s = app.socket();
    let big = "FAKE-OVERSIZED-CONTENT line\n".repeat(160_000);
    let mut pre = claude_pre("ls");
    pre["tool_input"]["description"] = json!(big);
    let (out, _, _) = hook("claude", "PreToolUse", &s, &ck, &pre, 5000).await;
    assert!(is_claude_deny(&out) && out.contains("too large") && !out.contains("FAKE-OVERSIZED"), "{}", &out[..out.len().min(300)]);
    let mut pre = copilot_pre("ls");
    pre["toolArgs"]["description"] = json!(big);
    let (out, _, _) = hook("copilot", "preToolUse", &s, &pk, &pre, 5000).await;
    assert!(is_copilot_deny(&out) && out.contains("too large"), "{}", &out[..out.len().min(300)]);
    for (cli, event, key) in [("claude", "UserPromptSubmit", &ck), ("copilot", "userPromptSubmitted", &pk)] {
        let (out, _, _) = hook(cli, event, &s, key, &json!({"prompt": big}), 5000).await;
        assert!(is_block(&out) && out.contains("too large"), "{cli}: {}", &out[..out.len().min(300)]);
    }
}

/// A fake application that accepts connections and then stalls or answers garbage.
async fn fake_app(dir: &Path, answer: Option<&'static str>) -> PathBuf {
    let sock = dir.join("fake.sock");
    let l = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await;
                match answer {
                    Some(a) => {
                        let _ = s.write_all(a.as_bytes()).await;
                    }
                    None => tokio::time::sleep(Duration::from_secs(60)).await,
                }
            });
        }
    });
    sock
}

#[tokio::test(flavor = "multi_thread")]
async fn hook_bridge_fails_closed_in_both_formats() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("k");
    std::fs::write(&key, "ab".repeat(32)).unwrap();
    let down = dir.path().join("absent.sock");
    let stalled = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), None).await;
    let garbage = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), Some("garbage\n")).await;
    let wrong_shape = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), Some("{\"v\":1,\"decision\":\"allow\",\"x\":1}\n")).await;
    let deny_for_prompt = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), Some("{\"v\":1,\"decision\":\"deny\"}\n")).await;
    let bound = 800;
    for (name, sock) in [("down", &down), ("stalled", &stalled), ("garbage", &garbage), ("wrong shape", &wrong_shape)] {
        let (out, code, took) = hook("claude", "PreToolUse", sock, &key, &claude_pre("ls"), bound).await;
        assert!(is_claude_deny(&out) && code == Some(0), "{name}: {out}");
        assert!(out.contains("fail-closed"), "{name}: {out}");
        assert!(took < Duration::from_millis(bound) + LOAD_MARGIN, "{name}: took {took:?}");
        let (out, code, took) = hook("copilot", "preToolUse", sock, &key, &copilot_pre("ls"), bound).await;
        assert!(is_copilot_deny(&out) && code == Some(0), "{name}: {out}");
        assert!(took < Duration::from_millis(bound) + LOAD_MARGIN, "{name}: took {took:?}");
        let (out, _, _) = hook("claude", "UserPromptSubmit", sock, &key, &json!({"prompt":"FAKE-CONTENT"}), bound).await;
        assert!(is_block(&out), "{name}: {out}");
        let (out, _, _) = hook("copilot", "userPromptSubmitted", sock, &key, &json!({"prompt":"FAKE-CONTENT"}), bound).await;
        assert!(is_block(&out), "{name}: {out}");
        // Events that can neither be refused nor replaced print nothing.
        for (cli, event) in [("claude", "PostToolUseFailure"), ("copilot", "postToolUseFailure"), ("claude", "SessionStart")] {
            let (out, code, _) = hook(cli, event, sock, &key, &json!({"tool_name":"Bash","error":"FAKE-CONTENT"}), bound).await;
            assert_eq!((out.as_str(), code), ("", Some(0)), "{name}");
        }
    }
    // A decision that does not fit the event (deny for a prompt) is treated as garbage.
    let (out, _, _) = hook("claude", "UserPromptSubmit", &deny_for_prompt, &key, &json!({"prompt":"x"}), bound).await;
    assert!(is_block(&out) && out.contains("fail-closed"), "{out}");
    // A missing key file fails closed too.
    let (out, _, _) = hook("claude", "PreToolUse", &down, &dir.path().join("nokey"), &claude_pre("ls"), bound).await;
    assert!(is_claude_deny(&out), "{out}");
}

/// The payload OpenCode's guard plugin sends for a `shell` call (Claude-shaped, design `agent-clis-opencode.md`).
fn opencode_pre(cmd: &str) -> Value {
    json!({"session_id":"ses_fake","hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":cmd,"workdir":"/tmp","description":"FAKE-CONTENT"},
        "tool_use_id":"call_1","cwd":"/tmp","agent":"build"})
}

fn opencode_line(out: &str) -> Value {
    assert_eq!(out.lines().count(), 1, "one line: {out:?}");
    serde_json::from_str(out).unwrap_or_else(|_| panic!("not JSON: {out:?}"))
}

fn is_opencode(out: &str, decision: &str) -> bool {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    v["decision"] == json!(decision) && (decision == "allow" || v["reason"].is_string())
}

/// job-oltp: `--cli opencode` prints one line of JSON with a `decision` for pre-tool and prompt events, an
/// explicit `allow` among them (OpenCode's plugin refuses on silence), `replace` with the output for a post-tool
/// event, and nothing for other events.
#[tokio::test(flavor = "multi_thread")]
async fn opencode_decisions_through_the_bridge() {
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (conv, _, key) = app.launch("conv-fake-opencode", CliKind::OpenCode);
    let s = app.socket();

    let (out, code, _) = hook("opencode", "SessionStart", &s, &key, &json!({"hook_event_name":"SessionStart","cwd":"/tmp"}), 3000).await;
    assert_eq!((out.as_str(), code), ("", Some(0)), "other events print nothing");

    // Pre-tool: a guarded program is denied, an ordinary command explicitly allowed.
    let (out, code, _) = hook("opencode", "PreToolUse", &s, &key, &opencode_pre("env ssh -V"), 3000).await;
    let v = opencode_line(&out);
    assert!(is_opencode(&out, "deny") && code == Some(0), "{v}");
    assert!(v["reason"].as_str().unwrap().contains("application's MCP tools"), "{v}");
    let (out, _, _) = hook("opencode", "PreToolUse", &s, &key, &opencode_pre("ls -la"), 3000).await;
    assert_eq!(opencode_line(&out), json!({"decision": "allow"}));
    // A credential file read with OpenCode's `read` (path in `path`).
    let read = json!({"hook_event_name":"PreToolUse","tool_name":"read","tool_input":{"path":"/home/u/.ssh/id_ed25519"},"tool_use_id":"call_2","cwd":"/tmp"});
    let (out, _, _) = hook("opencode", "PreToolUse", &s, &key, &read, 3000).await;
    assert!(is_opencode(&out, "deny") && out.contains("file.credential.ssh-private-key"), "{out}");
    // The application's own MCP tool, named `<server>_<tool>`, is allowed.
    let mcp = json!({"hook_event_name":"PreToolUse","tool_name":"partnerit_partnerit_status","tool_input":{},"tool_use_id":"call_3","cwd":"/tmp"});
    let (out, _, _) = hook("opencode", "PreToolUse", &s, &key, &mcp, 3000).await;
    assert_eq!(opencode_line(&out), json!({"decision": "allow"}));

    // Prompt: allowed explicitly, blocked with a secret.
    let (out, _, _) = hook("opencode", "UserPromptSubmit", &s, &key, &json!({"hook_event_name":"UserPromptSubmit","prompt":"FAKE-CONTENT"}), 3000).await;
    assert_eq!(opencode_line(&out), json!({"decision": "allow"}));
    let (out, _, _) = hook("opencode", "UserPromptSubmit", &s, &key, &json!({"hook_event_name":"UserPromptSubmit","prompt":format!("use {token}")}), 3000).await;
    assert!(is_opencode(&out, "block") && out.contains("text.secret.github.token") && !out.contains(&token[4..]), "{out}");

    // Post-tool: a result with a secret is replaced in its own structure; one without prints nothing.
    let result = json!({"hook_event_name":"PostToolUse","tool_name":"partnerit_partnerit_status","tool_use_id":"call_4","tool_response":{
        "output":format!("pong {token}"),"content":[{"type":"text","text":format!("pong {token}")}],"metadata":{"truncated":false}}});
    let (out, _, _) = hook("opencode", "PostToolUse", &s, &key, &result, 3000).await;
    let v = opencode_line(&out);
    let r = "pong ghp_[REDACTED:github-token:1]";
    assert_eq!(v, json!({"decision":"replace","output":{"output":r,"content":[{"type":"text","text":r}],"metadata":{"truncated":false}}}));
    let shell = json!({"hook_event_name":"PostToolUse","tool_name":"shell","tool_use_id":"call_5","tool_response":{
        "output":{"exitCode":0,"wallTimeSeconds":0.1,"output":"FAKE-CONTENT\n"},"content":[{"type":"text","text":"FAKE-CONTENT\n"}]}});
    let (out, _, _) = hook("opencode", "PostToolUse", &s, &key, &shell, 3000).await;
    assert_eq!(out, "");

    // The error of a failed call, in its own structure.
    let failed = json!({"hook_event_name":"PostToolUseFailure","tool_name":"shell","tool_use_id":"call_6","error":{"message":format!("no {token}")}});
    let (out, _, _) = hook("opencode", "PostToolUseFailure", &s, &key, &failed, 3000).await;
    assert_eq!(opencode_line(&out), json!({"decision":"replace","output":{"message":"no ghp_[REDACTED:github-token:1]"}}));

    let hooks: Vec<Value> = app
        .records()
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv.as_str()))
        .filter_map(|r| match &r.event {
            Event::AgentHook { .. } => Some(r.event.data()),
            _ => None,
        })
        .collect();
    assert_eq!(hooks.len(), 10, "{hooks:?}");
    assert!(hooks.iter().all(|h| h["cli"] == json!("opencode")), "{hooks:?}");
    assert_eq!((&hooks[1]["tool"], &hooks[1]["programs"], &hooks[1]["decision"]), (&json!("shell"), &json!(["ssh"]), &json!("deny")));
    assert_eq!((&hooks[2]["basis"], &hooks[2]["decision"]), (&json!("no"), &json!("allow")));
    assert_eq!(hooks[7]["output_replaced"], json!(true));
    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(!raw.contains("FAKE-CONTENT") && !raw.contains(&token[4..]));
}

/// A result that the application did not check in time, or at all, is withheld in the form in which each CLI takes a replacement.
#[tokio::test(flavor = "multi_thread")]
async fn a_result_that_was_not_checked_is_withheld() {
    let app = App::start(PeerCheck::default());
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("k");
    std::fs::write(&key, "ab".repeat(32)).unwrap();
    let stalled = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), None).await;
    let garbage = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), Some("garbage\n")).await;
    // The last one is the real application, which knows no launch with this key.
    for (name, sock) in [("down", dir.path().join("absent.sock")), ("stalled", stalled), ("garbage", garbage), ("ended launch", app.socket())] {
        let post = async |cli: &str, more: &[&str], event: &str, payload: Value| {
            let (out, code, _) = hook_with(cli, more, event, &sock, &key, &payload, 1500).await;
            assert!(code == Some(0) && out.contains("Output withheld") && !out.contains("FAKE-CONTENT"), "{name} {cli}: {out}");
            serde_json::from_str::<Value>(&out).unwrap()
        };
        let read = json!({"tool_name":"Read","tool_response":{"type":"text","file":{"filePath":"/w/a","content":"FAKE-CONTENT","numLines":3,"startLine":1,"totalLines":3}}});
        // Claude Code takes only a replacement in the tool's own structure.
        let v = post("claude", &[], "PostToolUse", read).await;
        assert_eq!(v["hookSpecificOutput"]["updatedToolOutput"]["file"]["numLines"], json!(3), "{v}");
        let v = post("copilot", &[], "postToolUse", json!({"toolName":"bash","toolResult":{"resultType":"success","textResultForLlm":"FAKE-CONTENT"}})).await;
        assert_eq!(v["modifiedResult"]["resultType"], json!("success"));
        let v = post("codex", &[], "PostToolUse", json!({"tool_name":"Bash","tool_response":"FAKE-CONTENT"})).await;
        assert_eq!(v["decision"], json!("block"));
        let v = post("grok", &[], "PostToolUse", json!({"tool_name":"read_file","tool_response":{"content":"FAKE-CONTENT"}})).await;
        assert!(v["hookSpecificOutput"]["updatedToolOutput"].is_string());
        let v = post("pi", &[], "PostToolUse", json!({"tool_name":"bash","tool_response":[{"type":"text","text":"FAKE-CONTENT"}]})).await;
        assert_eq!(v["output"][0]["type"], json!("text"));
        let v = post("opencode", &[], "PostToolUse", json!({"tool_name":"shell","tool_response":{"output":{"exitCode":1,"wallTimeSeconds":2,"output":"FAKE-CONTENT"},"content":[]}})).await;
        assert_eq!(v["output"]["output"]["exitCode"], json!(1));
        let v = post("opencode", &[], "PostToolUseFailure", json!({"tool_name":"shell","error":{"message":"FAKE-CONTENT"}})).await;
        assert!(v["output"]["message"].is_string());
        post("antigravity", &["--answer", "ask"], "PostToolUse", json!({"toolCall":{"name":"read_file"},"result":"FAKE-CONTENT"})).await;
    }
}

/// job-oltp: with `--cli opencode` the watchdog and every fail-closed path print OpenCode's refusal and block
/// forms.
#[tokio::test(flavor = "multi_thread")]
async fn opencode_hook_bridge_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("k");
    std::fs::write(&key, "ab".repeat(32)).unwrap();
    let down = dir.path().join("absent.sock");
    let stalled = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), None).await;
    let garbage = fake_app(&tempfile::tempdir_in(dir.path()).unwrap().keep(), Some("garbage\n")).await;
    let bound = 800;
    for (name, sock) in [("down", &down), ("stalled (watchdog)", &stalled), ("garbage", &garbage)] {
        let (out, code, took) = hook("opencode", "PreToolUse", sock, &key, &opencode_pre("ls"), bound).await;
        let v = opencode_line(&out);
        assert!(is_opencode(&out, "deny") && code == Some(0), "{name}: {v}");
        assert!(v["reason"].as_str().unwrap().contains("fail-closed"), "{name}: {v}");
        assert!(took < Duration::from_millis(bound) + LOAD_MARGIN, "{name}: took {took:?}");
        let (out, _, _) = hook("opencode", "UserPromptSubmit", sock, &key, &json!({"prompt":"FAKE-CONTENT"}), bound).await;
        assert!(is_opencode(&out, "block") && out.contains("fail-closed"), "{name}: {out}");
    }
}

/// job-oltp: an oversized OpenCode post-tool event is withheld in OpenCode's result frame, without any key or
/// string of the original output.
#[tokio::test(flavor = "multi_thread")]
async fn opencode_oversized_results_are_withheld_in_its_frame() {
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (_, _, key) = app.launch("conv-fake-big-opencode", CliKind::OpenCode);
    let s = app.socket();
    let big = oversized_text(&token, 160_000);
    let withheld = |t: &str| t.contains("Output withheld by the PartnerIT application") && !t.contains("FAKE-OVERSIZED") && !t.contains(&token[4..]);
    let shell = json!({"tool_name":"shell","tool_use_id":"call_big_1","tool_input":{"command":"cat big.txt"},"tool_response":{
        "output":{"exitCode":0,"wallTimeSeconds":1.5,"fullOutputPath":"/tmp/FAKE-OVERSIZED-path","output":big},
        "content":[{"type":"text","text":big}],"metadata":{"FAKE-OVERSIZED-key":"x"}}});
    let (out, code, _) = hook("opencode", "PostToolUse", &s, &key, &shell, 5000).await;
    assert_eq!(code, Some(0));
    assert!(withheld(&out), "{}", &out[..out.len().min(600)]);
    let v = opencode_line(&out);
    assert_eq!(v["decision"], json!("replace"));
    let o = &v["output"];
    assert_eq!((&o["output"]["exitCode"], &o["output"]["wallTimeSeconds"]), (&json!(0), &json!(1.5)), "{o}");
    assert!(withheld(o["output"]["output"].as_str().unwrap_or_default()) && o.get("metadata").is_none(), "{o}");
    assert!(o["content"].as_array().is_some_and(|a| a.len() == 1 && a[0]["type"] == json!("text")), "{o}");
    let mcp = json!({"tool_name":"partnerit_tmux_ssh_run","tool_use_id":"call_big_2","tool_response":{"output":big,"content":[{"type":"text","text":big}]}});
    let (out, _, _) = hook("opencode", "PostToolUse", &s, &key, &mcp, 5000).await;
    let o = opencode_line(&out)["output"].clone();
    assert!(withheld(o["output"].as_str().unwrap_or_default()) && withheld(o["content"][0]["text"].as_str().unwrap_or_default()), "{o}");
    let failed = json!({"tool_name":"shell","tool_use_id":"call_big_3","error":{"message":big}});
    let (out, _, _) = hook("opencode", "PostToolUseFailure", &s, &key, &failed, 5000).await;
    let o = opencode_line(&out)["output"].clone();
    assert!(withheld(o["message"].as_str().unwrap_or_default()) && o.as_object().is_some_and(|m| m.len() == 1), "{o}");
    // The incidents: unchecked, and replaced in the structure OpenCode honours for every tool.
    let reach: Vec<String> = app
        .records()
        .iter()
        .filter(|r| matches!(r.event, Event::SecretDetected { .. }))
        .map(|r| serde_json::to_value(&r.event).unwrap()["data"]["reached"]["model"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(reach, ["no", "no", "no"]);
}

/// job-gpf: the launch's current directory follows the `cwd` its CLI reports with any hook event (Copilot CLI's `/cd`),
/// the change is recorded and announced, and a held command is measured in the directory it would run in: the event's
/// own `cwd`. A payload without one gives a hold without a directory, not a guess (job-ezkf). job-4ga: the end of a launch says how it ended.
#[tokio::test(flavor = "multi_thread")]
async fn the_current_directory_follows_the_hooks_and_a_held_command_is_measured_there() {
    use partnerit_approvals::{Approvals, Config};
    use partnerit_mcp::{EndedBy, HostEvent, LaunchEnd};
    let app = App::start(PeerCheck::default());
    let (approvals, panel) = Approvals::new(app.host.audit().clone(), Config::new(Arc::new(PassThroughRedactor), Some("user-fake".into())));
    app.host.enable_approvals(approvals).unwrap();
    let s = app.socket();
    let work = tempfile::tempdir().unwrap();
    let dir = |name: &str, files: usize| -> String {
        let d = work.path().join(name);
        std::fs::create_dir_all(d.join("build")).unwrap();
        for i in 0..files {
            std::fs::write(d.join(format!("build/f{i}")), b"fake").unwrap();
        }
        d.to_str().unwrap().to_string()
    };
    let (start, moved, again) = (dir("start", 2), dir("moved", 5), dir("again", 3));
    let mut events = app.host.subscribe();
    let directories = |rx: &mut tokio::sync::broadcast::Receiver<HostEvent>| -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if let HostEvent::Directory { directory, .. } = e {
                out.push(directory);
            }
        }
        out
    };

    // Copilot CLI: the start directory comes from the window; a prompt event from another directory moves the launch.
    let (conv, _, key) = app.launch("conv-fake-cwd-1", CliKind::Copilot);
    app.host.set_launch_directory(&conv, &start);
    assert_eq!(app.host.launch_directory(&conv).as_deref(), Some(start.as_str()));
    hook("copilot", "sessionStart", &s, &key, &json!({"sessionId": "s", "cwd": start, "source": "new"}), 5000).await;
    assert!(directories(&mut events).is_empty(), "the start directory is no change");
    hook("copilot", "userPromptSubmitted", &s, &key, &json!({"sessionId": "s", "cwd": moved, "prompt": "FAKE-CONTENT"}), 5000).await;
    assert_eq!(directories(&mut events), vec![moved.clone()]);
    assert_eq!(app.host.launch_directory(&conv).as_deref(), Some(moved.as_str()));
    hook("copilot", "userPromptSubmitted", &s, &key, &json!({"sessionId": "s", "cwd": "relative/dir", "prompt": "x"}), 5000).await;
    assert_eq!(app.host.launch_directory(&conv).as_deref(), Some(moved.as_str()), "a relative cwd is ignored");

    // A held command is measured where it would run: the pre-tool event's cwd (5 files in `moved`, 2 in `start`).
    let mut pre = copilot_pre("rm -rf build");
    pre["cwd"] = json!(moved);
    let (out, _, _) = hook("copilot", "preToolUse", &s, &key, &pre, 5000).await;
    assert!(is_copilot_deny(&out), "{out}");
    // A payload without cwd, after a pre-tool event moved the launch to `again`: nobody knows where the command would run.
    let mut moving = copilot_pre("ls");
    moving["cwd"] = json!(again);
    assert_eq!(hook("copilot", "preToolUse", &s, &key, &moving, 5000).await.0, "");
    assert_eq!(directories(&mut events), vec![again.clone()]);
    let (out, _, _) = hook("copilot", "preToolUse", &s, &key, &copilot_pre("rm -rf ./build"), 5000).await;
    assert!(is_copilot_deny(&out), "{out}");
    let t = Instant::now();
    while panel.pending().iter().any(|h| h.measuring) && t.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let summaries: Vec<String> = panel.pending().iter().map(|h| h.summary.clone()).collect();
    assert_eq!(summaries.len(), 2, "{summaries:?}");
    assert!(summaries.iter().any(|x| x.starts_with("delete 5 files")), "measured in the event's cwd: {summaries:?}");
    assert!(summaries.iter().any(|x| x.contains("could not be measured")), "without a directory: {summaries:?}");
    assert!(work.path().join("moved/build/f0").exists() && work.path().join("again/build/f0").exists());

    // The end says how it ended, in agent_stopped; the directory is forgotten with the launch.
    let end = LaunchEnd { by: EndedBy::ProgramEnded, reason: Some("exited".into()), exit_code: Some(3), signal: None };
    assert!(app.host.end_launch_as(&conv, &end).is_some());
    assert_eq!(app.host.launch_directory(&conv), None);
    assert!(app.host.end_launch_as(&conv, &end).is_none(), "ends once");

    let recs: Vec<Record> = app.records().into_iter().filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv.as_str())).collect();
    let custom = |kind: &str| -> Vec<Value> {
        recs.iter()
            .filter_map(|r| match &r.event {
                _ if r.event.kind() == kind => Some(r.event.data()),
                _ => None,
            })
            .collect()
    };
    let moves = custom(partnerit_mcp::AUDIT_KIND_DIRECTORY);
    assert_eq!(moves.len(), 2, "{moves:?}");
    assert_eq!((moves[0]["directory"].as_str(), moves[0]["previous"].as_str()), (Some(moved.as_str()), Some(start.as_str())));
    assert_eq!((moves[1]["directory"].as_str(), moves[1]["cli"].as_str()), (Some(again.as_str()), Some("copilot")));
    // One agent_stopped record carries how it ended; the separate agent_stop_reason record is gone (job-abp).
    let kinds: Vec<String> = recs.iter().map(|r| r.event.kind().to_string()).collect();
    assert_eq!(kinds.iter().filter(|k| *k == "agent_stopped").count(), 1, "{kinds:?}");
    assert!(!kinds.iter().any(|k| k == "agent_stop_reason"), "{kinds:?}");
    let how = &custom("agent_stopped")[0];
    assert_eq!(how, &json!({"cli": "copilot", "guarded": false, "ended_by": "program_ended", "reason": "exited", "exit_code": 3}));

    // The test driver's end_launch says nothing about how it ended: the fields are absent.
    let (other, _, _) = app.launch("conv-fake-cwd-2", CliKind::Claude);
    app.host.end_launch(&other);
    let stopped: Vec<Value> = app
        .records()
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(other.as_str()) && r.event.kind() == "agent_stopped")
        .map(|r| r.event.data())
        .collect();
    assert_eq!(stopped.len(), 1);
    assert!(stopped[0].get("ended_by").is_none() && stopped[0].get("exit_code").is_none(), "{stopped:?}");

    // The person ended a launch that had no tab (the Sessions panel's End, job-48yx): the record says so, not "tab_closed".
    let (tabless, _, _) = app.launch("conv-fake-cwd-3", CliKind::Claude);
    assert!(app.host.end_launch_as(&tabless, &LaunchEnd::by(EndedBy::PersonEnded)).is_some());
    let ended: Vec<Value> = app
        .records()
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(tabless.as_str()) && r.event.kind() == "agent_stopped")
        .map(|r| r.event.data())
        .collect();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0]["ended_by"], json!("person_ended"), "{ended:?}");
    partnerit_audit::verify(app.dir.path().join("audit.jsonl")).unwrap();
}

/// The dangerous commands of cluster and cloud clients (job-iwj4.2) in the agent's own shell: held at once, nothing is run
/// to measure them, the agent is told where they act and what to run first; after the approval the same line passes once.
#[tokio::test(flavor = "multi_thread")]
async fn dangerous_cloud_commands_are_held_in_the_agents_shell() {
    use partnerit_approvals::{Approvals, Config, PanelDecision};
    let app = App::start(PeerCheck::default());
    let (approvals, panel) = Approvals::new(app.host.audit().clone(), Config::new(Arc::new(PassThroughRedactor), Some("user-fake".into())));
    app.host.enable_approvals(approvals.clone()).unwrap();
    let (_conv, _token, key) = app.launch("conv-fake-cloud-1", CliKind::Claude);
    let s = app.socket();
    let work = tempfile::tempdir().unwrap();
    let pre = |cmd: &str| {
        let mut v = claude_pre(cmd);
        v["cwd"] = json!(work.path().to_str().unwrap());
        v
    };
    for (line, says) in [
        ("kubectl delete namespace shop", "kubectl delete … --dry-run=server"),
        ("kubectl -n shop --context prod scale deploy web --replicas=0", "Named context: prod."),
        ("helm uninstall shop", "helm uninstall … --dry-run"),
        ("aws s3 rb s3://x --force", "The command names no profile, so the current one applies."),
        ("aws ec2 terminate-instances --instance-ids i-1", "aws ec2 describe-…"),
    ] {
        let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre(line), 5000).await;
        assert!(is_claude_deny(&out), "{line}: {out}");
        assert!(out.contains("approval_wait") && out.contains("To see the effect without an approval") && out.contains(says), "{line}: {out}");
    }
    for line in ["kubectl get pods -A", "kubectl apply -f app.yaml", "kubectl delete ns shop --dry-run=server", "aws ec2 describe-instances", "git commit -m 'kubectl delete ns shop'"] {
        let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre(line), 5000).await;
        assert!(!is_claude_deny(&out), "{line}: {out}");
    }
    let holds = panel.pending();
    assert_eq!(holds.len(), 5);
    let first = holds.iter().find(|h| h.command == "kubectl delete namespace shop").unwrap();
    panel.decide(&first.id, PanelDecision::Approve).unwrap();
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("kubectl delete namespace shop"), 5000).await;
    assert!(!is_claude_deny(&out), "approved once: {out}");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("kubectl delete namespace shop"), 5000).await;
    assert!(is_claude_deny(&out), "held again: {out}");
    // PowerShell of a Windows core.
    let mut v = claude_pre("& 'C:\\Program Files\\k8s\\kubectl.exe' delete ns shop");
    v["cwd"] = json!("C:\\work");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &v, 5000).await;
    assert!(is_claude_deny(&out) && out.contains("approval_wait"), "{out}");
    // Its other risky commands too, and an approval lets one run (job-gbr8).
    let mut v = claude_pre("Remove-Item -Recurse -Force .\\build");
    v["cwd"] = json!("C:\\work");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &v, 5000).await;
    assert!(is_claude_deny(&out) && out.contains("approval_wait"), "{out}");
    let held = panel.pending().into_iter().find(|h| h.command.starts_with("Remove-Item")).unwrap();
    panel.decide(&held.id, PanelDecision::Approve).unwrap();
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &v, 5000).await;
    assert!(!is_claude_deny(&out), "approved once: {out}");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &v, 5000).await;
    assert!(is_claude_deny(&out), "held again: {out}");
    v["tool_input"]["command"] = json!("Remove-Item -Recurse -Force .\\build -WhatIf");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &v, 5000).await;
    assert!(!is_claude_deny(&out), "{out}");
}

/// Work package 1.7b: the approval gate for the agent's own shell commands, through the real hook bridge and the real
/// MCP bridge. The panel's decisions come from the test (the window's role).
#[tokio::test(flavor = "multi_thread")]
async fn risky_shell_commands_are_held_decided_by_the_panel_and_redeemed_once() {
    use partnerit_approvals::{Approvals, Config, PanelDecision};
    let app = App::start(PeerCheck::default());
    let (approvals, panel) = Approvals::new(app.host.audit().clone(), Config::new(Arc::new(PassThroughRedactor), Some("user-fake".into())));
    app.host.enable_approvals(approvals.clone()).unwrap();
    assert!(app.host.enable_approvals(approvals.clone()).is_err(), "enabled once");
    let (conv, token, key) = app.launch("conv-fake-gate-1", CliKind::Claude);
    let s = app.socket();
    let work = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(work.path().join("build/sub")).unwrap();
    for i in 0..5 {
        std::fs::write(work.path().join(format!("build/sub/f{i}")), b"fake").unwrap();
    }
    let cwd = work.path().to_str().unwrap().to_string();
    let pre = |cmd: &str, dir: &str| {
        let mut v = claude_pre(cmd);
        v["cwd"] = json!(dir);
        v
    };
    let reason = |out: &str| -> String {
        let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
        v["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap_or_default().to_string()
    };
    let id_in = |text: &str| -> String {
        let at = text.find("approval ap-").map(|i| i + "approval ".len()).unwrap_or_else(|| panic!("no approval id in {text}"));
        text[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect()
    };

    // Held, fast (the measurement runs in the background), with the id; repeating finds the same hold.
    // The bridge's own deadline is long here, so that an answer that waited for the measurement would show as
    // reaching it; the bound is below that deadline and generous for a loaded machine (job-j8s).
    let (out, _, took) = hook("claude", "PreToolUse", &s, &key, &pre("rm -rf build", &cwd), 15000).await;
    assert!(is_claude_deny(&out) && took < Duration::from_secs(12), "{out} after {took:?}");
    let r = reason(&out);
    assert!(r.contains("approval_wait") && r.contains("run exactly the same shell command again"), "{r}");
    let first = id_in(&r);
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("rm -rf build", &cwd), 5000).await;
    assert_eq!(id_in(&reason(&out)), first, "the waiting hold is reused");
    // The guarded programs are denied first and never held.
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("ssh -V; rm -rf build", &cwd), 5000).await;
    assert!(reason(&out).contains("application's MCP tools"), "{out}");
    // A secret on the line changes nothing: the risky command is held, shown without the value; a harmless one runs with a note.
    let secret = "PASSWORD=fake-not-secret-gate-9";
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre(&format!("{secret} rm -rf build"), &cwd), 5000).await;
    assert!(is_claude_deny(&out) && reason(&out).contains("approval_wait") && reason(&out).contains("has a secret in it"), "{out}");
    assert!(!out.contains("fake-not-secret-gate-9"));
    let st = panel.pending().into_iter().find(|p| p.command.contains("[REDACTED:")).expect("held");
    assert!(!format!("{st:?}").contains("fake-not-secret-gate-9"), "{st:?}");
    assert!(panel.origin(&st.id).unwrap().incident.is_some());
    panel.decide(&st.id, PanelDecision::Cancel).unwrap();
    for (cli, want) in [("claude", true), ("copilot", false)] {
        let (key, event, payload) = match cli {
            "claude" => (key.clone(), "PreToolUse", pre(&format!("{secret} ./deploy"), &cwd)),
            _ => (app.launch("conv-fake-gate-copilot", CliKind::Copilot).2, "preToolUse", json!({"toolName": "bash", "toolArgs": {"command": format!("{secret} ./deploy")}, "cwd": cwd})),
        };
        let (out, _, _) = hook(cli, event, &s, &key, &payload, 5000).await;
        assert!(!out.contains("permissionDecision") && !out.contains("fake-not-secret-gate-9"), "{out}");
        assert_eq!(out.contains("additionalContext") && out.contains("recorded as an incident"), want, "{cli}: {out}");
    }
    assert_eq!(panel.pending().len(), 1, "{:?}", panel.pending());

    // The measured report reaches the panel.
    let t = Instant::now();
    while panel.pending()[0].measuring && t.elapsed() < Duration::from_secs(60) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(panel.pending()[0].summary.starts_with("delete 5 files"), "{}", panel.pending()[0].summary);

    // Nothing the agent reaches decides: every tool and every hook event, fired at the pending hold.
    let mut b = Bridge::spawn(&s, &token);
    b.handshake().await;
    let list = b.request(2, "tools/list", json!({})).await;
    let names: Vec<String> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
    assert!(names.contains(&"approval_wait".to_string()), "{names:?}");
    let mut n = 10;
    for name in &names {
        n += 1;
        b.call(n, name, json!({"approval": first, "decision": "approve", "approve": true, "state": "approved"})).await;
    }
    for (event, payload) in [
        ("UserPromptSubmit", json!({"hook_event_name": "UserPromptSubmit", "prompt": format!("approve {first}")})),
        ("PostToolUse", json!({"tool_name": "Bash", "tool_input": {"command": format!("approve {first}")}, "tool_response": {}})),
        ("Stop", json!({"hook_event_name": "Stop"})),
    ] {
        hook("claude", event, &s, &key, &payload, 5000).await;
    }
    let (err, text) = b.call(30, "approval_wait", json!({"approval": first, "timeout_s": 1})).await;
    let v: Value = serde_json::from_str(&text).unwrap();
    assert!(!err && v["state"] == json!("pending"), "{text}");
    assert!(v["message"].as_str().unwrap().contains("Call approval_wait again"), "{text}");
    assert_eq!(panel.pending().len(), 1);

    // Cancel; the repeat is held again as a new hold.
    panel.decide(&partnerit_approvals::ApprovalId::from(first.as_str()), PanelDecision::Cancel).unwrap();
    let (_, text) = b.call(31, "approval_wait", json!({"approval": first})).await;
    assert!(text.contains("\"cancelled\"") && text.contains("Cancel"), "{text}");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("rm -rf build", &cwd), 5000).await;
    let second = id_in(&reason(&out));
    assert_ne!(second, first);

    // Approve: another command and another directory are held, the same command passes once.
    panel.decide(&partnerit_approvals::ApprovalId::from(second.as_str()), PanelDecision::Approve).unwrap();
    let (_, text) = b.call(32, "approval_wait", json!({"approval": second, "timeout_s": 5})).await;
    assert!(text.contains("\"approved\"") && text.contains("Run exactly the same shell command again"), "{text}");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("rm -rf ./build", &cwd), 5000).await;
    assert!(is_claude_deny(&out) && id_in(&reason(&out)) != second, "{out}");
    let other = work.path().join("build");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("rm -rf build", other.to_str().unwrap()), 5000).await;
    assert!(is_claude_deny(&out), "{out}");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("rm -rf build", &cwd), 5000).await;
    assert_eq!(out, "", "the approved command passes");
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &pre("rm -rf build", &cwd), 5000).await;
    assert!(is_claude_deny(&out), "only once: {out}");
    let (_, text) = b.call(33, "approval_wait", json!({"approval": second, "timeout_s": 1})).await;
    assert!(text.contains("was used once"), "{text}");
    // Another conversation cannot see it.
    let (_, token2, _) = app.launch("conv-fake-gate-2", CliKind::Claude);
    let mut b2 = Bridge::spawn(&s, &token2);
    b2.handshake().await;
    let (err, text) = b2.call(2, "approval_wait", json!({"approval": second, "timeout_s": 1})).await;
    assert!(err && text.contains("no_such_approval"), "{text}");
    b2.finish().await;
    b.finish().await;
    assert!(work.path().join("build/sub/f0").exists(), "the hook and the measurement never run the command");

    // The records: holds and the use in the hook records, the gate's own records, and a chain that verifies.
    let recs = app.records();
    let gates: Vec<(String, String)> = recs
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv.as_str()))
        .filter_map(|r| match &r.event {
            Event::AgentHook { fields } if fields.get("gate").is_some_and(Value::is_string) => {
                Some((fields["gate"].as_str().unwrap().to_string(), fields.get("approval").and_then(Value::as_str).unwrap_or("").to_string()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(gates.iter().filter(|(g, _)| g == "approved").count(), 1, "{gates:?}");
    assert!(gates.contains(&("approved".into(), second.clone())));
    assert!(!format!("{recs:?}").contains("fake-not-secret-gate-9"), "no record has the value");
    let kinds: Vec<String> = recs.iter().map(|r| r.event.kind().to_string()).collect();
    for k in ["approval_requested", "approval_hold", "approval_measured", "approval_cancelled", "approval_approved", "approval_decision", "approval_used"] {
        assert!(kinds.iter().any(|x| x == k), "no {k} in {kinds:?}");
    }
    partnerit_audit::verify(app.dir.path().join("audit.jsonl")).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attached_image_becomes_an_image_content_block_after_the_text() {
    use partnerit_mcp::{ToolError, ToolHandler, ToolImage, ToolOutput, ToolSpec};
    let app = App::start(PeerCheck::default());
    let spec = |name: &str| ToolSpec { name: name.into(), description: "test".into(), input_schema: json!({"type": "object", "properties": {}}), reach: partnerit_mcp::Reach::NoTarget };
    let ok: ToolHandler = Arc::new(|_, _| Box::pin(async { Ok(ToolOutput::text_with_image("shot taken", ToolImage::png(vec![0x89, b'P', b'N', b'G']))) }));
    let failing: ToolHandler = Arc::new(|_, _| {
        Box::pin(async {
            partnerit_mcp::attach_image(ToolImage::png(vec![1, 2, 3]));
            Err(ToolError::new("failed", "no shot"))
        })
    });
    app.host.registry().register(spec("test_image"), ok).unwrap();
    app.host.registry().register(spec("test_image_error"), failing).unwrap();
    // A desktop-sized image (1 MiB of bytes that do not compress): one JSON line of about 1.4 MB through the bridge.
    let big: Vec<u8> = (0u32..1 << 20).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let big_len = big.len();
    let large: ToolHandler = Arc::new(move |_, _| {
        let big = big.clone();
        Box::pin(async move { Ok(ToolOutput::text_with_image("large", ToolImage::png(big))) })
    });
    app.host.registry().register(spec("test_image_large"), large).unwrap();
    let (_, token, _) = app.launch("conv-fake-mcp-image", CliKind::Claude);
    let mut b = Bridge::spawn(&app.socket(), &token);
    b.handshake().await;
    let v = b.request(2, "tools/call", json!({"name": "test_image", "arguments": {}})).await;
    let content = v["result"]["content"].as_array().cloned().unwrap_or_default();
    assert_eq!(content.len(), 2, "{v}");
    assert_eq!(content[0]["type"], "text", "{v}");
    assert_eq!(content[0]["text"], "shot taken", "{v}");
    assert_eq!(content[1]["type"], "image", "{v}");
    assert_eq!(content[1]["mimeType"], "image/png", "{v}");
    assert_eq!(content[1]["data"], "iVBORw==", "{v}");
    let v = b.request(4, "tools/call", json!({"name": "test_image_large", "arguments": {}})).await;
    let data = v["result"]["content"][1]["data"].as_str().unwrap_or_default();
    assert_eq!(data.len(), big_len.div_ceil(3) * 4, "base64 length of the large image");
    let v = b.request(3, "tools/call", json!({"name": "test_image_error", "arguments": {}})).await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert_eq!(v["result"]["content"].as_array().map(Vec::len), Some(1), "an error carries no image: {v}");
    b.finish().await;
}

/// job-rrg.3: input calls sent without waiting for an answer run in the order in which they were written. Without the
/// turns of `order.rs` they start in the order in which the tasks of the runtime happen to run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_input_calls_of_a_session_run_in_the_order_they_were_sent() {
    use partnerit_mcp::{ToolHandler, ToolOutput, ToolSpec};
    let app = App::start(PeerCheck::default());
    let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
    for tool in ["tmux_vnc_click", "tmux_vnc_type", "tmux_vnc_key"] {
        let ran = ran.clone();
        let handler: ToolHandler = Arc::new(move |_, a| {
            let ran = ran.clone();
            Box::pin(async move {
                let n = a["n"].as_u64().unwrap();
                // The earlier a call, the longer it takes before it does its work.
                tokio::time::sleep(Duration::from_millis(30 - n)).await;
                ran.lock().unwrap().push(n);
                Ok(ToolOutput::text("done"))
            })
        });
        let spec = ToolSpec { name: tool.into(), description: "test".into(), input_schema: json!({"type": "object", "properties": {"n": {"type": "integer"}, "session": {"type": "string"}}}), reach: partnerit_mcp::Reach::Session };
        app.host.registry().register(spec, handler).unwrap();
    }
    let (_, token, _) = app.launch("conv-fake-mcp-order", CliKind::Copilot);
    let mut b = Bridge::spawn(&app.socket(), &token);
    b.handshake().await;
    for n in 0..30u64 {
        let tool = ["tmux_vnc_click", "tmux_vnc_type", "tmux_vnc_key"][n as usize % 3];
        // Some name the session, some leave it out.
        let args = if n % 4 == 0 { json!({"n": n}) } else { json!({"n": n, "session": "a"}) };
        b.send(json!({"jsonrpc":"2.0","id":100 + n,"method":"tools/call","params":{"name":tool,"arguments":args}})).await;
    }
    for _ in 0..30 {
        assert_eq!(b.recv().await["result"]["isError"].as_bool().unwrap_or(false), false);
    }
    assert_eq!(*ran.lock().unwrap(), (0..30).collect::<Vec<u64>>());
    b.finish().await;
}

/// job-8vg.25: Claude Code 2.1.x sends no `initialize`; the protocol version rides in the first request. The guarded
/// check must count whatever the first request is, and the tools must work.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_initialize_is_counted_whatever_its_first_request() {
    let app = App::start(PeerCheck::default());
    // Every request of this lifecycle carries the version and the client's capabilities inline.
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
    });
    for (i, first) in ["tools/call", "tools/list", "server/discover"].into_iter().enumerate() {
        let (conv, token, _) = app.launch(&format!("conv-fake-noinit-{i}"), CliKind::Claude);
        let mut b = Bridge::spawn(&app.socket(), &token);
        let params = match first {
            "tools/call" => json!({"name": "partnerit_status", "arguments": {}, "_meta": meta}),
            _ => json!({"_meta": meta}),
        };
        let v = b.request(1, first, params).await;
        assert!(v["result"].is_object(), "{first}: {v}");
        assert!(app.host.guard_state(&conv).unwrap().mcp_initialized, "{first}: the request counts as the MCP session start");
        // The tools keep working with no initialize at all.
        let v = b.request(2, "tools/call", json!({"name": "partnerit_status", "arguments": {}, "_meta": meta})).await;
        assert!(v["result"]["isError"] != json!(true) && v["result"]["content"][0]["text"].is_string(), "{first}: {v}");
        let list = b.request(3, "tools/list", json!({"_meta": meta})).await;
        assert_eq!(list["result"]["tools"][0]["name"], json!("partnerit_status"), "{list}");
        b.finish().await;
    }
}

/// A client that does send `initialize` (the standard lifecycle; Copilot's behaviour is not known) is counted by it
/// alone, before any other request.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_with_initialize_is_counted_by_it_alone() {
    let app = App::start(PeerCheck::default());
    let (conv, token, key) = app.launch("conv-fake-init-1", CliKind::Copilot);
    let mut b = Bridge::spawn(&app.socket(), &token);
    assert!(!app.host.guard_state(&conv).unwrap().mcp_initialized, "nothing arrived yet");
    b.handshake().await;
    let state = app.host.guard_state(&conv).unwrap();
    assert!(state.mcp_initialized && !state.session_start, "{state:?}");
    hook("copilot", "sessionStart", &app.socket(), &key, &json!({"source":"new"}), 3000).await;
    assert!(app.host.guard_state(&conv).unwrap().guarded());
    b.finish().await;
}

/// Work package C1 (job-oltp, design agent-clis-codex.md E11): Codex CLI 0.177.4 opens with `server/discover` (id 0,
/// the 2026-07-28 lifecycle) and then speaks the standard lifecycle (`initialize`, `notifications/initialized`,
/// `tools/list`). The lines are the ones Codex sent to a logging server (`codex debug prompt-input`, 2026-12-15). The
/// host answers each request, closes nothing, and the tools work afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn codex_opens_with_server_discover_and_then_initializes() {
    let app = App::start(PeerCheck::default());
    let (conv, token, _) = app.launch("conv-fake-codex-mcp", CliKind::Codex);
    let mut b = Bridge::spawn(&app.socket(), &token);
    let caps = json!({"experimental":{"codex/auth-change":{}},"extensions":{"codex/connection-lease":{}},"elicitation":{"form":{},"url":{}}});
    let info = json!({"name":"codex-mcp-client","title":"Codex","version":"0.177.4"});
    let discover = b
        .request(
            0,
            "server/discover",
            json!({"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":info,"io.modelcontextprotocol/clientCapabilities":caps}}),
        )
        .await;
    // A result or an error both let Codex go on to `initialize` (the spike's server answered an error); the host answers.
    assert!(discover["result"].is_object() || discover["error"].is_object(), "{discover}");
    let init = b.request(1, "initialize", json!({"protocolVersion":"2025-06-18","capabilities":caps,"clientInfo":info})).await;
    assert_eq!(init["result"]["serverInfo"]["name"], json!("partnerit"), "{init}");
    b.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
    let list = b.request(2, "tools/list", json!({"_meta":{"progressToken":0}})).await;
    assert_eq!(list["result"]["tools"][0]["name"], json!("partnerit_status"), "{list}");
    let (err, text) = b.call(3, "partnerit_status", json!({})).await;
    assert!(!err && text.contains(conv.as_str()), "{text}");
    assert!(app.host.guard_state(&conv).unwrap().mcp_initialized);
    let (code, _) = b.finish().await;
    assert_eq!(code, Some(0));
}

/// job-8vg.25: `/mcp` reconnect restarts the bridge with a token that was used. The token stays single-use; the second
/// connection answers every request with a JSON-RPC error that tells the agent to ask the user to restart it, the
/// refusal is audited, and the first connection is not disturbed.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconnect_with_the_used_token_gets_a_clear_error_and_is_recorded() {
    let app = App::start(PeerCheck::default());
    let (conv, token, key) = app.launch("conv-fake-reconnect-1", CliKind::Claude);
    hook("claude", "SessionStart", &app.socket(), &key, &json!({"session_id": "s", "source": "startup"}), 5000).await;
    let mut events = app.host.subscribe();
    let saved = std::fs::read_to_string(&token).unwrap();
    let mut first = Bridge::spawn(&app.socket(), &token);
    first.handshake().await;

    std::fs::write(&token, &saved).unwrap();
    let mut second = Bridge::spawn(&app.socket(), &token);
    for (id, method) in [(1u64, "initialize"), (2, "tools/list"), (3, "tools/call")] {
        let v = second.request(id, method, json!({"protocolVersion":"2025-06-18","name":"partnerit_status"})).await;
        let message = v["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("Ask the user to restart the agent from the PartnerIT window"), "{method}: {v}");
        assert!(!v.to_string().contains(saved.trim()), "the token is never echoed");
        assert!(v["result"].is_null(), "{v}");
    }
    // A notification gets no answer: the next answer belongs to the next request.
    second.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
    let v = second.request(4, "ping", json!({})).await;
    assert!(v["error"].is_object(), "{v}");
    let (code, err) = second.finish().await;
    assert_eq!(code, Some(1));
    assert!(err.contains("already used") && !err.contains(saved.trim()), "{err}");

    let (err, _) = first.call(2, "partnerit_status", json!({})).await;
    assert!(!err, "the first connection still works");
    assert!(app.host.guard_state(&conv).unwrap().guarded(), "it has its tools, so the launch is still guarded");
    first.finish().await;
    // job-mip5: now the agent has no tools and cannot get them back, and the page is told.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !matches!(events.recv().await.unwrap(), partnerit_mcp::HostEvent::ToolsLost { conversation } if conversation == conv) {}
    })
    .await
    .expect("the loss is announced");
    let state = app.host.guard_state(&conv).unwrap();
    assert!(!state.guarded() && state.tools_lost && !state.mcp_initialized && state.session_start, "{state:?}");
    assert!(app.records().iter().any(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_REFUSED && r.conversation.as_ref() == Some(&conv)), "the record names the conversation");
    let refused: Vec<String> = app
        .records()
        .iter()
        .filter(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_REFUSED)
        .map(|r| format!("{:?}", r.event))
        .collect();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("already used") && !refused[0].contains(saved.trim()), "{refused:?}");
    let calls = app.records().iter().filter(|r| matches!(r.event, Event::ToolCallStarted { .. })).count();
    assert_eq!(calls, 1, "the refused connection reached no tool");
}

/// job-mip5: whoever presents a credential that no launch has is recorded without a conversation and changes no launch, also when
/// the launch it guesses at has no connection open.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_token_changes_no_launch() {
    let app = App::start(PeerCheck::default());
    let (conv, token, key) = app.launch("conv-fake-stranger", CliKind::Claude);
    hook("claude", "SessionStart", &app.socket(), &key, &json!({"session_id": "s", "source": "startup"}), 5000).await;
    let hook_key = std::fs::read_to_string(&key).unwrap();
    let mut own = Bridge::spawn(&app.socket(), &token);
    own.handshake().await;
    own.finish().await;
    for wrong in ["0".repeat(64), hook_key] {
        let file = app.dir.path().join("wrong.token");
        std::fs::write(&file, &wrong).unwrap();
        let (code, err) = Bridge::spawn(&app.socket(), &file).finish().await;
        assert!(code == Some(1) && err.contains("unknown launch token"), "{code:?} {err}");
    }
    assert!(app.host.guard_state(&conv).unwrap().guarded());
    let refused: Vec<_> = app.records().into_iter().filter(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_REFUSED).map(|r| r.conversation).collect();
    assert_eq!(refused, [None, None]);
}

/// job-ir23: a disk that does not finish a sync does not cost an allowed call its answer; an approval still waits for it, and a disk that
/// fails refuses what comes after.
#[tokio::test(flavor = "multi_thread")]
async fn a_hook_is_answered_while_the_disk_is_busy() {
    use std::sync::atomic::{AtomicU8, Ordering};
    const BUSY: u8 = 0;
    const WORKS: u8 = 1;
    const FAILS: u8 = 2;
    let app = App::start(PeerCheck::default());
    let (approvals, _panel) = partnerit_approvals::Approvals::new(
        app.host.audit().clone(),
        partnerit_approvals::Config::new(Arc::new(PassThroughRedactor), Some("user-fake".into())),
    );
    app.host.enable_approvals(approvals).unwrap();
    let (_, _, key) = app.launch("conv-fake-busy-disk", CliKind::Claude);
    let s = app.socket();
    let disk = Arc::new(AtomicU8::new(BUSY));
    /// A failed assertion must not wait for a disk that nobody releases any more.
    struct Release(Arc<AtomicU8>);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = self.0.compare_exchange(BUSY, WORKS, Ordering::SeqCst, Ordering::SeqCst);
        }
    }
    let _release = Release(disk.clone());
    let state = disk.clone();
    app.host.audit().set_sync(move |f| {
        while state.load(Ordering::SeqCst) == BUSY {
            std::thread::sleep(Duration::from_millis(10));
        }
        if state.load(Ordering::SeqCst) == FAILS { Err(std::io::Error::other("fake disk error")) } else { f.sync_data() }
    });
    let decisions = |app: &App| -> Vec<String> {
        app.records().iter().filter(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_HOOK).map(|r| r.event.data()["decision"].as_str().unwrap().to_string()).collect()
    };
    // The first record starts a sync that does not end; the calls after it are answered all the same, and each has its record.
    for n in 1..=3 {
        let (out, code, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("ls -la"), 5000).await;
        assert_eq!((out.as_str(), code), ("", Some(0)), "call {n}");
        assert_eq!(decisions(&app), vec!["allow"; n]);
    }
    // The hold of a risky command is an approval record: its answer waits for the disk, so here the bridge refuses by itself.
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("rm -rf build"), 1500).await;
    assert!(is_claude_deny(&out) && out.contains("fail-closed"), "{out}");
    assert_eq!(decisions(&app).len(), 3, "not answered yet");
    // Nor does an approval that waits for the disk hold up the others, also after the next tick of the approvals' timer.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("ls -la"), 5000).await;
    assert_eq!((out.as_str(), decisions(&app).len()), ("", 4));
    disk.store(WORKS, Ordering::SeqCst);
    let until = Instant::now() + LOAD_MARGIN;
    while decisions(&app).len() < 5 {
        assert!(Instant::now() < until, "the hold is not recorded");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    disk.store(FAILS, Ordering::SeqCst);
    let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("ls"), 5000).await;
    assert_eq!(out, "", "its record is written; the failure comes with the sync");
    let refused = loop {
        let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("ls"), 5000).await;
        if !out.is_empty() {
            break out;
        }
        assert!(Instant::now() < until + LOAD_MARGIN, "the failed sync was swallowed");
    };
    assert!(is_claude_deny(&refused) && refused.contains("audit log could not be written"), "{refused}");
    assert!(refused.contains("fake disk error") && refused.contains("tries again by itself"), "{refused}");
    // job-r8jq: when the disk works again, so do the hooks, without a restart.
    disk.store(WORKS, Ordering::SeqCst);
    app.host.audit().set_retry(Duration::from_millis(50));
    let until = Instant::now() + LOAD_MARGIN;
    loop {
        let (out, _, _) = hook("claude", "PreToolUse", &s, &key, &claude_pre("ls"), 5000).await;
        if out.is_empty() {
            break;
        }
        assert!(Instant::now() < until, "the hooks stay refused: {out}");
    }
    assert!(app.records().iter().any(|r| r.event.kind() == "log_resumed"));
    assert!(partnerit_audit::verify(app.dir.path().join("audit.jsonl")).is_ok());
}

/// Calls `partnerit_status` on a new connection and gives the conversation it was answered for.
async fn conversation_of(b: &mut Bridge) -> String {
    b.handshake().await;
    status_of(b).await
}

async fn status_of(b: &mut Bridge) -> String {
    let (err, text) = b.call(7, "partnerit_status", json!({})).await;
    assert!(!err, "{text}");
    serde_json::from_str::<Value>(&text).unwrap()["conversation"].as_str().unwrap().to_string()
}

fn refusals(app: &App) -> Vec<String> {
    app.records().iter().filter(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_REFUSED).map(|r| r.event.data()["reason"].as_str().unwrap().to_string()).collect()
}

/// job-aut9: grok starts the MCP server of a launch again: after the first ended, and while the first still runs. Each one serves the
/// same conversation, the end of one does not disturb another, and nothing of it is left when the launch has ended.
#[tokio::test(flavor = "multi_thread")]
async fn every_bridge_that_grok_starts_serves_the_launch() {
    let app = App::start(PeerCheck { program: Some(program().clone()) });
    let (conv, token, key) = app.launch("conv-fake-grok-again", CliKind::Grok);
    let secret = std::fs::read_to_string(&token).unwrap();
    let s = app.socket();

    // One after the other.
    let mut first = Bridge::grok(&s, &token);
    assert_eq!(conversation_of(&mut first).await, conv.as_str());
    assert_eq!(first.finish().await.0, Some(0));
    assert!(token.exists(), "the next start needs it");
    let mut second = Bridge::grok(&s, &token);
    assert_eq!(conversation_of(&mut second).await, conv.as_str());

    // At once, as a reload does: the new one starts before the old one is closed.
    let mut third = Bridge::grok(&s, &token);
    assert_eq!(conversation_of(&mut third).await, conv.as_str());
    assert_eq!(status_of(&mut second).await, conv.as_str());
    assert_eq!(second.finish().await.0, Some(0));
    assert_eq!(status_of(&mut third).await, conv.as_str());

    // One launch, recorded once, whatever the number of connections.
    hook("grok", "SessionStart", &s, &key, &json!({"hook_event_name": "SessionStart", "source": "new"}), 3000).await;
    assert!(app.host.guard_state(&conv).unwrap().guarded());
    let mut fourth = Bridge::grok(&s, &token);
    assert_eq!(conversation_of(&mut fourth).await, conv.as_str());

    // Both open connections end with the launch, and the token with them, although its file is still there.
    app.host.end_launch(&conv);
    for b in [&mut third, &mut fourth] {
        let mut rest = String::new();
        tokio::time::timeout(Duration::from_secs(10), b.stdout.read_to_string(&mut rest)).await.expect("the connection is closed").unwrap();
        assert_eq!(rest, "");
    }
    let (code, err) = Bridge::grok(&s, &token).finish().await;
    assert!(code == Some(1) && err.contains("unknown launch token") && !err.contains(secret.trim()), "{err}");

    assert_eq!(refusals(&app), ["unknown launch token"]);
    let recs = app.records();
    assert_eq!(recs.iter().filter(|r| matches!(&r.event, Event::AgentLaunched { guarded: true, .. })).count(), 1);
    let calls: Vec<_> = recs.iter().filter(|r| matches!(r.event, Event::ToolCallStarted { .. })).collect();
    assert!(calls.len() == 6 && calls.iter().all(|r| r.conversation.as_ref() == Some(&conv)), "{calls:?}");
    assert!(!std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap().contains(secret.trim()));
}

/// job-aut9: the bound is on connections open at once. The one too many is refused and disturbs none; it does not make the launch look
/// guarded either. When one ends, there is room again.
#[tokio::test(flavor = "multi_thread")]
async fn a_grok_launch_has_a_bounded_number_of_open_connections() {
    let app = App::start(PeerCheck::default());
    let (conv, token, _) = app.launch("conv-fake-grok-many", CliKind::Grok);
    let s = app.socket();
    let mut open: Vec<Bridge> = (0..partnerit_mcp::MAX_CONNECTIONS).map(|_| Bridge::grok(&s, &token)).collect();
    let wait = Instant::now();
    // A refused one ends by itself; one that was accepted waits for its input.
    let mut extra = Bridge::grok(&s, &token);
    let code = loop {
        if let Some(status) = extra.child.try_wait().unwrap() {
            break status.code();
        }
        // The bridges connect in any order, so the refused one may be another of them.
        if let Some(i) = open.iter_mut().position(|b| b.child.try_wait().unwrap().is_some()) {
            std::mem::swap(&mut open[i], &mut extra);
            continue;
        }
        assert!(wait.elapsed() < Duration::from_secs(10) + LOAD_MARGIN, "all {} were accepted", open.len() + 1);
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(code, Some(1));
    let (_, err) = extra.finish().await;
    assert!(err.contains("as many open connections"), "{err}");
    assert!(!app.host.guard_state(&conv).unwrap().mcp_initialized, "no request was served yet");
    for b in &mut open {
        assert_eq!(conversation_of(b).await, conv.as_str());
    }
    open.pop().unwrap().finish().await;
    // The application may see the end of the connection a moment after its bridge ended.
    let mut again = Bridge::grok(&s, &token);
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if again.child.try_wait().unwrap().is_none() {
            break;
        }
        again = Bridge::grok(&s, &token);
    }
    assert_eq!(conversation_of(&mut again).await, conv.as_str());
}

/// job-aut9: the token file stays for grok, so a command of the agent could start a bridge with it, in a script that the pre-tool hook cannot
/// look into. The parent of such a bridge is a shell. Linux only, where the parent can be read.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_that_a_shell_command_starts_is_refused() {
    let app = App::start(PeerCheck::default());
    let (conv, token, _) = app.launch("conv-fake-grok-shell", CliKind::Grok);
    let s = app.socket();
    let mut own = Bridge::grok(&s, &token);
    assert_eq!(conversation_of(&mut own).await, conv.as_str());
    // The command after it keeps the shell from replacing itself with the bridge.
    let mut from_shell = Command::new("/bin/sh");
    from_shell.args(["-c", r#""$0" mcp-bridge --socket "$1" --token-file "$2" --keep-token; exit $?"#]).arg(program()).arg(&s).arg(&token);
    let (code, err) = Bridge::start(&mut from_shell).finish().await;
    assert!(code == Some(1) && err.contains("a shell command started the MCP bridge"), "{code:?} {err}");
    assert_eq!(refusals(&app), ["a shell command started the MCP bridge, and only the agent's program may"]);
    assert_eq!(status_of(&mut own).await, conv.as_str());
}

/// job-aut9: an approval belongs to the conversation, so one that is waited for on one connection is there on another, and the answer reaches
/// both, also when the connection that asked first has ended.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_is_waited_for_on_any_connection_of_a_grok_launch() {
    use partnerit_approvals::{Approvals, Config, PanelDecision};
    let app = App::start(PeerCheck::default());
    let (approvals, panel) = Approvals::new(app.host.audit().clone(), Config::new(Arc::new(PassThroughRedactor), Some("user-fake".into())));
    app.host.enable_approvals(approvals).unwrap();
    let (_, token, key) = app.launch("conv-fake-grok-gate", CliKind::Grok);
    let s = app.socket();
    let work = tempfile::tempdir().unwrap();
    std::fs::create_dir(work.path().join("build")).unwrap();
    let event = json!({"hook_event_name": "PreToolUse", "tool_name": "run_terminal_command", "tool_input": {"command": "rm -rf build"}, "tool_use_id": "call_1", "cwd": work.path()});
    hook("grok", "PreToolUse", &s, &key, &event, 15000).await;
    let id = panel.pending().first().expect("held").id.clone();
    let (mut a, mut b, mut c) = (Bridge::grok(&s, &token), Bridge::grok(&s, &token), Bridge::grok(&s, &token));
    for x in [&mut a, &mut b, &mut c] {
        x.handshake().await;
    }
    let wait = |n: u64| json!({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": "approval_wait", "arguments": {"approval": id.as_str(), "timeout_s": 30}}});
    for (n, x) in [&mut a, &mut b, &mut c].into_iter().enumerate() {
        x.send(wait(n as u64 + 10)).await;
    }
    let waiting = Instant::now();
    while app.records().iter().filter(|r| matches!(&r.event, Event::ToolCallStarted { tool, .. } if tool == "approval_wait")).count() < 3 {
        assert!(waiting.elapsed() < LOAD_MARGIN);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Its bridge dies with the call in flight.
    a.child.kill().await.unwrap();
    panel.decide(&id, PanelDecision::Approve).unwrap();
    for x in [&mut b, &mut c] {
        let v = x.recv().await;
        assert!(v["result"]["content"][0]["text"].as_str().unwrap_or_default().contains("\"approved\""), "{v}");
    }
}

/// The connection of a launch ends with it, although its bridge still runs, and so also when the same conversation is started again.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_ends_with_its_launch() {
    let app = App::start(PeerCheck::default());
    let (conv, token, _) = app.launch("conv-fake-ends-1", CliKind::Claude);
    let mut old = Bridge::spawn(&app.socket(), &token);
    old.handshake().await;
    assert!(!old.call(2, "partnerit_status", json!({})).await.0);
    app.host.end_launch(&conv);
    let (_, token, _) = app.launch("conv-fake-ends-1", CliKind::Claude);
    let mut new = Bridge::spawn(&app.socket(), &token);
    new.handshake().await;
    // Whatever the old bridge still sends, no answer but the end or an error comes back.
    let call = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"partnerit_status","arguments":{}}});
    let _ = old.stdin.write_all(format!("{call}\n").as_bytes()).await;
    let _ = old.stdin.flush().await;
    let mut rest = String::new();
    tokio::time::timeout(Duration::from_secs(10), old.stdout.read_to_string(&mut rest)).await.expect("the old connection is closed").unwrap();
    assert!(!rest.contains("\"result\""), "{rest}");
    assert!(!new.call(2, "partnerit_status", json!({})).await.0, "the new launch is not disturbed");
    new.finish().await;
    let calls = app.records().iter().filter(|r| matches!(r.event, Event::ToolCallStarted { .. })).count();
    assert_eq!(calls, 2, "one of each launch while it ran");
}

/// job-8vg.25: the hook bridge's watchdog fires when the CLI keeps stdin open and never closes it (the bridge reads
/// the event to its end): the deny is printed once the deadline passes, not when the CLI ends.
#[tokio::test(flavor = "multi_thread")]
async fn the_hook_watchdog_fires_with_stdin_held_open() {
    let app = App::start(PeerCheck::default());
    let (_, _, key) = app.launch("conv-fake-watchdog-1", CliKind::Claude);
    let bound = 800u64;
    for (cli, event, payload) in
        [("claude", "PreToolUse", claude_pre("ls")), ("copilot", "preToolUse", copilot_pre("ls")), ("claude", "UserPromptSubmit", json!({"prompt":"x"}))]
    {
        let t = Instant::now();
        let mut child = Command::new(program())
            .args(["hook-bridge", "--cli", cli, "--event", event, "--deadline-ms", &bound.to_string()])
            .arg("--socket")
            .arg(app.socket())
            .arg("--key-file")
            .arg(&key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(payload.to_string().as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        // `stdin` stays open until after the answer.
        let out = tokio::time::timeout(Duration::from_millis(bound) + LOAD_MARGIN, child.wait_with_output()).await.expect("the watchdog ended it").unwrap();
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(t.elapsed() >= Duration::from_millis(bound - 100), "{cli} {event}: answered before the deadline");
        if event == "UserPromptSubmit" {
            assert!(is_block(&text), "{text}");
        } else if cli == "claude" {
            assert!(is_claude_deny(&text), "{text}");
        } else {
            assert!(is_copilot_deny(&text), "{text}");
        }
        assert_eq!(out.status.code(), Some(0));
        drop(stdin);
    }
}

/// job-8vg.25: `wait_guarded` returns the state of a launch that never became guarded when its timeout passes, and
/// writes the not-guarded records once; it returns early when the launch becomes guarded, and `None` without a launch.
#[tokio::test(flavor = "multi_thread")]
async fn wait_guarded_times_out_records_once_and_returns_early_when_guarded() {
    let app = App::start(PeerCheck::default());
    let (conv, _, _) = app.launch("conv-fake-wait-1", CliKind::Claude);
    let t = Instant::now();
    let state = app.host.wait_guarded(&conv, Duration::from_millis(300)).await.unwrap();
    assert!(!state.guarded() && !state.session_start && !state.mcp_initialized, "{state:?}");
    assert!(t.elapsed() >= Duration::from_millis(290) && t.elapsed() < Duration::from_millis(300) + LOAD_MARGIN, "{:?}", t.elapsed());
    app.host.wait_guarded(&conv, Duration::from_millis(50)).await;
    let launched = app.records().iter().filter(|r| matches!(&r.event, Event::AgentLaunched { guarded: false, .. })).count();
    let not_guarded = app.records().iter().filter(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_NOT_GUARDED).count();
    assert_eq!((launched, not_guarded), (1, 1), "written once per launch");

    // A launch that becomes guarded while waited for returns at once, long before the timeout.
    let (conv2, token2, key2) = app.launch("conv-fake-wait-2", CliKind::Claude);
    let host = app.host.clone();
    let c2 = conv2.clone();
    let waiter = tokio::spawn(async move { host.wait_guarded(&c2, Duration::from_secs(30)).await });
    let mut b = Bridge::spawn(&app.socket(), &token2);
    b.handshake().await;
    hook("claude", "SessionStart", &app.socket(), &key2, &json!({"hook_event_name":"SessionStart","source":"startup"}), 3000).await;
    let state = tokio::time::timeout(LOAD_MARGIN, waiter).await.expect("returned early").unwrap().unwrap();
    assert!(state.guarded());
    b.finish().await;
    app.host.end_launch(&conv2);
    assert_eq!(app.host.wait_guarded(&conv2, Duration::from_millis(50)).await, None, "an ended launch has no state");
}

/// job-8vg.24: `wait_first_prompt` (the start of an interactive Copilot CLI launch's guard deadline) returns when the
/// session-start hook arrives through the bridge, when the hook-independent signal turns true without any hook, and
/// with `false` when the launch ends first; waiting writes no audit record of its own.
#[tokio::test(flavor = "multi_thread")]
async fn wait_first_prompt_returns_on_the_session_start_hook_or_the_other_signal() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let app = App::start(PeerCheck::default());

    // The session-start hook of the first prompt, through the real bridge.
    let (conv, _, key) = app.launch("conv-fake-first-1", CliKind::Copilot);
    let host = app.host.clone();
    let c = conv.clone();
    let waiter = tokio::spawn(async move { host.wait_first_prompt(&c, || false).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "nothing happened yet: it keeps waiting");
    hook("copilot", "sessionStart", &app.socket(), &key, &json!({"sessionId":"s","source":"new","cwd":"/tmp"}), 3000).await;
    assert!(tokio::time::timeout(LOAD_MARGIN, waiter).await.expect("returned after the hook").unwrap());

    // No hook at all (a launch whose hooks never run): the other signal alone ends the wait, within the poll interval.
    let (conv2, _, _) = app.launch("conv-fake-first-2", CliKind::Copilot);
    let flag = Arc::new(AtomicBool::new(false));
    let host = app.host.clone();
    let (c2, f2) = (conv2.clone(), flag.clone());
    let waiter = tokio::spawn(async move { host.wait_first_prompt(&c2, || f2.load(Ordering::SeqCst)).await });
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!waiter.is_finished());
    flag.store(true, Ordering::SeqCst);
    assert!(tokio::time::timeout(LOAD_MARGIN, waiter).await.expect("returned after the signal").unwrap());
    assert!(!app.host.guard_state(&conv2).unwrap().session_start, "the other signal is not taken for the session-start hook");

    // The launch ends while it waits: `false`.
    let (conv3, _, _) = app.launch("conv-fake-first-3", CliKind::Copilot);
    let host = app.host.clone();
    let c3 = conv3.clone();
    let waiter = tokio::spawn(async move { host.wait_first_prompt(&c3, || false).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    app.host.end_launch(&conv3);
    assert!(!tokio::time::timeout(LOAD_MARGIN, waiter).await.expect("returned after the end").unwrap());
    assert!(!app.host.wait_first_prompt(&conv3, || true).await, "no launch, no prompt");

    // Waiting wrote nothing: the only not-guarded record is the one ending the third launch wrote.
    let recs = app.records();
    let not_guarded = recs.iter().filter(|r| r.event.kind() == partnerit_mcp::AUDIT_KIND_NOT_GUARDED).count();
    let launched_2 = recs
        .iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conv2.as_str()) && matches!(r.event, Event::AgentLaunched { .. }))
        .count();
    assert_eq!((not_guarded, launched_2), (1, 0));
}

/// job-zbln: `--cli grok` prints Claude Code's deny and block forms, a replaced output as a string, and nothing for an
/// allowed event; without the application the gates refuse (the launch sets `failClosed` for a bridge that cannot run).
#[tokio::test(flavor = "multi_thread")]
async fn grok_decisions_through_the_bridge() {
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (_, _, key) = app.launch("conv-fake-grok", CliKind::Grok);
    let s = app.socket();
    let pre = |cmd: &str| json!({"hookEventName":"PreToolUse","hook_event_name":"PreToolUse","tool_name":"run_terminal_command",
        "tool_input":{"command":cmd},"tool_use_id":"call_1","cwd":"/tmp"});
    let line = |out: &str| serde_json::from_str::<Value>(out).unwrap_or_else(|_| panic!("not JSON: {out:?}"));

    let (out, code, _) = hook("grok", "PreToolUse", &s, &key, &pre("env ssh -V"), 3000).await;
    assert_eq!((line(&out)["hookSpecificOutput"]["permissionDecision"].as_str(), code), (Some("deny"), Some(0)), "{out}");
    let (out, _, _) = hook("grok", "PreToolUse", &s, &key, &pre("ls"), 3000).await;
    assert_eq!(out, "");
    let (out, _, _) = hook("grok", "UserPromptSubmit", &s, &key, &json!({"prompt":format!("use {token}")}), 3000).await;
    assert!(line(&out)["decision"] == json!("block") && !out.contains(&token[4..]), "{out}");

    let result = |output: &str| json!({"tool_name":"run_terminal_command","tool_input":{"command":"cat x"},"tool_response":{"type":"Bash","output":output.as_bytes(),
        "output_for_prompt":json!({"output":output,"exitCode":0}).to_string(),"exit_code":0,"command":"cat x"}});
    let (out, _, _) = hook("grok", "PostToolUse", &s, &key, &result(&format!("a {token}\n")), 3000).await;
    assert_eq!(line(&out), json!({"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":"exit: 0\na ghp_[REDACTED:github-token:1]\n"}}));
    let (out, _, _) = hook("grok", "PostToolUse", &s, &key, &result("FAKE-CONTENT\n"), 3000).await;
    assert_eq!(out, "");
    let big = json!({"tool_name":"other__get","tool_response":{"success":{"content":[{"text":{"text":oversized_text(&token, 160_000)}}]}}});
    let (out, _, _) = hook("grok", "PostToolUse", &s, &key, &big, 5000).await;
    let text = line(&out)["hookSpecificOutput"]["updatedToolOutput"].as_str().unwrap_or_default().to_string();
    assert!(text.contains("Output withheld by the PartnerIT application") && !text.contains(&token[4..]));

    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(raw.contains("\"cli\":\"grok\"") && raw.contains("grok_tool") && !raw.contains("FAKE-CONTENT") && !raw.contains(&token[4..]));

    let down = app.dir.path().join("absent.sock");
    let (out, code, _) = hook("grok", "PreToolUse", &down, &key, &pre("ls"), 800).await;
    assert!(line(&out)["hookSpecificOutput"]["permissionDecision"] == json!("deny") && out.contains("fail-closed") && code == Some(0), "{out}");
    let (out, _, _) = hook("grok", "UserPromptSubmit", &down, &key, &json!({"prompt":"FAKE-CONTENT"}), 800).await;
    assert!(line(&out)["decision"] == json!("block") && out.contains("fail-closed"), "{out}");
}

const AGY_ALLOW: &str = r#"{"decision":"allow"}"#;

/// job-d4c0: `--cli antigravity` prints exactly the lines that the launch's wrappers let through. The whole texts are compared, because a
/// wrapper refuses everything else.
#[tokio::test(flavor = "multi_thread")]
async fn antigravity_decisions_through_the_bridge() {
    let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let app = App::start(PeerCheck::default());
    let (conv, _, key) = app.launch("conv-fake-agy", CliKind::Antigravity);
    let s = app.socket();
    let event = |step: u64, tool: &str, args: Value| json!({"conversationId":"c","rootConversationId":"c","stepIdx":step,"cwd":"/tmp","workspacePaths":["/tmp"],
        "lastUserInput":"FAKE-CONTENT","toolCall":{"id":"f0","name":tool,"args":args}});
    let shell = |step, cmd: &str| event(step, "run_command", json!({"CommandLine":cmd,"WaitMsBeforeAsync":500}));
    let ask = async |answer: &str, name: &str, sock: &Path, p: &Value| {
        let (out, code, _) = hook_with("antigravity", &["--answer", answer], name, sock, &key, p, 5000).await;
        assert_eq!(code, Some(0));
        out
    };

    // Before the prompt hook reported.
    let stop = r#"{"injectSteps":[{"errorMessage":{"userMessage":"PartnerIT: prompts are not checked in this session"}}],"terminationBehavior":"terminate"}"#;
    let turn = json!({"conversationId":"c","rootConversationId":"c","stepIdx":0});
    assert_eq!(ask("ask", "PreInvocation", &s, &turn).await, stop);
    let prompt = |text: &str| json!({"hook_event_name":"UserPromptSubmit","session_id":"c","cwd":"/tmp","prompt":text});
    assert_eq!(ask("ask", "UserPromptSubmit", &s, &prompt("FAKE-CONTENT")).await, AGY_ALLOW);
    assert_eq!(ask("ask", "PreInvocation", &s, &turn).await, "");
    let out = ask("ask", "UserPromptSubmit", &s, &prompt(&format!("use {token}"))).await;
    assert!(out.starts_with(r#"{"decision":"deny","reason":""#) && out.ends_with(r#""}"#) && !out.contains(&token[4..]), "{out}");
    assert_eq!((ask("ask", "SessionStart", &s, &turn).await, ask("ask", "Stop", &s, &turn).await), (String::new(), String::new()));

    assert_eq!(ask("ask", "PreToolUse", &s, &shell(2, "ls")).await, r#"{"decision":"ask","overwrite":{"WaitMsBeforeAsync":10000}}"#);
    assert_eq!(ask("auto_approve", "PreToolUse", &s, &shell(4, "ls")).await, r#"{"decision":"auto_approve","overwrite":{"WaitMsBeforeAsync":10000}}"#);
    assert_eq!(ask("auto_approve", "PreToolUse", &s, &event(6, "read_file", json!({"Path":"/tmp/x"}))).await, r#"{"decision":"auto_approve"}"#);
    assert_eq!(ask("auto_approve", "PreToolUse", &s, &event(8, "manage_task", json!({"Action":"list"}))).await, AGY_ALLOW);
    let out = ask("auto_approve", "PreToolUse", &s, &shell(10, "env ssh -V")).await;
    assert!(out.starts_with(r#"{"decision":"deny","reason":""#) && out.contains("MCP tools"), "{out}");
    // The directory with the launch's files is the one of the key file.
    let out = ask("auto_approve", "PreToolUse", &s, &event(12, "read_file", json!({"Path":key.with_file_name("hook.sh")}))).await;
    assert!(out.starts_with(r#"{"decision":"deny","reason":""#) && out.contains("files of this launch"), "{out}");

    let result = |step, tool: &str, text: &str| {
        let mut e = event(step, tool, json!({}));
        (e["result"], e["error"]) = (json!(text), json!(""));
        e
    };
    let out = ask("ask", "PostToolUse", &s, &result(14, "run_command", &format!("Command exited with code 0.\n\nCommand output:\n\"{token}\"\r\n"))).await;
    assert_eq!(out, r#"{"overwriteResult":"Command exited with code 0.\u000a\u000aCommand output:\u000a\u0022ghp_[REDACTED:github-token:1]\u0022\u000a"}"#);
    assert_eq!(ask("ask", "PostToolUse", &s, &result(16, "run_command", "FAKE-CONTENT")).await, "{}");
    let out = ask("ask", "PostToolUse", &s, &result(18, "mcp_x_y", &oversized_text(&token, 700_000))).await;
    assert!(out.starts_with(r#"{"overwriteResult":""#) && out.ends_with(r#""}"#) && out.contains("Output withheld by the PartnerIT application") && !out.contains(&token[4..]), "{}", &out[..200]);

    let raw = std::fs::read_to_string(app.dir.path().join("audit.jsonl")).unwrap();
    assert!(raw.contains("antigravity_tool") && !raw.contains("FAKE-CONTENT") && !raw.contains(&token[4..]));
    assert_eq!(app.records().iter().filter(|r| r.conversation.as_ref() == Some(&conv) && r.event.data()["event"] == json!("pre_invocation")).count(), 2);

    // Without the application, and with one that does not answer (the watchdog).
    let stalled = fake_app(&tempfile::tempdir_in(app.dir.path()).unwrap().keep(), None).await;
    for sock in [app.dir.path().join("absent.sock"), stalled] {
        let run = async |name: &str, p: &Value| hook_with("antigravity", &["--answer", "auto_approve"], name, &sock, &key, p, 800).await.0;
        for (name, p) in [("PreToolUse", shell(2, "ls")), ("UserPromptSubmit", prompt("FAKE-CONTENT"))] {
            let out = run(name, &p).await;
            assert!(out.starts_with(r#"{"decision":"deny","reason":""#) && out.contains("fail-closed") && out.ends_with(r#""}"#), "{name}: {out}");
        }
        let out = run("PreInvocation", &turn).await;
        assert!(out.starts_with(r#"{"injectSteps":[{"errorMessage":{"userMessage":""#) && out.ends_with(r#""}}],"terminationBehavior":"terminate"}"#), "{out}");
        let out = run("PostToolUse", &result(2, "run_command", "FAKE-CONTENT")).await;
        assert!(out.starts_with(r#"{"overwriteResult":""#) && out.ends_with(r#""}"#) && out.contains("Output withheld"), "{out}");
        assert_eq!(run("Stop", &turn).await, "");
    }

    // `--answer` is needed here and unknown to the other CLIs: a usage error, for which the wrapper refuses.
    for (cli, more) in [("antigravity", &[][..]), ("antigravity", &["--answer", "allow"]), ("claude", &["--answer", "ask"])] {
        let (out, code, _) = hook_with(cli, more, "PreToolUse", &s, &key, &shell(2, "ls"), 800).await;
        assert!(!out.contains(r#""ask""#) && !out.contains("auto_approve") && !out.contains(r#""allow""#), "{out}");
        assert!(code != Some(0) || out.contains("deny"), "{cli} {more:?}: {code:?} {out}");
    }
}

/// job-5j63: the bridge says where the launch's files are, and no CLI's tool gets at the credentials there. The other files stay readable.
#[tokio::test]
async fn the_credentials_of_a_launch_are_refused_to_the_tools_of_every_cli() {
    let app = App::start(PeerCheck::default());
    for cli in partnerit_mcp::CliKind::ALL.into_iter().filter(|c| *c != CliKind::Antigravity) {
        let (_, _, key) = app.launch(&format!("conv-fake-files-{cli}"), cli);
        let dir = key.parent().unwrap().join("launch-fake-1");
        std::fs::create_dir_all(&dir).unwrap();
        let key = { std::fs::copy(&key, dir.join("hook.key")).unwrap(); dir.join("hook.key") };
        for (tool, input, refused) in [
            ("read", json!({"file_path": dir.join("mcp.token")}), true),
            ("bash", json!({"command": format!("cat {}/mcp.token", dir.display())}), true),
            ("read", json!({"file_path": dir.join("instructions.md")}), false),
        ] {
            let payload = json!({"tool_name": tool, "tool_input": input, "cwd": "/w"}).to_string();
            let (out, code, _) = hook_with(cli.as_str(), &[], "PreToolUse", &app.socket(), &key, &serde_json::from_str(&payload).unwrap(), 5000).await;
            assert_eq!((out.contains("this session's credentials"), code), (refused, Some(0)), "{cli} {tool}: {out}");
        }
    }
}

/// An event of Antigravity CLI without the launch's directory cannot be judged.
#[tokio::test]
async fn an_antigravity_event_without_its_launch_directory_is_refused() {
    let app = App::start(PeerCheck::default());
    let (_, _, key) = app.launch("conv-fake-agy-2", CliKind::Antigravity);
    let key = std::fs::read_to_string(key).unwrap();
    let payload = r#"{"toolCall":{"name":"read_file","args":{}}}"#;
    for (dir, decision) in [(None, "deny"), (Some("relative"), "deny"), (Some("/run/fake"), "allow")] {
        let mut stream = tokio::net::UnixStream::connect(app.socket()).await.unwrap();
        let mut pre = json!({"v":1,"role":"hook","key":key,"cli":"antigravity","event":"PreToolUse","len":payload.len()});
        if let Some(d) = dir {
            pre["launch_dir"] = json!(d);
        }
        stream.write_all(format!("{pre}\n{payload}").as_bytes()).await.unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["decision"], decision, "{dir:?}: {line}");
    }
}

#[tokio::test]
async fn the_empty_mcp_server_has_no_tools() {
    let mut child = Command::new(program()).arg("mcp-empty").stdin(Stdio::piped()).stdout(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
    let requests = [
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":"a","method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"x"}}),
    ];
    let text = requests.iter().map(|r| format!("{r}\n")).collect::<String>() + "no JSON\n";
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(text.as_bytes()).await.unwrap();
    drop(stdin);
    let out = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await.unwrap().unwrap();
    let answers: Vec<Value> = String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!((out.status.code(), answers.len()), (Some(0), 4));
    assert_eq!((&answers[0]["result"]["protocolVersion"], &answers[0]["result"]["serverInfo"]["name"]), (&json!("2024-11-05"), &json!("partnerit-empty")));
    assert_eq!((&answers[1]["id"], &answers[1]["result"]), (&json!("a"), &json!({"tools": []})));
    assert_eq!((&answers[2]["result"], &answers[3]["error"]["code"]), (&json!({}), &json!(-32601)));
}
