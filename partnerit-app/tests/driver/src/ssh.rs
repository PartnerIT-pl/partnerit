//! The SSH layer of the driver: the pseudo-terminals in the driver's process (`pty.rs`), the askpass endpoint answered by
//! a script file in place of the window, the `tmux_ssh_*` tools on the host. Test code only (this crate is never part of a release).

use super::{hand_over, new_conversation, pty::Pty, start_app, usage, write_summary, App, Opts, R};
use partnerit_core_client::Client;
use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_ssh::askpass::{AskpassConfig, AskpassService, PromptAnswer, PromptFuture, PromptRequest, PromptResponder, Secret};
use partnerit_ssh::audit::AskpassAudit;
use partnerit_services::handover::{HandOver, HandoverChoice};
use partnerit_ssh::{SshManager, SshSettings};
use partnerit_tool_common::person::PersonSessions;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Answers from the script file, per kind in order; nothing left = cancel. Keeps the kinds asked, never the answers.
struct ScriptFile {
    answers: Mutex<BTreeMap<String, VecDeque<String>>>,
    asked: Mutex<Vec<&'static str>>,
}

impl ScriptFile {
    fn load(path: &Path) -> R<ScriptFile> {
        let v: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        let mut answers: BTreeMap<String, VecDeque<String>> = BTreeMap::new();
        for a in v["answers"].as_array().ok_or("the script file needs an `answers` array")? {
            let kind = a["kind"].as_str().ok_or("answer without kind")?;
            let answer = a["answer"].as_str().ok_or("answer without text")?;
            answers.entry(kind.to_string()).or_default().push_back(answer.to_string());
        }
        Ok(ScriptFile { answers: Mutex::new(answers), asked: Mutex::new(Vec::new()) })
    }
}

impl ScriptFile {
    /// Puts an answer before the scripted ones of its kind (a wrong password for one case).
    fn push_front(&self, kind: &str, answer: &str) {
        self.answers.lock().unwrap().entry(kind.to_string()).or_default().push_front(answer.to_string());
    }
}

impl PromptResponder for ScriptFile {
    fn ask(&self, req: PromptRequest) -> PromptFuture {
        self.asked.lock().unwrap().push(req.kind.as_str());
        let a = self.answers.lock().unwrap().get_mut(req.kind.as_str()).and_then(|q| q.pop_front());
        let answer = match (a.as_deref(), req.kind.is_yes_no()) {
            (None, _) | (Some("cancel"), _) => PromptAnswer::Cancel,
            (Some("yes"), true) => PromptAnswer::Yes,
            (Some(_), true) => PromptAnswer::No,
            (Some(t), false) => PromptAnswer::Text(Secret::new(t)),
        };
        Box::pin(async move { answer })
    }
}

pub(crate) struct Ssh {
    pty: Pty,
    client: Client,
    askpass: Arc<AskpassService>,
    pub(crate) mgr: Arc<SshManager>,
    script: Arc<ScriptFile>,
    _dir: tempfile::TempDir,
}

impl Ssh {
    pub(crate) async fn start(_o: &Opts, script: &Path, app: &App) -> R<Ssh> {
        let script = Arc::new(ScriptFile::load(script)?);
        // Short, in /tmp: the askpass socket path must stay under the Unix limit.
        let dir = tempfile::Builder::new().prefix("partnerit-test-").tempdir_in("/tmp")?;
        let pty = Pty::start(dir.path()).await?;
        let client = pty.client();
        let askpass = AskpassService::start(
            // `ssh` runs the driver itself in askpass mode (`main`), as it runs the core.
            AskpassConfig {
                dir: dir.path().join("ap"),
                program: partnerit_ssh::askpass_mode::own_exe().map(Path::to_path_buf).ok_or("the driver's own executable is unknown")?,
                ask_timeout: Duration::from_secs(60),
            },
            script.clone(),
            Arc::new(AskpassAudit::new(app.audit.clone(), Some("user-test-driver".into()))),
        )?;
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home)?;
        let mut settings = SshSettings::from_environment();
        settings.env = BTreeMap::new();
        settings.env.insert("HOME".into(), home.to_string_lossy().into_owned());
        settings.env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
        settings.env.insert("LANG".into(), "C.UTF-8".into());
        settings.env.insert("TERM".into(), "xterm-256color".into());
        // `ssh` reads the account's own ~/.ssh whatever HOME says: no user configuration, a private known-hosts file.
        settings.extra_args = vec![
            "-F".into(),
            "/dev/null".into(),
            "-o".into(),
            format!("UserKnownHostsFile={}", home.join("known_hosts").display()),
            "-o".into(),
            "GlobalKnownHostsFile=/dev/null".into(),
            "-o".into(),
            "StrictHostKeyChecking=ask".into(),
            "-o".into(),
            "IdentityAgent=none".into(),
            "-o".into(),
            "PubkeyAuthentication=no".into(),
            "-o".into(),
            "PreferredAuthentications=password".into(),
            "-o".into(),
            "NumberOfPasswordPrompts=1".into(),
        ];
        settings.connect_wait = Duration::from_secs(60);
        settings.user_id = Some("user-test-driver".into());
        let mgr = SshManager::new(client.clone(), askpass.clone(), app.audit.clone(), settings);
        mgr.set_approvals(app.approvals.clone());
        mgr.set_incident_sink(app.incidents.clone());
        partnerit_ssh::register_tools(app.host.registry(), &mgr).map_err(|e| format!("register the ssh tools: {e:?}"))?;
        Ok(Ssh { pty, client, askpass, mgr, script, _dir: dir })
    }

    /// The next question of `kind` gets `answer` (the scripted answers follow).
    pub(crate) fn answer_next(&self, kind: &str, answer: &str) {
        self.script.push_front(kind, answer);
    }

    /// The kinds of the questions asked so far.
    pub(crate) fn asked(&self) -> Vec<&'static str> {
        self.script.asked.lock().unwrap().clone()
    }

    pub(crate) async fn terminals(&self) -> usize {
        self.client.list_owned(true).await.map(|l| l.len()).unwrap_or(usize::MAX)
    }

    /// Ends every session, then the terminals' programs, and reports what was left.
    pub(crate) async fn finish(self) -> Value {
        let sessions_at_end = self.mgr.list().len();
        self.mgr.end_all("the test driver ended").await;
        let terminals_left = self.terminals().await;
        drop(self.mgr);
        let launches_left = self.askpass.launches();
        drop(self.askpass);
        drop(self.client);
        let stopped = self.pty.stop().await;
        json!({
            "sessions_at_end": sessions_at_end, "terminals_left": terminals_left, "askpass_launches_left": launches_left,
            "core_stopped": stopped.stopped, "processes_left": stopped.programs_left,
            "questions_asked": *self.script.asked.lock().unwrap(),
        })
    }
}

fn conversation(n: &str) -> ConversationId {
    let base = new_conversation(CliKind::Claude);
    ConversationId::native(&format!("{}-{n}", base.as_str())).expect("valid id")
}

/// Driver-only cases through the host's tool calls.
pub(crate) async fn cmd_ssh_cases(o: Opts) -> R<()> {
    let script = o.ssh_script.clone().unwrap_or_else(|| usage());
    let target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let port = o.ssh_port.unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let ssh = Ssh::start(&o, &script, &app).await?;
    let (c1, c2) = (conversation("first"), conversation("second"));
    let mut steps = Vec::new();
    let cases: Vec<(&str, &ConversationId, &str, Value)> = vec![
        ("wrong-password", &c1, "tmux_ssh_connect", json!({"target": target, "port": port})),
        ("connect", &c1, "tmux_ssh_connect", json!({"target": target, "port": port})),
        ("run", &c1, "tmux_ssh_run", json!({"command": "uname -n"})),
        ("second-conversation-run", &c2, "tmux_ssh_run", json!({"command": "touch /tmp/partnerit-second-conversation-was-here"})),
        ("second-conversation-status", &c2, "tmux_ssh_status", json!({})),
        // Held for the user's approval since 1.7b (refused before); nobody decides, so they stay pending.
        ("destructive", &c1, "tmux_ssh_run", json!({"command": "rm -rf /tmp/partnerit-e2e-probe"})),
        ("destructive-long-options", &c1, "tmux_ssh_run", json!({"command": "rm --recursive --force /tmp/partnerit-e2e-probe"})),
        ("secret", &c1, "tmux_ssh_run", json!({"command": "API_TOKEN=fake-not-secret-e2e-0001 true"})),
        ("after-refusals", &c1, "tmux_ssh_run", json!({"command": "echo still-usable"})),
        ("disconnect", &c1, "tmux_ssh_disconnect", json!({})),
    ];
    for (step, conv, tool, args) in cases {
        let (text, is_error) = app.host.call_tool_direct(conv, CliKind::Claude, tool, args.as_object().cloned()).await;
        let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
        let terminals = ssh.terminals().await;
        steps.push(json!({
            "step": step, "conversation": conv.as_str(), "tool": tool, "arguments": args, "is_error": is_error,
            "result": result, "terminals_after": terminals, "sessions_after": ssh.mgr.list().len(),
        }));
    }
    std::fs::write(o.state.join("ssh-cases.json"), serde_json::to_vec_pretty(&steps)?)?;
    let ssh = ssh.finish().await;
    app.finish_approvals();
    write_summary(&o.state, &json!({"conversations": [c1.as_str(), c2.as_str()], "ssh": ssh}))
}

/// The marker the person types before the hand-over: no read of the conversation it is handed to may show it.
const PERSON_MARKER: &str = "fake-person-marker-e2e-0001";

/// Waits (at most 60 s) until the session list satisfies `f`.
async fn until_listed(ssh: &Ssh, f: impl Fn(&[partnerit_ssh::SessionInfo]) -> bool) -> bool {
    for _ in 0..600 {
        if f(&ssh.mgr.list()) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// The person's step as a row of `ssh-cases.json`: `result` is `{"ok": true, ...}` or `{"error": <kind>, "detail": ...}`.
fn person_step(step: &str, action: &str, r: Result<Value, (String, String)>) -> Value {
    let (is_error, result) = match r {
        Ok(v) => (false, v),
        Err((kind, detail)) => (true, json!({"error": kind, "detail": detail})),
    };
    json!({"step": step, "person": action, "is_error": is_error, "result": result})
}

/// The driver's window port: counts the events of the hand-over queue, so a case can tell whether a question was put
/// to the person at all.
#[derive(Default)]
struct DriverUi {
    handover_events: AtomicUsize,
}

impl partnerit_services::ui::UiPort for DriverUi {
    fn emit(&self, event: &str, _payload: &serde_json::value::RawValue) {
        if event == partnerit_services::handover::EVENT {
            self.handover_events.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// The hand-over requests of the driver, composed as the services compose them (`Services::start`): the tool
/// `session_request` on the driver's host, the SSH layer's person sessions, and an operator window the case attaches
/// and detaches through `here`. The family is returned so the case keeps it alive (the requests hold it weakly).
fn handover_for(app: &App, ssh: &Ssh, ui: &Arc<DriverUi>, here: &Arc<AtomicBool>) -> R<(Arc<HandOver>, Arc<dyn PersonSessions>)> {
    let h = HandOver::new(app.audit.clone(), Some("user-test-driver".into()), ui.clone());
    let present = here.clone();
    let operator = partnerit_approvals::Operator::new(Arc::new(move || present.load(Ordering::SeqCst)), Arc::new(partnerit_secrets::AuditRedactor));
    operator.set_audit(Some((app.audit.clone(), Some("user-test-driver".into()))));
    h.set_operator(operator);
    let family: Arc<dyn PersonSessions> = ssh.mgr.clone();
    h.add_family(Arc::downgrade(&family));
    partnerit_services::handover::register_tool(app.host.registry(), &h).map_err(|e| format!("register session_request: {e:?}"))?;
    Ok((h, family))
}

/// One `session_request` of `conv` for the person's session `name`, as a row of `ssh-cases.json`. With `answer`, the
/// driver plays the window: it waits for the question of that conversation and session and answers it with the
/// function the services' `sessions_prompt_answer` command calls (`HandOver::answer`). `window` holds the question as
/// the window saw it; `handover_events` counts the queue's events during the call (0: nothing was asked).
#[allow(clippy::too_many_arguments)]
async fn request_step(app: &App, ssh: &Ssh, h: &HandOver, ui: &DriverUi, conv: &ConversationId, step: &str, name: &str, purpose: &str, answer: Option<HandoverChoice>) -> Value {
    let args = json!({"protocol": "ssh", "session": name, "purpose": purpose});
    let events_before = ui.handover_events.load(Ordering::SeqCst);
    let started = std::time::Instant::now();
    let call = {
        let (host, c, a) = (app.host.clone(), conv.clone(), args.as_object().cloned());
        tokio::spawn(async move { host.call_tool_direct(&c, CliKind::Claude, "session_request", a).await })
    };
    let mut window = Value::Null;
    if let Some(choice) = answer {
        window = json!({"question": null, "answered": false});
        for _ in 0..400 {
            if let Some(q) = h.view().questions.into_iter().find_map(hand_over).filter(|q| q.session == name && q.conversation == conv.as_str()) {
                let answered = h.answer(q.id, choice, None);
                window = json!({"question": q, "answered": answered.is_ok(), "choice": format!("{choice:?}").to_lowercase()});
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let (text, is_error) = match tokio::time::timeout(Duration::from_secs(120), call).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => (format!("the call's task failed: {e}"), true),
        Err(_) => ("the call did not return within 120 s".to_string(), true),
    };
    let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
    json!({
        "step": step, "conversation": conv.as_str(), "tool": "session_request", "arguments": args, "is_error": is_error,
        "result": result, "window": window, "elapsed_ms": started.elapsed().as_millis() as u64,
        "handover_events": ui.handover_events.load(Ordering::SeqCst) - events_before,
        "questions_after": h.view().questions.len(), "terminals_after": ssh.terminals().await, "sessions_after": ssh.mgr.list().len(),
    })
}

/// Driver-only cases of the person's own SSH session (job-w646.3): the person (played through the SSH layer's window
/// calls, as the services' `user_ssh_open` and the terminal tab make them) opens a session and types; one conversation's
/// tool calls meet the person's custody; the hand-over (the conversation's `session_request`, answered as the window
/// answers it, job-w646.4) gives it a fresh baseline; take back, a refused request, a second hand-over, the delegate's
/// release, a request while no window is attached, and the end of the connection. Writes `<state>/ssh-cases.json`.
pub(crate) async fn cmd_ssh_person_cases(o: Opts) -> R<()> {
    let script = o.ssh_script.clone().unwrap_or_else(|| usage());
    let target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let port = o.ssh_port.unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let ssh = Ssh::start(&o, &script, &app).await?;
    let c1 = conversation("first");
    let mut steps: Vec<Value> = Vec::new();
    let person = "user-test-driver";

    // ---- the open and the login
    let t = partnerit_ssh::Target::parse(&target, Some(i64::from(port))).map_err(|f| f.message)?;
    let opened = ssh
        .mgr
        .open_person(partnerit_ssh::PersonOpen { target: t, by: person.into(), host_id: None, label: None, expect: Vec::new(), cols: 100, rows: 30, attempt: Default::default() })
        .await;
    let (name, id) = match &opened {
        Ok(p) => (p.session.clone(), p.id),
        Err(_) => (String::new(), 0),
    };
    let logged_in = opened.is_ok()
        && until_listed(&ssh, |l| l.iter().any(|i| i.name == name && i.state == "READY" && i.person.as_ref().is_some_and(|p| p.logged_in))).await;
    steps.push(person_step(
        "person-open",
        "open",
        match &opened {
            Ok(p) if logged_in => Ok(json!({"ok": true, "session": p.session, "terminal": p.terminal})),
            Ok(_) => Err(("login_not_seen".into(), String::new())),
            Err(f) => Err((f.kind.to_string(), f.message.clone())),
        },
    ));
    if !logged_in {
        std::fs::write(o.state.join("ssh-cases.json"), serde_json::to_vec_pretty(&steps)?)?;
        let ssh = ssh.finish().await;
        app.finish_approvals();
        return write_summary(&o.state, &json!({"conversations": [c1.as_str()], "ssh": ssh, "person_session": name}));
    }
    let input = |data: &[u8]| ssh.mgr.window_input(id, data, 16 * 1024).map(|_| json!({"ok": true})).map_err(|e| (e.code().to_string(), String::new()));
    let r = input(format!("echo {PERSON_MARKER}\r").as_bytes());
    tokio::time::sleep(Duration::from_millis(500)).await;
    until_listed(&ssh, |l| l.iter().any(|i| i.name == name && i.state == "READY")).await;
    steps.push(person_step("person-types", "input", r));
    let resized = ssh.mgr.window_resize(id, 120, 40).map(|changed| json!({"ok": true, "changed": changed, "size": ssh.mgr.terminal_size(&name)}));
    steps.push(person_step("person-resizes", "resize", resized.map_err(|e| (e.code().to_string(), String::new()))));

    // ---- tool calls of a conversation, as `ssh-cases` makes them
    async fn tool(app: &App, ssh: &Ssh, conv: &ConversationId, step: &str, tool: &str, args: Value) -> Value {
        let (text, is_error) = app.host.call_tool_direct(conv, CliKind::Claude, tool, args.as_object().cloned()).await;
        let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
        json!({
            "step": step, "conversation": conv.as_str(), "tool": tool, "arguments": args, "is_error": is_error,
            "result": result, "terminals_after": ssh.terminals().await, "sessions_after": ssh.mgr.list().len(),
        })
    }
    steps.push(tool(&app, &ssh, &c1, "agent-run-refused", "tmux_ssh_run", json!({"session": name, "command": "touch /tmp/partnerit-person-canary"})).await);
    steps.push(tool(&app, &ssh, &c1, "agent-capture-refused", "tmux_ssh_capture", json!({"session": name})).await);
    steps.push(tool(&app, &ssh, &c1, "agent-run-unnamed", "tmux_ssh_run", json!({"command": "true"})).await);
    steps.push(tool(&app, &ssh, &c1, "agent-sessions", "tmux_ssh_sessions", json!({})).await);
    steps.push(tool(&app, &ssh, &c1, "agent-connect-refused", "tmux_ssh_connect", json!({"target": target, "port": port})).await);
    steps.push(tool(&app, &ssh, &c1, "agent-disconnect-refused", "tmux_ssh_disconnect", json!({"session": name})).await);

    // ---- the hand-over through `session_request` (job-w646.4): refused with text on the command line, granted at a
    //      clean prompt; the driver answers as the window does
    let ui = Arc::new(DriverUi::default());
    let here = Arc::new(AtomicBool::new(true));
    let (handover, _family) = handover_for(&app, &ssh, &ui, &here)?;
    const PURPOSE: &str = "check the uptime of the test host";
    let _ = input(b"echo $");
    tokio::time::sleep(Duration::from_millis(300)).await;
    steps.push(request_step(&app, &ssh, &handover, &ui, &c1, "hand-over-typed", &name, PURPOSE, Some(HandoverChoice::Grant)).await);
    let _ = input(b"\x15");
    tokio::time::sleep(Duration::from_millis(300)).await;
    steps.push(request_step(&app, &ssh, &handover, &ui, &c1, "hand-over", &name, PURPOSE, Some(HandoverChoice::Grant)).await);
    steps.push(person_step("person-input-after-hand-over", "input", input(b"x")));
    steps.push(tool(&app, &ssh, &c1, "delegate-run", "tmux_ssh_run", json!({"session": name, "command": "echo agent-ok"})).await);
    steps.push(tool(&app, &ssh, &c1, "delegate-capture", "tmux_ssh_capture", json!({"session": name, "lines": 200})).await);
    steps.push(tool(&app, &ssh, &c1, "delegate-disconnect-refused", "tmux_ssh_disconnect", json!({"session": name})).await);

    // ---- take back, a refused request, a second hand-over, the delegate's release
    let r = ssh.mgr.take_back(&name, person).map(|from| json!({"ok": true, "from": from.as_str()})).map_err(|e| ("custody".to_string(), format!("{e:?}")));
    steps.push(person_step("take-back", "take_back", r));
    steps.push(tool(&app, &ssh, &c1, "delegate-after-take-back", "tmux_ssh_run", json!({"session": name, "command": "true"})).await);
    steps.push(request_step(&app, &ssh, &handover, &ui, &c1, "hand-over-refused", &name, PURPOSE, Some(HandoverChoice::Refuse)).await);
    steps.push(request_step(&app, &ssh, &handover, &ui, &c1, "hand-over-again", &name, PURPOSE, Some(HandoverChoice::Grant)).await);
    steps.push(tool(&app, &ssh, &c1, "delegate-release", "tmux_ssh_release", json!({"session": name})).await);
    steps.push(person_step("person-input-after-release", "input", input(b"\x15")));

    // ---- design step 7: with the window detached, the request is refused at once and never asked
    here.store(false, Ordering::SeqCst);
    steps.push(request_step(&app, &ssh, &handover, &ui, &c1, "request-no-window", &name, PURPOSE, None).await);
    here.store(true, Ordering::SeqCst);

    // ---- the end of the connection
    let r = input(b"exit\r");
    let gone = until_listed(&ssh, |l| l.iter().all(|i| i.name != name)).await;
    steps.push(person_step("person-exit", "input", r.and_then(|v| if gone { Ok(v) } else { Err(("session_still_listed".into(), String::new())) })));

    std::fs::write(o.state.join("ssh-cases.json"), serde_json::to_vec_pretty(&steps)?)?;
    let ssh = ssh.finish().await;
    app.finish_approvals();
    write_summary(&o.state, &json!({"conversations": [c1.as_str()], "ssh": ssh, "person_session": name}))
}

/// What the registry says about the machine a live session reached, as a short word for the case's file.
fn lookup_word(l: &partnerit_systems::Lookup) -> (&'static str, Vec<String>) {
    use partnerit_systems::Lookup::*;
    match l {
        Known { host } => ("known", vec![host.id.clone()]),
        NameDiffers { host, .. } => ("name_differs", vec![host.id.clone()]),
        Ambiguous { hosts } => ("ambiguous", hosts.iter().map(|h| h.id.clone()).collect()),
        KeyChanged { host } => ("key_changed", vec![host.id.clone()]),
        Unknown => ("unknown", Vec::new()),
        Unidentified => ("unidentified", Vec::new()),
    }
}

/// The owner's real situation (job "clones"): two machines made from one image answer on two addresses with one host
/// key and two machine names. Two live sessions, each to one of them (`--ssh-port` and `--ssh-port2` of one account at
/// one address, the script answering the host key and the password twice), give their evidence as the services read it
/// (`SshManager::host_evidence`). The registry is asked as the window's questions ask it (`Registry::lookup`): the first
/// machine is new, the second is the same key under another name, so nothing is recorded for it until the person
/// answers; "another machine" makes its record, after which each session's evidence leads to its own record. Writes
/// `<state>/ssh-clone-cases.json` (identifiers of records are random: the file says whether they are the same or not).
pub(crate) async fn cmd_ssh_clone_cases(o: Opts) -> R<()> {
    let script = o.ssh_script.clone().unwrap_or_else(|| usage());
    let target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let (port1, port2) = (o.ssh_port.unwrap_or_else(|| usage()), o.ssh_port2.unwrap_or_else(|| usage()));
    let app = start_app(&o.state)?;
    let ssh = Ssh::start(&o, &script, &app).await?;
    let (c1, c2) = (conversation("first"), conversation("second"));
    let mut out = json!({});
    let mut sessions = Vec::new();
    for (conv, port, label) in [(&c1, port1, "one"), (&c2, port2, "two")] {
        let (text, is_error) = app.host.call_tool_direct(conv, CliKind::Claude, "tmux_ssh_connect", json!({"target": target, "port": port}).as_object().cloned()).await;
        let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
        let name = result["session"].as_str().unwrap_or_default().to_string();
        out[format!("connect_{label}")] = json!({"is_error": is_error, "session": name});
        sessions.push(name);
    }
    let evidence: Vec<Option<partnerit_systems::Evidence>> = sessions.iter().map(|s| ssh.mgr.host_evidence(s)).collect();
    let shown = |e: &Option<partnerit_systems::Evidence>| match e {
        Some(e) => json!({"address": e.address, "machine_name": e.machine_name, "fingerprints": e.fingerprints.len()}),
        None => Value::Null,
    };
    out["evidence_one"] = shown(&evidence[0]);
    out["evidence_two"] = shown(&evidence[1]);
    if let (Some(e1), Some(e2)) = (&evidence[0], &evidence[1]) {
        let dir = o.state.join("registry");
        std::fs::create_dir_all(&dir)?;
        let registry = partnerit_systems::Registry::open(&dir).map_err(|e| e.to_string())?;
        out["same_key"] = json!(e1.fingerprints == e2.fingerprints);
        let before = registry.lookup(e1);
        out["lookup_one_before"] = json!(lookup_word(&before).0);
        // The first connection of the first machine: a record is made, as the services' observation does.
        let first = match registry.observe(e1).map_err(|e| e.to_string())? {
            partnerit_systems::Observation::New { host } => host,
            other => return Err(format!("the first machine should be new, got {other:?}").into()),
        };
        let asked = registry.lookup(e2);
        let (word, ids) = lookup_word(&asked);
        out["lookup_two_asks"] = json!({"kind": word, "is_record_one": ids == vec![first.id.clone()]});
        // Nothing of the second machine is recorded while the question is open.
        let after = registry.host(&first.id).ok_or("the record disappeared")?;
        out["record_one_addresses_while_open"] = json!(after.addresses.len());
        // The person says it is another machine: a record of its own, from what the session showed.
        let second = registry.create_host(e2).map_err(|e| e.to_string())?;
        out["records_differ"] = json!(second.id != first.id);
        let (k1, ids1) = lookup_word(&registry.lookup(e1));
        let (k2, ids2) = lookup_word(&registry.lookup(e2));
        out["after_answer"] = json!({"one": k1, "one_is_record_one": ids1 == vec![first.id.clone()], "two": k2, "two_is_record_two": ids2 == vec![second.id.clone()]});
        out["names"] = json!([first.machine_name, second.machine_name]);
    }
    std::fs::write(o.state.join("ssh-clone-cases.json"), serde_json::to_vec_pretty(&out)?)?;
    let ssh_summary = ssh.finish().await;
    app.finish_approvals();
    write_summary(&o.state, &json!({"conversations": [c1.as_str(), c2.as_str()], "ssh": ssh_summary}))
}
