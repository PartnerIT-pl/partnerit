//! The SSH layer of the driver: a private core started for the run, the askpass endpoint answered by a script file in place
//! of the window, the `tmux_ssh_*` tools on the host. Test code only (this crate is never part of a release).

use super::{new_conversation, start_app, usage, write_summary, App, Opts, R};
use partnerit_core_client::{Client, CoreProcess, EnvPolicy, Launcher, LauncherConfig};
use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_ssh::askpass::{AskpassConfig, AskpassService, PromptAnswer, PromptFuture, PromptRequest, PromptResponder, Secret};
use partnerit_ssh::audit::AskpassAudit;
use partnerit_ssh::{SshManager, SshSettings};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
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
    core: CoreProcess,
    client: Client,
    askpass: Arc<AskpassService>,
    pub(crate) mgr: Arc<SshManager>,
    script: Arc<ScriptFile>,
    _dir: tempfile::TempDir,
}

impl Ssh {
    pub(crate) async fn start(o: &Opts, script: &Path, app: &App) -> R<Ssh> {
        let core_exe = o.core_exe.clone().unwrap_or_else(|| usage());
        let script = Arc::new(ScriptFile::load(script)?);
        // Short, in /tmp: the askpass and core socket paths must stay under the Unix limit.
        let dir = tempfile::Builder::new().prefix("partnerit-test-").tempdir_in("/tmp")?;
        let launcher = Launcher::new(LauncherConfig {
            exe: std::fs::canonicalize(&core_exe)?,
            socket: dir.path().join("run/core.sock"),
            owner: format!("partnerit-test-driver-{}", std::process::id()),
            env: EnvPolicy::private(dir.path())?,
            client: Default::default(),
        })?;
        let core = launcher.start().await?;
        let client = core.connect().await?;
        let askpass = AskpassService::start(
            AskpassConfig { dir: dir.path().join("ap"), helper: partnerit_services::services::askpass_helper(std::env::current_exe().ok().as_deref()), ask_timeout: Duration::from_secs(60) },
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
        Ok(Ssh { core, client, askpass, mgr, script, _dir: dir })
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

    /// Ends every session, stops the core and reports what was left.
    pub(crate) async fn finish(mut self) -> Value {
        let sessions_at_end = self.mgr.list().len();
        self.mgr.end_all("the test driver ended").await;
        let terminals_left = self.terminals().await;
        drop(self.mgr);
        let launches_left = self.askpass.launches();
        drop(self.askpass);
        drop(self.client);
        let stopped = self.core.stop(Duration::from_secs(15)).await;
        json!({
            "sessions_at_end": sessions_at_end, "terminals_left": terminals_left, "askpass_launches_left": launches_left,
            "core_stopped": stopped.is_ok_and(|r| !r.killed && !r.socket_left), "processes_left": usize::from(self.core.is_running()),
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
        let result: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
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
