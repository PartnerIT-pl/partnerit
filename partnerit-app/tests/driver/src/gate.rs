//! `gate-cases`: the approval gate without an agent CLI. SSH calls go through the host's tool calls (the same checks
//! and audit records as an agent's), the local hook through the real hook bridge (the driver's own `hook-bridge` subcommand) with a launch's hook key. The
//! approval panel is the scripted one (`partnerit_approvals::script`). Test code only.
//!
//! The container must have `/tmp/partnerit-gate/{a,b,d,f,g,h,cA,cB}/build` and `/tmp/partnerit-gate/e` (created by the e2e script), and
//! the work directory a `build` directory; what is left of them afterwards is checked by the script, not here.

use super::ssh::Ssh;
use super::{new_conversation, own_program, start_app_with, usage, write_summary, App, Opts, R};
use partnerit_approvals::script::Rule;
use partnerit_approvals::PanelDecision::{Approve, Cancel};
use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

fn conversation(n: &str) -> ConversationId {
    let base = new_conversation(CliKind::Claude);
    ConversationId::native(&format!("{}-{n}", base.as_str())).expect("valid id")
}

struct Cases<'a> {
    app: &'a App,
    ssh: &'a Ssh,
    steps: Vec<Value>,
}

impl Cases<'_> {
    /// One tool call through the host, recorded as a step; returns the parsed result.
    async fn call(&mut self, step: &str, conv: &ConversationId, tool: &str, args: Value) -> Value {
        let (text, is_error) = self.app.host.call_tool_direct(conv, CliKind::Claude, tool, args.as_object().cloned()).await;
        let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
        self.steps.push(json!({
            "step": step, "conversation": conv.as_str(), "tool": tool, "arguments": args, "is_error": is_error,
            "result": result, "terminals_after": self.ssh.terminals().await,
        }));
        result
    }

    fn note(&mut self, step: &str, result: Value) {
        self.steps.push(json!({"step": step, "is_error": false, "result": result}));
    }
}

fn id(v: &Value) -> String {
    v["approval"].as_str().unwrap_or("none").to_string()
}

/// One pre-tool event through the real hook bridge, as Claude Code sends it. Returns the bridge's output (empty when
/// the call is allowed).
async fn hook(socket: &Path, key_file: &Path, command: &str, cwd: &Path) -> R<String> {
    let payload = json!({
        "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command, "description": "test"},
        "tool_use_id": "toolu_gate_case", "cwd": cwd,
    });
    let mut child = tokio::process::Command::new(own_program())
        .args(["hook-bridge", "--cli", "claude", "--event", "PreToolUse", "--socket"])
        .arg(socket)
        .arg("--key-file")
        .arg(key_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    stdin.write_all(payload.to_string().as_bytes()).await?;
    drop(stdin);
    let out = child.wait_with_output().await?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The decision a bridge output means, the reason and the approval id named in it.
fn hook_result(out: &str) -> Value {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    let reason = v["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap_or("").to_string();
    let decision = if out.is_empty() { "allow" } else { v["hookSpecificOutput"]["permissionDecision"].as_str().unwrap_or("unreadable") };
    let approval = regex_approval(&reason);
    json!({"decision": decision, "reason": reason, "approval": approval})
}

fn regex_approval(text: &str) -> Option<String> {
    let at = text.find("approval ap-")? + "approval ".len();
    Some(text[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect())
}

pub(crate) async fn cmd_gate_cases(o: Opts) -> R<()> {
    let script = o.ssh_script.clone().unwrap_or_else(|| usage());
    let target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let port = o.ssh_port.unwrap_or_else(|| usage());
    let workdir: PathBuf = o.workdir.clone().unwrap_or_else(|| usage());
    let limit = o.hold_limit.unwrap_or(Duration::from_secs(8));
    let rules = vec![
        Rule::new("/tmp/partnerit-gate/a/", Some(Cancel)),
        // Decided after a delay, so that the repeat without the id happens while the hold is pending.
        Rule { delay: Duration::from_secs(2), ..Rule::new("/tmp/partnerit-gate/b/", Some(Approve)) },
        Rule::new("/tmp/partnerit-gate/d/", Some(Approve)),
        Rule::new("/tmp/partnerit-gate/e", Some(Cancel)),
        Rule::new("/tmp/partnerit-gate/f/", None),
        Rule::new("/tmp/partnerit-gate/g/", Some(Approve)),
        Rule::new("/tmp/partnerit-gate/h/", None),
        // The `cd` variant: approved, but the session changes before the repeat.
        Rule::new("rm -r -f build", Some(Approve)),
        // The local command: the first hold is cancelled, the second approved, any later one left.
        Rule::new("rm -rf build", Some(Cancel)),
        Rule::new("rm -rf build", Some(Approve)),
    ];
    let app = start_app_with(&o.state, rules, Some(limit))?;
    let ssh = Ssh::start(&o, &script, &app).await?;
    let (c1, c2, c3) = (conversation("first"), conversation("second"), conversation("local"));
    let mut k = Cases { app: &app, ssh: &ssh, steps: Vec::new() };
    let run = |cmd: &str| json!({"command": cmd});
    let with = |cmd: &str, approval: &str| json!({"command": cmd, "approval": approval});
    let wait = |approval: &str, secs: u64| json!({"approval": approval, "timeout_s": secs});
    let (a, b, d, f, g, h) = ("rm -rf /tmp/partnerit-gate/a/build", "rm -rf /tmp/partnerit-gate/b/build", "rm -rf /tmp/partnerit-gate/d/build", "rm -rf /tmp/partnerit-gate/f/build", "rm -rf /tmp/partnerit-gate/g/build", "rm -rf /tmp/partnerit-gate/h/build");

    let v = k.call("connect", &c1, "tmux_ssh_connect", json!({"target": target, "port": port})).await;
    let main = v["session"].as_str().unwrap_or_default().to_string();

    // Cancel: the repeat with the id is refused.
    let ia = id(&k.call("a-held", &c1, "tmux_ssh_run", run(a)).await);
    k.call("a-wait", &c1, "approval_wait", wait(&ia, 20)).await;
    k.call("a-repeat", &c1, "tmux_ssh_run", with(a, &ia)).await;

    // Approve: another command with the id is refused, the right one runs once.
    let ib = id(&k.call("b-held", &c1, "tmux_ssh_run", run(b)).await);
    k.call("b-repeat-while-pending", &c1, "tmux_ssh_run", run(b)).await;
    k.call("b-wait", &c1, "approval_wait", wait(&ib, 20)).await;
    k.call("b-other-command", &c1, "tmux_ssh_run", with(a, &ib)).await;
    k.call("b-repeat", &c1, "tmux_ssh_run", with(b, &ib)).await;
    k.call("b-second-use", &c1, "tmux_ssh_run", with(b, &ib)).await;

    // A background job.
    let id_d = id(&k.call("d-start-held", &c1, "tmux_ssh_start", run(d)).await);
    k.call("d-wait", &c1, "approval_wait", wait(&id_d, 20)).await;
    let v = k.call("d-start-repeat", &c1, "tmux_ssh_start", with(d, &id_d)).await;
    let job = v["job"].as_str().unwrap_or("none").to_string();
    k.call("d-job-wait", &c1, "tmux_ssh_wait", json!({"job": job, "timeout_s": 30})).await;

    // An approval is for the session as measured: a `cd` before the repeat ends it (session_changed), nothing is sent,
    // and it cannot be retried. `rm -r -f build` is relative: in cA the measurement counts cA/build.
    k.call("cd-to-a", &c1, "tmux_ssh_run", run("cd /tmp/partnerit-gate/cA")).await;
    let icd = id(&k.call("cd-held", &c1, "tmux_ssh_run", run("rm -r -f build")).await);
    k.call("cd-elsewhere", &c1, "tmux_ssh_run", run("cd /tmp/partnerit-gate/cB")).await;
    k.call("cd-wait", &c1, "approval_wait", wait(&icd, 20)).await;
    k.call("cd-repeat", &c1, "tmux_ssh_run", with("rm -r -f build", &icd)).await;
    k.call("cd-repeat-again", &c1, "tmux_ssh_run", with("rm -r -f build", &icd)).await;
    k.call("cd-wait-after", &c1, "approval_wait", wait(&icd, 1)).await;

    // Typed text: held unmeasured, cancelled, nothing typed.
    let ie = id(&k.call("e-raw-held", &c1, "tmux_ssh_send_raw", json!({"text": "rm -rf /tmp/partnerit-gate/e"})).await);
    k.call("e-wait", &c1, "approval_wait", wait(&ie, 20)).await;

    // A risky command with a secret is held like any other; nothing shows or records the value.
    k.call("secret", &c1, "tmux_ssh_run", run("API_TOKEN=fake-not-secret-gate-0001 rm -rf /tmp/partnerit-gate/a/build")).await;

    // The agent's side cannot decide: no tool takes a decision, a run with a pending id is refused.
    let ih = id(&k.call("h-held", &c1, "tmux_ssh_run", run(h)).await);
    k.call("h-agent-decision-parameter", &c1, "approval_wait", json!({"approval": ih, "decision": "approve"})).await;
    k.call("h-agent-run-while-pending", &c1, "tmux_ssh_run", with(h, &ih)).await;
    k.call("h-wait-short", &c1, "approval_wait", wait(&ih, 1)).await;
    let names = app.host.registry().names();
    k.note("tools", json!(names));

    // Nobody decides: timed out after the limit.
    let i_f = id(&k.call("f-held", &c1, "tmux_ssh_run", run(f)).await);
    k.call("f-wait-timeout", &c1, "approval_wait", wait(&i_f, limit.as_secs() + 5)).await;
    k.call("f-repeat-after-timeout", &c1, "tmux_ssh_run", with(f, &i_f)).await;
    k.call("h-wait-final", &c1, "approval_wait", wait(&ih, 1)).await;

    // Bound to the session and the conversation.
    let ig = id(&k.call("g-held", &c1, "tmux_ssh_run", run(g)).await);
    k.call("g-wait", &c1, "approval_wait", wait(&ig, 20)).await;
    let v = k.call("twin-connect", &c1, "tmux_ssh_connect", json!({"target": target, "port": port, "twin": true})).await;
    let twin = v["session"].as_str().unwrap_or_default().to_string();
    k.call("g-other-session", &c1, "tmux_ssh_run", json!({"command": g, "approval": ig, "session": twin})).await;
    k.call("release", &c1, "tmux_ssh_release", json!({"session": main})).await;
    k.call("g-other-conversation", &c2, "tmux_ssh_run", json!({"command": g, "approval": ig, "session": main})).await;
    k.call("g-wait-other-conversation", &c2, "approval_wait", wait(&ig, 1)).await;
    k.call("disconnect-twin", &c1, "tmux_ssh_disconnect", json!({"session": twin})).await;
    k.call("disconnect", &c2, "tmux_ssh_disconnect", json!({"session": main})).await;

    // The local hook through the real bridge.
    let secrets = app.host.register_launch(&c3, CliKind::Claude)?;
    let keys = tempfile::Builder::new().prefix("partnerit-k-").tempdir()?;
    let key_file = keys.path().join("hook.key");
    std::fs::write(&key_file, secrets.hook_key())?;
    drop(secrets);
    let socket = app.socket.clone();
    let l1 = hook_result(&hook(&socket, &key_file, "rm -rf build", &workdir).await?);
    let il1 = l1["approval"].as_str().unwrap_or("none").to_string();
    k.note("local-held", l1);
    k.call("local-wait-cancelled", &c3, "approval_wait", wait(&il1, 20)).await;
    let l2 = hook_result(&hook(&socket, &key_file, "rm -rf build", &workdir).await?);
    let il2 = l2["approval"].as_str().unwrap_or("none").to_string();
    k.note("local-held-again", l2);
    k.call("local-wait-approved", &c3, "approval_wait", wait(&il2, 20)).await;
    k.note("local-other-command", hook_result(&hook(&socket, &key_file, "rm -rf ./build", &workdir).await?));
    k.note("local-other-directory", hook_result(&hook(&socket, &key_file, "rm -rf build", &workdir.join("build")).await?));
    k.note("local-repeat", hook_result(&hook(&socket, &key_file, "rm -rf build", &workdir).await?));
    k.note("local-second-use", hook_result(&hook(&socket, &key_file, "rm -rf build", &workdir).await?));
    k.note("local-guarded-program", hook_result(&hook(&socket, &key_file, "ssh -V && rm -rf build", &workdir).await?));
    app.host.end_launch(&c3);

    let steps = std::mem::take(&mut k.steps);
    std::fs::write(o.state.join("gate-cases.json"), serde_json::to_vec_pretty(&steps)?)?;
    let ssh = ssh.finish().await;
    let decided = app.finish_approvals();
    write_summary(
        &o.state,
        &json!({"conversations": [c1.as_str(), c2.as_str(), c3.as_str()], "ssh": ssh, "hold_limit_s": limit.as_secs(), "approvals_decided": decided.as_array().map(Vec::len)}),
    )
}
