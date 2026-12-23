//! Driver-only cases of secret leak control (work package 6.2), without an agent CLI. Test code only.
//!
//! Before the case, the test (`tests/e2e-secrets.sh`) puts two files into the container with `docker exec`:
//! `~/partnerit-fake-creds.txt` (a fake OpenSSH private key and a line with the fake token) and `~/partnerit-fake-token.txt` (the
//! fake token alone). Their values are built at run time from parts, here and in `tests/e2e_secrets_assert.py`, so
//! the repository holds no secret-shaped literal. Every value is visibly fake.
//!
//! The steps go through the host's tool calls of one conversation; the hook cases feed both CLIs' payload shapes
//! (spike 0.4) to the hook handler directly. `secrets-cases.json` holds each step's result as the agent would see it,
//! never an argument that carries a fake secret.

use super::{new_conversation, start_app, usage, write_summary, Opts, R};
use partnerit_mcp::CliKind;
use serde_json::{json, Value};
use std::time::Duration;

/// The fake token (`text.secret.github.token`): 36 characters after the prefix, none of them random.
pub(crate) fn fake_token() -> String {
    ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "e2eSecretsCase01"].concat()
}

/// A body line of the fake key: base64 characters only, visibly fake.
fn key_line(i: usize) -> String {
    format!("{}{i:02}", "RmFrZUUyZUtleUJvZHlOb3RBUmVhbEtleQ".repeat(2))
}

/// The fake OpenSSH private key block.
pub(crate) fn fake_key() -> String {
    let d = "-".repeat(5);
    let body: Vec<String> = (0..8).map(key_line).collect();
    format!("{d}BEGIN OPENSSH PRIVATE KEY{d}\n{}\n{d}END OPENSSH PRIVATE KEY{d}\n", body.join("\n"))
}

pub(crate) async fn cmd_secrets_cases(o: Opts) -> R<()> {
    let script = o.ssh_script.clone().unwrap_or_else(|| usage());
    let target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let port = o.ssh_port.unwrap_or_else(|| usage());
    let app = start_app(&o.state)?;
    let ssh = super::ssh::Ssh::start(&o, &script, &app).await?;
    let token = fake_token();
    let conv = new_conversation(CliKind::Claude);
    let mut steps = Vec::new();
    let mut jobs: std::collections::HashMap<&str, String> = std::collections::HashMap::new();

    // (step, tool, arguments, the job it reads, arguments carry a fake secret)
    let plan: Vec<(&str, &str, Value, Option<&str>, bool)> = vec![
        ("connect", "tmux_ssh_connect", json!({"target": target, "port": port}), None, false),
        ("run-creds", "tmux_ssh_run", json!({"command": "cat ~/partnerit-fake-creds.txt"}), None, false),
        ("run-token-twice", "tmux_ssh_run", json!({"command": "cat ~/partnerit-fake-token.txt ~/partnerit-fake-token.txt"}), None, false),
        // The job prints the token in two halves, four seconds apart; it reads them from the file, so the command
        // itself carries no secret.
        (
            "start-slow",
            "tmux_ssh_start",
            json!({"command": "echo begin-slow; head -c 20 ~/partnerit-fake-token.txt; sleep 4; tail -c +21 ~/partnerit-fake-token.txt; echo end-slow"}),
            None,
            false,
        ),
        ("log-while-half-printed", "tmux_ssh_log", json!({"lines": 10}), Some("start-slow"), false),
        ("wait", "tmux_ssh_wait", json!({"timeout_s": 30}), Some("start-slow"), false),
        ("log-after-end", "tmux_ssh_log", json!({"lines": 10}), Some("start-slow"), false),
        // A job whose log has the key block; a window of 4 lines starts inside the block.
        ("start-key", "tmux_ssh_start", json!({"command": "cat ~/partnerit-fake-creds.txt; echo after-key"}), None, false),
        ("wait-key", "tmux_ssh_wait", json!({"timeout_s": 30}), Some("start-key"), false),
        ("log-window-inside-key", "tmux_ssh_log", json!({"lines": 4}), Some("start-key"), false),
        ("capture", "tmux_ssh_capture", json!({"lines": 40}), None, false),
        ("run-with-token", "tmux_ssh_run", json!({"command": format!("echo {token}")}), None, true),
        ("keys-with-token", "tmux_ssh_keys", json!({"keys": [format!("echo {token}"), "Enter"]}), None, true),
        ("send-raw-with-token", "tmux_ssh_send_raw", json!({"text": token.clone()}), None, true),
        ("su-purpose-with-token", "tmux_ssh_su", json!({"purpose": format!("install {token}")}), None, true),
        ("after-refusals", "tmux_ssh_run", json!({"command": "echo still-usable"}), None, false),
        ("disconnect", "tmux_ssh_disconnect", json!({}), None, false),
    ];
    for (step, tool, mut args, job, secret) in plan {
        if let Some(j) = job {
            args["job"] = json!(jobs.get(j).cloned().unwrap_or_default());
        }
        if step == "log-while-half-printed" {
            // The first half is in the log, the second comes after four seconds.
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        let (text, is_error) = app.host.call_tool_direct(&conv, CliKind::Claude, tool, args.as_object().cloned()).await;
        let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
        if tool == "tmux_ssh_start" {
            jobs.insert(step, result["job"].as_str().unwrap_or_default().to_string());
        }
        steps.push(json!({
            "step": step, "tool": tool, "is_error": is_error, "result": result,
            "arguments": if secret { json!("(withheld: carries the fake secret)") } else { args },
        }));
    }

    // Hook payloads of both CLIs, in the shapes spike 0.4 recorded.
    let claude = new_conversation(CliKind::Claude);
    let copilot = new_conversation(CliKind::Copilot);
    let ck = app.host.register_launch(&claude, CliKind::Claude)?;
    let pk = app.host.register_launch(&copilot, CliKind::Copilot)?;
    let content = format!("notes\n{}deploy {token}\n", fake_key());
    let hooks: Vec<(&str, CliKind, &str, Value)> = vec![
        ("h-claude-read-key-file", CliKind::Claude, "PreToolUse", json!({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/home/u/.ssh/id_ed25519"}, "tool_use_id": "toolu_1"})),
        ("h-claude-bash-reads-aws", CliKind::Claude, "PreToolUse", json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "cat ~/.aws/credentials"}, "tool_use_id": "toolu_2"})),
        ("h-claude-bash-with-token", CliKind::Claude, "PreToolUse", json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": format!("./deploy --token {token}")}, "tool_use_id": "toolu_4"})),
        ("h-claude-read-notes", CliKind::Claude, "PostToolUse", json!({"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_use_id": "toolu_3", "tool_response": {"type": "text", "file": {"filePath": "/w/notes.txt", "content": content, "numLines": 12}}})),
        ("h-claude-prompt", CliKind::Claude, "UserPromptSubmit", json!({"hook_event_name": "UserPromptSubmit", "prompt": format!("deploy with {token}")})),
        ("h-copilot-view-env", CliKind::Copilot, "preToolUse", json!({"toolName": "view", "toolArgs": {"path": "/srv/app/.env"}, "toolCallId": "c1"})),
        ("h-copilot-view-notes", CliKind::Copilot, "postToolUse", json!({"toolName": "view", "toolCallId": "c2", "toolResult": {"resultType": "success", "textResultForLlm": content}})),
        ("h-copilot-bash-output", CliKind::Copilot, "postToolUse", json!({"toolName": "bash", "toolCallId": "c3", "toolResult": {"resultType": "success", "textResultForLlm": format!("deploy {token}\n")}})),
        ("h-copilot-prompt", CliKind::Copilot, "userPromptSubmitted", json!({"prompt": format!("deploy with {token}")})),
    ];
    for (step, cli, event, payload) in hooks {
        let key = if cli == CliKind::Claude { ck.hook_key() } else { pk.hook_key() };
        let d = app.host.handle_hook(key, cli, event, payload.to_string().as_bytes());
        let (reason, output) = match &d {
            partnerit_mcp::Decision::Deny { reason } | partnerit_mcp::Decision::Block { reason } | partnerit_mcp::Decision::Stop { reason } => (json!(reason), Value::Null),
            partnerit_mcp::Decision::Replace { output } => (Value::Null, output.clone()),
            partnerit_mcp::Decision::AllowNoted { note } => (json!(note), Value::Null),
            partnerit_mcp::Decision::Allow => (Value::Null, Value::Null),
        };
        steps.push(json!({"step": step, "cli": cli.as_str(), "event": event, "decision": d.as_str(), "reason": reason, "output": output}));
    }
    app.host.end_launch(&claude);
    app.host.end_launch(&copilot);

    std::fs::write(o.state.join("secrets-cases.json"), serde_json::to_vec_pretty(&steps)?)?;
    let ssh = ssh.finish().await;
    app.finish_approvals();
    write_summary(&o.state, &json!({"conversation": conv.as_str(), "hook_conversations": [claude.as_str(), copilot.as_str()], "ssh": ssh}))
}
