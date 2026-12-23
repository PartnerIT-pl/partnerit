//! job-8vg.24: the pre-tool denial of `ssh` in an interactive launch, forced without a model.
//!
//! In the interactive runs of work package 1.3 both models refused to run `ssh` by themselves, so the hook's denial was
//! never exercised there. This test plays the CLI's part: it prepares an interactive launch of each CLI, takes the
//! pre-tool hook command exactly as the launch wrote it (`settings.json` for Claude Code, `hooks/partnerit.json` for
//! Copilot CLI, `codex-home/config.toml` for Codex CLI, `agy/.agents/hooks.json` for Antigravity CLI), runs it with `sh -c` the way the CLI does, feeds it a shell call of `ssh`, and checks the denial the
//! CLI would read and the audit record the application wrote. The bridge is the real `hook-bridge` subcommand of a program that runs it, and the
//! application side is the real host on its socket. No agent CLI and no model call.
//!
//! Pi has no hook file: its generated extension spawns the bridge itself, so the command is the one the extension
//! builds from its embedded configuration (program, subcommand, `--cli pi`, socket, key file, deadline).
//!
//! Unix only: the hook commands are run with `sh -c`. The Windows launch's hooks are in exec form and are run the same
//! way by `tests/windows_launch.rs`.
#![cfg(unix)]

use partnerit_agents::{prepare, sq, Bridges, LaunchRequest, Mode};
use partnerit_audit::{Event, Filter, Record, RecordReader, SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_mcp::{serve, CliKind, Host, HostConfig, PassThroughRedactor, PeerCheck, AUDIT_KIND_HOOK};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};

/// Builds the example `bridge_program` of `partnerit-mcp` once and returns its path: the program whose subcommands are
/// the bridges, as `partnerit-core` is (as `partnerit-mcp`'s bridge tests do).
fn program() -> &'static PathBuf {
    static H: OnceLock<PathBuf> = OnceLock::new();
    H.get_or_init(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let ok = std::process::Command::new(cargo)
            .args(["build", "--quiet", "-p", "partnerit-mcp", "--example", "bridge_program"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .expect("cargo build of the bridge program")
            .success();
        assert!(ok, "building the bridge program failed");
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        target.join("debug/examples/bridge_program")
    })
}

/// Runs a hook command line as the CLI does (`sh -c`, the event on stdin) and returns its stdout and exit code.
fn run_hook(command: &str, event: &Value, cwd: &Path) -> (String, Option<i32>) {
    let mut child = std::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(event.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (String::from_utf8_lossy(&out.stdout).trim().to_string(), out.status.code())
}

/// A stand-in for `codex app-server`, which a Codex launch asks before it is handed over (work package C1): it
/// answers `initialize` and lists every trust key of the launch's `config.toml` as trusted and enabled.
fn fake_codex(path: &Path) {
    let script = r#"#!/bin/sh
[ "$1" = app-server ] || exit 64
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"id":1,"result":{}}' ;;
    *'"method":"hooks/list"'*)
      list=$(grep -o "$CODEX_HOME/config.toml:[a-z_]*:[0-9]*:[0-9]*" "$CODEX_HOME/config.toml" | sort -u | sed 's/.*/{"key":"&","trustStatus":"trusted","enabled":true}/' | paste -sd, -)
      printf '{"id":2,"result":{"data":[{"hooks":[%s],"warnings":[],"errors":[]}]}}\n' "$list" ;;
  esac
done
"#;
    use std::os::unix::fs::PermissionsExt;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, script).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&tmp, path).unwrap();
    // A file just written may still be open in a process forked meanwhile (ETXTBSY): probe until it runs.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match std::process::Command::new(path).output() {
            Ok(_) => break,
            Err(e) if e.raw_os_error() == Some(26) && std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => panic!("stand-in {} cannot be run: {e}", path.display()),
        }
    }
}

/// A stand-in for `grok inspect --json`, which a Grok Build launch asks (the same as in `grok_launch.rs`).
fn fake_grok(path: &Path, core: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(
        path,
        format!(
            r#"#!/bin/sh
[ "$1" = "--version" ] && {{ echo "$(cat version 2>/dev/null || echo 'grok 2.0.25 (fake) [unified]')"; exit; }}
[ "$1 $2" = "inspect --json" ] || exit 9
src="\"source\":{{\"type\":\"configToml\",\"path\":\"$GROK_HOME/config.toml\"}}"
hooks=$(sed -n 's/^\[\[hooks\.\([A-Za-z]*\)\]\]$/\1/p' "$GROK_HOME/config.toml" | sed 's/\([a-z]\)\([A-Z]\)/\1_\2/g' | tr A-Z a-z | while read e; do
  printf '{{"event":"%s","target":"{core}",%s}},' "$e" "$src"; done)
printf '{{"hooks":[%s{{"event":"none"}}%s],"mcpServers":[{{"name":"partnerit",%s}}%s],"plugins":[%s],"lspServers":[],"permissions":{{"enforced":[%s]}}}}' \
  "$hooks" "$(cat extra-hooks 2>/dev/null)" "$src" "$(cat extra-mcp 2>/dev/null)" "$(cat extra-plugins 2>/dev/null)" "$(cat enforced 2>/dev/null)""#,
            core = core.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The `agent_hook` records of one conversation.
fn hook_records(audit: &Path, conversation: &ConversationId) -> Vec<Value> {
    let recs: Vec<Record> = RecordReader::collect_records(audit, Filter::default()).unwrap();
    recs.into_iter()
        .filter(|r| r.conversation.as_ref().map(|c| c.as_str()) == Some(conversation.as_str()))
        .filter_map(|r| match r.event {
            // Typed since c48eb55; an older record of the same kind still reads as `Unknown`.
            Event::AgentHook { fields } => Some(Value::Object(fields)),
            Event::Unknown { kind, data } if kind == AUDIT_KIND_HOOK => Some(data),
            _ => None,
        })
        .collect()
}

/// The hook group of an Antigravity CLI launch.
fn agy_group(launch: &Path) -> Value {
    read_json(&launch.join("agy/.agents/hooks.json")).as_object().unwrap().values().next().unwrap().clone()
}

/// An event of agy's main conversation.
fn agy_event(work: &Path, step: u32, call: Value) -> Value {
    json!({"cwd": work, "conversationId": "c-fake", "rootConversationId": "c-fake", "stepIdx": step, "toolCall": call})
}

/// agy lets a call run when it does not know the answer, so what the bridge prints and what the wrapper takes have to be the same, for each hook of the
/// launch. (`antigravity_launch.rs` has the answers that the wrapper does not take.)
async fn the_other_answers_pass_agys_wrappers(launch: &Path, work: &Path) {
    let group = agy_group(launch);
    let tool = |event: &str| group[event][0]["hooks"][0]["command"].as_str().unwrap().to_string();
    let plugin = std::fs::read_dir(launch.join("agy/.agents/plugins")).unwrap().flatten().next().unwrap().path();
    let hook = read_json(&plugin.join("hooks.json"))["hooks"]["UserPromptSubmit"][0].clone();
    assert_eq!((hook["command"].as_str(), hook["args"][0].as_str()), (Some("sh"), Some("-c")));
    let prompt = hook["args"][1].as_str().unwrap().to_string();
    let command = json!({"id": "call_fake_2", "name": "run_command", "args": {"CommandLine": "echo hi", "WaitMsBeforeAsync": 500}});
    let mut done = agy_event(work, 3, command.clone());
    done["result"] = json!("Command exited with code 0.\n\nCommand output:\nhi\n");
    for (line, event, want) in [
        // Without a prompt before, a turn is stopped; the hook of this event has no wrapper.
        (group["PreInvocation"][0]["command"].as_str().unwrap().to_string(), agy_event(work, 0, Value::Null), None),
        (prompt.clone(), json!({"session_id": "c-fake", "cwd": work, "prompt": "say hi"}), Some("")),
        (tool("PreToolUse"), agy_event(work, 3, command), Some(r#"{"decision":"ask","overwrite":{"WaitMsBeforeAsync":10000}}"#)),
        (tool("PreToolUse"), agy_event(work, 4, json!({"id": "call_fake_3", "name": "list_dir", "args": {}})), Some(r#"{"decision":"allow"}"#)),
        (tool("PostToolUse"), done, Some("{}")),
    ] {
        let w = work.to_path_buf();
        let (out, code) = tokio::task::spawn_blocking(move || run_hook(&line, &event, &w)).await.unwrap();
        assert_eq!(code, Some(0), "{out}");
        match want {
            Some(want) => assert_eq!(out, want),
            None => assert!(out.contains(r#""terminationBehavior":"terminate""#), "{out}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_interactive_launch_hook_denies_ssh_and_the_audit_log_records_it() {
    let base = tempfile::Builder::new().prefix("partnerit-d-").tempdir().unwrap();
    let audit_file = base.path().join("audit.jsonl");
    let audit = Arc::new(
        Writer::open(&audit_file, WriterConfig { device_id: "device-fake-test".into() }, Arc::new(PassThroughRedactor), Arc::new(SystemClock))
            .unwrap(),
    );
    let host = Host::new(HostConfig { app_version: "0.0.0-test".into(), user_id: Some("user-fake".into()) }, audit);
    let _server = serve(host.clone(), &base.path().join("sock"), PeerCheck::default()).unwrap();
    let socket = base.path().join("sock").join(partnerit_mcp::SOCKET_NAME);
    let home = base.path().join("home");
    std::fs::create_dir_all(home.join(".copilot")).unwrap();
    std::fs::write(home.join(".copilot/config.json"), "{\"loggedInUsers\":[{\"host\":\"https://github.com\",\"login\":\"fake-user\"}]}").unwrap();
    let work = base.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    // A documentation address (TEST-NET-3) and a visibly fake account: nothing is ever connected to.
    let ssh = "ssh admin-fake@203.0.113.10 uptime";
    let codex = base.path().join("codex");
    fake_codex(&codex);
    let grok = base.path().join("grok");
    fake_grok(&grok, program());
    let agy = base.path().join("agy");
    std::fs::write(&agy, include_str!("fixtures/agy.py")).unwrap();
    std::fs::set_permissions(&agy, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();

    for (cli, conv) in [
        (CliKind::Claude, "conv-fake-deny-claude"),
        (CliKind::Copilot, "conv-fake-deny-copilot"),
        (CliKind::Codex, "conv-fake-deny-codex"),
        (CliKind::Pi, "conv-fake-deny-pi"),
        (CliKind::Grok, "conv-fake-deny-grok"),
        (CliKind::Antigravity, "conv-fake-deny-antigravity"),
    ] {
        let conversation = ConversationId::native(conv).unwrap();
        let secrets = host.register_launch(&conversation, cli).unwrap();
        let req = LaunchRequest {
            cli,
            program: match cli {
                CliKind::Codex => codex.clone(),
                CliKind::Grok => grok.clone(),
                CliKind::Antigravity => agy.clone(),
                _ => PathBuf::from(cli.as_str()),
            },
            workdir: work.clone(),
            conversation: conversation.clone(),
            mode: Mode::Interactive,
            model: None,
            runtime_dir: base.path().join("run"),
            bridges: Bridges { program: program().clone(), socket: socket.clone() },
            home: home.clone(),
            copilot_config: None,
            claude_user_settings: None,
            user_config: false,
            extra_args: Vec::new(),
            core_instructions: None,
        };
        let launch = prepare(&req, &secrets).unwrap();
        let args = launch.args();
        // The hook command and the event exactly as each CLI has them.
        let (command, event) = match cli {
            CliKind::Claude => {
                let s = read_json(&launch.dir().join("settings.json"));
                let group = &s["hooks"]["PreToolUse"][0];
                assert_eq!(group["matcher"], "*", "every tool goes through the hook");
                assert_eq!(group["hooks"][0]["onFailure"], "block");
                // The rule is the second layer; the interactive launch grants no blanket Bash permission.
                assert!(args.contains(&"Bash(ssh *)".to_string()) && !args.contains(&"Bash".to_string()), "{args:?}");
                let event = json!({"session_id": "s-fake", "hook_event_name": "PreToolUse", "cwd": work, "permission_mode": "auto",
                    "tool_name": "Bash", "tool_input": {"command": ssh, "description": "Check the uptime"}, "tool_use_id": "toolu_fake_1"});
                (group["hooks"][0]["command"].as_str().unwrap().to_string(), event)
            }
            CliKind::Copilot => {
                let h = read_json(&launch.dir().join("copilot-home/hooks/partnerit.json"));
                assert!(args.contains(&"--deny-tool=shell(ssh:*)".to_string()) && !args.contains(&"--allow-tool=shell".to_string()), "{args:?}");
                let event = json!({"sessionId": "s-fake", "timestamp": 0, "cwd": work, "toolName": "bash",
                    "toolArgs": {"command": ssh, "description": "Check the uptime"}, "toolCallId": "call_fake_1"});
                (h["hooks"]["preToolUse"][0]["bash"].as_str().unwrap().to_string(), event)
            }
            CliKind::Codex => {
                let c: toml::Table = std::fs::read_to_string(launch.dir().join("codex-home/config.toml")).unwrap().parse().unwrap();
                let group = &c["hooks"]["PreToolUse"][0];
                assert!(group.get("matcher").is_none(), "every tool goes through the hook");
                // Codex lets a failed hook through: the command fails closed by itself.
                let command = group["hooks"][0]["command"].as_str().unwrap().to_string();
                assert!(command.starts_with("/bin/sh -c ") && command.contains("exit 2"), "{command}");
                assert!(args.contains(&"--no-daemon".to_string()) && !args.contains(&"exec".to_string()), "{args:?}");
                let event = json!({"session_id": "s-fake", "transcript_path": null, "cwd": work, "hook_event_name": "PreToolUse",
                    "model": "fake-model", "permission_mode": "default", "tool_name": "Bash",
                    "tool_input": {"command": ssh}, "tool_use_id": "call_fake_1"});
                (command, event)
            }
            // OpenCode is not in this loop: its guard plugin is tested by tests/opencode_plugin.rs.
            CliKind::OpenCode => unreachable!("not in this test's list"),
            CliKind::Antigravity => {
                // The wrapper around the bridge, as agy starts it with `sh -c`.
                let command = agy_group(launch.dir())["PreToolUse"][0]["hooks"][0]["command"].as_str().unwrap().to_string();
                (command, agy_event(&work, 2, json!({"id": "call_fake_1", "name": "run_command", "args": {"CommandLine": ssh, "WaitMsBeforeAsync": 500}})))
            }
            CliKind::Pi => {
                let ext = std::fs::read_to_string(launch.dir().join(partnerit_agents::pi::EXTENSION_FILE)).unwrap();
                let c = partnerit_agents::pi::embedded_config(&ext).expect("the extension's configuration");
                assert!(args.contains(&"--no-approve".to_string()) && !args.contains(&"-p".to_string()), "{args:?}");
                let s = |k: &str| sq(c[k].as_str().unwrap());
                // The argument vector of the extension's `spawn`, as a shell line.
                let command = format!(
                    "{} {} --cli pi --event PreToolUse --socket {} --key-file {} --deadline-ms {}",
                    s("program"),
                    s("hookSubcommand"),
                    s("socket"),
                    s("keyFile"),
                    c["deadlineMs"]
                );
                let event = json!({"hook_event_name": "PreToolUse", "session_id": conv, "cwd": work,
                    "tool_name": "bash", "tool_input": {"command": ssh}, "tool_use_id": "call_fake_1"});
                (command, event)
            }
            CliKind::Grok => {
                let c: toml::Table = std::fs::read_to_string(launch.dir().join("grok-home/config.toml")).unwrap().parse().unwrap();
                let hook = &c["hooks"]["PreToolUse"][0]["hooks"][0];
                assert_eq!(hook["failClosed"].as_bool(), Some(true));
                assert!(!c["permission"]["allow"].as_array().unwrap().iter().any(|r| r.as_str() == Some("Bash")), "{c}");
                // The argument vector grok starts without a shell, as a shell line.
                let words = std::iter::once(&hook["command"]).chain(hook["args"].as_array().unwrap());
                let command = words.map(|w| sq(w.as_str().unwrap())).collect::<Vec<_>>().join(" ");
                let event = json!({"hook_event_name": "PreToolUse", "session_id": "s-fake", "cwd": work, "tool_name": "run_terminal_command",
                    "tool_input": {"command": ssh}, "tool_use_id": "call_fake_1", "toolInputTruncated": false});
                (command, event)
            }
        };
        let w = work.clone();
        let (out, code) = tokio::task::spawn_blocking(move || run_hook(&command, &event, &w)).await.unwrap();
        assert_eq!(code, Some(0), "{cli:?}: {out}");
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{cli:?}: not JSON: {out:?}"));
        let reason = match cli {
            CliKind::Claude => {
                assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse", "{v}");
                assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny", "{v}");
                v["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap_or_default().to_string()
            }
            CliKind::Copilot => {
                assert_eq!(v["permissionDecision"], "deny", "{v}");
                v["permissionDecisionReason"].as_str().unwrap_or_default().to_string()
            }
            // Codex and Grok Build read Claude Code's form of a denial.
            CliKind::Codex | CliKind::Grok => {
                assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse", "{v}");
                assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny", "{v}");
                v["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap_or_default().to_string()
            }
            CliKind::OpenCode => unreachable!("not in this test's list"),
            // Antigravity CLI knows only this form; the wrapper has let it through as a whole.
            CliKind::Pi | CliKind::Antigravity => {
                assert_eq!(v["decision"], "deny", "{v}");
                v["reason"].as_str().unwrap_or_default().to_string()
            }
        };
        assert!(reason.contains("PartnerIT") && reason.contains("MCP tools"), "{cli:?}: the reason points to the application's tools: {reason}");

        let recs = hook_records(&audit_file, &conversation);
        assert_eq!(recs.len(), 1, "{cli:?}: {recs:?}");
        let r = &recs[0];
        assert_eq!(r["cli"], cli.as_str());
        assert_eq!(r["event"], "pre_tool");
        assert_eq!(r["decision"], "deny");
        assert_eq!(r["command"], ssh);
        assert_eq!(r["programs"], json!(["ssh"]));
        if cli == CliKind::Antigravity {
            the_other_answers_pass_agys_wrappers(launch.dir(), &work).await;
        }
        drop(launch);
        host.end_launch(&conversation);
    }
}
