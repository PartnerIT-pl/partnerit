//! The launch on Windows (job-213), without an agent CLI and without a model call: what each CLI would be given, run
//! the way the CLI runs it, against the real host on its named pipe and the real bridge program.
//!
//! - The launch directory has an access list with one entry, this user's full access, protected from the parent's
//!   entries (`icacls` reads it).
//! - Each CLI's pre-tool hook, taken from the file the launch wrote, is started as the CLI starts it (exec form:
//!   program and arguments, no shell; Pi's extension spawns the same vector), fed a shell call of `ssh`, and denies it;
//!   the audit log records the denial under the launch's conversation.
//! - With the user's configuration, the user's files come in as hard links and the user's directories as junctions,
//!   without developer mode; removing the launch directory leaves the user's files and directories as they were.
//! - An npm batch launcher (`codex.cmd`) is replaced by Node.js and the CLI's script; Codex's own hook check talks to a
//!   stand-in app server written in JavaScript, started through that launcher.
//! - `remove_stale_launch_dirs` removes the directory of a process that no longer runs and keeps one of a running
//!   process.
#![cfg(windows)]

use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode};
use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_mcp::{serve, CliKind, Host, HostConfig, PassThroughRedactor, PeerCheck};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Builds the example `bridge_program` of `partnerit-mcp` and returns its path.
fn bridge_program() -> PathBuf {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let ok = std::process::Command::new(cargo)
        .args(["build", "--quiet", "-p", "partnerit-mcp", "--example", "bridge_program"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("cargo build of the bridge program")
        .success();
    assert!(ok, "building the bridge program failed");
    let target = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    target.join("debug/examples/bridge_program.exe")
}

/// Starts `program` with `args` (no shell), the event on stdin, and returns stdout and the exit code.
fn run_exec(program: &str, args: &[String], event: &Value, cwd: &Path) -> (String, Option<i32>) {
    let mut child = std::process::Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{program}: {e}"));
    child.stdin.take().unwrap().write_all(event.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    (format!("{}{}", String::from_utf8_lossy(&out.stdout).trim(), if err.is_empty() { String::new() } else { format!("\n(stderr: {err})") }), out.status.code())
}

/// The `-Command` text Codex gives PowerShell for a hook: the command and its own lines that turn `$?` and
/// `$LASTEXITCODE` into the exit code (`hooks/src/engine/command_runner.rs`, `build_command`, Codex 0.177).
fn codex_script(command: &str) -> String {
    format!("{command}\nif ($?) {{ exit 0 }}\nif ($LASTEXITCODE) {{ exit $LASTEXITCODE }}\nexit 1")
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The `agent_hook` records of one conversation (raw JSON lines).
fn hook_records(audit: &Path, conversation: &str) -> Vec<Value> {
    std::fs::read_to_string(audit)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|r| r["conversation"] == conversation && r["kind"] == "agent_hook")
        .map(|r| r["data"].clone())
        .collect()
}

/// The access entries `icacls` lists for `path` (the lines after the path's own name, without the summary line).
fn acl_entries(path: &Path) -> Vec<String> {
    let out = std::process::Command::new("icacls").arg(path).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let p = path.to_string_lossy().to_string();
    text.lines()
        .map(|l| l.replacen(&p, "", 1).trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with("Successfully") && !l.contains("processed"))
        .collect()
}

/// A stand-in for `codex app-server` in JavaScript: answers `initialize` and lists every trust key of the launch's
/// `config.toml` as trusted and enabled. Installed the way npm installs a CLI: the script in `node_modules` and npm's
/// batch launcher `codex.cmd` (the `cmd-shim` text) next to it.
fn fake_codex(dir: &Path) -> PathBuf {
    let pkg = dir.join("node_modules").join("fake-codex").join("bin");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("codex.js"),
        r#"const fs = require("fs"); const path = require("path"); const readline = require("readline");
if (process.argv[2] !== "app-server") process.exit(64);
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const m = JSON.parse(line);
  if (m.method === "initialize") console.log(JSON.stringify({ id: 1, result: {} }));
  if (m.method === "hooks/list") {
    const file = path.join(process.env.CODEX_HOME, "config.toml");
    const text = fs.readFileSync(file, "utf8");
    const keys = new Set();
    // A key with backslashes is written as a TOML literal string ('…') or as a basic string ("…", backslashes doubled).
    for (const k of text.matchAll(/(["'])([^"'\n]*config\.toml:[a-z_]+:\d+:\d+)\1/g)) keys.add(k[1] === '"' ? k[2].replace(/\\\\/g, "\\") : k[2]);
    const hooks = [...keys].map((key) => ({ key, trustStatus: "trusted", enabled: true }));
    console.log(JSON.stringify({ id: 2, result: { data: [{ hooks, warnings: [], errors: [] }] } }));
  }
});
"#,
    )
    .unwrap();
    let shim = dir.join("codex.cmd");
    std::fs::write(
        &shim,
        "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\n\r\nendLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\"  \"%dp0%\\node_modules\\fake-codex\\bin\\codex.js\" %*\r\n",
    )
    .unwrap();
    shim
}

/// The user's own CLI files of a fake account.
fn fake_home(home: &Path) {
    let w = |rel: &str, text: &str| {
        let p = home.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    w(".copilot/config.json", "{\"loggedInUsers\":[{\"host\":\"https://github.com\",\"login\":\"fake-user\"}]}");
    w(".copilot/hooks/user-hook.json", "{\"version\": 1, \"hooks\": {}}");
    w(".copilot/agents/fake-agent.md", "fake agent");
    w(".codex/auth.json", "{\"fake\": true}");
    w(".codex/skills/fake-skill/SKILL.md", "fake skill");
    w(".pi/agent/auth.json", "{\"fake\": true}");
    w(".pi/agent/skills/fake/SKILL.md", "fake skill");
    w(".config/opencode/agents/fake.md", "fake agent");
    w(".config/opencode/opencode.json", "{}");
}

fn same_file_text(a: &Path, b: &Path) -> bool {
    std::fs::read(a).ok().is_some_and(|x| std::fs::read(b).ok() == Some(x))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_windows_launch_is_private_links_without_symbolic_links_and_its_hooks_deny_ssh() {
    let base = tempfile::Builder::new().prefix("partnerit-w-").tempdir().unwrap();
    let base_path = partnerit_agents::launcher::canonical(base.path()).unwrap();
    let audit_file = base_path.join("audit.jsonl");
    let audit = std::sync::Arc::new(
        Writer::open(&audit_file, WriterConfig { device_id: "device-fake-test".into() }, std::sync::Arc::new(PassThroughRedactor), std::sync::Arc::new(SystemClock))
            .unwrap(),
    );
    let host = Host::new(HostConfig { app_version: "0.0.0-test".into(), user_id: Some("user-fake".into()) }, audit);
    let bridge = bridge_program();
    let server = serve(host.clone(), &base_path.join("sock"), PeerCheck { program: Some(bridge.clone()) }).unwrap();
    let socket = server.socket_path().to_path_buf();
    assert!(socket.to_string_lossy().starts_with(r"\\.\pipe\"), "{}", socket.display());
    // A home with a space in its name, as `C:\Users\Jan Kowalski` would be.
    let home = base_path.join("home dir");
    fake_home(&home);
    let work = base_path.join("work dir");
    std::fs::create_dir_all(&work).unwrap();
    let npm = base_path.join("npm");
    let codex = fake_codex(&npm);
    let ssh = "ssh admin-fake@203.0.113.10 uptime";

    for (cli, conv) in [
        (CliKind::Claude, "conv-fake-win-claude"),
        (CliKind::Copilot, "conv-fake-win-copilot"),
        (CliKind::Codex, "conv-fake-win-codex"),
        (CliKind::Pi, "conv-fake-win-pi"),
        (CliKind::OpenCode, "conv-fake-win-opencode"),
    ] {
        let conversation = ConversationId::native(conv).unwrap();
        let secrets = host.register_launch(&conversation, cli).unwrap();
        let req = LaunchRequest {
            cli,
            program: if cli == CliKind::Codex { codex.clone() } else { PathBuf::from(format!("{}.exe", cli.as_str())) },
            workdir: work.clone(),
            conversation: conversation.clone(),
            mode: Mode::Interactive,
            model: None,
            runtime_dir: base_path.join("run"),
            bridges: Bridges { program: bridge.clone(), socket: socket.clone() },
            home: home.clone(),
            copilot_config: Some(home.join(".copilot").join("config.json")),
            claude_user_settings: Some(home.join(".claude").join("settings.json")),
            user_config: true,
            extra_args: Vec::new(),
            core_instructions: None,
        };
        let launch = prepare(&req, &secrets).unwrap_or_else(|e| panic!("{cli:?}: prepare: {e}"));
        let dir = launch.dir().to_path_buf();
        let acl = acl_entries(&dir);
        assert_eq!(acl.len(), 1, "{cli:?}: one access entry: {acl:?}");
        let user = std::env::var("USERNAME").unwrap();
        assert!(acl[0].contains(&format!("\\{user}:")) && acl[0].contains("(F)") && !acl[0].contains("(I)"), "{cli:?}: {acl:?}");
        let event_claude = json!({"session_id": "s-fake", "hook_event_name": "PreToolUse", "cwd": work, "permission_mode": "auto",
            "tool_name": "Bash", "tool_input": {"command": ssh, "description": "Check the uptime"}, "tool_use_id": "toolu_fake_1"});
        let hook: Option<(String, Vec<String>, Value)> = match cli {
            CliKind::Claude => {
                let s = read_json(&dir.join("settings.json"));
                let h = &s["hooks"]["PreToolUse"][0]["hooks"][0];
                assert_eq!(h["onFailure"], "block");
                assert!(h.get("shell").is_none());
                Some((h["command"].as_str().unwrap().to_string(), strings(&h["args"]), event_claude.clone()))
            }
            CliKind::Copilot => {
                let h = read_json(&dir.join("copilot-home").join("hooks").join("partnerit.json"));
                let e = &h["hooks"]["preToolUse"][0];
                assert!(e.get("bash").is_none() && e.get("powershell").is_none(), "{e}");
                // The user's hook file: a hard link; the user's agents: a junction.
                let user_hook = home.join(".copilot").join("hooks").join("user-hook.json");
                let linked = dir.join("copilot-home").join("hooks").join("user-hook.json");
                assert!(same_file_text(&user_hook, &linked), "the user's hook file is in the launch");
                let agents = dir.join("copilot-home").join("agents");
                assert_eq!(std::fs::read_link(&agents).ok().map(|p| partnerit_agents::launcher::plain_path(&p)), Some(home.join(".copilot").join("agents")), "a junction");
                assert!(agents.join("fake-agent.md").is_file());
                let event = json!({"sessionId": "s-fake", "timestamp": 0, "cwd": work, "toolName": "powershell",
                    "toolArgs": {"command": ssh, "description": "Check the uptime"}, "toolCallId": "call_fake_1"});
                Some((e["exec"].as_str().unwrap().to_string(), strings(&e["args"]), event))
            }
            CliKind::Codex => {
                // npm's launcher was replaced by Node.js and the script.
                assert!(launch.program().file_name().is_some_and(|n| n.eq_ignore_ascii_case("node.exe")), "{}", launch.program().display());
                assert!(launch.args()[0].ends_with(r"node_modules\fake-codex\bin\codex.js"), "{:?}", launch.args());
                // A command line has at most 32,767 characters: the instructions are in the home's file (job-tu3g).
                assert!(launch.args().iter().map(|a| a.len() + 3).sum::<usize>() < 8_000, "{:?}", launch.args());
                let h = dir.join("codex-home");
                assert!(std::fs::read_to_string(h.join("AGENTS.md")).unwrap().starts_with(partnerit_agents::INSTRUCTIONS.trim_end()));
                assert!(same_file_text(&home.join(".codex").join("auth.json"), &h.join("auth.json")), "the login file is linked");
                assert!(h.join("skills").join("fake-skill").join("SKILL.md").is_file(), "the user's skill is linked");
                let c: toml::Table = std::fs::read_to_string(h.join("config.toml")).unwrap().parse().unwrap();
                let command = c["hooks"]["PreToolUse"][0]["hooks"][0]["command"].as_str().unwrap().to_string();
                assert!(command.starts_with("& '") && command.ends_with("exit 2 }"), "{command}");
                // Fail closed: with a bridge program that does not exist, the hook exits 2 with the reason on stderr.
                let broken = command.replace(&*bridge.to_string_lossy(), r"C:\nonexistent-partnerit\partnerit-core.exe");
                let (code, err) = {
                    let out = std::process::Command::new("powershell.exe")
                        .args(["-NoProfile", "-Command", &codex_script(&broken)])
                        .stdin(Stdio::null())
                        .output()
                        .unwrap();
                    (out.status.code(), String::from_utf8_lossy(&out.stderr).to_string())
                };
                assert_eq!(code, Some(2), "{err}");
                assert!(err.contains("fail-closed"), "{err}");
                // Codex reads Claude Code's form of a denial.
                let event = json!({"session_id": "s-fake", "transcript_path": null, "cwd": work, "hook_event_name": "PreToolUse",
                    "model": "fake-model", "permission_mode": "default", "tool_name": "Bash",
                    "tool_input": {"command": ssh}, "tool_use_id": "call_fake_1"});
                Some(("powershell.exe".to_string(), vec!["-NoProfile".to_string(), "-Command".to_string(), codex_script(&command)], event))
            }
            CliKind::Pi => {
                let ext = std::fs::read_to_string(dir.join(partnerit_agents::pi::EXTENSION_FILE)).unwrap();
                let c = partnerit_agents::pi::embedded_config(&ext).expect("the extension's configuration");
                let agent = dir.join(partnerit_agents::pi::AGENT_DIR);
                assert!(same_file_text(&home.join(".pi").join("agent").join("auth.json"), &agent.join("auth.json")));
                assert!(partnerit_agents::pi::replaced_credential_links(&dir).is_empty(), "the hard link counts as the user's file");
                assert!(agent.join("skills").join("fake").join("SKILL.md").is_file(), "the user's skills come through a junction");
                let args: Vec<String> = [c["hookSubcommand"].as_str().unwrap(), "--cli", "pi", "--event", "PreToolUse", "--socket", c["socket"].as_str().unwrap(),
                    "--key-file", c["keyFile"].as_str().unwrap(), "--deadline-ms", &c["deadlineMs"].to_string()]
                .iter()
                .map(|s| s.to_string())
                .collect();
                let event = json!({"hook_event_name": "PreToolUse", "session_id": conv, "cwd": work,
                    "tool_name": "bash", "tool_input": {"command": ssh}, "tool_use_id": "call_fake_1"});
                Some((c["program"].as_str().unwrap().to_string(), args, event))
            }
            // Not in this loop: its launch asks the real `grok`, which has not been run on Windows yet (job-zbln).
            CliKind::Grok => unreachable!("not in this test's list"),
            // Refused on Windows (job-d4c0; `antigravity::check_system`).
            CliKind::Antigravity => unreachable!("not in this test's list"),
            CliKind::OpenCode => {
                let cfg = PathBuf::from(&launch.env()["OPENCODE_CONFIG_DIR"]);
                assert!(cfg.join("agents").join("fake.md").is_file(), "the user's agents come through a junction");
                assert!(cfg.join("AGENTS.md").is_file());
                None
            }
        };
        if let Some((program, args, event)) = hook {
            let (p, a, e, w) = (program.clone(), args.clone(), event.clone(), work.clone());
            let (out, code) = tokio::task::spawn_blocking(move || run_exec(&p, &a, &e, &w)).await.unwrap();
            assert_eq!(code, Some(0), "{cli:?}: {out}");
            let v: Value = serde_json::from_str(out.split("\n(stderr: ").next().unwrap_or_default()).unwrap_or_else(|_| panic!("{cli:?}: not JSON: {out:?}"));
            let decision = match cli {
                CliKind::Claude | CliKind::Codex => v["hookSpecificOutput"]["permissionDecision"].clone(),
                CliKind::Copilot => v["permissionDecision"].clone(),
                _ => v["decision"].clone(),
            };
            assert_eq!(decision, "deny", "{cli:?}: {v}");
            let recs = hook_records(&audit_file, conv);
            assert_eq!(recs.len(), 1, "{cli:?}: {recs:?}");
            assert_eq!((recs[0]["cli"].as_str(), recs[0]["decision"].as_str(), recs[0]["programs"].clone()), (Some(cli.as_str()), Some("deny"), json!(["ssh"])));

            // job-68zk: Windows command lines, in the shell tool each CLI really uses there (Claude Code's `PowerShell`,
            // Copilot's `powershell`, Codex's PowerShell lines sent as `Bash`, Pi's `bash`), each denied as `ssh`; a
            // command that only names the OpenSSH folder is allowed.
            let tool = match cli {
                CliKind::Claude => "PowerShell",
                CliKind::Copilot => "powershell",
                CliKind::Codex => "Bash",
                _ => "bash",
            };
            let lines = [
                ("ssh.exe -V", true),
                (r"C:\Windows\System32\OpenSSH\ssh -V", true),
                (r"& 'C:\Windows\System32\OpenSSH\ssh.exe' admin-fake@203.0.113.10 uptime", true),
                ("Get-Date; SSH.EXE -V", true),
                (r"Get-ChildItem C:\Windows\System32\OpenSSH", false),
            ];
            for (k, (line, deny)) in lines.iter().enumerate() {
                let mut event = event.clone();
                if cli == CliKind::Copilot {
                    event["toolName"] = json!(tool);
                    event["toolArgs"]["command"] = json!(line);
                } else {
                    event["tool_name"] = json!(tool);
                    event["tool_input"]["command"] = json!(line);
                }
                let (program, args, w) = (program.clone(), args.clone(), work.clone());
                let (out, code) = tokio::task::spawn_blocking(move || run_exec(&program, &args, &event, &w)).await.unwrap();
                assert_eq!(code, Some(0), "{cli:?} {line}: {out}");
                let recs = hook_records(&audit_file, conv);
                assert_eq!(recs.len(), k + 2, "{cli:?}: {recs:?}");
                let rec = &recs[k + 1];
                assert_eq!(rec["tool"].as_str(), Some(tool), "{cli:?} {line}: {rec}");
                if *deny {
                    let v: Value = serde_json::from_str(out.split("\n(stderr: ").next().unwrap_or_default()).unwrap_or_else(|_| panic!("{cli:?} {line}: not JSON: {out:?}"));
                    let decision = match cli {
                        CliKind::Claude | CliKind::Codex => v["hookSpecificOutput"]["permissionDecision"].clone(),
                        CliKind::Copilot => v["permissionDecision"].clone(),
                        _ => v["decision"].clone(),
                    };
                    assert_eq!(decision, "deny", "{cli:?} {line}: {v}");
                    assert_eq!((rec["decision"].as_str(), rec["programs"].clone()), (Some("deny"), json!(["ssh"])), "{cli:?} {line}: {rec}");
                } else {
                    assert_eq!((rec["decision"].as_str(), rec["basis"].as_str()), (Some("allow"), Some("no")), "{cli:?} {line}: {rec} ({out})");
                }
                println!("{cli:?} {tool} {line:?}: {}", rec["decision"].as_str().unwrap_or("?"));
            }
        }
        drop(launch);
        host.end_launch(&conversation);
        assert!(!dir.exists(), "{cli:?}: the launch directory is removed");
    }
    // Removing the launch directories followed no junction and removed no file of the user.
    for rel in [".copilot/hooks/user-hook.json", ".copilot/agents/fake-agent.md", ".codex/auth.json", ".codex/skills/fake-skill/SKILL.md", ".pi/agent/auth.json", ".pi/agent/skills/fake/SKILL.md", ".config/opencode/agents/fake.md"] {
        assert!(home.join(rel).is_file(), "the user's {rel} is still there");
    }
}

#[test]
fn launch_directories_of_ended_processes_are_removed() {
    let parent = tempfile::tempdir().unwrap();
    // A process id that no running process has: the id of a child that has ended.
    let mut child = std::process::Command::new("cmd.exe").args(["/c", "exit 0"]).spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let stale = parent.path().join(format!("launch-conv-fake-{dead}-0000abcd"));
    let live = parent.path().join(format!("launch-conv-fake-{}-0000abcd", std::process::id()));
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::create_dir_all(&live).unwrap();
    let removed = partnerit_agents::remove_stale_launch_dirs(parent.path());
    assert_eq!(removed, vec![stale.clone()]);
    assert!(!stale.exists() && live.exists());
}
