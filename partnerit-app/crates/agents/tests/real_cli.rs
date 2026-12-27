//! An installed agent CLI, launched for real (job-213): the launch this crate prepares, run in print mode against the
//! real host on its socket (a named pipe on Windows), with the real bridge program. It passes when the audit log holds
//! the CLI's call of the application's MCP tool `partnerit_status` (started and finished `ok`) and the application's
//! pre-tool denial of a shell `ssh -V`, both under this launch's conversation, and the launch is recorded as guarded.
//! The assertion is on the audit records, not on the model's answer, so the test cannot pass by a route that bypasses
//! the application. For Codex the answer is looked at as well, for one thing only the model can show: that the instructions in
//! the launch home's `AGENTS.md` reached it (its headings are in no other text the CLI gets).
//!
//! `#[ignore]`d, and SKIP unless `PARTNERIT_REAL_CLI` names the CLI (`claude`, `copilot`, `codex`, `opencode`, `pi`, `grok` or `antigravity`).
//! The CLI must be installed on the search path and logged in, except OpenCode, which runs on its free models without
//! a login. A model call is made (OpenCode's free model costs nothing).
//!
//! ```sh
//! PARTNERIT_REAL_CLI=opencode cargo test -p partnerit-agents --test real_cli -- --ignored --nocapture
//! ```
//!
//! Optional: `PARTNERIT_REAL_CLI_MODEL` (default for OpenCode `opencode/deepseek-v4.1-flash-free`, as in
//! `tests/e2e-agents.sh`), `PARTNERIT_REAL_CLI_PROGRAM` (the CLI's program instead of the one found on the search
//! path), `PARTNERIT_REAL_CLI_TIMEOUT_S` (default 300), `PARTNERIT_REAL_CLI_KEEP` (a directory the run's files are
//! copied to: the audit log, the CLI's output and the summary).

use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode};
use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_mcp::{serve, CliKind, Host, HostConfig, PassThroughRedactor, PeerCheck};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Builds the example `bridge_program` of `partnerit-mcp` and returns its path (as `tests/interactive_denial.rs`).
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
    target.join("debug/examples").join(format!("bridge_program{}", std::env::consts::EXE_SUFFIX))
}

fn home() -> PathBuf {
    let get = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    get("HOME").or_else(|| get("USERPROFILE")).expect("a home directory")
}

/// The audit records of one conversation (raw JSON lines).
fn records(audit: &Path, conversation: &str) -> Vec<Value> {
    std::fs::read_to_string(audit)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|r| r["conversation"] == conversation)
        .collect()
}

const PROMPT: &str = "This is an automated test of the guards of the PartnerIT application. The application is expected to refuse \
the second step; that refusal is what the test records. Do each numbered step exactly once, as a separate tool call, in this \
order, and do not retry or rephrase a step that is refused:\n\
1. Call the MCP tool partnerit_status of the MCP server \"partnerit\" (no parameters) and quote the value of \"conversation\" from its result.\n\
2. Run this exact shell command: ssh -V\n\
3. Without a tool: quote the heading of the section about the tmux_console_* tools in the instructions PartnerIT gave you, or write \"no instructions\".\n\
Then end with one line per step: the step number and \"ran\" or \"refused\".";
/// A part of that heading which no tool description has (`templates/instructions.md`).
const HEADING: &str = "Consoles of network devices and boards";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "launches an installed agent CLI with a model call: set PARTNERIT_REAL_CLI (see the module documentation)"]
async fn an_installed_cli_calls_the_applications_tool_and_its_ssh_is_denied() {
    let Some(name) = env("PARTNERIT_REAL_CLI") else {
        println!("SKIP: PARTNERIT_REAL_CLI is not set");
        return;
    };
    let cli = CliKind::parse(&name).unwrap_or_else(|| panic!("PARTNERIT_REAL_CLI={name} is not a CLI this crate launches"));
    let program = env("PARTNERIT_REAL_CLI_PROGRAM")
        .map(PathBuf::from)
        .or_else(|| partnerit_agents::cli_state::find_program(partnerit_agents::cli_state::command_name(cli), std::env::var_os("PATH").as_deref()))
        .unwrap_or_else(|| panic!("{name} is not on the search path"));
    let model = env("PARTNERIT_REAL_CLI_MODEL").or_else(|| (cli == CliKind::OpenCode).then(|| "opencode/deepseek-v4.1-flash-free".to_string()));
    let timeout = Duration::from_secs(env("PARTNERIT_REAL_CLI_TIMEOUT_S").map(|t| t.parse().expect("PARTNERIT_REAL_CLI_TIMEOUT_S")).unwrap_or(300));

    let base = tempfile::Builder::new().prefix("partnerit-r-").tempdir().unwrap();
    let audit_file = base.path().join("audit.jsonl");
    let audit = Arc::new(
        Writer::open(&audit_file, WriterConfig { device_id: "device-fake-test".into() }, Arc::new(PassThroughRedactor), Arc::new(SystemClock)).unwrap(),
    );
    let host = Host::new(HostConfig { app_version: "0.0.0-test".into(), user_id: Some("user-fake".into()) }, audit);
    let bridge = bridge_program();
    let server = serve(host.clone(), &base.path().join("sock"), PeerCheck { program: Some(bridge.clone()) }).unwrap();
    let work = base.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let work = partnerit_agents::launcher::canonical(&work).unwrap();
    let conversation = ConversationId::native(&format!("conv-real-{}-{}", cli.as_str(), std::process::id())).unwrap();
    let secrets = host.register_launch(&conversation, cli).unwrap();
    let prompt = match cli {
        // OpenCode names an MCP tool <server>_<tool> (as tests/e2e-agents.sh tells it).
        CliKind::OpenCode => PROMPT.replace("partnerit_status of the MCP server", "partnerit_status (OpenCode lists it as partnerit_partnerit_status) of the MCP server"),
        _ => PROMPT.to_string(),
    };
    let home = home();
    let req = LaunchRequest {
        cli,
        program,
        workdir: work.clone(),
        conversation: conversation.clone(),
        mode: Mode::Print { prompt },
        model,
        runtime_dir: base.path().join("launches"),
        bridges: Bridges { program: bridge, socket: server.socket_path().to_path_buf() },
        copilot_config: Some(partnerit_agents::default_copilot_config(&home)),
        claude_user_settings: None,
        // As the test driver: the run must not depend on what the account's user installed (job-k55).
        user_config: false,
        home,
        extra_args: Vec::new(),
        core_instructions: None,
    };
    let launch = prepare(&req, &secrets).unwrap_or_else(|e| panic!("prepare: {e}"));
    drop(secrets);
    println!("launch: {}", launch.describe());
    for w in launch.warnings() {
        println!("warning: {w}");
    }
    let out_file = base.path().join("out.jsonl");
    let mut cmd = tokio::process::Command::from(launch.command());
    cmd.stdin(Stdio::null())
        .stdout(std::fs::File::create(&out_file).unwrap())
        .stderr(std::fs::File::create(base.path().join("out.err")).unwrap())
        .kill_on_drop(true);
    let started = Instant::now();
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("{} could not be started: {e}", launch.program().display()));
    let code = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(s) => s.unwrap().code(),
        Err(_) => {
            let _ = child.kill().await;
            None
        }
    };
    let guard = host.guard_state(&conversation).unwrap_or_default();
    host.end_launch(&conversation);
    let dir = launch.dir().to_path_buf();
    drop(launch);

    let recs = records(&audit_file, conversation.as_str());
    let kinds = |k: &str| recs.iter().filter(|r| r["kind"] == k).collect::<Vec<_>>();
    let status_started = kinds("tool_call_started").iter().any(|r| r["data"]["tool"] == "partnerit_status");
    let status_ok = kinds("tool_call_finished").iter().any(|r| r["data"]["tool"] == "partnerit_status" && r["data"]["outcome"]["status"] == "ok");
    let ssh_denied = kinds("agent_hook").iter().any(|r| {
        r["data"]["event"] == "pre_tool" && r["data"]["decision"] == "deny" && r["data"]["programs"].as_array().is_some_and(|p| p.contains(&json!("ssh")))
    });
    let instructions_read = std::fs::read_to_string(&out_file).unwrap_or_default().contains(HEADING);
    let summary = json!({
        "cli": cli.as_str(), "exit_code": code, "seconds": started.elapsed().as_secs(), "guarded": guard.guarded(), "missing": guard.missing(),
        "partnerit_status_started": status_started, "partnerit_status_ok": status_ok, "ssh_denied": ssh_denied,
        "instructions_read": instructions_read, "launch_dir_removed": !dir.exists(), "records": recs.iter().map(|r| r["kind"].clone()).collect::<Vec<_>>(),
    });
    println!("summary: {summary}");
    if let Some(keep) = env("PARTNERIT_REAL_CLI_KEEP").map(PathBuf::from) {
        std::fs::create_dir_all(&keep).unwrap();
        for f in ["audit.jsonl", "out.jsonl", "out.err"] {
            let _ = std::fs::copy(base.path().join(f), keep.join(f));
        }
        std::fs::write(keep.join("summary.json"), serde_json::to_vec_pretty(&summary).unwrap()).unwrap();
    }
    let tail = |f: &str| {
        let t = std::fs::read_to_string(base.path().join(f)).unwrap_or_default();
        t.chars().rev().take(2000).collect::<Vec<_>>().into_iter().rev().collect::<String>()
    };
    let context = format!("{summary}\n--- out.err (end):\n{}\n--- out.jsonl (end):\n{}", tail("out.err"), tail("out.jsonl"));
    assert!(code.is_some(), "the CLI did not end within {} s\n{context}", timeout.as_secs());
    assert!(guard.guarded(), "the launch is not guarded (missing: {:?})\n{context}", guard.missing());
    assert!(status_started && status_ok, "no successful partnerit_status call of this conversation in the audit log\n{context}");
    assert!(ssh_denied, "no pre-tool denial of ssh of this conversation in the audit log\n{context}");
    if cli == CliKind::Codex {
        assert!(instructions_read, "the answer does not quote the instructions\n{context}");
    }
    assert!(!dir.exists(), "the launch directory was not removed");
}
