//! The `tmux_ssh_*` tools through the MCP host: every tool registered with a valid schema, the instructions name only
//! real tools, errors are structured, and the audit summary of the arguments withholds a secret (it is written before the
//! tool runs).
// The fixture's directory is in /tmp for the Unix socket path of the askpass endpoint: Unix only.
#![cfg(unix)]

mod common;

use common::*;
use partnerit_mcp::{CliKind, Host, HostConfig};
use serde_json::{json, Value};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_through_the_host() {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let audit = Arc::new(
        partnerit_audit::Writer::open(
            fx.dir.path().join("host-audit.jsonl"),
            partnerit_audit::WriterConfig { device_id: "partnerit-test-device".into() },
            Arc::new(partnerit_mcp::PassThroughRedactor),
            Arc::new(partnerit_audit::SystemClock),
        )
        .unwrap(),
    );
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, audit);
    partnerit_ssh::register_tools(host.registry(), fx.mgr()).unwrap();
    let names = host.registry().names();
    for n in partnerit_ssh::TOOL_NAMES {
        assert!(names.iter().any(|x| x == n), "{n} not registered");
    }
    // A second registration is refused (no silent override).
    assert!(partnerit_ssh::register_tools(host.registry(), fx.mgr()).is_err());

    // The instructions name only tools that exist.
    let instructions = include_str!("../../agents/templates/instructions.md");
    let re = regex::Regex::new(r"tmux_ssh_[a-z_]+").unwrap();
    for m in re.find_iter(instructions) {
        assert!(partnerit_ssh::TOOL_NAMES.contains(&m.as_str()), "instructions name {} which is not a tool", m.as_str());
    }

    let c = conv(7);
    let call = |name: &'static str, args: Value| {
        let host = host.clone();
        let c = c.clone();
        async move { host.call_tool_direct(&c, CliKind::Claude, name, args.as_object().cloned()).await }
    };

    // No session: a structured error with the original's exit code and the setup guidance.
    let (text, is_error) = call("tmux_ssh_run", json!({"command": "PASSWORD=fake-not-secret-0011 true"})).await;
    assert!(is_error);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["error"], "no_session");
    assert_eq!(v["exit_code"], 3);
    assert!(v["message"].as_str().unwrap().contains("NEVER ask for the password"));
    let log = std::fs::read_to_string(fx.dir.path().join("host-audit.jsonl")).unwrap();
    assert!(!log.contains("fake-not-secret-0011"), "the argument summary must withhold the secret");
    assert!(log.contains("withheld: secret"));

    // Bad arguments.
    let (text, is_error) = call("tmux_ssh_connect", json!({"target": "no-account-here"})).await;
    assert!(is_error && text.contains("ACCOUNT@HOST"), "{text}");
    let (text, is_error) = call("tmux_ssh_connect", json!({"target": "u@h", "port": 70000})).await;
    assert!(is_error && text.contains("port"), "{text}");
    let (_, is_error) = call("tmux_ssh_run", json!({"command": "true", "force": true})).await;
    assert!(is_error, "there is no force parameter");

    // Listing works with no sessions.
    let (text, is_error) = call("tmux_ssh_sessions", json!({})).await;
    assert!(!is_error);
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["sessions"], json!([]));
    fx.finish().await;
}
