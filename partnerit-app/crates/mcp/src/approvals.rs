//! The approval gate on the MCP host's side: the `approval_wait` tool and the hold of the agent's own shell commands
//! in the pre-tool hook (the counterpart of blast-radius' `tool.call` handler for `Bash`, `blast-radius.mjs:64-138`).
//!
//! The hook must answer within the hook bridge's deadline (15 s), so it never waits for the user. For a risky command
//! (`rm -r`, `git reset --hard`, `git push --force`, migrations, and dangerous `kubectl`, `helm` and cloud commands; on a
//! Windows line also the PowerShell and `cmd` commands that are held over RDP, which are not measured here:
//! `partnerit_classify::guard::assess_local_in`) it registers a hold, starts the read-only measurement in the background and
//! denies the call with the approval id. The agent waits with `approval_wait`; after an approval it repeats the identical
//! command, and the hook lets exactly that call through once ([`partnerit_approvals::Approvals::redeem_matching`]).
//!
//! Deliberate differences from the original: the original blocked the `Bash` call until the decision and then ran it;
//! here the agent repeats it (an MCP host cannot keep a CLI's hook waiting for ten minutes). The approval is bound to
//! the command text and to the directory the command runs in (`ToolUse::runs_in`), so the same text repeated in another directory is
//! held again (the measurement was made in the first one). When the CLI's event does not tell that directory, the hold says that it is
//! not known and nothing is measured. Unlike the SSH holds, which also require that nothing else was
//! sent in the session since the hold (a send counter, `partnerit_ssh`'s `approval_gate`), a local approval has no such
//! counter: the application does not see what the agent's shell ran between the hold and the repeat (commands that pass
//! the hook unheld are not reported back, and a shell can change state without a tool call), so the binding to the
//! working directory the CLI reports is the strongest check available here. A secret on the line of a risky command does not
//! stop the hold (owner's decision, 2026-12-17; it was refused before): the person sees the command with a marker in its place, and
//! the incident of the command has the value.

use crate::registry::{CallContext, Reach, Registry, RegistryError, ToolError, ToolOutput, ToolSpec};
use partnerit_approvals::{Approvals, HoldError, HoldSpec, KnownClusters, State, Status};
use partnerit_classify::posix::PosixRisk;
use partnerit_classify::Dialect;
use partnerit_gate::agent_text;
use partnerit_gate::measure::name_clusters;
use partnerit_secrets::{redact_command, CommandShell};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// The tool the agent waits with.
pub const APPROVAL_WAIT_TOOL: &str = "approval_wait";
/// How long one `approval_wait` call waits by default: well under the CLIs' tool time-outs and below the default of
/// `tmux_ssh_wait` (100 s); the agent calls again while the hold is pending.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(30);
/// The longest wait one call may ask for.
pub const MAX_WAIT_SECS: i64 = 60;

/// Registers `approval_wait`.
pub(crate) fn register(registry: &Registry, approvals: Arc<Approvals>) -> Result<(), RegistryError> {
    registry.register(
        ToolSpec {
            name: APPROVAL_WAIT_TOOL.into(),
            description: "Wait for the user's decision on a command the application is holding for approval. Give the \
                          approval id from the held result. Returns the state: pending (call again), approved (then \
                          repeat the held call as the message says), cancelled, timed_out or expired (approved, but not run in \
                          time; the command will not run; do not retry it in another form). Only the user decides, in the application's window; this \
                          tool cannot approve anything."
                .into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "approval": {"type": "string", "description": "The approval id (ap-...) from the held result"},
                    "timeout_s": {"type": "integer", "description": format!("Longest wait in this call, seconds (default {}, at most {MAX_WAIT_SECS})", DEFAULT_WAIT.as_secs())},
                },
                "required": ["approval"],
                "additionalProperties": false,
            }),
            reach: Reach::NoTarget,
        },
        Arc::new(move |ctx: CallContext, args: Map<String, Value>| {
            let approvals = approvals.clone();
            Box::pin(async move { approval_wait(&approvals, &ctx, &args).await })
        }),
    )
}

async fn approval_wait(approvals: &Approvals, ctx: &CallContext, args: &Map<String, Value>) -> Result<ToolOutput, ToolError> {
    let id = args.get("approval").and_then(Value::as_str).unwrap_or_default();
    let wait = match args.get("timeout_s").and_then(Value::as_i64) {
        None => DEFAULT_WAIT,
        Some(n) if (1..=MAX_WAIT_SECS).contains(&n) => Duration::from_secs(n as u64),
        Some(n) => return Err(ToolError::new(
                "usage",
                format!(
                    "`timeout_s` is {n} seconds, the allowed range is 1 to {MAX_WAIT_SECS} seconds: one call may not wait longer than that for the user's answer, so that the conversation is not held up. Nothing was done and the approval is unchanged. Call again with a shorter timeout and wait again if it is still pending."
                ),
            )),
    };
    let Some(st) = approvals.wait(ctx.conversation.as_str(), id, wait).await else {
        let shown: String = id.chars().take(40).map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '?' }).collect();
        let msg = agent_text::not_valid(&partnerit_approvals::ApprovalId::from(shown.as_str()), &partnerit_gate::hold::RedeemError::NotFound);
        return Err(ToolError::new("no_such_approval", json!({"error": "no_such_approval", "message": msg}).to_string()));
    };
    Ok(ToolOutput::text(serde_json::to_string_pretty(&wait_result(approvals, &st)).unwrap_or_default()))
}

fn wait_result(approvals: &Approvals, st: &Status) -> Value {
    let message = if st.state == State::Approved && st.used {
        format!("The approved command already ran (approval {} was used once); it cannot be used again.", st.id)
    } else {
        approvals.text_for(st)
    };
    json!({
        "approval": st.id.as_str(),
        // An approval not used in time is valid for nothing: the agent must not read "approved" and repeat the call.
        "state": if st.expired { json!("expired") } else { json!(st.state) },
        "used": st.used,
        "message": message,
        "impact": st.summary,
        "measuring": st.measuring,
        "remaining_s": st.remaining.as_secs(),
    })
}

/// What the local gate decided for one shell command of the agent.
#[derive(Debug, Clone, PartialEq)]
pub enum LocalGate {
    /// Nothing risky: the other rules decide.
    Pass,
    /// The user approved exactly this command earlier; this call uses the approval.
    Approved { approval: String },
    /// Held for the user's decision (a new hold, or the one that already waits for this command).
    /// `again`: the latter.
    Held { approval: String, risks: Vec<String>, message: String, again: bool },
    /// No operator window is attached: refused, not held, with what the classifier found (`message` says why).
    NoOperatorWindow { risks: Vec<String>, message: String },
    /// The hold could not be recorded: refused (fail closed).
    Failed { message: String },
}

/// The text the approval is bound to: what runs, where. Without a directory it is bound to the command alone, and the hold says so. As JSON, so that no other
/// pair of a directory and a command gives the same text.
fn local_exact(command: &str, cwd: Option<&str>) -> String {
    json!(["local shell", cwd, command]).to_string()
}

/// The local gate for a shell command of the agent (`cwd`: the directory it runs in, when that is known,
/// [`crate::hooks::ToolUse::runs_in`]; `dialect` from [`crate::hooks::line_dialect`]).
pub fn local_gate(approvals: &Arc<Approvals>, conversation: &str, command: &str, dialect: Dialect, cwd: Option<&str>) -> LocalGate {
    local_gate_on(approvals, conversation, command, dialect, cwd, None, KnownClusters::default)
}

/// [`local_gate`], with what is known of the clusters that held commands act on. `clusters` is asked only for a command that
/// is held anyway, and decides nothing. `incident`: that of a secret on the line (`HoldSpec::incident`).
pub fn local_gate_on(
    approvals: &Arc<Approvals>,
    conversation: &str,
    command: &str,
    dialect: Dialect,
    cwd: Option<&str>,
    incident: Option<String>,
    clusters: impl FnOnce() -> KnownClusters,
) -> LocalGate {
    let risks = partnerit_classify::guard::assess_local_in(command, dialect);
    if risks.is_empty() {
        return LocalGate::Pass;
    }
    let exact = local_exact(command, cwd);
    if let Some(id) = approvals.redeem_matching(&exact, conversation, None) {
        return LocalGate::Approved { approval: id.as_str().to_string() };
    }
    let kinds: Vec<String> = risks.iter().map(|r| r.kind().to_string()).collect();
    // The hold's own report is still being measured; what is known of a cluster or cloud command is known now.
    let clouds: Vec<PosixRisk> = risks.iter().filter(|r| matches!(r, PosixRisk::Cloud(_))).cloned().collect();
    let clusters = if clouds.is_empty() { KnownClusters::default() } else { clusters() };
    let mut known = partnerit_gate::measure::cloud_report(command, &clouds);
    name_clusters(&mut known, &clouds, &clusters.names);
    let advice = agent_text::cloud_advice(&known);
    let held = |st: &Status, again: bool| LocalGate::Held {
        again,
        approval: st.id.as_str().to_string(),
        risks: kinds.clone(),
        message: format!(
            "{}{advice} {}When approval_wait reports it approved, run exactly the same shell command again, unchanged, from the same directory.",
            agent_text::held(&st.id, &st.summary),
            if cwd.is_none() { "The application does not know in which directory the command runs, so nothing was measured, and the user sees that. " } else { "" },
        ),
    };
    if let Some(st) = approvals.existing(&exact, conversation, None) {
        return held(&st, true);
    }
    let spec = HoldSpec {
        display: approvals.redact(&written(command, dialect)),
        exact,
        conversation: conversation.to_string(),
        session: None,
        origin: "local shell".into(),
        forced: false,
        rule: None,
        risks: kinds.clone(),
        incident,
        menu: None,
    };
    match approvals.hold_local_on(&spec, command, risks, cwd.map(PathBuf::from), clusters) {
        Ok(st) => held(&st, false),
        Err(e @ HoldError::NoOperatorWindow { .. }) => LocalGate::NoOperatorWindow { risks: kinds, message: format!("Denied by the PartnerIT application ({}: none). {}", partnerit_approvals::operator::FIELD, e.agent_text()) },
        Err(e) => LocalGate::Failed { message: format!("Denied by the PartnerIT application: the command needs the user's approval, but {e}. Nothing ran.") },
    }
}

/// Whose rules find a secret on a line of the agent's own shell.
pub(crate) fn shells(dialect: Dialect) -> &'static [CommandShell] {
    if dialect == Dialect::Windows { &[CommandShell::Posix, CommandShell::PowerShell] } else { &[CommandShell::Posix] }
}

/// The command as it is shown and recorded: its secrets replaced, also those only the drivers' rules know.
pub(crate) fn written(command: &str, dialect: Dialect) -> String {
    redact_command(command, shells(dialect)).text
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_approvals::{Config, Operator};
    use partnerit_audit::{Redacted, Redactor, SystemClock, Writer, WriterConfig};

    struct NoRedaction;
    impl Redactor for NoRedaction {
        fn redact(&self, text: &str) -> Redacted {
            Redacted { text: text.to_string(), hits: Vec::new() }
        }
    }

    /// A line break in a directory's name does not move the border to the command, and an unknown directory is not an empty one.
    #[test]
    fn an_approval_names_one_directory_and_one_command() {
        assert_ne!(local_exact("b\nrm -rf x", Some("/w/a")), local_exact("rm -rf x", Some("/w/a\nb")));
        assert_ne!(local_exact("rm -rf x", None), local_exact("rm -rf x", Some("")));
        assert_ne!(local_exact("/w\nrm -rf x", None), local_exact("rm -rf x", Some("/w")));
        assert_eq!(local_exact("rm -rf x", Some("/w")), local_exact("rm -rf x", Some("/w")));
    }

    #[test]
    fn without_a_window_a_risky_shell_command_is_denied_at_once_and_nothing_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(NoRedaction), Arc::new(SystemClock)).unwrap());
        let mut cfg = Config::new(Arc::new(NoRedaction), Some("user-test".into()));
        let operator = Operator::new(Arc::new(|| false), Arc::new(NoRedaction));
        cfg.operator = operator.clone();
        let (approvals, panel) = Approvals::new(audit, cfg);
        let approvals = Arc::new(approvals);
        match local_gate(&approvals, "conv-a", "git reset --hard", Dialect::Posix, Some("/tmp")) {
            LocalGate::NoOperatorWindow { risks, message } => {
                assert!(!risks.is_empty());
                assert!(message.contains("operator_window: none") && message.contains("no operator window is connected") && message.contains("not measured"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        assert!(panel.pending().is_empty(), "nothing waits");
        let steps = operator.refused_steps();
        assert_eq!((steps.len(), steps[0].kind.as_str(), steps[0].conversation.as_deref()), (1, "approval", Some("conv-a")));
        assert!(matches!(local_gate(&approvals, "conv-a", "ls -la", Dialect::Posix, None), LocalGate::Pass), "a harmless command needs nobody");
    }

    /// A secret on the line changes nothing about the hold; the person and the records see a marker.
    #[tokio::test]
    async fn a_risky_command_with_a_secret_is_held_without_the_value() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(NoRedaction), Arc::new(SystemClock)).unwrap());
        let (approvals, panel) = Approvals::new(audit, Config::new(Arc::new(NoRedaction), None));
        let approvals = Arc::new(approvals);
        for (command, dialect) in [
            ("echo fake-not-secret-5 | sudo -S rm -rf build", Dialect::Posix),
            ("sshpass -p fake-not-secret-5 ssh u@h.example.test; rm -rf build", Dialect::Posix),
            (r"git reset --hard; net use \\fs01\x fake-not-secret-5 /user:fake", Dialect::Windows),
        ] {
            let gate = |incident: Option<&str>| local_gate_on(&approvals, "conv-a", command, dialect, None, incident.map(str::to_string), KnownClusters::default);
            let LocalGate::Held { approval, message, again: false, .. } = gate(Some("inc-1")) else { panic!("{command}") };
            assert!(matches!(gate(Some("inc-2")), LocalGate::Held { approval: a, again: true, .. } if a == approval), "the waiting hold");
            let st = panel.pending().into_iter().find(|s| s.id.as_str() == approval).unwrap();
            assert!(st.command.contains("[REDACTED:"), "{}", st.command);
            assert!(!format!("{st:?}{message}").contains("fake-not-secret-5"), "{st:?}");
            assert_eq!(panel.origin(&st.id).unwrap().incident.as_deref(), Some("inc-1"));
        }
        assert!(!std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap().contains("fake-not-secret-5"));
    }

    /// job-7qhx.15: after an expiry the agent is told that nothing ran, never to repeat the call as an approved one; a
    /// repeated command is held anew.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn risky_windows_commands_are_held_on_a_windows_line_only() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(NoRedaction), Arc::new(SystemClock)).unwrap());
        let (approvals, panel) = Approvals::new(audit, Config::new(Arc::new(NoRedaction), Some("user-test".into())));
        let approvals = Arc::new(approvals);
        for (i, (line, kind)) in [
            (r"Remove-Item -Recurse -Force .\build", "ps-remove"),
            ("Clear-EventLog -LogName Application", "ps-reg"),
            (r"reg delete HKCU\Software\Fake /f", "ps-reg"),
            ("Stop-Computer", "ps-computer"),
            ("Format-Volume -DriveLetter D", "ps-disk"),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(matches!(local_gate(&approvals, "conv-a", line, Dialect::Posix, None), LocalGate::Pass), "{line}");
            let LocalGate::Held { approval, risks, .. } = local_gate(&approvals, "conv-a", line, Dialect::Windows, Some(r"C:\work")) else { panic!("{line} was not held") };
            assert_eq!(risks, [kind], "{line}");
            assert_eq!(panel.pending().len(), i + 1);
            assert!(panel.pending().iter().any(|p| p.id.as_str() == approval), "{line}");
        }
        for line in ["Get-ChildItem -Recurse", "git status", "npm run build", "git commit -m \"it\u{2019}s done\"", r"Remove-Item -Recurse -Force .\build -WhatIf"] {
            assert!(matches!(local_gate(&approvals, "conv-a", line, Dialect::Windows, Some(r"C:\work")), LocalGate::Pass), "{line}");
        }
    }

    #[tokio::test]
    async fn after_an_expiry_the_agent_is_not_told_that_the_command_is_approved() {
        use partnerit_approvals::{ApprovalId, PanelDecision};
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(NoRedaction), Arc::new(SystemClock)).unwrap());
        let mut cfg = Config::new(Arc::new(NoRedaction), None);
        cfg.hold_limit = Duration::from_millis(400);
        let (approvals, panel) = Approvals::new(audit, cfg);
        let cwd = dir.path().to_str().unwrap();
        let held = |approvals: &Arc<Approvals>| match local_gate(approvals, "conv-a", "git reset --hard", Dialect::Posix, Some(cwd)) {
            LocalGate::Held { approval, .. } => approval,
            other => panic!("{other:?}"),
        };
        let read = |id: String| {
            let approvals = approvals.clone();
            async move { wait_result(&approvals, &approvals.wait("conv-a", &id, Duration::ZERO).await.unwrap()) }
        };
        let first = held(&approvals);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let v = read(first.clone()).await;
        assert_eq!(v["state"], "timed_out");
        assert!(v["message"].as_str().unwrap().contains("did NOT run") && v["message"].as_str().unwrap().contains("Do not retry"), "{v}");

        // Approved, but not repeated in time: the approval lets nothing through and is not offered again.
        let second = held(&approvals);
        assert_ne!(second, first);
        panel.decide(&ApprovalId::from(second.as_str()), PanelDecision::Approve).unwrap();
        assert_eq!(read(second.clone()).await["state"], "approved");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let v = read(second.clone()).await;
        assert_eq!((v["state"].as_str(), v["used"].as_bool()), (Some("expired"), Some(false)));
        assert!(v["message"].as_str().unwrap().contains("the approval has expired") && !v["message"].as_str().unwrap().contains("Run exactly"), "{v}");
        assert_ne!(held(&approvals), second, "held anew");
    }
}
