//! `tmux_rdp_exec` through the approval gate against the Windows 11 test VM (job-4lj.58): the owner's libvirt machine
//! `win11`, named in `CLAUDE.md` ("Windows test host"). `#[ignore]`d, and SKIP unless `PARTNERIT_RDP_WIN_HOST` names the
//! machine:
//!
//! ```sh
//! PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-rdp-tools --test windows_gate -- --ignored --nocapture
//! ```
//!
//! Environment as in `tests/windows.rs`. What it checks, with the real PowerShell worker (job-jxay moved the session's
//! action lock before the gate; the in-crate gate tests use the xrdp container without a worker):
//! - a plain `exec` runs and is recorded (`rdp_exec_sent`, `rdp_exec_result`);
//! - a command the guard holds is held before anything is sent (no new `rdp_exec_sent`);
//! - after the panel's Approve, the same command with the approval id runs once, and its result carries the id;
//! - a second use of the same approval is refused and sends nothing;
//! - the audit log has the approval's records and no password.
#![cfg(target_os = "linux")]

use partnerit_approvals::{ApprovalId, Approvals, Config, PanelDecision};
use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_rdp::{Secret, TrustAnswer, TrustFuture};
use partnerit_rdp_tools::{CertificateRequest, PasswordAnswer, PasswordFuture, PasswordRequest, RdpManager, RdpResponder, RdpSettings};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// The VM's test password (owner's decision of 2026-12-11, see `crates/rdp/tests/windows.rs`).
const DEFAULT_PASSWORD: &str = "testtest";
const SESSION: &str = "ai-win11-gate";
/// Needs no approval.
const PLAIN: &str = "Write-Output ('plain-' + (6 * 7))";
/// Held by the guard. Harmless when approved: the VM has no such service, so it ends with a cmdlet error.
const HELD: &str = "Stop-Service partnerit-demo-does-not-exist";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
fn the_commands_are_what_the_test_expects_of_the_guard() {
    assert!(partnerit_rdp_tools::guard::decide_powershell(PLAIN).is_none(), "the guard stops the plain command");
    assert!(partnerit_rdp_tools::guard::decide_powershell(HELD).is_some(), "the guard lets the held command through");
}

struct Answers(String);

impl RdpResponder for Answers {
    fn certificate(&self, _req: CertificateRequest) -> TrustFuture {
        Box::pin(async { TrustAnswer::Accept })
    }

    fn password(&self, _req: PasswordRequest) -> PasswordFuture {
        let p = Secret::new(self.0.clone());
        Box::pin(async move { PasswordAnswer::Password(p) })
    }
}

fn audit_records(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn count(path: &Path, kind: &str) -> usize {
    let quoted = format!("\"{kind}\"");
    audit_records(path).iter().filter(|r| r.to_string().contains(&quoted)).count()
}

/// The `rdp_exec_sent` records of commands the agent asked for, without the gate's impact measurement (its jobs are
/// recorded with `internal: true`).
fn sent(path: &Path, internal: bool) -> usize {
    let mark = format!("\"internal\":{internal}");
    audit_records(path).iter().map(|r| r.to_string()).filter(|r| r.contains("\"rdp_exec_sent\"") && r.contains(&mark)).count()
}

/// The kinds of the records after `from`, in order (the record's `event` or `kind`, whichever it has).
fn kinds_since(path: &Path, from: usize) -> Vec<String> {
    audit_records(path)
        .iter()
        .skip(from)
        .map(|r| {
            for k in ["kind", "event", "type"] {
                if let Some(s) = r[k].as_str() {
                    return s.to_string();
                }
                if let Some(s) = r[k]["kind"].as_str() {
                    return s.to_string();
                }
            }
            r.to_string().chars().take(120).collect()
        })
        .collect()
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST (see the module documentation)"]
fn windows_exec_held_then_approved() {
    let Some(host) = env("PARTNERIT_RDP_WIN_HOST") else {
        println!("SKIP: PARTNERIT_RDP_WIN_HOST is not set");
        return;
    };
    let port: u16 = env("PARTNERIT_RDP_WIN_PORT").map(|p| p.parse().expect("PARTNERIT_RDP_WIN_PORT")).unwrap_or(3389);
    let user = env("PARTNERIT_RDP_WIN_USER").unwrap_or_else(|| "User".into());
    let password = env("PARTNERIT_RDP_WIN_PASSWORD").unwrap_or_else(|| DEFAULT_PASSWORD.into());
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(
        Writer::open(&audit_path, WriterConfig { device_id: "device-test-windows-gate".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap(),
    );
    let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test-windows".into())));
    let mut settings = RdpSettings::new(dir.path().join("drives"), dir.path().join("known_hosts"));
    settings.ready_wait = Duration::from_secs(90);
    settings.user_id = Some("user-test-windows".into());
    let who = ConversationId::external("conversation-test-windows-gate").unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let mgr = RdpManager::new(audit.clone(), Arc::new(Answers(password.clone())), settings);
        assert!(mgr.set_approvals(approvals));
        let v = mgr.connect(&who, &host, Some(i64::from(port)), &user, None, Some(SESSION)).await.unwrap_or_else(|f| panic!("connect: {f:?}"));
        println!("ok   connected: {v}");
        assert_eq!(v["state"], "READY");
        assert_eq!(v["worker"], true, "the worker must start: {v}");

        let t = Duration::from_secs(60);
        let from = audit_records(&audit_path).len();
        let v = mgr.exec(&who, Some(SESSION), PLAIN, Some(t), None).await.unwrap_or_else(|f| panic!("plain exec: {f:?}"));
        println!("ok   plain exec: {v}");
        assert_eq!((v["exit_code"].as_i64(), v["output"].as_str().map(str::trim)), (Some(0), Some("plain-42")), "{v}");
        println!("     records: {:?}", kinds_since(&audit_path, from));
        let agent_sent = sent(&audit_path, false);
        assert!(agent_sent >= 1 && count(&audit_path, "rdp_exec_result") >= 1, "no rdp_exec_sent/rdp_exec_result for the plain exec");

        let from = audit_records(&audit_path).len();
        let f = mgr.exec(&who, Some(SESSION), HELD, Some(t), None).await.expect_err("the held command must be held");
        println!("ok   held: {} {} {}", f.kind, f.message, f.data);
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        assert_eq!(sent(&audit_path, false), agent_sent, "a held command sent a job");
        println!("     the gate's measurement jobs (internal): {}", sent(&audit_path, true));
        assert!(sent(&audit_path, true) >= 1, "the measurement's job is recorded as internal");
        let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap_or_else(|| panic!("no approval id: {}", f.data)).to_string();
        panel.decide(&ApprovalId::from(id.as_str()), PanelDecision::Approve).unwrap();
        let v = mgr.exec(&who, Some(SESSION), HELD, Some(t), Some(&id)).await.unwrap_or_else(|f| panic!("approved exec: {f:?}"));
        println!("ok   approved exec: {v}");
        assert_eq!(v["approval"], id.as_str(), "{v}");
        assert_eq!(v["exit_code"].as_i64(), Some(1), "Stop-Service of a missing service ends with a cmdlet error: {v}");
        assert!(v["output"].as_str().unwrap_or_default().contains("partnerit-demo-does-not-exist"), "{v}");
        assert_eq!(sent(&audit_path, false), agent_sent + 1, "the approved command was sent once");
        let f = mgr.exec(&who, Some(SESSION), HELD, Some(t), Some(&id)).await.expect_err("a second use of the approval");
        println!("ok   second use: {} {}", f.kind, f.message);
        assert_eq!(f.kind, "approval_not_valid", "{}", f.message);
        assert_eq!(sent(&audit_path, false), agent_sent + 1, "the second use sent a job");
        let kinds = kinds_since(&audit_path, from);
        println!("     records from the held call on: {kinds:?}");
        assert!(kinds.iter().any(|k| k.contains("approval")), "no approval record: {kinds:?}");

        mgr.end_all("ended", "test finished").await;
    });
    let text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!text.contains(&password), "the password is in the audit log");
    if let Some(out) = env("PARTNERIT_RDP_WIN_OUT") {
        let _ = std::fs::copy(&audit_path, Path::new(&out).join("windows-gate-audit.jsonl"));
    }
    println!("ok   audit log ({} records) has no password", audit_records(&audit_path).len());
}
