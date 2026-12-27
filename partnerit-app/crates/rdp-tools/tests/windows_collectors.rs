//! The knowledge base's Windows collectors through an RDP session's PowerShell worker (job-4lj.73), against the Windows
//! 11 test VM named in `CLAUDE.md`. The VM part is `#[ignore]`d and SKIPs unless `PARTNERIT_RDP_WIN_HOST` names the
//! machine; the environment is that of `tests/windows.rs`:
//!
//! ```sh
//! PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-rdp-tools --test windows_collectors -- --ignored --nocapture
//! ```
//!
//! What it checks, through [`RdpManager::exec_labelled`] as `kb_collect` uses it: the administrator probe; every Windows
//! collector of the plan runs, its output is parsed by `partnerit-kb` and recorded complete; each job's audit records carry
//! `tool` and `label`; a command the guard would hold is refused without an approval and nothing is sent. Without the
//! VM: every collector command and the probe pass the RDP tools' guard.
#![cfg(target_os = "linux")]

use partnerit_audit::{SystemClock, Writer, WriterConfig};
use partnerit_identity::ConversationId;
use partnerit_kb::{plan, CollectorRun, Kb, Platform, PlanOptions, WINDOWS_ADMIN_PROBE};
use partnerit_rdp::{Secret, TrustAnswer, TrustFuture};
use partnerit_rdp_tools::{CertificateRequest, PasswordAnswer, PasswordFuture, PasswordRequest, RdpManager, RdpResponder, RdpSettings};
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The VM's test password (owner's decision of 2026-12-11, see `crates/rdp/tests/windows.rs`).
const DEFAULT_PASSWORD: &str = "testtest";
const SESSION: &str = "ai-win11-kb";
const HELD: &str = r"Remove-Item -Recurse -Force C:\partnerit-test-does-not-exist";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
fn collector_commands_pass_the_rdp_guard() {
    let mut all = vec![WINDOWS_ADMIN_PROBE.to_string()];
    all.extend(plan(Platform::Windows, &PlanOptions { privileged: true, disabled: vec![] }).into_iter().map(|c| c.command));
    for c in all {
        assert!(partnerit_rdp_tools::guard::decide_powershell(&c).is_none(), "the RDP guard stops {c:?}");
    }
    assert!(partnerit_rdp_tools::guard::decide_powershell(HELD).is_some(), "the held command of the VM test is held");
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

fn audit_records(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

#[test]
#[ignore = "needs the Windows test VM: PARTNERIT_RDP_WIN_HOST (see the module documentation)"]
fn windows_collectors_through_the_worker() {
    let Some(host) = env("PARTNERIT_RDP_WIN_HOST") else {
        println!("SKIP: PARTNERIT_RDP_WIN_HOST is not set");
        return;
    };
    let port: u16 = env("PARTNERIT_RDP_WIN_PORT").map(|p| p.parse().expect("PARTNERIT_RDP_WIN_PORT")).unwrap_or(3389);
    let user = env("PARTNERIT_RDP_WIN_USER").unwrap_or_else(|| "User".into());
    let password = env("PARTNERIT_RDP_WIN_PASSWORD").unwrap_or_else(|| DEFAULT_PASSWORD.into());
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(Writer::open(&audit_path, WriterConfig { device_id: "device-test-windows".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let mut settings = RdpSettings::new(dir.path().join("drives"), dir.path().join("known_hosts"));
    settings.ready_wait = Duration::from_secs(90);
    settings.user_id = Some("user-test-windows".into());
    let who = ConversationId::external("conversation-test-windows-kb").unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let kb_host = "99999999-9999-4999-8999-999999999999";
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let failures: Vec<String> = rt.block_on(async {
        let mgr = RdpManager::new(audit.clone(), Arc::new(Answers(password.clone())), settings);
        let v = mgr.connect(&who, &host, Some(i64::from(port)), &user, None, Some(SESSION)).await.unwrap_or_else(|f| panic!("connect: {f:?}"));
        println!("connected: {v}");
        assert_eq!(v["worker"], true, "the worker must start: {v}");

        let probe = mgr.exec_labelled(&who, SESSION, WINDOWS_ADMIN_PROBE, Duration::from_secs(30), "kb_collect", "kb.admin").await.unwrap_or_else(|f| panic!("probe: {f:?}"));
        let out = probe.output.clone().unwrap_or_default();
        println!("admin probe: rc={} output {:?}", probe.exit_code, out.trim());
        let admin = match out.trim() {
            "True" => true,
            "False" => false,
            other => panic!("the probe printed {other:?}"),
        };

        let mut failures = Vec::new();
        for c in plan(Platform::Windows, &PlanOptions { privileged: admin, disabled: vec![] }) {
            let t = Instant::now();
            let r = mgr.exec_labelled(&who, SESSION, &c.command, Duration::from_secs(u64::from(c.timeout_secs)), "kb_collect", &c.collector).await;
            let (output, exit_code) = match r {
                Ok(r) => (r.output.unwrap_or_default(), Some(r.exit_code)),
                Err(f) => {
                    failures.push(format!("{}: {} {}", c.collector, f.kind, f.message));
                    continue;
                }
            };
            let bytes = output.len();
            let outcome = kb.record_run(kb_host, &CollectorRun { collector: c.collector.clone(), output, exit_code }, None).unwrap();
            println!(
                "{:<20} rc={exit_code:?} {bytes:>7} bytes {:>5} ms: complete={} added={} unparsed={:?}",
                c.collector,
                t.elapsed().as_millis(),
                outcome.complete,
                outcome.added,
                outcome.unparsed.iter().map(|u| format!("{}: {}", u.part, u.reason)).collect::<Vec<_>>()
            );
            if !outcome.complete || outcome.added == 0 {
                failures.push(format!("{}: complete={} added={}", c.collector, outcome.complete, outcome.added));
            }
        }

        // A command the guard would hold: refused without an approval, nothing sent.
        let sent_before = audit_records(&audit_path).iter().filter(|r| r.to_string().contains("\"rdp_exec_sent\"")).count();
        match mgr.exec_labelled(&who, SESSION, HELD, Duration::from_secs(10), "kb_collect", "test.held").await {
            Err(f) => assert_eq!(f.kind, "blocked", "{f:?}"),
            Ok(r) => panic!("a held command ran: {r:?}"),
        }
        let sent_after = audit_records(&audit_path).iter().filter(|r| r.to_string().contains("\"rdp_exec_sent\"")).count();
        assert_eq!(sent_before, sent_after, "nothing was sent for the held command");
        assert_eq!(mgr.end_all("ended", "test finished").await, 1);
        failures
    });

    let all = audit_records(&audit_path);
    let labelled: Vec<&Value> = all.iter().filter(|r| r.to_string().contains("\"rdp_exec_sent\"") && r.to_string().contains("\"kb_collect\"")).collect();
    assert!(labelled.iter().any(|r| r.to_string().contains("\"kb.admin\"")) && labelled.iter().any(|r| r.to_string().contains("\"windows.identity\"")), "{labelled:?}");
    assert!(all.iter().any(|r| r.to_string().contains("\"rdp_exec_refused\"")), "the refusal is recorded");
    assert!(!std::fs::read_to_string(&audit_path).unwrap().contains(&password), "the password is in the audit log");
    for f in kb.facts(kb_host).iter().filter(|f| f.key.starts_with("os.") || f.key.starts_with("host.")) {
        println!("fact {} = {}", f.key, f.value.display());
    }
    assert!(failures.is_empty(), "collectors that did not give complete facts:\n{}", failures.join("\n"));
}
