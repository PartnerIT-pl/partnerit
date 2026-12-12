//! Every collector command must pass this project's own guard as an ordinary read-only command: not destructive,
//! not held for approval, no secret on the command line, no read of a credential file. The checks are the ones the
//! SSH tools (`partnerit-ssh`'s `guard::decide`) and the RDP tools use, rebuilt here from `partnerit-classify`, `partnerit-patterns` and
//! `partnerit-secrets` so this test does not depend on `partnerit-ssh`.

use partnerit_classify::guard::{assess_posix, assess_powershell, Assessment, Context};
use partnerit_kb::{collectors, plan, Platform, PlanOptions, Shell, WINDOWS_ADMIN_PROBE};
use partnerit_secrets::{command_secret, credential_file_in_command, CommandShell};

/// Things no collector may print or read, beyond the credential-file list of `partnerit-secrets`.
const FORBIDDEN: &[&str] = &[
    "/proc/self/environ",
    "/environ",
    "/cmdline",
    "printenv",
    " env ",
    "set |",
    "history",
    ".bash_history",
    "crontab",
    "/etc/cron",
    "/var/spool/cron",
    "inspect",
    "ps aux",
    "ps -ef",
    "ps -e",
    "CommandLine",
    "Win32_Process ",
    "master.passwd",
    "/etc/shadow",
    "/etc/gshadow",
    "ssh_host_",
    "authorized_keys",
    ".ssh/",
    "Get-Content",
    "ExecStart",
    "systemctl cat",
    "systemctl show",
    "UninstallString",
];

#[test]
fn every_command_passes_the_guard() {
    let mut failures = Vec::new();
    for c in collectors() {
        let cmd = c.command.as_str();
        match c.platform.shell() {
            Shell::Posix => {
                for ctx in [Context::Interactive, Context::Job] {
                    match assess_posix(cmd, ctx, false) {
                        Assessment::Pass => {}
                        other => failures.push(format!("{} ({ctx:?}): {other:?}", c.id)),
                    }
                }
                if let Some(s) = command_secret(cmd, CommandShell::Posix) {
                    failures.push(format!("{}: secret rule {}", c.id, s.rule));
                }
            }
            Shell::PowerShell => {
                match assess_powershell(cmd, false) {
                    Assessment::Pass => {}
                    other => failures.push(format!("{}: {other:?}", c.id)),
                }
                if let Some(s) = command_secret(cmd, CommandShell::PowerShell) {
                    failures.push(format!("{}: secret rule {}", c.id, s.rule));
                }
            }
        }
        if let Some(f) = credential_file_in_command(cmd) {
            failures.push(format!("{}: reads a credential file ({})", c.id, f.rule));
        }
        for bad in FORBIDDEN {
            if cmd.contains(bad) {
                failures.push(format!("{}: contains {bad:?}", c.id));
            }
        }
        if cmd.contains('\n') {
            failures.push(format!("{}: more than one line", c.id));
        }
    }
    assert!(failures.is_empty(), "collector commands the guard would not let through as read-only:\n{}", failures.join("\n"));
}

/// The probe typed before the Windows collectors over RDP passes the same checks.
#[test]
fn the_windows_admin_probe_passes_the_guard() {
    assert!(matches!(assess_powershell(WINDOWS_ADMIN_PROBE, false), Assessment::Pass), "{:?}", assess_powershell(WINDOWS_ADMIN_PROBE, false));
    assert!(command_secret(WINDOWS_ADMIN_PROBE, CommandShell::PowerShell).is_none());
    assert!(!WINDOWS_ADMIN_PROBE.contains('\n'));
}

#[test]
fn table_is_well_formed() {
    let mut ids = std::collections::HashSet::new();
    for c in collectors() {
        assert!(ids.insert(c.id), "duplicate id {}", c.id);
        assert!(c.id.starts_with(&format!("{}.", c.platform.as_str())), "{} is named after its platform", c.id);
        assert!(c.purpose.ends_with('.') && c.purpose.len() < 200, "{}: one sentence", c.id);
        assert!(c.timeout_secs > 0 && c.timeout_secs <= 120);
        assert!(c.max_output_bytes >= 4096 && c.max_output_bytes <= 2 * 1024 * 1024);
        if c.platform != Platform::Windows {
            assert!(c.command.ends_with("echo '== end'"), "{} ends with the end mark", c.id);
        } else {
            assert!(c.command.contains("ConvertTo-Json"), "{} prints JSON", c.id);
        }
    }
    for p in [Platform::Linux, Platform::Freebsd, Platform::Windows] {
        let unprivileged = plan(p, &PlanOptions::default());
        assert!(unprivileged.len() >= 7, "{p:?}: a useful set without root");
        assert!(unprivileged.iter().all(|c| !c.privileged));
    }
}

#[test]
fn plan_respects_privileges_and_disabled_collectors() {
    let all = plan(Platform::Linux, &PlanOptions { privileged: true, disabled: vec![] });
    assert!(all.iter().any(|c| c.collector == "linux.lvm"));
    let some = plan(Platform::Linux, &PlanOptions { privileged: true, disabled: vec!["linux.lvm".into(), "linux.packages".into(), "no.such".into()] });
    assert_eq!(some.len(), all.len() - 2);
    assert!(!some.iter().any(|c| c.collector == "linux.lvm" || c.collector == "linux.packages"));
    assert!(plan(Platform::Linux, &PlanOptions::default()).iter().all(|c| c.collector != "linux.lvm"));
    assert!(plan(Platform::Windows, &PlanOptions::default()).iter().all(|c| c.shell == Shell::PowerShell));
}
