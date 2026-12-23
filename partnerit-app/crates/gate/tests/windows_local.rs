//! A PowerShell or `cmd` command of the agent's own shell on Windows (job-gbr8): held, never measured, and the report says
//! that it was not. A POSIX risk on the same line keeps its measurement.

use partnerit_classify::guard::assess_local_in;
use partnerit_classify::Dialect;
use partnerit_gate::exec::BoxFuture;
use partnerit_gate::{measure_all, ExecError, ExecOutput, Executors, HoldItem, Limits, Note, Outcome, PosixCommand, PosixExecutor, PowerShellExecutor};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct Counts(AtomicUsize);

impl PosixExecutor for Counts {
    fn run<'a>(&'a self, _: &'a PosixCommand) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(ExecError::Failed("fake".into())) })
    }
}

impl Executors for Counts {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        Some(self)
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        panic!("not a remote command")
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        panic!("not a remote command")
    }
}

#[tokio::test]
async fn a_windows_command_is_not_measured_and_the_report_says_so() {
    // More commands than the measurement budget, and the POSIX one last: they use none of it.
    let line = r"Stop-Service W3SVC; Clear-EventLog -LogName Application; reg delete HKCU\Software\Fake /f; Remove-Item C:\Temp\fake -Recurse; Stop-Computer; git clean -fd";
    let risks = assess_local_in(line, Dialect::Windows);
    let local = Counts::default();
    let report = measure_all(&[HoldItem::Local { command: line.into(), risks }], &local, &Limits::default()).await;
    let mut windows: Vec<_> = report.sections.iter().filter(|s| s.notes == [Note::NoRule]).collect();
    windows.sort_by(|a, b| a.title.cmp(&b.title));
    assert_eq!(windows.iter().map(|s| s.title.as_str()).collect::<Vec<_>>(), ["clear-eventlog", "reg delete", "remove-item -Recurse/-Force", "stop-computer", "stop-service"]);
    for s in windows {
        assert_eq!(s.outcome, Outcome::Failed { title: s.title.clone() });
        assert!(s.summary_en().contains("could not be measured") && s.notes_en().contains("No measurement rule"), "{} {}", s.summary_en(), s.notes_en());
    }
    assert_eq!(report.sections.len(), 6);
    assert!(local.0.load(Ordering::SeqCst) > 0, "git clean is still measured");
}
