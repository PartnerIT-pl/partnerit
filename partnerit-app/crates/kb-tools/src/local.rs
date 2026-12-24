//! Short read-only programs on the core's own machine (`kubectl`; later `aws`), started by the core itself for a
//! collection (owner's decision 1 of the design of clusters, 2026-12-16).
//!
//! - No shell: the program gets a list of arguments, so no quoting rules apply and nothing in a name is interpreted.
//! - No standard input: a program or a credential plugin that wants to ask gets an end of file. On Windows no console window.
//! - Limits of time and of output. At the time limit, when the caller drops the future, and after its own end, the program
//!   ends with what it started ([`crate::tree`]).
//! - One audit record per start ([`LOCAL_COMMAND_KIND`]) with the exact command, never its output. Standard error can
//!   hold what a credential plugin printed (a login code), so it goes to the caller for classification only.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::tree;

/// The kind of the audit record of one command.
pub const LOCAL_COMMAND_KIND: &str = "kb_local_command";

/// Most bytes kept of standard error: enough for the program's own message.
const MAX_STDERR: usize = 16 * 1024;

/// How a program is started.
#[derive(Debug, Clone)]
pub struct LocalProgram {
    /// The name to find in `PATH`, or a path.
    pub program: OsString,
    /// Variables set on top of the core's environment.
    pub env: Vec<(OsString, OsString)>,
    /// Where it runs; a program must not find files of whatever directory the core was started in.
    pub directory: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub time: Duration,
    /// Bytes of standard output that are kept; the rest is read and dropped.
    pub output: usize,
}

/// What a program did.
#[derive(Debug, Clone, Default)]
pub struct LocalOutput {
    /// `None` when it was ended at the time limit or by a signal.
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// All bytes of standard output, also those that were not kept.
    pub bytes: u64,
    pub timed_out: bool,
    pub duration: Duration,
}

/// Why a program did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// It is not in `PATH`.
    NotFound,
    /// The system's reason, without the program's arguments.
    Failed(String),
}

impl LocalProgram {
    /// The name for a person and for the audit: the last part of the program's path, without `.exe`.
    pub fn name(&self) -> String {
        let p = PathBuf::from(&self.program);
        let n = p.file_name().unwrap_or(&self.program).to_string_lossy().into_owned();
        n.strip_suffix(".exe").map(str::to_string).unwrap_or(n)
    }

    pub async fn run(&self, args: &[String], limits: Limits) -> Result<LocalOutput, StartError> {
        let mut cmd = tokio::process::Command::new(&self.program);
        cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        // The core's own settings are nothing for a plugin.
        for (k, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("PARTNERIT_")) {
            cmd.env_remove(k);
        }
        cmd.envs(self.env.iter().map(|(k, v)| (k, v)));
        if let Some(d) = self.directory.as_ref().filter(|d| d.is_dir()) {
            cmd.current_dir(d);
        }
        let started = Instant::now();
        let (mut child, mut group) = tree::spawn(&mut cmd).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => StartError::NotFound,
            k => StartError::Failed(k.to_string()),
        })?;
        let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
        let wait = async {
            let status = tokio::time::timeout(limits.time, child.wait()).await;
            // Ends the group also after a normal end: what the program left behind holds the pipes open.
            group.kill();
            match status {
                Ok(s) => (s.ok(), false),
                Err(_) => {
                    let _ = child.start_kill();
                    (child.wait().await.ok(), true)
                }
            }
        };
        let ((status, timed_out), (out, bytes), (err, _)) = tokio::join!(wait, read_capped(stdout, limits.output), read_capped(stderr, MAX_STDERR));
        Ok(LocalOutput { exit_code: status.filter(|_| !timed_out).and_then(|s| s.code()), stdout: out, stderr: err, bytes, timed_out, duration: started.elapsed() })
    }
}

async fn read_capped<S: AsyncRead + Unpin>(stream: Option<S>, cap: usize) -> (String, u64) {
    let Some(mut s) = stream else { return (String::new(), 0) };
    let (mut kept, mut total, mut buf) = (Vec::new(), 0u64, [0u8; 8192]);
    while let Ok(n) = s.read(&mut buf).await {
        if n == 0 {
            break;
        }
        total += n as u64;
        kept.extend_from_slice(&buf[..n.min(cap.saturating_sub(kept.len()))]);
    }
    (String::from_utf8_lossy(&kept).into_owned(), total)
}

/// The command as the audit shows it: the words, those that a shell would split or interpret in single quotes.
pub fn shown_command(program: &str, args: &[String]) -> String {
    std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(|w| {
            let plain = !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./:=,@%+~".contains(&b));
            if plain {
                w.to_string()
            } else {
                format!("'{}'", w.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh() -> LocalProgram {
        LocalProgram { program: "sh".into(), env: vec![("PIT_TEST".into(), "set".into())], directory: Some(std::env::temp_dir()) }
    }

    fn script(s: &str) -> Vec<String> {
        vec!["-c".into(), s.into()]
    }

    const LIMITS: Limits = Limits { time: Duration::from_secs(10), output: 1000 };

    #[tokio::test]
    async fn output_exit_code_and_environment() {
        let o = sh().run(&script("echo \"$PIT_TEST\"; read x; echo \"in:$x\"; echo no >&2; exit 3"), LIMITS).await.unwrap();
        assert_eq!((o.stdout.as_str(), o.stderr.as_str(), o.exit_code, o.timed_out), ("set\nin:\n", "no\n", Some(3), false), "standard input is closed");
        let o = sh().run(&script("i=0; while [ $i -lt 500 ]; do echo 0123456789; i=$((i+1)); done"), LIMITS).await.unwrap();
        assert_eq!((o.stdout.len(), o.bytes), (1000, 5500));
        let missing = LocalProgram { program: "no-such-program-of-partnerit".into(), ..sh() };
        assert_eq!(missing.run(&[], LIMITS).await.unwrap_err(), StartError::NotFound);
    }

    fn alive(pid: i32) -> bool {
        // A killed process whose parent has not collected it yet still has an entry.
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s[s.rfind(')').unwrap()..].starts_with(") Z"))
    }

    async fn gone(file: &std::path::Path) -> bool {
        let pid: i32 = std::fs::read_to_string(file).unwrap().trim().parse().unwrap();
        for _ in 0..100 {
            if !alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_program_ends_with_what_it_started() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("pid");
        let hang = script(&format!("sleep 60 & echo $! > {}; wait", f.display()));
        let t = Instant::now();
        let o = sh().run(&hang, Limits { time: Duration::from_millis(400), output: 10 }).await.unwrap();
        assert!(o.timed_out && o.exit_code.is_none() && t.elapsed() < Duration::from_secs(5));
        assert!(gone(&f).await, "the time limit ends the child's child");
        // The caller gives up.
        let _ = tokio::time::timeout(Duration::from_millis(400), sh().run(&hang, LIMITS)).await.unwrap_err();
        assert!(gone(&f).await, "a dropped run ends the child's child");
        // A plugin's helper that stays behind does not hold the result back.
        let t = Instant::now();
        let o = sh().run(&script("sleep 60 & echo done"), LIMITS).await.unwrap();
        assert!(o.stdout == "done\n" && t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn the_shown_command_can_be_copied() {
        assert_eq!(shown_command("kubectl", &["get".into(), "-o".into(), "jsonpath={.a}".into(), "it's".into()]), r#"kubectl get -o 'jsonpath={.a}' 'it'\''s'"#);
    }
}

/// The counterpart of `a_program_ends_with_what_it_started` on Windows (job-vesg).
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::tree::stand_in::StandIn;

    const LIMITS: Limits = Limits { time: Duration::from_secs(30), output: 1000 };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_program_ends_with_what_it_started() {
        let hang = StandIn::new(None, "{inner}");
        let o = hang.program().run(&[], Limits { time: Duration::from_secs(5), output: 1000 }).await.unwrap();
        assert!(o.timed_out && o.exit_code.is_none(), "{o:?}");
        hang.assert_gone(Duration::from_secs(5), "after the time limit").await;
        // The caller gives up.
        let dropped = StandIn::new(None, "{inner}");
        tokio::select! {
            o = async { dropped.program().run(&[], LIMITS).await } => panic!("the run ended: {o:?}"),
            _ = dropped.listening() => {}
        }
        dropped.assert_gone(Duration::from_secs(5), "after a dropped run").await;
        // What stays behind after the program's own end does not hold the result back, and ends too.
        let behind = StandIn::new(None, "start \"\" /b {inner}\r\n:wait\r\nif not exist listening goto wait\r\necho done\r\nexit 3");
        let t = Instant::now();
        let o = behind.program().run(&[], LIMITS).await.unwrap();
        assert!(o.stdout.contains("done") && o.exit_code == Some(3) && t.elapsed() < Duration::from_secs(20), "{o:?}");
        behind.assert_gone(Duration::from_secs(5), "after the program's own end").await;
    }
}
/// Ends a forward when its last owner lets go of it without closing it: an attempt that was given up, or a session that ended
/// before it had the forward.
pub(crate) struct CloseOnDrop(pub tokio::sync::watch::Sender<Option<String>>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.send_if_modified(|r| r.is_none().then(|| *r = Some("no session uses it".into())).is_some());
    }
}

