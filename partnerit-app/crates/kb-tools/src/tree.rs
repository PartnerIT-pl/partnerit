//! A program the core starts on its own machine, and everything that program starts: they end together (job-vesg).
//!
//! The providers' programs are launchers: `aws` starts `session-manager-plugin`, `az.cmd` and `gcloud.cmd` start `cmd` and
//! python, `kubectl` starts credential plugins. It is the last of them that listens on the local port, which every local
//! user of the computer can reach, so ending the first process alone would leave the tunnel open.
//!
//! - **Unix**: the program leads a process group of its own; signals go to the group.
//! - **Windows**: the program is in a job object of its own ([`partnerit_pty::pty::Job`]) and has no console window. It is
//!   started suspended and runs only once it is in the job, so it cannot have started anything outside it. The job's only
//!   handle is here: closing it ends every process in the job, also when the core ends in any way. A program that cannot
//!   be put into a job is ended and reported as not started. No process is ever ended by its number.
//!
//! Dropping a [`Group`] ends what is left, so a cancelled opening leaves nothing behind.

use std::io;
use std::time::Duration;

use tokio::process::{Child, Command};

#[cfg(unix)]
use crate::ssm_forward::TERM_GRACE;

/// The processes of one start.
pub(crate) struct Group(#[cfg(unix)] Option<u32>, #[cfg(windows)] Option<partnerit_pty::pty::Job>);

/// Starts `cmd` with a [`Group`] of its own.
#[cfg(unix)]
pub(crate) fn spawn(cmd: &mut Command) -> io::Result<(Child, Group)> {
    let child = cmd.process_group(0).spawn()?;
    let group = Group(child.id());
    Ok((child, group))
}

/// Starts `cmd` with a [`Group`] of its own.
#[cfg(windows)]
pub(crate) fn spawn(cmd: &mut Command) -> io::Result<(Child, Group)> {
    use std::os::windows::io::BorrowedHandle;
    use partnerit_pty::pty::{Job, CONTAINED};
    let mut child = cmd.creation_flags(CONTAINED).spawn()?;
    let job = match (child.raw_handle(), child.id()) {
        // SAFETY: the handle is the child's own, which outlives this call.
        (Some(h), Some(pid)) => Job::start(unsafe { BorrowedHandle::borrow_raw(h) }, pid),
        _ => Err(io::Error::other("the program has no process")),
    };
    match job {
        Ok(job) => Ok((child, Group(Some(job)))),
        Err(e) => {
            // It is still suspended and has done nothing; without `kill_on_drop` it would stay so.
            let _ = child.start_kill();
            Err(e)
        }
    }
}

impl Group {
    /// A termination signal to the group; it stays known for the kill.
    #[cfg(unix)]
    fn terminate(&self) {
        if let Some(pid) = self.pid() {
            // SAFETY: a signal to the process group the child leads (`process_group(0)`); an error (gone) is ignored.
            unsafe { libc::kill(-pid, libc::SIGTERM) };
        }
    }

    /// Whether a process of the group is still there.
    #[cfg(unix)]
    fn runs(&self) -> bool {
        // SAFETY: the signal 0 only asks; an error says that no process of the group is left (they all run as this account).
        self.pid().is_some_and(|pid| unsafe { libc::kill(-pid, 0) } == 0)
    }

    #[cfg(unix)]
    fn pid(&self) -> Option<i32> {
        self.0.and_then(|p| i32::try_from(p).ok()).filter(|p| *p > 1)
    }

    /// Ends every process of the group now.
    pub(crate) fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid() {
            // SAFETY: as in `terminate`.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        #[cfg(windows)]
        if let Some(job) = &self.0 {
            // Closing the job, below, ends its processes too, but with the exit code 0, which reads as a success.
            job.terminate();
        }
        self.0 = None;
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Ends a CLI with everything it started: a termination signal to all of it, then a kill of what is left after
/// [`TERM_GRACE`]. It waits for the whole group, not only for the program itself: `aws` can end before
/// `session-manager-plugin` has told AWS that the session is closed. Returns as soon as nothing of it runs.
#[cfg(unix)]
pub(crate) async fn end(child: &mut Child, group: &mut Group) {
    group.terminate();
    let gone = async {
        // First the child: until it is waited for, its number stays in the group.
        let _ = child.wait().await;
        while group.runs() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    if tokio::time::timeout(TERM_GRACE, gone).await.is_ok() {
        // The number of an empty group may be given to another one.
        group.0 = None;
        return;
    }
    group.kill();
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
}

/// Ends a CLI with everything it started, and waits until all of it is gone.
///
/// A deliberate difference from Unix: there is no polite stage. Windows has no termination signal; what comes closest is a
/// console control event, which reaches only programs on the sender's own console, and these run on a hidden one of their
/// own. Waiting the grace period without having asked would only keep the port open longer. For Session Manager this
/// means that the plugin does not end its session on AWS's side: AWS does, at the account's idle timeout.
#[cfg(windows)]
pub(crate) async fn end(child: &mut Child, group: &mut Group) {
    if let Some(job) = &group.0 {
        job.terminate();
        // The system ends the processes after the call has returned: wait, so that the port is free when this returns.
        let gone = async {
            while !job.pids().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), gone).await;
    }
    group.kill();
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

/// The Windows tests of the forwards and of [`crate::local`]: a stand-in with the shape of `az.cmd`, a batch file that
/// starts another program, which listens on the port and prints the ready line.
#[cfg(all(test, windows))]
pub(crate) mod stand_in {
    use super::*;
    use crate::local::LocalProgram;
    use std::future::Future;
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::time::Instant;

    pub(super) const DIR: &str = "PIT_STAND_IN";

    pub(crate) struct StandIn {
        dir: tempfile::TempDir,
        pub(crate) port: u16,
    }

    impl StandIn {
        /// `ready`: what the inner program prints once it listens (`{port}` is the port); none for one that never gets
        /// there. `batch`: the lines of the batch file, in which `{inner}` is the command of the inner program.
        pub(crate) fn new(ready: Option<&str>, batch: &str) -> StandIn {
            // As the core at its start: every job of the tests is nested in the job of this process.
            static CORE: std::sync::Once = std::sync::Once::new();
            CORE.call_once(|| partnerit_pty::pty::end_programs_with_this_process().unwrap());
            let dir = tempfile::tempdir().unwrap();
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let inner = format!("\"{}\" --exact tree::stand_in::the_inner_program --ignored --nocapture", std::env::current_exe().unwrap().display());
            std::fs::write(dir.path().join("cli.cmd"), format!("@echo off\r\n{}\r\n", batch.replace("{inner}", &inner))).unwrap();
            std::fs::write(dir.path().join("port"), port.to_string()).unwrap();
            if let Some(line) = ready {
                std::fs::write(dir.path().join("ready"), line.replace("{port}", &port.to_string())).unwrap();
            }
            StandIn { dir, port }
        }

        pub(crate) fn program(&self) -> LocalProgram {
            LocalProgram { program: self.dir.path().join("cli.cmd").into(), env: vec![(DIR.into(), self.dir.path().into())], directory: Some(self.dir.path().into()) }
        }

        fn listens(&self) -> bool {
            TcpStream::connect(("127.0.0.1", self.port)).is_ok()
        }

        /// Waits until the inner program listens.
        pub(crate) async fn listening(&self) {
            let until = Instant::now() + Duration::from_secs(20);
            while !(self.dir.path().join("listening").exists() && self.listens()) {
                assert!(Instant::now() < until, "the inner program did not start");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        /// The inner program is gone within `limit`: it held the port and an open file of its own.
        pub(crate) async fn assert_gone(&self, limit: Duration, after: &str) {
            let until = Instant::now() + limit;
            // A file another process holds open without sharing cannot be opened: only its end frees it.
            while self.listens() || std::fs::File::open(self.dir.path().join("held")).is_err() {
                assert!(Instant::now() < until, "the program the CLI started still runs {after}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    /// Not a test: the process `cli.cmd` starts (`StandIn`). Without the variable it does nothing.
    #[test]
    #[ignore = "the inner program of the stand-in"]
    fn the_inner_program() {
        use std::os::windows::fs::OpenOptionsExt;
        let Some(dir) = std::env::var_os(DIR) else { return };
        let dir = Path::new(&dir);
        let _held = std::fs::OpenOptions::new().write(true).create(true).truncate(true).share_mode(0).open(dir.join("held")).unwrap();
        let port: u16 = std::fs::read_to_string(dir.join("port")).unwrap().parse().unwrap();
        let _listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        std::fs::write(dir.join("listening"), "").unwrap();
        if let Ok(line) = std::fs::read_to_string(dir.join("ready")) {
            // The test harness has written the start of a line already.
            println!("\n{line}");
        }
        // Longer than any test waits, and an end of its own when a test failed to end it.
        std::thread::sleep(Duration::from_secs(60));
    }

    /// The three ways a forward ends, for its own `start` and its own way to close: nothing of the CLI is left after the
    /// close (at once: `close` waits for it), after a drop, and after an opening that was given up.
    pub(crate) async fn check<R, S: Future<Output = Option<R>>, C: Future<Output = ()>>(ready: &str, start: impl Fn(LocalProgram, u16) -> S, close: impl Fn(R) -> C) {
        let cli = StandIn::new(Some(ready), "{inner}");
        let running = start(cli.program(), cli.port).await.expect("the stand-in starts");
        cli.listening().await;
        let t = Instant::now();
        close(running).await;
        cli.assert_gone(Duration::from_millis(500), "after the close").await;
        assert!(t.elapsed() < Duration::from_secs(3), "no grace period without a signal: {:?}", t.elapsed());

        let cli = StandIn::new(Some(ready), "{inner}");
        let running = start(cli.program(), cli.port).await.expect("the stand-in starts");
        cli.listening().await;
        drop(running);
        cli.assert_gone(Duration::from_secs(5), "after a drop").await;

        let cli = StandIn::new(None, "{inner}");
        {
            let opening = start(cli.program(), cli.port);
            tokio::select! {
                _ = opening => panic!("the opening ended without the ready line"),
                _ = cli.listening() => {}
            }
        }
        cli.assert_gone(Duration::from_secs(5), "after an opening that was given up").await;
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::stand_in::{StandIn, DIR};
    use super::*;
    use std::process::Stdio;

    /// Not a test: a core that has a program running and is killed ([`the_end_of_the_core_ends_them_too`]). Without the
    /// variable it does nothing.
    #[tokio::test]
    #[ignore = "the core of another test"]
    async fn a_core() {
        let Some(dir) = std::env::var_os(DIR) else { return };
        let _running = spawn(Command::new(std::path::Path::new(&dir).join("cli.cmd")).stdin(Stdio::null())).unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_end_of_the_core_ends_them_too() {
        let cli = StandIn::new(None, "{inner}");
        let dir = cli.program().directory.unwrap();
        let mut core = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tree::windows_tests::a_core", "--ignored", "--nocapture"])
            .env(DIR, dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        cli.listening().await;
        // The process alone, as a crash: nothing of it runs any more that could clean up.
        core.kill().unwrap();
        core.wait().unwrap();
        cli.assert_gone(Duration::from_secs(5), "after the end of the core").await;
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;
    use std::process::Stdio;
    use std::time::Instant;

    /// `aws` and its plugin: a program that ends at once on the signal, and one that it started, which does `on_signal` first.
    /// Runs until both are ready, and returns how long [`end`] took and whether the second one still runs.
    async fn ended(on_signal: &str, dir: &std::path::Path) -> (Duration, bool) {
        let plugin = format!("trap '{on_signal}' TERM; echo $$ > plugin; while :; do sleep 0.02; done");
        let script = "trap 'exit 0' TERM\nsh -c \"$PLUGIN\" &\nwhile [ ! -s plugin ]; do sleep 0.02; done\necho > ready\nwait\n";
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]).env("PLUGIN", plugin).current_dir(dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let (mut child, mut group) = spawn(&mut cmd).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while !dir.join("ready").exists() {
            assert!(Instant::now() < until, "the stand-in did not start");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let t = Instant::now();
        end(&mut child, &mut group).await;
        let took = t.elapsed();
        // A killed process may still be on its way out.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let plugin: i32 = std::fs::read_to_string(dir.join("plugin")).unwrap().trim().parse().unwrap();
        // SAFETY: only asks whether the process is there.
        (took, unsafe { libc::kill(plugin, 0) } == 0)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_the_program_started_gets_its_time_to_close() {
        let dir = tempfile::tempdir().unwrap();
        let (took, runs) = ended("sleep 0.7; echo closed > closed; exit 0", dir.path()).await;
        assert_eq!(std::fs::read_to_string(dir.path().join("closed")).unwrap_or_default().trim(), "closed", "it was ended before it had closed its session");
        assert!(!runs && took < TERM_GRACE, "{took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn programs_that_end_at_once_are_not_waited_for_and_the_others_are_killed() {
        let dir = tempfile::tempdir().unwrap();
        let (took, runs) = ended("exit 0", dir.path()).await;
        assert!(!runs && took < Duration::from_millis(700), "{took:?}");
        let dir = tempfile::tempdir().unwrap();
        let (took, runs) = ended("", dir.path()).await;
        assert!(!runs && took >= TERM_GRACE && took < TERM_GRACE + Duration::from_secs(2), "{took:?}");
    }
}
