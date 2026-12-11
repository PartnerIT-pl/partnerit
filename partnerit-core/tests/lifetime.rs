//! The core's lifetime: it ends with its parent, also when the parent is killed, and takes every program with it.
// Unix only: Unix sockets, process groups and /proc. Windows has tests/windows.rs.
#![cfg(unix)]

mod common;

use common::client::RunSpec;
use common::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

const T: Duration = Duration::from_secs(10);

/// A pipe whose ends are close-on-exec and above the descriptors a child is given.
fn pipe() -> (OwnedFd, OwnedFd) {
    // `std::io::pipe` (close-on-exec on every Unix; macOS has no `pipe2`).
    use std::os::fd::IntoRawFd;
    let (r, w) = std::io::pipe().unwrap();
    let fds = [r.into_raw_fd(), w.into_raw_fd()];
    let high = |fd: i32| {
        let h = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
        assert!(h >= 10);
        unsafe { libc::close(fd) };
        unsafe { OwnedFd::from_raw_fd(h) }
    };
    (high(fds[0]), high(fds[1]))
}

/// The test's parent shell; killed if the test fails before it does, so the core it started sees its parent go.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The parent is a shell that starts the core with the pipe's read end as its standard input and keeps the write
/// end; the test SIGKILLs that shell. Nothing runs in the parent when it dies: the operating system closes the
/// write end, and the core must end its programs, its own process and its socket.
#[tokio::test(flavor = "multi_thread")]
async fn the_core_and_its_programs_end_when_the_parent_is_killed() {
    let dir = private_dir();
    let socket = dir.path().join("core.sock");
    let (r, w) = pipe();
    let (rfd, wfd) = (r.as_raw_fd(), w.as_raw_fd());
    let mut parent = Command::new("/bin/sh");
    // Descriptor 3 is the read end, 4 the write end. The core gets 3 as its standard input and neither of them;
    // the shell then closes 3 and keeps only 4, the write end, until it dies.
    parent
        .arg("-c")
        .arg(r#""$0" --socket "$1" <&3 3<&- 4>&- & exec 3<&-; wait"#)
        .arg(exe())
        .arg(&socket)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        parent.pre_exec(move || {
            // dup2 leaves the new descriptors open across exec; the originals are close-on-exec.
            if libc::dup2(rfd, 3) < 0 || libc::dup2(wfd, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let parent = KillOnDrop(parent.spawn().unwrap());
    // The test keeps no end of the pipe: only the shell holds the write end.
    drop((r, w));
    let shell = parent.0.id();
    let core = Core::attach_to(&socket, dir);

    let c = core.connect().await;
    let status = c.server_status().await.unwrap();
    let core_pid = status.pid;
    assert_ne!(core_pid, shell);
    // A plain program, one that ignores the hangup, and one whose background job lives in a process group of its own.
    let a = c.run(RunSpec::argv(["sleep", "1000"])).await.unwrap();
    let b = c.run(RunSpec::argv(["sh", "-c", "trap '' HUP TERM; echo READY; while :; do sleep 1; done"])).await.unwrap();
    let j = c.run(RunSpec::argv(["sh", "-c", "set -m; sleep 1001 & echo JOB; wait"])).await.unwrap();
    screen_until(&c, &b.address, "READY", T).await;
    screen_until(&c, &j.address, "JOB", T).await;
    let sessions = [a.pid.unwrap(), b.pid.unwrap(), j.pid.unwrap()];
    assert!(session_members(sessions[2]).len() >= 2, "the job started");
    assert!(alive(core_pid));

    // SIGKILL to the parent: a pid this test started, never a name.
    assert_eq!(unsafe { libc::kill(shell as i32, libc::SIGKILL) }, 0);
    let mut parent = parent;
    parent.0.wait().unwrap();
    assert!(wait_until(Duration::from_secs(15), || !alive(core_pid)), "the core outlived its parent");
    for s in sessions {
        assert!(wait_until(T, || session_members(s).is_empty()), "processes of session {s} left: {:?}", session_members(s));
    }
    assert!(!core.socket.exists(), "the socket was left behind");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_stops_the_core_cleanly() {
    let mut core = Core::start();
    let c = core.connect().await;
    let t = c.run(RunSpec::argv(["sleep", "1000"])).await.unwrap();
    assert_eq!(unsafe { libc::kill(core.pid() as i32, libc::SIGTERM) }, 0);
    let s = core.wait_exit(T).expect("the core exits on SIGTERM");
    assert!(s.success(), "{s:?}");
    assert!(!core.socket.exists());
    assert!(session_members(t.pid.unwrap()).is_empty());
}

#[test]
fn standard_input_must_be_a_pipe() {
    let dir = private_dir();
    let out = core_command(&dir.path().join("s"), dir.path()).stdin(Stdio::null()).stderr(Stdio::piped()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("standard input must be a pipe"));
    assert!(!dir.path().join("s").exists());
}

#[test]
fn the_socket_is_private() {
    // An open directory is refused.
    let dir = private_dir();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = core_command(&dir.path().join("s"), dir.path()).stdin(Stdio::piped()).stderr(Stdio::piped()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("must be 0700"), "{}", String::from_utf8_lossy(&out.stderr));
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    // The socket gets mode 0600.
    let core = Core::start();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(&core.socket).unwrap().mode() & 0o777, 0o600);
    // A second core on a socket somebody listens on is refused and leaves the socket alone.
    let out = core_command(&core.socket, core.dir.path()).stdin(Stdio::piped()).stderr(Stdio::piped()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("another process is listening"));
    assert!(core.socket.exists());
    core.finish(&[]);

    // A socket left by a core that was killed is replaced.
    let stale = dir.path().join("s");
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    assert!(stale.exists());
    let mut c = core_command(&stale, dir.path()).stdin(Stdio::piped()).spawn().unwrap();
    assert!(wait_until(T, || std::os::unix::net::UnixStream::connect(&stale).is_ok()), "the core took over the stale socket");
    drop(c.stdin.take());
    assert!(c.wait().unwrap().success());
    assert!(!stale.exists());
}
