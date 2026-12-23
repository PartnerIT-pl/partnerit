//! The fake programs of the tests: a script written to a file that the code under test runs a moment later.
//!
//! Why not `std::fs::write` and `set_permissions` (job-3frg, job-sji6): the tests of a crate run on parallel threads of one
//! process, and any of them may start a program at the very moment this one has the script open for writing. `fork` copies
//! the open file into the child, which holds it until its `exec` replaces it; as long as any process holds a file open for
//! writing, `exec` of that file fails with ETXTBSY ("Text file busy"). Closing the file here does not help, because the
//! child's copy is a different descriptor of the same open file. The script then cannot be started, and the test fails at
//! random (one in a few dozen runs), with "kubectl cannot read this file as a kubeconfig" or a missing line of ssh output.
//!
//! [`write_executable`] writes the file with its mode in one step, closes it, and then waits until no process holds it open
//! for writing any more (Linux: a write lease can be taken only on a file that nobody else has open; elsewhere nothing is
//! probed and the file is simply closed). Plain `std` and `libc`, so that crates can include this file with `#[path]`.
#![allow(dead_code)]

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Writes `contents` to `path` as an executable file (mode 0755) that can be run as soon as this returns.
pub fn write_executable(path: impl AsRef<Path>, contents: &str) {
    let path = path.as_ref();
    {
        // A file that exists keeps its mode when `mode` is given to `open`, and may be running: remove it first.
        let _ = std::fs::remove_file(path);
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o755).open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        file.write_all(contents.as_bytes()).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    wait_until_not_open_for_writing(path);
}

/// Returns when no process has `path` open for writing, or after five seconds.
#[cfg(target_os = "linux")]
fn wait_until_not_open_for_writing(path: &Path) {
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    let file = std::fs::File::open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let fd = file.as_raw_fd();
    let started = Instant::now();
    loop {
        // SAFETY: `fd` is open for the whole loop; F_SETLEASE takes an integer argument.
        if unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) } == 0 {
            // SAFETY: as above.
            unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) };
            return;
        }
        // EAGAIN: another process still has the file open. Any other error means the file system does not offer leases:
        // nothing can be probed, and the file stays as the write left it.
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN) || started.elapsed() > Duration::from_secs(5) {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_until_not_open_for_writing(_path: &Path) {}
