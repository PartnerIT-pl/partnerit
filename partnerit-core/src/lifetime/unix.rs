//! The parent pipe on standard input (Linux, macOS).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

/// Checks that standard input can be the parent pipe: a pipe or a socket. A terminal is refused (reading it would
/// take the user's keystrokes), and so is a file or `/dev/null` (its end-of-file would stop the core at once).
pub fn check_parent_pipe() -> Result<(), String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(0, &mut st) } < 0 {
        return Err(format!("standard input cannot be examined: {}", io::Error::last_os_error()));
    }
    let kind = st.st_mode & libc::S_IFMT;
    if kind == libc::S_IFIFO || kind == libc::S_IFSOCK {
        Ok(())
    } else {
        Err("standard input must be a pipe whose write end the parent keeps open (see --help)".into())
    }
}

/// Resolves when the parent pipe reaches end-of-file or fails. Anything written to it is ignored.
pub async fn parent_gone() {
    if let Err(e) = wait_eof().await {
        crate::log(&format!("the parent pipe failed ({e}); treating the parent as gone"));
    }
}

async fn wait_eof() -> io::Result<()> {
    // A descriptor of our own for the pipe; the flag set on it is shared with descriptor 0, which nothing else reads.
    let dup = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(dup) };
    let flags = unsafe { libc::fcntl(dup, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(dup, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the `OwnedFd` is open and stays the same descriptor until the `AsyncFd` drops it.
    let fd = unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?;
    let mut buf = [0u8; 256];
    loop {
        let mut guard = fd.readable().await?;
        match guard.try_io(|f| {
            let n = unsafe { libc::read(f.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(e)) => return Err(e),
            Err(_would_block) => {}
        }
    }
}
