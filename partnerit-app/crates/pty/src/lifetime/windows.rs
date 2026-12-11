//! The parent pipe on standard input (Windows): an anonymous pipe whose write end the parent holds. Once the parent's
//! process has ended, reading the pipe fails with `ERROR_BROKEN_PIPE`, which Rust's standard input reports as
//! end-of-file.

use std::io::Read;
use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};

/// Checks that standard input can be the parent pipe: a pipe. A console is refused (reading it would take the user's
/// keystrokes), and so is a file or `NUL` (its end-of-file would stop the core at once).
pub fn check_parent_pipe() -> Result<(), String> {
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if !h.is_null() && unsafe { GetFileType(h) } == FILE_TYPE_PIPE {
        Ok(())
    } else {
        Err("standard input must be a pipe whose write end the parent keeps open (see --help)".into())
    }
}

/// Resolves when the parent pipe reaches end-of-file or fails. Anything written to it is ignored.
///
/// Anonymous pipes have no overlapped I/O, so a thread of its own does the blocking reads; it is never joined (the
/// process exits after this resolves).
pub async fn parent_gone() {
    let (tx, rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
    let spawned = std::thread::Builder::new().name("parent-pipe".into()).spawn(move || {
        let mut buf = [0u8; 256];
        let mut stdin = std::io::stdin().lock();
        let r = loop {
            match stdin.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        let _ = tx.send(r);
    });
    if let Err(e) = spawned {
        crate::log(&format!("cannot watch the parent pipe ({e}); treating the parent as gone"));
        return;
    }
    if let Ok(Err(e)) = rx.await {
        crate::log(&format!("the parent pipe failed ({e}); treating the parent as gone"));
    }
}
