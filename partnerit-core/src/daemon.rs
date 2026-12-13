//! The running core as a detached process.

use std::path::Path;

/// The file a detached core writes its log lines to, in its lock directory. Each start begins a new one.
pub const LOG_FILE: &str = "core.log";
/// The log of the start before: kept so that a restart (the work mode changes by restarting the core) does not take the
/// first core's lines with it. Only one previous file is kept.
pub const PREVIOUS_LOG_FILE: &str = "core.log.1";

/// Moves the log of the earlier start aside to [`PREVIOUS_LOG_FILE`], replacing the one kept before. Only a regular
/// file is moved; anything else under that name (a link planted in the directory) is left for the open to refuse.
fn keep_previous_log(lock_dir: &Path) {
    let current = lock_dir.join(LOG_FILE);
    if std::fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_file()) {
        let _ = std::fs::rename(&current, lock_dir.join(PREVIOUS_LOG_FILE));
    }
}

/// Marks the core non-dumpable: no core dump of its memory (window keys in transit, credential answers), and no
/// other process of the account may attach to it with a debugger or read its memory (Linux). Its programs are not
/// affected: the flag is reset when they start.
pub fn not_dumpable() {
    #[cfg(target_os = "linux")]
    // SAFETY: prctl(PR_SET_DUMPABLE) takes plain integers.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0);
    }
}

/// A core started detached has its standard error on `/dev/null`; its log lines then go to [`LOG_FILE`] in
/// `lock_dir` (0600), so a start that fails can be read afterwards. A core run by hand keeps its standard error.
#[cfg(unix)]
pub fn log_to_file_when_detached(lock_dir: &Path) {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let (Ok(null), Ok(err)) = (std::fs::metadata("/dev/null"), std::fs::metadata("/proc/self/fd/2").or_else(|_| std::fs::metadata("/dev/fd/2"))) else { return };
    if (null.dev(), null.ino(), null.rdev()) != (err.dev(), err.ino(), err.rdev()) {
        return;
    }
    keep_previous_log(lock_dir);
    let Ok(file) = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(lock_dir.join(LOG_FILE)) else {
        return;
    };
    // SAFETY: both descriptors are open; dup2 replaces descriptor 2 atomically.
    unsafe {
        libc::dup2(file.as_raw_fd(), 2);
    }
}

/// Windows: a core started detached has its error output on `NUL`, a character device that is not a console; its log
/// lines then go to [`LOG_FILE`] in `lock_dir`, as on Unix. The file keeps the access list of the lock directory,
/// which only the account can open. The standard library reads the error handle at every write, so replacing it is
/// enough.
#[cfg(windows)]
pub fn log_to_file_when_detached(lock_dir: &Path) {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_CHAR};
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, SetStdHandle, STD_ERROR_HANDLE};
    // SAFETY: plain calls on this process's own standard handle.
    let detached = unsafe {
        let h = GetStdHandle(STD_ERROR_HANDLE);
        let mut mode = 0;
        !h.is_null() && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_CHAR && GetConsoleMode(h, &mut mode) == 0
    };
    if !detached {
        return;
    }
    keep_previous_log(lock_dir);
    let Ok(file) = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(lock_dir.join(LOG_FILE)) else { return };
    // The handle stays open for the process's whole life.
    let h = file.into_raw_handle() as HANDLE;
    // SAFETY: a valid handle that is never closed.
    unsafe { SetStdHandle(STD_ERROR_HANDLE, h) };
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_start_keeps_the_log_of_the_one_before_and_only_that_one() {
        let dir = tempfile::tempdir().unwrap();
        let (log, previous) = (dir.path().join(LOG_FILE), dir.path().join(PREVIOUS_LOG_FILE));
        keep_previous_log(dir.path());
        assert!(!previous.exists(), "nothing to keep at the first start");
        std::fs::write(&log, "first core\n").unwrap();
        keep_previous_log(dir.path());
        assert_eq!((std::fs::read_to_string(&previous).unwrap(), log.exists()), ("first core\n".to_string(), false));
        std::fs::write(&log, "second core\n").unwrap();
        keep_previous_log(dir.path());
        assert_eq!(std::fs::read_to_string(&previous).unwrap(), "second core\n", "the oldest log is replaced");
    }

    #[test]
    fn a_link_in_place_of_the_log_is_not_moved() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "x").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(LOG_FILE)).unwrap();
        keep_previous_log(dir.path());
        assert!(!dir.path().join(PREVIOUS_LOG_FILE).exists());
    }
}
