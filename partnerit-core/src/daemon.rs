//! The running core as a detached process.

use std::path::Path;

/// The file a detached core writes its log lines to, in its lock directory. Each start replaces it.
pub const LOG_FILE: &str = "core.log";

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
    let Ok(file) = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(lock_dir.join(LOG_FILE)) else {
        return;
    };
    // SAFETY: both descriptors are open; dup2 replaces descriptor 2 atomically.
    unsafe {
        libc::dup2(file.as_raw_fd(), 2);
    }
}

#[cfg(not(unix))]
pub fn log_to_file_when_detached(_lock_dir: &Path) {}
