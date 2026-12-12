//! The running core as a detached process.

use std::path::Path;

/// The file a detached core writes its log lines to, in its lock directory. Each start begins a new one.
pub const LOG_FILE: &str = "core.log";
/// The log of the start before: kept so that a restart (the work mode changes by restarting the core) does not take the
/// first core's lines with it. Only one previous file is kept.
pub const PREVIOUS_LOG_FILE: &str = "core.log.1";

/// Moves the log of the earlier start aside to [`PREVIOUS_LOG_FILE`], replacing the one kept before. Only a regular
/// file is moved; anything else under that name (a link planted in the directory) is left for the open to refuse.
#[cfg(unix)]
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

#[cfg(not(unix))]
pub fn log_to_file_when_detached(_lock_dir: &Path) {}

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
