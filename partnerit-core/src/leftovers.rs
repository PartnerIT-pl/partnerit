//! What a killed core leaves behind, ended by the next core that starts on the same state directory.
//!
//! Every program the core starts ends with the core, also when the core crashes or is killed:
//! - the closed pseudo-terminals hang up their sessions, and each session leader gets SIGKILL (`PR_SET_PDEATHSIG`,
//!   `partnerit_pty::pty::spawn`);
//! - the core records its programs' sessions in the state directory ([`SESSIONS`], `partnerit_pty::sessions`), and
//!   the next start sweeps what the record proves to be left ([`sweep`]);
//! - a core started in a scope of the account's user manager (`partnerit_link::start`) records that scope ([`SCOPE`]),
//!   and the next start kills every process still in it, also those that left their session.
//!
//! The sweep runs before the new core starts anything, while it holds the core's lock, so no other core uses the
//! records.

use std::path::Path;

/// The session record of the core's programs, in the state directory.
pub const SESSIONS: &str = "sessions";

/// The control group of the core's scope, in the state directory.
pub const SCOPE: &str = "scope";

/// Ends what the previous core of `state_dir` left behind (see the module).
pub fn sweep(state_dir: &Path) {
    let swept = partnerit_pty::sessions::sweep_recorded(&state_dir.join(SESSIONS));
    if swept > 0 {
        partnerit_pty::debug(&format!("swept {swept} recorded sessions of the previous core"));
    }
    #[cfg(target_os = "linux")]
    scope::kill_previous(state_dir);
}

/// Records this core's scope, when it runs in one of its own.
pub fn note_scope(state_dir: &Path) {
    #[cfg(target_os = "linux")]
    scope::note(state_dir);
    #[cfg(not(target_os = "linux"))]
    let _ = state_dir;
}

#[cfg(target_os = "linux")]
mod scope {
    use super::SCOPE;
    use std::path::{Path, PathBuf};

    /// This process's control group (cgroup v2: the line `0::<path>`).
    fn own() -> Option<String> {
        let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        text.lines().find_map(|l| l.strip_prefix("0::")).map(str::to_string)
    }

    /// A scope a starter made for a core of this account: `.../user@<uid>.service/.../partnerit-core-<hex>.scope`.
    pub(super) fn is_core_scope(path: &str, uid: u32) -> bool {
        let Some(name) = path.rsplit('/').next() else { return false };
        let hex = name.strip_prefix("partnerit-core-").and_then(|n| n.strip_suffix(".scope"));
        path.starts_with('/')
            && !path.contains("/../")
            && path.contains(&format!("/user@{uid}.service/"))
            && matches!(hex, Some(h) if !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    fn uid() -> u32 {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    pub(super) fn note(state_dir: &Path) {
        let file = state_dir.join(SCOPE);
        match own() {
            Some(cg) if is_core_scope(&cg, uid()) => {
                if let Err(e) = std::fs::write(&file, format!("{cg}\n")) {
                    partnerit_pty::log(&format!("the core's scope could not be recorded: {e}"));
                }
            }
            _ => {
                let _ = std::fs::remove_file(&file);
            }
        }
    }

    /// Kills every process left in the previous core's scope: `cgroup.kill` (Linux 5.14), else each process of
    /// `cgroup.procs`, a few rounds for processes forked meanwhile.
    pub(super) fn kill_previous(state_dir: &Path) {
        let file = state_dir.join(SCOPE);
        let Ok(text) = std::fs::read_to_string(&file) else { return };
        let _ = std::fs::remove_file(&file);
        let cg = text.trim();
        if !is_core_scope(cg, uid()) || own().as_deref() == Some(cg) {
            return;
        }
        let dir = PathBuf::from(format!("/sys/fs/cgroup{cg}"));
        if !dir.is_dir() {
            return;
        }
        partnerit_pty::debug(&format!("ending what is left in the previous core's scope {cg}"));
        if std::fs::write(dir.join("cgroup.kill"), "1").is_ok() {
            return;
        }
        for _ in 0..4 {
            let Ok(procs) = std::fs::read_to_string(dir.join("cgroup.procs")) else { return };
            let pids: Vec<i32> = procs.lines().filter_map(|l| l.trim().parse().ok()).collect();
            if pids.is_empty() {
                return;
            }
            for pid in pids {
                // SAFETY: kill has no memory preconditions; the processes are in this account's own scope.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    #[cfg(test)]
    mod tests {
        use super::is_core_scope;

        #[test]
        fn only_a_cores_own_scope_of_this_account_is_killed() {
            let ok = "/user.slice/user-1000.slice/user@1000.service/app.slice/partnerit-core-0123abcd.scope";
            assert!(is_core_scope(ok, 1000));
            assert!(!is_core_scope(ok, 1001), "another account's manager");
            assert!(!is_core_scope("/user.slice/user-1000.slice/user@1000.service/app.slice/other.scope", 1000));
            assert!(!is_core_scope("/user.slice/user-1000.slice/session-3.scope", 1000));
            assert!(!is_core_scope("/user.slice/user-1000.slice/user@1000.service/../partnerit-core-01.scope", 1000));
            assert!(!is_core_scope("/user.slice/user-1000.slice/user@1000.service/partnerit-core-.scope", 1000));
        }
    }
}
