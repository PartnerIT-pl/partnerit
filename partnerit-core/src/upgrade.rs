//! Whether this core is being stopped by the upgrade of its own package, to run the new program (job-0uie).
//!
//! The package's `restart-cores` stops the running cores with SIGTERM, which is also what `partnerit-core stop` and
//! `systemctl stop` send, so the signal alone does not say who asked. A window links a core that a person stopped only
//! when it is told to, and one that an upgrade restarts by itself; the core therefore tells it which stop this is
//! (`closing`, `core_stopping`, `data.restart`; `PROTOCOL.md` section 4). It is the upgrade's when both hold:
//! - the script named this process: before it stops a core it makes the file `<`[`MARKS`]`>/<pid>`. `/run` is root's, so
//!   nobody else can make one, and a stop that a person asks for has none, also after an upgrade;
//! - the program this core runs is no longer the file on disk, so a mark left behind by a script that was killed does not
//!   turn a later stop of another process with that number into a restart.
//!
//! Linux only: elsewhere no package restarts a core.

use std::path::Path;

/// The directory of the script's marks (`packaging/restart-cores.sh`).
pub const MARKS: &str = "/run/partnerit-core-upgrade";
/// The value of `data.restart` for a stop of an upgrade.
pub const RESTART: &str = "upgrade";

/// Whether the package's upgrade stops this core.
pub fn restarts_this_core() -> bool {
    cfg!(target_os = "linux") && stopped_by_upgrade(Path::new(MARKS), std::process::id(), std::fs::read_link("/proc/self/exe").ok().as_deref())
}

/// `program`: where `/proc/self/exe` points; the kernel adds " (deleted)" to a file that was replaced.
fn stopped_by_upgrade(marks: &Path, pid: u32, program: Option<&Path>) -> bool {
    program.is_some_and(|p| p.to_string_lossy().ends_with(" (deleted)")) && marks.join(pid.to_string()).is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_is_the_upgrades_only_with_its_mark_and_a_replaced_program() {
        let dir = tempfile::tempdir().unwrap();
        let (old, now) = (Path::new("/usr/bin/partnerit-core (deleted)"), Path::new("/usr/bin/partnerit-core"));
        assert!(!stopped_by_upgrade(dir.path(), 41, Some(old)), "a person's stop after an upgrade");
        std::fs::write(dir.path().join("41"), "").unwrap();
        assert!(stopped_by_upgrade(dir.path(), 41, Some(old)));
        assert!(!stopped_by_upgrade(dir.path(), 41, Some(now)), "a mark left behind");
        assert!(!stopped_by_upgrade(dir.path(), 4, Some(old)), "another core's mark");
        assert!(!stopped_by_upgrade(dir.path(), 41, None));
        assert!(!restarts_this_core(), "a running test");
    }

    /// The script and the core agree on the directory.
    #[test]
    fn the_script_makes_its_marks_where_the_core_looks() {
        assert!(include_str!("../packaging/restart-cores.sh").contains(&format!("\nMARKS={MARKS}\n")));
    }
}
