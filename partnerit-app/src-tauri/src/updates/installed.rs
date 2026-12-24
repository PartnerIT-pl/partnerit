//! What the window knows about its own package on Linux while it runs (job-0ryh): whether the program it runs is still
//! the one installed, which version is installed now, and whether a package manager works at this moment.
//!
//! A package manager writes the new program file and renames it over the old one, so the running window keeps the old
//! file (it has no name any more) and the path leads to another one. Hooks of the same transaction, and later packages,
//! can follow for minutes: the window acts only when no package manager works and two looks in a row said the same. Package
//! managers are told by their processes, as `partnerit-core/packaging/restart-cores.sh` does (the same names; keep the
//! two lists alike), and the ones that stay when their transaction is over by the locks of the package databases.

use crate::core_link::{file_id, FileId};
use partnerit_install::Kind;
use std::path::Path;

/// The names the kernel keeps for package managers and their helpers (at most 15 characters). Not `unattended-upgr`:
/// Ubuntu keeps such a process waiting for the shutdown; one that works runs `dpkg` and holds a lock below.
const MANAGERS: [&str; 21] = [
    "pacman", "yay", "paru", "pamac", "pikaur", "aura", "trizen", "dnf", "dnf-3", "dnf4", "dnf5", "yum", "microdnf", "dnf-automatic", "rpm", "rpm-ostree", "zypper", "apt", "apt-get", "dpkg", "nala",
];
/// The files whose locks say that a transaction runs, whoever runs it (packagekitd and its like stay afterwards).
#[cfg_attr(not(unix), allow(dead_code))]
const LOCKED: [&str; 5] = ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock", "/usr/share/rpm/.rpm.lock"];
/// pacman's lock is a file that exists; one left by a killed pacman stays, so only its process counts ([`MANAGERS`]).
const PROC: &str = "/proc";

/// Whether a process with one of the names runs under `proc` (a zombie has ended).
fn manager_runs(proc: &Path) -> bool {
    let Ok(dir) = std::fs::read_dir(proc) else { return false };
    dir.flatten().filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit())).any(|e| {
        let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else { return false };
        // `pid (name) state ...`; the name may hold parentheses itself.
        let Some((before, after)) = stat.rsplit_once(')') else { return false };
        let name = before.split_once('(').map_or("", |(_, n)| n);
        MANAGERS.contains(&name) && !matches!(after.trim_start().chars().next(), Some('Z' | 'X') | None)
    })
}

/// The inodes locked for writing now (a query of the rpm database locks it for reading), from the text of `/proc/locks` (`1: POSIX  ADVISORY  WRITE 812 fe:01:131104 0 EOF`). A line
/// with `->` is a process that waits for the lock above it.
#[cfg_attr(not(unix), allow(dead_code))]
fn locked_inodes(locks: &str) -> Vec<u64> {
    let inode = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(3) == Some(&"WRITE")).then(|| f.get(5)?.rsplit(':').next()?.parse().ok())?
    };
    locks.lines().filter(|l| !l.contains("->")).filter_map(inode).collect()
}

/// Whether a package manager works on this computer now.
pub fn package_manager_works() -> bool {
    if manager_runs(Path::new(PROC)) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let locked = locked_inodes(&std::fs::read_to_string("/proc/locks").unwrap_or_default());
        LOCKED.iter().filter_map(|p| std::fs::metadata(p).ok()).any(|m| locked.contains(&m.ino()))
    }
    #[cfg(not(unix))]
    false
}

/// The version of `package` in the package database, without the package's own release number.
pub fn installed_version(kind: Kind, package: &str) -> Option<String> {
    let (program, args): (&str, Vec<&str>) = match kind {
        Kind::Arch => ("pacman", vec!["-Q", package]),
        Kind::Rpm => ("rpm", vec!["-q", "--qf", "%{VERSION}\\n", package]),
        Kind::Deb => ("dpkg-query", vec!["-W", "-f=${Version}\\n", package]),
        _ => return None,
    };
    let out = std::process::Command::new(program).args(args).env("LC_ALL", "C").stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    plain_version(&String::from_utf8_lossy(&out.stdout))
}

/// `partnerit 0.3.0-1` (pacman), `0.3.0` (rpm) or `0.3.0` / `1:0.3.0-1` (dpkg) as `0.3.0`.
fn plain_version(answer: &str) -> Option<String> {
    let v = answer.lines().next()?.split_whitespace().last()?;
    let v = v.rsplit_once(':').map_or(v, |(_, v)| v);
    let v = v.split_once('-').map_or(v, |(v, _)| v);
    v.starts_with(|c: char| c.is_ascii_digit()).then(|| v.to_string())
}

/// The program file this process runs, also when it has been replaced (the link of `/proc` leads to the file itself).
pub fn running_file() -> Option<FileId> {
    file_id(Path::new("/proc/self/exe"))
}

/// One look at the window's own installation.
#[derive(Clone, Debug, PartialEq)]
pub struct Look {
    /// The file at the window's path; `None` while there is none.
    pub file: Option<FileId>,
    /// A package manager works.
    pub works: bool,
    /// The installed version, read only for a replaced file.
    pub version: Option<String>,
}

/// What two looks in a row mean.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// The installed program is the one that runs.
    Same,
    /// Something changes now, or changed since the last look: look again.
    Unsettled,
    /// Another version is installed, and nothing works on the packages any more.
    Installed { version: String, file: FileId },
}

/// `running`: the file the window runs, of version `running_version`. The same version built again is no news for the
/// person: the window goes on with its own file.
pub fn verdict(running: &FileId, running_version: &str, before: Option<&Look>, now: &Look) -> Verdict {
    if now.file.as_ref() == Some(running) {
        return Verdict::Same;
    }
    match (&now.file, &now.version) {
        (Some(file), Some(version)) if !now.works && before == Some(now) => {
            if version == running_version {
                Verdict::Same
            } else {
                Verdict::Installed { version: version.clone(), file: file.clone() }
            }
        }
        _ => Verdict::Unsettled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(ino: u64) -> FileId {
        (1, ino, 10, None)
    }

    #[test]
    fn a_new_version_counts_when_two_quiet_looks_agree() {
        let look = |ino: Option<u64>, works, v: Option<&str>| Look { file: ino.map(id), works, version: v.map(str::to_string) };
        let v = |before: Option<&Look>, now: &Look| verdict(&id(1), "0.2.11", before, now);
        assert_eq!(v(None, &look(Some(1), true, None)), Verdict::Same);
        let new = look(Some(2), false, Some("0.3.0"));
        assert_eq!(v(None, &new), Verdict::Unsettled, "one look is not enough");
        assert_eq!(v(Some(&new), &new), Verdict::Installed { version: "0.3.0".into(), file: id(2) });
        let busy = look(Some(2), true, Some("0.3.0"));
        assert_eq!(v(Some(&busy), &busy), Verdict::Unsettled, "the package manager still works");
        assert_eq!(v(Some(&busy), &new), Verdict::Unsettled, "it has only just ended");
        assert_eq!(v(Some(&look(Some(3), false, Some("0.3.0"))), &new), Verdict::Unsettled, "the file changed again");
        let missing = look(None, false, None);
        assert_eq!(v(Some(&missing), &missing), Verdict::Unsettled, "removed, or between two files");
        let rebuilt = look(Some(2), false, Some("0.2.11"));
        assert_eq!(v(Some(&rebuilt), &rebuilt), Verdict::Same, "the same version installed again");
    }

    #[test]
    fn the_package_databases_answers_are_read() {
        for (answer, v) in [("partnerit 0.3.0-1\n", Some("0.3.0")), ("0.3.0\n", Some("0.3.0")), ("1:0.3.0-1\n", Some("0.3.0")), ("", None), ("package partnerit is not installed\n", None)] {
            assert_eq!(plain_version(answer).as_deref(), v, "{answer:?}");
        }
    }

    #[test]
    fn package_managers_are_told_by_the_names_of_living_processes() {
        let d = tempfile::tempdir().unwrap();
        let put = |pid: &str, stat: &str| {
            std::fs::create_dir_all(d.path().join(pid)).unwrap();
            std::fs::write(d.path().join(pid).join("stat"), stat).unwrap();
        };
        put("10", "10 (bash) S 1 10 10 0");
        put("11", "11 (odd) (pacman) x) S 1 11 11 0");
        put("12", "12 (dnf) Z 1 12 12 0");
        put("15", "15 (unattended-upgr) S 1 15 15 0");
        put("self", "13 (dnf) S 1 13 13 0");
        assert!(!manager_runs(d.path()));
        put("14", "14 (pacman) S 1 14 14 0");
        assert!(manager_runs(d.path()));
        assert_eq!(locked_inodes("1: POSIX  ADVISORY  WRITE 812 fe:01:131104 0 EOF\n1: -> POSIX  ADVISORY  WRITE 9 fe:01:77 0 EOF\n2: FLOCK  ADVISORY  WRITE 1 00:1b:55 0 EOF\n3: POSIX  ADVISORY  READ 7 fe:01:99 0 EOF\n"), [131104, 55]);
    }
}
