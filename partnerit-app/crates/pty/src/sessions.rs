//! Records of the programs' sessions, so that the next start of a core ends what a crashed core left behind.
//!
//! A core that records its sessions ([`crate::server::Core::record_sessions`]) keeps one file: the boot it ran in,
//! then one line per program whose session still has a process the core knows (`<session> <pid>:<start> ...`, the
//! anchors of [`crate::pty::kill_session`]). The file is rewritten when a program starts and every
//! [`RECORD_PERIOD`], with the current members of each running program's session added as anchors, so that a session
//! stays provable after its leader has ended. A core that stops removes the file after it has ended every program.
//!
//! When a core is killed, the closed pseudo-terminals hang up their sessions and each leader gets SIGKILL
//! (`PR_SET_PDEATHSIG`); a process that ignores the hangup in another process group of the session is left. The next
//! core started on the same runtime directory calls [`sweep_recorded`] before it starts anything, and that sweep kills
//! every recorded session that one of its anchors still proves to be the program's. A record of another boot is
//! ignored: process numbers and start times begin again at each boot.
//!
//! Linux only; on other systems the record is never written and the sweep does nothing.

use std::path::Path;
use std::time::Duration;

/// How often a recording core rewrites its record.
pub const RECORD_PERIOD: Duration = Duration::from_secs(2);

/// The id of the running boot.
#[cfg(target_os = "linux")]
fn boot_id() -> Option<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let id = id.trim();
    (!id.is_empty()).then(|| id.to_string())
}

/// Writes the record: `lines` are `<session> <anchor> ...`. Replaces the file in one step (a private temporary file
/// renamed over it), so a reader never sees half of it.
#[cfg(target_os = "linux")]
pub(crate) fn write(path: &Path, lines: &[String]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(boot) = boot_id() else { return Ok(()) };
    let mut text = format!("boot {boot}\n");
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    let tmp = path.with_extension("new");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(text.as_bytes())?;
    drop(f);
    std::fs::rename(&tmp, path)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn write(_path: &Path, _lines: &[String]) -> std::io::Result<()> {
    Ok(())
}

/// Ends what the record at `path` proves to be left of a previous core's programs, then removes the record. Returns
/// how many recorded sessions it looked at. Call it only while no core uses the record (the core's lock is held).
#[cfg(target_os = "linux")]
pub fn sweep_recorded(path: &Path) -> usize {
    use crate::pty::{kill_session, Ident};
    let Ok(text) = std::fs::read_to_string(path) else { return 0 };
    let mut lines = text.lines();
    let same_boot = matches!((lines.next().and_then(|l| l.strip_prefix("boot ")), boot_id()), (Some(a), Some(b)) if a == b);
    let mut swept = 0;
    if same_boot {
        for line in lines {
            let mut parts = line.split_whitespace();
            let Some(sid) = parts.next().and_then(|s| s.parse::<i32>().ok()) else { continue };
            let anchors: Vec<Ident> = parts.filter_map(Ident::from_text).collect();
            if !anchors.is_empty() {
                kill_session(sid, &anchors);
                swept += 1;
            }
        }
    }
    let _ = std::fs::remove_file(path);
    swept
}

#[cfg(not(target_os = "linux"))]
pub fn sweep_recorded(path: &Path) -> usize {
    let _ = std::fs::remove_file(path);
    0
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::pty::{kill_session, session_members, Ident};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    /// A program whose leader ends at once and leaves a job in its session, as a killed core's program does.
    fn leader_with_a_job() -> (Child, i32) {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "sleep 30 & sleep 0.3"]).stdin(Stdio::null()).stdout(Stdio::null());
        // SAFETY: only an async-signal-safe call between fork and exec.
        unsafe {
            c.pre_exec(|| if libc::setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
        }
        let child = c.spawn().unwrap();
        let sid = child.id() as i32;
        (child, sid)
    }

    fn live(sid: i32) -> Vec<Ident> {
        session_members(sid)
            .into_iter()
            .filter(|m| {
                let pid = m.to_text().split(':').next().unwrap().to_string();
                std::fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| !s.rsplit_once(')').unwrap().1.trim_start().starts_with('Z')).unwrap_or(false)
            })
            .collect()
    }

    fn until(mut f: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// The record of a previous core names a session whose leader has ended; its job is still there and proves the
    /// session. The sweep kills the job and removes the record; a record of another boot is not acted on.
    #[test]
    fn the_next_start_sweeps_a_recorded_session_of_this_boot_only() {
        let dir = std::env::temp_dir().join(format!("partnerit-pty-sessions-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("sessions");
        let (mut leader, sid) = leader_with_a_job();
        assert!(until(|| live(sid).len() >= 3), "the job started");
        let anchors = session_members(sid);
        assert!(leader.wait().unwrap().success());
        let job = live(sid);
        assert_eq!(job.len(), 1, "only the job is left: {job:?}");
        let line = format!("{sid} {}", job[0].to_text());

        std::fs::write(&record, format!("boot another-boot\n{line}\n")).unwrap();
        assert_eq!(sweep_recorded(&record), 0);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(live(sid), job, "a record of another boot was acted on");
        assert!(!record.exists());

        write(&record, std::slice::from_ref(&line)).unwrap();
        assert_eq!(sweep_recorded(&record), 1);
        let swept = until(|| live(sid).is_empty());
        kill_session(sid, &anchors);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(swept, "the job survived the sweep");
        assert!(!record.exists());
    }
}
