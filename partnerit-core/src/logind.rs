//! Whether the core outlives the account's logout (`outlives_logout` in the hello's answer).
//!
//! From spike 9.0a: with logind's `KillUserProcesses=no` (the default of most distributions), or without logind, a
//! detached core outlives the login that started it. With `KillUserProcesses=yes` logind kills the login's whole scope
//! at logout; only a core in a scope of the account's user manager escapes, and only while that manager lives, which
//! after the last logout needs lingering (`loginctl enable-linger <account>`). Both settings are read over the system
//! bus (`busctl`); the lingering flag also from logind's own record when the account has no logind user object.

/// The decision: `kill_user_processes` is `None` when logind does not answer (no logind: nothing kills at logout).
pub fn decide(kill_user_processes: Option<bool>, linger: bool, in_user_manager: bool) -> bool {
    match kill_user_processes {
        None | Some(false) => true,
        Some(true) => linger && in_user_manager,
    }
}

#[cfg(target_os = "linux")]
const BUSCTL: &[&str] = &["/usr/bin/busctl", "/bin/busctl", "/usr/sbin/busctl"];

/// A boolean property read with `busctl --system get-property` (answer `b true` or `b false`).
#[cfg(target_os = "linux")]
fn bus_bool(object: &str, interface: &str, property: &str) -> Option<bool> {
    let busctl = BUSCTL.iter().find(|p| std::path::Path::new(p).is_file())?;
    let out = std::process::Command::new(busctl)
        .args(["--system", "--timeout=2", "get-property", "org.freedesktop.login1", object, interface, property])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    match String::from_utf8_lossy(&out.stdout).trim() {
        "b true" => Some(true),
        "b false" => Some(false),
        _ => None,
    }
}

/// Whether this process runs under the account's user manager (`.../user@<uid>.service/...` in its cgroup).
#[cfg(target_os = "linux")]
fn in_user_manager(uid: u32) -> bool {
    let manager = format!("/user@{uid}.service/");
    std::fs::read_to_string("/proc/self/cgroup").map(|c| c.lines().any(|l| l.contains(&manager))).unwrap_or(false)
}

/// Whether this core outlives the account's logout.
#[cfg(target_os = "linux")]
pub fn outlives_logout() -> bool {
    let kill = bus_bool("/org/freedesktop/login1", "org.freedesktop.login1.Manager", "KillUserProcesses");
    if kill != Some(true) {
        return decide(kill, false, false);
    }
    let Ok(account) = partnerit_link::start::Account::current() else { return false };
    let linger = bus_bool(&format!("/org/freedesktop/login1/user/_{}", account.uid), "org.freedesktop.login1.User", "Linger")
        .unwrap_or_else(|| std::path::Path::new("/var/lib/systemd/linger").join(&account.name).exists());
    decide(kill, linger, in_user_manager(account.uid))
}

/// Windows: no. The core always runs in the account's logon session (an RDP link's worker starts it there, the WSS front
/// starts it in the account's interactive session, a local window starts it in its own), and signing out of that
/// session ends all of its processes, the core included; no setting of the account keeps them (job-rase). Ending an RDP
/// connection only disconnects the session, which the core outlives (the plan's "Windows sessions and logon"), but the
/// flag is about the sign-out. Before job-rase this said `true` on every system but Linux.
#[cfg(windows)]
pub fn outlives_logout() -> bool {
    false
}

/// macOS: nothing is known to end a detached core at logout (not verified).
#[cfg(not(any(target_os = "linux", windows)))]
pub fn outlives_logout() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::decide;

    #[test]
    fn only_kill_user_processes_without_lingering_or_a_scope_ends_the_core_at_logout() {
        assert!(decide(None, false, false), "no logind");
        assert!(decide(Some(false), false, false));
        assert!(decide(Some(true), true, true));
        assert!(!decide(Some(true), true, false), "lingering does not save a core outside the user manager");
        assert!(!decide(Some(true), false, true), "the user manager stops after the last logout without lingering");
    }

    /// A sign-out of the Windows session ends the core, so a core on Windows never says it outlives it (job-rase).
    #[cfg(windows)]
    #[test]
    fn a_core_on_windows_does_not_outlive_the_sign_out() {
        assert!(!super::outlives_logout());
    }
}
