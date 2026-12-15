//! The system `ssh` must be an OpenSSH client 8.4 or later. The askpass mode needs `SSH_ASKPASS_REQUIRE=force`
//! (OpenSSH 8.4): without it an older client asks on the terminal, where the core cannot answer and where a typed
//! secret could be read back, or does not ask at all. A missing or older client is refused before anything starts,
//! with an error that says what to install (owner's decision 3 of `credential-handoff.md`).
//!
//! The version comes from `ssh -V` (it prints to stderr, for example `OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.1` or
//! `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2`). A client that is not OpenSSH, or whose version cannot be read, is
//! refused like an old one.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The error code of a missing `ssh`.
pub const MISSING: &str = "ssh_client_missing";
/// The error code of an `ssh` that is not OpenSSH 8.4 or later.
pub const UNSUPPORTED: &str = "ssh_client_unsupported";
/// The oldest OpenSSH client the askpass mode works with (`SSH_ASKPASS_REQUIRE`).
pub const MINIMUM: (u32, u32) = (8, 4);

/// How long `ssh -V` may take.
const TIME_LIMIT: Duration = Duration::from_secs(10);

/// Why the system `ssh` cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// `ssh` could not be started: not installed, not on the search path.
    Missing { detail: String },
    /// `ssh` is not an OpenSSH client 8.4 or later; `found` is what `ssh -V` said (its first line), or why nothing was read.
    Unsupported { found: String },
}

impl ClientError {
    /// [`MISSING`] or [`UNSUPPORTED`].
    pub fn code(&self) -> &'static str {
        match self {
            ClientError::Missing { .. } => MISSING,
            ClientError::Unsupported { .. } => UNSUPPORTED,
        }
    }

    /// The message for the agent and the log, about the `ssh` of a core (its terminals and tunnels). English; it has
    /// no user text. The window's own SSH link words its own advice (connect to the core over WSS or RDP instead).
    pub fn message(&self) -> String {
        match self {
            ClientError::Missing { detail } => format!(
                "The OpenSSH client (ssh) was not found on the computer of this PartnerIT core ({detail}), so SSH sessions and tunnels cannot be opened. \
                 Tell the user: install the OpenSSH client, version 8.4 or later (on Windows: the optional feature \"OpenSSH Client\"), \
                 or reach the host another way, for example over RDP."
            ),
            ClientError::Unsupported { found } => format!(
                "The ssh on the computer of this PartnerIT core is not an OpenSSH client 8.4 or later (ssh -V: {found}); PartnerIT needs one, \
                 because it answers ssh's questions through SSH_ASKPASS_REQUIRE. Tell the user: install or update the OpenSSH client \
                 (on Windows: the optional feature \"OpenSSH Client\"), or reach the host another way, for example over RDP."
            ),
        }
    }
}

/// The OpenSSH version in the output of `ssh -V`: `(major, minor)`.
pub fn openssh_version(text: &str) -> Option<(u32, u32)> {
    let rest = &text[text.find("OpenSSH_")? + "OpenSSH_".len()..];
    let rest = rest.strip_prefix("for_Windows_").unwrap_or(rest);
    let mut numbers = rest.split(|c: char| !c.is_ascii_digit());
    let major = numbers.next()?.parse().ok()?;
    // The minor version follows a dot.
    let after_major = &rest[rest.find(|c: char| !c.is_ascii_digit())?..];
    let minor = after_major.strip_prefix('.')?.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    Some((major, minor))
}

/// Runs `program -V` with `env` added to this process's environment (the `PATH` of `env` decides where `ssh` is
/// found, as for the terminals) and checks the version. Blocking; call it from a blocking context. Returns the
/// version.
pub fn check(program: &Path, env: &BTreeMap<String, String>) -> Result<(u32, u32), ClientError> {
    let mut cmd = Command::new(program);
    cmd.arg("-V").envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // Windows: no console window for `ssh -V` when a GUI program (the window) runs the check (CREATE_NO_WINDOW).
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let mut child = cmd.spawn().map_err(|e| ClientError::Missing { detail: format!("{}: {}", program.display(), e.kind()) })?;
    let deadline = Instant::now() + TIME_LIMIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ClientError::Unsupported { found: "no answer to ssh -V in time".into() });
            }
        }
    }
    // `ssh -V` prints one short line; it has exited, so reading both pipes to their end cannot block.
    let mut text = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut text);
    }
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut text);
    }
    let first = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("no output").chars().take(120).collect::<String>();
    match openssh_version(&text) {
        Some(v) if v >= MINIMUM => Ok(v),
        _ => Err(ClientError::Unsupported { found: first }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read_from_ssh_v() {
        assert_eq!(openssh_version("OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.1 1 Jul 2025"), Some((10, 0)));
        assert_eq!(openssh_version("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2"), Some((9, 5)));
        assert_eq!(openssh_version("OpenSSH_8.2p1 Ubuntu-4ubuntu0.5, OpenSSL 1.1.1f"), Some((8, 2)));
        assert_eq!(openssh_version("OpenSSH_8.4p1"), Some((8, 4)));
        assert_eq!(openssh_version("OpenSSH_7"), None);
        assert_eq!(openssh_version("Dropbear v2022.83"), None);
        assert!(openssh_version("OpenSSH_8.2p1").unwrap() < MINIMUM);
        assert!(openssh_version("OpenSSH_8.4p1").unwrap() >= MINIMUM);
        assert!(openssh_version("OpenSSH_10.0p2").unwrap() >= MINIMUM);
    }

    #[test]
    fn a_missing_program_is_reported_as_missing() {
        let e = check(Path::new("/nonexistent/partnerit-test/ssh"), &BTreeMap::new()).unwrap_err();
        assert_eq!(e.code(), MISSING);
        assert!(e.message().contains("install the OpenSSH client"), "{}", e.message());
    }

    /// A stand-in `ssh` named `name` that prints `version` to stderr for `-V`. Each one is a new file: rewriting a
    /// program that was just run can fail with "text file busy" while another test thread forks.
    #[cfg(unix)]
    fn fake_ssh(dir: &Path, name: &str, version: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n[ \"$1\" = -V ] && echo '{version}' >&2\nexit 0\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// `check` of a stand-in, run again while the file is "busy": a parallel test's fork can hold the write
    /// descriptor of the file just written until its own exec, and running the file fails with ETXTBSY meanwhile.
    #[cfg(unix)]
    fn check_fake(p: &Path) -> Result<(u32, u32), ClientError> {
        for _ in 0..50 {
            match check(p, &BTreeMap::new()) {
                Err(ClientError::Missing { detail }) if detail.contains("busy") => std::thread::sleep(std::time::Duration::from_millis(20)),
                r => return r,
            }
        }
        check(p, &BTreeMap::new())
    }

    #[cfg(unix)]
    #[test]
    fn an_old_or_foreign_client_is_refused_and_a_current_one_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let old = fake_ssh(dir.path(), "old", "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5, OpenSSL 1.1.1f  31 Mar 2020");
        let e = check_fake(&old).unwrap_err();
        assert_eq!(e, ClientError::Unsupported { found: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5, OpenSSL 1.1.1f  31 Mar 2020".into() });
        assert_eq!(e.code(), UNSUPPORTED);
        assert!(e.message().contains("install or update the OpenSSH client") && e.message().contains("RDP"), "{}", e.message());
        let foreign = fake_ssh(dir.path(), "foreign", "Dropbear v2022.83");
        assert_eq!(check_fake(&foreign).unwrap_err().code(), UNSUPPORTED);
        let current = fake_ssh(dir.path(), "current", "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13 30 Jan 2024");
        assert_eq!(check_fake(&current), Ok((9, 6)));
    }

    /// The `ssh` of this computer, found on the `PATH`: the tests of this crate need a current one anyway.
    #[test]
    fn the_system_ssh_is_found_by_the_path_of_the_environment() {
        let mut env = BTreeMap::new();
        if let Ok(p) = std::env::var("PATH") {
            env.insert("PATH".to_string(), p);
        }
        let v = check(Path::new("ssh"), &env).expect("the system ssh is OpenSSH 8.4 or later");
        assert!(v >= MINIMUM);
    }
}
