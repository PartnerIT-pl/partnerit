//! The search path of a core: what the account's login shell gives, as an SSH session of the account gets it.
//!
//! **Who reads it.** The core itself, once at the start of `partnerit-core serve`, not the starter that launches it
//! (`start::core_environment`): a core is also started by systemd for the WSS front (`partnerit-core@.service`), where
//! no starter's environment exists, and one place reads the same shell for every way of starting. The starter only
//! hands the core a fixed bootstrap `PATH` ([`fallback_path`]), which the core replaces.
//!
//! **How.** The shell from the account database runs as a non-interactive login shell (`-l -c`) with a minimal clean
//! environment, so the account's profile files run as they do for an SSH login; it prints `PATH` between two marker
//! lines, so anything a profile prints (a banner, a message of the day) is ignored. Only `PATH` is read: no other
//! variable of the shell reaches the core, so the shell's own secrets (a token an rc file exports) stay out of it.
//! The run has a time limit; a shell that fails, prints no path or hangs is killed with its process group and the
//! caller gets the reason, to log it and use [`fallback_path`].

use crate::start::Account;
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How long the login shell may take to print the path.
pub const SHELL_TIME_LIMIT: Duration = Duration::from_secs(5);

/// The most output of the shell that is read: a profile's banner is small, a runaway one is cut off.
const OUTPUT_LIMIT: usize = 64 * 1024;

const BEGIN: &str = "PARTNERIT-PATH-BEGIN";
const END: &str = "PARTNERIT-PATH-END";

/// The search path of a started core when the shell gives none: the account's own `~/.local/bin` when it exists, then
/// the system's directories.
pub fn fallback_path(account: &Account) -> OsString {
    let local_bin = account.home.join(".local/bin");
    let mut path = OsString::new();
    if local_bin.is_dir() {
        path.push(&local_bin);
        path.push(":");
    }
    path.push("/usr/local/bin:/usr/bin:/bin");
    path
}

/// The `PATH` the account's login shell sets, or why it could not be read (English, to be logged).
pub fn from_login_shell(account: &Account) -> Result<OsString, String> {
    let shell = account.shell.as_deref().ok_or("the account has no login shell in the account database")?;
    read_from(shell, account, SHELL_TIME_LIMIT)
}

/// [`from_login_shell`] with the shell and the time limit given.
pub fn read_from(shell: &Path, account: &Account, limit: Duration) -> Result<OsString, String> {
    let script = format!("printf '\\n{BEGIN}\\n%s\\n{END}\\n' \"$PATH\"");
    let mut cmd = Command::new(shell);
    cmd.arg("-l").arg("-c").arg(&script);
    // A minimal clean environment: what a login sets by itself, nothing of the core's starter. `PATH` is only what a
    // shell needs to find its commands before the profile sets its own.
    cmd.env_clear()
        .env("HOME", &account.home)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("SHELL", shell)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("TERM", "dumb")
        .current_dir(if account.home.is_dir() { account.home.as_path() } else { Path::new("/") })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Its own process group, so a hung shell and what it started are ended together.
        .process_group(0);
    let mut child = cmd.spawn().map_err(|e| format!("{} could not be started: {e}", shell.display()))?;
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + limit;
    let mut out = Vec::new();
    let mut exited = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(10)) {
            Ok(chunk) => {
                if out.len() < OUTPUT_LIMIT {
                    out.extend_from_slice(&chunk);
                }
            }
            // End of output: the shell and everything it started closed the pipe.
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if exited.is_none() {
                    exited = child.try_wait().map_err(|e| e.to_string())?;
                }
                if exited.is_some() {
                    // The shell ended but a program it started in the background still holds the pipe: what was
                    // written is all there is.
                    out.extend(rx.try_iter().flatten().take(OUTPUT_LIMIT));
                    break;
                }
                if Instant::now() >= deadline {
                    kill_group(&child);
                    let _ = child.wait();
                    return Err(format!("{} did not print the path within {} ms and was ended", shell.display(), limit.as_millis()));
                }
            }
        }
    }
    let status = match exited {
        Some(s) => s,
        None => child.wait().map_err(|e| e.to_string())?,
    };
    // Whatever else the shell started in the background goes with it.
    kill_group(&child);
    parse(&out).map_err(|e| format!("{e} (login shell {}, {status})", shell.display()))
}

fn kill_group(child: &std::process::Child) {
    // SAFETY: a signal to the process group the child leads (set by `process_group(0)`); an error (the group is gone) is ignored.
    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
}

/// The line between the two marker lines of the shell's output.
fn parse(out: &[u8]) -> Result<OsString, String> {
    use std::os::unix::ffi::OsStringExt;
    let mut lines = out.split(|b| *b == b'\n');
    let mut found = None;
    while let Some(l) = lines.next() {
        if l == BEGIN.as_bytes() {
            found = Some((lines.next(), lines.next()));
            break;
        }
    }
    match found {
        Some((Some(path), Some(end))) if end == END.as_bytes() => {
            if path.is_empty() {
                Err("the shell's PATH is empty".into())
            } else {
                Ok(OsString::from_vec(path.to_vec()))
            }
        }
        _ => Err("the shell did not print its path".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn account(home: &Path) -> Account {
        Account { uid: 1000, name: "tester".into(), home: home.to_path_buf(), shell: None }
    }

    /// `super::read_from`, tried again while the script is "Text file busy" (ETXTBSY). The tests run in threads of one
    /// process: a child that another thread forks between `fork` and `exec` still holds the write handle of the script
    /// this test has just written, and the kernel refuses to execute a file open for writing. It lasts moments.
    fn read_from(shell: &Path, account: &Account, limit: Duration) -> Result<OsString, String> {
        let mut tries = 0;
        loop {
            let r = super::read_from(shell, account, limit);
            match &r {
                Err(e) if e.contains("Text file busy") && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => return r,
            }
        }
    }

    /// A fake login shell: a script that runs `body` instead of the real shell; it is called as `shell -l -c <script>`.
    fn fake_shell(dir: &Path, body: &str) -> std::path::PathBuf {
        let p = dir.join("fakesh");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn the_path_a_login_shell_sets_is_read() {
        let d = tempfile::tempdir().unwrap();
        let sh = fake_shell(d.path(), "[ \"$1\" = -l ] && [ \"$2\" = -c ] || exit 3\nPATH=/opt/tools/bin:$PATH\nexport SECRET=hidden\neval \"$3\"");
        let path = read_from(&sh, &account(d.path()), Duration::from_secs(5)).unwrap();
        let path = path.to_string_lossy().into_owned();
        assert!(path.starts_with("/opt/tools/bin:"), "{path}");
        assert!(!path.contains("hidden"));
    }

    #[test]
    fn a_banner_of_the_profile_is_ignored() {
        let d = tempfile::tempdir().unwrap();
        let sh = fake_shell(d.path(), "echo 'Welcome to the server'\necho 'PATH=/not/this'\nPATH=/real/bin:/usr/bin\neval \"$3\"\necho 'bye'");
        assert_eq!(read_from(&sh, &account(d.path()), Duration::from_secs(5)).unwrap(), OsString::from("/real/bin:/usr/bin"));
    }

    #[test]
    fn the_shell_gets_a_clean_environment() {
        let d = tempfile::tempdir().unwrap();
        // The test's own variable must not reach the shell: the script puts it into the path when it does.
        std::env::set_var("PARTNERIT_TEST_LEAK", "leaked");
        let sh = fake_shell(d.path(), "PATH=\"${PARTNERIT_TEST_LEAK:-clean}:/usr/bin\"\neval \"$3\"");
        assert_eq!(read_from(&sh, &account(d.path()), Duration::from_secs(5)).unwrap(), OsString::from("clean:/usr/bin"));
    }

    #[test]
    fn a_shell_that_hangs_is_ended_at_the_time_limit() {
        let d = tempfile::tempdir().unwrap();
        let sh = fake_shell(d.path(), "sleep 30 &\nsleep 30");
        let started = Instant::now();
        let e = read_from(&sh, &account(d.path()), Duration::from_millis(300)).unwrap_err();
        assert!(e.contains("did not print the path within"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn a_shell_that_fails_or_prints_nothing_gives_a_reason() {
        let d = tempfile::tempdir().unwrap();
        let acc = account(d.path());
        let sh = fake_shell(d.path(), "exit 1");
        assert!(read_from(&sh, &acc, Duration::from_secs(5)).unwrap_err().contains("did not print its path"));
        assert!(read_from(&d.path().join("missing"), &acc, Duration::from_secs(5)).unwrap_err().contains("could not be started"));
        let sh = fake_shell(d.path(), "PATH=\neval \"$3\"");
        assert!(read_from(&sh, &acc, Duration::from_secs(5)).unwrap_err().contains("empty"));
        assert!(from_login_shell(&acc).unwrap_err().contains("no login shell"));
    }

    #[test]
    fn the_fallback_has_the_local_bin_only_when_it_exists() {
        let d = tempfile::tempdir().unwrap();
        let acc = account(d.path());
        assert_eq!(fallback_path(&acc), OsString::from("/usr/local/bin:/usr/bin:/bin"));
        std::fs::create_dir_all(d.path().join(".local/bin")).unwrap();
        assert_eq!(fallback_path(&acc), OsString::from(format!("{}/.local/bin:/usr/local/bin:/usr/bin:/bin", d.path().display())));
    }
}
