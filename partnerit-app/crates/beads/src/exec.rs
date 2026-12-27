//! Running `bd`: the environment, the working directory and the time-out.
//!
//! How `bd` 1.3.4 chooses its database (checked on the real executable, see the crate documentation): the
//! variable `BEADS_DIR` (the `.beads` directory) wins over everything, including the current directory;
//! without it `bd` walks up from the current directory. The library therefore always sets `BEADS_DIR` to the
//! `.beads` directory of the database, runs with the current directory inside that database's directory, and
//! builds the environment from an allow list so that no `BEADS_*`/`BD_*` variable of the caller reaches `bd`.

use std::{
    ffi::OsString,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{
    error::{io_err, Captured, Error, Result},
    locate::VerifiedBd,
};

/// Largest output of one run that is kept; the rest is read and dropped so that `bd` never blocks on a full pipe.
const MAX_OUTPUT: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct RawOutput {
    pub stdout: String,
    pub stderr: Captured,
    pub code: Option<i32>,
}

#[derive(Debug, Clone)]
pub(crate) struct Process {
    pub bd: VerifiedBd,
    /// Home directory of `bd` (`<root>/.bd-home`).
    pub home: PathBuf,
    pub actor: String,
    pub timeout: Duration,
}

/// A path without Windows' extended-length prefix (`\\?\C:\x` is `C:\x`), which the data root has there because
/// `canonicalize` gives it. The guard compares paths in that form; `bd` cannot open a database whose `BEADS_DIR` has it
/// ("open db: '//' does not exist", seen on Windows 11 with bd 1.3.4). Other paths are returned as they are. The same
/// rule as `plain_path` of partnerit-agents, which this crate does not depend on.
fn plain(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

/// The whole environment of a `bd` process. Nothing else is passed on. The paths are given without Windows'
/// extended-length prefix ([`plain`]).
///
/// - `BEADS_DIR`: the database; see the module documentation.
/// - `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `TMPDIR`/`TEMP`/`TMP`: inside the application's directory; `bd`
///   keeps its own small settings (telemetry switch, machine identifier) and a queue of telemetry events below
///   `HOME`, and the owner's `~/.beads` and `~/.config/bd` stay untouched.
/// - `BD_EVENTS_JOURNAL=1`: the event journal is on even if the setting file was lost.
/// - `BD_LAST_TOUCHED_FALLBACK=0`: a command without an issue identifier is an error, never "the last issue".
/// - `BD_NON_INTERACTIVE`, `BD_NO_PAGER`, `NO_COLOR`, `CI`: no prompts, no pager, no escape sequences.
/// - `GIT_*`: `bd` asks `git` for its role (`beads.role`) and for the repository; the variables give the role
///   without a repository and stop git from looking above the database directory.
/// - `PATH` (and `SystemRoot` on Windows) are copied from the caller: `bd` may start `git`.
pub(crate) fn environment(
    home: &Path,
    beads_dir: &Path,
    workdir: &Path,
    actor: &str,
    path: Option<OsString>,
    system_root: Option<OsString>,
) -> Vec<(OsString, OsString)> {
    let (home, beads_dir, workdir) = (&plain(home), &plain(beads_dir), &plain(workdir));
    let tmp = home.join("tmp");
    let config = home.join(".config");
    let mut v: Vec<(OsString, OsString)> = vec![
        ("BEADS_DIR".into(), beads_dir.into()),
        ("BEADS_ACTOR".into(), actor.into()),
        ("HOME".into(), home.into()),
        ("USERPROFILE".into(), home.into()),
        ("XDG_CONFIG_HOME".into(), config.into()),
        ("TMPDIR".into(), tmp.clone().into()),
        ("TEMP".into(), tmp.clone().into()),
        ("TMP".into(), tmp.into()),
        ("BD_EVENTS_JOURNAL".into(), "1".into()),
        ("BD_LAST_TOUCHED_FALLBACK".into(), "0".into()),
        ("BD_NON_INTERACTIVE".into(), "1".into()),
        ("BD_NO_PAGER".into(), "1".into()),
        ("NO_COLOR".into(), "1".into()),
        ("CI".into(), "1".into()),
        ("GIT_CONFIG_GLOBAL".into(), if cfg!(windows) { "NUL" } else { "/dev/null" }.into()),
        ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
        ("GIT_CONFIG_COUNT".into(), "1".into()),
        ("GIT_CONFIG_KEY_0".into(), "beads.role".into()),
        ("GIT_CONFIG_VALUE_0".into(), "maintainer".into()),
    ];
    if let Some(parent) = workdir.parent() {
        v.push(("GIT_CEILING_DIRECTORIES".into(), parent.into()));
    }
    if let Some(p) = path {
        v.push(("PATH".into(), p));
    }
    if let Some(r) = system_root {
        v.push(("SystemRoot".into(), r));
    }
    v
}

/// Settings file of `bd` below the application's home: telemetry off. Written before the first run, because
/// the first run would otherwise send an event and print a notice.
pub(crate) fn prepare_home(home: &Path) -> Result<()> {
    let config_dir = home.join(".config").join("bd");
    std::fs::create_dir_all(&config_dir).map_err(|e| io_err("cannot create the home directory of bd", e))?;
    std::fs::create_dir_all(home.join("tmp")).map_err(|e| io_err("cannot create the temporary directory of bd", e))?;
    let file = config_dir.join("config.yaml");
    if !file.exists() {
        // The endpoint is deliberately not a real address: if the switch is ever ignored, nothing leaves the machine.
        std::fs::write(&file, "metrics:\n    disabled: true\n    endpoint: http://127.0.0.1:9/disabled\n")
            .map_err(|e| io_err("cannot write the settings of bd", e))?;
    }
    Ok(())
}

impl Process {
    /// Runs `bd <args>` in `workdir` with `BEADS_DIR=<workdir>/.beads`. A non-zero exit is not an error here.
    ///
    /// `actor` replaces the actor of the process for this run (the conversation that makes the change).
    pub fn run(&self, workdir: &Path, args: &[String], timeout: Option<Duration>, actor: Option<&str>) -> Result<RawOutput> {
        self.bd.recheck()?;
        let subcommand = args.iter().find(|a| !a.starts_with('-')).cloned().unwrap_or_default();
        let env = environment(
            &self.home,
            &workdir.join(".beads"),
            workdir,
            actor.unwrap_or(&self.actor),
            std::env::var_os("PATH"),
            std::env::var_os("SystemRoot"),
        );
        let mut cmd = Command::new(self.bd.path());
        cmd.args(args)
            .current_dir(plain(workdir))
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Windows: never a console window of its own (CREATE_NO_WINDOW), whatever console the caller has.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
        let mut child = cmd.spawn().map_err(Error::Spawn)?;
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        let t_out = thread::spawn(move || drain(&mut out));
        let t_err = thread::spawn(move || drain(&mut err));

        let limit = timeout.unwrap_or(self.timeout);
        let deadline = Instant::now() + limit;
        let status = loop {
            match child.try_wait().map_err(Error::Spawn)? {
                Some(s) => break Some(s),
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => thread::sleep(Duration::from_millis(5)),
            }
        };
        let stdout = t_out.join().unwrap_or_default();
        let stderr = t_err.join().unwrap_or_default();
        let Some(status) = status else {
            return Err(Error::TimedOut { subcommand, seconds: limit.as_secs() });
        };
        Ok(RawOutput {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: Captured::new(without_role_warning(&String::from_utf8_lossy(&stderr))),
            code: status.code(),
        })
    }
}

/// `bd` 1.3.4 reads its role from git alone, so on a computer without git every command warns that `beads.role` is not
/// configured, whatever [`environment`] says. The role has no meaning for a database that is not in a repository, and the
/// warning would end every answer an agent reads as JSON: it is left out. Every other text of `bd` stays.
fn without_role_warning(stderr: &str) -> String {
    let mut out = String::with_capacity(stderr.len());
    let mut hints = false;
    for line in stderr.split_inclusive('\n') {
        if line.starts_with("warning: beads.role not configured") {
            hints = true;
            continue;
        }
        // Its two lines of advice, which come right after it.
        hints &= ["  Fix: git config beads.role ", "  Or:  git config beads.role "].iter().any(|h| line.starts_with(h));
        if !hints {
            out.push_str(line);
        }
    }
    out
}

fn drain(r: &mut impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let _ = r.by_ref().take(MAX_OUTPUT).read_to_end(&mut kept);
    let _ = std::io::copy(r, &mut std::io::sink());
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_warning_about_the_role_is_left_out() {
        let warning = "warning: beads.role not configured (GH#2950).\n  Fix: git config beads.role maintainer\n  Or:  git config beads.role contributor\n";
        assert_eq!(without_role_warning(warning), "");
        assert_eq!(without_role_warning(&warning.replace('\n', "\r\n")), "");
        let other = "Issue tt-1 not found\n  Fix: git config beads.role maintainer\nHint: try again";
        assert_eq!(without_role_warning(&format!("{warning}{other}")), other, "the advice counts only after the warning");
    }

    #[test]
    fn bd_gets_no_extended_length_paths() {
        assert_eq!(plain(Path::new(r"\\?\C:\Users\User\beads")), PathBuf::from(r"C:\Users\User\beads"));
        assert_eq!(plain(Path::new(r"\\?\UNC\srv\share\x")), PathBuf::from(r"\\srv\share\x"));
        assert_eq!(plain(Path::new(r"\\?\Volume{0}\x")), PathBuf::from(r"\\?\Volume{0}\x"));
        assert_eq!(plain(Path::new("/home/a/beads")), PathBuf::from("/home/a/beads"));

        let root = r"\\?\C:\Users\User\beads";
        let env = environment(
            &PathBuf::from(format!(r"{root}\.bd-home")),
            &PathBuf::from(format!(r"{root}\systems\x\.beads")),
            &PathBuf::from(format!(r"{root}\systems\x")),
            "a",
            None,
            None,
        );
        for (name, value) in &env {
            assert!(!value.to_string_lossy().contains(r"\\?\"), "{name:?} has the prefix: {value:?}");
        }
        assert!(env.contains(&("BEADS_DIR".into(), r"C:\Users\User\beads\systems\x\.beads".into())));
    }

    #[test]
    fn the_environment_holds_only_allowed_names_and_none_of_the_callers_beads_variables() {
        let env = environment(
            Path::new("/r/.bd-home"),
            Path::new("/r/systems/a/.beads"),
            Path::new("/r/systems/a"),
            "me",
            Some("/usr/bin".into()),
            None,
        );
        let names: Vec<String> = env.iter().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
        for n in &names {
            let ours = matches!(
                n.as_str(),
                "BEADS_DIR" | "BEADS_ACTOR" | "BD_EVENTS_JOURNAL" | "BD_LAST_TOUCHED_FALLBACK" | "BD_NON_INTERACTIVE" | "BD_NO_PAGER"
            );
            assert!(ours || !(n.starts_with("BEADS_") || n.starts_with("BD_")), "unexpected {n}");
        }
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.to_string_lossy().into_owned());
        assert_eq!(get("BEADS_DIR").as_deref(), Some("/r/systems/a/.beads"));
        assert_eq!(get("HOME").as_deref(), Some("/r/.bd-home"));
        assert_eq!(get("GIT_CEILING_DIRECTORIES").as_deref(), Some("/r/systems"));
        assert!(get("BEADS_DB").is_none() && get("BD_DB").is_none() && get("SSH_AUTH_SOCK").is_none());
    }
}
