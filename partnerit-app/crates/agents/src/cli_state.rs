//! Whether each agent CLI is installed on the core's computer and whether it is logged in under the core's account.
//!
//! Agent CLIs run next to the core and log in there themselves (plan, "Remote cores and the jumphost", agent CLIs). A
//! launch of a CLI that is not logged in is refused with that reason instead of starting a CLI that would stop at its
//! own login prompt. Every state is read without a model call and without reading the content of a credential:
//!
//! - **Installed**: the first executable called `claude` or `copilot` in the `PATH` the launch gets (the core's own
//!   search path: the account's `~/.local/bin` first, then the system's directories). When it is not there, the usual
//!   install places outside that path are looked at only to say where the CLI was found ([`CliState::outside_path`]):
//!   a launch never uses a program outside the search path, because its interpreter and helpers are looked up on the
//!   same path.
//! - **Claude Code**: its own status command, `claude auth status --json` (Claude Code 2.1.341: local, about 0.1 s,
//!   exit code 1 when logged out). Only `loggedIn` and `authMethod` are taken from its answer; the account's e-mail
//!   and organisation in the same answer are dropped. It covers every way the CLI logs in (the stored login,
//!   `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, a cloud provider, a key helper in the settings). The presence of
//!   `~/.claude/.credentials.json` is not used: a logged-out CLI may keep the file with no login in it, and its content
//!   is a credential.
//! - **Copilot CLI** has no status command. It is logged in when one of its token variables is set
//!   (`COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`; only whether the variable is set is read), or when its
//!   `config.json` (`$COPILOT_HOME`, else `~/.copilot`) names a logged-in account (`loggedInUsers` or
//!   `lastLoggedInUser`: host and login; the token itself is in the system's credential store). Only whether those
//!   entries exist is read; the launch already copies the same file into its own Copilot home.

use partnerit_mcp::CliKind;
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest wait for `claude auth status`.
pub const STATUS_WAIT: Duration = Duration::from_secs(10);

/// The token variables of Copilot CLI, in its order of precedence (`copilot help environment`, 1.0.124).
pub const COPILOT_TOKEN_VARS: &[&str] = &["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"];

/// Whether a CLI is logged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    LoggedIn,
    NotLoggedIn,
    /// The state could not be read (the status command failed, timed out or gave an answer of another shape). A
    /// launch is not refused for it.
    Unknown,
}

impl Login {
    /// `logged_in`, `not_logged_in` or `unknown`.
    pub fn as_str(self) -> &'static str {
        match self {
            Login::LoggedIn => "logged_in",
            Login::NotLoggedIn => "not_logged_in",
            Login::Unknown => "unknown",
        }
    }
}

/// The state of one CLI under the core's account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliState {
    pub cli: CliKind,
    /// The program a launch starts; `None` when the CLI is not on the search path.
    pub program: Option<PathBuf>,
    /// When the CLI is not on the search path: where it was found outside it.
    pub outside_path: Option<PathBuf>,
    /// `None` when the CLI is not installed (its login is not read then).
    pub login: Option<Login>,
    /// How the CLI is logged in: Claude Code's `authMethod` (`claude.ai`, `api_key`, …), or for Copilot CLI the
    /// name of the token variable or `stored_login`. Never a credential.
    pub method: Option<String>,
    /// Why the state is [`Login::Unknown`] (English, no secret).
    pub detail: Option<String>,
}

impl CliState {
    pub fn installed(&self) -> bool {
        self.program.is_some()
    }

    /// The command that logs the CLI in, run on the core's computer under its account.
    pub fn login_command(&self) -> &'static str {
        login_command(self.cli)
    }
}

/// The command that logs `cli` in.
pub fn login_command(cli: CliKind) -> &'static str {
    match cli {
        CliKind::Claude => "claude auth login",
        CliKind::Copilot => "copilot login",
        // The device-code login needs no browser on the core's computer (a jumphost; design agent-clis-codex.md).
        CliKind::Codex => "codex login --device-auth",
    }
}

/// The executable name of a CLI.
pub fn command_name(cli: CliKind) -> &'static str {
    cli.as_str()
}

/// The first executable file called `name` in the directories of `path`. The application does not bundle the agent
/// CLIs.
#[cfg(unix)]
pub fn find_program(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    let path = path?;
    std::env::split_paths(path).filter(|d| d.is_absolute()).map(|d| d.join(name)).find(|c| is_executable(c))
}

/// Windows has no execute bit: the program is `<name>.exe` (job-8vg.26; launching an agent stops earlier there,
/// [`crate::prepare`]).
#[cfg(not(unix))]
pub fn find_program(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    let path = path?;
    std::env::split_paths(path).filter(|d| d.is_absolute()).map(|d| d.join(format!("{name}.exe"))).find(|c| c.is_file())
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// The usual install places of the CLIs that the core's search path does not contain: npm with a prefix in the home
/// directory, pnpm, bun, Volta, nvm (every installed Node version), Claude Code's older per-user installation and the
/// native installer's versions, `~/bin`, Homebrew and snap.
pub fn places_outside_path(home: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [".npm-global/bin", ".local/share/pnpm", ".bun/bin", ".volta/bin", ".claude/local", "bin"]
        .iter()
        .map(|d| home.join(d))
        .collect();
    if let Ok(versions) = std::fs::read_dir(home.join(".nvm/versions/node")) {
        let mut nvm: Vec<PathBuf> = versions.flatten().map(|v| v.path().join("bin")).collect();
        nvm.sort();
        nvm.reverse();
        dirs.extend(nvm);
    }
    dirs.extend(["/home/linuxbrew/.linuxbrew/bin", "/opt/homebrew/bin", "/snap/bin"].iter().map(PathBuf::from));
    dirs
}

/// The newest file of Claude Code's native installer (`~/.local/share/claude/versions/<version>`), used when
/// `~/.local/bin/claude` is missing.
fn claude_native_version(home: &Path) -> Option<PathBuf> {
    let mut v: Vec<PathBuf> =
        std::fs::read_dir(home.join(".local/share/claude/versions")).ok()?.flatten().map(|e| e.path()).filter(|p| is_executable(p)).collect();
    v.sort();
    v.pop()
}

/// Where `cli` is installed outside the search path, if anywhere.
pub fn find_outside_path(cli: CliKind, home: &Path) -> Option<PathBuf> {
    let name = command_name(cli);
    let joined = std::env::join_paths(places_outside_path(home)).ok()?;
    find_program(name, Some(&joined)).or_else(|| match cli {
        CliKind::Claude => claude_native_version(home),
        CliKind::Copilot | CliKind::Codex => None,
    })
}

/// The state of `cli` for a launch with the environment `env` (the variables the launch's terminal gets: `HOME` and
/// `PATH` among them, and `COPILOT_HOME` when the core has it). Runs `claude auth status` for Claude Code (bounded by
/// [`STATUS_WAIT`]); call it off the async runtime.
pub fn cli_state(cli: CliKind, env: &BTreeMap<String, String>) -> CliState {
    let home = env.get("HOME").filter(|h| !h.is_empty()).map(PathBuf::from);
    let program = find_program(command_name(cli), env.get("PATH").map(OsStr::new));
    let Some(program) = program else {
        return CliState {
            cli,
            program: None,
            outside_path: home.as_deref().and_then(|h| find_outside_path(cli, h)),
            login: None,
            method: None,
            detail: None,
        };
    };
    let (login, method, detail) = match cli {
        CliKind::Claude => claude_login(&program, env, home.as_deref()),
        CliKind::Copilot => copilot_login(env, home.as_deref()),
        // Placeholder until work package C2 reads `codex login status` (design agent-clis-codex.md).
        CliKind::Codex => (Login::Unknown, None, Some("the Codex CLI login state is not read yet".into())),
    };
    CliState { cli, program: Some(program), outside_path: None, login: Some(login), method, detail }
}

type LoginRead = (Login, Option<String>, Option<String>);

/// Claude Code's own `auth status --json`, run with exactly the launch's environment.
fn claude_login(program: &Path, env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    let unknown = |d: String| (Login::Unknown, None, Some(d));
    let mut cmd = Command::new(program);
    cmd.args(["auth", "status", "--json"]).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    if let Some(h) = home.filter(|h| h.is_dir()) {
        cmd.current_dir(h);
    }
    let out = match run_bounded(cmd, STATUS_WAIT) {
        Ok(o) => o,
        Err(e) => return unknown(format!("`claude auth status` could not be run: {e}")),
    };
    // The answer is JSON whatever the exit code (1 when logged out).
    claude_status_answer(&out)
}

/// Reads `loggedIn` and `authMethod` from the answer of `claude auth status --json`; nothing else is kept.
pub fn claude_status_answer(out: &str) -> LoginRead {
    let v: Option<Value> = serde_json::from_str(out.trim()).ok();
    let Some(logged_in) = v.as_ref().and_then(|v| v.get("loggedIn")).and_then(Value::as_bool) else {
        return (Login::Unknown, None, Some("`claude auth status --json` gave no `loggedIn` field".into()));
    };
    let method = v
        .as_ref()
        .and_then(|v| v.get("authMethod"))
        .and_then(Value::as_str)
        .filter(|m| *m != "none" && !m.is_empty() && m.len() <= 32 && m.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)))
        .map(str::to_string);
    if logged_in {
        (Login::LoggedIn, method, None)
    } else {
        (Login::NotLoggedIn, None, None)
    }
}

/// Copilot CLI: a token variable, else an account named in its `config.json`.
fn copilot_login(env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    if let Some(var) = COPILOT_TOKEN_VARS.iter().find(|k| env.get(**k).is_some_and(|v| !v.trim().is_empty())) {
        return (Login::LoggedIn, Some((*var).to_string()), None);
    }
    let config = match env.get("COPILOT_HOME").filter(|h| !h.is_empty()) {
        Some(h) => PathBuf::from(h).join("config.json"),
        None => match home {
            Some(h) => h.join(".copilot/config.json"),
            None => return (Login::Unknown, None, Some("the core's account has no home directory".into())),
        },
    };
    let bytes = match std::fs::read(&config) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Login::NotLoggedIn, None, None),
        Err(e) => return (Login::Unknown, None, Some(format!("{} could not be read: {e}", config.display()))),
    };
    match copilot_config_has_login(&bytes) {
        Some(true) => (Login::LoggedIn, Some("stored_login".into()), None),
        Some(false) => (Login::NotLoggedIn, None, None),
        None => (Login::Unknown, None, Some(format!("{} is not a JSON object", config.display()))),
    }
}

/// Whether Copilot's `config.json` names a logged-in account: a non-empty `loggedInUsers` or a `lastLoggedInUser`
/// object (Copilot CLI 1.0.124). `None` when the file is not a JSON object. Only the presence of the entries is
/// read.
pub fn copilot_config_has_login(config: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(config).ok()?;
    let v: Value = serde_json::from_str(&crate::strip_jsonc(text)).ok()?;
    let o = v.as_object()?;
    let users = o.get("loggedInUsers").and_then(Value::as_array).is_some_and(|u| !u.is_empty());
    let last = o.get("lastLoggedInUser").and_then(Value::as_object).is_some_and(|u| !u.is_empty());
    Some(users || last)
}

/// Runs `cmd` (its standard output piped) and returns at most 64 KiB of the output, waiting at most `wait`.
fn run_bounded(mut cmd: Command, wait: Duration) -> std::io::Result<String> {
    let mut child = cmd.spawn()?;
    let mut stdout = child.stdout.take();
    // Read in a thread, so a long answer cannot block the child on a full pipe.
    let reader = std::thread::spawn(move || {
        let mut out = String::new();
        if let Some(o) = stdout.as_mut() {
            let _ = o.by_ref().take(64 * 1024).read_to_string(&mut out);
        }
        out
    });
    let started = Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if started.elapsed() >= wait {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no answer in {} s", wait.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(reader.join().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn env_of(home: &Path, bin: &Path) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert("HOME".to_string(), home.display().to_string());
        env.insert("PATH".to_string(), bin.display().to_string());
        env
    }

    /// A fake `claude` that answers `auth status --json` like Claude Code 2.1.341 does, from a file in its home
    /// directory: logged in when `$HOME/logged-in` exists.
    #[cfg(unix)]
    fn fake_claude(bin: &Path) {
        script(
            bin,
            "claude",
            r#"[ "$1 $2 $3" = "auth status --json" ] || exit 9
if [ -e "$HOME/logged-in" ]; then
  echo '{"loggedIn": true, "authMethod": "claude.ai", "email": "someone@example.invalid", "orgName": "Example"}'
else
  echo '{"loggedIn": false, "authMethod": "none"}'; exit 1
fi"#,
        );
    }

    #[test]
    #[cfg(unix)]
    fn claude_code_installed_and_logged_in_installed_and_not_logged_in_and_not_installed() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        fake_claude(&bin);
        let env = env_of(&home, &bin);

        let s = cli_state(CliKind::Claude, &env);
        assert_eq!(s.program, Some(bin.join("claude")));
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::NotLoggedIn), None));

        std::fs::write(home.join("logged-in"), "").unwrap();
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::LoggedIn), Some("claude.ai"), None));
        // The account's details in the same answer are not kept.
        assert!(!format!("{s:?}").contains("example.invalid"));

        std::fs::remove_file(bin.join("claude")).unwrap();
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.installed(), s.login, s.outside_path.clone()), (false, None, None));
    }

    #[test]
    #[cfg(unix)]
    fn a_claude_status_that_cannot_be_read_is_unknown() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        script(&bin, "claude", "echo 'error: unknown command auth'; exit 2");
        let s = cli_state(CliKind::Claude, &env_of(t.path(), &bin));
        assert_eq!(s.login, Some(Login::Unknown));
        assert!(s.detail.unwrap().contains("loggedIn"));
        assert_eq!(claude_status_answer("{\"loggedIn\": true, \"authMethod\": \"none\"}").1, None);
    }

    #[test]
    #[cfg(unix)]
    fn copilot_cli_installed_and_logged_in_installed_and_not_logged_in_and_not_installed() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        script(&bin, "copilot", "exit 0");
        let mut env = env_of(&home, &bin);

        // No configuration at all: not logged in.
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.program.clone(), s.login), (Some(bin.join("copilot")), Some(Login::NotLoggedIn)));

        // A configuration of a CLI that never logged in (comments as Copilot writes them).
        std::fs::create_dir_all(home.join(".copilot")).unwrap();
        std::fs::write(home.join(".copilot/config.json"), "// managed automatically\n{\"firstLaunchAt\": \"x\", \"loggedInUsers\": []}\n").unwrap();
        assert_eq!(cli_state(CliKind::Copilot, &env).login, Some(Login::NotLoggedIn));

        // A stored login names the account (host and login); its token is in the credential store.
        std::fs::write(
            home.join(".copilot/config.json"),
            "// managed automatically\n{\"loggedInUsers\": [{\"host\": \"https://github.com\", \"login\": \"fake-user\"}]}\n",
        )
        .unwrap();
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("stored_login")));

        // `COPILOT_HOME` moves the configuration.
        env.insert("COPILOT_HOME".into(), t.path().join("elsewhere").display().to_string());
        assert_eq!(cli_state(CliKind::Copilot, &env).login, Some(Login::NotLoggedIn));
        // A token variable logs in; only its name is reported.
        env.insert("GH_TOKEN".into(), "fake-token-not-real".into());
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("GH_TOKEN")));
        assert!(!format!("{s:?}").contains("fake-token-not-real"));

        std::fs::remove_file(bin.join("copilot")).unwrap();
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.installed(), s.login), (false, None));
    }

    #[test]
    #[cfg(unix)]
    fn a_cli_outside_the_search_path_is_not_installed_but_its_place_is_named() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        let nvm = home.join(".nvm/versions/node/v22.1.0/bin");
        script(&nvm, "copilot", "exit 0");
        let native = home.join(".local/share/claude/versions");
        script(&native, "2.1.341", "exit 0");
        let env = env_of(home, &home.join(".local/bin"));
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.installed(), s.outside_path), (false, Some(nvm.join("copilot"))));
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.installed(), s.outside_path), (false, Some(native.join("2.1.341"))));
    }

    #[test]
    fn the_copilot_configuration_is_read_only_for_a_named_account() {
        assert_eq!(copilot_config_has_login(b"{\"lastLoggedInUser\": {\"host\": \"h\", \"login\": \"l\"}}"), Some(true));
        assert_eq!(copilot_config_has_login(b"{\"lastLoggedInUser\": {}}"), Some(false));
        assert_eq!(copilot_config_has_login(b"[1]"), None);
        assert_eq!(copilot_config_has_login(b"not json"), None);
    }

    /// The installed Claude Code itself, with an empty fake home: not logged in, and logged in by a fake key (its
    /// status command does not check the key). Skipped where Claude Code is not installed.
    #[test]
    #[cfg(unix)]
    fn the_installed_claude_code_reports_a_fake_home_as_logged_out() {
        let Some(program) = find_program("claude", std::env::var_os("PATH").as_deref()) else { return };
        let t = tempfile::tempdir().unwrap();
        let mut env = env_of(t.path(), program.parent().unwrap());
        // The installed CLI may be a wrapper that runs other programs from the same search path.
        env.insert("PATH".into(), std::env::var("PATH").unwrap_or_default());
        let s = cli_state(CliKind::Claude, &env);
        if s.login == Some(Login::Unknown) {
            // A version without `auth status`.
            return;
        }
        assert_eq!(s.login, Some(Login::NotLoggedIn), "{s:?}");
        env.insert("ANTHROPIC_API_KEY".into(), "fake-key-not-real".into());
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("api_key")), "{s:?}");
    }
}
