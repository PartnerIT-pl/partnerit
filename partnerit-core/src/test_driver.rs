//! Test-only parts of the core. They exist only with the `test-driver` feature, which also turns on
//! `partnerit-mcp/test-driver`; `partnerit-app/scripts/check-release-has-no-test-driver.sh` fails when a default-feature
//! build of a package has that feature or names these commands.
//!
//! - `ui.call {command: "test_tool_call", args: {tool, args, second?}}` runs one tool call through the services' MCP
//!   host, as if an agent of the fixed test conversation [`CONVERSATION`] made it (or of [`SECOND_CONVERSATION`] with
//!   `second: true`; the sessions case of the window self-test needs two conversations): the same checks, the same
//!   audit records; no agent is started. It answers `{text, is_error}`.
//! - `ui.call {command: "test_ssh_state"}` reports what is left of the SSH layer: whether the services run, their SSH
//!   sessions, the `ssh` processes the core started (found by the password socket in their environment) and whether the
//!   socket file exists.
//! - [`isolate_ssh`]: the `ssh` of a test core uses nothing of the account's SSH configuration (no `~/.ssh/config`, a
//!   known-hosts file of its own under the core's data directory, no agent keys, password only, one attempt). A core
//!   built with this feature always isolates it, unless the test that starts it gives its own adjustment.
//! - `serve --test-login-tuning <timers>` ([`LoginTuning`]): the login's timers, so a test sees a revocation within
//!   seconds, lets the offline time run out and sees a login completed too late refused.

use partnerit_identity::ConversationId;
use partnerit_mcp::CliKind;
use partnerit_services::dispatch::Commands;
use partnerit_services::error::ApiError;
use partnerit_ssh::SshSettings;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const COMMAND: &str = "test_tool_call";
pub const SSH_STATE: &str = "test_ssh_state";
/// The serve option of the login's timers ([`LoginTuning`]).
pub const LOGIN_TUNING_FLAG: &str = "--test-login-tuning";
/// The conversation of the test tool calls.
pub const CONVERSATION: &str = "conv-core-test";
/// The second conversation (a different short identifier, so the sessions panel tells them apart).
pub const SECOND_CONVERSATION: &str = "second-core-test";

/// Whether `c` is one of the test conversations (the sessions panel shows them as the self-test's own).
pub fn is_test_conversation(c: &ConversationId) -> bool {
    c.as_str() == CONVERSATION || c.as_str() == SECOND_CONVERSATION
}

pub async fn call(commands: &Commands, raw: &RawValue) -> Result<Box<RawValue>, ApiError> {
    #[derive(Deserialize)]
    struct A {
        tool: String,
        #[serde(default)]
        args: Option<Map<String, Value>>,
        #[serde(default)]
        second: bool,
    }
    let a: A = serde_json::from_str(raw.get()).map_err(|e| ApiError::with("invalid_arguments", json!({ "detail": e.to_string() })))?;
    let running = commands.services.running().ok_or_else(|| ApiError::new("services_stopped"))?;
    let id = if a.second { SECOND_CONVERSATION } else { CONVERSATION };
    let conversation = ConversationId::native(id).map_err(|_| ApiError::new("unknown"))?;
    let (text, is_error) = running.host.call_tool_direct(&conversation, CliKind::Claude, &a.tool, a.args).await;
    Ok(serde_json::value::to_raw_value(&json!({ "text": text, "is_error": is_error })).expect("serialises"))
}

/// `test_ssh_state`: `{running, sessions, ssh_processes, askpass_socket}`.
pub fn ssh_state(commands: &Commands) -> Box<RawValue> {
    let running = commands.services.running();
    let socket = commands.services.last_socket();
    let state = json!({
        "running": running.is_some(),
        "sessions": running.map(|r| r.ssh.list().len()).unwrap_or(0),
        "ssh_processes": socket.as_deref().map(processes_with_socket).unwrap_or(0),
        "askpass_socket": socket.is_some_and(|s| s.exists()),
    });
    serde_json::value::to_raw_value(&state).expect("serialises")
}

/// Processes of this account whose environment names the password socket: the `ssh` the core started.
fn processes_with_socket(socket: &Path) -> usize {
    let needle = format!("PARTNERIT_ASKPASS_SOCK={}", socket.display());
    let Ok(dir) = std::fs::read_dir("/proc") else { return 0 };
    dir.flatten()
        .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
        .filter(|e| std::fs::read(e.path().join("environ")).is_ok_and(|env| env.split(|b| *b == 0).any(|v| v == needle.as_bytes())))
        .count()
}

/// The `ssh` of a test core: `home` is its HOME and holds its known-hosts file.
pub fn isolate_ssh(home: PathBuf) -> Arc<dyn Fn(&mut SshSettings) + Send + Sync> {
    Arc::new(move |s: &mut SshSettings| {
        let _ = std::fs::create_dir_all(&home);
        s.env.clear();
        s.env.insert("HOME".into(), home.to_string_lossy().into_owned());
        s.env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
        s.env.insert("LANG".into(), "C.UTF-8".into());
        s.env.insert("TERM".into(), "xterm-256color".into());
        s.extra_args = [
            "-F",
            "/dev/null",
            "-o",
            &format!("UserKnownHostsFile={}", home.join("known_hosts").display()),
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "StrictHostKeyChecking=ask",
            "-o",
            "IdentityAgent=none",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "NumberOfPasswordPrompts=1",
        ]
        .map(String::from)
        .to_vec();
        s.connect_wait = Duration::from_secs(60);
    })
}

/// The login's timers of a test run, in seconds (`tick=1,renew=3,retry=2,leeway=0,grace=4,timeout=0`); a name left out
/// keeps the product's value. The self-test shortens them so a revocation is seen within seconds (`renew`), the offline
/// time can run out (`grace`) and a login can come too late (`timeout`). The port of the window's former tuning
/// (`selftest_login.rs` before job-4lj.7), now that the login is the core's; unlike it, an unknown name or a bad number is
/// refused rather than ignored, so a typo in a test cannot pass unnoticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LoginTuning {
    /// How often the ticket is looked at (more than zero).
    pub tick: Option<u64>,
    pub renew: Option<i64>,
    pub retry: Option<i64>,
    pub leeway: Option<i64>,
    pub grace: Option<i64>,
    /// The time limit of one login (zero: every completion comes too late).
    pub timeout: Option<u64>,
}

impl LoginTuning {
    pub fn parse(text: &str) -> Result<LoginTuning, String> {
        let mut t = LoginTuning::default();
        for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let bad = || format!("{LOGIN_TUNING_FLAG}: not a name=seconds pair: {part}");
            let (name, value) = part.split_once('=').ok_or_else(bad)?;
            let n = value.trim().parse::<u64>().map_err(|_| bad())?;
            let signed = i64::try_from(n).map_err(|_| bad())?;
            match name.trim() {
                "tick" if n > 0 => t.tick = Some(n),
                "renew" => t.renew = Some(signed),
                "retry" => t.retry = Some(signed),
                "leeway" => t.leeway = Some(signed),
                "grace" => t.grace = Some(signed),
                "timeout" => t.timeout = Some(n),
                _ => return Err(bad()),
            }
        }
        Ok(t)
    }

    /// Sets the timers of the login's configuration (all but `tick`, which is the core's loop).
    pub fn apply(&self, config: &mut partnerit_auth::AuthConfig) {
        if let Some(v) = self.renew {
            config.renew_interval_secs = v;
        }
        if let Some(v) = self.retry {
            config.retry_interval_secs = v;
        }
        if let Some(v) = self.leeway {
            config.leeway_secs = v;
        }
        if let Some(v) = self.grace {
            config.offline_grace_secs = v;
        }
        if let Some(v) = self.timeout {
            config.login_timeout = Duration::from_secs(v);
        }
    }

    /// The login's settings with these timers.
    pub fn adjust(self, settings: &mut crate::login::LoginSettings) {
        if let Some(s) = self.tick {
            settings.tick = Duration::from_secs(s);
        }
        settings.adjust = Some(Arc::new(move |c: &mut partnerit_auth::AuthConfig| self.apply(c)));
    }
}

/// Takes `--test-login-tuning <timers>` out of `args`: the timers' text when given (checked), and the other arguments.
pub fn login_tuning_flag(args: Vec<String>) -> Result<(Option<String>, Vec<String>), String> {
    let mut tuning = None;
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == LOGIN_TUNING_FLAG {
            let v = it.next().ok_or_else(|| format!("{LOGIN_TUNING_FLAG} needs the timers (tick=1,renew=3,…)"))?;
            LoginTuning::parse(&v)?;
            tuning = Some(v);
        } else {
            rest.push(a);
        }
    }
    Ok((tuning, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_login_tuning_flag_is_taken_out_of_the_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let timers = "tick=1,renew=3,retry=2,leeway=0,grace=4,timeout=0";
        assert_eq!(login_tuning_flag(args(&["--server", "x", "--test-login-tuning", timers])).unwrap(), (Some(timers.to_string()), args(&["--server", "x"])));
        assert_eq!(login_tuning_flag(args(&["--server", "x"])).unwrap(), (None, args(&["--server", "x"])));
        assert!(login_tuning_flag(args(&["--test-login-tuning"])).is_err());
        assert!(login_tuning_flag(args(&["--test-login-tuning", "renew=soon"])).is_err());
        assert!(login_tuning_flag(args(&["--test-login-tuning", "renwe=3"])).is_err());
        assert!(login_tuning_flag(args(&["--test-login-tuning", "tick=0"])).is_err());
    }

    #[test]
    fn the_login_tuning_sets_the_timers_it_names_only() {
        let t = LoginTuning::parse("renew=3, grace=4,timeout=0").unwrap();
        let mut c = partnerit_auth::AuthConfig::new("https://server.invalid", "/nonexistent");
        let product = c.clone();
        t.apply(&mut c);
        assert_eq!((c.renew_interval_secs, c.offline_grace_secs, c.login_timeout), (3, 4, Duration::ZERO));
        assert_eq!((c.retry_interval_secs, c.leeway_secs), (product.retry_interval_secs, product.leeway_secs));
    }

    #[test]
    fn both_test_conversations_are_the_test_s_own() {
        assert!(is_test_conversation(&ConversationId::native(CONVERSATION).unwrap()));
        assert!(is_test_conversation(&ConversationId::native(SECOND_CONVERSATION).unwrap()));
        assert!(!is_test_conversation(&ConversationId::native("conv-of-an-agent").unwrap()));
    }
}
