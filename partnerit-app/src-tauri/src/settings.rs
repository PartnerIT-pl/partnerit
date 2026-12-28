//! The server address and the work mode: validation, the small settings file in the application's configuration
//! directory and the `PARTNERIT_SERVER_URL` and `PARTNERIT_WORK_MODE` overrides. Pure functions where possible, so the rules are
//! unit-tested.
//!
//! Rules: `https`, or `http` only for a loopback host (`localhost`, `127.0.0.0/8`, `::1`), no credentials, no query,
//! no fragment. The stored form has no trailing slash (it is also the expected `iss` of the ticket).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use url::Url;

/// Environment variable that overrides the stored address.
pub const ENV_VAR: &str = "PARTNERIT_SERVER_URL";
/// Environment variable that pins the work mode (`standalone` or `server`); the window cannot change it then.
pub const WORK_MODE_ENV_VAR: &str = "PARTNERIT_WORK_MODE";
const FILE_NAME: &str = "settings.json";

/// Why an address was refused. The code is translated by the page (`errors.<code>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    Empty,
    Invalid,
    /// A scheme other than `http` and `https`.
    UnsupportedScheme,
    /// `http` for a host that is not a loopback address.
    InsecureScheme,
    /// User name, password, query or fragment.
    ExtraParts,
}

impl UrlError {
    pub fn code(self) -> &'static str {
        match self {
            UrlError::Empty => "server_url_empty",
            UrlError::Invalid => "server_url_invalid",
            UrlError::UnsupportedScheme => "server_url_scheme",
            UrlError::InsecureScheme => "server_url_insecure",
            UrlError::ExtraParts => "server_url_extra",
        }
    }
}

/// Checks and normalises a server address.
pub fn validate_server_url(input: &str) -> Result<String, UrlError> {
    let text = input.trim();
    if text.is_empty() {
        return Err(UrlError::Empty);
    }
    let url = Url::parse(text).map_err(|_| UrlError::Invalid)?;
    url.host().ok_or(UrlError::Invalid)?;
    match url.scheme() {
        // The rule the core's login keeps too.
        "https" | "http" if partnerit_auth::server_address_allowed(text) => {}
        "http" => return Err(UrlError::InsecureScheme),
        _ => return Err(UrlError::UnsupportedScheme),
    }
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err(UrlError::ExtraParts);
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// What the settings file holds. Unknown members are ignored.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsFile {
    #[serde(default)]
    pub server_url: Option<String>,
    /// `standalone` or `server`; kept as text, so that a value this version does not know does not lose the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_mode: Option<String>,
    /// The core the person last connected to each registry host through, keyed by the host's id (job-w646.14, design
    /// section 5: a window setting, not the page's storage). Ids only: no address, account or secret.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub connect_cores: BTreeMap<String, String>,
    /// The agent the person last started on each core, keyed by the core's id on the window's list (owner's decision,
    /// 2026-12-16). Only the choice: never a prompt, an argument or a credential.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub agent_choices: BTreeMap<String, AgentChoice>,
    /// `on` or `off`: the operating system's notification that a command waits for approval (`approval_notice`). Kept as
    /// text, like the work mode; absent, or a value this version does not know, is `on`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_notifications: Option<String>,
}

/// A setting that is on or off, as the page sends and reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Switch {
    On,
    Off,
}

impl SettingsFile {
    pub fn approval_notifications(&self) -> Switch {
        match self.approval_notifications.as_deref() {
            Some("off") => Switch::Off,
            _ => Switch::On,
        }
    }

    pub fn set_approval_notifications(&mut self, value: Switch) {
        self.approval_notifications = Some(if value == Switch::On { "on" } else { "off" }.into());
    }
}

/// The CLI and the directory of an agent's start, as the person chose them.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentChoice {
    /// The CLI's identifier (`claude`, `codex`, ...). Kept as text: the page skips one this version does not know.
    #[serde(default)]
    pub cli: String,
    /// As typed, in the core's own notation; empty is the core's shared folder.
    #[serde(default)]
    pub directory: String,
}

/// The longest directory that is remembered (the longest path of the systems a core runs on is of this order).
const MAX_DIRECTORY_LEN: usize = 4096;

/// Remembers the agent last started on `core_id`. Returns whether the file changed; `Err` for a value the page never
/// sends (an id that is not plain, a directory with control characters).
pub fn remember_agent_choice(file: &mut SettingsFile, core_id: &str, choice: AgentChoice) -> Result<bool, ()> {
    if !is_plain_id(core_id) || !is_plain_id(&choice.cli) || choice.directory.len() > MAX_DIRECTORY_LEN || choice.directory.chars().any(char::is_control) {
        return Err(());
    }
    if file.agent_choices.get(core_id) == Some(&choice) {
        return Ok(false);
    }
    file.agent_choices.insert(core_id.to_string(), choice);
    Ok(true)
}

/// The most hosts the window remembers a core for; past it the keys that sort first go, so the file stays small.
pub const MAX_CONNECT_CORES: usize = 1000;
const MAX_ID_LEN: usize = 128;

/// An id the page sends (a host's or a core's): not empty, bounded, printable, no spaces.
fn is_plain_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_LEN && id.chars().all(|c| c.is_ascii_graphic())
}

/// Remembers that `host_id` was last reached through `core_id`. Returns whether the file changed; `Err` for an id that
/// is not a plain id (the page never sends one).
pub fn remember_connect_core(file: &mut SettingsFile, host_id: &str, core_id: &str) -> Result<bool, ()> {
    if !is_plain_id(host_id) || !is_plain_id(core_id) {
        return Err(());
    }
    if file.connect_cores.get(host_id).is_some_and(|c| c == core_id) {
        return Ok(false);
    }
    file.connect_cores.insert(host_id.to_string(), core_id.to_string());
    while file.connect_cores.len() > MAX_CONNECT_CORES {
        let Some(first) = file.connect_cores.keys().next().cloned() else { break };
        if first == host_id {
            break;
        }
        file.connect_cores.remove(&first);
    }
    Ok(true)
}

pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join(FILE_NAME)
}

/// A missing or unreadable file is an empty one: the user then types the address again.
pub fn load(config_dir: &Path) -> SettingsFile {
    std::fs::read_to_string(settings_path(config_dir)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Writes the file through a temporary file and a rename, so a crash never leaves half a file.
pub fn save(config_dir: &Path, settings: &SettingsFile) -> std::io::Result<()> {
    std::fs::create_dir_all(config_dir)?;
    let target = settings_path(config_dir);
    let temp = config_dir.join(format!("{FILE_NAME}.tmp"));
    std::fs::write(&temp, serde_json::to_vec_pretty(settings).map_err(std::io::Error::other)?)?;
    std::fs::rename(&temp, &target)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// `PARTNERIT_SERVER_URL` or `PARTNERIT_WORK_MODE`: read-only in the window.
    Environment,
    File,
    /// The local core's configuration binds it (its system file locks it, or its command line sets it): read-only.
    Core,
    None,
}

/// The address in force and where it came from; `url` is the error code when the value is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub url: Result<String, UrlError>,
    pub source: Source,
}

/// The environment wins over the file; an empty variable counts as unset.
pub fn resolve(env: Option<&str>, file: &SettingsFile) -> Resolved {
    if let Some(value) = env.map(str::trim).filter(|v| !v.is_empty()) {
        return Resolved { url: validate_server_url(value), source: Source::Environment };
    }
    match file.server_url.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        Some(value) => Resolved { url: validate_server_url(value), source: Source::File },
        None => Resolved { url: Err(UrlError::Empty), source: Source::None },
    }
}

/// How the application works. (`mode.rs` has its own "mode", the isolation policy: a different thing.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkMode {
    /// No login, no server, no synchronisation; everything is recorded in the standalone data directory.
    Standalone,
    /// The login against the server, the synchronisation and the registry of the organisation.
    Server,
}

impl WorkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkMode::Standalone => "standalone",
            WorkMode::Server => "server",
        }
    }

    /// `standalone` or `server`, in any letter case, surrounding space ignored.
    pub fn parse(text: &str) -> Option<WorkMode> {
        let text = text.trim();
        [WorkMode::Standalone, WorkMode::Server].into_iter().find(|m| m.as_str().eq_ignore_ascii_case(text))
    }
}

/// The work mode in force and where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedWorkMode {
    /// `None`: not chosen yet.
    pub mode: Option<WorkMode>,
    pub source: Source,
    /// The code of the problem with `PARTNERIT_WORK_MODE` (`errors.<code>`), when it holds a value that is not a mode.
    pub error: Option<&'static str>,
}

/// The environment wins over the file. An empty variable counts as unset; a value that is not a mode also counts as
/// unset (the file then decides), and `error` says so. A value in the file that is not a mode means "not chosen yet".
pub fn resolve_work_mode(env: Option<&str>, file: &SettingsFile) -> ResolvedWorkMode {
    let mut error = None;
    if let Some(value) = env.map(str::trim).filter(|v| !v.is_empty()) {
        match WorkMode::parse(value) {
            Some(mode) => return ResolvedWorkMode { mode: Some(mode), source: Source::Environment, error: None },
            None => error = Some("work_mode_env_invalid"),
        }
    }
    match file.work_mode.as_deref().and_then(WorkMode::parse) {
        Some(mode) => ResolvedWorkMode { mode: Some(mode), source: Source::File, error },
        None => ResolvedWorkMode { mode: None, source: Source::None, error },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_mode(text: &str) -> SettingsFile {
        SettingsFile { work_mode: Some(text.into()), ..Default::default() }
    }

    #[test]
    fn a_mode_is_parsed_from_its_name_only() {
        assert_eq!(WorkMode::parse("standalone"), Some(WorkMode::Standalone));
        assert_eq!(WorkMode::parse(" Server "), Some(WorkMode::Server));
        for bad in ["", "multi", "standalone2", "stand alone"] {
            assert_eq!(WorkMode::parse(bad), None, "{bad}");
        }
        assert_eq!(serde_json::to_string(&WorkMode::Standalone).unwrap(), "\"standalone\"");
    }

    #[test]
    fn nothing_stored_means_not_chosen_yet_also_with_an_address() {
        let r = resolve_work_mode(None, &SettingsFile::default());
        assert_eq!((r.mode, r.source, r.error), (None, Source::None, None));
        let old = SettingsFile { server_url: Some("https://file.example.org".into()), ..Default::default() };
        assert_eq!(resolve_work_mode(None, &old).mode, None, "an installation with an address but no mode has not chosen");
    }

    #[test]
    fn the_work_mode_environment_overrides_the_file() {
        let r = resolve_work_mode(Some("standalone"), &with_mode("server"));
        assert_eq!((r.mode, r.source, r.error), (Some(WorkMode::Standalone), Source::Environment, None));
        let r = resolve_work_mode(None, &with_mode("server"));
        assert_eq!((r.mode, r.source), (Some(WorkMode::Server), Source::File));
        let r = resolve_work_mode(Some("  "), &with_mode("standalone"));
        assert_eq!((r.mode, r.source, r.error), (Some(WorkMode::Standalone), Source::File, None), "an empty variable counts as unset");
    }

    #[test]
    fn an_invalid_work_mode_environment_counts_as_unset_and_is_reported() {
        let r = resolve_work_mode(Some("multi"), &with_mode("server"));
        assert_eq!((r.mode, r.source, r.error), (Some(WorkMode::Server), Source::File, Some("work_mode_env_invalid")));
        let r = resolve_work_mode(Some("multi"), &SettingsFile::default());
        assert_eq!((r.mode, r.source, r.error), (None, Source::None, Some("work_mode_env_invalid")));
    }

    #[test]
    fn an_unknown_value_in_the_file_means_not_chosen_and_keeps_the_address() {
        let r = resolve_work_mode(None, &with_mode("cloud"));
        assert_eq!((r.mode, r.source, r.error), (None, Source::None, None));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(settings_path(dir.path()), r#"{"server_url":"https://a.example","work_mode":"cloud"}"#).unwrap();
        assert_eq!(load(dir.path()).server_url.as_deref(), Some("https://a.example"));
    }

    #[test]
    fn the_notifications_are_on_until_they_are_switched_off_and_the_choice_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = SettingsFile { server_url: Some("https://a.example".into()), ..Default::default() };
        assert_eq!(file.approval_notifications(), Switch::On);
        for value in [Switch::Off, Switch::On] {
            file.set_approval_notifications(value);
            save(dir.path(), &file).unwrap();
            assert_eq!(load(dir.path()), file);
            assert_eq!(load(dir.path()).approval_notifications(), value);
        }
        file.approval_notifications = Some("loud".into());
        assert_eq!(file.approval_notifications(), Switch::On);
        assert_eq!(serde_json::to_string(&[Switch::On, Switch::Off]).unwrap(), r#"["on","off"]"#);
        assert!(serde_json::from_str::<Switch>("\"loud\"").is_err());
    }

    #[test]
    fn the_last_core_of_a_host_is_kept_in_the_file_next_to_the_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = SettingsFile { server_url: Some("https://a.example".into()), ..Default::default() };
        assert_eq!(remember_connect_core(&mut file, "host-1", "core-a"), Ok(true));
        assert_eq!(remember_connect_core(&mut file, "host-1", "core-a"), Ok(false), "the same choice changes nothing");
        assert_eq!(remember_connect_core(&mut file, "host-1", "core-b"), Ok(true));
        assert_eq!(remember_connect_core(&mut file, "host-2", "core-a"), Ok(true));
        save(dir.path(), &file).unwrap();
        let back = load(dir.path());
        assert_eq!(back.connect_cores.get("host-1").map(String::as_str), Some("core-b"));
        assert_eq!(back.connect_cores.len(), 2);
        assert_eq!(back.server_url.as_deref(), Some("https://a.example"));
        save(dir.path(), &SettingsFile::default()).unwrap();
        assert!(!std::fs::read_to_string(settings_path(dir.path())).unwrap().contains("connect_cores"), "an empty map is not written");
    }

    #[test]
    fn only_plain_ids_are_remembered_and_the_map_stays_bounded() {
        let mut file = SettingsFile::default();
        for (h, c) in [("", "core"), ("host", ""), ("a b", "core"), ("host", "co\nre"), (&"h".repeat(129), "core")] {
            assert_eq!(remember_connect_core(&mut file, h, c), Err(()), "{h:?} {c:?}");
        }
        assert!(file.connect_cores.is_empty());
        for i in 0..MAX_CONNECT_CORES + 5 {
            remember_connect_core(&mut file, &format!("host-{i:05}"), "core").unwrap();
        }
        assert_eq!(file.connect_cores.len(), MAX_CONNECT_CORES);
        assert!(file.connect_cores.contains_key(&format!("host-{:05}", MAX_CONNECT_CORES + 4)), "the newest id stays");
    }

    #[test]
    fn the_last_agent_of_each_core_is_kept_and_only_the_choice() {
        let dir = tempfile::tempdir().unwrap();
        let choice = |cli: &str, directory: &str| AgentChoice { cli: cli.into(), directory: directory.into() };
        let mut file = SettingsFile::default();
        assert_eq!(remember_agent_choice(&mut file, "local", choice("claude", "~/projects/demo")), Ok(true));
        assert_eq!(remember_agent_choice(&mut file, "local", choice("claude", "~/projects/demo")), Ok(false), "the same choice changes nothing");
        assert_eq!(remember_agent_choice(&mut file, "core-b", choice("codex", "C:\\work dir")), Ok(true));
        assert_eq!(remember_agent_choice(&mut file, "core-c", choice("pi", "")), Ok(true), "the shared folder is a choice");
        for (core, c) in [("", choice("claude", "")), ("local", choice("", "")), ("local", choice("claude --resume x", "")), ("local", choice("claude", "/a\nb")), ("local", choice("claude", &"d".repeat(MAX_DIRECTORY_LEN + 1)))] {
            assert_eq!(remember_agent_choice(&mut file, core, c), Err(()));
        }
        save(dir.path(), &file).unwrap();
        assert_eq!(load(dir.path()), file);
        // A file of an older version has none, and half an entry loses nothing else.
        std::fs::write(settings_path(dir.path()), r#"{"server_url":"https://a.example","agent_choices":{"local":{"cli":"claude"}}}"#).unwrap();
        let back = load(dir.path());
        assert_eq!((back.server_url.as_deref(), &back.agent_choices["local"]), (Some("https://a.example"), &choice("claude", "")));
    }

    #[test]
    fn the_work_mode_and_the_address_survive_together_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let saved = SettingsFile { server_url: Some("https://a.example".into()), work_mode: Some("server".into()), ..Default::default() };
        save(dir.path(), &saved).unwrap();
        assert_eq!(load(dir.path()), saved);
        save(dir.path(), &SettingsFile::default()).unwrap();
        assert!(!std::fs::read_to_string(settings_path(dir.path())).unwrap().contains("work_mode"));
    }

    #[test]
    fn https_is_accepted_and_normalised() {
        assert_eq!(validate_server_url(" https://login.example.org/ ").unwrap(), "https://login.example.org");
        assert_eq!(validate_server_url("https://login.example.org:8443/hp").unwrap(), "https://login.example.org:8443/hp");
    }

    #[test]
    fn http_is_accepted_only_for_loopback_hosts() {
        for ok in ["http://127.0.0.1:3000", "http://localhost:3000/", "http://LOCALHOST", "http://[::1]:3000", "http://127.1.2.3"] {
            assert!(validate_server_url(ok).is_ok(), "{ok}");
        }
        for bad in ["http://example.org", "http://192.168.1.5:3000", "http://10.0.0.1", "http://localhost.example.org"] {
            assert_eq!(validate_server_url(bad), Err(UrlError::InsecureScheme), "{bad}");
        }
    }

    #[test]
    fn other_input_is_refused_with_a_reason() {
        assert_eq!(validate_server_url(""), Err(UrlError::Empty));
        assert_eq!(validate_server_url("   "), Err(UrlError::Empty));
        assert_eq!(validate_server_url("not a url"), Err(UrlError::Invalid));
        assert_eq!(validate_server_url("login.example.org"), Err(UrlError::Invalid));
        assert_eq!(validate_server_url("ftp://login.example.org"), Err(UrlError::UnsupportedScheme));
        assert_eq!(validate_server_url("https://user:pw@login.example.org"), Err(UrlError::ExtraParts));
        assert_eq!(validate_server_url("https://login.example.org/?a=1"), Err(UrlError::ExtraParts));
        assert_eq!(validate_server_url("https://login.example.org/#x"), Err(UrlError::ExtraParts));
    }

    #[test]
    fn error_codes_are_distinct() {
        let all = [UrlError::Empty, UrlError::Invalid, UrlError::UnsupportedScheme, UrlError::InsecureScheme, UrlError::ExtraParts];
        let mut codes: Vec<_> = all.iter().map(|e| e.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
    }

    #[test]
    fn the_file_round_trips_and_a_missing_or_broken_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        assert_eq!(load(&config), SettingsFile::default());
        let saved = SettingsFile { server_url: Some("https://login.example.org".into()), ..Default::default() };
        save(&config, &saved).unwrap();
        assert_eq!(load(&config), saved);
        assert!(!config.join("settings.json.tmp").exists());
        std::fs::write(settings_path(&config), "{ not json").unwrap();
        assert_eq!(load(&config), SettingsFile::default());
        std::fs::write(settings_path(&config), r#"{"server_url":"https://a.example","future":1}"#).unwrap();
        assert_eq!(load(&config).server_url.as_deref(), Some("https://a.example"));
    }

    #[test]
    fn the_environment_overrides_the_file() {
        let file = SettingsFile { server_url: Some("https://file.example.org".into()), ..Default::default() };
        let r = resolve(Some("https://env.example.org/"), &file);
        assert_eq!((r.url, r.source), (Ok("https://env.example.org".to_string()), Source::Environment));
        let r = resolve(None, &file);
        assert_eq!((r.url, r.source), (Ok("https://file.example.org".to_string()), Source::File));
        let r = resolve(Some("  "), &file);
        assert_eq!(r.source, Source::File, "an empty variable counts as unset");
        let r = resolve(None, &SettingsFile::default());
        assert_eq!((r.url, r.source), (Err(UrlError::Empty), Source::None));
    }

    #[test]
    fn a_bad_environment_value_does_not_fall_back_to_the_file() {
        let file = SettingsFile { server_url: Some("https://file.example.org".into()), ..Default::default() };
        let r = resolve(Some("http://example.org"), &file);
        assert_eq!((r.url, r.source), (Err(UrlError::InsecureScheme), Source::Environment));
    }
}
