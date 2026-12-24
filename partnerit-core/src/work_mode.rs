//! The core's work mode as its window sees and changes it.
//!
//! A core works in the server mode when a server is configured for it (the `server` setting, `src/config.rs`) and in
//! the standalone mode otherwise; the mode is fixed for the life of the process. Each mode has its own data: the
//! services of the standalone mode keep theirs in `<data>/standalone`, those of the server mode in the data directory
//! itself ([`services_data_dir`]); the core's own files (its instance id, `authorized_windows`, the journal of key
//! changes) are in the data directory in both.
//!
//! Two commands of the core itself, by `ui.call` from the window's authenticated link (never from an agent: the
//! services' command table has no such name):
//! - `core_work_mode` answers `{mode, server, source, changeable}`: `mode` is `standalone` or `server`, `server` the
//!   address in force, `source` where it comes from (`command_line`, `environment`, `user_file`, `system_file`,
//!   `system_file_locked`, `default`), and `changeable` whether a window may change it (only what the user's file
//!   decides can be changed: a setting of the command line or the environment, or one the system file locks, is
//!   read-only in the window).
//! - `core_work_mode_set {mode, server?, refresh_token?}` changes it. `mode` is `standalone` (the user's file loses its
//!   `server` and `refresh_token`) or `server`, with `server` the address to write (and `refresh_token`, `key-store` or
//!   `window`, written with it when given: the window's local core keeps its token in the key store); without an
//!   address the file is left as it is (the window has no address yet and starts no core until it has one). When anything changes, the core writes the user's file, records
//!   `work_mode_changed {from, to}` in the audit log of the mode it leaves (when the mode changes), answers
//!   `{changed: true}` and then stops, ending everything it runs; the window starts it again in the new mode. Refused
//!   with `work_mode_locked` (`{source}`) when the setting is not the user file's to change, `work_mode_invalid` for an
//!   unknown mode or an address the core would not talk to (`partnerit_auth::server_address_allowed`: https, or http on
//!   this computer alone), and `settings_not_saved` (`{detail}`) when the file cannot
//!   be written (nothing else has happened then).

use crate::config::Source;
use partnerit_services::error::ApiError;
use partnerit_services::services::Services;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The command that reports the work mode.
pub const STATUS: &str = "core_work_mode";
/// The command that changes it.
pub const SET: &str = "core_work_mode_set";

/// The subdirectory of the data directory that holds the services' data of the standalone mode.
pub const STANDALONE_DIR: &str = "standalone";

/// Where the services of a core keep their data in its mode.
pub fn services_data_dir(data_dir: &Path, standalone: bool) -> PathBuf {
    if standalone {
        data_dir.join(STANDALONE_DIR)
    } else {
        data_dir.to_path_buf()
    }
}

/// The work-mode setting a core was started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkModeConfig {
    /// The user's configuration file of this core, where a change is written (`None`: the account has no home).
    pub user_file: Option<PathBuf>,
    /// The server in force; `None` is the standalone mode.
    pub server: Option<String>,
    pub source: Source,
}

impl WorkModeConfig {
    /// A core configured by its caller alone (the tests): nothing a window could change.
    pub fn fixed(server: Option<String>) -> WorkModeConfig {
        WorkModeConfig { user_file: None, server, source: Source::CommandLine }
    }

    fn mode(&self) -> &'static str {
        if self.server.is_some() {
            "server"
        } else {
            "standalone"
        }
    }

    fn source_name(&self) -> &'static str {
        match self.source {
            Source::CommandLine => "command_line",
            Source::Environment => "environment",
            Source::UserFile => "user_file",
            Source::SystemFile => "system_file",
            Source::SystemFileLocked => "system_file_locked",
            Source::Default => "default",
        }
    }

    /// Whether a window may change the setting to `server` (`None`: standalone): only what the user's file decides. A
    /// server of the system file that is not locked is overridden by the user's file, so it can be replaced by another
    /// server but not removed.
    fn changeable_to(&self, server: Option<&str>) -> bool {
        self.user_file.is_some()
            && match self.source {
                Source::UserFile | Source::Default => true,
                Source::SystemFile => server.is_some(),
                Source::CommandLine | Source::Environment | Source::SystemFileLocked => false,
            }
    }

    pub fn status(&self) -> Value {
        json!({
            "mode": self.mode(),
            "server": self.server,
            "source": self.source_name(),
            "changeable": self.changeable_to(Some("https://any")) || self.changeable_to(None),
        })
    }
}

/// What `core_work_mode_set` asks for.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub mode: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

/// Applies a change: the user's file and the audit record. `Ok(true)` when something changed and the core must stop.
pub fn apply(config: &WorkModeConfig, services: &Services, change: Change) -> Result<bool, ApiError> {
    let invalid = || ApiError::new("work_mode_invalid");
    let new_server: Option<String> = match change.mode.as_str() {
        "standalone" => None,
        "server" => match change.server {
            Some(s) if partnerit_auth::server_address_allowed(&s) => Some(s),
            Some(_) => return Err(invalid()),
            // No address yet: the setting stays; only the mode the person works in changes.
            None => config.server.clone(),
        },
        _ => return Err(invalid()),
    };
    if change.refresh_token.as_deref().is_some_and(|t| t != "key-store" && t != "window") {
        return Err(invalid());
    }
    let (from, to) = (config.mode(), change.mode.as_str());
    let writes = new_server != config.server;
    if from == to && !writes {
        return Ok(false);
    }
    if writes {
        if !config.changeable_to(new_server.as_deref()) {
            return Err(ApiError::with("work_mode_locked", json!({ "source": config.source_name() })));
        }
        let file = config.user_file.as_deref().expect("checked by changeable_to");
        // `refresh_token` needs a server: it goes with the standalone mode.
        let token = match &new_server {
            Some(_) => change.refresh_token.as_deref().map(Some),
            None => Some(None),
        };
        let mut settings = vec![("server", new_server.as_deref())];
        settings.extend(token.map(|t| ("refresh_token", t)));
        write_settings(file, &settings).map_err(|e| ApiError::with("settings_not_saved", json!({ "detail": e.to_string() })))?;
    }
    if from != to {
        // Before the services end: the audit log of the mode being left is still open.
        if let Err(e) = services.record_work_mode_change(from, to) {
            eprintln!("[PartnerIT] the change of the work mode was not recorded in the audit log: {e}");
        }
    }
    Ok(true)
}

/// Sets (`Some`) or removes (`None`) settings in the user's file, keeping its other settings; the file is replaced
/// through a temporary file and a rename (0600, its directory made 0700 when missing). Comments of the file are not
/// kept.
pub fn write_settings(file: &Path, settings: &[(&str, Option<&str>)]) -> std::io::Result<()> {
    let mut table: toml::Table = match std::fs::read_to_string(file) {
        Ok(text) => toml::from_str(&text).map_err(|e| std::io::Error::other(format!("{}: {}", file.display(), e.message())))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => toml::Table::new(),
        Err(e) => return Err(e),
    };
    for (key, value) in settings {
        match value {
            Some(v) => {
                table.insert(key.to_string(), toml::Value::String(v.to_string()));
            }
            None => {
                table.remove(*key);
            }
        }
    }
    let dir = file.parent().ok_or_else(|| std::io::Error::other("the configuration file has no directory"))?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)?;
    let text = toml::to_string(&table).map_err(std::io::Error::other)?;
    let temp = dir.join(format!(".{}.tmp", file.file_name().and_then(|n| n.to_str()).unwrap_or("core.toml")));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut f = options.open(&temp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&temp, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(server: Option<&str>, source: Source, file: Option<&Path>) -> WorkModeConfig {
        WorkModeConfig { user_file: file.map(Path::to_path_buf), server: server.map(str::to_string), source }
    }

    #[test]
    fn the_status_names_the_mode_the_source_and_whether_it_can_change() {
        let f = Path::new("/u/core.toml");
        assert_eq!(config(None, Source::Default, Some(f)).status(), json!({ "mode": "standalone", "server": null, "source": "default", "changeable": true }));
        let locked = config(Some("https://a.example"), Source::SystemFileLocked, Some(f)).status();
        assert_eq!(locked, json!({ "mode": "server", "server": "https://a.example", "source": "system_file_locked", "changeable": false }));
        assert_eq!(config(Some("https://a.example"), Source::CommandLine, Some(f)).status()["changeable"], false);
        assert_eq!(config(None, Source::Default, None).status()["changeable"], false, "no user file, nothing to write");
        let system = config(Some("https://a.example"), Source::SystemFile, Some(f));
        assert!(system.changeable_to(Some("https://b.example")) && !system.changeable_to(None), "an unlocked system server can be replaced, not removed");
    }

    #[test]
    fn writing_the_server_keeps_the_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cfg/core.toml");
        write_settings(&file, &[("server", Some("https://a.example"))]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), "server = \"https://a.example\"");
        std::fs::write(&file, "ssh = false\nserver = \"https://a.example\"\nrefresh_token = \"window\"\n").unwrap();
        write_settings(&file, &[("server", None), ("refresh_token", None)]).unwrap();
        let back: toml::Table = toml::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(back.get("ssh"), Some(&toml::Value::Boolean(false)));
        assert!(!back.contains_key("server") && !back.contains_key("refresh_token"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // What the core's own reader makes of it.
        assert!(crate::config::File::read(&file, false).is_ok());
    }

    #[test]
    fn the_standalone_mode_keeps_its_services_data_apart() {
        assert_eq!(services_data_dir(Path::new("/d"), true), PathBuf::from("/d/standalone"));
        assert_eq!(services_data_dir(Path::new("/d"), false), PathBuf::from("/d"));
    }
}
