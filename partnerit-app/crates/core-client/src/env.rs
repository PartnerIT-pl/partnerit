//! The environment the programs of the terminals start with: an allow-list of this process's variables, never the whole
//! environment, because every program a terminal runs inherits it.

use crate::error::Result;
use std::collections::BTreeMap;
use std::path::Path;

/// Variables copied from this process into the environment the programs of the terminals inherit (each terminal adds
/// its own on top). Everything else is dropped.
#[cfg(unix)]
const ALLOWED: &[&str] = &[
    "HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "XDG_RUNTIME_DIR", "XDG_STATE_HOME",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "DBUS_SESSION_BUS_ADDRESS",
];

/// Windows: the variables Windows programs expect from a logon (PowerShell and many others fail without
/// `SystemRoot`). `PSModulePath` is left out on purpose: each PowerShell (5 and 7) builds its own, and one inherited
/// from the other version breaks module loading.
#[cfg(windows)]
const ALLOWED: &[&str] = &[
    "USERPROFILE", "USERNAME", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH",
    "HOME", "PATH", "PATHEXT", "SystemRoot", "SystemDrive", "windir", "ComSpec", "TEMP", "TMP", "APPDATA",
    "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
    "CommonProgramFiles(x86)", "CommonProgramW6432", "ALLUSERSPROFILE", "PUBLIC", "OS", "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "NUMBER_OF_PROCESSORS", "LANG", "LC_ALL", "TERM",
];

/// The environment of the terminals' programs.
#[derive(Debug, Clone)]
pub struct EnvPolicy {
    vars: BTreeMap<String, String>,
}

impl EnvPolicy {
    /// Production: the allow-listed variables of this process, with the user's real `XDG_*` directories.
    pub fn user() -> EnvPolicy {
        let mut vars = BTreeMap::new();
        for k in ALLOWED {
            if let Ok(v) = std::env::var(k) {
                if !v.is_empty() {
                    vars.insert((*k).to_string(), v);
                }
            }
        }
        vars.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        #[cfg(unix)]
        vars.entry("PATH".into()).or_insert_with(|| "/usr/local/bin:/usr/bin:/bin".into());
        EnvPolicy { vars }
    }

    /// Development and tests: every `XDG_*` directory is private under `base` and the user's bus address is left out,
    /// so whatever the programs of the terminals write to those directories stays under `base`.
    #[cfg(unix)]
    pub fn private(base: &Path) -> Result<EnvPolicy> {
        use std::os::unix::fs::PermissionsExt;
        let mut vars = BTreeMap::new();
        for k in ["HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM"] {
            if let Ok(v) = std::env::var(k) {
                vars.insert(k.to_string(), v);
            }
        }
        vars.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        vars.entry("PATH".into()).or_insert_with(|| "/usr/local/bin:/usr/bin:/bin".into());
        // The core takes its search path from the account's login shell unless the `path` setting names one: a test
        // core keeps the path its test gave it, whatever the workstation's profile says.
        let path = vars["PATH"].clone();
        vars.insert("PARTNERIT_CORE_PATH".into(), path);
        for (k, d) in [
            ("XDG_RUNTIME_DIR", "run"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_CACHE_HOME", "cache"),
        ] {
            let p = base.join(d);
            std::fs::create_dir_all(&p)?;
            if k == "XDG_RUNTIME_DIR" {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))?;
            }
            vars.insert(k.to_string(), p.to_string_lossy().into_owned());
        }
        Ok(EnvPolicy { vars })
    }

    /// Windows: the allow-listed variables, with the per-user data directories (`APPDATA`, `LOCALAPPDATA`), the
    /// temporary directory and the `XDG_*` directories (some ported tools read them) private under `base`. The
    /// directories need no mode: `base` is under the user's own temporary directory, which other users cannot enter.
    #[cfg(windows)]
    pub fn private(base: &Path) -> Result<EnvPolicy> {
        let mut vars = BTreeMap::new();
        for k in ALLOWED {
            if let Ok(v) = std::env::var(k) {
                if !v.is_empty() {
                    vars.insert((*k).to_string(), v);
                }
            }
        }
        vars.entry("TERM".into()).or_insert_with(|| "xterm-256color".into());
        for (k, d) in [
            ("APPDATA", "appdata"),
            ("LOCALAPPDATA", "localappdata"),
            ("TEMP", "temp"),
            ("TMP", "temp"),
            ("XDG_RUNTIME_DIR", "run"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_CACHE_HOME", "cache"),
        ] {
            let p = base.join(d);
            std::fs::create_dir_all(&p)?;
            vars.insert(k.to_string(), p.to_string_lossy().into_owned());
        }
        Ok(EnvPolicy { vars })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Every variable of the environment.
    pub fn vars(&self) -> &BTreeMap<String, String> {
        &self.vars
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_is_an_allow_list() {
        std::env::set_var("PARTNERIT_ENV_TEST_VARIABLE", "1");
        let env = EnvPolicy::user();
        assert!(env.vars().keys().all(|k| ALLOWED.contains(&k.as_str())));
        assert!(env.get("PARTNERIT_ENV_TEST_VARIABLE").is_none());
        assert!(env.get("TERM").is_some());
        std::env::remove_var("PARTNERIT_ENV_TEST_VARIABLE");
    }
}
