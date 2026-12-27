//! Where a core keeps its lock, its runtime files and its data.
//!
//! The account's core (`partnerit-core serve` without directories) uses fixed places derived from the account, never
//! from variables:
//! - the lock: `~/.local/state/partnerit-core/core.lock` (`partnerit_link::start`), the home from the account database;
//! - the state directory (the socket, the pairing code file, the services' runtime files, the session record):
//!   `/run/user/<uid>/partnerit-core` when `/run/user/<uid>` exists as the account's private directory at the core's
//!   start, else `~/.local/state/partnerit-core/runtime`; never `/tmp`;
//! - the data directory: `~/.local/share/partnerit-core`.
//!
//! On Windows the places are under the account's local application data, as the system names it:
//! - the lock: `%LOCALAPPDATA%\PartnerIT\core\core.lock`;
//! - the state directory: `%LOCALAPPDATA%\PartnerIT\core\runtime` (the core's named pipe is no file, so it is not
//!   there; the lock names it);
//! - the data directory: `%LOCALAPPDATA%\PartnerIT\core`.
//!
//! A core of the tests or of a development build names its state and data directories (`--state-dir`, `--data-dir`);
//! its lock is then in the state directory, so it never meets the account's core.

use partnerit_link::start::Account;
#[cfg(unix)]
use partnerit_link::start::Holder;
use std::io;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    pub lock_dir: PathBuf,
    pub state_dir: PathBuf,
    pub data_dir: PathBuf,
    /// The same places as an accepting side names them.
    pub link: partnerit_link::Places,
}

impl Places {
    /// The account's core.
    pub fn account() -> io::Result<Places> {
        Places::account_with_data(None)
    }

    /// The account's core, with the data directory the configuration names (`data` in `core.toml`, `PARTNERIT_CORE_DATA`)
    /// in place of the fixed one.
    #[cfg(unix)]
    pub fn account_with_data(data_dir: Option<&std::path::Path>) -> io::Result<Places> {
        let account = Account::current()?;
        let lock_dir = account.lock_dir();
        let state_dir = match account.runtime_dir() {
            Some(run) => run.join("partnerit-core"),
            None => lock_dir.join(partnerit_link::start::RUNTIME_DIR),
        };
        Ok(Places { state_dir, data_dir: data_dir.map(PathBuf::from).unwrap_or_else(|| account.home.join(".local/share/partnerit-core")), lock_dir, link: partnerit_link::Places::Account })
    }

    /// Windows (see the module): the state directory is fixed, since a window finds the pairing code file there
    /// without asking the core (`partnerit_link::Attached::pairing_dir`).
    #[cfg(windows)]
    pub fn account_with_data(data_dir: Option<&std::path::Path>) -> io::Result<Places> {
        let lock_dir = Account::current()?.lock_dir();
        Ok(Places {
            state_dir: lock_dir.join(partnerit_link::start::RUNTIME_DIR),
            data_dir: data_dir.map(PathBuf::from).unwrap_or_else(|| lock_dir.clone()),
            lock_dir,
            link: partnerit_link::Places::Account,
        })
    }

    /// A core with explicit directories (tests, development builds).
    pub fn dirs(state_dir: PathBuf, data_dir: PathBuf) -> Places {
        let link = partnerit_link::Places::Dirs { state_dir: state_dir.clone(), data_dir: data_dir.clone() };
        Places { lock_dir: state_dir.clone(), state_dir, data_dir, link }
    }

    /// From the command line and the configuration: `--state-dir` (a test or development core) needs a data directory
    /// too; without it the places are the account's, with the data directory the configuration names, if any.
    pub fn resolve(state_dir: Option<PathBuf>, data_dir: Option<&std::path::Path>) -> Result<Places, String> {
        if matches!(&state_dir, Some(p) if !p.is_absolute()) {
            return Err("--state-dir must be an absolute path".into());
        }
        match (state_dir, data_dir) {
            (Some(s), Some(d)) => Ok(Places::dirs(s, d.to_path_buf())),
            (None, d) => Places::account_with_data(d).map_err(|e| format!("the account's places could not be found: {e}")),
            (Some(_), None) => Err("--state-dir needs a data directory too (--data-dir); see --help".into()),
        }
    }

    /// The account's state directory as the running core uses it (the directory of the socket its lock names), or,
    /// with no core running, the one the next core will use.
    #[cfg(unix)]
    pub fn account_state_dir() -> io::Result<PathBuf> {
        let places = Places::account()?;
        if let Holder::Ready { socket, .. } = partnerit_link::start::probe(&places.lock_dir)? {
            if let Some(dir) = socket.parent() {
                return Ok(dir.to_path_buf());
            }
        }
        Ok(places.state_dir)
    }

    /// Windows: the fixed state directory.
    #[cfg(windows)]
    pub fn account_state_dir() -> io::Result<PathBuf> {
        Ok(Places::account()?.state_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_accounts_places_come_from_the_account() {
        let p = Places::account().unwrap();
        let home = Account::current().unwrap().home;
        assert_eq!(p.lock_dir, home.join(".local/state/partnerit-core"));
        assert_eq!(p.data_dir, home.join(".local/share/partnerit-core"));
        // The account of a test build is in the test's directory (job-52v5), where nobody made a runtime directory.
        assert!(home.starts_with(partnerit_link::fence::root()), "{home:?}");
        assert_eq!(p.state_dir, home.join(".local/state/partnerit-core/runtime"));
    }

    #[cfg(windows)]
    #[test]
    fn the_accounts_places_are_under_its_local_application_data() {
        let p = Places::account().unwrap();
        let local = Account::current().unwrap().local_app_data;
        assert_eq!(p.lock_dir, local.join(r"PartnerIT\core"));
        assert_eq!(p.data_dir, p.lock_dir);
        assert_eq!(p.state_dir, p.lock_dir.join("runtime"));
    }

    // The paths are absolute on Unix only; Windows needs a drive.
    #[cfg(unix)]
    #[test]
    fn explicit_directories_keep_the_lock_in_the_state_directory() {
        let p = Places::resolve(Some("/s".into()), Some("/d".as_ref())).unwrap();
        assert_eq!((p.lock_dir.as_path(), p.state_dir.as_path(), p.data_dir.as_path()), ("/s".as_ref(), "/s".as_ref(), "/d".as_ref()));
        assert!(Places::resolve(Some("/s".into()), None).is_err());
        assert!(Places::resolve(Some("s".into()), Some("/d".as_ref())).is_err());
    }

    #[test]
    fn the_configured_data_directory_replaces_the_fixed_one_for_the_accounts_core() {
        let p = Places::resolve(None, Some("/configured".as_ref())).unwrap();
        assert_eq!(p.data_dir, PathBuf::from("/configured"));
        assert_eq!(p.link, partnerit_link::Places::Account);
        assert_eq!(p.lock_dir, Places::account().unwrap().lock_dir);
    }
}
