//! The search path of the core and of everything it starts (terminals, agent CLIs, the detection of the CLIs).
//!
//! The `path` setting wins when it is set (a flag, `PARTNERIT_CORE_PATH`, `core.toml`, the system file's lock like any
//! other setting). Otherwise the account's login shell gives it, as an SSH session of the account gets it
//! ([`partnerit_link::login_path`]); when the shell fails or hangs, the fixed bootstrap path of the starter stays and
//! the reason is logged. The core calls [`choose`] once at its start and puts the result into its own `PATH`, which
//! its terminals, its agent launches and the CLI detection all read, so one place decides for every way a core starts
//! (the window, `stdio`, the front's `partnerit-core@.service`).

use partnerit_link::login_path;
use partnerit_link::start::Account;
use std::ffi::OsString;

/// The path the core's programs get and a line saying where it comes from (for the core's log).
pub fn choose(configured: Option<&str>, account: &Account, read_shell: impl FnOnce(&Account) -> Result<OsString, String>) -> (OsString, String) {
    if let Some(path) = configured {
        return (path.into(), "the PATH is the `path` setting".into());
    }
    match read_shell(account) {
        Ok(path) => (path, "the PATH is the one of the account's login shell".into()),
        Err(why) => (login_path::fallback_path(account), format!("the PATH of the account's login shell could not be read, the fixed PATH is used: {why}")),
    }
}

/// [`choose`] with the account's login shell, and the result set as this process's `PATH`. Call it before the core
/// starts threads: changing the environment of a running multithreaded process is not safe.
pub fn apply(configured: Option<&str>) -> String {
    let account = match Account::current() {
        Ok(a) => a,
        // Without the account database there is nothing to read: the starter's bootstrap path stays.
        Err(e) => return format!("the account could not be read, the PATH stays as it was started: {e}"),
    };
    let (path, source) = choose(configured, &account, login_path::from_login_shell);
    std::env::set_var("PATH", path);
    source
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> Account {
        Account { uid: 1000, name: "tester".into(), home: "/nonexistent".into(), shell: None }
    }

    #[test]
    fn the_setting_wins_and_the_shell_is_not_run() {
        let (path, why) = choose(Some("/set/bin"), &account(), |_| panic!("the shell must not run"));
        assert_eq!(path, OsString::from("/set/bin"));
        assert!(why.contains("`path` setting"), "{why}");
    }

    #[test]
    fn without_the_setting_the_login_shell_gives_the_path() {
        let (path, why) = choose(None, &account(), |_| Ok("/shell/bin:/usr/bin".into()));
        assert_eq!(path, OsString::from("/shell/bin:/usr/bin"));
        assert!(why.contains("login shell"), "{why}");
    }

    #[test]
    fn a_shell_that_fails_leaves_the_fixed_path_with_the_reason() {
        let (path, why) = choose(None, &account(), |_| Err("it hung".into()));
        assert_eq!(path, OsString::from("/usr/local/bin:/usr/bin:/bin"));
        assert!(why.contains("fixed PATH") && why.contains("it hung"), "{why}");
    }
}
