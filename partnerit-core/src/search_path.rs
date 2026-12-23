//! The search path of the core and of everything it starts (terminals, agent CLIs, the detection of the CLIs).
//!
//! The `path` setting wins when it is set (a flag, `PARTNERIT_CORE_PATH`, `core.toml`, the system file's lock like any
//! other setting). Otherwise the account's login shell gives it, as an SSH session of the account gets it
//! ([`partnerit_link::login_path`]); when the shell fails or hangs, the fixed bootstrap path of the starter stays and
//! the reason is logged. The core calls [`choose`] once at its start and puts the result into its own `PATH`, which
//! its terminals, its agent launches and the CLI detection all read, so one place decides for every way a core starts
//! (the window, `stdio`, the front's `partnerit-core@.service`).
//!
//! The same run of the shell gives the configuration files of `kubectl`, `aws`, `az` and `gcloud` ([`login_path::CLI_FILES`]). With the `path`
//! setting the shell is not run (it may be the reason for the setting), so the files are then those of the core's own
//! environment, or the tools' defaults. A value that the core's own environment already has wins over the shell's: somebody
//! set it for this core (a unit file's `Environment=`), and a core started on demand has none of them.

use partnerit_link::login_path::{self, LoginEnvironment};
use partnerit_link::start::Account;
use std::ffi::OsString;

/// What the core's programs get and a line saying where it comes from (for the core's log).
pub fn choose(configured: Option<&str>, account: &Account, read_shell: impl FnOnce(&Account) -> Result<LoginEnvironment, String>) -> (LoginEnvironment, String) {
    let only = |path: OsString| LoginEnvironment { path, cli_files: Vec::new() };
    if let Some(path) = configured {
        return (only(path.into()), "the PATH is the `path` setting".into());
    }
    match read_shell(account) {
        Ok(env) => (env, "the PATH is the one of the account's login shell".into()),
        Err(why) => (only(login_path::fallback_path(account)), format!("the PATH of the account's login shell could not be read, the fixed PATH is used: {why}")),
    }
}

/// [`choose`] with the account's login shell, and the result set in this process's environment. Call it before the core
/// starts threads: changing the environment of a running multithreaded process is not safe.
pub fn apply(configured: Option<&str>) -> String {
    let account = match Account::current() {
        Ok(a) => a,
        // Without the account database there is nothing to read: the starter's bootstrap path stays.
        Err(e) => return format!("the account could not be read, the PATH stays as it was started: {e}"),
    };
    let (env, source) = choose(configured, &account, login_path::from_login_shell);
    std::env::set_var("PATH", env.path);
    let (set, kept) = without_own(env.cli_files, |name| std::env::var_os(name));
    for (name, value) in set {
        std::env::set_var(name, value);
    }
    if kept.is_empty() {
        source
    } else {
        format!("{source}; the login shell sets another {}, the value of the core's own environment is used", kept.join(", "))
    }
}

/// The variables of the shell that this core gets, and the names of those whose own value (`own`) differs and stays. An empty
/// value counts as none.
#[allow(clippy::type_complexity)]
fn without_own(shell: Vec<(&'static str, OsString)>, own: impl Fn(&str) -> Option<OsString>) -> (Vec<(&'static str, OsString)>, Vec<&'static str>) {
    let mut kept = Vec::new();
    let set = shell
        .into_iter()
        .filter(|(name, value)| match own(name).filter(|v| !v.is_empty()) {
            None => true,
            Some(mine) => {
                if mine != *value {
                    kept.push(*name);
                }
                false
            }
        })
        .collect();
    (set, kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> Account {
        Account { uid: 1000, name: "tester".into(), home: "/nonexistent".into(), shell: None }
    }

    #[test]
    fn the_setting_wins_and_the_shell_is_not_run() {
        let (env, why) = choose(Some("/set/bin"), &account(), |_| panic!("the shell must not run"));
        assert_eq!(env, LoginEnvironment { path: "/set/bin".into(), cli_files: vec![] });
        assert!(why.contains("`path` setting"), "{why}");
    }

    #[test]
    fn without_the_setting_the_login_shell_gives_the_path() {
        let shell = LoginEnvironment { path: "/shell/bin:/usr/bin".into(), cli_files: vec![("KUBECONFIG", "/home/x/.kube/a".into())] };
        let (env, why) = choose(None, &account(), |_| Ok(shell.clone()));
        assert_eq!(env, shell);
        assert!(why.contains("login shell"), "{why}");
    }

    /// A unit file's `Environment=AZURE_CONFIG_DIR=…` stays when the login profile exports another directory (job-vikv).
    #[test]
    fn a_value_set_for_the_core_itself_wins_over_the_shell() {
        let shell = vec![("KUBECONFIG", "/home/x/.kube/a".into()), ("AWS_CONFIG_FILE", "/home/x/aws".into()), ("AZURE_CONFIG_DIR", "/home/x/az".into()), ("CLOUDSDK_CONFIG", "/home/x/gcloud".into())];
        let own = |name: &str| match name {
            "AZURE_CONFIG_DIR" => Some("/srv/partnerit-az".into()),
            "CLOUDSDK_CONFIG" => Some("/home/x/gcloud".into()),
            "AWS_CONFIG_FILE" => Some("".into()),
            _ => None,
        };
        let (set, kept) = without_own(shell, own);
        assert_eq!(set, [("KUBECONFIG", "/home/x/.kube/a".into()), ("AWS_CONFIG_FILE", "/home/x/aws".into())]);
        assert_eq!(kept, ["AZURE_CONFIG_DIR"], "only a value that differs is said");
    }

    #[test]
    fn a_shell_that_fails_leaves_the_fixed_path_with_the_reason() {
        let (env, why) = choose(None, &account(), |_| Err("it hung".into()));
        assert_eq!(env.path, OsString::from("/usr/local/bin:/usr/bin:/bin"));
        assert!(why.contains("fixed PATH") && why.contains("it hung"), "{why}");
    }
}
