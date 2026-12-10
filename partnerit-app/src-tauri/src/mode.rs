//! What this build may do and how it isolates itself. Pure functions, so the rules are unit-tested; the cfg values
//! are read in one place (`current_*`).

/// How the bundled core and the programs of its terminals are isolated.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Isolation {
    /// The user's real runtime directory and `XDG_*` directories: the installed application.
    User,
    /// Every `XDG_*` directory and the runtime directory under a private directory: development and the self-test.
    Private { selftest: bool },
}

/// A development build (`debug_assertions`) and any build with `dev-no-login` or `ui-selftest` use the private policy,
/// so developing or testing the application never leaves state of the terminals' programs in the developer's home.
/// The `user()` policy is only for a release build without test features. (The release build that carries
/// `ui-selftest` therefore does not exercise the `user()` path; that is deliberate: the self-test must not touch the
/// owner's directories.)
pub fn isolation(debug_assertions: bool, dev_no_login: bool, selftest: bool) -> Isolation {
    if debug_assertions || dev_no_login || selftest {
        Isolation::Private { selftest }
    } else {
        Isolation::User
    }
}

pub fn current_isolation() -> Isolation {
    isolation(cfg!(debug_assertions), cfg!(feature = "dev-no-login"), cfg!(feature = "ui-selftest"))
}

/// Short fixed directory name under the temp directory for the private policy (socket paths are limited to about
/// 100 bytes); fixed, so the files of a kind of run are in one known place.
pub fn private_dir_name(selftest: bool, user: &str) -> String {
    format!("{}-{}", if selftest { "partnerit-test" } else { "partnerit-dev" }, safe_user(user))
}

/// The user name reduced to at most 16 ASCII letters and digits (`u` when nothing is left), for directory names.
pub fn safe_user(user: &str) -> String {
    let safe: String = user.chars().filter(|c| c.is_ascii_alphanumeric()).take(16).collect();
    if safe.is_empty() {
        "u".into()
    } else {
        safe
    }
}

/// The identifier of the single-instance guard (the D-Bus name on Linux; the plugin appends `.SingleInstance`). The
/// installed application has the bundle identifier of `tauri.conf.json`; development and the self-test have identifiers
/// of their own, so a test run never hands over to the owner's open window and a development build never exits on it.
pub fn instance_id(iso: Isolation, identifier: &str) -> String {
    match iso {
        Isolation::User => identifier.to_string(),
        Isolation::Private { selftest: false } => format!("{identifier}_dev"),
        Isolation::Private { selftest: true } => format!("{identifier}_selftest"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_instance_guard_of_a_test_run_is_not_the_installed_application() {
        assert_eq!(instance_id(Isolation::User, "pl.partnerit.app"), "pl.partnerit.app");
        assert_eq!(instance_id(Isolation::Private { selftest: false }, "pl.partnerit.app"), "pl.partnerit.app_dev");
        assert_eq!(instance_id(Isolation::Private { selftest: true }, "pl.partnerit.app"), "pl.partnerit.app_selftest");
    }

    #[test]
    fn only_a_release_build_without_test_features_uses_the_user_policy() {
        assert_eq!(isolation(false, false, false), Isolation::User);
        assert_eq!(isolation(true, false, false), Isolation::Private { selftest: false });
        assert_eq!(isolation(false, true, false), Isolation::Private { selftest: false });
        assert_eq!(isolation(false, true, true), Isolation::Private { selftest: true });
        assert_eq!(isolation(false, false, true), Isolation::Private { selftest: true }, "the self-test has its own policy without dev-no-login");
    }

    #[test]
    fn private_dir_name_is_short_and_safe() {
        assert_eq!(private_dir_name(false, "asmante"), "partnerit-dev-asmante");
        assert_eq!(private_dir_name(true, "a/b../c"), "partnerit-test-abc");
        assert_eq!(private_dir_name(false, ""), "partnerit-dev-u");
    }
}
