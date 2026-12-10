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

#[cfg(test)]
mod tests {
    use super::*;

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
