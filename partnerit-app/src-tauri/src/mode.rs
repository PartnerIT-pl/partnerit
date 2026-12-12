//! What this build may do and how it isolates itself. Pure functions, so the rules are unit-tested; the cfg values
//! are read in one place (`current_*`).

/// Where a build keeps its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// The user's real directories: the installed application.
    User,
    /// Every directory under a private directory: development and the self-test.
    Private { selftest: bool },
}

/// A development build (`debug_assertions`) and any build with `dev-no-login` or `ui-selftest` use the private policy,
/// so developing or testing the application never leaves state in the developer's home and never meets the account's
/// core. The `User` policy is only for a release build without test features.
pub fn isolation(debug_assertions: bool, dev_no_login: bool, selftest: bool) -> Isolation {
    if debug_assertions || dev_no_login || selftest {
        Isolation::Private { selftest }
    } else {
        Isolation::User
    }
}

/// Short fixed directory name under the temp directory for the private policy (socket paths are limited to about
/// 100 bytes); fixed, so the files of a kind of run are in one known place. The core names its private directories
/// the same way (`partnerit_services::mode`); the tests of both pin the same names.
pub fn private_dir_name(selftest: bool, user: &str) -> String {
    let safe: String = user.chars().filter(|c| c.is_ascii_alphanumeric()).take(16).collect();
    format!("{}-{}", if selftest { "partnerit-test" } else { "partnerit-dev" }, if safe.is_empty() { "u" } else { &safe })
}

pub fn current_isolation() -> Isolation {
    isolation(cfg!(debug_assertions), cfg!(feature = "dev-no-login"), cfg!(feature = "ui-selftest"))
}

/// The identifier of the single-instance guard (the D-Bus name on Linux; the plugin appends `.SingleInstance`). The
/// installed application has the bundle identifier of `tauri.conf.json`; development and the self-test have identifiers
/// of their own, so a test run never hands over to the owner's open window and a development build never exits on it.
/// Every self-test run has a directory of its own (`PARTNERIT_SELFTEST_DIR`), and its identifier carries a short hash of
/// it: window runs from two checkouts may overlap, and they must not hand over to each other (job-wzb). The suffix
/// keeps to letters, numerals and `_`, which a D-Bus name element allows.
pub fn instance_id(iso: Isolation, identifier: &str, selftest_dir: Option<&str>) -> String {
    match iso {
        Isolation::User => identifier.to_string(),
        Isolation::Private { selftest: false } => format!("{identifier}_dev"),
        Isolation::Private { selftest: true } => format!("{identifier}_selftest_{:08x}", short_hash(selftest_dir.unwrap_or(""))),
    }
}

/// FNV-1a, 32 bits: stable across processes and Rust versions (unlike `DefaultHasher`), and enough to tell runs apart.
fn short_hash(text: &str) -> u32 {
    text.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_release_build_without_test_features_uses_the_user_policy() {
        assert_eq!(isolation(false, false, false), Isolation::User);
        assert_eq!(isolation(true, false, false), Isolation::Private { selftest: false });
        assert_eq!(isolation(false, true, false), Isolation::Private { selftest: false });
        assert_eq!(isolation(false, false, true), Isolation::Private { selftest: true });
    }

    #[test]
    fn private_dir_name_is_short_and_safe() {
        assert_eq!(private_dir_name(false, "asmante"), "partnerit-dev-asmante");
        assert_eq!(private_dir_name(true, "a/b../c"), "partnerit-test-abc");
        assert_eq!(private_dir_name(false, ""), "partnerit-dev-u");
    }

    #[test]
    fn the_instance_guard_of_a_test_run_is_not_the_installed_application() {
        let id = |iso, dir| instance_id(iso, "pl.partnerit.app", dir);
        assert_eq!(id(Isolation::User, Some("/tmp/a")), "pl.partnerit.app");
        assert_eq!(id(Isolation::Private { selftest: false }, Some("/tmp/a")), "pl.partnerit.app_dev");
        let test = Isolation::Private { selftest: true };
        let a = id(test, Some("/tmp/run-a"));
        assert_eq!(a, id(test, Some("/tmp/run-a")), "the same directory gives the same identifier");
        assert_ne!(a, id(test, Some("/tmp/run-b")), "another directory gives another identifier");
        assert_ne!(a, id(Isolation::Private { selftest: false }, Some("/tmp/run-a")));
        assert_ne!(a, "pl.partnerit.app");
        // A D-Bus name element: letters, numerals, `_`, not starting with a numeral.
        let element = a.rsplit('.').next().unwrap();
        assert!(element.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !element.starts_with(|c: char| c.is_ascii_digit()), "{a}");
        assert!(id(test, None).starts_with("pl.partnerit.app_selftest_"), "no directory still gives a valid identifier");
    }
}
