//! What this build may do and how it isolates itself. Pure functions, so the rules are unit-tested; the cfg values
//! are read in one place (`current_*`).

pub use partnerit_services::mode::{isolation, private_dir_name, safe_user, Isolation};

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
