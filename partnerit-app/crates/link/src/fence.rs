//! The fence of a test build (feature `test-fence`, job-52v5): no test reaches the person's own core.
//!
//! On 2026-12-27 a unit test linked to the installed core of the workstation it ran on and paired its key with it: the
//! search for a core ([`crate::process`]) looks in the system's fixed places, and the account's core is found from the
//! account database, so a test's `HOME`, `PATH` and directories did not keep it out. In a build with this feature:
//!
//! - the account ([`crate::start::Account`]) has its home (and on Windows its application data) and its runtime
//!   directory under [`root`], so the account's core, its lock, its socket, its data and its configuration are the
//!   test's;
//! - the lines that look for a core refuse every core outside `$PARTNERIT_TEST_ROOT` of their shell, wherever they
//!   found it, and look for the fixed places under it too. A shell without the variable finds no core. Inside a
//!   container (Docker or Podman) nothing is refused: the cores there are not the workstation's.
//!
//! Only the dev-dependencies of the crates with tests turn the feature on, so no released program contains it or reads
//! the variable (`scripts/check-release-has-no-test-driver.sh` checks both).

use std::path::PathBuf;

/// The variable that names the directory all cores and accounts of a test are in.
pub const ROOT: &str = "PARTNERIT_TEST_ROOT";

/// The test's directory: [`ROOT`] when it is an absolute path, else one of this process alone, which nobody has made.
pub fn root() -> PathBuf {
    let named = std::env::var_os(ROOT).map(PathBuf::from).filter(|p| p.is_absolute());
    named.unwrap_or_else(|| std::env::temp_dir().join(format!("partnerit-test-{}", std::process::id())))
}

/// `search` (the released lines) with the fence. Panics when the lines changed so that the fence no longer fits: a
/// test build must not search without it.
pub(crate) fn fenced(search: &str) -> String {
    const PLACES: &str = " /usr/local/bin/partnerit-core /usr/bin/partnerit-core;";
    const TAKES: &str = "if [ -n \"$p\" ] && [ -x \"$p\" ]; then";
    for part in [PLACES, TAKES] {
        assert_eq!(search.matches(part).count(), 1, "the fence does not fit the search for the core: {part}");
    }
    let guard = format!("w() {{ if [ -e /.dockerenv ] || [ -e /run/.containerenv ]; then return 0; fi; case $1 in \"${{{ROOT}:-/nonexistent}}\"/*) return 0;; esac; return 1; }}; ");
    let places = format!(" \"${{{ROOT}:-/nonexistent}}/usr/local/bin/partnerit-core\" \"${{{ROOT}:-/nonexistent}}/usr/bin/partnerit-core\"{PLACES}");
    guard + &search.replace(PLACES, &places).replace(TAKES, "if [ -n \"$p\" ] && [ -x \"$p\" ] && w \"$p\"; then")
}
