//! Limits of the gate, ported from the constants of blast-radius (`blast-radius.mjs:42-59`).

use std::time::Duration;

/// `HOLD_LIMIT_MS`: a hold without a decision is refused after ten minutes.
pub const HOLD_LIMIT: Duration = Duration::from_secs(10 * 60);
/// `LIST_MAX`: how many items (paths, commits, migrations) a section lists.
pub const LIST_MAX: usize = 10;
/// `MEASURE_MAX`: how many fragments of one hold are measured; the rest are shown unmeasured.
pub const MEASURE_MAX: usize = 4;
/// `COUNT_MAX`: how many files a measurement counts at most, so it fits in its time limit.
pub const COUNT_MAX: u64 = 20_000;

/// `REMOTE_DRIVER_TIMEOUT`: the time limit the caller should give the session for one remote
/// measurement line (the original passed it to `tmux.sh run -t`).
pub const REMOTE_LINE_TIMEOUT: Duration = Duration::from_secs(25);
/// `REMOTE_INNER_LIMIT`: the remote runner ends the measurement itself (`timeout 18`) before the
/// line limit, so the session is not left busy.
pub const REMOTE_INNER_LIMIT_SECS: u64 = 18;
/// `RDP_EXEC_TIMEOUT`: the time limit for the PowerShell measurement script in the worker.
pub const POWERSHELL_TIMEOUT: Duration = Duration::from_secs(25);

/// Per-measurement time limits of the original's `execIn` calls (local execution).
pub const RM_TIMEOUT: Duration = Duration::from_millis(20_000);
pub const GIT_TIMEOUT: Duration = Duration::from_millis(15_000);
pub const GIT_SHORT_TIMEOUT: Duration = Duration::from_millis(10_000);
/// One command of the measurement of a `kubectl` command ([`crate::kube`]); below [`REMOTE_INNER_LIMIT_SECS`].
pub const KUBE_TIMEOUT: Duration = Duration::from_secs(12);
/// `resolveDir`: resolving the directory of a local measurement.
pub const RESOLVE_DIR_TIMEOUT: Duration = Duration::from_millis(5_000);

/// The measurement limits as one value, so tests can use small ones instead of creating
/// twenty thousand files. [`Limits::default`] is the original's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub list_max: usize,
    pub count_max: u64,
    pub measure_max: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { list_max: LIST_MAX, count_max: COUNT_MAX, measure_max: MEASURE_MAX }
    }
}
