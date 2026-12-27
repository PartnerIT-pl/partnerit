//! The approval gate: hold a risky command, measure read-only what it would affect, and wait for a
//! person's decision (refusal by default).
//!
//! Port of the measurement and hold parts of the harness's blast-radius mod
//! (`mods/claude/blast-radius/hooks/blast-radius.mjs`, `register` and lines 1066-1897). The
//! classification of commands is in `partnerit-classify`; this crate starts from its
//! [`partnerit_classify::Assessment::Hold`] risks.
//!
//! - [`limits`]: the original's constants;
//! - [`git`]: git without the programs that a repository names;
//! - [`remote`]: the visible one-line form of a POSIX measurement for a remote session and its parser;
//! - [`powershell`]: the PowerShell measurement script and the reader of its output;
//! - [`exec`]: the executor interface and the local executor;
//! - [`measure`]: which measurements a hold gets and running them into a [`report::Report`];
//! - [`report`]: the structured result and its one-line English summary;
//! - [`hold`]: pending approvals, decision, two-phase wait, single use;
//! - [`agent_text`]: what the agent is told in each outcome.
//!
//! # How a measurement stays read-only
//!
//! - Only fixed programs run, built from the arguments of the measured command as data, never from
//!   its code: `bash -c RM_SCRIPT` (`find`, `du`, `compgen -G`), `git status --porcelain`,
//!   `git diff --shortstat`, `git config --get-regexp`, `git clean -n` (of the agent's flags only those that choose the
//!   paths are passed on, before `-n`), `git rev-parse` and `git log`.
//! - The status command of a migration tool is not run: it loads code of the project.
//! - What a measurement cannot find out is reported as not known, never as "nothing".
//! - Git starts no program that the configuration of the repository names ([`git`]), does not refresh the index file, does not
//!   fetch, and runs with `LC_ALL=C`, so its messages are not translated, and with pagers set to `cat` and `stdin` from
//!   `/dev/null`.
//! - A path with a variable or a substitution is not measured; globs are expanded by
//!   `compgen -G`, which runs no command. `find` and `du` do not follow symbolic links.
//! - The only file a remote measurement writes is the runner's own `mktemp` file for standard
//!   error, which it removes at the end.
//! - The PowerShell script is built from extracted argument values only (literals, `$name`,
//!   `$env:NAME`; anything with `$( )`, brackets, blocks or a backtick is not measured). It calls
//!   only `Get-*` cmdlets, `quser` and `Get-CimInstance`, runs inside `& { }` so its variables and
//!   function disappear, does not change the current directory, and restores `$LASTEXITCODE` and
//!   `$Error` afterwards.
//! - A `kubectl` command is measured on its cluster with the person's login (job-yi5c): only dry runs on the server
//!   (`--dry-run=server`) and `get`, whose arguments are built anew from lists; `kube` names the limits. A doubt about which
//!   cluster it would be, or about what it names, ends the measurement and is said.
//! - Nothing runs for the other cluster and cloud commands (`helm`, `aws`, …): their section says what the command line
//!   names, and which context, namespace or profile applies ([`measure::cloud_report`]).
//! - Nothing runs for a PowerShell or `cmd` command of the agent's own shell on Windows either; its section says that it was
//!   not measured.
//! - Every measurement has a time limit and bounded output; a local measurement runs in its own
//!   process group, which is killed at the limit.
//! - The tests check that every generated measurement line and script passes `partnerit-classify`'s
//!   guard without a hold (`Assessment::Pass`).

pub mod agent_text;
pub mod exec;
pub mod format;
pub mod git;
pub mod hold;
mod kube;
pub mod limits;
pub mod measure;
pub mod powershell;
pub mod remote;
pub mod report;

pub use exec::{DesktopState, ExecError, ExecOutput, LocalExecutor, PosixCommand, PosixExecutor, PowerShellExecutor, RemotePosixExecutor, SessionLineRunner};
pub use hold::{ApprovalId, Clock, Decision, Gate, GateEvent, GateEventKind, HoldRequest, ManualClock, Observer, State, Status, SystemClock};
pub use limits::Limits;
pub use measure::{measure_all, Executors, HoldItem};
pub use report::{CloudBasis, CloudCount, CloudSkip, ClusterDoubt, Note, Outcome, Report, Section};
