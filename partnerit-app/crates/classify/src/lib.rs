//! Command parsing and classification on top of `partnerit-patterns`: what a command line would do.
//!
//! Port of the shell scanner and classifiers of the harness's blast-radius mod
//! (`mods/claude/blast-radius/hooks/blast-radius.mjs:155-1064`):
//! - [`shell`]: the POSIX line scanner (words, separators, heredocs);
//! - [`posix`]: risky POSIX commands with their working directory ([`posix::PosixRisk`]);
//! - [`powershell`]: the PowerShell scanner, argument parser and classifier ([`powershell::PsRisk`]);
//! - [`guard`]: the drivers' guard decisions and the approval assessment for remote commands;
//! - [`detect`]: whether a local command line runs one of a set of programs.
//!
//! The measurement code of blast-radius (from line 1066 on) belongs to the gate, not here.

pub mod detect;
pub mod guard;
pub mod posix;
pub mod powershell;
pub mod shell;

pub use detect::{detect_programs, Detection, Unseen};
pub use guard::{Assessment, Context, Refusal};
pub use posix::PosixRisk;
pub use powershell::PsRisk;
