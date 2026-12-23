//! Command parsing and classification on top of `partnerit-patterns`: what a command line would do.
//!
//! Port of the shell scanner and classifiers of the harness's blast-radius mod
//! (`mods/claude/blast-radius/hooks/blast-radius.mjs:155-1064`):
//! - [`shell`]: the POSIX line scanner (words, separators, heredocs);
//! - `reading`: how bash cuts a line, for everything of the port's own that reads one (substitutions, `${…}`, open quotes);
//! - [`posix`]: risky POSIX commands with their working directory ([`posix::PosixRisk`]);
//! - [`powershell`]: the PowerShell scanner, argument parser and classifier ([`powershell::PsRisk`]);
//! - [`guard`]: the drivers' guard decisions and the approval assessment for remote commands;
//! - [`detect`]: whether a local command line runs one of a set of programs (on Windows too: PowerShell, `cmd` and Git
//!   Bash lines, the port's own);
//! - [`browser`]: whether a local command starts a web browser or browser automation (the port's own, work package 8.5);
//! - [`cloud`]: dangerous `kubectl`, `helm`, `aws` and other cloud commands (the port's own, job-iwj4.2);
//! - `windows_local`: the PowerShell and `cmd` risks of the agent's own shell on Windows (the port's own, job-gbr8);
//! - [`output`]: whether a command line prints the value of a secret, for the redaction of its output (the port's own,
//!   job-cdhm).
//!
//! The measurement code of blast-radius (from line 1066 on) belongs to the gate, not here.

pub mod browser;
pub mod cloud;
pub mod detect;
pub mod guard;
pub mod indirect;
pub mod output;
pub mod posix;
pub mod powershell;
mod reading;
pub mod shell;
mod windows_local;

pub use browser::browser_launch;
pub use cloud::CloudRisk;
pub use detect::{detect_in, detect_programs, detect_with, program_named, windows_program_name, Detection, Dialect, Matcher, Unseen};
pub use output::{secret_output, OutputForm, SecretKind, SecretOutput};
pub use guard::{Assessment, Context, Refusal};
pub use posix::PosixRisk;
pub use powershell::PsRisk;
