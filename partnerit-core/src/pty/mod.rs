//! Pseudo-terminals and the programs in them: start a program on a new terminal, read and write the terminal, change
//! its size, find its foreground process, and signal its process groups.
//!
//! Everything platform-specific of the terminal side is behind this module. `unix.rs` is Linux and macOS (POSIX
//! `posix_openpt`, a new session per program, `killpg`). `windows.rs` is the same items on ConPTY
//! (`CreatePseudoConsole`, a job object in place of process groups and sessions); its module documentation lists
//! where it behaves differently. `winargs.rs` is the text half of starting a Windows program (command line,
//! environment block), compiled everywhere so its tests run on every platform.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg_attr(not(windows), allow(dead_code))]
mod winargs;

use std::time::Duration;

/// After a program has ended, the core takes the output it wrote before that until the terminal has been quiet this
/// long (at most [`DRAIN_LIMIT`] in all). The Windows console host renders its output in frames, so the last of it
/// may come a little later than a Unix terminal's.
#[cfg(unix)]
pub const DRAIN_QUIET: Duration = Duration::from_millis(30);
#[cfg(windows)]
pub const DRAIN_QUIET: Duration = Duration::from_millis(150);
pub const DRAIN_LIMIT: Duration = Duration::from_millis(500);

use serde::Serialize;

/// The process in the foreground of a terminal (`terminal.get`'s `foreground`).
#[derive(Debug, Clone, Serialize)]
pub struct Foreground {
    pub pid: u32,
    pub name: String,
    pub argv: Vec<String>,
    pub cwd: String,
}

/// Signals the core sends when it ends a program, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Hangup,
    Terminate,
    Kill,
}
