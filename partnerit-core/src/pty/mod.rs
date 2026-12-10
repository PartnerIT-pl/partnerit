//! Pseudo-terminals and the programs in them: start a program on a new terminal, read and write the terminal, change
//! its size, find its foreground process, and signal its process groups.
//!
//! Everything platform-specific of the terminal side is behind this module. `unix.rs` is Linux and macOS (POSIX
//! `posix_openpt`, a new session per program, `killpg`). A Windows implementation would be a `windows.rs` with the
//! same items on ConPTY (`CreatePseudoConsole`, a job object in place of process groups); it is not written yet.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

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
