//! Where the core listens for clients: a Unix socket on Linux and macOS (`unix.rs`), a named pipe on Windows
//! (`windows.rs`). Both give the same rule: only the user the core runs as, on this machine, can connect. Each has
//! `bind_private`, a `Listener` whose `accept` gives a client's two halves (`Reader`, `Writer`), and a guard that
//! cleans up when the core exits.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
