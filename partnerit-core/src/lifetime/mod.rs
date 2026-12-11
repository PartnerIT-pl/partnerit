//! How the core learns that its parent is gone.
//!
//! The parent starts the core with a pipe as standard input and keeps the pipe's write end open for as long as it
//! lives; it never writes to it. When the parent ends for any reason, SIGKILL and crashes included, the operating
//! system closes that end, and reading standard input returns end-of-file: the core then ends every program it
//! started and exits. Nothing has to run in the parent for this, and no platform service (systemd, launchd) is
//! involved. The write end must not be inherited by other children of the parent (Rust's standard library opens
//! pipes close-on-exec, so it is not), or the core lives as long as they do.
//!
//! `unix.rs` is Linux and macOS. `windows.rs` is the same contract on an inherited anonymous pipe as standard input:
//! `ReadFile` fails with `ERROR_BROKEN_PIPE` once the writer's process has ended.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
