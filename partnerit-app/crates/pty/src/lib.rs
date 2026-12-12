//! partnerit-pty: holds pseudo-terminals for the PartnerIT application. See `partnerit-core/PROTOCOL.md`.
//!
//! The library owns the programs started on pseudo-terminals (ConPTY on Windows), a screen model for each of them and
//! the attach streams of the clients. [`server::Core`] serves the protocol over any pair of asynchronous byte streams
//! (`Core::serve_connection`), so a client can be a socket, a pipe or an in-process stream alike; `socket` binds the
//! private Unix socket or named pipe that the `partnerit-core` program listens on, `lifetime` tells that program
//! when its parent is gone, and `sessions` keeps the record a later core uses to end what a killed core left behind.

mod events;
mod flow;
mod frame;
pub mod lifetime;
pub mod pty;
mod rpc;
mod screen;
pub mod server;
pub mod sessions;
pub mod socket;
mod terminal;

use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Turns on the lines [`debug`] writes.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

/// A line on standard error. Never terminal content or a program's arguments: those may hold anything the user
/// typed or a program printed.
pub fn log(msg: &str) {
    eprintln!("partnerit-core[{}]: {msg}", std::process::id());
}

/// A line on standard error when verbose logging is on.
pub fn debug(msg: &str) {
    if VERBOSE.load(Ordering::Relaxed) {
        log(msg);
    }
}
