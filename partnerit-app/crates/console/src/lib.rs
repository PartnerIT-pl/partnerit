//! Consoles of devices: switches, routers, firewalls, boot loaders, boards. Two ways lead to one: Telnet
//! ([`telnet`], RFC 854) and a serial port of the computer this core runs on ([`serial`]).
//!
//! A console is no shell. There is no exit code, no marker around a command, and the end of an answer is a guess
//! ([`prompt`]): the device's prompt, or silence, and the tools say which. What is dangerous on such a device is a list of
//! known commands ([`rules`]), as the owner decided on 2026-12-27.
//!
//! The session itself is one of the core's own terminals (`partnerit_pty`): the window attaches to it as to an SSH session,
//! and it goes on without the window. [`transport`] is the task between that terminal and the wire.

pub mod guard;
pub mod manager;
pub mod prompt;
pub mod rules;
pub mod serial;
pub mod telnet;
#[cfg(all(test, unix))]
pub(crate) mod testing;
pub mod tools;
pub mod transport;

pub use manager::*;

#[cfg(all(test, unix))]
mod session_tests;
