//! `partnerit-core front`: the front listener, the one WSS port of a jumphost. It reads the TLS ClientHello without
//! consuming it, takes the account from the server name `<account>.<jumphost>`, serves only the accounts the
//! administrator allows, and hands the untouched connection to that account's core, starting the core when none is
//! connected. It sees no plaintext and holds no key: the account's core terminates TLS and checks the window key.
//!
//! On Linux it is a systemd service run as its own unprivileged user ([`linux`], [`directory`], [`handoff`]); on Windows
//! a Windows service run as its own virtual account ([`windows`]). Reading the ClientHello ([`hello`]) and the limits
//! ([`limits`]) are shared.

pub mod hello;
pub mod limits;

#[cfg(target_os = "linux")]
pub mod directory;
#[cfg(target_os = "linux")]
pub mod handoff;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

// The rules of the Windows front that need no Windows call (names, messages, the task's script), compiled everywhere
// under test so that they are checked on Linux too.
#[cfg(any(windows, test))]
pub mod rules;
#[cfg(windows)]
pub mod windows;
