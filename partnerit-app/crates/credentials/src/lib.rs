//! What the SSH, RDP and VNC clients share (work package job-yd4.7; each of these was written two or three times before):
//!
//! - [`Secret`]: a credential typed by the human, zeroed on drop, never printed;
//! - [`Target`] and [`valid_host`]: host:port validation, with nothing a program could take for an option or a shell
//!   for syntax;
//! - [`CredentialSource`] and [`CredentialFuture`]: the shape of "ask the human at the moment the connection needs it".

mod secret;
mod source;
mod target;

pub use secret::{zero_bytes, zero_string, Secret};
pub use source::{CredentialFuture, CredentialSource};
pub use target::{shown, valid_host, InvalidTarget, Target};
