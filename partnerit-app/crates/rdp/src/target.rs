//! Where to connect: host and port. The type and its validation are shared with the SSH and VNC clients.

pub use partnerit_credentials::{InvalidTarget, Target};

/// The RDP port.
pub const DEFAULT_PORT: u16 = 3389;
