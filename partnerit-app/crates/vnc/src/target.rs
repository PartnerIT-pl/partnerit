//! Where to connect: host and port. The type and its validation are shared with the SSH and RDP clients.

pub use partnerit_credentials::{InvalidTarget, Target};

/// The first VNC display's port.
pub const DEFAULT_PORT: u16 = 5900;
