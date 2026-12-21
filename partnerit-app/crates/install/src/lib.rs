//! How a PartnerIT program (the window `partnerit` or the core `partnerit-core`) is installed on the computer it runs
//! on, and how two versions of PartnerIT compare (job-q59c: the window's and the core's versions in the status bar,
//! updates in place).
//!
//! The window uses it for itself and for its local core; the core answers it to its window (`core_install_info`), so
//! that the window can propose the right update command for a core on another computer. Nothing here reaches the
//! network or changes the computer: [`detect`] only reads files, the environment and the package database.

pub mod kind;
pub mod version;

pub use kind::{detect, Facts, Install, Kind, Probe, SystemProbe};
pub use version::{compare, Freshness, Version};
