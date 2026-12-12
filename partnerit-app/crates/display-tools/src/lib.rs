//! `partnerit-display-tools`: the `tmux_display_*` MCP tools (work package 9.17c). An agent sees and operates the
//! display session of its conversation (a desktop the core owns for programs with a graphical interface, plan:
//! "Programs with a graphical interface") only through these tools: `tmux_display_open`, `tmux_display_run`,
//! `tmux_display_screenshot`, `tmux_display_click`, `tmux_display_type`, `tmux_display_key` and `tmux_display_close`.
//! They run under the same lease, guard, approval gate, redaction and audit as the RDP and VNC tools (the shared parts
//! are in `partnerit-desktop-tools`); the display session itself is started and ended by the core, behind
//! [`DisplayBackend`] (`partnerit-services`, `display.rs`). The manager is [`DisplayManager`]; [`register_tools`] puts the
//! tools on the MCP registry.

pub mod backend;
pub mod manager;
pub mod tools;

pub use backend::{BackendFuture, Desktop, DisplayBackend, Program, Refusal};
pub use manager::{DisplayManager, DisplaySettings, SessionInfo, LOCK_WAIT};
pub use partnerit_desktop_tools::Fail;
pub use tools::{register_tools, summarise_args, TOOL_NAMES};
