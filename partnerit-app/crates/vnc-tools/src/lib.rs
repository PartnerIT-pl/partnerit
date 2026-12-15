//! `partnerit-vnc-tools`: the `tmux_vnc_*` MCP tools (work package 3.2). Agents use a VNC desktop through the application's
//! own VNC client (`partnerit-vnc`): a screenshot with the coordinate grid, the mouse, typed text and keys, under the same
//! leases, guard, approval gate, redaction and pause as the RDP tools (the shared parts are in `partnerit-desktop-tools`).
//! A server that is not on this machine is reached through an SSH tunnel the application opens (`via`,
//! [`tunnel`]). The manager is [`VncManager`]; [`register_tools`] puts the tools on the MCP registry.

pub mod keys;
pub mod manager;
pub mod tools;
pub mod tunnel;

pub use partnerit_desktop_tools::Fail;
pub use manager::{
    default_name, PasswordAnswer, PasswordFuture, PasswordRequest, PersonInfo, PersonOpen, PersonOpened, SessionInfo, Via, VncManager, VncResponder, VncSession, VncSettings, LOCK_WAIT,
    VNC_PORT,
};
pub use tools::{register_tools, summarise_args, TOOL_NAMES};
pub use tunnel::{Tunnel, TunnelEnd, TunnelView, Tunnels};
