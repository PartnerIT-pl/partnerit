//! `partnerit-rdp-tools`: the `tmux_rdp_*` MCP tools (work package 2.2). An agent administers Windows through the
//! application's own RDP client (`partnerit-rdp`): a port of the owner's `win-rdp` driver (`rdp.sh`, `agent.ps1`).
//!
//! A crate of its own, so `partnerit-rdp` stays a client library without the MCP, lease, guard and approval layers. What the
//! VNC tools need as well (the grid, key names, the guard, the approval hold of GUI input, redaction, leases) moved to
//! `partnerit-desktop-tools` in work package 3.2; the paths below stay as they were.
//!
//! - [`manager::RdpManager`]: sessions with leases (`partnerit-lease`), the human's answers ([`manager::RdpResponder`]), a
//!   private drive directory per session, the guard and the approval gate, the PowerShell worker, pause, ending.
//! - [`tools::register_tools`]: the tools on a `partnerit-mcp` registry.
//! - [`grid`]: the screenshot with the original's coordinate grid (`partnerit_desktop_tools::grid`).
//! - [`worker`]: the worker's file protocol and `agent.ps1`.
//! - [`powershell`]: the worker as the person sees it: its state, its commands, the person's passwords in it.
//! - [`keys`]: the closed list of key names, mapped to `partnerit-rdp` key combinations.
//! - [`guard`]: what is refused or held.

pub mod audit;
pub mod guard;
pub mod keys;
pub mod manager;
pub mod powershell;
pub mod tools;
pub mod worker;

pub use partnerit_desktop_tools::grid;
pub use manager::{
    code, CertificateRequest, EntraFuture, EntraSignInRequest, Fail, LabelledExec, PasswordAnswer, PasswordFuture, PasswordRequest, PersonInfo, PersonOpen, PersonOpened, RdpManager, RdpResponder, RdpSession,
    RdpSettings, SessionInfo,
};
pub use tools::{register_tools, TOOL_NAMES};
pub use worker::{StartStep, WorkerStart};
