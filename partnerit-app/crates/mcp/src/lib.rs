//! `partnerit-mcp`: the application's MCP server, the hook endpoint of the agent CLIs and the register of agent launches.
//!
//! Processes and what authenticates what:
//!
//! ```text
//!  agent CLI ──stdio──> partnerit-core mcp-bridge ──┐                  ┌── Registry (tools of all crates)
//!      │                                           ├─ Unix socket ──> Host ┼── LaunchTable (token, hook key, guard state)
//!      └──hook command─> partnerit-core hook-bridge ┘  (0700 dir, 0600)    └── audit log (partnerit-audit)
//! ```
//!
//! - The socket accepts only peers of the same user (`SO_PEERCRED`), optionally only the expected program's executable (the bridges are subcommands of the core, [`bridge`]).
//! - `partnerit-core mcp-bridge` presents the launch's MCP token (single-use, except for Grok Build); the connection is bound to that launch's
//!   conversation. The agent never names itself.
//! - `partnerit-core hook-bridge` presents the launch's hook key with every event and prints the application's decision in the
//!   format of the calling CLI; it fails closed by itself when the application is unreachable.
//! - A launch is guarded when its session-start hook reported in and the MCP `initialize` arrived on a connection
//!   that presented its token ([`GuardState`]); of Antigravity CLI also its prompt hook.
//!
//! MCP implementation: the official Rust SDK `rmcp` (pinned to 3.12.1) over the socket stream after the preamble.
//! The server implements `ServerHandler` by hand (no macros), so tools come from a run-time [`Registry`] and an
//! unknown tool or parameter name yields a tool error naming the expected one instead of a protocol error.

pub mod activity;
pub mod antigravity;
pub mod approvals;
pub mod bridge;
pub mod clusters;
mod grok;
pub mod hooks;
pub mod host;
pub mod images;
pub mod jsonc;
pub mod launch;
pub mod launch_files;
mod order;
pub mod pending;
pub mod placeholder;
pub mod project_trust;
pub mod registry;
pub mod secret_hooks;
pub mod server;

pub use activity::{Activity, ActivityState, Sign};
pub use approvals::{local_gate, LocalGate, APPROVAL_WAIT_TOOL};
pub use clusters::{ClusterKnowledge, Correction};
pub use hooks::{Decision, HookEventKind, OutputFilter, PreToolPolicy, PromptFilter, ShellProgramPolicy, DISPLAY_PROGRAMS, GUARDED_PROGRAMS};
pub use host::{
    CallCheck, EndedBy, Host, HostConfig, HostEvent, LaunchEnd, PromptQuestions, CALL_REFUSED, AUDIT_KIND_DIRECTORY, AUDIT_KIND_HOOK, AUDIT_KIND_NOT_GUARDED,
    AUDIT_KIND_REFUSED, STATUS_TOOL,
};
pub use images::{attach_image, check_image_size, collect_images, ToolImage, MAX_IMAGE_BYTES};
pub use placeholder::PassThroughRedactor;
pub use launch::{CliKind, GuardState, LaunchScope, LaunchSecrets, LaunchTable, RegisterError, MAX_CONNECTIONS};
pub use registry::{ArgSummary, CallContext, Reach, Registry, RegistryError, ToolError, ToolFuture, ToolHandler, ToolOutput, ToolSpec};
pub use server::{peer_executable, runs_executable, same_executable, serve, PeerCheck, ServerHandle, HOOK_PROTOCOL, MAX_HOOK_EVENT, SOCKET_NAME};
