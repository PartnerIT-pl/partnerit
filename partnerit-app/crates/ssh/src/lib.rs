//! SSH sessions in the application's terminals: port of the `tmux` skill's SSH part (`skills/tmux/tmux.sh`) on top of
//! terminals of the bundled core ([`partnerit_term_proto`]).
//!
//! - [`askpass`]: the application's endpoint for `ssh`'s questions (password, host key, ...) and the `partnerit-askpass`
//!   helper protocol; the human answers in the window, never the agent.
//! - [`manager`]: sessions, connect, `su`, leases, the session operations.
//! - [`guard`]: the checks before anything is sent (destructive commands, secrets, `exit` of the login shell).
//! - [`audit`]: what goes into the audit log.
//! - [`shield`]: secret redaction of the tool results and the incidents of the SSH routes (work package 6.2).
//! - `evidence`: the host-key fingerprint of a connected target, read from the workstation's known-hosts files, for
//!   the system registry ([`partnerit_systems`]).
//! - [`tools`]: the `tmux_ssh_*` MCP tools.

pub mod askpass;
pub mod audit;
mod evidence;
pub mod guard;
pub mod manager;
pub mod shield;
pub mod tools;

pub use askpass::{AskpassConfig, AskpassService, PromptAnswer, PromptKind, PromptRequest, PromptResponder, Secret};
pub use audit::{CommandLabel, LastCommand};
pub use manager::{ConnectHook, Fail, Forward, ForwardInfo, HookFuture, LocalEnd, JobRecord, LabelledOutput, Paused, Phase, SessionInfo, SshManager, SshSettings, Target, CONNECT_HOOK_WAIT};
pub use tools::{register_tools, TOOL_NAMES};
