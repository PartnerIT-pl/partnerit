//! SSH sessions in the application's terminals: port of the `tmux` skill's SSH part (`skills/tmux/tmux.sh`) on top of
//! terminals of the bundled core ([`partnerit_term_proto`]).
//!
//! - [`askpass`]: the application's endpoint for `ssh`'s questions (password, host key, ...); the human answers in the
//!   window, never the agent.
//! - [`askpass_mode`]: the askpass mode of a PartnerIT program, which `ssh` runs as `SSH_ASKPASS` to reach the endpoint.
//! - [`client`]: the check that the system `ssh` is an OpenSSH client recent enough for the askpass mode.
//! - [`manager`]: sessions, connect, `su`, leases, the session operations.
//! - [`guard`]: the checks before anything is sent (destructive commands, secrets, `exit` of the login shell).
//! - [`audit`]: what goes into the audit log.
//! - [`shield`]: secret redaction of the tool results and the incidents of the SSH routes (work package 6.2).
//! - `evidence`: the host-key fingerprint of a connected target, read from the workstation's known-hosts files, for
//!   the system registry ([`partnerit_systems`]).
//! - [`tools`]: the `tmux_ssh_*` MCP tools.

pub mod askpass;
pub mod askpass_mode;
pub mod audit;
pub mod client;
mod evidence;
pub mod guard;
pub mod manager;
mod menu;
pub mod shield;
mod su;
pub mod tools;

pub use askpass::{AskpassConfig, AskpassService, PromptAnswer, PromptKind, PromptRequest, PromptResponder, Secret};
pub use audit::{CommandLabel, LastCommand};
pub use manager::{ConnectHook, Fail, Forward, ForwardInfo, HookFuture, HostKey, LocalEnd, JobRecord, LabelledOutput, Paused, PersonHook, PersonInfo, PersonOpen, PersonOpened, Phase, SessionInfo, SshManager, SshSettings, Target, WindowInputError, CONNECT_HOOK_WAIT};
pub use tools::{register_tools, TOOL_NAMES};
