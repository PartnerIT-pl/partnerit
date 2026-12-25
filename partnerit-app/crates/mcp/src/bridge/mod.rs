//! The bridges an agent CLI runs: `partnerit-core mcp-bridge …` (its stdio MCP server) and
//! `partnerit-core hook-bridge …` (the command of its hooks).
//!
//! They were two helper programs (`partnerit-mcp-bridge`, `partnerit-hook-bridge`) and are now subcommands of the one
//! program (design `credential-handoff.md`, section 5, owner's decision 2026-12-14): the programs agents call belong
//! to the core, and no helper file has to be built, shipped or found. The application's side of both is
//! [`crate::serve`]; its peer check expects the program's own executable ([`crate::PeerCheck`]), which is the program
//! the launch files name ([`MCP_SUBCOMMAND`], [`HOOK_SUBCOMMAND`]).
//!
//! A program that serves agents (`partnerit-core`, the test driver) calls [`run_if_bridge`] first in `main()`, right
//! after the askpass mode and before the arguments, logging, any runtime and any data directory: a bridge touches none
//! of them, and the hook bridge's deadline starts counting there.

pub mod empty;
pub mod hook;
pub mod mcp;

/// The subcommand that runs the MCP bridge.
pub const MCP_SUBCOMMAND: &str = "mcp-bridge";
/// The argument of [`MCP_SUBCOMMAND`] with which the bridge leaves the token file where it is, for a CLI that starts its MCP server more than
/// once in a launch.
pub const KEEP_TOKEN_ARG: &str = "--keep-token";
/// The subcommand that runs the hook bridge.
pub const HOOK_SUBCOMMAND: &str = "hook-bridge";
/// The subcommand that runs an MCP server without tools ([`empty`]).
pub const EMPTY_SUBCOMMAND: &str = "mcp-empty";

/// When the first argument of this process is a bridge subcommand, runs that bridge with the rest of the arguments and
/// exits with its code; otherwise returns at once.
pub fn run_if_bridge() {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some(MCP_SUBCOMMAND) => std::process::exit(mcp::run(args)),
        Some(HOOK_SUBCOMMAND) => hook::run(args),
        Some(EMPTY_SUBCOMMAND) => std::process::exit(empty::run()),
        _ => {}
    }
}
