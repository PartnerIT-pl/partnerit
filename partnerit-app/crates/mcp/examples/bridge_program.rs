//! A program with the bridge subcommands, for the tests of this crate and of `partnerit-agents`: what `partnerit-core`
//! does first in its `main()`. The tests' peer checks name it as the program, because a test executable cannot run a
//! subcommand itself. Never shipped.

fn main() {
    partnerit_mcp::bridge::run_if_bridge();
    // Started without a bridge subcommand: this program has nothing else to do.
    eprintln!("bridge_program: a test program that runs only the subcommands mcp-bridge and hook-bridge");
    std::process::exit(2);
}
