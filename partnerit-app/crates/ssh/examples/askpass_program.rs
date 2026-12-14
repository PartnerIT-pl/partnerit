//! A program with an askpass mode, for the tests of this crate and of `partnerit-services`: what `partnerit-core`
//! does first in its `main()`. The tests' askpass endpoints name it as their [`partnerit_ssh::AskpassConfig::program`],
//! because a test executable cannot run in askpass mode itself. Never shipped.

fn main() {
    partnerit_ssh::askpass_mode::run_if_selected();
    // Started without the selector: this program has nothing else to do.
    eprintln!("askpass_program: a test program that runs only in askpass mode ({} set)", partnerit_ssh::askpass_mode::SELECTOR);
    std::process::exit(2);
}
