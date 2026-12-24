//! The OpenCode guard plugin template, checked with Node: `node --check` and the Node test
//! `tests/opencode_plugin.test.mjs` (a fake OpenCode context and a fake hook bridge). Pi's extension template in the same way (`tests/pi_extension.test.mjs`). Node is not a product
//! dependency: the test is skipped where `node` is not on the search path.
// Unix-only test: the fake bridge is a shell script.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;

fn node() -> Option<std::path::PathBuf> {
    partnerit_agents::cli_state::find_program("node", std::env::var_os("PATH").as_deref())
}

#[test]
fn the_guard_plugin_passes_its_node_test() {
    let Some(node) = node() else {
        eprintln!("skipped: node is not on PATH");
        return;
    };
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let check = Command::new(&node).arg("--check").arg(crate_dir.join("templates/opencode-plugin.js")).output().unwrap();
    assert!(check.status.success(), "node --check: {}", String::from_utf8_lossy(&check.stderr));
    let out = Command::new(&node)
        .arg("--test")
        .arg(crate_dir.join("tests/opencode_plugin.test.mjs"))
        .current_dir(crate_dir)
        .env_remove("FAKE_MODE")
        .env_remove("FAKE_REPLACE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "node --test failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_pi_extension_passes_its_node_test() {
    let Some(node) = node() else {
        eprintln!("skipped: node is not on PATH");
        return;
    };
    // The template is TypeScript.
    let types = Command::new(&node).args(["-p", "process.features.typescript"]).output().unwrap();
    if String::from_utf8_lossy(&types.stdout).trim() != "strip" {
        eprintln!("skipped: this node does not run TypeScript");
        return;
    }
    let out = Command::new(&node).arg("--test").arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pi_extension.test.mjs")).output().unwrap();
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
