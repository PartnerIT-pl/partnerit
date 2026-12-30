//! Every tool an agent is offered, and how far it reaches (`partnerit_mcp::Reach`). The services are started as the core
//! starts them, so a family that is added later is in the comparison too.
//!
//! A failure here after adding a tool is meant: decide what the tool may do for an agent that works in a workspace. One that
//! answers from the registry or the knowledge base reads through the view of the launch (`partnerit_systems::View`), one that
//! opens a connection asks the workspace gate first (`partnerit_tool_common::workspace`), one that works in a session
//! resolves it through the gate. Then add the line.

use crate::gate::Gate;
use crate::services::{test_core, Services, ServicesConfig};
use partnerit_mcp::Reach::{self, *};
use std::collections::BTreeMap;
use std::sync::Arc;

const TOOLS: &[(Reach, &[&str])] = &[
    (
        NoTarget,
        &[
            "approval_wait",
            "partnerit_status",
            "tmux_display_click",
            "tmux_display_close",
            "tmux_display_key",
            "tmux_display_open",
            "tmux_display_run",
            "tmux_display_screenshot",
            "tmux_display_type",
        ],
    ),
    // `kb_targets` with `verify` also connects: it asks the gate itself.
    (Registry, &["bd", "kb_add_host", "kb_add_system", "kb_fact", "kb_merge_hosts", "kb_note", "kb_retract", "kb_search", "kb_set_scope", "kb_system", "kb_targets"]),
    (Connects, &["kb_add_cloud_account", "kb_add_cluster", "session_request", "tmux_console_connect", "tmux_rdp_connect", "tmux_ssh_connect", "tmux_vnc_connect", "tmux_web_open"]),
    (
        Session,
        &[
            "kb_collect",
            "tmux_console_disconnect",
            "tmux_console_keys",
            "tmux_console_list",
            "tmux_console_read",
            "tmux_console_release",
            "tmux_console_send",
            "tmux_rdp_click",
            "tmux_rdp_disconnect",
            "tmux_rdp_exec",
            "tmux_rdp_key",
            "tmux_rdp_log",
            "tmux_rdp_move",
            "tmux_rdp_pause",
            "tmux_rdp_put",
            "tmux_rdp_read",
            "tmux_rdp_release",
            "tmux_rdp_resume",
            "tmux_rdp_screenshot",
            "tmux_rdp_scroll",
            "tmux_rdp_sessions",
            "tmux_rdp_status",
            "tmux_rdp_type",
            "tmux_rdp_worker",
            "tmux_ssh_capture",
            "tmux_ssh_prompt",
            "tmux_ssh_clean",
            "tmux_ssh_disconnect",
            "tmux_ssh_jobs",
            "tmux_ssh_keys",
            "tmux_ssh_log",
            "tmux_ssh_release",
            "tmux_ssh_run",
            "tmux_ssh_send_raw",
            "tmux_ssh_sessions",
            "tmux_ssh_start",
            "tmux_ssh_status",
            "tmux_ssh_stop",
            "tmux_ssh_su",
            "tmux_ssh_wait",
            "tmux_vnc_click",
            "tmux_vnc_disconnect",
            "tmux_vnc_key",
            "tmux_vnc_move",
            "tmux_vnc_pause",
            "tmux_vnc_release",
            "tmux_vnc_resume",
            "tmux_vnc_screenshot",
            "tmux_vnc_scroll",
            "tmux_vnc_sessions",
            "tmux_vnc_status",
            "tmux_vnc_type",
            "tmux_web_ask_user",
            "tmux_web_back",
            "tmux_web_click",
            "tmux_web_close",
            "tmux_web_dialog",
            "tmux_web_key",
            "tmux_web_navigate",
            "tmux_web_release",
            "tmux_web_screenshot",
            "tmux_web_select",
            "tmux_web_sessions",
            "tmux_web_snapshot",
            "tmux_web_status",
            "tmux_web_tabs",
            "tmux_web_type",
            "tmux_web_wait",
        ],
    ),
];

#[test]
fn every_tool_declares_the_reach_that_was_decided_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), std::path::PathBuf::from("/")));
    crate::rt::handle().block_on(manager.start()).map_err(|e| e.code).unwrap();
    let services = Services::new(ServicesConfig {
        ui: Arc::new(crate::ui::NoUi),
        gate: Gate::new(true),
        manager,
        data_dir: dir.path().join("data"),
        runtime_dir: dir.path().join("run"),
        resource_dir: None,
        program: dir.path().join("bin/partnerit-core"),
        core: test_core(),
        standalone: true,
        hooks: Default::default(),
        kube: None,
    });
    services.want();
    crate::rt::handle().block_on(services.start());
    let offered: BTreeMap<String, Reach> = services.running().expect("the services run").host.registry().specs().into_iter().map(|s| (s.name, s.reach)).collect();
    services.stop_blocking(crate::services::Ending::CoreStopped);

    let mut decided: BTreeMap<String, Reach> = TOOLS.iter().flat_map(|(reach, names)| names.iter().map(|n| (n.to_string(), *reach))).collect();
    // As the tests of the Beads layer: without the bundled program the tool is not offered.
    if !offered.contains_key("bd") && std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() {
        eprintln!("SKIPPED for bd: the bundled bd is not available");
        decided.remove("bd");
    }
    let differs: Vec<String> = offered
        .keys()
        .chain(decided.keys())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|n| offered.get(*n) != decided.get(*n))
        .map(|n| format!("{n}: offered as {:?}, decided {:?}", offered.get(n), decided.get(n)))
        .collect();
    assert!(differs.is_empty(), "read the head of this file (without `bd` in the list: run partnerit-app/sidecars/fetch.sh):\n{}", differs.join("\n"));
}
