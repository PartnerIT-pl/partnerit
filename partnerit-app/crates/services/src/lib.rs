//! `partnerit-services`: the application's services without a window (work package 9.1).
//!
//! Everything that acts on systems and on the server lives here: the MCP host and its tools, the approval gate, the
//! audit writer, the leases, secret detection, the SSH, RDP, VNC and web layers, the display sessions, the knowledge base, Beads, the registry
//! of hosts and systems, the synchronisation and the agent launches. The services reach a person only through the
//! [`ui::UiPort`] (events, questions, the approvals panel) and the [`ui::FrameSink`] of each open stream; no type of
//! Tauri appears here. The program `partnerit-core` composes them with the pseudo-terminals of its own process
//! ([`pty_host`]) and implements the port on its link to a window; [`dispatch`] reaches every command by name.

pub mod access;
pub mod access_probe;
mod agent_watch;
pub mod agents;
pub mod answer;
pub mod attempts;
pub mod audit_view;
pub mod clipboard;
pub mod core_identity;
pub mod desktop_person;
pub mod desktop_view;
pub mod dispatch;
pub mod display;
pub mod error;
#[cfg(all(test, unix))]
mod evidence_tests;
#[cfg(test)]
mod access_delete_tests;
#[cfg(test)]
mod host_addresses_tests;
pub mod files;
pub mod gate;
pub mod handover;
pub mod holds;
pub mod inbox;
pub mod issues;
pub mod notes;
pub mod kb_sources;
pub mod kb_view;
pub mod mode;
pub mod operator;
#[cfg(all(test, unix))]
mod person_connect_tests;
mod person_entry;
#[cfg(test)]
mod person_gate_tests;
mod person_record;
mod left_behind;
pub mod prompts;
pub mod pty_host;
pub mod rdp;
pub mod rdp_powershell;
pub mod rdp_prompts;
pub mod rdp_view;
pub mod registry;
pub mod host_addresses;
pub mod host_merge;
pub mod host_move;
pub mod host_questions;
pub mod registry_person;
pub mod registry_refresh;
pub mod registry_targets;
pub mod rt;
pub mod services;
pub mod server_deleted;
pub mod sessions;
pub mod ssh_person;
pub mod sync;
pub mod terminals;
#[cfg(all(test, unix))]
mod registry_audit_tests;
#[cfg(all(test, unix))]
mod tool_reach_tests;
pub mod tools_status;
pub mod tunnel_watch;
pub mod ui;
pub mod console;
pub mod console_prompts;
pub mod secret_prompts;
#[cfg(test)]
mod secret_prompts_tests;
pub mod vnc;
pub mod vnc_prompts;
pub mod vnc_view;
pub mod web;
pub mod web_person;
pub mod web_prompts;
pub mod web_relay;
#[cfg(unix)]
pub mod web_tunnel;
pub mod web_kube;
pub mod web_ssm;
#[cfg(all(test, target_os = "linux"))]
mod web_ssm_tests;
pub mod web_iap;
#[cfg(all(test, target_os = "linux"))]
mod web_iap_tests;
pub mod web_bastion;
#[cfg(all(test, target_os = "linux"))]
mod web_bastion_tests;
#[cfg(all(test, target_os = "linux"))]
mod web_kube_tests;
pub mod web_view;
pub mod workspace_gate;
pub mod workspaces;

/// What [`services::ServicesConfig::kube`] takes, for the programs that make the services.
pub use partnerit_kb_tools::KubeSetup;
