//! `partnerit-services`: the application's services without a window (work package 9.1).
//!
//! Everything that acts on systems and on the server lives here: the MCP host and its tools, the approval gate, the
//! audit writer, the leases, secret detection, the SSH, RDP, VNC and web layers, the knowledge base, Beads, the registry
//! of hosts and systems, the synchronisation and the agent launches. The services reach a person only through the
//! [`ui::UiPort`] (events, questions, the approvals panel) and the [`ui::FrameSink`] of each open stream; no type of
//! Tauri appears here. The window (`partnerit-app`) implements the port on its page and keeps every command and event
//! contract; a later core program (stage 9) implements it on its link to a window.

pub mod agents;
pub mod audit_view;
pub mod bundled_core;
pub mod desktop_view;
pub mod error;
pub mod gate;
pub mod inbox;
pub mod kb_view;
pub mod mode;
pub mod prompts;
pub mod rdp;
pub mod rdp_prompts;
pub mod rdp_view;
pub mod registry;
pub mod rt;
pub mod services;
pub mod sessions;
pub mod sidecar;
pub mod sync;
pub mod terminals;
pub mod tools_status;
pub mod ui;
pub mod vnc;
pub mod vnc_prompts;
pub mod vnc_view;
pub mod web;
pub mod web_prompts;
pub mod web_view;
