//! Systems this core has a copy of that were deleted on the server (owner's decision of job-4j54: mark the copy and ask).
//!
//! The core learns it from two answers of the server: a sent batch names the deleted systems its items are about
//! (`Event::SystemsDeleted`), and the refresh of an attached system is refused with 410 (`registry_refresh.rs`). An attach that is
//! refused so marks a copy too. From then on:
//! - the copy has the mark `deleted_on_server` in the registry, which survives a restart. Nothing of it is removed;
//! - nothing about it is offered to the server: the feeder keeps back the changes of the registry and of the knowledge base
//!   that name it, and does not read its issue database. They go when the mark goes;
//! - the person decides in the window: `registry_system_delete` removes the copy (records, knowledge, issues) as it removes any
//!   system, `registry_system_keep_local` keeps it as a local one. Without a decision the copy stays as it is;
//! - agents read the mark in what the knowledge tools say about the system;
//! - the refresh goes on asking about it, and takes the mark off when the server has the system again, also from a kept copy.
//!
//! The audit log gets [`DELETED`], [`BACK`] and [`KEPT`] (`system_id`, `data.name`, and `data.deleted_at` with the first).

use std::sync::Arc;

use partnerit_audit::{Context, Event, Writer};
use partnerit_feed::partnerit_systems::{Registry, System};
use serde_json::{json, Value};

use crate::registry::shown;
use crate::ui::UiPort;

pub const DELETED: &str = "system_deleted_on_server";
pub const BACK: &str = "system_back_on_server";
pub const KEPT: &str = "system_kept_local";

/// Marks the copies, writes the records and tells the windows. One for a login.
#[derive(Clone)]
pub struct ServerDeletions {
    pub registry: Arc<Registry>,
    pub audit: Arc<Writer>,
    pub ui: Arc<dyn UiPort>,
    /// Whose login it is.
    pub by: String,
}

impl ServerDeletions {
    /// The server said that these systems (`(system, deleted_at)`) were deleted there.
    pub fn deleted(&self, systems: &[(String, String)]) {
        match self.registry.mark_deleted_on_server(systems) {
            Ok(marked) => {
                self.record(DELETED, &marked, |s| json!({ "name": shown(&s.name), "deleted_at": s.deleted_on_server.as_ref().map(|d| &d.deleted_at) }));
            }
            Err(e) => eprintln!("[PartnerIT] a system that was deleted on the server could not be marked: {e}"),
        }
    }

    /// The server has the system again; its mark is off already.
    pub fn back(&self, system: &str) {
        if let Some(s) = self.registry.system(system) {
            self.record(BACK, &[s], |s| json!({ "name": shown(&s.name) }));
        }
    }

    fn record(&self, kind: &str, systems: &[System], data: impl Fn(&System) -> Value) {
        for s in systems {
            let ctx = Context { user_id: Some(self.by.clone()), system_id: Some(s.id.clone()), ..Context::default() };
            if let Err(e) = self.audit.append(&ctx, Event::Unknown { kind: kind.into(), data: data(s) }) {
                eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
            }
        }
        if !systems.is_empty() {
            crate::kb_view::send(&*self.ui, crate::kb_view::Changed { facts: true, settings: true, ..Default::default() });
        }
    }
}
