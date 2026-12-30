//! The addresses of a host that wait for the person (job-rcj5). When an agent merges a record into a host on its word alone, the
//! addresses of that record are shown on the host and do nothing (`partnerit_systems::AddressRecord::claimed`): no session is
//! taken for the host by them and none is a default to connect to. A confirmed or used way in lifts that for its address; an
//! address that came without one has nothing to confirm, so the person decides about it here. Window only (`window_only`): an
//! agent has no tool for it, because its word is what the address waits for.
//!
//! # Where the window sees them
//!
//! `HostRow.waiting_addresses` ([`crate::registry`]): the ones of `addresses` that wait, in the same order and spelling, empty when
//! none does. `HostRow.address` is never one of them.
//!
//! # Commands
//!
//! `address` is written as in the row (`host:port`), and only that one address is meant, not another port of the same machine.
//!
//! - `host_address_accept {hostId, address}` → `{host_id, short_id, address, waiting:[string]}`: the host is at the address, which
//!   counts from now on as any other. A way in that waits still waits: what it says besides the address is confirmed on its own.
//! - `host_address_remove {hostId, address}` → the same: the address goes from the host, here and on the server. The ways in of
//!   the host stay. The machine comes back at the address only when its own key is seen there or it is written down again.
//!
//! `waiting` is what still waits afterwards.
//!
//! Errors: `login_required`, `services_stopped`, `registry_unavailable`; `registry_unknown_host`; `host_address_not_waiting`: the host does
//! not have the address, or it does not wait any more (read the row again); `host_address_only`: the host has no other address,
//! so this one is not removed. `registry_error` (`data.detail`): nothing was changed.
//!
//! # Afterwards
//!
//! The windows get `kb_changed`. The audit log gets `host_address_accepted` or `host_address_removed` with `{address}`.

use crate::access::refresh_documents;
use crate::error::ApiError;
use crate::registry::{registry_error, waiting_addresses};
use crate::rt;
use crate::services::Services;
use partnerit_audit::{Context, Event};
use partnerit_systems::{Error, Host, Registry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

const ACCEPTED: &str = "host_address_accepted";
const REMOVED: &str = "host_address_removed";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitingAddress {
    pub host_id: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decided {
    pub host_id: String,
    pub short_id: String,
    pub address: String,
    pub waiting: Vec<String>,
}

/// `host_address_accept`: see the module. The caller has checked that the call came from the window.
pub async fn host_address_accept(services: &Arc<Services>, a: WaitingAddress) -> Result<Decided, ApiError> {
    decide(services, a, ACCEPTED, Registry::accept_address).await
}

/// `host_address_remove`: see the module. The caller has checked that the call came from the window.
pub async fn host_address_remove(services: &Arc<Services>, a: WaitingAddress) -> Result<Decided, ApiError> {
    decide(services, a, REMOVED, Registry::remove_claimed_address).await
}

async fn decide(services: &Arc<Services>, a: WaitingAddress, kind: &'static str, act: fn(&Registry, &str, &str) -> Result<Host, Error>) -> Result<Decided, ApiError> {
    let services = services.clone();
    rt::spawn_blocking(move || {
        let running = services.require_login()?;
        let registry = running.systems.clone().ok_or_else(|| ApiError::with("registry_unavailable", json!({ "detail": "the registry of hosts and systems is not open" })))?;
        let host = act(&registry, &a.host_id, &a.address).map_err(refused)?;
        let ctx = Context { user_id: Some(services.user_label()), host_id: Some(host.id.clone()), ..Context::default() };
        if let Err(e) = running.audit().append(&ctx, Event::Unknown { kind: kind.into(), data: json!({ "address": a.address }) }) {
            eprintln!("[PartnerIT] the record {kind} could not be written to the audit log: {e}");
        }
        if let Some(kb) = &running.kb {
            refresh_documents(&registry, kb, &host);
        }
        crate::kb_view::send(&**services.ui(), crate::kb_view::Changed { facts: true, settings: true, ..Default::default() });
        Ok(Decided { short_id: host.short_id(), waiting: waiting_addresses(&host), host_id: host.id, address: a.address })
    })
    .await
    .map_err(|_| ApiError::new("unknown"))?
}

fn refused(e: Error) -> ApiError {
    match e {
        Error::AddressNotWaiting(_) => ApiError::new("host_address_not_waiting"),
        Error::OnlyAddress(_) => ApiError::new("host_address_only"),
        other => registry_error(other),
    }
}
