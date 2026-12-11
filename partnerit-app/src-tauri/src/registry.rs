//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::registry`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::registry::*;
use std::sync::Arc;
use crate::error::ApiError;
use crate::services::Services;
use tauri::State;

#[tauri::command]
pub async fn registry_lookup_host(services: State<'_, Arc<Services>>, host_id: String) -> Result<LookupView, ApiError> {
    partnerit_services::registry::registry_lookup_host(services.inner(), host_id).await
}

#[tauri::command]
pub async fn registry_attach_host(services: State<'_, Arc<Services>>, host_id: String, system_id: String) -> Result<partnerit_feed::AttachReport, ApiError> {
    partnerit_services::registry::registry_attach_host(services.inner(), host_id, system_id).await
}

#[tauri::command]
pub fn registry_systems_list(services: State<'_, Arc<Services>>) -> Result<Vec<SystemRow>, ApiError> {
    partnerit_services::registry::registry_systems_list(services.inner())
}

#[tauri::command]
pub fn registry_hosts_unassigned(services: State<'_, Arc<Services>>) -> Result<Vec<HostRow>, ApiError> {
    partnerit_services::registry::registry_hosts_unassigned(services.inner())
}

#[tauri::command]
pub async fn registry_system_create( services: State<'_, Arc<Services>>, host_id: String, name: String, prefix: String, area: Option<String>, ) -> Result<Placement, ApiError> {
    partnerit_services::registry::registry_system_create(services.inner(), host_id, name, prefix, area).await
}

#[tauri::command]
pub async fn registry_host_assign(services: State<'_, Arc<Services>>, host_id: String, system_id: String) -> Result<Placement, ApiError> {
    partnerit_services::registry::registry_host_assign(services.inner(), host_id, system_id).await
}

#[tauri::command]
pub async fn registry_host_unassign(services: State<'_, Arc<Services>>, host_id: String, system_id: String) -> Result<Placement, ApiError> {
    partnerit_services::registry::registry_host_unassign(services.inner(), host_id, system_id).await
}
