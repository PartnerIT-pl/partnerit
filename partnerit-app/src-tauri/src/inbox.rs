//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::inbox`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::inbox::*;
use crate::error::ApiError;
use crate::services::Services;
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub fn incidents_list(services: State<'_, Arc<Services>>, filter: Option<Filter>) -> Result<IncidentsList, ApiError> {
    partnerit_services::inbox::incidents_list(services.inner(), filter)
}

#[tauri::command]
pub fn incidents_counts(services: State<'_, Arc<Services>>) -> Result<Counts, ApiError> {
    partnerit_services::inbox::incidents_counts(services.inner())
}

#[tauri::command]
pub fn incident_confirm(services: State<'_, Arc<Services>>, id: String) -> Result<IncidentRow, ApiError> {
    partnerit_services::inbox::incident_confirm(services.inner(), id)
}

#[tauri::command]
pub fn incident_dismiss(services: State<'_, Arc<Services>>, id: String) -> Result<IncidentRow, ApiError> {
    partnerit_services::inbox::incident_dismiss(services.inner(), id)
}
