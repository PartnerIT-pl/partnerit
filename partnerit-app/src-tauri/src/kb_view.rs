//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::kb_view`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::kb_view::*;
use std::sync::Arc;
use crate::error::ApiError;
use crate::services::Services;
use tauri::State;

#[tauri::command]
pub async fn kb_overview(services: State<'_, Arc<Services>>) -> Result<Overview, ApiError> {
    partnerit_services::kb_view::kb_overview(services.inner()).await
}

#[tauri::command]
pub async fn kb_document(services: State<'_, Arc<Services>>, kind: String, id: String) -> Result<DocumentView, ApiError> {
    partnerit_services::kb_view::kb_document(services.inner(), kind, id).await
}

#[tauri::command]
pub async fn kb_notes(services: State<'_, Arc<Services>>, kind: String, id: String, system: Option<String>) -> Result<NotesView, ApiError> {
    partnerit_services::kb_view::kb_notes(services.inner(), kind, id, system).await
}

#[tauri::command]
pub fn kb_settings_get(services: State<'_, Arc<Services>>, kind: String, id: String) -> Result<SettingsView, ApiError> {
    partnerit_services::kb_view::kb_settings_get(services.inner(), kind, id)
}

#[tauri::command]
pub fn kb_settings_set( services: State<'_, Arc<Services>>, kind: String, id: String, disabled: Vec<String>, collection_disabled: bool, ) -> Result<SettingsView, ApiError> {
    partnerit_services::kb_view::kb_settings_set(services.inner(), kind, id, disabled, collection_disabled)
}
