//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::sessions`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::sessions::*;
use crate::bundled_core::Manager;
use crate::error::ApiError;
use crate::services::Services;
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub fn sessions_list(services: State<'_, Arc<Services>>) -> Vec<SessionRow> {
    partnerit_services::sessions::sessions_list(services.inner())
}

#[tauri::command]
pub fn session_pause(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::sessions::session_pause(services.inner(), name)
}

#[tauri::command]
pub fn session_resume(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::sessions::session_resume(services.inner(), name)
}

#[tauri::command]
pub async fn session_disconnect(services: State<'_, Arc<Services>>, manager: State<'_, Arc<Manager>>, name: String) -> Result<(), ApiError> {
    partnerit_services::sessions::session_disconnect(services.inner(), manager.inner(), name).await
}

#[tauri::command]
pub fn session_view(services: State<'_, Arc<Services>>, manager: State<'_, Arc<Manager>>, name: String) -> Result<Opened, ApiError> {
    partnerit_services::sessions::session_view(services.inner(), manager.inner(), name)
}
