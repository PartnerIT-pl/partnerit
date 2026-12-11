//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::sync`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::sync::*;
use crate::error::ApiError;
use crate::services::Services;
use std::sync::Arc;
use tauri::State as TauriState;

#[tauri::command]
pub fn sync_status(services: TauriState<'_, Arc<Services>>) -> Result<SyncView, ApiError> {
    partnerit_services::sync::sync_status(services.inner())
}

#[tauri::command]
pub async fn sync_send_now(services: TauriState<'_, Arc<Services>>) -> Result<SyncView, ApiError> {
    partnerit_services::sync::sync_send_now(services.inner()).await
}
