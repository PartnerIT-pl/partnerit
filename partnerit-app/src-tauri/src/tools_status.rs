//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::tools_status`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::tools_status::*;
use crate::error::ApiError;
use crate::services::Services;
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub fn tools_status(services: State<'_, Arc<Services>>) -> ToolsStatus {
    partnerit_services::tools_status::tools_status(services.inner())
}

#[tauri::command]
pub async fn tools_retry(services: State<'_, Arc<Services>>) -> Result<ToolsStatus, ApiError> {
    partnerit_services::tools_status::tools_retry(services.inner()).await
}
