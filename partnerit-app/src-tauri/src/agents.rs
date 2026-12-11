//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::agents`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::agents::*;
use crate::bundled_core::Manager;
use crate::error::ApiError;
use crate::gate::Gate;
use std::sync::Arc;

#[tauri::command]
pub async fn agent_start( services: tauri::State<'_, Arc<crate::services::Services>>, manager: tauri::State<'_, Arc<Manager>>, gate: tauri::State<'_, Arc<Gate>>, request: StartRequest, ) -> Result<AgentView, ApiError> {
    partnerit_services::agents::agent_start(services.inner(), manager.inner(), gate.inner(), request).await
}

#[tauri::command]
pub fn agents_list(services: tauri::State<'_, Arc<crate::services::Services>>) -> Vec<AgentView> {
    partnerit_services::agents::agents_list(services.inner())
}
