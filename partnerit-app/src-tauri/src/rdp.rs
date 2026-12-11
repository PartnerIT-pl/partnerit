//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::rdp`], where the logic and its documentation are. Nothing else of the module is
//! needed here.

use crate::error::ApiError;
use crate::rdp_prompts::{self, RdpChoice, RdpPromptsView};
use crate::services::Services;
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub fn rdp_prompts_pending(services: State<'_, Arc<Services>>) -> RdpPromptsView {
    partnerit_services::rdp::rdp_prompts_pending(services.inner())
}

#[tauri::command]
pub fn rdp_prompt_answer(services: State<'_, Arc<Services>>, id: u64, choice: RdpChoice, value: Option<rdp_prompts::Password>) -> Result<(), ApiError> {
    partnerit_services::rdp::rdp_prompt_answer(services.inner(), id, choice, value)
}

#[tauri::command]
pub async fn rdp_session_pause(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::rdp::rdp_session_pause(services.inner(), name).await
}

#[tauri::command]
pub async fn rdp_session_resume(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::rdp::rdp_session_resume(services.inner(), name).await
}

#[tauri::command]
pub async fn rdp_session_takeover(services: State<'_, Arc<Services>>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    partnerit_services::rdp::rdp_session_takeover(services.inner(), name, conversation).await
}

#[tauri::command]
pub async fn rdp_session_disconnect(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::rdp::rdp_session_disconnect(services.inner(), name).await
}
