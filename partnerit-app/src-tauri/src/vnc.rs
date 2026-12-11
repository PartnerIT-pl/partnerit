//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::vnc`], where the logic and its documentation are. Nothing else of the module is
//! needed here.

use crate::error::ApiError;
use crate::services::Services;
use crate::vnc_prompts::{self, VncChoice, VncPromptsView};
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub fn vnc_prompts_pending(services: State<'_, Arc<Services>>) -> VncPromptsView {
    partnerit_services::vnc::vnc_prompts_pending(services.inner())
}

#[tauri::command]
pub fn vnc_prompt_answer(services: State<'_, Arc<Services>>, id: u64, choice: VncChoice, value: Option<vnc_prompts::Password>) -> Result<(), ApiError> {
    partnerit_services::vnc::vnc_prompt_answer(services.inner(), id, choice, value)
}

#[tauri::command]
pub async fn vnc_session_pause(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::vnc::vnc_session_pause(services.inner(), name).await
}

#[tauri::command]
pub async fn vnc_session_resume(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::vnc::vnc_session_resume(services.inner(), name).await
}

#[tauri::command]
pub async fn vnc_session_takeover(services: State<'_, Arc<Services>>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    partnerit_services::vnc::vnc_session_takeover(services.inner(), name, conversation).await
}

#[tauri::command]
pub async fn vnc_session_disconnect(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::vnc::vnc_session_disconnect(services.inner(), name).await
}
