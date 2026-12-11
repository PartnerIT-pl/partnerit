//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::web`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::web::*;
use crate::error::ApiError;
use crate::services::Services;
use crate::web_prompts::{self, WebChoice, WebPromptsView};
use std::sync::Arc;
use tauri::State;
use tauri::ipc::Response;

#[tauri::command]
pub fn web_prompts_pending(services: State<'_, Arc<Services>>) -> WebPromptsView {
    partnerit_services::web::web_prompts_pending(services.inner())
}

#[tauri::command]
pub fn web_prompt_answer( services: State<'_, Arc<Services>>, id: u64, choice: WebChoice, value: Option<web_prompts::Password>, account: Option<String>, ) -> Result<(), ApiError> {
    partnerit_services::web::web_prompt_answer(services.inner(), id, choice, value, account)
}

#[tauri::command]
pub async fn web_session_pause(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::web::web_session_pause(services.inner(), name).await
}

#[tauri::command]
pub async fn web_session_resume(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::web::web_session_resume(services.inner(), name).await
}

#[tauri::command]
pub async fn web_session_takeover(services: State<'_, Arc<Services>>, name: String, conversation: String) -> Result<Option<String>, ApiError> {
    partnerit_services::web::web_session_takeover(services.inner(), name, conversation).await
}

#[tauri::command]
pub async fn web_session_disconnect(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::web::web_session_disconnect(services.inner(), name).await
}

#[tauri::command]
pub fn web_tabs(services: State<'_, Arc<Services>>, name: String) -> Result<WebTabs, ApiError> {
    partnerit_services::web::web_tabs(services.inner(), name)
}

#[tauri::command]
pub async fn web_user_navigate(services: State<'_, Arc<Services>>, name: String, url: String) -> Result<(), ApiError> {
    partnerit_services::web::web_user_navigate(services.inner(), name, url).await
}

#[tauri::command]
pub async fn web_user_back(services: State<'_, Arc<Services>>, name: String) -> Result<(), ApiError> {
    partnerit_services::web::web_user_back(services.inner(), name).await
}

#[tauri::command]
pub async fn web_user_tab_select(services: State<'_, Arc<Services>>, name: String, tab: String) -> Result<(), ApiError> {
    partnerit_services::web::web_user_tab_select(services.inner(), name, tab).await
}

#[tauri::command]
pub async fn web_user_tab_close(services: State<'_, Arc<Services>>, name: String, tab: String) -> Result<(), ApiError> {
    partnerit_services::web::web_user_tab_close(services.inner(), name, tab).await
}

#[tauri::command]
pub async fn web_user_tab_new(services: State<'_, Arc<Services>>, name: String, url: Option<String>) -> Result<(), ApiError> {
    partnerit_services::web::web_user_tab_new(services.inner(), name, url).await
}

#[tauri::command]
pub fn web_status(services: State<'_, Arc<Services>>) -> WebStatus {
    partnerit_services::web::web_status(services.inner())
}

#[tauri::command]
pub fn approval_picture(services: State<'_, Arc<Services>>, id: String) -> Result<Response, ApiError> {
    partnerit_services::web::approval_picture(services.inner(), id).map(Response::new)
}
