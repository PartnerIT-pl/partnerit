//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::services`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::services::*;
use crate::pty_host::Manager;
use crate::error::ApiError;
use crate::prompts::{Choice, PromptsView, Typed};
use std::sync::Arc;
use tauri::State;
use tauri::{AppHandle, Manager as _};

#[tauri::command]
pub fn prompts_pending(services: State<'_, Arc<Services>>) -> PromptsView {
    partnerit_services::services::prompts_pending(services.inner())
}

#[tauri::command]
pub fn prompt_answer(services: State<'_, Arc<Services>>, id: u64, choice: Choice, value: Option<Typed>) -> Result<(), ApiError> {
    partnerit_services::services::prompt_answer(services.inner(), id, choice, value)
}

#[tauri::command]
pub fn prompt_notice_dismiss(services: State<'_, Arc<Services>>, id: u64) {
    partnerit_services::services::prompt_notice_dismiss(services.inner(), id)
}

#[tauri::command]
pub fn approvals_pending(services: State<'_, Arc<Services>>) -> Vec<HoldView> {
    partnerit_services::services::approvals_pending(services.inner())
}

#[tauri::command]
pub fn approval_decide(services: State<'_, Arc<Services>>, id: String, decision: Decision) -> Result<(), ApiError> {
    partnerit_services::services::approval_decide(services.inner(), id, decision)
}

/// Starts the core and then the services. Called when the user may work.
pub async fn start_work(app: AppHandle) {
    if let Err(e) = app.state::<Arc<Manager>>().start().await {
        eprintln!("[PartnerIT] terminals unavailable: {}", e.code);
    }
    let services = app.state::<Arc<Services>>().inner().clone();
    services.start().await;
}
