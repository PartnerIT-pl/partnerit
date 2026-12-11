//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::web_view`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::web_view::*;
use crate::desktop_view::ViewOpened;
use crate::error::ApiError;
use crate::services::Services;
use partnerit_web::UserInput;
use std::sync::Arc;
use tauri::State;
use tauri::ipc::{Channel, InvokeResponseBody};

#[tauri::command]
pub async fn web_view_open(services: State<'_, Arc<Services>>, name: String, on_frame: Channel<InvokeResponseBody>) -> Result<ViewOpened, ApiError> {
    partnerit_services::web_view::web_view_open(services.inner(), name, Arc::new(crate::page::PageChannel(on_frame))).await
}

#[tauri::command]
pub async fn web_view_ack(services: State<'_, Arc<Services>>, view: u64, count: u32) -> Result<(), ApiError> {
    partnerit_services::web_view::web_view_ack(services.inner(), view, count).await
}

#[tauri::command]
pub async fn web_view_close(services: State<'_, Arc<Services>>, view: u64) -> Result<(), ApiError> {
    partnerit_services::web_view::web_view_close(services.inner(), view).await
}

#[tauri::command]
pub async fn web_view_input(services: State<'_, Arc<Services>>, name: String, events: Vec<UserInput>) -> Result<usize, ApiError> {
    partnerit_services::web_view::web_view_input(services.inner(), name, events).await
}

#[tauri::command]
pub async fn web_view_resize(services: State<'_, Arc<Services>>, name: String, width: u32, height: u32) -> Result<(), ApiError> {
    partnerit_services::web_view::web_view_resize(services.inner(), name, width, height).await
}

#[tauri::command]
pub async fn web_select_options(services: State<'_, Arc<Services>>, name: String) -> Result<Option<SelectView>, ApiError> {
    partnerit_services::web_view::web_select_options(services.inner(), name).await
}

#[tauri::command]
pub async fn web_select_choose(services: State<'_, Arc<Services>>, name: String, reference: String, index: usize) -> Result<(), ApiError> {
    partnerit_services::web_view::web_select_choose(services.inner(), name, reference, index).await
}

#[tauri::command]
pub async fn web_dialog_answer(services: State<'_, Arc<Services>>, name: String, accept: bool, text: Option<String>) -> Result<(), ApiError> {
    partnerit_services::web_view::web_dialog_answer(services.inner(), name, accept, text).await
}
