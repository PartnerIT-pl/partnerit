//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::vnc_view`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::vnc_view::*;
use crate::desktop_view::ViewOpened;
use crate::error::ApiError;
use crate::services::Services;
use std::sync::Arc;
use tauri::State;
use tauri::ipc::{Channel, InvokeResponseBody};

#[tauri::command]
pub async fn vnc_view_open(services: State<'_, Arc<Services>>, name: String, on_frame: Channel<InvokeResponseBody>) -> Result<ViewOpened, ApiError> {
    partnerit_services::vnc_view::vnc_view_open(services.inner(), name, Arc::new(crate::page::PageChannel(on_frame))).await
}

#[tauri::command]
pub async fn vnc_view_ack(services: State<'_, Arc<Services>>, view: u64, count: u32) -> Result<(), ApiError> {
    partnerit_services::vnc_view::vnc_view_ack(services.inner(), view, count).await
}

#[tauri::command]
pub async fn vnc_view_close(services: State<'_, Arc<Services>>, view: u64) -> Result<(), ApiError> {
    partnerit_services::vnc_view::vnc_view_close(services.inner(), view).await
}

#[tauri::command]
pub async fn vnc_view_input(services: State<'_, Arc<Services>>, name: String, events: Vec<VncInput>) -> Result<usize, ApiError> {
    partnerit_services::vnc_view::vnc_view_input(services.inner(), name, events).await
}
