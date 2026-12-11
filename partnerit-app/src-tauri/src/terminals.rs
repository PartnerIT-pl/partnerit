//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::terminals`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::terminals::*;
use crate::bundled_core::Manager;
use crate::error::ApiError;
use crate::gate::Gate;
use std::sync::Arc;
use tauri::State;
use tauri::ipc::{Channel, InvokeResponseBody};

#[tauri::command]
pub async fn core_ready(manager: State<'_, Arc<Manager>>) -> Result<(), ApiError> {
    partnerit_services::terminals::core_ready(manager.inner()).await
}

#[tauri::command]
pub async fn terminal_open(manager: State<'_, Arc<Manager>>, gate: State<'_, Arc<Gate>>, request: OpenRequest) -> Result<Opened, ApiError> {
    partnerit_services::terminals::terminal_open(manager.inner(), gate.inner(), request).await
}

#[tauri::command]
pub async fn terminal_subscribe( manager: State<'_, Arc<Manager>>, id: String, on_data: Channel<InvokeResponseBody>, ) -> Result<Subscribed, ApiError> {
    partnerit_services::terminals::terminal_subscribe(manager.inner(), id, Arc::new(crate::page::PageChannel(on_data))).await
}

#[tauri::command]
pub async fn terminal_ack(manager: State<'_, Arc<Manager>>, id: String, subscription: u64, count: u32) -> Result<(), ApiError> {
    partnerit_services::terminals::terminal_ack(manager.inner(), id, subscription, count).await
}

#[tauri::command]
pub async fn terminal_input( manager: State<'_, Arc<Manager>>, services: State<'_, Arc<crate::services::Services>>, id: String, data: String, ) -> Result<(), ApiError> {
    partnerit_services::terminals::terminal_input(manager.inner(), services.inner(), id, data).await
}

#[tauri::command]
pub async fn terminal_resize(manager: State<'_, Arc<Manager>>, id: String, cols: u16, rows: u16) -> Result<(), ApiError> {
    partnerit_services::terminals::terminal_resize(manager.inner(), id, cols, rows).await
}

#[tauri::command]
pub async fn terminal_close(manager: State<'_, Arc<Manager>>, services: State<'_, Arc<crate::services::Services>>, id: String) -> Result<(), ApiError> {
    partnerit_services::terminals::terminal_close(manager.inner(), services.inner(), id).await
}

#[tauri::command]
pub async fn terminal_list(manager: State<'_, Arc<Manager>>) -> Result<Vec<TerminalInfo>, ApiError> {
    partnerit_services::terminals::terminal_list(manager.inner()).await
}
