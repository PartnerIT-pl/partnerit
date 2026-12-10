//! Every event the window sends to the page goes through [`emit`], so the self-test can keep a copy of what the page
//! was told and prove that no typed answer was in it.

use serde::Serialize;
use tauri::{AppHandle, Emitter};

pub fn emit<S: Serialize + Clone>(app: &AppHandle, event: &str, payload: S) {
    crate::selftest::record_event(event, &payload);
    let _ = app.emit(event, payload);
}
