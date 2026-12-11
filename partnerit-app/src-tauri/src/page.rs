//! Every event the window sends to the page goes through [`emit`], so the self-test can keep a copy of what the page
//! was told and prove that no typed answer was in it. The services (`partnerit-services`) reach the page through
//! [`WindowUi`], which sends through the same function, and their streams through [`PageChannel`].

use partnerit_services::ui::{Frame, FrameSink, SinkClosed, UiPort};
use serde::Serialize;
use serde_json::value::RawValue;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter};

pub fn emit<S: Serialize + Clone>(app: &AppHandle, event: &str, payload: S) {
    crate::selftest::record_event(event, &payload);
    let _ = app.emit(event, payload);
}

/// The services' port on this window's page.
pub struct WindowUi(pub AppHandle);

impl UiPort for WindowUi {
    fn emit(&self, event: &str, payload: &RawValue) {
        emit(&self.0, event, payload);
    }
}

/// One Tauri channel of the page (a terminal's bytes, a desktop view's frames) as the services' sink.
pub struct PageChannel(pub Channel<InvokeResponseBody>);

impl FrameSink for PageChannel {
    fn send(&self, frame: Frame) -> Result<(), SinkClosed> {
        let body = match frame {
            Frame::Json(text) => InvokeResponseBody::Json(text),
            Frame::Raw(bytes) => InvokeResponseBody::Raw(bytes),
        };
        self.0.send(body).map_err(|_| SinkClosed)
    }
}
