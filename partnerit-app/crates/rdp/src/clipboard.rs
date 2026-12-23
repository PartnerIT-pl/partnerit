//! Clipboard (CLIPRDR), text only. The local side is a value held by the library ([`ClipShared`]), not the desktop
//! clipboard of the machine the application runs on.
//!
//! Port of the RDP spike's backend (`docs/spikes/rdp.md`; the spike's code was removed after its findings were recorded): backend callbacks cannot call the channel, so they send
//! `ClipboardMessage`s that the session task turns into PDUs. A text the session copies is fetched at once (as in the
//! spike), so reading it is a lookup that at most waits for a fetch in flight.

use std::sync::{Arc, Mutex};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse,
    FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use tokio::sync::mpsc;

/// The default limit on clipboard text, in UTF-8 bytes.
pub const DEFAULT_CLIPBOARD_LIMIT: usize = 1024 * 1024;

#[derive(Debug, Default)]
pub(crate) struct ClipState {
    pub ready: bool,
    /// Text the client offers to the session.
    pub local: Option<String>,
    /// The last text received from the session.
    pub remote: Option<String>,
    /// A fetch of the session's text is in flight.
    pub remote_pending: bool,
    /// The last text the session offered was larger than the limit (dropped).
    pub remote_too_large: bool,
    /// Counts changes, so the session task can tell waiters that something changed.
    pub version: u64,
}

#[derive(Debug)]
pub(crate) struct ClipShared {
    pub state: Mutex<ClipState>,
    pub limit: usize,
}

impl ClipShared {
    pub(crate) fn new(limit: usize) -> Arc<ClipShared> {
        Arc::new(ClipShared { state: Mutex::new(ClipState::default()), limit })
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, ClipState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[derive(Debug)]
pub(crate) struct ClipBackend {
    tx: mpsc::UnboundedSender<ClipboardMessage>,
    shared: Arc<ClipShared>,
}

impl ClipBackend {
    pub(crate) fn new(tx: mpsc::UnboundedSender<ClipboardMessage>, shared: Arc<ClipShared>) -> ClipBackend {
        ClipBackend { tx, shared }
    }
}

ironrdp_core::impl_as_any!(ClipBackend);

impl CliprdrBackend for ClipBackend {
    fn temporary_directory(&self) -> &str {
        // File transfer through the clipboard is not offered (no file formats), so this is never used.
        ".cliprdr-unused"
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {
        let mut s = self.shared.lock();
        s.ready = true;
        s.version += 1;
    }

    fn on_request_format_list(&mut self) {
        // Announce what the local clipboard holds (nothing yet, or a text set before the channel was ready).
        let formats = if self.shared.lock().local.is_some() {
            vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
        } else {
            Vec::new()
        };
        let _ = self.tx.send(ClipboardMessage::SendInitiateCopy(formats));
    }

    fn on_process_negotiated_capabilities(&mut self, _capabilities: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let text = available_formats.iter().any(|f| f.id == ClipboardFormatId::CF_UNICODETEXT);
        {
            let mut s = self.shared.lock();
            s.remote_pending = text;
            s.version += 1;
            if !text {
                // The session copied something that is not text: there is no remote text any more.
                s.remote = None;
                s.remote_too_large = false;
            }
        }
        if text {
            let _ = self.tx.send(ClipboardMessage::SendInitiatePaste(ClipboardFormatId::CF_UNICODETEXT));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let response = match (&self.shared.lock().local, request.format) {
            (Some(text), ClipboardFormatId::CF_UNICODETEXT) => OwnedFormatDataResponse::new_unicode_string(text),
            _ => OwnedFormatDataResponse::new_error(),
        };
        let _ = self.tx.send(ClipboardMessage::SendFormatData(response));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        {
            let mut s = self.shared.lock();
            s.remote_pending = false;
            s.version += 1;
            if !response.is_error() {
                // Every UTF-16 unit is at least one byte of UTF-8, so a text of more units than the limit is too large
                // whatever it holds: it is dropped before it is converted (three times its characters in memory).
                let data = response.data();
                let units = data.chunks_exact(2).position(|u| u == [0, 0]).unwrap_or(data.len() / 2);
                if units > self.shared.limit {
                    s.remote = None;
                    s.remote_too_large = true;
                    return;
                }
                match response.to_unicode_string() {
                    Ok(text) if text.len() <= self.shared.limit => {
                        s.remote = Some(text);
                        s.remote_too_large = false;
                    }
                    Ok(_) => {
                        s.remote = None;
                        s.remote_too_large = true;
                    }
                    Err(e) => tracing::debug!("clipboard data from the session is not UTF-16 text: {e}"),
                }
            }
        }
    }

    fn on_file_contents_request(&mut self, _request: FileContentsRequest) {}

    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, _data_id: LockDataId) {}

    fn on_unlock(&mut self, _data_id: LockDataId) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_above_the_limit_is_dropped_and_said_to_be_too_large() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let shared = ClipShared::new(10);
        let mut b = ClipBackend::new(tx, shared.clone());
        let mut got = |text: &str| {
            b.on_format_data_response(OwnedFormatDataResponse::new_unicode_string(text));
            let s = shared.lock();
            (s.remote.clone(), s.remote_too_large)
        };
        assert_eq!(got("0123456789"), (Some("0123456789".into()), false));
        assert_eq!(got("0123456789x"), (None, true));
        // Below the limit in characters, above it in UTF-8 bytes.
        assert_eq!(got("żółćżółć"), (None, true));
        assert_eq!(got("short"), (Some("short".into()), false));
        // What follows the end mark is not text and does not count.
        let mut data = b"o\0k\0\0\0".to_vec();
        data.resize(1000, 7);
        b.on_format_data_response(FormatDataResponse::new_data(data));
        assert_eq!(shared.lock().remote.as_deref(), Some("ok"));
    }
}
