//! The clipboard text of RDP, VNC and display sessions between the window's person and the session (work package 9.11).
//! A web session has a part of this too, see `web_clipboard_get` below.
//! The commands travel over the link as `ui.call` like every other command; the text is in their arguments and results
//! and nowhere else: never in an event, an audit record, a log or a tool result.
//!
//! - `rdp_clipboard_set({name, text})`, `vnc_clipboard_set({name, text})`, `display_clipboard_set({name, text})`: the
//!   person's text becomes the session's clipboard (its next paste). Text going to the session passes secret detection
//!   like every other text that reaches a session: a secret refuses it (`clipboard_secret` with the `rule`, an incident
//!   and an audit record `clipboard_blocked`). An RDP or VNC session takes it only while the agents are paused, as it
//!   takes input (`session_failed`, kind `not_paused`); a display session, like its input, always. Above the session's
//!   limit: `clipboard_too_large` with the `limit`. The result is `{replaced}`: characters the session could not take
//!   (RFB cut text is Latin-1, so a VNC or display session gets `?` for each other character); 0 for RDP.
//! - `rdp_clipboard_get({name})`, `vnc_clipboard_get({name})`, `display_clipboard_get({name})`: the text the session
//!   last copied: `{text}`, `null` when it has copied none.
//!
//! - `web_clipboard_get({name})`: the text the person just copied in the page: `{text}`, once; `null` when there is none.
//!   The view says when to ask (its message `{"type":"copied"}`, without the text). Only while the person has control
//!   (`session_failed`, kind `not_paused`); above 1 MiB: `clipboard_too_large` with the `limit`. The way to the page is an
//!   input event of the view, `paste` (`web_view.rs`), so that it stays in order with the keys around it.
//!
//! The audit records (`clipboard_set`, `clipboard_blocked`, `clipboard_read`) hold the length of the text, never the
//! text (`partnerit-desktop-tools`, `clipboard.rs`). The RDP worker's drive (`\\tsclient\ai`) is not a clipboard and is
//! not reachable from here.

use crate::error::ApiError;
use crate::services::Services;
use partnerit_desktop_tools::Fail;
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;

/// The result of a `*_clipboard_set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ClipboardSent {
    /// Characters the session could not take and got as `?`.
    pub replaced: usize,
}

/// The result of a `*_clipboard_get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClipboardText {
    pub text: Option<String>,
}

/// The page's error for a refused clipboard operation.
pub fn failed(f: Fail) -> ApiError {
    match f.kind {
        "clipboard_secret" => ApiError::with("clipboard_secret", json!({ "rule": f.data.get("rule").cloned().unwrap_or_default() })),
        "too_large" => ApiError::with("clipboard_too_large", json!({ "limit": f.data.get("limit").cloned().unwrap_or_default() })),
        kind => ApiError::with("session_failed", json!({ "kind": kind, "detail": f.message })),
    }
}

pub async fn rdp_clipboard_set(services: &Arc<Services>, name: String, text: String) -> Result<ClipboardSent, ApiError> {
    let r = services.require()?;
    r.rdp.mgr.user_clipboard_set(&name, &text).await.map_err(failed)?;
    Ok(ClipboardSent { replaced: 0 })
}

pub async fn rdp_clipboard_get(services: &Arc<Services>, name: String) -> Result<ClipboardText, ApiError> {
    let r = services.require()?;
    Ok(ClipboardText { text: r.rdp.mgr.user_clipboard_get(&name).await.map_err(failed)? })
}

pub async fn vnc_clipboard_set(services: &Arc<Services>, name: String, text: String) -> Result<ClipboardSent, ApiError> {
    let r = services.require()?;
    let replaced = r.vnc.mgr.user_clipboard_set(&name, &text).await.map_err(failed)?;
    Ok(ClipboardSent { replaced })
}

pub async fn vnc_clipboard_get(services: &Arc<Services>, name: String) -> Result<ClipboardText, ApiError> {
    let r = services.require()?;
    Ok(ClipboardText { text: r.vnc.mgr.user_clipboard_get(&name).map_err(failed)? })
}

pub async fn web_clipboard_get(services: &Arc<Services>, name: String) -> Result<ClipboardText, ApiError> {
    let r = services.require()?;
    Ok(ClipboardText { text: r.web.mgr.user_clipboard_get(&name).map_err(failed)? })
}
