//! The page's commands of the core: each command of the services (`partnerit_services::dispatch::COMMANDS`) and the
//! core's own ones ([`CORE_COMMANDS`]) is passed to the local core as `ui.call {command, args}` with the page's
//! arguments unchanged, and the core's result or error goes back to the page as the command's own. One invoke handler
//! does it for all of them ([`handles`], [`invoke`]); the page keeps the names and shapes it always used.
//!
//! What does not travel as `ui.call`:
//! - `terminal_subscribe` and `terminal_ack` are the window's own commands (`terminals.rs`): a terminal is a byte stream
//!   of the link.
//! - The answers to the core's questions (`prompt_answer`, `prompt_notice_dismiss`, `rdp_prompt_answer`,
//!   `vnc_prompt_answer`, `web_prompt_answer`, `approval_decide`) become the answers of the link questions they belong
//!   to ([`crate::core_link::CoreLink::answer_queue`]), so a typed value travels only in the link's zeroed answer frame.
//!   A web answer that also changes the account goes as the command itself, since the link's answer has no field for
//!   the account (`partnerit-core/src/link_ui.rs`).
//! - `approval_picture` answers the page with the picture's bytes (the core answers `{png: <base64>}`).
//!
//! The desktop views (`rdp_view_open`, `vnc_view_open`, `web_view_open`, `display_view_open` and their acknowledgements) are frame streams of
//! the link; until the window opens them as such, the core answers their commands with `stream_command`.

use crate::core_link::{CoreLink, PageError};
use base64::Engine as _;
use partnerit_link::Secret;
use serde_json::Value;
use std::sync::Arc;
use tauri::ipc::{Invoke, InvokeBody, InvokeError, InvokeResponseBody};
use tauri::{Manager as _, Runtime};

/// The commands of the core program itself (`partnerit-core/src/requests.rs`).
pub const CORE_COMMANDS: &[&str] = &["core_end_all", "core_refused_steps", "core_refused_steps_clear"];

/// The commands the window answers itself although the services' table names them.
const WINDOW_OWN: &[&str] = &["terminal_subscribe", "terminal_ack"];

/// Whether the page's command `name` goes to the core.
pub fn handles(name: &str) -> bool {
    !WINDOW_OWN.contains(&name) && (partnerit_services::dispatch::COMMANDS.contains(&name) || CORE_COMMANDS.contains(&name))
}

/// Passes one command of the page to the core and answers the page with the core's result.
pub fn invoke<R: Runtime>(invoke: Invoke<R>) {
    let command = invoke.message.command().to_string();
    let link = invoke.message.webview().app_handle().state::<Arc<CoreLink>>().inner().clone();
    let args = match invoke.message.payload() {
        InvokeBody::Json(v) => v.clone(),
        InvokeBody::Raw(_) => {
            invoke.resolver.reject(PageError::new("invalid_arguments"));
            return;
        }
    };
    invoke.resolver.respond_async_serialized(async move {
        forward(&link, &command, args).await.map_err(|e| InvokeError(serde_json::to_value(e).unwrap_or(Value::Null)))
    });
}

async fn forward(link: &CoreLink, command: &str, mut args: Value) -> Result<InvokeResponseBody, PageError> {
    if let Some((queue, choice)) = answer_of(command, &args) {
        let item = args.get("id").cloned().unwrap_or(Value::Null);
        // The typed value leaves the page's arguments before anything else sees them.
        let value = args.as_object_mut().and_then(|a| a.remove("value")).and_then(|v| match v {
            Value::String(s) => Some(Secret::new(s)),
            _ => None,
        });
        if link.answer_queue(queue, &item, &choice, value).await? {
            return Ok(InvokeResponseBody::Json("null".into()));
        }
    }
    let raw = link.call(command, &serde_json::value::to_raw_value(&args).expect("serialises")).await?;
    if command == "approval_picture" {
        let png = serde_json::from_str::<Value>(raw.get())
            .ok()
            .and_then(|v| v.get("png").and_then(Value::as_str).and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok()))
            .ok_or_else(|| PageError::new("parse_error"))?;
        return Ok(InvokeResponseBody::Raw(png));
    }
    Ok(InvokeResponseBody::Json(raw.get().to_string()))
}

/// The queue and the choice of a page command that answers a question of the core; `None` for every other command
/// (and for a web answer that changes the account).
fn answer_of(command: &str, args: &Value) -> Option<(&'static str, String)> {
    let choice = || args.get("choice").and_then(Value::as_str).map(str::to_string);
    match command {
        "prompt_answer" => Some(("ssh", choice()?)),
        "prompt_notice_dismiss" => Some(("ssh_notice", "dismiss".into())),
        "rdp_prompt_answer" => Some(("rdp", choice()?)),
        "vnc_prompt_answer" => Some(("vnc", choice()?)),
        "web_prompt_answer" if args.get("account").is_none_or(Value::is_null) => Some(("web", choice()?)),
        "approval_decide" => Some(("approvals", args.get("decision").and_then(Value::as_str)?.to_string())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_core_s_commands_go_to_the_core_and_the_streams_stay_in_the_window() {
        for c in ["sessions_list", "terminal_open", "terminal_input", "approval_decide", "core_end_all", "kb_overview", "agent_clis", "display_sessions", "display_view_input"] {
            assert!(handles(c), "{c}");
        }
        for c in ["terminal_subscribe", "terminal_ack", "app_state", "get_locale", "selftest_report", "desktop_theme_get"] {
            assert!(!handles(c), "{c}");
        }
    }

    #[test]
    fn answers_name_their_queue_and_choice() {
        assert_eq!(answer_of("prompt_answer", &json!({"id": 3, "choice": "text", "value": "x"})), Some(("ssh", "text".into())));
        assert_eq!(answer_of("prompt_notice_dismiss", &json!({"id": 4})), Some(("ssh_notice", "dismiss".into())));
        assert_eq!(answer_of("approval_decide", &json!({"id": "a1", "decision": "approve"})), Some(("approvals", "approve".into())));
        assert_eq!(answer_of("web_prompt_answer", &json!({"id": 5, "choice": "ok", "account": null})), Some(("web", "ok".into())));
        assert_eq!(answer_of("web_prompt_answer", &json!({"id": 5, "choice": "ok", "account": "a"})), None, "the account goes with the command");
        assert_eq!(answer_of("sessions_list", &json!({})), None);
    }
}
