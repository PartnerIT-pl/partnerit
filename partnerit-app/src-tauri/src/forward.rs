//! The page's commands of the cores: every command that is not the window's own (`main.rs`, [`handles`]) is passed to
//! a core as `ui.call {command, args}`, and the core's result or error goes back to the page as the command's own
//! ([`invoke`]). The page names the core in the argument `coreId` (its id on the list of cores), which the window takes
//! out of the arguments; a command without it goes to the active core (`links.rs`). The other arguments go unchanged. The core knows its commands; one it does not know is refused there
//! (`unknown_command`). Which commands the page may call at all is the permission `page-commands`, made at build time
//! from the window's list and the core's (`build.rs`): Tauri refuses a command that is in neither before it gets here.
//!
//! What does not travel as `ui.call`:
//! - The streams are the window's own commands: a terminal is a byte stream of the link (`terminal_subscribe`,
//!   `terminal_ack`, `terminals.rs`), a desktop view a frame stream (`<kind>_view_open`, `_ack`, `_input`, `_close`,
//!   `views.rs`).
//! - The answers to the core's questions (`prompt_answer`, `prompt_notice_dismiss`, `rdp_prompt_answer`,
//!   `vnc_prompt_answer`, `console_prompt_answer`, `web_prompt_answer`, `sessions_prompt_answer`, `approval_decide`) become the answers of the
//!   link questions they belong to ([`crate::core_link::CoreLink::answer_queue`]), so a typed value travels only in the
//!   link's zeroed answer frame. A web answer that also changes the account, and a hand-over grant that shares earlier
//!   terminal lines (`shareLines` above 0), go as the command itself, since the link's answer has no field for the
//!   account or the number (`partnerit-core/src/link_ui.rs`).
//! - `approval_picture` answers the page with the picture's bytes (the core answers `{png: <base64>}`).
//! - The window's own RDP questions (the logon of an RDP link, `rdp_link.rs`) use the commands of a core's RDP
//!   questions: `rdp_prompt_answer` for one of their ids is answered in the window, for a question of the named core
//!   only, and the window adds them to the core's answer to `rdp_prompts_pending` (the page keeps one list per core).
//! - The result of a Microsoft sign-in (an RDP question of the kind `entra`) is sent by the window (`entra_view.rs`). The
//!   page can only cancel such a question; a text from it is refused.

use crate::core_link::{CoreLink, PageError};
use crate::links::Links;
use base64::Engine as _;
use partnerit_link::Secret;
use serde_json::Value;
use std::sync::Arc;
use tauri::ipc::{Invoke, InvokeBody, InvokeError, InvokeResponseBody};
use tauri::{Manager as _, Runtime};

/// Whether the page's command `name` goes to the core: it is none of the window's own commands `own` (the paths the
/// window's handler names, `main.rs`). Plugin commands (`plugin:…`) never reach the application's handler.
pub fn handles(own: &[&str], name: &str) -> bool {
    !own.iter().any(|path| command_name(path) == name)
}

/// The command name of a handler's path (`terminals :: terminal_ack` is `terminal_ack`).
fn command_name(path: &str) -> &str {
    path.rsplit(':').next().unwrap_or(path).trim()
}

/// The argument by which the page names the core of a command.
pub const CORE_ARG: &str = "coreId";

/// Takes the core the page named out of a command's arguments.
fn take_core(args: &mut Value) -> Option<String> {
    args.as_object_mut().and_then(|a| a.remove(CORE_ARG)).and_then(|v| v.as_str().map(str::to_string))
}

/// Passes one command of the page to its core and answers the page with the core's result.
pub fn invoke<R: Runtime>(invoke: Invoke<R>) {
    let command = invoke.message.command().to_string();
    let links = invoke.message.webview().app_handle().state::<Arc<Links>>().inner().clone();
    let mut args = match invoke.message.payload() {
        InvokeBody::Json(v) => v.clone(),
        InvokeBody::Raw(_) => {
            invoke.resolver.reject(PageError::new("invalid_arguments"));
            return;
        }
    };
    let core = take_core(&mut args);
    let named = links.core_or_active(core.as_deref());
    // A tab, or a question, that another window has (`tab_windows.rs`): before the command reaches a core.
    let refused = invoke.message.webview().app_handle().try_state::<Arc<crate::tab_windows::TabWindows>>().and_then(|t| t.refuses(invoke.message.webview_ref().label(), named.as_deref(), &command, &args));
    if let Some(e) = refused {
        invoke.resolver.reject(e);
        return;
    }
    if let Some(answer) = crate::rdp_link::window_command(links.shared().rdp().prompts(), named.as_deref(), &command, &mut args) {
        match answer {
            Ok(v) => invoke.resolver.resolve(v),
            Err(e) => invoke.resolver.reject(e),
        }
        return;
    }
    invoke.resolver.respond_async_serialized(async move {
        let routed = if command == "rdp_prompts_pending" {
            rdp_pending(&links, core, args).await
        } else {
            match links.route(core.as_deref()) {
                Ok(link) => forward(&link, &command, args).await,
                Err(e) => Err(e),
            }
        };
        routed.map_err(|e| InvokeError(serde_json::to_value(e).unwrap_or(Value::Null)))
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

/// The page's `rdp_prompts_pending`: the core's own RDP questions with the window's RDP questions of that core
/// (`rdp_link::RdpPrompts`, one list per core on the page).
async fn rdp_pending(links: &Links, core: Option<String>, args: Value) -> Result<InvokeResponseBody, PageError> {
    let prompts = links.shared().rdp().prompts().clone();
    let (id, asked, from_core) = match links.route(core.as_deref()) {
        Ok(link) => {
            let asked = prompts.asking(link.core_id());
            (Some(link.core_id().to_string()), asked, link.call_json("rdp_prompts_pending", args).await)
        }
        Err(e) => (core.or_else(|| links.active_id()), 0, Err(e)),
    };
    let view = match id {
        Some(id) => prompts.pending(&id, asked, from_core)?,
        None => from_core?,
    };
    Ok(InvokeResponseBody::Json(view.to_string()))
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
        "console_prompt_answer" => Some(("console", choice()?)),
        "web_prompt_answer" if args.get("account").is_none_or(Value::is_null) => Some(("web", choice()?)),
        "sessions_prompt_answer" if args.get("shareLines").is_none_or(|n| n.is_null() || n.as_u64() == Some(0)) => Some(("sessions", choice()?)),
        "approval_decide" => Some(("approvals", args.get("decision").and_then(Value::as_str)?.to_string())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_core_s_commands_go_to_the_core_and_the_window_s_stay_in_the_window() {
        let own = ["get_locale", "terminals :: terminal_ack", "views :: rdp_view_open", "app_state::app_state"];
        for c in ["sessions_list", "terminal_open", "terminal_input", "approval_decide", "core_end_all", "kb_overview", "display_sessions", "web_view_resize"] {
            assert!(handles(&own, c), "{c}");
        }
        for c in ["get_locale", "terminal_ack", "rdp_view_open", "app_state"] {
            assert!(!handles(&own, c), "{c}");
        }
    }

    #[test]
    fn the_core_of_a_command_leaves_its_arguments() {
        let mut args = json!({ "coreId": "wss:op@jump:7443", "name": "s1" });
        assert_eq!(take_core(&mut args).as_deref(), Some("wss:op@jump:7443"));
        assert_eq!(args, json!({ "name": "s1" }), "the core receives the page's other arguments unchanged");
        let mut none = json!({ "name": "s1" });
        assert_eq!(take_core(&mut none), None);
        assert_eq!(take_core(&mut Value::Null), None);
    }

    #[test]
    fn answers_name_their_queue_and_choice() {
        assert_eq!(answer_of("prompt_answer", &json!({"id": 3, "choice": "text", "value": "x"})), Some(("ssh", "text".into())));
        assert_eq!(answer_of("prompt_notice_dismiss", &json!({"id": 4})), Some(("ssh_notice", "dismiss".into())));
        assert_eq!(answer_of("approval_decide", &json!({"id": "a1", "decision": "approve"})), Some(("approvals", "approve".into())));
        assert_eq!(answer_of("web_prompt_answer", &json!({"id": 5, "choice": "ok", "account": null})), Some(("web", "ok".into())));
        assert_eq!(answer_of("web_prompt_answer", &json!({"id": 5, "choice": "ok", "account": "a"})), None, "the account goes with the command");
        assert_eq!(answer_of("sessions_prompt_answer", &json!({"id": 6, "choice": "grant"})), Some(("sessions", "grant".into())));
        assert_eq!(answer_of("sessions_prompt_answer", &json!({"id": 6, "choice": "grant", "shareLines": 0})), Some(("sessions", "grant".into())));
        assert_eq!(answer_of("sessions_prompt_answer", &json!({"id": 6, "choice": "grant", "shareLines": 20})), None, "the number goes with the command");
        assert_eq!(answer_of("sessions_list", &json!({})), None);
    }
}
