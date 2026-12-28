//! The audit context of one web session and its custom audit records.
//!
//! The context is `partnerit_desktop_tools::DesktopCtx` with the transport `Transport::Web` (session key `web-<uid>`;
//! the host is the current page's origin, [`WebCtx::set_host`]). Until job-jmb this module was a copy of it, because
//! the desktop tools' `Transport` named only RDP and VNC; leases and redaction were copies too (`lease.rs`,
//! `shield.rs`, now `partnerit_desktop_tools::lease` and `partnerit_desktop_tools::shield` over
//! `partnerit-tool-common`).
//!
//! # Audit records
//!
//! Custom kinds go as `Event::Unknown` (the writer redacts every string in them), as the RDP tools' do. A URL is
//! always recorded as origin and path ([`partnerit_web::origin_and_path`]): the query and the fragment carry tokens.
//! A text of the page is cut when it is long. Every record carries the acting conversation (when an agent acted), the session key `web-<uid>` and the session's
//! name in `data.session`.
//!
//! | kind | when | data |
//! |---|---|---|
//! | `web_opened` + `session_opened` | `tmux_web_open` started the browser | url, origin, purpose, browser, version |
//! | `web_navigated` | a top-level document was requested (agent or page) and not refused | url (cut when long), cause, redirect, by; `left_out`: how many records of the page above 60 a minute (refused ones too) are only counted |
//! | `web_origin_allowed` / `web_origin_refused` | the starting origin, the user's answer about a new one, or a later top-level request for a refused one | origin, by (`agent`, `user`, `timeout`, `no_operator_window`; `remembered`: the earlier refusal; `unanswered`: an earlier question nobody decided), cause, top_level |
//! | `web_click`, `web_key` | an agent's click or key | tab, origin (of the element's own document), `page_origin` for a frame of another site, role, name (key: the key), `activates`: the elements it acted on besides (role, name) |
//! | `web_text` | an agent typed into a field | role, name, length (never the text) |
//! | `web_select` | an agent chose an option | role, name, option |
//! | `web_dialog` | a script dialog opened, or the agent answered it | kind, outcome, by, text_length |
//! | `web_certificate` | a certificate question was answered | origin, fingerprint, changed, outcome, by |
//! | `web_secret_provided` / `web_secret_cancelled` | the user's answer to a password, one-time-code or HTTP authentication question | kind, origin (of the document that got the value; none when the field was gone before the question), page_origin when that is a frame, sandboxed when that is a frame or a sandboxed page, role, name, outcome (never the value) |
//! | `web_file_chooser`, `web_download` | the answer to a file chooser or a download | outcome, origin; file chooser: of the document that got the files, with page_origin and sandboxed as above |
//! | `web_tab` | a tab was opened, switched to or closed | action, by |
//! | `web_paused`, `web_resumed` | the user took control, or gave it back | by, user, edited_fields |
//! | `clipboard_set`, `clipboard_read` | the person pasted into the page, or their copy in it went to their computer | direction, length (never the text) |
//! | `web_user_asked` | `tmux_web_ask_user` | message, outcome |
//! | `web_input_blocked` | the guard refused an input (secret, or the gate not available) | tool, category, rule |
//! | `web_lease_refused` | another conversation holds the session | holder, idle_secs |
//! | `web_disconnect` | the agent or the user ended the session | by, user |
//! | `web_ended` + `session_closed` | the session ended | code (who or what ended it: the table in `desktop_view.rs`), reason |
//! | `lease_acquired`, `lease_released`, `lease_taken_over` | (typed events) | |
//! | `approval_*` | the approval gate's records (`partnerit-approvals`) | |
//!
//! What the user does while in control is not recorded, only the pause and the number of fields edited.
//!
//! A refused or failed tool call is also in the host's `tool_call_finished` record: its `outcome.code` is the refusal's
//! kind (`paused`, `locked`, `held_by_other_conversation`, `person_session_open`, `session_ended`, `element_changed`, ...),
//! the same word as the `error` field of the tool's result (`partnerit_desktop_tools::tool::done`).

use partnerit_audit::{Context, Writer};
use partnerit_desktop_tools::Transport;
use serde_json::Value;

pub use partnerit_desktop_tools::ctx::event;

/// The longest text in a record of a web session, in characters. Names, options, addresses and realms are the page's, and
/// the audit log writes no record above its limit (1 MiB): one cut record is worth more than none.
const MAX_RECORDED_TEXT: usize = 4000;

/// Writes one custom record for a session ([`partnerit_desktop_tools::ctx::record`]) with its texts cut at
/// [`MAX_RECORDED_TEXT`].
pub fn record(audit: &Writer, ctx: &WebCtx, kind: &str, data: Value) {
    partnerit_desktop_tools::ctx::record(audit, ctx, kind, cut_texts(data))
}

/// [`record`] with the context to write.
pub fn record_with(audit: &Writer, context: &Context, session: &str, kind: &str, data: Value) {
    partnerit_desktop_tools::ctx::record_with(audit, context, session, kind, cut_texts(data))
}

/// A text of a page for a record: at most `max` characters, with how many are missing. Secrets are taken out before the cut,
/// because the audit log would not recognise half of one.
pub(crate) fn cut_text(text: String, max: usize) -> String {
    if text.char_indices().nth(max).is_none() {
        return text;
    }
    let text = partnerit_secrets::redact(&text).text;
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}… ({} characters more)", &text[..i], text[i..].chars().count()),
        None => text,
    }
}

fn cut_texts(v: Value) -> Value {
    match v {
        Value::String(t) => Value::String(cut_text(t, MAX_RECORDED_TEXT)),
        Value::Array(a) => Value::Array(a.into_iter().map(cut_texts).collect()),
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, cut_texts(v))).collect()),
        other => other,
    }
}

/// What audit records and incidents of one web session need.
pub type WebCtx = partnerit_desktop_tools::DesktopCtx;

/// The context of a new web session: key `web-<uid>`, the starting page's origin as the host.
pub fn new_ctx(id: u64, name: &str, user_id: Option<String>, origin: &str) -> WebCtx {
    WebCtx::new(Transport::Web, id, name, user_id, origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_at_the_cut_is_taken_out_first() {
        let secret = format!("ghp_{}", "F4ke".repeat(9));
        let cut = cut_text(format!("{} {secret} rest", "a".repeat(30)), 45);
        assert!(!cut.contains("ghp_F4ke") && cut.contains("characters more"), "{cut}");
    }
}
