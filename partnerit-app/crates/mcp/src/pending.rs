//! Answers of calls that have not done their work yet, and that is not a failure (job-mltw).
//!
//! A command held for the user's approval, a background job that still runs when `wait` reaches its limit, a login the
//! user has not finished, a session the user has paused: in each the agent did nothing wrong and the next step is
//! known. Deliberate difference from the original (`~/Projekty/GIT/harness`, `tmux.sh` and `rdp.sh`): there these
//! were non-zero exit codes, and the first port returned them as MCP errors (`isError: true`). Claude Code shows every
//! error result as a failed tool call, so a week of real use showed 150 "failed" calls that had only waited for the
//! user (owner's log analysis, 2026-12-22). They are now normal results; the audit record still says what happened
//! (`{"status": "pending", "code": ...}`, never plain `ok`).
//!
//! The text has three parts, so that the first line alone says what did not happen:
//!
//! ```text
//! NOT RUN — held for the user's approval (approval ap-...).
//!
//! { ...the same JSON object the error carried before: "error": "<code>", "exit_code", "message", ... }
//!
//! Next: ...
//! ```
//!
//! The JSON keeps its `error` field (the machine-readable code) and every other field in the form agents and tests
//! read today. [`json_block`] finds it again.

use serde_json::Value;

/// The code of a call held for the user's approval.
pub const HELD_FOR_APPROVAL: &str = "held_for_approval";

/// What a tool layer keeps beside a failure value to return it as a pending answer instead of an error: the headline
/// and the next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// The first line: what did not happen yet (`NOT RUN — ...`, `STILL RUNNING — ...`).
    pub headline: String,
    /// What the agent does next, or `None` when the JSON's message already says it.
    pub next: Option<String>,
}

impl Note {
    pub fn new(headline: impl Into<String>, next: Option<String>) -> Note {
        Note { headline: headline.into(), next }
    }

    /// The pending result for `code` with the JSON object `json`.
    pub fn output(&self, code: &str, json: &Value) -> crate::ToolOutput {
        crate::ToolOutput::pending(code, answer(&self.headline, json, self.next.as_deref()))
    }
}

/// The text of a pending answer: the headline, the JSON object, and the next step when there is one.
pub fn answer(headline: &str, json: &Value, next: Option<&str>) -> String {
    let mut out = format!("{headline}\n\n{}", serde_json::to_string_pretty(json).unwrap_or_default());
    if let Some(n) = next.filter(|n| !n.is_empty()) {
        out.push_str("\n\n");
        out.push_str(n);
    }
    out
}

/// Where the JSON object of a tool's text is: the whole text, or the object between a [`answer`]'s headline and its
/// next step. `None` when the text holds no object.
pub fn json_block(text: &str) -> Option<std::ops::Range<usize>> {
    let start = if text.starts_with('{') { 0 } else { text.find("\n{")? + 1 };
    let end = if text.ends_with('}') { text.len() } else { text.rfind("\n}")? + 2 };
    (start < end).then_some(start..end)
}

/// The JSON of a tool's text, parsed: the whole text when it is JSON, else the object of a pending answer
/// ([`json_block`]).
pub fn parse(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok().or_else(|| json_block(text).and_then(|r| serde_json::from_str(&text[r]).ok()))
}

/// [`held`] as a [`Note`].
pub fn held_note(approval: &str, state: &str) -> Note {
    let (headline, next) = held(approval, state);
    Note::new(headline, Some(next))
}

/// The headline and the next step of a held call. `state` is the approval's state as the JSON carries it (`pending`,
/// or `approved` when the user already approved an identical call that was not repeated yet).
pub fn held(approval: &str, state: &str) -> (String, String) {
    if state == "approved" {
        (
            format!("NOT RUN — the user already approved this call (approval {approval}), but it has not run yet."),
            format!("Next: repeat exactly this call with `approval` set to \"{approval}\"; the approval is valid once."),
        )
    } else {
        (
            format!("NOT RUN — held for the user's approval (approval {approval})."),
            format!(
                "Next: call approval_wait with approval_id \"{approval}\". If it reports approved, repeat exactly this call with `approval` set to \"{approval}\". Do not run the command another way."
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_json_of_an_answer_is_found_again() {
        let v = json!({"error": "held_for_approval", "approval": "ap-1", "message": "a\n}\n{ b"});
        let (h, n) = held("ap-1", "pending");
        let t = answer(&h, &v, Some(&n));
        assert!(t.starts_with("NOT RUN — held for the user's approval (approval ap-1)."), "{t}");
        assert!(t.ends_with("repeat exactly this call with `approval` set to \"ap-1\". Do not run the command another way."), "{t}");
        assert_eq!(parse(&t), Some(v.clone()));
        assert_eq!(parse(&serde_json::to_string_pretty(&v).unwrap()), Some(v.clone()));
        assert_eq!(parse(&answer("STILL RUNNING", &v, None)), Some(v));
        assert_eq!(parse("plain text"), None);
    }

    #[test]
    fn an_approved_hold_says_how_to_run_it() {
        let (h, n) = held("ap-2", "approved");
        assert!(h.starts_with("NOT RUN — the user already approved"), "{h}");
        assert!(n.contains("`approval` set to \"ap-2\""), "{n}");
    }
}
