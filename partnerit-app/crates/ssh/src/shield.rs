//! Secret redaction of what the `tmux_ssh_*` tools return (plan, "Secret leak control", route "results of SSH tools";
//! work package 6.2), and the incidents of the SSH routes.
//!
//! Every tool result and every error leaves the manager through one [`Shield`]: each string of the JSON result
//! (command output, job log, screen, last lines, notes, error messages that quote the terminal) is redacted with the
//! session's [`RedactionContext`] (one per session, so the same secret keeps its number for the session's life), and
//! the hits of one result are grouped (same rule, same correlation key) into one incident each, with a count. What the
//! human sees in the session's terminal is not changed: it is their terminal. The protocol markers, the identity,
//! the gate's measurement lines and the working-directory probe are read from the raw text before anything is
//! redacted; only what is returned, shown in an approval report or written to the audit is redacted.
//!
//! How each output path is read, and why no part of a secret leaves at a boundary:
//! - `run`: the protocol hands over the command's whole output at once (the terminal's chunks are joined into
//!   logical lines before the end marker is seen), so the whole-text form is exact. The output is redacted *before*
//!   it is cut to [`crate::manager::MAX_OUTPUT_BYTES`], and the cut never splits a marker.
//! - `log`: there is no offset and no `follow` tool in this port; the pieces are successive tail windows of the log.
//!   A window is read with [`LOG_LEAD_LINES`] more lines than asked, redacted as a whole, and only the asked tail is
//!   returned, so a key block that starts just above the window is still seen with its first line. The last line of a
//!   running job that has no newline yet (a token printed in two halves) is withheld until it is complete or the
//!   job has ended.
//! - `capture`, `keys`, `send_raw` (the screen): read again from the screen model with [`SCREEN_LEAD_LINES`] more
//!   lines and redacted as a whole, then cut to the asked tail.
//! - Error texts: redacted as they are. The terminal's last line or last lines that errors, results and audit records
//!   quote are cut from the redacted screen ([`cut_tail`], job-5d5.6), so a line from the middle of a key block is
//!   part of the block's marker rather than a line the detector cannot recognise on its own.

use crate::audit::SessionCtx;
use crate::manager::Fail;
use partnerit_audit::{Reach, Reached};
use partnerit_secrets::{incident_id, HitGroups, Incident, IncidentSink, Occurrence, Origin, RedactionContext, Route, Where, Who};
use serde_json::Value;
use std::sync::{Arc, RwLock};

/// Extra log lines read above the asked window: a 4096-bit RSA key in PEM or OpenSSH form is about 50 lines, so its
/// `BEGIN` line is inside the lead when the window starts in its body. A block that starts further up is not seen
/// with its first line (see the report of work package 6.2); its marker-less body lines then pass unless another rule
/// catches them.
pub const LOG_LEAD_LINES: usize = 64;
/// Extra screen lines read above the asked window (in memory, so generous). Also the history read above the screen
/// for a cut of the last lines ([`cut_tail`]).
pub const SCREEN_LEAD_LINES: usize = 1000;

tokio::task_local! {
    /// The MCP tool call being served, set by the tool layer ([`crate::tools`]); incidents name it.
    pub(crate) static CALL: CallInfo;
}

/// The tool and the host's call id of the call being served.
#[derive(Debug, Clone)]
pub(crate) struct CallInfo {
    pub tool: String,
    pub call_id: String,
}

/// The tool call's origin for an incident: the call being served, or the manager's operation called directly
/// (the window, tests), with the call id `direct`.
pub(crate) fn origin(default_tool: &str) -> Origin {
    CALL.try_with(|c| Origin::ToolCall { tool: c.tool.clone(), call_id: c.call_id.clone() })
        .unwrap_or_else(|_| Origin::ToolCall { tool: default_tool.to_string(), call_id: "direct".into() })
}

/// The sink of the manager, replaceable at any time (the guards of existing sessions see the change).
pub(crate) struct SinkSlot(RwLock<Arc<dyn IncidentSink>>);

impl SinkSlot {
    pub(crate) fn new(sink: Arc<dyn IncidentSink>) -> Arc<SinkSlot> {
        Arc::new(SinkSlot(RwLock::new(sink)))
    }

    pub(crate) fn set(&self, sink: Arc<dyn IncidentSink>) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = sink;
    }

    pub(crate) fn record(&self, i: Incident) {
        let sink = self.0.read().unwrap_or_else(|p| p.into_inner()).clone();
        sink.record(i);
    }
}

/// A secret in a tool result reached neither the model nor a disk of the application through it (it is replaced
/// before both); it is on the host, where it was read. `disk` is unknown: the terminal's history of the core keeps
/// what the human sees.
pub(crate) const TOOL_RESULT_REACH: Reached = Reached { model: Reach::No, host: Reach::Yes, disk: Reach::Unknown };

/// The redaction of one tool result.
pub(crate) struct Shield {
    ctx: Option<Arc<SessionCtx>>,
    /// For a result without a session (a session that ended): a context of its own.
    own: Option<RedactionContext>,
    who: Who,
    where_: Where,
    tool: &'static str,
    groups: HitGroups<String>,
}

impl Shield {
    pub(crate) fn new(ctx: Option<Arc<SessionCtx>>, who: Who, where_: Where, tool: &'static str) -> Shield {
        Shield { ctx, own: None, who, where_, tool, groups: HitGroups::new() }
    }

    /// Redacts one text found in `field`.
    pub(crate) fn text(&mut self, field: &str, t: &str) -> String {
        let r = match &self.ctx {
            Some(c) => c.redact(t),
            None => self.own.get_or_insert_with(RedactionContext::new).redact(t),
        };
        for h in r.hits {
            self.groups.add(field.to_string(), h);
        }
        r.text
    }

    /// Redacts every string of `v` (object keys stay), naming each by its key.
    pub(crate) fn value(&mut self, field: &str, v: &mut Value) {
        match v {
            Value::String(s) => {
                let r = self.text(field, s);
                *s = r;
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.value(field, x)),
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    self.value(k, x);
                }
            }
            _ => {}
        }
    }

    /// Redacts a result or an error.
    pub(crate) fn result(&mut self, r: Result<Value, Fail>) -> Result<Value, Fail> {
        match r {
            Ok(mut v) => {
                self.value("result", &mut v);
                Ok(v)
            }
            Err(mut f) => {
                f.message = self.text("message", &f.message);
                self.value("error", &mut f.data);
                Err(f)
            }
        }
    }

    /// Records one incident per distinct secret of this result.
    pub(crate) fn finish(self, sink: &SinkSlot) {
        if self.groups.is_empty() {
            return;
        }
        let origin = origin(self.tool);
        for (field, hit, n) in self.groups.into_vec() {
            // A secret the session already reported (by an earlier result or by a cut) is not a second incident.
            if self.ctx.as_ref().is_some_and(|c| !c.first_report(hit.rule.id(), &hit.correlation)) {
                continue;
            }
            let mut i = Incident::from_hit(
                &hit,
                Occurrence {
                    id: incident_id(),
                    who: self.who.clone(),
                    where_: self.where_.clone(),
                    at: time::OffsetDateTime::now_utc(),
                    route: Route::ToolResult,
                    origin: origin.clone(),
                    field: Some(field),
                    reached: TOOL_RESULT_REACH,
                },
            );
            i.occurrences = n;
            sink.record(i);
        }
    }
}

/// The last `n` non-blank lines of a terminal's text (`lines`, oldest first), cut only after the whole text was
/// redacted with the session's numbering (job-5d5.6).
///
/// The detector recognises a private key by its block: one base64 line from the middle of a key, cut out on its own,
/// is not recognised (and a rule that flagged every long base64 line would flag ordinary data). So the terminal's
/// last line or last lines (the audit records of a connection, the refusal on a busy terminal, the errors that quote
/// `ssh`'s or `su`'s last lines) are taken from the redacted text, read with [`SCREEN_LEAD_LINES`] lines of the
/// history above the screen: a line inside a detected block is part of its marker.
///
/// The secrets whose marker is in the cut become incidents of the session (route tool result, the call being
/// served or the session's stream as the origin), once per secret for the session's life, shared with the tool results ([`Shield::finish`]): the same screen is cut for
/// an audit record and for the tool result of one operation, and again by every later status call while it shows, and
/// that is one secret on one screen. What the cut leaves out (the lead) is not reported: it was not quoted.
pub(crate) fn cut_tail(ctx: &SessionCtx, sink: &SinkSlot, field: &str, lines: &[String], n: usize) -> Vec<String> {
    let r = ctx.redact(&lines.join("\n"));
    let red: Vec<&str> = r.text.split('\n').collect();
    let kept: Vec<usize> = red.iter().enumerate().filter(|(_, l)| !l.trim().is_empty()).map(|(i, _)| i).collect();
    let kept = &kept[kept.len().saturating_sub(n)..];
    // `RedactedHit::line` counts from 1.
    let first = kept.first().map_or(u64::MAX, |i| *i as u64 + 1);
    let mut groups = HitGroups::new();
    for h in r.hits.into_iter().filter(|h| h.line >= first) {
        groups.add(field.to_string(), h);
    }
    if !groups.is_empty() {
        let (who, where_) = ctx.incident_parties(None);
        let origin = CALL
            .try_with(|c| Origin::ToolCall { tool: c.tool.clone(), call_id: c.call_id.clone() })
            .unwrap_or_else(|_| Origin::Stream { stream: ctx.session_key() });
        for (field, hit, count) in groups.into_vec() {
            if !ctx.first_report(hit.rule.id(), &hit.correlation) {
                continue;
            }
            let mut i = Incident::from_hit(
                &hit,
                Occurrence {
                    id: incident_id(),
                    who: who.clone(),
                    where_: where_.clone(),
                    at: time::OffsetDateTime::now_utc(),
                    route: Route::ToolResult,
                    origin: origin.clone(),
                    field: Some(field),
                    reached: TOOL_RESULT_REACH,
                },
            );
            i.occurrences = count;
            sink.record(i);
        }
    }
    kept.iter().map(|&i| red[i].to_string()).collect()
}

/// The last `n` lines of `text`, keeping a final newline.
pub(crate) fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = lines[lines.len().saturating_sub(n)..].join("\n");
    if text.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

/// A screen tail read with a lead-in: the notes `screen_tail` of `partnerit-term-proto` puts on top stay on top (the
/// "earlier lines omitted" note only when the asked window is not full), the body is redacted as a whole and cut to
/// the asked `n` lines.
pub(crate) fn screen(sh: &mut Shield, field: &str, raw: &str, n: usize) -> String {
    let (header, body) = match raw.split_once('\n') {
        Some((first, rest)) if first.starts_with("(earlier lines of the terminal") || first.starts_with("(note: the terminal history") => (Some(first), rest),
        _ => (None, raw),
    };
    let red = sh.text(field, body);
    let full = red.lines().count() > n;
    let mut out = String::new();
    if let Some(h) = header {
        if h.starts_with("(note:") || !full {
            out.push_str(h);
            out.push('\n');
        }
    }
    out.push_str(&last_lines(&red, n));
    out
}

/// A job log window read with [`LOG_LEAD_LINES`] more lines: `raw` is the text of `partnerit-term-proto`'s `job_log` (the
/// log's tail, then `--- status: ...`, glued to the last line when the log has no final newline). Returns the
/// redacted last `n` lines and the status line; the unfinished last line of a running job is withheld.
pub(crate) fn job_log(sh: &mut Shield, raw: &str, n: usize, finished: bool) -> String {
    let (body, status) = match raw.rfind("--- status: ") {
        Some(i) => (&raw[..i], &raw[i..]),
        None => (raw, ""),
    };
    let (complete, partial) = match body.rfind('\n') {
        _ if body.is_empty() || body.ends_with('\n') => (body, ""),
        Some(i) => (&body[..=i], &body[i + 1..]),
        None => ("", body),
    };
    let withheld = !partial.is_empty() && !finished;
    let red = sh.text("log", if withheld { complete } else { body });
    let mut out = last_lines(&red, n);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if withheld {
        out.push_str("(the last line of the log is still being written; it is shown once it is complete or the job has ended)\n");
    }
    out.push_str(status);
    out
}

/// Cuts a redacted text to at most `max` bytes on a character boundary, never inside a marker.
pub(crate) fn cut_redacted(mut s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    // A marker has no `[` inside: the last one before the cut opens the marker the cut may fall into.
    let open = format!("[{}:", partnerit_secrets::MARKER_WORD);
    if let Some(start) = s[..cut].rfind('[') {
        if s[start..].starts_with(&open) && s[start..].find(']').is_none_or(|e| start + e >= cut) {
            cut = start;
        }
    }
    s.truncate(cut);
    (s, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(seed: &str) -> String {
        ["gh", "p_", &seed.repeat(4)[..36]].concat()
    }

    fn shield() -> Shield {
        Shield::new(None, Who::default(), Where::default(), "tmux_ssh_log")
    }

    #[test]
    fn a_running_jobs_unfinished_line_is_withheld() {
        let t = token("FaKe0ExAmPlE1q7W9z2X");
        let (a, b) = t.split_at(20);
        let mut sh = shield();
        let out = job_log(&mut sh, &format!("before\n{a}--- status: RUNNING pid=7\n"), 50, false);
        assert!(!out.contains(a) && out.contains("before") && out.contains("still being written") && out.ends_with("--- status: RUNNING pid=7\n"), "{out}");
        let out = job_log(&mut sh, &format!("before\n{a}{b}\n--- status: FINISHED rc=0\n"), 50, true);
        assert!(!out.contains(a) && !out.contains(b) && out.contains("[REDACTED:github-token:1]"), "{out}");
        // Ended without a newline: the line is complete, and the status goes on its own line.
        let out = job_log(&mut sh, &format!("{a}{b}--- status: FINISHED rc=0\n"), 50, true);
        assert!(!out.contains(a) && out.contains("[REDACTED:github-token:1]\n--- status: FINISHED"), "{out}");
    }

    #[test]
    fn a_window_inside_a_key_block_is_caught_through_the_lead() {
        let dashes = "-".repeat(5);
        let body: Vec<String> = (0..20).map(|i| format!("{}{i:02}", "QUFBQUZha2VFeGFtcGxlS2V5Qm9keUxpbmU".repeat(2))).collect();
        let key = format!("{dashes}BEGIN OPENSSH PRIVATE KEY{dashes}\n{}\n{dashes}END OPENSSH PRIVATE KEY{dashes}\n", body.join("\n"));
        let raw = format!("start\n{key}after\n--- status: FINISHED rc=0\n");
        let mut sh = shield();
        // Asked for the last 5 lines: the window starts inside the key.
        let out = job_log(&mut sh, &raw, 5, true);
        assert!(body.iter().all(|l| !out.contains(l.as_str())), "{out}");
        assert!(out.contains("[REDACTED:private-key:1]"), "{out}");
    }

    #[test]
    fn screen_keeps_notes_and_cuts() {
        let t = token("ExAmPlE1q7W9z2XFaKe0");
        let mut sh = shield();
        let raw = format!("(earlier lines of the terminal predate the baseline; omitted)\n$ cat x\n{t}\n$ \n");
        // The rule replaces the token's value; the vendor prefix stays.
        assert_eq!(screen(&mut sh, "screen", &raw, 50), "(earlier lines of the terminal predate the baseline; omitted)\n$ cat x\nghp_[REDACTED:github-token:1]\n$ \n");
        assert_eq!(screen(&mut sh, "screen", &raw, 2), "ghp_[REDACTED:github-token:1]\n$ \n");
    }

    #[test]
    fn the_cut_never_splits_a_marker() {
        let s = format!("{}[REDACTED:github-token:1] tail", "x".repeat(10));
        assert_eq!(cut_redacted(s.clone(), 15), ("x".repeat(10), true));
        assert_eq!(cut_redacted(s.clone(), 35), (format!("{}[REDACTED:github-token:1]", "x".repeat(10)), true));
        assert_eq!(cut_redacted(s.clone(), 1000), (s, false));
    }
}
