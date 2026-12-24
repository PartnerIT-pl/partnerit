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
//! - The output of a command that prints a secret with nothing beside it (`kubectl get secret … -o jsonpath`, job-cdhm) is
//!   known by the command: `run` gives it with the output, `log` finds it by the job's id, and on a screen the command stands
//!   above its output ([`SessionCtx::redact_screen`]), so a command that timed out is covered by the same reading.
//! - Error texts: redacted as they are. The terminal's last line or last lines that errors, results and audit records
//!   quote are cut from the redacted screen ([`cut_tail`], job-5d5.6), so a line from the middle of a key block is
//!   part of the block's marker rather than a line the detector cannot recognise on its own.

use crate::audit::SessionCtx;
use crate::manager::Fail;
use partnerit_classify::SecretOutput;
use partnerit_secrets::{incident_id, CorrelationKey, Detected, HitGroups, Occurrence, Origin, Redaction, Route};
use serde_json::Value;

pub(crate) use partnerit_tool_common::shield::{cut_redacted, subject, CallInfo, ShieldCtx, SinkSlot, ToolFail, CALL, TOOL_RESULT_REACH};

/// Extra log lines read above the asked window: a 4096-bit RSA key in PEM or OpenSSH form is about 50 lines, so its
/// `BEGIN` line is inside the lead when the window starts in its body. A window that starts inside a longer block has no first
/// line to know it by: [`inside_a_key`].
pub const LOG_LEAD_LINES: usize = 64;
/// Extra screen lines read above the asked window (in memory, so generous). Also the history read above the screen
/// for a cut of the last lines ([`cut_tail`]).
pub const SCREEN_LEAD_LINES: usize = 1000;

/// The redaction of one tool result: the shared shield (`partnerit-tool-common`, since job-yd4.9 (2); the RDP, VNC and
/// web tools had copies of this module's) over the SSH session's context. A secret the session already reported (by
/// an earlier result or by a cut of the terminal) is not a second incident ([`ShieldCtx::first_report`]).
pub(crate) type Shield = partnerit_tool_common::shield::Shield<SessionCtx>;

impl ShieldCtx for SessionCtx {
    fn redact(&self, text: &str) -> Redaction {
        SessionCtx::redact(self, text)
    }

    fn first_report(&self, rule: &str, key: &CorrelationKey) -> bool {
        SessionCtx::first_report(self, rule, key)
    }
}

impl ToolFail for Fail {
    fn parts_mut(&mut self) -> (&mut String, &mut Value) {
        (&mut self.message, &mut self.data)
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
    let r = ctx.redact_screen(&lines.join("\n"));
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
        let mut found = Vec::new();
        for (field, hit, count) in groups.into_vec() {
            if !ctx.first_report(hit.rule.id(), &hit.correlation) {
                continue;
            }
            let mut d = Detected::from_hit(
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
            d.incident.occurrences = count;
            found.push(d);
        }
        Detected::all_about(&mut found, subject());
        sink.record_all(found);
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
    let red = match sh.session().cloned() {
        Some(ctx) => sh.redacted(field, ctx.redact_screen(body)),
        None => sh.text(field, body),
    };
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

/// How many lines at the start of `text` belong to a key block whose first line is above it: up to an end line without its
/// beginning, or, when the block goes on through the whole lead, as long as the lines look like its body. `full`: the
/// window is as long as was asked for, so there may be more above it.
fn inside_a_key(text: &str, full: bool) -> usize {
    if !full {
        return 0;
    }
    let lines: Vec<&str> = text.lines().collect();
    if let Some(i) = lines.iter().position(|l| l.contains("-----") && l.contains(" PRIVATE KEY")) {
        if lines[i].contains("-----END ") {
            return i + 1;
        }
    }
    let body = |l: &&&str| {
        let l = l.trim();
        l.len() >= 60 && l.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    };
    let n = lines.iter().take_while(body).count();
    if n >= LOG_LEAD_LINES.min(lines.len()) { n } else { 0 }
}

/// A job log window read with [`LOG_LEAD_LINES`] more lines: `raw` is the text of `partnerit-term-proto`'s `job_log` (the
/// log's tail, then `--- status: ...`, glued to the last line when the log has no final newline). Returns the
/// redacted last `n` lines and the status line; the unfinished last line of a running job is withheld. `of`: what the job's
/// command prints, when that is a secret.
pub(crate) fn job_log(sh: &mut Shield, of: Option<&SecretOutput>, raw: &str, n: usize, finished: bool) -> String {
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
    let shown = if withheld { complete } else { body };
    // A detector knows a key by its first line.
    let key = inside_a_key(shown, body.lines().count() >= n + LOG_LEAD_LINES);
    let shown = &shown[shown.split_inclusive('\n').take(key).map(str::len).sum::<usize>()..];
    let red = match (sh.session().cloned(), of) {
        (Some(ctx), Some(of)) => sh.redacted("log", ctx.redact_as(of, shown)),
        _ => sh.text("log", shown),
    };
    let mut out = last_lines(&red, n);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if key > LOG_LEAD_LINES {
        out.insert_str(0, "(the lines above are left out: the window starts inside what looks like a private key)\n");
    }
    if withheld {
        out.push_str("(the last line of the log is still being written; it is shown once it is complete or the job has ended)\n");
    }
    out.push_str(status);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_secrets::{Where, Who};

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
        let out = job_log(&mut sh, None, &format!("before\n{a}--- status: RUNNING pid=7\n"), 50, false);
        assert!(!out.contains(a) && out.contains("before") && out.contains("still being written") && out.ends_with("--- status: RUNNING pid=7\n"), "{out}");
        let out = job_log(&mut sh, None, &format!("before\n{a}{b}\n--- status: FINISHED rc=0\n"), 50, true);
        assert!(!out.contains(a) && !out.contains(b) && out.contains("[REDACTED:github-token:1]"), "{out}");
        // Ended without a newline: the line is complete, and the status goes on its own line.
        let out = job_log(&mut sh, None, &format!("{a}{b}--- status: FINISHED rc=0\n"), 50, true);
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
        let out = job_log(&mut sh, None, &raw, 5, true);
        assert!(body.iter().all(|l| !out.contains(l.as_str())), "{out}");
        assert!(out.contains("[REDACTED:private-key:1]"), "{out}");
    }

    /// A key longer than the lead: the window has its body, and perhaps its end, but not its first line.
    #[test]
    fn a_window_inside_a_long_key_shows_nothing_of_it() {
        let dashes = "-".repeat(5);
        let body: Vec<String> = (0..200).map(|i| format!("{}{i:04}", "QUFBQUZha2VFeGFtcGxlS2V5Qm9keUxpbmU".repeat(2))[10..].to_string()).collect();
        let whole = format!("start\n{dashes}BEGIN RSA PRIVATE KEY{dashes}\n{}\n{dashes}END RSA PRIVATE KEY{dashes}\nafter\nlast\n", body.join("\n"));
        let lines: Vec<&str> = whole.lines().collect();
        for (end, n) in [(lines.len(), 5), (lines.len(), 40), (120, 10), (120, 40)] {
            let raw = format!("{}\n--- status: FINISHED rc=0\n", lines[end - n - LOG_LEAD_LINES..end].join("\n"));
            let out = job_log(&mut shield(), None, &raw, n, true);
            assert!(body.iter().all(|l| !out.contains(l.as_str())), "{end} {n}: {out}");
            assert_eq!(out.contains("after\nlast\n"), end == lines.len(), "{out}");
            assert!(out.contains("inside what looks like a private key"), "{out}");
        }
        // Long lines that are no key, and a short log of one key's body, are shown.
        let plain = format!("{}\n--- status: FINISHED rc=0\n", body[..30].join("\n"));
        assert!(job_log(&mut shield(), None, &plain, 40, true).contains(&body[29]));
    }

    /// The cut of the terminal reports as a tool result does: all in one call, and each secret once for the session's life.
    #[test]
    fn a_cut_of_the_terminal_reports_its_secrets_together_and_once() {
        struct Calls(std::sync::Mutex<Vec<usize>>);
        impl partnerit_secrets::IncidentSink for Calls {
            fn record(&self, _: partnerit_secrets::Incident) {
                self.0.lock().unwrap().push(1);
            }
            fn record_all(&self, detected: Vec<Detected>) {
                self.0.lock().unwrap().push(detected.len());
            }
        }
        let calls = std::sync::Arc::new(Calls(Default::default()));
        let sink = SinkSlot::new(calls.clone());
        let ctx = SessionCtx::with_uid(1, "uid-fake".into(), "ai-fake", None, "a.example.test");
        let lines: Vec<String> = (0..5).map(|i| format!("password=Fk9Q-EXAMPLE-CT{i}")).collect();
        for _ in 0..2 {
            assert!(!cut_tail(&ctx, &sink, "reason", &lines, 5).concat().contains("Fk9Q"));
        }
        assert_eq!(*calls.0.lock().unwrap(), [5]);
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
