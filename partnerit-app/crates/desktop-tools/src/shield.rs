//! Secret redaction of what the desktop tools return (plan, "Secret leak control"), and the incidents of their routes.
//! Moved from `partnerit-rdp-tools` (a port of `partnerit-ssh`'s `shield` module, whose items are crate-private there): every string
//! of a result or an error is redacted with the session's numbering, and each distinct secret of one result is one
//! incident with a count.
//!
//! [`CALL`] is the one task-local both tool families set around a call; [`origin`] reads it, so an incident names the
//! tool call that caused it.

use crate::ctx::DesktopCtx;
use crate::fail::Fail;
use partnerit_audit::{Reach, Reached};
use partnerit_secrets::{incident_id, HitGroups, Incident, IncidentSink, Occurrence, Origin, RedactionContext, Route, Where, Who};
use serde_json::Value;
use std::sync::{Arc, RwLock};

tokio::task_local! {
    /// The MCP tool call being served, set by the tool layer; incidents name it.
    pub static CALL: CallInfo;
}

#[derive(Debug, Clone)]
pub struct CallInfo {
    pub tool: String,
    pub call_id: String,
}

/// The tool call's origin for an incident: the call being served, or the manager called directly (call id `direct`).
pub fn origin(default_tool: &str) -> Origin {
    CALL.try_with(|c| Origin::ToolCall { tool: c.tool.clone(), call_id: c.call_id.clone() })
        .unwrap_or_else(|_| Origin::ToolCall { tool: default_tool.to_string(), call_id: "direct".into() })
}

/// The incident sink of a manager, replaceable at any time.
pub struct SinkSlot(RwLock<Arc<dyn IncidentSink>>);

impl SinkSlot {
    pub fn new(sink: Arc<dyn IncidentSink>) -> Arc<SinkSlot> {
        Arc::new(SinkSlot(RwLock::new(sink)))
    }

    pub fn set(&self, sink: Arc<dyn IncidentSink>) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = sink;
    }

    pub fn record(&self, i: Incident) {
        let sink = self.0.read().unwrap_or_else(|p| p.into_inner()).clone();
        sink.record(i);
    }
}

/// A secret in a tool result reached neither the model nor the application's disk through it; it is on the host,
/// where it was read. `disk` is unknown: for RDP the job's output file on the share holds it until the session ends;
/// for VNC the remote desktop may keep it.
pub const TOOL_RESULT_REACH: Reached = Reached { model: Reach::No, host: Reach::Yes, disk: Reach::Unknown };

/// The redaction of one tool result.
pub struct Shield {
    ctx: Option<Arc<DesktopCtx>>,
    own: Option<RedactionContext>,
    who: Who,
    where_: Where,
    tool: &'static str,
    groups: HitGroups<String>,
}

impl Shield {
    pub fn new(ctx: Option<Arc<DesktopCtx>>, who: Who, where_: Where, tool: &'static str) -> Shield {
        Shield { ctx, own: None, who, where_, tool, groups: HitGroups::new() }
    }

    pub fn text(&mut self, field: &str, t: &str) -> String {
        let r = match &self.ctx {
            Some(c) => c.redact(t),
            None => self.own.get_or_insert_with(RedactionContext::new).redact(t),
        };
        for h in r.hits {
            self.groups.add(field.to_string(), h);
        }
        r.text
    }

    pub fn value(&mut self, field: &str, v: &mut Value) {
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

    pub fn result(&mut self, r: Result<Value, Fail>) -> Result<Value, Fail> {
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

    pub fn finish(self, sink: &SinkSlot) {
        if self.groups.is_empty() {
            return;
        }
        let origin = origin(self.tool);
        for (field, hit, n) in self.groups.into_vec() {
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

/// Cuts a redacted text to at most `max` bytes on a character boundary, never inside a marker.
pub fn cut_redacted(mut s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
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

    #[test]
    fn results_are_redacted_and_cut_outside_markers() {
        let token = ["gh", "p_", &"FaKeRdP0ShIeLd".repeat(3)[..36]].concat();
        let mut sh = Shield::new(None, Who::default(), Where::default(), "tmux_rdp_exec");
        let red = sh.text("output", &format!("value {token}\n"));
        assert!(!red.contains(&token) && red.contains(partnerit_secrets::MARKER_WORD), "{red}");
        let start = red.find('[').unwrap();
        let (cut, was) = cut_redacted(red.clone(), start + 3);
        assert!(was && cut.len() == start);
    }
}
