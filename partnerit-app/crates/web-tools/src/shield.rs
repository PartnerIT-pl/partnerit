//! Secret redaction of what the web tools return (plan, "Secret leak control"): every string of a result or an error
//! (the page as text, titles, URLs, element names, dialog texts, tab titles) is redacted with the session's numbering
//! before it reaches the model, and each distinct secret of one result is one incident with a count. The same as
//! `partnerit_desktop_tools::shield::Shield`, for a [`WebCtx`]; the call's tool comes from the task-local `CALL` the
//! tool layer sets ([`partnerit_desktop_tools::shield::CALL`]).
//!
//! A secret in a page reached neither the model (it was redacted) nor the application's disk; it was on the host that
//! served the page.

use crate::ctx::WebCtx;
use partnerit_audit::{Reach, Reached};
use partnerit_desktop_tools::shield::{origin, SinkSlot};
use partnerit_desktop_tools::Fail;
use partnerit_secrets::{incident_id, HitGroups, Incident, Occurrence, Route, Where, Who};
use serde_json::Value;
use std::sync::Arc;

/// A secret in a page: not the model (redacted), the host (it served it), not the application's disk.
pub const PAGE_REACH: Reached = Reached { model: Reach::No, host: Reach::Yes, disk: Reach::No };

/// The redaction of one tool result.
pub struct Shield {
    ctx: Option<Arc<WebCtx>>,
    who: Who,
    where_: Where,
    tool: &'static str,
    groups: HitGroups<String>,
}

impl Shield {
    pub fn new(ctx: Option<Arc<WebCtx>>, who: Who, where_: Where, tool: &'static str) -> Shield {
        Shield { ctx, who, where_, tool, groups: HitGroups::new() }
    }

    pub fn text(&mut self, field: &str, t: &str) -> String {
        let r = match &self.ctx {
            Some(c) => c.redact(t),
            None => partnerit_secrets::redact(t),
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

    /// Whether this result had a secret so far.
    pub fn found(&self) -> bool {
        !self.groups.is_empty()
    }

    /// The incidents of this result, one per distinct secret and field.
    pub fn finish(self, sink: &SinkSlot) {
        if self.groups.is_empty() {
            return;
        }
        let origin = origin(self.tool);
        // The page's origin may have changed during the call (a navigation): the incident names the current one.
        let where_ = match &self.ctx {
            Some(c) => c.incident_parties(None).1,
            None => self.where_.clone(),
        };
        for (field, hit, n) in self.groups.into_vec() {
            let mut i = Incident::from_hit(
                &hit,
                Occurrence {
                    id: incident_id(),
                    who: self.who.clone(),
                    where_: where_.clone(),
                    at: time::OffsetDateTime::now_utc(),
                    route: Route::ToolResult,
                    origin: origin.clone(),
                    field: Some(field),
                    reached: PAGE_REACH,
                },
            );
            i.occurrences = n;
            sink.record(i);
        }
    }
}
