//! Secret redaction of what the tools return (plan, "Secret leak control"), and the incidents of their routes.
//!
//! Every tool result and every error leaves a manager through one [`Shield`]: each string of the JSON result is
//! redacted with the session's numbering ([`ShieldCtx::redact`]: the same secret keeps its number for the session's
//! life), and the hits of one result are grouped (same rule, same correlation key) into one incident each, with a
//! count. [`CALL`] is the one task-local every tool family sets around a call; [`origin`] reads it, so an incident
//! names the tool call that caused it.
//!
//! Merged from the copies in `partnerit-ssh`, `partnerit-desktop-tools` and `partnerit-web-tools` (job-yd4.9 (2),
//! job-jmb). Their differences became hooks of [`ShieldCtx`]: the SSH session reports a secret once for the session's
//! life ([`ShieldCtx::first_report`]); a web session names the page's origin at the time of the incident
//! ([`ShieldCtx::current_where`]) and says that its pages reach no disk of the application ([`ShieldCtx::reach`]).

use partnerit_audit::{Reach, Reached};
use partnerit_secrets::{incident_id, CorrelationKey, Detected, HitGroups, IncidentSink, Occurrence, Origin, Redaction, RedactionContext, Route, Subject, Where, Who};
use serde_json::Value;
use std::sync::{Arc, RwLock};

tokio::task_local! {
    /// The MCP tool call being served, set by the tool layer of each family; incidents name it.
    pub static CALL: CallInfo;
}

/// The tool and the host's call id of the call being served, and what the call works on.
#[derive(Debug, Clone)]
pub struct CallInfo {
    pub tool: String,
    pub call_id: String,
    /// Redacted; for the person who decides about an incident of this call.
    pub subject: Option<Subject>,
}

impl CallInfo {
    /// A call with the arguments `args` ([`Subject::of_arguments`]).
    pub fn new(tool: &str, call_id: &str, args: &serde_json::Map<String, Value>) -> CallInfo {
        CallInfo { tool: tool.to_string(), call_id: call_id.to_string(), subject: Subject::of_arguments(args) }
    }
}

/// What the call being served works on.
pub fn subject() -> Option<Subject> {
    CALL.try_with(|c| c.subject.clone()).ok().flatten()
}

/// The tool call's origin for an incident: the call being served, or the manager's operation called directly (the
/// window, tests), with the call id `direct`.
pub fn origin(default_tool: &str) -> Origin {
    CALL.try_with(|c| Origin::ToolCall { tool: c.tool.clone(), call_id: c.call_id.clone() })
        .unwrap_or_else(|_| Origin::ToolCall { tool: default_tool.to_string(), call_id: "direct".into() })
}

/// The incident sink of a manager, replaceable at any time (the guards of existing sessions see the change).
pub struct SinkSlot(RwLock<Arc<dyn IncidentSink>>);

impl SinkSlot {
    pub fn new(sink: Arc<dyn IncidentSink>) -> Arc<SinkSlot> {
        Arc::new(SinkSlot(RwLock::new(sink)))
    }

    pub fn set(&self, sink: Arc<dyn IncidentSink>) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = sink;
    }

    pub fn record(&self, d: impl Into<Detected>) {
        let sink = self.0.read().unwrap_or_else(|p| p.into_inner()).clone();
        sink.record_detected(d.into());
    }

    /// The incidents of one result, in one call of the sink: the store writes its whole file for each call.
    pub fn record_all(&self, detected: Vec<Detected>) {
        if detected.is_empty() {
            return;
        }
        let sink = self.0.read().unwrap_or_else(|p| p.into_inner()).clone();
        sink.record_all(detected);
    }
}

/// A secret in a tool result reached neither the model nor a disk of the application through it (it is replaced
/// before both); it is on the host, where it was read. `disk` is unknown: the terminal's history of the core keeps
/// what the human sees (SSH), the job's output file on the share holds it until the session ends (RDP), the remote
/// desktop may keep it (VNC).
pub const TOOL_RESULT_REACH: Reached = Reached { model: Reach::No, host: Reach::Yes, disk: Reach::Unknown };

/// What a session gives the redaction of its tool results.
pub trait ShieldCtx: Send + Sync {
    /// Redacts `text` with the session's numbering.
    fn redact(&self, text: &str) -> Redaction;

    /// Whether this secret should become an incident now. The SSH session answers `false` for a secret it already
    /// reported (by an earlier result or by a cut of the terminal); the others report every result's secrets.
    fn first_report(&self, _rule: &str, _key: &CorrelationKey) -> bool {
        true
    }

    /// Where the incident happened when it is recorded, if that can change during a call (a web page navigates);
    /// `None` keeps the place the shield was made with.
    fn current_where(&self) -> Option<Where> {
        None
    }

    /// What a secret in this session's results reached.
    fn reach(&self) -> Reached {
        TOOL_RESULT_REACH
    }
}

/// The error of a tool, as far as the shield needs it: the message and the extra fields, both redacted.
pub trait ToolFail {
    fn parts_mut(&mut self) -> (&mut String, &mut Value);
}

/// The redaction of one tool result.
pub struct Shield<C: ShieldCtx> {
    ctx: Option<Arc<C>>,
    /// For a result without a session (a session that ended): a context of its own.
    own: Option<RedactionContext>,
    who: Who,
    where_: Where,
    tool: &'static str,
    reached: Reached,
    groups: HitGroups<String>,
}

impl<C: ShieldCtx> Shield<C> {
    pub fn new(ctx: Option<Arc<C>>, who: Who, where_: Where, tool: &'static str) -> Shield<C> {
        let reached = ctx.as_ref().map_or(TOOL_RESULT_REACH, |c| c.reach());
        Shield { ctx, own: None, who, where_, tool, reached, groups: HitGroups::new() }
    }

    /// What a secret of this result reached, for a result without a session (with a session: [`ShieldCtx::reach`]).
    pub fn with_reach(mut self, reached: Reached) -> Shield<C> {
        self.reached = reached;
        self
    }

    /// Redacts one text found in `field`.
    pub fn text(&mut self, field: &str, t: &str) -> String {
        let r = match &self.ctx {
            Some(c) => c.redact(t),
            None => self.own.get_or_insert_with(RedactionContext::new).redact(t),
        };
        self.redacted(field, r)
    }

    /// The session whose numbering this result uses.
    pub fn session(&self) -> Option<&Arc<C>> {
        self.ctx.as_ref()
    }

    /// Takes a text of `field` that the session's context redacted in another way than [`ShieldCtx::redact`] (the output of a
    /// command that prints a secret, job-cdhm): its hits belong to this result.
    pub fn redacted(&mut self, field: &str, r: Redaction) -> String {
        for h in r.hits {
            self.groups.add(field.to_string(), h);
        }
        r.text
    }

    /// Redacts every string of `v` (object keys stay), naming each by its key.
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

    /// Redacts a result or an error.
    pub fn result<F: ToolFail>(&mut self, r: Result<Value, F>) -> Result<Value, F> {
        match r {
            Ok(mut v) => {
                self.value("result", &mut v);
                Ok(v)
            }
            Err(mut f) => {
                let (message, data) = f.parts_mut();
                *message = self.text("message", message);
                self.value("error", data);
                Err(f)
            }
        }
    }

    /// Whether this result had a secret so far.
    pub fn found(&self) -> bool {
        !self.groups.is_empty()
    }

    /// Records one incident per distinct secret of this result (named by the first field it was found in).
    pub fn finish(self, sink: &SinkSlot) {
        if self.groups.is_empty() {
            return;
        }
        let origin = origin(self.tool);
        let mut found = Vec::new();
        let where_ = self.ctx.as_ref().and_then(|c| c.current_where()).unwrap_or(self.where_);
        for (field, hit, n) in self.groups.into_vec() {
            if self.ctx.as_ref().is_some_and(|c| !c.first_report(hit.rule.id(), &hit.correlation)) {
                continue;
            }
            let mut d = Detected::from_hit(
                &hit,
                Occurrence {
                    id: incident_id(),
                    who: self.who.clone(),
                    where_: where_.clone(),
                    at: time::OffsetDateTime::now_utc(),
                    route: Route::ToolResult,
                    origin: origin.clone(),
                    field: Some(field),
                    reached: self.reached,
                },
            );
            d.incident.occurrences = n;
            found.push(d);
        }
        Detected::all_about(&mut found, subject());
        sink.record_all(found);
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
    use partnerit_secrets::Incident;
    use serde_json::json;
    use std::sync::Mutex;

    /// A session context that counts its reports and can say it reported a secret before.
    struct Ctx {
        redaction: Mutex<RedactionContext>,
        once: bool,
        seen: Mutex<Vec<(String, CorrelationKey)>>,
    }

    impl ShieldCtx for Ctx {
        fn redact(&self, text: &str) -> Redaction {
            self.redaction.lock().unwrap().redact(text)
        }
        fn first_report(&self, rule: &str, key: &CorrelationKey) -> bool {
            let mut seen = self.seen.lock().unwrap();
            if self.once && seen.iter().any(|(r, k)| r == rule && k == key) {
                return false;
            }
            seen.push((rule.to_string(), key.clone()));
            true
        }
        fn current_where(&self) -> Option<Where> {
            Some(Where { host: Some("now.example".into()), ..Where::default() })
        }
        fn reach(&self) -> Reached {
            Reached { model: Reach::No, host: Reach::Yes, disk: Reach::No }
        }
    }

    struct Sink(Mutex<Vec<Incident>>);
    impl IncidentSink for Sink {
        fn record(&self, i: Incident) {
            self.0.lock().unwrap().push(i);
        }
    }

    #[derive(Debug)]
    struct Fail {
        message: String,
        data: Value,
    }
    impl ToolFail for Fail {
        fn parts_mut(&mut self) -> (&mut String, &mut Value) {
            (&mut self.message, &mut self.data)
        }
    }

    fn token() -> String {
        ["gh", "p_", &"FaKeToOlCoMmOn0".repeat(3)[..36]].concat()
    }

    fn setup(once: bool) -> (Arc<Ctx>, Arc<Sink>, Arc<SinkSlot>) {
        let ctx = Arc::new(Ctx { redaction: Mutex::new(RedactionContext::new()), once, seen: Mutex::new(Vec::new()) });
        let sink = Arc::new(Sink(Mutex::new(Vec::new())));
        let slot = SinkSlot::new(sink.clone());
        (ctx, sink, slot)
    }

    #[test]
    fn results_and_errors_are_redacted_with_one_incident_per_secret() {
        let (ctx, sink, slot) = setup(false);
        let t = token();
        let mut sh = Shield::new(Some(ctx.clone()), Who::default(), Where::default(), "tmux_x_run");
        let v = sh.result::<Fail>(Ok(json!({"output": format!("{t} and {t}"), "list": [t.clone()]}))).unwrap();
        assert!(!v.to_string().contains(&t) && v.to_string().contains(partnerit_secrets::MARKER_WORD), "{v}");
        assert!(sh.found());
        sh.finish(&slot);
        let got = sink.0.lock().unwrap();
        // One secret, three times in two fields: one incident with a count, named by the first field seen.
        assert_eq!(got.len(), 1, "{got:?}");
        let output = &got[0];
        assert_eq!(output.occurrences, 3);
        assert_eq!(output.where_.host.as_deref(), Some("now.example"), "the place at the time of the incident");
        assert_eq!(output.reached.disk, Reach::No, "the context's reach");
        drop(got);

        let mut sh = Shield::new(Some(ctx), Who::default(), Where::default(), "tmux_x_run");
        let f = sh.result::<Fail>(Err(Fail { message: format!("failed: {t}"), data: json!({"last": t}) })).unwrap_err();
        assert!(!f.message.contains(&t) && !f.data.to_string().contains(&t));
    }

    #[test]
    fn a_secret_reported_before_is_not_a_second_incident_and_no_session_uses_its_own_numbering() {
        let (ctx, sink, slot) = setup(true);
        let t = token();
        for _ in 0..2 {
            let mut sh = Shield::new(Some(ctx.clone()), Who::default(), Where::default(), "tmux_ssh_run");
            sh.text("output", &t);
            sh.finish(&slot);
        }
        assert_eq!(sink.0.lock().unwrap().len(), 1);

        let mut sh: Shield<Ctx> = Shield::new(None, Who::default(), Where { host: Some("fixed".into()), ..Where::default() }, "tmux_x_log");
        let red = sh.text("log", &t);
        assert!(!red.contains(&t));
        sh.finish(&slot);
        let got = sink.0.lock().unwrap();
        assert_eq!(got.last().unwrap().where_.host.as_deref(), Some("fixed"));
        assert_eq!(got.last().unwrap().reached, TOOL_RESULT_REACH);
    }

    /// The store writes its whole file for each call of the sink.
    #[test]
    fn the_incidents_of_one_result_reach_the_sink_in_one_call() {
        struct Calls(Mutex<Vec<usize>>);
        impl IncidentSink for Calls {
            fn record(&self, _: Incident) {
                self.0.lock().unwrap().push(1);
            }
            fn record_all(&self, detected: Vec<Detected>) {
                self.0.lock().unwrap().push(detected.len());
            }
        }
        let (ctx, _, slot) = setup(false);
        let calls = Arc::new(Calls(Mutex::default()));
        slot.set(calls.clone());
        let mut sh = Shield::new(Some(ctx.clone()), Who::default(), Where::default(), "tmux_x_run");
        sh.text("output", &(0..150).map(|i| format!("password=Fk9Q-EXAMPLE-ST{i}\n")).collect::<String>());
        sh.text("error", &token());
        sh.finish(&slot);
        // A result without a secret is no call.
        Shield::new(Some(ctx), Who::default(), Where::default(), "tmux_x_run").finish(&slot);
        assert_eq!(*calls.0.lock().unwrap(), [partnerit_secrets::MAX_GROUPS + 1]);
    }

    #[tokio::test]
    async fn the_call_being_served_names_the_origin() {
        assert!(matches!(origin("tmux_x_run"), Origin::ToolCall { call_id, .. } if call_id == "direct"));
        let info = CallInfo::new("tmux_x_exec", "c-1", &serde_json::Map::new());
        let o = CALL.scope(info, async { origin("tmux_x_run") }).await;
        assert!(matches!(o, Origin::ToolCall { tool, call_id } if tool == "tmux_x_exec" && call_id == "c-1"));
    }

    #[test]
    fn the_cut_never_splits_a_marker() {
        let s = format!("{}[{}:github-token:1] tail", "x".repeat(10), partnerit_secrets::MARKER_WORD);
        assert_eq!(cut_redacted(s.clone(), 15), ("x".repeat(10), true));
        assert_eq!(cut_redacted(s.clone(), 1000), (s, false));
        assert_eq!(cut_redacted("ż".repeat(10), 5), ("żż".into(), true));
    }
}
