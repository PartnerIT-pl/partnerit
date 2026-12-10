//! Test builds only (`test-driver` feature): scripted decisions in place of the window's approval panel, for the test
//! driver and the tests. It uses the same [`Panel`] handle the window gets, so it reaches the gate the same way; its
//! decisions are recorded with `via: test_script`.
//!
//! A rule matches a pending hold whose displayed command contains its text. Rules are used once each, in order, and
//! only for a hold whose measurement has finished (the person sees the report before deciding). A hold no rule matches
//! stays pending, so it times out.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::{Panel, PanelDecision};

/// One scripted decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Text the hold's displayed command must contain.
    pub contains: String,
    /// `None`: leave the hold undecided (it times out).
    pub decision: Option<PanelDecision>,
    /// Wait this long after the report is ready before deciding.
    pub delay: Duration,
}

impl Rule {
    pub fn new(contains: &str, decision: Option<PanelDecision>) -> Rule {
        Rule { contains: contains.into(), decision, delay: Duration::ZERO }
    }

    /// Reads `{"contains": "...", "decision": "approve"|"cancel"|"none", "delay_ms": N}`.
    pub fn from_json(v: &Value) -> Result<Rule, String> {
        let contains = v["contains"].as_str().ok_or("a rule needs `contains`")?.to_string();
        let decision = match v["decision"].as_str() {
            Some("approve") => Some(PanelDecision::Approve),
            Some("cancel") => Some(PanelDecision::Cancel),
            Some("none") => None,
            _ => return Err("a rule needs `decision`: approve, cancel or none".into()),
        };
        Ok(Rule { contains, decision, delay: Duration::from_millis(v["delay_ms"].as_u64().unwrap_or(0)) })
    }
}

/// The running script: what it saw and did, as JSON for the test's outputs.
pub struct Script {
    log: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Script {
    /// Starts deciding with `panel` by `rules` (inside a tokio runtime).
    pub fn start(panel: Panel, rules: Vec<Rule>) -> Script {
        let panel = panel.into_test_script();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        let task = tokio::spawn(async move {
            let mut rules = rules;
            let mut handled: HashSet<String> = HashSet::new();
            let mut changes = panel.subscribe();
            loop {
                for st in panel.pending() {
                    if st.measuring || handled.contains(st.id.as_str()) {
                        continue;
                    }
                    let Some(i) = rules.iter().position(|r| st.command.contains(&r.contains)) else { continue };
                    let rule = rules.remove(i);
                    handled.insert(st.id.as_str().to_string());
                    if !rule.delay.is_zero() {
                        tokio::time::sleep(rule.delay).await;
                    }
                    let outcome = match rule.decision {
                        Some(d) => match panel.decide(&st.id, d) {
                            Ok(state) => format!("{state:?}"),
                            Err(e) => format!("refused: {e:?}"),
                        },
                        None => "left undecided".into(),
                    };
                    log2.lock().unwrap_or_else(|p| p.into_inner()).push(json!({
                        "approval": st.id.as_str(), "command": st.command, "conversation": st.conversation, "session": st.session,
                        "summary": st.summary, "report": st.report, "forced": st.forced,
                        "decision": match rule.decision { Some(PanelDecision::Approve) => "approve", Some(PanelDecision::Cancel) => "cancel", None => "none" },
                        "outcome": outcome,
                    }));
                }
                tokio::select! {
                    r = changes.changed() => if r.is_err() { return },
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            }
        });
        Script { log, task }
    }

    /// Every hold the script decided (or left), with the report it saw.
    pub fn log(&self) -> Vec<Value> {
        self.log.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Stops the script.
    pub fn stop(self) -> Vec<Value> {
        self.task.abort();
        self.log()
    }
}
