//! The approvals service: joins the approval gate (`partnerit-gate`), the audit log (`partnerit-audit`) and the approval panel.
//!
//! Counterpart of the hold loop of blast-radius (`blast-radius.mjs:64-138`), split in two because an MCP tool call
//! and a pre-tool hook must answer quickly:
//!
//! 1. A tool or the local hook finds a command that needs the user's decision and registers a hold
//!    ([`Approvals::hold`] after measuring it, or [`Approvals::hold_local`], which measures in the background). The
//!    agent is told the command is held, with the approval id; nothing ran.
//! 2. The agent waits with the MCP tool `approval_wait` ([`Approvals::wait`]), bounded per call.
//! 3. The user decides in the window's approval panel ([`Panel::decide`]): Approve or Cancel. Nobody deciding within
//!    the hold limit (10 minutes by default, `Config::hold_limit`) is a refusal.
//! 4. After an approval the agent repeats the same call; the tool redeems it ([`Approvals::redeem`], or
//!    [`Approvals::redeem_matching`] for a shell command of the agent, which carries no id) and only then runs it, once.
//!
//! # Who can decide
//!
//! [`Approvals::new`] returns two handles. [`Approvals`] (shared with `Arc`) can hold, wait, redeem and read, and is
//! what the MCP host, the tools and the hook get; it has no method that decides. The [`Panel`] is the only way to
//! decide; it is not `Clone`, there is one per service, and it goes to the window (in tests: to the test driver's
//! script, [`script`], behind the `test-driver` feature). The gate inside the service is private. So no MCP tool, no
//! hook and nothing else an agent reaches can approve its own command:
//!
//! ```compile_fail
//! fn agent_side(a: &partnerit_approvals::Approvals, id: &partnerit_approvals::ApprovalId) {
//!     a.decide(id, partnerit_approvals::PanelDecision::Approve);
//! }
//! ```
//!
//! ```compile_fail
//! fn copy(p: &partnerit_approvals::Panel) -> partnerit_approvals::Panel {
//!     p.clone()
//! }
//! ```
//!
//! # Audit records
//!
//! The gate reports its events while its lock is held, so its observer only queues them; the service writes them
//! after each gate call ([`Approvals::flush`]) and before it acts on the result: a redemption whose record cannot be
//! written is refused, so nothing runs without its record. That holds whichever caller's flush wrote the record: the
//! failure is kept for the call that caused the event (`flush_of`). Typed `partnerit-audit` events where they exist, custom kinds for
//! the rest:
//!
//! | kind | when | data |
//! |---|---|---|
//! | `approval_requested` + `approval_hold` | a hold is registered | id, command (redacted), impact; origin, rule, risks, forced; `menu` in both for an answer to a menu |
//! | `approval_measured` | a background measurement finished | id, impact |
//! | `approval_approved` / `approval_cancelled` + `approval_decision` | the user decided | id, impact; decided by `user`, via `panel`, `end_all` or `test_script`, or by `application`, via `end_of_login`, `no_operator_window`, `agent_ended` or `replaced` (the same call was held again: `replaced_by`) |
//! | `approval_timed_out` | nobody decided within the limit | id, impact |
//! | `approval_used` | an approved command was redeemed for running | id, command |
//! | `approval_redeem_refused` | a call named an approval that is not valid for it | id, reason |
//! | `operator_step_refused` | no window is attached, so a call is refused instead of held, or a pending hold is cancelled when the window detaches (decided by `application`, via `no_operator_window`) | kind `approval`, session, summary |
//!
//! # Holds that no longer wait
//!
//! A hold that was decided, timed out or was cancelled by the application stays readable for the window
//! ([`Panel::ended`]): its state, why ([`EndedHold::reason`], the words of the audit records) and when. The list is in
//! memory only: the latest [`MAX_ENDED`], each for at most [`KEEP_DECIDED`] (longer only when the hold limit is), until the
//! services stop. The audit log is the lasting record.
//!
//! A secret never reaches a hold: the callers refuse a command with a secret before they hold anything, and every
//! free-text field goes through the audit writer's redactor.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use partnerit_audit::{AuditError, Context, Event, HeldMenu, Redactor, Writer};
use partnerit_classify::cloud::CloudRisk;
use partnerit_classify::posix::PosixRisk;
use partnerit_gate::hold::{DecideError, RedeemError};
use partnerit_gate::measure::{name_clusters, ClusterName};
use partnerit_gate::report::Report;
use partnerit_gate::{agent_text, Decision, Executors, Gate, GateEvent, GateEventKind, HoldItem, HoldRequest, Limits, LocalExecutor, Observer, PosixExecutor, PowerShellExecutor, SystemClock};
use serde_json::{json, Value};
use tokio::sync::watch;

pub use partnerit_gate::{ApprovalId, State, Status};

pub mod operator;
#[cfg(feature = "test-driver")]
pub mod script;

pub use operator::{Operator, OperatorWindow, RefusedStep};

/// Settings of the service.
#[derive(Clone)]
pub struct Config {
    /// A hold nobody decides within this time is refused; an approval not used within it after the decision
    /// expires. The original's ten minutes ([`partnerit_gate::limits::HOLD_LIMIT`]); tests shorten it.
    pub hold_limit: Duration,
    /// The measurement limits.
    pub limits: Limits,
    /// The logged-in user, for the audit records.
    pub user_id: Option<String>,
    /// Redacts the command text shown in the panel (the audit writer redacts what it writes by itself).
    pub redactor: Arc<dyn Redactor>,
    /// Whether a window is attached: without one a call is refused instead of held ([`operator`]).
    pub operator: Arc<Operator>,
}

impl Config {
    /// The original's limits.
    pub fn new(redactor: Arc<dyn Redactor>, user_id: Option<String>) -> Config {
        Config { hold_limit: partnerit_gate::limits::HOLD_LIMIT, limits: Limits::default(), user_id, redactor, operator: Operator::always_attached() }
    }
}

/// What the caller knows about a hold besides its report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldSpec {
    /// The command as the person reads it (redact it with [`Approvals::redact`] first).
    pub display: String,
    /// The exact text the approval is bound to (only its keyed digest is kept). Callers put what is sent and how into
    /// it (for example the send kind), so an approval for one kind of call is not valid for another.
    pub exact: String,
    pub conversation: String,
    /// The session key (`ssh-<n>`), `None` for the agent's own shell.
    pub session: Option<String>,
    /// Where it came from, for the audit log: `ssh run`, `ssh send_raw`, `local shell`.
    pub origin: String,
    /// Held because a destructive pattern matched (the original's `--force` holds).
    pub forced: bool,
    /// The destructive pattern's rule, when one matched (never a secret rule).
    pub rule: Option<String>,
    /// The risk kinds the classifier found (`remove`, `git-reset`, ...).
    pub risks: Vec<String>,
    /// The incident of the secret in the command, when it has one: `display` shows a marker in its place, and the person
    /// who decides finds the value with the incident (the window's `incident_evidence`), never in the hold.
    pub incident: Option<String>,
    /// The entry of a menu that the input chooses, redacted; its `says` is one of `risks`.
    pub menu: Option<HeldMenu>,
}

/// Where a hold came from ([`Panel::origin`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldOrigin {
    /// `ssh run`, `ssh send_raw`, `local shell`, ...
    pub origin: String,
    /// The agent's working directory, for a hold of its own shell.
    pub cwd: Option<PathBuf>,
    /// [`HoldSpec::incident`].
    pub incident: Option<String>,
    /// [`HoldSpec::menu`].
    pub menu: Option<HeldMenu>,
}

/// The user's choice in the approval panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelDecision {
    Approve,
    Cancel,
}

/// How a decision reached the service, for the audit log. A decision is the user's when it comes from the panel or
/// from "end all"; when the login ends or no window is attached, the application cancels the hold itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionSource {
    /// The window's approval panel.
    Panel,
    /// The application withdrew the hold because the login ended (logout, revocation, window closed): recorded as a
    /// cancel that no person made (`decided_by: application`). Added in work package 1.7c.
    EndOfLogin,
    /// The window detached while the hold was pending: nobody is there to decide, so the hold is cancelled at once
    /// (`decided_by: application`) instead of waiting for its time limit.
    NoOperatorWindow,
    /// The agent whose call is held has ended, so nobody can use a decision any more: cancelled at once (`decided_by:
    /// application`) instead of waiting for its time limit.
    AgentEnded,
    /// The same call was held again, because the session is no longer the one this question was about: its approval would let
    /// nothing through, so the older question is withdrawn (`decided_by: application`) and only the new one waits (job-quyf).
    Replaced,
    /// The person chose "end all" on this core: every session ends, so its pending holds are cancelled (`decided_by:
    /// user`, the person's choice).
    EndAll,
    /// The test driver's scripted decisions (test builds only).
    #[cfg(feature = "test-driver")]
    TestScript,
}

impl DecisionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DecisionSource::Panel => "panel",
            DecisionSource::EndOfLogin => "end_of_login",
            DecisionSource::NoOperatorWindow => "no_operator_window",
            DecisionSource::AgentEnded => "agent_ended",
            DecisionSource::Replaced => "replaced",
            DecisionSource::EndAll => "end_all",
            #[cfg(feature = "test-driver")]
            DecisionSource::TestScript => "test_script",
        }
    }
}

/// The audit log could not be written, so the service refused to go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFailed {
    /// Why, for a sentence of a message.
    pub reason: String,
    /// The log itself cannot be written now (and is tried again), unlike a record that did not fit into a line.
    log_down: bool,
}

impl std::fmt::Display for AuditFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the audit log could not be written: {}", self.reason)
    }
}

/// Why a hold was not registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldError {
    /// The audit log could not be written.
    Audit(AuditFailed),
    /// No window is attached: the call is refused, not held ([`operator`]). `summary` is the impact summary the hold
    /// would have shown.
    NoOperatorWindow { summary: String },
}

impl HoldError {
    /// The kind of the tool's failure: `approval_gate_failed` or `no_operator_window`.
    pub fn code(&self) -> &'static str {
        match self {
            HoldError::Audit(_) => "approval_gate_failed",
            HoldError::NoOperatorWindow { .. } => operator::NO_OPERATOR_WINDOW,
        }
    }

    /// The fields a tool's failure carries besides the text: the impact summary and `operator_window: none` for a
    /// refusal without a window, nothing otherwise.
    pub fn fields(&self) -> Vec<(&'static str, serde_json::Value)> {
        match self {
            HoldError::Audit(_) => Vec::new(),
            HoldError::NoOperatorWindow { summary } => vec![("impact", json!(summary)), (operator::FIELD, json!(OperatorWindow::None.as_str()))],
        }
    }

    /// The text for the agent.
    pub fn agent_text(&self) -> String {
        match self {
            HoldError::Audit(e) => format!("The call needs the user's approval, but {e}. Nothing was run."),
            HoldError::NoOperatorWindow { summary } => operator::held_refusal_text(summary),
        }
    }
}

impl std::fmt::Display for HoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HoldError::Audit(e) => e.fmt(f),
            HoldError::NoOperatorWindow { .. } => f.write_str(operator::NO_OPERATOR_TEXT),
        }
    }
}

impl From<AuditFailed> for HoldError {
    fn from(e: AuditFailed) -> Self {
        HoldError::Audit(e)
    }
}

/// Queues the gate's events (it calls this under its lock).
#[derive(Default)]
struct Queue(Mutex<Vec<GateEvent>>);

impl Observer for Queue {
    fn event(&self, event: &GateEvent) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).push(event.clone());
    }
}

/// What the audit records of a hold need that the gate does not keep.
#[derive(Debug, Clone)]
struct Meta {
    origin: String,
    forced: bool,
    rule: Option<String>,
    risks: Vec<String>,
    /// Set by the panel just before it decides.
    via: Option<DecisionSource>,
    /// The agent's working directory of a local hold (shown in the panel).
    cwd: Option<PathBuf>,
    incident: Option<String>,
    menu: Option<HeldMenu>,
    /// The hold that took this one's place ([`DecisionSource::Replaced`]).
    replaced_by: Option<ApprovalId>,
    /// When the hold stopped waiting (or its approval was withdrawn), in milliseconds since the epoch.
    ended_ms: Option<u64>,
}

/// The agent-side handle of the service. See the crate documentation for what it cannot do.
pub struct Approvals {
    gate: Gate<SystemClock>,
    queue: Arc<Queue>,
    audit: Arc<Writer>,
    cfg: Config,
    meta: Mutex<HashMap<ApprovalId, Meta>>,
    /// Serialises decisions: the source of a decision (`Meta::via`) is set, decided and recorded as one step, so a late
    /// decision never renames the source of the one that counted.
    deciding: Mutex<()>,
    /// Serialises the writing of queued events, so they reach the log in the order the gate produced them.
    flushing: Mutex<()>,
    /// The holds whose `approval_requested` or `approval_used` record could not be written, until the call that caused
    /// it asks ([`Approvals::flush_of`]).
    unwritten: Mutex<HashMap<ApprovalId, AuditFailed>>,
    /// The decisions (approved, cancelled) whose records could not be written because the log was down. The log goes on by itself
    /// (`partnerit-audit`), so they are written when it does, and an approval at the latest before its use
    /// ([`Approvals::decision_recorded`]): a use alone would not say who approved. Changed under `flushing`.
    unrecorded: Mutex<Vec<GateEvent>>,
    /// Bumped after every flush that wrote something: the panel's notification.
    changed: watch::Sender<u64>,
}

/// The decision handle of the service: the window's approval panel (and, in test builds, the driver's script).
pub struct Panel {
    svc: Arc<Approvals>,
    source: DecisionSource,
}

/// How long decided approvals are kept for `approval_wait` and the panel's history.
pub const KEEP_DECIDED: Duration = Duration::from_secs(3600);
/// How many holds that no longer wait [`Panel::ended`] gives at most.
pub const MAX_ENDED: usize = 20;

/// A hold that no longer waits ([`Panel::ended`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedHold {
    pub status: Status,
    /// Why, in the words of the audit records: the source of the decision ([`DecisionSource::as_str`]), `no_answer`
    /// (timed out) or `session_changed` (approved, then withdrawn).
    pub reason: &'static str,
    /// Milliseconds since the epoch.
    pub ended_ms: u64,
}

impl Approvals {
    /// The service and its only panel handle. When called inside a tokio runtime it starts the timer that times out
    /// undecided holds (so the time-out reaches the audit log even when nobody asks); otherwise call
    /// [`Approvals::start_timer`] from one.
    pub fn new(audit: Arc<Writer>, cfg: Config) -> (Arc<Approvals>, Panel) {
        let queue = Arc::new(Queue::default());
        let gate = Gate::new(SystemClock::new(), queue.clone()).with_limit(cfg.hold_limit);
        let svc = Arc::new(Approvals {
            gate,
            queue,
            audit,
            cfg,
            meta: Mutex::new(HashMap::new()),
            deciding: Mutex::new(()),
            flushing: Mutex::new(()),
            unwritten: Mutex::new(HashMap::new()),
            unrecorded: Mutex::default(),
            changed: watch::Sender::new(0),
        });
        if tokio::runtime::Handle::try_current().is_ok() {
            svc.start_timer();
        }
        let panel = Panel { svc: svc.clone(), source: DecisionSource::Panel };
        (svc, panel)
    }

    /// Starts the timer (inside a tokio runtime). It stops when the service is dropped. The tick is a quarter of the
    /// hold limit, at most one second, so a short limit in a test is honoured too.
    pub fn start_timer(self: &Arc<Self>) {
        let weak: Weak<Approvals> = Arc::downgrade(self);
        let tick = (self.cfg.hold_limit / 4).clamp(Duration::from_millis(20), Duration::from_secs(1));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                let Some(svc) = weak.upgrade() else { return };
                svc.gate.expire_due();
                let _ = svc.flush();
                svc.prune();
            }
        });
    }

    /// Forgets the holds decided longer ago than they are kept, with what the service remembers about them.
    fn prune(&self) {
        if self.gate.prune(KEEP_DECIDED.max(self.cfg.hold_limit)) > 0 {
            // A hold enters the gate before its metadata is stored, so metadata without a hold is never a new one's.
            self.meta.lock().unwrap_or_else(|p| p.into_inner()).retain(|id, _| self.gate.status(id).is_some());
            // The list of ended holds became shorter.
            self.changed.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.cfg.limits
    }

    pub fn hold_limit(&self) -> Duration {
        self.cfg.hold_limit
    }

    /// The text with secrets replaced, for the panel.
    pub fn redact(&self, text: &str) -> String {
        self.cfg.redactor.redact(text).text
    }

    fn ctx(&self, conversation: &str, session: Option<&str>) -> Context {
        Context {
            user_id: self.cfg.user_id.clone(),
            conversation: partnerit_audit::ConversationId::native(conversation).ok(),
            session_key: session.map(str::to_string),
            ..Context::default()
        }
    }

    fn meta_of(&self, id: &ApprovalId) -> Option<Meta> {
        self.meta.lock().unwrap_or_else(|p| p.into_inner()).get(id).cloned()
    }

    /// Writes the queued gate events to the audit log, in order, and notifies the panel. Callers flush after every
    /// gate call; the timer flushes time-outs. The result covers the events this call found in the queue; a caller that
    /// must know about the record of its own event asks [`Approvals::flush_of`].
    pub fn flush(&self) -> Result<(), AuditFailed> {
        // The records are on disk when this returns, and the one who holds the lock may be waiting for that. The timer above and the
        // waits of the tools call this in tasks of the runtime that also reads the agents' hooks.
        partnerit_audit::blocking(|| {
            let _order = self.flushing.lock().unwrap_or_else(|p| p.into_inner());
            self.write_queued()
        })
    }

    /// [`Approvals::flush`] for the call that registered or redeemed the hold `id`: also an error when another caller's
    /// flush (the timer's, a waiting agent's) took the event from the queue and could not write its record. That flush
    /// is over when this one gets the lock, so its failure is known here.
    fn flush_of(&self, id: &ApprovalId) -> Result<(), AuditFailed> {
        let flushed = self.flush();
        match self.unwritten.lock().unwrap_or_else(|p| p.into_inner()).remove(id) {
            Some(failed) => Err(failed),
            None => flushed,
        }
    }

    /// The work of [`Approvals::flush`]; the caller holds `flushing`.
    fn write_queued(&self) -> Result<(), AuditFailed> {
        if self.audit.failure().is_none() {
            let late = std::mem::take(&mut *self.unrecorded.lock().unwrap_or_else(|p| p.into_inner()));
            let left: Vec<GateEvent> = late.into_iter().filter(|e| self.write_event_as(e, true).is_err_and(|e| e.log_down)).collect();
            self.unrecorded.lock().unwrap_or_else(|p| p.into_inner()).extend(left);
        }
        let events: Vec<GateEvent> = std::mem::take(&mut *self.queue.0.lock().unwrap_or_else(|p| p.into_inner()));
        if events.is_empty() {
            return Ok(());
        }
        let mut failed = None;
        for e in &events {
            if matches!(e.kind, GateEventKind::Approved | GateEventKind::Cancelled | GateEventKind::TimedOut | GateEventKind::Withdrawn) {
                if let Some(m) = self.meta.lock().unwrap_or_else(|p| p.into_inner()).get_mut(&e.id) {
                    m.ended_ms = Some(operator::now_ms());
                }
            }
            if let Err(err) = self.write_event(e) {
                // Only these two have a call that collects the failure (`flush_of`).
                if matches!(e.kind, GateEventKind::Requested | GateEventKind::Used) {
                    self.unwritten.lock().unwrap_or_else(|p| p.into_inner()).insert(e.id.clone(), err.clone());
                }
                if matches!(e.kind, GateEventKind::Approved | GateEventKind::Cancelled) && err.log_down {
                    self.unrecorded.lock().unwrap_or_else(|p| p.into_inner()).push(e.clone());
                }
                failed.get_or_insert(err);
            }
        }
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn append(&self, ctx: &Context, event: Event) -> Result<(), AuditFailed> {
        self.audit.append(ctx, event).map(|_| ()).map_err(|e| match e {
            AuditError::Failed(why) => AuditFailed { reason: why.to_string(), log_down: true },
            e => AuditFailed { reason: e.to_string(), log_down: false },
        })
    }

    /// Before the approval `id` is used: the record of its decision is written now when it could not be written then, with the time
    /// of the decision (`decided_ms`). An error leaves the approval as it is, for another try.
    fn decision_recorded(&self, id: &ApprovalId) -> Result<(), AuditFailed> {
        // The usual case waits for nobody's flush.
        if self.unrecorded_of(id).is_none() {
            return Ok(());
        }
        partnerit_audit::blocking(|| {
            let _order = self.flushing.lock().unwrap_or_else(|p| p.into_inner());
            self.write_missing_decision(id)
        })
    }

    fn unrecorded_of(&self, id: &ApprovalId) -> Option<GateEvent> {
        self.unrecorded.lock().unwrap_or_else(|p| p.into_inner()).iter().find(|e| e.id == *id).cloned()
    }

    /// The caller holds `flushing`.
    fn write_missing_decision(&self, id: &ApprovalId) -> Result<(), AuditFailed> {
        if let Some(e) = self.unrecorded_of(id) {
            self.write_event_as(&e, true)?;
            self.unrecorded.lock().unwrap_or_else(|p| p.into_inner()).retain(|e| e.id != *id);
        }
        Ok(())
    }

    fn custom(&self, ctx: &Context, kind: &str, data: Value) -> Result<(), AuditFailed> {
        self.append(ctx, Event::Unknown { kind: kind.into(), data })
    }

    fn write_event(&self, e: &GateEvent) -> Result<(), AuditFailed> {
        self.write_event_as(e, false)
    }

    /// `late`: the record of a decision made while the log was down.
    fn write_event_as(&self, e: &GateEvent, late: bool) -> Result<(), AuditFailed> {
        let ctx = self.ctx(&e.conversation, e.session.as_deref());
        let id = e.id.as_str().to_string();
        let meta = self.meta_of(&e.id);
        match e.kind {
            GateEventKind::Requested => {
                let menu = meta.as_ref().and_then(|m| m.menu.clone());
                self.append(&ctx, Event::ApprovalRequested { approval_id: id.clone(), command: e.command.clone(), impact_summary: e.summary.clone(), menu })?;
                let m = meta.unwrap_or(Meta { origin: String::new(), forced: false, rule: None, risks: Vec::new(), via: None, cwd: None, incident: None, menu: None, replaced_by: None, ended_ms: None });
                let mut data = json!({"approval_id": id, "origin": m.origin, "forced": m.forced, "rule": m.rule, "risks": m.risks});
                if let Some(menu) = m.menu {
                    data["menu"] = json!(menu);
                }
                self.custom(&ctx, "approval_hold", data)
            }
            GateEventKind::Measured => self.custom(&ctx, "approval_measured", json!({"approval_id": id, "impact_summary": e.summary})),
            GateEventKind::Approved | GateEventKind::Cancelled => {
                let (event, decision) = if e.kind == GateEventKind::Approved {
                    (Event::ApprovalApproved { approval_id: id.clone(), impact_summary: e.summary.clone() }, "approve")
                } else {
                    (Event::ApprovalCancelled { approval_id: id.clone(), impact_summary: e.summary.clone() }, "cancel")
                };
                self.append(&ctx, event)?;
                let decided_ms = meta.as_ref().and_then(|m| m.ended_ms).filter(|_| late);
                let (via, replaced_by) = meta.map_or((None, None), |m| (m.via, m.replaced_by));
                let by = if matches!(via, Some(DecisionSource::EndOfLogin | DecisionSource::NoOperatorWindow | DecisionSource::AgentEnded | DecisionSource::Replaced)) { "application" } else { "user" };
                let via = via.map(DecisionSource::as_str).unwrap_or("unknown");
                let mut data = json!({"approval_id": id, "decision": decision, "decided_by": by, "via": via});
                if let Some(ms) = decided_ms {
                    data["decided_ms"] = json!(ms);
                }
                if let Some(new) = replaced_by {
                    data["replaced_by"] = json!(new.as_str());
                }
                self.custom(&ctx, "approval_decision", data)
            }
            GateEventKind::TimedOut => self.append(&ctx, Event::ApprovalTimedOut { approval_id: id, impact_summary: e.summary.clone() }),
            GateEventKind::Used => {
                // The decision may have failed a moment ago, in this same flush.
                self.write_missing_decision(&e.id)?;
                self.custom(&ctx, "approval_used", json!({"approval_id": id, "command": e.command}))
            }
            // Ended because the session changed: recorded as the refused redemption it ends.
            GateEventKind::Withdrawn => self.custom(&ctx, "approval_redeem_refused", json!({"approval_id": id, "reason": "session_changed"})),
        }
    }

    fn request(&self, spec: &HoldSpec, report: Report) -> HoldRequest {
        debug_assert!(report.sections.iter().all(|s| s.command == spec.display), "a report shows the redacted text only");
        HoldRequest { command: spec.display.clone(), conversation: spec.conversation.clone(), session: spec.session.clone(), forced: spec.forced, report }
    }

    fn remember(&self, id: &ApprovalId, spec: &HoldSpec, cwd: Option<PathBuf>) {
        let m = Meta { origin: spec.origin.clone(), forced: spec.forced, rule: spec.rule.clone(), risks: spec.risks.clone(), via: None, cwd, incident: spec.incident.clone(), menu: spec.menu.clone(), replaced_by: None, ended_ms: None };
        self.meta.lock().unwrap_or_else(|p| p.into_inner()).insert(id.clone(), m);
    }

    /// Registers a hold with its measured report. The report is measured on the real command (what runs after an
    /// approval); its sections show `spec.display`, the redacted text, as everything the panel and the audit log get
    /// does. The hold exists (and the panel is notified) even when the audit record could not be written; the error is
    /// returned so the caller can say so.
    ///
    /// An earlier hold of exactly this call is ended: a caller asks [`Approvals::existing`] first and comes here only when that
    /// one does not cover the session as it is now, so its approval would let nothing through ([`Approvals::replace_by`]).
    ///
    /// Without an attached window nothing is registered: the call is refused with the impact summary
    /// ([`HoldError::NoOperatorWindow`]) and recorded as a refused step.
    pub fn hold(&self, spec: &HoldSpec, report: Report) -> Result<Status, HoldError> {
        let report = shown(report, &spec.display);
        if !self.cfg.operator.attached() {
            return Err(self.refuse_without_window(spec, report.summary_en()));
        }
        // The gate only queues its event; the metadata is stored before the flush writes the record that needs it.
        let id = {
            // A decision of the person on the older hold is before this (that approval is withdrawn) or after it (refused as
            // already ended).
            let _one = self.deciding.lock().unwrap_or_else(|p| p.into_inner());
            let older = self.gate.matching(&spec.exact, &spec.conversation, spec.session.as_deref());
            let id = self.gate.hold(self.request(spec, report), &spec.exact);
            self.remember(&id, spec, None);
            self.replace_by(&id, older);
            id
        };
        self.flush_of(&id)?;
        Ok(self.gate.status(&id).expect("just registered"))
    }

    /// Ends the `older` holds of the same call for the new one, `id`: a pending one is cancelled by the application
    /// ([`DecisionSource::Replaced`]), and an approval not used yet is withdrawn, as its redemption would be. The caller holds
    /// `deciding`.
    fn replace_by(&self, id: &ApprovalId, older: Vec<Status>) {
        for s in older {
            match s.state {
                State::Pending => {
                    if let Some(m) = self.meta.lock().unwrap_or_else(|p| p.into_inner()).get_mut(&s.id) {
                        m.via = Some(DecisionSource::Replaced);
                        m.replaced_by = Some(id.clone());
                    }
                    let _ = self.gate.decide(&s.id, Decision::Cancel);
                }
                State::Approved if !s.used && !s.expired => {
                    self.gate.withdraw(&s.id);
                }
                _ => {}
            }
        }
    }

    /// The hold that took the place of `id`, when that is how it ended.
    fn replacement(&self, id: &ApprovalId) -> Option<ApprovalId> {
        self.meta_of(id)?.replaced_by
    }

    /// The hold of a shell command of the agent itself (the local pre-tool hook): registered at once, measured in the
    /// background by [`LocalExecutor`] in `cwd` (the agent's working directory), the report attached when it is
    /// ready. `command` is the real command (measured); the report shows `spec.display`. Without `cwd`, or outside a
    /// tokio runtime, the hold says the command was not measured.
    ///
    /// Without an attached window nothing is registered and nothing is measured: the pre-tool hook must answer within
    /// a few seconds and cannot wait for a measurement, so the refusal's summary names the risks the classifier found
    /// and says the command was not measured.
    pub fn hold_local(self: &Arc<Self>, spec: &HoldSpec, command: &str, risks: Vec<PosixRisk>, cwd: Option<PathBuf>) -> Result<Status, HoldError> {
        self.hold_local_on(spec, command, risks, cwd, KnownClusters::default())
    }

    /// [`Approvals::hold_local`], with the clusters that the knowledge base knows for the cluster commands among `risks`
    /// ([`partnerit_gate::measure::name_clusters`]). They are named in the report and decide nothing. A kubeconfig that the command
    /// names is used for the measurement only when `clusters` knows it.
    pub fn hold_local_on(self: &Arc<Self>, spec: &HoldSpec, command: &str, risks: Vec<PosixRisk>, cwd: Option<PathBuf>, clusters: KnownClusters) -> Result<Status, HoldError> {
        if !self.cfg.operator.attached() {
            let summary = format!("risks: {} (not measured: refused before any measurement, because nobody can decide)", spec.risks.join(", "));
            return Err(self.refuse_without_window(spec, summary));
        }
        let id = self.gate.hold_measuring(self.request(spec, Report::default()), &spec.exact, agent_text::MEASURING);
        self.remember(&id, spec, cwd.clone());
        let flushed = self.flush_of(&id);
        let item = HoldItem::Local { command: command.to_string(), risks };
        let display = spec.display.clone();
        match (cwd, tokio::runtime::Handle::try_current()) {
            (Some(dir), Ok(rt)) => {
                let svc = self.clone();
                let id2 = id.clone();
                rt.spawn(async move {
                    let exec = LocalOnly(LocalExecutor::new(dir), clusters.kubeconfig);
                    let mut report = partnerit_gate::measure_all(std::slice::from_ref(&item), &exec, &svc.cfg.limits).await;
                    if let HoldItem::Local { risks, .. } = &item {
                        name_clusters(&mut report, risks, &clusters.names);
                    }
                    svc.gate.set_report(&id2, shown(report, &display));
                    let _ = svc.flush();
                });
            }
            (cwd, _) => {
                let why = if cwd.is_none() { "the agent's working directory is not known" } else { "no runtime to measure in" };
                let report = partnerit_gate::report::Report {
                    sections: vec![partnerit_gate::report::Section {
                        title: "local shell".into(),
                        server: None,
                        command: spec.display.clone(),
                        outcome: partnerit_gate::report::Outcome::Failed { title: "local shell".into() },
                        items: Vec::new(),
                        more: 0,
                        notes: vec![partnerit_gate::report::Note::MeasurementFailed { reason: why.into() }],
                    }],
                };
                self.gate.set_report(&id, report);
                let _ = self.flush();
            }
        }
        flushed?;
        Ok(self.gate.status(&id).expect("just registered"))
    }

    /// The operator window this service asks before it holds anything.
    pub fn operator(&self) -> &Arc<Operator> {
        &self.cfg.operator
    }

    /// Records a call refused because no window is attached; the step's summary is the redacted command and its
    /// impact.
    fn refuse_without_window(&self, spec: &HoldSpec, summary: String) -> HoldError {
        self.cfg.operator.refuse("approval", spec.session.as_deref(), Some(&spec.conversation), &format!("{}: {summary}", spec.display));
        HoldError::NoOperatorWindow { summary }
    }

    /// The newest hold bound to exactly this text, conversation and session that is still pending or approved and not
    /// used: a repeated call gets the hold that already waits for it instead of a second one. An approval that expired
    /// unused is not one of them: no call can use it, so the repeated call is held anew.
    pub fn existing(&self, exact: &str, conversation: &str, session: Option<&str>) -> Option<Status> {
        let found = self.gate.matching(exact, conversation, session).into_iter().find(|s| s.state == State::Pending || (s.state == State::Approved && !s.used && !s.expired));
        let _ = self.flush();
        found
    }

    /// Redeems the approval `id` for this exact text, conversation and session. `Ok` once; anything else is refused
    /// with the text for the agent, and the refusal is recorded. `Ok` only after the record of the use is written.
    pub fn redeem(&self, id: &str, exact: &str, conversation: &str, session: Option<&str>) -> Result<(), String> {
        let aid = ApprovalId::from(id);
        // Checked first: an approval that this call may not use is refused below as such, whatever the log does.
        if self.gate.check_redeem(&aid, exact, conversation, session).is_ok() {
            self.decision_recorded(&aid).map_err(|e| format!("Approval {id} could not be used: {e}. The command was NOT run; the approval is still valid."))?;
        }
        match self.gate.redeem(&aid, exact, conversation, session) {
            Ok(()) => self.flush_of(&aid).map_err(|e| format!("Approval {id} could not be used: {e}. The command was NOT run.")),
            Err(err) => {
                // Not `flush_of`: a missing record of this approval's use belongs to the call that used it.
                let _ = self.flush();
                Err(self.refused(id, conversation, session, &err))
            }
        }
    }

    /// Records a refused redemption and returns the text for the agent.
    fn refused(&self, id: &str, conversation: &str, session: Option<&str>, err: &RedeemError) -> String {
        let ctx = self.ctx(conversation, session);
        let _ = self.custom(&ctx, "approval_redeem_refused", json!({"approval_id": shown_id(id), "reason": redeem_reason(err)}));
        // The agent is told "given in a different conversation", as the gate's text says; the approval's command and
        // state are not revealed.
        let shown = ApprovalId::from(shown_id(id).as_str());
        // The gate's text would name the user's Cancel. (A cancelled one is the caller's own only when the conversation is.)
        let own = || self.gate.status(&shown).is_some_and(|s| s.conversation == conversation);
        if let (RedeemError::NotApproved(State::Cancelled), Some(new), true) = (err, self.replacement(&shown), own()) {
            return agent_text::replaced(&shown, &new);
        }
        agent_text::not_valid(&shown, err)
    }

    /// [`Approvals::redeem`] with one more condition checked first: `still_same` says whether what the approval was
    /// measured on still holds (the SSH tools: nothing else was sent in the session and its working directory is the
    /// same). It runs only for an approval that is otherwise valid, before it is used up. When it answers `false`, the
    /// approval is withdrawn ([`State::Withdrawn`], recorded as `approval_redeem_refused` with reason
    /// `session_changed`), so it cannot be retried, and the agent is told to ask again.
    pub async fn redeem_checked<F, Fut>(&self, id: &str, exact: &str, conversation: &str, session: Option<&str>, still_same: F) -> Result<(), String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let aid = ApprovalId::from(id);
        if let Err(err) = self.gate.check_redeem(&aid, exact, conversation, session) {
            let _ = self.flush();
            return Err(self.refused(id, conversation, session, &err));
        }
        if !still_same().await {
            self.gate.withdraw(&aid);
            let _ = self.flush();
            return Err(agent_text::not_valid(&aid, &RedeemError::NotApproved(State::Withdrawn)));
        }
        self.redeem(id, exact, conversation, session)
    }

    /// Redeems an approved, unused approval bound to exactly this text, conversation and session, if there is one
    /// (the local hook: a shell command carries no approval id). Returns its id.
    pub fn redeem_matching(&self, exact: &str, conversation: &str, session: Option<&str>) -> Option<ApprovalId> {
        let candidates = self.gate.matching(exact, conversation, session);
        for s in candidates.into_iter().filter(|s| s.state == State::Approved && !s.used) {
            if self.decision_recorded(&s.id).is_err() {
                return None;
            }
            if self.gate.redeem(&s.id, exact, conversation, session).is_ok() {
                // No record, no run.
                return self.flush_of(&s.id).ok().map(|_| s.id);
            }
        }
        let _ = self.flush();
        None
    }

    /// The state of the approval `id` for the conversation `conversation` (`None` when it does not exist or belongs
    /// to another conversation).
    pub fn status(&self, conversation: &str, id: &str) -> Option<Status> {
        let s = self.gate.status(&ApprovalId::from(id)).filter(|s| s.conversation == conversation);
        let _ = self.flush();
        s
    }

    /// The second phase (`approval_wait`): waits at most `max` for the decision of the caller's own approval.
    pub async fn wait(&self, conversation: &str, id: &str, max: Duration) -> Option<Status> {
        self.status(conversation, id)?;
        let s = self.gate.wait(&ApprovalId::from(id), max).await;
        let _ = self.flush();
        s
    }

    /// The text for the agent for a state `wait` returned.
    pub fn agent_text(status: &Status) -> String {
        agent_text::for_status(status)
    }

    /// [`Approvals::agent_text`] that also knows who cancelled: a hold cancelled because the window detached, or because the
    /// same call was held again, says so (the gate's own text would name the user's Cancel).
    pub fn text_for(&self, status: &Status) -> String {
        if let (State::Cancelled, Some(new)) = (status.state, self.replacement(&status.id)) {
            return agent_text::replaced(&status.id, &new);
        }
        if status.state == State::Cancelled && self.meta_of(&status.id).and_then(|m| m.via) == Some(DecisionSource::NoOperatorWindow) {
            return operator::refusal_text(&format!(
                "The window detached while the command waited for the user's approval, so the hold was cancelled and the command did NOT run. Its effect would have been: {}.",
                status.summary
            ));
        }
        agent_text::for_status(status)
    }
}

/// An approval id as the agent sent it, limited before it is echoed or recorded.
fn shown_id(id: &str) -> String {
    id.chars().take(40).map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '?' }).collect()
}

fn redeem_reason(e: &RedeemError) -> &'static str {
    use partnerit_gate::hold::Binding;
    match e {
        RedeemError::NotFound => "not_found",
        RedeemError::NotApproved(State::Pending) => "pending",
        RedeemError::NotApproved(State::Cancelled) => "cancelled",
        RedeemError::NotApproved(State::TimedOut) => "timed_out",
        RedeemError::NotApproved(State::Approved) => "not_approved",
        RedeemError::NotApproved(State::Withdrawn) => "session_changed",
        RedeemError::Mismatch(Binding::Command) => "other_command",
        RedeemError::Mismatch(Binding::Conversation) => "other_conversation",
        RedeemError::Mismatch(Binding::Session) => "other_session",
        RedeemError::AlreadyUsed => "already_used",
        RedeemError::Expired => "expired",
    }
}

/// What the knowledge base tells about the cluster commands of one line.
#[derive(Clone)]
pub struct KnownClusters {
    pub names: Vec<(CloudRisk, ClusterName)>,
    /// Whether the person knows a kubeconfig that the line names ([`Executors::knows_kubeconfig`]).
    pub kubeconfig: Arc<dyn Fn(&str) -> bool + Send + Sync>,
}

/// Nothing is known.
impl Default for KnownClusters {
    fn default() -> Self {
        KnownClusters { names: Vec::new(), kubeconfig: Arc::new(|_| false) }
    }
}

/// The executors of a local measurement: only the local one, and which kubeconfig the person knows.
struct LocalOnly(LocalExecutor, Arc<dyn Fn(&str) -> bool + Send + Sync>);

impl Executors for LocalOnly {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        Some(&self.0)
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        None
    }
    fn knows_kubeconfig(&self, file: &str) -> bool {
        (self.1)(file)
    }
}

impl Panel {
    /// Pending holds, oldest first, with their reports (a hold whose `measuring` is set has no report yet).
    pub fn pending(&self) -> Vec<Status> {
        let v = self.svc.gate.pending();
        let _ = self.svc.flush();
        v
    }

    /// The notification: the value changes when a hold appears, gets its report, is decided, times out or is used.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.svc.changed.subscribe()
    }

    /// The holds that no longer wait, the latest first, at most [`MAX_ENDED`] (see the crate documentation).
    pub fn ended(&self) -> Vec<EndedHold> {
        let ended = self.svc.gate.ended(MAX_ENDED);
        let _ = self.svc.flush();
        ended.into_iter().filter_map(|s| self.ended_hold(s)).collect()
    }

    /// How the hold `id` ended; `None` when it is not known (any more) or still waits.
    pub fn ended_of(&self, id: &ApprovalId) -> Option<EndedHold> {
        let s = self.svc.gate.status(id);
        let _ = self.svc.flush();
        self.ended_hold(s?)
    }

    fn ended_hold(&self, status: Status) -> Option<EndedHold> {
        let m = self.svc.meta_of(&status.id)?;
        let reason = match status.state {
            State::Pending => return None,
            State::TimedOut => "no_answer",
            State::Withdrawn => "session_changed",
            State::Approved | State::Cancelled => m.via?.as_str(),
        };
        Some(EndedHold { reason, ended_ms: m.ended_ms?, status })
    }

    /// The user's decision. Refused for an unknown id and for a hold that is no longer pending (decided or timed
    /// out; [`Panel::ended_of`] then says how it ended). The decision is recorded before this returns.
    pub fn decide(&self, id: &ApprovalId, decision: PanelDecision) -> Result<State, DecideError> {
        let _one = self.svc.deciding.lock().unwrap_or_else(|p| p.into_inner());
        let state = self.svc.gate.status(id).map(|s| s.state);
        if state != Some(State::Pending) {
            let _ = self.svc.flush();
            return Err(state.map_or(DecideError::NotFound, DecideError::AlreadyDecided));
        }
        if let Some(m) = self.svc.meta.lock().unwrap_or_else(|p| p.into_inner()).get_mut(id) {
            m.via = Some(self.source);
        }
        let d = match decision {
            PanelDecision::Approve => Decision::Proceed,
            PanelDecision::Cancel => Decision::Cancel,
        };
        let r = self.svc.gate.decide(id, d);
        let _ = self.svc.flush();
        r
    }

    /// The text the agent will get for this hold's current state (for a preview in the panel).
    pub fn agent_text(&self, status: &Status) -> String {
        agent_text::for_status(status)
    }

    /// Where a hold came from, for the panel: the caller's origin (`ssh run`, `local shell`, ...) and, for a hold of
    /// the agent's own shell, its working directory. Added in work package 1.7c.
    pub fn origin(&self, id: &ApprovalId) -> Option<HoldOrigin> {
        self.svc.meta_of(id).map(|m| HoldOrigin { origin: m.origin, cwd: m.cwd, incident: m.incident, menu: m.menu })
    }

    /// The login ended: every pending hold is cancelled, recorded as decided by the application
    /// ([`DecisionSource::EndOfLogin`]), not by the user. Returns how many were cancelled. Added in work package 1.7c.
    pub fn cancel_all_pending(&self) -> usize {
        self.cancel_pending_as(DecisionSource::EndOfLogin, None).len()
    }

    /// The window detached: nobody can decide the pending holds, so each is cancelled at once, recorded as decided by
    /// the application ([`DecisionSource::NoOperatorWindow`]) and as a refused step. Returns how many.
    pub fn cancel_pending_without_window(&self) -> usize {
        let cancelled = self.cancel_pending_as(DecisionSource::NoOperatorWindow, None);
        for s in &cancelled {
            self.svc.cfg.operator.refuse("approval", s.session.as_deref(), Some(&s.conversation), &format!("{}: {}", s.command, s.summary));
        }
        cancelled.len()
    }

    /// The person chose "end all" on this core: every pending hold is cancelled ([`DecisionSource::EndAll`]). Returns
    /// how many.
    pub fn cancel_all_pending_ended_all(&self) -> usize {
        self.cancel_pending_as(DecisionSource::EndAll, None).len()
    }

    /// The agent of `conversation` ended: its pending holds are cancelled, recorded as decided by the application
    /// ([`DecisionSource::AgentEnded`]). Returns how many.
    pub fn cancel_pending_of(&self, conversation: &str) -> usize {
        self.cancel_pending_as(DecisionSource::AgentEnded, Some(conversation)).len()
    }

    /// Cancels every pending hold (of `conversation`, when given), recorded with `via`; returns the holds it cancelled.
    fn cancel_pending_as(&self, via: DecisionSource, conversation: Option<&str>) -> Vec<Status> {
        let _one = self.svc.deciding.lock().unwrap_or_else(|p| p.into_inner());
        let mut cancelled = Vec::new();
        for s in self.svc.gate.pending().into_iter().filter(|s| conversation.is_none_or(|c| s.conversation == c)) {
            if let Some(m) = self.svc.meta.lock().unwrap_or_else(|p| p.into_inner()).get_mut(&s.id) {
                m.via = Some(via);
            }
            if self.svc.gate.decide(&s.id, Decision::Cancel).is_ok() {
                cancelled.push(s);
            }
        }
        let _ = self.svc.flush();
        cancelled
    }

    /// Test builds only: the same handle, its decisions recorded as the test script's.
    #[cfg(feature = "test-driver")]
    pub fn into_test_script(self) -> Panel {
        Panel { svc: self.svc, source: DecisionSource::TestScript }
    }
}

/// The report as the panel and the audit log get it: every section shows the redacted command text, not the real text
/// it was measured on (one hold is one command).
fn shown(mut report: Report, display: &str) -> Report {
    for s in &mut report.sections {
        s.command = display.to_string();
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_audit::{Redacted, WriterConfig};

    struct NoRedaction;

    impl Redactor for NoRedaction {
        fn redact(&self, text: &str) -> Redacted {
            Redacted { text: text.to_string(), hits: Vec::new() }
        }
    }

    fn service(dir: &std::path::Path) -> (Arc<Approvals>, Panel) {
        let audit = Writer::open(dir.join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(NoRedaction), Arc::new(partnerit_audit::SystemClock)).unwrap();
        // Outside a tokio runtime, so no timer flushes behind the test's back.
        Approvals::new(Arc::new(audit), Config::new(Arc::new(NoRedaction), Some("user-test".into())))
    }

    /// The text of a hold whose records with the command in them do not fit into the audit log.
    fn unwritable(cmd: &str) -> HoldSpec {
        HoldSpec {
            display: "x".repeat(partnerit_audit::MAX_LINE_LEN),
            exact: cmd.into(),
            conversation: "conv".into(),
            session: None,
            origin: "ssh run".into(),
            forced: false,
            rule: None,
            risks: Vec::new(),
            incident: None,
            menu: None,
        }
    }

    /// Runs `call` so that another caller's flush takes the event it queues, before its own flush can.
    fn flushed_by_another<T: Send + 'static>(svc: &Arc<Approvals>, call: impl FnOnce(&Approvals) -> T + Send + 'static) -> T {
        let order = svc.flushing.lock().unwrap();
        let theirs = svc.clone();
        let caller = std::thread::spawn(move || call(&theirs));
        while svc.queue.0.lock().unwrap().is_empty() {
            assert!(!caller.is_finished(), "the call queued no event");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(svc.write_queued().is_err(), "the record was written: this test proves nothing");
        drop(order);
        caller.join().unwrap()
    }

    fn approved(svc: &Approvals, panel: &Panel, cmd: &str) -> ApprovalId {
        assert!(svc.hold(&unwritable(cmd), Report::default()).is_err());
        let id = panel.pending().pop().unwrap().id;
        panel.decide(&id, PanelDecision::Approve).unwrap();
        id
    }

    #[test]
    fn a_use_whose_record_another_flush_could_not_write_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, panel) = service(dir.path());
        let id = approved(&svc, &panel, "one");
        let refused = flushed_by_another(&svc, move |s| s.redeem(id.as_str(), "one", "conv", None));
        assert!(refused.as_ref().is_err_and(|e| e.contains("audit log") && e.contains("NOT run")), "{refused:?}");

        approved(&svc, &panel, "two");
        assert_eq!(flushed_by_another(&svc, |s| s.redeem_matching("two", "conv", None)), None);
        assert!(svc.unwritten.lock().unwrap().is_empty(), "a failure nobody collects stays");
    }

    /// job-r8jq: the person approves while the disk is full. The approval is not used without the record of the decision, and works
    /// once the log does; a decision nobody uses gets its record too.
    #[test]
    fn a_decision_made_while_the_log_is_down_is_recorded_before_its_use() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, panel) = service(dir.path());
        let hold = |cmd: &str| svc.hold(&HoldSpec { display: cmd.into(), ..unwritable(cmd) }, Report::default()).unwrap().id;
        let (used, matched, cancelled) = (hold("one"), hold("two"), hold("three"));
        svc.audit.set_retry(Duration::from_secs(3600));
        svc.audit.set_write(|_, _| Err(std::io::ErrorKind::StorageFull.into()));
        panel.decide(&used, PanelDecision::Approve).unwrap();
        panel.decide(&matched, PanelDecision::Approve).unwrap();
        panel.decide(&cancelled, PanelDecision::Cancel).unwrap();
        let e = svc.redeem(used.as_str(), "one", "conv", None).unwrap_err();
        assert!(e.contains("audit log") && e.contains("NOT run") && e.contains("tries again by itself"), "{e}");
        assert_eq!(svc.redeem_matching("two", "conv", None), None);

        svc.audit.set_write(|mut f, bytes| std::io::Write::write_all(&mut f, bytes));
        assert_eq!(svc.audit.retry_now(Duration::from_secs(20)), None);
        svc.redeem(used.as_str(), "one", "conv", None).unwrap();
        assert_eq!(svc.redeem_matching("two", "conv", None), Some(matched.clone()));
        let path = dir.path().join("audit.jsonl");
        partnerit_audit::verify(&path).unwrap();
        let records = partnerit_audit::RecordReader::collect_records(&path, Default::default()).unwrap();
        let at = |kind: &str, id: &ApprovalId| records.iter().position(|r| r.event.kind() == kind && r.event.data()["approval_id"] == id.as_str()).unwrap_or_else(|| panic!("no {kind} of {id:?}"));
        for id in [&used, &matched] {
            assert!(at("approval_approved", id) < at("approval_decision", id) && at("approval_decision", id) < at("approval_used", id));
            assert!(records[at("approval_decision", id)].event.data()["decided_ms"].as_u64().is_some());
        }
        at("approval_cancelled", &cancelled);
        assert!(svc.unrecorded.lock().unwrap().is_empty());
    }

    #[test]
    fn a_refused_second_use_does_not_take_the_first_one_s_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, panel) = service(dir.path());
        let id = approved(&svc, &panel, "one");
        svc.gate.redeem(&id, "one", "conv", None).unwrap();
        assert!(svc.redeem(id.as_str(), "one", "conv", None).is_err());
        assert!(svc.flush_of(&id).is_err());
    }

    #[test]
    fn a_hold_says_that_another_flush_could_not_write_its_record() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, _panel) = service(dir.path());
        let held = flushed_by_another(&svc, |s| s.hold(&unwritable("one"), Report::default()).map(|_| ()));
        assert!(matches!(held, Err(HoldError::Audit(_))), "{held:?}");
    }
}
