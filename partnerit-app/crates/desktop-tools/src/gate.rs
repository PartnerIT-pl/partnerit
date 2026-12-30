//! The approval gate of desktop input, moved from `partnerit-rdp-tools`' manager (`gate`, `held`; see `partnerit-ssh`'s
//! `approval_gate`). Typed text that is nothing but a secret is refused whatever the approval says. With `approval`, it is redeemed for exactly this
//! tool, text, conversation and session, and only while nothing else was sent to the session and it was not paused
//! since the hold (the original blocked the session until the decision; here it stays free meanwhile, and typed text
//! would land wherever the focus moved). Without it, a call that needs approval is held and returned as
//! `held_for_approval`; GUI input (type, click, key) is not measurable, so its report says so.
//!
//! [`Gate::gui`] is the whole gate of `type`, `click` and `key` for both families. The RDP tools' `exec`, which is
//! measured through the PowerShell worker, uses the parts ([`Gate::refuse_secret`], [`Gate::redeem`],
//! [`Gate::refuse_without_gate`], [`Gate::finish_hold`], [`held`]) around its own measurement.

use crate::ctx::{record_with, DesktopCtx, Transport};
use crate::fail::{code, Fail};
use crate::guard::{secret_in, written, Block};
use crate::shield::{Shield, SinkSlot};
use partnerit_tool_common::command::{SecretCommand, Sent};
use partnerit_approvals::{Approvals, HoldSpec, State as ApprovalState, Status as ApprovalStatus};
use partnerit_audit::{HeldMenu, Writer};
use partnerit_gate::report::{Note, Report, UnmeasuredAction};
use partnerit_gate::{Executors, HoldItem, PosixExecutor, PowerShellExecutor};
use partnerit_identity::ConversationId;
use partnerit_secrets::CommandShell;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// The call that sends a secret: its one incident (`partnerit_tool_common::command`).
pub type SecretCall = SecretCommand<DesktopCtx>;

/// Follows a call that sends a secret; `None` for a text without one. Made before the call's first check, so a call that
/// ends early is recorded too.
#[allow(clippy::too_many_arguments)]
pub fn watch(ctx: &Arc<DesktopCtx>, incidents: &Arc<SinkSlot>, who: &ConversationId, tool: &str, field: &str, text: &str, approval: Option<&str>, shells: &[CommandShell]) -> Option<SecretCall> {
    SecretCommand::watch(ctx, incidents, Sent { tool, field, text, who: Some(who), approved: approval.is_some() }, secret_in(text, shells))
}

/// One call through the gate.
pub struct GateCall<'a> {
    pub transport: Transport,
    pub ctx: &'a DesktopCtx,
    pub who: &'a ConversationId,
    /// The short tool name: `type`, `click`, `key`, `exec`.
    pub tool: &'static str,
    /// The argument the text came from, for an incident: `text`, `label`, `keys`, `command`.
    pub field: &'a str,
    pub text: &'a str,
    /// What is sent, when `text` is not that: the keys behind a text, or the end of the line it shows.
    pub sent: Option<&'a str>,
    pub approval: Option<&'a str>,
    /// `typed or clicked`, `sent`: for the refusal texts.
    pub what: &'a str,
    /// Whose secret rules apply to `text`.
    pub shells: &'a [CommandShell],
    /// The secret in `text`.
    pub secret: Option<&'a SecretCall>,
    /// The entry of a menu on a console that the input chooses (`HoldSpec::menu`).
    pub menu: Option<&'a HeldMenu>,
}

impl GateCall<'_> {
    /// The exact text an approval is bound to: `rdp type\n<text>`, with what is sent before it when that is another text.
    pub fn exact(&self) -> String {
        match self.sent.filter(|s| *s != self.text) {
            Some(sent) => format!("{} {}\n{sent:?}\n{}", self.transport.prefix(), self.tool, self.text),
            None => format!("{} {}\n{}", self.transport.prefix(), self.tool, self.text),
        }
    }

    /// The hold's origin: `rdp type`.
    pub fn origin(&self) -> String {
        format!("{} {}", self.transport.prefix(), self.tool)
    }

    fn blocked_kind(&self) -> String {
        format!("{}_input_blocked", self.transport.prefix())
    }
}

/// The agent-side handle of the approvals (set once by the application) and the session state each hold was made in.
#[derive(Default)]
pub struct Gate {
    approvals: OnceLock<Arc<Approvals>>,
    /// The session's input count when a hold was made, by approval id.
    markers: Mutex<HashMap<String, u64>>,
}

/// The result of a held call (see `partnerit-ssh`'s `held`).
pub fn held(session: &str, st: &ApprovalStatus) -> Fail {
    let message = match st.state {
        ApprovalState::Pending => partnerit_gate::agent_text::held_status(st),
        _ => Approvals::agent_text(st),
    };
    // A normal result whose first line says that nothing ran (job-mltw): the original blocked until the decision, and an
    // error result here showed every hold as a failed tool call in Claude Code. The kind, the exit code and the fields
    // stay as agents read them.
    let state = serde_json::to_value(st.state).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let note = partnerit_mcp::pending::held_note(st.id.as_str(), &state);
    Fail::new(code::BLOCKED, partnerit_mcp::pending::HELD_FOR_APPROVAL, message)
        .with("session", json!(session))
        .with("approval", json!(st.id.as_str()))
        .with("state", json!(st.state))
        .with("impact", json!(st.summary))
        .pending(note.headline, note.next)
}

/// No executor: GUI items are not measured.
pub struct NoExecutors;

impl Executors for NoExecutors {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_posix(&self, _session: &str) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_powershell(&self, _session: &str) -> Option<&dyn PowerShellExecutor> {
        None
    }
}

impl Gate {
    pub fn new() -> Gate {
        Gate::default()
    }

    /// Connects the approval gate. Without it a call that needs the user's approval is refused, fail closed.
    pub fn set(&self, approvals: Arc<Approvals>) -> bool {
        self.approvals.set(approvals).is_ok()
    }

    pub fn get(&self) -> Option<&Arc<Approvals>> {
        self.approvals.get()
    }

    /// A secret that may not be typed: a `<prefix>_input_blocked` record with the rule only; the error names the rule. The
    /// incident is the one of `call.secret`.
    pub fn refuse_secret(&self, audit: &Writer, call: &GateCall<'_>, rule: &str) -> Fail {
        let ctx = call.ctx;
        record_with(audit, &ctx.context_for(call.who), &ctx.name(), &call.blocked_kind(), json!({"tool": call.tool, "category": "secret", "rule": rule}));
        Fail::new(code::BLOCKED, "blocked_secret", Block::Secret(rule.to_string()).message(call.transport, call.what))
            .with("session", json!(ctx.name()))
            .with("rule", json!(rule))
    }

    /// Redeems `call.approval` for exactly this call, while the session's input count is the one of the hold and the
    /// session is not paused.
    pub async fn redeem(&self, call: &GateCall<'_>, id: &str, paused: impl Fn() -> bool) -> Result<(), Fail> {
        let Some(a) = self.approvals.get() else {
            return Err(Fail::new(code::BLOCKED, "approval_not_valid", "The application's approval gate is not available, so no approval is valid. Nothing was sent."));
        };
        let ctx = call.ctx;
        let key = ctx.session_key();
        let marker = self.markers.lock().unwrap_or_else(|p| p.into_inner()).get(id).copied();
        let still_same = || async { marker.is_some_and(|m| m == ctx.sends()) && !paused() };
        if let Err(msg) = a.redeem_checked(id, &call.exact(), call.who.as_str(), Some(&key), still_same).await {
            let withdrawn = a.status(call.who.as_str(), id).is_some_and(|st| st.state == ApprovalState::Withdrawn);
            if withdrawn {
                self.markers.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
            }
            let kind = if withdrawn { "session_changed" } else { "approval_not_valid" };
            return Err(Fail::new(code::BLOCKED, kind, msg).with("session", json!(ctx.name())));
        }
        self.markers.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
        Ok(())
    }

    /// Needs approval but the gate is not available: refused, recorded with the redacted text.
    pub fn refuse_without_gate(&self, audit: &Writer, call: &GateCall<'_>, rule: Option<String>, risks: Vec<String>) -> Fail {
        let ctx = call.ctx;
        let b = Block::NeedsApproval { rule: rule.clone(), risks: risks.clone() };
        let mut data = json!({"tool": call.tool, "category": "needs_approval", "rule": rule, "risks": risks, "text": written(call.text, call.shells)});
        if let Some(menu) = call.menu {
            data["menu"] = json!(menu);
        }
        record_with(audit, &ctx.context_for(call.who), &ctx.name(), &call.blocked_kind(), data);
        Fail::new(code::BLOCKED, "blocked", b.message(call.transport, call.what)).with("session", json!(ctx.name()))
    }

    /// An earlier hold of exactly this call that is still open and covers the session as it is now, as the held result. `None`:
    /// the call needs a hold of its own, which ends the earlier one ([`Approvals::hold`]).
    pub fn existing(&self, call: &GateCall<'_>) -> Option<Fail> {
        let a = self.approvals.get()?;
        let st = a.existing(&call.exact(), call.who.as_str(), Some(&call.ctx.session_key()))?;
        if !self.covers(a, call, &st) {
            return None;
        }
        if let Some(w) = call.secret {
            w.held(true);
        }
        Some(held(&call.ctx.name(), &st))
    }

    /// Whether an approval of the open hold `st` lets this call through, that is, whether [`Gate::redeem`] will find the
    /// session's input count that it asks for. Input that was sent after the hold changes the count, and an approval given then
    /// would be withdrawn at its first use. The call that comes again asks for the session as it is now:
    /// - nobody has decided about the hold yet: the decision will be about this state, so the hold takes its count. The question
    ///   itself is the same, because GUI input is not measured;
    /// - `exec`: the report was measured in the earlier state, so the call is measured and held anew;
    /// - an approval given already was for the earlier state: the call is held anew.
    fn covers(&self, a: &Approvals, call: &GateCall<'_>, st: &ApprovalStatus) -> bool {
        let (id, now) = (st.id.as_str(), call.ctx.sends());
        let mut markers = self.markers.lock().unwrap_or_else(|p| p.into_inner());
        if markers.get(id) == Some(&now) {
            return true;
        }
        if st.state != ApprovalState::Pending || call.tool == "exec" {
            return false;
        }
        markers.insert(id.to_string(), now);
        // Decided in the meantime: that was about the earlier state, and no count is its own.
        let pending = a.status(call.who.as_str(), id).is_some_and(|s| s.state == ApprovalState::Pending);
        if !pending {
            markers.remove(id);
        }
        pending
    }

    /// The hold item of GUI input: not measurable, with the clicked label and the age of the last screenshot.
    pub fn gui_item(call: &GateCall<'_>, display: &str, server: Option<String>, labels: Vec<String>, last_screenshot_age: Option<u64>) -> HoldItem {
        let action = match call.tool {
            "type" => UnmeasuredAction::TypeIntoDesktop,
            "click" => UnmeasuredAction::ClickElement,
            "key" => UnmeasuredAction::SendKeys,
            _ => UnmeasuredAction::Other,
        };
        let mut notes = Vec::new();
        if call.tool == "click" {
            notes.push(Note::GuiLabel { label: display.to_string() });
        }
        notes.push(Note::LastScreenshot { path: last_screenshot_age.map(|_| call.transport.tool("screenshot")), age_secs: last_screenshot_age });
        notes.push(Note::GuiUnmeasured);
        HoldItem::Unmeasured { session: Some(call.ctx.name()), server, title: call.origin(), command: display.to_string(), action, labels, notes }
    }

    /// Makes the hold from a measured report: the report is redacted, the hold is registered with the session's
    /// input count `sends` taken before the measurement, and the result is `held_for_approval`.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_hold(&self, a: &Approvals, call: &GateCall<'_>, sh: &mut Shield, mut report: Report, display: String, forced: bool, rule: Option<String>, risks: Vec<String>, sends: u64) -> Fail {
        for sec in &mut report.sections {
            for it in &mut sec.items {
                *it = sh.text("approval_report", it);
            }
        }
        let spec = HoldSpec { display, exact: call.exact(), conversation: call.who.as_str().to_string(), session: Some(call.ctx.session_key()), origin: call.origin(), forced, rule, risks, incident: call.secret.and_then(|w| w.incident_id()), menu: call.menu.cloned() };
        match a.hold(&spec, report) {
            Ok(st) => {
                if let Some(w) = call.secret {
                    w.held(false);
                }
                self.markers.lock().unwrap_or_else(|p| p.into_inner()).insert(st.id.as_str().to_string(), sends);
                held(&call.ctx.name(), &st)
            }
            Err(e) => e.fields().into_iter().fold(Fail::new(code::BLOCKED, e.code(), e.agent_text()), |f, (k, v)| f.with(k, v)).with("session", json!(call.ctx.name())),
        }
    }

    /// The whole gate of GUI input (`type`, `click`, `key`) after the lease and before anything is sent.
    #[allow(clippy::too_many_arguments)]
    pub async fn gui(
        &self,
        audit: &Writer,
        call: &GateCall<'_>,
        block: Option<Block>,
        paused: impl Fn() -> bool,
        server: Option<String>,
        last_screenshot_age: Option<u64>,
        sh: &mut Shield,
    ) -> Result<(), Fail> {
        if let Some(Block::Secret(rule)) = &block {
            return Err(self.refuse_secret(audit, call, rule));
        }
        if let Some(id) = call.approval {
            return self.redeem(call, id, paused).await;
        }
        let Some(Block::NeedsApproval { rule, risks }) = block else { return Ok(()) };
        let Some(a) = self.approvals.get() else {
            return Err(self.refuse_without_gate(audit, call, rule, risks));
        };
        if let Some(f) = self.existing(call) {
            return Err(f);
        }
        let display = written(call.text, call.shells);
        let forced = rule.is_some();
        let item = Self::gui_item(call, &display, server, risks.clone(), last_screenshot_age);
        let sends = call.ctx.sends();
        let report = partnerit_gate::measure_all(std::slice::from_ref(&item), &NoExecutors, a.limits()).await;
        Err(self.finish_hold(a, call, sh, report, display, forced, rule, risks, sends))
    }
}
