//! What the agent is told in each outcome. English texts ported from the meaning of the original's
//! messages: the `deny` texts and reasons of blast-radius' `register` (`blast-radius.mjs:72`,
//! `127-137`) and the refusals of the drivers' guards (`guard` in `tmux.sh`, `guard_ps`,
//! `guard_label` and the key check in `rdp.sh`). These texts go to the agent, not to the window, so
//! they are not translated.
//!
//! The "held", "still pending" and "approved" texts are new: the original blocked the call until
//! the decision, so it never told the agent that a command was waiting.

use std::time::Duration;

use partnerit_classify::Refusal;

use crate::hold::{ApprovalId, State, Status};
use crate::report::{Note, Outcome, Report};

/// The first phase: the tool that hit the gate returns at once. `{id}`, `{summary}`.
pub const HELD: &str = "The application is holding this command for the user's approval (approval {id}); it has NOT run. The user sees what it would affect: {summary}. Call approval_wait with this id to learn the decision. Do not run the command another way.";

/// `wait` returned while the approval is still pending. `{id}`, `{remaining}`.
pub const STILL_PENDING: &str = "The user has not decided yet (approval {id}; refused automatically in {remaining}). Call approval_wait again. Do not run the command another way.";

/// Approved (the original's toast "Blast Radius: wykonuję"). `{id}`, `{where}`.
pub const APPROVED: &str = "The user approved the command{where}. Repeat the same call with approval {id} to run it. The approval is valid once, only for this exact command, conversation and session.";

/// Approved, for a command of the agent's own shell (no session): the shell tool has no parameter for
/// the approval, so the agent repeats the identical command and the application recognises it.
pub const APPROVED_LOCAL: &str = "The user approved the command (approval {id}). Run exactly the same shell command again, unchanged, as one call; the application lets it through once. Any other command, or a changed one, is held again.";

/// The held text's stand-in for the summary while the measurement still runs.
pub const MEASURING: &str = "the impact is still being measured";

/// The original's `deny` text. `{where}`, `{why}`, `{summary}`.
pub const DENIED: &str = "The approval gate held this command and did NOT run it{where}: {why}. The effect would have been: {summary}. Do not retry unless the user asks for it.";

/// The reasons of [`DENIED`] (the original's `why`).
pub const WHY_CANCELLED: &str = "the user pressed Cancel";
/// `{limit}`: the configured hold limit (10 minutes by default).
pub const WHY_TIMED_OUT: &str = "no answer within {limit}";
/// Approved, but not run in time: the approval cannot be used any more. `{limit}` as above.
pub const WHY_APPROVAL_EXPIRED: &str = "the user approved it, but it was not run within {limit} after that, so the approval has expired";
/// The approval was withdrawn because the session changed after the hold (work package 1.7b).
pub const WHY_SESSION_CHANGED: &str = "something was run in the session, or its working directory changed, after the approval was asked for, so the approval no longer describes what the command would do. To run it, send the call again without approval: it is held and measured anew";
pub const WHY_INTERRUPTED: &str = "the turn was interrupted";
pub const WHY_ERROR: &str = "the approval gate hit an error while holding it";
pub const WHY_UNKNOWN: &str = "no answer was recorded";

/// The original's `.catch` text: the guard itself failed, so nothing ran.
pub const GUARD_FAILED: &str = "Approval gate: the guard failed, so the command was held and not run. Ask the user for a decision.";

/// A redemption that does not match its approval.
pub const APPROVAL_NOT_VALID: &str = "Approval {id} is not valid for this call: {why}. The command was NOT run. Do not retry unless the user asks for it.";

/// The hold ended because the same call was held again. `{id}`, `{new}`.
pub const REPLACED: &str = "The question about approval {id} was withdrawn, and the command did NOT run: the session had changed, so the same call was measured and held again as approval {new}. Call approval_wait with {new} to learn the decision. Do not run the command another way.";

/// Refusals outright (the drivers' guard messages). `{rule}` is the rule identifier: the rule's
/// expression is not shown, as in the audit log. The drivers' text for a secret on the command line is gone: such a command
/// is not refused (`partnerit_classify::guard`), its answer carries `partnerit_secrets::secret_note`.
pub const REFUSED_LOGIN_SHELL: &str = "BLOCKED: this command would end the login shell and so disconnect the SSH session (rule {rule}): the session would be lost with whatever else runs in it. Nothing was sent. To end a script, run it as a background job instead.";
pub const REFUSED_DESTRUCTIVE: &str = "BLOCKED (irreversible operation, rule {rule}): the command could destroy data or a service in a way that cannot be undone, so a guard stops it before it is sent. Nothing was sent. If the user deliberately wants this, repeat the call with force; it will then wait for the user's approval.";
pub const REFUSED_LABEL: &str = "BLOCKED: the label of the element looks irreversible (rule {rule}): a click on it could delete or send something that cannot be taken back, so a guard stops it before it is sent. Nothing was sent. If the user deliberately wants this, repeat the call with force; it will then wait for the user's approval.";
pub const REFUSED_KEYS: &str = "BLOCKED: this key combination closes a window or opens the security screen (rule {rule}): that could end the session or lose the user's unsaved work, so a guard stops it before it is sent. Nothing was sent. Repeat with force if the user deliberately wants it; it will then wait for the user's approval.";

/// The original's `where`: ` (server1, server2)` or nothing.
pub fn where_suffix(servers: &[String]) -> String {
    if servers.is_empty() {
        String::new()
    } else {
        format!(" ({})", servers.join(", "))
    }
}

/// `10 minutes`, `1 minute`, `45 s`: the hold limit in the agent's texts.
pub fn limit_text(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        60 => "1 minute".into(),
        s if s >= 60 && s % 60 == 0 => format!("{} minutes", s / 60),
        _ => duration_text(d),
    }
}

/// `4 min 5 s`, `30 s`.
pub fn duration_text(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 60 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{s} s")
    }
}

pub fn held(id: &ApprovalId, summary: &str) -> String {
    HELD.replace("{id}", id.as_str()).replace("{summary}", summary)
}

/// What the agent is told besides [`HELD`] for a cluster or cloud command: what was recognised, where it acts, and the
/// command that shows the effect and is not held. Empty for every other command. The port's own (job-iwj4.2).
pub fn cloud_advice(report: &Report) -> String {
    let mut out = String::new();
    for s in &report.sections {
        let Outcome::Cloud { label, .. } = &s.outcome else { continue };
        out.push_str(&format!(" Held: {label}."));
        for n in &s.notes {
            match n {
                Note::CloudScope { .. } | Note::CloudCluster { .. } => out.push_str(&format!(" {}", n.en())),
                Note::CloudUnmeasured { preview: Some(p), .. } => out.push_str(&format!(" To see the effect without an approval, run: {p} .")),
                _ => {}
            }
        }
    }
    if !out.is_empty() {
        out.push_str(" The application itself measures only kubectl commands, for the user, with a dry run on the cluster. Reading commands, dry runs and ordinary changes are not held. Name the context, namespace or profile in the command.");
    }
    out
}

/// [`held`] for a registered hold, with [`cloud_advice`].
pub fn held_status(status: &Status) -> String {
    format!("{}{}", held(&status.id, &status.summary), cloud_advice(&status.report))
}

pub fn replaced(id: &ApprovalId, new: &ApprovalId) -> String {
    REPLACED.replace("{id}", id.as_str()).replace("{new}", new.as_str())
}

/// [`DENIED`] with a reason.
pub fn denied(servers: &[String], why: &str, summary: &str) -> String {
    DENIED.replace("{where}", &where_suffix(servers)).replace("{why}", why).replace("{summary}", summary)
}

/// The text for the state `wait` returned.
pub fn for_status(status: &Status) -> String {
    let servers = status.report.servers();
    match status.state {
        State::Pending => STILL_PENDING.replace("{id}", status.id.as_str()).replace("{remaining}", &duration_text(status.remaining)),
        State::Approved if status.expired => denied(&servers, &WHY_APPROVAL_EXPIRED.replace("{limit}", &limit_text(status.limit)), &status.summary),
        State::Approved if status.session.is_none() => APPROVED_LOCAL.replace("{id}", status.id.as_str()),
        State::Approved => APPROVED.replace("{id}", status.id.as_str()).replace("{where}", &where_suffix(&servers)),
        State::Cancelled => denied(&servers, WHY_CANCELLED, &status.summary),
        State::TimedOut => denied(&servers, &WHY_TIMED_OUT.replace("{limit}", &limit_text(status.limit)), &status.summary),
        State::Withdrawn => denied(&servers, WHY_SESSION_CHANGED, &status.summary),
    }
}

/// The text for a command the guard refuses outright.
pub fn refused(refusal: Refusal) -> String {
    let template = match refusal {
        Refusal::LoginShellExit(_) => REFUSED_LOGIN_SHELL,
        Refusal::Destructive(_) => REFUSED_DESTRUCTIVE,
        Refusal::DestructiveLabel(_) => REFUSED_LABEL,
        Refusal::DangerousKeys(_) => REFUSED_KEYS,
    };
    template.replace("{rule}", refusal.rule().as_str())
}

/// The text for a redemption the gate refused.
pub fn not_valid(id: &ApprovalId, error: &crate::hold::RedeemError) -> String {
    use crate::hold::{Binding, RedeemError};
    let why = match error {
        RedeemError::NotFound => "there is no such approval (the id may be mistyped, or the approval was already cleaned up); ask for a new one by repeating the original call",
        RedeemError::NotApproved(State::Pending) => "the user has not decided yet",
        RedeemError::NotApproved(State::Cancelled) => "the user cancelled it",
        RedeemError::NotApproved(State::TimedOut) => "it timed out without an answer",
        RedeemError::NotApproved(State::Approved) => "it is not approved",
        RedeemError::NotApproved(State::Withdrawn) => WHY_SESSION_CHANGED,
        RedeemError::Mismatch(Binding::Command) => "it was given for a different command",
        RedeemError::Mismatch(Binding::Conversation) => "it was given in a different conversation",
        RedeemError::Mismatch(Binding::Session) => "it was given for a different session",
        RedeemError::AlreadyUsed => "it was already used once",
        RedeemError::Expired => "it was not used in time after the approval",
    };
    APPROVAL_NOT_VALID.replace("{id}", id.as_str()).replace("{why}", why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_classify::Refusal;

    /// Owner's request, 2026-12-17: a refusal says what it protects and that nothing was sent.
    #[test]
    fn a_refusal_says_why_and_that_nothing_was_sent() {
        let rule = partnerit_patterns::PS_REMOVE_RULE;
        for r in [Refusal::LoginShellExit(rule), Refusal::Destructive(rule), Refusal::DestructiveLabel(rule), Refusal::DangerousKeys(rule)] {
            let t = refused(r);
            assert!(t.contains("Nothing was sent") && t.contains("rule ps.destructive.remove-recursive") && t.contains(": "), "{t}");
        }
        let t = not_valid(&ApprovalId::from("ap-1"), &crate::hold::RedeemError::NotFound);
        assert!(t.contains("no such approval") && t.contains("NOT run"), "{t}");
    }
}
