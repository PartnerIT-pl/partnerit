//! The error of a desktop tool: the original's exit code, a short kind and the message for the agent.

use serde_json::{json, Value};

/// Exit codes of `rdp.sh` (they differ from `tmux.sh`'s: 2 and 3 are swapped, 7 is a missing program). The VNC tools
/// use the same codes: there is no VNC script in the original, and one desktop family keeps the agents' handling the
/// same.
pub mod code {
    /// No session, not connected, no worker: nothing was sent.
    pub const NOT_AVAILABLE: i32 = 2;
    pub const USAGE: i32 = 3;
    /// Busy (another action, the human has control) or failed to connect.
    pub const BUSY: i32 = 4;
    pub const TIMEOUT: i32 = 5;
    /// Refused by the guard, or held for the user's approval.
    pub const BLOCKED: i32 = 6;
    /// Held by another conversation.
    pub const NOT_OWNER: i32 = partnerit_lease::BUSY_CODE;
}

/// A refused or failed operation: the original's exit code, a short kind and the message for the agent (English;
/// never text the human typed).
#[derive(Debug, Clone)]
pub struct Fail {
    pub code: i32,
    pub kind: &'static str,
    pub message: String,
    /// Extra fields for the agent (session, state, last line, ...).
    pub data: Value,
    /// Set for a state that is not done yet and not a failure (held for approval, still running, waiting for the
    /// user, paused by the user): the tool layer returns it as a normal result with this headline instead of an error
    /// (job-mltw; see `partnerit_mcp::pending` for why this differs from the original's exit codes). Library callers
    /// still get it as an `Err` with its kind.
    pub pending: Option<partnerit_mcp::pending::Note>,
}

impl Fail {
    pub fn new(code: i32, kind: &'static str, message: impl Into<String>) -> Fail {
        Fail { code, kind, message: message.into(), data: json!({}), pending: None }
    }

    pub fn usage(message: impl Into<String>) -> Fail {
        Fail::new(code::USAGE, "usage", message)
    }

    /// Adds a field to the JSON the tool returns.
    pub fn with(mut self, key: &str, v: Value) -> Fail {
        self.data[key] = v;
        self
    }

    /// Marks the failure as a pending state (see [`Fail::pending`]).
    pub fn pending(mut self, headline: impl Into<String>, next: Option<String>) -> Fail {
        self.pending = Some(partnerit_mcp::pending::Note::new(headline, next));
        self
    }

    /// The message as the tool returns it: a JSON object.
    pub fn to_json(&self) -> Value {
        let mut v = json!({"error": self.kind, "exit_code": self.code, "message": self.message});
        if let Value::Object(m) = &self.data {
            for (k, x) in m {
                v[k] = x.clone();
            }
        }
        v
    }
}

/// What the workspace gate said no to, as the tool's error.
impl From<partnerit_tool_common::workspace::GateRefusal> for Fail {
    fn from(r: partnerit_tool_common::workspace::GateRefusal) -> Fail {
        let f = Fail::new(r.exit_code(), r.kind(), r.message.clone()).with("outcome", json!(r.outcome.as_str()));
        if r.kind() == partnerit_approvals::operator::NO_OPERATOR_WINDOW {
            return f.with(partnerit_approvals::operator::FIELD, json!("none"));
        }
        f
    }
}
