//! The incident record: one detected secret, to be confirmed or dismissed by a person. It never contains the secret,
//! a part of it, its length or an unkeyed hash of it. The original text around the secret travels beside the incident
//! ([`crate::Detected`]), in memory only.
//!
//! Fields (the plan's list): who (user, conversation), where (system, host, session), when, path ([`Route`]), rule
//! and type, location (tool call or stream, line and byte offset of the marker in the *redacted* text), what the tool
//! worked on (the agent's tool and its [`Subject`]), the lines around the marker in the redacted text ([`Excerpt`]; why it
//! holds no detected secret is in `evidence.rs`) or why they are missing, reach (model, host, disk; [`Reach::Unknown`] is a value), state (open, then confirmed or
//! dismissed with who and when), format ([`SecretFormat`]: whether the value can be a real token), and the correlation key
//! ([`CorrelationKey`]: the context's keyed hash, which groups
//! the same secret within one redaction context and cannot be reversed or compared across contexts or devices).

use partnerit_audit::{ConversationId, Reach, Reached, SecretFormat, SecretRoute};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::command::CommandSecret;
use crate::context::{CorrelationKey, RedactedHit};
use crate::evidence::{Excerpt, Missing, Subject};

/// The five paths of the plan's table "Secret leak control".
///
/// Converts to the audit type with [`From`]; since work package 6.2 the audit type names the CLI too
/// (`claude_code_tool`, `copilot_tool`, `codex_tool`, `opencode_tool`, `pi_tool`, `grok_tool`, `antigravity_tool`; `agent_tool` stays readable for older
/// records).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Result of an SSH/RDP/VNC tool of the application.
    ToolResult,
    /// A command or a text an agent sent through a tool; [`Incident::command`] says what became of it. Until 2026-12-17 such a
    /// command was always refused.
    Command,
    /// A tool of Claude Code itself (read refused, or result replaced through the post-tool hook).
    ClaudeCodeTool,
    /// A tool of Copilot CLI itself (refused before, detected after).
    CopilotTool,
    /// A tool of Codex CLI itself (refused before; after, the output the model sees is replaced through the
    /// post-tool hook's block answer).
    CodexTool,
    /// A tool of OpenCode itself (`read`, `grep`, `shell`, ...; read refused, or the whole result replaced through the
    /// guard plugin's `execute.after`).
    // snake_case would give `open_code_tool`; the product name is one word.
    #[serde(rename = "opencode_tool")]
    OpenCodeTool,
    /// A tool of Pi itself (`read`, `bash`, ...; read refused, or result replaced through the generated extension's
    /// `tool_result` handler).
    PiTool,
    /// A tool of Grok Build itself (`read_file`, `run_terminal_command`, ...; read refused, or result replaced through the
    /// post-tool hook).
    GrokTool,
    /// A tool of Antigravity CLI itself (`read_file`, `run_command`, ...; read refused, or result replaced through the post-tool
    /// hook).
    AntigravityTool,
    /// The user's prompt.
    UserPrompt,
}

impl From<Route> for SecretRoute {
    fn from(r: Route) -> SecretRoute {
        match r {
            Route::ToolResult => SecretRoute::ToolResult,
            Route::Command => SecretRoute::Command,
            Route::ClaudeCodeTool => SecretRoute::ClaudeCodeTool,
            Route::CopilotTool => SecretRoute::CopilotTool,
            Route::CodexTool => SecretRoute::CodexTool,
            Route::OpenCodeTool => SecretRoute::OpenCodeTool,
            Route::PiTool => SecretRoute::PiTool,
            Route::GrokTool => SecretRoute::GrokTool,
            Route::AntigravityTool => SecretRoute::AntigravityTool,
            Route::UserPrompt => SecretRoute::UserPrompt,
        }
    }
}

/// Who: the logged-in user and the agent conversation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Who {
    pub user: Option<String>,
    pub conversation: Option<ConversationId>,
}

/// Where: the system (or the host label while the host has no system), the host and the terminal session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Where {
    pub system: Option<String>,
    pub host: Option<String>,
    pub session: Option<String>,
}

/// What carried the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    /// One tool call (an MCP tool of the application or an agent's own tool).
    ToolCall { tool: String, call_id: String },
    /// A terminal stream (the session's output in the panel).
    Stream { stream: String },
    /// A hook event of an agent CLI (`PostToolUse`, `UserPromptSubmit`, …).
    Hook { cli: String, event: String },
}

/// Where in the carrier: the marker's place in the redacted text (or nothing, for a command).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub origin: Origin,
    /// Name of the field of the tool result or hook payload, when known.
    pub field: Option<String>,
    /// Line of the marker in the redacted text, from 1.
    pub line: Option<u64>,
    /// Byte offset of the marker in the redacted text.
    pub offset: Option<u64>,
}

/// Review state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum State {
    Open,
    /// A real secret leaked; the owner should rotate it.
    Confirmed { by: String, at: String },
    /// Not a secret (a false positive) or not a leak.
    Dismissed { by: String, at: String },
}

impl State {
    /// When the person decided; `None` while the incident is open.
    pub fn decided_at(&self) -> Option<&str> {
        match self {
            State::Open => None,
            State::Confirmed { at, .. } | State::Dismissed { at, .. } => Some(at),
        }
    }
}

/// A state change that is not allowed (only an open incident can be confirmed or dismissed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateError;

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("only an open incident can be confirmed or dismissed")
    }
}

impl std::error::Error for StateError {}

/// What became of the command that carried the secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandOutcome {
    /// It was sent.
    Ran,
    /// It waits for the person's approval. The incident stays as it is when they decide: the approval's own records say
    /// whether it ran.
    Held,
    /// It was refused, and not because of the secret.
    Refused,
    /// An outcome a later version names.
    #[serde(other)]
    Other,
}

impl CommandOutcome {
    /// What the secret reached. The model wrote the command, so it has the value in every case.
    pub fn reached(self) -> Reached {
        let host = match self {
            CommandOutcome::Ran => Reach::Yes,
            CommandOutcome::Refused => Reach::No,
            CommandOutcome::Held | CommandOutcome::Other => Reach::Unknown,
        };
        // A shell's history, a log of the program, the agent's own transcript: not known.
        Reached { model: Reach::Yes, host, disk: Reach::Unknown }
    }
}

/// One incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    /// Identifier, chosen by the caller (unique per device).
    pub id: String,
    pub who: Who,
    #[serde(rename = "where")]
    pub where_: Where,
    /// UTC, RFC 3339 with milliseconds.
    pub detected_at: String,
    pub route: Route,
    /// Rule identifier (`text.secret.*`, `posix.secret.*`, `ps.secret.*`).
    pub rule: String,
    /// The type shown in the marker.
    pub secret_type: String,
    /// The marker that replaced the secret, when it was redacted (`[REDACTED:<type>:<n>]`).
    pub marker: Option<String>,
    pub location: Location,
    pub reached: Reached,
    pub state: State,
    /// Keyed hash of the value within its redaction context; `None` when the value's range is not known.
    pub correlation: Option<CorrelationKey>,
    /// How often the same secret (same rule, same correlation key) occurred in the one carrier the incident is about
    /// (one tool result, one hook payload); the location is the first occurrence. Added in work package 6.2 so that a
    /// secret printed a hundred times is one incident, not a hundred; records without it read as 1.
    #[serde(default = "one")]
    pub occurrences: u32,
    /// Whether the value can be a real token of its type, by its format alone, when it was detected. Only a hint for the
    /// person who decides: it never changes the state. Records without it read as [`SecretFormat::Unknown`].
    #[serde(default)]
    pub format: SecretFormat,
    /// The agent's own tool, as its CLI names it (`Read`, `Bash`), for an incident of a hook. A tool of the application is
    /// in `location.origin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_tool: Option<String>,
    /// What the tool worked on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    /// The redacted text around the marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<Excerpt>,
    /// Why there is no `excerpt`. Records of earlier versions have neither. The incident that sums up the rest of a carrier
    /// with very many secrets also has `more_secrets`, how many different ones it stands for ([`Missing::Rest`]).
    #[serde(flatten, with = "crate::evidence::in_record")]
    pub excerpt_missing: Option<Missing>,
    /// What became of the command, for a secret in a command or a typed text. Records of earlier versions do not have it:
    /// their command was refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandOutcome>,
    /// The prompt with this value was blocked, a person allowed the value, and a prompt with it was then sent to the model
    /// ([`Incident::send_with_consent`]). It says nothing about `state`: a person can knowingly send a real secret. A reader of an
    /// earlier version ignores the field and still sees `reached.model`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_with_consent: Option<Consent>,
}

/// Who allowed a value of a blocked prompt, and when a prompt with it was first sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consent {
    pub by: String,
    /// UTC, RFC 3339 with milliseconds.
    pub at: String,
}

fn one() -> u32 {
    1
}

/// The facts the caller knows about the occurrence.
#[derive(Debug, Clone)]
pub struct Occurrence {
    pub id: String,
    pub who: Who,
    pub where_: Where,
    pub at: OffsetDateTime,
    pub route: Route,
    pub origin: Origin,
    pub field: Option<String>,
    pub reached: Reached,
}

/// Nothing known about where the secret went.
pub const REACH_UNKNOWN: Reached = Reached { model: Reach::Unknown, host: Reach::Unknown, disk: Reach::Unknown };

impl Incident {
    /// From a redacted hit (tool results, hook results, streams).
    pub fn from_hit(hit: &RedactedHit, o: Occurrence) -> Incident {
        let excerpt = hit.shown.as_ref().map(|s| s.excerpt.clone());
        Incident {
            id: o.id,
            who: o.who,
            where_: o.where_,
            detected_at: partnerit_audit::format_rfc3339_millis(o.at),
            route: o.route,
            rule: hit.rule.id().to_string(),
            secret_type: hit.rule.kind().to_string(),
            marker: Some(hit.marker()),
            location: Location { origin: o.origin, field: o.field, line: Some(hit.line), offset: Some(hit.redacted.start as u64) },
            reached: o.reached,
            state: State::Open,
            correlation: Some(hit.correlation.clone()),
            occurrences: 1,
            format: hit.format,
            agent_tool: None,
            subject: None,
            excerpt_missing: excerpt.as_ref().and_then(|e| e.as_ref().err().copied()),
            excerpt: excerpt.and_then(Result::ok),
            command: None,
            sent_with_consent: None,
        }
    }

    /// From a command. It has no marker and no position in a redacted text;
    /// pass the correlation key when the rule gave a range (`RedactionContext::correlation_of`).
    pub fn from_command(secret: &CommandSecret, correlation: Option<CorrelationKey>, o: Occurrence) -> Incident {
        Incident {
            id: o.id,
            who: o.who,
            where_: o.where_,
            detected_at: partnerit_audit::format_rfc3339_millis(o.at),
            route: o.route,
            rule: secret.rule.clone(),
            secret_type: secret.kind.clone(),
            marker: None,
            location: Location { origin: o.origin, field: o.field, line: None, offset: None },
            reached: o.reached,
            state: State::Open,
            correlation,
            occurrences: 1,
            format: secret.format,
            agent_tool: None,
            subject: None,
            excerpt: None,
            excerpt_missing: None,
            command: None,
            sent_with_consent: None,
        }
    }

    /// A prompt with the value was sent to the model, as the person `by` allowed. `false` when that is noted already.
    pub fn send_with_consent(&mut self, by: &str, at: OffsetDateTime) -> bool {
        if self.sent_with_consent.is_some() {
            return false;
        }
        self.reached.model = Reach::Yes;
        self.sent_with_consent = Some(Consent { by: by.to_string(), at: partnerit_audit::format_rfc3339_millis(at) });
        true
    }

    /// The person confirms the leak.
    pub fn confirm(&mut self, by: &str, at: OffsetDateTime) -> Result<(), StateError> {
        self.decide(State::Confirmed { by: by.to_string(), at: partnerit_audit::format_rfc3339_millis(at) })
    }

    /// The person dismisses the incident.
    pub fn dismiss(&mut self, by: &str, at: OffsetDateTime) -> Result<(), StateError> {
        self.decide(State::Dismissed { by: by.to_string(), at: partnerit_audit::format_rfc3339_millis(at) })
    }

    /// The person takes back the decision, and the incident waits for one again. Returns the decision taken back: the
    /// incident itself keeps no trace of it, the audit log does.
    pub fn reopen(&mut self) -> Option<State> {
        (self.state != State::Open).then(|| std::mem::replace(&mut self.state, State::Open))
    }

    fn decide(&mut self, s: State) -> Result<(), StateError> {
        if self.state != State::Open {
            return Err(StateError);
        }
        self.state = s;
        Ok(())
    }

    /// The audit event for this incident. `position` and `length` of `SecretDetected` describe the original text;
    /// the incident knows only the marker's offset, so it records that offset and a length of 0. The excerpt and the subject
    /// are not in it: the log cannot be corrected, and the record of the tool call already has the command.
    pub fn audit_event(&self) -> partnerit_audit::Event {
        partnerit_audit::Event::SecretDetected {
            rule: self.rule.clone(),
            route: self.route.into(),
            field: self.location.field.clone(),
            position: self.location.offset.unwrap_or(0),
            length: 0,
            reached: self.reached,
            format: Some(self.format),
        }
    }
}

#[cfg(test)]
mod route_names {
    use super::*;

    /// The stored route names are matched by the window's catalogue and the server; each CLI's name is one word.
    #[test]
    fn every_agent_tool_route_has_its_stored_name() {
        for (route, name) in [
            (Route::ClaudeCodeTool, "claude_code_tool"),
            (Route::CopilotTool, "copilot_tool"),
            (Route::CodexTool, "codex_tool"),
            (Route::OpenCodeTool, "opencode_tool"),
            (Route::PiTool, "pi_tool"),
            (Route::GrokTool, "grok_tool"),
            (Route::AntigravityTool, "antigravity_tool"),
        ] {
            assert_eq!(serde_json::to_value(route).unwrap(), name);
            assert_eq!(serde_json::to_value(SecretRoute::from(route)).unwrap(), name);
        }
    }
}
