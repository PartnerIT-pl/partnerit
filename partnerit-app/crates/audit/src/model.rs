//! The record model.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Identifier of an agent conversation: the type of `partnerit-identity`. It is stored as the plain identifier; a
/// stored record is read through [`ConversationId::native`] (see there), so an old record with a short or foreign
/// identifier still reads.
pub use partnerit_identity::ConversationId;

/// Who, where and in which conversation an event happened. The device id is fixed per writer.
///
/// These fields are identifiers, not free text, and are not passed through the redactor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context {
    /// Logged-in user.
    pub user_id: Option<String>,
    /// Conversation of the agent.
    pub conversation: Option<ConversationId>,
    /// System identifier (see the plan, "System identity").
    pub system_id: Option<String>,
    /// Host identifier.
    pub host_id: Option<String>,
    /// Session key. Unique for one session of one workstation and fixed for its life (it survives the session's
    /// rename): `<transport>-<uid>` with a uid from [`new_session_uid`]. A key never belongs to two sessions, so the
    /// records of one session are those with its key (job-8vg.51; before, the key was `<transport>-<counter>` and the
    /// counter restarted with every login). Records of older versions have such keys, which can repeat.
    pub session_key: Option<String>,
}

/// The core that writes a log: `data.context.core` of every record it writes ([`crate::Writer::open_for_core`]). It is
/// inside `data`, not a field of the record, so the record keeps its twelve fields and the server's hash envelope reads
/// it as part of the data. Identifiers, not free text: they are not redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreContext {
    /// The core's instance id.
    pub instance: String,
    /// The name of the computer the core runs on.
    pub host: String,
    /// The account the core runs under.
    pub account: String,
}

/// A new unique part of a session key: 48 random bits from the system random source, as 12 lowercase hex digits.
///
/// # Panics
/// When the system random source fails (as the other random identifiers of the application do).
pub fn new_session_uid() -> String {
    let mut b = [0u8; 6];
    getrandom::fill(&mut b).expect("system random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Outcome of a tool call. The output itself is never recorded, only its size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    /// The call succeeded.
    Ok,
    /// The call failed with an error code.
    Error {
        /// Error code.
        code: String,
    },
    /// A guard refused the call.
    Refused {
        /// Reason (free text, redacted).
        reason: String,
    },
    /// The call has not done its work yet, and that is not a failure (job-mltw): `held_for_approval` (held for the
    /// user's approval; nothing ran), or a waiting state such as a background job that still runs or a login the user
    /// has not finished. The agent got a normal (not error) result that says so. Before job-mltw a hold was recorded
    /// as `{"status": "error", "code": "held_for_approval"}`; such records stay readable.
    Pending {
        /// The state's code.
        code: String,
    },
}

/// The route on which a secret was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretRoute {
    /// Result of an SSH/RDP/VNC tool.
    ToolResult,
    /// Command sent through a tool.
    Command,
    /// The agent's own tools, CLI not known. Written before work package 6.2; still read. New records name the CLI
    /// ([`SecretRoute::ClaudeCodeTool`], [`SecretRoute::CopilotTool`], and since job-oltp `codex_tool`, `opencode_tool` and
    /// `pi_tool`, since job-zbln `grok_tool`, since job-d4c0 `antigravity_tool`), because they are handled differently
    /// (Claude Code's results are replaced through the hook, Copilot CLI's only where the hook spike verified it).
    AgentTool,
    /// A tool of Claude Code itself (`Read`, `Bash`, ...).
    ClaudeCodeTool,
    /// A tool of Copilot CLI itself (`view`, `bash`, ...).
    CopilotTool,
    /// A tool of Codex CLI itself (`Bash`, `apply_patch`, ...).
    CodexTool,
    /// A tool of OpenCode itself (`read`, `shell`, ...).
    // snake_case would give `open_code_tool`; the product name is one word.
    #[serde(rename = "opencode_tool")]
    OpenCodeTool,
    /// A tool of Pi itself (`read`, `bash`, ...).
    PiTool,
    /// A tool of Grok Build itself (`read_file`, `run_terminal_command`, ...).
    GrokTool,
    /// A tool of Antigravity CLI itself (`read_file`, `run_command`, ...).
    AntigravityTool,
    /// User prompt.
    UserPrompt,
    /// Free text that was about to be written to this log.
    AuditField,
}

/// Whether a secret reached a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// It did.
    Yes,
    /// It did not.
    No,
    /// The detector does not know.
    Unknown,
}

/// What an offline check of a detected secret's format says. It judges the string alone: nobody is asked whether the
/// credential works, so `valid` does not mean that it does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretFormat {
    /// A checksum or an unambiguous structure agrees.
    Valid,
    /// A checksum or the structure is contradicted.
    Invalid,
    /// A well-formed JSON Web Token whose `exp` had passed when it was detected.
    Expired,
    /// No check for this type, or the value is not complete.
    #[default]
    Unknown,
}

/// Where a detected secret ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reached {
    /// The model.
    pub model: Reach,
    /// The host.
    pub host: Reach,
    /// A file on disk.
    pub disk: Reach,
}

/// What a held answer to a menu on the screen of a server or a device chooses. The window reads it (`ui/src/held-menu.ts`); its
/// texts are what stood on that screen, redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldMenu {
    /// How the input chooses.
    pub how: MenuChoice,
    /// The key of a typed answer.
    #[serde(default)]
    pub key: Option<String>,
    /// The entry's words; `None` when they are not known (`unread`). With [`MenuChoice::Several`]: one of the entries.
    #[serde(default)]
    pub words: Option<String>,
    /// The words are the answer to this question on the screen.
    #[serde(default)]
    pub question: Option<String>,
    /// Why there are no words.
    #[serde(default)]
    pub unread: Option<MenuUnread>,
    /// The row of the session's screen, from 1, of an entry that the agent may not see.
    #[serde(default)]
    pub row: Option<usize>,
    /// The sentence about this choice among the hold's risks and the labels of its report.
    pub says: String,
}

/// See [`HeldMenu::how`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuChoice {
    /// A number or a letter, or Enter for the default that the menu's question names.
    Typed,
    /// Enter or Space on the highlighted entry.
    Highlighted,
    /// Keys that pass several entries.
    Several,
}

/// See [`HeldMenu::unread`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuUnread {
    NotOnScreen,
    /// The menu is older than the agent's access to the session.
    Hidden,
}

/// What happened. Serialised as `"kind":"<snake_case name>","data":{...}`.
///
/// Open to additions: a stored record with a kind (or a payload) this version does not know is read as
/// [`Event::Unknown`], and the chain still verifies because the hash covers the bytes, not the model. The tool crates
/// write the kinds of their own through [`Event::Unknown`] as well.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// A tool call began.
    ToolCallStarted {
        /// Tool name.
        tool: String,
        /// Identifier that joins the start and the end of one call.
        call_id: String,
        /// Short description of the arguments (free text, redacted).
        arguments_summary: String,
    },
    /// A tool call ended.
    ToolCallFinished {
        /// Tool name.
        tool: String,
        /// Identifier of the call.
        call_id: String,
        /// Result.
        outcome: Outcome,
        /// Duration in milliseconds.
        duration_ms: u64,
        /// Size of the output in bytes (the output is not recorded).
        output_bytes: u64,
    },
    /// A command is held for approval.
    ApprovalRequested {
        /// Identifier of the approval.
        approval_id: String,
        /// The command (free text, redacted).
        command: String,
        /// Measured impact (free text, redacted).
        impact_summary: String,
        /// The entry of a menu that the input chooses (free texts, redacted).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        menu: Option<HeldMenu>,
    },
    /// The human approved.
    ApprovalApproved {
        /// Identifier of the approval.
        approval_id: String,
        /// Measured impact (free text, redacted).
        impact_summary: String,
    },
    /// The human cancelled.
    ApprovalCancelled {
        /// Identifier of the approval.
        approval_id: String,
        /// Measured impact (free text, redacted).
        impact_summary: String,
    },
    /// Nobody decided in time.
    ApprovalTimedOut {
        /// Identifier of the approval.
        approval_id: String,
        /// Measured impact (free text, redacted).
        impact_summary: String,
    },
    /// A conversation took the session lease.
    LeaseAcquired {},
    /// The lease was released.
    LeaseReleased {},
    /// The lease was taken over.
    LeaseTakenOver {
        /// The conversation that held it.
        from: Option<ConversationId>,
    },
    /// A session was opened.
    SessionOpened {
        /// Transport, for example `ssh`, `rdp`, `vnc`, `local`.
        transport: String,
    },
    /// A session was closed.
    SessionClosed {
        /// Reason (free text, redacted).
        reason: String,
    },
    /// An agent CLI was launched.
    AgentLaunched {
        /// Which CLI.
        cli: String,
        /// Whether the guarded launch checks passed.
        guarded: bool,
    },
    /// An agent CLI stopped. The four optional fields say how the launch ended; they are absent when the writer did not
    /// know (the test driver's end of a launch) and in records of versions that wrote them in a separate
    /// `agent_stop_reason` record (job-abp; no longer written, it reads as an unknown kind).
    AgentStopped {
        /// Which CLI.
        cli: String,
        /// Whether it ran guarded.
        guarded: bool,
        /// Who or what ended it (`program_ended`, `tab_closed`, `person_ended`, `session_ended`, `start_failed`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ended_by: Option<String>,
        /// The terminal core's word for how the program ended, when known (free text, redacted).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// Exit code, when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        /// Signal number, when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
    },
    /// The user logged in (the window's services started for this login).
    Login {
        /// How: `interactive` (the browser login), `delegated` (handed over by another core of the user) or `stored` (the login restored from the stored files). Absent in
        /// records of versions that did not say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
    },
    /// The login ended.
    Logout {
        /// Why: `user` (logged out), `revoked` (access revoked), `offline_grace` (the server stayed unreachable too
        /// long), `expired` (the stored login expired and could not be renewed), `window_closed` (the window closed
        /// while logged in). Absent in records of versions that did not say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The offline ticket could not be renewed.
    TicketRenewalFailed {
        /// Reason (free text, redacted).
        reason: String,
    },
    /// A secret was detected. Never carries the matched text.
    SecretDetected {
        /// Rule identifier.
        rule: String,
        /// Route on which it was found.
        route: SecretRoute,
        /// Name of the field it was found in, when known.
        field: Option<String>,
        /// Byte offset in the original text.
        position: u64,
        /// Byte length in the original text.
        length: u64,
        /// Where it ended up.
        reached: Reached,
        /// Whether it can be a real token of its type. Absent in records of versions that did not check.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<SecretFormat>,
    },
    /// The writer found a damaged tail when it opened the log and left it in place. The bytes
    /// `[offset, offset + length)` of the file are the fragment; `sha256` is their digest.
    LogRecovered {
        /// Byte offset of the fragment.
        offset: u64,
        /// Length of the fragment in bytes (includes the separator NUL + newline the writer added after it).
        length: u64,
        /// Lowercase hex SHA-256 of the fragment.
        sha256: String,
    },
    /// The log could not be written for a time and is written again: the first record after it (after the
    /// [`Event::LogRecovered`] of a torn line, when there is one). The time of the record is the end of that time.
    LogResumed {
        /// When the first write or sync failed, UTC, RFC 3339.
        failed_at: String,
        /// What failed last: `write`, `sync` or `check`.
        operation: String,
        /// The last error (free text, redacted).
        reason: String,
        /// How many calls to record something were refused meanwhile, the one whose write failed included.
        refused: u64,
        /// Sequence numbers of the first and the last record whose place on the disk is not known: a sync failed after
        /// they were written, and the system may have dropped them although they still read back. Absent when no sync failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unconfirmed_from: Option<u64>,
        /// See `unconfirmed_from`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unconfirmed_to: Option<u64>,
    },
    /// A hook event reported by an agent CLI. The fields are the application's own set of keys (`hook`, `tool`,
    /// `gate`, `basis`, ...) and vary with the hook, so they stay an open map. Every string in it is redacted.
    AgentHook {
        /// The stored fields, as they are.
        #[serde(flatten)]
        fields: Map<String, Value>,
    },
    /// An agent launch that was not guarded, written next to its [`Event::AgentLaunched`] (which has no field for
    /// the reasons).
    AgentLaunchNotGuarded {
        /// Which CLI.
        cli: String,
        /// What the application did not receive, in English.
        missing: Vec<String>,
    },
    /// Problems the preparation of an agent launch reported but that did not stop it (a project turning hooks off,
    /// an unreadable settings file, an MCP name clash, ...), written once per launch and only when there are some.
    /// A record of its own: [`Event::AgentLaunched`] has no field for them, and a new kind leaves the stored format of
    /// the existing ones as it is (an older reader reads it as an unknown kind).
    AgentLaunchWarnings {
        /// Which CLI.
        cli: String,
        /// The warnings, in English (free text with file paths, redacted; never file contents).
        warnings: Vec<String>,
    },
    /// A connection to the application's socket was refused.
    AppConnectionRefused {
        /// Which role connected (free text, redacted).
        role: String,
        /// Why it was refused (free text, redacted).
        reason: String,
    },
    /// The CLI of a launch reported another working directory than the one known.
    AgentDirectoryChanged {
        /// Which CLI.
        cli: String,
        /// The new directory (free text, redacted).
        directory: String,
        /// The directory known before (free text, redacted).
        previous: String,
    },
    /// A kind this version has no variant for, or a payload that does not fit its variant. Read from the log, and
    /// also what other parts of the application write for kinds of their own (`ssh_*`, `rdp_*`, `vnc_*`, `web_*`,
    /// `kb_collected`, ...): the writer redacts every string in it.
    #[serde(skip)]
    Unknown {
        /// The stored kind.
        kind: String,
        /// The stored payload.
        data: Value,
    },
}

impl Event {
    /// The stored payload (`data`), keys sorted, as it is written to the log. `Null` when the event cannot be encoded.
    pub fn data(&self) -> Value {
        self.wire().map(|(_, data)| data).unwrap_or(Value::Null)
    }

    /// The stored kind name.
    pub fn kind(&self) -> String {
        match self.wire() {
            Ok((kind, _)) => kind,
            Err(_) => String::new(),
        }
    }

    /// `(kind, data)` as stored. The keys of `data` are sorted here, at every depth, and not left to `serde_json`:
    /// its map keeps insertion order when any crate of the same build turns on the `preserve_order` feature (the
    /// guard crates do), so without the sort the stored line would depend on what else is compiled into the binary.
    pub(crate) fn wire(&self) -> Result<(String, Value), serde_json::Error> {
        if let Event::Unknown { kind, data } = self {
            let mut data = data.clone();
            data.sort_all_objects();
            return Ok((kind.clone(), data));
        }
        let mut v = serde_json::to_value(self)?;
        let kind = v["kind"].as_str().unwrap_or_default().to_string();
        let mut data = v.get_mut("data").map(Value::take).unwrap_or_else(|| Value::Object(Default::default()));
        data.sort_all_objects();
        Ok((kind, data))
    }

    pub(crate) fn from_wire(kind: String, data: Value) -> Event {
        let tagged = serde_json::json!({ "kind": kind, "data": data });
        match serde_json::from_value::<Event>(tagged) {
            Ok(e) => e,
            Err(_) => Event::Unknown { kind, data },
        }
    }

    /// Passes every free-text field through `f(field_name, text)` and stores the result.
    pub(crate) fn redact_texts(&mut self, f: &mut dyn FnMut(&'static str, &str) -> String) {
        let mut apply = |name: &'static str, s: &mut String| {
            *s = f(name, s);
        };
        match self {
            Event::ToolCallStarted { arguments_summary, .. } => apply("arguments_summary", arguments_summary),
            Event::ToolCallFinished { outcome, .. } => match outcome {
                Outcome::Ok => {}
                Outcome::Error { code } | Outcome::Pending { code } => apply("outcome.code", code),
                Outcome::Refused { reason } => apply("outcome.reason", reason),
            },
            Event::ApprovalRequested { command, impact_summary, menu, .. } => {
                apply("command", command);
                apply("impact_summary", impact_summary);
                if let Some(HeldMenu { key, words, question, says, .. }) = menu {
                    [key, words, question].into_iter().flatten().chain([says]).for_each(|t| apply("menu", t));
                }
            }
            Event::ApprovalApproved { impact_summary, .. }
            | Event::ApprovalCancelled { impact_summary, .. }
            | Event::ApprovalTimedOut { impact_summary, .. } => apply("impact_summary", impact_summary),
            Event::SessionClosed { reason } | Event::TicketRenewalFailed { reason } | Event::LogResumed { reason, .. } => apply("reason", reason),
            Event::Unknown { data, .. } => redact_value(data, f),
            Event::AgentHook { fields } => fields.values_mut().for_each(|v| redact_value(v, f)),
            Event::AppConnectionRefused { role, reason } => {
                apply("role", role);
                apply("reason", reason);
            }
            Event::AgentStopped { reason: Some(reason), .. } => apply("reason", reason),
            // The key of a tool's result, which the tool chose.
            Event::SecretDetected { field: Some(field), .. } => apply("field", field),
            Event::AgentLaunchWarnings { warnings, .. } => warnings.iter_mut().for_each(|w| apply("warning", w)),
            Event::AgentDirectoryChanged { directory, previous, .. } => {
                apply("directory", directory);
                apply("previous", previous);
            }
            _ => {}
        }
    }
}

fn redact_value(v: &mut Value, f: &mut dyn FnMut(&'static str, &str) -> String) {
    match v {
        Value::String(s) => *s = f("data", s),
        Value::Array(a) => a.iter_mut().for_each(|x| redact_value(x, f)),
        Value::Object(m) => m.values_mut().for_each(|x| redact_value(x, f)),
        _ => {}
    }
}

/// One stored record.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(from = "RawRecord")]
pub struct Record {
    /// Format version.
    pub v: u32,
    /// Sequence number, starting at 1.
    pub seq: u64,
    /// Hash of the previous record (the genesis hash for the first one).
    pub prev: String,
    /// UTC timestamp, RFC 3339.
    pub ts: String,
    /// Device id.
    pub device: String,
    /// User id.
    pub user: Option<String>,
    /// Conversation id.
    pub conversation: Option<ConversationId>,
    /// System identifier.
    pub system: Option<String>,
    /// Host identifier.
    pub host: Option<String>,
    /// Session key.
    pub session: Option<String>,
    /// The event.
    pub event: Event,
    /// Hash of this record.
    pub hash: String,
}

#[derive(Deserialize)]
struct RawRecord {
    v: u32,
    seq: u64,
    prev: String,
    ts: String,
    device: String,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    conversation: Option<ConversationId>,
    #[serde(default)]
    system: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    session: Option<String>,
    kind: String,
    #[serde(default)]
    data: Value,
    hash: String,
}

impl From<RawRecord> for Record {
    fn from(r: RawRecord) -> Self {
        Record {
            v: r.v,
            seq: r.seq,
            prev: r.prev,
            ts: r.ts,
            device: r.device,
            user: r.user,
            conversation: r.conversation,
            system: r.system,
            host: r.host,
            session: r.session,
            event: Event::from_wire(r.kind, r.data),
            hash: r.hash,
        }
    }
}
