//! Secret leak control on the agents' own routes (plan, "Secret leak control"; work package 6.2): the hook events of
//! Claude Code, Copilot CLI, Codex CLI, OpenCode, Pi and Grok Build, with the detector of `partnerit-secrets`. OpenCode (job-oltp)
//! is handled like Claude Code: a credential-file read (`read`, `grep`, `shell`) is denied, every tool result with a hit
//! is replaced (its guard plugin replaces the whole result, so `reached.model` is `no` for every tool), and a prompt
//! with a secret is blocked.
//!
//! | Event | Claude Code | Copilot CLI | Codex CLI | Pi (through the launch's extension) |
//! |---|---|---|---|---|
//! | pre-tool | a file tool (`Read`, `Grep`, `NotebookRead`) or a shell command reading a credential file is denied | the same (`view`, `grep`, `rg`, shell) | the same (its shell, `Bash`; it has no file-reading tool of its own) | the same (`read`, shell) |
//! | post-tool | a hit replaces the output through `updatedToolOutput`, in the tool's own shape (every tool) | a hit replaces the output through `modifiedResult` for `view` and MCP tools (the shapes spike 0.4 verified); other tools: detected only | a hit replaces the output through a post-tool `block` whose reason the model reads instead (every tool; the bridge prints the redacted output as text, `bridge::hook::CODEX_REPLACED`) | a hit replaces the content array (every tool, error results included) |
//! | post-tool failure | detected only (OpenCode: replaced, its plugin sets the error that the model gets) | detected only | (Codex has no such event) | not sent (the extension sends error results as post-tool) |
//! | prompt | blocked with a request to rephrase | detected only (the plan: Copilot's command hooks cannot change prompts by their documentation) | blocked, as Claude Code (design `agent-clis-codex.md` E6) | blocked (the extension answers `input` with `handled`) |
//!
//! Grok Build (job-zbln) is handled like Claude Code, except that its results are first made plain text ([`crate::grok`]) and
//! are replaced by a text, which reaches the model for every tool. The error text of a failed call cannot be replaced.
//!
//! Antigravity CLI (job-d4c0): the host first gives its events the fields used here ([`crate::antigravity::normalise`]); results are
//! replaced by a text for every tool, except the error text of a failed call. A command that takes longer than its wait goes to the background, and
//! the model gets what it printed so far without any hook. So a hit in the output of such a command is recorded with `unknown`, and a
//! command that prints a secret and is still there when the turn or the launch ends is an incident of its own ([`SecretHooks::early`]).
//!
//! `reached.model` says what the record can stand behind: `no` only where the replacement is a shape the spike
//! verified (Claude Code `Read` and MCP tools, Copilot CLI `view` and MCP tools, Codex CLI `Bash` and MCP tools, Pi
//! every tool: its `tool_result` handler replaces the content of any tool, and the Pi spike saw it for `bash` and an
//! MCP tool), `unknown` where the output was replaced in a shape not verified (Claude Code `Bash`, `Grep`, ...; Codex's
//! other tools such as `apply_patch`), `yes` where it was only detected.
//!
//! A secret on the line of a shell command (pre-tool, every CLI) does not deny it (owner's decision, 2026-12-17): the command
//! runs, is held or is denied as it would be without the secret, and one incident says which ([`SecretHooks::command`]).
//! Claude Code, Codex CLI and Grok Build also give the model a note; Copilot CLI, OpenCode and Pi have no channel for a note beside
//! an allowed call, so there the incident is all. The same secret in the command's own output is replaced as above and is no
//! second incident.
//!
//! A post-tool event too large for the application to check (over `MAX_HOOK_EVENT`) is withheld by the bridge itself
//! and announced without its content; it becomes one incident with the rule [`UNCHECKED_TOO_LARGE`]
//! ([`SecretHooks::unchecked`]).
//!
//! Every hit becomes an incident through the host's [`IncidentSink`]; repeats of the same secret in one payload are
//! one incident with a count. The numbers of the markers are kept per conversation, so the same value keeps its
//! number across the conversation's tool results.
//!
//! A shell command that prints a secret with nothing beside it (`kubectl get secret … -o jsonpath`, job-cdhm) is recognised
//! by its text (`partnerit_classify::secret_output`), and what it printed is hidden like any other hit, where the table above says that
//! the CLI takes a replacement. When such a command goes on in the background, the conversation remembers the identifier or
//! the output file that its result names ([`TASK_FIELDS`]), and a later tool call that names it is read the same way. Not seen:
//! a background process whose later output a CLI gives the model without a hook event (Codex CLI's `write_stdin`).
//!
//! Of a payload, an incident stores what `partnerit-secrets` (`evidence.rs`) redacted: the lines around the marker, and the
//! path or the command of the tool. The original lines go with it in memory only ([`Detected`]). Nothing else is kept.

use crate::hooks::{line_dialect, tool_output, Decision, ToolUse};
use crate::launch::CliKind;
use partnerit_audit::{Reach, Reached};
use partnerit_classify::{secret_output, SecretOutput};
use partnerit_identity::ConversationId;
use partnerit_secrets::{
    credential_file, credential_file_in_command, incident_id, CommandSecret, CorrelationKey, CredentialFile, Detected, Evidence, HitGroups, Incident, Missing,
    Occurrence, Origin, RedactionContext, Route, SecretFormat, Subject, SubjectKind, Where, Who,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Mutex;

/// What a hook's secret check decided, with its incidents (recorded by the host).
#[derive(Debug, Default)]
pub struct Outcome {
    /// The decision, when the check makes one (`None`: the other policies decide).
    pub decision: Option<Decision>,
    pub incidents: Vec<Detected>,
    /// Rules of the hits, for the hook's audit record (never the text).
    pub rules: Vec<String>,
}

/// The route of a CLI's own tools.
pub fn route(cli: CliKind) -> Route {
    match cli {
        CliKind::Claude => Route::ClaudeCodeTool,
        CliKind::Copilot => Route::CopilotTool,
        CliKind::Codex => Route::CodexTool,
        CliKind::OpenCode => Route::OpenCodeTool,
        CliKind::Pi => Route::PiTool,
        CliKind::Grok => Route::GrokTool,
        CliKind::Antigravity => Route::AntigravityTool,
    }
}

/// The file tools whose path is read (by name, all CLIs), and the input fields that carry the path. OpenCode's and
/// Pi's `read` (and OpenCode's `grep`) take the path in `path` (OpenCode 2.5.1, `packages/core/src/tool/plugin/read.ts`,
/// `grep.ts`); Grok Build's `read_file` takes it in `target_file`, its `grep` in `path`. Antigravity
/// CLI's `Path` arrives as `file_path` (as written) and `path` (where it leads).
const READ_TOOLS: &[&str] = &["Read", "Grep", "NotebookRead", "view", "grep", "rg", "read", "read_file"];
const PATH_FIELDS: &[&str] = &["file_path", "path", "notebook_path", "target_file"];

/// The tool's input object, from either CLI's payload (`tool_input`, `toolArgs` as an object or a JSON string).
fn tool_input(payload: &Value) -> Value {
    let input = payload.get("tool_input").or_else(|| payload.get("toolArgs")).cloned().unwrap_or(Value::Null);
    // Grok Build wraps an MCP call's arguments: `{"tool_name":"partnerit__x","tool_input":{…}}`.
    if let (Some(name), Some(inner)) = (input.get("tool_name"), input.get("tool_input")) {
        if payload.get("tool_name") == Some(name) {
            return inner.clone();
        }
    }
    match input {
        Value::String(t) => serde_json::from_str(&t).unwrap_or(Value::Null),
        v => v,
    }
}

/// The denial for a credential-file read (English, for the model; names the rule, not the path's content).
pub fn credential_denial(c: &CredentialFile) -> String {
    format!(
        "Denied by the PartnerIT application: this reads a file that holds credentials by its nature (rule {}). \
         Agents do not read credential files: their content would reach the model and the conversation's records. If \
         you need something from it, ask the user: they can give you the part that is not secret or do that step \
         themselves. Do not try to read it another way.",
        c.rule
    )
}

/// The block of a prompt with a secret (English; shown to the user by the CLI). Names the rules, never the text.
pub fn prompt_block(rules: &[String]) -> String {
    format!(
        "Blocked by the PartnerIT application: the prompt contains what looks like a secret (rule {}). It was \
         not sent to the model. Rephrase it without the value. Credentials are never typed into the conversation: the \
         application asks for them in its own window when a connection needs them.",
        rules.join(", ")
    )
}

/// The fields that name a shell that runs on, or the file with its output, in a result or in the input of a later call: Claude
/// Code's `Bash` (`backgroundTaskId`, `persistedOutputPath`) and `TaskOutput` (`task_id`), Copilot CLI's `bash` and `read_bash`
/// (`shellId`), Grok Build's `BackgroundTaskStarted` (`task_id`, and the paths of [`crate::grok`]) and its waiting tool
/// (`outputFilePath`), Antigravity CLI's `manage_task` (`TaskId`, also given to the results of its shell). Only the names in `bridge::hook` and Copilot's `shellId` are confirmed by this project's payloads; the others are
/// spellings that cost nothing when they do not occur.
const TASK_FIELDS: &[&str] = &[
    "backgroundTaskId", "background_task_id", "taskId", "task_id", "bash_id", "shellId", "shell_id", "persistedOutputPath", "outputPath", "output_path", "outputFile", "output_file", "outputFilePath", "TaskId",
];
/// The fields of a result that say something about the call. They are no output, so a command's word does not hide them; the
/// rules for text apply to them as to everything.
const ABOUT_FIELDS: &[&str] = &[
    "type", "resultType", "filePath", "file_path", "path", "cwd", "workdir", "command", "description", "title", "name", "status", "task_type", "retrieval_status", "mimeType",
    "returnCodeInterpretation", "sessionID", "sessionId", "session_id", "callID", "agy_before", "agy_after",
];

/// What one conversation's checks remember.
#[derive(Default)]
struct Conversation {
    redaction: RedactionContext,
    /// The shells in the background that print a secret, by what names them.
    tasks: Vec<(String, SecretOutput)>,
    /// Secrets that a command line had, and so are incidents already.
    sent: Vec<CorrelationKey>,
}

impl Conversation {
    /// The names stand for a command that prints `of` from now on.
    fn remember(&mut self, names: Vec<String>, of: &SecretOutput) {
        for n in names {
            self.tasks.retain(|(t, _)| *t != n);
            self.tasks.push((n, of.clone()));
        }
    }

    /// What the output of this call holds, when that is a secret: told by its command, or by the background shell it reads.
    fn prints(&mut self, tool: &ToolUse, input: &Value, output: &Value) -> Option<SecretOutput> {
        let mut names = Vec::new();
        task_names(input, &mut names);
        let Some(command) = tool.command.as_deref().filter(|_| !tool.tool.starts_with("write_") && tool.tool != "manage_task") else {
            // Ending a shell prints a message, not its output.
            let ends = ["kill", "stop"].iter().any(|w| tool.tool.to_ascii_lowercase().contains(w));
            let of = self.tasks.iter().find(|(n, _)| !ends && (names.contains(n) || mentions(input, n))).map(|(_, of)| of.clone())?;
            // Grok Build's waiting tool returns no output but the path of the file with it, which the model reads next.
            let known = names.len();
            task_names(output, &mut names);
            for n in names.drain(known..).filter(|n| mentions(&Value::String(n.clone()), n)) {
                if !self.tasks.iter().any(|(t, _)| *t == n) {
                    self.tasks.push((n, of.clone()));
                }
            }
            return Some(of);
        };
        let of = secret_output(command, line_dialect(tool));
        task_names(output, &mut names);
        match &of {
            Some(of) => {
                self.remember(names, of);
                Some(of.clone())
            }
            None => {
                let read = self.tasks.iter().find(|(n, _)| mentions(input, n)).map(|(_, of)| of.clone());
                // The same shell runs another command now.
                self.tasks.retain(|(t, _)| !names.contains(t));
                read
            }
        }
    }
}

/// The values of [`TASK_FIELDS`] in `v`.
fn task_names(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Array(a) => a.iter().for_each(|x| task_names(x, out)),
        Value::Object(m) => {
            for (k, x) in m {
                match x {
                    Value::String(s) if !s.is_empty() && TASK_FIELDS.contains(&k.as_str()) => out.push(s.clone()),
                    Value::Number(n) if TASK_FIELDS.contains(&k.as_str()) => out.push(n.to_string()),
                    _ => task_names(x, out),
                }
            }
        }
        _ => {}
    }
}

/// Whether a string of `input` contains `name` (`tail …/tasks/<id>.output`). A short name (`1`) says nothing there, and `…/task-2` is not in
/// `…/task-21`.
fn mentions(input: &Value, name: &str) -> bool {
    name.len() >= 8
        && match input {
            Value::String(s) => {
                let number = name.ends_with(|c: char| c.is_ascii_digit());
                s.match_indices(name).any(|(i, _)| !(number && s[i + name.len()..].starts_with(|c: char| c.is_ascii_digit())))
            }
            Value::Array(a) => a.iter().any(|x| mentions(x, name)),
            Value::Object(m) => m.values().any(|x| mentions(x, name)),
            _ => false,
        }
}

/// The secret checks of the hook events, with one redaction context per conversation.
#[derive(Default)]
pub struct SecretHooks {
    contexts: Mutex<HashMap<String, Conversation>>,
}

impl SecretHooks {
    /// Forgets a conversation's numbering (its launch ended).
    pub fn forget(&self, conversation: &ConversationId) {
        self.contexts.lock().unwrap_or_else(|p| p.into_inner()).remove(conversation.as_str());
    }

    fn redact(&self, conversation: &ConversationId, text: &str) -> partnerit_secrets::Redaction {
        let mut map = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(conversation.as_str().to_string()).or_default().redaction.redact(text)
    }

    /// Redacts a text of the output of a command that prints `of`, found in `field`.
    fn redact_told(&self, conversation: &ConversationId, field: &str, text: &str, of: &SecretOutput) -> partnerit_secrets::Redaction {
        let mut map = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
        let c = &mut map.entry(conversation.as_str().to_string()).or_default().redaction;
        match field {
            f if TASK_FIELDS.contains(&f) || ABOUT_FIELDS.contains(&f) => c.redact(text),
            "stderr" => c.redact_error_output(text, of),
            _ => c.redact_output(text, of),
        }
    }

    /// Pre-tool: a read of a credential file is denied.
    pub fn pre_tool(&self, who: &Who, cli: CliKind, tool: &ToolUse, payload: &Value) -> Outcome {
        let input = tool_input(payload);
        let mut found = None;
        if READ_TOOLS.contains(&tool.tool.as_str()) {
            for f in PATH_FIELDS {
                if let Some(c) = input.get(*f).and_then(Value::as_str).and_then(credential_file) {
                    found = Some((c, *f));
                    break;
                }
            }
        }
        if found.is_none() {
            if let Some(c) = tool.command.as_deref().and_then(credential_file_in_command) {
                found = Some((c, "command"));
            }
        }
        let Some((c, field)) = found else { return Outcome::default() };
        let secret = CommandSecret { rule: c.rule.to_string(), kind: c.kind.to_string(), range: None, format: SecretFormat::Unknown };
        // Nothing was read: the secret reached nothing.
        let reached = Reached { model: Reach::No, host: Reach::No, disk: Reach::No };
        let mut d = Detected::from(Incident::from_command(&secret, None, occurrence(who, cli, "pre_tool", Some(field), reached)));
        d.incident.excerpt_missing = Some(Missing::NothingRead);
        // The person sees the command or the path as the agent wrote it; no part of it is known to be a secret.
        let refused = if field == "command" { tool.command.as_deref() } else { input.get(field).and_then(Value::as_str) };
        d.evidence = refused.map(|t| Evidence::of(t, None));
        let mut found = vec![d];
        with_tool(&mut found, &tool.tool, Subject::of_arguments(&arguments(tool, &input)));
        Outcome { decision: Some(Decision::Deny { reason: credential_denial(&c) }), incidents: found, rules: vec![c.rule.to_string()] }
    }

    /// Pre-tool: the incident of a secret on a shell command's line, `None` without one. The host sets its outcome
    /// (`Detected::with_outcome`) when the decision is known. Nothing is decided here.
    pub fn command(&self, conversation: &ConversationId, who: &Who, cli: CliKind, tool: &ToolUse) -> Option<Detected> {
        let command = tool.command.as_deref()?;
        let secret = crate::approvals::shells(line_dialect(tool)).iter().find_map(|s| partnerit_secrets::command_secret(command, *s))?;
        let correlation = {
            let mut map = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
            let c = map.entry(conversation.as_str().to_string()).or_default();
            let mut keys: Vec<CorrelationKey> = c.redaction.redact(command).hits.into_iter().map(|h| h.correlation).collect();
            let marks = partnerit_secrets::redact_command(command, crate::approvals::shells(line_dialect(tool))).secrets;
            keys.extend(marks.into_iter().filter_map(|m| c.redaction.correlation_of(command, m.original)));
            keys.retain(|k| !c.sent.contains(k));
            c.sent.extend(keys);
            secret.range.clone().and_then(|r| c.redaction.correlation_of(command, r))
        };
        let reached = Reached { model: Reach::Yes, host: Reach::No, disk: Reach::Unknown };
        let at = Occurrence { route: Route::Command, ..occurrence(who, cli, "pre_tool", Some("command"), reached) };
        let mut d = Detected::from_command(&secret, command, correlation, at).about(Subject::new(SubjectKind::Command, command));
        d.incident.agent_tool = tool_name(&tool.tool);
        Some(d)
    }

    /// Pre-tool, after the command was let through: what it prints when that is a secret. From now on `names` (its task and the files with its output)
    /// stand for it, because the agent can read them before the command ends.
    pub fn started(&self, conversation: &ConversationId, tool: &ToolUse, names: Vec<String>) -> Option<SecretOutput> {
        let of = secret_output(tool.command.as_deref()?, line_dialect(tool))?;
        let mut map = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(conversation.as_str().to_string()).or_default().remember(names, &of);
        Some(of)
    }

    /// The incident of a command in the background that prints a secret and has not ended: the model got what it printed first, and no hook saw it.
    pub fn early(&self, who: &Who, cli: CliKind, event: &str, tool: &ToolUse, of: &SecretOutput) -> Detected {
        let (rule, kind) = partnerit_secrets::output_rule(of);
        let secret = CommandSecret { rule: rule.to_string(), kind: kind.to_string(), range: None, format: SecretFormat::Unknown };
        let reached = Reached { model: Reach::Unknown, host: Reach::No, disk: Reach::Unknown };
        let mut found = [Detected::from(Incident::from_command(&secret, None, occurrence(who, cli, event, Some("tool_output"), reached)))];
        found[0].incident.excerpt_missing = Some(Missing::NotChecked);
        with_tool(&mut found, &tool.tool, tool.command.as_deref().and_then(|c| Subject::new(SubjectKind::Command, c)));
        let [d] = found;
        d
    }

    /// Post-tool (and post-tool failure): the output is scanned; on a hit it is replaced where the CLI allows it.
    pub fn post_tool(&self, conversation: &ConversationId, who: &Who, cli: CliKind, tool: &ToolUse, payload: &Value, failed: bool) -> Outcome {
        // A failed call's payload carries the error text (`error`) instead of an output.
        let Some(out) = tool_output(payload).or_else(|| payload.get("error")) else { return Outcome::default() };
        let readable = (cli == CliKind::Grok).then(|| crate::grok::readable(out));
        let out = readable.as_ref().unwrap_or(out);
        let mut groups = HitGroups::new();
        let mut red = out.clone();
        let of = {
            let mut map = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
            map.entry(conversation.as_str().to_string()).or_default().prints(tool, &tool_input(payload), out)
        };
        self.redact_value(conversation, "tool_output", &mut red, of.as_ref(), &mut groups);
        if groups.is_empty() {
            return Outcome::default();
        }
        let (replacement, model) = match (cli, failed) {
            // OpenCode gives the model the error that its plugin leaves behind, so the redacted one takes its place.
            (CliKind::OpenCode, true) => (Some(red.clone()), Reach::No),
            (_, true) => (None, Reach::Yes),
            // The whole `tool_response` with its strings redacted, every field kept. This is the form spike 0.4 echoed
            // (its document abbreviates it to `{"type":"text","file":{"content":…}}`). Claude Code 2.1.339 silently
            // ignores a `Read` replacement without `filePath`, `numLines`, … and gives the model the original (seen in
            // the first paid run of tests/e2e-secrets.sh).
            (CliKind::Claude, false) => (Some(red.clone()), if replacement_verified(cli, &tool.tool) { Reach::No } else { Reach::Unknown }),
            // Pi: the extension sends `event.content` (a content array) as `tool_response` and returns a replacement as
            // the result's new `content`; the redacted array keeps every block's type. The extension ignores a
            // replacement that is not an array, so anything else is detected only.
            (CliKind::Pi, false) if red.is_array() => (Some(red.clone()), Reach::No),
            (CliKind::Pi, false) => (None, Reach::Yes),
            (CliKind::Copilot, false) if replacement_verified(cli, &tool.tool) => {
                let r = match red.get("textResultForLlm") {
                    Some(t) => json!({"resultType": red.get("resultType").cloned().unwrap_or(json!("success")), "textResultForLlm": t}),
                    None => red.clone(),
                };
                (Some(r), Reach::No)
            }
            (CliKind::Copilot, false) => (None, Reach::Yes),
            // Codex cannot rewrite an output; the bridge prints the redacted `tool_response` as the text of a post-tool
            // block, which the model reads instead of the output (design agent-clis-codex.md E14: the model quoted only
            // the replacement, for `Bash` and an MCP tool). The mechanism does not depend on the tool, so every tool's
            // output is replaced; the record says `no` only for the two the spike saw.
            (CliKind::Codex, false) => (Some(red.clone()), if replacement_verified(cli, &tool.tool) { Reach::No } else { Reach::Unknown }),
            // OpenCode: the whole tool result (`{output, content, metadata}`) with its strings redacted, every field
            // kept; the plugin sets it as the result, which both the model and OpenCode's database then hold (spike
            // job-oltp.1, case B).
            (CliKind::OpenCode, false) => (Some(red.clone()), if replacement_verified(cli, &tool.tool) { Reach::No } else { Reach::Unknown }),
            // Grok Build: a text, which it gives the model in place of any tool's result.
            (CliKind::Grok, false) => (Some(Value::String(crate::grok::rendered(&red))), Reach::No),
            // Antigravity CLI: a text for every tool. Not known: what a command in the background gave the model before, and whether an
            // error text beside a result is replaced with it.
            (CliKind::Antigravity, false) => {
                let sure = replacement_verified(cli, &tool.tool) && out.get("background").is_none() && out.get("error").is_none();
                (Some(Value::String(crate::antigravity::rendered(&red))), if sure { Reach::No } else { Reach::Unknown })
            }
        };
        // The CLI may keep the original in its own session files: unknown for the disk.
        let reached = Reached { model, host: Reach::No, disk: Reach::Unknown };
        let event = if failed { "post_tool_failure" } else { "post_tool" };
        let (mut incidents, rules) = incidents(groups, who, cli, event, reached);
        {
            let map = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(c) = map.get(conversation.as_str()) {
                incidents.retain(|d| !d.incident.correlation.as_ref().is_some_and(|k| c.sent.contains(k)));
            }
        }
        with_tool(&mut incidents, &tool.tool, Subject::of_arguments(&arguments(tool, &tool_input(payload))));
        Outcome { decision: replacement.map(|output| Decision::Replace { output }), incidents, rules }
    }

    /// A post-tool (or post-tool failure) event too large for the application to check (job-5d5.6): the bridge
    /// withheld the output itself where it could and sent `notice` without any of it. One incident with the rule
    /// [`UNCHECKED_TOO_LARGE`]: nothing was detected, the content was not checked.
    ///
    /// `reached.model`: `no` when the bridge replaced the output in the tool's own structure for a tool whose
    /// replacement the spike verified ([`replacement_verified`]); `unknown` when it replaced it in a structure not
    /// verified (another tool, or a best-effort form because the event was too large even to parse); `yes` when it
    /// printed no replacement (a failure event, which cannot be replaced). The disk is unknown: the CLI may keep the
    /// original in its own session files.
    pub fn unchecked(&self, who: &Who, cli: CliKind, event: &str, notice: &OversizedNotice) -> Incident {
        self.not_checked(UNCHECKED_TOO_LARGE, who, cli, event, notice)
    }

    /// [`SecretHooks::unchecked`] for an event that could not be read as JSON.
    pub fn unread(&self, who: &Who, cli: CliKind, event: &str, notice: &OversizedNotice) -> Incident {
        self.not_checked(UNCHECKED_UNREADABLE, who, cli, event, notice)
    }

    fn not_checked(&self, rule: &str, who: &Who, cli: CliKind, event: &str, notice: &OversizedNotice) -> Incident {
        let model = match (notice.withheld, notice.replacement.as_str()) {
            (false, _) => Reach::Yes,
            (true, "structure") if replacement_verified(cli, &notice.tool) => Reach::No,
            (true, _) => Reach::Unknown,
        };
        let reached = Reached { model, host: Reach::No, disk: Reach::Unknown };
        let secret = CommandSecret { rule: rule.to_string(), kind: UNCHECKED_KIND.to_string(), range: None, format: SecretFormat::Unknown };
        let mut i = Incident::from_command(&secret, None, occurrence(who, cli, event, Some("tool_output"), reached));
        i.agent_tool = tool_name(&notice.tool);
        i.excerpt_missing = Some(Missing::NotChecked);
        i
    }

    /// Prompt: Claude Code's, Codex CLI's, OpenCode's, Pi's, Grok Build's and Antigravity CLI's are blocked, Copilot CLI's is let through and recorded.
    pub fn prompt(&self, conversation: &ConversationId, who: &Who, cli: CliKind, prompt: &str) -> Outcome {
        let r = self.redact(conversation, prompt);
        if r.hits.is_empty() {
            return Outcome::default();
        }
        let mut groups = HitGroups::new();
        for h in r.hits {
            groups.add("prompt".to_string(), h);
        }
        // The CLI keeps the prompt in its history either way (Claude Code even prints it after the block).
        let (model, decision) = match cli {
            // Codex CLI stops a prompt blocked in the Claude Code form before any model call (design
            // agent-clis-codex.md E6: 0 tokens).
            CliKind::Claude | CliKind::Codex => (Reach::No, true),
            CliKind::Copilot => (Reach::Yes, false),
            // OpenCode's plugin throws in the prompt hook: the prompt never reaches the model (spike job-oltp.1, case C).
            CliKind::OpenCode => (Reach::No, true),
            // Pi: the extension answers the `input` event with `handled`, so the prompt is not sent to the model.
            CliKind::Pi => (Reach::No, true),
            // Grok Build stops a blocked prompt before any model call (its stand-in model received nothing).
            CliKind::Grok => (Reach::No, true),
            // The same for Antigravity CLI's plugin hook, in both modes.
            CliKind::Antigravity => (Reach::No, true),
        };
        let reached = Reached { model, host: Reach::No, disk: Reach::Unknown };
        let mut o = Outcome::default();
        let (incidents, rules) = incidents(groups, who, cli, "prompt", reached);
        let mut seen: Vec<String> = Vec::new();
        for r in &rules {
            if !seen.contains(r) {
                seen.push(r.clone());
            }
        }
        if decision {
            o.decision = Some(Decision::Block { reason: prompt_block(&seen) });
        }
        o.incidents = incidents;
        o.rules = rules;
        // The route of a prompt is the prompt, whatever the CLI.
        for d in &mut o.incidents {
            d.incident.route = Route::UserPrompt;
        }
        o
    }

    fn redact_value(&self, conversation: &ConversationId, field: &str, v: &mut Value, of: Option<&SecretOutput>, groups: &mut HitGroups<String>) {
        match v {
            Value::String(s) => {
                let r = match of {
                    Some(of) => self.redact_told(conversation, field, s, of),
                    None => self.redact(conversation, s),
                };
                for h in r.hits {
                    groups.add(field.to_string(), h);
                }
                *s = r.text;
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.redact_value(conversation, field, x, of, groups)),
            Value::Object(m) => {
                for (k, mut x) in std::mem::take(m) {
                    if !self.redact_pair(conversation, &k, &mut x, groups) {
                        self.redact_value(conversation, &k, &mut x, of, groups);
                    }
                    // A name can be data too: a map of tokens, a key's identifier.
                    let r = self.redact(conversation, &k);
                    for h in r.hits {
                        groups.add(field.to_string(), h);
                    }
                    // Two names may be the same with a marker in them; neither value is lost.
                    let mut name = r.text.clone();
                    let mut n = 2;
                    while m.contains_key(&name) {
                        name = format!("{} ({n})", r.text);
                        n += 1;
                    }
                    m.insert(name, x);
                }
            }
            _ => {}
        }
    }

    /// Reads a short text together with its name, as in a JSON text (`"password": "…"`): the value alone does not tell what it is.
    fn redact_pair(&self, conversation: &ConversationId, name: &str, v: &mut Value, groups: &mut HitGroups<String>) -> bool {
        const SHORT: usize = 4096;
        let Some(value) = v.as_str().filter(|s| s.len() <= SHORT && !TASK_FIELDS.contains(&name) && !ABOUT_FIELDS.contains(&name)) else { return false };
        // What is a secret by itself is found in the value, where its marker belongs.
        if !self.redact(conversation, value).hits.is_empty() {
            return false;
        }
        let r = self.redact(conversation, &json!({name: value}).to_string());
        let Some(value) = serde_json::from_str::<Map<String, Value>>(&r.text).ok().and_then(|m| m.get(name).cloned()).filter(|_| !r.hits.is_empty()) else { return false };
        for h in r.hits {
            groups.add(name.to_string(), h);
        }
        *v = value;
        true
    }
}

/// Refuses a command that prints a secret with nothing beside it (`kubectl get secret … -o jsonpath`) in a tool whose lines the model
/// gets without a hook event: there nothing could hide what it prints.
pub(crate) fn unchecked_output(tool: &ToolUse, dialect: partnerit_classify::Dialect) -> Option<crate::antigravity::Refused> {
    let command = tool.command.as_deref().filter(|_| crate::hooks::UNCHECKED_OUTPUT_TOOLS.contains(&tool.tool.as_str()))?;
    secret_output(command, dialect).map(|_| crate::antigravity::Refused {
        check: "unchecked_output",
        reason: format!(
            "Denied by the PartnerIT application: this command prints a secret, and what a command prints through `{}` reaches you without a check, so the \
             application could not hide it. The command did not run. Run it with your ordinary shell tool, whose output is checked.",
            tool.tool
        ),
    })
}

/// The rule of the incident of an output the application could not check because its hook event was too large
/// (job-5d5.6). Not a detection rule of `partnerit-secrets`: it names the reason, "unchecked: too large".
pub const UNCHECKED_TOO_LARGE: &str = "hook.unchecked.too-large";
/// The same for an output that no one could read: its hook event was no JSON, or nested too deep.
pub const UNCHECKED_UNREADABLE: &str = "hook.unchecked.unreadable";
/// The incident's secret type for [`UNCHECKED_TOO_LARGE`] and [`UNCHECKED_UNREADABLE`].
pub const UNCHECKED_KIND: &str = "unchecked";

/// What `partnerit-core hook-bridge` reports about a post-tool event it did not forward (hook protocol 3). None of the output.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct OversizedNotice {
    /// The tool's name as the CLI named it (empty when the bridge could not read it).
    pub tool: String,
    pub call_id: Option<String>,
    /// Size of the hook event; at least this much when `event_bytes_exact` is false.
    pub event_bytes: u64,
    pub event_bytes_exact: bool,
    /// Size of the tool output, when the bridge could parse the event.
    pub output_bytes: Option<u64>,
    /// The bridge's limit.
    pub limit: u64,
    /// The bridge printed a replacement that withholds the output.
    pub withheld: bool,
    /// How the replacement was built: `structure` (the tool's own structure, from the parsed event), `best_effort`
    /// (the event could not be parsed) or `none`.
    pub replacement: String,
}

/// An MCP tool: Claude Code, Codex CLI and Pi (with `exposure: "direct"`) name them `mcp__<server>__<tool>`; Copilot CLI
/// `<server>-<tool>` (its own tools have no dash); OpenCode `<server>_<tool>`; Grok Build `<server>__<tool>` (its
/// own tools have no double underscore).
fn mcp_tool(cli: CliKind, tool: &str) -> bool {
    match cli {
        // Codex CLI 0.177.4 names them like Claude Code (`mcp__partnerit__partnerit_ping`, design agent-clis-codex.md E11).
        CliKind::Claude | CliKind::Codex => tool.starts_with("mcp__"),
        CliKind::Copilot => tool.contains('-'),
        // OpenCode names them `<server>_<tool>` (`partnerit_partnerit_status`); its own tools with an underscore are
        // the ones below (OpenCode 2.5.1 tools page and `packages/core/src/tool/plugin/`).
        CliKind::OpenCode => tool.contains('_') && !opencode_builtin(tool),
        CliKind::Pi => tool.starts_with("mcp__"),
        CliKind::Grok => tool.contains("__"),
        // `mcp_<server>_<tool>` for a tool in the model's list, else through `call_mcp_tool`.
        CliKind::Antigravity => tool == "call_mcp_tool" || tool.starts_with("mcp_"),
    }
}

/// OpenCode 2.5.1's own tools whose names contain an underscore, so that they are not taken for MCP tools (names from
/// `packages/core/src/tool/plugin/*.ts` and the tools page). Only [`replacement_verified`] asks, and it is true for
/// every OpenCode tool, so a name missing here changes no decision.
fn opencode_builtin(tool: &str) -> bool {
    const NAMES: &[&str] = &["generate_image", "generate_video", "request_secret", "list_mcp_events", "list_mcp_resources", "read_mcp_resource"];
    const PREFIXES: &[&str] = &["opencode_", "automation_", "browser_", "artifact_", "worktree_"];
    NAMES.contains(&tool) || PREFIXES.iter().any(|p| tool.starts_with(p))
}

/// The tools whose replaced output was seen to reach the model replaced: Claude Code `Read` (in its full structure,
/// Claude Code 2.1.339, tests/e2e-secrets.sh) and MCP tools (spike 0.4), Copilot CLI `view` (1.0.122) and MCP tools
/// (spike 0.4), Codex CLI `Bash` and MCP tools (0.177.4, design agent-clis-codex.md E14), OpenCode every tool, Pi every
/// tool (its `tool_result` handler replaces any tool's content; the Pi spike, run F, saw it for `bash` and an MCP tool).
fn replacement_verified(cli: CliKind, tool: &str) -> bool {
    mcp_tool(cli, tool)
        || match cli {
            CliKind::Claude => tool == "Read",
            CliKind::Copilot => tool == "view",
            CliKind::Codex => tool == "Bash",
            // Every tool: the plugin replaces the whole result in `execute.after`, and the replaced text is what the
            // model got and what OpenCode's database holds (spike job-oltp.1, case B: no original left in it).
            CliKind::OpenCode => true,
            CliKind::Pi => true,
            // Seen for its shell, its file reader, `Execute` and an MCP tool (grok 2.0.25); the text goes to the model as it is.
            CliKind::Grok => true,
            // Seen with agy 1.6.3, also for a command that failed.
            CliKind::Antigravity => matches!(tool, "run_command" | "read_file" | "manage_task" | "run_workflow"),
        }
}

fn occurrence(who: &Who, cli: CliKind, event: &str, field: Option<&str>, reached: Reached) -> Occurrence {
    Occurrence {
        id: incident_id(),
        who: who.clone(),
        // A tool of the workstation itself: no remote system or session.
        where_: Where::default(),
        at: time::OffsetDateTime::now_utc(),
        route: route(cli),
        origin: Origin::Hook { cli: cli.as_str().to_string(), event: event.to_string() },
        field: field.map(str::to_string),
        reached,
    }
}

/// Says which of the agent's tools the incidents of one event are about, and on what it worked.
fn with_tool(found: &mut [Detected], tool: &str, subject: Option<Subject>) {
    Detected::all_about(found, subject);
    for d in found {
        d.incident.agent_tool = tool_name(tool);
    }
}

/// The tool's name, bounded: it comes from the CLI's payload (an MCP server names its tools).
fn tool_name(tool: &str) -> Option<String> {
    (!tool.is_empty()).then(|| partnerit_secrets::redact(tool).text.chars().take(200).collect())
}

/// The tool's input with the command line where this shell tool has it (`write_bash` names it `input`).
fn arguments(tool: &ToolUse, input: &Value) -> Map<String, Value> {
    let mut m = input.as_object().cloned().unwrap_or_default();
    m.remove("command");
    if let Some(c) = &tool.command {
        m.insert("command".into(), json!(c));
    }
    m
}

fn incidents(groups: HitGroups<String>, who: &Who, cli: CliKind, event: &str, reached: Reached) -> (Vec<Detected>, Vec<String>) {
    let mut out = Vec::new();
    let mut rules = Vec::new();
    for (field, hit, n) in groups.into_vec() {
        let mut d = Detected::from_hit(&hit, occurrence(who, cli, event, Some(&field), reached));
        d.incident.occurrences = n;
        rules.push(d.incident.rule.clone());
        out.push(d);
    }
    (out, rules)
}

/// The hook's audit fields of an outcome: the rules and the count, never the text.
pub fn audit_fields(o: &Outcome, data: &mut Map<String, Value>) {
    if !o.incidents.is_empty() {
        data.insert("secrets".into(), json!(o.incidents.len()));
        data.insert("secret_rules".into(), json!(o.rules));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::tool_use;

    fn token() -> String {
        ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat()
    }

    fn conv() -> ConversationId {
        ConversationId::native("conv-secret-hooks").unwrap()
    }

    #[test]
    fn credential_reads_are_denied_on_both_clis() {
        let h = SecretHooks::default();
        for (cli, p) in [
            (CliKind::Claude, json!({"tool_name": "Read", "tool_input": {"file_path": "/home/u/.ssh/id_ed25519"}})),
            (CliKind::Claude, json!({"tool_name": "Bash", "tool_input": {"command": "cat .env"}})),
            (CliKind::Copilot, json!({"toolName": "view", "toolArgs": {"path": "/srv/app/.env"}})),
            (CliKind::Copilot, json!({"toolName": "bash", "toolArgs": "{\"command\":\"head ~/.pgpass\"}"})),
        ] {
            let o = h.pre_tool(&Who::default(), cli, &tool_use(&p), &p);
            assert!(matches!(o.decision, Some(Decision::Deny { .. })), "{p}");
            assert_eq!(o.incidents.len(), 1);
            assert_eq!(o.incidents[0].incident.route, route(cli));
        }
        let p = json!({"tool_name": "Read", "tool_input": {"file_path": "/srv/app/notes.txt"}});
        assert!(h.pre_tool(&Who::default(), CliKind::Claude, &tool_use(&p), &p).decision.is_none());
    }

    #[test]
    fn an_incident_names_the_tool_what_it_worked_on_and_what_can_be_shown() {
        let (h, t) = (SecretHooks::default(), token());
        // Copilot CLI's arguments as a JSON string; the field of its shells' input is another.
        let p = json!({"toolName": "write_bash", "toolArgs": "{\"input\":\"cat notes\",\"shellId\":\"1\"}", "toolResult": {"resultType": "success", "textResultForLlm": format!("x {t}")}});
        let d = h.post_tool(&conv(), &Who::default(), CliKind::Copilot, &tool_use(&p), &p, false).incidents.remove(0);
        assert_eq!(d.incident.agent_tool.as_deref(), Some("write_bash"));
        assert_eq!(d.incident.subject, Subject::new(SubjectKind::Command, "cat notes"));
        assert_eq!(d.incident.excerpt.unwrap().text, "x ghp_[REDACTED:github-token:1]");
        assert!(d.evidence.unwrap().expose().contains(&t));
        // A refused read: there is no text, the person sees what was asked for.
        let p = json!({"tool_name": "Bash", "tool_input": {"command": "cat .env"}});
        let d = h.pre_tool(&Who::default(), CliKind::Claude, &tool_use(&p), &p).incidents.remove(0);
        assert_eq!((d.incident.excerpt_missing, d.incident.subject), (Some(Missing::NothingRead), Subject::new(SubjectKind::Command, "cat .env")));
        assert_eq!(d.evidence.unwrap().expose(), "cat .env");
        // A command with a secret on its line, and the same secret in what it prints.
        let sent = |c: &str| {
            let p = json!({"tool_name": "Bash", "tool_input": {"command": c}, "tool_response": {"stdout": format!("deployed with {t}"), "stderr": ""}});
            (h.command(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p)), p)
        };
        let (d, p) = sent(&format!("rm -rf /w && deploy {t}"));
        let d = d.unwrap();
        assert_eq!((d.incident.route, d.incident.agent_tool.as_deref()), (Route::Command, Some("Bash")));
        assert_eq!(d.incident.excerpt.unwrap().text, "rm -rf /w && deploy ghp_[REDACTED:github-token:1]");
        assert!(d.evidence.unwrap().value().is_some());
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
        assert!(o.incidents.is_empty() && matches!(&o.decision, Some(Decision::Replace { output }) if !output.to_string().contains(&t)), "{o:?}");
        let d = sent("rm -rf /w && sshpass -p Fk9Q-EXAMPLE-ST ssh u@h.example").0.unwrap();
        assert!(d.incident.excerpt.as_ref().is_some_and(|x| x.text.starts_with("rm -rf /w && sshpass -p [REDACTED:")), "{:?}", d.incident);
        assert!(!serde_json::to_string(&d.incident).unwrap().contains("Fk9Q"));
        assert!(sent("rm -rf /w").0.is_none());
        // Too large to check.
        let i = h.unchecked(&Who::default(), CliKind::Claude, "post_tool", &OversizedNotice { tool: "Read".into(), ..Default::default() });
        assert_eq!((i.agent_tool.as_deref(), i.excerpt_missing), (Some("Read"), Some(Missing::NotChecked)));
    }

    /// job-cdhm: a value that only the command tells, with each CLI's shell tool and the shape of its result.
    #[test]
    fn a_value_only_its_command_tells_is_hidden_with_every_cli() {
        let get = "kubectl get secret db -o jsonpath={.data.p}";
        let k = "[REDACTED:kubernetes-secret:1]";
        let replaced = |cli: CliKind, p: &Value| {
            let h = SecretHooks::default();
            let o = h.post_tool(&conv(), &Who::default(), cli, &tool_use(p), p, false);
            assert_eq!(o.rules, ["text.secret.output.kubernetes"], "{p}");
            match o.decision {
                Some(Decision::Replace { output }) => (output, o.incidents[0].incident.reached.model),
                _ => (Value::Null, o.incidents[0].incident.reached.model),
            }
        };
        let p = json!({"tool_name": "Bash", "tool_input": {"command": get, "description": "read it"}, "tool_response": {"stdout": "fake one", "stderr": "Flag --x has been deprecated", "interrupted": false, "isImage": false}});
        assert_eq!(replaced(CliKind::Claude, &p), (json!({"stdout": k, "stderr": "Flag --x has been deprecated", "interrupted": false, "isImage": false}), Reach::Unknown));
        let p = json!({"tool_name": "Bash", "tool_input": {"command": get}, "tool_response": "fake one\n"});
        assert_eq!(replaced(CliKind::Codex, &p), (json!(format!("{k}\n")), Reach::No));
        let p = json!({"tool_name": "shell", "tool_input": {"command": get}, "tool_response": {"title": "read it", "output": "fake one", "metadata": {"output": "fake one", "exit": 0}}});
        assert_eq!(replaced(CliKind::OpenCode, &p), (json!({"title": "read it", "output": k, "metadata": {"output": k, "exit": 0}}), Reach::No));
        let p = json!({"tool_name": "bash", "tool_input": {"command": get}, "tool_response": [{"type": "text", "text": "fake one"}]});
        assert_eq!(replaced(CliKind::Pi, &p), (json!([{"type": "text", "text": k}]), Reach::No));
        // Copilot CLI's own shell: detected only, as for every other hit.
        let p = json!({"toolName": "bash", "toolArgs": json!({"command": get}).to_string(), "toolResult": {"resultType": "success", "textResultForLlm": "fake one\n<exited with exit code 0>"}});
        assert_eq!(replaced(CliKind::Copilot, &p), (Value::Null, Reach::Yes));
        // PowerShell on Windows.
        let p = json!({"tool_name": "PowerShell", "tool_input": {"command": "$p = kubectl get secret db -o jsonpath='{.data.p}'; $p"}, "tool_response": {"stdout": "fake one", "stderr": ""}});
        assert_eq!(replaced(CliKind::Claude, &p).0["stdout"], k);

        // Untouched.
        for (command, out) in [
            ("kubectl get secret", "NAME   TYPE     DATA   AGE\ndb     Opaque   1      3d\n"),
            (get, "Error from server (NotFound): secrets \"db\" not found\n"),
            ("kubectl get secret db -o jsonpath={.data.p} | wc -c", "12\n"),
            ("echo done", "fake one\n"),
        ] {
            let p = json!({"tool_name": "Bash", "tool_input": {"command": command}, "tool_response": {"stdout": out, "stderr": ""}});
            let o = SecretHooks::default().post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
            assert!(o.decision.is_none() && o.incidents.is_empty(), "{command}");
        }
        // A failed call: the error text is checked, and a message is no value.
        let failed = |error: &str| {
            let p = json!({"tool_name": "Bash", "tool_input": {"command": get}, "error": error});
            SecretHooks::default().post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, true).incidents.len()
        };
        assert_eq!((failed("Exit code 1\nError from server (NotFound): secrets \"db\" not found"), failed("Exit code 1\nfake one")), (0, 1));
    }

    /// A name in an object can be the secret, and it can say that its value is one.
    #[test]
    fn the_names_in_an_object_are_read_too() {
        let t = token();
        let h = SecretHooks::default();
        let read = |out: Value| {
            let p = json!({"tool_name": "mcp__mine__list", "tool_response": out});
            let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
            (o.decision, o.incidents.len())
        };
        let (d, n) = read(json!([{"by_token": {&t: {"uses": 3}, format!("{t} old"): 4}}]));
        let r = "ghp_[REDACTED:github-token:1]";
        assert_eq!(d, Some(Decision::Replace { output: json!([{"by_token": {r: {"uses": 3}, format!("{r} old"): 4}}]) }));
        assert!(n > 0);
        // The value says nothing by itself; as in a JSON text, its name does.
        let (d, n) = read(json!({"db": {"password": "fake-Zx81-not-secret", "user": "app"}}));
        let Some(Decision::Replace { output }) = d else { panic!("not replaced") };
        assert!(output["db"]["password"].as_str().unwrap().contains("[REDACTED:") && output["db"]["user"] == "app" && n == 1, "{output}");
        assert_eq!(read(json!({"stdout": "ok", "count": 2, "path": "/srv/password"})), (None, 0));
    }

    /// What `Monitor` prints reaches the model without a hook event.
    #[test]
    fn a_command_that_prints_a_secret_does_not_run_where_nothing_reads_its_output() {
        let refused = |tool: &str, command: &str| {
            let t = tool_use(&json!({"tool_name": tool, "tool_input": {"command": command}, "cwd": "/w"}));
            unchecked_output(&t, line_dialect(&t)).map(|r| r.check)
        };
        let get = "kubectl get secret db -o jsonpath={.data.p}";
        assert_eq!(refused("Monitor", get), Some("unchecked_output"));
        assert_eq!((refused("Bash", get), refused("Monitor", "tail -f app.log")), (None, None));
    }

    #[test]
    fn the_output_of_a_background_shell_is_read_by_its_command() {
        let h = SecretHooks::default();
        let post = |cli: CliKind, p: Value| h.post_tool(&conv(), &Who::default(), cli, &tool_use(&p), &p, false);
        let o = post(CliKind::Claude, json!({"tool_name": "Bash", "tool_input": {"command": "kubectl create token app", "run_in_background": true}, "tool_response": {"stdout": "", "stderr": "", "backgroundTaskId": "bfake123x"}}));
        assert!(o.incidents.is_empty());
        for p in [
            json!({"tool_name": "TaskOutput", "tool_input": {"task_id": "bfake123x"}, "tool_response": {"retrieval_status": "success", "task": {"task_id": "bfake123x", "status": "completed", "output": "fake one\n", "exitCode": 0}}}),
            json!({"tool_name": "Read", "tool_input": {"file_path": "/tmp/x/tasks/bfake123x.output"}, "tool_response": {"type": "text", "file": {"filePath": "/tmp/x/tasks/bfake123x.output", "content": "fake one\n"}}}),
            json!({"tool_name": "Bash", "tool_input": {"command": "cat /tmp/x/tasks/bfake123x.output"}, "tool_response": {"stdout": "fake one\n", "stderr": ""}}),
        ] {
            let o = post(CliKind::Claude, p.clone());
            let Some(Decision::Replace { output }) = &o.decision else { panic!("{p}") };
            assert!(output.to_string().contains("[REDACTED:token:1]") && !output.to_string().contains("fake one") && o.incidents.len() == 1, "{output}");
            assert_eq!(output["file"]["filePath"], p["tool_response"]["file"]["filePath"]);
        }
        let o = post(CliKind::Claude, json!({"tool_name": "KillShell", "tool_input": {"shell_id": "bfake123x"}, "tool_response": {"message": "Successfully killed shell"}}));
        assert!(o.incidents.is_empty());
        // Copilot CLI numbers its shells; a shell that runs another command is another matter.
        let bash = |command: &str| json!({"toolName": "bash", "toolArgs": {"command": command, "shellId": "1"}, "toolResult": {"resultType": "success", "textResultForLlm": ""}});
        let read = || json!({"toolName": "read_bash", "toolArgs": {"shellId": "1"}, "toolResult": {"resultType": "success", "textResultForLlm": "fake one"}});
        post(CliKind::Copilot, bash("kubectl create token app"));
        assert_eq!(post(CliKind::Copilot, read()).incidents.len(), 1);
        post(CliKind::Copilot, bash("date"));
        assert_eq!(post(CliKind::Copilot, read()).incidents.len(), 0);
        // Nothing is left of an ended conversation.
        h.forget(&conv());
        let p = json!({"tool_name": "TaskOutput", "tool_input": {"task_id": "bfake123x"}, "tool_response": {"output": "fake one"}});
        assert!(post(CliKind::Claude, p).incidents.is_empty());
    }

    #[test]
    fn claude_read_output_is_replaced_in_the_verified_form() {
        let h = SecretHooks::default();
        let t = token();
        let p = json!({"tool_name": "Read", "tool_response": {"type": "text", "file": {"filePath": "/w/notes.txt", "content": format!("a {t}\nb {t}\n"), "numLines": 2}}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
        let Some(Decision::Replace { output }) = &o.decision else { panic!("{:?}", o.decision) };
        // Every field kept, only the strings redacted.
        assert_eq!(output, &json!({"type": "text", "file": {"filePath": "/w/notes.txt", "content": "a ghp_[REDACTED:github-token:1]\nb ghp_[REDACTED:github-token:1]\n", "numLines": 2}}));
        assert_eq!(o.incidents.len(), 1);
        assert_eq!(o.incidents[0].incident.occurrences, 2);
        assert_eq!(o.incidents[0].incident.reached.model, Reach::No);
        assert!(!serde_json::to_string(&o.incidents[0].incident).unwrap().contains(&t[4..]));
    }

    #[test]
    fn copilot_view_is_replaced_and_bash_only_detected() {
        let h = SecretHooks::default();
        let t = token();
        let p = json!({"toolName": "view", "toolResult": {"resultType": "success", "textResultForLlm": format!("x {t}")}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Copilot, &tool_use(&p), &p, false);
        assert!(matches!(&o.decision, Some(Decision::Replace { output }) if output["textResultForLlm"] == "x ghp_[REDACTED:github-token:1]"), "{:?}", o.decision);
        assert_eq!(o.incidents[0].incident.reached.model, Reach::No);
        let p = json!({"toolName": "bash", "toolResult": {"resultType": "success", "textResultForLlm": format!("x {t}")}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Copilot, &tool_use(&p), &p, false);
        assert!(o.decision.is_none());
        assert_eq!(o.incidents[0].incident.reached.model, Reach::Yes);
        assert_eq!(o.incidents[0].incident.route, Route::CopilotTool);
    }

    /// Work package C1: Codex's outputs are replaced for every tool (the bridge prints them as a post-tool block); the
    /// record says `no` for `Bash` and MCP tools (design E14) and `unknown` for the others.
    #[test]
    fn codex_outputs_are_replaced_with_an_honest_reach() {
        let h = SecretHooks::default();
        let t = token();
        let cases = [
            ("Bash", json!(format!("x {t}\n")), json!("x ghp_[REDACTED:github-token:1]\n"), Reach::No),
            (
                "mcp__partnerit__tmux_ssh_run",
                json!({"content": [{"type": "text", "text": format!("y {t}")}]}),
                json!({"content": [{"type": "text", "text": "y ghp_[REDACTED:github-token:1]"}]}),
                Reach::No,
            ),
            ("apply_patch", json!(format!("z {t}")), json!("z ghp_[REDACTED:github-token:1]"), Reach::Unknown),
        ];
        for (tool, response, replaced, reach) in cases {
            let p = json!({"hook_event_name": "PostToolUse", "tool_name": tool, "tool_use_id": "call_fake", "tool_response": response});
            let o = h.post_tool(&conv(), &Who::default(), CliKind::Codex, &tool_use(&p), &p, false);
            assert_eq!(o.decision, Some(Decision::Replace { output: replaced }), "{tool}");
            assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::CodexTool, reach), "{tool}");
        }
        // A credential file read through Codex's shell is denied before it runs.
        let p = json!({"tool_name": "Bash", "tool_input": {"command": "cat ~/.ssh/id_ed25519"}});
        assert!(matches!(h.pre_tool(&Who::default(), CliKind::Codex, &tool_use(&p), &p).decision, Some(Decision::Deny { .. })));
    }

    /// OpenCode (job-oltp): its plugin sends Claude-shaped payloads; `read` takes the path in `path`, the result is
    /// `{output, content, metadata}`, and every replacement reaches the model replaced.
    #[test]
    fn opencode_reads_results_and_prompts() {
        let h = SecretHooks::default();
        let t = token();
        for p in [
            json!({"tool_name": "read", "tool_input": {"path": "/home/u/.ssh/id_ed25519"}, "tool_use_id": "call_1"}),
            json!({"tool_name": "shell", "tool_input": {"command": "cat ~/.aws/credentials", "workdir": "/w"}, "tool_use_id": "call_2"}),
        ] {
            let o = h.pre_tool(&Who::default(), CliKind::OpenCode, &tool_use(&p), &p);
            assert!(matches!(o.decision, Some(Decision::Deny { .. })), "{p}");
            assert_eq!(o.incidents[0].incident.location.origin, Origin::Hook { cli: "opencode".into(), event: "pre_tool".into() });
        }
        let p = json!({"tool_name": "read", "tool_input": {"path": "/srv/app/notes.txt"}});
        assert!(h.pre_tool(&Who::default(), CliKind::OpenCode, &tool_use(&p), &p).decision.is_none());

        // An MCP tool's result: every string replaced, every field kept.
        let p = json!({"tool_name": "partnerit_partnerit_status", "tool_use_id": "call_3", "tool_response": {
            "output": format!("pong {t}"), "content": [{"type": "text", "text": format!("pong {t}")}], "metadata": {"truncated": false}}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::OpenCode, &tool_use(&p), &p, false);
        let Some(Decision::Replace { output }) = &o.decision else { panic!("{:?}", o.decision) };
        let r = "pong ghp_[REDACTED:github-token:1]";
        assert_eq!(output, &json!({"output": r, "content": [{"type": "text", "text": r}], "metadata": {"truncated": false}}));
        assert_eq!((o.incidents[0].incident.reached.model, o.incidents[0].incident.route), (Reach::No, Route::OpenCodeTool));
        assert!(mcp_tool(CliKind::OpenCode, "partnerit_partnerit_status") && !mcp_tool(CliKind::OpenCode, "generate_image"));
        assert!(!mcp_tool(CliKind::OpenCode, "shell"));

        // A shell result: `output` is the structured output; its strings are replaced, the exit code kept.
        let p = json!({"tool_name": "shell", "tool_use_id": "call_4", "tool_response": {
            "output": {"exitCode": 0, "wallTimeSeconds": 0.1, "output": format!("x {t}\n")}, "content": [{"type": "text", "text": format!("x {t}\n")}]}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::OpenCode, &tool_use(&p), &p, false);
        let Some(Decision::Replace { output }) = &o.decision else { panic!("{:?}", o.decision) };
        assert_eq!(output["output"]["exitCode"], json!(0));
        assert_eq!(output["output"]["output"], json!("x ghp_[REDACTED:github-token:1]\n"));
        assert_eq!(o.incidents[0].incident.reached.model, Reach::No);

        // The error of a failed call is replaced like a result, with OpenCode only.
        let p = json!({"tool_name": "shell", "error": {"message": format!("failed {t}"), "metadata": {"n": 1}}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::OpenCode, &tool_use(&p), &p, true);
        assert_eq!(o.decision, Some(Decision::Replace { output: json!({"message": "failed ghp_[REDACTED:github-token:1]", "metadata": {"n": 1}}) }));
        assert_eq!(o.incidents[0].incident.reached.model, Reach::No);
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, true);
        assert!(o.decision.is_none() && o.incidents[0].incident.reached.model == Reach::Yes);

        // A prompt with a secret is blocked.
        let o = h.prompt(&conv(), &Who::default(), CliKind::OpenCode, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { reason }) if !reason.contains(&t)));
        assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::UserPrompt, Reach::No));
    }

    /// Grok Build (job-zbln): Claude Code's field names with its own tools and result shapes (grok 2.0.25). A secret inside
    /// the JSON text of a shell result is found, also one over several lines, and the replacement is a text.
    #[test]
    fn grok_reads_results_and_prompts() {
        let h = SecretHooks::default();
        let t = token();
        for p in [
            json!({"tool_name": "read_file", "tool_input": {"target_file": "/home/u/.grok/auth.json"}, "tool_use_id": "call_1"}),
            json!({"tool_name": "grep", "tool_input": {"pattern": "x", "path": "/home/u/.ssh/id_ed25519"}, "tool_use_id": "call_2"}),
            json!({"tool_name": "run_terminal_command", "tool_input": {"command": "cat ~/.aws/credentials"}, "tool_use_id": "call_3"}),
        ] {
            let o = h.pre_tool(&Who::default(), CliKind::Grok, &tool_use(&p), &p);
            assert!(matches!(o.decision, Some(Decision::Deny { .. })), "{p}");
            assert_eq!(o.incidents[0].incident.route, Route::GrokTool);
        }
        let shell = |command: &str, output: &str| json!({"tool_name": "run_terminal_command", "tool_input": {"command": command}, "tool_response": {
            "type": "Bash", "output": output.as_bytes(), "output_for_prompt": json!({"output": output, "exitCode": 0}).to_string(), "exit_code": 0, "command": command}});
        let replaced = |p: &Value| {
            let o = h.post_tool(&conv(), &Who::default(), CliKind::Grok, &tool_use(p), p, false);
            let Some(Decision::Replace { output: Value::String(s) }) = o.decision else { panic!("{:?}", o.decision) };
            assert_eq!((o.incidents[0].incident.reached.model, o.incidents[0].incident.route), (Reach::No, Route::GrokTool));
            s
        };
        assert_eq!(replaced(&shell("cat notes", &format!("x {t}\n"))), "exit: 0\nx ghp_[REDACTED:github-token:1]\n");
        let body = "RkFLRS1OT1QtQS1LRVktRkFLRS1OT1QtQS1LRVktRkFLRS1OT1QtQS1LRVktRkFLRS1O";
        let key = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n{body}\n-----END OPENSSH PRIVATE KEY-----\n");
        assert!(!replaced(&shell("cat notes2", &key)).contains("RkFLRS1"));
        let mcp = json!({"tool_name": "other__get", "tool_input": {"tool_name": "other__get", "tool_input": {"id": "7"}},
            "tool_response": {"success": {"content": [{"text": {"text": format!("pong {t}")}}]}}});
        assert_eq!(replaced(&mcp), "pong ghp_[REDACTED:github-token:1]");
        let read = json!({"tool_name": "read_file", "tool_input": {"target_file": "/srv/n.txt"}, "tool_response": {"type": "ReadFile",
            "FileContent": {"content": format!("1→{t}"), "raw_output": format!("{t}\n")}}});
        assert_eq!(replaced(&read), "ghp_[REDACTED:github-token:1]\n");
        // Nothing found: the result stays as it is.
        let p = shell("ls", "a\n");
        assert!(h.post_tool(&conv(), &Who::default(), CliKind::Grok, &tool_use(&p), &p, false).decision.is_none());
        // The error of a failed call is only detected.
        let p = json!({"tool_name": "other__get", "error": format!("failed {t}")});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Grok, &tool_use(&p), &p, true);
        assert!(o.decision.is_none() && o.incidents[0].incident.reached.model == Reach::Yes);
        let o = h.prompt(&conv(), &Who::default(), CliKind::Grok, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { reason }) if !reason.contains(&t)));
        assert!(mcp_tool(CliKind::Grok, "partnerit__partnerit_status") && !mcp_tool(CliKind::Grok, "run_terminal_command"));
    }

    /// A command that prints a secret in the background: its output is hidden when the agent reads the file grok names,
    /// directly or after waiting for the shell.
    #[test]
    fn grok_background_output_of_a_secret_command_is_hidden() {
        const PASSWORD: &str = "fake-correct-horse-battery";
        let command = "kubectl get secret db -o jsonpath='{.data.password}' | base64 -d";
        let started = json!({"tool_name": "run_terminal_command", "tool_input": {"command": command, "block_until_ms": 0}, "tool_response": {
            "type": "BackgroundTaskStarted", "task_id": "83025", "output_file": "", "command": command, "pre_formatted": "{\"shell_id\":83025,\"pid\":1208,\"output\":\"\"}"}});
        let waited = json!({"tool_name": "get_command_or_subagent_output", "tool_input": {"task_id": "83025"}, "tool_response": {
            "success": {"complete": {"taskId": "83025", "outputFilePath": "/run/x/terminals/83025.txt", "exitCode": 0}}}});
        let read = json!({"tool_name": "read_file", "tool_input": {"target_file": "/run/x/terminals/83025.txt"}, "tool_response": {
            "type": "ReadFile", "FileContent": {"content": format!("1→{PASSWORD}"), "raw_output": PASSWORD}}});
        for steps in [vec![&started, &read], vec![&started, &waited, &read]] {
            let h = SecretHooks::default();
            let last = steps.into_iter().map(|p| h.post_tool(&conv(), &Who::default(), CliKind::Grok, &tool_use(p), p, false)).last().unwrap();
            assert!(matches!(&last.decision, Some(Decision::Replace { output }) if !output.to_string().contains(PASSWORD)), "{:?}", last.decision);
        }
    }

    fn agy(tool: &str, args: Value, result: &str, error: &str) -> Value {
        crate::antigravity::normalise(json!({"conversationId": "c", "stepIdx": 2, "toolCall": {"id": "f", "name": tool, "args": args}, "result": result, "error": error}))
    }

    #[test]
    fn antigravity_results_are_replaced_as_text() {
        let t = token();
        for (tool, args, result, error, model) in [
            ("run_command", json!({}), format!("Command exited with code 1.\n\nCommand output:\nx {t}\r\n"), "", Reach::No),
            ("run_command", json!({}), format!("Duration: 12s\nCommand exited with code 0.\n\nCommand output:\nx {t}\n"), "", Reach::Unknown),
            ("run_command", json!({"IsDaemon": true}), format!("Command exited with code 0.\n\nCommand output:\nx {t}\n"), "", Reach::Unknown),
            ("read_file", json!({"Path": "/w/x"}), format!("Showing lines 1-1 of 1\nx {t}"), "", Reach::No),
            ("mcp_a_b", json!({}), format!("x {t}"), "", Reach::No),
            ("call_mcp_tool", json!({}), format!("x {t}"), "", Reach::No),
            ("mcp_a_b", json!({}), "x".into(), &t, Reach::Unknown),
            ("grep_search", json!({}), format!("x {t}"), "", Reach::Unknown),
        ] {
            let p = agy(tool, args, &result, error);
            let o = SecretHooks::default().post_tool(&conv(), &Who::default(), CliKind::Antigravity, &tool_use(&p), &p, false);
            let Some(Decision::Replace { output }) = &o.decision else { panic!("{tool}: {:?}", o.decision) };
            let whole = if error.is_empty() { result.clone() } else { format!("{result}\n{error}") };
            assert_eq!(output.as_str().unwrap(), whole.replace("\r\n", "\n").replace(&t, "ghp_[REDACTED:github-token:1]"), "{tool}");
            assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::AntigravityTool, model), "{result}");
        }
        // The error text of a failed call cannot be replaced.
        let p = agy("mcp_a_b", json!({}), "", &format!("x {t}"));
        let o = SecretHooks::default().post_tool(&conv(), &Who::default(), CliKind::Antigravity, &tool_use(&p), &p, true);
        assert_eq!((o.decision, o.incidents[0].incident.reached.model), (None, Reach::Yes));
        let o = SecretHooks::default().prompt(&conv(), &Who::default(), CliKind::Antigravity, &format!("use {t}"));
        assert!(matches!(&o.decision, Some(Decision::Block { .. })));
        assert_eq!(o.incidents[0].incident.reached.model, Reach::No);
    }

    #[test]
    fn antigravity_credential_reads_are_denied() {
        let h = SecretHooks::default();
        for (tool, args) in [
            ("read_file", json!({"Path": "/home/u/.ssh/id_ed25519"})),
            ("read_file", json!({"Path": "file:///home/u/.gemini/antigravity%2dcli/antigravity-oauth-token"})),
            ("run_command", json!({"CommandLine": "cat ~/.gemini/oauth_creds.json"})),
        ] {
            let p = agy(tool, args, "", "");
            let o = h.pre_tool(&Who::default(), CliKind::Antigravity, &tool_use(&p), &p);
            assert!(matches!(o.decision, Some(Decision::Deny { .. })), "{p}");
            assert_eq!(o.incidents[0].incident.route, Route::AntigravityTool);
        }
        let p = agy("read_file", json!({"Path": "/home/u/.gemini/antigravity-cli/settings.json"}), "", "");
        assert!(h.pre_tool(&Who::default(), CliKind::Antigravity, &tool_use(&p), &p).decision.is_none());
    }

    #[test]
    fn a_name_that_ends_in_a_number_is_not_the_start_of_another_number() {
        assert!(mentions(&json!({"a": ["cat x/tasks/task-2.log"]}), "tasks/task-2"));
        assert!(mentions(&json!("tasks/task-21 tasks/task-2"), "tasks/task-2"));
        assert!(!mentions(&json!("cat x/tasks/task-21.log"), "tasks/task-2"));
    }

    #[test]
    fn pi_credential_reads_are_denied_on_its_route() {
        let h = SecretHooks::default();
        for p in [
            json!({"tool_name": "read", "tool_input": {"path": "/home/u/.pi/agent/auth.json"}}),
            json!({"tool_name": "read", "tool_input": {"path": "/home/u/.ssh/id_ed25519"}}),
            json!({"tool_name": "bash", "tool_input": {"command": "cat ~/.pi/agent/auth.json"}}),
        ] {
            let o = h.pre_tool(&Who::default(), CliKind::Pi, &tool_use(&p), &p);
            assert!(matches!(o.decision, Some(Decision::Deny { .. })), "{p}");
            assert_eq!(o.incidents[0].incident.route, Route::PiTool);
        }
        let p = json!({"tool_name": "read", "tool_input": {"path": "/home/u/.pi/agent/settings.json"}});
        assert!(h.pre_tool(&Who::default(), CliKind::Pi, &tool_use(&p), &p).decision.is_none());
    }

    #[test]
    fn pi_output_is_replaced_as_its_content_array() {
        let h = SecretHooks::default();
        let t = token();
        for tool in ["bash", "read", "mcp__partnerit__partnerit_status", "some_extension_tool"] {
            let p = json!({"tool_name": tool, "tool_use_id": "call_0", "tool_response": [{"type": "text", "text": format!("x {t}")}]});
            let o = h.post_tool(&conv(), &Who::default(), CliKind::Pi, &tool_use(&p), &p, false);
            let Some(Decision::Replace { output }) = &o.decision else { panic!("{tool}: {:?}", o.decision) };
            assert_eq!(output, &json!([{"type": "text", "text": "x ghp_[REDACTED:github-token:1]"}]), "{tool}");
            assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::PiTool, Reach::No), "{tool}");
        }
        // Not a content array: the extension would ignore a replacement, so it is detected only.
        let p = json!({"tool_name": "bash", "tool_response": format!("x {t}")});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Pi, &tool_use(&p), &p, false);
        assert!(o.decision.is_none());
        assert_eq!(o.incidents[0].incident.reached.model, Reach::Yes);
        let o = h.prompt(&conv(), &Who::default(), CliKind::Pi, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { .. })));
        assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::UserPrompt, Reach::No));
    }

    #[test]
    fn prompts() {
        let h = SecretHooks::default();
        let t = token();
        let o = h.prompt(&conv(), &Who::default(), CliKind::Claude, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { reason }) if reason.contains("text.secret.github.token") && !reason.contains(&t)));
        assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::UserPrompt, Reach::No));
        // Codex CLI blocks like Claude Code (design E6).
        let o = h.prompt(&conv(), &Who::default(), CliKind::Codex, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { .. })), "{:?}", o.decision);
        assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::UserPrompt, Reach::No));
        let o = h.prompt(&conv(), &Who::default(), CliKind::Copilot, &format!("use {t} please"));
        assert!(o.decision.is_none());
        assert_eq!(o.incidents[0].incident.reached.model, Reach::Yes);
        assert!(h.prompt(&conv(), &Who::default(), CliKind::Claude, "nothing here").incidents.is_empty());
    }
}
