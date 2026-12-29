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
//! | prompt | blocked, until a person allows the value (below) | detected only (the plan: Copilot's command hooks cannot change prompts by their documentation) | blocked, as Claude Code (design `agent-clis-codex.md` E6) | blocked (the extension answers `input` with `handled`) |
//!
//! Grok Build (job-zbln) is handled like Claude Code, except that its results are first made plain text ([`crate::grok`]) and
//! are replaced by a text, which reaches the model for every tool. The error text of a failed call cannot be replaced.
//!
//! Antigravity CLI (job-d4c0): the host first gives its events the fields used here ([`crate::antigravity::normalise`]); results are
//! replaced by a text for every tool, except the error text of a failed call. A command that takes longer than its wait goes to the background, and
//! the model gets what it printed so far without any hook. So a hit in the output of such a command is recorded with `unknown`, and a
//! command that prints a secret and is still there when the turn or the launch ends is an incident of its own ([`SecretHooks::early`]).
//!
//! The table is about the CLIs' own tools and those of other MCP servers. A result of one of the application's own tools, an error too, is checked before
//! the CLI gets it ([`SecretHooks::own_result`]), so a secret in it stays out of the CLI's output and files as well. What a CLI's own tool
//! returned, the CLI had before the hook: where it keeps or prints that text itself, the secret is still in it (Grok Build, Antigravity CLI).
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
//!
//! # A prompt that a person allows
//!
//! A blocked prompt leaves a question in the window ([`BlockedPrompt`]). The hook does not wait for its answer: the bridge gives up
//! after 15 s, Antigravity CLI after 20 s. The person allows the values there, or says "Not a leak" on the incident, and sends the prompt
//! again. The allowance is for the values in the prompts of that conversation, whatever text is around them, and for nothing else: in a
//! command, a result of a tool or a note the same value is treated as if it did not exist. It is a keyed digest of the whole value
//! ([`RedactionContext::correlation_of`]) in [`Conversation`], so it goes with the conversation and is never written anywhere. The key of an
//! incident is not enough for it: that of a private key stands for its beginning only, and a person who allowed a cut key did not allow
//! the whole one. Only the window's commands call [`SecretHooks::allow`]: there is no tool and no hook answer for it.

use crate::hooks::{line_dialect, tool_input, tool_output, Decision, ToolUse};
use crate::launch::CliKind;
use partnerit_audit::{Reach, Reached};
use partnerit_classify::{secret_output, SecretOutput};
use partnerit_identity::ConversationId;
use partnerit_secrets::{
    credential_file, credential_file_in_command, incident_id, CommandSecret, CorrelationKey, CredentialFile, Detected, Evidence, HitGroups, Incident, Missing,
    Occurrence, Origin, RedactionContext, Route, SecretFormat, Subject, SubjectKind, Where, Who,
};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// What the check of a result of the application's own tool says ([`SecretHooks::own_result`]).
#[derive(Debug)]
pub enum OwnResult {
    /// Nothing was found.
    Clean,
    /// The text without its secrets, and their incidents.
    Hidden(String, Vec<Detected>),
    /// The check was given up ([`CHECK_TIME`], [`MAX_FOUND`]).
    Unchecked,
}

/// What a hook's secret check decided, with its incidents (recorded by the host).
#[derive(Debug, Default)]
pub struct Outcome {
    /// The decision, when the check makes one (`None`: the other policies decide).
    pub decision: Option<Decision>,
    pub incidents: Vec<Detected>,
    /// Rules of the hits, for the hook's audit record (never the text).
    pub rules: Vec<String>,
    /// The check of a tool's result was given up ([`CHECK_TIME`], [`MAX_FOUND`]): nothing is known about it, and the host withholds it.
    pub unchecked: bool,
    /// The prompt was blocked: what the person in the window is asked about.
    pub blocked: Option<BlockedPrompt>,
    /// The prompt held values that a person allowed, and no other.
    pub passed: Option<Passed>,
}

/// A blocked prompt as the window asks about it. No part of the prompt is in it: the window reads the text around a value from the
/// evidence of its incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedPrompt {
    pub conversation: ConversationId,
    pub cli: CliKind,
    pub secrets: Vec<AskedSecret>,
    /// The incidents of earlier blocked prompts of the conversation with one of the same values: this question takes the place of theirs.
    pub again: Vec<String>,
}

/// One suspected secret of a [`BlockedPrompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedSecret {
    pub incident: String,
    pub rule: String,
    pub secret_type: String,
    /// How many different secrets the incident sums up, when it is that of the rest ([`Missing::Rest`]).
    pub more_secrets: Option<u32>,
}

/// The allowed values of a prompt that passed.
#[derive(Debug, Clone, Default)]
pub struct Passed {
    /// The rules that found them, each once.
    pub rules: Vec<String>,
    /// The incidents with which the person allowed them.
    pub incidents: Vec<String>,
    values: HashSet<CorrelationKey>,
}

/// How a person allowed a value of a blocked prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedBy {
    /// The answer to the question in the window.
    Question,
    /// "Not a leak" on the incident.
    Incident,
}

impl AllowedBy {
    pub fn as_str(self) -> &'static str {
        match self {
            AllowedBy::Question => "question",
            AllowedBy::Incident => "incident",
        }
    }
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
const READ_TOOLS: &[&str] = &["Read", "Grep", "NotebookRead", "view", "grep", "rg", "read", "read_file", "grep_search"];
/// The fields of its `grep_search` are not known from an event: those are the names that its other tools and its predecessors use.
const PATH_FIELDS: &[&str] = &["file_path", "path", "notebook_path", "target_file", "SearchPath", "SearchDirectory"];
/// The search tools among them, and the fields with a pattern for the names of the files that they read.
const SEARCH_TOOLS: &[&str] = &["Grep", "grep", "rg", "grep_search"];
const GLOB_FIELDS: &[&str] = &["glob", "include", "Includes"];
/// Names that one pattern may stand for; a pattern for more is read as it is written.
const MAX_NAMES: usize = 256;

/// The patterns that a field for file names holds: a text, or a list of them. Claude Code's `Grep` takes several in one text, with spaces or commas between them
/// (outside braces).
fn patterns(v: &Value) -> Vec<String> {
    let texts: Vec<&str> = match v {
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        v => v.as_str().into_iter().collect(),
    };
    let mut out = Vec::new();
    for t in texts {
        let mut depth = 0usize;
        out.extend(
            t.split(|c: char| {
                match c {
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                depth == 0 && (c.is_whitespace() || c == ',')
            })
            .filter(|p| !p.is_empty())
            .map(str::to_string),
        );
        // A name with a space in it is one pattern as well.
        out.push(t.to_string());
    }
    out
}

/// The names that a pattern with `{a,b}` stands for, also with several groups and one in another.
fn names(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![pattern.to_string()];
    while let Some(p) = todo.pop() {
        // The innermost group first: the last `{` before a `}`.
        let group = p.match_indices('}').find_map(|(end, _)| Some((p[..end].rfind('{')?, end)));
        match group {
            Some((from, end)) if todo.len() + out.len() < MAX_NAMES => todo.extend(p[from + 1..end].split(',').map(|i| format!("{}{i}{}", &p[..from], &p[end + 1..]))),
            // What is left over of an unfinished group stands for nothing.
            _ => out.push(p.replace(['{', '}'], "")),
        }
    }
    out
}

/// The credential file that a search with this pattern for file names (`.env*`, `**/*.key`, `{.env,.npmrc}`) in `folder` is about.
fn credential_glob(pattern: &str, folder: &str) -> Option<CredentialFile> {
    // Names that are left out are not read.
    if pattern.starts_with('!') {
        return None;
    }
    names(pattern).into_iter().find_map(|one| {
        [one.replace(['*', '?'], ""), one].iter().find_map(|p| credential_file(p).or_else(|| credential_file(&format!("{folder}/{p}"))))
    })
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

/// The block of a sub-agent's prompt with a secret (English; for the agent). Names the rules, never the text.
pub fn sub_agent_prompt_block(rules: &[String]) -> String {
    format!(
        "Blocked by the PartnerIT application: the message to a sub-agent contains what looks like a secret (rule {}). \
         It was not sent to the model. Send it without the value. Credentials are never typed into the conversation: \
         the application asks for them in its own window when a connection needs them.",
        rules.join(", ")
    )
}

/// The block of a prompt with a secret (English; shown to the user by the CLI). Names the rules, never the text.
pub fn prompt_block(rules: &[String]) -> String {
    format!(
        "Blocked by the PartnerIT application: the prompt contains what looks like a secret (rule {}). It was \
         not sent to the model. If it is no secret, or the model may have it, allow it in the PartnerIT window and \
         send the prompt again; otherwise send it without the value. Credentials are never typed into the conversation: the \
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
    /// The incidents of the blocked prompts with the digests of their values, oldest first ([`MAX_BLOCKED`]).
    blocked: VecDeque<(String, HashSet<CorrelationKey>)>,
    /// The values that a person allowed in the prompts, by the digest of the whole value.
    allowed: HashMap<CorrelationKey, Allowance>,
}

/// Incidents of blocked prompts that a conversation remembers. An older one can no longer allow anything; the prompt sent again asks anew.
const MAX_BLOCKED: usize = 1000;

struct Allowance {
    /// The person who allowed it first.
    by: String,
    /// How, and with which incident. Without one left the allowance ends.
    because: Vec<(AllowedBy, String)>,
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
        // Typed into a shell that runs already: that shell prints the secret, now or when it is read next.
        let typed = tool.tool.starts_with("write_") || tool.tool == "manage_task";
        if let Some(of) = tool.command.as_deref().filter(|_| typed).and_then(|c| secret_output(c, line_dialect(tool))) {
            task_names(output, &mut names);
            self.remember(names, &of);
            return Some(of);
        }
        let Some(command) = tool.command.as_deref().filter(|_| !typed) else {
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

/// The secret checks of the hook events, with one redaction context per conversation. Each has a lock of its own, because a large result takes seconds to
/// check: the others go on meanwhile.
#[derive(Default)]
pub struct SecretHooks {
    contexts: Mutex<HashMap<String, Arc<Mutex<Conversation>>>>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl SecretHooks {
    /// Forgets a conversation's numbering (its launch ended).
    pub fn forget(&self, conversation: &ConversationId) {
        locked(&self.contexts).remove(conversation.as_str());
    }

    /// The conversation when it is known, for the answers of a person: they must not bring one back that ended.
    fn known(&self, conversation: &ConversationId) -> Option<Arc<Mutex<Conversation>>> {
        locked(&self.contexts).get(conversation.as_str()).cloned()
    }

    /// Whether the values of this incident of a blocked prompt are allowed. `None` when the conversation has no such incident (it ended,
    /// or the incident is not one of a blocked prompt).
    pub fn is_allowed(&self, conversation: &ConversationId, incident: &str) -> Option<bool> {
        let own = self.known(conversation)?;
        let c = locked(&own);
        let (_, values) = c.blocked.iter().find(|(id, _)| id == incident)?;
        Some(values.iter().all(|v| c.allowed.contains_key(v)))
    }

    /// A person allows the values of these incidents of blocked prompts in the prompts of the conversation. Returns every incident of the
    /// conversation whose values are all allowed now, or `None` when it has none of `incidents`.
    pub fn allow(&self, conversation: &ConversationId, incidents: &[String], how: AllowedBy, by: &str) -> Option<Vec<String>> {
        let own = self.known(conversation)?;
        let c = &mut *locked(&own);
        let mut any = false;
        for (id, values) in c.blocked.iter().filter(|(id, _)| incidents.contains(id)) {
            any = true;
            for v in values {
                let a = c.allowed.entry(v.clone()).or_insert_with(|| Allowance { by: by.to_string(), because: Vec::new() });
                if !a.because.iter().any(|(h, i)| *h == how && i == id) {
                    a.because.push((how, id.clone()));
                }
            }
        }
        any.then(|| c.blocked.iter().filter(|(_, values)| values.iter().all(|v| c.allowed.contains_key(v))).map(|(id, _)| id.clone()).collect())
    }

    /// The person took "Not a leak" on this incident back, so what it allowed is not allowed any more, unless the question or another
    /// incident allowed it too. Says whether an allowance ended.
    pub fn withdraw(&self, conversation: &ConversationId, incident: &str) -> bool {
        let Some(own) = self.known(conversation) else { return false };
        let mut c = locked(&own);
        let before = c.allowed.len();
        c.allowed.retain(|_, a| {
            a.because.retain(|(how, id)| *how != AllowedBy::Incident || id != incident);
            !a.because.is_empty()
        });
        c.allowed.len() < before
    }

    /// The prompt with these allowed values goes to the model: the incidents about them, each with the person who allowed it.
    pub fn sent(&self, conversation: &ConversationId, passed: &Passed) -> Vec<(String, String)> {
        let Some(own) = self.known(conversation) else { return Vec::new() };
        let c = locked(&own);
        let mut out: Vec<(String, String)> = Vec::new();
        let mut seen = HashSet::new();
        for (v, a) in passed.values.iter().filter_map(|v| Some((v, c.allowed.get(v)?))) {
            let blocked = c.blocked.iter().filter(|(_, values)| values.contains(v)).map(|(id, _)| id);
            for id in a.because.iter().map(|(_, id)| id).chain(blocked) {
                if seen.insert(id.clone()) {
                    out.push((id.clone(), a.by.clone()));
                }
            }
        }
        out
    }

    fn of(&self, conversation: &ConversationId) -> Arc<Mutex<Conversation>> {
        locked(&self.contexts).entry(conversation.as_str().to_string()).or_default().clone()
    }

    fn redact(&self, conversation: &ConversationId, text: &str) -> partnerit_secrets::Redaction {
        locked(&self.of(conversation)).redaction.redact(text)
    }

    /// Redacts a text of the output of a command that prints `of`, found in `field`.
    fn redact_told(&self, conversation: &ConversationId, field: &str, text: &str, of: &SecretOutput) -> partnerit_secrets::Redaction {
        let own = self.of(conversation);
        let c = &mut locked(&own).redaction;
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
        if found.is_none() && SEARCH_TOOLS.contains(&tool.tool.as_str()) {
            let folder = input.get("path").and_then(Value::as_str).unwrap_or_default();
            found = GLOB_FIELDS.iter().find_map(|f| patterns(input.get(*f)?).iter().find_map(|p| credential_glob(p, folder)).map(|c| (c, *f)));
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
        Outcome { decision: Some(Decision::Deny { reason: credential_denial(&c) }), incidents: found, rules: vec![c.rule.to_string()], ..Outcome::default() }
    }

    /// Pre-tool: the incident of a secret on a shell command's line, `None` without one. The host sets its outcome
    /// (`Detected::with_outcome`) when the decision is known. Nothing is decided here.
    pub fn command(&self, conversation: &ConversationId, who: &Who, cli: CliKind, tool: &ToolUse) -> Option<Detected> {
        let command = tool.command.as_deref()?;
        let secret = crate::approvals::shells(line_dialect(tool)).iter().find_map(|s| partnerit_secrets::command_secret(command, *s))?;
        let correlation = {
            let own = self.of(conversation);
            let mut c = locked(&own);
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
        locked(&self.of(conversation)).remember(names, &of);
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
        self.post_tool_within(CHECK_TIME, conversation, who, cli, tool, payload, failed)
    }

    /// [`SecretHooks::post_tool`] with the time that the check may take.
    #[allow(clippy::too_many_arguments)]
    fn post_tool_within(&self, limit: Duration, conversation: &ConversationId, who: &Who, cli: CliKind, tool: &ToolUse, payload: &Value, failed: bool) -> Outcome {
        // A failed call's payload carries the error text (`error`) instead of an output.
        let Some(out) = tool_output(payload).or_else(|| payload.get("error")) else { return Outcome::default() };
        let readable = (cli == CliKind::Grok).then(|| crate::grok::readable(out));
        let out = readable.as_ref().unwrap_or(out);
        let mut found = Found::new(limit);
        let mut red = out.clone();
        let of = locked(&self.of(conversation)).prints(tool, &tool_input(payload), out);
        self.redact_value(conversation, "tool_output", &mut red, of.as_ref(), &mut found);
        found.hide_again(&mut red);
        if found.over() {
            return Outcome { unchecked: true, ..Outcome::default() };
        }
        if found.groups.is_empty() {
            return Outcome::default();
        }
        let groups = std::mem::take(&mut found.groups);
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
        let (mut incidents, rules) = incidents(groups, |f| found.hidden(f).unwrap_or_default(), who, cli, event, reached);
        {
            let own = self.of(conversation);
            let c = locked(&own);
            incidents.retain(|d| !d.incident.correlation.as_ref().is_some_and(|k| c.sent.contains(k)));
        }
        with_tool(&mut incidents, &tool.tool, Subject::of_arguments(&arguments(tool, &tool_input(payload))));
        Outcome { decision: replacement.map(|output| Decision::Replace { output }), incidents, rules, ..Outcome::default() }
    }

    /// The text that one of the application's own tools is about to give the CLI, without its secrets, and their incidents (job-72cg).
    /// When there is too much to check, nothing is known about the text and the CLI does not get it ([`OwnResult::Unchecked`]).
    ///
    /// The tools of the sessions hide secrets themselves, with what they know about the command. This is for all the others (an issue, a note), and it
    /// comes before the CLI has the result: what a CLI shows or keeps of a result is the text from before its post-tool hook (seen in the output of
    /// Grok Build and in the database of Antigravity CLI), and with most CLIs that hook cannot replace the error text of a failed call.
    pub fn own_result(&self, conversation: &ConversationId, who: &Who, cli: CliKind, tool: &str, call_id: &str, text: &str) -> OwnResult {
        let mut found = Found::new(CHECK_TIME);
        let mut red = Value::String(text.to_string());
        self.redact_value(conversation, "text", &mut red, None, &mut found);
        found.hide_again(&mut red);
        if found.over() {
            return OwnResult::Unchecked;
        }
        if found.groups.is_empty() {
            return OwnResult::Clean;
        }
        let groups = std::mem::take(&mut found.groups);
        let reached = Reached { model: Reach::No, host: Reach::No, disk: Reach::Unknown };
        let (mut incidents, _) = incidents(groups, str::to_string, who, cli, "tool_result", reached);
        for d in &mut incidents {
            d.incident.route = Route::ToolResult;
            d.incident.location.origin = Origin::ToolCall { tool: tool.to_string(), call_id: call_id.to_string() };
        }
        with_tool(&mut incidents, tool, None);
        let Value::String(text) = red else { return OwnResult::Unchecked };
        OwnResult::Hidden(text, incidents)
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
    /// A value that a person allowed in this conversation is no hit where prompts are blocked. Not so in the prompt of a
    /// sub-agent (`sub_agent`), which the agent wrote: nothing is allowed in it and no question is opened about it.
    pub fn prompt(&self, conversation: &ConversationId, who: &Who, cli: CliKind, prompt: &str, sub_agent: bool) -> Outcome {
        let own = self.of(conversation);
        let c = &mut *locked(&own);
        let hits = c.redaction.redact(prompt).hits;
        if hits.is_empty() {
            return Outcome::default();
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
        let mut groups = HitGroups::new();
        // The digests of the values of each group.
        let mut values: Vec<HashSet<CorrelationKey>> = Vec::new();
        let mut passed = Passed::default();
        for h in hits {
            let value = c.redaction.correlation_of(prompt, h.original.clone()).filter(|_| decision);
            if let Some((v, a)) = value.as_ref().filter(|_| !sub_agent).and_then(|v| Some((v, c.allowed.get(v)?))) {
                if !passed.rules.iter().any(|r| r == h.rule.id()) {
                    passed.rules.push(h.rule.id().to_string());
                }
                if passed.values.insert(v.clone()) {
                    for (_, id) in &a.because {
                        if !passed.incidents.contains(id) {
                            passed.incidents.push(id.clone());
                        }
                    }
                }
                continue;
            }
            let at = groups.add("prompt".to_string(), h);
            if at == values.len() {
                values.push(HashSet::new());
            }
            values[at].extend(value);
        }
        if groups.is_empty() {
            return Outcome { passed: Some(passed), ..Outcome::default() };
        }
        let reached = Reached { model, host: Reach::No, disk: Reach::Unknown };
        let mut o = Outcome::default();
        let (incidents, rules) = incidents(groups, str::to_string, who, cli, "prompt", reached);
        let mut seen: Vec<String> = Vec::new();
        for r in &rules {
            if !seen.contains(r) {
                seen.push(r.clone());
            }
        }
        if decision && sub_agent {
            o.decision = Some(Decision::Block { reason: sub_agent_prompt_block(&seen) });
        } else if decision {
            o.decision = Some(Decision::Block { reason: prompt_block(&seen) });
            let again = c.blocked.iter().filter(|(_, was)| values.iter().any(|v| !v.is_disjoint(was))).map(|(id, _)| id.clone()).collect();
            let secrets = incidents.iter().map(|Detected { incident: i, .. }| AskedSecret {
                incident: i.id.clone(),
                rule: i.rule.clone(),
                secret_type: i.secret_type.clone(),
                more_secrets: if let Some(Missing::Rest(n)) = i.excerpt_missing { Some(n) } else { None },
            });
            o.blocked = Some(BlockedPrompt { conversation: conversation.clone(), cli, secrets: secrets.collect(), again });
            c.blocked.extend(incidents.iter().map(|d| d.incident.id.clone()).zip(values));
            let over = c.blocked.len().saturating_sub(MAX_BLOCKED);
            c.blocked.drain(..over);
        }
        o.incidents = incidents;
        o.rules = rules;
        // The route of a prompt is the prompt, whatever the CLI.
        for d in &mut o.incidents {
            d.incident.route = Route::UserPrompt;
        }
        o
    }

    fn redact_value(&self, conversation: &ConversationId, field: &str, v: &mut Value, of: Option<&SecretOutput>, found: &mut Found) {
        // The rest is not looked at: the whole result will be withheld.
        if found.over() {
            return;
        }
        match v {
            Value::String(s) if is_picture(s) => {}
            Value::String(s) => {
                let r = match of {
                    Some(of) => self.redact_told(conversation, field, s, of),
                    None => self.redact(conversation, s),
                };
                found.add(field, s, r.hits);
                *s = r.text;
            }
            Value::Array(a) => {
                self.redact_lines(conversation, field, a, found);
                a.iter_mut().for_each(|x| self.redact_value(conversation, field, x, of, found));
            }
            Value::Object(m) => {
                for (k, mut x) in std::mem::take(m) {
                    if found.over() {
                        return;
                    }
                    // A name can be data too: a map of tokens, a key's identifier. The incidents of what is below it name it without the secret.
                    let r = self.redact(conversation, &k);
                    if !self.redact_pair(conversation, &k, &r.text, &mut x, found) {
                        self.redact_value(conversation, &r.text, &mut x, of, found);
                    }
                    found.add(field, &k, r.hits);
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

    /// Reads a list of texts as the lines of one text and hides a secret that goes over several of them (a private key).
    fn redact_lines(&self, conversation: &ConversationId, field: &str, a: &mut [Value], found: &mut Found) {
        let Some(lines) = a.iter().map(Value::as_str).collect::<Option<Vec<&str>>>().filter(|l| l.len() > 1) else { return };
        let text = lines.join("\n");
        let mut starts = Vec::with_capacity(lines.len());
        let mut at = 0;
        for l in &lines {
            starts.push((at, at + l.len()));
            at += l.len() + 1;
        }
        let whole = self.redact(conversation, &text).hits;
        let over: Vec<_> = whole.into_iter().filter(|h| !starts.iter().any(|(from, to)| *from <= h.original.start && h.original.end <= *to)).collect();
        for (x, (from, to)) in a.iter_mut().zip(starts) {
            // From the end, so that the places before stay right.
            for h in over.iter().rev().filter(|h| h.original.start < to.max(from + 1) && h.original.end > from) {
                let Value::String(s) = x else { continue };
                let (start, end) = (h.original.start.saturating_sub(from), h.original.end.min(to) - from);
                s.replace_range(start.min(end)..end, &h.marker());
            }
        }
        found.add(field, &text, over);
    }

    /// Reads a short text together with its name, as in a JSON text (`"password": "…"`): the value alone does not tell what it is. `label`: the name as
    /// an incident says it.
    fn redact_pair(&self, conversation: &ConversationId, name: &str, label: &str, v: &mut Value, found: &mut Found) -> bool {
        const SHORT: usize = 4096;
        let Some(value) = v.as_str().filter(|s| s.len() <= SHORT && !is_picture(s) && !TASK_FIELDS.contains(&name) && !ABOUT_FIELDS.contains(&name)) else { return false };
        // What is a secret by itself is found in the value, where its marker belongs.
        if !self.redact(conversation, value).hits.is_empty() {
            return false;
        }
        let pair = json!({name: value}).to_string();
        let r = self.redact(conversation, &pair);
        let Some(value) = serde_json::from_str::<Map<String, Value>>(&r.text).ok().and_then(|m| m.get(name).cloned()).filter(|_| !r.hits.is_empty()) else { return false };
        found.add(label, &pair, r.hits);
        *v = value;
        true
    }
}

/// Whether a text is a picture in base64 and nothing else, as CLIs carry one in a tool result (a block of an MCP result, the `Read` of
/// a picture). Its letters are chance: in a big one some rule for keys matches sooner or later, and a marker in it makes a picture that no
/// model can open (seen 2026-12-29). What a picture shows is no text for these rules; the tools that make one look before.
fn is_picture(s: &str) -> bool {
    let s = s.strip_prefix("data:image/").and_then(|r| r.split_once(";base64,")).map_or(s, |(_, b)| b);
    // PNG, JPEG, GIF, WebP.
    if !["iVBORw0KGgo", "/9j/", "R0lGODdh", "R0lGODlh", "UklGR"].iter().any(|p| s.starts_with(p)) {
        return false;
    }
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).is_ok_and(|b| match b.as_slice() {
        [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, _, _, _, _, b'I', b'H', b'D', b'R', ..] => true,
        [0xff, 0xd8, 0xff, .., 0xff, 0xd9] => true,
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', .., 0x3b] => true,
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => true,
        _ => false,
    })
}

/// Longest name of a field in an incident.
const MAX_LABEL: usize = 120;

/// How long the check of one result may take, well below the 15 s that the bridge waits, and how many secrets it may find. A result over one of them is
/// withheld: what was hidden so far says nothing about the rest. The time is looked at between two texts of the result, so one very long text can take longer; then the
/// bridge has withheld the result already.
pub const CHECK_TIME: Duration = Duration::from_millis(3500);
const MAX_FOUND: usize = 2000;

/// What was found in one result: the incidents by field, and the values with their markers, only while the result is checked.
struct Found {
    groups: HitGroups<String>,
    values: Vec<(String, String)>,
    /// The values above, to find them quickly.
    known: HashSet<String>,
    hits: usize,
    until: Instant,
}

impl Found {
    fn new(limit: Duration) -> Found {
        Found { groups: HitGroups::new(), values: Vec::new(), known: HashSet::new(), hits: 0, until: Instant::now() + limit }
    }

    fn over(&self) -> bool {
        self.hits > MAX_FOUND || Instant::now() >= self.until
    }

    fn add(&mut self, field: &str, text: &str, hits: Vec<partnerit_secrets::RedactedHit>) {
        for h in hits {
            self.hits += 1;
            if self.hits > MAX_FOUND {
                return;
            }
            let value = text.get(h.original.clone()).filter(|v| says_itself(v) && self.known.insert(v.to_string()));
            self.values.extend(value.map(|v| (v.to_string(), h.marker())));
            self.groups.add(field.to_string(), h);
        }
    }

    /// `s` without the values. `None` when the time is over before all were looked for.
    fn hidden(&self, s: &str) -> Option<String> {
        self.values.iter().try_fold(s.to_string(), |s, (value, marker)| (!self.over()).then(|| if s.contains(value.as_str()) { without(&s, value, marker) } else { s }))
    }

    /// Hides a value that one field told in every other field, where nothing beside it says what it is.
    fn hide_again(&self, v: &mut Value) {
        if self.over() {
            return;
        }
        match v {
            Value::String(s) if is_picture(s) => {}
            Value::String(s) => *s = self.hidden(s).unwrap_or_default(),
            Value::Array(a) => a.iter_mut().for_each(|x| self.hide_again(x)),
            Value::Object(m) if !self.values.is_empty() => {
                for (k, mut x) in std::mem::take(m) {
                    self.hide_again(&mut x);
                    let mut name = self.hidden(&k).unwrap_or_default();
                    while m.contains_key(&name) {
                        name.push('\'');
                    }
                    m.insert(name, x);
                }
            }
            _ => {}
        }
    }
}

/// Whether a value can be looked for elsewhere: a short one, a word, a host name or a path stands for something else too, and would hide ordinary text (the rule
/// of `partnerit-secrets` for a value that only its command told).
fn says_itself(v: &str) -> bool {
    let has = |f: fn(char) -> bool| v.contains(f);
    let mixed = has(|c| c.is_ascii_lowercase()) && v.chars().skip(1).any(|c| c.is_ascii_uppercase());
    let host = v.contains('.') && v.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-:".contains(c));
    let path = v.starts_with('/') && v[1..].contains('/') && !v.contains(['+', '=']);
    (8..=8192).contains(&v.len()) && !has(char::is_whitespace) && has(|c| c.is_ascii_alphabetic()) && (has(|c| c.is_ascii_digit()) || mixed) && !host && !path && !v.contains("://") && !v.contains('\\')
}

/// `text` with `marker` in every place where `value` stands as a whole word.
fn without(text: &str, value: &str, marker: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    let part = |c: char| c.is_alphanumeric();
    for (i, _) in text.match_indices(value) {
        if i < from || text[..i].ends_with(part) && value.starts_with(part) || value.ends_with(part) && text[i + value.len()..].starts_with(part) {
            continue;
        }
        out.push_str(&text[from..i]);
        out.push_str(marker);
        from = i + value.len();
    }
    out.push_str(&text[from..]);
    out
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

/// `named`: how the name of a field is written. It can be a value that another field told, so it is cut only after that.
fn incidents(groups: HitGroups<String>, named: impl Fn(&str) -> String, who: &Who, cli: CliKind, event: &str, reached: Reached) -> (Vec<Detected>, Vec<String>) {
    let mut out = Vec::new();
    let mut rules = Vec::new();
    for (field, hit, n) in groups.into_vec() {
        let field: String = named(&field).chars().take(MAX_LABEL).collect();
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

    /// A search is a read of the files that its pattern names.
    #[test]
    fn a_search_for_credential_files_by_their_names_is_denied() {
        let h = SecretHooks::default();
        let denied = |cli: CliKind, p: Value| matches!(h.pre_tool(&Who::default(), cli, &tool_use(&p), &p).decision, Some(Decision::Deny { .. }));
        for glob in [".env", "**/.env", ".env*", "{*.ts,.env.local}", "*.key", "config/id_ed25519"] {
            assert!(denied(CliKind::Claude, json!({"tool_name": "Grep", "tool_input": {"pattern": ".", "path": "/srv/app", "glob": glob}})), "{glob}");
        }
        assert!(denied(CliKind::Copilot, json!({"toolName": "rg", "toolArgs": {"pattern": ".", "path": "/home/u/.kube", "glob": "conf*ig"}})));
        assert!(denied(CliKind::OpenCode, json!({"tool_name": "grep", "tool_input": {"pattern": ".", "include": ".env"}})));
        // Several patterns, as a list or in one text, several groups and one in another; Grok Build's and Antigravity CLI's tools.
        for glob in [json!(["*.ts", ".env"]), json!("*.ts .env"), json!("*.ts, .env"), json!("{a,b}/{x.ts,.env}"), json!("{*.ts,{.npmrc,.env}}"), json!("{.env")] {
            assert!(denied(CliKind::Claude, json!({"tool_name": "Grep", "tool_input": {"pattern": ".", "path": "/srv/app", "glob": glob}})), "{glob}");
        }
        assert!(denied(CliKind::Grok, json!({"tool_name": "grep", "tool_input": {"pattern": ".", "glob": ["*.ts", ".env"]}})));
        assert!(denied(CliKind::Antigravity, json!({"tool_name": "grep_search", "tool_input": {"Query": ".", "file_path": "/srv/app/.env", "path": "/srv/app/.env"}})));
        assert!(denied(CliKind::Antigravity, json!({"tool_name": "grep_search", "tool_input": {"Query": ".", "SearchPath": "/srv/app", "Includes": [".env"]}})));
        // The names are bounded.
        assert!(names(&"{a,b,c,d}".repeat(400)).len() <= MAX_NAMES + 4);
        for glob in ["*.ts", "!.env", "**/*", ".env.example", "{a,b}/*.md", "*.{ts,tsx} *.vue", "{src,test}/{a,b}.rs"] {
            assert!(!denied(CliKind::Claude, json!({"tool_name": "Grep", "tool_input": {"pattern": ".env", "path": "/srv/app", "glob": glob}})), "{glob}");
        }
    }

    /// The name of a field reaches the incident, its file and the window: never with a secret in it, and not longer than a name.
    #[test]
    fn a_secret_in_the_name_of_a_field_is_not_in_the_incident() {
        let (h, t) = (SecretHooks::default(), token());
        let other = t.replace("FaKe0", "FaKe9");
        let out = json!({"keys": {t.clone(): {"value": other}, (t.clone() + "x y"): {"password": "Fk9Q-EXAMPLE-ST"}, "n".repeat(500): other}});
        let p = json!({"tool_name": "mcp__x__y", "tool_input": {}, "tool_response": out});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
        assert!(o.incidents.len() >= 3, "{o:?}");
        for d in &o.incidents {
            let text = serde_json::to_string(&d.incident).unwrap();
            assert!(!text.contains(&t[8..]) && !text.contains(&other[8..]) && !text.contains(&"n".repeat(200)), "{text}");
        }
        // One level below the name.
        let p = json!({"tool_name": "mcp__x__y", "tool_input": {}, "tool_response": {t.clone(): [other]}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
        assert!(!serde_json::to_string(&o.incidents.iter().map(|d| &d.incident).collect::<Vec<_>>()).unwrap().contains(&t[8..]));
    }

    /// What one field tells is hidden in the others, and a key in lines is one key.
    #[test]
    fn a_secret_told_by_one_field_is_hidden_in_the_whole_result() {
        let h = SecretHooks::default();
        let result = |out: Value| {
            let p = json!({"tool_name": "mcp__x__y", "tool_input": {}, "tool_response": out});
            match h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false) {
                Outcome { decision: Some(Decision::Replace { output }), incidents, .. } => (output, incidents.len()),
                o => panic!("{o:?}"),
            }
        };
        let value = "Fk9Q-EXAMPLE-ST";
        let (out, n) = result(json!({"note": format!("log in with {value}, then"), "db": {"password": value}, "lines": [value], value: 1, "longer": format!("{value}x")}));
        assert_eq!(n, 1, "one secret, one incident");
        assert_eq!(out.to_string().matches(value).count(), 1, "only where it is a part of another word: {out}");
        assert!(out["note"].as_str().unwrap().starts_with("log in with [REDACTED:"), "{out}");
        // A value that is an ordinary word hides nothing else.
        let (out, _) = result(json!({"note": "the production host", "password": "production"}));
        assert_eq!(out["note"], "the production host");

        let line = |n: usize| "FaKe".repeat(16)[..63 - n].to_string() + &"x".repeat(n);
        let key = json!(["-----BEGIN OPENSSH PRIVATE KEY-----", line(1), line(2), line(3), "-----END OPENSSH PRIVATE KEY-----", "after"]);
        let (out, n) = result(json!({"lines": key}));
        assert!((1..=3).all(|n| !out.to_string().contains(&line(n)[..40])) && out["lines"][5] == "after" && out["lines"].as_array().unwrap().len() == 6, "{out}");
        assert_eq!(n, 1);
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

    /// The name of a field can be a value that only another field tells to be a secret.
    #[test]
    fn a_field_named_by_a_secret_is_not_written() {
        let value = "fake-Zx81-not-secret";
        let p = json!({"tool_name": "x", "tool_response": {"db": {"password": value}, "by_value": {value: token()}}});
        let o = SecretHooks::default().post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
        assert_eq!(o.incidents.len(), 2);
        let written = serde_json::to_string(&o.incidents.iter().map(|d| &d.incident).collect::<Vec<_>>()).unwrap();
        assert!(written.contains("password") && !written.contains(value), "{written}");
        let Some(Decision::Replace { output }) = o.decision else { panic!("not replaced") };
        assert!(!output.to_string().contains(value), "{output}");
    }

    /// A result of the application's own tool that could not be checked is told apart from one without a secret.
    #[test]
    fn an_own_result_that_is_given_up_says_so() {
        let h = SecretHooks::default();
        let own = |text: &str| h.own_result(&conv(), &Who::default(), CliKind::Claude, "kb_search", "c-1", text);
        let many: Vec<String> = (0..MAX_FOUND + 10).map(|n| format!("{}{n:04}", token())).collect();
        assert!(matches!(own(&many.join("\n")), OwnResult::Unchecked));
        assert!(matches!(own(&many[..20].join("\n")), OwnResult::Hidden(t, i) if !t.contains(&token()) && !i.is_empty()));
        assert!(matches!(own("nothing here"), OwnResult::Clean));
    }

    /// The check has an end: by the time, and by how much it finds.
    #[test]
    fn a_check_that_is_given_up_says_so() {
        let h = SecretHooks::default();
        let post = |limit: Duration, response: Value| {
            let p = json!({"tool_name": "Bash", "tool_response": response});
            h.post_tool_within(limit, &conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false)
        };
        let o = post(Duration::ZERO, json!({"stdout": token()}));
        assert!(o.unchecked && o.decision.is_none() && o.incidents.is_empty());
        let many: Vec<Value> = (0..MAX_FOUND + 10).map(|n| json!(format!("{}{n:04}", token()))).collect();
        assert!(post(Duration::from_secs(600), json!(many)).unchecked);
        let o = post(Duration::from_secs(600), json!(many[..20]));
        assert!(!o.unchecked && matches!(o.decision, Some(Decision::Replace { .. })));
    }

    /// The check of one conversation's result does not wait for that of another.
    #[test]
    fn conversations_are_checked_side_by_side() {
        let h = SecretHooks::default();
        let busy = h.of(&ConversationId::native("conv-busy").unwrap());
        let _busy = busy.lock().unwrap();
        let p = json!({"tool_name": "Bash", "tool_response": {"stdout": token()}});
        assert!(h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false).decision.is_some());
        h.forget(&ConversationId::native("conv-busy").unwrap());
    }

    /// The numbers that a reading tool puts in front of the lines do not hide a manifest or a key block.
    #[test]
    fn a_secret_in_numbered_lines_is_found() {
        let value = "RmFrZS1OdW1iZXJlZC1WYWx1ZS0xMg==";
        // OpenCode's `read` puts `<line>: ` there, `cat -n` a tab. How Copilot CLI's `view` does it is not known here.
        let numbered = |text: &str, sign: &str| text.lines().enumerate().map(|(n, l)| format!("{}{sign}{l}", n + 1)).collect::<Vec<_>>().join("\n");
        let manifest = format!("apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  word: {value}\n");
        // Cut before its end, as a range of a file.
        let key = format!("-----BEGIN {} KEY-----\n{}\n{}\n", "PRIVATE", "RkFLRS1LRVktTElORS1PTkU".repeat(2), "RkFLRS1LRVktTElORS1UV08".repeat(2));
        for (text, secret) in [(&manifest, value), (&key, "RkFLRS1LRVktTElORS1UV08")] {
            let (cat, text) = (numbered(text, "\t"), numbered(text, ": "));
            for (cli, p) in [
                (CliKind::Copilot, json!({"toolName": "view", "toolArgs": {"path": "/w/x.yaml"}, "toolResult": {"resultType": "success", "textResultForLlm": cat}})),
                (CliKind::OpenCode, json!({"tool_name": "read", "tool_input": {"path": "/w/x.yaml"}, "tool_response": {"output": text, "content": [{"type": "text", "text": text}]}})),
            ] {
                let o = SecretHooks::default().post_tool(&conv(), &Who::default(), cli, &tool_use(&p), &p, false);
                let Some(Decision::Replace { output }) = o.decision else { panic!("{cli:?}: not replaced: {text}") };
                assert!(!output.to_string().contains(secret), "{output}");
            }
        }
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
        // A command typed into the open shell, also one that prints when it is read next.
        let write = |input: &str, result: &str| json!({"toolName": "write_bash", "toolArgs": {"shellId": "1", "input": input}, "toolResult": {"resultType": "success", "textResultForLlm": result}});
        assert_eq!(post(CliKind::Copilot, write("date", "fake one")).incidents.len(), 0);
        assert_eq!(post(CliKind::Copilot, write("kubectl create token app\n", "fake one")).incidents.len(), 1);
        assert_eq!(post(CliKind::Copilot, read()).incidents.len(), 1);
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

    /// Seen on a real core: a screenshot whose base64 holds `BSA` and 30 letters came to the model with a marker in it.
    #[test]
    fn a_picture_stays_as_it_is_and_the_text_beside_it_is_read() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        let key = "BSAx7Kq2Vb9Lm4Tz8Rw3Yc6Nf1Hd5Pj0Gs";
        let mut png = engine.decode("iVBORw0KGgoAAAANSUhEUgAA").unwrap();
        png.extend(engine.decode(format!("////{key}//")).unwrap());
        let picture = engine.encode(&png);
        assert!(picture.contains(key) && !partnerit_secrets::redact(&picture).hits.is_empty(), "the rule matches in it: {picture}");
        let h = SecretHooks::default();
        for response in [
            json!([{"type": "text", "text": "ok"}, {"type": "image", "data": picture, "mimeType": "image/png"}]),
            json!([{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": picture}}]),
            json!({"type": "image", "file": {"base64": picture, "type": "image/png", "originalSize": 9}}),
            json!({"url": format!("data:image/png;base64,{picture}")}),
        ] {
            let p = json!({"tool_name": "mcp__partnerit__tmux_web_screenshot", "tool_response": response});
            let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
            assert!(o.decision.is_none() && o.incidents.is_empty(), "{:?}", o.decision);
        }
        let t = token();
        let p = json!({"tool_name": "x", "tool_response": [{"type": "text", "text": t}, {"type": "image", "data": picture, "mimeType": "image/png"}]});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
        let Some(Decision::Replace { output }) = &o.decision else { panic!("{:?}", o.decision) };
        assert!(!output[0]["text"].as_str().unwrap().contains(&t[4..]));
        assert_eq!(output[1]["data"], json!(picture));
        // Only a whole picture: a text that begins like one is read.
        for text in [format!("{picture} {key}"), format!("/9j/{key}"), key.to_string()] {
            assert!(!is_picture(&text), "{text}");
        }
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
        let o = h.prompt(&conv(), &Who::default(), CliKind::OpenCode, &format!("use {t} please"), false);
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
        let o = h.prompt(&conv(), &Who::default(), CliKind::Grok, &format!("use {t} please"), false);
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
        let o = SecretHooks::default().prompt(&conv(), &Who::default(), CliKind::Antigravity, &format!("use {t}"), false);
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
        let o = h.prompt(&conv(), &Who::default(), CliKind::Pi, &format!("use {t} please"), false);
        assert!(matches!(&o.decision, Some(Decision::Block { .. })));
        assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::UserPrompt, Reach::No));
    }

    #[test]
    fn prompts() {
        let h = SecretHooks::default();
        let t = token();
        let o = h.prompt(&conv(), &Who::default(), CliKind::Claude, &format!("use {t} please"), false);
        assert!(matches!(&o.decision, Some(Decision::Block { reason }) if reason.contains("text.secret.github.token") && !reason.contains(&t)));
        assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::UserPrompt, Reach::No));
        // Codex CLI blocks like Claude Code (design E6).
        let o = h.prompt(&conv(), &Who::default(), CliKind::Codex, &format!("use {t} please"), false);
        assert!(matches!(&o.decision, Some(Decision::Block { .. })), "{:?}", o.decision);
        assert_eq!((o.incidents[0].incident.route, o.incidents[0].incident.reached.model), (Route::UserPrompt, Reach::No));
        let o = h.prompt(&conv(), &Who::default(), CliKind::Copilot, &format!("use {t} please"), false);
        assert!(o.decision.is_none());
        assert_eq!(o.incidents[0].incident.reached.model, Reach::Yes);
        assert!(h.prompt(&conv(), &Who::default(), CliKind::Claude, "nothing here", false).incidents.is_empty());
    }

    /// Every CLI that blocks: allowed, sent again, passed; the rest of what a person allowed with it stays as it was.
    #[test]
    fn a_person_allows_the_values_of_a_blocked_prompt_in_its_conversation() {
        for cli in [CliKind::Claude, CliKind::Codex, CliKind::OpenCode, CliKind::Pi, CliKind::Grok, CliKind::Antigravity] {
            let h = SecretHooks::default();
            let (t, other) = (token(), token().replace("FaKe0", "FaKe9"));
            let ask = |c: &ConversationId, text: &str| h.prompt(c, &Who::default(), cli, text, false);
            let first = ask(&conv(), &format!("use {t} please"));
            let Some(Decision::Block { reason }) = &first.decision else { panic!("{first:?}") };
            assert!(reason.contains("allow it in the PartnerIT window") && reason.contains("send the prompt again") && reason.contains("never typed into the conversation") && !reason.contains(&t), "{reason}");
            let q = first.blocked.unwrap();
            assert_eq!((q.secrets.len(), q.again.len(), q.secrets[0].rule.as_str()), (1, 0, "text.secret.github.token"));
            // Again without an answer: a new question in the place of the first.
            let q2 = ask(&conv(), &format!("{t}")).blocked.unwrap();
            assert_eq!(q2.again, [q.secrets[0].incident.clone()]);

            let id = q2.secrets[0].incident.clone();
            assert_eq!(h.is_allowed(&conv(), &id), Some(false));
            assert!(h.allow(&conv(), &["inc-none".into()], AllowedBy::Question, "alice").is_none());
            let covered = h.allow(&conv(), &[id.clone()], AllowedBy::Question, "alice").unwrap();
            assert_eq!(covered, [q.secrets[0].incident.clone(), id.clone()], "the earlier question is settled too");
            let o = ask(&conv(), &format!("another text around {t}, twice: {t}"));
            let passed = o.passed.expect("it passed");
            assert!(o.decision.is_none() && o.incidents.is_empty() && o.blocked.is_none());
            assert_eq!((passed.rules.len(), passed.incidents.clone()), (1, vec![id.clone()]));
            assert_eq!(h.sent(&conv(), &passed).len(), 2, "both incidents are about the value that was sent");

            // Another value is asked about alone, and nothing passes meanwhile.
            let o = ask(&conv(), &format!("{t} and {other}"));
            assert!(matches!(o.decision, Some(Decision::Block { .. })) && o.passed.is_none() && o.incidents.len() == 1);
            assert!(o.blocked.unwrap().again.is_empty());
            // Another conversation knows nothing of it, nor does this one after its end.
            let elsewhere = ConversationId::native("conv-secret-hooks-2").unwrap();
            assert!(ask(&elsewhere, &t).decision.is_some());
            assert!(h.allow(&elsewhere, &[id.clone()], AllowedBy::Question, "alice").is_none());
            h.forget(&conv());
            assert!(h.allow(&conv(), &[id], AllowedBy::Question, "alice").is_none(), "an answer does not bring it back");
            assert!(ask(&conv(), &t).decision.is_some());
        }
    }

    #[test]
    fn an_allowed_value_is_still_hidden_in_results_and_recorded_in_commands() {
        let (h, t) = (SecretHooks::default(), token());
        let q = h.prompt(&conv(), &Who::default(), CliKind::Claude, &t, false).blocked.unwrap();
        h.allow(&conv(), &[q.secrets[0].incident.clone()], AllowedBy::Question, "alice").unwrap();
        let p = json!({"tool_name": "Read", "tool_input": {}, "tool_response": {"content": format!("T={t}")}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p), &p, false);
        assert!(matches!(&o.decision, Some(Decision::Replace { output }) if !output.to_string().contains(&t)) && o.incidents.len() == 1);
        assert!(matches!(h.own_result(&conv(), &Who::default(), CliKind::Claude, "x", "1", &t), OwnResult::Hidden(..)));
        let p = json!({"tool_name": "Bash", "tool_input": {"command": format!("curl -H 'Authorization: Bearer {t}' https://h.example.test/")}});
        assert!(h.command(&conv(), &Who::default(), CliKind::Claude, &tool_use(&p)).is_some());
        // Copilot CLI only detects, with an allowance or without.
        let o = h.prompt(&conv(), &Who::default(), CliKind::Copilot, &t, false);
        assert!(o.decision.is_none() && o.incidents.len() == 1 && o.blocked.is_none() && o.passed.is_none());
    }

    #[test]
    fn an_allowance_of_a_dismissed_incident_ends_with_the_decision() {
        let (h, t) = (SecretHooks::default(), token());
        let blocked = || h.prompt(&conv(), &Who::default(), CliKind::Claude, &t, false).blocked;
        let id = blocked().unwrap().secrets[0].incident.clone();
        let ids = [id.clone()];
        h.allow(&conv(), &ids, AllowedBy::Incident, "alice").unwrap();
        assert!(blocked().is_none());
        assert!(h.withdraw(&conv(), &id) && !h.withdraw(&conv(), &id));
        assert!(blocked().is_some());
        // Allowed by the question as well: that answer stays.
        h.allow(&conv(), &ids, AllowedBy::Question, "alice").unwrap();
        h.allow(&conv(), &ids, AllowedBy::Incident, "alice").unwrap();
        assert!(!h.withdraw(&conv(), &id) && blocked().is_none());
    }

    /// The incident key of a private key stands for its beginning; the allowance is for the whole text.
    #[test]
    fn allowing_the_beginning_of_a_key_does_not_allow_the_key() {
        let h = SecretHooks::default();
        let line = |i: usize| format!("{}{i:02}\n", "RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtF");
        let cut = format!("{}\n{}{}{}", ["-----BEGIN OPENSSH ", "PRIVATE KEY-----"].concat(), line(1), line(2), line(3));
        let blocked = |text: &str| h.prompt(&conv(), &Who::default(), CliKind::Claude, text, false).blocked;
        let q = blocked(&cut).unwrap();
        h.allow(&conv(), &[q.secrets[0].incident.clone()], AllowedBy::Question, "alice").unwrap();
        assert!(blocked(&cut).is_none());
        assert!(blocked(&format!("{cut}{}{}", line(4), line(5))).is_some());
    }

    /// Behind the hundredth secret one incident stands for the rest, and its answer is about all of them.
    #[test]
    fn a_prompt_with_very_many_values_is_allowed_as_a_whole() {
        let h = SecretHooks::default();
        let text = |n: usize| (0..n).map(|i| format!("password=Fk9Q-EXAMPLE-ST{i}\n")).collect::<String>();
        let blocked = |n: usize| h.prompt(&conv(), &Who::default(), CliKind::Claude, &text(n), false).blocked;
        let q = blocked(150).unwrap();
        assert_eq!((q.secrets.len(), q.secrets[100].more_secrets, q.secrets[0].more_secrets), (101, Some(50), None));
        h.allow(&conv(), &q.secrets.iter().map(|s| s.incident.clone()).collect::<Vec<_>>(), AllowedBy::Question, "alice").unwrap();
        assert!(blocked(150).is_none());
        assert_eq!(blocked(151).unwrap().secrets.len(), 1);
    }
}
