//! Secret leak control on the agents' own routes (plan, "Secret leak control"; work package 6.2): the hook events of
//! Claude Code, Copilot CLI, Codex CLI, OpenCode and Pi, with the detector of `partnerit-secrets`. OpenCode (job-oltp)
//! is handled like Claude Code: a credential-file read (`read`, `grep`, `shell`) is denied, every tool result with a hit
//! is replaced (its guard plugin replaces the whole result, so `reached.model` is `no` for every tool), and a prompt
//! with a secret is blocked.
//!
//! | Event | Claude Code | Copilot CLI | Codex CLI | Pi (through the launch's extension) |
//! |---|---|---|---|---|
//! | pre-tool | a file tool (`Read`, `Grep`, `NotebookRead`) or a shell command reading a credential file is denied | the same (`view`, `grep`, `rg`, shell) | the same (its shell, `Bash`; it has no file-reading tool of its own) | the same (`read`, shell) |
//! | post-tool | a hit replaces the output through `updatedToolOutput`, in the tool's own shape (every tool) | a hit replaces the output through `modifiedResult` for `view` and MCP tools (the shapes spike 0.4 verified); other tools: detected only | a hit replaces the output through a post-tool `block` whose reason the model reads instead (every tool; the bridge prints the redacted output as text, `bridge::hook::CODEX_REPLACED`) | a hit replaces the content array (every tool, error results included) |
//! | post-tool failure | detected only | detected only | (Codex has no such event) | not sent (the extension sends error results as post-tool) |
//! | prompt | blocked with a request to rephrase | detected only (the plan: Copilot's command hooks cannot change prompts by their documentation) | blocked, as Claude Code (design `agent-clis-codex.md` E6) | blocked (the extension answers `input` with `handled`) |
//!
//! `reached.model` says what the record can stand behind: `no` only where the replacement is a shape the spike
//! verified (Claude Code `Read` and MCP tools, Copilot CLI `view` and MCP tools, Codex CLI `Bash` and MCP tools, Pi
//! every tool: its `tool_result` handler replaces the content of any tool, and the Pi spike saw it for `bash` and an
//! MCP tool), `unknown` where the output was replaced in a shape not verified (Claude Code `Bash`, `Grep`, ...; Codex's
//! other tools such as `apply_patch`), `yes` where it was only detected.
//!
//! A post-tool event too large for the application to check (over `MAX_HOOK_EVENT`) is withheld by the bridge itself
//! and announced without its content; it becomes one incident with the rule [`UNCHECKED_TOO_LARGE`]
//! ([`SecretHooks::unchecked`]).
//!
//! Every hit becomes an incident through the host's [`IncidentSink`]; repeats of the same secret in one payload are
//! one incident with a count. The numbers of the markers are kept per conversation, so the same value keeps its
//! number across the conversation's tool results.
//!
//! Nothing of a payload is stored: the prompt and the tool output are read in memory only.

use crate::hooks::{tool_output, Decision, ToolUse};
use crate::launch::CliKind;
use partnerit_audit::{Reach, Reached};
use partnerit_identity::ConversationId;
use partnerit_secrets::{
    credential_file, credential_file_in_command, incident_id, CommandSecret, CredentialFile, HitGroups, Incident, Occurrence, Origin,
    RedactionContext, Route, Where, Who,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Mutex;

/// What a hook's secret check decided, with its incidents (recorded by the host).
#[derive(Debug, Default)]
pub struct Outcome {
    /// The decision, when the check makes one (`None`: the other policies decide).
    pub decision: Option<Decision>,
    pub incidents: Vec<Incident>,
    /// Rules of the hits, for the hook's audit record (never the text).
    pub rules: Vec<String>,
}

/// The route of a CLI's own tools.
pub fn route(cli: CliKind) -> Route {
    match cli {
        CliKind::Claude => Route::ClaudeCodeTool,
        CliKind::Copilot => Route::CopilotTool,
        CliKind::Codex => Route::CodexTool,
        // Stand-in: `Route` (partnerit-secrets) and the audit's route have no OpenCode value yet, and adding one changes
        // the audit record format, outside this work package (job-oltp oc-1). OpenCode's own tools behave like Claude
        // Code's on this route (reads refused before, every result replaced after), and the incident's origin names
        // the CLI (`opencode`).
        CliKind::OpenCode => Route::ClaudeCodeTool,
        CliKind::Pi => Route::PiTool,
    }
}

/// The file tools whose path is read (by name, all CLIs), and the input fields that carry the path. OpenCode's and
/// Pi's `read` (and OpenCode's `grep`) take the path in `path` (OpenCode 2.5.1, `packages/core/src/tool/plugin/read.ts`,
/// `grep.ts`).
const READ_TOOLS: &[&str] = &["Read", "Grep", "NotebookRead", "view", "grep", "rg", "read"];
const PATH_FIELDS: &[&str] = &["file_path", "path", "notebook_path"];

/// The tool's input object, from either CLI's payload (`tool_input`, `toolArgs` as an object or a JSON string).
fn tool_input(payload: &Value) -> Value {
    let input = payload.get("tool_input").or_else(|| payload.get("toolArgs")).cloned().unwrap_or(Value::Null);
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

/// The secret checks of the hook events, with one redaction context per conversation.
#[derive(Default)]
pub struct SecretHooks {
    contexts: Mutex<HashMap<String, RedactionContext>>,
}

impl SecretHooks {
    /// Forgets a conversation's numbering (its launch ended).
    pub fn forget(&self, conversation: &ConversationId) {
        self.contexts.lock().unwrap_or_else(|p| p.into_inner()).remove(conversation.as_str());
    }

    fn redact(&self, conversation: &ConversationId, text: &str) -> partnerit_secrets::Redaction {
        let mut map = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(conversation.as_str().to_string()).or_default().redact(text)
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
        let secret = CommandSecret { rule: c.rule.to_string(), kind: c.kind.to_string(), range: None };
        // Nothing was read: the secret reached nothing.
        let reached = Reached { model: Reach::No, host: Reach::No, disk: Reach::No };
        let i = Incident::from_command(&secret, None, occurrence(who, cli, "pre_tool", Some(field), reached));
        Outcome { decision: Some(Decision::Deny { reason: credential_denial(&c) }), incidents: vec![i], rules: vec![c.rule.to_string()] }
    }

    /// A shell command the local approval gate refused for a secret on its line (`partnerit_mcp::approvals`): the
    /// incident only (the gate made the decision).
    pub fn command_refused(&self, who: &Who, cli: CliKind, rule: &str) -> Incident {
        let secret = CommandSecret { rule: rule.to_string(), kind: "credential".into(), range: None };
        let reached = Reached { model: Reach::Yes, host: Reach::No, disk: Reach::No };
        Incident::from_command(&secret, None, occurrence(who, cli, "pre_tool", Some("command"), reached))
    }

    /// Post-tool (and post-tool failure): the output is scanned; on a hit it is replaced where the CLI allows it.
    pub fn post_tool(&self, conversation: &ConversationId, who: &Who, cli: CliKind, tool: &ToolUse, payload: &Value, failed: bool) -> Outcome {
        // A failed call's payload carries the error text (`error`) instead of an output.
        let Some(out) = tool_output(payload).or_else(|| payload.get("error")) else { return Outcome::default() };
        let mut groups = HitGroups::new();
        let mut red = out.clone();
        self.redact_value(conversation, "tool_output", &mut red, &mut groups);
        if groups.is_empty() {
            return Outcome::default();
        }
        let (replacement, model) = match (cli, failed) {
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
        };
        // The CLI may keep the original in its own session files: unknown for the disk.
        let reached = Reached { model, host: Reach::No, disk: Reach::Unknown };
        let event = if failed { "post_tool_failure" } else { "post_tool" };
        let (incidents, rules) = incidents(groups, who, cli, event, reached);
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
        let model = match (notice.withheld, notice.replacement.as_str()) {
            (false, _) => Reach::Yes,
            (true, "structure") if replacement_verified(cli, &notice.tool) => Reach::No,
            (true, _) => Reach::Unknown,
        };
        let reached = Reached { model, host: Reach::No, disk: Reach::Unknown };
        let secret = CommandSecret { rule: UNCHECKED_TOO_LARGE.to_string(), kind: UNCHECKED_KIND.to_string(), range: None };
        Incident::from_command(&secret, None, occurrence(who, cli, event, Some("tool_output"), reached))
    }

    /// Prompt: Claude Code's, Codex CLI's, OpenCode's and Pi's are blocked, Copilot CLI's is let through and recorded.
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
        for i in &mut o.incidents {
            i.route = Route::UserPrompt;
        }
        o
    }

    fn redact_value(&self, conversation: &ConversationId, field: &str, v: &mut Value, groups: &mut HitGroups<String>) {
        match v {
            Value::String(s) => {
                let r = self.redact(conversation, s);
                for h in r.hits {
                    groups.add(field.to_string(), h);
                }
                *s = r.text;
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.redact_value(conversation, field, x, groups)),
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    self.redact_value(conversation, k, x, groups);
                }
            }
            _ => {}
        }
    }
}

/// The rule of the incident of an output the application could not check because its hook event was too large
/// (job-5d5.6). Not a detection rule of `partnerit-secrets`: it names the reason, "unchecked: too large".
pub const UNCHECKED_TOO_LARGE: &str = "hook.unchecked.too-large";
/// The incident's secret type for [`UNCHECKED_TOO_LARGE`].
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
/// `<server>-<tool>` (its own tools have no dash); OpenCode `<server>_<tool>`.
fn mcp_tool(cli: CliKind, tool: &str) -> bool {
    match cli {
        // Codex CLI 0.177.4 names them like Claude Code (`mcp__partnerit__partnerit_ping`, design agent-clis-codex.md E11).
        CliKind::Claude | CliKind::Codex => tool.starts_with("mcp__"),
        CliKind::Copilot => tool.contains('-'),
        // OpenCode names them `<server>_<tool>` (`partnerit_partnerit_status`); its own tools with an underscore are
        // the ones below (OpenCode 2.5.1 tools page and `packages/core/src/tool/plugin/`).
        CliKind::OpenCode => tool.contains('_') && !opencode_builtin(tool),
        CliKind::Pi => tool.starts_with("mcp__"),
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

fn incidents(groups: HitGroups<String>, who: &Who, cli: CliKind, event: &str, reached: Reached) -> (Vec<Incident>, Vec<String>) {
    let mut out = Vec::new();
    let mut rules = Vec::new();
    for (field, hit, n) in groups.into_vec() {
        let mut i = Incident::from_hit(&hit, occurrence(who, cli, event, Some(&field), reached));
        i.occurrences = n;
        rules.push(i.rule.clone());
        out.push(i);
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
            assert_eq!(o.incidents[0].route, route(cli));
        }
        let p = json!({"tool_name": "Read", "tool_input": {"file_path": "/srv/app/notes.txt"}});
        assert!(h.pre_tool(&Who::default(), CliKind::Claude, &tool_use(&p), &p).decision.is_none());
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
        assert_eq!(o.incidents[0].occurrences, 2);
        assert_eq!(o.incidents[0].reached.model, Reach::No);
        assert!(!serde_json::to_string(&o.incidents).unwrap().contains(&t[4..]));
    }

    #[test]
    fn copilot_view_is_replaced_and_bash_only_detected() {
        let h = SecretHooks::default();
        let t = token();
        let p = json!({"toolName": "view", "toolResult": {"resultType": "success", "textResultForLlm": format!("x {t}")}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Copilot, &tool_use(&p), &p, false);
        assert!(matches!(&o.decision, Some(Decision::Replace { output }) if output["textResultForLlm"] == "x ghp_[REDACTED:github-token:1]"), "{:?}", o.decision);
        assert_eq!(o.incidents[0].reached.model, Reach::No);
        let p = json!({"toolName": "bash", "toolResult": {"resultType": "success", "textResultForLlm": format!("x {t}")}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Copilot, &tool_use(&p), &p, false);
        assert!(o.decision.is_none());
        assert_eq!(o.incidents[0].reached.model, Reach::Yes);
        assert_eq!(o.incidents[0].route, Route::CopilotTool);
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
            assert_eq!((o.incidents[0].route, o.incidents[0].reached.model), (Route::CodexTool, reach), "{tool}");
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
            assert_eq!(o.incidents[0].location.origin, Origin::Hook { cli: "opencode".into(), event: "pre_tool".into() });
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
        assert_eq!((o.incidents[0].reached.model, o.incidents[0].route), (Reach::No, route(CliKind::OpenCode)));
        assert!(mcp_tool(CliKind::OpenCode, "partnerit_partnerit_status") && !mcp_tool(CliKind::OpenCode, "generate_image"));
        assert!(!mcp_tool(CliKind::OpenCode, "shell"));

        // A shell result: `output` is the structured output; its strings are replaced, the exit code kept.
        let p = json!({"tool_name": "shell", "tool_use_id": "call_4", "tool_response": {
            "output": {"exitCode": 0, "wallTimeSeconds": 0.1, "output": format!("x {t}\n")}, "content": [{"type": "text", "text": format!("x {t}\n")}]}});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::OpenCode, &tool_use(&p), &p, false);
        let Some(Decision::Replace { output }) = &o.decision else { panic!("{:?}", o.decision) };
        assert_eq!(output["output"]["exitCode"], json!(0));
        assert_eq!(output["output"]["output"], json!("x ghp_[REDACTED:github-token:1]\n"));
        assert_eq!(o.incidents[0].reached.model, Reach::No);

        // A failed call is only detected.
        let p = json!({"tool_name": "shell", "error": format!("failed {t}")});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::OpenCode, &tool_use(&p), &p, true);
        assert!(o.decision.is_none() && o.incidents[0].reached.model == Reach::Yes);

        // A prompt with a secret is blocked.
        let o = h.prompt(&conv(), &Who::default(), CliKind::OpenCode, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { reason }) if !reason.contains(&t)));
        assert_eq!((o.incidents[0].route, o.incidents[0].reached.model), (Route::UserPrompt, Reach::No));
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
            assert_eq!(o.incidents[0].route, Route::PiTool);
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
            assert_eq!((o.incidents[0].route, o.incidents[0].reached.model), (Route::PiTool, Reach::No), "{tool}");
        }
        // Not a content array: the extension would ignore a replacement, so it is detected only.
        let p = json!({"tool_name": "bash", "tool_response": format!("x {t}")});
        let o = h.post_tool(&conv(), &Who::default(), CliKind::Pi, &tool_use(&p), &p, false);
        assert!(o.decision.is_none());
        assert_eq!(o.incidents[0].reached.model, Reach::Yes);
        let o = h.prompt(&conv(), &Who::default(), CliKind::Pi, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { .. })));
        assert_eq!((o.incidents[0].route, o.incidents[0].reached.model), (Route::UserPrompt, Reach::No));
    }

    #[test]
    fn prompts() {
        let h = SecretHooks::default();
        let t = token();
        let o = h.prompt(&conv(), &Who::default(), CliKind::Claude, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { reason }) if reason.contains("text.secret.github.token") && !reason.contains(&t)));
        assert_eq!((o.incidents[0].route, o.incidents[0].reached.model), (Route::UserPrompt, Reach::No));
        // Codex CLI blocks like Claude Code (design E6).
        let o = h.prompt(&conv(), &Who::default(), CliKind::Codex, &format!("use {t} please"));
        assert!(matches!(&o.decision, Some(Decision::Block { .. })), "{:?}", o.decision);
        assert_eq!((o.incidents[0].route, o.incidents[0].reached.model), (Route::UserPrompt, Reach::No));
        let o = h.prompt(&conv(), &Who::default(), CliKind::Copilot, &format!("use {t} please"));
        assert!(o.decision.is_none());
        assert_eq!(o.incidents[0].reached.model, Reach::Yes);
        assert!(h.prompt(&conv(), &Who::default(), CliKind::Claude, "nothing here").incidents.is_empty());
    }
}
