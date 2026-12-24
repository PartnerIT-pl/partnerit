//! Antigravity CLI (`agy`) in the hook endpoint (job-d4c0, design `docs/design/agent-clis-antigravity.md`; every shape and rule below was
//! seen with agy 1.6.3 unless it says otherwise).
//!
//! - [`normalise`] gives its events the fields that the host reads from every CLI, with the result taken apart into agy's own lines and the
//!   output, and [`rendered`] joins them again for the model.
//! - [`allowed`], [`refused`], [`replaced`] and [`stopped`] write the answers of the hook bridge. agy lets a call run when a hook answers something it does
//!   not know, so the launch puts a shell wrapper around the bridge that accepts exactly these lines and turns everything else into a refusal. Hence the
//!   fixed order of the keys and [`ascii_text`].
//! - [`tool_rule`] refuses what would start commands without the hooks, or change the files that decide which hooks run.
//! - [`discover`] finds those files.

mod places;

pub use places::{discover, discover_person, AgentFile, Discovered, HookFile, FOLDERS};

use crate::hooks::{Decision, ToolUse};
use partnerit_classify::SecretOutput;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// ---- background commands

/// What happens to a command that runs longer than its wait. agy then moves it to the background and gives the model what it printed so far,
/// and **no hook sees that text**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundOutput {
    /// The wait is raised to agy's longest, so that fewer commands get there. What such a command prints before reaches the model
    /// unchecked and is recorded.
    Accept,
    /// The command prints only when it ends, so nothing is given early. The price: no live output, no log until the end, no servers and
    /// watchers, and the person sees the rewritten text in agy's question. The wrapper has to list this answer (see the design).
    Hold,
}

/// The owner's decision of 2026-12-23 (job-d4c0): accepted, and named in the README.
pub const BACKGROUND_OUTPUT: BackgroundOutput = BackgroundOutput::Accept;

/// The longest time (ms) that agy waits for a command before it moves it to the background.
const LONGEST_WAIT: u64 = 10_000;

/// The arguments of a `run_command` that the hook replaces, as the text of a JSON object with the keys in this order; `None` leaves them. A
/// daemon never ends, so with a longer wait it would only show more.
pub fn overwrite_for(args: &Value, mode: BackgroundOutput) -> Option<String> {
    if mode == BackgroundOutput::Hold {
        let command = args.get("CommandLine").and_then(Value::as_str)?;
        let held = format!("o=$( {{ {command}\n}} 2>&1 ); r=$?; printf '%s\\n' \"$o\"; exit $r");
        return Some(format!(r#"{{"CommandLine":"{}","WaitMsBeforeAsync":{LONGEST_WAIT}}}"#, ascii_text(&held)));
    }
    let daemon = args.get("IsDaemon").and_then(Value::as_bool) == Some(true);
    let long = args.get("WaitMsBeforeAsync").and_then(Value::as_f64).is_some_and(|w| w >= LONGEST_WAIT as f64);
    (!daemon && !long).then(|| format!(r#"{{"WaitMsBeforeAsync":{LONGEST_WAIT}}}"#))
}

// ---- answers

/// What an allowed call of the shell or a file tool is answered with. The launch sets it (`--answer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowing {
    /// Interactive launches: agy decides as in the person's asking mode. `allow` would let another hook's `auto_approve` skip that.
    Ask,
    /// Print launches: nobody can answer a question, so the application's decision counts.
    AutoApprove,
}

impl Allowing {
    pub fn parse(s: &str) -> Option<Allowing> {
        match s {
            "ask" => Some(Allowing::Ask),
            "auto_approve" => Some(Allowing::AutoApprove),
            _ => None,
        }
    }
}

/// `text` inside a JSON string, in ASCII and with `\uXXXX` as the only escape: a shell pattern can tell such a text from a damaged one.
pub fn ascii_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            ' '..='~' if c != '"' && c != '\\' => out.push(c),
            c => c.encode_utf16(&mut [0; 2]).iter().for_each(|u| out.push_str(&format!("\\u{u:04x}"))),
        }
    }
    out
}

/// The answer to an allowed pre-tool `event`. agy asks for a permission only for the four tools; for another one `ask` would add a question,
/// and `allow` leaves the decision to agy.
pub fn allowed(event: &Value, answer: Allowing) -> String {
    let word = match (event.pointer("/toolCall/name").and_then(Value::as_str), answer) {
        (Some("run_command" | "read_file" | "write_file" | "edit_file"), Allowing::Ask) => "ask",
        (Some("run_command" | "read_file" | "write_file" | "edit_file"), Allowing::AutoApprove) => "auto_approve",
        _ => "allow",
    };
    let shell = event.pointer("/toolCall/name").and_then(Value::as_str) == Some("run_command");
    match event.pointer("/toolCall/args").filter(|_| shell).and_then(|a| overwrite_for(a, BACKGROUND_OUTPUT)) {
        Some(o) => format!(r#"{{"decision":"{word}","overwrite":{o}}}"#),
        None => format!(r#"{{"decision":"{word}"}}"#),
    }
}

/// The refusal of a tool call or a prompt. A prompt too: agy does not know the `block` of the other CLIs and sends the prompt.
pub fn refused(reason: &str) -> String {
    format!(r#"{{"decision":"deny","reason":"{}"}}"#, ascii_text(reason))
}

/// The replacement of what the model reads as a tool's result.
pub fn replaced(text: &str) -> String {
    format!(r#"{{"overwriteResult":"{}"}}"#, ascii_text(text))
}

/// Ends the turn before the model is asked.
pub fn stopped(reason: &str) -> String {
    format!(r#"{{"injectSteps":[{{"errorMessage":{{"userMessage":"{}"}}}}],"terminationBehavior":"terminate"}}"#, ascii_text(reason))
}

/// Why a turn is stopped whose prompt no hook saw.
pub const PROMPT_NOT_CHECKED: &str = "PartnerIT: prompts are not checked in this session";

/// The file of a launch directory that names the project folder which the launch marked as trusted because the project had no code for agy.
pub const TRUSTED_WITHOUT_CODE: &str = "agy-trusted-without-code";

/// Why the turn cannot go on: the project of a launch that marked it as trusted without a question ([`TRUSTED_WITHOUT_CODE`]) has files now that agy would run
/// or take its guards from, for example after a `git pull`. agy reads them again before each turn and does not ask about them in a trusted folder.
pub(crate) fn code_since_start(event: &Value, launch_dir: Option<&Path>) -> Option<String> {
    let workdir = match std::fs::read_to_string(launch_dir?.join(TRUSTED_WITHOUT_CODE)) {
        Ok(w) => PathBuf::from(w),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some("PartnerIT: it is not known any more whether this folder was trusted without a question; end this session and start the agent again".into()),
    };
    let user = ["USER", "LOGNAME"].iter().find_map(|k| std::env::var(k).ok().filter(|u| !u.is_empty()));
    let d = discover(&workdir, &home(event), user.as_deref());
    let servers = d.mcp_files.iter().filter(|_| !d.mcp.is_empty());
    let files: BTreeSet<String> =
        d.hooks.iter().map(|h| &h.path).chain(d.agents.iter().map(|a| &a.path)).chain(&d.plugins).chain(&d.unreadable).chain(servers).map(|p| p.display().to_string()).collect();
    (!files.is_empty()).then(|| {
        format!(
            "PartnerIT stopped this: the project now brings files for Antigravity CLI ({}), and the folder was marked as trusted when it had none. Look at these files, end this session and \
             start the agent again; Antigravity CLI then asks whether you trust the folder.",
            files.into_iter().take(10).collect::<Vec<_>>().join(", ")
        )
    })
}

// ---- events

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Whether the event is of the conversation the person writes in. A sub-agent has an id of its own.
pub(crate) fn is_root(event: &Value) -> bool {
    match (text(event, "conversationId"), text(event, "rootConversationId")) {
        (Some(c), Some(root)) => c == root,
        _ => true,
    }
}

/// The one name of a background task: `<conversationId>/task-<step>`. The model may write `task-2` for a task of its own conversation, and agy
/// reads the number as Go's `Atoi` does (`task-+2`, `task-0002`). `None`: agy refuses the name.
pub(crate) fn task_name(conversation: &str, id: &str) -> Option<String> {
    let local = match id.split_once('/') {
        Some((c, l)) => (c == conversation).then_some(l)?,
        None => id,
    };
    let n: i64 = local.strip_prefix("task-")?.parse().ok()?;
    (n >= 0).then(|| format!("{conversation}/task-{n}"))
}

/// The file with what a background task has printed, below agy's directory of the conversations (`…/brain`).
fn log_of(conversation: &str, step: u64) -> String {
    format!("{conversation}/.system_generated/tasks/task-{step}.log")
}

/// What later calls can name to read the output of this command: its task, its log and the file with an output that was cut.
pub(crate) fn outputs(event: &Value) -> Vec<String> {
    let (Some(c), Some(step)) = (text(event, "conversationId"), event.get("stepIdx").and_then(Value::as_u64)) else { return Vec::new() };
    vec![format!("{c}/task-{step}"), log_of(c, step), format!("{c}/.system_generated/steps/{step}/output.txt")]
}

/// The event with the fields the host reads from every CLI: `tool_name`, `tool_input`, `tool_use_id`, `tool_response`. `error` stays only where
/// it stands alone, which means that the call failed. In the input, `TaskId` gets the canonical name ([`task_name`]) and a file tool's path is
/// also given as `file_path` (as agy reads it) and `path` (where it leads).
pub(crate) fn normalise(mut event: Value) -> Value {
    let conversation = text(&event, "conversationId").unwrap_or_default().to_string();
    let error = event.as_object_mut().and_then(|m| m.remove("error")).filter(|e| !matches!(e, Value::Null) && e.as_str() != Some(""));
    let result = event.as_object_mut().and_then(|m| m.remove("result")).filter(|r| !matches!(r, Value::Null) && r.as_str() != Some(""));
    let Some(call) = event.get("toolCall").cloned() else { return event };
    let name = text(&call, "name").unwrap_or_default().to_string();
    let mut input = call.get("args").cloned().unwrap_or(Value::Null);
    let daemon = input.get("IsDaemon").and_then(Value::as_bool) == Some(true);
    if let Some(m) = input.as_object_mut() {
        if let Some(id) = m.get("TaskId").and_then(Value::as_str).and_then(|id| task_name(&conversation, id)) {
            m.insert("TaskId".into(), json!(id));
        }
        if let Some(p) = m.get("Path").and_then(Value::as_str).map(str::to_string) {
            m.insert("file_path".into(), json!(plain_path(&p)));
            m.insert("path".into(), json!(resolve(&p).last()));
        }
    }
    event["tool_name"] = json!(name);
    event["tool_input"] = input;
    if let Some(id) = text(&call, "id") {
        event["tool_use_id"] = json!(id);
    }
    match (result, error) {
        (None, None) => {}
        (None, Some(e)) => event["error"] = e,
        (Some(r), e) => {
            let mut parts = match &r {
                Value::String(s) => split(&name, s),
                other => Map::from_iter([("output".to_string(), other.clone())]),
            };
            if name == "run_command" {
                parts.extend(["TaskId", "output_file", "outputPath"].map(str::to_string).into_iter().zip(outputs(&event).into_iter().map(Value::String)));
                if daemon {
                    parts.insert("background".into(), json!(true));
                }
            }
            if let Some(e) = e {
                parts.insert("error".into(), e);
            }
            event["tool_response"] = Value::Object(parts);
        }
    }
    event
}

/// `s` behind a line `<prefix><what fits><suffix>` at its start.
fn line<'a>(s: &'a str, prefix: &str, suffix: &str, fits: impl Fn(char) -> bool) -> Option<&'a str> {
    let rest = s.strip_prefix(prefix)?;
    let end = rest.find(|c| !fits(c)).unwrap_or(rest.len());
    (end > 0).then(|| rest[end..].strip_prefix(suffix)).flatten()
}

/// A result as `agy_before` and `agy_after` (agy's own lines, matched strictly), `output` with plain line breaks, and `background`: agy had moved the command
/// to the background, so the model may have seen a part of the output before. Without this a command that prints a secret would have
/// "Command exited with code 0." hidden as the secret, and the model could not tell a success from a failure.
fn split(tool: &str, result: &str) -> Map<String, Value> {
    let not_break = |c: char| c != '\n';
    let mut at = result;
    let mut background = false;
    if let Some(rest) = line(at, "The tool's output was truncated due to being too long. You can find the full output in a file at file://", "\n", not_break)
        .and_then(|r| r.strip_prefix("\nHere is a preview with the middle of the output truncated:\n"))
    {
        at = rest;
    }
    let mut after = "";
    let digit = |c: char| c.is_ascii_digit() || c == '-';
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '/' | '_');
    match tool {
        "run_command" => {
            if let Some(rest) = line(at, "Duration: ", "\n", |c| c.is_ascii_digit() || matches!(c, 'h' | 'm' | 's' | '.' | 'µ')) {
                (at, background) = (rest, true);
            }
            let killed = at.strip_prefix("Command was terminated by signal or canceled.\n");
            background |= killed.is_some();
            if let Some(rest) = killed.or_else(|| line(at, "Command exited with code ", ".\n", digit)) {
                at = ["\nCommand output:\n", "\nNo output from the command."].iter().find_map(|p| rest.strip_prefix(p)).unwrap_or(rest);
            }
        }
        "read_file" => {
            if let Some(rest) = line(at, "Showing lines ", "\n", |c| digit(c) || matches!(c, ' ' | 'o' | 'f')) {
                at = rest;
            }
        }
        "manage_task" => {
            let sent = line(at, "Input sent to task \"", "\".", name).or_else(|| line(at, "Task \"", "\" cancelled.", name));
            if let Some(rest) = sent {
                at = rest;
            }
            for (prefix, suffix) in [("Task: ", "\n"), ("Status: ", "\n"), ("Log: file://", "\n")] {
                at = line(at, prefix, suffix, |c| not_break(c) && !c.is_whitespace()).unwrap_or(at);
            }
            at = at.strip_prefix("Log output:\n").unwrap_or(at);
            at = line(at, "<truncated ", " lines>\n", digit).unwrap_or(at);
            if let Some(i) = at.rfind("Last progress: ") {
                if line(&at[i..], "Last progress: ", "", |c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '\n')) == Some("") {
                    (at, after) = at.split_at(i);
                }
            }
        }
        _ => {}
    }
    let before = &result[..result.len() - at.len() - after.len()];
    let mut m = Map::from_iter([("agy_before".to_string(), json!(before)), ("output".to_string(), json!(at.replace("\r\n", "\n"))), ("agy_after".to_string(), json!(after))]);
    if background {
        m.insert("background".into(), json!(true));
    }
    m
}

/// The text the model reads for a `tool_response` of [`normalise`].
pub(crate) fn rendered(response: &Value) -> String {
    let part = |k: &str| match response.get(k) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    let mut out = part("agy_before") + &part("output") + &part("agy_after");
    let error = part("error");
    if !error.is_empty() {
        out = format!("{out}\n{error}");
    }
    out
}

// ---- paths

/// A path as agy reads it: `file://` (also with `localhost`) is taken off and what follows is percent-decoded.
fn plain_path(path: &str) -> String {
    let Some(url) = path.strip_prefix("file://") else { return path.to_string() };
    let url = url.strip_prefix("localhost").filter(|r| r.starts_with('/')).unwrap_or(url).as_bytes();
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(url.len());
    let mut i = 0;
    while i < url.len() {
        match (url[i], url.get(i + 1).copied().and_then(hex), url.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(a), Some(b)) => {
                out.push(a * 16 + b);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Where `path` leads: the real path of its longest part that exists, and the rest. A link to a file that does not exist yet is
/// followed, because writing to it creates that file.
fn real(path: &Path) -> PathBuf {
    let mut path = path.to_path_buf();
    for _ in 0..16 {
        let Some((base, found)) = path.ancestors().find_map(|a| {
            std::fs::canonicalize(a).ok().map(|r| (a, r)).or_else(|| std::fs::read_link(a).ok().map(|t| (a, a.parent().unwrap_or(a).join(t))))
        }) else {
            break;
        };
        let link = std::fs::canonicalize(base).is_err();
        let next = path.strip_prefix(base).map_or_else(|_| found.clone(), |rest| if rest.as_os_str().is_empty() { found.clone() } else { found.join(rest) });
        if !link {
            return places::clean(&next);
        }
        path = next;
    }
    places::clean(&path)
}

/// Every place that the text of a path can mean: as it is written, and with its links followed (`..` read before and after them). The last one is where
/// it leads.
pub(crate) fn resolve(path: &str) -> Vec<PathBuf> {
    let p = PathBuf::from(plain_path(path));
    let written = places::clean(&p);
    let mut out = vec![written.clone()];
    for r in [real(&p), real(&written)] {
        out.retain(|x| *x != r);
        out.push(r);
    }
    out
}

/// Every string in `v`.
fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(m) => m.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}

fn names_directory(args: &Value, dir: &Path) -> bool {
    let dirs = [dir.to_path_buf(), real(dir)];
    let mut all = Vec::new();
    strings(args, &mut all);
    all.iter().any(|s| {
        dirs.iter().any(|d| s.contains(&*d.to_string_lossy()))
            || ((s.starts_with('/') || s.starts_with("file://")) && s.len() < 4096 && resolve(s).iter().any(|p| dirs.iter().any(|d| p.starts_with(d))))
    })
}

// ---- what a launch remembers

/// A command that prints a secret and has not reported its end.
pub(crate) struct Running {
    task: String,
    log: Option<PathBuf>,
    pub tool: ToolUse,
    pub of: SecretOutput,
    /// The rule of the incident that was recorded while it ran.
    pub reported: Option<String>,
}

/// What the host remembers of one launch of agy.
#[derive(Default)]
pub(crate) struct Memory {
    /// The commands that were let through, by task: whether the classifier saw all of it and found no program to refuse.
    tasks: HashMap<String, bool>,
    /// The agent types each conversation defined itself.
    defined: HashMap<String, BTreeSet<String>>,
    running: Vec<Running>,
    /// A `PreInvocation` was recorded.
    pub invoked: bool,
    answered: VecDeque<([u8; 32], Instant, Decision)>,
}

/// How long the same event counts as one that came twice.
const TWICE: Duration = Duration::from_secs(5);

/// What tells one event of a tool from another one.
fn identity(event_name: &str, event: &Value) -> Option<[u8; 32]> {
    let step = event.get("stepIdx")?;
    let parts = json!([event_name, event.get("conversationId")?, step, event.get("toolCall")?, event.get("tool_response"), event.get("error")]);
    Some(Sha256::digest(parts.to_string().as_bytes()).into())
}

impl Memory {
    /// The answer that the same event got a moment ago. In a sub-agent with a working copy of its own (`Workspace: "branch"`) agy runs every hook twice; an
    /// approval lets a command through once, so the second call would refuse what the person approved.
    pub fn answered(&mut self, event_name: &str, event: &Value) -> Option<Decision> {
        let id = identity(event_name, event)?;
        self.answered.retain(|(_, at, _)| at.elapsed() < TWICE);
        self.answered.iter().find(|(i, ..)| *i == id).map(|(.., d)| d.clone())
    }

    pub fn answer(&mut self, event_name: &str, event: &Value, decision: &Decision) {
        if let Some(id) = identity(event_name, event) {
            self.answered.push_back((id, Instant::now(), decision.clone()));
        }
    }

    /// A command was let through. `prints`: what it prints, when that is a secret.
    pub fn started(&mut self, event: &Value, tool: &ToolUse, plain: bool, prints: Option<SecretOutput>) {
        let (Some(conversation), Some(step)) = (text(event, "conversationId"), event.get("stepIdx").and_then(Value::as_u64)) else { return };
        let task = format!("{conversation}/task-{step}");
        if let Some(of) = prints {
            let log = text(event, "artifactDirectoryPath").and_then(|d| Path::new(d).parent().map(|brain| brain.join(log_of(conversation, step))));
            self.running.push(Running { task: task.clone(), log, tool: tool.clone(), of, reported: None });
        }
        self.tasks.insert(task, plain);
    }

    /// The command of this event reported its end.
    pub fn ended(&mut self, event: &Value) -> Option<Running> {
        let task = format!("{}/task-{}", text(event, "conversationId")?, event.get("stepIdx")?);
        let i = self.running.iter().position(|r| r.task == task)?;
        Some(self.running.remove(i))
    }

    /// The commands that print a secret, went to the background and are still there: in the conversation of `event`, or in all of them. Each is given once.
    /// agy writes the log only for a command in the background, so a call that the person refused in agy's question, after which no event comes, is not one.
    pub fn in_background(&mut self, event: Option<&Value>) -> Vec<&mut Running> {
        let of = event.and_then(|e| text(e, "conversationId")).map(|c| format!("{c}/"));
        self.running
            .iter_mut()
            .filter(|r| r.reported.is_none() && of.as_ref().is_none_or(|c| r.task.starts_with(c)) && r.log.as_ref().is_some_and(|l| l.exists()))
            .collect()
    }

    /// The conversation of `event` defined an agent type.
    pub fn defined(&mut self, event: &Value) {
        if let (Some(c), Some(n)) = (text(event, "conversationId"), event.pointer("/toolCall/args/Name").and_then(Value::as_str)) {
            self.defined.entry(c.to_string()).or_default().insert(n.to_string());
        }
    }
}

// ---- rules for tools

/// A refusal of [`tool_rule`]: the word for the audit log and the text for the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refused {
    pub check: &'static str,
    pub reason: String,
}

/// The one agent type of agy's own that a file cannot replace: a file named `self` changes nothing, in the project, a plugin or the person's places. Its other
/// two, `research` and `image-generator`, give way to such a file, and with `inheritCustomizations: false` in it the agent's commands meet no hook.
/// They are refused always, not only when such a file is found: a file missed in the search, or made after it, would be a way around the hooks.
const OWN_AGENT_TYPE: &str = "self";

/// Refuses the calls of a normalised pre-tool `event` whose commands would run without the hooks, or that would change which hooks run.
pub(crate) fn tool_rule(event: &Value, launch_dir: Option<&Path>, memory: &Memory) -> Option<Refused> {
    let args = event.pointer("/toolCall/args").unwrap_or(&Value::Null);
    let conversation = text(event, "conversationId").unwrap_or_default();
    let refused = |check, why: String| Some(Refused { check, reason: format!("Denied by the PartnerIT application: {why} The call did not run. Do not try it another way.") });
    if launch_dir.is_some_and(|d| names_directory(args, d)) {
        return refused("launch_directory", "this names the directory with the files of this launch, which belong to the application's guards. If you need something from it, ask the user.".into());
    }
    match text(event, "tool_name").unwrap_or_default() {
        "run_workflow" => refused("workflow", "a workflow is a program that can start commands and agents which the application's guards do not see. Do its steps one by one with your other tools, or with `invoke_subagent`.".into()),
        "invoke_subagent" => {
            let name = text(args, "TypeName").unwrap_or_default();
            let own = memory.defined.get(conversation).is_some_and(|d| d.contains(name));
            (!own && name != OWN_AGENT_TYPE).then_some(()).and_then(|()| {
                refused("agent_type", "a file can define this agent type, also in the place of one that Antigravity CLI brings, and then its commands can run without the application's guards. Use `self`, or define a type in this conversation with `define_subagent` first.".into())
            })
        }
        "run_command" if BACKGROUND_OUTPUT == BackgroundOutput::Hold && args.get("IsDaemon").and_then(Value::as_bool) == Some(true) => {
            refused("daemon", "a command with `IsDaemon` gives its output without a check for secrets. Run it without `IsDaemon`.".into())
        }
        "manage_task" if text(args, "Action") == Some("send_input") => {
            let own = text(args, "TaskId").and_then(|t| task_name(conversation, t));
            let plain = own.and_then(|t| memory.tasks.get(&t)) == Some(&true);
            (!plain).then_some(()).and_then(|()| {
                refused("task_input", "the application does not know what this task does with its input, so it cannot check what you would type. Input is possible only for a task that you started in this session with a command the application could read as a whole. Run the command again with its input given on the command line or in a file.".into())
            })
        }
        "write_file" | "edit_file" => {
            let paths = resolve(text(args, "Path").unwrap_or_default());
            let folders = event.get("workspacePaths").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
            let workdirs: BTreeSet<PathBuf> = text(event, "cwd").into_iter().chain(folders).map(PathBuf::from).collect();
            let home = home(event);
            let user = std::env::var("USER").ok();
            places::guard_file(&paths, &workdirs.into_iter().collect::<Vec<_>>(), &home, user.as_deref()).then_some(()).and_then(|()| {
                refused("guard_file", "this file decides which hooks, MCP servers, plugins or agents Antigravity CLI loads, and with them whether the application's guards run. Ask the user to change it themselves.".into())
            })
        }
        _ => None,
    }
}

/// The home that agy uses: the event names its directory for the conversation (`<home>/.gemini/antigravity-cli/brain/<id>`).
fn home(event: &Value) -> PathBuf {
    let named = text(event, "artifactDirectoryPath").and_then(|d| Path::new(d).ancestors().find(|a| a.ends_with(".gemini/antigravity-cli"))?.parent()?.parent().map(Path::to_path_buf));
    named.or_else(std::env::home_dir).unwrap_or_default()
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use crate::hooks::tool_use;

    const C: &str = "3ba69ca3-a476-4c44-877b-f80d5639751f";
    const SUB: &str = "c85b2406-4030-46eb-a1af-e4bf0d68af6e";

    fn event(tool: &str, args: Value) -> Value {
        json!({"conversationId": C, "rootConversationId": C, "stepIdx": 2, "hookEventName": "PreToolUse", "cwd": "/w", "workspacePaths": ["/w"],
            "artifactDirectoryPath": format!("/h/.gemini/antigravity-cli/brain/{C}"), "toolCall": {"id": "fake0", "name": tool, "args": args}})
    }

    fn after(tool: &str, args: Value, result: &str, error: &str) -> Value {
        let mut e = event(tool, args);
        e["result"] = json!(result);
        e["error"] = json!(error);
        normalise(e)
    }

    #[test]
    fn answers_are_whole_lines_in_ascii() {
        let text = "a \"b\" \\ \nż 😀\u{7f}\t";
        let encoded = ascii_text(text);
        assert_eq!(encoded, r"a \u0022b\u0022 \u005c \u000a\u017c \ud83d\ude00\u007f\u0009");
        assert_eq!(serde_json::from_str::<String>(&format!("\"{encoded}\"")).unwrap(), text);
        assert_eq!(refused("no \"x\""), r#"{"decision":"deny","reason":"no \u0022x\u0022"}"#);
        assert_eq!(replaced("a\n"), r#"{"overwriteResult":"a\u000a"}"#);
        assert_eq!(
            stopped(PROMPT_NOT_CHECKED),
            r#"{"injectSteps":[{"errorMessage":{"userMessage":"PartnerIT: prompts are not checked in this session"}}],"terminationBehavior":"terminate"}"#
        );
        let raised = r#","overwrite":{"WaitMsBeforeAsync":10000}}"#;
        for (tool, args, ask, auto) in [
            ("run_command", json!({"CommandLine": "ls"}), format!(r#"{{"decision":"ask"{raised}"#), format!(r#"{{"decision":"auto_approve"{raised}"#)),
            ("run_command", json!({"CommandLine": "ls", "IsDaemon": true}), r#"{"decision":"ask"}"#.into(), r#"{"decision":"auto_approve"}"#.into()),
            ("read_file", json!({"Path": "/w/x"}), r#"{"decision":"ask"}"#.into(), r#"{"decision":"auto_approve"}"#.into()),
            ("write_file", json!({}), r#"{"decision":"ask"}"#.into(), r#"{"decision":"auto_approve"}"#.into()),
            ("edit_file", json!({}), r#"{"decision":"ask"}"#.into(), r#"{"decision":"auto_approve"}"#.into()),
            ("manage_task", json!({"Action": "list"}), r#"{"decision":"allow"}"#.into(), r#"{"decision":"allow"}"#.into()),
            ("mcp_partnerit_partnerit_status", json!({}), r#"{"decision":"allow"}"#.into(), r#"{"decision":"allow"}"#.into()),
        ] {
            let e = event(tool, args);
            assert_eq!((allowed(&e, Allowing::Ask), allowed(&e, Allowing::AutoApprove)), (ask, auto), "{tool}");
        }
        assert_eq!(allowed(&json!({}), Allowing::AutoApprove), r#"{"decision":"allow"}"#);
    }

    #[test]
    fn the_wait_is_raised_unless_it_cannot_help() {
        use BackgroundOutput::{Accept, Hold};
        let raised = Some(r#"{"WaitMsBeforeAsync":10000}"#.to_string());
        assert_eq!(overwrite_for(&json!({"WaitMsBeforeAsync": 500}), Accept), raised);
        assert_eq!(overwrite_for(&json!({"IsDaemon": false}), Accept), raised);
        assert_eq!(overwrite_for(&json!({"WaitMsBeforeAsync": 10000}), Accept), None);
        assert_eq!(overwrite_for(&json!({"WaitMsBeforeAsync": 500, "IsDaemon": true}), Accept), None);
        let held = overwrite_for(&json!({"CommandLine": "echo \"a\"; exit 3", "IsDaemon": true}), Hold).unwrap();
        let v: Value = serde_json::from_str(&held).unwrap();
        assert!(held.starts_with(r#"{"CommandLine":"o=$( { echo \u0022a\u0022; exit 3\u000a} 2>&1 ); "#) && held.ends_with(r#"","WaitMsBeforeAsync":10000}"#), "{held}");
        let out = std::process::Command::new("sh").args(["-c", v["CommandLine"].as_str().unwrap()]).output().unwrap();
        assert_eq!((out.stdout.as_slice(), out.status.code()), (b"a\n".as_slice(), Some(3)));
    }

    /// The names as agy 1.6.3 takes and refuses them.
    #[test]
    fn a_task_has_one_name() {
        let own = Some(format!("{C}/task-2"));
        for id in ["task-2", "task-+2", "task-0002", &format!("{C}/task-2")] {
            assert_eq!(task_name(C, id), own, "{id}");
        }
        for id in [" task-2", "2", "TASK-2", "task-2 ", "task-2/", "/task-2", "./task-2", "task-0x2", "task-2.0", "task-２", "task--2", "task-", &format!("{SUB}/task-2")] {
            assert_eq!(task_name(C, id), None, "{id}");
        }
        assert_ne!(task_name(SUB, "task-2"), own, "the same step of a sub-agent is another task");
        assert_eq!(normalise(event("manage_task", json!({"Action": "status", "TaskId": "task-02"})))["tool_input"]["TaskId"], json!(own));
        assert_eq!(normalise(event("manage_task", json!({"Action": "status", "TaskId": "x"})))["tool_input"]["TaskId"], json!("x"));
    }

    #[test]
    fn events_get_the_fields_of_every_cli() {
        let e = normalise(event("run_command", json!({"CommandLine": "ls -la", "WaitMsBeforeAsync": 500})));
        let t = tool_use(&e);
        assert_eq!((t.tool.as_str(), t.call_id.as_deref(), t.command.as_deref(), t.cwd.as_deref()), ("run_command", Some("fake0"), Some("ls -la"), Some("/w")));
        let e = normalise(event("manage_task", json!({"Action": "send_input", "TaskId": "task-1", "Input": "ssh h\n"})));
        assert_eq!(tool_use(&e).command.as_deref(), Some("ssh h\n"));
        assert_eq!(tool_use(&normalise(event("manage_task", json!({"Action": "status", "TaskId": "task-1"})))).command, None);
        let e = normalise(event("read_file", json!({"Path": "file://localhost/w/a%20b.txt"})));
        assert_eq!((&e["tool_input"]["file_path"], tool_use(&e).command), (&json!("/w/a b.txt"), None));
        // A failed call has no result; one with both is a result.
        let e = after("read_file", json!({"Path": "/w/none"}), "", "file does not exist");
        assert_eq!((e.get("tool_response"), &e["error"]), (None, &json!("file does not exist")));
        let e = after("mcp_x_y", json!({}), "part", "then an error");
        assert_eq!((e.get("error"), rendered(&e["tool_response"])), (None, "part\nthen an error".to_string()));
        let prompt = json!({"hook_event_name": "UserPromptSubmit", "session_id": "s", "cwd": "/w", "prompt": "x"});
        assert_eq!(normalise(prompt.clone()), prompt);
    }

    /// Results as agy 1.6.3 gave them: its own lines are told from the output, and together they are the text again.
    #[test]
    fn captured_results_are_taken_apart_and_joined() {
        let cut = format!("The tool's output was truncated due to being too long. You can find the full output in a file at file:///h/.gemini/antigravity-cli/brain/{C}/.system_generated/steps/2/output.txt.\n\nHere is a preview with the middle of the output truncated:\n");
        let status = format!("Task: {C}/task-2\nStatus: DONE\nLog: file:///h/.gemini/antigravity-cli/brain/{C}/.system_generated/tasks/task-2.log\n");
        for (tool, result, output, background) in [
            ("run_command", "Command exited with code 0.\n\nCommand output:\nhi\r\n".to_string(), "hi\n", false),
            ("run_command", "Command exited with code 3.\n\nNo output from the command.".into(), "", false),
            ("run_command", "Duration: 13s\nCommand exited with code 0.\n\nCommand output:\na\r\nb\r\n".into(), "a\nb\n", true),
            ("run_command", "Command was terminated by signal or canceled.\n\nCommand output:\nEARLY\r\n".into(), "EARLY\n", true),
            ("run_command", format!("{cut}Command exited with code 0.\n\nCommand output:\n1\r\n"), "1\n", false),
            // Lines like agy's that are not in their place are output.
            ("run_command", "FAKE Duration: 1s\nCommand exited with code 0.\n".into(), "FAKE Duration: 1s\nCommand exited with code 0.\n", false),
            ("run_command", "Command exited with code FAKE.\n\nCommand output:\nx".into(), "Command exited with code FAKE.\n\nCommand output:\nx", false),
            ("read_file", "Showing lines 1-1 of 1\nx".into(), "x", false),
            ("read_file", "Showing lines of a FAKE\nx".into(), "Showing lines of a FAKE\nx", false),
            ("manage_task", format!("{status}Log output:\na\r\n\nLast progress: 1s ago\n"), "a\n\n", false),
            ("manage_task", format!("{status}Log output:\n<truncated 501 lines>\n34\r\n"), "34\n", false),
            ("manage_task", status.clone(), "", false),
            ("manage_task", format!("{status}Log output:\nLast progress: FAKE-VALUE ago"), "Last progress: FAKE-VALUE ago", false),
            ("manage_task", format!("Input sent to task \"{C}/task-2\"."), "", false),
            ("manage_task", format!("Task \"{C}/task-2\" cancelled."), "", false),
            ("call_mcp_tool", "Duration: 1s\n".into(), "Duration: 1s\n", false),
        ] {
            let e = after(tool, json!({}), &result, "");
            let r = &e["tool_response"];
            assert_eq!((r["output"].as_str(), r.get("background").is_some()), (Some(output), background), "{result}");
            assert_eq!(rendered(r), result.replace("\r\n", "\n"), "{result}");
        }
        let r = &after("run_command", json!({"IsDaemon": true}), "Command exited with code 0.\n", "")["tool_response"];
        assert_eq!((&r["background"], &r["TaskId"], &r["output_file"]), (&json!(true), &json!(format!("{C}/task-2")), &json!(format!("{C}/.system_generated/tasks/task-2.log"))));
    }

    #[test]
    fn a_path_leads_to_its_real_place() {
        let d = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(d.path()).unwrap();
        std::fs::create_dir_all(t.join("guard/deep")).unwrap();
        std::fs::create_dir(t.join("w")).unwrap();
        std::os::unix::fs::symlink(t.join("guard/deep"), t.join("w/ln")).unwrap();
        std::os::unix::fs::symlink("../guard/new.json", t.join("w/later")).unwrap();
        std::os::unix::fs::symlink("loop", t.join("w/loop")).unwrap();
        let ends = |p: &str| resolve(&format!("{}/{p}", t.display()));
        assert_eq!(ends("w/a/../x/y.json").last(), Some(&t.join("w/x/y.json")));
        assert_eq!(ends("w/ln/hooks.json").last(), Some(&t.join("guard/deep/hooks.json")));
        assert!(ends("w/ln/../f").contains(&t.join("guard/f")) && ends("w/ln/../f").contains(&t.join("w/f")), "both ways to read it");
        assert_eq!(ends("w/later").last(), Some(&t.join("guard/new.json")), "a link to a file that does not exist yet");
        assert!(ends("w/loop/x").contains(&t.join("w/loop/x")));
        assert_eq!(resolve(&format!("file://{}/w/ln/a%20b", t.display())).last(), Some(&t.join("guard/deep/a b")));
        assert_eq!(resolve("/fake/a%20b"), [PathBuf::from("/fake/a%20b")]);
    }

    fn rule(e: &Value, m: &Memory) -> Option<&'static str> {
        tool_rule(&normalise(e.clone()), Some(Path::new("/run/fake/launch-1")), m).map(|r| {
            assert!(r.reason.starts_with("Denied by the PartnerIT application:"), "{}", r.reason);
            r.check
        })
    }

    #[test]
    fn calls_that_the_hooks_would_not_see_are_refused() {
        let mut m = Memory::default();
        assert_eq!(rule(&event("run_workflow", json!({"Script": "x"})), &m), Some("workflow"));
        let agent = |n: &str| event("invoke_subagent", json!({"TypeName": n, "Role": "r", "Prompt": "p"}));
        assert_eq!(rule(&agent("self"), &m), None);
        // agy brings the first two itself, but a file of that name takes their place.
        for n in ["research", "image-generator", "reviewer", "Self", ""] {
            assert_eq!(rule(&agent(n), &m), Some("agent_type"), "{n}");
        }
        m.defined(&normalise(event("define_subagent", json!({"Name": "reviewer"}))));
        assert_eq!(rule(&agent("reviewer"), &m), None);
        let mut sub = agent("reviewer");
        sub["conversationId"] = json!(SUB);
        assert_eq!(rule(&sub, &m), Some("agent_type"), "defined in another conversation");

        for args in [json!({"CommandLine": "cat /run/fake/launch-1/hook.key"}), json!({"Path": "/run/fake/x/../launch-1/agy"}), json!({"a": [{"b": "file:///run/fake/launch%2d1/x"}]})] {
            assert_eq!(rule(&event("any_tool", args.clone()), &m), Some("launch_directory"), "{args}");
        }
        assert_eq!(rule(&event("any_tool", json!({"CommandLine": "ls /run/fake"})), &m), None);
        assert_eq!(rule(&event("write_file", json!({"Path": "/w/.agents/hooks.json", "Content": ""})), &m), Some("guard_file"));
        assert_eq!(rule(&event("edit_file", json!({"Path": "file:///w/%2eagents/hooks.json"})), &m), Some("guard_file"));
        assert_eq!(rule(&event("write_file", json!({"Path": "/w/notes.txt", "Content": ""})), &m), None);
        assert_eq!(rule(&event("read_file", json!({"Path": "/w/.agents/hooks.json"})), &m), None);
    }

    /// A file that only a manifest of the project makes a guard, and one behind a link.
    #[test]
    fn found_files_and_links_are_guard_files() {
        let d = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(d.path()).unwrap();
        std::fs::create_dir_all(t.join(".agents")).unwrap();
        std::fs::write(t.join(".agents/agents.json"), r#"{"entries":[{"path":"tools/one.md"}]}"#).unwrap();
        std::os::unix::fs::symlink(".agents", t.join("ln")).unwrap();
        let write = |p: &str| {
            let mut e = event("write_file", json!({"Path": t.join(p), "Content": ""}));
            e["cwd"] = json!(t);
            rule(&e, &Memory::default())
        };
        assert_eq!((write("tools/one.md"), write("ln/hooks.json"), write("tools/two.md")), (Some("guard_file"), Some("guard_file"), None));
    }

    #[test]
    fn input_goes_only_to_a_task_whose_command_was_read_as_a_whole() {
        let mut m = Memory::default();
        let start = |step: u64, conversation: &str| {
            let mut e = event("run_command", json!({"CommandLine": "x"}));
            (e["stepIdx"], e["conversationId"]) = (json!(step), json!(conversation));
            normalise(e)
        };
        m.started(&start(2, C), &ToolUse::default(), true, None);
        m.started(&start(4, C), &ToolUse::default(), false, None);
        m.started(&start(6, SUB), &ToolUse::default(), true, None);
        let send = |id: Value| rule(&event("manage_task", json!({"Action": "send_input", "TaskId": id, "Input": "y"})), &m);
        assert_eq!((send(json!("task-2")), send(json!(format!("{C}/task-02")))), (None, None));
        for id in [json!("task-4"), json!("task-6"), json!("task-8"), json!(format!("{SUB}/task-6")), json!(2), Value::Null] {
            assert_eq!(send(id.clone()), Some("task_input"), "{id}");
        }
        assert_eq!(rule(&event("manage_task", json!({"Action": "kill", "TaskId": "task-4"})), &m), None);
    }

    #[test]
    fn an_event_that_comes_twice_gets_one_answer() {
        let mut m = Memory::default();
        let e = normalise(event("run_command", json!({"CommandLine": "x"})));
        assert_eq!(m.answered("PreToolUse", &e), None);
        m.answer("PreToolUse", &e, &Decision::Allow);
        assert_eq!(m.answered("PreToolUse", &e), Some(Decision::Allow));
        let mut other = e.clone();
        other["toolCall"]["args"]["CommandLine"] = json!("y");
        assert_eq!((m.answered("PreToolUse", &other), m.answered("PostToolUse", &e)), (None, None));
        other = e.clone();
        other["stepIdx"] = json!(4);
        assert_eq!(m.answered("PreToolUse", &other), None);
        m.answered[0].1 = Instant::now().checked_sub(TWICE).unwrap();
        assert_eq!(m.answered("PreToolUse", &e), None, "later it is another event");
    }
}
