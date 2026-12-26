//! `partnerit-core hook-bridge`: the command the agent CLIs' hooks run.
//!
//! It was the separate helper program `partnerit-hook-bridge`; it is now a subcommand of the one program (design
//! `credential-handoff.md`, section 5). [`run`] is what `main()` calls for it, before any other start-up of the
//! program: its watchdog is the first thing that runs after the arguments are read, so the hook deadline holds.
//!
//! Usage: `partnerit-core hook-bridge --cli claude|copilot|codex|opencode|pi|grok|antigravity --event <EventName> --socket <path> --key-file <path> [--answer ask|auto_approve] [--deadline-ms N]`
//! and `partnerit-core hook-bridge --version`, which prints `partnerit-hook-bridge <version> protocol <n>`: the hook protocol
//! the bridge speaks ([`HOOK_PROTOCOL`], the one constant of this crate), which the application checks before it
//! launches an agent (a program replaced on disk while the core runs can speak another).
//!
//! It reads the hook event from stdin, forwards it to the application with the launch's hook key, and prints the
//! application's decision in the format of the calling CLI. The CLI kind and the event name come from the command
//! line, because Copilot payloads do not name their event.
//!
//! Failing closed happens here. Copilot CLI lets a call run when a hook times out (spike 0.4), and Claude Code
//! fails open unless `onFailure` is `block`. So a watchdog started before anything else prints a deny for pre-tool
//! events and a block for prompt events once `--deadline-ms` (default 15000, well under the 30 s hook timeout the
//! launch configures) has passed, and the same answer is printed when the application is unreachable, refuses, or
//! answers anything that does not parse strictly. Other events cannot be refused; what they print is said below.
//!
//! Codex CLI (work package C1, design `agent-clis-codex.md`) copies Claude Code's hook protocol: the pre-tool deny and
//! the prompt block are Claude Code's forms (E11, E6). A failing Codex hook fails open, so the launch wraps the
//! pre-tool and prompt hook commands so that a bridge that cannot run at all exits 2 (`partnerit-agents`); every
//! answer the bridge itself gives is printed here.
//!
//! An allowed pre-tool event can carry a note for the model (`reason` of an `allow`; since 2026-12-17, a command with a secret on its line):
//! printed as `additionalContext` for Claude Code, Codex CLI and Grok Build, dropped for the others, which have no channel for it.
//!
//! Post-tool events (work package 6.2): when the application answers `replace` with an `output`, the bridge prints
//! it as the CLI's replacement of the tool output: Claude Code `{"hookSpecificOutput":{"hookEventName":"PostToolUse",
//! "updatedToolOutput":<output>}}`, Copilot CLI `{"modifiedResult":<output>}` (the forms spike 0.4 verified). Codex
//! CLI cannot rewrite an output; its post-tool `{"decision":"block","reason":<text>}` replaces what the model sees
//! (E14), so the bridge prints that, with [`CODEX_REPLACED`] as the first line and the output flattened to text after
//! it ([`codex_text`]). A post-tool event cannot be refused, but its output can be withheld: when the application does not answer, answers something unreadable
//! or not in time, the bridge prints a replacement that says that the output was not checked ([`unchecked`]), as for an oversized event below. The person sees why in the
//! CLI's record of the hook (stderr), and an application that is only late records its incident itself. A post-tool failure event passes unchanged then: except for OpenCode
//! no CLI takes a replacement for the error text of a failed call.
//!
//! Oversized post-tool events (job-5d5.6). An event over [`MAX_EVENT`] is not forwarded, so the application cannot
//! check the output for secrets; a refusal after the tool ran would withhold nothing. Instead the bridge withholds the
//! output itself: it prints a replacement in the tool's own structure (the output as read, every string except the
//! structural ones replaced by a notice that says why and how to get the output in smaller parts; see [`withhold`])
//! and sends the application a small notice without any of the output (tool name, call id, sizes, whether it was
//! withheld), from which the application records an incident. The replacement is printed on every path from then on,
//! also when the application is unreachable or the deadline passes. Up to [`HARD_CAP`] the event is read whole and
//! parsed, so the replacement keeps the tool's structure (Claude Code drops a replacement in a wrong structure
//! silently); beyond it the rest is only counted and the replacement is a best-effort form. A post-tool failure
//! event cannot be replaced, except OpenCode's (`{"message":…}`): it is only announced. Oversized pre-tool and prompt events are refused, as before.
//!
//! OpenCode (hook protocol 4): its guard plugin runs this bridge for each event and reads one line of JSON:
//! `{"decision":"deny","reason":…}` for a refused tool call, `{"decision":"block","reason":…}` for a blocked prompt,
//! `{"decision":"replace","output":…}` for a replaced tool result, and `{"decision":"allow"}` for an allowed tool call
//! or prompt, because the plugin treats a missing line as a refusal. Other events print nothing. The watchdog and
//! the fail-closed paths print the same refusal forms.
//! Pi (job-oltp.1) has no hook configuration of its own: the extension the launch generates
//! (`crates/agents/templates/pi-extension.ts`) runs this bridge with Claude Code's event names and field names and
//! reads a format made for it: a pre-tool refusal `{"decision":"deny","reason":R}`, a prompt block
//! `{"decision":"block","reason":R}`, a replacement `{"decision":"replace","output":<content array>}`, and no output
//! for an allow. The extension treats anything else, a non-zero exit and its own deadline as a refusal on the gate
//! events, so the fail-closed rules above hold for Pi too.
//!
//! Grok Build (job-zbln, hook protocol 5) reads Claude Code's forms: the pre-tool deny, the prompt block, `additionalContext`
//! and `updatedToolOutput`. The replaced output is always a string, which it gives the model for every tool; an object in
//! another shape than its own it ignores silently. A hook that fails lets the call run, unless the hook has
//! `failClosed = true`, which the launch sets for the pre-tool and prompt events (`partnerit-agents`).
//!
//! Antigravity CLI (job-d4c0, hook protocol 6) lets a call run when a hook answers something it does not know, or nothing at all. The launch therefore
//! puts a shell wrapper around this bridge that accepts only exact lines, and the bridge writes them as [`crate::antigravity`] fixes them: an
//! allowed tool call is answered with the word of `--answer`, with the raised wait of a shell command; a refusal is `deny` for prompts too; a checked result is `{}`; and
//! before a request to the model (`PreInvocation`) the turn can be stopped. That event fails closed as well.
//!
//! Only JSON built here is printed; no byte of the application's answer is passed through, and the event content
//! is never written to stderr or to a log.

use serde::Deserialize;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The release version stamped through `PARTNERIT_VERSION` (scripts/release.sh), else this crate's version.
const VERSION: &str = match option_env!("PARTNERIT_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// How long the bridge waits for the application unless `--deadline-ms` says otherwise; the launches configure this value
/// (`partnerit_agents::HOOK_DEADLINE_MS`). It was 5 s, which a loaded disk exceeded (job-ir23): the application now answers without waiting for the
/// disk, except for the records of an approval. Below every limit after which a CLI goes on without the hook: 30 s in the
/// launches, and 20 s in the wrapper of Antigravity CLI's prompt hook. An application that does not run is noticed at once, not after this time.
pub const DEFAULT_DEADLINE_MS: u64 = 15_000;
/// Largest event forwarded: the largest the application accepts ([`crate::MAX_HOOK_EVENT`]).
///
/// Not raised in job-5d5.6: every event seen in the spike and the end-to-end runs was far below it, a cap is needed
/// whatever its value (so the withholding path exists either way), and the application's work and memory per event
/// grow with it. The answer limit [`MAX_ANSWER`] is derived from it.
const MAX_EVENT: usize = crate::MAX_HOOK_EVENT;
/// Largest oversized post-tool event read whole and parsed to build the replacement in the tool's structure. Beyond
/// it the rest of the event is counted and dropped, and the replacement is a best-effort form.
const HARD_CAP: usize = 32 * 1024 * 1024;
/// Largest replacement printed in the tool's own structure. A withheld output is a notice in a small frame; one that
/// is still larger after [`withhold`] is a large structure of its own (a map with thousands of keys, say), whose keys
/// would be output too, so it becomes the best-effort form instead.
const MAX_REPLACEMENT: u64 = 16 * 1024;
use crate::antigravity::{self, Allowing};
use crate::HOOK_PROTOCOL;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cli {
    Claude,
    Copilot,
    /// Codex CLI (work package C1): Claude Code's forms for refusals, its own for a replaced output.
    Codex,
    /// OpenCode's guard plugin (hook protocol 4). It sends Claude-shaped payloads under Claude Code's event names and
    /// reads one line of JSON with a `decision`; a pre-tool or prompt event without a line is a refusal to it, so an
    /// allowed one gets an explicit `{"decision":"allow"}` ([`allowance`]).
    OpenCode,
    /// Pi, through the launch's generated extension.
    Pi,
    /// Grok Build (hook protocol 5): Claude Code's forms, a replaced output as text.
    Grok,
    /// Antigravity CLI (hook protocol 6): answers of its own ([`crate::antigravity`]).
    Antigravity,
}

/// The first line of a Codex post-tool replacement (English, for the model). Codex shows a blocked post-tool answer to
/// the model as a tool error, and in the spike (design `agent-clis-codex.md` E14) the model ran the tool again; the
/// line says the tool ran.
pub const CODEX_REPLACED: &str =
    "PartnerIT replaced this tool output with the text below. The tool ran; this is its output, not an error; do not run it again.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    PreTool,
    Prompt,
    /// A successful tool call (`PostToolUse`, `postToolUse`): its output may be replaced.
    PostTool,
    /// A failed tool call (`PostToolUseFailure`, `postToolUseFailure`): announced when oversized, never replaced.
    PostToolFailure,
    /// Before a request to the model (`PreInvocation`, Antigravity CLI): the turn can be stopped.
    PreInvocation,
    Other,
}

fn kind_of(event: &str) -> Kind {
    match event {
        "PreToolUse" | "preToolUse" => Kind::PreTool,
        "UserPromptSubmit" | "userPromptSubmitted" => Kind::Prompt,
        "PostToolUse" | "postToolUse" => Kind::PostTool,
        "PostToolUseFailure" | "postToolUseFailure" => Kind::PostToolFailure,
        "PreInvocation" => Kind::PreInvocation,
        _ => Kind::Other,
    }
}

/// Longest answer line: a replaced output is about as large as the event it came from.
const MAX_ANSWER: usize = 2 * MAX_EVENT + 64 * 1024;

struct Args {
    cli: Cli,
    event: String,
    socket: PathBuf,
    key_file: PathBuf,
    deadline: Duration,
    /// How Antigravity CLI is told that a call is allowed (`None` for the other CLIs).
    answer: Option<Allowing>,
}

const USAGE: &str =
    "usage: partnerit-core hook-bridge --cli claude|copilot|codex|opencode|pi|grok|antigravity --event <EventName> --socket <path> --key-file <path> [--answer ask|auto_approve] [--deadline-ms N] (--answer with antigravity only, and always)";

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let (mut cli, mut event, mut socket, mut key_file, mut deadline, mut answer) = (None, None, None, None, DEFAULT_DEADLINE_MS, None);
    let args = args.into_iter().map(OsString::into_string).collect::<Result<Vec<String>, _>>().map_err(|_| USAGE.to_string())?;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--cli" => {
                cli = match it.next().as_deref() {
                    Some("claude") => Some(Cli::Claude),
                    Some("copilot") => Some(Cli::Copilot),
                    Some("codex") => Some(Cli::Codex),
                    Some("opencode") => Some(Cli::OpenCode),
                    Some("pi") => Some(Cli::Pi),
                    Some("grok") => Some(Cli::Grok),
                    Some("antigravity") => Some(Cli::Antigravity),
                    _ => return Err(USAGE.into()),
                }
            }
            "--event" => event = it.next(),
            "--socket" => socket = it.next().map(PathBuf::from),
            "--key-file" => key_file = it.next().map(PathBuf::from),
            "--deadline-ms" => deadline = it.next().and_then(|v| v.parse().ok()).ok_or(USAGE)?,
            "--answer" => answer = Some(it.next().and_then(|v| Allowing::parse(&v)).ok_or(USAGE)?),
            "--version" => {
                // The first two words are what this printed before job-5d5.6; the protocol is appended.
                println!("partnerit-hook-bridge {} protocol {HOOK_PROTOCOL}", VERSION);
                std::process::exit(0);
            }
            _ => return Err(USAGE.into()),
        }
    }
    if (cli == Some(Cli::Antigravity)) != answer.is_some() {
        return Err(USAGE.into());
    }
    Ok(Args {
        answer,
        cli: cli.ok_or(USAGE)?,
        event: event.ok_or(USAGE)?,
        socket: socket.ok_or(USAGE)?,
        key_file: key_file.ok_or(USAGE)?,
        deadline: Duration::from_millis(deadline),
    })
}

/// The refusal in the format of the CLI, or `None` for events that cannot be refused.
fn refusal(cli: Cli, kind: Kind, reason: &str) -> Option<String> {
    let v = match (kind, cli) {
        // Codex CLI 0.177.4 reads Claude Code's deny form unchanged (design agent-clis-codex.md E11).
        (Kind::PreTool, Cli::Claude | Cli::Codex | Cli::Grok) => json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}}),
        (Kind::PreTool, Cli::Copilot) => json!({"permissionDecision": "deny", "permissionDecisionReason": reason}),
        (Kind::PreTool, Cli::OpenCode) => json!({"decision": "deny", "reason": reason}),
        (Kind::PreTool, Cli::Pi) => json!({"decision": "deny", "reason": reason}),
        // A `block` it would not know, and send the prompt.
        (Kind::PreTool | Kind::Prompt, Cli::Antigravity) => return Some(antigravity::refused(reason)),
        (Kind::PreInvocation, Cli::Antigravity) => return Some(antigravity::stopped(reason)),
        (Kind::Prompt, _) => json!({"decision": "block", "reason": reason}),
        (Kind::PostTool | Kind::PostToolFailure | Kind::PreInvocation | Kind::Other, _) => return None,
    };
    Some(v.to_string())
}

/// What an allowed event prints: nothing for Claude Code, Copilot CLI, Codex CLI, Pi and Grok Build (silence is consent to them), an explicit
/// `{"decision":"allow"}` for OpenCode's pre-tool and prompt events, because its plugin refuses on silence (fail
/// closed inside the plugin, design `agent-clis-opencode.md`, "The guard plugin"). Antigravity CLI's wrapper refuses on silence too; its answer
/// to a tool call depends on the call ([`antigravity::allowed`]) and is made in [`run`].
fn allowance(cli: Cli, kind: Kind) -> Option<String> {
    match (cli, kind) {
        (Cli::Antigravity, Kind::Prompt) => Some(r#"{"decision":"allow"}"#.to_string()),
        (Cli::Antigravity, Kind::PostTool) => Some("{}".to_string()),
        (Cli::OpenCode, Kind::PreTool | Kind::Prompt) => Some(json!({"decision": "allow"}).to_string()),
        _ => None,
    }
}

/// An allowed tool call with a note for the model. Claude Code, Codex CLI and Grok Build read `additionalContext` beside no decision of
/// the hook, so their own permission rules still apply (a `permissionDecision` of `allow` would skip them). The other CLIs have
/// no such field; Antigravity CLI's answer is made in [`run`].
fn noted(cli: Cli, kind: Kind, note: &str) -> Option<String> {
    match (cli, kind) {
        (Cli::Claude | Cli::Codex | Cli::Grok, Kind::PreTool) => Some(json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": note}}).to_string()),
        _ => allowance(cli, kind),
    }
}

/// Prints at most once per process, then exits. The watchdog and the main path race for it.
static DONE: Mutex<bool> = Mutex::new(false);
/// Once an oversized post-tool output is being withheld: the replacement, printed by every later path (the
/// watchdog, an unreachable application, any answer).
static WITHHELD: Mutex<Option<String>> = Mutex::new(None);

fn withheld() -> Option<String> {
    WITHHELD.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

fn finish(output: Option<String>, diagnostic: Option<&str>) -> ! {
    let mut done = DONE.lock().unwrap_or_else(|p| p.into_inner());
    if !*done {
        *done = true;
        if let Some(d) = diagnostic {
            eprintln!("PartnerIT hook bridge: {d}");
        }
        if let Some(o) = output {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{o}");
            let _ = out.flush();
        }
        std::process::exit(0);
    }
    // The other path is printing and exiting; wait for it.
    drop(done);
    loop {
        std::thread::park();
    }
}

fn fail_closed(cli: Cli, kind: Kind, why: &str) -> ! {
    let reason = format!(
        "Denied by the PartnerIT hook bridge: {why}, so the application's guards cannot check this \
         (fail-closed). Ask the user to start or restore the PartnerIT application; do not try to work around it."
    );
    // Any other event passes, which has to be said to Antigravity CLI's wrapper.
    finish(withheld().or_else(|| refusal(cli, kind, &reason)).or_else(|| unchecked(cli, kind, why)).or_else(|| allowance(cli, kind)), Some(why))
}

/// The event, for [`unchecked`]: the watchdog has no other way to it.
static EVENT: OnceLock<Vec<u8>> = OnceLock::new();

/// The replacement of a tool result that the application did not check, for the reason `why`; `None` for an event without one.
fn unchecked(cli: Cli, kind: Kind, why: &str) -> Option<String> {
    if !replaceable(cli, kind) {
        return None;
    }
    let text = format!(
        "[Output withheld by the PartnerIT application: this tool call's result was not checked for secrets ({why}), so it was not given to you. The call itself ran: do not \
         repeat one that changes something. Ask the user to look whether the PartnerIT application is running; a very large result can be read in smaller parts.]"
    );
    if kind == Kind::PostToolFailure {
        return Some(replacement(cli, json!({"message": text})));
    }
    let payload = EVENT.get().map(Vec::as_slice).unwrap_or_default();
    let event: Option<Value> = serde_json::from_slice(payload).ok();
    let tool = names_in(payload).0;
    Some(replacement(cli, withheld_output(cli, event.as_ref().map_or(tool, tool_of).as_str(), event.as_ref().and_then(output_of), &text).0))
}

/// The name of the tool in an event that could be read.
fn tool_of(event: &Value) -> String {
    ["tool_name", "toolName"].iter().find_map(|k| event.get(*k).and_then(Value::as_str)).map(|s| s.chars().take(200).collect()).unwrap_or_default()
}

fn output_of(event: &Value) -> Option<&Value> {
    ["tool_response", "toolResult", "result", "error"].iter().find_map(|k| event.get(*k))
}

/// The withheld form of the output of a successful call: in the tool's own structure where it could be read and is known to hold no data, else the best effort.
/// The second value says whether it is the tool's own.
fn withheld_output(cli: Cli, tool: &str, output: Option<&Value>, text: &str) -> (Value, bool) {
    let kept = output
        // Copilot's, OpenCode's and Pi's withheld forms print no key of the output (fixed frames); Claude Code's
        // keeps the output's keys, so only a tool's own schema may pass.
        .filter(|o| matches!(cli, Cli::Copilot | Cli::OpenCode | Cli::Pi) || structure_is_schema(tool, o))
        .map(|o| withhold(cli, o, text))
        .filter(|w| json_len(w) <= MAX_REPLACEMENT);
    // Codex's replacement is the same text block whatever could be read of the event: the form E14 verified, so it
    // is reported as kept ("structure") and the application's reach follows the tool alone.
    // Grok Build's and Antigravity CLI's are a text for every tool as well.
    let structure = kept.is_some() || matches!(cli, Cli::Codex | Cli::Grok | Cli::Antigravity);
    (kept.unwrap_or_else(|| best_effort(cli, tool, text)), structure)
}

/// The application's answer. Anything else is treated as garbage.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    v: u32,
    decision: String,
    #[serde(default)]
    reason: Option<String>,
    /// The replacement output (`decision` `replace` only).
    #[serde(default)]
    output: Option<serde_json::Value>,
}

/// The replacement of a tool output in the format of the CLI.
fn replacement(cli: Cli, output: serde_json::Value) -> String {
    match cli {
        Cli::Antigravity => return antigravity::replaced(&output.as_str().map_or_else(|| output.to_string(), str::to_string)),
        Cli::Claude => json!({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": output}}),
        Cli::Copilot => json!({"modifiedResult": output}),
        Cli::Codex => json!({"decision": "block", "reason": format!("{CODEX_REPLACED}\n{}", codex_text(&output))}),
        // The plugin sets the tool result (`{output, content, metadata}`) to `output` in `execute.after`.
        Cli::OpenCode => json!({"decision": "replace", "output": output}),
        Cli::Pi => json!({"decision": "replace", "output": output}),
        Cli::Grok => {
            let text = output.as_str().map_or_else(|| output.to_string(), str::to_string);
            json!({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": text}})
        }
    }
    .to_string()
}

/// A Codex tool output as the text the model reads in a post-tool block: a string as it is (Codex's `Bash`), the
/// text blocks of an MCP result (`{"content":[{"type":"text","text":…}]}`, or the list alone) joined by line breaks,
/// any other value as compact JSON. An image block becomes a short note: a block answer carries text only.
fn codex_text(output: &Value) -> String {
    let blocks = match output {
        Value::String(s) => return s.clone(),
        Value::Array(a) => Some(a),
        Value::Object(m) => m.get("content").and_then(Value::as_array),
        _ => None,
    };
    let Some(blocks) = blocks.filter(|b| b.iter().all(Value::is_object)) else { return output.to_string() };
    blocks
        .iter()
        .map(|b| match (b.get("type").and_then(Value::as_str), b.get("text").and_then(Value::as_str)) {
            (_, Some(t)) => t.to_string(),
            (Some("image"), None) => "[an image was left out]".to_string(),
            _ => b.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn cli_name(cli: Cli) -> &'static str {
    match cli {
        Cli::Claude => "claude",
        Cli::Copilot => "copilot",
        Cli::Codex => "codex",
        Cli::OpenCode => "opencode",
        Cli::Pi => "pi",
        Cli::Grok => "grok",
        Cli::Antigravity => "antigravity",
    }
}

/// The application's socket, with both directions bounded by `limit`.
#[cfg(unix)]
fn connect(socket: &Path, limit: Duration) -> std::io::Result<UnixStream> {
    let stream = UnixStream::connect(socket)?;
    let _ = stream.set_read_timeout(Some(limit));
    let _ = stream.set_write_timeout(Some(limit));
    Ok(stream)
}

/// Windows: the application's named pipe, whose server must run as this user, with both directions bounded by
/// `limit`.
#[cfg(windows)]
fn connect(socket: &Path, limit: Duration) -> std::io::Result<partnerit_pipe::PipeFile> {
    let name = socket.to_str().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the pipe name is not text"))?;
    let pipe = partnerit_pipe::PipeFile::open(name)?;
    pipe.set_read_timeout(Some(limit));
    pipe.set_write_timeout(Some(limit));
    Ok(pipe)
}

/// Sends one hook message to the application and reads its answer. `oversized`: `payload` is the bridge's notice
/// about an event too large to forward, not the event.
fn exchange(args: &Args, started: Instant, payload: &[u8], oversized: bool) -> Result<Answer, &'static str> {
    let key = match std::fs::read_to_string(&args.key_file) {
        Ok(k) if !k.trim().is_empty() && k.trim().bytes().all(|b| b.is_ascii_hexdigit()) => k.trim().to_string(),
        _ => return Err("the launch key is missing"),
    };
    let remaining = args.deadline.saturating_sub(started.elapsed()).max(Duration::from_millis(1));
    let mut stream = connect(&args.socket, remaining).map_err(|_| "the application is not reachable")?;
    let mut preamble = json!({"v": 1, "role": "hook", "key": key, "cli": cli_name(args.cli), "event": args.event, "len": payload.len()});
    if matches!(args.cli, Cli::Antigravity | Cli::Grok) {
        // The key file is in it. Without a readable path the application refuses the event of Antigravity CLI; for Grok Build it only finds the note of the
        // launch there ([`crate::project_trust`]).
        let dir = std::path::absolute(&args.key_file).ok().and_then(|k| k.parent()?.to_str().map(str::to_string));
        preamble["launch_dir"] = json!(dir);
    }
    if oversized {
        preamble["oversized"] = json!(true);
    }
    let preamble = preamble.to_string();
    drop(key);
    let sent = stream
        .write_all(preamble.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush());
    drop(preamble);
    if sent.is_err() {
        return Err("the application closed the connection");
    }
    let mut line = String::new();
    match BufReader::new(&stream).take(MAX_ANSWER as u64).read_line(&mut line) {
        Ok(n) if n > 0 && line.ends_with('\n') => {}
        _ => return Err("the application gave no answer"),
    }
    let answer: Answer = serde_json::from_str(&line).map_err(|_| "the application's answer is unreadable")?;
    if answer.v != 1 {
        return Err("the application's answer has an unknown version");
    }
    Ok(answer)
}

/// Reads the rest of stdin and drops it, so the CLI's write of a large event does not end in a broken pipe; returns
/// how many bytes were read and whether the end was reached. Bounded by the watchdog's deadline.
fn drain_stdin() -> (u64, bool) {
    let mut n = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    let mut input = std::io::stdin().lock();
    loop {
        match input.read(&mut buf) {
            Ok(0) => return (n, true),
            Ok(k) => n += k as u64,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return (n, false),
        }
    }
}

/// The notice the model reads in place of a withheld output (English).
fn notice(event_bytes: u64, exact: bool) -> String {
    format!(
        "[Output withheld by the PartnerIT application: this tool call's hook event was {}{event_bytes} bytes, more \
         than the {MAX_EVENT} bytes the application can check for secrets, so the output was not given to you \
         unchecked. Get what you need in smaller parts: read a file in ranges (offset and limit), page or filter command \
         output (head, tail, sed -n, grep, wc), or ask the tool for less at a time. Do not try to obtain the whole \
         output another way.]",
        if exact { "" } else { "at least " }
    )
}

/// Keys whose string values are structure, not output, and stay in a withheld output: content types and result
/// kinds (a replacement without them is not in the tool's structure) and the path the model itself asked to read.
const KEEP_KEYS: &[&str] = &["type", "resultType", "filePath", "file_path", "mimeType"];

/// The withheld form of a tool output read whole, in the CLI's shape. The structure is kept (Claude Code ignores a
/// replacement whose structure differs, silently; seen for `Read` with Claude Code 2.1.339), every string except
/// those under [`KEEP_KEYS`] becomes `text`, a list keeps only its first element (the elements of a list are output,
/// not structure: a list of a hundred thousand file names would otherwise come back as as many notices, larger than
/// the output it replaces), and an image block becomes a text block (its data cannot be replaced by text in place).
/// Copilot CLI: `{"resultType", "textResultForLlm"}`, the form spike 0.4 verified. Pi: one text block, the content
/// array its `tool_result` handler takes for every tool (no structure of the output is kept, so no key is printed).
fn withhold(cli: Cli, output: &Value, text: &str) -> Value {
    match cli {
        // A Codex, Grok Build or Antigravity CLI replacement is text: no structure to keep, nothing of the output printed.
        Cli::Codex | Cli::Grok | Cli::Antigravity => Value::String(text.to_string()),
        Cli::Pi => json!([{"type": "text", "text": text}]),
        Cli::Copilot => {
            let kind = output.get("resultType").filter(|v| v.is_string()).cloned().unwrap_or(json!("success"));
            json!({"resultType": kind, "textResultForLlm": text})
        }
        Cli::Claude => replace_strings(output, text, false),
        Cli::OpenCode => opencode_withheld(output, text),
    }
}

/// OpenCode's tool result is `{output?, content, metadata?}` (`packages/core/src/tool.ts`, `complete`): `content` is
/// a list of `{type:"text", text}` blocks (images too), `output` a string, or for `shell` the structured output
/// `{exitCode, wallTimeSeconds, output, ...}`, and `metadata` a tool's own map. The withheld form keeps that frame but
/// prints no key of the original: `content` becomes one text block, `output` the text (for a shell result the three
/// required fields of its structure, with the exit code kept when it is a number), and `metadata`, whose keys can be
/// data, is left out (it is optional). Its structure is therefore printed without [`structure_is_schema`].
fn opencode_withheld(output: &Value, text: &str) -> Value {
    let mut out = serde_json::Map::new();
    match output.get("output") {
        Some(Value::Object(o)) => {
            let exit = o.get("exitCode").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null);
            let wall = o.get("wallTimeSeconds").filter(|v| v.is_number()).cloned().unwrap_or(json!(0));
            out.insert("output".into(), json!({"exitCode": exit, "wallTimeSeconds": wall, "output": text}));
        }
        Some(_) => {
            out.insert("output".into(), json!(text));
        }
        None => {}
    }
    out.insert("content".into(), json!([{"type": "text", "text": text}]));
    Value::Object(out)
}

/// The keys of the output of the built-in Claude Code tools whose output is a fixed structure, by tool name
/// (job-5d5.8 item 4). Object keys of a withheld output are printed unscanned, and a key can itself be data (a map
/// keyed by file paths, environment names or an access key id), so the structure is kept only when every key of the
/// output is a schema field of the tool that produced it. An MCP tool has only the content-block keys; any other tool has no entry.
fn schema_keys(tool: &str) -> Option<&'static [&'static str]> {
    Some(match tool {
        "Glob" => &["filenames", "durationMs", "numFiles", "truncated"],
        "Grep" => &["mode", "filenames", "content", "numFiles", "numLines", "numMatches", "appliedLimit", "appliedOffset"],
        "Read" => &[
            "type", "file", "filePath", "content", "numLines", "startLine", "totalLines", "base64", "originalSize", "dimensions", "width",
            "height", "originalWidth", "originalHeight", "displayWidth", "displayHeight",
        ],
        "Bash" => &[
            "stdout", "stderr", "interrupted", "isImage", "noOutputExpected", "backgroundTaskId", "backgroundedByUser",
            "assistantAutoBackgrounded", "returnCodeInterpretation", "persistedOutputPath", "persistedOutputSize", "rawOutputPath",
            "dangerouslyDisableSandbox",
        ],
        // An MCP tool's output is a list of content blocks; a map in it (`structuredContent`) is not in the list.
        t if t.starts_with("mcp__") => &["type", "text"],
        _ => return None,
    })
}

/// More keys than this in one object is a map of data, not a tool's fixed structure, whatever the keys are.
const MAX_SCHEMA_KEYS: usize = 24;

/// Whether `v` is only the tool's own structure: every object in it (a list is looked at through its first element,
/// the only one [`replace_strings`] keeps) has few keys and each key is `allowed`.
fn only_schema_keys(v: &Value, allowed: &dyn Fn(&str) -> bool) -> bool {
    match v {
        Value::Object(m) => m.len() <= MAX_SCHEMA_KEYS && m.iter().all(|(k, x)| allowed(k) && only_schema_keys(x, allowed)),
        Value::Array(a) => a.first().is_none_or(|x| only_schema_keys(x, allowed)),
        _ => true,
    }
}

/// Whether a key looks like a field of a program's own structure (`exitCode`, `retrieval_status`): letters and `_` only, the first a small one. A path,
/// a name of the environment, an address or an identifier with digits does not. For the tools without an entry in [`schema_keys`]: a replacement in another structure
/// would be ignored by Claude Code, and the output that nobody checked would reach the model.
fn field_name(key: &str) -> bool {
    key.len() <= 32 && key.starts_with(|c: char| c.is_ascii_lowercase()) && key.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
}

/// Whether the structure of a withheld output of `tool` may be printed (see [`schema_keys`]). Only Claude Code's
/// replacement prints keys; Copilot's is a fixed pair.
fn structure_is_schema(tool: &str, output: &Value) -> bool {
    match output {
        Value::Object(_) | Value::Array(_) => match schema_keys(tool) {
            Some(allowed) => only_schema_keys(output, &|k| allowed.contains(&k)),
            None => only_schema_keys(output, &field_name),
        },
        _ => true,
    }
}

fn replace_strings(v: &Value, text: &str, keep: bool) -> Value {
    match v {
        Value::String(s) if keep => Value::String(s.clone()),
        Value::String(_) => Value::String(text.to_string()),
        Value::Array(a) => Value::Array(a.iter().take(1).map(|x| replace_strings(x, text, false)).collect()),
        Value::Object(m) if m.get("type").and_then(Value::as_str) == Some("image") => json!({"type": "text", "text": text}),
        Value::Object(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), replace_strings(x, text, KEEP_KEYS.contains(&k.as_str())))).collect()),
        other => other.clone(),
    }
}

/// A best-effort withheld output when the event could not be read whole (beyond [`HARD_CAP`] or not JSON): the
/// structures the CLIs' tools were seen with, by tool name. Never verified as such; the application records the
/// reach as unknown.
fn best_effort(cli: Cli, tool: &str, text: &str) -> Value {
    match cli {
        Cli::Codex | Cli::Grok | Cli::Antigravity => Value::String(text.to_string()),
        Cli::Copilot => json!({"resultType": "success", "textResultForLlm": text}),
        Cli::Pi => json!([{"type": "text", "text": text}]),
        Cli::Claude if tool.starts_with("mcp__") => json!([{"type": "text", "text": text}]),
        Cli::Claude if tool == "Read" => {
            json!({"type": "text", "file": {"filePath": "", "content": text, "numLines": 1, "startLine": 1, "totalLines": 1}})
        }
        Cli::Claude if tool == "Bash" => {
            json!({"stdout": text, "stderr": "", "interrupted": false, "isImage": false, "noOutputExpected": false})
        }
        Cli::Claude => Value::String(text.to_string()),
        // OpenCode's frame (see [`opencode_withheld`]); a shell result's `output` is its structured output.
        Cli::OpenCode if tool == "shell" => {
            json!({"output": {"exitCode": null, "wallTimeSeconds": 0, "output": text}, "content": [{"type": "text", "text": text}]})
        }
        Cli::OpenCode => json!({"output": text, "content": [{"type": "text", "text": text}]}),
    }
}

/// The value of the first `"<key>":"<string>"` in `head`, for an event that could not be parsed. A quote inside a
/// JSON string is escaped, so the sequence can only be a key; the first one is taken (best effort).
fn scan_string(head: &[u8], keys: &[&str]) -> Option<String> {
    for k in keys {
        let pat = format!("\"{k}\":\"");
        if let Some(i) = head.windows(pat.len()).position(|w| w == pat.as_bytes()) {
            let rest = &head[i + pat.len()..];
            let end = rest.iter().position(|&b| b == b'"' || b == b'\\')?;
            return std::str::from_utf8(&rest[..end]).ok().map(|s| s.chars().take(200).collect());
        }
    }
    None
}

/// The tool's name and the call's identifier in an event that could not be parsed (best effort).
pub(crate) fn names_in(payload: &[u8]) -> (String, Option<String>) {
    let head = &payload[..payload.len().min(64 * 1024)];
    (scan_string(head, &["tool_name", "toolName", "name"]).unwrap_or_default(), scan_string(head, &["tool_use_id", "toolCallId", "id"]))
}

/// What the model reads in place of an output whose event the application could not read.
pub(crate) const UNREAD: &str = "[Output withheld by the PartnerIT application: the agent program sent this tool call's result in a form that could not be read, so it was \
                                 not checked for secrets and not given to you. The call itself ran: do not repeat one that changes something. Read what you need in \
                                 another way, for example a smaller part or as plain text.]";
/// The same for one whose check was given up ([`crate::secret_hooks::CHECK_TIME`]).
pub(crate) const TOO_MUCH: &str = "[Output withheld by the PartnerIT application: this tool call's result has too much in it to be checked for secrets in time, so it was not given to \
                                   you. The call itself ran: do not repeat one that changes something. Get what you need in smaller parts: read a file in ranges, page or \
                                   filter command output.]";
/// A withheld output with `text`, and how it was made (`structure` or `best_effort`); `None` where the CLI takes no replacement (the error text of a failed call,
/// except OpenCode's). `output`: the result, when it could be read.
pub(crate) fn withheld_result(cli: crate::CliKind, tool: &str, output: Option<&Value>, failed: bool, text: &str) -> Option<(Value, &'static str)> {
    use crate::CliKind as K;
    let cli = match cli {
        K::OpenCode if failed => return Some((json!({"message": text}), "structure")),
        _ if failed => return None,
        K::Claude => Cli::Claude,
        K::Copilot => Cli::Copilot,
        K::Codex => Cli::Codex,
        K::OpenCode => Cli::OpenCode,
        K::Pi => Cli::Pi,
        K::Grok => Cli::Grok,
        K::Antigravity => Cli::Antigravity,
    };
    let (out, own) = withheld_output(cli, tool, output, text);
    Some((out, if own { "structure" } else { "best_effort" }))
}

/// Whether the application's `replace` for this event can be printed: every tool result, and OpenCode's error of a failed call.
fn replaceable(cli: Cli, kind: Kind) -> bool {
    kind == Kind::PostTool || (kind == Kind::PostToolFailure && cli == Cli::OpenCode)
}

/// Counts the bytes a value serialises to, without building the text.
fn json_len(v: &Value) -> u64 {
    struct Count(u64);
    impl Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len() as u64;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Count(0);
    let _ = serde_json::to_writer(&mut c, v);
    c.0
}

/// An oversized post-tool event (or post-tool failure): withholds the output (post-tool only) and announces the event
/// to the application. Never returns.
fn oversized(args: &Args, started: Instant, mut payload: Vec<u8>, kind: Kind) -> ! {
    let cli = args.cli;
    let head = &payload[..payload.len().min(64 * 1024)];
    let head_tool = scan_string(head, &["tool_name", "toolName"]).unwrap_or_default();
    let form = |tool: &str, text: &str| if kind == Kind::PostTool { best_effort(cli, tool, text) } else { json!({"message": text}) };
    // From here on the withholding answer is printed whatever happens.
    if replaceable(cli, kind) {
        let provisional = form(&head_tool, &notice(payload.len() as u64, false));
        *WITHHELD.lock().unwrap_or_else(|p| p.into_inner()) = Some(replacement(cli, provisional));
    }
    let (event_bytes, exact) = if payload.len() > HARD_CAP {
        let (rest, end) = drain_stdin();
        (payload.len() as u64 + rest, end)
    } else {
        (payload.len() as u64, true)
    };
    let parsed: Option<Value> = if payload.len() <= HARD_CAP { serde_json::from_slice(&payload).ok().filter(Value::is_object) } else { None };
    let field = |v: &Value, keys: &[&str]| keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str)).map(|s| s.chars().take(200).collect::<String>());
    let (tool, call_id) = match &parsed {
        Some(Value::Object(m)) if cli == Cli::Antigravity => {
            let call = m.get("toolCall").unwrap_or(&Value::Null);
            (field(call, &["name"]).unwrap_or_default(), field(call, &["id"]))
        }
        Some(p) => (field(p, &["tool_name", "toolName"]).unwrap_or_default(), field(p, &["tool_use_id", "toolCallId"])),
        None => (head_tool, scan_string(&payload[..payload.len().min(64 * 1024)], &["tool_use_id", "toolCallId"])),
    };
    let output = parsed.as_ref().and_then(output_of);
    let output_bytes = output.map(json_len);
    let text = notice(event_bytes, exact);
    let mut structure = false;
    if kind == Kind::PostTool {
        let (out, own) = withheld_output(cli, &tool, output, &text);
        structure = own;
        *WITHHELD.lock().unwrap_or_else(|p| p.into_inner()) = Some(replacement(cli, out));
    } else if replaceable(cli, kind) {
        structure = true;
        *WITHHELD.lock().unwrap_or_else(|p| p.into_inner()) = Some(replacement(cli, form(&tool, &text)));
    }
    drop(parsed);
    payload.clear();
    payload.shrink_to_fit();
    let replaced = replaceable(cli, kind);
    let notice_msg = json!({
        "tool": tool,
        "call_id": call_id,
        "event_bytes": event_bytes,
        "event_bytes_exact": exact,
        "output_bytes": output_bytes,
        "limit": MAX_EVENT,
        "withheld": replaced,
        "replacement": if !replaced { "none" } else if structure { "structure" } else { "best_effort" },
    })
    .to_string();
    match exchange(args, started, notice_msg.as_bytes(), true) {
        // Whatever the application answered, the output is withheld: it never had the content to decide otherwise.
        Ok(_) => finish(withheld(), None),
        Err(why) => fail_closed(cli, kind, why),
    }
}

/// Runs the bridge with the arguments after the subcommand. Never returns: every path prints at most once and exits.
pub fn run(args: impl IntoIterator<Item = OsString>) -> ! {
    let args = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            // Without the CLI kind the refusal format is unknown: exit non-zero, which both CLIs treat as a failed
            // hook (Copilot denies; Claude Code blocks with `onFailure: "block"`).
            eprintln!("PartnerIT hook bridge: {e}");
            std::process::exit(2);
        }
    };
    let (cli, kind) = (args.cli, kind_of(&args.event));
    let started = Instant::now();
    let deadline = args.deadline;
    std::thread::spawn(move || {
        std::thread::sleep(deadline);
        fail_closed(cli, kind, "the application did not answer in time");
    });

    let mut payload = Vec::new();
    if std::io::stdin().lock().take(HARD_CAP as u64 + 1).read_to_end(&mut payload).is_err() {
        fail_closed(cli, kind, "the hook event could not be read");
    }
    if payload.len() > MAX_EVENT {
        if matches!(kind, Kind::PostTool | Kind::PostToolFailure) {
            oversized(&args, started, payload, kind);
        }
        drop(payload);
        drain_stdin();
        fail_closed(cli, kind, "the hook event is too large");
    }
    let payload = EVENT.get_or_init(|| payload);
    let answer = match exchange(&args, started, payload, false) {
        Ok(a) => a,
        Err(why) => fail_closed(cli, kind, why),
    };
    let reason = answer.reason.unwrap_or_default();
    match (answer.decision.as_str(), kind) {
        ("allow", Kind::PreTool) if args.answer.is_some() => {
            // It has no field for a note, so the answer is the same with one.
            let event = serde_json::from_slice(payload).unwrap_or(Value::Null);
            finish(args.answer.map(|a| antigravity::allowed(&event, a)), None)
        }
        ("stop", Kind::PreInvocation) => finish(refusal(cli, kind, &reason), None),
        ("allow", _) if !reason.is_empty() => finish(noted(cli, kind, &reason), None),
        ("allow", _) => finish(allowance(cli, kind), None),
        ("deny", Kind::PreTool) | ("block", Kind::Prompt) => {
            let reason = if reason.is_empty() { "Denied by the PartnerIT application: a guard refused this call and gave no further reason. The call did not run. Do not retry it in another form; ask the user.".to_string() } else { reason };
            finish(refusal(cli, kind, &reason), None)
        }
        ("replace", k) if replaceable(cli, k) => match answer.output {
            Some(o) => finish(Some(replacement(cli, o)), None),
            None => fail_closed(cli, kind, "the application's answer has no replacement output"),
        },
        // The application did not check this result (an agent it did not start, or whose launch has ended there, or an incomplete event).
        ("deny", Kind::PostTool | Kind::PostToolFailure) => fail_closed(cli, kind, if reason.is_empty() { "the application refused to check it" } else { &reason }),
        // A refusal for an event that cannot be refused: as if it was allowed.
        ("deny" | "block", Kind::PostTool | Kind::PostToolFailure | Kind::Other) => finish(allowance(cli, kind), None),
        _ => fail_closed(cli, kind, "the application's answer does not fit the event"),
    }
}
