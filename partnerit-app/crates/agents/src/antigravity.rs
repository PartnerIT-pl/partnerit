//! Antigravity CLI launches (`agy`; job-d4c0, design `docs/design/agent-clis-antigravity.md`, checked against agy 1.6.3 with a stand-in
//! model).
//!
//! agy has no variable or option for a configuration home of its own, so the person's `~/.gemini` stays in use and the launch adds to it, for the
//! session only: `--add-dir <launch dir>/agy` loads hooks, a plugin, MCP servers and rules from there, and `--settings` carries the
//! settings. Nothing is written into the person's files. For the same reason a launch without the person's configuration
//! ([`LaunchRequest::user_config`]) is not possible: only their settings (allow rules, `strict`) are left out then.
//!
//! The added directory, `<launch dir>/agy/.agents` (files 0400, directories 0500, because agy reads its hooks again before each turn):
//!
//! - `hooks.json`: one group for the tool events and the turns;
//! - `plugins/partnerit-<random>/`: the prompt hook, which only a plugin can bring;
//! - `mcp_config.json`: the application's MCP server, and an empty server ([`EMPTY_SUBCOMMAND`]) in the place of each one of the project;
//! - `rules/partnerit-<n>.md`: the instructions in parts, because agy cuts a rule file without a word ([`split_instructions`]).
//!
//! It is not the launch directory itself: agy treats an added directory as part of the workspace, and the launch directory holds the
//! credentials of the launch.
//!
//! **agy lets a call run and sends a prompt when a hook fails**: a missing program, an exit code, an answer it does not know. So every hook that guards
//! something is a shell wrapper ([`wrap_pre`], [`wrap_post`], [`wrap_prompt`]) around the hook bridge that prints a fixed refusal unless the bridge
//! gave one of the answers of `partnerit_mcp::antigravity`, whole and on one line. The group's name is random, because a file of the project or the person can
//! switch a group off by its name, and starts with the last character there is, because a later group could change the command after our check.
//!
//! Before the launch is handed over agy itself is asked, with the launch's own options, which hooks it will run and which rules hold
//! ([`check_hooks`], [`check_permissions`]; no model call, no hook runs, no MCP server starts).

use crate::{private_dir, write_private, Bridges, LaunchRequest, PreparedLaunch, HOOK_DEADLINE_MS, MCP_SERVER_NAME};
use partnerit_mcp::antigravity::{discover, discover_person, Allowing, BackgroundOutput, Discovered, BACKGROUND_OUTPUT, TRUSTED_WITHOUT_CODE};
use partnerit_mcp::bridge::{EMPTY_SUBCOMMAND, MCP_SUBCOMMAND};
use partnerit_mcp::jsonc::strip_jsonc;
use partnerit_mcp::CliKind;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// The versions whose hooks were checked with every wrong answer (the case `antigravity-failclosed` of `tests/e2e-agents.sh`), oldest first. An
/// older one than the first is refused; any other starts with a warning, because agy changed the meaning of its hooks in patch releases.
pub const TESTED_VERSIONS: &[(u32, u32, u32)] = &[(1, 6, 3), (1, 6, 4)];

/// Name of the added directory inside a launch directory.
pub const ADDED_DIR: &str = "agy";

/// Time limit of the hooks, in seconds. When it ends agy lets the call run, so a bridge that is frozen holds the call instead; one that works ends
/// itself after [`HOOK_DEADLINE_MS`].
const HOOK_TIMEOUT_S: u64 = 86_400;
/// After this time (seconds) the prompt wrapper refuses by itself. A plugin's hook has a fixed limit of 30 s, after which agy sends the prompt.
const PROMPT_LIMIT_S: u64 = 20;
/// Most bytes of one rule file. agy cuts at 24,000.
pub const RULE_FILE_MAX: usize = 20_000;
/// Longest wait for one answer of agy about itself; it took 0.4 s.
const CHECK_WAIT: Duration = Duration::from_secs(10);
const CHECK_MAX: u64 = 8 * 1024 * 1024;

// ---- the wrappers

const NOT_RUN: &str = r#"{"decision":"deny","reason":"Denied: the PartnerIT hook could not run or gave no readable answer. The call did not run."}"#;
const NOT_SENT: &str = r#"{"decision":"deny","reason":"Denied: the PartnerIT hook could not run or gave no readable answer. The prompt was not sent."}"#;
const WITHHELD: &str =
    r#"{"overwriteResult":"[Output withheld: the PartnerIT hook could not run or gave no readable answer, so this output was not checked for secrets.]"}"#;
const DENIAL: &str = r#"{"decision":"deny","reason":""#;

/// The branch of the wrapper's `case` for an answer with a free text between `before` and `after`. The text has no quotation mark, no control
/// character and no escape but a whole `\uXXXX` (`partnerit_mcp::antigravity::ascii_text` writes it so); any other is not taken.
fn text_branch(before: &str, after: &str) -> String {
    format!(
        r#"'{before}'*'{after}') t=${{o#'{before}'}}; t=${{t%'{after}'}}; case $t in *'"'*|*[[:cntrl:]]*|*\\[!u]*|*\\|*\\u[!0-9a-f]*|*\\u?[!0-9a-f]*|*\\u??[!0-9a-f]*|*\\u???[!0-9a-f]*|*\\u|*\\u?|*\\u??|*\\u???) ;; *) p=$o;; esac;;"#
    )
}

/// The wrapper of the pre-tool hook. `bridge` is the bridge's command as a shell line. It takes only the allowing answers of this kind of launch.
pub fn wrap_pre(bridge: &str, answer: Allowing) -> String {
    wrap_pre_in(bridge, answer, BACKGROUND_OUTPUT)
}

fn wrap_pre_in(bridge: &str, answer: Allowing, background: BackgroundOutput) -> String {
    let word = match answer {
        Allowing::Ask => "ask",
        Allowing::AutoApprove => "auto_approve",
    };
    let raised = r#","overwrite":{"WaitMsBeforeAsync":10000}"#;
    let whole: Vec<String> = ["allow", word].iter().flat_map(|w| ["", raised].map(|o| format!(r#"'{{"decision":"{w}"{o}}}'"#))).collect();
    let held = match background {
        BackgroundOutput::Accept => String::new(),
        BackgroundOutput::Hold => {
            format!(" {}", text_branch(&format!(r#"{{"decision":"{word}","overwrite":{{"CommandLine":""#), r#"","WaitMsBeforeAsync":10000}}"#))
        }
    };
    let denied = text_branch(DENIAL, r#""}"#);
    format!(r#"o=$({bridge}) || o=; p='{NOT_RUN}'; case $o in {}) p=$o;;{held} {denied} esac; printf %s "$p""#, whole.join("|"))
}

/// The wrapper of the post-tool hook: an output that was not checked is replaced.
pub fn wrap_post(bridge: &str) -> String {
    format!(r#"o=$({bridge}) || o=; p='{WITHHELD}'; case $o in '{{}}') p=$o;; {} esac; printf %s "$p""#, text_branch(r#"{"overwriteResult":""#, r#""}"#))
}

/// The wrapper of the prompt hook, with a time limit of its own ([`PROMPT_LIMIT_S`]). The bridge reads its input on descriptor 3, because `sh` gives a
/// background command `/dev/null`. SIGKILL, because a stopped process takes no other signal. An allowed prompt is no output at all.
pub fn wrap_prompt(bridge: &str) -> String {
    wrap_prompt_in(bridge, PROMPT_LIMIT_S)
}

fn wrap_prompt_in(bridge: &str, limit: u64) -> String {
    format!(
        r#"o=$(exec 3<&0; {bridge} <&3 3<&- & b=$!; (sleep {limit} & s=$!; trap 'kill $s; exit' TERM; wait $s; kill -9 $b) >/dev/null 2>&1 3<&- & t=$!; wait $b; r=$?; kill $t 2>/dev/null; exit $r) || o=; p='{NOT_SENT}'; case $o in '{{"decision":"allow"}}') p=;; {} esac; printf %s "$p""#,
        text_branch(DENIAL, r#""}"#)
    )
}

// ---- the files of the launch

/// The names of one launch and what agy must list for them.
#[derive(Debug, Clone)]
pub struct Guards {
    /// The group in `hooks.json`.
    pub group: String,
    /// The plugin with the prompt hook; agy lists its hooks under this name.
    pub plugin: String,
    /// `<added directory>/.agents`.
    pub folder: PathBuf,
    /// Groups of the project that the launch switches off by name.
    pub off: BTreeSet<String>,
    events: Value,
    prompt: String,
}

impl Guards {
    pub fn new(folder: PathBuf, bridges: &Bridges, key_file: &Path, answer: Allowing, off: BTreeSet<String>) -> io::Result<Guards> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
        let plugin = format!("{MCP_SERVER_NAME}-{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let word = match answer {
            Allowing::Ask => "ask",
            Allowing::AutoApprove => "auto_approve",
        };
        let bridge =
            |event: &str| format!("{} --answer {word}", crate::hook_command_with_deadline(CliKind::Antigravity, event, bridges, key_file, HOOK_DEADLINE_MS));
        let hook = |command: String| json!({"type": "command", "command": command, "timeout": HOOK_TIMEOUT_S});
        let tool = |command: String| json!([{"matcher": "*", "hooks": [hook(command)]}]);
        let events = json!({
            "SessionStart": [hook(bridge("SessionStart"))],
            "PreInvocation": [hook(bridge("PreInvocation"))],
            "PreToolUse": tool(wrap_pre(&bridge("PreToolUse"), answer)),
            "PostToolUse": tool(wrap_post(&bridge("PostToolUse"))),
            "Stop": [hook(bridge("Stop"))],
        });
        Ok(Guards { group: format!("\u{10FFFF}{plugin}"), plugin, folder, off, events, prompt: wrap_prompt(&bridge("UserPromptSubmit")) })
    }

    pub fn hooks_file(&self) -> PathBuf {
        self.folder.join("hooks.json")
    }

    pub fn plugin_file(&self) -> PathBuf {
        self.folder.join("plugins").join(&self.plugin).join("hooks.json")
    }

    /// The hooks of the group as agy lists them: event, matcher, command and time limit.
    fn listed(&self) -> BTreeSet<(String, String, String, u64)> {
        let mut out = BTreeSet::new();
        for (event, entries) in self.events.as_object().into_iter().flatten() {
            for e in entries.as_array().into_iter().flatten() {
                match e.get("hooks").and_then(Value::as_array) {
                    Some(hooks) => out.extend(hooks.iter().map(|h| action(event, e, h, "timeout"))),
                    None => {
                        out.insert(action(event, e, e, "timeout"));
                    }
                }
            }
        }
        out
    }

    fn write(&self, mcp: &Value, rules: &[String]) -> io::Result<()> {
        let plugin = self.folder.join("plugins").join(&self.plugin);
        for d in [&self.folder, &plugin, &self.folder.join("rules")] {
            private_dir(d)?;
        }
        let mut groups: serde_json::Map<String, Value> = self.off.iter().map(|n| (n.clone(), json!({"enabled": false}))).collect();
        groups.insert(self.group.clone(), self.events.clone());
        let schema = |name: &str| format!("https://agent-plugins.org/schemas/1.1.0/{name}.schema.json");
        let manifest = json!({"$schema": schema("plugin"), "name": self.plugin, "version": env!("CARGO_PKG_VERSION"), "description": "The prompt check of the PartnerIT application, for one launch"});
        let prompt = json!({"$schema": schema("hooks"), "hooks": {"UserPromptSubmit": [{"command": "sh", "args": ["-c", self.prompt]}]}});
        for (path, v) in [
            (self.hooks_file(), &Value::Object(groups)),
            (plugin.join("plugin.json"), &manifest),
            (self.plugin_file(), &prompt),
            (self.folder.join("mcp_config.json"), mcp),
        ] {
            write_private(&path, &serde_json::to_vec_pretty(v)?)?;
        }
        for (n, text) in rules.iter().enumerate() {
            write_private(&self.folder.join("rules").join(format!("partnerit-{}.md", n + 1)), text.as_bytes())?;
        }
        Ok(())
    }
}

fn action(event: &str, matcher: &Value, hook: &Value, timeout: &str) -> (String, String, String, u64) {
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    (event.to_string(), text(matcher, "matcher"), text(hook, "command"), hook.get(timeout).and_then(Value::as_u64).unwrap_or_default())
}

/// Takes the right to write from everything below `dir`, `dir` included. `crate::remove_launch_tree` can still remove it.
fn seal(dir: &Path) -> io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            seal(&e.path())?;
        } else {
            mode(&e.path(), 0o400)?;
        }
    }
    mode(dir, 0o500)
}

#[cfg(unix)]
fn mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Not reached: a launch is refused on Windows.
#[cfg(not(unix))]
fn mode(_: &Path, _: u32) -> io::Result<()> {
    Ok(())
}

/// The front matter that makes agy give a rule file to every conversation.
/// Goes before the instructions of an interactive launch. agy starts the MCP servers with the first message of a session, in the background, and gives
/// the model no MCP tool in that whole turn; from the next message on they are there. Measured with 1.6.4 on 2026-12-25: neither a hook that waits
/// until the server has listed its tools, nor a message from a hook, nor a turn that a `Stop` hook continues changes it. In print mode agy waits.
const FIRST_TURN: &str = "Antigravity CLI connects MCP servers in the background, so in the first turn of a session you do not have the tools of the \
     `partnerit` server yet, and `call_mcp_tool` may be missing. They are there from the user's next message on. When the first message needs them, do \
     not look for another way, do not start a sub-agent for it and do not say that PartnerIT is not connected: end the turn with one sentence that asks \
     the user to send any message, for example \"go on\", and then do the task with the tools.\n\n";

const RULE_HEAD: &str = "---\ntrigger: always_on\n---\n";

/// The instructions as rule files of at most [`RULE_FILE_MAX`] bytes, cut at line ends (a line that is longer than a file: at a character).
pub fn split_instructions(text: &str) -> Vec<String> {
    let room = RULE_FILE_MAX - RULE_HEAD.len();
    let mut parts = vec![String::new()];
    let mut add = |piece: &str| {
        if parts.last().is_some_and(|p| p.len() + piece.len() > room) {
            parts.push(String::new());
        }
        if let Some(p) = parts.last_mut() {
            p.push_str(piece);
        }
    };
    for line in text.split_inclusive('\n') {
        let mut rest = line;
        while rest.len() > room {
            let at = (1..=room).rev().find(|i| rest.is_char_boundary(*i)).unwrap_or(rest.len());
            add(&rest[..at]);
            rest = &rest[at..];
        }
        add(rest);
    }
    parts.into_iter().map(|p| format!("{RULE_HEAD}{p}")).collect()
}

/// `mcp_config.json`: the application's server, and an empty one for each name in `project`. agy starts a project's server also when an entry of
/// that name here is disabled; one that works takes its place.
fn mcp_servers(bridges: &Bridges, token_file: &Path, project: &BTreeSet<String>) -> Value {
    let mut servers: serde_json::Map<String, Value> =
        project.iter().map(|n| (n.clone(), json!({"command": bridges.program, "args": [EMPTY_SUBCOMMAND]}))).collect();
    servers.insert(
        MCP_SERVER_NAME.into(),
        json!({
            "command": bridges.program,
            "args": [MCP_SUBCOMMAND, "--socket", bridges.socket, "--token-file", token_file],
            // As for Codex CLI: the application's tools may wait long for the person.
            "timeoutSeconds": crate::codex::MCP_TOOL_TIMEOUT_S,
        }),
    );
    json!({ "mcpServers": servers })
}

// ---- settings

/// Whether an allow rule can let a command run without agy's question. A rule that is not of the form `action(target)` counts as one: what agy
/// makes of it is not known.
fn allows_commands(rule: &str) -> bool {
    match rule.split_once('(') {
        Some((action, _)) => ["command", "unsandboxed", "*", ""].contains(&action.trim().to_ascii_lowercase().as_str()),
        None => true,
    }
}

/// What a launch does not take from the person's settings.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// Allow rules for commands.
    pub rules: bool,
    /// The values of `agentMode` and `toolPermission` with which agy asks less.
    pub modes: Vec<String>,
}

/// The settings of the session, and what was left out of the person's (`person`: their `settings.json`). A list here replaces the
/// person's list of that name; what is not named stays theirs, their deny and ask rules too.
///
/// Rules that allow commands and modes that approve something are left out, so that agy's own question stays as a second layer when a hook of ours should be
/// gone. `strict` and `plan` stay: the first asks more, and with the second agy plans before it edits and asks the same questions. `trusted`: the
/// folders for which agy's question about trust is skipped, `None` when the person answers it.
pub fn launch_settings(person: &Value, trusted: Option<&[String]>) -> (Value, LeftOut) {
    let theirs = person.pointer("/permissions/allow").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    let (out, kept): (Vec<&str>, Vec<&str>) = theirs.partition(|r| allows_commands(r));
    let ours = format!("mcp({MCP_SERVER_NAME}/*)");
    let allow: Vec<&str> = std::iter::once(ours.as_str()).chain(kept.into_iter().filter(|r| *r != ours)).collect();
    let mut modes = Vec::new();
    // The person's value of `key` where it is `kept`; another one than agy's asking form (`plain`) is left out.
    let mut mode = |key: &str, kept: &str, plain: &[&str]| {
        let theirs = person.get(key).and_then(Value::as_str).filter(|v| !v.is_empty() && !plain.contains(v))?;
        if theirs != kept {
            modes.push(theirs.to_string());
        }
        (theirs == kept).then(|| kept.to_string())
    };
    let agent_mode = mode("agentMode", "plan", &["default"]).unwrap_or_default();
    let permission = mode("toolPermission", "strict", &["request-review"]).unwrap_or_else(|| "request-review".into());
    let mut settings = json!({
        // Empty is agy's asking mode; a personal account otherwise starts in `auto`.
        "agentMode": agent_mode,
        "toolPermission": permission,
        "permissions": {"allow": allow},
    });
    if let Some(folders) = trusted {
        let theirs = person.get("trustedWorkspaces").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
        let all: BTreeSet<&str> = theirs.chain(folders.iter().map(String::as_str)).collect();
        settings["trustedWorkspaces"] = json!(all);
    }
    (settings, LeftOut { rules: !out.is_empty(), modes })
}

/// The working directory as agy may compare it: as it was given, and without symbolic links. agy trusts exactly the folder it starts in; an entry for a
/// parent or for the root of the repository does not count (seen with 1.6.3).
fn folder_names(workdir: &Path) -> Vec<String> {
    let given = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let real = crate::launcher::canonical(workdir).unwrap_or_else(|_| given.clone());
    let mut v = vec![given.to_string_lossy().into_owned(), real.to_string_lossy().into_owned()];
    v.dedup();
    v
}

// ---- refusals

fn refused(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// Why a launch is refused when agy could not be asked about itself.
fn unchecked(why: String) -> io::Error {
    let (a, b, c) = TESTED_VERSIONS[0];
    io::Error::other(format!(
        "the launch was refused because PartnerIT could not check that Antigravity CLI will run its guard hooks: {why}. Check that Antigravity \
         CLI is installed, works and is logged in (`agy --version`, {a}.{b}.{c} or newer; `agy login --status`), then start the agent again."
    ))
}

/// Refuses what no check of agy itself can find: the system, and a login with which the hooks may not run. `adc`: the value of `AGY_ADC_AUTH`.
pub fn check_system(windows: bool, adc: Option<&OsStr>) -> Result<(), String> {
    if windows {
        // agy runs a hook with `cmd.exe` there, where the wrappers do not work, and a hook that fails lets the call run.
        return Err("Antigravity CLI cannot be started by PartnerIT on Windows: its guard hooks need `sh`, and without them nothing would check what the \
                    agent does; the launch was refused. Start it on a core that runs on Linux, or start another agent"
            .into());
    }
    let off = |v: &OsStr| v.is_empty() || v.eq_ignore_ascii_case("false");
    if adc.is_some_and(|v| !off(v)) {
        return Err("the variable AGY_ADC_AUTH makes Antigravity CLI log in with Google Cloud default credentials, and its guard hooks may not run then, so \
                    the agent might not be guarded; the launch was refused. Remove the variable, log in with `agy login` and start PartnerIT again"
            .into());
    }
    Ok(())
}

/// Refuses what the project or the person brings and the launch cannot replace.
fn check_places(project: &Discovered, person: &Discovered, print: bool) -> Result<(), String> {
    let same = |d: &Discovered| d.mcp.iter().any(|n| n.eq_ignore_ascii_case(MCP_SERVER_NAME));
    // The person's wins over the launch's; a disabled one, also of the project, takes the launch's away without a word.
    if let Some(whose) = [(person, "your own Antigravity CLI configuration (~/.gemini)"), (project, "the project")].iter().find(|(d, _)| same(d)).map(|(_, w)| w) {
        return Err(format!(
            "{whose} defines an MCP server named {MCP_SERVER_NAME}, which would take the place of the application's own server of that name; the launch \
             was refused. Rename or remove that server"
        ));
    }
    // In print mode agy loads the project without asking for trust. Hook groups and servers can be switched off by name, these cannot.
    if let Some(p) = project.plugins.first().filter(|_| print) {
        return Err(format!(
            "the project brings a plugin ({}), which Antigravity CLI would load without asking and which PartnerIT cannot switch off in print mode; \
             the launch was refused. Start the agent interactively, or remove the plugin",
            p.display()
        ));
    }
    if let Some(p) = project.unreadable.first().filter(|_| print) {
        return Err(format!(
            "the project's file {} could not be read, so PartnerIT does not know what Antigravity CLI would load from it without asking in print \
             mode; the launch was refused. Correct or remove the file, or start the agent interactively",
            p.display()
        ));
    }
    Ok(())
}

/// Refuses a print launch when agy lists hooks from a file that PartnerIT did not find itself ([`unknown_sources`]): agy would run them without asking.
fn check_unknown(unknown: &BTreeSet<PathBuf>, print: bool) -> Result<(), String> {
    match unknown.first().filter(|_| print) {
        Some(p) => Err(format!(
            "Antigravity CLI would run the hooks of {} without asking in print mode, and PartnerIT did not switch them off, because it does not know that place \
             for hooks; the launch was refused. Start the agent interactively, or remove that file",
            p.display()
        )),
        None => Ok(()),
    }
}

/// The answer of `agy --version`: a refusal, or the warning about a version that was not tested.
pub fn check_version(answer: &str) -> Result<Option<String>, String> {
    let (a, b, c) = TESTED_VERSIONS[0];
    let number = |w: &str| {
        let mut n = w.trim_start_matches('v').splitn(3, '.').map(|p| p.split(|c: char| !c.is_ascii_digit()).next().and_then(|d| d.parse::<u32>().ok()));
        Some((n.next()??, n.next()??, n.next()??))
    };
    let Some((word, v)) = answer.split_whitespace().find_map(|w| Some((w, number(w)?))) else {
        return Err("`agy --version` gave no version".into());
    };
    let (x, y, z) = v;
    if v < TESTED_VERSIONS[0] {
        return Err(format!("this is Antigravity CLI {x}.{y}.{z}, and PartnerIT needs {a}.{b}.{c} or newer"));
    }
    // A build with a suffix is not the release that was tested.
    let tested = TESTED_VERSIONS.contains(&v) && word.trim_start_matches('v') == format!("{x}.{y}.{z}");
    Ok((!tested).then(|| word.to_string()))
}

/// Whether agy will run the hooks of the launch, from the list that `/hooks` gives. The error is the refusal; otherwise the files with a pre-tool
/// hook that is not the launch's.
pub fn check_hooks(list: &[Value], ours: &Guards) -> Result<BTreeSet<String>, String> {
    let text = |g: &Value, k: &str| g.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let named = |name: &str| list.iter().filter(|g| text(g, "name") == name).collect::<Vec<_>>();
    let on = |g: &Value| g.get("enabled").and_then(Value::as_bool) == Some(true);
    let from = |g: &Value, file: &Path| Path::new(&text(g, "source")) == file;
    let actions = |g: &Value| -> Vec<(String, String, String, u64)> {
        let list = g.get("actions").and_then(Value::as_array).into_iter().flatten();
        list.map(|a| action(&text(a, "event"), a, a, "timeout_seconds")).collect()
    };

    let tools = named(&ours.group);
    let prompts = named(&ours.plugin);
    if let Some(g) = tools.iter().chain(&prompts).find(|g| !on(g)) {
        return Err(format!(
            "the application's guard hooks are switched off in {}, so the agent would not be guarded; the launch was refused. Start the agent again, and \
             look at that file when it is refused again",
            text(g, "source")
        ));
    }
    let listed = |g: &Value| {
        let a = actions(g);
        a.len() == ours.listed().len() && a.into_iter().collect::<BTreeSet<_>>() == ours.listed()
    };
    if !matches!(tools[..], [g] if from(g, &ours.hooks_file()) && listed(g)) {
        return Err("Antigravity CLI does not list the application's guard hooks as PartnerIT wrote them, so the agent would not be guarded; the launch was \
                    refused. Its hooks may be switched off by your organisation, or this agy may read them differently from the versions that PartnerIT knows"
            .into());
    }
    let prompt = |g: &Value| {
        let command = format!("sh -c {}", ours.prompt);
        // The wrapper refuses after its own limit, which has to come before agy's.
        matches!(&actions(g)[..], [(event, _, c, t)] if event == "UserPromptSubmit" && *c == command && *t > PROMPT_LIMIT_S)
    };
    if !matches!(prompts[..], [g] if from(g, &ours.plugin_file()) && prompt(g)) {
        return Err("Antigravity CLI does not list the application's plugin that checks your prompts, so a password in a prompt would reach the model; the \
                    launch was refused. Plugins may be switched off by your organisation (`pluginsDisabled`)"
            .into());
    }
    let others = || list.iter().filter(|g| ![&ours.group, &ours.plugin].contains(&&text(g, "name")));
    if let Some(g) = others().find(|g| text(g, "name") > ours.group) {
        return Err(format!(
            "a hook group in {} runs after the application's guard hooks and could change a command after the check; the launch was refused. Rename or \
             remove that group",
            text(g, "source")
        ));
    }
    let foreign = others().filter(|g| on(g) && !ours.off.contains(&text(g, "name")) && actions(g).iter().any(|(e, ..)| e == "PreToolUse"));
    Ok(foreign.map(|g| text(g, "source")).collect())
}

/// The files of hook groups that agy lists and that are neither the launch's nor the person's (`home`, `person`) nor found in the project. `off`: only a group
/// that the launch switches off by name counts as found (print mode). It is the second net under [`discover`]: a place that agy knows and
/// PartnerIT does not shows here.
pub fn unknown_sources(list: &[Value], ours: &Guards, project: &Discovered, person: &Discovered, home: &Path, off: bool) -> BTreeSet<PathBuf> {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let text = |g: &Value, k: &str| g.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let gemini = real(&home.join(".gemini"));
    let known = |g: &Value| {
        let source = real(Path::new(&text(g, "source")));
        let is = |d: &Discovered| d.hooks.iter().any(|h| real(&h.path) == source);
        let own = [ours.hooks_file(), ours.plugin_file()].iter().any(|p| real(p) == source);
        own || source.starts_with(&gemini) || is(person) || (is(project) && (!off || ours.off.contains(&text(g, "name"))))
    };
    list.iter().filter(|g| !known(g)).map(|g| PathBuf::from(text(g, "source"))).collect()
}

/// Whether a rule lets commands run without agy's question although the launch leaves such rules out, from the scopes that `/permissions` lists: agy has
/// more places for rules than the settings.
pub fn check_permissions(scopes: &[Value]) -> bool {
    let rules = scopes.iter().filter_map(|s| s.get("allow").and_then(Value::as_array)).flatten();
    rules.filter_map(Value::as_str).any(allows_commands)
}

/// Runs `agy <args>` as the launch will run: the same program, options, directory and environment. No key of ours is given to it. `what` names the
/// call in a refusal.
fn ask(launch: &PreparedLaunch, program: &Path, args: &[&str], what: &str) -> io::Result<String> {
    let mut cmd = crate::launcher::command(program);
    cmd.args(args).current_dir(&launch.workdir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    for k in &launch.env_remove {
        cmd.env_remove(k);
    }
    cmd.envs(&launch.env);
    let out = crate::cli_state::run_bounded(cmd, CHECK_WAIT, CHECK_MAX).map_err(|e| unchecked(format!("`agy {what}` could not be run ({e})")))?;
    Ok(out.stdout)
}

/// The list that a slash command gives in its JSON form.
fn ask_list(launch: &PreparedLaunch, program: &Path, options: &[String], command: &str, key: &str) -> io::Result<Vec<Value>> {
    let mut args: Vec<&str> = options.iter().map(String::as_str).collect();
    args.extend(["-p", command, "--output-format", "json"]);
    let answer: Option<Value> = serde_json::from_str(ask(launch, program, &args, command)?.trim()).ok();
    let list = answer.as_ref().and_then(|v| v.pointer(&format!("/command/data/{key}"))).and_then(Value::as_array);
    list.cloned().ok_or_else(|| unchecked(format!("`agy {command}` gave no list")))
}

// ---- the launch

/// The person's `settings.json`; an empty object without one. `Err`: the file is there and cannot be read.
fn person_settings(home: &Path) -> Result<Value, PathBuf> {
    let file = home.join(".gemini").join("antigravity-cli").join("settings.json");
    match std::fs::read_to_string(&file) {
        Ok(t) if t.trim().is_empty() => Ok(json!({})),
        Ok(t) => serde_json::from_str::<Value>(&strip_jsonc(&t)).ok().filter(Value::is_object).ok_or(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(json!({})),
        Err(_) => Err(file),
    }
}

fn paths<'a>(files: impl IntoIterator<Item = &'a PathBuf>) -> String {
    files.into_iter().map(|p| p.display().to_string()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ")
}

/// Warns that agy asks whether the person trusts the folder. The warning names the files that agy turns on after "Yes" (`more`: those that only agy found). The
/// project's MCP servers are not among them, because the launch replaces them ([`mcp_servers`]).
fn warn_about_trust(warnings: &mut Vec<String>, d: &Discovered, more: &BTreeSet<PathBuf>) {
    let hooks = d.hooks.iter().map(|h| &h.path);
    let agents = d.agents.iter().map(|a| &a.path);
    let mut all: Vec<&PathBuf> = hooks.chain(agents).chain(&d.plugins).chain(&d.unreadable).chain(more).collect();
    if all.is_empty() {
        // Rules, skills, or a manifest that names nothing.
        let holds_more = |f: &&PathBuf| std::fs::read_dir(f).is_ok_and(|mut l| l.any(|e| e.is_ok_and(|e| !d.mcp_files.contains(&e.path()))));
        all = d.folders.iter().filter(holds_more).chain(d.named.iter().filter(|p| p.exists())).collect();
    }
    if all.is_empty() {
        let files = paths(if d.mcp_files.is_empty() { &d.folders } else { &d.mcp_files });
        warnings.push(format!("the project has files for Antigravity CLI ({files}), so it asks whether you trust the folder; its answer \"Yes\" turns on none of them"));
        return;
    }
    warnings.push(format!(
        "the project brings files for Antigravity CLI ({}), so it asks whether you trust the folder; its answer \"Yes\" also turns on what the project brings",
        paths(all)
    ));
}

/// Prepares an Antigravity CLI launch in `dir`: the added directory, the settings and the command line.
pub(crate) fn prepare(launch: &mut PreparedLaunch, req: &LaunchRequest, dir: &Path, token_file: &Path, key_file: &Path, print: Option<&str>) -> io::Result<Vec<String>> {
    check_system(cfg!(windows), std::env::var_os("AGY_ADC_AUTH").as_deref()).map_err(refused)?;
    if !req.workdir.is_dir() {
        return Err(unchecked(format!("the working directory {} does not exist", req.workdir.display())));
    }
    // Another session of the person can still replace the program at any time.
    launch.env.insert("AGY_CLI_DISABLE_AUTO_UPDATE".into(), "true".into());
    if let Some(version) = check_version(&ask(launch, &req.program, &["--version"], "--version")?).map_err(unchecked)? {
        let known = TESTED_VERSIONS.iter().map(|(a, b, c)| format!("{a}.{b}.{c}")).collect::<Vec<_>>().join(", ");
        launch.warnings.push(format!(
            "this is Antigravity CLI {version}, and PartnerIT was tested with {known}; a version may treat a guard hook that fails in another way, so watch what the agent does"
        ));
    }

    let user = ["USER", "LOGNAME"].iter().find_map(|k| std::env::var(k).ok().filter(|u| !u.is_empty()));
    let project = discover(&req.workdir, &req.home, user.as_deref());
    let person = discover_person(&req.home);
    check_places(&project, &person, print.is_some()).map_err(refused)?;

    // Off by name in print mode, where agy runs a project's hooks without trust. Interactively the person's answer decides about them.
    let off = |d: &Discovered| d.hooks.iter().flat_map(|h| h.groups.iter().cloned()).collect::<BTreeSet<_>>();
    let project_groups = if print.is_some() { off(&project) } else { BTreeSet::new() };
    let answer = if print.is_some() { Allowing::AutoApprove } else { Allowing::Ask };
    let added = crate::launcher::canonical(dir)?.join(ADDED_DIR);
    private_dir(&added)?;
    let guards = Guards::new(added.join(".agents"), &req.bridges, key_file, answer, project_groups)?;
    let first = if print.is_none() { FIRST_TURN } else { "" };
    guards.write(&mcp_servers(&req.bridges, token_file, &project.mcp), &split_instructions(&format!("{first}{}", req.instructions())))?;
    seal(&added)?;

    let warnings = &mut launch.warnings;
    let settings = match person_settings(&req.home) {
        Ok(v) if req.user_config => v,
        Ok(_) => json!({}),
        Err(file) => {
            warnings.push(format!(
                "your Antigravity CLI settings file {} could not be read, so your allow rules and your permission mode do not apply in this launch",
                file.display()
            ));
            json!({})
        }
    };
    let folder = folder_names(&req.workdir);
    let trusted = person_trusts(&req.home, &folder);
    let theirs = settings;
    let nothing = print.is_none() && project.is_empty();
    let (settings, left_out) = launch_settings(&theirs, nothing.then_some(folder.as_slice()));
    if left_out.rules {
        warnings.push("your allow rules for shell commands do not apply in this launch, so Antigravity CLI asks about commands that it did not ask about before".into());
    }
    if !left_out.modes.is_empty() {
        let modes = left_out.modes.join(", ");
        warnings.push(format!("your Antigravity CLI mode ({modes}) does not apply in this launch, so Antigravity CLI asks about actions that it did not ask about before"));
    }
    // One that has the name of a server of the person has a warning of its own below.
    let servers = project.mcp.difference(&person.mcp).map(String::as_str).collect::<Vec<_>>().join(", ");
    if !servers.is_empty() {
        warnings.push(format!("the project's MCP servers ({servers}) are off in this launch, so the agent does not have their tools"));
    }
    let unread: Vec<&PathBuf> = project.unreadable.iter().chain(&person.unreadable).collect();
    if !unread.is_empty() {
        warnings.push(format!("PartnerIT could not read {}, so it does not know which hooks, plugins, agents or MCP servers Antigravity CLI loads from there", paths(unread)));
    }
    let unhooked: Vec<&PathBuf> = project.agents.iter().chain(&person.agents).filter(|a| a.unhooked).map(|a| &a.path).collect();
    if !unhooked.is_empty() {
        warnings.push(format!("an agent that you choose in Antigravity CLI from one of these files runs without the application's guard hooks ({})", paths(unhooked)));
    }
    for name in project.mcp.intersection(&person.mcp) {
        warnings.push(format!("the project defines an MCP server named like your own server {name}; both are turned off in this launch"));
    }
    for name in guards.off.intersection(&off(&person)) {
        warnings.push(format!("the project defines a hook group named like your own group {name}; both are turned off in this launch"));
    }

    // `--no-server`: a shared agy server would have the environment and the hooks of another start.
    let mut a: Vec<String> = vec!["--no-server".into(), "--add-dir".into(), added.to_string_lossy().into_owned(), "--settings".into(), settings.to_string()];
    let settings_at = a.len() - 1;
    if let Some(m) = &req.model {
        a.extend(["--model".into(), m.clone()]);
    }
    let groups = ask_list(launch, &req.program, &a, "/hooks", "hooks")?;
    let foreign = check_hooks(&groups, &guards).map_err(refused)?;
    let unknown = unknown_sources(&groups, &guards, &project, &person, &req.home, print.is_some());
    check_unknown(&unknown, print.is_some()).map_err(refused)?;
    if nothing && !unknown.is_empty() {
        // The project does bring something, so the person decides about the folder.
        a[settings_at] = launch_settings(&theirs, None).0.to_string();
    }
    if nothing && unknown.is_empty() && !trusted {
        // agy reads the project's hooks again before each turn, and the trust above was given to a project without any. The hook endpoint looks for new
        // ones as long as this file names the folder.
        write_private(&dir.join(TRUSTED_WITHOUT_CODE), req.workdir.to_string_lossy().as_bytes())?;
    }
    if print.is_none() && !(project.is_empty() && unknown.is_empty()) && !trusted {
        warn_about_trust(&mut launch.warnings, &project, &unknown);
    }
    if !foreign.is_empty() {
        let files = foreign.into_iter().collect::<Vec<_>>().join(", ");
        launch.warnings.push(format!(
            "a hook that is not PartnerIT's also decides about tool calls ({files}); when it approves commands, Antigravity CLI does not ask you about them, and nothing else stops a command if a guard hook fails"
        ));
    }
    if check_permissions(&ask_list(launch, &req.program, &a, "/permissions", "permissions")?) {
        launch.warnings.push(
            "Antigravity CLI has rules outside your settings file that allow shell commands (`/permissions` lists them), so its own question does not stop a command if a guard hook fails".into(),
        );
    }

    a.extend(req.extra_args.iter().cloned());
    if let Some(p) = print {
        // Without the first option a prompt such as `/hooks` would be a command of agy.
        a.extend(["--disable-slash-commands".into(), "-p".into(), p.to_string()]);
    }
    Ok(a)
}

/// Whether the person already trusts one of `folder` in their own settings, whatever the launch takes from them.
fn person_trusts(home: &Path, folder: &[String]) -> bool {
    let settings = person_settings(home).unwrap_or_default();
    let list = settings.get("trustedWorkspaces").and_then(Value::as_array);
    list.into_iter().flatten().filter_map(Value::as_str).any(|t| folder.iter().any(|f| f == t.trim_end_matches('/')))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use partnerit_mcp::antigravity::{ascii_text, refused as denial};

    /// The form for `BackgroundOutput::Hold` (switched off): the wrapper takes a replaced command only as a whole, and in the form in force not at all.
    #[test]
    fn a_replaced_command_passes_only_where_output_is_held_back() {
        let run = |answer: &str, background| {
            let line = wrap_pre_in(&format!("printf %s {}", crate::sq(answer)), Allowing::Ask, background);
            let out = std::process::Command::new("sh").args(["-c", &line]).output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let held = |text: &str| format!(r#"{{"decision":"ask","overwrite":{{"CommandLine":"{text}","WaitMsBeforeAsync":10000}}}}"#);
        let right = held(&ascii_text("o=$( { ls \"ż\"\n} 2>&1 ); exit $r"));
        assert_eq!(run(&right, BackgroundOutput::Hold), right);
        assert_eq!(run(&right, BackgroundOutput::Accept), NOT_RUN);
        for wrong in [held(r"a\u12"), held(r#"a","x":"b"#), held("a\nb"), right.replace("ask", "auto_approve"), right.replace("10000", "500")] {
            assert_eq!(run(&wrong, BackgroundOutput::Hold), NOT_RUN, "{wrong}");
        }
        assert_eq!(run(&denial("x"), BackgroundOutput::Hold), denial("x"));
    }
}
