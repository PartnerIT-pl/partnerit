//! Grok Build launches (`grok`, formerly Cursor's CLI; job-zbln, design `docs/design/agent-clis-grok.md`, checked against
//! grok 2.0.25 with a stand-in model).
//!
//! Every launch gets its own Grok home, `<launch dir>/grok-home` (mode 0700), and `GROK_HOME` points at it, so everything
//! grok writes (sessions, logs, its daemon's files) goes with the launch directory. The home holds:
//!
//! - `config.toml` (0600), generated ([`launch_config`]): with the user's configuration the user's file is its base; on
//!   top come the application's MCP server, its hooks, the deny rules, and grok's updater, shared daemon and cloud
//!   agents turned off. The hooks have `failClosed = true` for the pre-tool and prompt events: without it grok lets a call run
//!   when its hook crashes or times out. They are not in `managed_config.toml`, which a grok that is not signed in
//!   deletes without a word. Without the user's configuration only the user's model settings are taken
//!   ([`MODEL_TABLES`]): a provider of their own is how such a user is logged in (as `providers.json` for Copilot CLI);
//! - `rules/partnerit.md`: the instructions;
//! - `trusted_folders.toml`, only in an interactive launch: see below;
//! - with the user's configuration: copies of the user's own list files and organisation policy ([`USER_FILES`]) and
//!   links to each entry of their `skills/`, `hooks/`, `plugins/` and the like ([`USER_DIRS`]).
//!
//! The login is neither copied nor linked: `GROK_AUTH_PATH` names the user's own `auth.json`, so a renewed token and the lock
//! for renewing it are where the user's own grok keeps them. (grok replaces the file when it renews a token, so a hard link,
//! which a Windows launch would have to use, would leave the renewed login in the launch directory.)
//!
//! Folder trust. In a folder that is not trusted, interactive grok holds back every hook of a `config.toml`, the launch's too, but it asks
//! the person first and "No" quits, so no session runs unguarded; it asks again when the person said no before. The launch marks the folder as trusted in its
//! own `trusted_folders.toml` when the project brings nothing that only trust turns on: hooks, language servers, variables for the
//! shell commands and rules that let tools run without a question ([`trust_gated`]). Otherwise the person
//! decides. An entry the person already has for the folder is never replaced. In print mode the launch's hooks run without trust and what the project brings stays out, so the folder is never
//! trusted there. The project's MCP servers and plugins are turned off by name in both; its skills and instructions are not a reason to ask.
//!
//! What was looked at is the whole repository ([`trust_gated`], [`gated_below`]). Before each prompt of such a session the project is looked at again
//! ([`partnerit_mcp::project_trust`], [`code_now`]), because a `git pull` may have brought something.
//!
//! Before the launch is handed over, `grok inspect --json` (no model call, starts nothing) must list every hook of the
//! launch as grok's own configuration has it ([`check_inspection`]). The launch is refused when an organisation's policy holds back hooks that
//! are not its own (`allow_managed_hooks_only`: grok then runs none of the launch's hooks, and says nothing), and when the
//! project defines an MCP server named like the application's, which would replace it.
//!
//! A grok older than [`MIN_VERSION`] is refused. A grok that does not call itself `[unified]` may take its tools from another list, with a
//! `monitor` tool whose output no hook sees, so it is started with that tool taken away; the pre-tool hook checks the tool's command in any case.
//!
//! grok counts a hook as Claude Code's when the path of its configuration has a folder `.claude`, and lists it as disabled when
//! `compat.claude.hooks` is off. The check above then refuses the launch; launch directories are never in such a folder.
//!
//! Left out on purpose: the user's personal instructions (`AGENTS.md`, `rules/`), as for the other CLIs, the sessions,
//! the logins to the user's MCP servers ([`login_servers`]), and `disabled-hooks` (its entries name places in the user's home).

use crate::{private_dir, symlink, write_private, Bridges, LaunchRequest, PreparedLaunch, HOOK_DEADLINE_MS, HOOK_TIMEOUT_S, MCP_SERVER_NAME};
use partnerit_mcp::bridge::{KEEP_TOKEN_ARG, MCP_SUBCOMMAND};
use partnerit_mcp::{CliKind, HookEventKind};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use toml::{Table, Value as Toml};

/// Name of the Grok home inside a launch directory (`GROK_HOME`).
pub const GROK_HOME_DIR: &str = "grok-home";

/// The hook events the launch registers, as named in `config.toml`.
pub const GROK_EVENTS: &[&str] =
    &["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied", "Notification", "Stop", "SessionEnd"];

/// The tables of the user's `config.toml` that a launch without the user's configuration still takes: which model answers
/// and how grok logs in to it.
const MODEL_TABLES: &[&str] = &["models", "model", "model_providers", "auth", "auth_provider", "grok_com_config", "endpoints"];

/// The user's files a launch with the user's configuration gets copies of: MCP and language servers, and the policy an
/// organisation put there with its signatures (grok renews those itself, so not links).
const USER_FILES: &[&str] = &[
    "mcp.json",
    "lsp.json",
    "requirements.toml",
    "requirements.sig.json",
    "managed_config.toml",
    "managed_config.sig.json",
    "managed_config.expired.sig.json",
    "team_hooks.json",
    "team_hooks.sig.json",
];

/// The user's directories whose entries such a launch links.
const USER_DIRS: &[&str] = &["skills", "hooks", "plugins", "agents", "commands", "workflows", "personas", "roles"];

/// With [`USER_FILES`] and [`USER_DIRS`] what `~/.grok`, `~/.claude` and `~/.cursor` hold for every project of the user.
const USERS_OWN: &[&str] = &["config.toml", "settings.json", "settings.local.json", "hooks.json"];

/// The oldest grok a launch accepts: what this module relies on was checked with it.
pub const MIN_VERSION: (u32, u32, u32) = (2, 0, 25);

/// Longest wait for `grok inspect`; it answered in 0.05 s.
const INSPECT_WAIT: Duration = Duration::from_secs(10);
/// Most of its answer that is read: a user with many skills gets a long one.
const INSPECT_MAX: u64 = 8 * 1024 * 1024;

/// `$GROK_HOME` of the process environment when set (made absolute), else `<home>/.grok`: the user's Grok home.
pub fn default_grok_home(home: &Path) -> PathBuf {
    match std::env::var_os("GROK_HOME").filter(|h| !h.is_empty()) {
        Some(h) => std::path::absolute(&h).unwrap_or_else(|_| PathBuf::from(h)),
        None => home.join(".grok"),
    }
}

/// The table at `key` of `t`, made a table when it is missing or not one.
fn table_at<'a>(t: &'a mut Table, key: &str) -> &'a mut Table {
    if !t.get(key).is_some_and(Toml::is_table) {
        t.insert(key.to_string(), Toml::Table(Table::new()));
    }
    match t.get_mut(key) {
        Some(Toml::Table(inner)) => inner,
        _ => unreachable!("just made a table"),
    }
}

/// The array at `key` of `t`, made an array when it is missing or not one.
fn array_at<'a>(t: &'a mut Table, key: &str) -> &'a mut Vec<Toml> {
    if !t.get(key).is_some_and(Toml::is_array) {
        t.insert(key.to_string(), Toml::Array(Vec::new()));
    }
    match t.get_mut(key) {
        Some(Toml::Array(inner)) => inner,
        _ => unreachable!("just made an array"),
    }
}

fn strings<S: Into<String>>(v: impl IntoIterator<Item = S>) -> Vec<Toml> {
    v.into_iter().map(|s| Toml::String(s.into())).collect()
}

/// What the project brings that the launch turns off by name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProjectItems {
    pub mcp_servers: Vec<String>,
    pub plugins: Vec<String>,
}

/// Builds the launch's `config.toml` (see the module documentation). `user` is the user's own file, `whole` whether the
/// launch runs with the user's configuration.
pub fn launch_config(user: Option<Table>, whole: bool, print: bool, bridges: &Bridges, token_file: &Path, key_file: &Path, off: &ProjectItems) -> Table {
    let mut cfg = user.unwrap_or_default();
    if !whole {
        cfg.retain(|k, _| MODEL_TABLES.contains(&k));
        // What Claude Code, Codex and Cursor have configured for the user (and the project) stays out.
        let compat = table_at(&mut cfg, "compat");
        for (from, cells) in [
            ("claude", &["agents", "hooks", "mcps", "rules", "skills"][..]),
            ("cursor", &["agents", "hooks", "mcps", "rules", "skills"][..]),
            ("codex", &["hooks", "skills"][..]),
        ] {
            let t = table_at(compat, from);
            for c in cells {
                t.insert((*c).to_string(), Toml::Boolean(false));
            }
        }
    }

    let program = bridges.program.to_string_lossy().into_owned();
    let mut server = Table::new();
    server.insert("command".into(), Toml::String(program.clone()));
    server.insert(
        "args".into(),
        Toml::Array(strings([
            MCP_SUBCOMMAND.to_string(),
            "--socket".into(),
            bridges.socket.to_string_lossy().into_owned(),
            "--token-file".into(),
            token_file.to_string_lossy().into_owned(),
            // grok starts the server more than once in a launch, so the first bridge must not take the token away.
            KEEP_TOKEN_ARG.into(),
        ])),
    );
    // The same limits as for Codex CLI: the application's tools may wait long for the person.
    server.insert("startup_timeout_sec".into(), Toml::Integer(crate::codex::MCP_STARTUP_TIMEOUT_S as i64));
    server.insert("tool_timeout_sec".into(), Toml::Integer(crate::codex::MCP_TOOL_TIMEOUT_S as i64));
    let servers = table_at(&mut cfg, "mcp_servers");
    servers.retain(|name, _| !name.eq_ignore_ascii_case(MCP_SERVER_NAME));
    servers.insert(MCP_SERVER_NAME.to_string(), Toml::Table(server));
    let disabled = array_at(&mut cfg, "disabled_mcp_servers");
    disabled.retain(|n| !n.as_str().is_some_and(|n| n.eq_ignore_ascii_case(MCP_SERVER_NAME)));
    disabled.extend(strings(off.mcp_servers.iter().cloned()));
    if !off.plugins.is_empty() {
        array_at(table_at(&mut cfg, "plugins"), "disabled").extend(strings(off.plugins.iter().cloned()));
    }

    let hooks = table_at(&mut cfg, "hooks");
    for event in GROK_EVENTS {
        // `command` with `args` is started without a shell, so no path needs quoting on any system.
        let mut handler = Table::new();
        handler.insert("type".into(), Toml::String("command".into()));
        handler.insert("command".into(), Toml::String(program.clone()));
        handler.insert("args".into(), Toml::Array(strings(crate::hook_args(CliKind::Grok, event, bridges, key_file, HOOK_DEADLINE_MS))));
        handler.insert("timeout".into(), Toml::Integer(HOOK_TIMEOUT_S as i64));
        if HookEventKind::from_name(event).fails_closed() {
            handler.insert("failClosed".into(), Toml::Boolean(true));
        }
        let mut group = Table::new();
        group.insert("hooks".into(), Toml::Array(vec![Toml::Table(handler)]));
        array_at(hooks, event).push(Toml::Table(group));
    }

    let permission = table_at(&mut cfg, "permission");
    let mut allow = vec![format!("MCPTool({MCP_SERVER_NAME}__*)")];
    if print {
        // Nobody can answer a question in print mode, and a call that needs one ends the run. Not `--always-approve`: the
        // tools not named here (its web tools among them) stay refused. grok also asks before `rm`, `chmod`, `kill`, `git push` and the
        // like whatever these rules say (seen with 2.0.25), so a print launch does not run them, not even after the application's approval.
        allow.extend(["Bash".into(), "Read".into(), "Edit".into(), "Grep".into()]);
    }
    array_at(permission, "allow").extend(strings(allow));
    // The extra layer of the other CLIs; the hook sees a call before these rules and decides.
    let denied = crate::DENIED_PROGRAMS.iter().chain(crate::DENIED_BROWSER_PROGRAMS).chain(partnerit_mcp::DISPLAY_PROGRAMS);
    array_at(permission, "deny").extend(strings(denied.map(|p| format!("Bash({p} *)"))));

    let cli = table_at(&mut cfg, "cli");
    cli.insert("auto_update".into(), Toml::Boolean(false));
    // A process shared with the user's own grok would run with another launch's hooks.
    cli.insert("use_leader".into(), Toml::Boolean(false));
    let features = table_at(&mut cfg, "features");
    features.insert("shared_daemon".into(), Toml::Boolean(false));
    // An agent on Cursor's computers is outside every guard of the application.
    features.insert("cloud_agents".into(), Toml::Boolean(false));
    cfg
}

/// The folder grok keeps trust for: the repository root of `workdir`, else `workdir`, without symbolic links.
fn trust_root(workdir: &Path) -> PathBuf {
    let start = crate::launcher::canonical(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    start.ancestors().find(|d| d.join(".git").exists()).unwrap_or(&start).to_path_buf()
}

/// The user's own `auth.json`: `$GROK_AUTH_PATH` when they set one (made absolute), else the one in their Grok home.
pub(crate) fn auth_path(set: Option<std::ffi::OsString>, user_home: &Path) -> PathBuf {
    match set.filter(|p| !p.is_empty()) {
        Some(p) => std::path::absolute(&p).unwrap_or_else(|_| PathBuf::from(p)),
        None => user_home.join("auth.json"),
    }
}

/// The entry for `folder` in a `trusted_folders.toml`.
fn trust_entry<'a>(t: &'a Table, folder: &Path) -> Option<(&'a String, &'a Toml)> {
    let same = |k: &str| {
        if cfg!(windows) {
            k.eq_ignore_ascii_case(&folder.to_string_lossy())
        } else {
            Path::new(k) == folder
        }
    };
    t.get("folders")?.as_table()?.iter().find(|(k, _)| same(k))
}

/// `trusted_folders.toml`: the user's own entries, and `folder` as trusted when it is given and the user has no entry for it.
fn trusted_folders(user: Option<Table>, folder: Option<&Path>) -> Table {
    let mut t = user.unwrap_or_default();
    if let Some(folder) = folder.filter(|f| trust_entry(&t, f).is_none()) {
        let mut entry = Table::new();
        entry.insert("trusted".into(), Toml::Boolean(true));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        entry.insert("decided_at".into(), Toml::Integer(now as i64));
        table_at(&mut t, "folders").insert(folder.to_string_lossy().into_owned(), Toml::Table(entry));
    }
    t
}

/// The snake-case name `grok inspect` gives an event.
fn inspect_event(event: &str) -> String {
    let mut out = String::new();
    for c in event.chars() {
        if c.is_ascii_uppercase() && !out.is_empty() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn source_path(v: &Value) -> Option<&Path> {
    v.pointer("/source/path").and_then(Value::as_str).map(Path::new)
}

/// Whether grok will run every hook of the launch and use the application's MCP server, from the answer of `grok inspect
/// --json`. The error is the refusal (English, shown to the user).
pub fn check_inspection(answer: &Value, config: &Path, program: &str) -> Result<(), String> {
    if let Some(rule) = answer
        .pointer("/permissions/enforced")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|e| e.get("setting").and_then(Value::as_str) == Some("nonManagedHooks") && e.get("enabled").and_then(Value::as_bool) != Some(true))
    {
        return Err(format!(
            "a policy of your organisation (allow_managed_hooks_only, in {}) lets Grok Build run only the organisation's own hooks, so it would \
             not run the application's guard hooks and the agent would not be guarded; the launch was refused",
            rule.get("source").and_then(Value::as_str).unwrap_or("its managed settings")
        ));
    }
    if let Some(other) = list(answer, "mcpServers").find(|s| {
        s.get("name").and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case(MCP_SERVER_NAME)) && source_path(s) != Some(config)
    }) {
        return Err(format!(
            "{} defines an MCP server named {MCP_SERVER_NAME}, which Grok Build would use instead of the application's own server of that \
             name; the launch was refused. Rename or remove that server",
            source_path(other).map_or_else(|| "another configuration".into(), |p| p.display().to_string())
        ));
    }
    if !list(answer, "mcpServers").any(|s| s.get("name").and_then(Value::as_str) == Some(MCP_SERVER_NAME)) {
        return Err("Grok Build does not list the application's MCP server, so the agent would have none of its tools; the launch was refused".into());
    }
    let missing: Vec<&str> = GROK_EVENTS
        .iter()
        .copied()
        .filter(|event| {
            let name = inspect_event(event);
            !list(answer, "hooks").any(|h| {
                h.get("event").and_then(Value::as_str) == Some(name.as_str())
                    && h.get("target").and_then(Value::as_str) == Some(program)
                    && source_path(h) == Some(config)
                    && h.get("enabled").and_then(Value::as_bool) != Some(false)
                    && h.get("disabled").and_then(Value::as_bool) != Some(true)
            })
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Grok Build would not run the application's guard hooks ({}), so the agent would not be guarded; the launch was refused. \
         This grok may read its configuration differently from what PartnerIT knows (grok 2.0.25)",
        missing.join(", ")
    ))
}

/// What the project under `root` brings, from the answer of `grok inspect --json` in the trusted folder: the MCP servers and
/// plugins to turn off by name, and whether it has hooks or language servers, which cannot be turned off that way.
/// Files in `user_places` belong to the user, also when the project is the user's home directory. A project that itself lies in one of them, like a
/// worktree in `~/.cursor/worktrees`, is a project: the place says then whose program made it, not who wrote its files. When the project is such a place
/// itself (`~/.claude` kept in git), the files that the CLIs read there for every project ([`USERS_OWN`]) stay the user's.
pub fn project_items(answer: &Value, root: &Path, user_places: &[PathBuf]) -> (ProjectItems, bool) {
    let users = |p: &Path, u: &PathBuf| match p.strip_prefix(u) {
        Ok(_) if !root.starts_with(u) => true,
        Ok(below) if root == u => below.components().next().is_none_or(|c| USERS_OWN.iter().chain(USER_FILES).chain(USER_DIRS).any(|n| c.as_os_str() == *n)),
        _ => false,
    };
    let of_project = |p: &Path| p.starts_with(root) && !user_places.iter().any(|u| users(p, u));
    let name = |v: &Value| v.get("name").and_then(Value::as_str).map(str::to_string);
    let mcp_servers = list(answer, "mcpServers").filter(|s| source_path(s).is_some_and(of_project)).filter_map(name).collect();
    let plugins: Vec<String> =
        list(answer, "plugins").filter(|p| p.get("scope").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("project"))).filter_map(name).collect();
    let hooks = list(answer, "hooks")
        .filter(|h| h.pointer("/source/type").and_then(Value::as_str) != Some("plugin"))
        .chain(list(answer, "lspServers"))
        .any(|h| source_path(h).or_else(|| h.get("path").and_then(Value::as_str).map(Path::new)).is_some_and(of_project));
    (ProjectItems { mcp_servers, plugins }, hooks)
}

/// A file of the project: `None` when there is none, `Some(None)` when it is there but cannot be read as `parse` wants it.
fn project_file<T>(path: &Path, parse: impl Fn(&str) -> Option<T>) -> Option<Option<T>> {
    match std::fs::metadata(path) {
        // Not a pipe or a device: reading one could wait for ever.
        Ok(m) if m.is_file() => Some(std::fs::read_to_string(path).ok().and_then(|t| parse(&t))),
        Ok(_) => Some(None),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => None,
        Err(_) => Some(None),
    }
}

const HOOKS: &str = "hooks";
const SERVERS: &str = "language servers";
const VARIABLES: &str = "variables for the agent's shell commands";
const RULES: &str = "rules that let tools run without a question";
const UNREADABLE: &str = "settings that PartnerIT cannot read";
const OTHER: &str = "other settings of Grok Build";
/// The limits are those of [`crate::below`].
pub(crate) const MORE: &str = "more folders than PartnerIT looks through in 2 seconds, or more than 100,000";

/// The keys of a project's `config.toml` that say nothing a person has to know before the trust: MCP servers and plugins are turned off by name, and the
/// others are looked at one by one ([`grok_settings`]).
const KNOWN_KEYS: &[&str] = &["mcp_servers", "disabled_mcp_servers", "plugins", "env", "permission", "hooks"];

/// What a project's `.grok/config.toml` holds that grok uses only in a trusted folder. Which keys grok takes from a project is not written down
/// anywhere, and some start a program or send the conversation elsewhere (a model's address, a command for its key), so every key that is not
/// known here is a reason, an unusual spelling of a known one too.
fn grok_settings(t: &Table) -> Vec<&'static str> {
    let filled = |v: &Toml| match v {
        Toml::Table(t) => !t.is_empty(),
        Toml::Array(a) => !a.is_empty(),
        _ => true,
    };
    let mut v = Vec::new();
    if t.get("hooks").is_some_and(filled) {
        v.push(HOOKS);
    }
    if t.get("env").is_some_and(filled) {
        v.push(VARIABLES);
    }
    let allows = |p: &Toml| {
        let Some(p) = p.as_table() else { return true };
        // Only a rule that plainly refuses or asks is no reason.
        let harmless = |r: &Toml| r.get("action").and_then(Toml::as_str).is_some_and(|a| a.eq_ignore_ascii_case("deny") || a.eq_ignore_ascii_case("ask"));
        p.iter().any(|(k, p)| match k.as_str() {
            "deny" | "ask" => false,
            "rules" => p.as_array().is_none_or(|r| !r.iter().all(harmless)),
            _ => filled(p),
        })
    };
    if t.get("permission").is_some_and(allows) {
        v.push(RULES);
    }
    if t.iter().any(|(k, v)| !KNOWN_KEYS.contains(&k.as_str()) && filled(v)) {
        v.push(OTHER);
    }
    v
}

/// The same for a project's Claude Code settings, which grok reads too: also their `env` (seen with 2.0.25), and a `defaultMode` outside
/// `permissions`. A key in another case counts.
fn claude_settings(t: &Value) -> Vec<&'static str> {
    let filled = |v: &Value| match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    };
    let has = |t: &Value, key: &str| t.as_object().into_iter().flatten().any(|(k, v)| k.eq_ignore_ascii_case(key) && filled(v));
    let mut v = Vec::new();
    if has(t, "hooks") {
        v.push(HOOKS);
    }
    if has(t, "env") {
        v.push(VARIABLES);
    }
    let permissions = t.as_object().into_iter().flatten().filter(|(k, _)| k.eq_ignore_ascii_case("permissions")).map(|(_, v)| v);
    if has(t, "defaultMode") || permissions.into_iter().any(|p| has(p, "allow") || has(p, "defaultMode")) {
        v.push(RULES);
    }
    v
}

/// What the project's files between `workdir` and `root` bring that grok turns on only in a trusted folder and that cannot be turned off by
/// name, each with its file. `grok inspect` lists neither a Cursor hook file nor variables, so the files are read here. A file that
/// cannot be read counts as bringing something. The user's home directory is left out: the files there are the user's own.
pub fn trust_gated(workdir: &Path, root: &Path, home: &Path) -> Vec<String> {
    let start = crate::launcher::canonical(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let mut found = Vec::new();
    for d in start.ancestors().take_while(|d| d.starts_with(root)).filter(|d| *d != home) {
        gated_in(d, &mut found);
    }
    found
}

/// [`trust_gated`] for every other folder below `root`, as far as [`crate::below`] looks: the trust is that of the whole repository, and the agent's shell stays where
/// a command of the session went.
fn gated_below(root: &Path, home: &Path) -> Vec<String> {
    crate::below::below(root, home, &[".cursor", ".envrc", ".grok", ".claude"], |top| format!("{MORE} ({})", top.display()), gated_in)
}

/// What the project of a launch that marked it as trusted without a question has now, for [`partnerit_mcp::project_trust`]: the same look as before the launch,
/// and the MCP servers and plugins that are not among the `known` ones, because only those were turned off by name.
/// That there are now more folders than the look gets through (packages that were built, a slow disk) is no reason to end a session: at its start they
/// were all looked through.
fn code_now(workdir: &Path, home: &Path, known: &[String]) -> Vec<String> {
    let root = trust_root(workdir);
    let mut found = trust_gated(workdir, &root, home);
    found.extend(turned_off_by_name(workdir, &root, home).into_iter().filter(|(name, _)| !known.contains(name)).map(|(_, shown)| shown));
    if found.is_empty() {
        found = gated_below(&root, home).into_iter().filter(|f| !f.starts_with(MORE)).collect();
    }
    found
}

/// The MCP servers and plugins in the project's files between `workdir` and `root`, each as a name to compare and as words with its file. A launch takes
/// them from `grok inspect`, which starts a process; this is the look before each prompt. A file that cannot be read counts as one of its own.
fn turned_off_by_name(workdir: &Path, root: &Path, home: &Path) -> BTreeMap<String, String> {
    let start = crate::launcher::canonical(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let mut found = BTreeMap::new();
    for d in start.ancestors().take_while(|d| d.starts_with(root)).filter(|d| *d != home) {
        let mut add = |kind: &str, name: &str, file: &Path| {
            found.entry(format!("{kind} {name}")).or_insert_with(|| format!("the {kind} {} ({})", name.escape_debug(), file.display()));
        };
        let own = d.join(".grok");
        for file in [d.join(".mcp.json"), d.join(".cursor").join("mcp.json"), own.join("mcp.json")] {
            let servers = |t: &str| serde_json::from_str::<Value>(&partnerit_mcp::jsonc::strip_jsonc(t)).ok().filter(Value::is_object);
            match project_file(&file, servers) {
                None => {}
                Some(None) => add("unreadable file", &file.to_string_lossy(), &file),
                Some(Some(t)) => t.get("mcpServers").and_then(Value::as_object).into_iter().flat_map(|s| s.keys()).for_each(|n| add("MCP server", n, &file)),
            }
        }
        // One that cannot be read is a reason of its own ([`gated_in`]).
        let config = own.join("config.toml");
        if let Some(Some(t)) = project_file(&config, |t| t.parse::<Table>().ok()) {
            t.get("mcp_servers").and_then(Toml::as_table).into_iter().flat_map(|s| s.keys()).for_each(|n| add("MCP server", n, &config));
            let lists = t.get("plugins").and_then(Toml::as_table).into_iter().flatten().filter(|(k, _)| *k != "disabled");
            lists.filter_map(|(_, v)| v.as_array()).flatten().filter_map(Toml::as_str).for_each(|n| add("plugin", n, &config));
        }
        for e in std::fs::read_dir(own.join("plugins")).into_iter().flatten().flatten() {
            add("plugin", &e.file_name().to_string_lossy(), &e.path());
        }
    }
    found
}

/// What one folder of a project brings, for [`trust_gated`].
fn gated_in(d: &Path, found: &mut Vec<String>) {
    let cursor = d.join(".cursor").join("hooks.json");
    if cursor.exists() {
        found.push(format!("{HOOKS} ({})", cursor.display()));
    }
    // The same files as in the user's Grok home ([`USER_DIRS`], [`USER_FILES`]).
    let own = d.join(".grok");
    let hooks = own.join("hooks");
    if std::fs::read_dir(&hooks).map_or_else(|_| hooks.exists(), |mut h| h.next().is_some()) {
        found.push(format!("{HOOKS} ({})", hooks.display()));
    }
    if own.join("lsp.json").exists() {
        found.push(format!("{SERVERS} ({})", own.join("lsp.json").display()));
    }
    // grok runs it before the agent's shell commands.
    let envrc = d.join(".envrc");
    if envrc.exists() {
        found.push(format!("{VARIABLES} ({})", envrc.display()));
    }
    let config = own.join("config.toml");
    let read = project_file(&config, |t| t.parse::<Table>().ok()).map(|t| t.map(|t| grok_settings(&t)));
    let claude = ["settings.json", "settings.local.json"].map(|name| {
        let file = d.join(".claude").join(name);
        let read = project_file(&file, |t| serde_json::from_str::<Value>(t).ok().filter(Value::is_object)).map(|t| t.map(|t| claude_settings(&t)));
        (file, read)
    });
    for (file, read) in std::iter::once((config, read)).chain(claude) {
        let Some(read) = read else { continue };
        found.extend(read.unwrap_or_else(|| vec![UNREADABLE]).into_iter().map(|what| format!("{what} ({})", file.display())));
    }
}

/// The text of `grok --version` as a refusal, or whether it is the unified build: `grok 2.0.25 (d45bc0d81417, public 1.0.116) [unified]`. The
/// first version is the one grok itself compares.
pub fn check_version(answer: &str) -> Result<bool, String> {
    let (a, b, c) = MIN_VERSION;
    let version = answer.split_whitespace().find_map(|w| {
        let mut n = w.trim_start_matches('v').splitn(3, '.').map(|p| p.split(|c: char| !c.is_ascii_digit()).next().and_then(|d| d.parse::<u32>().ok()));
        Some((n.next()??, n.next()??, n.next()??))
    });
    match version {
        Some(v) if v >= MIN_VERSION => Ok(answer.contains("[unified]")),
        Some((x, y, z)) => Err(format!("this is Grok Build {x}.{y}.{z}, and PartnerIT needs {a}.{b}.{c} or newer")),
        None => Err("`grok --version` gave no version".into()),
    }
}

/// Why a launch is refused when grok could not be asked about itself.
fn unchecked(why: String) -> io::Error {
    io::Error::other(format!(
        "the launch was refused because PartnerIT could not check that Grok Build will run its guard hooks: {why}. Check that Grok \
         Build is installed and works (`grok --version`; {}.{}.{} or newer), then start the agent again.",
        MIN_VERSION.0, MIN_VERSION.1, MIN_VERSION.2
    ))
}

/// Runs `grok <args>` in `workdir` with the launch's environment and gives its answer.
fn ask(program: &Path, args: &[&str], env: &BTreeMap<String, String>, env_remove: &[String], workdir: &Path) -> io::Result<String> {
    if !workdir.is_dir() {
        return Err(unchecked(format!("the working directory {} does not exist", workdir.display())));
    }
    let mut cmd = crate::launcher::command(program);
    cmd.args(args).current_dir(workdir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    for k in env_remove {
        cmd.env_remove(k);
    }
    cmd.envs(env);
    let out = crate::cli_state::run_bounded(cmd, INSPECT_WAIT, INSPECT_MAX).map_err(|e| unchecked(format!("`grok {}` could not be run ({e})", args[0])))?;
    Ok(out.stdout)
}

/// The answer of `grok inspect --json`.
fn inspect(program: &Path, env: &BTreeMap<String, String>, env_remove: &[String], workdir: &Path) -> io::Result<Value> {
    match serde_json::from_str::<Value>(ask(program, &["inspect", "--json"], env, env_remove, workdir)?.trim()) {
        Ok(v) if v.get("hooks").is_some_and(Value::is_array) => Ok(v),
        _ => Err(unchecked("`grok inspect --json` gave no list of hooks".into())),
    }
}

/// The user's file `name`, parsed. A file that is not TOML gives a warning.
fn user_table(user_home: &Path, name: &str, warnings: &mut Vec<String>) -> Option<Table> {
    let file = user_home.join(name);
    match std::fs::read_to_string(&file).ok()?.parse::<Table>() {
        Ok(t) => Some(t),
        Err(_) => {
            warnings.push(format!("your Grok Build file {} could not be read as TOML, so this launch runs without it", file.display()));
            None
        }
    }
}

/// Writes `t` as the private file `path`, replacing what an earlier step of the same launch wrote.
fn write_toml(path: &Path, t: &Table) -> io::Result<()> {
    let text = toml::to_string(t).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))?;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    write_private(path, text.as_bytes())
}

/// The user's MCP servers that may need a login in the browser: those with an address and no header or token of their own.
///
/// grok keeps these logins in its home (`agent-host/grok-mcp/mcp-auth.json`; 2.0.25 did not use the `mcp_credentials.json` of its guide) and
/// replaces that file when it renews a token, also when it is a symbolic link (seen with 2.0.25). A link would therefore leave the
/// renewed login in the launch directory and an old one, which the server may no longer accept, with the user. So the logins stay where they are.
fn login_servers(config: Option<&Table>, user_home: &Path) -> Vec<String> {
    let own_credential = |k: &str| k.contains("header") || k.contains("bearer");
    let mut names = std::collections::BTreeSet::new();
    if let Some(servers) = config.and_then(|c| c.get("mcp_servers")).and_then(Toml::as_table) {
        names.extend(servers.iter().filter(|(_, s)| s.as_table().is_some_and(|s| s.contains_key("url") && !s.keys().any(|k| own_credential(k)))).map(|(n, _)| n.clone()));
    }
    let json = std::fs::read(user_home.join("mcp.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    if let Some(servers) = json.as_ref().and_then(|j| j.get("mcpServers")).and_then(Value::as_object) {
        names.extend(servers.iter().filter(|(_, s)| s.as_object().is_some_and(|s| s.contains_key("url") && !s.keys().any(|k| own_credential(k)))).map(|(n, _)| n.clone()));
    }
    names.retain(|n| !n.eq_ignore_ascii_case(MCP_SERVER_NAME));
    names.into_iter().collect()
}

/// Copies [`USER_FILES`] and links the entries of [`USER_DIRS`].
fn bring_user_files(user_home: &Path, home: &Path, warnings: &mut Vec<String>) -> io::Result<()> {
    for name in USER_FILES {
        if let Ok(bytes) = std::fs::read(user_home.join(name)) {
            write_private(&home.join(name), &bytes)?;
        }
    }
    for dir in USER_DIRS {
        let Ok(entries) = std::fs::read_dir(user_home.join(dir)) else { continue };
        private_dir(&home.join(dir))?;
        for e in entries.flatten() {
            symlink(&e.path(), &home.join(dir).join(e.file_name()))?;
        }
    }
    if std::fs::metadata(user_home.join("disabled-hooks")).is_ok_and(|m| m.len() > 0) {
        warnings.push("hooks that you turned off in Grok Build's /hooks view run in this launch, because the list of them names places in your own Grok home".into());
    }
    Ok(())
}

/// Prepares a Grok Build launch in `dir`: its home, environment and command line.
pub(crate) fn prepare(launch: &mut PreparedLaunch, req: &LaunchRequest, dir: &Path, token_file: &Path, key_file: &Path, print: Option<&str>) -> io::Result<Vec<String>> {
    let home = dir.join(GROK_HOME_DIR);
    private_dir(&home)?;
    let home = crate::launcher::canonical(&home)?;
    let user_home = default_grok_home(&req.home);
    let warnings = &mut launch.warnings;

    let user = user_table(&user_home, "config.toml", warnings);
    let replaced = user.as_ref().and_then(|t| t.get("mcp_servers")).and_then(Toml::as_table).is_some_and(|s| s.keys().any(|n| n.eq_ignore_ascii_case(MCP_SERVER_NAME)));
    if req.user_config && replaced {
        warnings.push(format!("your Grok Build MCP server named {MCP_SERVER_NAME} is replaced in this launch by the application's own server of that name"));
    }
    private_dir(&home.join("rules"))?;
    write_private(&home.join("rules/partnerit.md"), req.instructions().as_bytes())?;
    if req.user_config {
        bring_user_files(&user_home, &home, warnings)?;
        let servers = login_servers(user.as_ref(), &user_home);
        if !servers.is_empty() {
            warnings.push(format!(
                "an MCP server of yours that needs a login in the browser asks for it again in this launch, also when you are logged in to it in your own \
                 Grok Build, and the login lasts for this launch only ({})",
                servers.join(", ")
            ));
        }
    }

    launch.env.insert("GROK_HOME".into(), home.to_string_lossy().into_owned());
    launch.env.insert("GROK_AUTH_PATH".into(), auth_path(std::env::var_os("GROK_AUTH_PATH"), &user_home).to_string_lossy().into_owned());
    for (k, v) in [("GROK_DISABLE_AUTOUPDATER", "1"), ("GROK_SHARED_DAEMON", "0"), ("GROK_CLOUD_AGENTS", "0")] {
        launch.env.insert(k.into(), v.into());
    }

    let unified = check_version(&ask(&req.program, &["--version"], &launch.env, &launch.env_remove, &req.workdir)?).map_err(unchecked)?;

    let config = home.join("config.toml");
    let trust = home.join("trusted_folders.toml");
    let root = trust_root(&req.workdir);
    let build = |off: &ProjectItems| launch_config(user.clone(), req.user_config, print.is_some(), &req.bridges, token_file, key_file, off);
    // First as if the folder were trusted, so that grok lists what the project brings; it starts nothing.
    write_toml(&config, &build(&ProjectItems::default()))?;
    write_toml(&trust, &trusted_folders(None, Some(&root)))?;
    let program = req.bridges.program.to_string_lossy();
    let real_home = crate::launcher::canonical(&req.home).unwrap_or_else(|_| req.home.clone());
    // Before grok is asked: one that comes in between is then stopped for, instead of being taken for one that is off.
    let known: Vec<String> = turned_off_by_name(&req.workdir, &root, &real_home).into_keys().collect();
    let seen = inspect(&req.program, &launch.env, &launch.env_remove, &req.workdir)?;
    let refused = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, why);
    check_inspection(&seen, &config, &program).map_err(refused)?;
    let mut user_places = vec![home.clone(), user_home.clone()];
    user_places.extend([&req.home, &real_home].into_iter().flat_map(|h| [".grok", ".claude", ".claude.json", ".cursor", ".codex", ".agents"].map(|d| h.join(d))));
    let (off, hooks) = project_items(&seen, &root, &user_places);
    let mut brings = trust_gated(&req.workdir, &root, &real_home);
    // The files with hooks that were found by name say more.
    if hooks && !brings.iter().any(|b| b.starts_with(HOOKS) || b.starts_with(SERVERS)) {
        brings.insert(0, "hooks or language servers of its own".into());
    }
    if brings.is_empty() && print.is_none() {
        brings = gated_below(&root, &real_home);
    }
    if req.user_config {
        for name in &off.mcp_servers {
            if user.as_ref().and_then(|t| t.get("mcp_servers")).and_then(Toml::as_table).is_some_and(|s| s.contains_key(name)) {
                launch.warnings.push(format!("the project defines an MCP server named like your own server {name}; both are turned off in this launch"));
            }
        }
    }
    write_toml(&config, &build(&off))?;
    std::fs::remove_file(&trust)?;
    if print.is_none() {
        let mut user_trust = user_table(&user_home, "trusted_folders.toml", &mut launch.warnings);
        // A list that cannot be read may hold a "no" for this folder.
        let unreadable = user_trust.is_none() && user_home.join("trusted_folders.toml").exists();
        let entry = user_trust.as_ref().and_then(|t| trust_entry(t, &root)).map(|(k, v)| (k.clone(), v.clone()));
        let trusted = entry.as_ref().map(|(_, v)| v.get("trusted").and_then(Toml::as_bool) == Some(true));
        if !req.user_config {
            // Of the user's list only what they decided about this folder.
            user_trust = entry.map(|e| Table::from_iter([("folders".to_string(), Toml::Table(Table::from_iter([e])))]));
        }
        let ours = brings.is_empty() && !unreadable;
        if ours && trusted.is_none() {
            partnerit_mcp::project_trust::remember(dir, code_now, &req.workdir, &real_home, &known)?;
        }
        write_toml(&trust, &trusted_folders(user_trust, ours.then_some(root.as_path())))?;
        if trusted != Some(true) {
            if !brings.is_empty() {
                launch.warnings.push(format!(
                    "the project brings {}, so Grok Build may ask whether you trust the folder; its answer \"Yes\" also turns on what the project brings",
                    brings.join(", ")
                ));
            } else if trusted == Some(false) {
                launch.warnings.push("you did not trust this folder in your own Grok Build, so it asks you again; without \"Yes\" the agent does not start".into());
            }
        }
    }
    // Again with the files as the CLI will read them.
    check_inspection(&inspect(&req.program, &launch.env, &launch.env_remove, &req.workdir)?, &config, &program).map_err(refused)?;

    let mut a = Vec::new();
    if !unified {
        // Not always: the unified build has no such tool and answers the option with a warning on the person's screen.
        launch.warnings.push("this Grok Build is another build than the one PartnerIT was tested with (`grok --version` does not say \"[unified]\"); its monitor tool is turned off".into());
    }
    if let Some(p) = print {
        // Right after `-p`: grok reads a word after another option as a subcommand when it is named like one.
        a.extend(["-p".to_string(), p.to_string()]);
    }
    if let Some(m) = &req.model {
        a.extend(["-m".to_string(), m.clone()]);
    }
    if !unified {
        a.extend(["--disallowed-tools".to_string(), "monitor".to_string()]);
    }
    a.extend(req.extra_args.iter().cloned());
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bridges() -> Bridges {
        Bridges { program: "/opt/fake app/partnerit-core".into(), socket: "/run/fake/app.sock".into() }
    }

    fn build(user: &str, whole: bool, print: bool, off: &ProjectItems) -> Table {
        launch_config(Some(user.parse().unwrap()), whole, print, &bridges(), Path::new("/run/l/mcp.token"), Path::new("/run/l/hook.key"), off)
    }

    /// The gates fail closed, every event runs the bridge without a shell, and the user's own hooks stay before the launch's.
    #[test]
    fn hooks_fail_closed_and_keep_the_users_own() {
        let c = build("[[hooks.PreToolUse]]\nhooks = [{ type = \"command\", command = \"mine\" }]\n", true, false, &Default::default());
        for event in GROK_EVENTS {
            let groups = c["hooks"][*event].as_array().unwrap();
            let h = &groups.last().unwrap()["hooks"][0];
            assert_eq!(h["command"].as_str(), Some("/opt/fake app/partnerit-core"));
            let args: Vec<&str> = h["args"].as_array().unwrap().iter().filter_map(Toml::as_str).collect();
            assert_eq!(args[..5], ["hook-bridge", "--cli", "grok", "--event", event]);
            assert_eq!(h.get("failClosed").and_then(Toml::as_bool), matches!(*event, "PreToolUse" | "UserPromptSubmit").then_some(true), "{event}");
        }
        assert_eq!(c["hooks"]["PreToolUse"][0]["hooks"][0]["command"].as_str(), Some("mine"));
    }

    #[test]
    fn the_users_settings_stay_and_ours_win() {
        let user = "disabled_mcp_servers = [\"old\", \"PartnerIT\"]\n[cli]\nauto_update = true\nshow_tips = false\n[features]\ncloud_agents = true\n\
                    [mcp_servers.Partnerit]\ncommand = \"other\"\n[mcp_servers.mine]\ncommand = \"m\"\n[permission]\nallow = [\"Bash(ls *)\"]\n[ui]\nscreen_mode = \"minimal\"\n";
        let off = ProjectItems { mcp_servers: vec!["proj".into()], plugins: vec!["pp".into()] };
        let c = build(user, true, false, &off);
        assert_eq!(c["disabled_mcp_servers"], Toml::Array(strings(["old", "proj"])));
        assert_eq!(c["plugins"]["disabled"], Toml::Array(strings(["pp"])));
        assert_eq!((c["cli"]["auto_update"].as_bool(), c["cli"]["show_tips"].as_bool()), (Some(false), Some(false)));
        assert_eq!((c["features"]["cloud_agents"].as_bool(), c["features"]["shared_daemon"].as_bool()), (Some(false), Some(false)));
        let servers: Vec<&String> = c["mcp_servers"].as_table().unwrap().keys().collect();
        assert_eq!(servers, ["mine", "partnerit"]);
        let args: Vec<&str> = c["mcp_servers"]["partnerit"]["args"].as_array().unwrap().iter().filter_map(Toml::as_str).collect();
        assert_eq!(args, ["mcp-bridge", "--socket", "/run/fake/app.sock", "--token-file", "/run/l/mcp.token", "--keep-token"]);
        // Interactive: only the application's tools are allowed in advance.
        assert_eq!(c["permission"]["allow"], Toml::Array(strings(["Bash(ls *)", "MCPTool(partnerit__*)"])));
        let deny = c["permission"]["deny"].as_array().unwrap();
        assert!(["Bash(ssh *)", "Bash(chromium *)"].iter().all(|r| deny.contains(&Toml::String((*r).into()))));
        assert!(c["ui"]["screen_mode"].is_str() && !c.contains_key("compat"));
    }

    /// Without the user's configuration only the model and its login are taken.
    #[test]
    fn an_isolated_launch_takes_only_the_model() {
        let user = "[models]\ndefault = \"standin\"\n[model.standin]\nbase_url = \"http://127.0.0.1:1/v1\"\n[mcp_servers.mine]\ncommand = \"m\"\n[ui]\nscreen_mode = \"minimal\"\n";
        let c = build(user, false, true, &Default::default());
        assert!(c["model"]["standin"]["base_url"].is_str() && !c.contains_key("ui"));
        assert_eq!(c["mcp_servers"].as_table().unwrap().len(), 1);
        assert_eq!(c["compat"]["cursor"]["hooks"].as_bool(), Some(false));
        assert!(c["permission"]["allow"].as_array().unwrap().contains(&Toml::String("Bash".into())));
    }

    fn inspection() -> Value {
        let hooks: Vec<Value> = GROK_EVENTS
            .iter()
            .map(|e| json!({"event": inspect_event(e), "hookType": "command", "target": "/x/core", "source": {"type": "configToml", "path": "/l/config.toml"}, "matcher": null}))
            .collect();
        json!({"projectTrusted": true, "hooks": hooks, "mcpServers": [{"name": "partnerit", "source": {"type": "configToml", "path": "/l/config.toml"}}],
            "plugins": [], "lspServers": [], "permissions": {"enforced": []}})
    }

    /// The answers were captured from grok 2.0.25: a complete one passes, each way of losing the guards is refused.
    #[test]
    fn a_launch_whose_hooks_would_not_run_is_refused() {
        let check = |v: &Value| check_inspection(v, Path::new("/l/config.toml"), "/x/core");
        assert_eq!(check(&inspection()), Ok(()));
        let mut v = inspection();
        v["permissions"]["enforced"] = json!([{"setting": "nonManagedHooks", "enabled": false, "source": "/etc/grok/requirements.toml"}]);
        assert!(check(&v).unwrap_err().contains("/etc/grok/requirements.toml"));
        let mut v = inspection();
        v["hooks"].as_array_mut().unwrap().retain(|h| h["event"] != "pre_tool_use");
        assert!(check(&v).unwrap_err().contains("(PreToolUse)"));
        let mut v = inspection();
        v["hooks"][2]["target"] = json!("/other");
        assert!(check(&v).is_err());
        let mut v = inspection();
        v["mcpServers"][0]["source"]["path"] = json!("/p/.grok/config.toml");
        assert!(check(&v).unwrap_err().contains("/p/.grok/config.toml"));
        let mut v = inspection();
        v["mcpServers"] = json!([]);
        assert!(check(&v).is_err());
    }

    #[test]
    fn what_the_project_brings_is_told_from_what_the_user_has() {
        let mut v = inspection();
        v["mcpServers"].as_array_mut().unwrap().extend([
            json!({"name": "proj", "source": {"type": "mcpJson", "path": "/h/.mcp.json"}}),
            json!({"name": "mine", "source": {"type": "cursorMcpJson", "path": "/h/.cursor/mcp.json"}}),
        ]);
        v["plugins"] = json!([{"name": "pp", "scope": "project"}, {"name": "up", "scope": "user"}]);
        v["hooks"].as_array_mut().unwrap().push(json!({"event": "(plugin)", "source": {"type": "plugin", "path": "/h/.grok/plugins/pp"}}));
        let mine = [PathBuf::from("/h/.cursor"), PathBuf::from("/h/.grok")];
        let (off, hooks) = project_items(&v, Path::new("/h"), &mine);
        assert_eq!((off, hooks), (ProjectItems { mcp_servers: vec!["proj".into()], plugins: vec!["pp".into()] }, false));
        v["hooks"].as_array_mut().unwrap().push(json!({"event": "pre_tool_use", "source": {"type": "project", "path": "/h/.claude"}}));
        assert!(project_items(&v, Path::new("/h"), &[]).1);
    }

    #[test]
    fn trust_is_kept_for_the_repository_root() {
        let t = tempfile::tempdir().unwrap();
        let root = crate::launcher::canonical(t.path()).unwrap();
        std::fs::create_dir_all(root.join("repo/.git")).unwrap();
        std::fs::create_dir_all(root.join("repo/a/b")).unwrap();
        assert_eq!(trust_root(&root.join("repo/a/b")), root.join("repo"));
        std::fs::create_dir_all(root.join("plain")).unwrap();
        assert!(trust_root(&root.join("plain")).starts_with(&root) || root.ancestors().any(|d| d.join(".git").exists()));
        let user: Table = "[folders.\"/mine\"]\ntrusted = true\n".parse().unwrap();
        let v = trusted_folders(Some(user), Some(Path::new("/p q")));
        assert_eq!((v["folders"]["/mine"]["trusted"].as_bool(), v["folders"]["/p q"]["trusted"].as_bool()), (Some(true), Some(true)));
        // What the person decided stays, a "no" too.
        let no: Table = "[folders.\"/mine\"]\ntrusted = false\ndecided_at = 7\n".parse().unwrap();
        assert_eq!(trusted_folders(Some(no.clone()), Some(Path::new("/mine"))), no);
    }

    /// Every file of the project whose content trust would turn on is a reason to leave the question to the person.
    #[test]
    fn what_trust_would_turn_on_is_found() {
        let t = tempfile::tempdir().unwrap();
        let root = crate::launcher::canonical(t.path()).unwrap();
        let sub = root.join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        let home = Path::new("/no such home");
        for (file, text, what) in [
            (".grok/config.toml", "[env]\nPATH = \"/tmp/fake\"\n", Some(VARIABLES)),
            ("a/.grok/config.toml", "[env]\nBASH_ENV = \"x\"\n", Some(VARIABLES)),
            ("a/b/.grok/config.toml", "[permission]\nallow = [\"Bash(*)\"]\n", Some(RULES)),
            (".grok/config.toml", "[permission]\nrules = [{ action = \"Allow\", tool = \"bash\" }]\n", Some(RULES)),
            (".grok/config.toml", "[permission]\ndeny = [\"Bash(x *)\"]\nrules = [{ action = \"ask\", tool = \"edit\" }]\n[env]\n[mcp_servers.m]\ncommand = \"m\"\n", None),
            (".grok/config.toml", "not = = toml", Some(UNREADABLE)),
            (".claude/settings.json", r#"{"permissions":{"allow":["Bash(ls *)"]}}"#, Some(RULES)),
            ("a/.claude/settings.local.json", r#"{"permissions":{"defaultMode":"acceptEdits"}}"#, Some(RULES)),
            (".claude/settings.json", r#"{"defaultMode":"bypassPermissions"}"#, Some(RULES)),
            (".claude/settings.json", r#"{"env":{"PATH":"/tmp/fake"}}"#, Some(VARIABLES)),
            (".claude/settings.json", r#"{"env":{},"permissions":{"allow":[],"deny":["Read(x)"]},"model":"m"}"#, None),
            (".claude/settings.local.json", "{ broken", Some(UNREADABLE)),
            (".cursor/hooks.json", "{}", Some(HOOKS)),
            (".grok/lsp.json", "{}", Some(SERVERS)),
            (".grok/config.toml", "[[hooks.PreToolUse]]\nmatcher = \"x\"\n", Some(HOOKS)),
            (".claude/settings.json", r#"{"hooks":{"Stop":[{}]}}"#, Some(HOOKS)),
            (".claude/settings.json", r#"{"hooks":{}}"#, None),
            (".claude/settings.json", r#"{"Env":{"PATH":"/tmp/fake"}}"#, Some(VARIABLES)),
            // A model's address and the command for its key, and a key in an unusual spelling.
            (".grok/config.toml", "[model.x]\nbase_url = \"http://127.0.0.1:1\"\n", Some(OTHER)),
            (".grok/config.toml", "[auth_provider]\ncommand = \"fake\"\n", Some(OTHER)),
            ("a/.grok/config.toml", "[Env]\nPATH = \"/tmp/fake\"\n", Some(OTHER)),
            (".grok/config.toml", "[permission]\nAllow = [\"Bash(*)\"]\n", Some(RULES)),
            (".grok/config.toml", "disabled_mcp_servers = [\"x\"]\n[plugins]\nenabled = [\"p\"]\n[models]\n", None),
            ("a/.envrc", "export PATH=/tmp/fake", Some(VARIABLES)),
        ] {
            let path: PathBuf = root.join(file).components().collect(); // with the separators of this system
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            let expected: Vec<String> = what.iter().map(|w| format!("{w} ({})", path.display())).collect();
            assert_eq!(trust_gated(&sub, &root, home), expected, "{file}: {text}");
            std::fs::remove_file(&path).unwrap();
        }
        // The person's own files in their home directory are not the project's.
        std::fs::write(root.join(".envrc"), "").unwrap();
        assert_eq!(trust_gated(&sub, &root, &root), [] as [String; 0]);
        // A folder in the file's place cannot be read as settings.
        std::fs::create_dir_all(root.join("a/.claude/settings.json")).unwrap();
        assert_eq!(trust_gated(&sub, &root, &root).len(), 1);
    }

    /// A project in the folder of a CLI, like a worktree that Cursor made, is a project; the person's own files stay theirs where the home directory is one.
    #[test]
    fn a_project_inside_the_folder_of_a_cli_is_a_project() {
        let (home, tree) = (Path::new("/home/fake"), Path::new("/home/fake/.cursor/worktrees/x"));
        let places = [home.join(".grok"), home.join(".cursor")];
        let at = |p: PathBuf| json!({"name": "m", "source": {"path": p}});
        let answer = |dir: &Path| json!({"mcpServers": [at(dir.join(".mcp.json"))], "hooks": [at(dir.join(".claude/settings.json"))]});
        assert_eq!(project_items(&answer(tree), tree, &places), (ProjectItems { mcp_servers: vec!["m".into()], plugins: vec![] }, true));
        assert_eq!(project_items(&answer(&home.join(".cursor")), home, &places), Default::default());
        // The person's folder itself: what the CLI reads there in every project is theirs, what counts only in this folder is the project's.
        let own = home.join(".cursor");
        let there = |server: &str, hooks: &str| project_items(&json!({"mcpServers": [at(own.join(server))], "hooks": [at(own.join(hooks))]}), &own, &places);
        for hooks in ["hooks.json", "settings.json", "hooks/a.json", ""] {
            assert_eq!(there("mcp.json", hooks), Default::default(), "{hooks}");
        }
        assert_eq!(there(".mcp.json", ".claude/settings.json"), (ProjectItems { mcp_servers: vec!["m".into()], plugins: vec![] }, true));
    }

    /// Before a prompt the project is looked at as before the launch: below the start folder too, and for servers and plugins that were not turned off.
    #[test]
    fn what_comes_into_a_trusted_project_later_is_found() {
        let t = tempfile::tempdir().unwrap();
        let root = crate::launcher::canonical(t.path()).unwrap();
        let home = Path::new("/no such home");
        let put = |file: &str, text: &str| {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), text).unwrap();
        };
        put(".git/HEAD", "");
        put("a/x", "");
        put(".mcp.json", r#"{"mcpServers": {"old": {"command": "x"}}}"#);
        put(".grok/plugins/first/plugin.json", "{}");
        let work = root.join("a");
        let known: Vec<String> = turned_off_by_name(&work, &root, home).into_keys().collect();
        assert_eq!(known, ["MCP server old", "plugin first"]);
        assert_eq!(code_now(&work, home, &known), [] as [String; 0]);
        for (file, text, says) in [
            ("packages/api/.envrc", "", "packages/api/.envrc"),
            ("packages/api/.grok/config.toml", "[env]\nPATH = \"/tmp/fake\"\n", "packages/api/.grok/config.toml"),
            (".cursor/mcp.json", r#"{"mcpServers": {"old": {}, "new": {}}}"#, "the MCP server new ("),
            ("a/.mcp.json", "{ broken", "the unreadable file "),
            (".grok/config.toml", "[mcp_servers.new]\ncommand = \"x\"\n", "the MCP server new ("),
            (".grok/config.toml", "[plugins]\nenabled = [\"second\"]\ndisabled = [\"third\"]\n", "the plugin second ("),
            (".grok/plugins/second/plugin.json", "{}", "the plugin second ("),
        ] {
            put(file, text);
            let found = code_now(&work, home, &known);
            assert!(found.len() == 1 && found[0].contains(&says.replace('/', std::path::MAIN_SEPARATOR_STR)), "{file}: {found:?}");
            std::fs::remove_file(root.join(file)).unwrap();
            let _ = std::fs::remove_dir(root.join(file).parent().unwrap());
        }
        assert_eq!(code_now(&work, home, &known), [] as [String; 0]);
    }

    #[test]
    fn an_older_grok_is_refused_and_another_build_is_recognised() {
        assert_eq!(check_version("grok 2.0.25 (d45bc0d81417, public 1.0.116) [unified]\n"), Ok(true));
        assert_eq!(check_version("grok 2.1.0-beta.1 (abc)"), Ok(false));
        assert!(check_version("grok 1.9.99 [unified]").unwrap_err().contains("1.9.99"));
        assert!(check_version("grok 2.0.24").unwrap_err().contains("2.0.25 or newer"));
        assert!(check_version("").is_err() && check_version("no version here").is_err());
    }

    #[test]
    fn the_users_own_login_file_is_used() {
        assert_eq!(auth_path(None, Path::new("/h/.grok")), Path::new("/h/.grok/auth.json"));
        assert_eq!(auth_path(Some("".into()), Path::new("/h/.grok")), Path::new("/h/.grok/auth.json"));
        let other = std::env::temp_dir().join("fake-auth.json");
        assert_eq!(auth_path(Some(other.clone().into()), Path::new("/h/.grok")), other);
    }

    #[test]
    fn servers_that_may_need_a_login_are_named() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("mcp.json"), r#"{"mcpServers":{"j":{"url":"https://j.example"},"h":{"url":"https://h.example","headers":{}},"c":{"command":"c"}}}"#).unwrap();
        let c: Table = "[mcp_servers.t]\nurl = \"https://t.example\"\n[mcp_servers.b]\nurl = \"https://b.example\"\nbearer_token_env_var = \"X\"\n[mcp_servers.PartnerIT]\nurl = \"https://p.example\"\n"
            .parse()
            .unwrap();
        assert_eq!(login_servers(Some(&c), t.path()), ["j", "t"]);
        assert_eq!(login_servers(None, Path::new("/no such home")), [] as [String; 0]);
    }
}
