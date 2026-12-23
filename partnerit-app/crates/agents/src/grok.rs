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
//! about the folder first and quits on "No", so no session runs without them. The launch answers that question in its
//! own `trusted_folders.toml` when the project brings no hooks and no language servers of its own; otherwise the person
//! decides. In print mode the launch's hooks run without trust and what the project brings stays out, so the folder is never
//! trusted there. The project's MCP servers and plugins are turned off by name in both.
//!
//! Before the launch is handed over, `grok inspect --json` (no model call, starts nothing) must list every hook of the
//! launch as grok's own configuration has it ([`check_inspection`]). The launch is refused when an organisation's policy holds back hooks that
//! are not its own (`allow_managed_hooks_only`: grok then runs none of the launch's hooks, and says nothing), and when the
//! project defines an MCP server named like the application's, which would replace it.
//!
//! grok counts a hook as Claude Code's when the path of its configuration has a folder `.claude`, and lists it as disabled when
//! `compat.claude.hooks` is off. The check above then refuses the launch; launch directories are never in such a folder.
//!
//! Left out on purpose: the user's personal instructions (`AGENTS.md`, `rules/`), as for the other CLIs, the sessions,
//! and `disabled-hooks` (its entries name places in the user's home).

use crate::{private_dir, symlink, write_private, Bridges, LaunchRequest, PreparedLaunch, HOOK_DEADLINE_MS, HOOK_TIMEOUT_S, MCP_SERVER_NAME};
use partnerit_mcp::bridge::MCP_SUBCOMMAND;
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

/// `trusted_folders.toml`: the user's own entries, and `folder` when it is given.
fn trusted_folders(user: Option<Table>, folder: Option<&Path>) -> Table {
    let mut t = user.unwrap_or_default();
    if let Some(folder) = folder {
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
/// Files in `user_places` belong to the user, also when the project is the user's home directory.
pub fn project_items(answer: &Value, root: &Path, user_places: &[PathBuf]) -> (ProjectItems, bool) {
    let of_project = |p: &Path| p.starts_with(root) && !user_places.iter().any(|u| p.starts_with(u));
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

/// Whether the project has a Cursor hook file, which `grok inspect` does not list.
fn cursor_hooks(workdir: &Path, root: &Path, home: &Path) -> bool {
    let start = crate::launcher::canonical(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    start.ancestors().take_while(|d| d.starts_with(root)).any(|d| d != home && d.join(".cursor").join("hooks.json").exists())
}

/// Runs `grok inspect --json` in `workdir` with the launch's environment.
fn inspect(program: &Path, env: &BTreeMap<String, String>, env_remove: &[String], workdir: &Path) -> io::Result<Value> {
    let fail = |why: String| {
        io::Error::other(format!(
            "the launch was refused because PartnerIT could not check that Grok Build will run its guard hooks: {why}. Check that Grok \
             Build is installed and works (`grok --version`; 2.0.25 or newer), then start the agent again."
        ))
    };
    if !workdir.is_dir() {
        return Err(fail(format!("the working directory {} does not exist", workdir.display())));
    }
    let mut cmd = crate::launcher::command(program);
    cmd.args(["inspect", "--json"]).current_dir(workdir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    for k in env_remove {
        cmd.env_remove(k);
    }
    cmd.envs(env);
    let out = crate::cli_state::run_bounded(cmd, INSPECT_WAIT, INSPECT_MAX).map_err(|e| fail(format!("`grok inspect` could not be run ({e})")))?;
    match serde_json::from_str::<Value>(out.stdout.trim()) {
        Ok(v) if v.get("hooks").is_some_and(Value::is_array) => Ok(v),
        _ => Err(fail("`grok inspect --json` gave no list of hooks".into())),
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
    // The tokens of the user's MCP servers: grok renews them, and on Windows, where the launch can only make a hard link, a
    // renewed one would stay in the launch directory (see the module documentation), so there the servers ask for a login.
    let tokens = user_home.join("mcp_credentials.json");
    if cfg!(not(windows)) && tokens.is_file() {
        symlink(&tokens, &home.join("mcp_credentials.json"))?;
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
    }

    launch.env.insert("GROK_HOME".into(), home.to_string_lossy().into_owned());
    launch.env.insert("GROK_AUTH_PATH".into(), user_home.join("auth.json").to_string_lossy().into_owned());
    for (k, v) in [("GROK_DISABLE_AUTOUPDATER", "1"), ("GROK_SHARED_DAEMON", "0"), ("GROK_CLOUD_AGENTS", "0")] {
        launch.env.insert(k.into(), v.into());
    }

    let config = home.join("config.toml");
    let trust = home.join("trusted_folders.toml");
    let root = trust_root(&req.workdir);
    let build = |off: &ProjectItems| launch_config(user.clone(), req.user_config, print.is_some(), &req.bridges, token_file, key_file, off);
    // First as if the folder were trusted, so that grok lists what the project brings; it starts nothing.
    write_toml(&config, &build(&ProjectItems::default()))?;
    write_toml(&trust, &trusted_folders(None, Some(&root)))?;
    let program = req.bridges.program.to_string_lossy();
    let seen = inspect(&req.program, &launch.env, &launch.env_remove, &req.workdir)?;
    let refused = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, why);
    check_inspection(&seen, &config, &program).map_err(refused)?;
    let real_home = crate::launcher::canonical(&req.home).unwrap_or_else(|_| req.home.clone());
    let mut user_places = vec![home.clone(), user_home.clone()];
    user_places.extend([&req.home, &real_home].into_iter().flat_map(|h| [".grok", ".claude", ".claude.json", ".cursor", ".codex", ".agents"].map(|d| h.join(d))));
    let (off, hooks) = project_items(&seen, &root, &user_places);
    let hooks = hooks || cursor_hooks(&req.workdir, &root, &real_home);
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
        let user_trust = if req.user_config { user_table(&user_home, "trusted_folders.toml", &mut launch.warnings) } else { None };
        write_toml(&trust, &trusted_folders(user_trust, (!hooks).then_some(root.as_path())))?;
        if hooks {
            launch.warnings.push(
                "the project brings hooks or language servers of its own, so Grok Build may ask whether you trust the folder; its answer \"Yes\" also runs what the project brings".into(),
            );
        }
    }
    // Again with the files as the CLI will read them.
    check_inspection(&inspect(&req.program, &launch.env, &launch.env_remove, &req.workdir)?, &config, &program).map_err(refused)?;

    let mut a = Vec::new();
    if let Some(p) = print {
        // Right after `-p`: grok reads a word after another option as a subcommand when it is named like one.
        a.extend(["-p".to_string(), p.to_string()]);
    }
    if let Some(m) = &req.model {
        a.extend(["-m".to_string(), m.clone()]);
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
        assert_eq!(c["mcp_servers"]["partnerit"]["args"][4].as_str(), Some("/run/l/mcp.token"));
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
    }
}
