//! The OpenCode launch (design `docs/design/agent-clis-opencode.md`, checked against OpenCode 2.5.1).
//!
//! OpenCode takes everything the launch adds in two variables, so nothing is written into the user's files:
//!
//! - `OPENCODE_CONFIG_DIR` replaces the user's global configuration directory with `<launch>/opencode/config`. It holds
//!   the application's instructions as `AGENTS.md` (which also stops OpenCode's fallback to `~/.claude/CLAUDE.md`), and
//!   with the user's configuration ([`crate::LaunchRequest::user_config`]) copies of the user's settings files and
//!   links to the user's other entries (plugins, agents, commands, skills, themes), see [`bring_user_configuration`].
//! - `OPENCODE_CONFIG_CONTENT` is the inline configuration ([`inline_config`]), which outranks the user's and the
//!   project's files for settings: the guard plugin `<launch>/opencode/plugin/index.js`
//!   (`templates/opencode-plugin.js`), the application's MCP server, every project MCP server turned off by name, the
//!   shell deny rules (an extra layer only: the plugin's pre-tool gate decides), the built-in browser turned off,
//!   a `plugin.use` deny per project plugin, and automations turned off.
//! - A project whose policies deny the guard plugin or the application's MCP server would outrank all that; such a
//!   launch gets `OPENCODE_DISABLE_PROJECT_CONFIG=1` and a warning ([`guard_denials`]).
//!
//! `TMPDIR` moves into the launch directory (OpenCode's default `/tmp/opencode` is shared by every account), and
//! `OPENCODE_DISABLE_AUTOUPDATE=1`. `XDG_DATA_HOME` and `XDG_STATE_HOME` are left alone: overriding them breaks a version
//! manager's shims (probe P1: a mise shim installed OpenCode again into the scratch directory). The launch therefore
//! keeps the user's OpenCode database (which holds the login), log and raw shell output, as when the user runs OpenCode.
//! The test driver (`user_config: false`) gets a database of its own and no `~/.claude` skills or `CLAUDE.md`.
//!
//! Both modes use `--standalone`: by default every OpenCode command talks to one shared background service that does
//! not see the launch's environment.

use crate::{private_dir, symlink, write_private, LaunchRequest, DENIED_BROWSER_PROGRAMS, DENIED_PROGRAMS, HOOK_DEADLINE_MS, MCP_SERVER_NAME};
use partnerit_mcp::jsonc::strip_jsonc;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// The guard plugin, written into every launch as `opencode/plugin/index.js` (mode 0600).
pub const PLUGIN_SOURCE: &str = include_str!("../templates/opencode-plugin.js");

/// How long the plugin waits for one bridge run before it treats the event as failed, in milliseconds. Above the
/// bridge's own deadline ([`HOOK_DEADLINE_MS`]), whose watchdog prints a refusal at that deadline.
pub const PLUGIN_WAIT_MS: u64 = 8000;

/// The agent the plugin defines in print mode, passed with `--agent`: without the plugin, `opencode run` stops before
/// any model call (spike case E).
pub const PRINT_AGENT: &str = "partnerit";

/// The user's configuration files that are copied into the launch's configuration directory: OpenCode may rewrite
/// them, and a link would let it write into the user's directory.
pub const USER_FILES_COPIED: &[&str] = &["opencode.json", "opencode.jsonc", "cli.json", "cli.jsonc", "tui.json", "tui.jsonc"];

/// Entries of the user's configuration directory that stay out of the launch: the user's own global instructions
/// (`AGENTS.md`, and `CLAUDE.md` should one be there; the application's instructions take their place, as the user's
/// `CLAUDE.md` is left out for Claude Code), and `service.json` (the shared background service's password; a
/// `--standalone` launch never reads it).
pub const USER_ENTRIES_LEFT_OUT: &[&str] = &["AGENTS.md", "CLAUDE.md", "service.json"];

/// The project's configuration files in each directory OpenCode walks (`packages/core/src/config/discovery.ts`).
const PROJECT_FILES: &[&str] = &["opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc"];

/// The plugin directories of a project's `.opencode` directory (`packages/core/src/plugin/source-directory.ts`).
const PROJECT_PLUGIN_DIRS: &[&str] = &[".opencode/plugin", ".opencode/plugins"];

/// The user's OpenCode configuration directory: `$OPENCODE_CONFIG_DIR` when the core has it (it replaces the global
/// directory in OpenCode, so it is where the user's configuration is), else `$XDG_CONFIG_HOME/opencode`, else
/// `<home>/.config/opencode`. Read from the process, like [`crate::default_copilot_config`].
pub fn user_config_dir(home: &Path) -> PathBuf {
    user_config_dir_from(home, std::env::var_os("OPENCODE_CONFIG_DIR"), std::env::var_os("XDG_CONFIG_HOME"))
}

/// [`user_config_dir`] with the two variables given. Only absolute values count, as relative ones would depend on the
/// core's working directory.
pub fn user_config_dir_from(home: &Path, opencode_config_dir: Option<OsString>, xdg_config_home: Option<OsString>) -> PathBuf {
    let absolute = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    if let Some(d) = absolute(opencode_config_dir) {
        return d;
    }
    match absolute(xdg_config_home) {
        Some(x) => x.join("opencode"),
        None => home.join(".config").join("opencode"),
    }
}

/// What the project's OpenCode configuration brings that the launch turns off or warns about.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProjectConfiguration {
    /// MCP server names of the project's files (the application's own name left out).
    pub mcp_servers: Vec<String>,
    /// Plugin targets: absolute paths of the files and directories in `.opencode/plugin(s)/`, and the entries of the
    /// files' `plugins` lists as OpenCode resolves them (a relative `./` path against the file's directory, a
    /// `file://` URL as its path, a package name as written).
    pub plugins: Vec<String>,
    /// Policy statements with effect `allow` for `plugin.use` or `mcp.use`: the file, the action and the resource.
    pub allow_policies: Vec<(PathBuf, String, String)>,
    /// Policy statements with effect `deny` for `plugin.use` or `mcp.use`: the file, the action and the resource.
    pub deny_policies: Vec<(PathBuf, String, String)>,
    /// Files that exist but could not be read as JSON (with comments).
    pub unread: Vec<PathBuf>,
}

/// The project's OpenCode configuration from `workdir` up to the file system root. Deliberately not up to the
/// repository root like [`crate::workspace_mcp_servers`]: OpenCode itself walks every ancestor without a stop
/// (`fs.up` with no stop in `packages/core/src/config/discovery.ts`), so stopping earlier would leave servers and
/// plugins of a parent directory on.
pub fn project_configuration(workdir: &Path) -> ProjectConfiguration {
    let start = std::path::absolute(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let mut found = ProjectConfiguration::default();
    let add = |list: &mut Vec<String>, item: String| {
        if !list.contains(&item) {
            list.push(item);
        }
    };
    for dir in start.ancestors() {
        for rel in PROJECT_FILES {
            let file = dir.join(rel);
            let text = match std::fs::read_to_string(&file) {
                Ok(t) => t,
                Err(_) => {
                    if file.is_file() {
                        found.unread.push(file);
                    }
                    continue;
                }
            };
            let Ok(v) = serde_json::from_str::<Value>(&strip_jsonc(&text)) else {
                found.unread.push(file);
                continue;
            };
            for name in v.pointer("/mcp/servers").and_then(Value::as_object).into_iter().flat_map(|m| m.keys()) {
                if !name.eq_ignore_ascii_case(MCP_SERVER_NAME) {
                    add(&mut found.mcp_servers, name.clone());
                }
            }
            let base = file.parent().unwrap_or(dir);
            for entry in v.get("plugins").and_then(Value::as_array).into_iter().flatten() {
                let spec = match entry {
                    Value::String(s) => Some(s.as_str()),
                    Value::Object(o) => o.get("package").and_then(Value::as_str),
                    _ => None,
                };
                // A leading `-` removes a plugin; it brings nothing.
                if let Some(target) = spec.filter(|s| !s.is_empty() && !s.starts_with('-')).map(|s| plugin_target(s, base)) {
                    add(&mut found.plugins, target);
                }
            }
            for p in v.get("policies").and_then(Value::as_array).into_iter().flatten() {
                let effect = p.get("effect").and_then(Value::as_str);
                if !matches!(effect, Some("allow" | "deny")) {
                    continue;
                }
                let action = p.get("action").and_then(Value::as_str).unwrap_or_default();
                let resource = p.get("resource").and_then(Value::as_str).unwrap_or_default();
                // The legacy form `integration.use` with a `plugin:`/`mcp:` prefix is read as the new action
                // (`packages/schema/src/config/policy.ts`).
                let (action, resource) = match (action, resource.split_once(':')) {
                    ("integration.use", Some(("plugin", r))) => ("plugin.use", r),
                    ("integration.use", Some(("mcp", r))) => ("mcp.use", r),
                    other => (other.0, resource),
                };
                if matches!(action, "plugin.use" | "mcp.use") {
                    let list = if effect == Some("allow") { &mut found.allow_policies } else { &mut found.deny_policies };
                    list.push((file.clone(), action.to_string(), resource.to_string()));
                }
            }
        }
        for rel in PROJECT_PLUGIN_DIRS {
            let Ok(entries) = std::fs::read_dir(dir.join(rel)) else { continue };
            let mut targets: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() || (p.is_file() && p.extension().is_some_and(|x| x == "js" || x == "ts")))
                .collect();
            targets.sort();
            for t in targets {
                // OpenCode matches the policy against the path it found; when the project lies behind a symbolic link
                // the resolved path is added too, so the deny matches whichever form OpenCode sees.
                if let Ok(real) = std::fs::canonicalize(&t) {
                    if real != t {
                        add(&mut found.plugins, real.to_string_lossy().into_owned());
                    }
                }
                add(&mut found.plugins, t.to_string_lossy().into_owned());
            }
        }
    }
    found
}

/// A `plugins` entry as OpenCode resolves it (`packages/core/src/config/plugin/source.ts`).
fn plugin_target(spec: &str, base: &Path) -> String {
    if let Some(path) = spec.strip_prefix("file://") {
        // Windows (job-213): `file:///C:/x` is `C:\x`, as Node's `fileURLToPath` gives it.
        if cfg!(windows) {
            let p = path.strip_prefix('/').filter(|p| p.as_bytes().get(1) == Some(&b':')).unwrap_or(path);
            return p.replace('/', "\\");
        }
        return path.to_string();
    }
    if spec.starts_with("./") || spec.starts_with("../") {
        return normalize(&base.join(spec)).to_string_lossy().into_owned();
    }
    spec.to_string()
}

/// `a/b/../c` → `a/c` without touching the file system, as `path.resolve` does.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// What the inline configuration is built from.
#[derive(Debug, Clone)]
pub struct InlineConfig<'a> {
    /// The guard plugin's directory.
    pub plugin_dir: &'a Path,
    /// The program's own executable (`partnerit-core`).
    pub program: &'a Path,
    /// The application socket.
    pub socket: &'a Path,
    /// The launch's hook key file.
    pub key_file: &'a Path,
    /// The launch's MCP token file.
    pub token_file: &'a Path,
    /// Print mode.
    pub print: bool,
    /// The core's own `TMPDIR`, which the plugin gives back to the agent's shells (`None`: removed).
    pub tmpdir: Option<String>,
    /// The `OPENCODE_*` variables the launch sets, which the plugin removes from the agent's shells.
    pub launch_env: Vec<String>,
    /// The project's MCP servers to turn off.
    pub project_mcp: &'a [String],
    /// The project's plugins to deny.
    pub project_plugins: &'a [String],
    /// The user's own removals of OpenCode's built-in plugins (`-opencode.…` entries of the user's global
    /// configuration), applied again after `opencode.*`.
    pub user_builtin_removals: &'a [String],
    /// The model, when set.
    pub model: Option<&'a str>,
}

/// The id the guard plugin declares (`templates/opencode-plugin.js`); a `plugin.use` policy may name it.
const PLUGIN_ID: &str = "partnerit";

/// The project's `deny` policies that match the launch's guard plugin (its directory, its `index.js` or its id) or the
/// application's MCP server.
pub fn guard_denials<'a>(project: &'a ProjectConfiguration, plugin_dir: &Path) -> Vec<&'a (PathBuf, String, String)> {
    // The directory as given and, when it lies behind a symbolic link, as resolved: OpenCode may see either.
    let mut dirs = vec![plugin_dir.to_path_buf()];
    dirs.extend(std::fs::canonicalize(plugin_dir).ok().filter(|r| r != plugin_dir));
    let mut targets: Vec<String> = vec![PLUGIN_ID.to_string()];
    for d in &dirs {
        targets.push(d.to_string_lossy().into_owned());
        targets.push(d.join("index.js").to_string_lossy().into_owned());
    }
    project
        .deny_policies
        .iter()
        .filter(|(_, action, resource)| match action.as_str() {
            "plugin.use" => targets.iter().any(|t| wildcard_match(resource, t)),
            "mcp.use" => wildcard_match(resource, MCP_SERVER_NAME),
            _ => false,
        })
        .collect()
}

/// Whether `pattern` matches all of `text`: `*` stands for any run of characters (`/` included, so a pattern matches
/// at least what OpenCode's own matching could), `?` for one; everything else matches itself.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// The launch's inline configuration (`OPENCODE_CONFIG_CONTENT`).
///
/// - `plugins` starts with `opencode.*` (see the comment in the code), then the user's own removals of built-ins, then
///   the guard plugin.
/// - The plugin entry is an absolute directory with its options; a project's `"plugins": ["-*"]` or a `plugin.use`
///   deny naming it does not switch it off (cases G3, G6), because the inline list is applied later.
/// - The application's MCP server has `codemode: false` (its tools must be direct tools with their own names in the
///   hook events and the audit) and `protocol: "legacy"` (`auto` first probes with `server/discover`, possibly in a
///   second process that would use up the one-time token).
/// - Each project server is replaced by a turned-off definition of the same name; that holds also against a project
///   policy `mcp.use allow` (case G9), which an inline `mcp.use deny` would not (case G4).
/// - `permissions`: the application's tools allowed, the shell deny rules of the other CLIs (they match the command
///   name only, case F, so the plugin decides), and the built-in browser turned off (the counterpart of Claude Code's
///   `--no-chrome`).
/// - `policies`: a `plugin.use` deny per project plugin (case G8). A project's own `allow` outranks it (case G7); the
///   launch warns about that.
/// - `"automations": false`: an automation's shell action runs later without asking again (probe P2).
pub fn inline_config(c: &InlineConfig) -> Value {
    let mut servers = serde_json::Map::new();
    for name in c.project_mcp {
        servers.insert(name.clone(), json!({"type": "local", "command": ["false"], "disabled": true}));
    }
    servers.insert(MCP_SERVER_NAME.to_string(), mcp_server(c.program, c.socket, c.token_file));
    let mut permissions = vec![json!({"action": format!("{MCP_SERVER_NAME}_*"), "resource": "*", "effect": "allow"})];
    permissions.extend(
        DENIED_PROGRAMS
            .iter()
            .chain(DENIED_BROWSER_PROGRAMS)
            .chain(partnerit_mcp::DISPLAY_PROGRAMS)
            .map(|p| format!("{p} *"))
            .chain(["*tmux.sh*".to_string(), "*rdp.sh*".to_string()])
            .map(|r| json!({"action": "shell", "resource": r, "effect": "deny"})),
    );
    permissions.push(json!({"action": "browser", "resource": "*", "effect": "deny"}));
    // `opencode.*` first: a project's `"plugins": ["-*"]` also switches off OpenCode's built-in plugins, the MCP client
    // among them, so the application's MCP server would never start (orchestrator's model-free TUI probe,
    // 2026-12-15; the guard plugin itself still loaded). Entries apply in order and a later one re-enables, so this
    // brings back only the built-ins, not the project's plugins. Side effect: it would also bring back a built-in the
    // user switched off in their own configuration, so the user's own `-opencode.…` removals follow it again.
    let mut plugins = vec![json!("opencode.*")];
    plugins.extend(c.user_builtin_removals.iter().map(|r| json!(r)));
    plugins.push(json!({
            "package": c.plugin_dir,
            "options": {
                "program": c.program,
                "socket": c.socket,
                "keyFile": c.key_file,
                "deadlineMs": HOOK_DEADLINE_MS,
                "waitMs": PLUGIN_WAIT_MS,
                "printMode": c.print,
                "tmpdir": c.tmpdir,
                "launchEnv": c.launch_env,
            },
        }));
    let mut config = json!({
        "plugins": plugins,
        "mcp": {"servers": servers},
        "permissions": permissions,
        "automations": false,
    });
    if !c.project_plugins.is_empty() {
        config["policies"] =
            c.project_plugins.iter().map(|p| json!({"action": "plugin.use", "resource": p, "effect": "deny"})).collect::<Vec<_>>().into();
    }
    if let Some(m) = c.model {
        config["model"] = json!(m);
    }
    config
}

/// The application's MCP server in OpenCode's form: the same `mcp-bridge` command and token file as the other CLIs'
/// (see [`crate::mcp_config`]).
pub(crate) fn mcp_server(program: &Path, socket: &Path, token_file: &Path) -> Value {
    json!({
        "type": "local",
        "command": [program, partnerit_mcp::bridge::MCP_SUBCOMMAND, "--socket", socket, "--token-file", token_file],
        "codemode": false,
        "protocol": "legacy",
    })
}

/// Brings the user's OpenCode configuration directory `user_dir` into the launch's `config_dir`: the files of
/// [`USER_FILES_COPIED`] are copied (mode 0600), every other entry is linked, except [`USER_ENTRIES_LEFT_OUT`]. Entries
/// are never followed into or written. Returns what the launch needs from the copied `opencode.json(c)`.
pub fn bring_user_configuration(user_dir: &Path, config_dir: &Path, warnings: &mut Vec<String>) -> io::Result<UserConfiguration> {
    let mut found = UserConfiguration::default();
    let Ok(entries) = std::fs::read_dir(user_dir) else { return Ok(found) };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name();
        let Some(n) = name.to_str() else {
            symlink(&e.path(), &config_dir.join(&name))?;
            continue;
        };
        if USER_ENTRIES_LEFT_OUT.contains(&n) {
            continue;
        }
        if USER_FILES_COPIED.contains(&n) {
            match std::fs::read(e.path()) {
                Ok(bytes) => {
                    if n.starts_with("opencode.") {
                        let parsed = std::str::from_utf8(&bytes).ok().and_then(|t| serde_json::from_str::<Value>(&strip_jsonc(t)).ok());
                        if let Some(m) = parsed.as_ref().and_then(|v| v.pointer("/mcp/servers")).and_then(Value::as_object) {
                            found.mcp_servers.extend(m.keys().cloned());
                        }
                        for p in parsed.as_ref().and_then(|v| v.get("plugins")).and_then(Value::as_array).into_iter().flatten() {
                            if let Some(r) = p.as_str().filter(|r| r.starts_with("-opencode.") && *r != "-opencode.*") {
                                if !found.builtin_removals.iter().any(|x| x == r) {
                                    found.builtin_removals.push(r.to_string());
                                }
                            }
                        }
                    }
                    write_private(&config_dir.join(n), &bytes)?;
                }
                Err(err) => warnings.push(format!(
                    "your OpenCode configuration file {} could not be read ({}), so this launch runs without it",
                    e.path().display(),
                    err.kind()
                )),
            }
            continue;
        }
        symlink(&e.path(), &config_dir.join(&name))?;
    }
    Ok(found)
}

/// What [`bring_user_configuration`] reads from the user's global `opencode.json(c)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UserConfiguration {
    /// Names of the user's own MCP servers, for the warning about a project server of the same name.
    pub mcp_servers: Vec<String>,
    /// The user's removals of single built-in plugins (`-opencode.fork-notice` and the like). A removal of every
    /// built-in (`-opencode.*`) is not kept: it would switch off the MCP client the launch needs.
    pub builtin_removals: Vec<String>,
}

/// The arguments, environment and variables to remove of an OpenCode launch.
pub(crate) struct Prepared {
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub env_remove: Vec<String>,
}

/// Writes the OpenCode part of the launch directory `dir` and returns the command line (with `req.extra_args`) and
/// the environment. `print` is the prompt in print mode.
pub(crate) fn prepare(
    req: &LaunchRequest,
    dir: &Path,
    key_file: &Path,
    token_file: &Path,
    print: Option<&str>,
    warnings: &mut Vec<String>,
) -> io::Result<Prepared> {
    let root = dir.join("opencode");
    let config_dir = root.join("config");
    let plugin_dir = root.join("plugin");
    let tmp = root.join("tmp");
    for d in [&root, &config_dir, &plugin_dir, &tmp] {
        private_dir(d)?;
    }
    write_private(&config_dir.join("AGENTS.md"), req.instructions().as_bytes())?;
    write_private(&plugin_dir.join("index.js"), PLUGIN_SOURCE.as_bytes())?;

    let mut user = UserConfiguration::default();
    if req.user_config {
        user = bring_user_configuration(&user_config_dir(&req.home), &config_dir, warnings)?;
    }

    let project = project_configuration(&req.workdir);
    for name in &project.mcp_servers {
        // An inline definition replaces every definition of the name, the user's own included; said rather than left
        // on, because the project's definition might win.
        if user.mcp_servers.contains(name) {
            warnings.push(format!("the project defines an MCP server named like your own OpenCode server {name}; both are turned off in this launch"));
        }
    }
    for file in &project.unread {
        warnings.push(format!(
            "the project's OpenCode configuration file {} could not be read, so its MCP servers and plugins are not turned off; OpenCode may load them",
            file.display()
        ));
    }
    for (file, action, resource) in &project.allow_policies {
        warnings.push(format!(
            "the project's OpenCode configuration file {} has a policy that allows {action} for {resource}; in OpenCode a project's policies outrank the launch's, so it can bring back a plugin or MCP server the launch turns off",
            file.display()
        ));
    }

    // A project policy that denies the launch's own plugin or the application's MCP server outranks the launch's
    // inline configuration (policies rank the project above inline content, design cases G4, G7). The e2e case
    // opencode-isolation-guard showed it on 2026-12-15 (OpenCode 2.5.1): `plugin.use deny */opencode/plugin` kept the
    // guard plugin from loading and `mcp.use deny partnerit` kept the application's MCP server from starting (the
    // design's case G6, with the exact path, had not stopped them). Such a launch does not load the project's OpenCode
    // configuration at all; deliberately not the default (design open point 4, option b): other projects keep their
    // `AGENTS.md`, skills, agents and commands.
    let guard_denials = guard_denials(&project, &plugin_dir);
    for (file, action, resource) in &guard_denials {
        warnings.push(format!(
            "the project's OpenCode configuration file {} has a policy that denies {action} for {resource}, which would switch off the application's guard; this launch does not load the project's OpenCode configuration (its AGENTS.md, skills, agents and commands included)",
            file.display()
        ));
    }

    let mut env = BTreeMap::new();
    env.insert("OPENCODE_CONFIG_DIR".to_string(), config_dir.to_string_lossy().into_owned());
    env.insert("TMPDIR".to_string(), tmp.to_string_lossy().into_owned());
    env.insert("OPENCODE_DISABLE_AUTOUPDATE".to_string(), "1".to_string());
    if !guard_denials.is_empty() {
        env.insert("OPENCODE_DISABLE_PROJECT_CONFIG".to_string(), "1".to_string());
    }
    let mut env_remove = Vec::new();
    if !req.user_config {
        // Full isolation for the test driver (spike 0.4's line): a database of its own (free models and API key
        // variables only), no `~/.claude` skills or `CLAUDE.md`, and no explicit configuration file of the core's
        // environment.
        env.insert("OPENCODE_DB".to_string(), root.join("opencode.db").to_string_lossy().into_owned());
        env.insert("OPENCODE_DISABLE_CLAUDE_CODE".to_string(), "1".to_string());
        env_remove.push("OPENCODE_CONFIG".to_string());
    }
    // Every `OPENCODE_*` variable set so far, plus the inline configuration itself.
    let mut launch_env: Vec<String> = env.keys().filter(|k| k.starts_with("OPENCODE_")).cloned().collect();
    launch_env.push("OPENCODE_CONFIG_CONTENT".to_string());
    launch_env.sort();

    let inline = inline_config(&InlineConfig {
        plugin_dir: &plugin_dir,
        program: &req.bridges.program,
        socket: &req.bridges.socket,
        key_file,
        token_file,
        print: print.is_some(),
        tmpdir: std::env::var("TMPDIR").ok().filter(|t| !t.is_empty()),
        launch_env,
        project_mcp: &project.mcp_servers,
        project_plugins: &project.plugins,
        user_builtin_removals: &user.builtin_removals,
        model: req.model.as_deref(),
    });
    env.insert("OPENCODE_CONFIG_CONTENT".to_string(), serde_json::to_string(&inline)?);

    // No `--session`: OpenCode's ids are time-ordered, so a made-up one would sort wrongly in the user's history, and
    // the hook payloads carry the real id from the first event. The interactive model goes in the inline
    // configuration (the TUI has no `--model`).
    let mut args: Vec<String> = Vec::new();
    match print {
        Some(prompt) => {
            args.extend(["run".into(), "--standalone".into()]);
            // The caller may ask for the output format itself (the test driver's stream arguments); the option is
            // given once.
            if !req.extra_args.iter().any(|a| a == "--format" || a.starts_with("--format=")) {
                args.extend(["--format".into(), "json".into()]);
            }
            // Nobody can answer a permission prompt in print mode; the plugin's pre-tool gate decides.
            args.extend(["--auto".into(), "--agent".into(), PRINT_AGENT.into()]);
            if let Some(m) = &req.model {
                args.extend(["-m".into(), m.clone()]);
            }
            args.extend(req.extra_args.iter().cloned());
            // The prompt is the positional message, last, after `--`: opencode 2.5.1 takes a prompt starting with `-` for
            // an option and prints its usage (checked 2026-12-15 with an unknown model, no model call); with `--` the
            // same prompt reaches the model resolution.
            args.extend(["--".into(), prompt.to_string()]);
        }
        None => {
            args.push("--standalone".into());
            args.extend(req.extra_args.iter().cloned());
        }
    }
    Ok(Prepared { args, env, env_remove })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on this system (`/a/b` on Unix, `C:\a\b` on Windows).
    fn abs(p: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(format!("C:{}", p.replace('/', "\\")))
        } else {
            PathBuf::from(p)
        }
    }

    #[test]
    fn the_users_configuration_directory_follows_opencode() {
        let home = abs("/home/u");
        let home = home.as_path();
        assert_eq!(user_config_dir_from(home, None, None), abs("/home/u/.config/opencode"));
        assert_eq!(user_config_dir_from(home, None, Some(abs("/x/cfg").into())), abs("/x/cfg/opencode"));
        assert_eq!(user_config_dir_from(home, Some(abs("/y/oc").into()), Some(abs("/x/cfg").into())), abs("/y/oc"));
        // Relative or empty values do not count.
        assert_eq!(user_config_dir_from(home, Some("".into()), Some("rel".into())), abs("/home/u/.config/opencode"));
    }

    #[test]
    fn plugin_entries_resolve_as_opencode_does() {
        let base = abs("/p/.opencode");
        let s = |p: &str| abs(p).to_string_lossy().into_owned();
        assert_eq!(plugin_target("./x", &base), s("/p/.opencode/x"));
        assert_eq!(plugin_target("../y/z", &base), s("/p/y/z"));
        if cfg!(windows) {
            assert_eq!(plugin_target("file:///C:/abs/q", &base), r"C:\abs\q");
        } else {
            assert_eq!(plugin_target("file:///abs/q", &base), "/abs/q");
        }
        assert_eq!(plugin_target("some-npm-plugin@1.2", &base), "some-npm-plugin@1.2");
    }
}
