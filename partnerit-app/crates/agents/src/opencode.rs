//! The OpenCode launch (design `docs/design/agent-clis-opencode.md`, checked against OpenCode 2.5.1).
//!
//! OpenCode takes everything the launch adds in two variables, so nothing is written into the user's files:
//!
//! - `OPENCODE_CONFIG_DIR` replaces the user's global configuration directory with `<launch>/opencode/config`. It holds
//!   the application's instructions as `AGENTS.md` (which also stops OpenCode's fallback to `~/.claude/CLAUDE.md`), and
//!   with the user's configuration ([`crate::LaunchRequest::user_config`]) copies of the user's settings files and
//!   links to the user's other entries (plugins, agents, commands, skills, themes), see [`bring_user_configuration`].
//! - `OPENCODE_CONFIG_CONTENT` is the inline configuration ([`inline_config`]), which outranks the user's files for settings: the guard
//!   plugin `<launch>/opencode/plugin/index.js` (`templates/opencode-plugin.js`), the application's MCP server, what is taken over from the
//!   project, the shell deny rules (an extra layer only: the plugin's pre-tool gate decides), the built-in browser and automations
//!   turned off.
//! - `OPENCODE_DISABLE_PROJECT_CONFIG=1` (and its second name): OpenCode reads no configuration of the project itself. What a project may bring
//!   is in [`crate::opencode_project`].
//!
//! `TMPDIR` moves into the launch directory (OpenCode's default `/tmp/opencode` is shared by every account), and
//! `OPENCODE_DISABLE_AUTOUPDATE=1`. `XDG_DATA_HOME` and `XDG_STATE_HOME` are left alone: overriding them breaks a version
//! manager's shims (probe P1: a mise shim installed OpenCode again into the scratch directory). The launch therefore
//! keeps the user's OpenCode database (which holds the login), log and raw shell output, as when the user runs OpenCode.
//! The test driver (`user_config: false`) gets a database of its own and no `~/.claude` skills or `CLAUDE.md`.
//!
//! Both modes use `--standalone`: by default every OpenCode command talks to one shared background service that does
//! not see the launch's environment.

use crate::opencode_project::{self, Project};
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
pub const PLUGIN_WAIT_MS: u64 = HOOK_DEADLINE_MS + 3000;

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
    /// What is taken over from the project ([`crate::opencode_project`]).
    pub project: &'a Project,
    /// The user's own removals of OpenCode's built-in plugins (`-opencode.…` entries of the user's global
    /// configuration), applied again after `opencode.*`.
    pub user_builtin_removals: &'a [String],
    /// The model, when set.
    pub model: Option<&'a str>,
}

/// The launch's inline configuration (`OPENCODE_CONFIG_CONTENT`).
///
/// - `plugins` starts with `opencode.*` (see the comment in the code), then the user's own removals of built-ins, then
///   the guard plugin.
/// - The application's MCP server has `codemode: false` (its tools must be direct tools with their own names in the
///   hook events and the audit) and `protocol: "legacy"` (`auto` first probes with `server/discover`, possibly in a
///   second process that would use up the one-time token).
/// - What was taken over from the project comes first, so the launch's own settings count over it: the model of the launch, and
///   the last permission rule that matches.
/// - `permissions`: the application's tools allowed, the shell deny rules of the other CLIs (they match the command
///   name only, case F, so the plugin decides), and the built-in browser turned off (the counterpart of Claude Code's
///   `--no-chrome`). OpenCode reads an agent's own rules after these, so the denials follow those of each agent of the project again.
/// - `"automations": false`: an automation's shell action runs later without asking again (probe P2).
pub fn inline_config(c: &InlineConfig) -> Value {
    let mut denials: Vec<Value> = DENIED_PROGRAMS
        .iter()
        .chain(DENIED_BROWSER_PROGRAMS)
        .chain(partnerit_mcp::DISPLAY_PROGRAMS)
        .map(|p| format!("{p} *"))
        .chain(["*tmux.sh*".to_string(), "*rdp.sh*".to_string()])
        .map(|r| json!({"action": "shell", "resource": r, "effect": "deny"}))
        .collect();
    denials.push(json!({"action": "browser", "resource": "*", "effect": "deny"}));
    let mut config = c.project.settings.clone();
    let mut permissions = config.get("permissions").and_then(Value::as_array).cloned().unwrap_or_default();
    permissions.push(json!({"action": format!("{MCP_SERVER_NAME}_*"), "resource": "*", "effect": "allow"}));
    permissions.extend(denials.iter().cloned());
    config.insert("permissions".into(), permissions.into());
    if !c.project.agents.is_empty() {
        let agents = config.entry("agents").or_insert_with(|| json!({}));
        for name in &c.project.agents {
            let mut own = agents[name].get("permissions").and_then(Value::as_array).cloned().unwrap_or_default();
            own.extend(denials.iter().cloned());
            agents[name]["permissions"] = own.into();
        }
    }
    // `opencode.*` first: a `"plugins": ["-*"]` of the user's also switches off OpenCode's built-in plugins, the MCP client
    // among them, so the application's MCP server would never start (orchestrator's model-free TUI probe,
    // 2026-12-15; the guard plugin itself still loaded). Entries apply in order and a later one re-enables, so this
    // brings back only the built-ins. Side effect: it would also bring back a built-in the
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
    config.insert("plugins".into(), plugins.into());
    config.insert("mcp".into(), json!({"servers": {MCP_SERVER_NAME: mcp_server(c.program, c.socket, c.token_file)}}));
    config.insert("automations".into(), json!(false));
    if let Some(m) = c.model {
        config.insert("model".into(), json!(m));
    }
    Value::Object(config)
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
                        let named = parsed.as_ref().and_then(|v| v.get("instructions")).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
                        found.instructions.extend(named.map(str::to_string));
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
    /// The user's `instructions`: OpenCode looks for the relative ones in the project.
    pub instructions: Vec<String>,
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

    let claude = req.user_config && !std::env::var("OPENCODE_DISABLE_CLAUDE_CODE").is_ok_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true"));
    let project = opencode_project::read(&opencode_project::Input {
        workdir: &req.workdir,
        home: &req.home,
        user_dir: &user_config_dir(&req.home),
        claude,
        texts: &root.join("project"),
        user_instructions: &user.instructions,
    })?;
    opencode_project::place(&config_dir, &project.files)?;
    warnings.extend(project.warnings.iter().cloned());

    let mut env = BTreeMap::new();
    env.insert("OPENCODE_CONFIG_DIR".to_string(), config_dir.to_string_lossy().into_owned());
    env.insert("TMPDIR".to_string(), tmp.to_string_lossy().into_owned());
    env.insert("OPENCODE_DISABLE_AUTOUPDATE".to_string(), "1".to_string());
    // The project's own configuration stays off; [`opencode_project`] says what is handed on. The second name goes first in OpenCode, so a
    // value of it in the core's environment would bring the project's configuration back.
    for name in ["OPENCODE_DISABLE_PROJECT_CONFIG", "OPENCODE_CONFIG_PROJECT_DISABLE"] {
        env.insert(name.to_string(), "1".to_string());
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
        project: &project,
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
}
