//! The launch of Pi (`pi`, earendil-works/pi-coding-agent; checked with 1.8.0), job-oltp.1.
//!
//! Pi has no hook configuration file and no MCP configuration option. Everything Claude Code gets from
//! `--mcp-config`, `--settings` hooks and `--append-system-prompt-file`, Pi gets from one extension generated per
//! launch (`<launch>/partnerit-pi.ts`, from `templates/pi-extension.ts`) and loaded with `-e`: it registers the
//! application's MCP server with Pi's built-in MCP client and runs `<program> hook-bridge --cli pi …` for the gate and
//! the other events (design `docs/design/agent-clis-pi.md`, "Proposed implementation").
//!
//! Isolation: Pi runs with an agent directory of the launch (`--agent-dir <launch>/pi-agent`), sessions in the launch
//! (`--session-dir <launch>/pi-sessions`), `--no-approve` (nothing the project brings: `.pi/extensions`,
//! `.pi/mcp.json`, project skills, `SYSTEM.md`), and `TMPDIR=<launch>/tmp` (Pi's full-output files of truncated
//! results and its compiled copy of the extension). The user's credential files (`auth.json`, `mcp-auth.json`,
//! `oauth.json`, `models.json`) are symbolic links in that directory, in both modes, never copies: Pi writes token
//! refreshes through the link and locks the real file (Pi spike, Evidence 3), and the application never reads them.
//! With the user's configuration the user's resources are linked too, `settings.json` is copied with its relative
//! resource paths made absolute, and `mcp.json` is copied without a server named like the application's. The user's
//! own instructions (`AGENTS.md`, `CLAUDE.md`, `SYSTEM.md`, `APPEND_SYSTEM.md`), `trust.json` and sessions stay out.

use crate::{private_dir, symlink, write_private, LaunchRequest, PreparedLaunch, HOOK_DEADLINE_MS, MCP_SERVER_NAME};
use partnerit_mcp::bridge::{HOOK_SUBCOMMAND, MCP_SUBCOMMAND};
use partnerit_mcp::jsonc::strip_jsonc;
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};

/// Pi's agent directory inside a launch directory (`--agent-dir`).
pub const AGENT_DIR: &str = "pi-agent";
/// Pi's session directory inside a launch directory (`--session-dir`).
pub const SESSION_DIR: &str = "pi-sessions";
/// The generated extension inside a launch directory.
pub const EXTENSION_FILE: &str = "partnerit-pi.ts";

/// The user's credential files, linked into the launch's agent directory when they exist (both modes). Names found in
/// the Pi 1.8.0 binary.
pub const CREDENTIAL_FILES: &[&str] = &["auth.json", "mcp-auth.json", "oauth.json", "models.json"];

/// The user's own resources and installed packages, linked when the launch uses the user's configuration.
const RESOURCE_LINKS: &[&str] = &["extensions", "skills", "prompts", "themes", "keybindings.json", "npm", "git", "node_modules", "bin", "tools"];

/// Per-request timeout of the application's MCP server in Pi, in seconds. Pi's default of 60 s is shorter than the
/// application's own waits (a terminal run waits 100 s by default, a login 90 s, a held approval up to 10 minutes;
/// Pi spike, Evidence 4); the application enforces its own limits, so this only keeps Pi from giving up first.
const MCP_TIMEOUT_S: u64 = 3600;

/// The placeholder of the template that the launch replaces with the configuration JSON. The template stays valid
/// TypeScript (`/*LAUNCH_CONFIG*/ {}` is an empty object literal).
const CONFIG_PLACEHOLDER: &str = "/*LAUNCH_CONFIG*/ {}";

const TEMPLATE: &str = include_str!("../templates/pi-extension.ts");

/// The extension of one launch: the template with the configuration JSON in place of the placeholder. The
/// configuration holds paths and names only; the MCP token and the hook key stay in their own files, read by the
/// bridges. No environment variable of the application is involved (agent launches never get one).
pub fn extension(program: &Path, socket: &Path, key_file: &Path, token_file: &Path, agent_dir: &Path) -> String {
    let config = json!({
        "program": program,
        "socket": socket,
        "keyFile": key_file,
        "tokenFile": token_file,
        "deadlineMs": HOOK_DEADLINE_MS,
        "agentDir": agent_dir,
        "serverName": MCP_SERVER_NAME,
        "hookSubcommand": HOOK_SUBCOMMAND,
        "mcpSubcommand": MCP_SUBCOMMAND,
        "mcpTimeoutS": MCP_TIMEOUT_S,
    });
    debug_assert_eq!(TEMPLATE.matches(CONFIG_PLACEHOLDER).count(), 1, "the Pi extension template has one placeholder");
    TEMPLATE.replacen(CONFIG_PLACEHOLDER, &config.to_string(), 1)
}

/// The JSON configuration embedded in a generated extension (for tests and checks): the object on the `const CFG`
/// line.
pub fn embedded_config(extension: &str) -> Option<Value> {
    let line = extension.lines().find(|l| l.trim_start().starts_with("const CFG"))?;
    let start = line.find('{')?;
    let end = line.rfind(" as Config")?;
    serde_json::from_str(line[start..end].trim()).ok()
}

/// Pi's session id for a conversation: the conversation id when Pi accepts it (letters, digits, `.`, `_`, `-`;
/// starting and ending with a letter or digit, `pi --help` 1.8.0), else a short digest of it, so that the same
/// conversation always gets the same id.
pub fn session_id(conversation: &str) -> String {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    let bytes = conversation.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.iter().all(|&b| ok(b))
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    if valid {
        return conversation.to_string();
    }
    // FNV-1a, 64 bits: a stable name, not a security property.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("pit-{h:016x}")
}

/// The user's Pi agent directory: `PI_CODING_AGENT_DIR` of the launching process when set (a leading `~/` is the
/// user's home, as Pi reads it), else `<home>/.pi/agent`.
pub fn user_agent_dir(env_value: Option<&str>, home: &Path) -> PathBuf {
    match env_value.map(str::trim).filter(|v| !v.is_empty()) {
        Some("~") => home.to_path_buf(),
        // Windows (job-213): `~\` too, as Pi's `resolvePath` reads it there.
        Some(v) => match v.strip_prefix("~/").or_else(|| v.strip_prefix("~\\").filter(|_| cfg!(windows))) {
            Some(rest) => home.join(rest),
            None => PathBuf::from(v),
        },
        None => home.join(".pi").join("agent"),
    }
}

/// Whether an MCP server name is the application's: Pi compares names with `-` and `_` as the same character
/// (`mcp.md`, "Configuration rules"); case is ignored too, to be safe.
pub fn is_partnerit_name(name: &str) -> bool {
    name.replace('_', "-").eq_ignore_ascii_case(MCP_SERVER_NAME)
}

/// A resource entry of the user's `settings.json` made absolute against the user's agent directory, where Pi resolves
/// it (`settings.md`, "Resources"). The prefixes `!` (glob exclusion), `+` and `-` (exact inclusion and exclusion)
/// are kept; absolute paths, `~` paths and sources with a scheme (`npm:`, `git:`, `builtin:`, URLs: a `:` before any
/// `/`) are left as they are.
fn absolute_entry(entry: &str, base: &Path) -> String {
    let (prefix, rest) = match entry.chars().next() {
        Some(c @ ('!' | '+' | '-')) => (c.to_string(), &entry[1..]),
        _ => (String::new(), entry),
    };
    let has_scheme = rest.find(':').is_some_and(|i| !rest[..i].contains('/'));
    // Windows (job-213): a drive path (`C:\…`) counts as a scheme above and is kept; a path from the drive's root or a
    // share (`\…`) is absolute too, and `.\` is the current directory as `./` is.
    let windows = cfg!(windows);
    if rest.is_empty() || rest.starts_with('/') || (windows && rest.starts_with('\\')) || rest.starts_with('~') || has_scheme {
        return entry.to_string();
    }
    let rel = rest.strip_prefix("./").or_else(|| rest.strip_prefix(".\\").filter(|_| windows)).unwrap_or(rest);
    format!("{prefix}{}", base.join(rel).to_string_lossy())
}

/// The user's `settings.json` for the launch: the resource lists (`packages`, `extensions`, `skills`, `prompts`,
/// `themes`) with relative paths made absolute ([`absolute_entry`]); a package in the object form has its `source`
/// rewritten. Everything else is kept.
pub fn settings_for_launch(mut settings: Value, user_dir: &Path) -> Value {
    for key in ["packages", "extensions", "skills", "prompts", "themes"] {
        let Some(list) = settings.get_mut(key).and_then(Value::as_array_mut) else { continue };
        for item in list {
            match item {
                Value::String(s) => *s = absolute_entry(s, user_dir),
                Value::Object(m) if key == "packages" => {
                    if let Some(Value::String(s)) = m.get_mut("source") {
                        *s = absolute_entry(s, user_dir);
                    }
                }
                _ => {}
            }
        }
    }
    settings
}

/// The user's `mcp.json` without any server named like the application's ([`is_partnerit_name`]): Pi lets a file
/// entry replace a registered server of the same name silently (Pi spike, run E), so the application's tools would
/// disappear. Returns the file and the names removed.
pub fn mcp_for_launch(mut mcp: Value) -> (Value, Vec<String>) {
    let mut removed = Vec::new();
    if let Some(servers) = mcp.get_mut("mcpServers").and_then(Value::as_object_mut) {
        removed = servers.keys().filter(|k| is_partnerit_name(k)).cloned().collect();
        for k in &removed {
            servers.remove(k);
        }
    }
    (mcp, removed)
}

/// Reads a JSON file of the user's agent directory (plain JSON; comments and trailing commas tolerated). `Ok(None)`
/// when it does not exist; `Err` with the reason when it cannot be read or parsed.
fn read_json(path: &Path) -> Result<Option<Value>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<Value>(&strip_jsonc(&text)).map(Some).map_err(|e| format!("not valid JSON: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}", e.kind())),
    }
}

/// Whether something (a file, a directory or a link, even a dangling one) is at `path`.
fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Fills the launch for Pi and returns its arguments. `dir` is the launch directory (already holding `mcp.token` and
/// `hook.key`), `print` the prompt of a print launch. The arguments are complete: the model, `req.extra_args`, and for
/// a print launch `--` and the prompt last (an interactive launch's initial prompt comes inside `extra_args` as
/// `["--", prompt]`).
pub(crate) fn prepare(
    launch: &mut PreparedLaunch,
    req: &LaunchRequest,
    dir: &Path,
    token_file: &Path,
    key_file: &Path,
    print: Option<&str>,
) -> io::Result<Vec<String>> {
    let agent_dir = dir.join(AGENT_DIR);
    let session_dir = dir.join(SESSION_DIR);
    let tmp = dir.join("tmp");
    for d in [&agent_dir, &session_dir, &tmp] {
        private_dir(d)?;
    }
    let instructions = dir.join("instructions.md");
    write_private(&instructions, req.instructions().as_bytes())?;
    let ext = dir.join(EXTENSION_FILE);
    write_private(&ext, extension(&req.bridges.program, &req.bridges.socket, key_file, token_file, &agent_dir).as_bytes())?;

    let env_dir = std::env::var("PI_CODING_AGENT_DIR").ok();
    let user_dir = user_agent_dir(env_dir.as_deref(), &req.home);
    for name in CREDENTIAL_FILES {
        let src = user_dir.join(name);
        if exists(&src) {
            symlink(&src, &agent_dir.join(name))?;
        }
    }
    if req.user_config {
        user_configuration(launch, &user_dir, &agent_dir)?;
    }

    let mut a: Vec<String> = Vec::new();
    if print.is_some() {
        a.push("-p".into());
    }
    let path = |p: &Path| p.to_string_lossy().into_owned();
    a.extend([
        "--agent-dir".into(),
        path(&agent_dir),
        "--session-dir".into(),
        path(&session_dir),
        "--session-id".into(),
        session_id(req.conversation.as_str()),
        "--no-approve".into(),
        // Passed in both modes: it survives a user's `"-builtin:mcp"` setting (Pi spike, run G) and is needed after
        // `--no-extensions`.
        "-e".into(),
        "builtin:mcp".into(),
        "-e".into(),
        path(&ext),
        "--append-system-prompt".into(),
        path(&instructions),
    ]);
    if !req.user_config {
        a.extend(["--no-extensions".into(), "--no-skills".into(), "--no-prompt-templates".into(), "--no-themes".into()]);
    }
    if let Some(m) = &req.model {
        a.extend(["--model".into(), m.clone()]);
    }
    a.extend(req.extra_args.iter().cloned());
    if let Some(p) = print {
        a.extend(["--".into(), p.to_string()]);
    }
    launch.env.insert("PI_SKIP_VERSION_CHECK".into(), "1".into());
    launch.env.insert("TMPDIR".into(), path(&tmp));
    if cfg!(windows) {
        // Node.js takes its temporary directory from TEMP and TMP on Windows, not TMPDIR (job-213): Pi's full-output
        // files of truncated results stay in the launch directory there too.
        launch.env.insert("TEMP".into(), path(&tmp));
        launch.env.insert("TMP".into(), path(&tmp));
    }
    Ok(a)
}

/// The user's configuration in the launch's agent directory: links to the user's resources, a copy of `settings.json`
/// with absolute resource paths, and a copy of `mcp.json` without the application's server name. A JSON file that
/// cannot be read is left out with a warning. Nothing is written under the user's directory.
fn user_configuration(launch: &mut PreparedLaunch, user_dir: &Path, agent_dir: &Path) -> io::Result<()> {
    for name in RESOURCE_LINKS {
        let src = user_dir.join(name);
        if exists(&src) {
            symlink(&src, &agent_dir.join(name))?;
        }
    }
    // Copies, not links: Pi rewrites `settings.json` itself (`/settings`, model changes), so a copy keeps those
    // writes in the launch. `mcp.json` may hold the user's server headers: the copy lies in the 0700 launch directory
    // only while the launch runs and is never logged (as Copilot's `mcp-config.json`).
    let settings = user_dir.join("settings.json");
    match read_json(&settings) {
        Ok(Some(v)) => write_private(&agent_dir.join("settings.json"), &serde_json::to_vec_pretty(&settings_for_launch(v, user_dir))?)?,
        Ok(None) => {}
        Err(why) => launch.warnings.push(format!(
            "your Pi settings file {} could not be read ({why}), so this launch runs without your Pi settings",
            settings.display()
        )),
    }
    let mcp = user_dir.join("mcp.json");
    match read_json(&mcp) {
        Ok(Some(v)) => {
            let (v, removed) = mcp_for_launch(v);
            for name in removed {
                launch.warnings.push(format!(
                    "your Pi MCP file {} defines a server named {name}, which would replace the application's own server; it is left out of this launch",
                    mcp.display()
                ));
            }
            write_private(&agent_dir.join("mcp.json"), &serde_json::to_vec_pretty(&v)?)?;
        }
        Ok(None) => {}
        Err(why) => launch.warnings.push(format!(
            "your Pi MCP file {} could not be read ({why}), so your own MCP servers are not loaded in this launch",
            mcp.display()
        )),
    }
    Ok(())
}

/// The credential files of a Pi launch directory that are no longer symbolic links (Pi wrote a file in place of the
/// link, for example by a rename in a later version): such a file may hold a refreshed token that the user's own file
/// does not have, and it goes with the launch directory. Only the kind of each entry is read, never its content.
/// The caller warns before the launch directory is removed.
pub fn replaced_credential_links(launch_dir: &Path) -> Vec<PathBuf> {
    CREDENTIAL_FILES
        .iter()
        .map(|n| launch_dir.join(AGENT_DIR).join(n))
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| !still_linked(p, &m)))
        .collect()
}

/// Whether a credential entry of the launch is still the link the launch made: a symbolic link on Unix; on Windows a
/// hard link (job-213), which has at least two names while it is the user's file, and one when Pi wrote a new file in
/// its place.
#[cfg(not(windows))]
fn still_linked(_path: &Path, m: &std::fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

#[cfg(windows)]
fn still_linked(path: &Path, m: &std::fs::Metadata) -> bool {
    m.is_dir() || crate::win::link_count(path).is_some_and(|n| n >= 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_follow_pis_rule() {
        assert_eq!(session_id("conv-fake-1"), "conv-fake-1");
        assert_eq!(session_id("a.b_c-9"), "a.b_c-9");
        for bad in ["conv:fake", "-conv", "conv-", "", "_x_"] {
            let id = session_id(bad);
            assert!(id.starts_with("pit-") && id.len() == 20, "{bad}: {id}");
            assert_eq!(id, session_id(bad), "stable");
        }
        assert_ne!(session_id("a:b"), session_id("a:c"));
    }

    #[test]
    fn the_user_agent_dir() {
        let home = Path::new("/home/u");
        assert_eq!(user_agent_dir(None, home), Path::new("/home/u/.pi/agent"));
        assert_eq!(user_agent_dir(Some(""), home), Path::new("/home/u/.pi/agent"));
        assert_eq!(user_agent_dir(Some("/srv/pi"), home), Path::new("/srv/pi"));
        assert_eq!(user_agent_dir(Some("~/cfg/pi"), home), Path::new("/home/u/cfg/pi"));
    }

    #[test]
    fn partnerit_like_names() {
        for n in ["partnerit", "PartnerIT", "PARTNERIT"] {
            assert!(is_partnerit_name(n), "{n}");
        }
        for n in ["partnerit-tools", "partner-it", "other"] {
            assert!(!is_partnerit_name(n), "{n}");
        }
        let (v, removed) = mcp_for_launch(json!({"mcpServers": {"PartnerIT": {"command": "x"}, "docs": {"url": "https://example.org/mcp"}}}));
        assert_eq!(removed, ["PartnerIT"]);
        assert_eq!(v, json!({"mcpServers": {"docs": {"url": "https://example.org/mcp"}}}));
    }

    #[test]
    fn resource_paths_become_absolute() {
        let base = Path::new("/home/u/.pi/agent");
        // The joined form of this system (a `\` before the entry on Windows), as Pi's `path.resolve` gives it there.
        let j = |r: &str| base.join(r).to_string_lossy().into_owned();
        let s = json!({
            "packages": ["npm:@example/tools", "git:github.com/example/x", "./local-pkg", {"source": "pkgs/one", "extensions": ["a.ts"]}],
            "extensions": ["my-ext.ts", "!old/*.ts", "+keep.ts", "-drop.ts", "-builtin:mcp", "/abs/e.ts", "~/e.ts", "https://example.org/e.ts"],
            "skills": ["skills-extra"],
            "defaultProvider": "anthropic",
        });
        let v = settings_for_launch(s, base);
        assert_eq!(
            v["packages"],
            json!(["npm:@example/tools", "git:github.com/example/x", j("local-pkg"), {"source": j("pkgs/one"), "extensions": ["a.ts"]}])
        );
        assert_eq!(
            v["extensions"],
            json!([
                j("my-ext.ts"),
                format!("!{}", j("old/*.ts")),
                format!("+{}", j("keep.ts")),
                format!("-{}", j("drop.ts")),
                "-builtin:mcp",
                "/abs/e.ts",
                "~/e.ts",
                "https://example.org/e.ts"
            ])
        );
        assert_eq!(v["skills"], json!([j("skills-extra")]));
        assert_eq!(v["defaultProvider"], "anthropic");
    }

    #[test]
    fn the_extension_embeds_valid_json_with_paths_only() {
        let e = extension(
            Path::new("/opt/p it/partnerit-core"),
            Path::new("/run/sock/app.sock"),
            Path::new("/run/l/hook.key"),
            Path::new("/run/l/mcp.token"),
            Path::new("/run/l/pi-agent"),
        );
        assert!(!e.contains(CONFIG_PLACEHOLDER));
        let c = embedded_config(&e).expect("the config line parses");
        assert_eq!(c["program"], "/opt/p it/partnerit-core");
        assert_eq!(c["keyFile"], "/run/l/hook.key");
        assert_eq!(c["tokenFile"], "/run/l/mcp.token");
        assert_eq!(c["serverName"], MCP_SERVER_NAME);
        assert_eq!(c["deadlineMs"], HOOK_DEADLINE_MS);
        assert!(!e.contains("PARTNERIT_"), "no environment variable of the application");
    }
}
