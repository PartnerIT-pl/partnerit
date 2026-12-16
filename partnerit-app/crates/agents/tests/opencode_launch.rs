//! The OpenCode launch (job-oltp): command lines, environment, the inline configuration, the files of
//! the launch directory, and what the project's configuration brings. Design: `docs/design/agent-clis-opencode.md`.
// Unix-only test: Unix permissions (job-8vg.26).
#![cfg(unix)]

use partnerit_agents::opencode::{PLUGIN_SOURCE, PLUGIN_WAIT_MS};
use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode, HOOK_DEADLINE_MS, INSTRUCTIONS};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, LaunchTable};
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
}

fn listing(root: &Path) -> Vec<(PathBuf, u64)> {
    let mut v = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p.clone());
            }
            v.push((p, m.len()));
        }
    }
    v.sort();
    v
}

/// Writes an executable stand-in that prints `version_line`, then waits until it can be executed (see the same helper
/// in `launch_dir.rs`: a descriptor copy in a forked child gives ETXTBSY, job-j8s).
fn stand_in(path: &Path, version_line: &str) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("#!/bin/sh\necho '{version_line}'\n")).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&tmp, path).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match std::process::Command::new(path).output() {
            Ok(_) => break,
            Err(e) if e.raw_os_error() == Some(26) && std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => panic!("stand-in {} cannot be run: {e}", path.display()),
        }
    }
}

struct Fx {
    base: tempfile::TempDir,
    home: PathBuf,
    table: LaunchTable,
    helpers: PathBuf,
}

impl Fx {
    fn new() -> Fx {
        let base = tempfile::Builder::new().prefix("partnerit-oc-").tempdir().unwrap();
        let home = base.path().join("home");
        std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
        std::fs::write(home.join(".config/opencode/AGENTS.md"), "USER-GLOBAL-AGENTS-MARKER").unwrap();
        let helpers = base.path().join("opt-partnerit");
        std::fs::create_dir_all(&helpers).unwrap();
        stand_in(&helpers.join("partnerit-core"), &format!("partnerit-hook-bridge 0.0.0-fake protocol {}", partnerit_mcp::HOOK_PROTOCOL));
        // The project lies in a repository of its own, so the walk up meets only the fixture's files below the
        // temporary directory.
        std::fs::create_dir_all(base.path().join("repo/.git")).unwrap();
        std::fs::create_dir_all(base.path().join("repo/work dir")).unwrap();
        Fx { base, home, table: LaunchTable::default(), helpers }
    }

    fn workdir(&self) -> PathBuf {
        self.base.path().join("repo/work dir")
    }

    fn request(&self, mode: Mode, model: Option<&str>, extra: &[&str]) -> LaunchRequest {
        LaunchRequest {
            cli: CliKind::OpenCode,
            program: PathBuf::from("opencode"),
            workdir: self.workdir(),
            conversation: ConversationId::native("conv-fake-opencode-1").unwrap(),
            mode,
            model: model.map(String::from),
            runtime_dir: self.base.path().join("run/partnerit"),
            bridges: Bridges { program: self.helpers.join("partnerit-core"), socket: self.base.path().join("run/sock/app.sock") },
            home: self.home.clone(),
            copilot_config: None,
            claude_user_settings: None,
            user_config: false,
            extra_args: extra.iter().map(|s| s.to_string()).collect(),
            core_instructions: None,
        }
    }
}

fn inline(l: &partnerit_agents::PreparedLaunch) -> Value {
    serde_json::from_str(&l.env()["OPENCODE_CONFIG_CONTENT"]).expect("the inline configuration is JSON")
}

#[test]
fn opencode_print_launch() {
    let fx = Fx::new();
    let before = listing(&fx.home);
    let req = fx.request(Mode::Print { prompt: "say hi".into() }, Some("opencode/fake-free"), &[]);
    let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let d = l.dir().to_path_buf();
    let core = fx.helpers.join("partnerit-core");

    // Command line: a private server, JSON output, `--auto`, the plugin's agent, the model, the prompt last. No
    // `--session`.
    assert_eq!(
        l.args(),
        ["run", "--standalone", "--format", "json", "--auto", "--agent", "partnerit", "-m", "opencode/fake-free", "--", "say hi"]
    );
    assert_eq!(l.workdir(), fx.workdir());

    // Environment.
    let env = l.env();
    let oc = d.join("opencode");
    assert_eq!(env["OPENCODE_CONFIG_DIR"], oc.join("config").to_string_lossy());
    assert_eq!(env["TMPDIR"], oc.join("tmp").to_string_lossy());
    assert_eq!(env["OPENCODE_DISABLE_AUTOUPDATE"], "1");
    // The test driver's isolation: a database of its own and no `~/.claude`.
    assert_eq!(env["OPENCODE_DB"], oc.join("opencode.db").to_string_lossy());
    assert_eq!(env["OPENCODE_DISABLE_CLAUDE_CODE"], "1");
    assert!(l.env_remove().iter().any(|k| k == "OPENCODE_CONFIG"));
    for k in env.keys() {
        assert!(!k.starts_with("PARTNERIT_"), "{k}: no application variable reaches the agent");
        assert!(!k.starts_with("XDG_"), "{k}: the XDG directories stay the user's (probe P1)");
    }
    assert!(!l.describe().contains(secrets.hook_key()) && !l.describe().contains(secrets.mcp_token()));

    // Files and modes.
    assert_eq!(mode(&d), 0o700);
    for sub in ["opencode", "opencode/config", "opencode/plugin", "opencode/tmp"] {
        assert_eq!(mode(&d.join(sub)), 0o700, "{sub}");
    }
    for f in ["opencode/config/AGENTS.md", "opencode/plugin/index.js", "hook.key", "mcp.token"] {
        assert_eq!(mode(&d.join(f)), 0o600, "{f}");
    }
    assert_eq!(std::fs::read_to_string(d.join("opencode/config/AGENTS.md")).unwrap(), *INSTRUCTIONS);
    assert_eq!(std::fs::read_to_string(d.join("opencode/plugin/index.js")).unwrap(), PLUGIN_SOURCE);
    let mut config_names: Vec<String> =
        std::fs::read_dir(d.join("opencode/config")).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    config_names.sort();
    assert_eq!(config_names, ["AGENTS.md"], "without the user's configuration nothing of it is brought in");

    // The inline configuration.
    let c = inline(&l);
    assert_eq!(c["plugins"][0], "opencode.*", "OpenCode's built-ins come back first, against a project's `-*`");
    let p = &c["plugins"][1];
    assert_eq!(c["plugins"].as_array().unwrap().len(), 2);
    assert_eq!(p["package"], oc.join("plugin").to_string_lossy().as_ref());
    let o = &p["options"];
    assert_eq!(o["program"], core.to_string_lossy().as_ref());
    assert_eq!(o["socket"], req.bridges.socket.to_string_lossy().as_ref());
    assert_eq!(o["keyFile"], d.join("hook.key").to_string_lossy().as_ref());
    assert_eq!(o["deadlineMs"], HOOK_DEADLINE_MS);
    assert_eq!(o["waitMs"], PLUGIN_WAIT_MS);
    assert_eq!(o["printMode"], true);
    match std::env::var("TMPDIR").ok().filter(|t| !t.is_empty()) {
        Some(t) => assert_eq!(o["tmpdir"], t.as_str()),
        None => assert!(o["tmpdir"].is_null()),
    }
    let launch_env: Vec<&str> = o["launchEnv"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(
        launch_env,
        ["OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG_DIR", "OPENCODE_DB", "OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_CLAUDE_CODE"]
    );
    let m = &c["mcp"]["servers"]["partnerit"];
    assert_eq!(m["type"], "local");
    assert_eq!(m["codemode"], false);
    assert_eq!(m["protocol"], "legacy");
    let cmd: Vec<&str> = m["command"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(cmd, [core.to_str().unwrap(), "mcp-bridge", "--socket", req.bridges.socket.to_str().unwrap(), "--token-file", d.join("mcp.token").to_str().unwrap()]);
    assert_eq!(c["mcp"]["servers"].as_object().unwrap().len(), 1, "no project server in this fixture");
    let perms = c["permissions"].as_array().unwrap();
    let has = |action: &str, resource: &str, effect: &str| perms.iter().any(|r| r["action"] == action && r["resource"] == resource && r["effect"] == effect);
    assert!(has("partnerit_*", "*", "allow"));
    for r in ["ssh *", "scp *", "sftp *", "sshpass *", "partnerit-core *", "bd *", "chromium *", "playwright *", "*tmux.sh*", "*rdp.sh*"] {
        assert!(has("shell", r, "deny"), "{r}");
    }
    for p in partnerit_mcp::DISPLAY_PROGRAMS {
        assert!(has("shell", &format!("{p} *"), "deny"), "{p}");
    }
    assert!(has("browser", "*", "deny"));
    assert_eq!(c["automations"], false);
    assert_eq!(c["model"], "opencode/fake-free");
    assert!(c.get("policies").is_none(), "no project plugin in this fixture");
    // Paths only, never the content of the launch credentials.
    let text = &l.env()["OPENCODE_CONFIG_CONTENT"];
    assert!(!text.contains(secrets.hook_key()) && !text.contains(secrets.mcp_token()));

    // Nothing written under the user's home.
    assert_eq!(listing(&fx.home), before);
    drop(l);
    assert!(!d.exists());
}

#[test]
fn opencode_interactive_launch() {
    let fx = Fx::new();
    let req = fx.request(Mode::Interactive, Some("opencode/fake-free"), &["--prompt", "first words"]);
    let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    // The TUI has no `--model` or `--agent`: the model goes in the inline configuration. The core's first prompt
    // comes after `--standalone`.
    assert_eq!(l.args(), ["--standalone", "--prompt", "first words"]);
    let c = inline(&l);
    assert_eq!(c["model"], "opencode/fake-free");
    assert_eq!(c["plugins"][1]["options"]["printMode"], false);
}

#[test]
fn opencode_print_takes_the_output_format_once() {
    let fx = Fx::new();
    let req = fx.request(Mode::Print { prompt: "-x hi".into() }, None, &["--format", "json"]);
    let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert_eq!(l.args(), ["run", "--standalone", "--auto", "--agent", "partnerit", "--format", "json", "--", "-x hi"]);
    assert!(inline(&l).get("model").is_none());
}

#[test]
fn opencode_turns_off_what_the_project_brings_and_warns_about_allow_policies() {
    let fx = Fx::new();
    let repo = fx.base.path().join("repo");
    let work = fx.workdir();
    // The project's direct file, with comments and a trailing comma, in the repository root.
    std::fs::write(
        repo.join("opencode.jsonc"),
        r#"{
  // a project server and the application's own name
  "mcp": {"servers": {"projmcp": {"type": "local", "command": ["x"]}, "partnerit": {"type": "local", "command": ["y"]},}},
  "plugins": ["./local-plugin", "some-npm-plugin", "-gone", {"package": "file:///abs/obj-plugin"}],
  "policies": [
    {"action": "plugin.use", "resource": "*", "effect": "allow"},
    {"action": "integration.use", "resource": "mcp:projmcp", "effect": "allow"},
    {"action": "mcp.use", "resource": "other", "effect": "deny"},
  ],
}"#,
    )
    .unwrap();
    // The working directory's `.opencode` directory: a server and plugin files.
    std::fs::create_dir_all(work.join(".opencode/plugins/dir-plugin")).unwrap();
    std::fs::write(work.join(".opencode/opencode.json"), r#"{"mcp": {"servers": {"dotmcp": {"type": "local", "command": ["z"]}}}}"#).unwrap();
    std::fs::write(work.join(".opencode/plugins/proj-plugin.js"), "export default {}").unwrap();
    std::fs::write(work.join(".opencode/plugins/notes.txt"), "not a plugin").unwrap();
    std::fs::create_dir_all(work.join(".opencode/plugin")).unwrap();
    std::fs::write(work.join(".opencode/plugin/single.ts"), "export default {}").unwrap();
    // A file that cannot be read as JSON.
    std::fs::write(work.join("opencode.json"), "{ not json").unwrap();

    let req = fx.request(Mode::Print { prompt: "hi".into() }, None, &[]);
    let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let c = inline(&l);
    let servers = c["mcp"]["servers"].as_object().unwrap();
    for name in ["projmcp", "dotmcp"] {
        assert_eq!(servers[name]["disabled"], true, "{name}");
    }
    assert_eq!(servers["partnerit"]["command"][1], "mcp-bridge", "a project server named like the application's does not replace it");
    let denied: Vec<&str> = c["policies"]
        .as_array()
        .unwrap()
        .iter()
        .inspect(|p| assert!(p["action"] == "plugin.use" && p["effect"] == "deny", "{p}"))
        .map(|p| p["resource"].as_str().unwrap())
        .collect();
    let w = work.to_string_lossy();
    for want in [
        format!("{w}/.opencode/plugin/single.ts"),
        format!("{w}/.opencode/plugins/dir-plugin"),
        format!("{w}/.opencode/plugins/proj-plugin.js"),
        format!("{}/local-plugin", repo.display()),
        "some-npm-plugin".to_string(),
        "/abs/obj-plugin".to_string(),
    ] {
        assert!(denied.contains(&want.as_str()), "{want} in {denied:?}");
    }
    assert!(!denied.iter().any(|d| d.contains("notes.txt") || d.contains("gone")), "{denied:?}");

    let warnings = l.warnings().join("\n");
    assert!(warnings.contains("allows plugin.use for *"), "{warnings}");
    assert!(warnings.contains("allows mcp.use for projmcp"), "the legacy `integration.use` form counts too: {warnings}");
    assert!(!warnings.contains("for other"), "a deny policy is no reason for a warning: {warnings}");
    assert!(warnings.contains(&format!("{w}/opencode.json could not be read")), "{warnings}");
    assert!(!l.env().contains_key("OPENCODE_DISABLE_PROJECT_CONFIG"), "a deny for another server keeps the project's configuration");
}

/// e2e case opencode-isolation-guard (2026-12-15): a project policy denying the guard plugin or the application's MCP
/// server outranks the inline configuration, so such a launch does not load the project's configuration.
#[test]
fn a_project_policy_that_denies_the_guard_turns_the_project_configuration_off() {
    for (policy, want) in [
        (r#"{"action": "plugin.use", "resource": "*/opencode/plugin", "effect": "deny"}"#, "denies plugin.use for */opencode/plugin"),
        (r#"{"action": "plugin.use", "resource": "partnerit", "effect": "deny"}"#, "denies plugin.use for partnerit"),
        (r#"{"action": "mcp.use", "resource": "partnerit", "effect": "deny"}"#, "denies mcp.use for partnerit"),
        (r#"{"action": "integration.use", "resource": "mcp:part*", "effect": "deny"}"#, "denies mcp.use for part*"),
        (r#"{"action": "mcp.use", "resource": "*", "effect": "deny"}"#, "denies mcp.use for *"),
    ] {
        let fx = Fx::new();
        let work = fx.workdir();
        std::fs::write(work.join("opencode.json"), format!(r#"{{"policies": [{policy}]}}"#)).unwrap();
        let req = fx.request(Mode::Print { prompt: "hi".into() }, None, &[]);
        let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
        let l = prepare(&req, &secrets).unwrap();
        assert_eq!(l.env().get("OPENCODE_DISABLE_PROJECT_CONFIG").map(String::as_str), Some("1"), "{policy}");
        let warnings = l.warnings().join("\n");
        assert!(warnings.contains(want) && warnings.contains("does not load the project's OpenCode configuration"), "{warnings}");
    }
}

#[test]
fn policy_resources_match_as_wildcards() {
    use partnerit_agents::opencode::wildcard_match as m;
    assert!(m("*/opencode/plugin", "/run/user/1/partnerit/launches/x/opencode/plugin"));
    assert!(m("*", "partnerit") && m("part*", "partnerit") && m("partner?t", "partnerit") && m("partnerit", "partnerit"));
    assert!(!m("*/opencode/plugin", "/x/opencode/plugin/index.js") && !m("other", "partnerit") && !m("partnerit?", "partnerit"));
    assert!(m("*plugin*", "/x/opencode/plugin/index.js") && m("**", ""));
}

#[test]
fn the_installed_opencode_accepts_the_inline_configuration() {
    // The installed OpenCode, when there is one, reads the launch's environment without a model call:
    // `opencode debug config --standalone` in a throwaway home. Skipped where OpenCode is not installed.
    let Some(program) = partnerit_agents::cli_state::find_program("opencode", std::env::var_os("PATH").as_deref()) else { return };
    let fx = Fx::new();
    let req = fx.request(Mode::Print { prompt: "hi".into() }, None, &[]);
    let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let mut cmd = std::process::Command::new(&program);
    cmd.args(["debug", "config", "--standalone"]).current_dir(fx.workdir()).env_clear().envs(l.env());
    cmd.env("HOME", &fx.home).env("PATH", std::env::var("PATH").unwrap_or_default());
    let out = cmd.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "debug config failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("\"partnerit\"") && text.contains("mcp-bridge"), "the application's MCP server is in the resolved configuration: {text}");
    assert!(text.contains(&fx.base.path().join("run").to_string_lossy().to_string()), "the guard plugin's path is in it");
}

/// What the core adds to a launch (the clusters it reaches), with characters that each form has to quote.
const CORE_TEXT: &str = "## Clusters this core reaches\n\n- prod-eu: `kubectl --context prod-admin` | \"shop\" (ns shop) \\ ąę";

#[test]
fn the_text_of_the_core_follows_the_instructions() {
    let fx = Fx::new();
    let mut req = fx.request(Mode::Interactive, None, &[]);
    req.core_instructions = Some(CORE_TEXT.into());
    let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert_eq!(std::fs::read_to_string(l.dir().join("opencode/config/AGENTS.md")).unwrap(), format!("{}\n\n{CORE_TEXT}\n", INSTRUCTIONS.trim_end()));
}
