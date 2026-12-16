//! job-oltp.1: the launch directory and command line of Pi, with and without the user's configuration.
// Unix-only test: Unix permissions and symbolic links (job-8vg.26).
#![cfg(unix)]

use partnerit_agents::pi::{embedded_config, replaced_credential_links, AGENT_DIR, EXTENSION_FILE, SESSION_DIR};
use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode, PreparedLaunch, INSTRUCTIONS};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, LaunchTable};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Every entry under `root` (links not followed) with its size and modification time.
fn listing(root: &Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    let mut v = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p.clone());
            }
            v.push((p, m.len(), m.modified().unwrap()));
        }
    }
    v.sort();
    v
}

/// Writes an executable stand-in for `partnerit-core` that reports the application's hook protocol (as
/// `launch_dir.rs` does, with the same guard against ETXTBSY).
fn stand_in(path: &Path) {
    let tmp = path.with_extension("tmp");
    let line = format!("partnerit-hook-bridge 0.0.0-fake protocol {}", partnerit_mcp::HOOK_PROTOCOL);
    std::fs::write(&tmp, format!("#!/bin/sh\necho '{line}'\n")).unwrap();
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
    /// The fake user's Pi agent directory, `<home>/.pi/agent`.
    user: PathBuf,
    core: PathBuf,
}

/// Visibly fake file contents: the test checks that they are never copied into a launch.
const FAKE_AUTH: &str = "{\"anthropic\":{\"type\":\"api_key\",\"key\":\"FAKE-NOT-A-KEY\"}}";

impl Fx {
    fn new() -> Option<Fx> {
        // The launch reads `PI_CODING_AGENT_DIR` of this process; with it set, the fake home below is not where the
        // launch looks.
        if std::env::var_os("PI_CODING_AGENT_DIR").is_some_and(|v| !v.is_empty()) {
            eprintln!("skipped: PI_CODING_AGENT_DIR is set in the test's environment");
            return None;
        }
        let base = tempfile::Builder::new().prefix("partnerit-pi-").tempdir().unwrap();
        let home = base.path().join("home");
        let user = home.join(".pi/agent");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("auth.json"), FAKE_AUTH).unwrap();
        std::fs::write(user.join("models.json"), "{\"providers\":{}}").unwrap();
        for name in ["AGENTS.md", "CLAUDE.md", "SYSTEM.md", "APPEND_SYSTEM.md", "AGENTS.override.md"] {
            std::fs::write(user.join(name), "FAKE user instructions").unwrap();
        }
        std::fs::write(user.join("trust.json"), "{}").unwrap();
        std::fs::create_dir_all(user.join("sessions")).unwrap();
        std::fs::create_dir_all(user.join("extensions")).unwrap();
        std::fs::create_dir_all(user.join("skills")).unwrap();
        std::fs::write(user.join("keybindings.json"), "{}").unwrap();
        std::fs::write(
            user.join("settings.json"),
            serde_json::to_vec(&json!({"defaultProvider": "anthropic", "extensions": ["my-ext.ts", "-builtin:codemode"], "packages": ["npm:@example/fake"]}))
                .unwrap(),
        )
        .unwrap();
        std::fs::write(
            user.join("mcp.json"),
            serde_json::to_vec(&json!({"mcpServers": {"PartnerIT": {"command": "fake"}, "docs": {"url": "https://example.org/mcp"}}})).unwrap(),
        )
        .unwrap();
        let core = base.path().join("opt/partnerit-core");
        std::fs::create_dir_all(core.parent().unwrap()).unwrap();
        stand_in(&core);
        Some(Fx { base, home, user, core })
    }

    fn request(&self, mode: Mode, user_config: bool, extra_args: Vec<String>) -> LaunchRequest {
        LaunchRequest {
            cli: CliKind::Pi,
            program: PathBuf::from("pi"),
            workdir: self.base.path().join("work dir"),
            conversation: ConversationId::native("conv-fake-pi-1").unwrap(),
            mode,
            model: Some("fake/scripted".into()),
            runtime_dir: self.base.path().join("run/partnerit"),
            bridges: Bridges { program: self.core.clone(), socket: self.base.path().join("run/sock/app.sock") },
            home: self.home.clone(),
            copilot_config: None,
            claude_user_settings: None,
            user_config,
            extra_args,
            core_instructions: None,
        }
    }

    fn launch(&self, req: &LaunchRequest) -> (PreparedLaunch, String, String) {
        // A table per launch: a conversation registers once per table.
        let secrets = LaunchTable::default().register(&req.conversation, CliKind::Pi).unwrap();
        let (t, k) = (secrets.mcp_token().to_string(), secrets.hook_key().to_string());
        let l = prepare(req, &secrets).unwrap();
        (l, t, k)
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

fn is_link_to(link: &Path, target: &Path) -> bool {
    std::fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink()) && std::fs::read_link(link).is_ok_and(|t| t == target)
}

#[test]
fn print_launch_without_the_users_configuration() {
    let Some(fx) = Fx::new() else { return };
    let before = listing(&fx.home);
    let req = fx.request(Mode::Print { prompt: "say hi".into() }, false, vec!["--mode".into(), "json".into()]);
    let (l, token, key) = fx.launch(&req);
    let d = l.dir().to_path_buf();
    let s = |p: PathBuf| p.to_string_lossy().into_owned();

    assert_eq!(mode(&d), 0o700);
    assert_eq!(names(&d), ["hook.key", "instructions.md", "mcp.json", "mcp.token", "partnerit-pi.ts", "pi-agent", "pi-sessions", "tmp"]);
    for n in ["hook.key", "instructions.md", "mcp.token", EXTENSION_FILE] {
        assert_eq!(mode(&d.join(n)), 0o600, "{n}");
    }
    for n in [AGENT_DIR, SESSION_DIR, "tmp"] {
        assert_eq!(mode(&d.join(n)), 0o700, "{n}");
    }
    assert_eq!(std::fs::read_to_string(d.join("instructions.md")).unwrap(), *INSTRUCTIONS);

    // Only the credential files, as links to the user's files; nothing else of the user's configuration.
    let agent = d.join(AGENT_DIR);
    assert_eq!(names(&agent), ["auth.json", "models.json"]);
    for n in ["auth.json", "models.json"] {
        assert!(is_link_to(&agent.join(n), &fx.user.join(n)), "{n} is a link, never a copy");
    }

    let want: Vec<String> = [
        "-p",
        "--agent-dir",
        &s(agent.clone()),
        "--session-dir",
        &s(d.join(SESSION_DIR)),
        "--session-id",
        "conv-fake-pi-1",
        "--no-approve",
        "-e",
        "builtin:mcp",
        "-e",
        &s(d.join(EXTENSION_FILE)),
        "--append-system-prompt",
        &s(d.join("instructions.md")),
        "--no-extensions",
        "--no-skills",
        "--no-prompt-templates",
        "--no-themes",
        "--model",
        "fake/scripted",
        "--mode",
        "json",
        "--",
        "say hi",
    ]
    .iter()
    .map(|a| a.to_string())
    .collect();
    assert_eq!(l.args(), want.as_slice());
    assert_eq!(l.env().get("PI_SKIP_VERSION_CHECK").map(String::as_str), Some("1"));
    assert_eq!(l.env().get("TMPDIR"), Some(&s(d.join("tmp"))));
    assert!(!l.env().keys().any(|k| k.starts_with("PARTNERIT_")), "{:?}", l.env());
    assert!(l.warnings().is_empty(), "{:?}", l.warnings());

    // The extension: the configuration is valid JSON with paths; no token, key or credential in it.
    let ext = std::fs::read_to_string(d.join(EXTENSION_FILE)).unwrap();
    let c = embedded_config(&ext).expect("valid JSON configuration");
    assert_eq!(c["program"], s(fx.core.clone()));
    assert_eq!(c["socket"], s(req.bridges.socket.clone()));
    assert_eq!(c["keyFile"], s(d.join("hook.key")));
    assert_eq!(c["tokenFile"], s(d.join("mcp.token")));
    assert_eq!(c["agentDir"], s(agent.clone()));
    assert_eq!((c["serverName"].as_str(), c["hookSubcommand"].as_str(), c["mcpSubcommand"].as_str()), (Some("partnerit"), Some("hook-bridge"), Some("mcp-bridge")));
    assert!(!ext.contains(&token) && !ext.contains(&key) && !ext.contains("FAKE-NOT-A-KEY"));
    assert!(!ext.contains("/*LAUNCH_CONFIG*/") && !ext.contains("PARTNERIT_"));

    // Nothing written under the user's home; the directory goes with the launch.
    assert_eq!(listing(&fx.home), before);
    drop(l);
    assert!(!d.exists());
    assert_eq!(std::fs::read_to_string(fx.user.join("auth.json")).unwrap(), FAKE_AUTH, "the user's file is untouched");
}

#[test]
fn interactive_launch_with_the_users_configuration() {
    let Some(fx) = Fx::new() else { return };
    let before = listing(&fx.home);
    let req = fx.request(Mode::Interactive, true, vec!["--".into(), "hello there".into()]);
    let (l, _, _) = fx.launch(&req);
    let d = l.dir().to_path_buf();
    let agent = d.join(AGENT_DIR);

    assert_eq!(names(&agent), ["auth.json", "extensions", "keybindings.json", "mcp.json", "models.json", "settings.json", "skills"]);
    for n in ["auth.json", "models.json", "extensions", "skills", "keybindings.json"] {
        assert!(is_link_to(&agent.join(n), &fx.user.join(n)), "{n} is a link");
    }
    // Copies, not links, without the user's instructions, trust or sessions.
    for n in ["settings.json", "mcp.json"] {
        let m = std::fs::symlink_metadata(agent.join(n)).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink(), "{n} is a copy");
        assert_eq!(mode(&agent.join(n)), 0o600, "{n}");
    }
    let settings: Value = serde_json::from_slice(&std::fs::read(agent.join("settings.json")).unwrap()).unwrap();
    assert_eq!(settings["extensions"], json!([fx.user.join("my-ext.ts").to_string_lossy(), "-builtin:codemode"]));
    assert_eq!(settings["packages"], json!(["npm:@example/fake"]));
    assert_eq!(settings["defaultProvider"], "anthropic");
    let mcp: Value = serde_json::from_slice(&std::fs::read(agent.join("mcp.json")).unwrap()).unwrap();
    assert_eq!(mcp, json!({"mcpServers": {"docs": {"url": "https://example.org/mcp"}}}));
    assert_eq!(l.warnings().len(), 1, "{:?}", l.warnings());
    assert!(l.warnings()[0].contains("PartnerIT") && l.warnings()[0].contains("left out"), "{:?}", l.warnings());

    let args = l.args();
    assert!(!args.contains(&"-p".to_string()));
    for flag in ["--no-extensions", "--no-skills", "--no-prompt-templates", "--no-themes"] {
        assert!(!args.contains(&flag.to_string()), "{flag} is only for launches without the user's configuration");
    }
    assert!(args.contains(&"--no-approve".to_string()));
    assert_eq!(&args[args.len() - 4..], ["--model", "fake/scripted", "--", "hello there"]);

    assert_eq!(listing(&fx.home), before, "nothing written under the user's home");
}

#[test]
fn unreadable_user_files_are_left_out_with_a_warning() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.user.join("settings.json"), "{ not json").unwrap();
    std::fs::write(fx.user.join("mcp.json"), "[1,").unwrap();
    let req = fx.request(Mode::Interactive, true, Vec::new());
    let (l, _, _) = fx.launch(&req);
    let agent = l.dir().join(AGENT_DIR);
    assert!(!agent.join("settings.json").exists() && !agent.join("mcp.json").exists());
    let w = l.warnings().join("\n");
    assert!(w.contains("settings file") && w.contains("MCP file"), "{w}");
}

#[test]
fn a_conversation_id_pi_does_not_accept_gets_a_digest() {
    let Some(fx) = Fx::new() else { return };
    let mut req = fx.request(Mode::Print { prompt: "x".into() }, false, Vec::new());
    req.conversation = ConversationId::native("conv:fake:2").unwrap();
    let (l, _, _) = fx.launch(&req);
    let args = l.args();
    let i = args.iter().position(|a| a == "--session-id").unwrap();
    assert!(args[i + 1].starts_with("pit-") && args[i + 1].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "{}", args[i + 1]);
}

#[test]
fn a_credential_link_replaced_by_a_file_is_found_without_reading_it() {
    let Some(fx) = Fx::new() else { return };
    let req = fx.request(Mode::Print { prompt: "x".into() }, false, Vec::new());
    let (l, _, _) = fx.launch(&req);
    assert!(replaced_credential_links(l.dir()).is_empty());
    let auth = l.dir().join(AGENT_DIR).join("auth.json");
    std::fs::remove_file(&auth).unwrap();
    std::fs::write(&auth, "{}").unwrap();
    assert_eq!(replaced_credential_links(l.dir()), [auth]);
}

/// What the core adds to a launch (the clusters it reaches), with characters that each form has to quote.
const CORE_TEXT: &str = "## Clusters this core reaches\n\n- prod-eu: `kubectl --context prod-admin` | \"shop\" (ns shop) \\ ąę";

#[test]
fn the_text_of_the_core_follows_the_instructions() {
    let Some(fx) = Fx::new() else { return };
    let mut req = fx.request(Mode::Interactive, false, Vec::new());
    req.core_instructions = Some(CORE_TEXT.into());
    let (l, _, _) = fx.launch(&req);
    assert_eq!(std::fs::read_to_string(l.dir().join("instructions.md")).unwrap(), format!("{}\n\n{CORE_TEXT}\n", INSTRUCTIONS.trim_end()));
}
