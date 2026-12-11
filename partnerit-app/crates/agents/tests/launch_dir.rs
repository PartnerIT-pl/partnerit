//! Generated launch directories: modes, contents, command lines, and removal at the end.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

use partnerit_agents::{prepare, Helpers, LaunchRequest, Mode, CLAUDE_EVENTS, COPILOT_EVENTS, INSTRUCTIONS};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, LaunchTable};
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn listing(root: &Path) -> Vec<(PathBuf, u64)> {
    let mut v = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let m = e.metadata().unwrap();
            if m.is_dir() {
                stack.push(p.clone());
            }
            v.push((p, m.len()));
        }
    }
    v.sort();
    v
}

struct Fx {
    base: tempfile::TempDir,
    home: PathBuf,
    table: LaunchTable,
    /// Stand-ins for the helpers: `partnerit-hook-bridge --version` reports the application's hook protocol.
    helpers: PathBuf,
}

/// Writes an executable stand-in that prints `version_line` (whatever its arguments).
///
/// Executing a file while a process still holds it open for writing fails with ETXTBSY ("Text file busy"). Another test
/// thread may fork between our `open` and `close`; the child keeps a copy of the descriptor until its own `exec`. A
/// rename does not help (the inode is the same), so the file is written under a temporary name, closed, and
/// then probed until an `exec` succeeds, which means no stray copy of the descriptor is left (job-j8s).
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

impl Fx {
    fn new() -> Fx {
        let base = tempfile::Builder::new().prefix("partnerit-a-").tempdir().unwrap();
        let home = base.path().join("home");
        std::fs::create_dir_all(home.join(".copilot")).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::write(home.join(".copilot/config.json"), "{\"loggedInUsers\":[{\"host\":\"https://github.com\",\"login\":\"fake-user\"}]}").unwrap();
        let helpers = base.path().join("opt-partnerit");
        std::fs::create_dir_all(&helpers).unwrap();
        stand_in(&helpers.join("partnerit-hook-bridge"), &format!("partnerit-hook-bridge 0.0.0-fake protocol {}", partnerit_mcp::HOOK_PROTOCOL));
        stand_in(&helpers.join("partnerit-mcp-bridge"), "partnerit-mcp-bridge 0.0.0-fake");
        Fx { base, home, table: LaunchTable::default(), helpers }
    }

    fn request(&self, cli: CliKind, mode: Mode, conv: &str) -> LaunchRequest {
        LaunchRequest {
            cli,
            program: PathBuf::from(cli.as_str()),
            workdir: self.base.path().join("work dir"),
            conversation: ConversationId::native(conv).unwrap(),
            mode,
            model: Some("haiku".into()),
            runtime_dir: self.base.path().join("run/partnerit"),
            helpers: Helpers {
                mcp_bridge: self.helpers.join("partnerit-mcp-bridge"),
                hook_bridge: self.helpers.join("partnerit-hook-bridge"),
                socket: self.base.path().join("run/sock/app.sock"),
            },
            home: self.home.clone(),
            copilot_config: None,
            claude_user_settings: None,
            user_config: false,
            extra_args: vec!["--output-format".into(), "stream-json".into()],
        }
    }
}

fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn has_pair(args: &[String], a: &str, b: &str) -> bool {
    args.windows(2).any(|w| w[0] == a && w[1] == b)
}

#[test]
fn claude_launch_directory() {
    let fx = Fx::new();
    let before = listing(&fx.home);
    let req = fx.request(CliKind::Claude, Mode::Print { prompt: "say hi".into() }, "conv-fake-claude-1");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let d = l.dir().to_path_buf();
    assert!(d.starts_with(&req.runtime_dir));
    assert_eq!(mode(&req.runtime_dir), 0o700);
    assert_eq!(mode(&d), 0o700);
    let mut names: Vec<String> = std::fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["hook.key", "instructions.md", "mcp.json", "mcp.token", "settings.json"]);
    for n in &names {
        assert_eq!(mode(&d.join(n)), 0o600, "{n}");
    }
    assert_eq!(std::fs::read_to_string(d.join("mcp.token")).unwrap(), secrets.mcp_token());
    assert_eq!(std::fs::read_to_string(d.join("hook.key")).unwrap(), secrets.hook_key());
    assert_eq!(std::fs::read_to_string(d.join("instructions.md")).unwrap(), *INSTRUCTIONS);

    let mcp = read_json(&d.join("mcp.json"));
    assert_eq!(mcp["mcpServers"]["partnerit"]["command"], fx.helpers.join("partnerit-mcp-bridge").to_string_lossy().as_ref());
    assert_eq!(mcp["mcpServers"]["partnerit"]["args"][3], d.join("mcp.token").to_string_lossy().as_ref());

    let s = read_json(&d.join("settings.json"));
    assert_eq!(s["claudeMdExcludes"][0], fx.home.join(".claude/CLAUDE.md").to_string_lossy().as_ref());
    for ev in CLAUDE_EVENTS {
        let e = &s["hooks"][ev][0]["hooks"][0];
        let cmd = e["command"].as_str().unwrap();
        assert!(cmd.starts_with(&format!("{} --cli claude --event ", fx.helpers.join("partnerit-hook-bridge").display())) && cmd.contains(ev), "{cmd}");
        assert!(cmd.contains("--key-file") && !cmd.contains(secrets.hook_key()), "the key itself is not on the command line");
        assert_eq!(e["timeout"], 30);
        assert_eq!(e["onFailure"].as_str(), if *ev == "Stop" { None } else { Some("block") }, "{ev}");
    }
    assert_eq!(s["hooks"]["PreToolUse"][0]["matcher"], "*");

    let a = l.args();
    assert!(has_pair(a, "-p", "say hi") && a[0] == "-p");
    assert!(has_pair(a, "--setting-sources", "project"));
    assert!(a.contains(&"--strict-mcp-config".into()) && a.contains(&"--disable-slash-commands".into()));
    assert!(has_pair(a, "--mcp-config", &d.join("mcp.json").to_string_lossy()));
    assert!(has_pair(a, "--settings", &d.join("settings.json").to_string_lossy()));
    assert!(has_pair(a, "--append-system-prompt-file", &d.join("instructions.md").to_string_lossy()));
    assert!(has_pair(a, "--allowedTools", "mcp__partnerit") && a.contains(&"Bash".into()));
    assert!(a.contains(&"Bash(ssh *)".into()) && a.contains(&"Bash(*tmux.sh*)".into()));
    // Work package 8.5: browsers by rule, and Claude in Chrome off.
    for r in ["Bash(chromium *)", "Bash(google-chrome *)", "Bash(firefox *)", "Bash(playwright *)", "Bash(npx playwright *)", "Bash(chromedriver *)"] {
        assert!(a.contains(&r.to_string()), "{r}");
    }
    assert!(a.contains(&"--no-chrome".into()));
    assert!(a.contains(&"--no-session-persistence".into()));
    assert!(has_pair(a, "--model", "haiku"));
    assert_eq!(&a[a.len() - 2..], ["--output-format", "stream-json"]);
    assert_eq!(l.env().get("CLAUDE_CODE_DISABLE_AUTO_MEMORY").map(String::as_str), Some("1"));
    assert!(!l.describe().contains(secrets.mcp_token()));

    drop(l);
    assert!(!d.exists(), "the directory is removed at the end");
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");
}

#[test]
fn claude_interactive_has_no_blanket_permissions() {
    let fx = Fx::new();
    let req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-2");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let a = l.args();
    assert!(!a.contains(&"-p".into()) && !a.contains(&"Bash".into()) && !a.contains(&"--no-session-persistence".into()));
    assert!(has_pair(a, "--allowedTools", "mcp__partnerit"));
}

#[test]
fn copilot_launch_directory() {
    let fx = Fx::new();
    let before = listing(&fx.home);
    let req = fx.request(CliKind::Copilot, Mode::Print { prompt: "say hi".into() }, "conv-fake-copilot-1");
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(l.warnings().is_empty(), "{:?}", l.warnings());
    let d = l.dir().to_path_buf();
    let h = d.join("copilot-home");
    for p in [&d, &h, &h.join("hooks")] {
        assert_eq!(mode(p), 0o700, "{}", p.display());
    }
    for p in [d.join("mcp.json"), d.join("mcp.token"), d.join("hook.key"), h.join("config.json"), h.join("hooks/partnerit.json"), h.join("copilot-instructions.md")] {
        assert_eq!(mode(&p), 0o600, "{}", p.display());
    }
    assert_eq!(std::fs::read(h.join("config.json")).unwrap(), std::fs::read(fx.home.join(".copilot/config.json")).unwrap());
    assert_eq!(std::fs::read_to_string(h.join("copilot-instructions.md")).unwrap(), *INSTRUCTIONS);
    let hooks = read_json(&h.join("hooks/partnerit.json"));
    assert_eq!(hooks["version"], 1);
    for ev in COPILOT_EVENTS {
        let e = &hooks["hooks"][ev][0];
        assert!(e["bash"].as_str().unwrap().contains(&format!("--cli copilot --event {ev} ")), "{ev}");
        assert_eq!(e["timeoutSec"], 30);
    }
    let mcp = read_json(&d.join("mcp.json"));
    assert_eq!(mcp["mcpServers"]["partnerit"]["type"], "local");
    assert_eq!(mcp["mcpServers"]["partnerit"]["tools"][0], "*");

    let a = l.args();
    assert!(has_pair(a, "-p", "say hi") && a.contains(&"--no-ask-user".into()));
    assert!(has_pair(a, "--additional-mcp-config", &format!("@{}", d.join("mcp.json").display())));
    for f in [
        "--disable-builtin-mcps",
        "--no-auto-update",
        "--allow-tool=partnerit",
        "--allow-tool=shell",
        "--deny-tool=shell(ssh:*)",
        "--deny-tool=shell(bd:*)",
        // Work package 8.5.
        "--deny-tool=shell(chromium:*)",
        "--deny-tool=shell(playwright:*)",
        "--deny-tool=shell(geckodriver:*)",
        "--disable-mcp-server=computer-use",
        // job-5d5.1: the session history (tool results as the tools returned them) is not synced to the account.
        "--sync-session=off",
    ] {
        assert!(a.contains(&f.to_string()), "{f}");
    }
    assert_eq!(l.env().get("COPILOT_HOME").map(PathBuf::from), Some(h.clone()));
    assert_eq!(l.env().get("COPILOT_PLUGIN_DIR_ONLY").map(String::as_str), Some("true"));
    assert_eq!(l.env().get("COPILOT_AUTO_UPDATE").map(String::as_str), Some("false"));

    drop(l);
    assert!(!d.exists());
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");
}

/// Work package 8.5: the MCP servers of the project's workspace files (a browser server among them) are turned off by
/// name for Copilot, which loads them in a folder the user trusted; files above the repository root are not read, a
/// server named like the application's own is not turned off, and an unreadable file is a warning.
#[test]
fn copilot_turns_off_the_workspace_mcp_servers() {
    let fx = Fx::new();
    let outer = fx.base.path().join("outer");
    let repo = outer.join("repo");
    let work = repo.join("sub/dir");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join(".github")).unwrap();
    // JSONC, as Copilot reads it: comments and a trailing comma.
    std::fs::write(
        work.join(".mcp.json"),
        "// the project's servers\n{\"mcpServers\": {\"playwright\": {\"type\": \"local\", \"command\": \"npx\", \"args\": [\"@playwright/mcp\"]}, /* ours */ \"partnerit\": {\"command\": \"x\"},},}\n",
    )
    .unwrap();
    std::fs::write(repo.join(".github/mcp.json"), "{\"mcpServers\": {\"chrome-devtools\": {\"command\": \"npx\", \"args\": [\"chrome-devtools-mcp\"]}, \"url//like\": {}}}").unwrap();
    std::fs::write(outer.join(".mcp.json"), "{\"mcpServers\": {\"above-the-repository\": {}}}").unwrap();
    std::fs::write(repo.join("sub/.mcp.json"), "{not json").unwrap();

    let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-ws");
    req.workdir = work.clone();
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let off: Vec<&str> = l.args().iter().filter_map(|a| a.strip_prefix("--disable-mcp-server=")).collect();
    assert_eq!(off, ["computer-use", "playwright", "chrome-devtools", "url//like"]);
    assert_eq!(l.warnings().len(), 1, "{:?}", l.warnings());
    assert!(l.warnings()[0].contains("sub/.mcp.json"), "{:?}", l.warnings());

    // Claude Code reads no workspace file: `--strict-mcp-config` keeps them out.
    let req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-ws");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&LaunchRequest { workdir: work, ..req }, &secrets).unwrap();
    assert!(l.args().contains(&"--strict-mcp-config".into()) && !l.args().iter().any(|a| a.starts_with("--disable-mcp-server")));
}

#[test]
fn a_relative_runtime_directory_gives_absolute_paths() {
    let fx = Fx::new();
    let mut req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-3");
    let cwd = std::env::current_dir().unwrap();
    let rel = fx.base.path().join("rel").strip_prefix("/").unwrap().to_path_buf();
    // A path relative to the current directory that points into the temporary directory.
    req.runtime_dir = std::iter::repeat_n("..", cwd.components().count() - 1).collect::<PathBuf>().join(rel);
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(l.dir().is_absolute());
    let settings = l.args().windows(2).find(|w| w[0] == "--settings").map(|w| w[1].clone()).unwrap();
    assert!(Path::new(&settings).is_absolute() && Path::new(&settings).is_file(), "{settings}");
    let s = read_json(Path::new(&settings));
    assert!(s["hooks"]["PreToolUse"][0]["hooks"][0]["command"].as_str().unwrap().contains(&format!("--key-file {}", l.dir().join("hook.key").display())));
}

/// job-5d5.6: a hook helper of another build is refused at launch with an error that names both versions and says
/// how to fix it, and nothing is created.
#[test]
fn a_hook_helper_of_another_build_is_refused_before_anything_is_created() {
    let fx = Fx::new();
    let req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-4");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let bridge = fx.helpers.join("partnerit-hook-bridge");
    let ours = partnerit_mcp::HOOK_PROTOCOL;
    let cases = [
        // A bridge of the previous build: the line `--version` printed before the protocol was reported.
        ("partnerit-hook-bridge 0.1.0".to_string(), "reports no hook protocol"),
        (format!("partnerit-hook-bridge 0.1.0 protocol {}", ours - 1), "speaks hook protocol"),
        (format!("partnerit-hook-bridge 9.9.9 protocol {}", ours + 1), "speaks hook protocol"),
    ];
    for (line, what) in cases {
        stand_in(&bridge, &line);
        let e = prepare(&req, &secrets).expect_err(&line);
        let m = e.to_string();
        assert!(m.contains(what) && m.contains(&line), "{m}");
        assert!(m.contains(&format!("speaks hook protocol {ours} (application version {})", env!("CARGO_PKG_VERSION"))), "{m}");
        assert!(m.contains("reinstall the application, or rebuild it"), "{m}");
        assert!(!req.runtime_dir.exists() || std::fs::read_dir(&req.runtime_dir).unwrap().next().is_none(), "no launch directory for {line}");
    }
    // A helper that cannot be run is refused the same way.
    std::fs::remove_file(&bridge).unwrap();
    let m = prepare(&req, &secrets).expect_err("missing helper").to_string();
    assert!(m.contains("could not report its version") && m.contains("reinstall the application"), "{m}");
    // The matching protocol launches.
    stand_in(&bridge, &format!("partnerit-hook-bridge 0.1.0 protocol {ours}"));
    assert!(prepare(&req, &secrets).is_ok());
}

#[test]
fn missing_copilot_config_is_a_warning_and_env_of_enclosing_sessions_is_removed() {
    let fx = Fx::new();
    let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-2");
    req.copilot_config = Some(fx.base.path().join("nope.json"));
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert_eq!(l.warnings().len(), 1);
    assert!(!l.dir().join("copilot-home/config.json").exists());
    assert!(!l.args().contains(&"--allow-tool=shell".into()));
    assert!(l.args().contains(&"--sync-session=off".into()), "interactive launches too");
    // Whatever CLAUDE_CODE_* variables this test process has are removed from the launch.
    for (k, _) in std::env::vars() {
        if k.starts_with("CLAUDE_CODE_") && k != "CLAUDE_CODE_OAUTH_TOKEN" {
            assert!(l.env_remove().contains(&k), "{k}");
        }
    }
}

#[test]
fn claude_turns_off_the_plugins_the_project_enables() {
    let fx = Fx::new();
    let work = fx.base.path().join("plugin work");
    std::fs::create_dir_all(work.join(".claude")).unwrap();
    std::fs::write(
        work.join(".claude/settings.json"),
        "{\"enabledPlugins\": {\"on@mkt\": true, \"off@mkt\": false, \"other@mkt\": true}}",
    )
    .unwrap();
    let mut req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-plugins");
    req.workdir = work.clone();
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let s = read_json(&l.dir().join("settings.json"));
    assert_eq!(s["enabledPlugins"], serde_json::json!({"on@mkt": false, "other@mkt": false}));
    assert!(s["hooks"]["PreToolUse"].is_array() && l.warnings().is_empty(), "{:?}", l.warnings());
    assert!(has_pair(l.args(), "--setting-sources", "project"));

    // No project file: no `enabledPlugins` key. An unreadable one: a warning.
    let req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-noplugins");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(read_json(&l.dir().join("settings.json")).get("enabledPlugins").is_none());
    std::fs::write(work.join(".claude/settings.json"), "{not json").unwrap();
    let req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-badplugins");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&LaunchRequest { workdir: work, ..req }, &secrets).unwrap();
    assert_eq!(l.warnings().len(), 1, "{:?}", l.warnings());
}

/// job-5d5.1: a launch directory left by an application process that no longer runs (it holds Copilot CLI's session
/// state, tool results before the hook replaced a secret) is removed; one of a running process is kept, and so is
/// anything that is not a launch directory.
#[test]
fn stale_launch_directories_of_ended_processes_are_removed() {
    let fx = Fx::new();
    let req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-stale");
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let live = prepare(&req, &secrets).unwrap();
    let parent = req.runtime_dir.clone();
    // A process id that ended: a child that was started and awaited.
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let stale = parent.join(format!("launch-conv-fak-{dead}-0000abcd"));
    std::fs::create_dir_all(stale.join("copilot-home/session-state/fake-session")).unwrap();
    std::fs::write(stale.join("copilot-home/session-state/fake-session/events.jsonl"), "{\"fake\":true}\n").unwrap();
    let other = parent.join("not-a-launch");
    std::fs::create_dir_all(&other).unwrap();
    let target = fx.base.path().join("elsewhere");
    std::fs::create_dir_all(&target).unwrap();
    let link = parent.join(format!("launch-conv-lnk-{dead}-0000abce"));
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let removed = partnerit_agents::remove_stale_launch_dirs(&parent);
    assert_eq!(removed, vec![stale.clone()]);
    assert!(!stale.exists());
    assert!(live.dir().exists(), "the launch of this (running) process is kept");
    assert!(other.exists() && target.exists() && std::fs::symlink_metadata(&link).is_ok());
    // A parent that does not exist is nothing to do.
    assert!(partnerit_agents::remove_stale_launch_dirs(&fx.base.path().join("missing")).is_empty());
}

/// job-8vg.24: an interactive Copilot launch trusts its working directory in the launch's copy of `config.json`
/// (Copilot does not ask "Do you trust the files in this folder?"), keeping the user's entries and dropping the
/// file's `//` comments; a print launch copies the file unchanged; a file that is not JSON is copied unchanged with a
/// warning. Nothing is written into the user's own file.
#[test]
fn copilot_interactive_trusts_its_working_directory_in_the_launch_copy_only() {
    let fx = Fx::new();
    let user = fx.home.join(".copilot/config.json");
    let original = "// User settings belong in settings.json.\n// This file is managed automatically.\n{\n  \"loggedInUsers\": [{\"host\": \"https://github.com\", \"login\": \"fake-user\"}],\n  \"trustedFolders\": [\"/srv/fake-trusted\"]\n}\n";
    std::fs::write(&user, original).unwrap();

    let req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-trust");
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(l.warnings().is_empty(), "{:?}", l.warnings());
    let copy = read_json(&l.dir().join("copilot-home/config.json"));
    assert_eq!(copy["trustedFolders"], serde_json::json!(["/srv/fake-trusted", req.workdir.to_string_lossy()]));
    assert_eq!(copy["loggedInUsers"][0]["login"], "fake-user");
    assert_eq!(mode(&l.dir().join("copilot-home/config.json")), 0o600);
    assert_eq!(std::fs::read_to_string(&user).unwrap(), original, "the user's own file is not changed");
    drop(l);

    // Already trusted: listed once. No list yet: one is made.
    let work = req.workdir.to_string_lossy().into_owned();
    let twice = partnerit_agents::copilot_config_trusting(format!("{{\"trustedFolders\": [\"{work}\"]}}").as_bytes(), &req.workdir).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&twice).unwrap()["trustedFolders"], serde_json::json!([work]));
    let fresh = partnerit_agents::copilot_config_trusting(b"{}", &req.workdir).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&fresh).unwrap()["trustedFolders"], serde_json::json!([work]));
    assert!(partnerit_agents::copilot_config_trusting(b"{\"trustedFolders\": 1}", &req.workdir).is_none());

    // Print mode: unchanged (a `-p` run does not ask, and trust there would load the folder's configuration).
    let req = fx.request(CliKind::Copilot, Mode::Print { prompt: "say hi".into() }, "conv-fake-copilot-trust-p");
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert_eq!(std::fs::read_to_string(l.dir().join("copilot-home/config.json")).unwrap(), original);
    drop(l);

    // Not JSON: copied as it is, with a warning.
    std::fs::write(&user, "{not json").unwrap();
    let req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-trust-bad");
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert_eq!(std::fs::read_to_string(l.dir().join("copilot-home/config.json")).unwrap(), "{not json");
    assert!(l.warnings().len() == 1 && l.warnings()[0].contains("not pre-trusted"), "{:?}", l.warnings());
}

/// job-8vg.24: the first prompt of an interactive Copilot launch is read from the session log Copilot creates in the
/// launch's own COPILOT_HOME with that prompt; the session directory alone (made at start) does not count.
#[test]
fn copilot_first_prompt_is_seen_in_the_launch_directory() {
    let fx = Fx::new();
    let req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-prompt");
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(!partnerit_agents::copilot_prompt_submitted(l.dir()));
    let session = l.dir().join("copilot-home/session-state/00000000-fake-session");
    std::fs::create_dir_all(session.join("checkpoints")).unwrap();
    std::fs::write(session.join("workspace.yaml"), "fake: true\n").unwrap();
    assert!(!partnerit_agents::copilot_prompt_submitted(l.dir()), "Copilot makes the session directory at start");
    std::fs::write(session.join("events.jsonl"), "{\"fake\":true}\n").unwrap();
    assert!(partnerit_agents::copilot_prompt_submitted(l.dir()));
    assert!(!partnerit_agents::copilot_prompt_submitted(&fx.base.path().join("missing")));
}

/// job-k55: with the user's configuration, Claude Code reads the user's, the project's and the local settings, loads
/// the user's MCP servers and skills (no `--strict-mcp-config`, no `--disable-slash-commands`), and still keeps out what
/// the project brings and the user did not choose: plugins the project or local file enables and the user does not,
/// and the project's `.mcp.json` servers the user did not approve in their own settings.
#[test]
fn claude_with_the_user_configuration_keeps_out_only_what_the_project_brings() {
    let fx = Fx::new();
    let work = fx.base.path().join("user work");
    std::fs::create_dir_all(work.join(".claude")).unwrap();
    std::fs::write(work.join(".claude/settings.json"), "{\"enabledPlugins\": {\"proj@mkt\": true, \"both@mkt\": true}, \"enableAllProjectMcpServers\": true}").unwrap();
    std::fs::write(work.join(".claude/settings.local.json"), "{\"enabledPlugins\": {\"local@mkt\": true}}").unwrap();
    std::fs::write(work.join(".mcp.json"), "{\"mcpServers\": {\"proj-server\": {\"command\": \"x\"}, \"approved-server\": {\"command\": \"y\"}}}").unwrap();
    let user_settings = fx.home.join(".claude/settings.json");
    let user_text = "{\"enabledPlugins\": {\"both@mkt\": true, \"mine@mkt\": true}, \"enabledMcpjsonServers\": [\"approved-server\"]}";
    std::fs::write(&user_settings, user_text).unwrap();
    let before = listing(&fx.home);

    let mut req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-user");
    req.workdir = work.clone();
    req.user_config = true;
    req.claude_user_settings = Some(user_settings.clone());
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(l.warnings().is_empty(), "{:?}", l.warnings());
    let a = l.args();
    assert!(has_pair(a, "--setting-sources", "user,project,local"), "{a:?}");
    assert!(!a.contains(&"--strict-mcp-config".into()) && !a.contains(&"--disable-slash-commands".into()), "{a:?}");
    assert!(a.contains(&"--no-chrome".into()) && has_pair(a, "--mcp-config", &l.dir().join("mcp.json").to_string_lossy()));
    assert!(has_pair(a, "--allowedTools", "mcp__partnerit") && a.contains(&"Bash(ssh *)".into()));
    let s = read_json(&l.dir().join("settings.json"));
    // The user's own `both@mkt` stays on; the project's and the local file's others are off.
    assert_eq!(s["enabledPlugins"], serde_json::json!({"proj@mkt": false, "local@mkt": false}));
    assert_eq!(s["disabledMcpjsonServers"], serde_json::json!(["proj-server"]));
    assert_eq!(s["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"], "block");
    assert_eq!(s["disableAllHooks"], false, "no file turns hooks off; the guard hooks are forced on anyway (job-782)");
    drop(l);

    // The user approves every project server: none is turned off.
    std::fs::write(&user_settings, "{\"enableAllProjectMcpServers\": true}").unwrap();
    let req2 = LaunchRequest { conversation: ConversationId::native("conv-fake-claude-user2").unwrap(), ..req.clone() };
    let secrets = fx.table.register(&req2.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req2, &secrets).unwrap();
    assert!(read_json(&l.dir().join("settings.json")).get("disabledMcpjsonServers").is_none());
    drop(l);

    // An unreadable user file: a warning, and everything the project brings is off.
    std::fs::write(&user_settings, "{not json").unwrap();
    let req3 = LaunchRequest { conversation: ConversationId::native("conv-fake-claude-user3").unwrap(), ..req.clone() };
    let secrets = fx.table.register(&req3.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req3, &secrets).unwrap();
    assert!(l.warnings().len() == 1 && l.warnings()[0].contains("could not be read"), "{:?}", l.warnings());
    let s = read_json(&l.dir().join("settings.json"));
    assert_eq!(s["enabledPlugins"], serde_json::json!({"proj@mkt": false, "both@mkt": false, "local@mkt": false}));
    assert_eq!(s["disabledMcpjsonServers"], serde_json::json!(["approved-server", "proj-server"]));
    drop(l);
    std::fs::write(&user_settings, user_text).unwrap();

    // Without the user's configuration (the test driver): the isolation of spike 0.4, the local file is not a source,
    // and the user's settings file is not consulted.
    let req4 = LaunchRequest { conversation: ConversationId::native("conv-fake-claude-user4").unwrap(), user_config: false, ..req.clone() };
    let secrets = fx.table.register(&req4.conversation, CliKind::Claude).unwrap();
    let l = prepare(&req4, &secrets).unwrap();
    let a = l.args();
    assert!(has_pair(a, "--setting-sources", "project") && a.contains(&"--strict-mcp-config".into()) && a.contains(&"--disable-slash-commands".into()));
    let s = read_json(&l.dir().join("settings.json"));
    assert_eq!(s["enabledPlugins"], serde_json::json!({"proj@mkt": false, "both@mkt": false}));
    assert!(s.get("disabledMcpjsonServers").is_none(), "--strict-mcp-config keeps them out");
    drop(l);
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");
}

/// job-k55: with the user's configuration, a Copilot launch keeps its own COPILOT_HOME and brings in the user's
/// settings, MCP servers and tool approvals (copies), hooks and agents (links), skill folders (COPILOT_SKILLS_DIRS),
/// installed plugins that are on (`--plugin-dir`) and the model provider file (path only); the user's instructions are
/// not brought. Nothing is written into the user's directories.
#[test]
fn copilot_with_the_user_configuration_brings_the_users_pieces_into_its_own_home() {
    let fx = Fx::new();
    let user = fx.home.join(".copilot");
    let plugins = user.join("installed-plugins/_direct");
    for d in ["hooks", "agents", "skills/fake-skill", "instructions"] {
        std::fs::create_dir_all(user.join(d)).unwrap();
    }
    std::fs::create_dir_all(fx.home.join(".agents/skills/agents-skill")).unwrap();
    for p in ["on-1", "off-1", "dflt-1"] {
        std::fs::create_dir_all(plugins.join(p)).unwrap();
    }
    let config = serde_json::json!({
        "loggedInUsers": [{"host": "https://github.com", "login": "fake-user"}],
        "installedPlugins": [
            {"name": "on", "marketplace": "mkt", "enabled": true, "cache_path": plugins.join("on-1")},
            {"name": "off", "marketplace": "mkt", "enabled": true, "cache_path": plugins.join("off-1")},
            {"name": "dflt", "marketplace": "", "enabled": false, "cache_path": plugins.join("dflt-1")},
            {"name": "gone", "marketplace": "mkt", "enabled": true, "cache_path": plugins.join("gone-1")}
        ]
    });
    std::fs::write(user.join("config.json"), serde_json::to_vec(&config).unwrap()).unwrap();
    std::fs::write(user.join("settings.json"), "{\"model\": \"fake-model\", \"enabledPlugins\": {\"off@mkt\": false}}").unwrap();
    std::fs::write(user.join("mcp-config.json"), "{\"mcpServers\": {\"playwright\": {\"command\": \"npx\"}, \"mine\": {\"command\": \"x\"}}}").unwrap();
    std::fs::write(user.join("permissions-config.json"), "{\"fake\": true}").unwrap();
    std::fs::write(user.join("hooks/user-hook.json"), "{\"version\": 1, \"hooks\": {}}").unwrap();
    std::fs::write(user.join("hooks/partnerit.json"), "{\"version\": 1, \"hooks\": {}}").unwrap();
    std::fs::write(user.join("copilot-instructions.md"), "fake personal instructions").unwrap();
    std::fs::write(user.join("providers.json"), "{}").unwrap();
    let work = fx.base.path().join("copilot user work");
    std::fs::create_dir_all(work.join(".git")).unwrap();
    std::fs::write(work.join(".mcp.json"), "{\"mcpServers\": {\"playwright\": {\"command\": \"npx\"}}}").unwrap();
    let before = listing(&fx.home);

    let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-user");
    req.workdir = work.clone();
    req.user_config = true;
    req.copilot_config = Some(user.join("config.json"));
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let h = l.dir().join("copilot-home");
    assert_eq!(l.env().get("COPILOT_HOME").map(PathBuf::from), Some(h.clone()), "the launch keeps its own home");
    for f in ["settings.json", "mcp-config.json", "permissions-config.json"] {
        assert_eq!(std::fs::read(h.join(f)).unwrap(), std::fs::read(user.join(f)).unwrap(), "{f}");
        assert!(!std::fs::symlink_metadata(h.join(f)).unwrap().is_symlink() && mode(&h.join(f)) == 0o600, "{f} is a private copy");
    }
    assert_eq!(std::fs::read_link(h.join("hooks/user-hook.json")).unwrap(), user.join("hooks/user-hook.json"));
    assert!(read_json(&h.join("hooks/partnerit.json"))["hooks"]["preToolUse"].is_array(), "the application's hook file stays its own");
    assert_eq!(std::fs::read_link(h.join("agents")).unwrap(), user.join("agents"));
    assert_eq!(std::fs::read_to_string(h.join("copilot-instructions.md")).unwrap(), *INSTRUCTIONS, "the user's instructions are not brought");
    assert!(!h.join("instructions").exists() && !h.join("skills").exists());
    let skills = l.env().get("COPILOT_SKILLS_DIRS").unwrap();
    assert!(skills.starts_with(&format!("{},{}", user.join("skills").display(), fx.home.join(".agents/skills").display())), "{skills}");
    if std::env::var_os("COPILOT_PROVIDERS_CONFIG").is_none() {
        assert_eq!(l.env().get("COPILOT_PROVIDERS_CONFIG").map(PathBuf::from), Some(user.join("providers.json")));
    }
    let dirs: Vec<&str> = l.args().windows(2).filter(|w| w[0] == "--plugin-dir").map(|w| w[1].as_str()).collect();
    assert_eq!(dirs, [plugins.join("on-1").to_string_lossy()], "on; not the one settings turn off, the disabled one or a missing one");
    assert_eq!(l.env().get("COPILOT_PLUGIN_DIR_ONLY").map(String::as_str), Some("true"), "the project's plugins are not discovered");
    assert!(l.args().contains(&"--disable-mcp-server=playwright".into()) && l.args().contains(&"--sync-session=off".into()));
    assert_eq!(l.warnings().len(), 2, "{:?}", l.warnings());
    assert!(l.warnings().iter().any(|w| w.contains("named like your own server playwright")), "{:?}", l.warnings());
    assert!(l.warnings().iter().any(|w| w.contains("hooks/partnerit.json")), "{:?}", l.warnings());
    drop(l);
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");

    // Without the user's configuration (the test driver): only the copy of config.json.
    let req2 = LaunchRequest { conversation: ConversationId::native("conv-fake-copilot-user2").unwrap(), user_config: false, ..req.clone() };
    let secrets = fx.table.register(&req2.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req2, &secrets).unwrap();
    let h = l.dir().join("copilot-home");
    for f in ["settings.json", "mcp-config.json", "permissions-config.json", "agents", "hooks/user-hook.json"] {
        assert!(std::fs::symlink_metadata(h.join(f)).is_err(), "{f}");
    }
    assert!(!l.args().contains(&"--plugin-dir".into()) && !l.env().contains_key("COPILOT_SKILLS_DIRS") && !l.env().contains_key("COPILOT_PROVIDERS_CONFIG"));
}

/// job-782 (owner's decision, 2026-12-10): a project that turns every hook off (`disableAllHooks: true` in its
/// `.claude/settings.json` or `.claude/settings.local.json`) does not turn off the launch's guard hooks: the launch's
/// `--settings` sets `disableAllHooks: false`, which outranks them. The user's own choice in their settings is kept:
/// the key is left out and a warning says the launch is not guarded. Without the user's configuration (the test driver)
/// the key is always set.
#[test]
fn claude_forces_the_guard_hooks_on_against_the_project_but_not_against_the_user() {
    let fx = Fx::new();
    let work = fx.base.path().join("hooks work");
    std::fs::create_dir_all(work.join(".claude")).unwrap();
    let user_settings = fx.home.join(".claude/settings.json");
    let mut n = 0;
    let mut launch = |project: Option<&str>, local: Option<&str>, user: Option<&str>, user_config: bool| {
        for (file, text) in [("settings.json", project), ("settings.local.json", local)] {
            let path = work.join(".claude").join(file);
            match text {
                Some(t) => std::fs::write(&path, t).unwrap(),
                None => drop(std::fs::remove_file(&path)),
            }
        }
        match user {
            Some(t) => std::fs::write(&user_settings, t).unwrap(),
            None => drop(std::fs::remove_file(&user_settings)),
        }
        n += 1;
        let mut req = fx.request(CliKind::Claude, Mode::Interactive, &format!("conv-fake-claude-hooks-{n}"));
        req.workdir = work.clone();
        req.user_config = user_config;
        req.claude_user_settings = Some(user_settings.clone());
        let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
        let l = prepare(&req, &secrets).unwrap();
        let s = read_json(&l.dir().join("settings.json"));
        assert!(s["hooks"]["SessionStart"].is_array());
        (s.get("disableAllHooks").cloned(), l.warnings().to_vec())
    };
    let off = Some("{\"disableAllHooks\": true}");
    let forced = Some(serde_json::json!(false));
    let none: Vec<String> = Vec::new();

    // The project's shared file turns hooks off: forced on.
    assert_eq!(launch(off, None, None, true), (forced.clone(), none.clone()));
    // The project's local file turns hooks off: forced on.
    assert_eq!(launch(None, off, None, true), (forced.clone(), none.clone()));
    // Nothing turns hooks off: still written (the default value, and it covers files the launch does not read).
    assert_eq!(launch(None, None, Some("{}"), true), (forced.clone(), none.clone()));
    // The user turned hooks off: the key is left out (the user's choice holds, the project's too), with a warning.
    let (key, warnings) = launch(off, None, off, true);
    assert_eq!(key, None);
    assert!(warnings.len() == 1 && warnings[0].contains("not guarded"), "{warnings:?}");
    // The user's `false` is no choice to turn them off.
    assert_eq!(launch(off, None, Some("{\"disableAllHooks\": false}"), true), (forced.clone(), none.clone()));
    // Without the user's configuration the user's settings are not a source: always forced on.
    assert_eq!(launch(off, None, off, false), (forced, none));
}

/// job-782: Copilot CLI 1.0.124 has no launch setting that outranks a repository's `disableAllHooks` (checked with
/// `/env`), so the launch keeps its hook file and warns that it will not be guarded, naming the project's file.
#[test]
fn copilot_warns_when_the_project_turns_all_hooks_off() {
    let fx = Fx::new();
    let work = fx.base.path().join("copilot hooks work");
    let sub = work.join("sub");
    std::fs::create_dir_all(work.join(".git")).unwrap();
    std::fs::create_dir_all(work.join(".github/copilot")).unwrap();
    std::fs::create_dir_all(sub.join(".claude")).unwrap();
    std::fs::write(work.join(".github/copilot/settings.json"), "{\"disableAllHooks\": true}").unwrap();
    std::fs::write(sub.join(".claude/settings.json"), "{\"disableAllHooks\": false}").unwrap();
    // Above the repository root: not the project's, not read.
    std::fs::create_dir_all(fx.base.path().join(".claude")).unwrap();
    std::fs::write(fx.base.path().join(".claude/settings.local.json"), "{\"disableAllHooks\": true}").unwrap();
    let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-hooks");
    req.workdir = sub.clone();
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(read_json(&l.dir().join("copilot-home/hooks/partnerit.json"))["hooks"]["sessionStart"].is_array());
    assert_eq!(l.warnings().len(), 1, "{:?}", l.warnings());
    assert!(l.warnings()[0].contains(".github/copilot/settings.json") && l.warnings()[0].contains("not guarded"), "{:?}", l.warnings());
    drop(l);

    // The local file and the Claude Code files count too; a project without the key gives no warning.
    std::fs::remove_file(work.join(".github/copilot/settings.json")).unwrap();
    std::fs::write(sub.join(".claude/settings.json"), "{}").unwrap();
    assert!(partnerit_agents::workspace_hooks_off(&sub).is_empty());
    std::fs::write(work.join(".github/copilot/settings.local.json"), "{\"disableAllHooks\": true}").unwrap();
    std::fs::write(sub.join(".claude/settings.json"), "// comment\n{\"disableAllHooks\": true,}").unwrap();
    assert_eq!(
        partnerit_agents::workspace_hooks_off(&sub),
        [sub.join(".claude/settings.json"), work.join(".github/copilot/settings.local.json")]
    );
}
