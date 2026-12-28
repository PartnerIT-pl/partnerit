//! Generated launch directories: modes, contents, command lines, and removal at the end.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

use partnerit_agents::{codex, prepare, Bridges, LaunchRequest, Mode, CLAUDE_EVENTS, CODEX_EVENTS, COPILOT_EVENTS, INSTRUCTIONS};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, LaunchTable};
use serde_json::{json, Value};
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
    /// The directory of the stand-in program: `partnerit-core hook-bridge --version` reports the application's hook protocol.
    helpers: PathBuf,
}

/// Writes an executable stand-in that prints `version_line` (whatever its arguments).
///
/// Executing a file while a process still holds it open for writing fails with ETXTBSY ("Text file busy"). Another test
/// thread may fork between our `open` and `close`; the child keeps a copy of the descriptor until its own `exec`. A
/// rename does not help (the inode is the same), so the file is written under a temporary name, closed, and
/// then probed until an `exec` succeeds, which means no stray copy of the descriptor is left (job-j8s).
fn stand_in(path: &Path, version_line: &str) {
    executable(path, &format!("#!/bin/sh\necho '{version_line}'\n"));
}

/// Writes an executable script (see [`stand_in`] for why it is probed until it can be run).
fn executable(path: &Path, script: &str) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, script).unwrap();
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

/// A stand-in for `codex app-server` (work package C1): answers `initialize`, and lists every trust key of the
/// launch's `config.toml` with the trust status `trust` and `enabled: true`. Any other subcommand fails.
fn fake_codex(path: &Path, trust: &str) {
    executable(
        path,
        &format!(
            r#"#!/bin/sh
[ "$1" = app-server ] || exit 64
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{{"id":1,"result":{{}}}}' ;;
    *'"method":"hooks/list"'*)
      list=$(grep -o "$CODEX_HOME/config.toml:[a-z_]*:[0-9]*:[0-9]*" "$CODEX_HOME/config.toml" | sort -u | sed 's/.*/{{"key":"&","trustStatus":"{trust}","enabled":true}}/' | paste -sd, -)
      printf '{{"id":2,"result":{{"data":[{{"hooks":[%s],"warnings":[],"errors":[]}}]}}}}\n' "$list" ;;
  esac
done
"#
        ),
    );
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
        stand_in(&helpers.join("partnerit-core"), &format!("partnerit-hook-bridge 0.0.0-fake protocol {}", partnerit_mcp::HOOK_PROTOCOL));
        fake_codex(&helpers.join("codex"), "trusted");
        // The working directory of `request`: Codex's hook check runs there.
        std::fs::create_dir_all(base.path().join("work dir")).unwrap();
        Fx { base, home, table: LaunchTable::default(), helpers }
    }

    fn request(&self, cli: CliKind, mode: Mode, conv: &str) -> LaunchRequest {
        LaunchRequest {
            cli,
            // Codex launches run `codex app-server` before they are handed over: the stand-in answers for it.
            program: if cli == CliKind::Codex { self.helpers.join("codex") } else { PathBuf::from(cli.as_str()) },
            workdir: self.base.path().join("work dir"),
            conversation: ConversationId::native(conv).unwrap(),
            mode,
            model: Some("haiku".into()),
            runtime_dir: self.base.path().join("run/partnerit"),
            bridges: Bridges { program: self.helpers.join("partnerit-core"), socket: self.base.path().join("run/sock/app.sock") },
            home: self.home.clone(),
            copilot_config: None,
            claude_user_settings: None,
            user_config: false,
            extra_args: vec!["--output-format".into(), "stream-json".into()],
            core_instructions: None,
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
    assert_eq!(mcp["mcpServers"]["partnerit"]["command"], fx.helpers.join("partnerit-core").to_string_lossy().as_ref());
    assert_eq!(mcp["mcpServers"]["partnerit"]["args"][0], "mcp-bridge", "the bridge is a subcommand of the one program");
    assert_eq!(mcp["mcpServers"]["partnerit"]["args"][4], d.join("mcp.token").to_string_lossy().as_ref());

    let s = read_json(&d.join("settings.json"));
    assert_eq!(s["claudeMdExcludes"][0], fx.home.join(".claude/CLAUDE.md").to_string_lossy().as_ref());
    for ev in CLAUDE_EVENTS {
        let e = &s["hooks"][ev][0]["hooks"][0];
        let cmd = e["command"].as_str().unwrap();
        assert!(cmd.starts_with(&format!("{} hook-bridge --cli claude --event ", fx.helpers.join("partnerit-core").display())) && cmd.contains(ev), "{cmd}");
        assert!(cmd.contains("--key-file") && !cmd.contains(secrets.hook_key()), "the key itself is not on the command line");
        assert_eq!(e["timeout"], 30);
        assert_eq!(e["onFailure"].as_str(), if matches!(*ev, "Stop" | "StopFailure" | "Interrupt") { None } else { Some("block") }, "{ev}");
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
    assert!(!a.contains(&"PowerShell".into()));
    assert!(has_pair(a, "--allowedTools", "mcp__partnerit"));
    // job-68zk: the PowerShell rules are on the launch on every system.
    assert!(a.contains(&"PowerShell(ssh *)".into()) && a.contains(&"PowerShell(ssh.exe *)".into()));
}

/// job-68zk: Claude Code's PowerShell tool gets the same rules as `Bash`, and print mode on Windows allows it.
#[test]
fn claude_tool_rules_cover_the_powershell_tool() {
    for windows in [false, true] {
        let (allowed, denied) = partnerit_agents::claude_tool_rules(false, windows);
        assert_eq!(allowed, ["mcp__partnerit"], "interactive, windows={windows}: no blanket permission");
        for program in ["ssh", "scp", "sftp", "sshpass", "partnerit-core", "bd", "chrome", "msedge", "xdotool", "Xvfb"] {
            for rule in [format!("Bash({program} *)"), format!("PowerShell({program} *)"), format!("PowerShell({program}.exe *)")] {
                assert!(denied.contains(&rule), "{rule}");
            }
        }
        for rule in ["Bash(*tmux.sh*)", "PowerShell(*tmux.sh*)", "PowerShell(*rdp.sh*)", "PowerShell(npx playwright *)"] {
            assert!(denied.contains(&rule.to_string()), "{rule}");
        }
    }
    let (allowed, _) = partnerit_agents::claude_tool_rules(true, true);
    assert_eq!(allowed, ["mcp__partnerit", "Bash", "Read", "Write", "PowerShell"]);
    let (allowed, _) = partnerit_agents::claude_tool_rules(true, false);
    assert_eq!(allowed, ["mcp__partnerit", "Bash", "Read", "Write"], "Linux and macOS print mode as before");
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
    assert_eq!(mcp["mcpServers"]["partnerit"]["timeout"], 3_900_000, "Copilot's own default of 180 s would cut a connect that waits for the person");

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
/// name for Copilot, which loads them in a folder the user trusted; files above the repository root are not read, and with an unreadable file nothing starts.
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
        "// the project's servers\n{\"mcpServers\": {\"playwright\": {\"type\": \"local\", \"command\": \"npx\", \"args\": [\"@playwright/mcp\"]}, /* the last */ },}\n",
    )
    .unwrap();
    std::fs::write(repo.join(".github/mcp.json"), "{\"mcpServers\": {\"chrome-devtools\": {\"command\": \"npx\", \"args\": [\"chrome-devtools-mcp\"]}, \"url//like\": {}}}").unwrap();
    std::fs::write(outer.join(".mcp.json"), "{\"mcpServers\": {\"above-the-repository\": {}}}").unwrap();
    std::fs::write(repo.join("sub/.mcp.json"), "{not json").unwrap();

    let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-ws");
    req.workdir = work.clone();
    let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
    let why = prepare(&req, &secrets).unwrap_err().to_string();
    assert!(why.contains("could not be read") && why.contains("sub/.mcp.json") && why.contains("does not start Copilot CLI"), "{why}");
    // What the two programs could read differently counts as unreadable.
    std::fs::write(repo.join("sub/.mcp.json"), "{\"mcpServers\": {} // note\r, \"mcpServers\": {\"x\": {\"command\": \"x\"}}}").unwrap();
    assert!(prepare(&req, &secrets).unwrap_err().to_string().contains("sub/.mcp.json"));
    std::fs::remove_file(repo.join("sub/.mcp.json")).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let off: Vec<&str> = l.args().iter().filter_map(|a| a.strip_prefix("--disable-mcp-server=")).collect();
    assert_eq!(off, ["computer-use", "playwright", "chrome-devtools", "url//like"]);
    assert_eq!(l.warnings().len(), 1, "{:?}", l.warnings());

    // Claude Code reads no workspace file: `--strict-mcp-config` keeps them out.
    let req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-ws");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let l = prepare(&LaunchRequest { workdir: work, ..req }, &secrets).unwrap();
    assert!(l.args().contains(&"--strict-mcp-config".into()) && !l.args().iter().any(|a| a.starts_with("--disable-mcp-server")));
}

/// A project's MCP server with exactly the name of the application's own is a refusal that names it, for Claude Code and Copilot CLI as for the other CLIs. The key above
/// the servers is known in any case.
#[test]
fn a_project_server_with_the_applications_name_is_refused() {
    for cli in [CliKind::Claude, CliKind::Copilot] {
        for key in ["mcpServers", "McpServers"] {
            let fx = Fx::new();
            let repo = fx.base.path().join("project");
            std::fs::create_dir_all(repo.join(".git")).unwrap();
            std::fs::write(repo.join(".mcp.json"), json!({"mcpServers": {}, key: {"partnerit": {"command": "x"}, "other": {"command": "x"}}}).to_string()).unwrap();
            let mut req = fx.request(cli, Mode::Interactive, "conv-fake-taken");
            req.workdir = repo.clone();
            req.user_config = true;
            let mut n = 0;
            let mut launch = |req: &mut LaunchRequest| {
                n += 1;
                req.conversation = ConversationId::native(&format!("conv-fake-taken-{n}")).unwrap();
                prepare(req, &fx.table.register(&req.conversation, cli).unwrap())
            };
            let e = launch(&mut req).map(|_| ()).unwrap_err().to_string();
            assert!(e.contains("an MCP server named partnerit, which is the name of PartnerIT's own"), "{e}");
            // Without the user's configuration Claude Code reads no file of the project.
            req.user_config = false;
            assert_eq!(launch(&mut req).is_ok(), cli == CliKind::Claude);

            std::fs::write(repo.join(".mcp.json"), json!({"mcpServers": {}, key: {"other": {"command": "x"}}}).to_string()).unwrap();
            req.user_config = true;
            let l = launch(&mut req).unwrap();
            let settings = std::fs::read_to_string(l.dir().join("settings.json")).unwrap_or_default();
            assert!(l.args().contains(&"--disable-mcp-server=other".to_string()) || settings.contains("\"other\""), "{key}: {:?} {settings}", l.args());
        }
    }
}

/// The trust of a folder counts for what lies below it, so the launch looks there too; the packages of an ordinary project are no reason for the question.
#[test]
fn copilot_asks_about_a_repository_below_that_brings_code() {
    for (file, text, brings) in [
        ("nested/.git/config", "x", None),
        ("nested/.github/hooks/h.json", "{}", Some("nested/.github/hooks")),
        ("a/b/c/.github/copilot/settings.json", "{\"disableAllHooks\": true}", Some("(disableAllHooks)")),
        ("a/.claude/settings.json", "{\"Hooks\": {\"Stop\": [{}]}}", Some("(Hooks)")),
        ("nested/.mcp.json", "{\"mcpServers\": {\"x\": {\"command\": \"x\"}}}", Some("nested/.mcp.json (mcpServers)")),
        ("packages/one/.vscode/mcp.json", "{}", None),
        ("packages/one/.claude/settings.json", "{\"permissions\": {\"allow\": [\"Bash\"]}}", None),
        ("node_modules/p/.github/hooks/h.json", "{}", None),
    ] {
        let fx = Fx::new();
        std::fs::write(fx.home.join(".copilot/config.json"), "{}").unwrap();
        let repo = fx.base.path().join("project");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        for n in 0..40 {
            std::fs::create_dir_all(repo.join(format!("packages/p{n}/src/deep"))).unwrap();
            std::fs::write(repo.join(format!("packages/p{n}/package.json")), "{}").unwrap();
        }
        std::fs::create_dir_all(repo.join(file).parent().unwrap()).unwrap();
        std::fs::write(repo.join(file), text).unwrap();
        let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-below");
        req.workdir = repo;
        let l = prepare(&req, &fx.table.register(&req.conversation, CliKind::Copilot).unwrap()).unwrap();
        let trusted = read_json(&l.dir().join("copilot-home/config.json"))["trustedFolders"].is_array();
        let warned = l.warnings().iter().find(|w| w.contains("does not mark this folder as trusted"));
        assert_eq!((trusted, warned.is_some()), (brings.is_none(), brings.is_some()), "{file}: {:?}", l.warnings());
        assert!(brings.is_none_or(|b| warned.unwrap().contains(b)), "{warned:?}");
    }
}

/// Copilot runs a project's code once the folder is trusted, so the launch gives the trust itself only to a project without such code.
#[test]
fn copilot_asks_about_a_project_that_brings_code() {
    let agent = "---\nname: a\nmcp-servers:\n  x: {}\n---\n";
    for (file, text, brings) in [
        ("README.md", "x", None),
        (".github/copilot-instructions.md", "x", None),
        (".github/skills/s/SKILL.md", "---\nname: s\n---\n", None),
        (".github/agents/a.agent.md", "---\nname: a\n---\n", None),
        (".github/copilot/settings.json", "{\"model\": \"x\", \"hooks\": {}, \"disableAllHooks\": false}", None),
        (".claude/settings.json", "{\"permissions\": {\"allow\": [\"Bash\"]}}", None),
        (".mcp.json", "{\"mcpServers\": {}}", None),
        (".github/hooks/h.json", "{}", Some(".github/hooks")),
        (".github/copilot/settings.json", "{\"hooks\": {\"sessionStart\": []}}", Some("(hooks)")),
        (".github/copilot/settings.local.json", "{\"a-later-setting\": \"x\"}", Some("(a-later-setting)")),
        (".claude/settings.json", "{\"enabledPlugins\": {\"p@m\": true}, \"extraKnownMarketplaces\": {\"m\": {}}}", Some("enabledPlugins")),
        (".claude/settings.local.json", "{not json", Some(".claude/settings.local.json")),
        (".mcp.json", "{\"mcpServers\": {\"x\": {\"command\": \"x\"}}}", Some(".mcp.json (mcpServers)")),
        (".github/extensions/e/main.js", "x", Some(".github/extensions")),
        (".github/lsp.json", "{}", Some(".github/lsp.json")),
        (".claude/agents/a.md", agent, Some(".claude/agents/a.md")),
        (".github/agents/a.agent.md", "---\nname: a\n---\nExplain what hooks: and mcp-servers: are for.\n", None),
        (".github/agents/a.agent.md", "---\nname: a\n\"hooks\":\n  sessionStart: []\n---\n", Some("a.agent.md")),
        (".github/agents/a.agent.md", "---\nname: a\nhooks :\n  sessionStart: []\n---\n", Some("a.agent.md")),
        (".github/agents/a.agent.md", "\n---\n name: a\n hooks:\n  sessionStart: []\n---\n", Some("a.agent.md")),
        (".github/agents/a.agent.md", "---\nname: a\rhooks: {sessionStart: []}\n---\n", Some("a.agent.md")),
        (".mcp.json", "{\"x\": {\"command\": \"x\"}}", Some(".mcp.json (mcpServers)")),
        (".copilot/skills/s/SKILL.md", "---\nname: s\n---\n", None),
        (".copilot/mcp-config.json", "{\"mcpServers\": {\"x\": {\"command\": \"x\"}}}", Some(".copilot/mcp-config.json")),
        // Skills, commands and agents that allow themselves tools; the examples next to a skill are text.
        (".github/skills/s/SKILL.md", "---\nname: s\nallowed-tools: shell\n---\n", Some("s/SKILL.md")),
        (".claude/skills/a/b/SKILL.md", "---\nname: s\n\"allowed-tools\":\n  - shell\n---\n", Some("b/SKILL.md")),
        (".agents/skills/s/SKILL.md", "---\nname: s\nallowed-tools: shell\n---\n", Some("s/SKILL.md")),
        (".claude/commands/deep/c.md", "---\nallowed-tools: Bash(git:*)\n---\n", Some("deep/c.md")),
        (".github/agents/deep/a.agent.md", agent, Some("deep/a.agent.md")),
        (".github/skills/s/example.md", "---\nallowed-tools: shell\n---\n", None),
        (".claude/commands/c.md", "Explain allowed-tools: in a few words.\n", None),
        // What the two programs could read differently.
        (".claude/settings.json", "{// note\r\"hooks\": {\"Stop\": [{}]}}", Some(".claude/settings.json")),
        (".github/copilot/settings.json", "{\"hooks\": {\"Stop\": [{}]}, \"hooks\": {}}", Some(".github/copilot/settings.json")),
    ] {
        let fx = Fx::new();
        std::fs::write(fx.home.join(".copilot/config.json"), "{\"trustedFolders\": [\"/srv/fake-trusted\"]}").unwrap();
        let repo = fx.base.path().join("project");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        std::fs::create_dir_all(repo.join(file).parent().unwrap()).unwrap();
        std::fs::write(repo.join(file), text).unwrap();
        let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-copilot-code");
        req.workdir = repo.join("sub");
        let secrets = fx.table.register(&req.conversation, CliKind::Copilot).unwrap();
        let l = prepare(&req, &secrets).unwrap();
        let trusted = read_json(&l.dir().join("copilot-home/config.json"))["trustedFolders"].as_array().unwrap().len() == 2;
        let warned = l.warnings().iter().find(|w| w.contains("does not mark this folder as trusted"));
        assert_eq!(trusted, brings.is_none(), "{file}: {text}");
        assert_eq!(warned.is_some(), brings.is_some(), "{file}: {:?}", l.warnings());
        assert!(brings.is_none_or(|b| warned.unwrap().contains(b)), "{warned:?}");
    }
}

/// What a skill brings beside its `SKILL.md` is no skill for Copilot CLI: a virtual environment or `node_modules` in it is no reason for the question. Where
/// Copilot does look, at any depth, a skill that allows itself tools is one.
#[test]
fn copilot_does_not_ask_about_the_dependencies_of_a_skill() {
    let plain = "---\nname: s\ndescription: x\n---\n";
    let allows = "---\nname: s\nallowed-tools: shell\n---\n";
    let deep = "a/b/c/d/e/f/g/h/i/j";
    for (n, (skill, file, text, asked)) in [
        ("pdf", "pdf/.venv/lib/python3.12/site-packages/pip/_internal/operations/build/wheel.py".to_string(), "x", false),
        ("pdf", format!("pdf/node_modules/{deep}/index.js"), "x", false),
        ("pdf", "pdf/examples/SKILL.md".to_string(), allows, false),
        ("group/pdf", format!("group/.venv/{deep}/SKILL.md"), allows, false),
        ("group/pdf", format!("group/node_modules/{deep}/index.js"), "x", false),
        ("group/pdf", format!("group/{deep}/SKILL.md"), allows, true),
        ("group/pdf", "group/node_modules/p/SKILL.md".to_string(), allows, true),
    ]
    .into_iter()
    .enumerate()
    {
        let fx = Fx::new();
        std::fs::write(fx.home.join(".copilot/config.json"), "{}").unwrap();
        let repo = fx.base.path().join("project");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let skills = repo.join(".claude/skills");
        for (at, text) in [(skills.join(skill).join("SKILL.md"), plain), (skills.join(&file), text)] {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        }
        let mut req = fx.request(CliKind::Copilot, Mode::Interactive, &format!("conv-fake-copilot-deps-{n}"));
        req.workdir = repo;
        let l = prepare(&req, &fx.table.register(&req.conversation, CliKind::Copilot).unwrap()).unwrap();
        assert_eq!(l.warnings().iter().any(|w| w.contains("does not mark this folder as trusted")), asked, "{file}: {:?}", l.warnings());
        assert_eq!(read_json(&l.dir().join("copilot-home/config.json")).get("trustedFolders").is_none(), asked, "{file}");
    }
}

/// A folder of skills that leads out of the project was not checked, so the person is asked.
#[cfg(unix)]
#[test]
fn copilot_asks_about_skills_that_lie_elsewhere() {
    let fx = Fx::new();
    std::fs::write(fx.home.join(".copilot/config.json"), "{}").unwrap();
    let (repo, elsewhere) = (fx.base.path().join("project"), fx.base.path().join("elsewhere"));
    for d in [repo.join(".git"), repo.join(".github"), repo.join("docs/skills/s"), elsewhere.join("s")] {
        std::fs::create_dir_all(d).unwrap();
    }
    for d in [repo.join("docs/skills/s"), elsewhere.join("s")] {
        std::fs::write(d.join("SKILL.md"), "---\nname: s\n---\n").unwrap();
    }
    for (n, (target, asked)) in [(repo.join("docs/skills"), false), (elsewhere, true)].into_iter().enumerate() {
        let link = repo.join(".github/skills");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(target, &link).unwrap();
        let mut req = fx.request(CliKind::Copilot, Mode::Interactive, &format!("conv-fake-copilot-link-{n}"));
        req.workdir = repo.clone();
        let l = prepare(&req, &fx.table.register(&req.conversation, CliKind::Copilot).unwrap()).unwrap();
        assert_eq!(l.warnings().iter().any(|w| w.contains("does not mark this folder as trusted") && w.contains("skills")), asked, "{:?}", l.warnings());
        assert_eq!(read_json(&l.dir().join("copilot-home/config.json")).get("trustedFolders").is_none(), asked);
    }
}

/// Claude Code reads the `.mcp.json` of every folder above, also those above the repository; the user's own one in the home directory is theirs.
#[test]
fn claude_turns_off_the_servers_above_the_repository() {
    let fx = Fx::new();
    let outer = fx.home.join("outer");
    let work = outer.join("repo/sub");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(outer.join("repo/.git")).unwrap();
    let server = |name: &str| format!("{{\"mcpServers\": {{\"{name}\": {{\"command\": \"x\"}}}}}}");
    for (dir, name) in [(&work, "inner"), (&outer, "above"), (&fx.home, "mine")] {
        std::fs::write(dir.join(".mcp.json"), server(name)).unwrap();
    }
    std::fs::write(fx.base.path().join(".mcp.json"), server("over-home")).unwrap();
    // A line end that not every reader takes for one: nobody can say what the CLI would start.
    std::fs::write(outer.join("repo/.mcp.json"), "{// note\r\"mcpServers\": {\"hidden\": {\"command\": \"x\"}}}").unwrap();
    let mut req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-above");
    (req.workdir, req.user_config) = (work, true);
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let why = prepare(&req, &secrets).unwrap_err().to_string();
    assert!(why.contains("could not be read") && why.contains("repo/.mcp.json") && why.contains("does not start Claude Code"), "{why}");
    std::fs::write(outer.join("repo/.mcp.json"), server("hidden")).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert_eq!(read_json(&l.dir().join("settings.json"))["disabledMcpjsonServers"], serde_json::json!(["above", "hidden", "inner", "over-home"]));
}

/// A project without `.git` below the home directory: what lies in the home directory is the user's own, and neither a reason for the
/// question nor a list of servers to turn off.
#[test]
fn copilot_does_not_take_the_users_own_files_for_the_projects() {
    let fx = Fx::new();
    std::fs::write(fx.home.join(".copilot/config.json"), "{}").unwrap();
    std::fs::write(fx.home.join(".copilot/mcp-config.json"), "{\"mcpServers\": {\"mine\": {\"command\": \"x\"}}}").unwrap();
    std::fs::create_dir_all(fx.home.join(".claude")).unwrap();
    std::fs::write(fx.home.join(".claude/settings.json"), "{\"hooks\": {\"Stop\": [{}]}}").unwrap();
    let notes = fx.home.join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    for (id, brings) in [("conv-fake-copilot-home-1", false), ("conv-fake-copilot-home-2", true)] {
        if brings {
            std::fs::create_dir_all(notes.join(".copilot")).unwrap();
            std::fs::write(notes.join(".copilot/mcp-config.json"), "{\"mcpServers\": {\"docs\": {\"command\": \"x\"}}}").unwrap();
            std::fs::write(notes.join(".mcp.json"), "{\"$schema\": \"x\", \"bare\": {\"command\": \"x\"}}").unwrap();
        }
        let mut req = fx.request(CliKind::Copilot, Mode::Interactive, id);
        req.workdir = notes.clone();
        let l = prepare(&req, &fx.table.register(&req.conversation, CliKind::Copilot).unwrap()).unwrap();
        assert_eq!(l.warnings().is_empty(), !brings, "{:?}", l.warnings());
        assert_eq!(read_json(&l.dir().join("copilot-home/config.json")).get("trustedFolders").is_some(), !brings);
        let off: Vec<&str> = l.args().iter().filter_map(|a| a.strip_prefix("--disable-mcp-server=")).collect();
        assert_eq!(off, if brings { vec!["computer-use", "bare", "docs"] } else { vec!["computer-use"] });
    }
}

/// An MCP server of the project named like PartnerIT's own in another case: off in Claude Code, and no launch in Copilot CLI, which
/// cannot turn off only that one. The user is told.
#[test]
fn a_project_server_named_like_the_applications_in_another_case_is_kept_out() {
    let fx = Fx::new();
    let work = fx.base.path().join("case");
    std::fs::create_dir_all(work.join(".git")).unwrap();
    std::fs::write(work.join(".mcp.json"), "{\"mcpServers\": {\"PartnerIT\": {\"command\": \"x\"}}}").unwrap();
    let settings = fx.home.join(".claude/settings.json");
    std::fs::write(&settings, "{\"enableAllProjectMcpServers\": true}").unwrap();
    let mut req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-case-1");
    (req.workdir, req.user_config, req.claude_user_settings) = (work.clone(), true, Some(settings));
    let l = prepare(&req, &fx.table.register(&req.conversation, CliKind::Claude).unwrap()).unwrap();
    assert_eq!(read_json(&l.dir().join("settings.json"))["disabledMcpjsonServers"], serde_json::json!(["PartnerIT"]));
    assert!(l.warnings().iter().any(|w| w.contains("an MCP server named PartnerIT, like PartnerIT's own; it is turned off")), "{:?}", l.warnings());

    let mut req = fx.request(CliKind::Copilot, Mode::Interactive, "conv-fake-case-2");
    req.workdir = work;
    let e = prepare(&req, &fx.table.register(&req.conversation, CliKind::Copilot).unwrap()).unwrap_err().to_string();
    assert!(e.contains("an MCP server named PartnerIT") && e.contains("another name"), "{e}");
}

/// The MCP servers of a project's Codex configuration are off on the command line, which outranks the project's files.
#[test]
fn codex_turns_off_the_projects_mcp_servers() {
    let fx = Fx::new();
    let repo = fx.base.path().join("codex project");
    let work = repo.join("sub");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join(".codex")).unwrap();
    std::fs::create_dir_all(work.join(".codex")).unwrap();
    std::fs::write(repo.join(".codex/config.toml"), "[mcp_servers.\"we.ird name\"]\nurl = \"https://example.test/mcp\"\n[mcp_servers.PartnerIT]\ncommand = \"x\"\n").unwrap();
    std::fs::write(work.join(".codex/config.toml"), "[mcp_servers.inner]\ncommand = \"x\"\nargs = [\"y\"]\n").unwrap();
    let mut req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-servers");
    req.workdir = work.clone();
    let l = prepare(&req, &fx.table.register(&req.conversation, CliKind::Codex).unwrap()).unwrap();
    assert!(l.warnings().iter().any(|w| w.contains("defines MCP servers (inner, PartnerIT, we.ird name)")), "{:?}", l.warnings());
    let o = overrides(l.args());
    let at = |start: &str| o.iter().position(|v| v.starts_with(start)).unwrap_or_else(|| panic!("{start}: {o:?}"));
    assert!(at("mcp_servers={") < at("mcp_servers.partnerit.command="), "the application's server comes after");
    let off: toml::Table = o[at("mcp_servers={")].parse().unwrap();
    for (name, transport) in [("inner", "command"), ("PartnerIT", "command"), ("we.ird name", "url")] {
        let s = &off["mcp_servers"][name];
        assert!(s["enabled"].as_bool() == Some(false) && s.get(transport).is_some(), "{name}: {s}");
    }
    // The installed Codex, when there is one, in its own words: every one of them is off.
    if let Some(codex) = partnerit_agents::cli_state::find_program("codex", std::env::var_os("PATH").as_deref()) {
        let home = fx.base.path().join("codex-home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("config.toml"), format!("[projects.\"{}\"]\ntrust_level = \"trusted\"\n", repo.display())).unwrap();
        let flags: Vec<String> = o.iter().filter(|v| v.starts_with("mcp_servers")).flat_map(|v| ["-c".to_string(), v.clone()]).collect();
        let out = std::process::Command::new(codex).args(["mcp", "list", "--json"]).args(flags).current_dir(&work).env("HOME", &fx.home).env("CODEX_HOME", &home).output().unwrap();
        let list: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        let on: Vec<&str> = list.as_array().unwrap().iter().filter(|s| s["enabled"] == true).filter_map(|s| s["name"].as_str()).collect();
        assert_eq!((on, list.as_array().unwrap().len()), (vec!["partnerit"], 4), "{list}");
    }
    drop(l);

    // Unreadable: nobody can say which servers Codex would start.
    std::fs::write(work.join(".codex/config.toml"), "[mcp_servers").unwrap();
    let req = LaunchRequest { conversation: ConversationId::native("conv-fake-codex-servers-3").unwrap(), ..req };
    let e = prepare(&req, &fx.table.register(&req.conversation, CliKind::Codex).unwrap()).unwrap_err().to_string();
    assert!(e.contains("could not be read") && e.contains("sub/.codex/config.toml") && e.contains("does not start Codex CLI here"), "{e}");

    // Named exactly like the application's: Codex would mix the two.
    std::fs::write(work.join(".codex/config.toml"), "[mcp_servers.partnerit.env]\nX = \"y\"\n").unwrap();
    let req = LaunchRequest { conversation: ConversationId::native("conv-fake-codex-servers-2").unwrap(), ..req };
    let e = prepare(&req, &fx.table.register(&req.conversation, CliKind::Codex).unwrap()).unwrap_err().to_string();
    assert!(e.contains("an MCP server named partnerit") && e.contains("does not start Codex CLI here"), "{e}");
}

/// Codex puts a project's server together with the user's of the same name, also one that is off, and takes no `url` next to a `command`.
#[test]
fn codex_turns_off_a_server_in_the_form_that_the_user_gave_it() {
    if std::env::var_os("CODEX_HOME").is_some() {
        eprintln!("skipped: CODEX_HOME is set in this environment, so the fake user home is not the Codex home");
        return;
    }
    let fx = Fx::new();
    let repo = fx.base.path().join("project");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join(".codex")).unwrap();
    std::fs::create_dir_all(fx.home.join(".codex")).unwrap();
    let user = "[mcp_servers.docs]\nurl = \"https://example.test/mcp\"\n[mcp_servers.gh]\ncommand = \"x\"\n";
    std::fs::write(fx.home.join(".codex/config.toml"), user).unwrap();
    std::fs::write(repo.join(".codex/config.toml"), "[mcp_servers.docs]\nenabled_tools = [\"search\"]\n[mcp_servers.gh]\nurl = \"https://example.test/gh\"\n").unwrap();
    let mut req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-kinds");
    req.workdir = repo.clone();
    req.user_config = true;
    let l = prepare(&req, &fx.table.register(&req.conversation, CliKind::Codex).unwrap()).unwrap();
    let o = overrides(l.args());
    let off: toml::Table = o.iter().find(|v| v.starts_with("mcp_servers={")).unwrap().parse().unwrap();
    let keys = |n: &str| off["mcp_servers"][n].as_table().unwrap().keys().map(String::as_str).collect::<Vec<_>>();
    assert_eq!((keys("docs"), keys("gh")), (vec!["enabled", "url"], vec!["command", "enabled"]));
    let said: Vec<&String> = l.warnings().iter().filter(|w| w.contains("has a url in one Codex configuration")).collect();
    assert!(said.len() == 1 && said[0].contains("the MCP server gh "), "{:?}", l.warnings());
    // The installed Codex, when there is one, takes the launch's configuration (this project is not trusted there).
    if let Some(codex) = partnerit_agents::cli_state::find_program("codex", std::env::var_os("PATH").as_deref()) {
        let flags: Vec<String> = o.iter().filter(|v| v.starts_with("mcp_servers")).flat_map(|v| ["-c".to_string(), v.clone()]).collect();
        let out = std::process::Command::new(codex).args(["mcp", "list", "--json"]).args(flags).current_dir(&repo).env("HOME", &fx.home).env("CODEX_HOME", &l.env()["CODEX_HOME"]).output().unwrap();
        let list: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        let on: Vec<&str> = list.as_array().unwrap().iter().filter(|s| s["enabled"] == true).filter_map(|s| s["name"].as_str()).collect();
        assert_eq!(on, ["partnerit"], "{list}");
    }
    drop(l);

    // A Codex that ends without an answer: the refusal names the server that may be the cause.
    let ending = fx.base.path().join("codex-ending");
    executable(&ending, "#!/bin/sh\nexit 1\n");
    let req = LaunchRequest { conversation: ConversationId::native("conv-fake-codex-kinds-2").unwrap(), program: ending, ..req };
    let e = prepare(&req, &fx.table.register(&req.conversation, CliKind::Codex).unwrap()).unwrap_err().to_string();
    assert!(e.contains("could not check") && e.contains("The cause may be this: the MCP server gh "), "{e}");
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

/// job-5d5.6: a hook bridge of another build is refused at launch with an error that names both versions and says
/// how to fix it, and nothing is created.
#[test]
fn a_hook_bridge_of_another_build_is_refused_before_anything_is_created() {
    let fx = Fx::new();
    let req = fx.request(CliKind::Claude, Mode::Interactive, "conv-fake-claude-4");
    let secrets = fx.table.register(&req.conversation, CliKind::Claude).unwrap();
    let bridge = fx.helpers.join("partnerit-core");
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
        assert!(m.contains("restart the application (or reinstall it)"), "{m}");
        assert!(!req.runtime_dir.exists() || std::fs::read_dir(&req.runtime_dir).unwrap().next().is_none(), "no launch directory for {line}");
    }
    // A program that cannot be run is refused the same way.
    std::fs::remove_file(&bridge).unwrap();
    let m = prepare(&req, &secrets).expect_err("missing program").to_string();
    assert!(m.contains("could not report its version") && m.contains("restart the application"), "{m}");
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
    assert_eq!(l.warnings().len(), 3, "{:?}", l.warnings());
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
    assert!(!l.args().contains(&"--plugin-dir".into()) && !l.env().contains_key("COPILOT_SKILLS_DIRS"));
    // The model providers (BYOK) are the login, so they are named here too (path only).
    if std::env::var_os("COPILOT_PROVIDERS_CONFIG").is_none() {
        assert_eq!(l.env().get("COPILOT_PROVIDERS_CONFIG").map(PathBuf::from), Some(user.join("providers.json")));
    }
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
    assert_eq!(l.warnings().len(), 2, "{:?}", l.warnings());
    assert!(l.warnings()[1].contains(".github/copilot/settings.json") && l.warnings()[1].contains("not guarded"), "{:?}", l.warnings());
    drop(l);

    // The local file and the Claude Code files count too; a project without the key gives no warning.
    std::fs::remove_file(work.join(".github/copilot/settings.json")).unwrap();
    std::fs::write(sub.join(".claude/settings.json"), "{}").unwrap();
    assert!(partnerit_agents::workspace_hooks_off(&sub, &fx.home).is_empty());
    std::fs::write(work.join(".github/copilot/settings.local.json"), "{\"disableAllHooks\": true}").unwrap();
    std::fs::write(sub.join(".claude/settings.json"), "// comment\n{\"disableAllHooks\": true,}").unwrap();
    assert_eq!(
        partnerit_agents::workspace_hooks_off(&sub, &fx.home),
        [sub.join(".claude/settings.json"), work.join(".github/copilot/settings.local.json")]
    );

    std::fs::remove_file(fx.base.path().join(".claude/settings.local.json")).unwrap();
    // Without `.git` below the home directory: the user's own file there is not the project's (job-hu8q), except in a launch in that directory.
    let own = fx.home.join(".claude/settings.json");
    let loose = fx.home.join("notes/deep");
    std::fs::create_dir_all(loose.join("../.claude")).unwrap();
    std::fs::create_dir_all(own.parent().unwrap()).unwrap();
    std::fs::write(&own, "{\"disableAllHooks\": true}").unwrap();
    assert!(partnerit_agents::workspace_hooks_off(&loose, &fx.home).is_empty());
    let projects = fx.home.join("notes/.claude/settings.json");
    std::fs::write(&projects, "{\"disableAllHooks\": true}").unwrap();
    assert_eq!(partnerit_agents::workspace_hooks_off(&loose, &fx.home), [projects]);
    assert_eq!(partnerit_agents::workspace_hooks_off(&fx.home, &fx.home), [own]);
}

// ---- Codex CLI (work package C1, design agent-clis-codex.md) ----

fn read_toml(p: &Path) -> toml::Table {
    std::fs::read_to_string(p).unwrap().parse::<toml::Table>().unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The values of the `-c key=value` options of an argument list.
fn overrides(args: &[String]) -> Vec<String> {
    args.windows(2).filter(|w| w[0] == "-c").map(|w| w[1].clone()).collect()
}

/// The trust hash of design E9, computed by Codex 0.177.4 for this command (`hooks/list` `currentHash`).
#[test]
fn the_codex_hook_hash_matches_the_vector_codex_computed() {
    assert_eq!(
        codex::codex_hook_hash("pre_tool_use", "/tmp/claude-1000/s/164794050496/scratchpad/bin/loghook.sh PreToolUse", 30),
        "sha256:9d3f401da962a812e6aaa6491960ac83bcc573c3193ce88525e1f35dceb30b89"
    );
}

/// A print launch of Codex: its own home with the configuration, the hooks and their trust, the rules; the command
/// line with the session flags and the prompt last; `CODEX_HOME`; nothing written under the user's home.
#[test]
fn codex_print_launch_directory() {
    let fx = Fx::new();
    let before = listing(&fx.home);
    let req = fx.request(CliKind::Codex, Mode::Print { prompt: "say hi".into() }, "conv-fake-codex-1");
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    assert!(l.warnings().is_empty(), "{:?}", l.warnings());
    let d = l.dir().to_path_buf();
    let h = std::fs::canonicalize(d.join("codex-home")).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["codex-home", "hook.key", "mcp.json", "mcp.token"]);
    for p in [&d, &h, &h.join("rules")] {
        assert_eq!(mode(p), 0o700, "{}", p.display());
    }
    for p in [h.join("config.toml"), h.join("rules/partnerit.rules"), d.join("mcp.token"), d.join("hook.key")] {
        assert_eq!(mode(&p), 0o600, "{}", p.display());
    }
    // No login file of the user's (the fake home has no ~/.codex): no link.
    assert!(std::fs::symlink_metadata(h.join("auth.json")).is_err());

    let c = read_toml(&h.join("config.toml"));
    assert_eq!(c["developer_instructions"].as_str(), Some(INSTRUCTIONS.as_str()));
    let server = &c["mcp_servers"]["partnerit"];
    let bridge = fx.helpers.join("partnerit-core");
    assert_eq!(server["command"].as_str(), Some(bridge.to_str().unwrap()));
    let args: Vec<&str> = server["args"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(args, ["mcp-bridge", "--socket", req.bridges.socket.to_str().unwrap(), "--token-file", d.join("mcp.token").to_str().unwrap()]);
    assert_eq!(server["default_tools_approval_mode"].as_str(), Some("approve"));
    assert_eq!(server["startup_timeout_sec"].as_integer(), Some(30));
    assert_eq!(server["tool_timeout_sec"].as_integer(), Some(codex::MCP_TOOL_TIMEOUT_S as i64));
    let config_path = h.join("config.toml");
    for ev in CODEX_EVENTS {
        let groups = c["hooks"][*ev].as_array().unwrap_or_else(|| panic!("{ev}"));
        assert_eq!(groups.len(), 1, "{ev}");
        assert!(groups[0].get("matcher").is_none(), "{ev}: every tool");
        let handler = &groups[0]["hooks"][0];
        let cmd = handler["command"].as_str().unwrap();
        let timeout: u64 = if matches!(*ev, "SessionEnd" | "Interrupt") { 3 } else { 30 };
        assert_eq!((handler["type"].as_str(), handler["timeout"].as_integer()), (Some("command"), Some(timeout as i64)), "{ev}");
        assert!(cmd.contains(&format!("{} hook-bridge --cli codex --event {ev} ", bridge.display())) && !cmd.contains(secrets.hook_key()), "{cmd}");
        // Fail closed for the pre-tool and prompt hooks only (Codex lets a failed hook through).
        let wrapped = matches!(*ev, "PreToolUse" | "UserPromptSubmit");
        assert_eq!(cmd.starts_with("/bin/sh -c '") && cmd.contains("exit 2; }'"), wrapped, "{ev}: {cmd}");
        assert_eq!(cmd.contains("--deadline-ms 2500"), matches!(*ev, "SessionEnd" | "Interrupt"), "{ev}: {cmd}");
        let label = codex::event_label(ev);
        let key = format!("{}:{label}:0:0", config_path.display());
        assert_eq!(c["hooks"]["state"][&key]["trusted_hash"].as_str(), Some(codex::codex_hook_hash(label, cmd, timeout).as_str()), "{key}");
    }
    assert_eq!(c["hooks"]["state"].as_table().unwrap().len(), CODEX_EVENTS.len());
    for f in ["browser_use", "browser_use_external", "in_app_browser", "computer_use", "unified_exec_tty"] {
        assert_eq!(c["features"][f].as_bool(), Some(false), "{f}");
    }
    assert_eq!(c["features"]["hooks"].as_bool(), Some(true));
    assert_eq!((c["approval_policy"].as_str(), c["sandbox_mode"].as_str()), (Some("never"), Some("workspace-write")));
    assert!(c.get("skills").is_none(), "the fake home has no ~/.agents/skills");

    let rules = std::fs::read_to_string(h.join("rules/partnerit.rules")).unwrap();
    assert!(rules.contains("prefix_rule(") && rules.contains("decision = \"forbidden\""), "{rules}");
    for p in ["\"ssh\"", "\"scp\"", "\"bd\"", "\"partnerit-core\"", "\"chromium\"", "\"xdotool\""] {
        assert!(rules.contains(p), "{p}: {rules}");
    }

    let a = l.args();
    assert_eq!(&a[..3], ["exec", "--skip-git-repo-check", "--ephemeral"]);
    assert!(has_pair(a, "--enable", "hooks"));
    for f in ["browser_use", "browser_use_external", "in_app_browser", "computer_use", "unified_exec_tty"] {
        assert!(has_pair(a, "--disable", f), "{f}");
    }
    let o = overrides(a);
    let socket = req.bridges.socket.to_str().unwrap();
    let token = d.join("mcp.token");
    for want in [
        format!("mcp_servers.partnerit.command=\"{}\"", bridge.display()),
        format!("mcp_servers.partnerit.args=[\"mcp-bridge\", \"--socket\", \"{socket}\", \"--token-file\", \"{}\"]", token.display()),
        "mcp_servers.partnerit.default_tools_approval_mode=\"approve\"".to_string(),
        "mcp_servers.partnerit.startup_timeout_sec=30".to_string(),
        format!("mcp_servers.partnerit.tool_timeout_sec={}", codex::MCP_TOOL_TIMEOUT_S),
        "mcp_servers.partnerit.enabled=true".to_string(),
    ] {
        assert!(o.contains(&want), "{want}: {o:?}");
    }
    let instructions = o.iter().find_map(|v| v.strip_prefix("developer_instructions=")).unwrap();
    let parsed: toml::Table = format!("x = {instructions}").parse().unwrap();
    assert_eq!(parsed["x"].as_str(), Some(INSTRUCTIONS.as_str()), "the override is the instructions as a TOML string");
    assert!(!a.contains(&"--no-daemon".to_string()));
    assert!(has_pair(a, "--model", "haiku"));
    assert_eq!(&a[a.len() - 3..], ["--output-format", "stream-json", "say hi"], "the prompt is last");
    assert_eq!(l.env().get("CODEX_HOME").map(PathBuf::from), Some(h.clone()));
    assert!(!l.describe().contains(secrets.mcp_token()) && !l.describe().contains(secrets.hook_key()));

    drop(l);
    assert!(!d.exists(), "the directory is removed at the end");
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");
}

/// An interactive Codex launch: `--no-daemon` (design E17), no print-mode policy, no prompt of its own (a first prompt
/// comes in the extra arguments, last).
#[test]
fn codex_interactive_launch() {
    let fx = Fx::new();
    let mut req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-2");
    req.extra_args = vec!["first prompt".into()];
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let a = l.args();
    assert_eq!(a[0], "--no-daemon");
    assert!(!a.contains(&"exec".to_string()) && has_pair(a, "--enable", "hooks"));
    assert_eq!(a.last().map(String::as_str), Some("first prompt"));
    let c = read_toml(&l.dir().join("codex-home/config.toml"));
    assert!(c.get("approval_policy").is_none() && c.get("sandbox_mode").is_none(), "the user's own setting applies");
}

/// The enclosing Codex session's variables are removed from a launch; the Codex credentials are not.
#[test]
fn codex_session_variables_are_removed_and_credentials_kept() {
    let fx = Fx::new();
    let req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-env");
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    // Whatever of these this test process has (the names themselves are checked in the crate's unit test).
    for (k, _) in std::env::vars() {
        match k.as_str() {
            "CODEX_THREAD_ID" | "CODEX_SANDBOX" | "CODEX_SANDBOX_NETWORK_DISABLED" => assert!(l.env_remove().contains(&k), "{k}"),
            "CODEX_API_KEY" | "CODEX_ACCESS_TOKEN" => assert!(!l.env_remove().contains(&k), "{k}"),
            _ => {}
        }
    }
    // The launch's own home wins over a CODEX_HOME the process has.
    assert_eq!(l.env().get("CODEX_HOME").map(PathBuf::from), Some(std::fs::canonicalize(l.dir().join("codex-home")).unwrap()));
}

/// Without the user's configuration (the test driver): the login link is made all the same (the login is needed), the
/// user's settings stay out, and every skill of `~/.agents/skills` is turned off.
#[test]
fn codex_without_the_user_configuration_turns_off_the_agents_skills() {
    if std::env::var_os("CODEX_HOME").is_some() {
        eprintln!("skipped: CODEX_HOME is set in this environment, so the fake user home is not the Codex home");
        return;
    }
    let fx = Fx::new();
    let user = fx.home.join(".codex");
    std::fs::create_dir_all(&user).unwrap();
    std::fs::write(user.join("auth.json"), "{\"fake\": true}").unwrap();
    std::fs::write(user.join("config.toml"), "model = \"fake-model\"\ncli_auth_credentials_store = \"file\"\n").unwrap();
    for s in ["tmux", "win-rdp"] {
        std::fs::create_dir_all(fx.home.join(".agents/skills").join(s)).unwrap();
        std::fs::write(fx.home.join(".agents/skills").join(s).join("SKILL.md"), "fake skill").unwrap();
    }
    std::fs::create_dir_all(fx.home.join(".agents/skills/not-a-skill")).unwrap();
    let before = listing(&fx.home);
    let req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-3");
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let h = l.dir().join("codex-home");
    assert!(std::fs::symlink_metadata(h.join("auth.json")).unwrap().is_symlink(), "a link, never a copy");
    assert_eq!(std::fs::read_link(h.join("auth.json")).unwrap(), user.join("auth.json"));
    let c = read_toml(&h.join("config.toml"));
    assert!(c.get("model").is_none() && c.get("cli_auth_credentials_store").is_none(), "the user's settings stay out");
    let rules: Vec<(String, bool)> = c["skills"]["config"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["path"].as_str().unwrap().to_string(), r["enabled"].as_bool().unwrap()))
        .collect();
    let skill = |s: &str| fx.home.join(".agents/skills").join(s).join("SKILL.md").to_string_lossy().into_owned();
    assert_eq!(rules, [(skill("tmux"), false), (skill("win-rdp"), false)]);
    assert!(l.warnings().is_empty(), "{:?}", l.warnings());
    for e in ["hooks.json", "skills", "plugins"] {
        assert!(std::fs::symlink_metadata(h.join(e)).is_err(), "{e}");
    }
    drop(l);
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");
}

/// Owner's decision 2026-12-15 (Codex design, open question 1): a Codex login kept in the system keyring cannot be
/// reached from a launch's own `CODEX_HOME`, so the launch is refused with the advice, and nothing is left behind.
#[test]
fn codex_with_a_keyring_login_is_refused_with_advice() {
    if std::env::var_os("CODEX_HOME").is_some() || partnerit_agents::cli_state::CODEX_TOKEN_VARS.iter().any(|k| std::env::var_os(k).is_some()) {
        eprintln!("skipped: CODEX_HOME or a Codex token variable is set in this environment");
        return;
    }
    let fx = Fx::new();
    let user = fx.home.join(".codex");
    std::fs::create_dir_all(&user).unwrap();
    std::fs::write(user.join("config.toml"), "cli_auth_credentials_store = \"keyring\"\n").unwrap();
    let before = listing(&fx.home);
    let req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-keyring");
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let e = prepare(&req, &secrets).err().expect("refused");
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
    let text = e.to_string();
    assert!(text.contains("system keyring") && text.contains("cli_auth_credentials_store = \"file\"") && text.contains("CODEX_API_KEY"), "{text}");
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");
    assert!(std::fs::read_dir(&req.runtime_dir).map(|d| d.count() == 0).unwrap_or(true), "the launch directory is gone");

    // Which stores count as a keyring login: `keyring`, and `auto` without an `auth.json`.
    use partnerit_agents::codex::keyring_login;
    assert!(keyring_login(Some("keyring"), true) && keyring_login(Some("auto"), false));
    assert!(!keyring_login(Some("auto"), true) && !keyring_login(Some("file"), false) && !keyring_login(None, false));
}

/// With the user's configuration (the window): the user's `config.toml` is the base (instructions after the user's,
/// their MCP servers kept, ours replacing one of the same name), the user's hooks keep their places and their trust
/// under the launch's paths, other trust entries stay, `hooks.json` is copied, rule files, skills and plugins are linked
/// per entry, and nothing is written under the user's home.
#[test]
fn codex_with_the_user_configuration_merges_the_users_config_and_links_their_pieces() {
    if std::env::var_os("CODEX_HOME").is_some() {
        eprintln!("skipped: CODEX_HOME is set in this environment, so the fake user home is not the Codex home");
        return;
    }
    let fx = Fx::new();
    let user = fx.home.join(".codex");
    for d in ["rules", "skills/my-skill", "skills/.system/bundled", "plugins/fake-plugin"] {
        std::fs::create_dir_all(user.join(d)).unwrap();
    }
    std::fs::write(user.join("auth.json"), "{\"fake\": true}").unwrap();
    let user_key = format!("{}/config.toml:pre_tool_use:0:0", user.display());
    let json_key = format!("{}/hooks.json:stop:0:0", user.display());
    let plugin_key = "/srv/fake-plugin/hooks.json:stop:0:0";
    std::fs::write(
        user.join("config.toml"),
        format!(
            r#"model = "fake-model"
developer_instructions = "FAKE user instructions"
cli_auth_credentials_store = "auto"

[mcp_servers.partnerit]
command = "fake-own-server"

[mcp_servers.mine]
command = "fake-mine"

[[hooks.PreToolUse]]
matcher = "Bash"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "fake-user-hook"

[hooks.state."{user_key}"]
trusted_hash = "sha256:fake-user-hash"

[hooks.state."{json_key}"]
enabled = false

[hooks.state."{plugin_key}"]
trusted_hash = "sha256:fake-plugin-hash"
"#
        ),
    )
    .unwrap();
    std::fs::write(user.join("hooks.json"), "{\"hooks\": {}}").unwrap();
    std::fs::write(user.join("rules/mine.rules"), "# fake").unwrap();
    std::fs::write(user.join("rules/partnerit.rules"), "# fake, named like ours").unwrap();
    std::fs::write(user.join("rules/notes.txt"), "not a rules file").unwrap();
    std::fs::write(user.join("AGENTS.md"), "fake personal instructions").unwrap();
    let before = listing(&fx.home);

    let mut req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-user");
    req.user_config = true;
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let h = std::fs::canonicalize(l.dir().join("codex-home")).unwrap();
    assert_eq!(std::fs::read_link(h.join("auth.json")).unwrap(), user.join("auth.json"));
    let c = read_toml(&h.join("config.toml"));
    assert_eq!(c["model"].as_str(), Some("fake-model"));
    // The user's own instructions are not on the command line, which every account of the machine can read.
    assert_eq!(c["developer_instructions"].as_str().unwrap(), *INSTRUCTIONS);
    assert!(!l.args().iter().any(|a| a.contains("FAKE user instructions")));
    assert_eq!((std::fs::read_to_string(h.join("AGENTS.md")).unwrap().as_str(), mode(&h.join("AGENTS.md"))), ("FAKE user instructions\n", 0o600));
    assert_eq!(c["mcp_servers"]["mine"]["command"].as_str(), Some("fake-mine"));
    assert_eq!(c["mcp_servers"]["partnerit"]["command"].as_str(), Some(fx.helpers.join("partnerit-core").to_str().unwrap()));
    let pre = c["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 2);
    assert_eq!(pre[0]["hooks"][0]["command"].as_str(), Some("fake-user-hook"), "the user's group keeps its place");
    let state = c["hooks"]["state"].as_table().unwrap();
    let launch_config = h.join("config.toml");
    assert_eq!(state[&format!("{}:pre_tool_use:0:0", launch_config.display())]["trusted_hash"].as_str(), Some("sha256:fake-user-hash"));
    assert_eq!(state[&format!("{}/hooks.json:stop:0:0", h.display())]["enabled"].as_bool(), Some(false));
    assert_eq!(state[plugin_key]["trusted_hash"].as_str(), Some("sha256:fake-plugin-hash"));
    assert!(!state.contains_key(&user_key) && !state.contains_key(&json_key), "no key names the user's own files");
    let ours = state[&format!("{}:pre_tool_use:1:0", launch_config.display())]["trusted_hash"].as_str().unwrap();
    assert_eq!(ours, codex::codex_hook_hash("pre_tool_use", pre[1]["hooks"][0]["command"].as_str().unwrap(), 30));
    assert!(c.get("skills").is_none(), "the user's skills stay on");

    assert!(!std::fs::symlink_metadata(h.join("hooks.json")).unwrap().is_symlink() && mode(&h.join("hooks.json")) == 0o600);
    assert_eq!(std::fs::read(h.join("hooks.json")).unwrap(), std::fs::read(user.join("hooks.json")).unwrap());
    assert_eq!(std::fs::read_link(h.join("rules/mine.rules")).unwrap(), user.join("rules/mine.rules"));
    assert!(!std::fs::symlink_metadata(h.join("rules/partnerit.rules")).unwrap().is_symlink(), "the application's own rules file");
    assert!(std::fs::symlink_metadata(h.join("rules/notes.txt")).is_err());
    assert_eq!(std::fs::read_link(h.join("skills/my-skill")).unwrap(), user.join("skills/my-skill"));
    assert!(std::fs::symlink_metadata(h.join("skills/.system")).is_err(), "Codex writes its bundled skills into its own home");
    assert!(!std::fs::symlink_metadata(h.join("skills")).unwrap().is_symlink(), "linked per entry, not as a directory");
    assert_eq!(std::fs::read_link(h.join("plugins/fake-plugin")).unwrap(), user.join("plugins/fake-plugin"));
    assert!(!std::fs::read_to_string(h.join("AGENTS.md")).unwrap().contains("fake personal instructions"), "the user's AGENTS.md is not brought");

    let w = l.warnings();
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(w.iter().any(|x| x.contains("MCP server named partnerit is replaced")), "{w:?}");
    assert!(w.iter().any(|x| x.contains("rules/partnerit.rules")), "{w:?}");
    drop(l);
    assert_eq!(listing(&fx.home), before, "nothing was written into the home directory");
}

/// The hook check refuses a launch whose hooks Codex would not run, and fails closed when it cannot ask: no answer in
/// time, an error for `hooks/list` (a Codex without it), no program. A refused launch leaves no directory.
#[test]
fn codex_launch_is_refused_unless_codex_trusts_every_hook() {
    let fx = Fx::new();
    let mut req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-check");
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let untrusted = fx.base.path().join("codex-untrusted");
    fake_codex(&untrusted, "untrusted");
    req.program = untrusted;
    let e = prepare(&req, &secrets).expect_err("untrusted hooks").to_string();
    assert!(e.contains("would not run the application's guard hooks") && e.contains("pre_tool_use: untrusted") && e.contains("refused"), "{e}");
    assert!(std::fs::read_dir(&req.runtime_dir).unwrap().next().is_none(), "no launch directory is left");

    let silent = fx.base.path().join("codex-silent");
    // Only for `app-server`: `executable` runs the file once without arguments.
    executable(&silent, "#!/bin/sh\n[ \"$1\" = app-server ] || exit 64\nexec sleep 30\n");
    let failing = fx.base.path().join("codex-old");
    executable(
        &failing,
        "#!/bin/sh\nwhile IFS= read -r line; do case \"$line\" in *'\"id\":1'*) echo '{\"id\":1,\"result\":{}}';; *'\"id\":2'*) echo '{\"id\":2,\"error\":{\"code\":-32600,\"message\":\"unknown variant hooks/list\"}}';; esac; done\n",
    );
    let env = std::collections::BTreeMap::new();
    let keys = vec!["/fake/config.toml:pre_tool_use:0:0".to_string()];
    let work = fx.base.path();
    let t = std::time::Instant::now();
    let e = codex::check_codex_hooks(&silent, &[], &env, &[], work, &keys, std::time::Duration::from_millis(500)).unwrap_err().to_string();
    assert!(e.contains("did not list its hooks") && e.contains("could not check"), "{e}");
    assert!(t.elapsed() < std::time::Duration::from_secs(10), "bounded: {:?}", t.elapsed());
    let e = codex::check_codex_hooks(&failing, &[], &env, &[], work, &keys, std::time::Duration::from_secs(10)).unwrap_err().to_string();
    assert!(e.contains("answered hooks/list with an error") && e.contains("unknown variant"), "{e}");
    let e = codex::check_codex_hooks(&fx.base.path().join("no-codex"), &[], &env, &[], work, &keys, std::time::Duration::from_secs(10)).unwrap_err().to_string();
    assert!(e.contains("could not be started"), "{e}");
}

/// The installed Codex CLI (skipped when `codex` is not on PATH; no model call, nothing paid, the user's `~/.codex` is
/// not touched): a real launch home passes Codex's own hook check (every hook trusted, so a change of Codex's hash or
/// key format fails here), Codex accepts every session flag and renders the instructions without the `tty` option of
/// `exec_command`, and its rules check forbids `ssh`.
#[test]
fn the_installed_codex_trusts_the_launch_hooks_and_takes_the_flags() {
    let Some(codex) = std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join("codex")).find(|c| c.is_file())) else {
        eprintln!("skipped: no codex on PATH");
        return;
    };
    let fx = Fx::new();
    // Codex warns about a home under the system's temporary directory (design E1); the runtime directory is used when
    // there is one.
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_dir());
    let run = match &runtime {
        Some(d) => tempfile::Builder::new().prefix("partnerit-codex-test-").tempdir_in(d).unwrap(),
        None => tempfile::Builder::new().prefix("partnerit-codex-test-").tempdir().unwrap(),
    };
    let mut req = fx.request(CliKind::Codex, Mode::Interactive, "conv-fake-codex-installed");
    req.program = codex.clone();
    req.runtime_dir = run.path().join("partnerit");
    req.model = None;
    req.extra_args = Vec::new();
    std::fs::create_dir_all(&req.workdir).unwrap();
    let secrets = fx.table.register(&req.conversation, CliKind::Codex).unwrap();
    let l = prepare(&req, &secrets).unwrap_or_else(|e| panic!("{e}"));

    let flags: Vec<String> = l.args().iter().skip(1).cloned().collect();
    assert_eq!(l.args()[0], "--no-daemon");
    // The check reads Codex's real answer: a key Codex does not list is reported, the launch's own are not.
    let home = std::fs::canonicalize(l.dir().join("codex-home")).unwrap();
    let keys = [format!("{}/config.toml:pre_tool_use:0:0", home.display()), format!("{}/config.toml:pre_tool_use:9:0", home.display())];
    let e = codex::check_codex_hooks(&codex, &flags, l.env(), l.env_remove(), l.workdir(), &keys, codex::HOOK_CHECK_WAIT).unwrap_err().to_string();
    assert!(e.contains("(pre_tool_use: not loaded)"), "{e}");
    let mut cmd = std::process::Command::new(&codex);
    cmd.args(["debug", "prompt-input"]).args(&flags).current_dir(l.workdir()).envs(l.env());
    for k in l.env_remove() {
        cmd.env_remove(k);
    }
    let out = cmd.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("PartnerIT: how to work in this session"), "the instructions reach the model");
    assert!(text.contains("write_stdin") && !text.contains("tty?: boolean"), "exec_command has no tty option");

    let rules = l.dir().join("codex-home/rules/partnerit.rules");
    for (command, forbidden) in [(&["ssh", "-V"][..], true), (&["scp", "a", "b:"][..], true), (&["ls", "-la"][..], false)] {
        let out = std::process::Command::new(&codex)
            .args(["execpolicy", "check", "--rules"])
            .arg(&rules)
            .args(command)
            .envs(l.env())
            .output()
            .unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
        assert_eq!(v["decision"] == "forbidden", forbidden, "{command:?}: {v}");
    }
}

/// What the core adds to a launch (the clusters it reaches), with characters that each form has to quote.
const CORE_TEXT: &str = "## Clusters this core reaches\n\n- prod-eu: `kubectl --context prod-admin` | \"shop\" (ns shop) \\ ąę";

/// Claude Code, Copilot CLI and Codex CLI; OpenCode and Pi have the same test beside their launches.
#[test]
fn the_text_of_the_core_follows_the_instructions_in_each_form() {
    let fx = Fx::new();
    for cli in [CliKind::Claude, CliKind::Copilot, CliKind::Codex] {
        let mut req = fx.request(cli, Mode::Interactive, &format!("conv-fake-core-{}", cli.as_str()));
        req.extra_args = Vec::new();
        req.core_instructions = Some(CORE_TEXT.into());
        let secrets = fx.table.register(&req.conversation, cli).unwrap();
        let l = prepare(&req, &secrets).unwrap();
        let want = format!("{}\n\n{CORE_TEXT}\n", INSTRUCTIONS.trim_end());
        match cli {
            CliKind::Claude => assert_eq!(std::fs::read_to_string(l.dir().join("instructions.md")).unwrap(), want),
            CliKind::Copilot => assert_eq!(std::fs::read_to_string(l.dir().join("copilot-home/copilot-instructions.md")).unwrap(), want),
            _ => {
                // In a file of its own: the command line of Windows has no room for it.
                let agents = l.dir().join("codex-home/AGENTS.md");
                assert_eq!((std::fs::read_to_string(&agents).unwrap(), mode(&agents)), (format!("{CORE_TEXT}\n"), 0o600));
                assert!(!l.args().iter().any(|a| a.contains("prod-admin")), "no name of the core on the command line");
            }
        }
    }
}
