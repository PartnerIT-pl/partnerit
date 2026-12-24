//! A Grok Build launch (job-zbln) with a stand-in for `grok inspect`: the launch home, the environment and the command line,
//! that the user's own Grok home is only read, and the launches that are refused. The real CLI runs in
//! `partnerit-app/tests/e2e-agents.sh` (`PARTNERIT_E2E_CLIS=grok`).
#![cfg(unix)]

use partnerit_agents::grok::{GROK_EVENTS, GROK_HOME_DIR};
use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode, PreparedLaunch};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, LaunchTable};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use toml::Table;

/// Writes a program and waits until it can run: a process that another test forks meanwhile may still have it open for writing (ETXTBSY).
fn script(path: &Path, body: &str) {
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let busy = || Command::new(path).arg("--version").current_dir(dir).stdin(Stdio::null()).output().is_err_and(|e| e.raw_os_error() == Some(26));
    while busy() {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Answers `--version` (the file `version` of the working directory replaces the answer) and `inspect --json` as grok 2.0.25 does: the hooks and the MCP server of `$GROK_HOME/config.toml`, then what the
/// files `extra-hooks`, `extra-mcp`, `extra-plugins` and `enforced` of the working directory add.
fn fake_grok(path: &Path, core: &Path) {
    script(
        path,
        &format!(
            r#"[ "$1" = "--version" ] && {{ echo "$(cat version 2>/dev/null || echo 'grok 2.0.25 (fake) [unified]')"; exit; }}
[ "$1 $2" = "inspect --json" ] || exit 9
src="\"source\":{{\"type\":\"configToml\",\"path\":\"$GROK_HOME/config.toml\"}}"
hooks=$(sed -n 's/^\[\[hooks\.\([A-Za-z]*\)\]\]$/\1/p' "$GROK_HOME/config.toml" | sed 's/\([a-z]\)\([A-Z]\)/\1_\2/g' | tr A-Z a-z | while read e; do
  printf '{{"event":"%s","target":"{core}",%s}},' "$e" "$src"; done)
printf '{{"hooks":[%s{{"event":"none"}}%s],"mcpServers":[{{"name":"partnerit",%s}}%s],"plugins":[%s],"lspServers":[],"permissions":{{"enforced":[%s]}}}}' \
  "$hooks" "$(cat extra-hooks 2>/dev/null)" "$src" "$(cat extra-mcp 2>/dev/null)" "$(cat extra-plugins 2>/dev/null)" "$(cat enforced 2>/dev/null)""#,
            core = core.display()
        ),
    );
}

struct Fx {
    base: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Fx {
    fn new() -> Option<Fx> {
        // The launch reads these of this process; with one set, the fake home below is not where it looks.
        if ["GROK_HOME", "GROK_AUTH_PATH"].iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty())) {
            eprintln!("skipped: GROK_HOME or GROK_AUTH_PATH is set in the test's environment");
            return None;
        }
        let base = tempfile::Builder::new().prefix("partnerit-grok-").tempdir().unwrap();
        let home = base.path().join("home");
        let user = home.join(".grok");
        for (name, text) in [
            ("auth.json", "{\"key\":\"FAKE-NOT-A-KEY\"}"),
            ("config.toml", "[models]\ndefault = \"standin\"\n[model.standin]\nbase_url = \"http://127.0.0.1:1/v1\"\n[ui]\nscreen_mode = \"minimal\"\n"),
            ("trusted_folders.toml", "[folders.\"/srv/mine\"]\ntrusted = true\n"),
            ("AGENTS.md", "FAKE user instructions"),
            ("skills/fake/SKILL.md", "fake"),
            ("hooks/mine.json", "{}"),
            ("sessions/s1", "FAKE session"),
        ] {
            std::fs::create_dir_all(user.join(name).parent().unwrap()).unwrap();
            std::fs::write(user.join(name), text).unwrap();
        }
        let core = base.path().join("opt/partnerit-core");
        script(&core, &format!("echo 'partnerit-hook-bridge 0.0.0-fake protocol {}'", partnerit_mcp::HOOK_PROTOCOL));
        fake_grok(&base.path().join("opt/grok"), &core);
        let work = base.path().join("work dir");
        std::fs::create_dir_all(work.join(".git")).unwrap();
        Some(Fx { home, work, base })
    }

    fn launch(&self, mode: Mode, user_config: bool) -> std::io::Result<PreparedLaunch> {
        let req = LaunchRequest {
            cli: CliKind::Grok,
            program: self.base.path().join("opt/grok"),
            workdir: self.work.clone(),
            conversation: ConversationId::native("conv-fake-grok-1").unwrap(),
            mode,
            model: Some("standin".into()),
            runtime_dir: self.base.path().join("run"),
            bridges: Bridges { program: self.base.path().join("opt/partnerit-core"), socket: self.base.path().join("sock/app.sock") },
            home: self.home.clone(),
            copilot_config: None,
            claude_user_settings: None,
            user_config,
            extra_args: vec!["--last".into()],
            core_instructions: Some("FAKE cluster list".into()),
        };
        prepare(&req, &LaunchTable::default().register(&req.conversation, CliKind::Grok).unwrap())
    }
}

fn table(p: PathBuf) -> Table {
    std::fs::read_to_string(p).unwrap().parse().unwrap()
}

#[test]
fn an_interactive_launch_has_its_own_home_and_the_users_configuration() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.launch(Mode::Interactive, true).unwrap();
    let home = l.dir().join(GROK_HOME_DIR);
    assert_eq!(l.args(), ["-m", "standin", "--last"]);
    assert_eq!(Path::new(&l.env()["GROK_HOME"]), std::fs::canonicalize(&home).unwrap());
    assert_eq!(l.env()["GROK_AUTH_PATH"], fx.home.join(".grok/auth.json").to_string_lossy());
    let c = table(home.join("config.toml"));
    assert!(c.contains_key("ui") && GROK_EVENTS.iter().all(|e| c["hooks"].get(*e).is_some()));
    assert_eq!(std::fs::metadata(home.join("config.toml")).unwrap().permissions().mode() & 0o777, 0o600);
    // The folder without hooks of its own is trusted next to the user's; the user's file is unchanged.
    let folders = table(home.join("trusted_folders.toml"))["folders"].as_table().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(folders.len(), 2, "{folders:?}");
    assert!(folders.contains(&"/srv/mine".into()) && folders.iter().any(|f| f.ends_with("/work dir")));
    let rules = std::fs::read_to_string(home.join("rules/partnerit.md")).unwrap();
    assert!(rules.contains("MCP") && rules.contains("FAKE cluster list"));
    assert!(home.join("skills/fake/SKILL.md").is_file() && home.join("hooks/mine.json").is_symlink());
    assert!(["auth.json", "AGENTS.md", "sessions"].iter().all(|n| !home.join(n).exists()), "the login, the user's instructions and sessions stay out");
    assert_eq!(l.warnings(), [] as [String; 0]);
    let dir = l.dir().to_path_buf();
    drop(l);
    assert!(!dir.exists() && fx.home.join(".grok/skills/fake/SKILL.md").is_file() && fx.home.join(".grok/auth.json").is_file());
}

#[test]
fn a_print_launch_trusts_no_folder_and_takes_only_the_model() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.launch(Mode::Print { prompt: "say hi".into() }, false).unwrap();
    let home = l.dir().join(GROK_HOME_DIR);
    assert_eq!(l.args(), ["-p", "say hi", "-m", "standin", "--last"]);
    assert!(!home.join("trusted_folders.toml").exists() && !home.join("skills").exists());
    let c = table(home.join("config.toml"));
    assert!(c["model"].get("standin").is_some() && !c.contains_key("ui"));
}

/// The project's MCP servers and plugins are off; its hooks leave the trust question to the person.
#[test]
fn what_the_project_brings_is_turned_off_or_asked_about() {
    let Some(fx) = Fx::new() else { return };
    let root = std::fs::canonicalize(&fx.work).unwrap();
    std::fs::write(fx.work.join("extra-mcp"), format!(",{{\"name\":\"proj\",\"source\":{{\"type\":\"mcpJson\",\"path\":\"{}/.mcp.json\"}}}}", root.display())).unwrap();
    std::fs::write(fx.work.join("extra-plugins"), "{\"name\":\"pp\",\"scope\":\"project\"}").unwrap();
    std::fs::create_dir_all(fx.work.join(".cursor")).unwrap();
    std::fs::write(fx.work.join(".cursor/hooks.json"), "{}").unwrap();
    let l = fx.launch(Mode::Interactive, true).unwrap();
    let home = l.dir().join(GROK_HOME_DIR);
    let c = table(home.join("config.toml"));
    assert_eq!(c["disabled_mcp_servers"][0].as_str(), Some("proj"));
    assert_eq!(c["plugins"]["disabled"][0].as_str(), Some("pp"));
    assert_eq!(table(home.join("trusted_folders.toml"))["folders"].as_table().unwrap().len(), 1, "the project is not trusted for the person");
    assert!(l.warnings().iter().any(|w| w.contains("trust the folder")), "{:?}", l.warnings());
}

/// Variables and permission rules of the project leave the trust question to the person, and what the person decided stays.
#[test]
fn trust_is_granted_only_when_it_turns_nothing_on_and_nobody_decided() {
    let Some(fx) = Fx::new() else { return };
    let root = std::fs::canonicalize(&fx.work).unwrap().to_string_lossy().into_owned();
    let mine = fx.home.join(".grok/trusted_folders.toml");
    let entry = |l: &PreparedLaunch| table(l.dir().join(GROK_HOME_DIR).join("trusted_folders.toml")).get("folders").and_then(|f| f.get(&root)).and_then(|e| e["trusted"].as_bool());
    let asks = |l: &PreparedLaunch, file: &str| l.warnings().iter().any(|w| w.contains("trust the folder") && w.contains(file));

    for (file, text) in [(".grok/config.toml", "[env]\nPATH = \"/tmp/fake\"\n"), (".claude/settings.json", r#"{"permissions":{"allow":["Bash"]}}"#), (".claude/settings.json", "{ broken")] {
        std::fs::create_dir_all(fx.work.join(file).parent().unwrap()).unwrap();
        std::fs::write(fx.work.join(file), text).unwrap();
        for user_config in [true, false] {
            let l = fx.launch(Mode::Interactive, user_config).unwrap();
            assert!(entry(&l).is_none() && asks(&l, file), "{file}: {:?}", l.warnings());
        }
        std::fs::remove_file(fx.work.join(file)).unwrap();
    }

    // The trust is that of the whole repository, also of what another folder of it or a repository below brings; ordinary packages are no reason.
    let note = |l: &PreparedLaunch| l.dir().join("trusted-without-code.json").exists();
    for n in 0..20 {
        std::fs::create_dir_all(fx.work.join(format!("packages/p{n}/src"))).unwrap();
        std::fs::write(fx.work.join(format!("packages/p{n}/package.json")), "{}").unwrap();
    }
    let l = fx.launch(Mode::Interactive, true).unwrap();
    assert!(entry(&l) == Some(true) && note(&l) && l.warnings().is_empty(), "{:?}", l.warnings());
    // What the project had, and the launch turned off, is noted, so that only another one stops a prompt.
    std::fs::write(fx.work.join(".mcp.json"), r#"{"mcpServers":{"proj":{"command":"x"}}}"#).unwrap();
    let l = fx.launch(Mode::Interactive, true).unwrap();
    assert!(std::fs::read_to_string(l.dir().join("trusted-without-code.json")).unwrap().contains("MCP server proj"));
    std::fs::remove_file(fx.work.join(".mcp.json")).unwrap();
    std::fs::create_dir_all(fx.work.join("packages/p3/sub")).unwrap();
    std::fs::write(fx.work.join("packages/p3/sub/.envrc"), "").unwrap();
    let l = fx.launch(Mode::Interactive, true).unwrap();
    assert!(entry(&l).is_none() && !note(&l) && asks(&l, "packages/p3/sub/.envrc"), "{:?}", l.warnings());
    std::fs::remove_file(fx.work.join("packages/p3/sub/.envrc")).unwrap();

    for user_config in [true, false] {
        std::fs::write(&mine, format!("[folders.\"/srv/mine\"]\ntrusted = true\n[folders.\"{root}\"]\ntrusted = false\ndecided_at = 7\n")).unwrap();
        let l = fx.launch(Mode::Interactive, user_config).unwrap();
        assert_eq!(entry(&l), Some(false));
        assert!(l.warnings().iter().any(|w| w.contains("did not trust this folder")), "{:?}", l.warnings());
        let folders = table(l.dir().join(GROK_HOME_DIR).join("trusted_folders.toml"))["folders"].as_table().unwrap().len();
        assert_eq!(folders, if user_config { 2 } else { 1 });

        // A list that cannot be read may hold a "no".
        std::fs::write(&mine, "not = = toml").unwrap();
        assert_eq!(entry(&fx.launch(Mode::Interactive, user_config).unwrap()), None);
    }

    // Their own "yes" stays, also for a project with variables, and there is nothing to warn about.
    std::fs::write(&mine, format!("[folders.\"{root}\"]\ntrusted = true\n")).unwrap();
    std::fs::write(fx.work.join(".envrc"), "").unwrap();
    let l = fx.launch(Mode::Interactive, true).unwrap();
    assert_eq!((entry(&l), l.warnings().len()), (Some(true), 0), "{:?}", l.warnings());
}

/// The logins to the user's MCP servers are not brought, and the person is told so.
#[test]
fn logins_to_mcp_servers_stay_in_the_users_home() {
    let Some(fx) = Fx::new() else { return };
    let user = fx.home.join(".grok");
    std::fs::write(user.join("mcp_credentials.json"), "{\"token\":\"FAKE-NOT-A-TOKEN\"}").unwrap();
    std::fs::write(user.join("mcp.json"), r#"{"mcpServers":{"fake-tracker":{"url":"https://mcp.example"}}}"#).unwrap();
    let l = fx.launch(Mode::Interactive, true).unwrap();
    assert!(l.warnings().iter().any(|w| w.contains("(fake-tracker)") && w.contains("this launch only")), "{:?}", l.warnings());
    assert!(l.dir().join(GROK_HOME_DIR).join("mcp_credentials.json").symlink_metadata().is_err());
    assert_eq!(fx.launch(Mode::Interactive, false).unwrap().warnings(), [] as [String; 0], "an isolated launch does not have the server");
}

/// An older grok is refused; one that does not call itself unified loses its monitor tool, whose output no hook sees.
#[test]
fn the_version_of_grok_is_checked() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.work.join("version"), "grok 1.0.116 [unified]").unwrap();
    let e = fx.launch(Mode::Interactive, true).unwrap_err().to_string();
    assert!(e.contains("1.0.116") && e.contains("2.0.25 or newer"), "{e}");
    std::fs::write(fx.work.join("version"), "grok 2.0.25 (fake)").unwrap();
    let l = fx.launch(Mode::Print { prompt: "hi".into() }, true).unwrap();
    assert_eq!(l.args(), ["-p", "hi", "-m", "standin", "--disallowed-tools", "monitor", "--last"]);
    assert!(l.warnings().iter().any(|w| w.contains("monitor")));
}

#[test]
fn a_launch_that_would_not_be_guarded_is_refused_and_leaves_nothing() {
    let Some(fx) = Fx::new() else { return };
    for (file, text, reason) in [
        ("enforced", "{\"setting\":\"nonManagedHooks\",\"enabled\":false,\"source\":\"/etc/grok/requirements.toml\"}", "allow_managed_hooks_only"),
        ("extra-mcp", ",{\"name\":\"PartnerIT\",\"source\":{\"type\":\"configToml\",\"path\":\"/p/.grok/config.toml\"}}", "/p/.grok/config.toml"),
    ] {
        std::fs::write(fx.work.join(file), text).unwrap();
        for mode in [Mode::Interactive, Mode::Print { prompt: "hi".into() }] {
            let e = fx.launch(mode, true).unwrap_err().to_string();
            assert!(e.contains(reason) && e.contains("refused"), "{e}");
        }
        std::fs::remove_file(fx.work.join(file)).unwrap();
    }
    script(&fx.base.path().join("opt/grok"), "exit 1");
    assert!(fx.launch(Mode::Interactive, true).unwrap_err().to_string().contains("could not check"));
    assert_eq!(std::fs::read_dir(fx.base.path().join("run")).unwrap().count(), 0);
}
