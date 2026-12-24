//! An OpenCode launch with the user's configuration (job-oltp): the user's OpenCode directory is
//! brought in by copies and links, its instructions and the service password stay out, and nothing is written under it.
//!
//! The user's directory is found through `XDG_CONFIG_HOME` of the process, so this test sets that variable; it is the
//! only test of this binary, so no other thread reads the environment meanwhile.
// Unix-only test: Unix permissions and links (job-8vg.26).
#![cfg(unix)]

use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, LaunchTable};
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn listing(root: &Path) -> Vec<(PathBuf, u64)> {
    let mut v = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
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

#[test]
fn opencode_with_the_user_configuration_copies_and_links_the_users_directory() {
    let base = tempfile::Builder::new().prefix("partnerit-ocu-").tempdir().unwrap();
    let home = base.path().join("home");
    let xdg = base.path().join("xdg-config");
    let user = xdg.join("opencode");
    std::fs::create_dir_all(user.join("plugins")).unwrap();
    std::fs::create_dir_all(user.join("skills/userskill")).unwrap();
    std::fs::create_dir_all(user.join("herdr-opencode")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        user.join("opencode.json"),
        r#"{"mcp": {"servers": {"usermcp": {"type": "local", "command": ["u"]}}},
            "instructions": ["NOTES.md", "/abs/own.md", "~/own.md", "{env:HOME}/own.md", "docs/[a-z]*.md", "../shared/rules.md"],
            "plugins": ["-opencode.fork-notice", "-opencode.*", "./herdr-opencode", "-opencode.fork-notice"]}"#,
    )
    .unwrap();
    std::fs::write(user.join("cli.json"), r#"{"plugins": ["./herdr-opencode"]}"#).unwrap();
    std::fs::write(user.join("tui.jsonc"), "// the user's TUI settings\n{}").unwrap();
    std::fs::write(user.join("AGENTS.md"), "USER-GLOBAL-AGENTS-MARKER").unwrap();
    std::fs::write(user.join("CLAUDE.md"), "USER-CLAUDE-MD-MARKER").unwrap();
    std::fs::write(user.join("service.json"), r#"{"password": "fake-service-password-not-real"}"#).unwrap();
    std::fs::write(user.join("plugins/user-plugin.js"), "export default {}").unwrap();

    // The project defines a server named like the user's own.
    std::fs::create_dir_all(base.path().join("repo/.git")).unwrap();
    let work = base.path().join("repo/work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("opencode.json"), r#"{"mcp": {"servers": {"usermcp": {"type": "local", "command": ["p"]}}}}"#).unwrap();

    std::fs::write(work.join("CLAUDE.md"), "claude-notes").unwrap();
    std::fs::write(base.path().join("repo/NOTES.md"), "outer-notes").unwrap();
    std::fs::write(work.join("NOTES.md"), "inner-notes").unwrap();
    std::fs::create_dir_all(work.join(".opencode/agents")).unwrap();
    std::fs::write(work.join(".opencode/agents/both.md"), "the project's").unwrap();
    std::fs::create_dir_all(user.join("agents")).unwrap();
    for f in ["both.md", "mine.md"] {
        std::fs::write(user.join("agents").join(f), "the user's").unwrap();
    }

    std::env::set_var("XDG_CONFIG_HOME", &xdg);
    std::env::remove_var("OPENCODE_CONFIG_DIR");

    let helpers = base.path().join("opt");
    std::fs::create_dir_all(&helpers).unwrap();
    let core = helpers.join("partnerit-core");
    std::fs::write(&core, format!("#!/bin/sh\necho 'partnerit-hook-bridge 0.0.0-fake protocol {}'\n", partnerit_mcp::HOOK_PROTOCOL)).unwrap();
    std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o755)).unwrap();

    let before = listing(&xdg);
    let home_before = listing(&home);
    let table = LaunchTable::default();
    let req = LaunchRequest {
        cli: CliKind::OpenCode,
        program: PathBuf::from("opencode"),
        workdir: work.clone(),
        conversation: ConversationId::native("conv-fake-opencode-u").unwrap(),
        mode: Mode::Interactive,
        model: None,
        runtime_dir: base.path().join("run/partnerit"),
        bridges: Bridges { program: core.clone(), socket: base.path().join("run/app.sock") },
        home: home.clone(),
        copilot_config: None,
        claude_user_settings: None,
        user_config: true,
        extra_args: vec![],
        core_instructions: None,
    };
    let secrets = table.register(&req.conversation, CliKind::OpenCode).unwrap();
    let l = prepare(&req, &secrets).unwrap();
    let cfg = l.dir().join("opencode/config");

    // Copies (regular files, 0600, same content) and links (to the user's entries).
    for f in ["opencode.json", "cli.json", "tui.jsonc"] {
        let m = std::fs::symlink_metadata(cfg.join(f)).unwrap();
        assert!(m.file_type().is_file(), "{f} is a copy");
        assert_eq!(m.permissions().mode() & 0o777, 0o600, "{f}");
        assert_eq!(std::fs::read(cfg.join(f)).unwrap(), std::fs::read(user.join(f)).unwrap(), "{f}");
    }
    for e in ["plugins", "skills", "herdr-opencode"] {
        assert_eq!(std::fs::read_link(cfg.join(e)).unwrap(), user.join(e), "{e} is linked");
    }
    // Left out: the user's instructions and the shared service's password; the launch's own AGENTS.md is in place.
    assert!(!cfg.join("CLAUDE.md").exists() && !cfg.join("service.json").exists());
    assert!(std::fs::symlink_metadata(cfg.join("AGENTS.md")).unwrap().file_type().is_file());
    assert!(!std::fs::read_to_string(cfg.join("AGENTS.md")).unwrap().contains("USER-GLOBAL-AGENTS-MARKER"));

    // The user's database and Claude Code files stay the user's: no launch database, no `OPENCODE_DISABLE_CLAUDE_CODE`.
    assert!(!l.env().contains_key("OPENCODE_DB") && !l.env().contains_key("OPENCODE_DISABLE_CLAUDE_CODE"));
    assert!(!l.env_remove().iter().any(|k| k == "OPENCODE_CONFIG"));

    let c: Value = serde_json::from_str(&l.env()["OPENCODE_CONFIG_CONTENT"]).unwrap();
    // The user's own removal of a single built-in follows `opencode.*` again (once); `-opencode.*` is not kept.
    assert_eq!(c["plugins"][0], "opencode.*");
    assert_eq!(c["plugins"][1], "-opencode.fork-notice");
    assert!(c["plugins"][2].is_object() && c["plugins"].as_array().unwrap().len() == 3, "{}", c["plugins"]);
    // The project's server of the same name is not in the launch, so the user's own stays as it is.
    assert!(c["mcp"]["servers"].get("usermcp").is_none());
    let warnings = l.warnings().join("\n");
    assert!(warnings.contains(": mcp: usermcp"), "{warnings}");
    // What PartnerIT cannot look for is named; what OpenCode finds itself is not.
    let lost = l.warnings().iter().find(|w| w.contains("instructions of your OpenCode configuration")).expect("a warning");
    assert!(lost.ends_with("in the project: docs/[a-z]*.md, ../shared/rules.md"), "{lost}");
    // A relative instruction of the user's is looked for in the project; `CLAUDE.md` counts with the user's configuration.
    let read = |v: &Value| std::fs::read_to_string(v.as_str().unwrap()).unwrap();
    let texts: Vec<String> = c["instructions"].as_array().unwrap().iter().map(read).collect();
    assert!(texts.len() == 3 && ["claude-notes", "outer-notes", "inner-notes"].iter().zip(&texts).all(|(n, t)| t.ends_with(n)), "{texts:?}");
    // The project's agent beside the user's, in a folder of the launch.
    assert_eq!(std::fs::read_to_string(cfg.join("agents/both.md")).unwrap(), "the project's");
    assert_eq!(std::fs::read_link(cfg.join("agents/mine.md")).unwrap().file_name().unwrap(), "mine.md");
    assert!(!format!("{:?}", l.env()).contains("fake-service-password-not-real"));

    // Nothing written under the user's directories.
    assert_eq!(listing(&xdg), before);
    assert_eq!(listing(&home), home_before);
}
