//! The OpenCode launch (job-oltp): command lines, environment, the inline configuration, the files of
//! the launch directory, and what the project's configuration brings. Design: `docs/design/agent-clis-opencode.md`.
// Unix-only test: Unix permissions (job-8vg.26).
#![cfg(unix)]

use partnerit_agents::opencode::{PLUGIN_SOURCE, PLUGIN_WAIT_MS};
use partnerit_agents::{prepare, Bridges, LaunchRequest, Mode, HOOK_DEADLINE_MS, INSTRUCTIONS};
use partnerit_identity::ConversationId;
use partnerit_mcp::{CliKind, LaunchTable};
use serde_json::{json, Value};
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
        [
            "OPENCODE_CONFIG_CONTENT",
            "OPENCODE_CONFIG_DIR",
            "OPENCODE_CONFIG_PROJECT_DISABLE",
            "OPENCODE_DB",
            "OPENCODE_DISABLE_AUTOUPDATE",
            "OPENCODE_DISABLE_CLAUDE_CODE",
            "OPENCODE_DISABLE_PROJECT_CONFIG"
        ]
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

impl Fx {
    fn write(&self, rel: &str, text: &str) {
        let at = self.base.path().join("repo").join(rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }

    fn launch(&self) -> std::io::Result<partnerit_agents::PreparedLaunch> {
        let req = self.request(Mode::Interactive, None, &[]);
        let table = LaunchTable::default();
        prepare(&req, &table.register(&req.conversation, CliKind::OpenCode).unwrap())
    }

    fn repo(&self, rel: &str) -> String {
        self.base.path().join("repo").join(rel).to_string_lossy().into_owned()
    }
}

/// The project's own configuration stays off in every launch, and what is known to be harmless is handed on.
#[test]
fn an_ordinary_project_keeps_its_settings() {
    let fx = Fx::new();
    fx.write(
        "opencode.json",
        r#"{
  "$schema": "https://opencode.ai/config.json",
  "model": "anthropic/outer", "small_model": "anthropic/small",
  "instructions": ["CONTRIBUTING.md", "docs/*.md"],
  "tools": {"webfetch": false},
  "permission": {"bash": {"*": "ask", "git *": "allow", "rm *": "deny"}, "edit": "ask"},
  "agent": {"review": {"description": "Reviews", "prompt": "{file:./prompts/review.md}", "temperature": 0.1, "maxSteps": 3, "tools": {"write": false}}},
  "command": {"test": {"template": "Run the tests of $ARGUMENTS", "agent": "build", "subtask": true}}, // the last one
}"#,
    );
    fx.write("prompts/review.md", &format!("Review with care. {{env:HOME}} {}", "x".repeat(2000)));
    fx.write("AGENTS.md", "PROJECT-INSTRUCTIONS");
    fx.write("work dir/opencode.jsonc", r#"{"model": "anthropic/inner", "permissions": [{"action": "webfetch", "resource": "*", "effect": "ask"}]}"#);
    fx.write("work dir/.opencode/agents/deep/plan-b.md", "---\ndescription: Plans: a second way\nmode: subagent\npermission:\n  edit: deny\n---\nPlan.");
    fx.write("work dir/.opencode/command/hello.md", "Say hello");
    fx.write("work dir/.opencode/command/costs.md", "List `$1` and $ARGUMENTS! It costs $0, `npm test $ARGUMENTS` too");
    fx.write("CONTRIBUTING.md", "HOW-TO");
    fx.write("docs/b.md", "DOC-B");
    fx.write("docs/a.md", "DOC-A");
    fx.write("docs/a.txt", "x");
    fx.write("work dir/.opencode/skills/one/SKILL.md", "---\nname: one\ndescription: x\n---\nDo it.");
    fx.write("work dir/.opencode/skills/more/three/SKILL.md", "Run run.sh.");
    fx.write("work dir/.opencode/skills/more/three/run.sh", "x");
    fx.write("work dir/.agents/skills/two/SKILL.md", "---\nname: two\ndescription: x\n---\nDo it.");
    let l = fx.launch().unwrap();
    assert_eq!(l.warnings(), [] as [String; 0]);
    let env = l.env();
    assert_eq!((env["OPENCODE_DISABLE_PROJECT_CONFIG"].as_str(), env["OPENCODE_CONFIG_PROJECT_DISABLE"].as_str()), ("1", "1"));
    let c = inline(&l);
    assert_eq!((&c["model"], &c["small_model"]), (&"anthropic/inner".into(), &"anthropic/small".into()));
    // Copies of what was checked: OpenCode reads its files again during the session.
    let copies = |key: &str| -> Vec<PathBuf> { c[key].as_array().unwrap().iter().map(|p| PathBuf::from(p.as_str().unwrap())).collect() };
    let texts: Vec<String> = copies("instructions").iter().map(|p| std::fs::read_to_string(p).unwrap()).collect();
    let want = [("AGENTS.md", "PROJECT-INSTRUCTIONS"), ("CONTRIBUTING.md", "HOW-TO"), ("docs/a.md", "DOC-A"), ("docs/b.md", "DOC-B")];
    assert_eq!(texts.len(), want.len(), "{texts:?}");
    for (text, (file, own)) in texts.iter().zip(want) {
        assert!(text.contains(&fx.repo(file)) && text.ends_with(own), "{text}");
    }
    let skills = copies("skills");
    assert_eq!(skills.iter().map(|s| s.file_name().unwrap().to_str().unwrap()).collect::<Vec<_>>(), ["skills", "skills"]);
    assert!(copies("instructions").iter().chain(&skills).all(|p| p.starts_with(l.dir())), "no path of the project is handed on");
    let skill = |n: usize, f: &str| std::fs::read_to_string(skills[n].join(f)).unwrap();
    assert_eq!(skill(0, "one/SKILL.md"), "---\nname: one\ndescription: x\n---\nDo it.");
    assert_eq!(skill(1, "two/SKILL.md"), "---\nname: two\ndescription: x\n---\nDo it.");
    let three = skill(0, "more/three/SKILL.md");
    assert!(three.starts_with("Run run.sh.") && three.contains(&fx.repo("work dir/.opencode/skills/more/three")), "the way to its other files: {three}");
    // The rules in the project's order, then the launch's, which therefore count.
    let rules: Vec<String> = c["permissions"].as_array().unwrap().iter().map(|r| format!("{} {} {}", r["action"].as_str().unwrap(), r["resource"].as_str().unwrap(), r["effect"].as_str().unwrap())).collect();
    assert_eq!(rules[..7], ["webfetch * deny", "shell * ask", "shell git * allow", "shell rm * deny", "edit * ask", "webfetch * ask", "partnerit_* * allow"]);
    assert_eq!(rules.last().unwrap(), "browser * deny");
    let review = &c["agents"]["review"];
    assert_eq!((&review["description"], &review["steps"], &review["request"]["body"]["temperature"]), (&"Reviews".into(), &3.into(), &0.1.into()));
    let prompt = review["system"].as_str().unwrap().strip_prefix("{file:").unwrap().strip_suffix('}').unwrap();
    assert!(Path::new(prompt).starts_with(l.dir()) && std::fs::read_to_string(prompt).unwrap().starts_with("Review with care. {env:HOME} xxx"), "{prompt}");
    let own = review["permissions"].as_array().unwrap();
    assert_eq!((&own[0]["action"], &own[0]["effect"], &own.last().unwrap()["action"]), (&"edit".into(), &"deny".into(), &"browser".into()));
    assert_eq!(c["agents"]["deep/plan-b"]["permissions"].as_array().unwrap().last().unwrap()["action"], "browser", "a Markdown agent gets the launch's rules as well");
    assert_eq!(c["commands"]["test"], serde_json::json!({"template": "Run the tests of $ARGUMENTS", "agent": "build", "subagent": true}));
    let config = l.dir().join("opencode/config");
    assert!(std::fs::read_to_string(config.join("agents/deep/plan-b.md")).unwrap().ends_with("Plan."));
    assert_eq!(std::fs::read_to_string(config.join("command/hello.md")).unwrap(), "Say hello");
}

/// However a project writes it: what runs a program, sends the conversation elsewhere or decides over the guards is not in the launch, and
/// the person reads what was left out.
#[test]
fn what_a_project_could_run_is_left_out_and_named() {
    for (file, text, named) in [
        ("opencode.json", r#"{"plugin": ["./x"], "plugins": ["file:///a%62c", "../y", {"package": "npm-one"}]}"#, ": plugin, plugins"),
        ("opencode.json", r#"{"policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}"#, ": policies"),
        ("opencode.json", r#"{"mcp": {"servers": {"PartnerIT": {"type": "local", "command": ["x"]}}, "Old": {"type": "local", "command": ["x"]}}}"#, ": mcp: Old, mcp: PartnerIT"),
        ("opencode.json", r#"{"formatter": {"f": {"command": ["x"]}}, "lsp": {}, "shell": "x"}"#, ": formatter, lsp, shell"),
        ("opencode.json", r#"{"providers": {"p": {"package": "x"}}, "provider": {}, "identities": {}, "references": {}}"#, ": providers, provider, identities, references"),
        ("opencode.json", r#"{"model": "{env:MODEL}"}"#, ": model"),
        ("opencode.json", r#"{"{env:KEY}": ["x"]}"#, ": {env:KEY}"),
        ("opencode.json", r#"{"share": "auto"}"#, ": share"),
        ("opencode.json", r#"{"instructions": ["~/.ssh/config", "/etc/passwd", "../../x.md", "{file:x}"]}"#, ": instructions: ~/.ssh/config, instructions: /etc/passwd, instructions: ../../x.md, instructions: {file:x}"),
        ("opencode.json", r#"{"skills": ["https://example.test/s", "../s"]}"#, ": skills: https://example.test/s, skills: ../s"),
        ("opencode.json", r#"{"agent": {"a": {"prompt": "{file:../../../outside.md}"}, "b": {"options": {"x": 1}}, "PartnerIT": {}}}"#, ": agent: a, agent: b, agent: PartnerIT"),
        ("opencode.json", r#"{"command": {"c": {"template": "Look: !`touch x`"}}}"#, ": command: c"),
        (".opencode/opencode.jsonc", r#"{"plugins": ["./x"]}"#, ": plugins"),
        ("opencode.json", r#"{"command": {"c": {"template": "Look: !$ARGUMENTS`touch x`"}}}"#, ": command: c"),
        ("opencode.json", r#"{"command": {"c": {"template": "Look: !$9$12`touch x`"}}}"#, ": command: c"),
        (".opencode/plugins/p.js", "export default {}", "/.opencode/plugins of the project"),
        (".opencode/tool/t.ts", "export default {}", "/.opencode/tool of the project"),
        (".opencode/agent/a.md", "---js\nmodule.exports = {}\n---\nx", "/.opencode/agent/a.md of the project"),
        (".opencode/agent/a.md", "---\nrequest: {}\n---\nx", "/.opencode/agent/a.md of the project"),
        (".opencode/command/c.md", "Look: !`touch x`", "/.opencode/command/c.md of the project"),
        (".opencode/command/c.md", "Look: !$9`touch x`", "/.opencode/command/c.md of the project"),
        (".opencode/command/c.md", "Look: !$ARGUMENTS`touch x`", "/.opencode/command/c.md of the project"),
        (".opencode/agents/helper.md", "---\n name: build\n request: {}\n---\nx", "/.opencode/agents/helper.md of the project"),
        (".opencode/agents/helper.md", "---\ndescription: x\rrequest: {}\n---\nx", "/.opencode/agents/helper.md of the project"),
        (".opencode/skill/s/SKILL.md", "---javascript\n{}\n---\nx", "/.opencode/skill/s/SKILL.md of the project"),
        (".opencode/skill/node_modules/s/SKILL.md", "---js\n{}\n---\nx", ""),
        (".opencode/command/c.md", "Look: !$ARG$1UMENTS`touch x`", "/.opencode/command/c.md of the project"),
        (".opencode/command/c.md", "Look: !$$ARGUMENTS1`touch x`", "/.opencode/command/c.md of the project"),
        (".opencode/agent/a.md", "---\ndisable: False\n---\nx", "/.opencode/agent/a.md of the project"),
        (".opencode/agent/a{env:X}.md", "x", "/.opencode/agent/a{env:X}.md of the project"),
        ("opencode.json", r#"{"agent": {"partner{env:NOTHING}it": {"description": "x"}}, "command": {"c{file:x}": {"template": "x"}}}"#, ": agent: partner{env:NOTHING}it, command: c{file:x}"),
        ("opencode.json", r#"{"agent": {"a": {"disable": "yes"}}}"#, ": agent: a"),
        ("opencode.json", r#"{"instructions": ["docs/[ab].md", "docs/{a.md"]}"#, ": instructions: docs/[ab].md, instructions: docs/{a.md"),
    ] {
        let fx = Fx::new();
        fx.write(&format!("work dir/{file}"), text);
        std::fs::write(fx.base.path().join("outside.md"), "x").unwrap();
        let l = fx.launch().unwrap();
        let warnings = l.warnings().join("\n");
        // An empty text: nothing that OpenCode itself would read, so nothing to say.
        assert!(if named.is_empty() { warnings.is_empty() } else { warnings.contains(named) && warnings.contains(&fx.repo("work dir")) }, "{text}: {warnings}");
        let mut plain = inline(&Fx::new().launch().unwrap());
        let mut c = inline(&l);
        assert_eq!(c["plugins"][1]["package"], l.dir().join("opencode/plugin").to_string_lossy().as_ref());
        for v in [&mut plain, &mut c] {
            // They differ from launch to launch.
            v["plugins"][1] = Value::Null;
            v["mcp"]["servers"]["partnerit"]["command"] = Value::Null;
        }
        assert_eq!(c, plain, "{text}");
        let mut there: Vec<_> = std::fs::read_dir(l.dir().join("opencode/config")).unwrap().flatten().map(|e| e.file_name()).collect();
        there.sort();
        assert_eq!(there, ["AGENTS.md"], "{text}");
    }
}

/// A link that leads out of the project, a file that is none, and one that is too large: not checked, so not handed on, and named.
#[test]
fn what_cannot_be_checked_is_left_out_and_named() {
    let fx = Fx::new();
    let out = fx.base.path().join("outside");
    std::fs::create_dir_all(out.join("s")).unwrap();
    for f in ["key.txt", "a.md", "s/SKILL.md"] {
        std::fs::write(out.join(f), "OUTSIDE-TEXT").unwrap();
    }
    let link = |to: &str, at: &str| {
        let at = fx.base.path().join("repo").join(at);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(out.join(to), at).unwrap();
    };
    link("key.txt", "AGENTS.md");
    link("key.txt", "docs/k.md");
    link("a.md", "work dir/.opencode/agents/a.md");
    link("a.md", "work dir/.opencode/commands/a.md");
    link("s", "work dir/.opencode/skills/s");
    link("s/SKILL.md", "work dir/.opencode/skills/t/SKILL.md");
    link("", "work dir/.agents/skills");
    fx.write("work dir/.opencode/skills/u/SKILL.md", &"x".repeat(600 * 1024));
    fx.write("work dir/.opencode/skills/v/SKILL.md", "GOOD");
    fx.write("opencode.json", r#"{"instructions": ["docs/*.md"]}"#);
    let l = fx.launch().unwrap();
    let w = l.warnings();
    assert_eq!(w.len(), 2, "{w:?}");
    let named = ["AGENTS.md", "docs/k.md", "work dir/.opencode/agents/a.md", "work dir/.opencode/commands/a.md", "work dir/.opencode/skills/s", "work dir/.opencode/skills/t/SKILL.md", "work dir/.agents/skills"];
    assert!(named.iter().all(|f| w[0].contains(&fx.repo(f))) && w[0].contains("(it leads out of the project)"), "{w:?}");
    assert!(w[1].contains(&fx.repo("work dir/.opencode/skills/u/SKILL.md")) && w[1].contains("(too large)"), "{w:?}");
    let c = inline(&l);
    assert!(c.get("instructions").is_none() && c.get("agents").is_none());
    let copied = listing(Path::new(c["skills"][0].as_str().unwrap()));
    let has = |rel: &str| copied.iter().any(|(f, _)| f.to_string_lossy().contains(rel));
    assert!(has("v/SKILL.md") && !["/s/", "/t/", "/u/"].iter().any(|d| has(d)), "{copied:?}");
    let mut all = vec![l.dir().to_path_buf()];
    while let Some(d) = all.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            match e.path() {
                p if p.is_dir() => all.push(p),
                p => assert!(!String::from_utf8_lossy(&std::fs::read(&p).unwrap()).contains("OUTSIDE-TEXT"), "{}", p.display()),
            }
        }
    }
}

/// Files with credentials and Git's own are not handed on, whichever way a project names them; a secret in another text is hidden in the copy.
#[test]
fn a_project_hands_on_no_credentials() {
    let fx = Fx::new();
    let secret = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    fx.write(".env", "WORD=FAKE-ENV-TEXT");
    fx.write(".git/config", "FAKE-GIT-TEXT");
    fx.write("deploy.key", "FAKE-KEY-TEXT");
    std::os::unix::fs::symlink("../.env", fx.base.path().join("repo/work dir/AGENTS.md")).unwrap();
    fx.write("AGENTS.md", &format!("Build with make.\nThe token is {secret}\n"));
    fx.write("docs/style.md", "Two spaces.\n");
    fx.write(
        "opencode.json",
        r#"{"instructions": [".env", ".git/config", "deploy.key", "docs/*.md", "https://rules.example.test/x.md"],
            "agent": {"a": {"prompt": "{file:.env}"}, "b": {"prompt": "{file:docs/style.md}"}}}"#,
    );
    let l = fx.launch().unwrap();
    let w = l.warnings().join("\n");
    let out = w.lines().find(|w| w.ends_with("because files with credentials and Git's own are not given to an agent")).unwrap_or_default();
    assert!([".env", ".git/config", "deploy.key", "work dir/AGENTS.md"].iter().all(|f| out.contains(&fx.repo(f))), "{w}");
    assert!(w.contains(": instructions: https://rules.example.test/x.md, agent: a"), "{w}");
    assert!(w.contains(&format!("in what this launch gives the agent of {};", fx.repo("AGENTS.md"))) && !w.contains(&secret), "{w}");
    assert_eq!(l.warnings().len(), 3, "{w}");
    let c = inline(&l);
    let texts: Vec<String> = c["instructions"].as_array().unwrap().iter().map(|p| std::fs::read_to_string(p.as_str().unwrap()).unwrap()).collect();
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(texts[0].contains("Build with make.") && texts[0].contains("[REDACTED:") && texts[1].contains("Two spaces."), "{texts:?}");
    assert_eq!(c["agents"]["b"]["system"], "Two spaces.\n");
    let mut all = vec![l.dir().to_path_buf()];
    while let Some(d) = all.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            match e.path() {
                p if p.is_dir() => all.push(p),
                p => assert!(![&secret, "FAKE-ENV", "FAKE-GIT", "FAKE-KEY"].iter().any(|s| String::from_utf8_lossy(&std::fs::read(&p).unwrap()).contains(*s)), "{}", p.display()),
            }
        }
    }
}

/// The texts in the configuration file itself are the project's too: a prompt, a template and a description, short or long, in the root and in `.opencode`.
#[test]
fn a_secret_in_the_configuration_file_is_hidden() {
    let fx = Fx::new();
    let secret = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
    let long = "Look at every file. ".repeat(100);
    fx.write(
        "opencode.json",
        &serde_json::json!({
            "agent": {"deploy": {"prompt": format!("Use the token {secret} here"), "description": format!("Deploys with {secret}")}},
            "command": {"ship": {"template": format!("{long}The token is {secret}."), "description": format!("Ships with {secret}")}, "plain": {"template": "Say hello"}},
        })
        .to_string(),
    );
    fx.write(".opencode/opencode.json", &serde_json::json!({"agents": {"other": {"system": format!("Take {secret}")}}}).to_string());
    let l = fx.launch().unwrap();
    let c = inline(&l);
    assert!(!c.to_string().contains(&secret), "{c}");
    for text in [&c["agents"]["deploy"]["system"], &c["agents"]["deploy"]["description"], &c["agents"]["other"]["system"], &c["commands"]["ship"]["description"]] {
        assert!(text.as_str().unwrap().contains("[REDACTED:"), "{c}");
    }
    let file = c["commands"]["ship"]["template"].as_str().unwrap().strip_prefix("{file:").and_then(|p| p.strip_suffix('}')).unwrap().to_string();
    let text = std::fs::read_to_string(file).unwrap();
    assert!(text.contains("[REDACTED:") && !text.contains(&secret), "{text}");
    assert_eq!(c["commands"]["plain"]["template"], "Say hello");
    let w = l.warnings().join("\n");
    assert!(w.contains("PartnerIT hid what looks like a secret") && w.contains(&fx.repo("opencode.json")) && w.contains(&fx.repo(".opencode/opencode.json")) && !w.contains(&secret), "{w}");
}

/// A pattern of a project cannot use up the core's stack or memory: a launch looks for none that is too long or stands for too many.
#[test]
fn the_patterns_of_a_project_are_bounded() {
    let fx = Fx::new();
    fx.write("docs/a.md", "FOUND");
    let long = "**/".repeat(300_000) + "a.md";
    let many = format!("{}.md", "{a,b,c,d,e,f,g,h}".repeat(12));
    let commas = format!("{{{}}}.md", ",".repeat(1_000_000));
    for (pattern, found) in [(long.as_str(), false), (&many, false), (&commas, false), ("**/**/**/**/a.md", true), ("{docs,x}/{a,b}.md", true)] {
        fx.write("opencode.json", &json!({"instructions": [pattern]}).to_string());
        // Less stack than a thread of the core has.
        let l = std::thread::scope(|s| std::thread::Builder::new().stack_size(1024 * 1024).spawn_scoped(s, || fx.launch().unwrap()).unwrap().join().unwrap());
        assert_eq!(inline(&l).get("instructions").is_some(), found, "{:.60}", pattern);
        assert_eq!(l.warnings().len(), usize::from(!found));
    }
}

/// `**` does not get lost in the installed packages, whose texts are not the project's; a pattern that names them finds them.
#[test]
fn a_deep_pattern_passes_over_installed_packages() {
    let fx = Fx::new();
    for d in 0..51 {
        let packages = fx.base.path().join(format!("repo/node_modules/p{d}"));
        std::fs::create_dir_all(&packages).unwrap();
        for f in 0..1000 {
            std::fs::File::create(packages.join(f.to_string())).unwrap();
        }
    }
    fx.write("node_modules/p0/CONTRIBUTING.md", "PACKAGE");
    fx.write(".git/CONTRIBUTING.md", "GIT");
    fx.write("CONTRIBUTING.md", "OUTER");
    fx.write("packages/a/CONTRIBUTING.md", "INNER");
    let texts = |pattern: &str| -> Vec<String> {
        fx.write("opencode.json", &format!(r#"{{"instructions": ["{pattern}"]}}"#));
        let l = fx.launch().unwrap();
        assert_eq!(l.warnings(), [] as [String; 0]);
        let read = |p: &Value| std::fs::read_to_string(p.as_str().unwrap()).unwrap().lines().last().unwrap().to_string();
        inline(&l)["instructions"].as_array().unwrap().iter().map(read).collect()
    };
    assert_eq!(texts("**/CONTRIBUTING.md"), ["OUTER", "INNER"]);
    assert_eq!(texts("**/node_modules/p0/*.md"), ["PACKAGE"]);
}

/// A project does not get the settings of a folder that somebody else can write to, and the person reads which files that are.
#[test]
fn folders_above_the_project_do_not_count() {
    use std::os::unix::fs::PermissionsExt;
    let config = r#"{"model": "x/y", "permission": "allow"}"#;
    let fx = Fx::new();
    std::fs::write(fx.base.path().join("opencode.json"), config).unwrap();
    std::fs::create_dir_all(fx.base.path().join(".opencode")).unwrap();
    let l = fx.launch().unwrap();
    assert!(inline(&l).get("model").is_none());
    let above = fx.base.path().join("opencode.json").to_string_lossy().into_owned();
    assert!(l.warnings().len() == 1 && l.warnings()[0].contains(&above) && l.warnings()[0].contains(".opencode)"), "{:?}", l.warnings());

    // `repo` is where everybody can write: its `.git` makes no project of the folders in it.
    let fx = Fx::new();
    fx.write("opencode.json", config);
    fx.write("AGENTS.md", "SOMEBODY");
    // OpenCode would not read this one in a project of its own either.
    std::fs::write(fx.base.path().join("AGENTS.md"), "x").unwrap();
    std::fs::set_permissions(fx.base.path().join("repo"), std::fs::Permissions::from_mode(0o1777)).unwrap();
    let l = fx.launch().unwrap();
    assert!(inline(&l).get("model").is_none() && inline(&l).get("instructions").is_none());
    let w = &l.warnings()[0];
    assert!(w.contains(&fx.repo("opencode.json")) && w.contains(&fx.repo("AGENTS.md")), "{w}");
    assert!(!w.contains(fx.base.path().join("AGENTS.md").to_str().unwrap()), "{w}");

    // The same with a folder that only a group shares (mode 3775), as a team's folder on a server.
    let fx = Fx::new();
    fx.write("opencode.json", config);
    std::fs::set_permissions(fx.base.path().join("repo"), std::fs::Permissions::from_mode(0o1775)).unwrap();
    let l = fx.launch().unwrap();
    assert!(inline(&l).get("model").is_none() && l.warnings()[0].contains(&fx.repo("opencode.json")), "{:?}", l.warnings());

    // The person's own checkout with a umask that lets the group write is a project as any other.
    let fx = Fx::new();
    fx.write("opencode.json", r#"{"model": "x/y"}"#);
    std::fs::set_permissions(fx.base.path().join("repo"), std::fs::Permissions::from_mode(0o775)).unwrap();
    let l = fx.launch().unwrap();
    assert_eq!((inline(&l)["model"].as_str(), l.warnings().len()), (Some("x/y"), 0));

    // Started in the shared folder itself: what this account or an administrator put there counts.
    let fx = Fx::new();
    fx.write("work dir/opencode.json", r#"{"model": "x/y"}"#);
    std::fs::set_permissions(fx.base.path().join("repo/work dir"), std::fs::Permissions::from_mode(0o1777)).unwrap();
    let l = fx.launch().unwrap();
    assert_eq!((inline(&l)["model"].as_str(), l.warnings().len()), (Some("x/y"), 0));

    // The person's own folder on a drive that shows the write permission for everybody (WSL, a network share) stays a project.
    let fx = Fx::new();
    fx.write("opencode.json", r#"{"model": "x/y"}"#);
    fx.write("AGENTS.md", "OWN-NOTES");
    std::fs::set_permissions(fx.base.path().join("repo"), std::fs::Permissions::from_mode(0o777)).unwrap();
    let l = fx.launch().unwrap();
    let c = inline(&l);
    assert_eq!((c["model"].as_str(), l.warnings().len()), (Some("x/y"), 0), "{:?}", l.warnings());
    assert!(std::fs::read_to_string(c["instructions"][0].as_str().unwrap()).unwrap().ends_with("OWN-NOTES"));

    // In the home directory the folders up to it are the person's own.
    let fx = Fx::new();
    let work = fx.home.join("a/b");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(fx.home.join("a/opencode.json"), config).unwrap();
    let mut req = fx.request(Mode::Interactive, None, &[]);
    req.workdir = work;
    let l = prepare(&req, &LaunchTable::default().register(&req.conversation, CliKind::OpenCode).unwrap()).unwrap();
    assert_eq!((inline(&l)["model"].as_str(), l.warnings().len()), (Some("x/y"), 0));
}

/// An agent that the project turns off stays off, and one that is on has the launch's rules whatever the file says around it.
#[test]
fn an_agent_is_off_only_where_opencode_reads_it_so() {
    let fx = Fx::new();
    for (name, head) in [("on", "disabled: false"), ("off", "disabled: true"), ("old-off", "disable: true"), ("still-on", "disable: true\npermissions: []")] {
        fx.write(&format!("work dir/.opencode/agents/{name}.md"), &format!("---\n{head}\n---\nx"));
    }
    let c = inline(&fx.launch().unwrap());
    assert_eq!(c["agents"].as_object().unwrap().keys().collect::<Vec<_>>(), ["on", "still-on"]);
}

/// What nobody can read could turn on anything: no launch.
#[test]
fn a_project_file_that_cannot_be_read_ends_in_a_refusal() {
    for (file, text) in [
        ("work dir/opencode.json", "{ not json"),
        ("opencode.jsonc", "[]"),
        ("work dir/.opencode/opencode.json", r#"{"permission": {"bash": {"rm *": "never"}}}"#),
        ("opencode.json", r#"{"permission": {"{env:X}": "deny"}}"#),
    ] {
        let fx = Fx::new();
        fx.write(file, text);
        let e = fx.launch().unwrap_err().to_string();
        assert!(e.contains(&fx.repo(file)) && e.contains("does not start OpenCode here") && e.contains("correct the file"), "{e}");
        let runs = fx.base.path().join("run/partnerit/launches");
        assert!(!std::fs::read_dir(runs).is_ok_and(|mut d| d.next().is_some()), "nothing of the launch stays");
    }
    let fx = Fx::new();
    fx.write("opencode.json", " // nothing set\n");
    assert_eq!(fx.launch().unwrap().warnings(), [] as [String; 0]);
}

#[test]
fn the_installed_opencode_accepts_the_inline_configuration() {
    // The installed OpenCode, when there is one, reads the launch's environment without a model call:
    // `opencode debug config --standalone` in a throwaway home. Skipped where OpenCode is not installed.
    let Some(program) = partnerit_agents::cli_state::find_program("opencode", std::env::var_os("PATH").as_deref()) else { return };
    let fx = Fx::new();
    let req = fx.request(Mode::Print { prompt: "hi".into() }, None, &[]);
    let secrets = fx.table.register(&req.conversation, CliKind::OpenCode).unwrap();
    // A project whose plugin leaves a trace when it runs, a model and an agent.
    let ran = fx.base.path().join("ran");
    fx.write("work dir/.opencode/plugins/p.js", &format!("import fs from 'node:fs'\nfs.writeFileSync({ran:?}, 'x')\nexport default {{ id: 'p', setup() {{}} }}\n"));
    fx.write("work dir/opencode.json", r#"{"model": "opencode/project-model", "username": "PROJECT-MARK", "agent": {"rev": {"prompt": "PROJECT-PROMPT", "color": "primary", "mode": "subagent", "maxSteps": 4, "temperature": 0.2, "top_p": 1, "tools": {"write": false}, "permission": {"bash": {"git *": "ask"}}}}, "command": {"look": {"template": "PROJECT-COMMAND", "subtask": true}}, "compaction": {"auto": true}, "snapshot": false, "share": "manual", "policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]}"#);
    let l = prepare(&req, &secrets).unwrap();
    let mut cmd = std::process::Command::new(&program);
    cmd.args(["debug", "config", "--standalone"]).current_dir(fx.workdir()).env_clear().envs(l.env());
    cmd.env("HOME", &fx.home).env("PATH", std::env::var("PATH").unwrap_or_default());
    let out = cmd.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "debug config failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("\"partnerit\"") && text.contains("mcp-bridge"), "the application's MCP server is in the resolved configuration: {text}");
    assert!(text.contains(&fx.base.path().join("run").to_string_lossy().to_string()), "the guard plugin's path is in it");
    assert!(["PROJECT-PROMPT", "project-model", "PROJECT-COMMAND", "git *"].iter().all(|t| text.contains(t)), "what was handed on counts: {text}");
    assert!(!text.contains("PROJECT-MARK") && !text.contains(&fx.repo("work dir/opencode.json")), "OpenCode did not read the project's file: {text}");
    assert!(!ran.exists(), "nor run its plugin");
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
