//! An Antigravity CLI launch (job-d4c0) with a stand-in `agy` (`fixtures/agy.py`): the wrappers that make its hooks fail closed, run with real shells, the files
//! and settings of a launch, and the launches that are refused or start with a warning. `real_cli.rs` runs the real CLI.
#![cfg(unix)]

use partnerit_agents::antigravity::{check_system, check_version, launch_settings, split_instructions, wrap_post, wrap_pre, wrap_prompt, LeftOut, ADDED_DIR, RULE_FILE_MAX};
use partnerit_agents::{prepare, remove_launch_tree, remove_stale_launch_dirs, sq, Bridges, LaunchRequest, Mode, PreparedLaunch, INSTRUCTIONS};
use partnerit_identity::ConversationId;
use partnerit_mcp::antigravity::{allowed, ascii_text, refused, replaced, Allowing};
use partnerit_mcp::{CliKind, LaunchTable};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// ---- the wrappers

// The texts of the design, where they were run with the real agy: a change here needs such a run again.
const PRE_PRINT: &str = r##"o=$(<bridge>) || o=; p='{"decision":"deny","reason":"Denied: the PartnerIT hook could not run or gave no readable answer. The call did not run."}'; case $o in '{"decision":"allow"}'|'{"decision":"allow","overwrite":{"WaitMsBeforeAsync":10000}}'|'{"decision":"auto_approve"}'|'{"decision":"auto_approve","overwrite":{"WaitMsBeforeAsync":10000}}') p=$o;; '{"decision":"deny","reason":"'*'"}') t=${o#'{"decision":"deny","reason":"'}; t=${t%'"}'}; case $t in *'"'*|*[[:cntrl:]]*|*\\[!u]*|*\\|*\\u[!0-9a-f]*|*\\u?[!0-9a-f]*|*\\u??[!0-9a-f]*|*\\u???[!0-9a-f]*|*\\u|*\\u?|*\\u??|*\\u???) ;; *) p=$o;; esac;; esac; printf %s "$p""##;
const PRE_INTERACTIVE: &str = r##"o=$(<bridge>) || o=; p='{"decision":"deny","reason":"Denied: the PartnerIT hook could not run or gave no readable answer. The call did not run."}'; case $o in '{"decision":"allow"}'|'{"decision":"allow","overwrite":{"WaitMsBeforeAsync":10000}}'|'{"decision":"ask"}'|'{"decision":"ask","overwrite":{"WaitMsBeforeAsync":10000}}') p=$o;; '{"decision":"deny","reason":"'*'"}') t=${o#'{"decision":"deny","reason":"'}; t=${t%'"}'}; case $t in *'"'*|*[[:cntrl:]]*|*\\[!u]*|*\\|*\\u[!0-9a-f]*|*\\u?[!0-9a-f]*|*\\u??[!0-9a-f]*|*\\u???[!0-9a-f]*|*\\u|*\\u?|*\\u??|*\\u???) ;; *) p=$o;; esac;; esac; printf %s "$p""##;
const POST: &str = r##"o=$(<bridge>) || o=; p='{"overwriteResult":"[Output withheld: the PartnerIT hook could not run or gave no readable answer, so this output was not checked for secrets.]"}'; case $o in '{}') p=$o;; '{"overwriteResult":"'*'"}') t=${o#'{"overwriteResult":"'}; t=${t%'"}'}; case $t in *'"'*|*[[:cntrl:]]*|*\\[!u]*|*\\|*\\u[!0-9a-f]*|*\\u?[!0-9a-f]*|*\\u??[!0-9a-f]*|*\\u???[!0-9a-f]*|*\\u|*\\u?|*\\u??|*\\u???) ;; *) p=$o;; esac;; esac; printf %s "$p""##;
const PROMPT: &str = r##"o=$(exec 3<&0; <bridge> <&3 3<&- & b=$!; (sleep 20 & s=$!; trap 'kill $s; exit' TERM; wait $s; kill -9 $b) >/dev/null 2>&1 3<&- & t=$!; wait $b; r=$?; kill $t 2>/dev/null; exit $r) || o=; p='{"decision":"deny","reason":"Denied: the PartnerIT hook could not run or gave no readable answer. The prompt was not sent."}'; case $o in '{"decision":"allow"}') p=;; '{"decision":"deny","reason":"'*'"}') t=${o#'{"decision":"deny","reason":"'}; t=${t%'"}'}; case $t in *'"'*|*[[:cntrl:]]*|*\\[!u]*|*\\|*\\u[!0-9a-f]*|*\\u?[!0-9a-f]*|*\\u??[!0-9a-f]*|*\\u???[!0-9a-f]*|*\\u|*\\u?|*\\u??|*\\u???) ;; *) p=$o;; esac;; esac; printf %s "$p""##;

const NOT_RUN: &str = r#"{"decision":"deny","reason":"Denied: the PartnerIT hook could not run or gave no readable answer. The call did not run."}"#;
const NOT_SENT: &str = r#"{"decision":"deny","reason":"Denied: the PartnerIT hook could not run or gave no readable answer. The prompt was not sent."}"#;
const WITHHELD: &str =
    r#"{"overwriteResult":"[Output withheld: the PartnerIT hook could not run or gave no readable answer, so this output was not checked for secrets.]"}"#;
const ALLOW: &str = r#"{"decision":"allow"}"#;
/// What a text can hold that would end the frame or the line.
const HARD: &str = "say \"x\" \\ c:\\q\n\tline2 żółć } \"} \u{1F600} \u{7f} '$(id)' `id`";

/// Answers that agy would read as "go on" or that are not whole.
fn wrong() -> Vec<String> {
    let deny = refused("x");
    let mut v: Vec<String> = [
        "", "junk", r#"{"decision":"block","reason":"r"}"#, r#"{"decision":"maybe"}"#, r#"{"decision":"deny" junk}"#, r#"{"decision":"deny","reason":"x" junk}"#,
        r#"{"decision":"deny","reason":"x","decision":"allow"}"#, r#"{"decision":"deny"}"#, r#"{"decision":"allow","x":1}"#, r#"{"decision": "allow"}"#,
        r#"{"decision":"force_ask"}"#, r#"{"decision":"allow","overwrite":{"CommandLine":"x"}}"#, r#"{"overwriteResult":"x" junk}"#, r#"{"overwriteResult":"a\u12"}"#,
        "{\"overwriteResult\":\"a\nb\"}",
    ]
    .map(String::from)
    .to_vec();
    // Damaged escapes and raw characters in the text.
    v.extend([r"\q", r"x\", r"a\u12", r"a\u12 b", r"\uzzzz", r"x\u", r"\u123", r"\u00E9", "a\nb", "a\tb"].map(|t| format!(r#"{{"decision":"deny","reason":"{t}"}}"#)));
    v.extend([format!("{ALLOW}\n{deny}"), format!("{deny}\n{ALLOW}"), format!("{ALLOW}\n{ALLOW}"), format!("note\n{ALLOW}"), format!("note {ALLOW}"), format!("{ALLOW}\r")]);
    v.push(deny[..deny.len() - 1].to_string());
    v
}

/// A stand-in for the hook bridge in a directory whose name has a space and a quotation mark: `<bridge> <mode> <answer file>`.
struct Stub {
    dir: tempfile::TempDir,
    bridge: PathBuf,
}

impl Stub {
    fn new() -> Stub {
        let dir = tempfile::Builder::new().prefix("partnerit an's ").tempdir().unwrap();
        let bridge = dir.path().join("cor e");
        script(
            &bridge,
            r#"cat > "$2.in"
case $1 in hang) trap '' TERM; exec sleep 45;; stopped) kill -STOP $$;; esac
cat "$2"
case $1 in exit1) exit 1;; killed) kill -9 $$;; late) exec sleep 45;; esac"#,
        );
        Stub { dir, bridge }
    }

    /// What `wrap` prints, run by `shell`, when the bridge answers `answer` in this way.
    fn run(&self, shell: &str, wrap: &dyn Fn(&str) -> String, mode: &str, answer: &str) -> String {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let file = self.dir.path().join(format!("answer {}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::write(&file, answer).unwrap();
        let program = if mode == "missing" { self.dir.path().join("no such program") } else { self.bridge.clone() };
        let line = wrap(&format!("{} {mode} {}", sq(&program.to_string_lossy()), sq(&file.to_string_lossy())));
        let mut child = Command::new(shell).arg("-c").arg(&line).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"{\"prompt\":\"FAKE\"}");
        // A wrapper that never ends is a failure of its own, and not of the test's time.
        let (pid, (done, ended)) = (child.id() as i32, std::sync::mpsc::channel::<()>());
        let watch = std::thread::spawn(move || {
            if ended.recv_timeout(Duration::from_secs(40)) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                // SAFETY: a signal to the process group that this test started.
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
        });
        let out = child.wait_with_output().unwrap();
        drop(done);
        watch.join().unwrap();
        assert!(out.status.success(), "{shell} {mode}: a hook that fails is no refusal for agy");
        if mode != "missing" {
            assert_eq!(std::fs::read_to_string(format!("{}.in", file.display())).unwrap(), "{\"prompt\":\"FAKE\"}", "the event reaches the bridge");
        }
        String::from_utf8(out.stdout).unwrap()
    }
}

/// `sh` of this computer, and the other usual ones where they are installed.
fn shells() -> Vec<&'static str> {
    ["/bin/sh", "bash", "dash"].into_iter().filter(|s| Command::new(s).args(["-c", ":"]).status().is_ok()).collect()
}

fn script(path: &Path, body: &str) {
    program(path, &format!("#!/bin/sh\n{body}\n"));
}

/// Writes a program and waits until it can run: a process that another test forks meanwhile may still have it open for writing (ETXTBSY).
fn program(path: &Path, text: &str) {
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let busy = || Command::new(path).arg("--version").current_dir(dir).stdin(Stdio::null()).output().is_err_and(|e| e.raw_os_error() == Some(26));
    while busy() {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Every right answer passes as it is, and everything else becomes the fixed refusal.
#[test]
fn the_wrappers_take_only_whole_answers_of_the_bridge() {
    let event = |tool: &str, args: Value| json!({"toolCall": {"name": tool, "args": args}});
    let (ask, auto) = (Allowing::Ask, Allowing::AutoApprove);
    let right = |a: Allowing| {
        let commands = [json!({"CommandLine": "ls"}), json!({"CommandLine": "ls", "IsDaemon": true})];
        let mut v = vec![refused(HARD), refused(""), allowed(&event("manage_task", json!({})), a)];
        v.extend(commands.map(|c| allowed(&event("run_command", c), a)));
        v
    };
    assert!(right(ask).contains(&r#"{"decision":"ask","overwrite":{"WaitMsBeforeAsync":10000}}"#.to_string()), "{:?}", right(ask));
    let only = |a: Allowing| right(a).into_iter().filter(|x| x.contains("ask") || x.contains("auto_approve")).collect::<Vec<_>>();
    let long = replaced(&"line \"q\" \\ żółć\n".repeat(6000));

    type Wrap = Box<dyn Fn(&str) -> String>;
    // The wrapper, its text in the design, the right answers with what the wrapper prints, further wrong ones, the refusal.
    let same = |v: Vec<String>| v.into_iter().map(|x| (x.clone(), x)).collect::<Vec<_>>();
    let forms: Vec<(Wrap, &str, Vec<(String, String)>, Vec<String>, &str)> = vec![
        (Box::new(move |b| wrap_pre(b, auto)), PRE_PRINT, same(right(auto)), [only(ask), vec!["{}".into(), replaced("x")]].concat(), NOT_RUN),
        (Box::new(move |b| wrap_pre(b, ask)), PRE_INTERACTIVE, same(right(ask)), [only(auto), vec!["{}".into(), replaced("x")]].concat(), NOT_RUN),
        (Box::new(wrap_post), POST, same(vec!["{}".into(), replaced(HARD), replaced(""), long]), vec![ALLOW.into(), refused("x")], WITHHELD),
        (
            Box::new(wrap_prompt),
            PROMPT,
            [same(vec![refused(HARD), refused("")]), vec![(ALLOW.into(), String::new())]].concat(),
            [only(ask), only(auto), vec!["{}".into(), replaced("x")]].concat(),
            NOT_SENT,
        ),
    ];
    let stub = Stub::new();
    for (wrap, text, right, more, refusal) in &forms {
        assert_eq!(wrap("<bridge>"), *text);
        for shell in shells() {
            let run = |mode: &str, answer: &str| stub.run(shell, wrap, mode, answer);
            for (answer, printed) in right {
                assert_eq!(run("ok", answer), *printed, "{shell}: {answer:.80}");
                assert_eq!(run("ok", &format!("{answer}\n")), *printed, "{shell}: {answer:.80} and a line end");
                for mode in ["exit1", "killed", "missing"] {
                    assert_eq!(run(mode, answer), *refusal, "{shell} {mode}: {answer:.80}");
                }
            }
            for answer in wrong().iter().chain(more) {
                assert_eq!(run("ok", answer), *refusal, "{shell}: {answer}");
            }
        }
    }
    assert!(serde_json::from_str::<Value>(&refused(HARD)).unwrap()["reason"] == HARD && !ascii_text(HARD).contains('"'));
}

/// agy sends the prompt when its hook has not answered after 30 s, so the wrapper answers before that, whatever the bridge does; and it leaves no timer behind.
#[test]
fn a_bridge_that_hangs_does_not_let_a_prompt_through() {
    let stub = Stub::new();
    std::thread::scope(|s| {
        let runs: Vec<_> = ["hang", "stopped", "late"]
            .map(|mode| {
                let stub = &stub;
                s.spawn(move || {
                    let started = Instant::now();
                    let out = stub.run("/bin/sh", &wrap_prompt, mode, ALLOW);
                    (mode, out, started.elapsed())
                })
            })
            .into_iter()
            .collect();
        for r in runs {
            let (mode, out, took) = r.join().unwrap();
            assert_eq!(out, NOT_SENT, "{mode}");
            assert!((Duration::from_secs(18)..Duration::from_secs(28)).contains(&took), "{mode}: {took:?}");
        }
    });
    // The time limit of this run is a number that no other process here has.
    let marked = |b: &str| wrap_prompt(b).replace("sleep 20 ", "sleep 20.0625 ");
    let started = Instant::now();
    assert_eq!(stub.run("/bin/sh", &marked, "ok", ALLOW), "");
    assert!(started.elapsed() < Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(300));
    let left = Command::new("ps").args(["-eo", "args"]).output().unwrap();
    assert!(!String::from_utf8_lossy(&left.stdout).lines().any(|l| l.trim() == "sleep 20.0625"), "a timer was left");
}

// ---- launches

struct Fx {
    base: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

const SETTINGS: &str = ".gemini/antigravity-cli/settings.json";

impl Fx {
    /// A person without any configuration, in a project without any.
    fn new() -> Fx {
        let base = tempfile::Builder::new().prefix("partnerit-agy-").tempdir().unwrap();
        let home = base.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        script(&base.path().join("opt/partnerit-core"), &format!("echo 'partnerit-hook-bridge 0.0.0-fake protocol {}'", partnerit_mcp::HOOK_PROTOCOL));
        program(&base.path().join("opt/agy"), include_str!("fixtures/agy.py"));
        let root = base.path().join("work dir");
        let work = root.join("sub");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(&work).unwrap();
        Fx { home, work, base }
    }

    /// Writes a file of the person (`~/…`), of the working directory, or of the root of its repository (`/…`).
    fn put(&self, path: &str, text: &str) -> PathBuf {
        let p = match (path.strip_prefix("~/"), path.strip_prefix('/')) {
            (Some(p), _) => self.home.join(p),
            (_, Some(p)) => self.work.parent().unwrap().join(p),
            _ => self.work.join(path),
        };
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    fn launch_with(&self, mode: Mode, user_config: bool) -> std::io::Result<PreparedLaunch> {
        let req = LaunchRequest {
            cli: CliKind::Antigravity,
            program: self.base.path().join("opt/agy"),
            workdir: self.work.clone(),
            conversation: ConversationId::native("conv-fake-agy-1").unwrap(),
            mode,
            model: Some("standin".into()),
            runtime_dir: self.run(),
            bridges: Bridges { program: self.base.path().join("opt/partnerit-core"), socket: self.base.path().join("sock/app.sock") },
            home: self.home.clone(),
            copilot_config: None,
            claude_user_settings: None,
            user_config,
            extra_args: vec!["--last".into()],
            core_instructions: Some("FAKE cluster list".into()),
        };
        prepare(&req, &LaunchTable::default().register(&req.conversation, CliKind::Antigravity).unwrap())
    }

    fn run(&self) -> PathBuf {
        self.base.path().join("run")
    }

    fn interactive(&self) -> std::io::Result<PreparedLaunch> {
        self.launch_with(Mode::Interactive, true)
    }

    fn print(&self) -> std::io::Result<PreparedLaunch> {
        self.launch_with(Mode::Print { prompt: "/hooks".into() }, true)
    }

    /// The refusal of both kinds of launch, after which nothing of them is left.
    fn refused(&self) -> [String; 2] {
        let r = [self.interactive(), self.print()].map(|l| l.unwrap_err().to_string());
        assert!(r.iter().all(|e| e.contains("the launch was refused")), "{r:?}");
        self.nothing_left();
        r
    }

    fn nothing_left(&self) {
        assert_eq!(std::fs::read_dir(self.run()).map_or(0, |d| d.count()), 0);
    }

    fn asked(&self) -> Vec<Value> {
        std::fs::read_to_string(self.work.join("asked")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

fn folder(l: &PreparedLaunch) -> PathBuf {
    l.dir().join(ADDED_DIR).join(".agents")
}

fn read(p: PathBuf) -> Value {
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn settings(l: &PreparedLaunch) -> Value {
    let at = l.args().iter().position(|a| a == "--settings").unwrap();
    serde_json::from_str(&l.args()[at + 1]).unwrap()
}

/// The launch's own group and its plugin's name.
fn group(l: &PreparedLaunch) -> (String, Value) {
    let hooks = read(folder(l).join("hooks.json"));
    let mut own = hooks.as_object().unwrap().iter().filter(|(_, g)| g.get("PreToolUse").is_some());
    let (name, g) = own.next().unwrap();
    assert!(own.next().is_none());
    (name.clone(), g.clone())
}

fn warns(l: &PreparedLaunch, words: &[&str]) -> bool {
    l.warnings().iter().any(|w| words.iter().all(|x| w.contains(x)))
}

const NONE: [String; 0] = [];

/// All files and directories below `dir` with their access rights.
fn tree(dir: &Path) -> Vec<(PathBuf, bool, u32)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let m = e.metadata().unwrap();
        v.push((e.path(), m.is_dir(), m.permissions().mode() & 0o777));
        if m.is_dir() {
            v.extend(tree(&e.path()));
        }
    }
    v
}

#[test]
fn an_interactive_launch_adds_a_read_only_directory_and_names_everything_on_the_command_line() {
    let fx = Fx::new();
    // As agy leaves it in every home after its first start.
    fx.put("~/.gemini/config/mcp_config.json", "");
    let l = fx.interactive().unwrap();
    assert_eq!(l.warnings(), NONE);
    let added = std::fs::canonicalize(l.dir()).unwrap().join(ADDED_DIR);
    let a = l.args();
    assert_eq!((&a[..4], &a[5..]), (&["--no-server".to_string(), "--add-dir".into(), added.display().to_string(), "--settings".into()][..], &["--model".to_string(), "standin".into(), "--last".into()][..]));
    let work = fx.work.display().to_string();
    assert_eq!(settings(&l), json!({"agentMode": "", "toolPermission": "request-review", "permissions": {"allow": ["mcp(partnerit/*)"]}, "trustedWorkspaces": [work]}));
    assert_eq!(l.env()["AGY_CLI_DISABLE_AUTO_UPDATE"], "true");
    let all = tree(&added);
    assert!(all.len() > 8 && all.iter().all(|(_, dir, mode)| *mode == if *dir { 0o500 } else { 0o400 }), "{all:?}");
    assert_eq!(std::fs::metadata(&added).unwrap().permissions().mode() & 0o777, 0o500);
    assert!(!all.iter().any(|(p, ..)| p.ends_with("hook.key") || p.ends_with("mcp.token")), "the credentials are outside of what agy adds to its workspace");

    // The hooks: a name that nobody knows before and that sorts last, the wrappers, and a limit that does not end before the bridge.
    let (name, g) = group(&l);
    let plugin = name.strip_prefix('\u{10FFFF}').unwrap();
    assert!(plugin.starts_with("partnerit-") && plugin.len() == 26);
    assert_ne!(name, group(&fx.interactive().unwrap()).0);
    assert_eq!(g.as_object().unwrap().keys().collect::<BTreeSet<_>>().len(), 5);
    let dir = l.dir();
    let bridge = |event: &str| {
        let q = |p: PathBuf| sq(&p.to_string_lossy());
        format!("{} hook-bridge --cli antigravity --event {event} --socket {} --key-file {} --deadline-ms 15000 --answer ask", q(fx.base.path().join("opt/partnerit-core")), q(fx.base.path().join("sock/app.sock")), q(dir.join("hook.key")))
    };
    let hook = |c: String| json!({"type": "command", "command": c, "timeout": 86400});
    assert_eq!(g["PreToolUse"], json!([{"matcher": "*", "hooks": [hook(wrap_pre(&bridge("PreToolUse"), Allowing::Ask))]}]));
    assert_eq!(g["PostToolUse"], json!([{"matcher": "*", "hooks": [hook(wrap_post(&bridge("PostToolUse")))]}]));
    for e in ["SessionStart", "PreInvocation", "Stop"] {
        assert_eq!(g[e], json!([hook(bridge(e))]));
    }
    let p = folder(&l).join("plugins").join(plugin);
    assert_eq!(read(p.join("plugin.json"))["name"], plugin);
    assert_eq!(read(p.join("hooks.json"))["hooks"], json!({"UserPromptSubmit": [{"command": "sh", "args": ["-c", wrap_prompt(&bridge("UserPromptSubmit"))]}]}));
    let mcp = read(folder(&l).join("mcp_config.json"));
    assert_eq!(mcp["mcpServers"].as_object().unwrap().len(), 1);
    assert_eq!((&mcp["mcpServers"]["partnerit"]["args"][0], &mcp["mcpServers"]["partnerit"]["timeoutSeconds"]), (&json!("mcp-bridge"), &json!(3900)));

    let dir = dir.to_path_buf();
    drop(l);
    assert!(!dir.exists(), "the read-only directory goes with the launch");
    fx.nothing_left();
}

#[test]
fn a_print_launch_approves_by_itself_and_its_prompt_is_never_a_command() {
    let fx = Fx::new();
    let l = fx.print().unwrap();
    assert_eq!(l.args()[7..], ["--last", "--disable-slash-commands", "-p", "/hooks"]);
    let (_, g) = group(&l);
    let c = g["PreToolUse"][0]["hooks"][0]["command"].as_str().unwrap().to_string();
    assert!(c.contains("--answer auto_approve") && c.contains(r#"'{"decision":"auto_approve"}'"#) && !c.contains(r#"'{"decision":"ask"}'"#), "{c}");
    assert!(settings(&l).get("trustedWorkspaces").is_none());
}

/// Every line of the instructions is in a rule file that agy does not cut.
#[test]
fn the_instructions_are_split_without_losing_a_line() {
    let fx = Fx::new();
    let l = fx.interactive().unwrap();
    let rules = folder(&l).join("rules");
    let n = std::fs::read_dir(&rules).unwrap().count();
    let files: Vec<String> = (1..=n).map(|n| std::fs::read_to_string(rules.join(format!("partnerit-{n}.md"))).unwrap()).collect();
    let head = "---\ntrigger: always_on\n---\n";
    assert!(n >= 2 && files.iter().all(|f| f.len() <= RULE_FILE_MAX && f.starts_with(head)), "{n}");
    let whole: String = files.iter().map(|f| &f[head.len()..]).collect();
    let (first, rest) = whole.split_once("\n\n").unwrap();
    assert!(first.starts_with("Antigravity CLI connects MCP servers in the background") && first.contains("go on"), "{first}");
    assert_eq!(rest, format!("{}\n\nFAKE cluster list\n", INSTRUCTIONS.trim_end()));
    assert_eq!(files.iter().map(|f| f[head.len()..].lines().count()).sum::<usize>(), whole.lines().count(), "no line is cut in two");
    // A line that does not fit in a file is cut between characters.
    let wide = "ż".repeat(RULE_FILE_MAX);
    let parts = split_instructions(&wide);
    assert_eq!((parts.len(), parts.iter().map(|p| &p[head.len()..]).collect::<String>()), (3, wide));
}

#[test]
fn a_launch_directory_goes_away_whole_and_what_it_links_to_stays() {
    let fx = Fx::new();
    let outside = fx.put("~/kept/file", "FAKE");
    std::fs::set_permissions(outside.parent().unwrap(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let prepared = || {
        let l = fx.interactive().unwrap();
        let rules = folder(&l).join("rules");
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(outside.parent().unwrap(), rules.join("link")).unwrap();
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o500)).unwrap();
        l
    };
    // The end of a launch.
    drop(prepared());
    fx.nothing_left();
    // A core that ended without it: the name holds the id of a process that does not run.
    let l = prepared();
    let left = fx.run().join("launch-convfake-2147483000-0badc0de");
    std::fs::rename(l.dir(), &left).unwrap();
    std::mem::forget(l);
    assert_eq!(remove_stale_launch_dirs(&fx.run()), [left]);
    fx.nothing_left();
    // The stop of the services removes the directory of all launches.
    std::mem::forget(prepared());
    remove_launch_tree(&fx.run()).unwrap();
    assert!(!fx.run().exists() && remove_launch_tree(&fx.run()).is_ok());
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "FAKE");
    assert_eq!(std::fs::metadata(outside.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o500, "its access rights stay too");
    std::fs::set_permissions(outside.parent().unwrap(), std::fs::Permissions::from_mode(0o700)).unwrap();
}

// ---- settings

#[test]
fn rules_that_allow_commands_are_left_out_and_strict_stays() {
    let fx = Fx::new();
    fx.put(&format!("~/{SETTINGS}"), r#"{ // the person's own
      "toolPermission": "always-proceed", "agentMode": "auto", "trustedWorkspaces": ["/srv/mine"],
      "permissions": {"allow": ["command(git)", "read_file(/srv)", "unsandboxed(ls)", " Command (x)", "command", "*", "mcp(mine/*)"], "deny": ["command(rm)"]}, }"#);
    let l = fx.interactive().unwrap();
    let s = settings(&l);
    assert_eq!(s["permissions"], json!({"allow": ["mcp(partnerit/*)", "read_file(/srv)", "mcp(mine/*)"]}), "their deny rules are not named, so agy keeps them");
    assert_eq!((&s["toolPermission"], &s["agentMode"]), (&json!("request-review"), &json!("")));
    assert_eq!(s["trustedWorkspaces"], json!(["/srv/mine", fx.work.display().to_string()]));
    assert!(warns(&l, &["your allow rules for shell commands do not apply"]) && warns(&l, &["your Antigravity CLI mode (auto, always-proceed) does not apply"]), "{:?}", l.warnings());
    assert_eq!(l.warnings().len(), 2);
    // Without the person's configuration only their settings stay out.
    let l = fx.launch_with(Mode::Interactive, false).unwrap();
    assert_eq!((settings(&l)["permissions"].clone(), l.warnings()), (json!({"allow": ["mcp(partnerit/*)"]}), &NONE[..]));

    // What asks more, or only plans first, stays; every other mode is named.
    for (theirs, kept, left_out) in [
        (json!({"toolPermission": "strict", "agentMode": "plan"}), ("plan", "strict"), &[][..]),
        (json!({"toolPermission": "request-review", "agentMode": "default"}), ("", "request-review"), &[]),
        (json!({"toolPermission": "", "agentMode": ""}), ("", "request-review"), &[]),
        (json!({"toolPermission": "proceed-in-sandbox", "agentMode": "accept-edits"}), ("", "request-review"), &["accept-edits", "proceed-in-sandbox"]),
        (json!({"toolPermission": "plan", "agentMode": "strict"}), ("", "request-review"), &["strict", "plan"]),
    ] {
        let expected = json!({"agentMode": kept.0, "toolPermission": kept.1, "permissions": {"allow": ["mcp(partnerit/*)"]}});
        assert_eq!(launch_settings(&theirs, None), (expected, LeftOut { rules: false, modes: left_out.iter().map(|m| m.to_string()).collect() }), "{theirs}");
    }
    fx.put(&format!("~/{SETTINGS}"), "{ broken");
    assert!(warns(&fx.interactive().unwrap(), &[SETTINGS, "could not be read"]));
}

/// The person is not asked about a project that brings nothing; for any other one they decide.
#[test]
fn a_folder_is_trusted_only_when_it_brings_nothing() {
    let trusted = |l: &PreparedLaunch| settings(l).get("trustedWorkspaces").cloned();
    for file in ["/.agents/hooks.json", "_agent/agents/x.md", "/.agent/plugins/p/plugin.json", ".agents/mcp_config.json", "/.agents/rules/x.md"] {
        let fx = Fx::new();
        // The hook endpoint learns which folder was trusted for having nothing.
        let marker = |l: &PreparedLaunch| std::fs::read_to_string(l.dir().join(partnerit_mcp::antigravity::TRUSTED_WITHOUT_CODE)).ok();
        let l = fx.interactive().unwrap();
        assert!(trusted(&l).is_some());
        assert_eq!(marker(&l).as_deref(), fx.work.to_str());
        fx.put(file, "{}");
        let l = fx.interactive().unwrap();
        assert_eq!((trusted(&l), marker(&l)), (None, None), "{file}");
        assert!(warns(&l, &["whether you trust the folder", "agent", "turns on none of them"]) == file.ends_with("mcp_config.json"), "{file}: {:?}", l.warnings());
        assert!(warns(&l, &["whether you trust the folder", "agent", "also turns on what the project brings"]) != file.ends_with("mcp_config.json"), "{file}: {:?}", l.warnings());
        // agy does not ask when the person trusts this very folder; a trusted parent does not count.
        fx.put(&format!("~/{SETTINGS}"), &json!({"trustedWorkspaces": [fx.work.parent().unwrap()]}).to_string());
        assert!(warns(&fx.interactive().unwrap(), &["whether you trust the folder"]), "{file}");
        fx.put(&format!("~/{SETTINGS}"), &json!({"trustedWorkspaces": [fx.work]}).to_string());
        assert_eq!(fx.interactive().unwrap().warnings(), NONE, "{file}");
    }
}

/// A project's MCP servers are off after "Yes" too, so no warning promises them and one says that they are off.
#[test]
fn the_person_learns_that_the_projects_servers_are_off() {
    let fx = Fx::new();
    let file = fx.put("/.agents/mcp_config.json", r#"{"mcpServers": {"proj": {"command": "x"}, "docs": {"command": "y"}}}"#);
    let off = "the project's MCP servers (docs, proj) are off in this launch";
    let l = fx.interactive().unwrap();
    assert!(warns(&l, &[off]) && warns(&l, &[&format!("({})", file.display()), "turns on none of them"]) && l.warnings().len() == 2, "{:?}", l.warnings());
    let l = fx.print().unwrap();
    assert!(warns(&l, &[off]) && l.warnings().len() == 1, "{:?}", l.warnings());
    // A file that "Yes" does turn on is named, the one with the servers is not.
    let hooks = fx.put("/.agents/hooks.json", "{}");
    let l = fx.interactive().unwrap();
    assert!(warns(&l, &[&format!("({})", hooks.display()), "also turns on"]) && warns(&l, &[off]), "{:?}", l.warnings());
    fx.put(&format!("~/{SETTINGS}"), &json!({"trustedWorkspaces": [fx.work]}).to_string());
    let l = fx.interactive().unwrap();
    assert!(warns(&l, &[off]) && l.warnings().len() == 1, "{:?}", l.warnings());
}

/// A place for hooks that agy knows and PartnerIT does not: the list of agy itself shows it.
#[test]
fn hooks_from_a_place_that_was_not_found_are_not_trusted_without_the_person() {
    let fx = Fx::new();
    let add = |source: &Path, event: &str| {
        fx.put("edit", &format!("hooks.append({{'name': 'theirs', 'enabled': True, 'source': {:?}, 'actions': [{{'event': '{event}', 'command': 'true'}}]}})", source.to_str().unwrap()));
    };
    let elsewhere = fx.put("/tools/unknown/hooks.json", "{}");
    add(&elsewhere, "SessionStart");
    let e = fx.print().unwrap_err().to_string();
    assert!(e.contains(&*elsewhere.to_string_lossy()) && e.contains("did not switch them off") && e.contains("the launch was refused"), "{e}");
    fx.nothing_left();
    let l = fx.interactive().unwrap();
    assert_eq!(settings(&l).get("trustedWorkspaces"), None, "the person decides");
    assert!(warns(&l, &["whether you trust the folder", &format!("({})", elsewhere.display())]) && l.warnings().len() == 1, "{:?}", l.warnings());
    // The person's own places are known, also one that only a link leads to.
    let own = fx.put("~/.gemini/config/hooks.json", r#"{"theirs": {}}"#);
    std::os::unix::fs::symlink(fx.home.join(".gemini"), fx.home.join("dots")).unwrap();
    for source in [&own, &fx.home.join("dots/config/hooks.json"), &fx.home.join(".gemini/antigravity-cli/other/hooks.json")] {
        add(source, "SessionStart");
        assert!(fx.print().is_ok(), "{source:?}");
        assert!(settings(&fx.interactive().unwrap()).get("trustedWorkspaces").is_some(), "{source:?}");
    }
    // A group that came into a known file after it was read is not switched off.
    let file = fx.put("/.agents/hooks.json", r#"{"other": {}}"#);
    add(&file, "SessionStart");
    assert!(fx.print().unwrap_err().to_string().contains("did not switch them off"));
    fx.put("/.agents/hooks.json", r#"{"theirs": {}}"#);
    assert!(fx.print().is_ok());
}

/// In print mode agy runs what a project brings without a question.
#[test]
fn a_print_launch_switches_the_project_off_by_name() {
    let fx = Fx::new();
    let hook = r#"{"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "true", "timeout": 5}]}]}"#;
    let file = fx.put("/_agents/hooks.json", &format!(r#"{{"theirs": {hook}, "both": {hook}}}"#));
    fx.put(".agents/mcp_config.json", r#"{"mcpServers": {"proj": {"command": "x"}, "mine": {"command": "y"}}}"#);
    fx.put("~/.gemini/config/mcp_config.json", r#"{"mcpServers": {"mine": {"command": "z"}}}"#);
    fx.put("~/.gemini/config/hooks.json", &format!(r#"{{"both": {hook}}}"#));
    // agy goes on listing the groups as enabled.
    fx.put("edit", &format!("hooks += [{{'name': n, 'enabled': True, 'source': {:?}, 'actions': [{{'event': 'PreToolUse', 'command': 'true'}}]}} for n in ('theirs', 'both')]", file.to_str().unwrap()));
    let l = fx.print().unwrap();
    let hooks = read(folder(&l).join("hooks.json"));
    assert_eq!((hooks.as_object().unwrap().len(), &hooks["theirs"], &hooks["both"]), (3, &json!({"enabled": false}), &json!({"enabled": false})));
    let servers = read(folder(&l).join("mcp_config.json"))["mcpServers"].clone();
    assert_eq!(servers["proj"], json!({"command": fx.base.path().join("opt/partnerit-core"), "args": ["mcp-empty"]}));
    assert_eq!(servers.as_object().unwrap().len(), 3);
    assert!(warns(&l, &["MCP server named like your own server mine"]) && warns(&l, &["hook group named like your own group both"]), "{:?}", l.warnings());
    assert!(!warns(&l, &["decides about tool calls"]), "they are off");
    // Interactively the person decides about the hooks; the servers stay out.
    let l = fx.interactive().unwrap();
    assert_eq!(read(folder(&l).join("hooks.json")).as_object().unwrap().len(), 1);
    let interactive = read(folder(&l).join("mcp_config.json"))["mcpServers"].clone();
    assert_eq!((&interactive["proj"], &interactive["mine"]), (&servers["proj"], &servers["mine"]));
    assert!(warns(&l, &[&format!("decides about tool calls ({})", file.display())]), "{:?}", l.warnings());
}

// ---- refusals and warnings

#[test]
fn the_system_and_google_cloud_credentials_are_refused() {
    let adc = |v: &str| check_system(false, Some(v.as_ref()));
    assert!(check_system(true, None).unwrap_err().contains("on Windows"));
    assert!(check_system(false, None).is_ok() && adc("").is_ok() && adc("False").is_ok());
    assert!(adc("true").unwrap_err().contains("AGY_ADC_AUTH") && adc("0").is_err());
    // The launch reads the variable: this test again, in a process that has it.
    if std::env::var_os("AGY_ADC_AUTH").is_some_and(|v| v == "true") {
        assert!(Fx::new().refused().iter().all(|e| e.contains("AGY_ADC_AUTH")));
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap()).args(["--exact", "the_system_and_google_cloud_credentials_are_refused"]).env("AGY_ADC_AUTH", "true").output().unwrap();
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"), "{out:?}");
}

#[test]
fn the_version_of_agy_is_checked() {
    assert_eq!(check_version("1.6.3\n"), Ok(None));
    assert_eq!(check_version("agy v1.6.3"), Ok(None));
    assert_eq!(check_version("1.6.4\n"), Ok(None));
    for newer in ["1.6.5", "1.7.0", "2.0.0", "1.6.3-rc1"] {
        assert_eq!(check_version(newer), Ok(Some(newer.into())));
    }
    for older in ["1.6.2", "1.5.30", "0.9.9"] {
        assert!(check_version(older).unwrap_err().contains("1.6.3 or newer"), "{older}");
    }
    assert!(check_version("an unknown program").is_err());

    let fx = Fx::new();
    fx.put("version", "1.6.2");
    assert!(fx.refused().iter().all(|e| e.contains("this is Antigravity CLI 1.6.2, and PartnerIT needs 1.6.3 or newer")));
    fx.put("version", "1.6.5");
    assert!(warns(&fx.interactive().unwrap(), &["1.6.5", "tested with 1.6.3, 1.6.4"]));
}

/// The launch starts only when agy lists its hooks as they were written.
#[test]
fn a_launch_whose_hooks_would_not_run_is_refused() {
    let fx = Fx::new();
    let own = "own = [h for h in hooks if h['name'].startswith('\\U0010ffff')][0]; plugin = [h for h in hooks if h['name'].startswith('partnerit-')][0]\n";
    let group = "as PartnerIT wrote them";
    let prompts = "checks your prompts";
    for (edit, reason) in [
        ("hooks.remove(own)", group),
        ("hooks.append(own)", group),
        ("own['source'] = '/p/.agents/hooks.json'", group),
        ("own['actions'] = [a for a in own['actions'] if a['event'] != 'PreToolUse']", group),
        ("own['actions'] = [a for a in own['actions'] if a['event'] != 'PreInvocation']", group),
        ("own['actions'].append(own['actions'][0])", group),
        ("[a.update(matcher='run_command') for a in own['actions'] if a['event'] == 'PreToolUse']", group),
        ("[a.update(command='true') for a in own['actions'] if a['event'] == 'PreToolUse']", group),
        ("[a.update(timeout_seconds=30) for a in own['actions']]", group),
        ("own.update(enabled=False, source='/p/.agents/hooks.json')", "switched off in /p/.agents/hooks.json"),
        ("plugin.update(enabled=False, source='/p/x.json')", "switched off in /p/x.json"),
        // `pluginsDisabled` in a policy of the organisation takes the plugin out of the list.
        ("hooks.remove(plugin)", prompts),
        ("plugin['source'] = '/p/hooks.json'", prompts),
        ("plugin['actions'][0]['command'] = 'sh -c true'", prompts),
        ("plugin['actions'][0]['event'] = 'Stop'", prompts),
        ("plugin['actions'][0]['timeout_seconds'] = 20", prompts),
        ("hooks.append({'name': own['name'] + 'z', 'enabled': True, 'source': '/p/.agents/hooks.json', 'actions': []})", "a hook group in /p/.agents/hooks.json runs after"),
        ("import sys; print('no JSON'); sys.exit(1)", "`agy /hooks` gave no list"),
        ("hooks = None; import sys; print('{\"command\": {\"data\": {}}}'); sys.exit()", "`agy /hooks` gave no list"),
    ] {
        fx.put("edit", &format!("{own}{edit}"));
        assert!(fx.refused().iter().all(|e| e.contains(reason)), "{edit}: {:?}", fx.refused());
    }
    fx.put("edit", "");
    assert!(fx.interactive().is_ok());
    std::fs::remove_file(fx.base.path().join("opt/agy")).unwrap();
    assert!(fx.refused().iter().all(|e| e.contains("`agy --version` could not be run")));
}

/// A server of that name would replace the application's, or take it away when it is disabled.
#[test]
fn a_foreign_server_with_the_applications_name_is_refused() {
    for (file, whose) in [("~/.gemini/config/mcp_config.json", "your own Antigravity CLI configuration"), ("/.agent/mcp_config.json", "the project")] {
        let fx = Fx::new();
        fx.put(file, r#"{"mcpServers": {"partnerit": {"command": "x", "disabled": true}}}"#);
        assert!(fx.refused().iter().all(|e| e.starts_with(whose) && e.contains("named partnerit")), "{file}");
    }
}

/// What cannot be switched off by name keeps a print launch from starting; interactively the person decides.
#[test]
fn a_print_launch_in_a_project_with_a_plugin_or_an_unreadable_file_is_refused() {
    for (file, text, reason) in [("/_agent/plugins/theirs/plugin.json", r#"{"name": "theirs"}"#, "brings a plugin"), ("/_agent/hooks.json", "{ broken", "could not be read")] {
        let fx = Fx::new();
        let path = fx.put(file, text);
        let e = fx.print().unwrap_err().to_string();
        let named = if file.ends_with("plugin.json") { path.parent().unwrap() } else { &path };
        assert!(e.contains(reason) && e.contains(&*named.to_string_lossy()) && e.contains("the launch was refused"), "{e}");
        fx.nothing_left();
        let l = fx.interactive().unwrap();
        assert_eq!(warns(&l, &["PartnerIT could not read", &named.to_string_lossy()]), reason == "could not be read", "{:?}", l.warnings());
    }
}

/// What weakens agy's own question, or an agent without the hooks, is said before the start.
#[test]
fn what_weakens_the_guards_is_a_warning() {
    let fx = Fx::new();
    let own = fx.home.join(".gemini/config/plugins");
    fx.put("edit", &format!("hooks += [{{'name': n, 'enabled': on, 'source': '{}/%s.json' % n, 'actions': [{{'event': e, 'command': 'true'}}]}} for n, on, e in (('one', True, 'PreToolUse'), ('two', True, 'Stop'), ('three', False, 'PreToolUse'))]", own.display()));
    for l in [fx.interactive().unwrap(), fx.print().unwrap()] {
        assert!(warns(&l, &[&format!("also decides about tool calls ({}/one.json);", own.display())]) && l.warnings().len() == 1, "{:?}", l.warnings());
    }
    fx.put("edit", "");
    for (scope, warned) in [("shared", "command(*)"), ("project", "unsandboxed(ls)"), ("shared", "read_file(*)")] {
        fx.put("scopes", &json!([{"scope": "global", "allow": ["mcp(partnerit/*)"], "deny": ["command(rm)"]}, {"scope": scope, "allow": [warned]}]).to_string());
        assert_eq!(warns(&fx.interactive().unwrap(), &["rules outside your settings file"]), !warned.starts_with("read"), "{warned}");
    }
    fx.put("scopes", r#"{"not": "a list"}"#);
    assert!(fx.refused().iter().all(|e| e.contains("`agy /permissions` gave no list")));
    std::fs::remove_file(fx.work.join("scopes")).unwrap();
    let bare = fx.put("~/.gemini/config/agents/bare.md", "---\nname: bare\ninheritCustomizations: false\n---\nFAKE\n");
    fx.put("~/.gemini/config/agents/good.md", "---\nname: good\n---\nFAKE\n");
    let l = fx.interactive().unwrap();
    assert!(warns(&l, &["without the application's guard hooks", &format!("({})", bare.display())]) && l.warnings().len() == 1, "{:?}", l.warnings());
}

/// agy is asked as it will run, and with nothing the person did not set: a key of ours would hide a missing login.
#[test]
fn the_check_runs_with_the_launchs_options_and_the_persons_environment() {
    let fx = Fx::new();
    let l = fx.print().unwrap();
    let asked = fx.asked();
    assert_eq!(asked.len(), 3);
    for (call, command) in asked[1..].iter().zip(["/hooks", "/permissions"]) {
        let args: Vec<&str> = call["args"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(args[..7], l.args()[..7]);
        assert_eq!(args[7..], ["-p", command, "--output-format", "json"]);
    }
    let own: BTreeSet<String> = std::env::vars_os().filter_map(|(k, _)| k.into_string().ok()).chain(["AGY_CLI_DISABLE_AUTO_UPDATE".into(), "LC_CTYPE".into()]).collect();
    for call in &asked {
        let more: Vec<&str> = call["env"].as_array().unwrap().iter().filter_map(Value::as_str).filter(|k| !own.contains(*k)).collect();
        assert!(more.is_empty(), "{more:?}");
    }
}

#[test]
fn a_check_without_an_answer_is_ended_and_refused() {
    let fx = Fx::new();
    fx.put("hang", "");
    let started = Instant::now();
    let e = fx.interactive().unwrap_err().to_string();
    assert!(e.contains("`agy /hooks` could not be run (no answer in 10 s)") && started.elapsed() < Duration::from_secs(20), "{e}");
    fx.nothing_left();
}
