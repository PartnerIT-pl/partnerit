//! Differential test: the same scenario list through the original driver (`skills/tmux/tmux.sh` of `harness`, in
//! its `local` mode) and through this crate, comparing result codes and outputs.
//!
//! Isolation of the original (as `tests/test_harness.py` `setUp`, and stricter):
//! * only `tmux.sh` is copied into a temporary directory and run from there, so its state files (lease, dirty mark,
//!   lock, shell cache, logs) are written next to the copy; the files under `~/Projekty/GIT/harness` are only read;
//! * the driver's environment is built from nothing: `PATH`, a temporary `HOME` and `TMUX_TMPDIR` (a private tmux
//!   server, never the owner's), `AI_AGENT_SESSION_ID` set to a test identity, `SHELL=/bin/bash`, an explicit
//!   `AI_TMUX_SESSION`, a view directory that does not exist; no `CLAUDE_CODE_SESSION_ID`, `TMUX`, `XDG_*`,
//!   `DISPLAY`, `WAYLAND_DISPLAY` or `SSH_AUTH_SOCK`;
//! * the private tmux server is ended through its own socket (`tmux -S <socket> kill-server`), also when the test
//!   panics.
//!
//! Skipped (with a message) when `tmux`, the original driver or the bundled core is missing.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

mod common;

use common::*;
use partnerit_identity::ConversationId;
use partnerit_term_proto::{RunOptions, TermSession};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const COLS: u16 = 220; // the size `tmux.sh local` creates
const ROWS: u16 = 50;
const ID_A: &str = "partnerit-test-diff-conv-a";
const ID_B: &str = "partnerit-test-diff-conv-b";

#[derive(Debug, Clone)]
enum Step {
    Run(String, Option<u64>),
    Raw(String),
    Keys(Vec<String>),
    Start(String),
    Wait,
    Log(usize),
    Jobs,
    Follow,
    Stop,
    Clean,
    Release,
    /// The step as the second conversation.
    AsB(Box<Step>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cmp {
    /// Result code and normalised standard output.
    Full,
    /// Only the result code (the output is a screen excerpt, whose layout differs).
    Code,
    /// Not compared (a step that exists only on one side).
    Skip,
}

fn run(c: &str) -> (Step, Cmp) {
    (Step::Run(c.to_string(), None), Cmp::Full)
}

fn scenarios() -> Vec<(Step, Cmp)> {
    let mut v = vec![
        run("echo hello"),
        run("printf 'a\\nb\\n\\nc\\n'"),
        run("printf abc"),
        run("true"),
        run("(exit 3)"),
        run("false"),
        run("echo to-stderr >&2; echo to-stdout"),
        run("echo __AIE_deadbeef__ 0 1000:x@y bash; echo __AIB_deadbeef__"),
        run("echo 'zażółć \"x\" $HOME'"),
        run(&format!("printf '%s\\n' {}", "x".repeat(300))),
        run("cd /tmp && K='echo split'; $K words; pwd"),
        run("cd \"$HOME\" && pwd | sed 's|.*/||' | wc -c"),
        run("printf 'a\\tb\\n'"),
        // Tabs come back as tabs, as from tmux's `capture-pane`: a Makefile recipe, a TSV line, a tab that starts on
        // a tab stop (a full 8 columns), and spaces that happen to end on a tab stop (they stay spaces).
        run("printf '\\tcc -o x x.c\\n'"),
        run("printf 'one\\ttwo\\tthree\\n'"),
        run("printf 'abcdefgh\\tX\\n'"),
        run("printf 'a       b\\n'"),
        run("printf 'trailing   \\n'"),
        run("printf 'x\\ry\\n'"),
        run("printf '\\033[31mred\\033[0m plain\\n'"),
        run("seq 1 1500"),
        run("seq 1 40000"),
        // The original is dirty after its protocol error above: lift the mark (the port is not dirty: also 0).
        (Step::Keys(vec!["C-u".into()]), Cmp::Code),
        run("clear; echo after-clear"),
        // `clear` breaks the protocol on both sides (marked dirty): recover.
        (Step::Keys(vec!["C-u".into()]), Cmp::Code),
        // `clear` after the command has started (the end marker is not in the same burst as the start marker).
        run("echo a; sleep 0.5; clear; echo b"),
        (Step::Keys(vec!["C-u".into()]), Cmp::Code),
        (Step::Run("read x".into(), Some(2)), Cmp::Full),
        run("echo refused-because-dirty"),
        (Step::Keys(vec!["C-c".into()]), Cmp::Code),
        run("echo recovered"),
        run("seq 1 300 > nums.txt"),
        (Step::Raw("less nums.txt".into()), Cmp::Code),
        run("echo refused-because-less"),
        (Step::Keys(vec!["q".into()]), Cmp::Code),
        run("echo back"),
        (Step::Raw("read -r -p 'Password: ' x".into()), Cmp::Code),
        run("echo refused-because-password-prompt"),
        (Step::Raw("visibly-fake".into()), Cmp::Code),
        run("echo \"[$x]\""),
        (Step::Start("echo J1; sleep 1; echo J2".into()), Cmp::Full),
        (Step::Wait, Cmp::Full),
        (Step::Log(5), Cmp::Full),
        (Step::Follow, Cmp::Full),
        (Step::Jobs, Cmp::Full),
        (Step::Release, Cmp::Skip),
        (Step::AsB(Box::new(Step::Stop)), Cmp::Full),
        (Step::AsB(Box::new(Step::Log(5))), Cmp::Full),
        (Step::AsB(Box::new(Step::Jobs)), Cmp::Full),
        (Step::AsB(Box::new(Step::Clean)), Cmp::Full),
        (Step::AsB(Box::new(Step::Release)), Cmp::Skip),
        (Step::Start("sleep 300".into()), Cmp::Full),
        (Step::Stop, Cmp::Full),
        (Step::Wait, Cmp::Full),
        (Step::Clean, Cmp::Full),
        (Step::Jobs, Cmp::Full),
    ];
    v.push(run("echo end"));
    v
}

/// Differences that are deliberate, with the reason. Keyed by the step's position in `scenarios()`.
fn expected_difference(step: &Step) -> Option<&'static str> {
    match step {
        Step::Run(c, _) if c == "seq 1 40000" => Some(
            "the original reads the output from tmux's history (2000 lines by default): the start marker scrolls out and it \
             reports a protocol error (8); the port keeps scrolled lines in its own log and returns the whole output",
        ),
        _ => None,
    }
}

/// The original's job words in English, and run-specific values (ids, pids, times, dates) replaced.
fn normalise(s: &str) -> String {
    let mut s = s.to_string();
    for (pl, en) in [
        ("ZAKONCZONE", "FINISHED"),
        ("czas=", "time="),
        ("DZIALA", "RUNNING"),
        ("PRZERWANE", "INTERRUPTED"),
        ("NIEZNANE", "UNKNOWN"),
        ("UBITE", "KILLED"),
        ("BRAK ZADANIA", "NO JOB"),
        ("usunieto", "removed"),
        ("linii_logu=", "log_lines="),
        (" zadan innych rozmow Claude Code - niewidoczne)", " jobs of other conversations - not shown)"),
        ("BLAD", "ERROR"),
    ] {
        s = s.replace(pl, en);
    }
    for (re, to) in [
        (r"job-[0-9a-f]+", "JOB"),
        (r"pid=[0-9]+", "pid=N"),
        (r"KILLED [0-9]+", "KILLED N"),
        (r"time=[0-9]+s", "time=Ns"),
        (r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}", "DATE"),
        (r"__AIJOB__ JOB ERROR .*", "__AIJOB__ JOB ERROR"),
    ] {
        s = Regex::new(re).unwrap().replace_all(&s, to).into_owned();
    }
    s
}

/// The original driver, isolated.
struct Original {
    dir: tempfile::TempDir,
    driver: PathBuf,
    socket_dir: PathBuf,
    home: PathBuf,
}

impl Original {
    fn new(source: &Path) -> Original {
        // Short path: the tmux socket lives under it.
        let dir = tempfile::Builder::new().prefix("partnerit-dev-").tempdir_in("/tmp").unwrap();
        let skill = dir.path().join("skill");
        std::fs::create_dir_all(&skill).unwrap();
        let driver = skill.join("tmux.sh");
        std::fs::copy(source, &driver).unwrap();
        let home = dir.path().join("home");
        let socket_dir = dir.path().join("tmux");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&socket_dir).unwrap();
        // The tmux panes run a plain bash without the system's startup files, like the port's terminals.
        std::fs::write(home.join(".tmux.conf"), "set -g default-command \"/bin/bash --norc --noprofile\"\n").unwrap();
        Original { dir, driver, socket_dir, home }
    }

    fn env(&self, id: &str) -> BTreeMap<String, String> {
        let mut e = BTreeMap::new();
        e.insert("PATH".into(), std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()));
        e.insert("HOME".into(), self.home.to_string_lossy().into_owned());
        e.insert("USER".into(), "test".into());
        e.insert("LANG".into(), "C.UTF-8".into());
        e.insert("LC_ALL".into(), "C.UTF-8".into());
        e.insert("TERM".into(), "xterm-256color".into());
        e.insert("SHELL".into(), "/bin/bash".into());
        e.insert("TMUX_TMPDIR".into(), self.socket_dir.to_string_lossy().into_owned());
        e.insert("AI_AGENT_SESSION_ID".into(), id.into());
        e.insert("AI_TMUX_SESSION".into(), "ai-partnerit-diff".into());
        e.insert("AI_TMUX_VIEW_DIR".into(), self.dir.path().join("no-view").to_string_lossy().into_owned());
        e.insert("AI_TMUX_LOG_DIR".into(), self.dir.path().join("logs").to_string_lossy().into_owned());
        e.insert("AI_SESJE_CONF".into(), self.dir.path().join("none.conf").to_string_lossy().into_owned());
        e.insert("AI_TMUX_POLL".into(), "1".into());
        e
    }

    async fn call(&self, id: &str, args: &[&str]) -> (i32, String, String) {
        let mut c = tokio::process::Command::new("/bin/bash");
        c.arg(&self.driver).args(args).env_clear().envs(self.env(id)).current_dir(&self.home).stdin(std::process::Stdio::null());
        c.kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(90), c.output()).await.expect("tmux.sh did not finish").unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    /// `<TMUX_TMPDIR>/tmux-<uid>/default`.
    fn sockets(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.socket_dir)
            .map(|d| d.flatten().map(|e| e.path().join("default")).filter(|p| p.exists()).collect())
            .unwrap_or_default()
    }
}

impl Drop for Original {
    fn drop(&mut self) {
        for sock in self.sockets() {
            let _ = std::process::Command::new("tmux").arg("-S").arg(&sock).arg("kill-server").env_clear().status();
        }
        stop_leftover_jobs(&self.home);
    }
}

/// Ends background jobs still running from a test's private jobs directory: only processes whose environment has
/// that private `HOME` (they are the test's own), never anything chosen by name.
fn stop_leftover_jobs(home: &Path) {
    let Ok(d) = std::fs::read_dir(home.join(".ai-jobs")) else { return };
    let marker = format!("HOME={}", home.display());
    for e in d.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "pid") && !p.with_extension("rc").exists() {
            let Ok(pid) = std::fs::read_to_string(&p).map(|s| s.trim().to_string()) else { continue };
            let env = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
            if env.split(|b| *b == 0).any(|v| v == marker.as_bytes()) {
                let _ = std::process::Command::new("kill").args(["-KILL", &format!("-{pid}")]).status();
            }
        }
    }
}

struct PortSide {
    s: TermSession,
    a: ConversationId,
    b: ConversationId,
    job: Option<String>,
}

impl PortSide {
    async fn step(&mut self, step: &Step, owner_b: bool) -> (i32, String) {
        let owner = if owner_b { self.b.clone() } else { self.a.clone() };
        let job = self.job.clone().unwrap_or_default();
        match step {
            Step::Run(c, t) => match self.s.run(c, RunOptions { timeout: t.map(Duration::from_secs), force: false }).await {
                Ok(o) => (o.exit_code, o.output),
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Raw(t) => match self.s.send_raw(t, None).await {
                Ok(o) => (0, o.screen),
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Keys(k) => match self.s.keys(k, None).await {
                Ok(o) => (0, o.keys_text()),
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Start(c) => match self.s.job_start(&owner, c, false).await {
                Ok(id) => {
                    self.job = Some(id.clone());
                    (0, format!("{id}\n"))
                }
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Wait => match self.s.job_wait(&owner, &job, Some(Duration::from_secs(30))).await {
                Ok(st) => (st.exit_code(), format!("{}\n", st.text())),
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Log(n) => match self.s.job_log(&owner, &job, *n).await {
                Ok(l) => (0, l.text),
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Jobs => match self.s.jobs(&owner).await {
                Ok(l) => (0, l.text),
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Follow => {
                let mut out = String::new();
                let end = self.s.job_follow(&owner, &job, |l| {
                    out.push_str(l);
                    out.push('\n');
                }).await;
                out.push_str(&end.event_line(&job));
                out.push('\n');
                (end.exit_code(), out)
            }
            Step::Stop => match self.s.job_stop(&owner, &job).await {
                Ok(o) => (0, o),
                Err(e) => (e.exit_code(), String::new()),
            },
            Step::Clean => match self.s.jobs_clean(&owner).await {
                Ok(o) => (0, o),
                Err(e) => (e.exit_code(), String::new()),
            },
            // Leases are the layer above; nothing to do here.
            Step::Release => (0, String::new()),
            Step::AsB(inner) => Box::pin(self.step(inner, true)).await,
        }
    }
}

async fn original_step(o: &Original, job: &mut Option<String>, step: &Step, id: &str) -> (i32, String, String) {
    let j = job.clone().unwrap_or_default();
    let (rc, out, err) = match step {
        Step::Run(c, None) => o.call(id, &["run", c]).await,
        Step::Run(c, Some(t)) => o.call(id, &["run", "-t", &t.to_string(), c]).await,
        Step::Raw(t) => o.call(id, &["send-raw", t]).await,
        Step::Keys(k) => {
            let mut a = vec!["keys"];
            a.extend(k.iter().map(String::as_str));
            o.call(id, &a).await
        }
        Step::Start(c) => {
            let r = o.call(id, &["start", c]).await;
            if r.0 == 0 {
                *job = Some(r.1.trim().to_string());
            }
            r
        }
        Step::Wait => o.call(id, &["wait", &j, "-t", "30"]).await,
        Step::Log(n) => o.call(id, &["log", &j, "-n", &n.to_string()]).await,
        Step::Jobs => o.call(id, &["jobs"]).await,
        Step::Follow => o.call(id, &["follow", &j]).await,
        Step::Stop => o.call(id, &["stop", &j]).await,
        Step::Clean => o.call(id, &["clean"]).await,
        Step::Release => o.call(id, &["release"]).await,
        Step::AsB(inner) => return Box::pin(original_step(o, job, inner, ID_B)).await,
    };
    (rc, out, err)
}

#[tokio::test(flavor = "multi_thread")]
async fn differential_against_tmux_sh() {
    let home = std::env::var("HOME").unwrap_or_default();
    let source = PathBuf::from(&home).join("Projekty/GIT/harness/skills/tmux/tmux.sh");
    if which("tmux").is_none() || !source.is_file() {
        eprintln!("SKIPPED differential_against_tmux_sh: tmux or {} is missing", source.display());
        return;
    }
    let Some(fx) = Fx::new("differential").await else { return };
    let orig = Original::new(&source);

    // Set up both sides: `tmux.sh local`, and a terminal of the same size here.
    let (rc, out, err) = orig.call(ID_A, &["local", "-n", "ai-partnerit-diff", "-c", &orig.home.to_string_lossy()]).await;
    assert_eq!(rc, 0, "tmux.sh local failed: {out}{err}");
    assert!(out.contains("stan=GOTOWA"), "{out}");
    let s = fx.session_sized(&["/bin/bash", "--norc", "--noprofile"], None, test_config(), COLS, ROWS).await;
    s.shell().await.unwrap();
    let mut port = PortSide { s, a: ConversationId::external(ID_A).unwrap(), b: ConversationId::external(ID_B).unwrap(), job: None };
    let mut orig_job = None;

    let mut equal = 0;
    let mut table = Vec::new();
    let mut unexpected = Vec::new();
    for (i, (step, cmp)) in scenarios().into_iter().enumerate() {
        let (orc, oout, oerr) = original_step(&orig, &mut orig_job, &step, ID_A).await;
        let (prc, pout) = port.step(&step, false).await;
        let (no, np) = (normalise(&oout), normalise(&pout));
        let same = match cmp {
            Cmp::Full => orc == prc && no == np,
            Cmp::Code => orc == prc,
            Cmp::Skip => true,
        };
        let label = format!("{i:2} {step:?}");
        if same {
            equal += 1;
            table.push(format!("EQUAL     {label} -> {orc}"));
        } else if let Some(why) = expected_difference(&step) {
            table.push(format!("DIFFERENT {label}: original {orc} ({} bytes), port {prc} ({} bytes) -- deliberate: {why}", oout.len(), pout.len()));
        } else {
            let short = |s: &str| s.chars().take(400).collect::<String>();
            table.push(format!("UNEXPECTED {label}: original {orc} {:?} (stderr {:?}) / port {prc} {:?}", short(&no), short(&oerr), short(&np)));
            unexpected.push(i);
        }
    }
    eprintln!("DIFFERENTIAL ({} scenarios, {equal} equal):\n{}", table.len(), table.join("\n"));
    drop(port);
    let jobs_home = fx.home.clone();
    stop_leftover_jobs(&jobs_home);
    drop(orig);
    fx.finish().await;
    assert!(unexpected.is_empty(), "unexpected differences at steps {unexpected:?}");
}
