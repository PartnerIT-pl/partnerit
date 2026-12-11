//! Live measurements in temporary directories (never outside them): `rm`, git, force-push,
//! migrations, the remote line run through a local `bash` as a stand-in session, the PowerShell
//! flow with a fake worker, the guard check of every generated measurement, and the plan's
//! criterion for work package 1.7.
// Unix-only test: Unix permissions, sockets or shells (job-8vg.26).
#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use partnerit_classify::guard::{assess_local, assess_posix, assess_powershell, Context};
use partnerit_classify::posix::PosixRisk;
use partnerit_classify::powershell::ps_classify;
use partnerit_classify::Assessment;
use partnerit_gate::agent_text;
use partnerit_gate::exec::{BoxFuture, DesktopState};
use partnerit_gate::powershell::ps_measure_script;
use partnerit_gate::remote::remote_line;
use partnerit_gate::report::{Note, Outcome, Report, Unavailable};
use partnerit_gate::{
    measure_all, Decision, ExecError, ExecOutput, Executors, Gate, HoldItem, HoldRequest, Limits, LocalExecutor, ManualClock, PosixCommand, PosixExecutor, PowerShellExecutor, RemotePosixExecutor,
    SessionLineRunner, State,
};

// ---- helpers ------------------------------------------------------------------------------------

/// Environment that keeps git and `~` inside the temporary directory.
fn isolated(cmd: &mut Command, home: &Path) {
    cmd.env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "author@example.invalid")
        .env("TMPDIR", home)
        .stdin(Stdio::null());
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"]).args(args).current_dir(dir);
    isolated(&mut cmd, home);
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write(path: &Path, bytes: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![b'x'; bytes]).unwrap();
}

/// Every entry under `dir` with its kind, size and modification time (symbolic links not followed).
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (bool, u64, std::time::SystemTime)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let m = std::fs::symlink_metadata(e.path()).unwrap();
            if m.is_dir() {
                stack.push(e.path());
            }
            out.insert(e.path(), (m.is_dir(), m.len(), m.modified().unwrap()));
        }
    }
    out
}

/// `du -skc` of the paths, as `RM_SCRIPT` measures it (allocated blocks depend on the filesystem).
fn du_bytes(dir: &Path, paths: &[&str]) -> u64 {
    let out = Command::new("du").arg("-skc").args(paths).current_dir(dir).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().last().unwrap().split('\t').next().unwrap().trim().parse::<u64>().unwrap() * 1024
}

struct Local(LocalExecutor);

impl Executors for Local {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        Some(&self.0)
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        None
    }
}

fn local_exec(dir: &Path, home: &Path) -> Local {
    Local(LocalExecutor::new(dir).env("HOME", home).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").env("TMPDIR", home))
}

async fn measure_local_line(line: &str, exec: &Local, limits: &Limits) -> Report {
    let risks = assess_local(line);
    assert!(!risks.is_empty(), "{line} is not risky");
    measure_all(&[HoldItem::Local { command: line.into(), risks }], exec, limits).await
}

// ---- rm --------------------------------------------------------------------------------------

#[tokio::test]
async fn rm_counts_files_and_size_and_leaves_the_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let w = tmp.path().join("work");
    for (i, n) in [100, 2000, 5000, 40_000].iter().enumerate() {
        write(&w.join(format!("build/d{i}/f{i}.bin")), *n);
    }
    write(&w.join("build/.hidden"), 10);
    let before = snapshot(tmp.path());
    let exec = local_exec(&w, tmp.path());
    let r = measure_local_line("rm -rf build", &exec, &Limits::default()).await;
    assert_eq!(r.sections.len(), 1);
    let s = &r.sections[0];
    assert_eq!(s.title, "rm -rf");
    let bytes = du_bytes(&w, &["./build"]);
    assert_eq!(s.outcome, Outcome::RemoveFiles { files: 5, bytes, capped_at: None });
    assert_eq!(s.items.len(), 5);
    assert!(s.items.iter().all(|i| i.starts_with("build/")), "{:?}", s.items);
    assert_eq!(s.more, 0);
    assert_eq!(s.notes, [Note::Paths { targets: vec!["build".into()] }]);
    assert!(r.summary_en().starts_with("delete 5 files (about "), "{}", r.summary_en());
    assert_eq!(snapshot(tmp.path()), before, "the measurement changed the tree");
}

#[tokio::test]
async fn rm_list_and_count_limits() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..8 {
        write(&tmp.path().join(format!("big/f{i}")), 1);
    }
    for i in 0..4 {
        write(&tmp.path().join(format!("small/f{i}")), 1);
    }
    let exec = local_exec(tmp.path(), tmp.path());
    let limits = Limits { list_max: 3, count_max: 5, measure_max: 4 };
    let r = measure_local_line("rm -rf big", &exec, &limits).await;
    let s = &r.sections[0];
    assert!(matches!(s.outcome, Outcome::RemoveFiles { files: 6, capped_at: Some(5), .. }), "{:?}", s.outcome);
    assert_eq!((s.items.len(), s.more), (3, 0));
    assert!(s.notes.contains(&Note::CountCapped { limit: 5 }));
    assert!(r.summary_en().starts_with("delete more than 5 files"));
    let r = measure_local_line("rm -rf small", &exec, &limits).await;
    assert!(matches!(r.sections[0].outcome, Outcome::RemoveFiles { files: 4, capped_at: None, .. }));
    assert_eq!((r.sections[0].items.len(), r.sections[0].more), (3, 1));
}

#[tokio::test]
async fn rm_missing_target_glob_empty_dir_dynamic_path_and_missing_directory() {
    let tmp = tempfile::tempdir().unwrap();
    write(&tmp.path().join("a.log"), 10);
    write(&tmp.path().join("b.log"), 10);
    write(&tmp.path().join("keep.txt"), 10);
    std::fs::create_dir(tmp.path().join("empty")).unwrap();
    let exec = local_exec(tmp.path(), tmp.path());
    let l = Limits::default();
    let r = measure_local_line("rm -rf nothing-here", &exec, &l).await;
    assert_eq!(r.sections[0].outcome, Outcome::RemoveNothing { targets: vec!["nothing-here".into()] });
    assert_eq!(r.summary_en(), "delete nothing: no file matches nothing-here");
    let r = measure_local_line("rm -f *.log", &exec, &l).await;
    assert!(matches!(r.sections[0].outcome, Outcome::RemoveFiles { files: 2, .. }));
    let r = measure_local_line("rm -r empty", &exec, &l).await;
    assert_eq!(r.sections[0].outcome, Outcome::RemoveEmptyPaths { paths: 1 });
    let r = measure_local_line("rm -rf \"$DIR\"/build", &exec, &l).await;
    assert!(r.summary_en().contains("cannot be measured"), "{}", r.summary_en());
    let r = measure_local_line("cd no-such-dir && rm -rf build", &exec, &l).await;
    assert_eq!(r.sections[0].outcome, Outcome::DirectoryNotFound { label: "rm -rf".into(), dir: "no-such-dir".into() });
    let r = measure_local_line("rm -rf", &exec, &l).await;
    assert_eq!(r.sections[0].outcome, Outcome::RemoveNoPaths);
    // `~` is the measurement's HOME (the temporary directory), never the real one.
    let r = measure_local_line("rm -f ~/keep.txt", &exec, &l).await;
    assert!(matches!(r.sections[0].outcome, Outcome::RemoveFiles { files: 1, .. }), "{:?}", r.sections[0]);
    assert!(tmp.path().join("keep.txt").exists());
}

#[tokio::test]
async fn rm_does_not_follow_a_link_out_of_the_tree() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..5 {
        write(&tmp.path().join(format!("outside/f{i}")), 1000);
    }
    write(&tmp.path().join("build/own"), 10);
    std::os::unix::fs::symlink(tmp.path().join("outside"), tmp.path().join("build/link")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("outside"), tmp.path().join("toplink")).unwrap();
    let before = snapshot(tmp.path());
    let exec = local_exec(tmp.path(), tmp.path());
    let r = measure_local_line("rm -rf build", &exec, &Limits::default()).await;
    // `own` and the link itself; nothing behind the link.
    assert!(matches!(r.sections[0].outcome, Outcome::RemoveFiles { files: 2, .. }), "{:?}", r.sections[0]);
    let r = measure_local_line("rm -rf toplink", &exec, &Limits::default()).await;
    assert!(matches!(r.sections[0].outcome, Outcome::RemoveFiles { files: 1, .. }), "{:?}", r.sections[0]);
    assert_eq!(snapshot(tmp.path()), before);
}

#[tokio::test]
async fn several_fragments_use_the_measure_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let exec = local_exec(tmp.path(), tmp.path());
    let line = "rm -rf a; rm -rf b; rm -rf c; rm -rf d; rm -rf e";
    let r = measure_local_line(line, &exec, &Limits::default()).await;
    assert_eq!(r.sections.len(), 5);
    assert!(r.sections[..4].iter().all(|s| matches!(s.outcome, Outcome::RemoveNothing { .. })));
    assert_eq!(r.sections[4].outcome, Outcome::TooManyFragments { title: "rm -rf".into() });
    assert_eq!(r.sections[4].notes, [Note::TooManyFragments]);
}

// ---- git -------------------------------------------------------------------------------------

/// A repository with: `a.txt` modified (unstaged), `b.txt` modified and staged, `c.txt` new and
/// staged, `u.txt` untracked, `dir/v.txt` untracked.
fn repo_with_changes(home: &Path) -> PathBuf {
    let r = home.join("repo");
    std::fs::create_dir_all(&r).unwrap();
    git(&r, home, &["init", "-q", "-b", "main"]);
    std::fs::write(r.join("a.txt"), "one\n").unwrap();
    std::fs::write(r.join("b.txt"), "two\n").unwrap();
    git(&r, home, &["add", "."]);
    git(&r, home, &["commit", "-q", "-m", "first"]);
    std::fs::write(r.join("a.txt"), "one changed\n").unwrap();
    std::fs::write(r.join("b.txt"), "two changed\n").unwrap();
    std::fs::write(r.join("c.txt"), "three\n").unwrap();
    git(&r, home, &["add", "b.txt", "c.txt"]);
    std::fs::write(r.join("u.txt"), "untracked\n").unwrap();
    write(&r.join("dir/v.txt"), 5);
    r
}

#[tokio::test]
async fn git_reset_checkout_and_clean_are_measured_without_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let r = repo_with_changes(tmp.path());
    let before = snapshot(tmp.path());
    let index = std::fs::read(r.join(".git/index")).unwrap();
    let exec = local_exec(&r, tmp.path());
    let l = Limits::default();

    let rep = measure_local_line("git reset --hard", &exec, &l).await;
    let s = &rep.sections[0];
    assert_eq!(s.outcome, Outcome::DiscardChanges { files: 3 });
    assert_eq!(s.items, [" M a.txt", "M  b.txt", "A  c.txt"]);
    assert!(matches!(&s.notes[..], [Note::Shortstat { text }] if text.starts_with("3 files changed")), "{:?}", s.notes);

    let rep = measure_local_line("git checkout -- .", &exec, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::DiscardChanges { files: 1 });
    assert_eq!(rep.sections[0].items, [" M a.txt"]);

    let rep = measure_local_line("git clean -fd", &exec, &l).await;
    let s = &rep.sections[0];
    assert_eq!(s.outcome, Outcome::CleanPaths { paths: 2 });
    assert_eq!(s.items, ["dir/", "u.txt"]);
    assert_eq!(s.notes, [Note::CleanUnrecoverable]);
    let rep = measure_local_line("git clean -f", &exec, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::CleanPaths { paths: 1 });

    let rep = measure_local_line("git -C ../not-a-repo reset --hard", &exec, &l).await;
    assert!(matches!(rep.sections[0].outcome, Outcome::DirectoryNotFound { .. }), "{:?}", rep.sections[0]);
    std::fs::create_dir(tmp.path().join("plain")).unwrap();
    let plain = local_exec(&tmp.path().join("plain"), tmp.path());
    let rep = measure_local_line("git reset --hard", &plain, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::NotARepository { label: "git reset --hard".into() });
    std::fs::remove_dir(tmp.path().join("plain")).unwrap();

    assert_eq!(snapshot(tmp.path()), before, "the measurement changed the repository");
    assert_eq!(std::fs::read(r.join(".git/index")).unwrap(), index);
}

#[tokio::test]
async fn force_push_lists_the_commits_it_would_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let bare = home.join("remote.git");
    git(home, home, &["init", "-q", "--bare", "-b", "main", bare.to_str().unwrap()]);
    let r = home.join("clone");
    git(home, home, &["clone", "-q", bare.to_str().unwrap(), r.to_str().unwrap()]);
    for n in ["first", "second", "third"] {
        std::fs::write(r.join("f.txt"), n).unwrap();
        git(&r, home, &["add", "f.txt"]);
        git(&r, home, &["commit", "-q", "-m", n]);
    }
    git(&r, home, &["push", "-q", "origin", "main"]);
    git(&r, home, &["reset", "-q", "--hard", "HEAD~2"]);
    let before = snapshot(home);
    let exec = local_exec(&r, home);
    let l = Limits::default();
    let rep = measure_local_line("git push --force origin main", &exec, &l).await;
    let s = &rep.sections[0];
    assert_eq!(s.outcome, Outcome::ForcePush { reference: "origin/main".into(), dropped: 2 });
    assert!(s.items[0].ends_with(" third") && s.items[1].ends_with(" second"), "{:?}", s.items);
    assert_eq!(s.notes, [Note::PushBasis { reference: "origin/main".into(), source: "main".into() }]);
    assert_eq!(rep.summary_en(), "force-push to origin/main: drops 2 commits");
    // HEAD form, the current branch.
    let rep = measure_local_line("git push -f", &exec, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::ForcePush { reference: "origin/main".into(), dropped: 2 });
    let rep = measure_local_line("git push --force elsewhere main", &exec, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::ForcePushUnknownRef { reference: "elsewhere/main".into() });
    // A revision that would reach git as an option is not measured.
    let rep = measure_local_line("git push --force origin +--output=/tmp/partnerit-gate-never:main", &exec, &l).await;
    assert!(matches!(rep.sections[0].outcome, Outcome::Failed { .. }), "{:?}", rep.sections[0]);
    assert!(!Path::new("/tmp/partnerit-gate-never").exists());
    assert_eq!(snapshot(home), before);
}

#[tokio::test]
async fn migrations_through_a_fake_lister_on_path() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let alembic = bin.join("alembic");
    std::fs::write(&alembic, "#!/bin/sh\n[ \"$*\" = \"history -r current:head\" ] || exit 2\necho 'a1 -> b2 (head), add users'\necho 'Rev: base'\necho '0f -> a1, create tables'\n").unwrap();
    std::fs::set_permissions(&alembic, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    let exec = Local(LocalExecutor::new(tmp.path()).env("HOME", tmp.path()).env("PATH", &path));
    let rep = measure_local_line("alembic upgrade head", &exec, &Limits::default()).await;
    let s = &rep.sections[0];
    assert_eq!(s.outcome, Outcome::Migrations { label: "alembic upgrade".into(), pending: 2 });
    assert_eq!(s.items, ["a1 -> b2 (head), add users", "0f -> a1, create tables"]);
    assert_eq!(s.notes, [Note::FromLister { command: "alembic history -r current:head".into() }]);
    assert_eq!(rep.summary_en(), "apply 2 pending migrations");
    // A lister that fails.
    std::fs::write(&alembic, "#!/bin/sh\nexit 1\n").unwrap();
    let rep = measure_local_line("alembic upgrade head", &exec, &Limits::default()).await;
    assert_eq!(rep.sections[0].outcome, Outcome::MigrationsListFailed { label: "alembic upgrade".into() });
    // No lister for the tool.
    let rep = measure_local_line("./tool migrate", &exec, &Limits::default()).await;
    assert_eq!(rep.sections[0].outcome, Outcome::MigrationsUnknownTool);
}

// ---- the remote line through a local bash ------------------------------------------------------

/// A stand-in session: runs the typed line with `bash -c` in its own "server" directory.
struct BashSession {
    home: PathBuf,
    cwd: PathBuf,
    lines: Arc<Mutex<Vec<String>>>,
}

impl SessionLineRunner for BashSession {
    fn run_line<'a>(&'a self, line: &'a str, timeout: Duration) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            self.lines.lock().unwrap().push(line.to_string());
            let mut cmd = tokio::process::Command::new("bash");
            cmd.arg("-c").arg(line).current_dir(&self.cwd).env("HOME", &self.home).env("TMPDIR", self.home.with_file_name("session-tmp")).stdin(Stdio::null()).kill_on_drop(true);
            let out = tokio::time::timeout(timeout, cmd.output()).await.map_err(|_| "timeout".to_string())?.map_err(|e| e.to_string())?;
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        })
    }
}

/// A session that refuses every line (lease held, session busy).
struct Refusing;

impl SessionLineRunner for Refusing {
    fn run_line<'a>(&'a self, _: &'a str, _: Duration) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async { Err("session held by another conversation\n".to_string()) })
    }
}

struct Remote<R>(RemotePosixExecutor<R>);

impl<R: SessionLineRunner> Executors for Remote<R> {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        Some(&self.0)
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        None
    }
}

fn remote_item(command: &str, force: bool) -> HoldItem {
    let Assessment::Hold { forced, risks } = assess_posix(command, Context::Interactive, force) else { panic!("{command} is not held") };
    let origin = format!("ssh run{}", if force { " --force" } else { "" });
    HoldItem::RemotePosix { session: "ai-test".into(), origin, command: command.into(), forced, risks }
}

#[tokio::test]
async fn remote_line_measures_on_the_session() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("srv-home");
    // The runner's own `mktemp` file (removed at the end) goes here, outside the measured tree.
    std::fs::create_dir(tmp.path().join("session-tmp")).unwrap();
    for i in 0..3 {
        write(&home.join(format!("app/build/f{i}")), 100);
    }
    let before = snapshot(&home);
    let typed = Arc::new(Mutex::new(Vec::new()));
    let session = BashSession { home: home.clone(), cwd: home.clone(), lines: typed.clone() };
    let ex = Remote(RemotePosixExecutor::new(session));
    let l = Limits::default();
    let rep = measure_all(&[remote_item("cd ~/app && rm -rf build", false)], &ex, &l).await;
    let s = &rep.sections[0];
    assert_eq!(s.title, "ssh run · rm -rf");
    let host = Command::new("bash").arg("-c").arg("hostname 2>/dev/null || uname -n").output().unwrap();
    let host = String::from_utf8_lossy(&host.stdout).trim().to_string();
    assert_eq!(s.server.as_deref(), Some(format!("{host}:{}", home.join("app").display()).as_str()));
    assert!(matches!(s.outcome, Outcome::RemoveFiles { files: 3, .. }), "{:?}", s);
    assert_eq!(s.items.len(), 3);
    let lines = typed.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with(": partnerit-gate impact measurement, read-only; printf %s '") && !lines[0].contains('\n'));

    let rep = measure_all(&[remote_item("cd /no/such/dir && rm -rf build", false)], &ex, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::DirectoryNotFound { label: "rm -rf".into(), dir: "/no/such/dir".into() });
    let rep = measure_all(&[remote_item("cd - && rm -rf build", false)], &ex, &l).await;
    assert_eq!(rep.sections[0].notes, [Note::CdDash]);
    // Forced without a rule: the session is only asked for its host.
    let rep = measure_all(&[remote_item("uptime", true)], &ex, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::Forced);
    assert_eq!(rep.sections[0].title, "ssh run --force");
    assert!(rep.sections[0].server.as_deref().is_some_and(|s| s.starts_with(&format!("{host}:"))));
    assert_eq!(snapshot(&home), before, "the remote rm measurements changed the tree");
    // git through the line (pager off, stdin closed).
    let r = repo_with_changes(&home);
    let rep = measure_all(&[remote_item(&format!("cd {} && git reset --hard", r.display()), false)], &ex, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::DiscardChanges { files: 3 });
    let after_git = snapshot(&home);
    let rep = measure_all(&[remote_item(&format!("git -C {} clean -fdx", r.display()), false)], &ex, &l).await;
    assert_eq!(rep.sections[0].outcome, Outcome::CleanPaths { paths: 2 });
    assert_eq!(snapshot(&home), after_git);
    assert_eq!(std::fs::read_dir(tmp.path().join("session-tmp")).unwrap().count(), 0, "the runner left its temporary file");
}

#[tokio::test]
async fn refused_line_is_reported_and_does_not_block() {
    let ex = Remote(RemotePosixExecutor::new(Refusing));
    let rep = measure_all(&[remote_item("rm -rf build", true)], &ex, &Limits::default()).await;
    let s = &rep.sections[0];
    assert_eq!(s.outcome, Outcome::Failed { title: "rm -rf".into() });
    assert_eq!(s.notes, [Note::MeasurementFailed { reason: "session: session held by another conversation".into() }]);
    assert_eq!(s.server.as_deref(), Some("ai-test"));
    assert_eq!(rep.summary_en(), "rm -rf (could not be measured)");
}

/// The canned answer of blast-radius.test.ts, "tmux run --force: pomiar przez driver".
struct Canned(&'static str);

impl SessionLineRunner for Canned {
    fn run_line<'a>(&'a self, _: &'a str, _: Duration) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move { Ok(self.0.to_string()) })
    }
}

#[tokio::test]
async fn ported_remote_measurement_case() {
    let ex = Remote(RemotePosixExecutor::new(Canned("__BRHOST__ web01:/root\n__BRCWD__ /srv\n2 2048 1 0\n/srv/old/a\n/srv/old/b\n\n__BRRC__ 0\n")));
    let rep = measure_all(&[remote_item("cd /srv && rm -rf /srv/old", true)], &ex, &Limits::default()).await;
    let s = &rep.sections[0];
    assert_eq!(s.server.as_deref(), Some("web01:/srv"));
    assert_eq!(s.title, "ssh run --force · rm -rf");
    assert_eq!(rep.summary_en(), "delete 2 files (about 2.0 KB)");
    assert_eq!(s.items, ["/srv/old/a", "/srv/old/b"]);
    let ex = Remote(RemotePosixExecutor::new(Canned("__BRHOST__ web01:/root\n__BRERR__ x\n\n__BRRC__ 124\n")));
    let rep = measure_all(&[remote_item("rm -rf old", false)], &ex, &Limits::default()).await;
    assert!(rep.sections[0].notes.contains(&Note::TimedOut { seconds: 18 }), "{:?}", rep.sections[0].notes);
}

// ---- PowerShell with a fake worker ---------------------------------------------------------------

struct FakeWorker {
    state: Result<DesktopState, Unavailable>,
    answer: Result<ExecOutput, ExecError>,
    scripts: Mutex<Vec<String>>,
}

impl PowerShellExecutor for FakeWorker {
    fn state(&self) -> BoxFuture<'_, Result<DesktopState, Unavailable>> {
        Box::pin(async move { self.state.clone() })
    }
    fn run<'a>(&'a self, script: &'a str, _: Duration) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        self.scripts.lock().unwrap().push(script.to_string());
        Box::pin(async move { self.answer.clone() })
    }
}

struct Desktop(FakeWorker);

impl Executors for Desktop {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        None
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        Some(&self.0)
    }
}

fn worker(paused: bool, running: bool, stdout: &str) -> Desktop {
    Desktop(FakeWorker {
        state: Ok(DesktopState { server: Some("dc01.example.test (ai-dc01)".into()), paused, worker: running }),
        answer: Ok(ExecOutput { stdout: stdout.into(), ..ExecOutput::default() }),
        scripts: Mutex::new(vec![]),
    })
}

fn ps_item(text: &str) -> HoldItem {
    let Assessment::Hold { forced, risks } = assess_powershell(text, true) else { panic!() };
    HoldItem::RemotePowerShell { session: "ai-dc01".into(), origin: "rdp exec --force".into(), command: text.into(), forced, risks }
}

#[tokio::test]
async fn powershell_measurement_through_the_worker() {
    // Ported from blast-radius.test.ts, "rdp exec --force: pomiar przez worker z nazwą sesji".
    let d = worker(false, true, "__BR0S__ W3SVC|World Wide Web Publishing Service|Running|Automatic|\n__BR0__ 1\n");
    let rep = measure_all(&[ps_item("Stop-Service W3SVC -Force")], &d, &Limits::default()).await;
    let s = &rep.sections[0];
    assert_eq!(s.server.as_deref(), Some("dc01.example.test (ai-dc01)"));
    assert_eq!(s.title, "rdp exec --force · Stop-Service");
    assert_eq!(rep.summary_en(), "Stop-Service: W3SVC (Running)");
    let scripts = d.0.scripts.lock().unwrap().clone();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].starts_with("# partnerit-gate: impact measurement, read-only\n"));

    // Ported from "rdp: pauza albo brak workera — bez pomiaru, z uwagą".
    let d = worker(true, true, "");
    let rep = measure_all(&[ps_item("Restart-Computer -Force")], &d, &Limits::default()).await;
    assert_eq!(rep.sections[0].notes, [Note::PsUnavailable { why: Unavailable::HumanInControl }]);
    assert!(d.0.scripts.lock().unwrap().is_empty());
    let d = worker(false, false, "");
    let rep = measure_all(&[ps_item("Restart-Computer -Force")], &d, &Limits::default()).await;
    assert_eq!(rep.sections[0].notes, [Note::PsUnavailable { why: Unavailable::WorkerNotRunning }]);
    let d = Desktop(FakeWorker { state: Err(Unavailable::NoSession), answer: Ok(ExecOutput::default()), scripts: Mutex::new(vec![]) });
    let rep = measure_all(&[ps_item("Restart-Computer -Force")], &d, &Limits::default()).await;
    assert_eq!(rep.sections[0].notes, [Note::PsUnavailable { why: Unavailable::NoSession }]);
    assert_eq!(rep.sections[0].server.as_deref(), Some("ai-dc01"));

    // The worker fails without output.
    let d = Desktop(FakeWorker {
        state: Ok(DesktopState { server: None, paused: false, worker: true }),
        answer: Ok(ExecOutput { exit_code: 5, stderr: "worker lost\nsecond\nthird".into(), ..ExecOutput::default() }),
        scripts: Mutex::new(vec![]),
    });
    let rep = measure_all(&[ps_item("Restart-Computer -Force")], &d, &Limits::default()).await;
    assert_eq!(rep.sections[0].notes, [Note::PsRunFailed { code: 5, reason: "worker lost second".into() }]);

    // Skipped parts keep their reason; measured ones are read; forced without risks.
    let d = worker(false, true, "__BR0__ 1 2 2048 0 0\n__BR0L__ C:\\a\\x\n__BR0L__ C:\\a\\y\n");
    let rep = measure_all(&[ps_item("Remove-Item .\\a -Recurse; Remove-Item (Get-X) -Recurse")], &d, &Limits::default()).await;
    assert_eq!(rep.summary_en(), "delete 2 files (about 2.0 KB); remove-item -Recurse/-Force");
    assert!(matches!(&rep.sections[1].notes[..], [Note::PsSkip { .. }]));
    let d = worker(false, true, "");
    let rep = measure_all(&[ps_item("Get-Date")], &d, &Limits::default()).await;
    assert_eq!(rep.sections[0].outcome, Outcome::Forced);
    assert_eq!(rep.sections[0].title, "rdp exec --force");
}

// ---- the guard does not block the measurement itself ----------------------------------------

/// Records the measurement commands instead of running them, answering as an empty repository.
struct Recording(Mutex<Vec<PosixCommand>>);

impl PosixExecutor for Recording {
    fn run<'a>(&'a self, cmd: &'a PosixCommand) -> BoxFuture<'a, Result<ExecOutput, ExecError>> {
        self.0.lock().unwrap().push(cmd.clone());
        Box::pin(async { Ok(ExecOutput { stdout: "main\n".into(), server: Some("h:/".into()), ..ExecOutput::default() }) })
    }
}

struct RecordingRemote(Recording);

impl Executors for RecordingRemote {
    fn local(&self) -> Option<&dyn PosixExecutor> {
        Some(&self.0)
    }
    fn remote_posix(&self, _: &str) -> Option<&dyn PosixExecutor> {
        Some(&self.0)
    }
    fn remote_powershell(&self, _: &str) -> Option<&dyn PowerShellExecutor> {
        None
    }
}

#[tokio::test]
async fn guard_passes_every_generated_measurement() {
    // Every kind of POSIX measurement, with directories, globs, `~` and quotes in the arguments.
    let commands = [
        "rm -rf build",
        "cd ~/app && rm -rf 'old dir' *.log /srv/x",
        "cd \"/srv/it's\" && rm -rf x",
        "git reset --hard",
        "git -C /srv/repo checkout -- .",
        "git restore .",
        "git clean -fdx -e keep",
        "git push --force origin main",
        "git push -f",
        "git push origin +feature:main",
        "python3 manage.py migrate",
        "alembic upgrade head",
        "bin/rails db:migrate",
        "npx prisma migrate deploy",
        "./tool migrate",
    ];
    let rec = RecordingRemote(Recording(Mutex::new(vec![])));
    let mut items: Vec<HoldItem> = Vec::new();
    for c in commands {
        let risks: Vec<PosixRisk> = assess_local(c);
        assert!(!risks.is_empty(), "{c}");
        items.push(HoldItem::RemotePosix { session: "s".into(), origin: "ssh run".into(), command: c.into(), forced: false, risks });
    }
    let limits = Limits { measure_max: 100, ..Limits::default() };
    let rep = measure_all(&items, &rec, &limits).await;
    assert_eq!(rep.sections.len(), commands.len());
    let cmds = rec.0 .0.lock().unwrap().clone();
    assert!(cmds.len() >= commands.len(), "{}", cmds.len());
    let mut kinds = std::collections::BTreeSet::new();
    for c in &cmds {
        kinds.insert(c.argv[..2.min(c.argv.len())].join(" "));
        let line = remote_line(c.dir.as_deref().unwrap_or(""), &c.argv);
        for ctx in [Context::Interactive, Context::Job] {
            assert_eq!(assess_posix(&line, ctx, false), Assessment::Pass, "the guard holds or refuses the measurement line for {:?}", c.argv);
        }
    }
    for k in ["bash -c", "git status", "git diff", "git clean", "git rev-parse", "git log", "python3 manage.py", "alembic history", "bin/rails db:migrate:status", "npx --no-install", "true"] {
        assert!(kinds.contains(k) || kinds.iter().any(|x| x.starts_with(k)), "no {k} measurement among {kinds:?}");
    }
    // The PowerShell scripts: the measureCases of tests/zgodnosc-wzorcow.mjs and the whole
    // differential corpus.
    let corpus: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/diff-corpus.json")).unwrap()).unwrap();
    let mut scripts = 0;
    for text in corpus["ps_measure"].as_array().unwrap() {
        if let Some(script) = ps_measure_script(&ps_classify(text.as_str().unwrap()), &Limits::default()).script {
            assert_eq!(assess_powershell(&script, false), Assessment::Pass, "the guard blocks the measurement script for {text}");
            scripts += 1;
        }
    }
    assert!(scripts >= 40, "{scripts}");
}

// ---- the plan's criterion (1.7, library level) ----------------------------------------------

#[tokio::test]
async fn rm_rf_build_is_held_shows_the_count_and_cancel_keeps_the_directory() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..7 {
        write(&tmp.path().join(format!("build/obj/f{i}.o")), 512);
    }
    let before = snapshot(tmp.path());
    let command = "rm -rf build";
    let risks = assess_local(command);
    assert_eq!(risks.len(), 1, "the gate holds rm -rf build");
    let exec = local_exec(tmp.path(), tmp.path());
    let report = measure_all(&[HoldItem::Local { command: command.into(), risks }], &exec, &Limits::default()).await;
    assert!(matches!(report.sections[0].outcome, Outcome::RemoveFiles { files: 7, .. }));
    assert!(report.summary_en().starts_with("delete 7 files"));

    let clock = ManualClock::new(0);
    let events = Arc::new(Mutex::new(Vec::new()));
    struct Obs(Arc<Mutex<Vec<String>>>);
    impl partnerit_gate::Observer for Obs {
        fn event(&self, e: &partnerit_gate::GateEvent) {
            self.0.lock().unwrap().push(format!("{:?}: {}", e.kind, e.summary));
        }
    }
    let gate = Gate::new(clock, Arc::new(Obs(events.clone())));
    let id = gate.hold(HoldRequest { command: command.into(), conversation: "conv-test".into(), session: None, forced: false, report }, command);
    let held = agent_text::held(&id, &gate.status(&id).unwrap().summary);
    assert!(held.contains("delete 7 files"), "{held}");
    assert_eq!(gate.wait(&id, Duration::ZERO).await.unwrap().state, State::Pending);
    gate.decide(&id, Decision::Cancel).unwrap();
    let s = gate.wait(&id, Duration::from_secs(1)).await.unwrap();
    assert_eq!(s.state, State::Cancelled);
    assert!(agent_text::for_status(&s).contains("did NOT run it: the user pressed Cancel"));
    assert!(gate.redeem(&id, command, "conv-test", None).is_err());
    assert_eq!(snapshot(tmp.path()), before, "Cancel must leave the directory in place");
    assert_eq!(events.lock().unwrap().len(), 2);
}
