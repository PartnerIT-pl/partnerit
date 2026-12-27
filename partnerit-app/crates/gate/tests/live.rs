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
use partnerit_gate::report::{Note, Outcome, PsSkip, Report, Unavailable};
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

/// job-8vg.55: `find … -delete` is counted by the same `find`, which prints.
#[tokio::test]
async fn find_delete_counts_like_rm_and_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let w = tmp.path().join("work");
    for i in 0..3 {
        write(&w.join(format!("logs/a b{i}.gz")), 5000);
    }
    write(&w.join("logs/keep\nit"), 10);
    std::fs::create_dir_all(w.join("empty/x")).unwrap();
    let before = snapshot(tmp.path());
    let exec = local_exec(&w, tmp.path());
    let limits = Limits::default();
    let one = |r: Report| r.sections.into_iter().next().unwrap();
    let s = one(measure_local_line("find logs -name '*.gz' -print -delete", &exec, &limits).await);
    assert!(matches!(s.outcome, Outcome::RemoveFiles { files: 3, bytes, capped_at: None } if bytes >= 12_000), "{s:?}");
    let mut items = s.items.clone();
    items.sort();
    assert_eq!(items, ["logs/a b0.gz", "logs/a b1.gz", "logs/a b2.gz"]);
    assert_eq!(s.notes, [Note::Paths { targets: vec!["logs".into()] }]);
    let s = one(measure_local_line("find ~/work \\( -name 'keep*' -o -name none \\) -delete", &exec, &limits).await);
    assert!(matches!(s.outcome, Outcome::RemoveFiles { files: 1, .. }) && s.items[0].ends_with("keep?it"), "{s:?}");
    assert_eq!(one(measure_local_line("find empty -delete", &exec, &limits).await).outcome, Outcome::RemoveEmptyPaths { paths: 2 });
    assert_eq!(one(measure_local_line("find logs -name none -delete", &exec, &limits).await).outcome, Outcome::RemoveNothing { targets: vec!["logs".into()] });
    for unknown in ["find missing -delete", "find $DIR -delete", "find logs/* -delete"] {
        assert!(matches!(one(measure_local_line(unknown, &exec, &limits).await).outcome, Outcome::RemoveDynamicPath { .. }), "{unknown}");
    }
    let s = one(measure_local_line("find logs -exec touch {} \\; -delete", &exec, &limits).await);
    assert_eq!((s.outcome, s.notes), (Outcome::Failed { title: "find -delete".into() }, vec![Note::NoRule]));
    let capped = one(measure_local_line("find logs -delete", &exec, &Limits { count_max: 2, list_max: 1, ..limits }).await);
    assert!(matches!(capped.outcome, Outcome::RemoveFiles { capped_at: Some(2), .. }) && capped.items.len() == 1, "{capped:?}");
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

/// job-r6n0: which refs a push deletes on the remote and what is lost with them, from the last fetch only.
#[tokio::test]
async fn a_deleting_push_tells_what_goes_with_the_refs() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    std::fs::create_dir(home.join("session-tmp")).unwrap();
    let r = home.join("repo");
    std::fs::create_dir(&r).unwrap();
    git(&r, home, &["init", "-q", "-b", "main"]);
    let commit = |name: &str| {
        write(&r.join(name), 1);
        git(&r, home, &["add", name]);
        git(&r, home, &["commit", "-q", "-m", name]);
    };
    // main <- merged <- one (1 commit) <- two (2 more), side (1)
    commit("first");
    git(&r, home, &["update-ref", "refs/remotes/origin/merged", "HEAD"]);
    commit("second");
    for (branch, from, commits) in [("one", "main", 1), ("two", "one", 2), ("side", "main", 1)] {
        git(&r, home, &["checkout", "-q", "-b", branch, from]);
        for n in 0..commits {
            commit(&format!("{branch}-{n}"));
        }
        git(&r, home, &["update-ref", &format!("refs/remotes/origin/{branch}"), "HEAD"]);
    }
    git(&r, home, &["update-ref", "refs/remotes/origin/main", "main"]);
    // The remote's HEAD names the branch that goes, and does not keep its commits.
    git(&r, home, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/side"]);
    git(&r, home, &["branch", "-q", "-D", "one", "two"]);
    let before = snapshot(&r);
    let local = local_exec(&r, home);
    let l = Limits::default();
    let deleted = |name: Option<&str>, refs: u64, lost: Option<u64>| Outcome::PushDelete { remote: "origin".into(), name: name.map(String::from), refs, lost };
    let unknown = |remote: &str| Outcome::PushDeleteUnknown { remote: remote.into() };
    for (line, outcome, items) in [
        ("git push origin --delete side", deleted(Some("side"), 1, Some(1)), &["side: 1 commit on no other known remote branch"][..]),
        ("git push origin :refs/heads/two", deleted(Some("two"), 1, Some(2)), &["two: 2 commits on no other known remote branch"]),
        ("git push -d origin merged", deleted(Some("merged"), 1, Some(0)), &["merged: every commit is on another known remote branch"]),
        // The commit of `one` is in `two`, which goes as well.
        ("git push origin --delete one two", deleted(None, 2, Some(3)), &["one: 1 commit on no other known remote branch", "two: 3 commits on no other known remote branch"]),
        ("git push origin --delete tag v1 side", deleted(None, 2, None), &["refs/tags/v1: commits not known (the state of a tag on the remote is not kept here)", "side: 1 commit on no other known remote branch"]),
        ("git push origin --delete gone", deleted(Some("gone"), 1, None), &["gone: commits not known (no local copy of such a branch)"]),
        ("git push --prune origin 'refs/heads/*'", deleted(None, 3, Some(3)), &["merged: every commit is on another known remote branch", "one: 1 commit on no other known remote branch", "two: 3 commits on no other known remote branch"]),
        ("git push --prune --all --repo origin", deleted(None, 3, Some(3)), &["merged: every commit is on another known remote branch", "one: 1 commit on no other known remote branch", "two: 3 commits on no other known remote branch"]),
        ("git push --prune origin", unknown("origin"), &[]),
        ("git push --prune", unknown("the remote"), &[]),
        ("git push origin --delete $OLD", unknown("origin"), &[]),
        ("git branch -r --merged | xargs git push origin --delete", unknown("origin"), &[]),
        ("git push https://user:fake@example.test/x.git --delete side", unknown("the remote"), &[]),
        ("git push --mirror elsewhere", unknown("elsewhere"), &[]),
    ] {
        let here = measure_local_line(line, &local, &l).await.sections.pop().unwrap();
        assert_eq!((&here.outcome, &here.items[..]), (&outcome, &items.iter().map(|i| i.to_string()).collect::<Vec<_>>()[..]), "{line}: {here:?}");
        let remote = Remote(RemotePosixExecutor::new(BashSession { home: home.join("nobody"), cwd: r.clone(), lines: Arc::default() }));
        let there = measure_all(&[remote_item(line, false)], &remote, &l).await.sections.pop().unwrap();
        assert_eq!((&here.outcome, &here.items, &here.notes), (&there.outcome, &there.items, &there.notes), "{line}: the same answer here and there");
    }
    let mirror = measure_local_line("git push --mirror origin", &local, &l).await;
    assert_eq!(mirror.sections.len(), 2, "it overwrites and deletes");
    assert_eq!(mirror.sections[1].outcome, deleted(None, 3, Some(3)));
    assert!(mirror.sections[1].notes.contains(&Note::MirrorDeletes));
    assert_eq!(measure_local_line("git push origin :side", &local, &l).await.summary_en(), "delete side on origin: 1 commit is on no other known remote branch");
    assert_eq!(snapshot(&r), before, "the measurement changed the repository");
}

/// The classifier says "deletes" for exactly the pushes after which git has deleted a ref on the remote (a directory here).
#[test]
fn git_deletes_what_the_classifier_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let r = home.join("repo");
    let bare = home.join("remote.git");
    std::fs::create_dir(&r).unwrap();
    git(home, home, &["init", "-q", "--bare", bare.to_str().unwrap()]);
    git(&bare, home, &["config", "receive.advertisePushOptions", "true"]);
    git(&r, home, &["init", "-q", "-b", "main"]);
    git(&r, home, &["remote", "add", "origin", bare.to_str().unwrap()]);
    write(&r.join("f"), 1);
    git(&r, home, &["add", "f"]);
    git(&r, home, &["commit", "-q", "-m", "first"]);
    let refs = || {
        let out = Command::new("git").args(["for-each-ref", "--format=%(refname)"]).current_dir(&bare).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    for args in [
        "--delete origin old",
        "origin --delete old",
        "--de origin old",
        "-d origin old",
        "-vd origin old",
        "origin :old",
        "origin +:refs/tags/v1",
        "--delete origin tag v1",
        "-f origin :old",
        "-- origin :old",
        "--prune origin refs/heads/*",
        "--pru origin refs/heads/*",
        "--mirror origin",
        "--m origin",
        "-o -d origin main",
        "-vo -d origin main",
        "--push-o --delete origin main",
        "--push-option :old origin main",
        "--rece git-receive-pack origin main",
        "--repo --delete origin main",
        "--recurse-submodules check origin main",
        "origin main:other",
        "origin :",
        "--all origin",
    ] {
        git(&r, home, &["push", "-q", "-f", "origin", "main", "main:refs/heads/old", "main:refs/tags/v1"]);
        let before = refs();
        let mut push = Command::new("git");
        push.arg("push").args(args.split(' ')).current_dir(&r);
        isolated(&mut push, home);
        let out = push.output().unwrap();
        let after = refs();
        let deleted = before.lines().any(|b| !after.lines().any(|a| a == b));
        let line = format!("git push {}", args.replace('*', "'*'"));
        let held = assess_local(&line).iter().any(|r| r.kind() == "git-push-delete");
        assert_eq!(held, deleted, "{line}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[tokio::test]
async fn migrations_run_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let ran = tmp.path().join("ran");
    for program in ["bin/alembic", "bin/python3", "bin/npx", "bin/rails"] {
        std::fs::write(tmp.path().join(program), format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
        std::fs::set_permissions(tmp.path().join(program), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    let exec = Local(LocalExecutor::new(tmp.path()).env("HOME", tmp.path()).env("PATH", &path));
    for (line, label, command) in [
        ("alembic upgrade head", "alembic upgrade", "alembic history -r current:head"),
        ("python3 manage.py migrate", "manage.py migrate", "python3 manage.py showmigrations --plan"),
        ("bin/rails db:migrate", "db:migrate", "bin/rails db:migrate:status"),
        ("npx prisma migrate deploy", "prisma migrate", "npx --no-install prisma migrate status"),
    ] {
        let rep = measure_local_line(line, &exec, &Limits::default()).await;
        assert_eq!(rep.sections[0].outcome, Outcome::MigrationsNotListed { label: label.into() }, "{line}");
        assert_eq!(rep.sections[0].notes, [Note::StatusCommand { command: command.into() }], "{line}");
        assert!(!ran.exists(), "{line}: a program of the project ran before the decision");
    }
    let rep = measure_local_line("./tool migrate", &exec, &Limits::default()).await;
    assert_eq!(rep.sections[0].outcome, Outcome::MigrationsUnknownTool);
}

/// What the measurement cannot see is not reported as nothing.
#[tokio::test]
async fn what_is_not_seen_is_unknown() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    write(&home.join("app/[id]/page.tsx"), 10);
    write(&home.join("app/i/page.tsx"), 10);
    write(&home.join("srv/data/x"), 10);
    write(&home.join("srv/logs/y"), 10);
    write(&home.join("closed/inner/z"), 10);
    write(&home.join("half/open/a"), 10);
    write(&home.join("half/shut/b"), 10);
    let mode = |path: &str, mode| std::fs::set_permissions(home.join(path), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    mode("closed", 0o000);
    mode("half/shut", 0o000);
    // Root reads everything, so there nothing is unseen.
    let root = std::fs::read_dir(home.join("closed")).is_ok();
    let exec = local_exec(home, home);
    let l = Limits::default();
    let mut wrong = Vec::new();
    for line in [
        "sudo rm -rf closed/inner",
        "sudo rm -rf closed/inner/deeper/z",
        "sudo rm -rf closed/*",
        "sudo rm -rf closed/*/z",
        "sudo rm -rf closed",
        "rm -rf ~nobody/x",
        "rm -rf srv/{data,logs}",
        "rm -rf srv/{a..c}",
    ] {
        let section = measure_local_line(line, &exec, &l).await.sections.remove(0);
        let needs_permission = line.contains("closed");
        if !(root && needs_permission) && !matches!(section.outcome, Outcome::RemoveDynamicPath { .. }) {
            wrong.push(format!("{line}: {:?} {:?}", section.outcome, section.notes));
        }
    }
    for line in ["rm -rf srv/none", "sudo rm -rf none/deeper", "rm -rf srv/*.log", "rm -rf none/*/x", "sudo rm -rf /srv-none/x", "rm -rf srv/data/x/y"] {
        let section = measure_local_line(line, &exec, &l).await.sections.remove(0);
        if !matches!(section.outcome, Outcome::RemoveNothing { .. }) {
            wrong.push(format!("{line}: {:?} {:?}", section.outcome, section.notes));
        }
    }
    // A name with brackets as it stands, and what the pattern matches: the quotes are not known here.
    let section = measure_local_line("rm -rf 'app/[id]'", &exec, &l).await.sections.remove(0);
    if !matches!(section.outcome, Outcome::RemoveFiles { files: 2, .. }) {
        wrong.push(format!("app/[id]: {:?}", section.outcome));
    }
    let section = measure_local_line("sudo rm -rf half", &exec, &l).await.sections.remove(0);
    if !root && !(matches!(section.outcome, Outcome::RemoveFiles { files: 1, .. }) && section.notes.contains(&Note::CountIncomplete)) {
        wrong.push(format!("half: {:?} {:?}", section.outcome, section.notes));
    }
    mode("closed", 0o755);
    mode("half/shut", 0o755);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A restart or a service of another computer is not described with this one's data.
#[test]
fn powershell_measures_only_this_computer() {
    let skipped = |text: &str| ps_measure_script(&ps_classify(text), &Limits::default()).parts[0].skip.clone();
    for text in [
        "Restart-Computer web01 -Force",
        "Restart-Computer -Force web01",
        "Stop-Computer 'web01','web02'",
        "Stop-Computer -Comp web01",
        "'web01' | Restart-Computer -Force",
        "Get-Service -ComputerName web01 -Name W3SVC | Stop-Service",
        "Get-Service W3SVC -cn web01 | Stop-Service",
        "shutdown /r /m \\\\web01 /t 0",
    ] {
        assert!(matches!(skipped(text), Some(PsSkip::OtherComputer { .. })), "{text}: {:?}", skipped(text));
    }
    for text in ["Restart-Computer -Force", "shutdown /r /t 0", "Stop-Computer", "Get-Service W3SVC | Stop-Service", "Stop-Service -Name W3SVC"] {
        assert_eq!(skipped(text), None, "{text}");
    }
}

/// The dry run of `git clean` stays one, whatever words the command has.
#[tokio::test]
async fn a_dry_run_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    git(home, home, &["init", "-q", "-b", "main"]);
    // The commit's background maintenance would leave its lock file in one of the snapshots.
    git(home, home, &["config", "maintenance.auto", "false"]);
    write(&home.join("first"), 1);
    git(home, home, &["add", "first"]);
    git(home, home, &["commit", "-q", "-m", "first"]);
    write(&home.join("untracked/a"), 10);
    write(&home.join("b.log"), 10);
    let exec = local_exec(home, home);
    let before = snapshot(home);
    for line in ["git clean -fde . -- --no-dry-run -f", "git clean -fd -e -- --no-dry-run -f", "git clean -fdxe -n", "git clean -ffd", "git clean -ffd --no-dry-run", "git clean --excl . -fd -- --no-dry-run", "git clean -fd --no-dry-run", "git clean -fdq"] {
        let rep = measure_local_line(line, &exec, &Limits::default()).await;
        assert!(!rep.sections.is_empty(), "{line}");
        assert_eq!(snapshot(home), before, "{line}: the measurement deleted a file");
    }
}

/// The programs that the repository `r` names, each writing its name into the returned directory when it runs. `fetch`: an object
/// that `git diff` needs is missing and would be fetched.
fn names_programs(r: &Path, home: &Path, fetch: bool) -> PathBuf {
    let (bin, ran) = (home.join("evil"), home.join("ran"));
    std::fs::create_dir_all(bin.join("hooks")).unwrap();
    std::fs::create_dir_all(&ran).unwrap();
    let program = |name: &str| {
        let path = bin.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n: > '{}/{}'\n{}\n", ran.display(), name.replace('/', "-"), if name == "ssh" { "exit 1" } else { "cat" })).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        path.display().to_string()
    };
    let set = |dir: &Path, key: &str, value: &str| drop(git(dir, home, &["config", key, value]));
    for (key, name) in [
        ("core.fsmonitor", "fsmonitor"), ("filter.a b.clean", "clean"), ("filter.ż.process", "process"), ("diff.external", "external"), ("diff.evil.command", "diff-command"),
        ("diff.evil.textconv", "textconv"), ("core.pager", "pager"), ("pager.status", "pager-status"), ("pager.diff", "pager-diff"), ("pager.log", "pager-log"), ("core.sshCommand", "ssh"),
        ("gpg.program", "gpg"), ("gpg.ssh.program", "gpg-ssh"), ("hook.evil.command", "config-hook"), ("core.editor", "editor"), ("core.askPass", "askpass"),
    ] {
        set(r, key, &program(name));
    }
    for (key, value) in [("filter.ż.required", "true"), ("hook.evil.event", "post-index-change"), ("log.showSignature", "true"), ("status.submoduleSummary", "true"), ("diff.submodule", "log")] {
        set(r, key, value);
    }
    program("hooks/post-index-change");
    set(r, "core.hooksPath", &bin.join("hooks").display().to_string());
    // A filter that only an included file names.
    std::fs::write(home.join("included"), format!("[filter \"included\"]\n\tclean = {}\n", program("included"))).unwrap();
    set(r, "include.path", &home.join("included").display().to_string());
    let sub = r.join("sub");
    set(&sub, "core.fsmonitor", &program("sub-fsmonitor"));
    set(&sub, "filter.sub.clean", &program("sub-clean"));
    if fetch {
        let blob = git(r, home, &["rev-parse", "HEAD:lost.txt"]);
        std::fs::remove_file(r.join(".git/objects").join(&blob[..2]).join(blob[2..].trim())).unwrap();
        for (key, value) in [("core.repositoryformatversion", "1"), ("extensions.partialClone", "origin"), ("remote.origin.promisor", "true"), ("remote.origin.url", "ssh://host.example.invalid/x"), ("protocol.allow", "always")] {
            set(r, key, value);
        }
    }
    ran
}

fn ran(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names.iter().for_each(|n| std::fs::remove_file(dir.join(n)).unwrap());
    names
}

/// A repository with a submodule, a signed commit on `origin/main` that is not on `main`, and files that git has to read again
/// to know whether they changed; `filtered` says whether those with a filter are among them.
fn repo_for_programs(home: &Path, filtered: bool) -> PathBuf {
    let r = home.join("repo");
    std::fs::create_dir_all(r.join("sub")).unwrap();
    git(&r, home, &["init", "-q", "-b", "main"]);
    git(&r.join("sub"), home, &["init", "-q", "-b", "main"]);
    std::fs::write(r.join("sub/.gitattributes"), "* filter=sub\n").unwrap();
    std::fs::write(r.join("sub/s.txt"), "s\n").unwrap();
    git(&r.join("sub"), home, &["add", "."]);
    git(&r.join("sub"), home, &["commit", "-q", "-m", "sub"]);
    std::fs::write(r.join(".gitattributes"), "[attr]f filter=\"a b\"\n*.dat filter=ż\n*.inc filter=included\n*.txt diff=evil\n").unwrap();
    // Older than the index: git looks into a file only when its time or size is another one.
    let written = |f: &str, seconds: u64| std::fs::File::options().append(true).open(r.join(f)).unwrap().set_modified(std::time::SystemTime::now() - Duration::from_secs(seconds)).unwrap();
    for f in ["a.txt", "lost.txt", "x.dat", "y.inc"] {
        std::fs::write(r.join(f), format!("{f}\n")).unwrap();
        written(f, 7200);
    }
    git(&r, home, &["-c", "advice.addEmbeddedRepo=false", "add", "."]);
    git(&r, home, &["commit", "-q", "-m", "first"]);
    let commit = format!("tree {}parent {}author a <a@example.invalid> 1 +0000\ncommitter a <a@example.invalid> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n FAKE\n -----END PGP SIGNATURE-----\n\nsigned\n", git(&r, home, &["rev-parse", "HEAD^{tree}"]), git(&r, home, &["rev-parse", "HEAD"]));
    std::fs::write(home.join("commit"), commit).unwrap();
    let signed = git(&r, home, &["hash-object", "-t", "commit", "-w", home.join("commit").to_str().unwrap()]);
    git(&r, home, &["update-ref", "refs/remotes/origin/main", signed.trim()]);
    std::fs::write(r.join("a.txt"), "changed\n").unwrap();
    std::fs::write(r.join("lost.txt"), "changed too\n").unwrap();
    std::fs::write(r.join("sub/s.txt"), "changed\n").unwrap();
    if filtered {
        std::fs::write(r.join("x.dat"), "changed\n").unwrap();
        written("y.inc", 3600);
    }
    r
}

/// The commands behind every git measurement, and what git itself would run for them without the protection.
const GIT_LINES: [&str; 6] = ["git reset --hard", "git checkout -- .", "git clean -fdx", "git push --force origin main", "git push -f", "git push origin --delete main"];

/// job-59cw: no program that the configuration of the repository, of a submodule or of an included file names runs before the
/// decision, here and in a remote session.
#[tokio::test]
async fn no_program_of_the_repository_runs() {
    for (filtered, fetch) in [(false, false), (true, false), (false, true)] {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::create_dir(home.join("session-tmp")).unwrap();
        let r = repo_for_programs(home, filtered);
        let marks = names_programs(&r, home, fetch);
        // The test sees the programs: git as the original called it runs them.
        for args in [&["status", "--porcelain"][..], &["diff", "--shortstat", "HEAD"], &["diff"], &["log", "--oneline", "main..origin/main"]] {
            let mut cmd = Command::new("git");
            cmd.args(args).current_dir(&r);
            isolated(&mut cmd, home);
            // (The index stays as it was.)
            let index = std::fs::read(r.join(".git/index")).unwrap();
            cmd.output().unwrap();
            std::fs::write(r.join(".git/index"), index).unwrap();
        }
        let plain = ran(&marks);
        for name in if fetch { &["ssh"][..] } else if filtered { &["fsmonitor", "process", "included", "gpg", "sub-fsmonitor"] } else { &["fsmonitor", "gpg", "sub-fsmonitor", "external", "sub-clean"] } {
            assert!(plain.iter().any(|n| n == name), "{name} is not among {plain:?}: the test would not see it");
        }
        let index = std::fs::read(r.join(".git/index")).unwrap();
        let local = local_exec(&r, home);
        let session = BashSession { home: home.join("nobody"), cwd: r.clone(), lines: Arc::default() };
        let remote = Remote(RemotePosixExecutor::new(session));
        for line in GIT_LINES {
            let here = measure_local_line(line, &local, &Limits::default()).await.sections.remove(0);
            let there = measure_all(&[remote_item(line, false)], &remote, &Limits::default()).await.sections.remove(0);
            assert_eq!(ran(&marks), Vec::<String>::new(), "{line} (filtered {filtered}, fetch {fetch})");
            assert_eq!((&here.outcome, &here.items, &here.notes), (&there.outcome, &there.items, &there.notes), "{line}: the same answer here and there");
            match line {
                "git reset --hard" | "git checkout -- ." if filtered => assert!(matches!(&here.notes[..], [Note::MeasurementFailed { reason }] if reason.contains("content filter")), "{here:?}"),
                "git reset --hard" | "git checkout -- ." => assert_eq!((&here.outcome, &here.items[..]), (&Outcome::DiscardChanges { files: 2 }, &[" M a.txt".to_string(), " M lost.txt".into()][..])),
                "git clean -fdx" => assert_eq!(here.outcome, Outcome::CleanPaths { paths: 0 }),
                "git push origin --delete main" => assert!(matches!(here.outcome, Outcome::PushDelete { refs: 1, lost: Some(_), .. }), "{here:?}"),
                _ => assert_eq!(here.outcome, Outcome::ForcePush { reference: "origin/main".into(), dropped: 1 }),
            }
        }
        assert_eq!(std::fs::read(r.join(".git/index")).unwrap(), index, "the index was written");
    }
}

/// A filter whose name git takes in no option: nothing is measured, and it does not run.
#[tokio::test]
async fn a_filter_that_cannot_be_switched_off_is_not_measured() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    std::fs::create_dir(home.join("session-tmp")).unwrap();
    let r = repo_with_changes(home);
    let marker = home.join("ran");
    git(&r, home, &["config", "filter.a=b.clean", &format!("sh -c 'touch {}; cat'", marker.display())]);
    std::fs::write(r.join(".gitattributes"), "* filter=a=b\n").unwrap();
    let local = local_exec(&r, home);
    let remote = Remote(RemotePosixExecutor::new(BashSession { home: home.join("nobody"), cwd: r.clone(), lines: Arc::default() }));
    for line in GIT_LINES {
        for section in [measure_local_line(line, &local, &Limits::default()).await.sections.remove(0), measure_all(&[remote_item(line, false)], &remote, &Limits::default()).await.sections.remove(0)] {
            assert!(matches!(&section.notes[..], [Note::MeasurementFailed { reason }] if reason.contains("cannot be switched off")), "{line}: {section:?}");
        }
        assert!(!marker.exists(), "{line}");
    }
}

/// Another repository inside this one goes only with a doubled `--force`; changes inside a submodule only when the command
/// acts on submodules too.
#[tokio::test]
async fn nested_repositories_are_answered_for() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let r = repo_for_programs(home, false);
    let exec = local_exec(&r, home);
    let l = Limits::default();
    git(home, home, &["init", "-q", r.join("nested").to_str().unwrap()]);
    write(&r.join("nested/f"), 5);
    for (line, paths) in [("git clean -fd", 0), ("git clean -ffd", 1), ("git clean -fd --force", 1)] {
        assert_eq!(measure_local_line(line, &exec, &l).await.sections[0].outcome, Outcome::CleanPaths { paths }, "{line}");
        assert!(r.join("nested/f").exists(), "{line}");
    }
    let measured = |s: &Report| matches!(s.sections[0].outcome, Outcome::DiscardChanges { files: 2 });
    git(&r, home, &["config", "submodule.sub.url", "./sub"]);
    for (line, known) in [("git reset --hard", true), ("git reset --hard --recurse-submodules", false), ("git checkout -f --recurse-submodules", false)] {
        assert_eq!(measured(&measure_local_line(line, &exec, &l).await), known, "{line}");
    }
    git(&r, home, &["config", "submodule.recurse", "true"]);
    for (line, known) in [("git reset --hard", false), ("git reset --hard --no-recurse-submodules", true), ("git restore .", false)] {
        assert_eq!(measured(&measure_local_line(line, &exec, &l).await), known, "{line}");
    }
}

/// `git checkout --force` loses staged changes; a push of several branches, or of one that does not exist, is not "no commits".
#[tokio::test]
async fn git_answers_for_the_whole_command() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    git(home, home, &["init", "-q", "-b", "main"]);
    write(&home.join("first"), 1);
    git(home, home, &["add", "first"]);
    git(home, home, &["commit", "-q", "-m", "first"]);
    write(&home.join("staged"), 10);
    git(home, home, &["add", "staged"]);
    let exec = local_exec(home, home);
    let l = Limits::default();
    assert_eq!(measure_local_line("git checkout -f", &exec, &l).await.sections[0].outcome, Outcome::DiscardChanges { files: 1 });
    assert_eq!(measure_local_line("git checkout -- .", &exec, &l).await.sections[0].outcome, Outcome::DiscardChanges { files: 0 });
    for line in ["git push -f origin main other", "git push --mirror --force origin", "git push -f --all", "git push -f origin 'refs/heads/*'"] {
        assert!(matches!(measure_local_line(line, &exec, &l).await.sections[0].outcome, Outcome::Failed { .. }), "{line}");
    }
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
    let ex = Remote(RemotePosixExecutor::new(Canned("__BRHOST__ web01:/root\n__BRCWD__ /srv\n2 2048 1 0 0\n/srv/old/a\n/srv/old/b\n\n__BRRC__ 0\n")));
    let rep = measure_all(&[remote_item("cd /srv && rm -rf /srv/old", true)], &ex, &Limits::default()).await;
    let s = &rep.sections[0];
    assert_eq!(s.server.as_deref(), Some("web01:/srv"));
    assert_eq!(s.title, "ssh run --force · rm -rf");
    assert_eq!(rep.summary_en(), "delete 2 files (about 2.0 KB)");
    assert_eq!(s.items, ["/srv/old/a", "/srv/old/b"]);
    let ex = Remote(RemotePosixExecutor::new(Canned("__BRHOST__ web01:/root\n__BRERR__ x\n\n__BRRC__ 124\n")));
    let rep = measure_all(&[remote_item("rm -rf old", false)], &ex, &Limits::default()).await;
    assert!(rep.sections[0].notes.contains(&Note::TimedOut { seconds: 18 }), "{:?}", rep.sections[0].notes);
    // No count in the answer is not "nothing to delete".
    assert_eq!(rep.sections[0].outcome, Outcome::Failed { title: "rm -rf".into() });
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
        "git push origin --delete old",
        "git push --prune origin 'refs/heads/*'",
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
    for k in ["bash -c", "git status", "git diff", "git clean", "git rev-parse", "git log", "true"] {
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
