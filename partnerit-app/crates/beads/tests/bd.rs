//! Tests with the real bundled `bd` 1.3.4. Every test works in a temporary directory outside the repository; at
//! the end of each test the project's own `.beads` is compared with its state before the first test.
//!
//! When the executable has not been fetched (`partnerit-app/sidecars/fetch.sh`) the tests fail with a
//! message that says so; set `PARTNERIT_BEADS_SKIP_WITHOUT_BD=1` to skip them instead (they then print `SKIPPED`).

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, MutexGuard, OnceLock},
    time::{Duration, SystemTime},
};

// Windows: `guard` is used only by the Unix-only test below (job-8vg.26).
#[cfg_attr(not(unix), allow(unused_imports))]
use partnerit_beads::{
    guard, Beads, Config, Database, Error, Filter, IssueUpdate, JournalBreak, JournalEvent, JournalPrune, JournalRead,
    MovePlan, MoveStep, MoveSteps, NewIssue, Position, Target, VerifiedBd,
};

const SYSTEM_A: &str = "0a1b2c3d-0000-4000-8000-000000000001";
const SYSTEM_B: &str = "0a1b2c3d-0000-4000-8000-000000000002";

/// One `bd` at a time: each run of the embedded database needs a few hundred MiB, and other builds share the machine.
static GATE: Mutex<()> = Mutex::new(());
/// Empty databases made once per prefix and copied for the tests that need a database and nothing about its
/// creation (`bd init` takes about four seconds; a copy takes milliseconds). The tests that check the creation, the
/// concurrent first write, the replacement of a database or a target other than a system make their own.
static TEMPLATES: Mutex<BTreeMap<String, PathBuf>> = Mutex::new(BTreeMap::new());
/// The directories of the templates, removed when the test process ends (`remove_templates`).
static TEMPLATE_ROOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

// The C library's: it runs when the harness returns and when it exits after a failed test. A `static` is never dropped.
unsafe extern "C" {
    fn atexit(callback: extern "C" fn()) -> std::ffi::c_int;
}

extern "C" fn remove_templates() {
    for root in TEMPLATE_ROOTS.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        let _ = fs::remove_dir_all(root);
    }
}
type Snapshot = BTreeMap<String, (bool, u64, Option<SystemTime>)>;
static BASELINE: OnceLock<Snapshot> = OnceLock::new();

fn project_beads() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.beads")
}

/// Names of everything below the project's `.beads`, with size and modification time of everything that is not
/// volatile; nothing is read or opened. The owner's own `bd` (and the orchestrator that keeps the issues) writes the
/// Dolt storage files and the `last-touched` marker at any time, even while these tests run, so for those only the
/// names are compared. A schema migration by the bundled bd would still show: it rewrites `metadata.json`,
/// `config.yaml`, `.local_version` or adds files, and all of these are compared in full.
fn snapshot(dir: &Path, out: &mut Snapshot) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(e.path()) else { continue };
        let path = e.path().display().to_string();
        let volatile = path.contains("/noms/") && !path.ends_with("/LOCK")
            || path.ends_with("/last-touched")
            || path.ends_with("/embeddeddolt.gate.lock")
            || path.contains("/temptf");
        let stat = if meta.is_dir() || volatile { (meta.is_dir(), 0, None) } else { (false, meta.len(), meta.modified().ok()) };
        out.insert(path, stat);
        if meta.is_dir() {
            snapshot(&e.path(), out);
        }
    }
}

fn project_state() -> Snapshot {
    let mut s = Snapshot::new();
    snapshot(&project_beads(), &mut s);
    s
}

struct Fixture {
    _gate: MutexGuard<'static, ()>,
    root: tempfile::TempDir,
    beads: Beads,
}

impl Fixture {
    /// `None` when the executable is not fetched and the caller asked to skip.
    fn new() -> Option<Self> {
        Self::with_timeout(None)
    }

    fn with_timeout(timeout: Option<Duration>) -> Option<Self> {
        let gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
        let bd = match VerifiedBd::locate(None) {
            Ok(bd) => bd,
            Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => {
                eprintln!("SKIPPED: the bundled bd is not available ({e}); run partnerit-app/sidecars/fetch.sh");
                return None;
            }
            Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh (or set PARTNERIT_BEADS_SKIP_WITHOUT_BD=1 to skip)"),
        };
        BASELINE.get_or_init(project_state);
        let root = tempfile::tempdir().unwrap();
        assert!(!root.path().starts_with(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")), "the root must be outside the repository");
        let mut config = Config::new(root.path().join("data"), "tester");
        if let Some(t) = timeout {
            config.timeout = t;
        }
        let beads = Beads::new(config, bd).unwrap();
        Some(Self { _gate: gate, root, beads })
    }

    fn db(&self, uuid: &str, prefix: &str) -> Database {
        self.beads.database(Target::system(uuid).unwrap(), prefix).unwrap()
    }

    /// The database of a system, as the first write would have made it, copied from a template (see `TEMPLATES`).
    fn db_from_template(&self, uuid: &str, prefix: &str) -> Database {
        let template = template_dir(prefix);
        let db = self.db(uuid, prefix);
        copy_dir(&template, db.dir());
        assert!(db.exists());
        db
    }

    /// Runs the bundled `bd` directly (the library does not allow some subcommands) in the database's directory,
    /// with the environment the library gives it.
    fn raw_bd(&self, db: &Database, args: &[&str]) -> String {
        let bd = VerifiedBd::locate(None).unwrap();
        // Without the `\\?\` of a canonical Windows path, as the library gives it to `bd`, which cannot open such a one.
        let dir = PathBuf::from(db.dir().to_str().unwrap().trim_start_matches(r"\\?\"));
        let out = Command::new(bd.path())
            .args(["--sandbox"])
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("BEADS_DIR", dir.join(".beads"))
            .env("HOME", self.beads.root().join(".bd-home"))
            .env("BD_NON_INTERACTIVE", "1")
            .env("NO_COLOR", "1")
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "bd {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

/// The directory of the empty database with `prefix`, made by the library on first use (the caller holds `GATE`).
fn template_dir(prefix: &str) -> PathBuf {
    let mut all = TEMPLATES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dir) = all.get(prefix) {
        return dir.clone();
    }
    // Outside the repository, one directory per test process, removed at its end; those of processes that were killed
    // are removed by a later run.
    let base = std::env::temp_dir();
    for e in fs::read_dir(&base).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(pid) = name.strip_prefix("partnerit-beads-template-").and_then(|r| r.split('-').next()) {
            // Windows has no such list: everything would be of a process that is gone.
            if cfg!(unix) && !Path::new("/proc").join(pid).exists() {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
    let root = base.join(format!("partnerit-beads-template-{}-{prefix}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    {
        let mut roots = TEMPLATE_ROOTS.lock().unwrap_or_else(|e| e.into_inner());
        if roots.is_empty() {
            // SAFETY: registers a function without arguments, which only removes directories.
            assert_eq!(unsafe { atexit(remove_templates) }, 0);
        }
        // Before the database is made, so a template that fails half made goes too.
        roots.push(root.clone());
    }
    let maker = Beads::new(Config::new(&root, "tester"), VerifiedBd::locate(None).unwrap()).unwrap();
    let db = maker.database(Target::system(SYSTEM_A).unwrap(), prefix).unwrap();
    db.ensure_created().unwrap();
    all.insert(prefix.to_string(), db.dir().to_path_buf());
    db.dir().to_path_buf()
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            fs::copy(e.path(), &target).unwrap();
        }
    }
}

/// The position of a record, as the caller of the library keeps it after it handled the record.
fn position_of(e: &JournalEvent, project_id: &Option<String>) -> Position {
    Position { seq: e.seq, ts: e.ts.clone(), issue_id: e.issue_id.clone(), project_id: project_id.clone() }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert_eq!(&project_state(), BASELINE.get().unwrap(), "the project's .beads changed during the tests");
        }
    }
}

fn new_issue(title: &str) -> NewIssue {
    NewIssue { title: title.into(), ..Default::default() }
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

#[test]
fn the_first_write_creates_the_database_outside_git_with_the_journal_and_without_telemetry() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db(SYSTEM_A, "fk");
    assert!(!db.exists());
    assert!(db.list(&Filter::default()).unwrap().is_empty(), "a database that does not exist yet lists nothing");
    assert!(matches!(db.show("fk-abc"), Err(Error::NoDatabase(_))));
    let issue = db.create(&new_issue("first")).unwrap();
    assert!(issue.id.starts_with("fk-"), "{issue:?}");
    assert!(db.exists());

    let dir = db.dir();
    assert!(dir.starts_with(fx.beads.root().join("systems")));
    assert!(dir.join(".beads").is_dir() && dir.join("partnerit-beads.json").is_file());
    assert!(!dir.join(".git").exists(), "bd must not create a git repository");
    let home = fx.beads.root().join(".bd-home");
    let settings = fs::read_to_string(home.join(".config/bd/config.yaml")).unwrap();
    assert!(settings.contains("disabled: true"), "{settings}");
    assert!(!home.join(".beads/eventsData").exists(), "no telemetry queue may be written: bd was started with metrics on");
    let config = fs::read_to_string(dir.join(".beads/config.yaml")).unwrap();
    assert!(config.contains("events-journal: true"), "{config}");
    assert!(config.contains("no-git-ops: true"), "{config}");
    // `bd` must not delete records by itself: only the library does, up to what the server acknowledged.
    assert!(config.contains("events-journal-retain-days: 0") && config.contains("events-journal-retain-rows: 0"), "{config}");
    // Nothing leaked outside the data root.
    let siblings: Vec<_> = fs::read_dir(fx.root.path()).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(siblings, ["data"]);
}

#[test]
fn typed_commands_round_trip() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db_from_template(SYSTEM_A, "tp");
    let a = db
        .create(&NewIssue {
            title: "State of the backup".into(),
            description: Some("State: unknown".into()),
            issue_type: Some("decision".into()),
            priority: Some(1),
            labels: vec!["backup".into()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!((a.issue_type.as_str(), a.priority), ("decision", 1));
    assert_eq!(a.created_by.as_deref(), Some("tester"));
    let b = db.create(&new_issue("-starts with a dash")).unwrap();
    assert_eq!(b.title, "-starts with a dash");

    let shown = db.show(&a.id).unwrap();
    assert_eq!(shown.title, "State of the backup");
    assert_eq!(shown.status, "open");

    let claimed = db.claim(&a.id).unwrap();
    assert_eq!((claimed.status.as_str(), claimed.assignee.as_deref()), ("in_progress", Some("tester")));
    let updated = db
        .update(&a.id, &IssueUpdate { priority: Some(2), add_labels: vec!["urgent".into()], ..Default::default() })
        .unwrap();
    assert_eq!(updated.priority, 2);
    let noted = db.note(&a.id, "- checked on host x").unwrap();
    assert_eq!(noted.notes.as_deref(), Some("- checked on host x"));
    assert!(db.update(&a.id, &IssueUpdate::default()).is_err(), "an empty update is refused");

    db.dep_add(&b.id, &a.id, None).unwrap();
    let ready: Vec<String> = db.ready().unwrap().into_iter().map(|i| i.id).collect();
    assert!(!ready.contains(&b.id), "b depends on a, so it is not ready: {ready:?}");

    let closed = db.close(&a.id, "done and verified").unwrap();
    assert_eq!((closed.status.as_str(), closed.close_reason.as_deref()), ("closed", Some("done and verified")));
    let ready: Vec<String> = db.ready().unwrap().into_iter().map(|i| i.id).collect();
    assert_eq!(ready, std::slice::from_ref(&b.id), "closing a unblocks b");

    let open: Vec<String> = db.list(&Filter::default()).unwrap().into_iter().map(|i| i.id).collect();
    assert_eq!(open, std::slice::from_ref(&b.id));
    let all = db.list(&Filter { all: true, ..Default::default() }).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(db.search("backup").unwrap().len(), 1);

    // The generic entry gives the same data as JSON.
    let out = db.run(&argv(&["show", &b.id])).unwrap();
    assert_eq!(out.json.unwrap()[0]["id"], b.id.as_str());
    let out = db.run(&argv(&["create", "through run", "-p", "3"])).unwrap();
    assert_eq!(out.json.unwrap()["priority"], 3);
    // A failure keeps the text of bd's standard error out of the message.
    let err = db.show("tp-nonexistent").unwrap_err();
    match &err {
        Error::Failed { stderr, .. } => {
            assert!(!stderr.expose().is_empty());
            assert!(!err.to_string().contains(stderr.expose()), "{err}");
            assert!(err.to_string().contains("bytes of bd stderr withheld"), "{err}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[test]
fn two_concurrent_writers_create_ten_issues_each_without_a_lock_error() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db(SYSTEM_A, "cw");
    // Both writers start with no database: the first write of either one creates it, exactly once.
    let handles: Vec<_> = ["x", "y"]
        .into_iter()
        .map(|who| {
            let db = db.clone();
            std::thread::spawn(move || {
                (0..10).map(|i| db.create(&new_issue(&format!("{who} {i}"))).map(|i| i.id)).collect::<Result<Vec<_>, _>>()
            })
        })
        .collect();
    let mut ids = Vec::new();
    for h in handles {
        ids.extend(h.join().unwrap().expect("no writer may fail"));
    }
    assert_eq!(ids.len(), 20);
    let unique: std::collections::BTreeSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), 20, "identifiers must be unique: {ids:?}");
    let listed = db.list(&Filter::default()).unwrap();
    assert_eq!(listed.len(), 20);
    // Readers run next to a writer.
    let reader = {
        let db = db.clone();
        std::thread::spawn(move || (0..3).map(|_| db.list(&Filter::default()).map(|l| l.len())).collect::<Result<Vec<_>, _>>())
    };
    db.create(&new_issue("one more")).unwrap();
    assert!(reader.join().unwrap().unwrap().iter().all(|n| *n >= 20));
}

#[test]
fn the_allow_list_rejects_forbidden_subcommands_and_location_flags_before_bd_starts() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db(SYSTEM_A, "al");
    for cmd in [
        &["init"][..], &["edit", "x-1"], &["config", "set", "a", "b"], &["import"], &["export", "-o", "/tmp/x"],
        &["daemon"], &["sync"], &["delete", "x-1"], &["purge"], &["prune"], &["sql", "select 1"], &["dolt", "push"],
        &["events", "prune", "--before=1"], &["backup"], &["serve"], &["gc"], &["doctor"], &["hooks"], &["rename-prefix", "x"],
    ] {
        let e = db.run(&argv(cmd)).unwrap_err();
        assert!(matches!(e, Error::NotAllowed(_)), "{cmd:?}: {e}");
        let text = e.to_string();
        assert!(text.contains(&format!("{:?}", cmd[0])) && text.contains("Allowed subcommands:") && text.contains("create"), "{text}");
    }
    for flags in [
        &["--db=/tmp/x"][..], &["--db", "/tmp/x"], &["--database=x"], &["-C", "/"], &["--directory=/"], &["--global"],
        &["--actor=root"], &["--readonly"], &["--sandbox"], &["--dolt-auto-commit=off"], &["--body-file=/etc/hostname"],
        &["--file=/etc/hostname"], &["--stdin"], &["--metadata=@/etc/hostname"], &["--repo=/"], &["--force"],
    ] {
        let mut a = argv(&["create", "x"]);
        a.extend(argv(flags));
        assert!(matches!(db.run(&a), Err(Error::NotAllowed(_))), "{flags:?}");
        let mut a = argv(flags);
        a.push("list".into());
        assert!(matches!(db.run(&a), Err(Error::NotAllowed(_))), "{flags:?} before the subcommand");
    }
    assert!(!db.exists(), "a refused command must not create the database");
}

#[test]
// Symbolic links need Unix here (job-8vg.26).
#[cfg(unix)]
fn a_database_that_would_be_outside_the_data_root_is_refused() {
    let Some(fx) = Fixture::new() else { return };
    let outside = tempfile::tempdir().unwrap();
    let root = fx.beads.root().to_path_buf();

    // `..` in a path.
    for bad in [root.join("systems/../../x"), root.join("a/../b"), PathBuf::from("systems/x")] {
        assert!(matches!(guard::resolve_inside(&root, &bad), Err(Error::OutsideRoot { .. })), "{bad:?}");
    }
    assert!(matches!(guard::resolve_inside(&root, outside.path()), Err(Error::OutsideRoot { .. })));

    // `systems` is a link to a directory outside the root: no handle, nothing is written there.
    std::os::unix::fs::symlink(outside.path(), root.join("systems")).unwrap();
    let e = fx.beads.database(Target::system(SYSTEM_A).unwrap(), "es").err().expect("must refuse");
    assert!(matches!(e, Error::OutsideRoot { .. }), "{e}");
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0, "nothing may be written outside the root");
    fs::remove_file(root.join("systems")).unwrap();

    // A database whose `.beads` becomes a link to another database (inside the root) or to the outside after it
    // was created: every run is refused.
    let db = fx.db_from_template(SYSTEM_A, "tp");
    db.create(&new_issue("kept")).unwrap();
    let other = fx.db_from_template(SYSTEM_B, "tq");
    other.create(&new_issue("other")).unwrap();
    let moved = db.dir().join(".beads.real");
    fs::rename(db.dir().join(".beads"), &moved).unwrap();
    for target in [outside.path().to_path_buf(), other.dir().join(".beads")] {
        std::os::unix::fs::symlink(&target, db.dir().join(".beads")).unwrap();
        let e = db.list(&Filter::default()).unwrap_err();
        assert!(matches!(e, Error::OutsideRoot { .. }), "{target:?}: {e}");
        assert!(matches!(db.create(&new_issue("x")), Err(Error::OutsideRoot { .. })));
        fs::remove_file(db.dir().join(".beads")).unwrap();
    }
    fs::rename(&moved, db.dir().join(".beads")).unwrap();
    assert_eq!(db.list(&Filter::default()).unwrap().len(), 1);
    assert_eq!(other.list(&Filter::default()).unwrap().len(), 1);
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn the_journal_returns_the_events_in_order_and_reports_a_break_when_it_is_replaced() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db_from_template(SYSTEM_A, "tp");
    assert!(matches!(db.journal_read(None).unwrap(), JournalRead::Events { events, next: None } if events.is_empty()));

    let a = db.create(&new_issue("one")).unwrap();
    db.claim(&a.id).unwrap();
    db.note(&a.id, "n").unwrap();
    db.close(&a.id, "done").unwrap();
    let JournalRead::Events { events, next } = db.journal_read(None).unwrap() else { panic!("unexpected break") };
    let ops: Vec<&str> = events.iter().map(|e| e.op.as_str()).collect();
    assert_eq!(ops, ["create", "update", "update", "close"]);
    assert_eq!(events.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2, 3, 4]);
    assert!(events.iter().all(|e| e.issue_id == a.id && e.actor.as_deref() == Some("tester")));
    assert_eq!(events[3].record["issue"]["status"], "closed");
    let next = next.unwrap();
    assert_eq!(next.seq, 4);

    // A limit reads a prefix; the rest comes after the position is committed.
    let JournalRead::Events { events: first_two, next: after_two } = db.journal_read(Some(2)).unwrap() else { panic!() };
    assert_eq!(first_two.len(), 2);
    db.journal_commit(&after_two.unwrap()).unwrap();
    let JournalRead::Events { events: rest, .. } = db.journal_read(None).unwrap() else { panic!() };
    assert_eq!(rest.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 4]);

    db.journal_commit(&next).unwrap();
    assert_eq!(db.journal_position().unwrap(), Some(next.clone()));
    assert!(fs::read_dir(db.dir()).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().contains(".tmp")), "no temporary file is left");
    assert!(matches!(db.journal_read(None).unwrap(), JournalRead::Events { events, .. } if events.is_empty()));
    let b = db.create(&new_issue("two")).unwrap();
    let JournalRead::Events { events, next: n2 } = db.journal_read(None).unwrap() else { panic!() };
    assert_eq!((events.len(), events[0].seq, events[0].issue_id.as_str()), (1, 5, b.id.as_str()));
    let n2 = n2.unwrap();
    db.journal_commit(&n2).unwrap();

    // A stored position that no record matches (a journal from another replica, or one that was emptied).
    let forged = Position { seq: 99, ts: "2026-01-01T00:00:00Z".into(), issue_id: "tp-zzz".into(), project_id: next.project_id.clone() };
    db.journal_commit(&forged).unwrap();
    assert!(matches!(db.journal_read(None).unwrap(), JournalRead::Break(JournalBreak::PositionMismatch { stored_seq: 99, found: None })));
    let wrong_record = Position { seq: 2, ts: "2026-01-01T00:00:00Z".into(), ..next.clone() };
    db.journal_commit(&wrong_record).unwrap();
    assert!(matches!(db.journal_read(None).unwrap(), JournalRead::Break(JournalBreak::PositionMismatch { stored_seq: 2, found: Some(2) })));

    // The journal is replaced: the database is deleted and made again under the same prefix.
    db.journal_commit(&n2).unwrap();
    let old_position = n2;
    fs::remove_dir_all(db.dir().join(".beads")).unwrap();
    fs::remove_file(db.dir().join("partnerit-beads.json")).unwrap();
    let fresh = fx.db(SYSTEM_A, "jr");
    fresh.create(&new_issue("after the replacement")).unwrap();
    assert!(matches!(fresh.journal_read(None).unwrap(), JournalRead::Break(JournalBreak::DatabaseChanged)));

    // The fallback: a full export and the position to resume from.
    let export = fresh.full_export().unwrap();
    assert_eq!(export.lines.len(), 1);
    assert!(export.lines[0].contains("after the replacement"));
    let resume = export.resume.unwrap();
    assert_eq!(resume.seq, 1);
    assert_ne!(resume.project_id, old_position.project_id);
    fresh.journal_commit(&resume).unwrap();
    assert!(matches!(fresh.journal_read(None).unwrap(), JournalRead::Events { events, .. } if events.is_empty()));
    fresh.create(&new_issue("next")).unwrap();
    assert!(matches!(fresh.journal_read(None).unwrap(), JournalRead::Events { events, .. } if events.len() == 1 && events[0].seq == 2));
}

#[test]
fn two_systems_with_one_prefix_keep_their_own_issues() {
    let Some(fx) = Fixture::new() else { return };
    // Two systems of two workspaces may have the same prefix: their databases are in directories of their own.
    let a = fx.db_from_template(SYSTEM_A, "tp");
    let b = fx.db_from_template(SYSTEM_B, "tp");
    let in_a = a.create(&new_issue("only in a")).unwrap();
    let in_b = b.create(&new_issue("only in b")).unwrap();
    assert!(in_a.id.starts_with("tp-") && in_b.id.starts_with("tp-"));
    let titles = |db: &Database| db.list(&Filter::default()).unwrap().into_iter().map(|i| i.title).collect::<Vec<_>>();
    assert_eq!((titles(&a), titles(&b)), (vec!["only in a".to_string()], vec!["only in b".to_string()]));
    assert!(a.show(&in_a.id).is_ok() && b.show(&in_b.id).is_ok());
    // Another run of the library finds both.
    assert_eq!(fx.beads.existing(Target::system(SYSTEM_A).unwrap()).unwrap().map(|d| d.prefix().to_string()), Some("tp".to_string()));
    assert_eq!(fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap().map(|d| d.prefix().to_string()), Some("tp".to_string()));
}

#[test]
fn prefixes_are_validated_and_general_and_area_ones_are_unique_across_the_root() {
    let Some(fx) = Fixture::new() else { return };
    for bad in ["", "a", "Ab", "a-b", "a_b", "1ab", "abcdefghijklm", "a b", "ab.c", "ąb"] {
        assert!(
            matches!(fx.beads.database(Target::system(SYSTEM_A).unwrap(), bad), Err(Error::InvalidPrefix { .. })),
            "{bad:?}"
        );
    }
    let a = fx.db_from_template(SYSTEM_A, "tp");
    a.create(&new_issue("holds the prefix")).unwrap();
    // Two systems may share a prefix (the registry keeps it unique within a workspace; the databases are in directories named by
    // the system's identifier), the general database and an area may not share it with anything.
    assert!(fx.beads.database(Target::system(SYSTEM_B).unwrap(), "tp").is_ok());
    assert!(matches!(fx.beads.database(Target::General, "tp"), Err(Error::PrefixTaken { .. })));
    assert!(matches!(fx.beads.database(Target::area("net").unwrap(), "tp"), Err(Error::PrefixTaken { .. })));
    // The same target with another prefix is a mismatch, with the same prefix it is the same database.
    assert!(matches!(fx.beads.database(Target::system(SYSTEM_A).unwrap(), "tq"), Err(Error::PrefixMismatch { .. })));
    assert!(fx.beads.database(Target::system(SYSTEM_A).unwrap(), "tp").is_ok());

    // Two handles created before either database exists: the second creation is refused, not silently shared.
    let b1 = fx.beads.database(Target::General, "gg").unwrap();
    let b2 = fx.beads.database(Target::area("net").unwrap(), "gg").unwrap();
    b1.create(&new_issue("general")).unwrap();
    assert!(matches!(b2.create(&new_issue("area")), Err(Error::PrefixTaken { .. })));
    assert!(!b2.exists());
    assert!(fx.beads.existing(Target::area("net").unwrap()).unwrap().is_none());
    assert_eq!(fx.beads.existing(Target::General).unwrap().unwrap().prefix(), "gg");
    assert!(Target::system("not-a-uuid").is_err());
    assert!(Target::area("../x").is_err());
}

#[test]
fn a_run_that_takes_too_long_is_stopped_with_a_clear_error() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db_from_template(SYSTEM_A, "tp");
    db.create(&new_issue("x")).unwrap();
    let bd = VerifiedBd::locate(None).unwrap();
    let mut config = Config::new(fx.beads.root(), "tester");
    config.timeout = Duration::from_millis(1);
    let slow = Beads::new(config, bd).unwrap();
    let err = slow.existing(Target::system(SYSTEM_A).unwrap()).unwrap().unwrap().list(&Filter::default()).unwrap_err();
    assert!(matches!(err, Error::TimedOut { .. }), "{err}");
    assert!(err.to_string().contains("did not finish"));
    // The database is still fine afterwards.
    assert_eq!(db.list(&Filter::default()).unwrap().len(), 1);
}

#[test]
fn the_test_roots_are_outside_the_repository_and_the_project_beads_is_not_touched() {
    let Some(fx) = Fixture::new() else { return };
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap();
    assert!(!fx.beads.root().starts_with(&repo));
    // A full cycle of work, then the comparison with the state before the first test (done again when `fx` drops).
    let db = fx.db_from_template(SYSTEM_A, "tp");
    let issue = db.create(&new_issue("x")).unwrap();
    db.close(&issue.id, "done").unwrap();
    // A clone or a worktree has no `.beads` of the project: then none may have been made there either, which the comparison says.
    assert_eq!(&project_state(), BASELINE.get().unwrap());
}

#[test]
fn a_journal_cut_below_the_stored_position_is_detected_and_the_full_export_resumes_it() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db_from_template(SYSTEM_A, "tp");
    for i in 0..5 {
        db.create(&new_issue(&format!("issue {i}"))).unwrap();
    }
    let JournalRead::Events { next: after_two, .. } = db.journal_read(Some(2)).unwrap() else { panic!("unexpected break") };
    db.journal_commit(&after_two.unwrap()).unwrap();
    assert!(matches!(db.journal_read(None).unwrap(), JournalRead::Events { events, .. } if events.len() == 3));

    // The journal loses its start, as when the offline time outlasts the retention of `bd`: cut by `bd` itself.
    fx.raw_bd(&db, &["events", "prune", "--before=4", "--json"]);
    match db.journal_read(None).unwrap() {
        JournalRead::Break(JournalBreak::Truncated { since: 1, floor: 4, head: 5 }) => {}
        other => panic!("expected a truncated journal, got {other:?}"),
    }
    // The fallback: every issue, and the position of the head found from the error of `bd`.
    let export = db.full_export().unwrap();
    assert_eq!(export.lines.len(), 5);
    let resume = export.resume.unwrap();
    assert_eq!(resume.seq, 5);
    db.journal_commit(&resume).unwrap();
    assert!(matches!(db.journal_read(None).unwrap(), JournalRead::Events { events, .. } if events.is_empty()));
    db.create(&new_issue("after the export")).unwrap();
    assert!(matches!(db.journal_read(None).unwrap(), JournalRead::Events { events, .. } if events.len() == 1 && events[0].seq == 6));

    // A journal that was never cut gives the same head without the error to read it from.
    let whole = fx.db_from_template(SYSTEM_B, "tq");
    whole.create(&new_issue("only")).unwrap();
    whole.create(&new_issue("two")).unwrap();
    assert_eq!(whole.full_export().unwrap().resume.unwrap().seq, 2);
}

#[test]
fn two_instances_on_one_root_cannot_both_claim_the_same_prefix() {
    // Two `Beads` on one data root have separate in-process locks, as two processes (a second window, the test
    // driver) would: only the lock file in the root keeps both from passing the check of the prefix.
    let Some(fx) = Fixture::new() else { return };
    let other = Beads::new(Config::new(fx.beads.root(), "tester"), VerifiedBd::locate(None).unwrap()).unwrap();
    let a = fx.beads.database(Target::General, "cc").unwrap();
    let b = other.database(Target::area("net").unwrap(), "cc").unwrap();
    let handles = [a, b].map(|db| std::thread::spawn(move || db.create(&new_issue("x")).map(|_| ())));
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1, "{results:?}");
    assert!(results.iter().any(|r| matches!(r, Err(Error::PrefixTaken { .. }))), "{results:?}");
}

#[test]
fn the_journal_is_pruned_up_to_the_acknowledged_position_and_not_beyond() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db_from_template(SYSTEM_A, "tp");
    for i in 0..6 {
        db.create(&new_issue(&format!("issue {i}"))).unwrap();
    }
    let JournalRead::Events { events, next } = db.journal_read(None).unwrap() else { panic!("unexpected break") };
    let project = next.unwrap().project_id;
    assert!(project.is_some());
    let at = |seq: usize| position_of(&events[seq - 1], &project);

    // A database made earlier keeps the default retention of `bd` (7 days: it would protect every record).
    fx.raw_bd(&db, &["config", "set", "events-journal-retain-days", "7"]);
    fx.raw_bd(&db, &["config", "set", "events-journal-retain-rows", "100000"]);
    // Records 1 to 3 go, 4 (the acknowledged one) and the two after it stay.
    assert_eq!(db.journal_prune(&at(4)).unwrap(), JournalPrune::Pruned(3));
    assert_eq!(db.journal_prune(&at(4)).unwrap(), JournalPrune::Pruned(0), "nothing is left to prune");
    let JournalRead::Events { events: rest, .. } = db.journal_read_from(Some(&at(4)), None).unwrap() else { panic!("a break after the prune") };
    assert_eq!(rest.iter().map(|e| e.seq).collect::<Vec<_>>(), [5, 6], "what was not acknowledged is kept");
    let JournalRead::Events { events: from_five, .. } = db.journal_read_from(Some(&at(5)), None).unwrap() else { panic!() };
    assert_eq!(from_five.iter().map(|e| e.seq).collect::<Vec<_>>(), [6]);
    assert!(matches!(db.journal_read_from(None, None).unwrap(), JournalRead::Break(JournalBreak::Truncated { floor: 4, head: 6, .. })));

    // A position that is not in the journal, a stale one and one of another database delete nothing.
    let forged = Position { seq: 99, ts: "2026-01-01T00:00:00Z".into(), issue_id: "tp-zzz".into(), project_id: project.clone() };
    assert_eq!(db.journal_prune(&forged).unwrap(), JournalPrune::Break(JournalBreak::PositionMismatch { stored_seq: 99, found: None }));
    let wrong_record = Position { ts: "2026-01-01T00:00:00Z".into(), ..at(5) };
    assert_eq!(db.journal_prune(&wrong_record).unwrap(), JournalPrune::Break(JournalBreak::PositionMismatch { stored_seq: 5, found: Some(5) }));
    assert!(matches!(db.journal_prune(&at(2)).unwrap(), JournalPrune::Break(JournalBreak::Truncated { floor: 4, .. })));
    let other_db = Position { project_id: Some("00000000-0000-4000-8000-000000000000".into()), ..at(5) };
    assert_eq!(db.journal_prune(&other_db).unwrap(), JournalPrune::Break(JournalBreak::DatabaseChanged));
    let JournalRead::Events { events: still, .. } = db.journal_read_from(Some(&at(4)), None).unwrap() else { panic!() };
    assert_eq!(still.len(), 2, "the refused prunes deleted nothing");

    // Everything acknowledged: the last record stays, the journal goes on after it.
    assert_eq!(db.journal_prune(&at(6)).unwrap(), JournalPrune::Pruned(2));
    assert!(matches!(db.journal_read_from(Some(&at(6)), None).unwrap(), JournalRead::Events { events, .. } if events.is_empty()));
    db.create(&new_issue("after the prune")).unwrap();
    let JournalRead::Events { events: next_events, .. } = db.journal_read_from(Some(&at(6)), None).unwrap() else { panic!() };
    assert_eq!(next_events.iter().map(|e| e.seq).collect::<Vec<_>>(), [7]);
    // A database that does not exist has nothing to prune.
    let missing = fx.db(SYSTEM_B, "tq");
    assert_eq!(missing.journal_prune(&at(1)).unwrap(), JournalPrune::Break(JournalBreak::DatabaseChanged));
}

#[test]
fn a_system_database_is_removed_with_its_prefix_record_and_the_prefix_is_free_again() {
    let Some(fx) = Fixture::new() else { return };
    let a = fx.db_from_template(SYSTEM_A, "rm");
    a.create(&new_issue("to be deleted")).unwrap();
    let b = fx.db_from_template(SYSTEM_B, "keep");
    assert!(a.dir().join(".beads").is_dir());

    assert!(fx.beads.remove_system_database(SYSTEM_A).unwrap());
    assert!(!a.dir().exists(), "the whole directory is gone: the database, the prefix record, the journal position");
    assert!(fx.beads.existing(Target::system(SYSTEM_A).unwrap()).unwrap().is_none());
    assert!(b.exists(), "another system's database stays");
    assert!(!fx.beads.remove_system_database(SYSTEM_A).unwrap(), "nothing to remove the second time");
    // The prefix can be taken by another system now.
    assert!(fx.beads.database(Target::system(SYSTEM_B).unwrap(), "keep").is_ok());
    fx.beads.database(Target::system("0a1b2c3d-0000-4000-8000-000000000003").unwrap(), "rm").unwrap();
    assert!(fx.beads.remove_system_database("not-a-uuid").is_err());
}

#[test]
fn the_writes_are_counted_and_told_after_the_database_is_released() {
    let Some(fx) = Fixture::new() else { return };
    let db = fx.db_from_template(SYSTEM_A, "wc");
    let told = std::sync::Arc::new(Mutex::new(Vec::new()));
    // The hook reads the database it was told about: the write lock must be free by then.
    let (probe, seen) = (db.clone(), told.clone());
    fx.beads.set_change_hook(move |n| {
        probe.list(&Filter::default()).unwrap();
        seen.lock().unwrap().push(n);
    });
    let before = fx.beads.changes();
    let a = db.create(&new_issue("counted")).unwrap();
    db.list(&Filter::default()).unwrap();
    assert_eq!(fx.beads.changes(), before + 1, "a read is not a change");
    // A write that `bd` refuses is not a change either.
    assert!(db.close("wc-doesnotexist", "x").is_err());
    assert_eq!(fx.beads.changes(), before + 1);
    db.note(&a.id, "a note").unwrap();
    db.run(&argv(&["comment", "--", &a.id, "a comment"])).unwrap();
    assert_eq!(fx.beads.changes(), before + 3);
    assert_eq!(*told.lock().unwrap(), vec![before + 1, before + 2, before + 3]);
    // A clone of the library shares the count and the hook.
    let clone = fx.beads.clone();
    assert_eq!(clone.changes(), before + 3);
}


// ---- renaming a prefix and moving issues

/// The caller's part of a move, as the registry is in the application: a flag that outlives an interruption.
#[derive(Default)]
struct Steps {
    switched: std::sync::atomic::AtomicBool,
    carried: std::sync::atomic::AtomicBool,
}

impl MoveSteps for Steps {
    fn switched(&self, _: &serde_json::Value) -> bool {
        self.switched.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn switch(&self, _: &serde_json::Value) -> Result<(), String> {
        self.switched.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn carry_over(&self, _: &serde_json::Value) -> Result<(), String> {
        self.carried.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

fn ids_of(db: &Database) -> Vec<String> {
    let mut v: Vec<String> = db.list(&Filter { all: true, ..Default::default() }).unwrap().into_iter().map(|i| i.id).collect();
    v.sort();
    v
}

/// Three issues in `a`: `one` (labelled, with a comment), `two` (depends on `one`, closed afterwards is not possible while
/// blocked, so it stays open) and `three` (independent). Returns their identifiers.
fn three_issues(fx: &Fixture, a: &Database) -> [String; 3] {
    let one = a.create(&NewIssue { labels: vec!["red".into()], ..new_issue("one") }).unwrap().id;
    let two = a.create(&new_issue("two")).unwrap().id;
    let three = a.create(&new_issue("three")).unwrap().id;
    a.note(&one, "a note on one").unwrap();
    fx.raw_bd(a, &["comments", "add", &one, "a comment on one"]);
    a.dep_add(&two, &one, None).unwrap();
    a.close(&three, "done").unwrap();
    [one, two, three]
}

#[test]
fn a_prefix_is_renamed_with_its_issues_and_the_old_identifiers_still_lead_to_them() {
    let Some(fx) = Fixture::new() else { return };
    let a = fx.db_from_template(SYSTEM_A, "tp");
    let [one, two, three] = three_issues(&fx, &a);
    let pairs = a.rename_prefix("np").unwrap();
    assert_eq!(pairs.len(), 3);
    let again = fx.beads.existing(Target::system(SYSTEM_A).unwrap()).unwrap().unwrap();
    assert_eq!(again.prefix(), "np");
    let new = |old: &str| format!("np-{}", old.strip_prefix("tp-").unwrap());
    assert_eq!(ids_of(&again), { let mut v = vec![new(&one), new(&two), new(&three)]; v.sort(); v });
    // The link, the comment, the label and the closed state came along.
    let two_now = again.show(&new(&two)).unwrap();
    assert_eq!(two_now.title, "two");
    let exported = again.issue_lines().unwrap();
    let line = exported.iter().find(|v| v["id"] == new(&two)).unwrap();
    assert_eq!(line["dependencies"][0]["depends_on_id"], new(&one));
    assert!(exported.iter().find(|v| v["id"] == new(&one)).unwrap()["comments"].as_array().is_some_and(|c| !c.is_empty()));
    assert_eq!(again.show(&new(&three)).unwrap().status, "closed");
    // The old identifiers lead to the new ones.
    let t = Target::system(SYSTEM_A).unwrap();
    let r = fx.beads.resolve_id(&t, &one);
    assert_eq!((r.id.as_str(), r.changed, r.moved), (new(&one).as_str(), true, false));
    assert_eq!(again.former_prefixes().into_iter().collect::<Vec<_>>(), vec!["tp".to_string()]);
    // A second rename leads on: old -> middle -> last.
    again.rename_prefix("zz").unwrap();
    assert_eq!(fx.beads.resolve_id(&t, &one).id, format!("zz-{}", one.strip_prefix("tp-").unwrap()));
    // The prefix returns: the live identifier wins over the alias, and the alias is gone.
    let back = fx.beads.existing(t.clone()).unwrap().unwrap();
    back.rename_prefix("tp").unwrap();
    let r = fx.beads.resolve_id(&t, &one);
    assert_eq!((r.id.as_str(), r.changed), (one.as_str(), false));
    assert!(back.show(&one).is_ok());
    // A prefix of the general database is refused and nothing changes.
    let general = fx.beads.database(Target::General, "gg").unwrap();
    general.create(&new_issue("g")).unwrap();
    assert!(matches!(back.rename_prefix("gg"), Err(Error::PrefixTaken { .. })));
    assert!(matches!(back.rename_prefix("A"), Err(Error::InvalidPrefix { .. })));
    assert_eq!(ids_of(&back).len(), 3);
}

#[test]
fn the_events_of_a_rename_are_a_deletion_and_a_creation_for_each_issue() {
    let Some(fx) = Fixture::new() else { return };
    let a = fx.db_from_template(SYSTEM_A, "tp");
    let one = a.create(&new_issue("one")).unwrap().id;
    a.rename_prefix("np").unwrap();
    let JournalRead::Events { events, .. } = a.journal_read(None).unwrap() else { panic!("a break") };
    let ops: Vec<(String, String)> = events.iter().map(|e| (e.op.clone(), e.issue_id.clone())).collect();
    let new = format!("np-{}", one.strip_prefix("tp-").unwrap());
    assert!(ops.contains(&("delete".to_string(), one.clone())) && ops.contains(&("create".to_string(), new)), "{ops:?}");
}

fn moved_pair(fx: &Fixture) -> (Database, Database, [String; 3]) {
    let a = fx.db_from_template(SYSTEM_A, "tp");
    let issues = three_issues(fx, &a);
    let b = fx.db(SYSTEM_B, "nb");
    (a, b, issues)
}

fn plan(ids: &[&String], stop_after: Option<MoveStep>) -> MovePlan {
    MovePlan {
        from: Target::system(SYSTEM_A).unwrap(),
        to: Target::system(SYSTEM_B).unwrap(),
        to_prefix: "nb".into(),
        ids: ids.iter().map(|s| s.to_string()).collect(),
        payload: serde_json::json!({ "hosts": ["x"] }),
        stop_after,
    }
}

#[test]
fn issues_move_with_their_text_comments_state_labels_and_links_and_the_old_ids_lead_on() {
    let Some(fx) = Fixture::new() else { return };
    let (a, _, [one, two, three]) = moved_pair(&fx);
    let steps = Steps::default();
    // `three` (closed) and `one` with `two` move; `one` is depended on by `two`, both move: the link stays.
    let out = fx.beads.move_issues(&plan(&[&one, &two, &three], None), &steps).unwrap();
    assert_eq!(out.pairs.len(), 3);
    assert!(steps.switched.load(std::sync::atomic::Ordering::SeqCst) && steps.carried.load(std::sync::atomic::Ordering::SeqCst));
    let b = fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap().unwrap();
    assert_eq!(b.prefix(), "nb");
    assert!(ids_of(&a).is_empty());
    let new = |old: &str| format!("nb-{}", old.strip_prefix("tp-").unwrap());
    let lines = b.issue_lines().unwrap();
    let l1 = lines.iter().find(|v| v["id"] == new(&one)).unwrap();
    assert_eq!(l1["title"], "one");
    assert_eq!(l1["labels"][0], "red");
    assert_eq!(l1["comments"][0]["issue_id"], new(&one));
    let l2 = lines.iter().find(|v| v["id"] == new(&two)).unwrap();
    assert_eq!(l2["dependencies"][0]["depends_on_id"], new(&one));
    assert_eq!(lines.iter().find(|v| v["id"] == new(&three)).unwrap()["status"], "closed");
    // The old identifier leads to the new one in the other database.
    let r = fx.beads.resolve_id(&Target::system(SYSTEM_A).unwrap(), &one);
    assert_eq!((r.target, r.id, r.moved), (Target::system(SYSTEM_B).unwrap(), new(&one), true));
    // The target renamed afterwards: the chain leads to the end.
    b.rename_prefix("nc").unwrap();
    let r = fx.beads.resolve_id(&Target::system(SYSTEM_A).unwrap(), &one);
    assert_eq!(r.id, format!("nc-{}", one.strip_prefix("tp-").unwrap()));
    assert_eq!(fs::read_dir(fx.beads.root().join("moves")).map(|d| d.count()).unwrap_or(0), 0, "the journal is gone");
}

#[test]
fn a_move_leaves_what_it_was_not_given_and_says_what_was_linked() {
    let Some(fx) = Fixture::new() else { return };
    let (a, _, [one, two, three]) = moved_pair(&fx);
    // `one` moves, `two` (depends on it) stays, `three` stays.
    let out = fx.beads.move_issues(&plan(&[&one], None), &Steps::default()).unwrap();
    assert_eq!(out.left_links, vec![(two.clone(), one.clone())]);
    let mut left = vec![two.clone(), three.clone()];
    left.sort();
    assert_eq!(ids_of(&a), left);
    let comments = a.issue_lines().unwrap().into_iter().find(|v| v["id"] == two.as_str()).unwrap()["comments"].to_string();
    assert!(comments.contains(&one) && comments.contains("moved to another system"), "{comments}");
    assert!(!out.pairs.iter().any(|(_, n)| comments.contains(n.as_str())), "the new identifier must not leak into the source: {comments}");
    // `two` moves later, its link to `one` (already in the target) is lost with a reading note on the moved issue.
    let out = fx.beads.move_issues(&plan(&[&two], None), &Steps::default()).unwrap();
    assert!(out.lost_links.is_empty(), "the link was removed with the first move: {out:?}");
}

/// job-w7zp: `bd` exports no list of links for the copy then.
#[test]
fn an_issue_moves_although_all_its_links_stay_behind() {
    let Some(fx) = Fixture::new() else { return };
    let (a, _, [one, two, three]) = moved_pair(&fx);
    let out = fx.beads.move_issues(&plan(&[&two], None), &Steps::default()).unwrap();
    let new = out.pairs[0].1.clone();
    assert_eq!((out.lost_links, out.left_links), (vec![(new.clone(), one.clone())], vec![]));
    let mut left = vec![one, three];
    left.sort();
    assert_eq!(ids_of(&a), left);
    let b = fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap().unwrap();
    let line = b.issue_lines().unwrap().into_iter().find(|v| v["id"] == new.as_str()).unwrap();
    assert_eq!((&line["title"], line.get("dependencies")), (&serde_json::json!("two"), None));
}

/// The other database may be read by who does not see the one the issue left.
#[test]
fn a_moved_issue_does_not_name_the_issue_that_stayed() {
    let Some(fx) = Fixture::new() else { return };
    let (a, _, [one, two, three]) = moved_pair(&fx);
    // `two` depends on `one`, which stays, and on `three`, which moves with it.
    a.dep_add(&two, &three, None).unwrap();
    let out = fx.beads.move_issues(&plan(&[&two, &three], None), &Steps::default()).unwrap();
    let new = out.pairs.iter().find(|(old, _)| *old == two).unwrap().1.clone();
    assert_eq!(out.lost_links, vec![(new.clone(), one.clone())], "the person is told both");
    let b = fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap().unwrap();
    let line = b.issue_lines().unwrap().into_iter().find(|v| v["id"] == new.as_str()).unwrap().to_string();
    assert!(line.contains("the link was not carried over") && !line.contains(&one), "{line}");
}

#[test]
fn an_interrupted_move_is_finished_or_undone_by_the_next_start_at_every_step() {
    for step in [MoveStep::Journal, MoveStep::Copied, MoveStep::Verified, MoveStep::Aliased, MoveStep::Switched, MoveStep::CarriedOver] {
        let Some(fx) = Fixture::new() else { return };
        let (a, _, [one, two, three]) = moved_pair(&fx);
        let steps = Steps::default();
        let err = fx.beads.move_issues(&plan(&[&one, &two, &three], Some(step)), &steps).unwrap_err();
        assert!(err.to_string().contains("interrupted"), "{step:?}: {err}");
        let problems = fx.beads.recover_interrupted(&steps);
        assert!(problems.is_empty(), "{step:?}: {problems:?}");
        let b = fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap();
        let in_b = b.as_ref().map(ids_of).unwrap_or_default();
        let switched = matches!(step, MoveStep::Switched | MoveStep::CarriedOver);
        if switched {
            assert!(ids_of(&a).is_empty() && in_b.len() == 3, "{step:?}: finished: {:?} {in_b:?}", ids_of(&a));
            assert_eq!(fx.beads.resolve_id(&Target::system(SYSTEM_A).unwrap(), &one).moved, true);
        } else {
            assert_eq!(ids_of(&a).len(), 3, "{step:?}: undone");
            assert!(in_b.is_empty(), "{step:?}: nothing half done in the target: {in_b:?}");
            let r = fx.beads.resolve_id(&Target::system(SYSTEM_A).unwrap(), &one);
            assert_eq!((r.id.as_str(), r.changed), (one.as_str(), false), "{step:?}");
        }
        // Nothing is left to recover, and a repeated move now works.
        assert!(fx.beads.recover_interrupted(&steps).is_empty());
        if !switched {
            fx.beads.move_issues(&plan(&[&one, &two, &three], None), &Steps::default()).unwrap();
        }
    }
}

#[test]
fn a_failing_switch_leaves_nothing_half_done() {
    struct Fails;
    impl MoveSteps for Fails {
        fn switched(&self, _: &serde_json::Value) -> bool {
            false
        }
        fn switch(&self, _: &serde_json::Value) -> Result<(), String> {
            Err("the registry refused".into())
        }
        fn carry_over(&self, _: &serde_json::Value) -> Result<(), String> {
            Ok(())
        }
    }
    let Some(fx) = Fixture::new() else { return };
    let (a, _, [one, two, three]) = moved_pair(&fx);
    let err = fx.beads.move_issues(&plan(&[&one, &two, &three], None), &Fails).unwrap_err();
    assert!(err.to_string().contains("the registry refused"), "{err}");
    assert_eq!(ids_of(&a).len(), 3);
    let b = fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap();
    assert!(b.map(|b| ids_of(&b)).unwrap_or_default().is_empty());
    assert_eq!(fx.beads.resolve_id(&Target::system(SYSTEM_A).unwrap(), &one).changed, false);
}

fn plan_between(from: &str, to: &str, to_prefix: &str, ids: &[&String]) -> MovePlan {
    MovePlan {
        from: Target::system(from).unwrap(),
        to: Target::system(to).unwrap(),
        to_prefix: to_prefix.into(),
        ids: ids.iter().map(|s| s.to_string()).collect(),
        payload: serde_json::json!({}),
        stop_after: None,
    }
}

#[test]
fn an_issue_with_every_field_set_arrives_whole() {
    let Some(fx) = Fixture::new() else { return };
    let a = fx.db_from_template(SYSTEM_A, "tp");
    let full = a
        .create(&NewIssue {
            title: "everything".into(),
            description: Some("the description".into()),
            issue_type: Some("bug".into()),
            assignee: Some("someone".into()),
            acceptance: Some("it works".into()),
            design: Some("the design".into()),
            priority: Some(1),
            labels: vec!["red".into(), "host:abcd1234".into()],
            ..Default::default()
        })
        .unwrap()
        .id;
    a.note(&full, "a note").unwrap();
    fx.raw_bd(&a, &["comments", "add", &full, "a comment"]);
    fx.raw_bd(&a, &["comments", "add", &full, "another comment"]);
    fx.raw_bd(&a, &["close", &full, "--reason=finished for good", "--force"]);
    let before = a.issue_lines().unwrap().into_iter().find(|v| v["id"] == full.as_str()).unwrap();
    fx.beads.move_issues(&plan_between(SYSTEM_A, SYSTEM_B, "nb", &[&full]), &Steps::default()).unwrap();
    let b = fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap().unwrap();
    let after = b.issue_lines().unwrap().into_iter().next().unwrap();
    for key in ["title", "description", "issue_type", "assignee", "acceptance_criteria", "design", "priority", "notes", "status", "close_reason", "closed_at", "created_at", "created_by", "owner", "labels"] {
        if before.get(key).is_some() {
            assert_eq!(before[key], after[key], "field {key}");
        }
    }
    assert_eq!(after["comments"].as_array().unwrap().len(), 2);
    assert_eq!(before["comments"][0]["created_at"], after["comments"].as_array().unwrap().iter().find(|c| c["text"] == before["comments"][0]["text"]).unwrap()["created_at"]);
}

#[test]
fn a_move_that_was_switched_is_finished_even_when_the_registry_says_otherwise_and_an_undo_keeps_copies_of_missing_originals() {
    let Some(fx) = Fixture::new() else { return };
    // Switched in the journal, but the registry no longer says so: finish, never undo.
    let (a, _, [one, two, three]) = moved_pair(&fx);
    let steps = Steps::default();
    assert!(fx.beads.move_issues(&plan(&[&one, &two, &three], Some(MoveStep::Switched)), &steps).is_err());
    let forgetful = Steps::default();
    assert!(fx.beads.recover_interrupted(&forgetful).is_empty());
    assert!(ids_of(&a).is_empty());
    assert_eq!(ids_of(&fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap().unwrap()).len(), 3);
    assert!(forgetful.carried.load(std::sync::atomic::Ordering::SeqCst));
    drop(fx);
    // Not switched and an original is gone: the copy is kept and the problem is reported.
    let Some(fx) = Fixture::new() else { return };
    let (a, _, [one, two, three]) = moved_pair(&fx);
    assert!(fx.beads.move_issues(&plan(&[&one, &two, &three], Some(MoveStep::Copied)), &Steps::default()).is_err());
    fx.raw_bd(&a, &["delete", &three, "--force"]);
    let problems = fx.beads.recover_interrupted(&Steps::default());
    assert_eq!(problems.len(), 1, "{problems:?}");
    let b = fx.beads.existing(Target::system(SYSTEM_B).unwrap()).unwrap().unwrap();
    assert_eq!(ids_of(&b).len(), 3, "the copies are kept");
}

#[test]
fn issues_move_back_and_round_a_circle_and_the_old_ids_are_found_at_every_stage() {
    const SYSTEM_C: &str = "0a1b2c3d-0000-4000-8000-000000000003";
    let Some(fx) = Fixture::new() else { return };
    let (a, _, [one, two, _]) = moved_pair(&fx);
    let suffix = |id: &str| id.split_once('-').unwrap().1.to_string();
    let t = |u: &str| Target::system(u).unwrap();
    let at = |target: &str, prefix: &str, id: &str| {
        let r = fx.beads.resolve_id(&t(target), id);
        (r.target, r.id, prefix.to_string())
    };
    // A -> B and back.
    fx.beads.move_issues(&plan_between(SYSTEM_A, SYSTEM_B, "nb", &[&one, &two]), &Steps::default()).unwrap();
    assert_eq!(at(SYSTEM_A, "", &one).1, format!("nb-{}", suffix(&one)));
    fx.beads.move_issues(&plan_between(SYSTEM_B, SYSTEM_A, "tp", &[&format!("nb-{}", suffix(&one)), &format!("nb-{}", suffix(&two))]), &Steps::default()).unwrap();
    assert!(a.show(&one).is_ok() && a.show(&two).is_ok(), "the issues have their first ids again");
    let r = fx.beads.resolve_id(&t(SYSTEM_A), &one);
    assert_eq!((r.target, r.id, r.changed), (t(SYSTEM_A), one.clone(), false));
    let r = fx.beads.resolve_id(&t(SYSTEM_B), &format!("nb-{}", suffix(&one)));
    assert_eq!((r.target, r.id), (t(SYSTEM_A), one.clone()));
    // A -> B -> C -> A.
    fx.beads.move_issues(&plan_between(SYSTEM_A, SYSTEM_B, "nb", &[&one]), &Steps::default()).unwrap();
    let nb = format!("nb-{}", suffix(&one));
    fx.beads.move_issues(&plan_between(SYSTEM_B, SYSTEM_C, "nc", &[&nb]), &Steps::default()).unwrap();
    let nc = format!("nc-{}", suffix(&one));
    assert_eq!(fx.beads.resolve_id(&t(SYSTEM_A), &one).id, nc);
    assert_eq!(fx.beads.resolve_id(&t(SYSTEM_B), &nb).id, nc);
    fx.beads.move_issues(&plan_between(SYSTEM_C, SYSTEM_A, "tp", &[&nc]), &Steps::default()).unwrap();
    assert!(a.show(&one).is_ok());
    for (target, id) in [(SYSTEM_B, nb.as_str()), (SYSTEM_C, nc.as_str())] {
        let r = fx.beads.resolve_id(&t(target), id);
        assert_eq!((r.target, r.id), (t(SYSTEM_A), one.clone()), "{id}");
    }
    // An id that is another issue's is still refused.
    assert!(fx.beads.move_issues(&plan_between(SYSTEM_A, SYSTEM_B, "nb", &[&one, &two]), &Steps::default()).is_ok());
}
