//! The databases: creation, the locks (write queue) and the commands.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    allow,
    error::{io_err, Captured, Error, Result},
    exec::{self, Process, RawOutput},
    guard,
    issue::{parse_issues, Filter, Issue, IssueUpdate, NewIssue},
    locate::VerifiedBd,
    queue::WriteQueue,
    target::{validate_issue_id, validate_prefix, Target},
};

/// File next to `.beads` that records the prefix of the database; it is how uniqueness of prefixes across the data
/// root is checked without a central file.
pub(crate) const META_FILE: &str = "partnerit-beads.json";
const HOME_DIR: &str = ".bd-home";
/// File in the data root that serialises the claim of a prefix between processes (see `ensure_initialized`).
pub(crate) const PREFIX_LOCK: &str = ".prefix.lock";

#[derive(Debug, Clone)]
pub struct Config {
    /// The directory that holds every database of the application (`<root>/systems/…`, `<root>/areas/…`,
    /// `<root>/general`). `bd` is never allowed to touch anything outside it.
    pub data_root: PathBuf,
    /// Name recorded as the author of changes (`created_by`, the `actor` of journal events).
    pub actor: String,
    /// Time-out of one `bd` run.
    pub timeout: Duration,
}

impl Config {
    pub fn new(data_root: impl Into<PathBuf>, actor: impl Into<String>) -> Self {
        Self { data_root: data_root.into(), actor: actor.into(), timeout: Duration::from_secs(120) }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Meta {
    pub(crate) format: u32,
    pub(crate) prefix: String,
    pub(crate) kind: String,
}

pub(crate) struct DbState {
    /// Writers take it exclusively (the write queue: one `bd` writer per database at a time, which also means the
    /// application is the only writer of its own process), readers share it.
    pub(crate) lock: RwLock<()>,
}

pub(crate) struct Inner {
    pub(crate) root: PathBuf,
    pub(crate) process: Process,
    states: Mutex<HashMap<Target, Arc<DbState>>>,
    /// Serialises creation of databases, so two systems cannot take the same prefix at the same moment.
    pub(crate) init_lock: Mutex<()>,
    /// The write queue of the whole root (see [`crate::queue`]).
    queue: WriteQueue,
    /// Counts the successful writes of this process (`bd` commands that changed a database, deletions of a database).
    changes: AtomicU64,
    /// Told the new count after each of them.
    on_change: RwLock<Option<ChangeHook>>,
}

/// What [`Beads::set_change_hook`] takes.
pub type ChangeHook = Arc<dyn Fn(u64) + Send + Sync>;

/// The set of databases below one data root.
#[derive(Clone)]
pub struct Beads {
    pub(crate) inner: Arc<Inner>,
}

impl Beads {
    /// `bd` must have been verified (see [`VerifiedBd::locate`]).
    pub fn new(config: Config, bd: VerifiedBd) -> Result<Self> {
        let root = guard::prepare_root(&config.data_root)?;
        let home = guard::resolve_inside(&root, &root.join(HOME_DIR))?;
        exec::prepare_home(&home)?;
        let process = Process { bd, home, actor: config.actor, timeout: config.timeout };
        Ok(Self {
            inner: Arc::new(Inner {
                root,
                process,
                states: Mutex::new(HashMap::new()),
                init_lock: Mutex::new(()),
                queue: WriteQueue::default(),
                changes: AtomicU64::new(0),
                on_change: RwLock::new(None),
            }),
        })
    }

    /// The canonical data root.
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// The write queue of the root: the tool `bd` and the person's commands take their turn on it before they write, so
    /// that one database has one writer at a time and the turns come in arrival order.
    pub fn queue(&self) -> &WriteQueue {
        &self.inner.queue
    }

    /// How many writes this process has made to the databases of the root (every handle and clone counts). A reader
    /// that remembers it knows whether something changed since; it is not stored and starts at 0 with the process.
    pub fn changes(&self) -> u64 {
        self.inner.changes.load(Ordering::SeqCst)
    }

    /// `hook` is called with the new count after every write that succeeded, from the thread that wrote, after the
    /// database was released. It must be quick (an event to the window) and must not write to the databases. Replaces
    /// the earlier hook. The hook is shared by every clone of this value.
    pub fn set_change_hook(&self, hook: impl Fn(u64) + Send + Sync + 'static) {
        *self.inner.on_change.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(hook));
    }

    pub(crate) fn note_change(inner: &Inner) {
        let n = inner.changes.fetch_add(1, Ordering::SeqCst) + 1;
        let hook = inner.on_change.read().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(hook) = hook {
            hook(n);
        }
    }

    /// A handle for the database of `target` whose issue prefix is `prefix` (chosen by the user). Nothing is
    /// created yet: the database appears at the first write. Fails when the prefix is invalid, is already used
    /// by another database below the root, or differs from the prefix the database already has.
    pub fn database(&self, target: Target, prefix: &str) -> Result<Database> {
        validate_prefix(prefix)?;
        let dir = self.dir_of(&target)?;
        if let Some(meta) = read_meta(&dir) {
            if meta.prefix != prefix {
                return Err(Error::PrefixMismatch { target: target.to_string(), existing: meta.prefix, requested: prefix.to_string() });
            }
        }
        self.check_prefix_free(prefix, &dir, target.kind())?;
        Ok(self.handle(target, prefix.to_string(), dir))
    }

    /// Whether the system or area of `target` could have the prefix `prefix`: it is valid and no database that may not
    /// share it has it (see the prefix rule). Creates nothing; the database's own current prefix is no obstacle.
    pub fn prefix_available(&self, target: &Target, prefix: &str) -> Result<()> {
        validate_prefix(prefix)?;
        let dir = self.dir_of(target)?;
        self.check_prefix_free(prefix, &dir, target.kind())
    }

    /// A handle for a database that already exists, with the prefix it has; `None` when there is none yet.
    pub fn existing(&self, target: Target) -> Result<Option<Database>> {
        let dir = self.dir_of(&target)?;
        Ok(read_meta(&dir).filter(|_| dir.join(".beads").is_dir()).map(|m| self.handle(target, m.prefix, dir)))
    }

    /// The databases that exist now: the general one, the systems', the areas'. They are found by their directories, so the
    /// database of an area no system is in any more is among them.
    pub fn databases(&self) -> Vec<Database> {
        let names = |dir: &str| -> Vec<String> { fs::read_dir(self.inner.root.join(dir)).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect() };
        let systems = names("systems").into_iter().filter_map(|n| Target::system(&n).ok());
        let areas = names("areas").into_iter().filter_map(|n| Target::area(&n).ok());
        std::iter::once(Target::General).chain(systems).chain(areas).filter_map(|t| self.existing(t).ok().flatten()).collect()
    }

    /// Deletes the database of a system with everything next to it (`.beads`, the prefix record and the upload position
    /// of the journal): the directory `<root>/systems/<uuid>`. Returns whether there was one. The prefix is free again
    /// afterwards. Irreversible.
    ///
    /// Refused with [`Error::Busy`] while a command of this process runs on the database (the same write lock the
    /// typed commands take); nothing is removed then. Another process on the same root is not noticed here (the
    /// application has one process per root). The check is the one this library has: whether an agent is "working in"
    /// the database means that a `bd` command of its is running now; an agent that only holds the issue open is not
    /// stopped, and its next command finds no database (it is created again at the next write, empty).
    pub fn remove_system_database(&self, system: &str) -> Result<bool> {
        let target = Target::system(system)?;
        let dir = self.dir_of(&target)?;
        let _init = self.inner.init_lock.lock().expect("init lock");
        let state = self.inner.states.lock().expect("states lock").get(&target).cloned();
        let _turn = match &state {
            Some(s) => match s.lock.try_write() {
                Ok(guard) => Some(guard),
                Err(std::sync::TryLockError::WouldBlock) => return Err(Error::Busy(target.to_string())),
                Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            },
            None => None,
        };
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Error::OutsideRoot { path: dir, root: self.inner.root.clone() }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io_err(format!("cannot look at {}", dir.display()), e)),
        }
        fs::remove_dir_all(&dir).map_err(|e| io_err(format!("cannot remove {}", dir.display()), e))?;
        self.inner.states.lock().expect("states lock").remove(&target);
        drop(_turn);
        Self::note_change(&self.inner);
        Ok(true)
    }

    pub(crate) fn dir_of(&self, target: &Target) -> Result<PathBuf> {
        guard::resolve_inside(&self.inner.root, &self.inner.root.join(target.relative_dir()))
    }

    pub(crate) fn handle(&self, target: Target, prefix: String, dir: PathBuf) -> Database {
        let state = self
            .inner
            .states
            .lock()
            .expect("states lock")
            .entry(target.clone())
            .or_insert_with(|| Arc::new(DbState { lock: RwLock::new(()) }))
            .clone();
        Database { inner: self.inner.clone(), state, target, prefix, dir, actor: None }
    }

    /// Every database directory that exists below the root, with its prefix.
    pub(crate) fn known_databases(&self) -> Vec<(String, PathBuf, String)> {
        let mut dirs = vec![self.inner.root.join("general")];
        for sub in ["systems", "areas"] {
            if let Ok(entries) = fs::read_dir(self.inner.root.join(sub)) {
                dirs.extend(entries.flatten().map(|e| e.path()));
            }
        }
        dirs.into_iter().filter_map(|d| read_meta(&d).map(|m| (m.prefix, d, m.kind))).collect()
    }

    /// The prefix of a system's database is unique within its workspace, which the registry checks (the databases are in
    /// directories named by the system's identifier, so two never meet). The general database and the areas keep a prefix
    /// that is unique everywhere: two systems may share a prefix, a system may not share one with them.
    pub(crate) fn check_prefix_free(&self, prefix: &str, own_dir: &Path, own_kind: &str) -> Result<()> {
        match self.known_databases().into_iter().find(|(p, d, kind)| p == prefix && d != own_dir && (own_kind != "system" || kind != "system")) {
            Some((_, d, _)) => Err(Error::PrefixTaken {
                prefix: prefix.to_string(),
                held_by: d.strip_prefix(&self.inner.root).unwrap_or(&d).display().to_string(),
            }),
            None => Ok(()),
        }
    }
}

pub(crate) fn read_meta(dir: &Path) -> Option<Meta> {
    serde_json::from_slice(&fs::read(dir.join(META_FILE)).ok()?).ok()
}

/// Writes a file so that a reader sees either the old or the new content, never a part.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = fs::File::create(&tmp).map_err(|e| io_err(format!("cannot create {}", tmp.display()), e))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| io_err(format!("cannot write {}", tmp.display()), e))?;
    fs::rename(&tmp, path).map_err(|e| io_err(format!("cannot replace {}", path.display()), e))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(d) = fs::File::open(parent) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Result of the generic entry [`Database::run`].
#[derive(Debug)]
pub struct RunOutput {
    pub stdout: String,
    /// `stdout` parsed as JSON, when it is JSON.
    pub json: Option<Value>,
    /// What `bd` wrote to its standard error (warnings). Redact it before it is shown.
    pub stderr: Captured,
}

/// One database. Cheap to clone; every handle of the same target shares the same lock.
#[derive(Clone)]
pub struct Database {
    pub(crate) inner: Arc<Inner>,
    pub(crate) state: Arc<DbState>,
    pub(crate) target: Target,
    pub(crate) prefix: String,
    pub(crate) dir: PathBuf,
    /// Overrides the actor of the library's configuration for the runs of this handle (see [`Database::as_actor`]).
    actor: Option<String>,
}

impl Database {
    /// A handle of the same database (the same write lock) whose runs record `actor` as the author of changes
    /// (`created_by`, the `actor` of the journal events) instead of the actor of the library's configuration.
    /// `actor` is 1 to 128 characters of letters, digits and `_ . : @ -`.
    pub fn as_actor(&self, actor: &str) -> Result<Database> {
        let ok = !actor.is_empty()
            && actor.len() <= 128
            && actor.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'@' | b'-'));
        if !ok {
            return Err(Error::InvalidName {
                what: "actor",
                value: actor.to_string(),
                reason: "must be 1-128 characters of letters, digits and '_', '.', ':', '@', '-'",
            });
        }
        Ok(Database { actor: Some(actor.to_string()), ..self.clone() })
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The directory of the database (the working directory of `bd`); `.beads` is inside it.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether the database has been created.
    pub fn exists(&self) -> bool {
        self.dir.join(".beads").join("metadata.json").is_file()
    }

    /// Creates the empty database now (the first write does it otherwise). Does nothing when it exists.
    pub fn ensure_created(&self) -> Result<()> {
        let _turn = self.state.lock.write().expect("database lock");
        self.ensure_initialized()
    }

    // ---- typed commands -------------------------------------------------------------------------------------

    pub fn create(&self, new: &NewIssue) -> Result<Issue> {
        if new.title.trim().is_empty() {
            return Err(Error::NotAllowed("an issue needs a title".into()));
        }
        let mut a = vec!["create".to_string(), format!("--title={}", new.title)];
        opt(&mut a, "description", &new.description);
        opt(&mut a, "type", &new.issue_type);
        opt(&mut a, "assignee", &new.assignee);
        opt(&mut a, "acceptance", &new.acceptance);
        opt(&mut a, "design", &new.design);
        if let Some(p) = new.priority {
            a.push(format!("--priority={}", check_priority(p)?));
        }
        if !new.labels.is_empty() {
            a.push(format!("--labels={}", new.labels.join(",")));
        }
        if let Some(parent) = &new.parent {
            validate_issue_id(parent)?;
            a.push(format!("--parent={parent}"));
        }
        if new.no_inherit_labels {
            a.push("--no-inherit-labels".into());
        }
        self.typed_one("create", a, true)
    }

    pub fn show(&self, id: &str) -> Result<Issue> {
        validate_issue_id(id)?;
        self.typed_one("show", vec!["show".into(), "--".into(), id.into()], false)
    }

    /// Without a database yet the list is empty.
    pub fn list(&self, filter: &Filter) -> Result<Vec<Issue>> {
        let mut a = vec!["list".to_string(), "--flat".to_string()];
        if filter.all {
            a.push("--all".into());
        }
        if !filter.status.is_empty() {
            a.push(format!("--status={}", filter.status.join(",")));
        }
        opt(&mut a, "type", &filter.issue_type);
        opt(&mut a, "assignee", &filter.assignee);
        if !filter.labels.is_empty() {
            a.push(format!("--label={}", filter.labels.join(",")));
        }
        a.push(format!("--limit={}", filter.limit.unwrap_or(0)));
        self.typed_many("list", a)
    }

    /// Open issues with no active blocker.
    pub fn ready(&self) -> Result<Vec<Issue>> {
        self.typed_many("ready", vec!["ready".into(), "--limit=0".into()])
    }

    /// Text search over titles and identifiers (all statuses).
    pub fn search(&self, query: &str) -> Result<Vec<Issue>> {
        self.typed_many("search", vec!["search".into(), format!("--query={query}"), "--limit=0".into()])
    }

    pub fn update(&self, id: &str, change: &IssueUpdate) -> Result<Issue> {
        validate_issue_id(id)?;
        let mut a = vec!["update".to_string()];
        opt(&mut a, "title", &change.title);
        opt(&mut a, "description", &change.description);
        opt(&mut a, "status", &change.status);
        opt(&mut a, "type", &change.issue_type);
        opt(&mut a, "assignee", &change.assignee);
        opt(&mut a, "append-notes", &change.append_notes);
        if let Some(p) = change.priority {
            a.push(format!("--priority={}", check_priority(p)?));
        }
        for l in &change.add_labels {
            a.push(format!("--add-label={l}"));
        }
        for l in &change.remove_labels {
            a.push(format!("--remove-label={l}"));
        }
        if change.claim {
            a.push("--claim".into());
        }
        if a.len() == 1 {
            return Err(Error::NotAllowed("nothing to update".into()));
        }
        a.extend(["--".into(), id.into()]);
        self.typed_one("update", a, true)
    }

    /// Takes the issue for the actor of this library: assignee, status `in_progress`.
    pub fn claim(&self, id: &str) -> Result<Issue> {
        self.update(id, &IssueUpdate { claim: true, ..Default::default() })
    }

    /// Appends a note to the notes of the issue.
    pub fn note(&self, id: &str, text: &str) -> Result<Issue> {
        self.update(id, &IssueUpdate { append_notes: Some(text.to_string()), ..Default::default() })
    }

    pub fn close(&self, id: &str, reason: &str) -> Result<Issue> {
        validate_issue_id(id)?;
        self.typed_one("close", vec!["close".into(), format!("--reason={reason}"), "--".into(), id.into()], true)
    }

    /// `issue` depends on `depends_on` (`kind` is a dependency type such as `blocks` (default), `related`,
    /// `parent-child`, `discovered-from`).
    pub fn dep_add(&self, issue: &str, depends_on: &str, kind: Option<&str>) -> Result<()> {
        validate_issue_id(issue)?;
        validate_issue_id(depends_on)?;
        let mut a = vec!["dep".to_string(), "add".to_string()];
        opt(&mut a, "type", &kind.map(str::to_string));
        a.extend(["--".into(), issue.into(), depends_on.into()]);
        self.run(&a).map(|_| ())
    }

    // ---- generic entry --------------------------------------------------------------------------------------

    /// Runs one `bd` command given as an argument vector (no shell). Only the subcommands and flags of the allow
    /// list are accepted (see the module `allow`); anything else is refused by name before `bd` starts.
    pub fn run(&self, argv: &[String]) -> Result<RunOutput> {
        let checked = allow::check(argv)?;
        // `--json` goes right behind the subcommand words: after a bare `--` it would be an argument.
        let mut args: Vec<String> = argv.to_vec();
        args.insert(checked.rule.path.len(), "--json".into());
        let sub = checked.rule.path.join(" ");
        let raw = if checked.rule.write { self.write(&args)? } else { self.read(&args)? };
        let raw = ok_or_failed(&sub, raw)?;
        let json = serde_json::from_str(&raw.stdout).ok();
        Ok(RunOutput { stdout: raw.stdout, json, stderr: raw.stderr })
    }

    pub(crate) fn state_lock(&self) -> &RwLock<()> {
        &self.state.lock
    }

    // ---- plumbing -------------------------------------------------------------------------------------------

    fn typed_one(&self, sub: &str, args: Vec<String>, write: bool) -> Result<Issue> {
        let mut args = args;
        args.insert(1, "--json".into());
        let raw = if write { self.write(&args)? } else { self.read(&args)? };
        let raw = ok_or_failed(sub, raw)?;
        parse_issues(sub, &raw.stdout)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::Parse { subcommand: sub.to_string(), detail: "no issue in the output".into() })
    }

    fn typed_many(&self, sub: &str, args: Vec<String>) -> Result<Vec<Issue>> {
        let mut args = args;
        args.insert(1, "--json".into());
        self.check_location()?;
        if !self.exists() {
            return Ok(Vec::new());
        }
        let raw = ok_or_failed(sub, self.read(&args)?)?;
        parse_issues(sub, &raw.stdout)
    }

    /// A write: waits for its turn, creates the database when this is the first write, runs.
    pub(crate) fn write(&self, args: &[String]) -> Result<RawOutput> {
        let raw = {
            let _turn = self.state.lock.write().expect("database lock");
            self.ensure_initialized()?;
            self.exec(args, false)?
        };
        if raw.code == Some(0) {
            Beads::note_change(&self.inner);
        }
        Ok(raw)
    }

    /// A read: shares the lock with other reads, never runs together with a write.
    pub(crate) fn read(&self, args: &[String]) -> Result<RawOutput> {
        let _shared = self.state.lock.read().expect("database lock");
        if !self.exists() {
            return Err(Error::NoDatabase(self.target.to_string()));
        }
        self.exec(args, true)
    }

    /// Runs `bd` after the location checks. The caller holds the lock.
    pub(crate) fn exec(&self, args: &[String], readonly: bool) -> Result<RawOutput> {
        self.check_location()?;
        let mut full: Vec<String> = vec!["--sandbox".into()];
        if readonly {
            full.push("--readonly".into());
        }
        full.extend_from_slice(args);
        self.inner.process.run(&self.dir, &full, None, self.actor.as_deref())
    }

    /// The proof, before every run, that the database lies inside the data root and that no path on the way is a
    /// symbolic link (to the outside or to another database).
    pub(crate) fn check_location(&self) -> Result<()> {
        guard::resolve_inside(&self.inner.root, &self.dir)?;
        for inner in [".beads", ".beads/embeddeddolt"] {
            let p = self.dir.join(inner);
            if fs::symlink_metadata(&p).is_ok() {
                guard::resolve_inside(&self.inner.root, &p)?;
            }
        }
        Ok(())
    }

    /// Creates the database at the first write. The caller holds the write lock.
    pub(crate) fn ensure_initialized(&self) -> Result<()> {
        if self.exists() {
            return Ok(());
        }
        self.check_location()?;
        let _creating = self.inner.init_lock.lock().expect("init lock");
        {
            // The mutex above serialises the threads of this process; the lock file serialises processes (a second
            // window, the test driver, a tool run next to the application). It is held from the check of the prefix
            // until the prefix is claimed by the file of the database, so two processes cannot both see it free.
            // The operating system releases it when the process dies.
            let lock = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(self.inner.root.join(PREFIX_LOCK))
                .map_err(|e| io_err("cannot open the prefix lock file", e))?;
            lock.lock().map_err(|e| io_err("cannot lock the prefix lock file", e))?;
            // Again under the lock: another target may have taken the prefix since `Beads::database`.
            let beads = Beads { inner: self.inner.clone() };
            beads.check_prefix_free(&self.prefix, &self.dir, self.target.kind())?;
            fs::create_dir_all(&self.dir).map_err(|e| io_err(format!("cannot create {}", self.dir.display()), e))?;
            self.check_location()?;
            let meta = Meta { format: 1, prefix: self.prefix.clone(), kind: self.target.kind().to_string() };
            atomic_write(&self.dir.join(META_FILE), &serde_json::to_vec_pretty(&meta).expect("meta"))?;
        }

        let result = self.initialize();
        if result.is_err() {
            // A half-made database must not hold the prefix; the directory is ours and was checked above.
            if self.check_location().is_ok() {
                let _ = fs::remove_file(self.dir.join(META_FILE));
                if !self.exists() {
                    let _ = fs::remove_dir_all(self.dir.join(".beads"));
                }
            }
        }
        result
    }

    fn initialize(&self) -> Result<()> {
        // `bd init` is not on the allow list; this is the only place that runs it. Outside git: with BEADS_DIR
        // set, `bd init` does not run `git init` or commit anything (checked on 1.3.4).
        let init = ["init", "-p", &self.prefix, "--non-interactive", "--skip-agents", "--skip-hooks"].map(String::from);
        ok_or_failed("init", self.exec(&init, false)?)?;
        // The event journal (read later for the upload) and no git operations of any kind.
        for (key, value) in [("events-journal", "true"), ("no-git-ops", "true")] {
            let set = ["config".to_string(), "set".into(), key.into(), value.into()];
            ok_or_failed("config set", self.exec(&set, false)?)?;
        }
        self.ensure_journal_retention()?;
        // The setting must be in the file of the database: the environment variable would hide a failed `config set`.
        let saved = fs::read_to_string(self.dir.join(".beads").join("config.yaml")).unwrap_or_default();
        if !saved.lines().any(|l| l.trim() == "events-journal: true") {
            return Err(Error::Parse { subcommand: "config set".into(), detail: "the event journal could not be switched on".into() });
        }
        Ok(())
    }
}

fn opt(args: &mut Vec<String>, flag: &str, value: &Option<String>) {
    if let Some(v) = value {
        args.push(format!("--{flag}={v}"));
    }
}

fn check_priority(p: u8) -> Result<u8> {
    if p <= 4 {
        Ok(p)
    } else {
        Err(Error::NotAllowed(format!("priority {p} is out of range 0-4")))
    }
}

pub(crate) fn ok_or_failed(subcommand: &str, raw: RawOutput) -> Result<RawOutput> {
    if raw.code == Some(0) {
        Ok(raw)
    } else {
        Err(Error::Failed { subcommand: subcommand.to_string(), code: raw.code, stderr: raw.stderr })
    }
}
