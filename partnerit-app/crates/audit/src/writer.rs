//! The single writer of a log file.

use crate::chain;
use crate::error::{AuditError, LogFailure};
use crate::model::{Context, CoreContext, Event, Reach, Reached, SecretRoute};
use crate::redact::{format_rfc3339_millis, Clock, Redactor};
use crate::verify::{walk, walk_from, Head, Start, Trailing};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Written after a torn fragment that does not end in a newline, before the recovery record.
const SEPARATOR: &[u8] = b"\0\n";

/// The shortest time between two attempts to go on after a failure.
const RETRY: Duration = Duration::from_secs(5);
/// The interval grows up to this many times [`RETRY`] while nobody asks for a record.
const RETRY_GROWS: u32 = 6;
/// How long a call that finds the log failed waits for the attempt it asked for. Short: an agent's hook has a time limit.
const RETRY_WAIT: Duration = Duration::from_secs(1);

/// Settings of a writer.
#[derive(Debug, Clone)]
pub struct WriterConfig {
    /// Id of this device; part of the genesis value and of every record.
    pub device_id: String,
}

/// What [`Writer::append`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appended {
    /// Sequence number of the record that carries the event.
    pub seq: u64,
    /// Its hash.
    pub hash: String,
}

/// A place in the file right after a record (or its start).
#[derive(Clone)]
struct Point {
    head: Head,
    /// Length of the file up to there.
    end: u64,
}

struct Inner {
    /// The last record written.
    point: Point,
}

/// Runs `f`, which may wait for the disk, also for one that another thread's record waits for. In a task of a multi-threaded
/// tokio runtime the worker's other work goes to another thread first: the worker may be the one that drives the runtime's
/// sockets and timers, and while it waited no hook of any agent was read (job-ir23). Elsewhere it only runs `f`.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        // `block_in_place` panics on the other kind.
        Ok(rt) if rt.runtime_flavor() == RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// What puts the written records on disk.
type SyncFn = Arc<dyn Fn(&File) -> std::io::Result<()> + Send + Sync>;
/// What writes the lines to the file.
type WriteFn = Arc<dyn Fn(&File, &[u8]) -> std::io::Result<()> + Send + Sync>;

/// What the calls and the thread that syncs share, besides the lock that orders the records ([`Log::inner`]; whoever takes both
/// takes that one first).
struct State {
    /// The last record written, and the last one known to be on disk.
    written: Point,
    synced: Point,
    /// Present while the log cannot be written.
    failure: Option<Failure>,
    /// Records that a failed sync leaves unconfirmed, for the calls that wait for one of them.
    doubt: Option<Doubt>,
    /// Counts the ended attempts to go on.
    attempts: u64,
    /// The failure changed and the listeners were not told yet.
    tell: bool,
    closing: bool,
    retry: Duration,
    sync: SyncFn,
    write: WriteFn,
}

struct Failure {
    info: LogFailure,
    /// A sync failed. Nothing is synced after it but by an attempt to go on: the system reports such an error once and may then drop
    /// the data, so a later success would say nothing about the records before.
    sync_failed: bool,
    refused: u64,
    /// When the last attempt began (the failure itself, at first), and how many there were.
    last: Instant,
    tried: u32,
    /// A call wants a record now.
    asked: bool,
    /// [`Writer::retry_now`]: do not wait for the interval.
    now: bool,
    /// The whole file was read and verified since the failure.
    verified: bool,
}

/// Sequence numbers `from..=to`; `to` is [`u64::MAX`] while the log is failed.
struct Doubt {
    from: u64,
    to: u64,
    info: LogFailure,
}

/// Why an attempt to go on ended without success.
enum Stop {
    Io(&'static str, std::io::Error),
    /// The file is not the one the writer wrote.
    Changed(String),
}

impl State {
    fn sync_failed(&self) -> bool {
        self.failure.as_ref().is_some_and(|f| f.sync_failed)
    }

    /// Enters or updates the failure. `since` is the time of the first one.
    fn fail(&mut self, stop: &Stop, now: String, path: &Path) {
        let (code, operation, reason, retrying) = match stop {
            Stop::Io(operation, e) => (LogFailure::code_of(e.kind()), *operation, e.to_string(), true),
            Stop::Changed(why) => ("log_changed", "check", why.clone(), false),
        };
        let since = self.failure.as_ref().map_or(now, |f| f.info.since.clone());
        let info = LogFailure { code, operation, reason, since, retrying };
        let first = self.failure.is_none();
        let f = self.failure.get_or_insert_with(|| Failure {
            info: info.clone(),
            sync_failed: false,
            refused: 0,
            last: Instant::now(),
            tried: 0,
            asked: false,
            now: false,
            verified: false,
        });
        self.tell |= first || f.info != info;
        f.info = info.clone();
        if operation == "sync" {
            f.sync_failed = true;
            // An earlier doubt of the same failure begins earlier and stays.
            if self.doubt.as_ref().is_none_or(|d| d.to != u64::MAX) {
                self.doubt = Some(Doubt { from: self.synced.head.last_seq + 1, to: u64::MAX, info });
            }
        }
        // Said when it begins and when it becomes final, not at every attempt.
        if first || !retrying {
            let why = &self.failure.as_ref().expect("just set").info;
            eprintln!("[PartnerIT] the audit log {} cannot be written ({operation}): {why}. No record is accepted until then.", path.display());
        }
    }
}

/// The file with the lock that keeps a second writer out, from the open until its last owner lets it go: the writer and its thread have
/// ended then, the last sync included.
struct LockedFile(File);

impl std::ops::Deref for LockedFile {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for LockedFile {
    /// Closing alone is not enough: the lock belongs to the open file, and a child process that another thread is starting has a
    /// copy of the descriptor between `fork` and `exec`. An explicit unlock ends it for every copy. On Windows the share mode ends with the
    /// handle, which no child inherits.
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = self.0.unlock();
    }
}

/// The file, its chain and what is known about the disk; shared by the [`Writer`] and its thread.
struct Log {
    /// Orders the records: held while one batch is written.
    inner: Mutex<Inner>,
    state: Mutex<State>,
    changed: Condvar,
    file: LockedFile,
    path: PathBuf,
    redactor: Arc<dyn Redactor>,
    clock: Arc<dyn Clock>,
    device_id: String,
    /// `data.context.core` of every record, when the log is a core's.
    core: Option<serde_json::Value>,
    listeners: Mutex<Vec<Listener>>,
}

/// Told that the failure began, changed or ended.
type Listener = Box<dyn Fn() + Send + Sync>;

impl Log {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn wait_on<'a>(&self, s: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed.wait(s).unwrap_or_else(|p| p.into_inner())
    }

    fn now(&self) -> String {
        format_rfc3339_millis(self.clock.now())
    }

    fn fail(&self, stop: &Stop) {
        self.state().fail(stop, self.now(), &self.path);
        self.changed.notify_all();
    }

    /// Waits until the record `seq` is on disk.
    fn wait(&self, seq: u64) -> Result<(), AuditError> {
        blocking(|| {
            let mut s = self.state();
            loop {
                if let Some(d) = s.doubt.as_ref().filter(|d| (d.from..=d.to).contains(&seq)) {
                    return Err(AuditError::Failed(d.info.clone()));
                }
                if s.synced.head.last_seq >= seq {
                    return Ok(());
                }
                s = self.wait_on(s);
            }
        })
    }

    /// The lock for writing, or the refusal while the log is failed. A call that comes when the next attempt is due asks for it and
    /// waits a moment for its result.
    fn lock(&self) -> Result<MutexGuard<'_, Inner>, AuditError> {
        self.refused_while_failed(true)?;
        let Ok(inner) = self.inner.lock() else {
            // A panic while a record was written: what is in the file is not known, like after a failed write.
            self.inner.clear_poison();
            self.fail(&Stop::Io("write", std::io::Error::other("the program stopped in the middle of a record")));
            return Err(self.refused_while_failed(false).err().unwrap_or_else(|| AuditError::Io(std::io::Error::other("the audit log was interrupted"))));
        };
        // Again, now that no other write can fail: an attempt to go on relies on it that nobody writes after the failure.
        self.refused_while_failed(false)?;
        Ok(inner)
    }

    fn refused_while_failed(&self, ask: bool) -> Result<(), AuditError> {
        let mut s = self.state();
        let retry = s.retry;
        let Some(f) = s.failure.as_mut() else { return Ok(()) };
        if ask && f.info.retrying && !f.asked && f.last.elapsed() >= retry {
            f.asked = true;
            s = self.wait_for_attempt(s, RETRY_WAIT);
        }
        match s.failure.as_mut() {
            None => Ok(()),
            Some(f) => {
                f.refused += 1;
                Err(AuditError::Failed(f.info.clone()))
            }
        }
    }

    /// Wakes the thread and waits, at most `limit`, until an attempt has ended.
    fn wait_for_attempt<'a>(&'a self, s: MutexGuard<'a, State>, limit: Duration) -> MutexGuard<'a, State> {
        let before = s.attempts;
        self.changed.notify_all();
        blocking(|| self.changed.wait_timeout_while(s, limit, |s| s.failure.is_some() && s.attempts == before).unwrap_or_else(|p| p.into_inner()).0)
    }

    /// The one thread of a writer. It syncs outside the lock of the records, so a record can be written while the disk is still busy
    /// with the earlier ones, and one sync serves every record written before it began. While the log is failed it tries to go on.
    fn run(&self) {
        let mut s = self.state();
        loop {
            if std::mem::take(&mut s.tell) {
                // Here and not in the call that failed: that one may hold locks a listener needs.
                drop(s);
                for l in self.listeners.lock().unwrap_or_else(|p| p.into_inner()).iter() {
                    l();
                }
                s = self.state();
                continue;
            }
            if s.written.end != s.synced.end && !s.sync_failed() {
                let (target, sync) = (s.written.clone(), s.sync.clone());
                drop(s);
                let result = sync(&self.file);
                if let Err(e) = result {
                    self.fail(&Stop::Io("sync", e));
                    s = self.state();
                } else {
                    s = self.state();
                    s.synced = target;
                    self.changed.notify_all();
                }
                continue;
            }
            if s.closing {
                return;
            }
            let retry = s.retry;
            let Some(f) = s.failure.as_mut().filter(|f| f.info.retrying) else {
                s = self.wait_on(s);
                continue;
            };
            let interval = match (f.now, f.asked) {
                (true, _) => Duration::ZERO,
                (_, true) => retry,
                _ => retry * (f.tried + 1).min(RETRY_GROWS),
            };
            if let Some(left) = interval.checked_sub(f.last.elapsed()).filter(|d| !d.is_zero()) {
                s = self.changed.wait_timeout(s, left).unwrap_or_else(|p| p.into_inner()).0;
                continue;
            }
            f.last = Instant::now();
            f.tried += 1;
            (f.asked, f.now) = (false, false);
            drop(s);
            if let Err(stop) = self.go_on() {
                self.fail(&stop);
            }
            s = self.state();
            s.attempts += 1;
            self.changed.notify_all();
        }
    }

    /// One attempt to go on after a failure (see the crate, "After a failed write or sync"). Only the thread calls it, while `failure` is
    /// set, so nobody else writes: a call that passed the check before the failure ended with the first lock of `inner` here.
    fn go_on(&self) -> Result<(), Stop> {
        let written = self.inner.lock().map(|i| i.point.clone()).unwrap_or_else(|p| {
            self.inner.clear_poison();
            p.into_inner().point.clone()
        });
        let (verified, synced, sync) = {
            let s = self.state();
            (s.failure.as_ref().is_some_and(|f| f.verified), s.synced.clone(), s.sync.clone())
        };
        let read = |e| Stop::Io("check", e);
        self.same_file(written.end)?;
        let start = match verified {
            true => Start { head: synced.head, offset: synced.end, device: Some(self.device_id.clone()) },
            false => Start::default(),
        };
        // Through the handle that holds the lock. Its position is nobody else's: writes go to the end of the file.
        let scan = walk_from(&*self.file, start, Some(&written.head)).map_err(read)?;
        if let Some(p) = scan.problem.as_ref().filter(|_| scan.trailing.is_none()) {
            return Err(Stop::Changed(format!("the audit log is damaged at byte {} ({:?})", p.offset, p.kind)));
        }
        if !scan.expected_met {
            return Err(Stop::Changed(format!("the audit log no longer holds its record {}", written.head.last_seq)));
        }
        if scan.device.as_ref().is_some_and(|d| *d != self.device_id) {
            return Err(Stop::Changed("the audit log is another device's".into()));
        }
        if let Some(f) = self.state().failure.as_mut() {
            f.verified = true;
        }
        // Before anything is written, so a disk that still refuses gets no new line at every attempt.
        sync(&self.file).map_err(|e| Stop::Io("sync", e))?;

        let last_seq = scan.head.last_seq;
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.point = Point { head: scan.head, end: scan.len };
        let mut resumed = {
            let s = self.state();
            let Some(f) = &s.failure else { return Ok(()) };
            let doubt = s.doubt.as_ref().filter(|d| d.to == u64::MAX && d.from <= last_seq);
            Event::LogResumed {
                failed_at: f.info.since.clone(),
                operation: f.info.operation.into(),
                reason: f.info.reason.clone(),
                refused: f.refused,
                unconfirmed_from: doubt.map(|d| d.from),
                unconfirmed_to: doubt.map(|_| last_seq),
            }
        };
        resumed.redact_texts(&mut |_, text| self.redactor.redact(text).text);
        let (lead, mut events) = scan.trailing.map(recovered).unwrap_or_default();
        events.push(resumed);
        self.write_batch(&mut inner, &Context::default(), events, lead).map_err(|e| match e {
            AuditError::Io(e) => Stop::Io("write", e),
            e => Stop::Io("write", std::io::Error::other(e.to_string())),
        })?;
        drop(inner);
        sync(&self.file).map_err(|e| Stop::Io("sync", e))?;

        let mut s = self.state();
        s.synced = s.written.clone();
        if let Some(d) = s.doubt.as_mut().filter(|d| d.to == u64::MAX) {
            d.to = last_seq;
        }
        let refused = s.failure.take().map_or(0, |f| f.refused);
        s.tell = true;
        eprintln!("[PartnerIT] the audit log {} is written again; {refused} records were refused meanwhile.", self.path.display());
        Ok(())
    }

    /// The path still names the open file, and the file still has the `end` bytes that were written.
    fn same_file(&self, end: u64) -> Result<(), Stop> {
        let read = |e| Stop::Io("check", e);
        let own = self.file.metadata().map_err(read)?;
        // On Windows the share mode of the handle refuses a rename and a deletion.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            match std::fs::metadata(&self.path) {
                Ok(m) if (m.dev(), m.ino()) == (own.dev(), own.ino()) => {}
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(read(e)),
                _ => return Err(Stop::Changed("the audit log was replaced or removed while PartnerIT had it open".into())),
            }
        }
        if own.len() < end {
            return Err(Stop::Changed(format!("the audit log is shorter than what was written to it ({} of {end} bytes)", own.len())));
        }
        Ok(())
    }
}

/// What a fragment at the end of the file needs: the bytes to write first and the event that describes it.
///
/// The fragment stays byte for byte. If it does not end with a newline, the separator NUL + newline is added so
/// that the recovery record starts on its own line; the separator is part of the fragment as far as the
/// digest is concerned. The NUL matters: a crash can cut a record exactly before its newline, and a bare
/// newline would turn that fragment into a valid-looking record with a sequence number the recovery
/// record then repeats.
fn recovered(tail: Trailing) -> (&'static [u8], Vec<Event>) {
    let mut region = tail.bytes;
    let lead: &[u8] = if region.last() == Some(&b'\n') { b"" } else { SEPARATOR };
    region.extend_from_slice(lead);
    (lead, vec![Event::LogRecovered { offset: tail.offset, length: region.len() as u64, sha256: chain::sha256_hex(&region) }])
}

/// Told every event a writer has written.
type Observer = Box<dyn Fn(&Event) + Send + Sync>;

/// Appends records to one log file. Share it between threads with `Arc`.
///
/// There is exactly one writer per file: appends are serialised inside the process, and a second writer (another
/// process or another `Writer` in this one) is refused with [`AuditError::Locked`]: by an exclusive advisory lock on
/// Unix, by the share mode of the writer's handle on Windows (see the crate). Either lives as long as the `Writer`.
pub struct Writer {
    log: Arc<Log>,
    /// Ends with the writer ([`Drop`]).
    thread: Option<JoinHandle<()>>,
    observers: Mutex<Vec<Observer>>,
}

impl Writer {
    /// Opens (creating if needed) the log at `path`. The parent directory must exist.
    ///
    /// An existing file is verified first. A damaged tail (a torn last line) is left in place and described by a
    /// recovery record; damage anywhere else makes this fail with [`AuditError::Corrupt`] and leaves the file alone.
    ///
    /// The redactor is required: there is no way to write free text without it.
    pub fn open(
        path: impl AsRef<Path>,
        config: WriterConfig,
        redactor: Arc<dyn Redactor>,
        clock: Arc<dyn Clock>,
    ) -> Result<Writer, AuditError> {
        Writer::open_inner(path.as_ref(), config, None, redactor, clock)
    }

    /// [`Writer::open`] for the log of a core: every record it writes, the recovery record of a torn tail included,
    /// carries `core` in `data.context.core`.
    pub fn open_for_core(
        path: impl AsRef<Path>,
        config: WriterConfig,
        core: CoreContext,
        redactor: Arc<dyn Redactor>,
        clock: Arc<dyn Clock>,
    ) -> Result<Writer, AuditError> {
        let core = serde_json::to_value(core).map_err(AuditError::Encode)?;
        Writer::open_inner(path.as_ref(), config, Some(core), redactor, clock)
    }

    fn open_inner(
        path: &Path,
        config: WriterConfig,
        core: Option<serde_json::Value>,
        redactor: Arc<dyn Redactor>,
        clock: Arc<dyn Clock>,
    ) -> Result<Writer, AuditError> {
        let path = path.to_path_buf();
        let existed = path.exists();
        let mut opts = OpenOptions::new();
        opts.read(true).append(true).create(true);
        // Owner-only permissions. On Windows the file inherits the ACL of its directory; the application keeps the
        // log in the per-user data directory, which is not readable by other users. No extra ACL is set here.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        // Windows: others may read, nobody else may write (see the crate). A byte-range lock (`File::try_lock`) is
        // mandatory there and refused the verification's own read below (os error 33).
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut opts, FILE_SHARE_READ);
        let file = match opts.open(&path) {
            Ok(f) => f,
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => return Err(AuditError::Locked(path)),
            Err(e) => return Err(e.into()),
        };
        #[cfg(unix)]
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(AuditError::Locked(path)),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let file = LockedFile(file);
        if !existed {
            sync_parent_dir(&path);
        }

        let scan = walk(&path, None)?;
        if let Some(problem) = scan.problem.clone() {
            if scan.trailing.is_none() {
                return Err(AuditError::Corrupt(problem));
            }
        }
        if let Some(found) = &scan.device {
            if *found != config.device_id {
                return Err(AuditError::DeviceMismatch { file: found.clone(), configured: config.device_id });
            }
        }

        let point = Point { head: scan.head, end: scan.len };
        let state = State {
            written: point.clone(),
            synced: point.clone(),
            failure: None,
            doubt: None,
            attempts: 0,
            tell: false,
            closing: false,
            retry: RETRY,
            sync: Arc::new(File::sync_data),
            write: Arc::new(|mut f, bytes| f.write_all(bytes)),
        };
        let log = Arc::new(Log {
            inner: Mutex::new(Inner { point }),
            state: Mutex::new(state),
            changed: Condvar::new(),
            file,
            path,
            redactor,
            clock,
            device_id: config.device_id,
            core,
            listeners: Mutex::default(),
        });
        let thread = {
            let log = log.clone();
            std::thread::Builder::new().name("audit-sync".into()).spawn(move || log.run())?
        };
        let writer = Writer { log, thread: Some(thread), observers: Mutex::default() };
        if let Some(tail) = scan.trailing {
            let (lead, events) = recovered(tail);
            let written = writer.log.write_batch(&mut *writer.log.lock()?, &Context::default(), events, lead)?;
            writer.log.wait(written.last)?;
        }
        Ok(writer)
    }

    /// The current head: the last record written, which may not be on disk yet ([`Writer::append_written`]).
    pub fn head(&self) -> Head {
        self.log.inner.lock().unwrap_or_else(|p| p.into_inner()).point.head.clone()
    }

    /// Path of the log file.
    pub fn path(&self) -> &Path {
        &self.log.path
    }

    /// Why the log cannot be written now; `None` while it works.
    pub fn failure(&self) -> Option<LogFailure> {
        self.log.state().failure.as_ref().map(|f| f.info.clone())
    }

    /// `listener` is called whenever [`Writer::failure`] changed (begins, has another reason, ends), in the writer's own thread, so it
    /// may take locks that a caller of [`Writer::append`] holds. It must not append and must not wait.
    pub fn on_failure_change(&self, listener: impl Fn() + Send + Sync + 'static) {
        self.log.listeners.lock().unwrap_or_else(|p| p.into_inner()).push(Box::new(listener));
    }

    /// Tries at once to go on after a failure (a person asked for it) and waits, at most `limit`, for the result: what
    /// [`Writer::failure`] says then. Does nothing while the log works, or when it is failed for good.
    pub fn retry_now(&self, limit: Duration) -> Option<LogFailure> {
        let mut s = self.log.state();
        if let Some(f) = s.failure.as_mut().filter(|f| f.info.retrying) {
            f.now = true;
            s = self.log.wait_for_attempt(s, limit);
        }
        s.failure.as_ref().map(|f| f.info.clone())
    }

    /// `observer` is told every event appended from now on, redacted, once the call that appends it has done what it promises
    /// (on disk, or written) and in the caller's thread: for a part of the application that follows what another part only records. It must be quick and must not append.
    pub fn observe(&self, observer: impl Fn(&Event) + Send + Sync + 'static) {
        self.observers.lock().unwrap_or_else(|p| p.into_inner()).push(Box::new(observer));
    }

    /// Redacts the free text of `event`, then appends it (and one secret-detected record for each redactor hit),
    /// flushes and syncs the file, and returns. The record is on disk when this returns. A record that is too long for a
    /// line is written shortened, with the length and the hash of what it was, and the call then fails with
    /// [`AuditError::RecordTooLong`].
    pub fn append(&self, ctx: &Context, event: Event) -> Result<Appended, AuditError> {
        self.append_as(ctx, event, true)
    }

    /// [`Writer::append`] that returns once the record is written, without waiting for the disk: for a caller with a time
    /// limit of its own, whose record is not a person's decision (see the crate, "Durability"). The record has its place in the
    /// chain, every reader sees it, and it outlives the process; only a power cut or a crash of the system before the
    /// sync that begins at once can lose it. A failed write is an error here, as with [`Writer::append`]; a failed sync
    /// makes the later calls fail with [`AuditError::Failed`] until the writer has recovered, and its record of that names this one as unconfirmed.
    pub fn append_written(&self, ctx: &Context, event: Event) -> Result<Appended, AuditError> {
        self.append_as(ctx, event, false)
    }

    fn append_as(&self, ctx: &Context, mut event: Event, durable: bool) -> Result<Appended, AuditError> {
        let mut hits: Vec<(&'static str, crate::redact::Hit)> = Vec::new();
        event.redact_texts(&mut |field, text| {
            let r = self.log.redactor.redact(text);
            hits.extend(r.hits.into_iter().map(|h| (field, h)));
            r.text
        });
        let written = event.clone();
        let mut events = vec![event];
        for (field, hit) in hits {
            events.push(Event::SecretDetected {
                rule: hit.rule,
                route: SecretRoute::AuditField,
                field: Some(field.to_string()),
                position: hit.position as u64,
                length: hit.length as u64,
                // The text was replaced before it was hashed or written, so it did not reach the disk through this
                // log; the writer cannot know about the model or the host.
                reached: Reached { model: Reach::Unknown, host: Reach::Unknown, disk: Reach::No },
                format: hit.format,
            });
        }
        // The lock ends with this statement: nobody waits for the disk with it.
        let batch = {
            let mut inner = self.log.lock()?;
            match self.log.write_batch(&mut inner, ctx, events, b"") {
                Err(AuditError::Io(e)) => {
                    // The file may now end in a partial line. Entered under the lock, so no other call writes after it.
                    self.log.fail(&Stop::Io("write", e));
                    return Err(self.log.refused_while_failed(false).err().expect("the lock is held, so nothing ended the failure"));
                }
                r => r?,
            }
        };
        if durable {
            self.log.wait(batch.last)?;
        }
        if let Some(len) = batch.too_long {
            // The log has the shortened record; the caller learns that it is not the one it gave, so an action that may
            // only happen with its full record (the use of an approval) still does not happen.
            return Err(AuditError::RecordTooLong { len });
        }
        for o in self.observers.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            o(&written);
        }
        Ok(batch.first)
    }

    /// Replaces what syncs the file, for a test with a slow or a failing disk. Absent from release builds: only
    /// `[dev-dependencies]` name the feature.
    #[cfg(any(test, feature = "test-sync"))]
    pub fn set_sync(&self, sync: impl Fn(&File) -> std::io::Result<()> + Send + Sync + 'static) {
        self.log.state().sync = Arc::new(sync);
    }

    /// Replaces what writes to the file, for a test with a full disk. Absent from release builds like [`Writer::set_sync`].
    #[cfg(any(test, feature = "test-sync"))]
    pub fn set_write(&self, write: impl Fn(&File, &[u8]) -> std::io::Result<()> + Send + Sync + 'static) {
        self.log.state().write = Arc::new(write);
    }

    /// Replaces the shortest time between two attempts to go on. Absent from release builds like [`Writer::set_sync`].
    #[cfg(any(test, feature = "test-sync"))]
    pub fn set_retry(&self, interval: Duration) {
        self.log.state().retry = interval;
        self.log.changed.notify_all();
    }
}

impl Log {
    /// Builds the lines of all events, writes them with one `write_all` and has them synced. [`AuditError::Io`] only when that write failed.
    fn write_batch(
        &self,
        inner: &mut Inner,
        ctx: &Context,
        events: Vec<Event>,
        lead: &[u8],
    ) -> Result<Batch, AuditError> {
        let ts = format_rfc3339_millis(self.clock.now());
        let mut buf: Vec<u8> = lead.to_vec();
        let mut seq = inner.point.head.last_seq;
        let mut prev = if seq == 0 { chain::genesis_hash(&self.device_id) } else { inner.point.head.last_hash.clone() };
        let mut first: Option<Appended> = None;
        let mut too_long = None;
        for event in &events {
            seq += 1;
            let (kind, data) = event.wire().map_err(AuditError::Encode)?;
            let (mut line, mut hash) = chain::seal(&self.body(seq, &prev, &ts, ctx, &kind, data)?);
            if line.len() + 1 > crate::MAX_LINE_LEN {
                too_long.get_or_insert(line.len() + 1);
                let (kind, data) = event.wire().map_err(AuditError::Encode)?;
                let data = shortened(data).map_err(AuditError::Encode)?;
                (line, hash) = chain::seal(&self.body(seq, &prev, &ts, ctx, &kind, data)?);
                if line.len() + 1 > crate::MAX_LINE_LEN {
                    // The context itself is that long. Nothing has been written yet: the batch is built in memory first.
                    return Err(AuditError::RecordTooLong { len: line.len() + 1 });
                }
            }
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
            first.get_or_insert_with(|| Appended { seq, hash: hash.clone() });
            prev = hash;
        }
        let write = self.state().write.clone();
        write(&self.file, &buf)?;
        inner.point = Point { head: Head { count: seq, last_seq: seq, last_hash: prev }, end: inner.point.end + buf.len() as u64 };
        self.state().written = inner.point.clone();
        self.changed.notify_all();
        let first = first.expect("a batch has at least one event");
        Ok(Batch { first, last: seq, too_long })
    }

    fn body(&self, seq: u64, prev: &str, ts: &str, ctx: &Context, kind: &str, mut data: serde_json::Value) -> Result<String, AuditError> {
        fn js<T: serde::Serialize>(v: &T) -> Result<String, AuditError> {
            serde_json::to_string(v).map_err(AuditError::Encode)
        }
        // The session's server (see `crate::server`): the host id fills `host` only when the caller named none.
        let bound = ctx.session_key.as_deref().and_then(crate::server::server_of);
        let mut host_id = ctx.host_id.clone();
        let mut changed = false;
        if let serde_json::Value::Object(fields) = &mut data {
            if self.core.is_some() || bound.is_some() {
                let context = fields.entry("context").or_insert_with(|| serde_json::Value::Object(Default::default()));
                if let serde_json::Value::Object(context) = context {
                    if let Some(core) = &self.core {
                        context.insert("core".into(), core.clone());
                    }
                    if let Some(server) = &bound {
                        // The other side can choose the name (a page's host), so it goes through the redactor like the
                        // free text of the event: a secret in it must not cost the record its content on the server.
                        context.insert("server".into(), serde_json::Value::String(self.redactor.redact(&server.label).text));
                    }
                    changed = true;
                }
            }
        }
        if changed {
            // The keys stay sorted at every depth (see `Event::wire`).
            data.sort_all_objects();
        }
        if host_id.is_none() {
            host_id = bound.and_then(|s| s.host_id);
        }
        let mut s = String::with_capacity(256);
        // `write!` into a String cannot fail.
        let _ = write!(
            s,
            "{{\"v\":{},\"seq\":{seq},\"prev\":\"{prev}\",\"ts\":\"{ts}\",\"device\":{},\"user\":{},\
             \"conversation\":{},\"system\":{},\"host\":{},\"session\":{},\"kind\":{},\"data\":{}",
            chain::FORMAT_VERSION,
            js(&self.device_id)?,
            js(&ctx.user_id)?,
            js(&ctx.conversation)?,
            js(&ctx.system_id)?,
            js(&host_id)?,
            js(&ctx.session_key)?,
            js(&kind)?,
            js(&data)?,
        );
        Ok(s)
    }
}

/// The records of one call, written.
struct Batch {
    first: Appended,
    /// Sequence number of the last one.
    last: u64,
    /// The length a record would have had that was written shortened.
    too_long: Option<usize>,
}

impl Drop for Writer {
    /// Waits for the last sync: the thread shares the file, and with it the lock that keeps a second writer out.
    fn drop(&mut self) {
        self.log.state().closing = true;
        self.log.changed.notify_all();
        if let Some(t) = self.thread.take() {
            // A listener may hold the last handle of the writer for a moment: the thread then ends right after it.
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

/// The longest text a shortened record keeps, in characters.
const SHORTENED_TEXT: usize = 2000;

/// The data of a record that does not fit into a line: the same fields with their long texts cut, and `oversized` with the
/// length in bytes and the SHA-256 of the data as it was (redacted, its keys sorted). When even that is long (very many
/// fields), only `oversized` stays.
fn shortened(mut data: serde_json::Value) -> Result<serde_json::Value, serde_json::Error> {
    use serde_json::{json, Value};
    fn cut(v: &mut Value) {
        match v {
            Value::String(s) => {
                if let Some((i, _)) = s.char_indices().nth(SHORTENED_TEXT) {
                    *s = format!("{}… [shortened: {} bytes]", &s[..i], s.len());
                }
            }
            Value::Array(a) => a.iter_mut().for_each(cut),
            Value::Object(o) => o.values_mut().for_each(cut),
            _ => {}
        }
    }
    let whole = serde_json::to_vec(&data)?;
    let oversized = json!({ "length": whole.len(), "sha256": chain::sha256_hex(&whole) });
    cut(&mut data);
    if serde_json::to_vec(&data)?.len() > crate::MAX_LINE_LEN / 2 {
        data = json!({});
    }
    match &mut data {
        Value::Object(o) => {
            o.insert("oversized".into(), oversized);
        }
        _ => data = json!({ "oversized": oversized }),
    }
    data.sort_all_objects();
    Ok(data)
}

/// `FILE_SHARE_READ` of the Windows API.
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x1;
/// `ERROR_SHARING_VIOLATION`: another handle's share mode refuses this open.
#[cfg(windows)]
const ERROR_SHARING_VIOLATION: i32 = 32;

#[cfg(unix)]
fn sync_parent_dir(path: &Path) {
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::{Redacted, SystemClock};
    use crate::{verify, Filter, RecordReader};
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::sync::mpsc;

    struct Plain;
    impl Redactor for Plain {
        fn redact(&self, text: &str) -> Redacted {
            Redacted { text: text.into(), hits: Vec::new() }
        }
    }

    fn open(path: &Path) -> Writer {
        Writer::open(path, WriterConfig { device_id: "device-fake-sync".into() }, Arc::new(Plain), Arc::new(SystemClock)).unwrap()
    }

    fn event(n: u64) -> Event {
        Event::Unknown { kind: "test".into(), data: serde_json::json!({ "n": n }) }
    }

    /// A disk that syncs only when the test lets it: every sync says that it began and then waits for its result.
    fn held_disk(w: &Writer) -> (mpsc::Receiver<()>, mpsc::Sender<std::io::Result<()>>) {
        let (began, begins) = mpsc::channel();
        let (result, results) = mpsc::channel();
        let results = Mutex::new(results);
        w.set_sync(move |_| {
            began.send(()).unwrap();
            results.lock().unwrap().recv().unwrap()
        });
        (begins, result)
    }

    const SOON: Duration = Duration::from_secs(20);

    /// job-ir23: with the disk busy, a written record is there at once, in its place in the chain, while a durable one waits
    /// for the sync that began after it.
    #[test]
    fn a_written_record_does_not_wait_for_the_disk_and_a_durable_one_does() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let w = Arc::new(open(&path));
        let (begins, result) = held_disk(&w);
        assert_eq!(w.append_written(&Context::default(), event(1)).unwrap().seq, 1);
        begins.recv_timeout(SOON).expect("the sync begins without anybody waiting for it");
        // The disk is busy with the first record from here on.
        assert_eq!(w.append_written(&Context::default(), event(2)).unwrap().seq, 2);
        let (done, ended) = mpsc::channel();
        let durable = {
            let w = w.clone();
            std::thread::spawn(move || done.send(w.append(&Context::default(), event(3)).unwrap().seq).unwrap())
        };
        while w.head().last_seq < 3 {
            std::thread::sleep(Duration::from_millis(5));
        }
        // A durable append that waits does not hold up a written one.
        assert_eq!(w.append_written(&Context::default(), event(4)).unwrap().seq, 4);
        // What a process that died now would leave behind.
        assert_eq!(verify(&path).unwrap(), w.head());
        let read: Vec<_> = RecordReader::collect_records(&path, Filter::default()).unwrap().iter().map(|r| r.seq).collect();
        assert_eq!(read, [1, 2, 3, 4]);
        result.send(Ok(())).unwrap();
        begins.recv_timeout(SOON).unwrap();
        assert!(ended.recv_timeout(Duration::from_millis(100)).is_err(), "the sync that ended began before the record was written");
        result.send(Ok(())).unwrap();
        assert_eq!(ended.recv_timeout(SOON).unwrap(), 3);
        durable.join().unwrap();
        // One sync served the records 2 to 4; the end of the writer has nothing left to sync.
        drop(w);
        assert!(begins.try_recv().is_err());
        assert_eq!(open(&path).head().last_seq, 4);
    }

    /// A failed sync reaches the durable call that waits, and closes the log for every later record.
    #[test]
    fn a_failed_sync_is_not_swallowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let w = Arc::new(open(&path));
        let (begins, result) = held_disk(&w);
        w.append_written(&Context::default(), event(1)).unwrap();
        begins.recv_timeout(SOON).unwrap();
        let durable = {
            let w = w.clone();
            std::thread::spawn(move || w.append(&Context::default(), event(2)))
        };
        while w.head().last_seq < 2 {
            std::thread::sleep(Duration::from_millis(5));
        }
        result.send(Err(std::io::Error::other("fake disk error"))).unwrap();
        let e = durable.join().unwrap().unwrap_err();
        assert!(matches!(&e, AuditError::Failed(_)) && e.to_string().contains("fake disk error"), "{e}");
        assert!(matches!(w.append_written(&Context::default(), event(3)), Err(AuditError::Failed(_))));
        assert!(matches!(w.append(&Context::default(), event(3)), Err(AuditError::Failed(_))));
        drop(w);
        assert_eq!(open(&path).head().last_seq, 2, "the log opens again");
    }

    /// The end of the writer waits for what is written and not synced.
    #[test]
    fn the_end_of_the_writer_syncs_the_last_records() {
        let dir = tempfile::tempdir().unwrap();
        let w = open(&dir.path().join("audit.log"));
        let synced = Arc::new(Mutex::new(0));
        let n = synced.clone();
        w.set_sync(move |f| {
            std::thread::sleep(Duration::from_millis(200));
            f.sync_data()?;
            *n.lock().unwrap() += 1;
            Ok(())
        });
        w.append_written(&Context::default(), event(1)).unwrap();
        drop(w);
        assert_eq!(*synced.lock().unwrap(), 1);
    }

    /// A disk whose writes and syncs fail as a full one's do. `room` is what still fits, in bytes.
    #[derive(Clone)]
    struct Disk {
        room: Arc<Mutex<Option<usize>>>,
        sync_fails: Arc<AtomicBool>,
    }

    const FAST: Duration = Duration::from_millis(20);

    impl Disk {
        fn under(w: &Writer) -> Disk {
            let disk = Disk { room: Arc::default(), sync_fails: Arc::default() };
            let (d, e) = (disk.clone(), disk.clone());
            w.set_write(move |mut f, bytes| {
                let mut room = d.room.lock().unwrap();
                let Some(left) = room.as_mut() else { return f.write_all(bytes) };
                let n = bytes.len().min(*left);
                *left -= n;
                f.write_all(&bytes[..n])?;
                if n == bytes.len() { Ok(()) } else { Err(full()) }
            });
            w.set_sync(move |f| if e.sync_fails.load(SeqCst) { Err(full()) } else { f.sync_data() });
            w.set_retry(FAST);
            disk
        }

        fn room(&self, left: Option<usize>) {
            *self.room.lock().unwrap() = left;
        }
    }

    /// `ENOSPC` as the system says it.
    fn full() -> std::io::Error {
        std::io::Error::from_raw_os_error(if cfg!(windows) { 112 } else { 28 })
    }

    fn refusal(r: Result<Appended, AuditError>) -> LogFailure {
        match r {
            Err(AuditError::Failed(f)) => f,
            r => panic!("not refused: {r:?}"),
        }
    }

    /// The first call that is accepted again.
    fn accepted(w: &Writer, n: u64) -> Appended {
        let until = Instant::now() + SOON;
        loop {
            match w.append(&Context::default(), event(n)) {
                Ok(a) => return a,
                Err(e) => assert!(Instant::now() < until, "the log does not go on: {e}"),
            }
        }
    }

    fn until(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + SOON;
        while !f() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn events(path: &Path) -> Vec<Event> {
        RecordReader::collect_records(path, Filter::default()).unwrap().into_iter().map(|r| r.event).collect()
    }

    fn resumed(e: &Event) -> (u64, Option<u64>, Option<u64>) {
        match e {
            Event::LogResumed { refused, unconfirmed_from, unconfirmed_to, .. } => (*refused, *unconfirmed_from, *unconfirmed_to),
            e => panic!("not log_resumed: {e:?}"),
        }
    }

    /// job-r8jq: the disk is full in the middle of a line, at any byte of it, and has room again. The log goes on in the same file, with
    /// the lock held all the time, a chain that verifies and a record of the failure.
    #[test]
    fn a_full_disk_that_has_room_again_is_written_again() {
        let line = {
            let dir = tempfile::tempdir().unwrap();
            let w = open(&dir.path().join("a.log"));
            w.append(&Context::default(), event(2)).unwrap();
            std::fs::metadata(w.path()).unwrap().len() as usize
        };
        for fits in [0, 1, line / 2, line - 1] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit.log");
            let w = open(&path);
            let disk = Disk::under(&w);
            w.append(&Context::default(), event(1)).unwrap();
            let before = std::fs::read(&path).unwrap();
            disk.room(Some(fits));
            let f = refusal(w.append(&Context::default(), event(2)));
            assert_eq!((f.code, f.operation, f.retrying), ("disk_full", "write", true));
            let text = AuditError::Failed(f.clone()).to_string();
            assert!(text.contains(&full().to_string()) && text.contains("tries again by itself"), "{text}");
            // Written or not synced: both are refused while nothing fits, over several attempts.
            until("no attempts", || w.log.state().attempts >= 3);
            assert_eq!(refusal(w.append_written(&Context::default(), event(3))).since, f.since);
            assert_eq!(w.failure().unwrap().since, f.since);
            let second = Writer::open(&path, WriterConfig { device_id: "device-fake-sync".into() }, Arc::new(Plain), Arc::new(SystemClock));
            assert!(matches!(second, Err(AuditError::Locked(_))));
            assert_eq!(std::fs::read(&path).unwrap().len(), before.len() + fits, "nothing is added while nothing fits");

            disk.room(None);
            let a = accepted(&w, 4);
            assert_eq!(w.failure(), None);
            assert!(std::fs::read(&path).unwrap().starts_with(&before));
            assert_eq!(verify(&path).unwrap(), w.head());
            let mut got = events(&path);
            assert_eq!((got.remove(0), got.pop().unwrap()), (event(1), event(4)));
            if fits > 0 {
                assert!(matches!(got.remove(0), Event::LogRecovered { offset, .. } if offset == before.len() as u64), "{fits}");
            }
            let (refused, from, to) = resumed(&got[0]);
            assert!(refused >= 2 && from.is_none() && to.is_none(), "{got:?}");
            assert_eq!((got.len(), a.seq), (1, w.head().last_seq));
            drop(w);
            assert_eq!(open(&path).head().last_seq, a.seq, "nothing to recover at the next open");
        }
    }

    /// Room for a part of the recovery's own records: the next attempt describes that fragment too.
    #[test]
    fn an_attempt_that_is_cut_off_is_recovered_by_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let w = open(&path);
        let disk = Disk::under(&w);
        w.append(&Context::default(), event(1)).unwrap();
        disk.room(Some(10));
        refusal(w.append(&Context::default(), event(2)));
        for more in [1, 2, 200, 700] {
            let len = std::fs::metadata(&path).unwrap().len();
            disk.room(Some(more));
            until("the attempt wrote nothing", || std::fs::metadata(&path).unwrap().len() == len + more as u64);
            assert!(w.failure().is_some());
        }
        disk.room(None);
        accepted(&w, 3);
        assert_eq!(verify(&path).unwrap(), w.head());
    }

    /// A failed sync: nothing is written while the disk still refuses, and the records written before it are named as unconfirmed.
    #[test]
    fn a_disk_that_syncs_again_is_used_again_and_the_doubtful_records_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let w = open(&path);
        let disk = Disk::under(&w);
        w.append(&Context::default(), event(1)).unwrap();
        disk.sync_fails.store(true, SeqCst);
        assert_eq!(refusal(w.append(&Context::default(), event(2))).operation, "sync");
        let len = std::fs::metadata(&path).unwrap().len();
        let tries = w.log.state().attempts;
        until("no attempts", || w.log.state().attempts >= tries + 3);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
        disk.sync_fails.store(false, SeqCst);
        assert_eq!(accepted(&w, 3).seq, 4);
        assert_eq!(verify(&path).unwrap(), w.head());
        let got = events(&path);
        assert_eq!((&got[1], resumed(&got[2]).1, resumed(&got[2]).2), (&event(2), Some(2), Some(2)));
        // One that waited all the time is not told that its record is on disk.
        assert!(matches!(w.log.wait(2), Err(AuditError::Failed(_))));
        w.log.wait(1).unwrap();
        w.log.wait(4).unwrap();
    }

    /// The record of the recovery is written and its sync fails: the next one names it among the unconfirmed.
    #[test]
    fn a_recovery_that_is_not_on_disk_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let w = open(&path);
        w.append(&Context::default(), event(1)).unwrap();
        w.set_retry(FAST);
        // The record's sync, the attempt's first sync, and the one of its record.
        let results = Mutex::new(vec![true, false, true, false]);
        w.set_sync(move |f| match results.lock().unwrap().pop() {
            Some(false) => Err(full()),
            _ => f.sync_data(),
        });
        refusal(w.append(&Context::default(), event(2)));
        accepted(&w, 3);
        let got = events(&path);
        assert_eq!((resumed(&got[2]).1, resumed(&got[2]).2), (Some(2), Some(2)));
        assert_eq!((resumed(&got[3]).1, resumed(&got[3]).2), (Some(2), Some(3)));
        assert_eq!(verify(&path).unwrap(), w.head());
    }

    /// A file that is not what the writer wrote is not continued, and not touched.
    #[test]
    fn a_changed_file_is_not_continued() {
        type Change = fn(&Path);
        let mut changes: Vec<(&str, Change)> = vec![
            ("shorter", |p| {
                let f = OpenOptions::new().write(true).open(p).unwrap();
                let len = std::fs::read(p).unwrap().split_inclusive(|b| *b == b'\n').take(2).map(<[u8]>::len).sum::<usize>();
                f.set_len(len as u64).unwrap();
            }),
            ("damaged", |p| {
                let mut b = std::fs::read(p).unwrap();
                let at = b.len() / 2;
                b[at] ^= 1;
                let mut f = OpenOptions::new().write(true).open(p).unwrap();
                f.write_all(&b).unwrap();
            }),
        ];
        if cfg!(unix) {
            changes.push(("replaced", |p| {
                std::fs::copy(p, p.with_extension("copy")).unwrap();
                std::fs::rename(p.with_extension("copy"), p).unwrap();
            }));
            changes.push(("removed", |p| std::fs::remove_file(p).unwrap()));
        }
        // On Windows the share mode of the writer's handle refuses each of these changes.
        for (name, change) in changes.into_iter().filter(|_| cfg!(unix)) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit.log");
            let w = open(&path);
            let disk = Disk::under(&w);
            for n in 1..=4 {
                w.append(&Context::default(), event(n)).unwrap();
            }
            disk.room(Some(0));
            refusal(w.append(&Context::default(), event(5)));
            change(&path);
            let after = std::fs::read(&path).ok();
            disk.room(None);
            until(name, || w.failure().is_some_and(|f| !f.retrying));
            let attempts = w.log.state().attempts;
            std::thread::sleep(FAST * 10);
            let f = refusal(w.append(&Context::default(), event(6)));
            assert_eq!((f.code, f.operation), ("log_changed", "check"), "{name}");
            assert!(f.to_string().contains("restart"), "{f}");
            assert_eq!(w.retry_now(SOON), Some(f));
            assert_eq!(w.log.state().attempts, attempts, "{name}: tried again");
            assert_eq!(std::fs::read(&path).ok(), after, "{name}");
        }
    }

    /// The first attempt reads the whole file; the later ones of the same failure only its end.
    #[test]
    fn a_large_log_is_read_once_for_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let w = open(&dir.path().join("audit.log"));
        let disk = Disk::under(&w);
        w.append(&Context::default(), event(1)).unwrap();
        disk.room(Some(0));
        refusal(w.append(&Context::default(), event(2)));
        until("no attempts", || w.log.state().attempts >= 1);
        let s = w.log.state();
        assert!(s.failure.as_ref().unwrap().verified);
        assert_eq!((s.synced.head.last_seq, s.synced.end), (1, std::fs::metadata(w.path()).unwrap().len()), "where they begin");
    }

    /// The intervals: the shortest one for a call that wants a record, growing ones for nobody, none for a person.
    #[test]
    fn the_attempts_have_their_intervals() {
        let dir = tempfile::tempdir().unwrap();
        let w = open(&dir.path().join("audit.log"));
        let disk = Disk::under(&w);
        w.set_retry(Duration::from_secs(3600));
        disk.room(Some(0));
        refusal(w.append(&Context::default(), event(1)));
        for _ in 0..50 {
            refusal(w.append(&Context::default(), event(1)));
        }
        assert_eq!(w.log.state().attempts, 0);
        assert!(w.retry_now(SOON).is_some());
        assert_eq!(w.log.state().attempts, 1);
        disk.room(None);
        assert_eq!(w.retry_now(SOON), None);
        assert_eq!(accepted(&w, 2).seq, 2);

        w.set_retry(FAST);
        disk.room(Some(0));
        refusal(w.append(&Context::default(), event(3)));
        let before = w.log.state().attempts;
        std::thread::sleep(FAST * 15);
        let tried = w.log.state().attempts - before;
        assert!((1..=5).contains(&tried), "{tried} attempts in 15 intervals");
        drop(w);
    }

    /// The listener hears of the beginning and of the end, in a thread that holds no lock of a caller; the last handle may end there.
    #[test]
    fn a_listener_hears_of_the_failure_and_of_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let w = Arc::new(open(&path));
        let disk = Disk::under(&w);
        let (heard, hears) = mpsc::channel();
        let weak = Arc::downgrade(&w);
        w.on_failure_change(move || {
            if let Some(w) = weak.upgrade() {
                heard.send(w.failure().map(|f| f.code)).unwrap();
            }
        });
        disk.room(Some(0));
        refusal(w.append(&Context::default(), event(1)));
        assert_eq!(hears.recv_timeout(SOON).unwrap(), Some("disk_full"));
        disk.room(None);
        assert_eq!(hears.recv_timeout(SOON).unwrap(), None, "also when nobody writes");
        assert!(hears.recv_timeout(FAST * 5).is_err(), "told once each");
        drop(w);
        assert_eq!(open(&path).head().last_seq, 1);
    }

    /// Many callers while the disk fails and works in turn: every call that was accepted has its record, and the chain verifies.
    #[test]
    fn callers_and_a_failing_disk_leave_a_valid_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let w = Arc::new(open(&path));
        let disk = Disk::under(&w);
        w.set_retry(Duration::from_millis(3));
        let stop = Arc::new(AtomicBool::new(false));
        let callers: Vec<_> = (0..4u64)
            .map(|c| {
                let (w, stop) = (w.clone(), stop.clone());
                std::thread::spawn(move || {
                    let mut ok = Vec::new();
                    for n in 0.. {
                        if stop.load(SeqCst) {
                            break;
                        }
                        let id = c * 1_000_000 + n;
                        let r = if n % 2 == 0 { w.append(&Context::default(), event(id)) } else { w.append_written(&Context::default(), event(id)) };
                        match r {
                            Ok(a) => ok.push((a.seq, id)),
                            Err(AuditError::Failed(_)) => std::thread::sleep(Duration::from_millis(1)),
                            Err(e) => panic!("{e}"),
                        }
                    }
                    ok
                })
            })
            .collect();
        for round in 0..30 {
            std::thread::sleep(Duration::from_millis(10));
            match round % 2 {
                0 => disk.room(Some(round * 37)),
                _ => disk.sync_fails.store(true, SeqCst),
            }
            until("the disk is not used", || w.failure().is_some());
            disk.room(None);
            disk.sync_fails.store(false, SeqCst);
            until("the log does not go on", || w.failure().is_none());
        }
        stop.store(true, SeqCst);
        let ok: Vec<(u64, u64)> = callers.into_iter().flat_map(|c| c.join().unwrap()).collect();
        accepted(&w, 7);
        assert_eq!(verify(&path).unwrap(), w.head());
        let got = events(&path);
        assert!(ok.len() > 30, "{}", ok.len());
        for (seq, id) in ok {
            assert_eq!(got[seq as usize - 1], event(id));
        }
        assert!(got.iter().filter(|e| matches!(e, Event::LogResumed { .. })).count() >= 30);
    }

    /// A small file system that is really full, with nothing replaced but the interval: `PARTNERIT_AUDIT_SMALL_DISK` names its directory,
    /// for example a tmpfs of 256 KiB in a user namespace: `unshare -rm sh -c 'mount -t tmpfs -o size=256k tmpfs /mnt && …'`.
    #[test]
    #[ignore = "needs a small file system"]
    fn a_really_full_disk() {
        let dir = PathBuf::from(std::env::var_os("PARTNERIT_AUDIT_SMALL_DISK").expect("PARTNERIT_AUDIT_SMALL_DISK"));
        let (path, filler) = (dir.join("audit.log"), dir.join("filler"));
        std::fs::write(&filler, vec![0; 100 * 1024]).unwrap();
        let w = open(&path);
        w.set_retry(Duration::from_millis(100));
        let mut n = 0;
        let f = loop {
            n += 1;
            match w.append(&Context::default(), event(n)) {
                Ok(_) => assert!(n < 10_000, "the disk is not small"),
                Err(e) => break refusal(Err(e)),
            }
        };
        println!("after {n} records: {}", AuditError::Failed(f.clone()));
        assert_eq!(f.code, "disk_full");
        std::thread::sleep(Duration::from_millis(500));
        assert!(w.failure().is_some());
        std::fs::remove_file(&filler).unwrap();
        accepted(&w, 0);
        assert_eq!(verify(&path).unwrap(), w.head());
        let got = events(&path);
        println!("{:?}", &got[got.len() - 3..]);
        assert!(matches!(got[got.len() - 2], Event::LogResumed { .. }));
    }
}
