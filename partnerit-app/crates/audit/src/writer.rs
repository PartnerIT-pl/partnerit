//! The single writer of a log file.

use crate::chain;
use crate::error::AuditError;
use crate::model::{Context, CoreContext, Event, Reach, Reached, SecretRoute};
use crate::redact::{format_rfc3339_millis, Clock, Redactor};
use crate::verify::{walk, Head};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

/// Written after a torn fragment that does not end in a newline, before the recovery record.
const SEPARATOR: &[u8] = b"\0\n";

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

struct Inner {
    file: Arc<File>,
    head: Head,
    poisoned: bool,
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

/// The one thread that syncs the file. It works outside the writer's lock, so a record can be written while the disk is
/// still busy with the earlier ones, and one sync serves every record written before it began.
struct Syncer {
    file: Arc<File>,
    state: Mutex<SyncState>,
    changed: Condvar,
}

struct SyncState {
    /// Sequence number of the last record written, and of the last one known to be on disk.
    written: u64,
    synced: u64,
    /// The first sync that failed. Nothing is tried after it: the system reports such an error once and may then drop the data,
    /// so a later success would say nothing about the records before.
    failed: Option<(std::io::ErrorKind, String)>,
    closing: bool,
    sync: SyncFn,
}

impl Syncer {
    fn lock(&self) -> MutexGuard<'_, SyncState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn wrote(&self, seq: u64) {
        self.lock().written = seq;
        self.changed.notify_all();
    }

    /// Waits until the record `seq` is on disk.
    fn wait(&self, seq: u64) -> Result<(), AuditError> {
        blocking(|| {
            let mut s = self.lock();
            while s.synced < seq {
                if let Some((kind, text)) = &s.failed {
                    return Err(std::io::Error::new(*kind, text.clone()).into());
                }
                s = self.changed.wait(s).unwrap_or_else(|p| p.into_inner());
            }
            Ok(())
        })
    }

    fn run(&self, path: &Path) {
        let mut s = self.lock();
        loop {
            if s.written == s.synced {
                if s.closing {
                    return;
                }
                s = self.changed.wait(s).unwrap_or_else(|p| p.into_inner());
                continue;
            }
            let (target, sync) = (s.written, s.sync.clone());
            drop(s);
            let result = sync(&self.file);
            s = self.lock();
            match result {
                Ok(()) => s.synced = target,
                Err(e) => {
                    // Said here, because the caller of the record may have had its answer already.
                    eprintln!(
                        "[PartnerIT] the audit log {} could not be synced to disk: {e}. The records after {} may be lost when the computer loses power; no more are accepted until the log is opened again.",
                        path.display(),
                        s.synced
                    );
                    s.failed = Some((e.kind(), format!("sync failed: {e}")));
                }
            }
            self.changed.notify_all();
            if s.failed.is_some() {
                return;
            }
        }
    }
}

/// Told every event a writer has written.
type Observer = Box<dyn Fn(&Event) + Send + Sync>;

/// Appends records to one log file. Share it between threads with `Arc`.
///
/// There is exactly one writer per file: appends are serialised inside the process, and a second writer (another
/// process or another `Writer` in this one) is refused with [`AuditError::Locked`]: by an exclusive advisory lock on
/// Unix, by the share mode of the writer's handle on Windows (see the crate). Either lives as long as the `Writer`.
pub struct Writer {
    inner: Mutex<Inner>,
    syncer: Arc<Syncer>,
    /// Ends with the writer ([`Drop`]).
    sync_thread: Option<JoinHandle<()>>,
    redactor: Arc<dyn Redactor>,
    clock: Arc<dyn Clock>,
    device_id: String,
    path: PathBuf,
    /// `data.context.core` of every record, when the log is a core's.
    core: Option<serde_json::Value>,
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

        let file = Arc::new(file);
        let seq = scan.head.last_seq;
        let state = SyncState { written: seq, synced: seq, failed: None, closing: false, sync: Arc::new(File::sync_data) };
        let syncer = Arc::new(Syncer { file: file.clone(), state: Mutex::new(state), changed: Condvar::new() });
        let sync_thread = {
            let (syncer, path) = (syncer.clone(), path.clone());
            std::thread::Builder::new().name("audit-sync".into()).spawn(move || syncer.run(&path))?
        };
        let writer = Writer {
            inner: Mutex::new(Inner { file, head: scan.head, poisoned: false }),
            syncer,
            sync_thread: Some(sync_thread),
            redactor,
            clock,
            device_id: config.device_id,
            path,
            core,
            observers: Mutex::default(),
        };
        if let Some(tail) = scan.trailing {
            // Keep the fragment byte for byte. If it does not end with a newline, add the separator NUL + newline so
            // that the recovery record starts on its own line; the separator is part of the fragment as far as the
            // digest is concerned. The NUL matters: a crash can cut a record exactly before its newline, and a bare
            // newline would turn that fragment into a valid-looking record with a sequence number the recovery
            // record then repeats.
            let mut region = tail.bytes;
            let needs_newline = region.last() != Some(&b'\n');
            if needs_newline {
                region.extend_from_slice(SEPARATOR);
            }
            let event = Event::LogRecovered {
                offset: tail.offset,
                length: region.len() as u64,
                sha256: chain::sha256_hex(&region),
            };
            let lead: &[u8] = if needs_newline { SEPARATOR } else { b"" };
            let written = writer.write_batch(&mut *writer.lock()?, &Context::default(), vec![event], lead)?;
            writer.syncer.wait(written.last)?;
        }
        Ok(writer)
    }

    /// The current head: the last record written, which may not be on disk yet ([`Writer::append_written`]).
    pub fn head(&self) -> Head {
        match self.inner.lock() {
            Ok(g) => g.head.clone(),
            Err(p) => p.into_inner().head.clone(),
        }
    }

    /// Path of the log file.
    pub fn path(&self) -> &Path {
        &self.path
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
    /// sync that begins at once can lose it. A failed write is an error here, as with [`Writer::append`]; a failed sync is
    /// reported on stderr and makes every later call fail with [`AuditError::Poisoned`].
    pub fn append_written(&self, ctx: &Context, event: Event) -> Result<Appended, AuditError> {
        self.append_as(ctx, event, false)
    }

    fn append_as(&self, ctx: &Context, mut event: Event, durable: bool) -> Result<Appended, AuditError> {
        let mut hits: Vec<(&'static str, crate::redact::Hit)> = Vec::new();
        event.redact_texts(&mut |field, text| {
            let r = self.redactor.redact(text);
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
        let batch = self.write_batch(&mut *self.lock()?, ctx, events, b"")?;
        if durable {
            self.syncer.wait(batch.last)?;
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
        self.syncer.lock().sync = Arc::new(sync);
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, AuditError> {
        let g = self.inner.lock().map_err(|_| AuditError::Poisoned)?;
        if g.poisoned || self.syncer.lock().failed.is_some() {
            return Err(AuditError::Poisoned);
        }
        Ok(g)
    }

    /// Builds the lines of all events, writes them with one `write_all` and has them synced.
    fn write_batch(
        &self,
        inner: &mut Inner,
        ctx: &Context,
        events: Vec<Event>,
        lead: &[u8],
    ) -> Result<Batch, AuditError> {
        let ts = format_rfc3339_millis(self.clock.now());
        let mut buf: Vec<u8> = lead.to_vec();
        let mut seq = inner.head.last_seq;
        let mut prev = if seq == 0 { chain::genesis_hash(&self.device_id) } else { inner.head.last_hash.clone() };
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
        if let Err(e) = (&*inner.file).write_all(&buf) {
            // The file may now end in a partial line; the next open recovers it.
            inner.poisoned = true;
            return Err(e.into());
        }
        inner.head = Head { count: seq, last_seq: seq, last_hash: prev };
        self.syncer.wrote(seq);
        Ok(Batch { first: first.ok_or(AuditError::Poisoned)?, last: seq, too_long })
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
        self.syncer.lock().closing = true;
        self.syncer.changed.notify_all();
        if let Some(t) = self.sync_thread.take() {
            let _ = t.join();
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
    use std::sync::mpsc;
    use std::time::Duration;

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
        assert!(matches!(&e, AuditError::Io(_)) && e.to_string().contains("fake disk error"), "{e}");
        assert!(matches!(w.append_written(&Context::default(), event(3)), Err(AuditError::Poisoned)));
        assert!(matches!(w.append(&Context::default(), event(3)), Err(AuditError::Poisoned)));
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
}
