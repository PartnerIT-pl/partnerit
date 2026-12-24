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
use std::sync::{Arc, Mutex};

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
    file: File,
    head: Head,
    poisoned: bool,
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

        let writer = Writer {
            inner: Mutex::new(Inner { file, head: scan.head, poisoned: false }),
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
            let mut inner = writer.lock()?;
            let lead: &[u8] = if needs_newline { SEPARATOR } else { b"" };
            writer.write_batch(&mut inner, &Context::default(), vec![event], lead)?;
        }
        Ok(writer)
    }

    /// The current head.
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

    /// `observer` is told every event appended from now on, redacted, once it is on disk and in the caller's thread: for a
    /// part of the application that follows what another part only records. It must be quick and must not append.
    pub fn observe(&self, observer: impl Fn(&Event) + Send + Sync + 'static) {
        self.observers.lock().unwrap_or_else(|p| p.into_inner()).push(Box::new(observer));
    }

    /// Redacts the free text of `event`, then appends it (and one secret-detected record for each redactor hit),
    /// flushes and syncs the file, and returns. The record is on disk when this returns. A record that is too long for a
    /// line is written shortened, with the length and the hash of what it was, and the call then fails with
    /// [`AuditError::RecordTooLong`].
    pub fn append(&self, ctx: &Context, mut event: Event) -> Result<Appended, AuditError> {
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
        let appended = {
            let mut inner = self.lock()?;
            self.write_batch(&mut inner, ctx, events, b"")?
        };
        for o in self.observers.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            o(&written);
        }
        Ok(appended)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, AuditError> {
        let g = self.inner.lock().map_err(|_| AuditError::Poisoned)?;
        if g.poisoned {
            return Err(AuditError::Poisoned);
        }
        Ok(g)
    }

    /// Builds the lines of all events, writes them with one `write_all` and syncs once. Returns the first record.
    fn write_batch(
        &self,
        inner: &mut Inner,
        ctx: &Context,
        events: Vec<Event>,
        lead: &[u8],
    ) -> Result<Appended, AuditError> {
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
        let result = inner.file.write_all(&buf).and_then(|()| inner.file.flush()).and_then(|()| inner.file.sync_data());
        if let Err(e) = result {
            // The file may now end in a partial line; the next open recovers it.
            inner.poisoned = true;
            return Err(e.into());
        }
        inner.head = Head { count: seq, last_seq: seq, last_hash: prev };
        if let Some(len) = too_long {
            // The log has the shortened record; the caller learns that it is not the one it gave, so an action that may
            // only happen with its full record (the use of an approval) still does not happen.
            return Err(AuditError::RecordTooLong { len });
        }
        first.ok_or(AuditError::Poisoned)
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
