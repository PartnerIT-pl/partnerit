//! Files over the link: `files.put` (a file of the workstation goes to the core) and `files.get` (a file of the core
//! comes to the workstation), `PROTOCOL.md` section 5.8.
//!
//! Both are byte streams opened by a request of channel 0, metered by CREDIT like every other byte stream, so a slow
//! link slows the sender and no file is held in memory: a file crosses in pieces of [`CHUNK`] bytes. The size is stated
//! when the stream opens; the receiver takes exactly that many bytes. The helpers here are used by both ends:
//! [`send_file`] reads a file and writes it to a stream, [`receive_file`] reads a stream into a file.
//!
//! An interrupted transfer leaves no partial file: [`receive_file`] writes to `<destination>.part` and renames it onto
//! the destination only when every byte has arrived; whatever else ends it (the link, the other end leaving, more bytes
//! than stated, a disk error) removes the `.part` file. A process that died in the middle of a transfer (a crash of the
//! window) cannot remove it: the next transfer to the same destination removes that stale `.part` file before it starts
//! (a `.part` file that no transfer of this process is writing is stale).
//!
//! What [`get_file`] saves on the workstation came from a web page: it is marked as a download ([`mark_downloaded`]), as a
//! browser marks one, so that Windows and macOS warn before they open it.

use crate::msg::{CallError, CloseReason, StreamItem};
use crate::stream::{ByteReceiver, ByteSender, ByteStream};
use crate::window::WindowEnd;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::ErrorKind;
use std::time::Duration;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The largest file either end takes (a file above it is refused before any byte is sent).
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// The size of the pieces a file is read and sent in.
pub const CHUNK: usize = 64 * 1024;

/// The longest file name, in bytes (the limit of common file systems).
pub const MAX_NAME_BYTES: usize = 255;

/// Why a transfer is refused before it starts. The codes are the `ApiError` codes of the reply and are stable: the
/// window translates them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The file is larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// The name is empty, too long, `.` or `..`, or holds a path separator or a control character: only the name of a
    /// file travels, never a path.
    BadName,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::TooLarge => "file_too_large",
            Refusal::BadName => "file_name_invalid",
        }
    }
}

/// `Err` when a file of `size` bytes is above the limit.
pub fn check_size(size: u64) -> Result<(), Refusal> {
    if size > MAX_FILE_BYTES {
        Err(Refusal::TooLarge)
    } else {
        Ok(())
    }
}

/// `Err` unless `name` is the plain name of a file (see [`Refusal::BadName`]).
pub fn check_name(name: &str) -> Result<(), Refusal> {
    let bad = name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name == "."
        || name == ".."
        || name.chars().any(|c| c == '/' || c == '\\' || c.is_control());
    if bad {
        Err(Refusal::BadName)
    } else {
        Ok(())
    }
}

/// How a transfer that started did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    /// The other end left, or the link ended, before every byte arrived or was sent.
    Interrupted,
    /// More bytes arrived than the size stated.
    TooMuch,
    /// The file of this end could not be read or written (the kind of the error; never its text, which can name a path).
    Local(ErrorKind),
}

impl TransferError {
    pub fn code(self) -> &'static str {
        match self {
            TransferError::Interrupted => "transfer_interrupted",
            TransferError::TooMuch => "transfer_size_mismatch",
            TransferError::Local(_) => "transfer_local_error",
        }
    }
}

/// The temporary name a file is received under.
pub fn part_path(dest: &Path) -> PathBuf {
    let mut name = dest.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".part");
    dest.with_file_name(name)
}

/// The `.part` files the transfers of this process are writing now.
static ACTIVE_PARTS: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Removes the `.part` file unless the transfer finished, and ends the claim on its name.
struct Part {
    path: PathBuf,
    keep: bool,
}

impl Part {
    /// Claims the `.part` file's name for this transfer and removes a stale file of that name (what a crashed process
    /// left). `None` when another transfer of this process is writing it.
    fn claim(path: PathBuf) -> Option<Part> {
        if !ACTIVE_PARTS.lock().unwrap_or_else(|p| p.into_inner()).insert(path.clone()) {
            return None;
        }
        let part = Part { path, keep: false };
        let _ = std::fs::remove_file(&part.path);
        Some(part)
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
        ACTIVE_PARTS.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.path);
    }
}

/// Reads exactly `size` bytes of `receiver` into the file `dest`: written as `<dest>.part` (created new, readable by the
/// owner only) and renamed onto `dest` once every byte has arrived. On any failure no file is left. It returns as soon
/// as the last byte has arrived; the caller waits for the stream's CLOSE when it needs the other end's verdict.
/// `progress` is told the bytes received so far after each piece.
pub async fn receive_file(receiver: &mut ByteReceiver, dest: &Path, size: u64, progress: &mut (dyn FnMut(u64) + Send)) -> Result<(), TransferError> {
    receive(receiver, dest, size, progress, |_| {}).await
}

/// [`receive_file`]; `finish` gets the whole `.part` file before it is renamed.
async fn receive(receiver: &mut ByteReceiver, dest: &Path, size: u64, progress: &mut (dyn FnMut(u64) + Send), finish: impl FnOnce(&Path)) -> Result<(), TransferError> {
    let part_path = part_path(dest);
    let mut part = Part::claim(part_path.clone()).ok_or(TransferError::Local(ErrorKind::AlreadyExists))?;
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&part_path).await.map_err(|e| TransferError::Local(e.kind()))?;
    let mut got: u64 = 0;
    while got < size {
        match receiver.recv().await {
            Some(StreamItem::Data(b)) => {
                got += b.len() as u64;
                if got > size {
                    return Err(TransferError::TooMuch);
                }
                file.write_all(&b).await.map_err(|e| TransferError::Local(e.kind()))?;
                progress(got);
            }
            Some(StreamItem::Closed(_)) | None => return Err(TransferError::Interrupted),
            Some(_) => {}
        }
    }
    file.flush().await.map_err(|e| TransferError::Local(e.kind()))?;
    drop(file);
    finish(&part.path);
    // Windows does not rename onto a file that exists: the person has confirmed the replacement by then.
    #[cfg(windows)]
    if dest.exists() {
        let _ = tokio::fs::remove_file(dest).await;
    }
    tokio::fs::rename(&part.path, dest).await.map_err(|e| TransferError::Local(e.kind()))?;
    part.keep = true;
    Ok(())
}

/// Marks a file as downloaded from the internet: the stream `Zone.Identifier` on Windows (SmartScreen, Protected View),
/// the attribute `com.apple.quarantine` on macOS (Gatekeeper); Linux has no such mark. A file system that cannot hold the
/// mark (FAT, a network share) keeps the file without it, as with a browser's download.
pub fn mark_downloaded(path: &Path) {
    #[cfg(windows)]
    {
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        let _ = std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        // Flags (a download that nobody has approved yet), the time in hexadecimal, the program, no event id.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let value = format!("0081;{now:08x};PartnerIT;");
        if let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            // SAFETY: both names end with a zero byte and the value's length is its own.
            unsafe { libc::setxattr(path.as_ptr(), c"com.apple.quarantine".as_ptr(), value.as_ptr().cast(), value.len(), 0, 0) };
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = path;
}

/// Writes the first `size` bytes of the file `source` to `sender`, in pieces of [`CHUNK`], each after the receiver's
/// credit allows it. A file that is shorter than `size` (it changed since its size was read) is an error. `progress` is
/// told the bytes sent so far after each piece.
pub async fn send_file(sender: &ByteSender, source: &Path, size: u64, progress: &mut (dyn FnMut(u64) + Send)) -> Result<(), TransferError> {
    let mut file = tokio::fs::File::open(source).await.map_err(|e| TransferError::Local(e.kind()))?;
    let mut buffer = vec![0u8; CHUNK];
    let mut left = size;
    while left > 0 {
        let want = left.min(CHUNK as u64) as usize;
        let n = file.read(&mut buffer[..want]).await.map_err(|e| TransferError::Local(e.kind()))?;
        if n == 0 {
            return Err(TransferError::Local(ErrorKind::UnexpectedEof));
        }
        sender.write(&buffer[..n]).await.map_err(|_| TransferError::Interrupted)?;
        left -= n as u64;
        progress(size - left);
    }
    Ok(())
}

// ---- the window's side

/// Ends the stream's channel when the transfer's future is dropped (the page cancelled it): the core then stops waiting.
struct CloseOnDrop(ByteSender);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(None);
    }
}

/// How long the window waits for the core's verdict after the last byte of an upload.
pub const VERDICT_TIME_LIMIT: Duration = Duration::from_secs(60);

/// A transfer the window started that did not finish: a stable `code` the page translates, and its data. The codes are
/// those of [`Refusal`] and [`TransferError`], the core's own refusals (`session_failed` with kind `no_session`,
/// `file_not_found`, `too_many_uploads`, ...) and `not_a_file`, `destination_exists`, `core_not_linked`.
#[derive(Debug, Clone, PartialEq)]
pub struct FileError {
    pub code: String,
    pub data: Value,
}

impl FileError {
    fn new(code: &str) -> FileError {
        FileError { code: code.to_string(), data: Value::Null }
    }
}

impl From<CallError> for FileError {
    fn from(e: CallError) -> FileError {
        match e {
            CallError::Api { code, data } => FileError { code, data },
            CallError::Lost => FileError::new("core_not_linked"),
            CallError::Refused { kind, message } => FileError { code: kind, data: json!({ "detail": message }) },
        }
    }
}

impl From<TransferError> for FileError {
    fn from(e: TransferError) -> FileError {
        FileError { code: e.code().to_string(), data: match e { TransferError::Local(kind) => json!({ "io": kind.to_string() }), _ => Value::Null } }
    }
}

/// A file the core took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    /// The upload's id: it answers the file chooser of the web session (`web_files_answer`).
    pub id: String,
    pub name: String,
    pub size: u64,
}

/// Sends the file at `path` to the core for the web session `session` (`files.put`): the size and the name are checked
/// before the core is asked, the bytes go in pieces as the core's credit allows, and the core's verdict is waited for.
/// `progress` is told the bytes sent so far.
pub async fn put_file(end: &WindowEnd, session: &str, path: &Path, progress: &mut (dyn FnMut(u64) + Send)) -> Result<Put, FileError> {
    let meta = tokio::fs::metadata(path).await.map_err(|e| TransferError::Local(e.kind()))?;
    if !meta.is_file() {
        return Err(FileError::new("not_a_file"));
    }
    let size = meta.len();
    let refused = |r: Refusal| FileError { code: r.code().to_string(), data: json!({ "limit": MAX_FILE_BYTES, "size": size }) };
    check_size(size).map_err(refused)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| FileError::new(Refusal::BadName.code()))?;
    check_name(name).map_err(refused)?;
    let params = serde_json::value::to_raw_value(&json!({ "session": session, "name": name, "size": size })).expect("serialises");
    let (opened, stream) = end.files_put(&params).await?;
    #[derive(Deserialize)]
    struct Opened {
        id: String,
    }
    let opened: Opened = serde_json::from_str(opened.get()).map_err(|_| FileError::new("parse_error"))?;
    let ByteStream { sender, mut receiver } = stream;
    let sender = CloseOnDrop(sender);
    send_file(&sender.0, path, size, progress).await?;
    // The core ends the stream with its verdict.
    let verdict = tokio::time::timeout(VERDICT_TIME_LIMIT, async {
        loop {
            match receiver.recv().await {
                Some(StreamItem::Closed(CloseReason::Closed(v))) => return v,
                Some(StreamItem::Closed(CloseReason::Lost)) | None => return None,
                Some(_) => {}
            }
        }
    })
    .await;
    match verdict {
        Ok(Some(v)) if v.get("ok").and_then(Value::as_bool) == Some(true) => Ok(Put { id: opened.id, name: name.to_string(), size }),
        Ok(Some(v)) => Err(FileError::new(v.get("error").and_then(Value::as_str).unwrap_or("transfer_interrupted"))),
        Ok(None) => Err(FileError::new(TransferError::Interrupted.code())),
        Err(_) => Err(FileError::new(TransferError::Interrupted.code())),
    }
}

/// A file the window received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Got {
    pub name: String,
    pub size: u64,
}

/// Fetches the kept download `id` of the web session `session` from the core (`files.get`) into the file `dest`: the
/// bytes go to `<dest>.part` and the file appears under `dest` only when every byte has arrived, so an interrupted
/// transfer leaves nothing. An existing `dest` is refused (`destination_exists`) unless `overwrite`.
pub async fn get_file(end: &WindowEnd, session: &str, id: &str, dest: &Path, overwrite: bool, progress: &mut (dyn FnMut(u64) + Send)) -> Result<Got, FileError> {
    if !overwrite && tokio::fs::try_exists(dest).await.unwrap_or(false) {
        return Err(FileError::new("destination_exists"));
    }
    let params = serde_json::value::to_raw_value(&json!({ "session": session, "id": id })).expect("serialises");
    let (opened, stream) = end.files_get(&params).await?;
    #[derive(Deserialize)]
    struct Opened {
        name: String,
        size: u64,
    }
    let opened: Opened = serde_json::from_str(opened.get()).map_err(|_| FileError::new("parse_error"))?;
    let ByteStream { sender, mut receiver } = stream;
    let _leave = CloseOnDrop(sender);
    match check_size(opened.size) {
        Ok(()) => receive(&mut receiver, dest, opened.size, progress, mark_downloaded).await?,
        Err(r) => return Err(FileError { code: r.code().to_string(), data: json!({ "limit": MAX_FILE_BYTES, "size": opened.size }) }),
    }
    Ok(Got { name: opened.name, size: opened.size })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_above_the_limit_is_refused_and_one_at_the_limit_is_not() {
        assert_eq!(check_size(MAX_FILE_BYTES + 1), Err(Refusal::TooLarge));
        assert_eq!(check_size(MAX_FILE_BYTES), Ok(()));
        assert_eq!(check_size(0), Ok(()));
        assert_eq!(Refusal::TooLarge.code(), "file_too_large");
    }

    #[test]
    fn only_the_plain_name_of_a_file_travels() {
        for ok in ["report.txt", ".profile", "a b (1).tar.gz", "zażółć.txt"] {
            assert_eq!(check_name(ok), Ok(()), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "..\\x", "a\0b", "a\nb", &"x".repeat(MAX_NAME_BYTES + 1)] {
            assert_eq!(check_name(bad), Err(Refusal::BadName), "{bad:?}");
        }
    }

    #[test]
    fn the_temporary_name_sits_next_to_the_destination() {
        assert_eq!(part_path(Path::new("/d/x.txt")), PathBuf::from("/d/x.txt.part"));
    }
}
