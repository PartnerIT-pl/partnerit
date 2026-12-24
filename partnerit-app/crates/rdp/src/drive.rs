//! Drive redirection (RDPDR): a directory chosen by the caller appears as a drive in the session (`\\tsclient\ai` on
//! Windows, `~/thinclient_drives/ai` on xrdp). Issue job-yd4.2.
//!
//! A wrapper around the platform backend of `ironrdp-rdpdr-native` 0.9.0 (`NixRdpdrBackend` on Linux and macOS,
//! `WindowsRdpdrBackend` on Windows), with the fixes of the RDP spike (`docs/spikes/rdp.md`
//! Q6 and pitfalls 1, 11, 12, 13, 20):
//! - xrdp lists directories with `FileDirectoryInformation`, which the published backend refuses: the wrapper asks for
//!   `FileBothDirectoryInformation` and re-encodes the entry ([MS-FSCC] 2.4.10);
//! - xrdp sends some paths with `/`: turned into `\` in create, query-directory and rename paths;
//! - Windows PowerShell 5.1 truncates a file by setting `FileAllocationInformation` below the end of file, which the
//!   published backend ignores: turned into `FileEndOfFileInformation` (as FreeRDP does). Verified by the unit test
//!   only, not on Windows (spike, Open problems);
//! - Windows reads the DeviceData of a drive announce as an 8-bit string, so the wrapper announces the drive itself
//!   (8-bit name plus NUL, like FreeRDP) after the server's logon notification on the channel; `Rdpdr` is built with
//!   `with_drives(None)`. Verified on Windows 11 in the spike;
//! - Windows sends nothing on `rdpdr` unless the client also advertises `rdpsnd`: the session adds it with a no-op
//!   backend (`session.rs`);
//! - drive names are ASCII (a non-ASCII name does not survive on Windows).
//!
//! The spike ran the xrdp fixes behind a switch that the Windows scenarios turned off. Here they are always on: they act
//! only on a `FileDirectoryInformation` query or a `/` in a path, which Windows servers did not send.
//!
//! Added here:
//! - paths are confined to the directory: a `..` or `.` component, a `:` (alternate data stream) or a NUL is refused,
//!   and so is any path through a symbolic link (the native backends refuse symbolic links as well; this is a second
//!   layer that does not depend on their platform code). This check looks at the path by name before the backend
//!   opens it, so a local process could swap a checked directory for a link in between (job-yd4.5 (4)). What closes
//!   that gap is the open itself: on Linux and macOS the backend (`ironrdp-rdpdr-native` 0.9.0, `nix/path.rs`)
//!   never opens a joined path string; it walks the path one component at a time from a descriptor of the shared
//!   directory, each component opened relative to the previous one with `O_NOFOLLOW`, and on Linux 5.6 and later
//!   with `openat2` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` (no link and no mount point anywhere on the way;
//!   without `openat2` only a mount of another filesystem is refused). Renames and listings use the same descriptors.
//!   So the traversal the issue asked for is the backend's; this crate keeps the name check as an early refusal and
//!   tests that a swap after it is still refused (`a_link_swapped_in_after_the_check_is_not_followed`). The Windows
//!   backend is not built here (see `native_backend`);
//! - what the directory may hold is bounded ([`MAX_HELD`], [`MAX_ENTRIES`]): beyond it the session gets `STATUS_DISK_FULL`, as
//!   from a full disk, and what it deletes makes room again;
//! - a read-only option: anything that would create, change, rename or delete is refused with `STATUS_ACCESS_DENIED`;
//! - the "user logged on" message of the channel is recorded: on a server without NLA it is the evidence of a logon
//!   (xrdp's channel server runs only inside a logged-on session).
//!
//! Never enable DEBUG logging for `ironrdp_rdpdr_native`: it logs file data (spike, pitfall 7).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ironrdp_pdu::PduResult;
use ironrdp_rdpdr::backend::RdpdrBackend;
use ironrdp_rdpdr::pdu::efs::{
    AnyIoCtlCode, ClientDeviceListAnnounce, ClientDriveQueryDirectoryResponse, ClientDriveSetInformationResponse,
    CreateDisposition, CreateOptions, DecodedDeviceControlRequest, DesiredAccess, DeviceControlRequest,
    DeviceCreateResponse, DeviceIoRequest, DeviceIoResponse, DeviceReadResponse, DeviceWriteResponse, FileAttributes,
    FileDirectoryInformation, FileEndOfFileInformation, FileInformationClass, FileInformationClassLevel, Information,
    MajorFunction, NtStatus, PrinterIoRequest, ServerDeviceAnnounceResponse, ServerDriveIoRequest,
    ServerDriveQueryInformationRequest,
};
use ironrdp_rdpdr::pdu::esc::{ScardCall, ScardIoCtlCode};
use ironrdp_rdpdr::pdu::esp::PortIoRequest;
use ironrdp_rdpdr::pdu::RdpdrPdu;
use ironrdp_rdpdr::Rdpdr;
use ironrdp_svc::SvcMessage;

/// The device id of the redirected drive.
pub(crate) const DRIVE_DEVICE_ID: u32 = 1;

/// The default drive name.
pub const DEFAULT_DRIVE_NAME: &str = "ai";

/// A directory shared with the session as a drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveOptions {
    /// The directory; it must exist.
    pub dir: PathBuf,
    /// The drive's name in the session: ASCII letters, digits, `_` and `-`, 1 to 32 characters. Default `ai`.
    pub name: String,
    /// Refuse every change from the session.
    pub read_only: bool,
}

impl DriveOptions {
    pub fn new(dir: impl Into<PathBuf>) -> DriveOptions {
        DriveOptions { dir: dir.into(), name: DEFAULT_DRIVE_NAME.to_owned(), read_only: false }
    }

    pub(crate) fn validate(&self) -> Result<PathBuf, String> {
        let n = &self.name;
        if n.is_empty() || n.len() > 32 || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(format!(
                "bad drive name '{}': ASCII letters, digits, '_' and '-', 1 to 32 characters (a non-ASCII name does not \
                 survive on Windows)",
                n.chars().take(40).collect::<String>()
            ));
        }
        let root = std::fs::canonicalize(&self.dir).map_err(|e| format!("drive directory {}: {e}", self.dir.display()))?;
        if !root.is_dir() {
            return Err(format!("drive directory {} is not a directory", self.dir.display()));
        }
        Ok(root)
    }
}

/// Where the drive is in its life on this connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveStatus {
    /// No drive in the options.
    NotConfigured,
    /// The server has not sent its logon notification on the drive channel yet, so the drive is not announced.
    Waiting,
    /// Announced; the server has not answered yet.
    Announced,
    Accepted,
    /// The server refused the drive (for example a policy that forbids drive redirection), with its status code.
    Refused(String),
}

/// State shared between the backend (inside the session's channel processing) and the session handle.
#[derive(Debug)]
pub(crate) struct DriveShared {
    /// The server's "user logged on" message arrived on the channel.
    pub logged_on: AtomicBool,
    pub status: Mutex<DriveStatus>,
}

impl DriveShared {
    pub(crate) fn new(configured: bool) -> Arc<DriveShared> {
        Arc::new(DriveShared {
            logged_on: AtomicBool::new(false),
            status: Mutex::new(if configured { DriveStatus::Waiting } else { DriveStatus::NotConfigured }),
        })
    }

    pub(crate) fn status(&self) -> DriveStatus {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn set(&self, s: DriveStatus) {
        *self.status.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }
}

struct Drive {
    name: String,
    root: PathBuf,
    read_only: bool,
    room: Room,
    inner: Box<dyn RdpdrBackend>,
}

impl std::fmt::Debug for Drive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Drive").field("name", &self.name).field("root", &self.root).field("read_only", &self.read_only).finish()
    }
}

/// The backend given to `Rdpdr`. Without a drive it serves no device and only records the logon message.
#[derive(Debug)]
pub(crate) struct DriveBackend {
    drive: Option<Drive>,
    shared: Arc<DriveShared>,
}

ironrdp_core::impl_as_any!(DriveBackend);

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn native_backend(root: &Path, _name: &str, _read_only: bool) -> Result<Box<dyn RdpdrBackend>, String> {
    let dir = root.to_str().ok_or("the drive directory path is not valid UTF-8")?;
    Ok(Box::new(ironrdp_rdpdr_native::backend::NixRdpdrBackend::new(dir.to_owned())))
}

// Not built or run here (only the Linux target is installed): the Windows backend of the same crate, which the spike
// did not exercise either (Windows checklist item 17).
#[cfg(windows)]
fn native_backend(root: &Path, name: &str, read_only: bool) -> Result<Box<dyn RdpdrBackend>, String> {
    // `canonicalize` gives a verbatim path (`\\?\C:\...`), which `RedirectedDrive::new` rejects: it wants a plain
    // drive-letter path.
    let text = root.to_string_lossy();
    let plain = match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => root.to_path_buf(),
    };
    let drive = ironrdp_rdpdr_native::RedirectedDrive::new(DRIVE_DEVICE_ID, name, plain, read_only)
        .map_err(|e| format!("drive directory {}: {e:?}", root.display()))?;
    Ok(Box::new(ironrdp_rdpdr_native::WindowsRdpdrBackendFactory::new(drive).build()))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn native_backend(_root: &Path, _name: &str, _read_only: bool) -> Result<Box<dyn RdpdrBackend>, String> {
    Err("drive redirection is not available on this platform".into())
}

impl DriveBackend {
    pub(crate) fn new(options: Option<&DriveOptions>, shared: Arc<DriveShared>) -> Result<DriveBackend, String> {
        let drive = match options {
            None => None,
            Some(o) => {
                let root = o.validate()?;
                let inner = native_backend(&root, &o.name, o.read_only)?;
                Some(Drive { name: o.name.clone(), root, read_only: o.read_only, room: Room::default(), inner })
            }
        };
        Ok(DriveBackend { drive, shared })
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    fn with_inner(root: PathBuf, read_only: bool, inner: Box<dyn RdpdrBackend>) -> DriveBackend {
        DriveBackend {
            drive: Some(Drive { name: DEFAULT_DRIVE_NAME.into(), root, read_only, room: Room::default(), inner }),
            shared: DriveShared::new(true),
        }
    }
}

/// PreferredDosName ([MS-RDPEFS] 2.2.1.3): the same rule as `ironrdp-rdpdr` (ASCII letters, digits, space, `_`, `-`,
/// `.`, at most 7), so xrdp, which takes the name from this field, sees what it saw with the crate's announce.
fn preferred_dos_name(name: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let mut n = 0;
    for ch in name.chars() {
        if n == 7 || !(ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '_' | '-' | '.')) {
            break;
        }
        out[n] = ch as u8;
        n += 1;
    }
    if n == 0 {
        out[..5].copy_from_slice(b"DRIVE");
    }
    out
}

/// DR_CORE_DEVICELIST_ANNOUNCE_REQ ([MS-RDPEFS] 2.2.2.9) with DeviceData as Windows reads it: the name as 8-bit bytes
/// and a NUL. Decoded by the crate's own decoder, so the message is the crate's type and encoder.
pub(crate) fn drive_announce(drives: &[(u32, String)]) -> Result<SvcMessage, String> {
    let mut b = Vec::new();
    b.extend_from_slice(&u32::try_from(drives.len()).map_err(|e| e.to_string())?.to_le_bytes());
    for (id, name) in drives {
        let data: Vec<u8> = name.bytes().chain([0]).collect();
        b.extend_from_slice(&8u32.to_le_bytes()); // RDPDR_DTYP_FILESYSTEM
        b.extend_from_slice(&id.to_le_bytes());
        b.extend_from_slice(&preferred_dos_name(name));
        b.extend_from_slice(&u32::try_from(data.len()).map_err(|e| e.to_string())?.to_le_bytes());
        b.extend_from_slice(&data);
    }
    let announce = ClientDeviceListAnnounce::decode(&mut ironrdp_core::ReadCursor::new(&b))
        .map_err(|e| format!("device list announce: {e}"))?;
    Ok(SvcMessage::from(RdpdrPdu::ClientDeviceListAnnounce(announce)))
}

fn rd_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_i64(b: &[u8], at: usize) -> Option<i64> {
    b.get(at..at + 8).map(|s| i64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Re-encodes a DR_DRIVE_QUERY_DIRECTORY_RSP carrying FileBothDirectoryInformation as FileDirectoryInformation.
/// Layout: RDPDR header (4) + DeviceId, CompletionId, IoStatus (12) + Length (4) + buffer ([MS-RDPEFS] 2.2.3.4.10).
fn to_directory_information(msg: &SvcMessage, req: &DeviceIoRequest) -> Option<SvcMessage> {
    let bytes = msg.encode_unframed_pdu().ok()?;
    if rd_u32(&bytes, 12)? != 0 {
        return None; // errors such as STATUS_NO_MORE_FILES do not depend on the class
    }
    let len = rd_u32(&bytes, 16)? as usize;
    let buf = bytes.get(20..20 + len)?;
    // FileBothDirectoryInformation ([MS-FSCC] 2.4.8): times @8..48, EndOfFile @40, AllocationSize @48 (unused here),
    // FileAttributes @56, FileNameLength @60, EaSize @64, ShortNameLength @68, ShortName[24] @69, FileName @93.
    let name_len = rd_u32(buf, 60)? as usize;
    let name_u16: Vec<u16> = buf.get(93..93 + name_len)?.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let info = FileDirectoryInformation::new(
        rd_i64(buf, 8)?,
        rd_i64(buf, 16)?,
        rd_i64(buf, 24)?,
        rd_i64(buf, 32)?,
        rd_i64(buf, 40)?,
        FileAttributes::from_bits_retain(rd_u32(buf, 56)?),
        String::from_utf16_lossy(&name_u16),
    );
    Some(SvcMessage::from(RdpdrPdu::ClientDriveQueryDirectoryResponse(ClientDriveQueryDirectoryResponse {
        device_io_reply: DeviceIoResponse::new(req.clone(), NtStatus::SUCCESS),
        buffer: Some(FileInformationClass::Directory(info)),
    })))
}

fn backslashes(path: &mut String) {
    if path.contains('/') {
        *path = path.replace('/', "\\");
    }
}

/// Checks a server-supplied path (relative to the drive root, `\`-separated). `Err` carries the status to answer.
fn confine(root: &Path, path: &str) -> Result<(), NtStatus> {
    let mut at = root.to_path_buf();
    let mut exists = true;
    for comp in path.split(['\\', '/']).filter(|c| !c.is_empty()) {
        if comp == ".." || comp == "." || comp.contains([':', '\0']) {
            tracing::debug!("drive: refused a path with a '..', '.', ':' or NUL component");
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        if exists {
            at.push(comp);
            match std::fs::symlink_metadata(&at) {
                Ok(m) if m.file_type().is_symlink() => {
                    tracing::debug!("drive: refused a path through a symbolic link");
                    return Err(NtStatus::ACCESS_DENIED);
                }
                Ok(_) => {}
                // Not there (yet): the rest cannot go through a link. A wildcard of a directory query ends here too.
                Err(_) => exists = false,
            }
        }
    }
    Ok(())
}

/// Access rights that change something.
fn write_access() -> DesiredAccess {
    DesiredAccess::FILE_WRITE_DATA_OR_FILE_ADD_FILE
        | DesiredAccess::FILE_APPEND_DATA_OR_FILE_ADD_SUBDIRECTORY
        | DesiredAccess::FILE_WRITE_EA
        | DesiredAccess::FILE_DELETE_CHILD
        | DesiredAccess::FILE_WRITE_ATTRIBUTES
        | DesiredAccess::DELETE
        | DesiredAccess::WRITE_DAC
        | DesiredAccess::WRITE_OWNER
        | DesiredAccess::GENERIC_WRITE
        | DesiredAccess::GENERIC_ALL
}

/// The most bytes one read request may ask for. The server chooses the number, and a backend may allocate it before it
/// looks at the file. 1 MiB is what `ironrdp-rdpdr-native` 0.9.0 takes on every system, so nothing that worked is refused
/// here; the bound no longer depends on that crate. A file of any size is copied with
/// many requests.
///
/// A larger request is refused with an error and not served in part: a read that returns less than was asked for
/// can be taken for the end of the file, and the copy would be short without anyone noticing.
const MAX_READ: u32 = 1024 * 1024;

/// The most bytes and files the server may keep in the directory. It often lies on a file system in memory
/// (`XDG_RUNTIME_DIR`), which every program of the account shares; the drive is for scripts, their output and the files an agent
/// hands over, and 1 GiB is far above those.
const MAX_HELD: u64 = 1024 * 1024 * 1024;
const MAX_ENTRIES: u64 = 20_000;
/// How long a full directory is taken to be full before it is measured again.
const MEASURE_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

/// What the directory holds: measured when the count reaches a bound, and counted between two measurements. The count only
/// grows (a file written twice counts twice), so the measurement is what decides.
#[derive(Debug, Default)]
struct Room {
    bytes: u64,
    entries: u64,
    measured: Option<std::time::Instant>,
}

impl Room {
    /// Whether `bytes` more and `entries` more fit; they are counted then.
    fn take(&mut self, root: &Path, bytes: u64, entries: u64) -> bool {
        let fits = |s: &Room| s.bytes.saturating_add(bytes) <= MAX_HELD && s.entries.saturating_add(entries) <= MAX_ENTRIES;
        if self.measured.is_none() || (!fits(self) && self.measured.is_some_and(|t| t.elapsed() >= MEASURE_AFTER)) {
            (self.bytes, self.entries) = (0, 0);
            measure(root, self);
            self.measured = Some(std::time::Instant::now());
        }
        if !fits(self) {
            return false;
        }
        self.bytes += bytes;
        self.entries += entries;
        true
    }
}

/// Adds up the directory; stops where it is over a bound anyway.
fn measure(dir: &Path, room: &mut Room) {
    let Ok(all) = std::fs::read_dir(dir) else { return };
    for e in all.filter_map(Result::ok) {
        if room.entries > MAX_ENTRIES || room.bytes > MAX_HELD {
            return;
        }
        room.entries += 1;
        let Ok(m) = e.metadata() else { continue };
        if m.is_dir() {
            measure(&e.path(), room);
        } else {
            room.bytes = room.bytes.saturating_add(m.len());
        }
    }
}

/// The refusal of a request, as the answer type its major function needs.
fn refuse(req: &ServerDriveIoRequest, status: NtStatus) -> Option<SvcMessage> {
    let pdu = match req {
        ServerDriveIoRequest::ServerCreateDriveRequest(r) => RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
            device_io_reply: DeviceIoResponse::new(r.device_io_request.clone(), status),
            file_id: 0,
            information: Information::empty(),
        }),
        ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(r) => {
            RdpdrPdu::ClientDriveQueryDirectoryResponse(ClientDriveQueryDirectoryResponse {
                device_io_reply: DeviceIoResponse::new(r.device_io_request.clone(), status),
                buffer: None,
            })
        }
        ServerDriveIoRequest::ServerDriveSetInformationRequest(r) => {
            RdpdrPdu::ClientDriveSetInformationResponse(ClientDriveSetInformationResponse::new(r, status).ok()?)
        }
        ServerDriveIoRequest::DeviceWriteRequest(r) => RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
            device_io_reply: DeviceIoResponse::new(r.device_io_request.clone(), status),
            length: 0,
        }),
        ServerDriveIoRequest::DeviceReadRequest(r) => RdpdrPdu::DeviceReadResponse(DeviceReadResponse {
            device_io_reply: DeviceIoResponse::new(r.device_io_request.clone(), status),
            read_data: Vec::new(),
        }),
        _ => return None,
    };
    Some(SvcMessage::from(pdu))
}

impl Drive {
    /// The status to refuse a request with, or `None` to serve it.
    fn check(&mut self, req: &mut ServerDriveIoRequest) -> Option<NtStatus> {
        if matches!(req, ServerDriveIoRequest::DeviceReadRequest(r) if r.length > MAX_READ) {
            return Some(NtStatus::INVALID_PARAMETER);
        }
        if let Err(status) = match &*req {
            ServerDriveIoRequest::ServerCreateDriveRequest(r) => confine(&self.root, &r.path),
            ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(r) => confine(&self.root, &r.path),
            ServerDriveIoRequest::ServerDriveSetInformationRequest(r) => match &r.set_buffer {
                FileInformationClass::Rename(rename) => confine(&self.root, &rename.file_name),
                _ => Ok(()),
            },
            _ => Ok(()),
        } {
            return Some(status);
        }
        if !self.read_only {
            // (what it adds, the length the file would have, new entries)
            let (more, length, entries) = match &*req {
                ServerDriveIoRequest::DeviceWriteRequest(r) => (r.write_data.len() as u64, r.offset.saturating_add(r.write_data.len() as u64), 0),
                ServerDriveIoRequest::ServerCreateDriveRequest(r) if r.create_disposition != CreateDisposition::FILE_OPEN && r.create_disposition != CreateDisposition::FILE_OVERWRITE => (0, 0, 1),
                ServerDriveIoRequest::ServerDriveSetInformationRequest(r) => match &r.set_buffer {
                    FileInformationClass::EndOfFile(e) => (0, u64::try_from(e.end_of_file).unwrap_or(0), 0),
                    FileInformationClass::Allocation(a) => (0, u64::try_from(a.allocation_size).unwrap_or(0), 0),
                    _ => return None,
                },
                _ => return None,
            };
            let fits = length <= MAX_HELD && self.room.take(&self.root, more, entries);
            return (!fits).then_some(NtStatus::DISK_FULL);
        }
        match req {
            ServerDriveIoRequest::ServerCreateDriveRequest(r) => {
                let changes = r.desired_access.intersects(write_access())
                    || r.create_disposition != CreateDisposition::FILE_OPEN
                    || r.create_options.contains(CreateOptions::FILE_DELETE_ON_CLOSE);
                if changes {
                    return Some(NtStatus::ACCESS_DENIED);
                }
                // MAXIMUM_ALLOWED would let the backend open for writing: ask for reading only.
                if r.desired_access.contains(DesiredAccess::MAXIMUM_ALLOWED) {
                    r.desired_access.remove(DesiredAccess::MAXIMUM_ALLOWED);
                    r.desired_access.insert(DesiredAccess::GENERIC_READ);
                }
                None
            }
            ServerDriveIoRequest::DeviceWriteRequest(_) | ServerDriveIoRequest::ServerDriveSetInformationRequest(_) => {
                Some(NtStatus::ACCESS_DENIED)
            }
            _ => None,
        }
    }

    fn handle(&mut self, mut req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        // xrdp: '/' in paths.
        match &mut req {
            ServerDriveIoRequest::ServerCreateDriveRequest(r) => backslashes(&mut r.path),
            ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(r) => backslashes(&mut r.path),
            ServerDriveIoRequest::ServerDriveSetInformationRequest(r) => {
                if let FileInformationClass::Rename(rename) = &mut r.set_buffer {
                    backslashes(&mut rename.file_name);
                }
            }
            _ => {}
        }
        if let Some(status) = self.check(&mut req) {
            if let Some(msg) = refuse(&req, status) {
                return Ok(vec![msg]);
            }
        }
        // Windows PowerShell 5.1 `Set-Content` truncates an existing file by opening it (FILE_OPEN) and setting
        // FileAllocationInformation to 0; the worker's heartbeat (`>` rewrite) does the same with FILE_OPEN_IF.
        // [MS-FSA]: an allocation below the stream size truncates. FreeRDP's drive channel handles this class like
        // EndOfFile. The published backend answers SUCCESS and changes nothing ("the allocation size is only a hint"),
        // so the old content stayed and the write landed after it (spike, pitfall 20). An allocation below the current
        // end of file becomes EndOfFile with that size (no cluster alignment: it differs from MS-FSA only for a
        // nonzero size, and Windows sent 0). A larger allocation stays a hint. Both classes carry 8 bytes, so the
        // answer's Length is the same.
        if let ServerDriveIoRequest::ServerDriveSetInformationRequest(r) = &mut req {
            if let FileInformationClass::Allocation(a) = &r.set_buffer {
                let size = a.allocation_size;
                if self.end_of_file(&r.device_io_request).is_some_and(|eof| size < eof) {
                    r.set_buffer = FileInformationClass::EndOfFile(FileEndOfFileInformation { end_of_file: size });
                }
            }
        }
        match req {
            // xrdp: FileDirectoryInformation.
            ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(mut q)
                if q.file_info_class_lvl == FileInformationClassLevel::FILE_DIRECTORY_INFORMATION =>
            {
                let io = q.device_io_request.clone();
                q.file_info_class_lvl = FileInformationClassLevel::FILE_BOTH_DIRECTORY_INFORMATION;
                let out = self.inner.handle_drive_io_request(ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(q))?;
                Ok(out.into_iter().map(|m| to_directory_information(&m, &io).unwrap_or(m)).collect())
            }
            other => self.inner.handle_drive_io_request(other),
        }
    }

    /// EndOfFile of an open file, asked from the inner backend (FileStandardInformation: AllocationSize @0, EndOfFile
    /// @8 of the buffer, which starts at byte 20 of the answer). `None` when the backend refuses.
    fn end_of_file(&mut self, io: &DeviceIoRequest) -> Option<i64> {
        let mut io = io.clone();
        io.major_function = MajorFunction::QueryInformation;
        let q = ServerDriveQueryInformationRequest {
            device_io_request: io,
            file_info_class_lvl: FileInformationClassLevel::FILE_STANDARD_INFORMATION,
        };
        let out = self.inner.handle_drive_io_request(ServerDriveIoRequest::ServerDriveQueryInformationRequest(q)).ok()?;
        let b = out.first()?.encode_unframed_pdu().ok()?;
        (rd_u32(&b, 12)? == 0).then(|| rd_i64(&b, 28)).flatten()
    }
}

impl RdpdrBackend for DriveBackend {
    fn supports_drive_security(&self) -> bool {
        self.drive.as_ref().is_some_and(|d| d.inner.supports_drive_security())
    }

    fn reset(&mut self) -> PduResult<()> {
        match &mut self.drive {
            Some(d) => d.inner.reset(),
            None => Ok(()),
        }
    }

    fn restore_drive(&mut self, device_id: u32) -> PduResult<()> {
        match &mut self.drive {
            Some(d) => d.inner.restore_drive(device_id),
            None => Ok(()),
        }
    }

    fn handle_server_device_announce_response(&mut self, pdu: ServerDeviceAnnounceResponse) -> PduResult<()> {
        let Some(d) = &mut self.drive else { return Ok(()) };
        if pdu.device_id == DRIVE_DEVICE_ID {
            if pdu.result_code == NtStatus::SUCCESS {
                self.shared.set(DriveStatus::Accepted);
            } else {
                self.shared.set(DriveStatus::Refused(format!("{:?}", pdu.result_code)));
            }
        }
        d.inner.handle_server_device_announce_response(pdu)
    }

    fn handle_scard_call(&mut self, req: DeviceControlRequest<ScardIoCtlCode>, call: ScardCall) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(d) => d.inner.handle_scard_call(req, call),
            None => Ok(Vec::new()),
        }
    }

    fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(d) => d.handle(req),
            None => Ok(Vec::new()),
        }
    }

    fn handle_drive_device_control(&mut self, req: DecodedDeviceControlRequest<AnyIoCtlCode>) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(d) => d.inner.handle_drive_device_control(req),
            None => Ok(Vec::new()),
        }
    }

    fn poll_deferred_messages(&mut self) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(d) => d.inner.poll_deferred_messages(),
            None => Ok(Vec::new()),
        }
    }

    fn handle_user_logged_on(&mut self, rdpdr: &mut Rdpdr) -> PduResult<Vec<SvcMessage>> {
        self.shared.logged_on.store(true, Ordering::SeqCst);
        let Some(d) = &mut self.drive else { return Ok(Vec::new()) };
        let mut out = d.inner.handle_user_logged_on(rdpdr)?;
        // Registers the drive as awaiting the server's acknowledgement and as announced by the caller; the crate's own
        // announce (UTF-16 DeviceData) is not sent. After a channel restart the crate forgets which drives the caller
        // announced, so this runs on every logon message.
        let _ = rdpdr.add_drive(DRIVE_DEVICE_ID, d.name.clone());
        // The Windows backend opens the drive's root here; the Nix backend has no dynamic activation and answers
        // "not supported", which is harmless (it serves its one directory for any device id).
        let _ = d.inner.add_drive(DRIVE_DEVICE_ID);
        let msg = drive_announce(&[(DRIVE_DEVICE_ID, d.name.clone())])
            .map_err(|e| ironrdp_pdu::pdu_other_err!("drive announce", source: std::io::Error::other(e)))?;
        self.shared.set(DriveStatus::Announced);
        out.push(msg);
        Ok(out)
    }

    fn handle_printer_io_request(&mut self, req: PrinterIoRequest) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(d) => d.inner.handle_printer_io_request(req),
            None => Ok(Vec::new()),
        }
    }

    fn handle_port_io_request(&mut self, req: PortIoRequest) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(d) => d.inner.handle_port_io_request(req),
            None => Ok(Vec::new()),
        }
    }

    fn reject_printer_write(&mut self, req: DeviceIoRequest) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(d) => d.inner.reject_printer_write(req),
            None => Ok(Vec::new()),
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    //! Replays of server requests against the wrapper around the Nix backend. The Windows request sequences come from
    //! the spike's drive log (0.5b).
    use super::*;
    use ironrdp_rdpdr::pdu::efs::{
        DeviceCloseRequest, DeviceCreateRequest, DeviceWriteRequest, FileAllocationInformation, MinorFunction,
        ServerDriveQueryDirectoryRequest, ServerDriveSetInformationRequest, SharedAccess,
    };
    use ironrdp_rdpdr_native::backend::NixRdpdrBackend;

    fn backend(dir: &Path, read_only: bool) -> DriveBackend {
        let root = std::fs::canonicalize(dir).unwrap();
        let inner = Box::new(NixRdpdrBackend::new(root.to_str().unwrap().to_owned()));
        DriveBackend::with_inner(root, read_only, inner)
    }

    fn io(file_id: u32, completion_id: u32, major: MajorFunction) -> DeviceIoRequest {
        DeviceIoRequest { device_id: 1, file_id, completion_id, major_function: major, minor_function: MinorFunction::from(0) }
    }

    fn bytes(out: PduResult<Vec<SvcMessage>>) -> Vec<u8> {
        let out = out.expect("answer");
        assert_eq!(out.len(), 1, "one answer");
        out[0].encode_unframed_pdu().expect("encode")
    }

    fn create(path: &str, access: DesiredAccess, disposition: CreateDisposition, completion: u32) -> ServerDriveIoRequest {
        ServerDriveIoRequest::ServerCreateDriveRequest(DeviceCreateRequest {
            device_io_request: io(0, completion, MajorFunction::Create),
            desired_access: access,
            allocation_size: 0,
            file_attributes: FileAttributes::empty(),
            shared_access: SharedAccess::FILE_SHARE_READ | SharedAccess::FILE_SHARE_WRITE,
            create_disposition: disposition,
            create_options: CreateOptions::from_bits_retain(0x0040_0060),
            path: path.to_owned(),
        })
    }

    /// (status, file id) of a create.
    fn open(d: &mut DriveBackend, path: &str, access: DesiredAccess, disposition: CreateDisposition) -> (u32, u32) {
        let b = bytes(d.handle_drive_io_request(create(path, access, disposition, 1)));
        (rd_u32(&b, 12).unwrap(), rd_u32(&b, 16).unwrap_or(0))
    }

    fn read_all(d: &mut DriveBackend, file_id: u32) -> Vec<u8> {
        let req = ironrdp_rdpdr::pdu::efs::DeviceReadRequest { device_io_request: io(file_id, 2, MajorFunction::Read), length: 4096, offset: 0 };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::DeviceReadRequest(req)));
        assert_eq!(rd_u32(&b, 12), Some(0), "read succeeds");
        let len = rd_u32(&b, 16).unwrap() as usize;
        b[20..20 + len].to_vec()
    }

    /// A platform backend that only notes the read lengths it is asked for.
    #[derive(Debug)]
    struct Lengths(Arc<Mutex<Vec<u32>>>);

    ironrdp_core::impl_as_any!(Lengths);

    impl RdpdrBackend for Lengths {
        fn handle_server_device_announce_response(&mut self, _: ServerDeviceAnnounceResponse) -> PduResult<()> {
            Ok(())
        }
        fn handle_scard_call(&mut self, _: DeviceControlRequest<ScardIoCtlCode>, _: ScardCall) -> PduResult<Vec<SvcMessage>> {
            Ok(Vec::new())
        }
        fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
            if let ServerDriveIoRequest::DeviceReadRequest(r) = req {
                self.0.lock().unwrap().push(r.length);
            }
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_read_beyond_the_bound_never_reaches_the_platform_backend() {
        let dir = tempfile::tempdir().unwrap();
        let lengths = Arc::new(Mutex::new(Vec::new()));
        let mut d = DriveBackend::with_inner(dir.path().canonicalize().unwrap(), false, Box::new(Lengths(lengths.clone())));
        let mut read = |length| {
            let req = ironrdp_rdpdr::pdu::efs::DeviceReadRequest { device_io_request: io(1, 2, MajorFunction::Read), length, offset: 0 };
            d.handle_drive_io_request(ServerDriveIoRequest::DeviceReadRequest(req)).unwrap()
        };
        for length in [0, 4096, 64 * 1024, MAX_READ] {
            assert!(read(length).is_empty(), "{length}");
        }
        for length in [MAX_READ + 1, u32::MAX] {
            let out = read(length);
            assert_eq!(out.len(), 1, "an answer, so that the server does not wait");
            let b = out[0].encode_unframed_pdu().unwrap();
            assert_eq!((rd_u32(&b, 12).map(NtStatus::from), rd_u32(&b, 16)), (Some(NtStatus::INVALID_PARAMETER), Some(0)));
        }
        assert_eq!(*lengths.lock().unwrap(), [0, 4096, 64 * 1024, MAX_READ]);
    }

    /// The session gets as much room as the bound says, and gets it back when it deletes.
    #[test]
    fn what_the_session_keeps_on_the_drive_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut room = Room::default();
        let old = |r: &mut Room| r.measured = Some(std::time::Instant::now() - 2 * MEASURE_AFTER);
        // One file rewritten without end: only what it holds counts.
        std::fs::write(root.join("a"), "12345").unwrap();
        for _ in 0..10 {
            assert!(room.take(&root, MAX_HELD / 2, 0));
            old(&mut room);
        }
        // A directory that is full.
        let big = std::fs::File::create(root.join("big")).unwrap();
        big.set_len(MAX_HELD - 5).unwrap();
        let mut room = Room::default();
        assert!(room.take(&root, 0, 0) && !room.take(&root, 1, 0));
        old(&mut room);
        assert!(!room.take(&root, 1, 0));
        std::fs::remove_file(root.join("big")).unwrap();
        old(&mut room);
        assert!(room.take(&root, 1, 0));
        // Files count too.
        let mut room = Room { entries: MAX_ENTRIES, measured: Some(std::time::Instant::now()), ..Room::default() };
        assert!(!room.take(&root, 0, 1));

        // The requests.
        let mut d = backend(dir.path(), false);
        let (status, f) = open(&mut d, r"\new.txt", DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_CREATE);
        assert_eq!(status, 0);
        let write = |offset, d: &mut DriveBackend| {
            let w = DeviceWriteRequest { device_io_request: io(f, 6, MajorFunction::Write), offset, write_data: b"x".to_vec() };
            NtStatus::from(rd_u32(&bytes(d.handle_drive_io_request(ServerDriveIoRequest::DeviceWriteRequest(w))), 12).unwrap())
        };
        assert_eq!(write(0, &mut d), NtStatus::SUCCESS);
        assert_eq!(write(MAX_HELD, &mut d), NtStatus::DISK_FULL, "beyond the bound at once");
        let set = ServerDriveSetInformationRequest {
            device_io_request: io(f, 7, MajorFunction::SetInformation),
            set_buffer: FileInformationClass::EndOfFile(FileEndOfFileInformation { end_of_file: i64::MAX }),
        };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::ServerDriveSetInformationRequest(set)));
        assert_eq!(NtStatus::from(rd_u32(&b, 12).unwrap()), NtStatus::DISK_FULL);
        d.drive.as_mut().unwrap().room = Room { bytes: MAX_HELD, entries: MAX_ENTRIES, measured: Some(std::time::Instant::now()) };
        assert_eq!(write(1, &mut d), NtStatus::DISK_FULL);
        let (status, _) = open(&mut d, r"\more.txt", DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_CREATE);
        assert_eq!(NtStatus::from(status), NtStatus::DISK_FULL);
        let (status, _) = open(&mut d, r"\new.txt", READ, CreateDisposition::FILE_OPEN);
        assert_eq!(status, 0, "what is there can be read");
        assert_eq!(std::fs::metadata(root.join("new.txt")).unwrap().len(), 1);
    }

    /// A file larger than one read comes whole through many reads.
    #[test]
    fn a_large_file_is_read_in_parts() {
        let dir = tempfile::tempdir().unwrap();
        let content: Vec<u8> = (0..5 * MAX_READ / 2).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.path().join("big.bin"), &content).unwrap();
        let mut d = backend(dir.path(), false);
        let (status, f) = open(&mut d, r"\big.bin", READ, CreateDisposition::FILE_OPEN);
        assert_eq!(status, 0);
        let mut got = Vec::new();
        for _ in 0..3 {
            let req = ironrdp_rdpdr::pdu::efs::DeviceReadRequest { device_io_request: io(f, 2, MajorFunction::Read), length: MAX_READ, offset: got.len() as u64 };
            let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::DeviceReadRequest(req)));
            assert_eq!(rd_u32(&b, 12), Some(0));
            got.extend_from_slice(&b[20..]);
        }
        assert!(got == content);
    }

    const READ: DesiredAccess = DesiredAccess::FILE_READ_DATA_OR_FILE_LIST_DIRECTORY;

    #[test]
    fn paths_stay_inside_the_directory() {
        let base = tempfile::tempdir().unwrap();
        let share = base.path().join("share");
        std::fs::create_dir(&share).unwrap();
        std::fs::write(base.path().join("outside.txt"), "outside-secret-content").unwrap();
        std::fs::write(share.join("inside.txt"), "inside").unwrap();
        std::os::unix::fs::symlink(base.path(), share.join("link")).unwrap();
        std::os::unix::fs::symlink(base.path().join("outside.txt"), share.join("file-link")).unwrap();
        let mut d = backend(&share, false);

        let (status, f) = open(&mut d, r"\inside.txt", READ, CreateDisposition::FILE_OPEN);
        assert_eq!(status, 0, "a normal file opens");
        assert_eq!(read_all(&mut d, f), b"inside");

        for (path, want) in [
            (r"\..\outside.txt", NtStatus::OBJECT_NAME_INVALID),
            (r"\sub\..\..\outside.txt", NtStatus::OBJECT_NAME_INVALID),
            ("/../outside.txt", NtStatus::OBJECT_NAME_INVALID),
            (r"\inside.txt:stream", NtStatus::OBJECT_NAME_INVALID),
            (r"\link\outside.txt", NtStatus::ACCESS_DENIED),
            (r"\file-link", NtStatus::ACCESS_DENIED),
        ] {
            let (status, _) = open(&mut d, path, READ, CreateDisposition::FILE_OPEN);
            assert_eq!(NtStatus::from(status), want, "{path}");
            let (status, _) = open(&mut d, path, DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_OVERWRITE_IF);
            assert_eq!(NtStatus::from(status), want, "{path} for writing");
        }
        // A listing through the link is refused too.
        let q = ServerDriveQueryDirectoryRequest {
            device_io_request: io(f, 3, MajorFunction::DirectoryControl),
            file_info_class_lvl: FileInformationClassLevel::FILE_BOTH_DIRECTORY_INFORMATION,
            initial_query: 1,
            path: r"\link\*".to_owned(),
        };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(q)));
        assert_eq!(NtStatus::from(rd_u32(&b, 12).unwrap()), NtStatus::ACCESS_DENIED);
        assert_eq!(std::fs::read_to_string(base.path().join("outside.txt")).unwrap(), "outside-secret-content", "untouched");
    }

    /// job-yd4.5 (4): the name check passes, then a local process swaps a directory (and a file) of the share for a
    /// symbolic link to the outside before the backend opens the path. The backend's descriptor walk refuses both, for
    /// reading and for writing, and nothing outside changes.
    #[test]
    fn a_link_swapped_in_after_the_check_is_not_followed() {
        let base = tempfile::tempdir().unwrap();
        let share = base.path().join("share");
        let outside = base.path().join("outside");
        std::fs::create_dir_all(share.join("sub")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(share.join("sub").join("data.txt"), "inside").unwrap();
        std::fs::write(share.join("file.txt"), "inside").unwrap();
        std::fs::write(outside.join("data.txt"), "outside-secret-content").unwrap();
        std::fs::write(outside.join("file.txt"), "outside-secret-content").unwrap();
        let mut d = backend(&share, false);

        let cases = [
            (r"\sub\data.txt", READ, CreateDisposition::FILE_OPEN),
            (r"\sub\data.txt", DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_OVERWRITE_IF),
            (r"\sub\new.txt", DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_CREATE),
            (r"\file.txt", READ, CreateDisposition::FILE_OPEN),
            (r"\file.txt", DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_OVERWRITE_IF),
        ];
        for (n, (path, access, disposition)) in cases.into_iter().enumerate() {
            let mut req = create(path, access.clone(), disposition, 10 + n as u32);
            let drive = d.drive.as_mut().unwrap();
            assert_eq!(drive.check(&mut req), None, "{path}: the name check passes while the share is plain");
            // The swap, between the check and the open.
            let parked = base.path().join(format!("parked-{n}"));
            std::fs::create_dir(&parked).unwrap();
            std::fs::rename(share.join("sub"), parked.join("sub")).unwrap();
            std::fs::rename(share.join("file.txt"), parked.join("file.txt")).unwrap();
            std::os::unix::fs::symlink(&outside, share.join("sub")).unwrap();
            std::os::unix::fs::symlink(outside.join("file.txt"), share.join("file.txt")).unwrap();
            let b = bytes(drive.inner.handle_drive_io_request(req));
            let status = rd_u32(&b, 12).unwrap();
            assert_ne!(status, 0, "{path} with {access:?}: the backend followed the swapped-in link");
            // Back to the plain share for the next case.
            std::fs::remove_file(share.join("sub")).unwrap();
            std::fs::remove_file(share.join("file.txt")).unwrap();
            std::fs::rename(parked.join("sub"), share.join("sub")).unwrap();
            std::fs::rename(parked.join("file.txt"), share.join("file.txt")).unwrap();
        }
        assert_eq!(std::fs::read_to_string(outside.join("data.txt")).unwrap(), "outside-secret-content");
        assert_eq!(std::fs::read_to_string(outside.join("file.txt")).unwrap(), "outside-secret-content");
        assert!(!outside.join("new.txt").exists(), "nothing was created outside");
    }

    #[test]
    fn read_only_refuses_every_change() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "original").unwrap();
        let mut d = backend(dir.path(), true);
        let (status, f) = open(&mut d, r"\a.txt", READ, CreateDisposition::FILE_OPEN);
        assert_eq!(status, 0, "reading is allowed");
        assert_eq!(read_all(&mut d, f), b"original");
        for (access, disposition) in [
            (DesiredAccess::FILE_WRITE_DATA_OR_FILE_ADD_FILE, CreateDisposition::FILE_OPEN),
            (DesiredAccess::DELETE, CreateDisposition::FILE_OPEN),
            (READ, CreateDisposition::FILE_CREATE),
            (READ, CreateDisposition::FILE_OVERWRITE_IF),
        ] {
            let (status, _) = open(&mut d, r"\new-or-a.txt", access.clone(), disposition);
            assert_eq!(NtStatus::from(status), NtStatus::ACCESS_DENIED, "{access:?} {disposition:?}");
        }
        let w = DeviceWriteRequest { device_io_request: io(f, 4, MajorFunction::Write), offset: 0, write_data: b"x".to_vec() };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::DeviceWriteRequest(w)));
        assert_eq!(NtStatus::from(rd_u32(&b, 12).unwrap()), NtStatus::ACCESS_DENIED);
        let s = ServerDriveSetInformationRequest {
            device_io_request: io(f, 5, MajorFunction::SetInformation),
            set_buffer: FileInformationClass::EndOfFile(FileEndOfFileInformation { end_of_file: 0 }),
        };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::ServerDriveSetInformationRequest(s)));
        assert_eq!(NtStatus::from(rd_u32(&b, 12).unwrap()), NtStatus::ACCESS_DENIED);
        assert_eq!(std::fs::read_to_string(dir.path().join("a.txt")).unwrap(), "original");
        assert!(!dir.path().join("new-or-a.txt").exists());
    }

    /// Windows PowerShell `Set-Content` on an existing file, as in the spike's run 6 drive log: open with FILE_OPEN,
    /// allocation 0, close; open with FILE_OPEN_IF, size, write at that size. The file must hold only the new text.
    #[test]
    fn set_content_sequence_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let old = "stale content from an earlier run, longer than the new text\r\n".repeat(3);
        let new = "hello-from-session-0 \u{17a}d\u{17a}b\u{142}o\r\n";
        std::fs::write(dir.path().join("from-session.txt"), &old).unwrap();
        let mut d = backend(dir.path(), false);
        let (status, f) = open(&mut d, r"\from-session.txt", DesiredAccess::from_bits_retain(0x0012_0196), CreateDisposition::FILE_OPEN);
        assert_eq!(status, 0);
        let set = ServerDriveSetInformationRequest {
            device_io_request: io(f, 2, MajorFunction::SetInformation),
            set_buffer: FileInformationClass::Allocation(FileAllocationInformation { allocation_size: 0 }),
        };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::ServerDriveSetInformationRequest(set)));
        assert_eq!(rd_u32(&b, 12), Some(0), "STATUS_SUCCESS");
        assert_eq!(rd_u32(&b, 16), Some(8), "Length echoes the 8-byte FileAllocationInformation");
        let close = DeviceCloseRequest { device_io_request: io(f, 3, MajorFunction::Close) };
        assert_eq!(rd_u32(&bytes(d.handle_drive_io_request(ServerDriveIoRequest::DeviceCloseRequest(close))), 12), Some(0));
        let (status, f) =
            open(&mut d, r"\from-session.txt", DesiredAccess::from_bits_retain(0x0012_019f), CreateDisposition::FILE_OPEN_IF);
        assert_eq!(status, 0);
        let q = ServerDriveQueryInformationRequest {
            device_io_request: io(f, 5, MajorFunction::QueryInformation),
            file_info_class_lvl: FileInformationClassLevel::FILE_STANDARD_INFORMATION,
        };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::ServerDriveQueryInformationRequest(q)));
        let size = rd_i64(&b, 28).unwrap();
        assert_eq!(size, 0, "the writer sees an empty file");
        let write = DeviceWriteRequest { device_io_request: io(f, 6, MajorFunction::Write), offset: 0, write_data: new.as_bytes().to_vec() };
        assert_eq!(rd_u32(&bytes(d.handle_drive_io_request(ServerDriveIoRequest::DeviceWriteRequest(write))), 12), Some(0));
        let close = DeviceCloseRequest { device_io_request: io(f, 7, MajorFunction::Close) };
        bytes(d.handle_drive_io_request(ServerDriveIoRequest::DeviceCloseRequest(close)));
        assert_eq!(std::fs::read_to_string(dir.path().join("from-session.txt")).unwrap(), new);
    }

    /// xrdp's listing class is answered (the published backend refuses it).
    #[test]
    fn file_directory_information_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "x").unwrap();
        let mut d = backend(dir.path(), false);
        let mut req = create("/", DesiredAccess::FILE_READ_DATA_OR_FILE_LIST_DIRECTORY, CreateDisposition::FILE_OPEN, 1);
        if let ServerDriveIoRequest::ServerCreateDriveRequest(r) = &mut req {
            r.create_options = CreateOptions::FILE_DIRECTORY_FILE;
        }
        let b = bytes(d.handle_drive_io_request(req));
        assert_eq!(rd_u32(&b, 12), Some(0), "the root opens with a '/' path");
        let f = rd_u32(&b, 16).unwrap();
        let q = ServerDriveQueryDirectoryRequest {
            device_io_request: io(f, 3, MajorFunction::DirectoryControl),
            file_info_class_lvl: FileInformationClassLevel::FILE_DIRECTORY_INFORMATION,
            initial_query: 1,
            path: "/*".to_owned(),
        };
        let b = bytes(d.handle_drive_io_request(ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(q)));
        assert_eq!(rd_u32(&b, 12), Some(0), "STATUS_SUCCESS");
    }

    /// The announce as Windows reads it (8-bit DeviceData), byte for byte.
    #[test]
    fn drive_announce_bytes() {
        let b = drive_announce(&[(1, "ai".to_owned())]).unwrap().encode_unframed_pdu().unwrap();
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x72, 0x44, 0x41, 0x44,       // RDPDR_CTYP_CORE, PAKID_CORE_DEVICELIST_ANNOUNCE
            1, 0, 0, 0,                   // DeviceCount
            8, 0, 0, 0,                   // RDPDR_DTYP_FILESYSTEM
            1, 0, 0, 0,                   // DeviceId
            b'a', b'i', 0, 0, 0, 0, 0, 0, // PreferredDosName
            3, 0, 0, 0,                   // DeviceDataLength
            b'a', b'i', 0,                // DeviceData: 8-bit name + NUL
        ];
        assert_eq!(b, want);
    }

    #[test]
    fn drive_options_are_validated() {
        let dir = tempfile::tempdir().unwrap();
        assert!(DriveOptions::new(dir.path()).validate().is_ok());
        for bad in ["", "za\u{17c}\u{f3}\u{142}\u{107}", "a b", "a/b", &"x".repeat(33)] {
            let o = DriveOptions { name: bad.to_owned(), ..DriveOptions::new(dir.path()) };
            assert!(o.validate().is_err(), "{bad:?}");
        }
        assert!(DriveOptions::new(dir.path().join("missing")).validate().is_err());
    }
}
