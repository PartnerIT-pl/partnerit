//! The Windows system calls of a launch (job-213, design `docs/design/agents-windows.md`): directories only this user
//! may open, links to the user's own CLI files without developer mode, whether a process runs, and a job object that
//! ends a status command's whole process tree.

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, STILL_ACTIVE};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CreateHardLinkW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle the caller owns and hands over.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// A security descriptor that gives this user full access and nothing to anyone else, inherited by every file and
/// directory created inside (SDDL `D:P(A;OICI;FA;;;<user SID>)`, protected from the parent's entries): the counterpart
/// of mode 0700 and 0600 on Unix. The pipes of `partnerit-pipe` use the same single entry.
struct OwnerOnly(PSECURITY_DESCRIPTOR);

impl OwnerOnly {
    fn new() -> io::Result<OwnerOnly> {
        let sddl = wide(format!("D:P(A;OICI;FA;;;{})", partnerit_pipe::user_sid_string()?));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SDDL string; the call allocates the descriptor, freed in Drop.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnerOnly(sd))
    }
}

impl Drop for OwnerOnly {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once.
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

/// Creates the directory `dir` (its parent must exist) with an access list for this user only ([`OwnerOnly`]). An
/// existing directory is an `AlreadyExists` error, as `DirBuilder::create` gives.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    let sd = OwnerOnly::new()?;
    let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: 0 };
    let path = wide(dir.as_os_str());
    // SAFETY: a NUL-terminated path and valid attributes.
    if unsafe { CreateDirectoryW(path.as_ptr(), &sa) } == 0 {
        // SAFETY: no call in between.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Links `link` to `original` without developer mode or administrator rights, where Unix uses a symbolic link: a
/// directory gets a junction, a file a hard link. Both need `original` on a local volume, and a hard link needs it on
/// the volume of `link` (the user's profile and `%LOCALAPPDATA%` normally share one); otherwise the error says so, and
/// the launch is refused rather than given a copy, because a copy of a login file would take the CLI's token refresh
/// away from the user's own file. As with a symbolic link, the CLI's writes into the file or the directory reach the
/// user's own; removing the launch directory removes the junction and the hard link, never what they point to
/// (`std::fs::remove_dir_all` does not follow junctions).
pub fn link(original: &Path, link: &Path) -> io::Result<()> {
    let meta = std::fs::metadata(original)?;
    let r = if meta.is_dir() { junction(original, link) } else { hard_link(original, link) };
    r.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{} could not be linked into the launch directory as {} ({e}); on Windows the launch links your CLI files with \
                 junctions and hard links, which need them on a local drive and, for files, on the drive of the PartnerIT core's \
                 runtime directory",
                original.display(),
                if meta.is_dir() { "a junction" } else { "a hard link" }
            ),
        )
    })
}

fn hard_link(original: &Path, link: &Path) -> io::Result<()> {
    let (o, l) = (wide(original.as_os_str()), wide(link.as_os_str()));
    // SAFETY: NUL-terminated paths.
    if unsafe { CreateHardLinkW(l.as_ptr(), o.as_ptr(), std::ptr::null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00a4;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xa000_0003;

/// A junction (a mount point reparse point) at `link`, a new empty directory, pointing at the directory `original`.
fn junction(original: &Path, link: &Path) -> io::Result<()> {
    let target = crate::launcher::plain_path(&std::path::absolute(original)?);
    // The substitute name is the NT path (`\??\C:\…`), the print name the plain one; both without a trailing NUL in
    // their lengths, each followed by one NUL in the buffer.
    let print: Vec<u16> = target.as_os_str().encode_wide().collect();
    let mut subst: Vec<u16> = r"\??\".encode_utf16().collect();
    subst.extend_from_slice(&print);
    let (sl, pl) = (subst.len() * 2, print.len() * 2);
    let path_buffer_len = sl + 2 + pl + 2;
    // ReparseTag, ReparseDataLength, Reserved, then the mount point header (4 x u16) and the path buffer.
    let data_len = 8 + path_buffer_len;
    let mut buf: Vec<u8> = Vec::with_capacity(8 + data_len);
    buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf.extend_from_slice(&u16::try_from(data_len).map_err(|_| io::Error::other("the junction target is too long"))?.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    for v in [0usize, sl, sl + 2, pl] {
        buf.extend_from_slice(&(v as u16).to_le_bytes());
    }
    for w in subst.iter().chain(&[0]).chain(&print).chain(&[0]) {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    std::fs::create_dir(link)?;
    let made = (|| {
        let p = wide(link.as_os_str());
        // SAFETY: a NUL-terminated path; the handle is owned below.
        let h = unsafe {
            CreateFileW(
                p.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        let h = owned(h)?;
        let mut returned = 0u32;
        // SAFETY: the buffer holds a complete REPARSE_DATA_BUFFER of the stated length.
        let ok = unsafe {
            DeviceIoControl(
                h.as_raw_handle() as HANDLE,
                FSCTL_SET_REPARSE_POINT,
                buf.as_ptr() as *const c_void,
                buf.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if made.is_err() {
        let _ = std::fs::remove_dir(link);
    }
    made
}

/// How many names (hard links) the file at `path` has; `None` when it cannot be opened. A launch's hard link to a
/// user's file has at least 2; a file the CLI wrote in its place has 1.
pub fn link_count(path: &Path) -> Option<u32> {
    let p = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path; no access is asked for, only the file's attributes are read.
    let h = unsafe {
        CreateFileW(p.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut())
    };
    let h = owned(h).ok()?;
    // SAFETY: plain data out-parameter.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a valid handle and a buffer of the right type.
    (unsafe { GetFileInformationByHandle(h.as_raw_handle() as HANDLE, &mut info) } != 0).then_some(info.nNumberOfLinks)
}

/// Whether a process with this id runs (access denied means it runs under another user).
pub fn process_alive(pid: u32) -> bool {
    // SAFETY: plain call; the handle is owned below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        // SAFETY: no call in between.
        return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    }
    let Ok(h) = owned(h) else { return false };
    let mut code = 0u32;
    // SAFETY: a valid process handle.
    (unsafe { GetExitCodeProcess(h.as_raw_handle() as HANDLE, &mut code) } != 0) && code == STILL_ACTIVE as u32
}

/// The creation time of process `pid` (100-nanosecond intervals since 1601) and whether it still runs; `None` when it
/// cannot be opened. The pair identifies a process exactly: a reused id has another creation time.
pub fn process_state(pid: u32) -> Option<(u64, bool)> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    // SAFETY: plain call; the handle is owned below.
    let h = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }).ok()?;
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: a valid process handle and four out-parameters.
    if unsafe { GetProcessTimes(h.as_raw_handle() as HANDLE, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return None;
    }
    let start = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    let mut code = 0u32;
    // SAFETY: a valid process handle.
    let running = unsafe { GetExitCodeProcess(h.as_raw_handle() as HANDLE, &mut code) } != 0 && code == STILL_ACTIVE as u32;
    Some((start, running))
}

/// A job object that ends every process in it when it is dropped (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`): a status
/// command or `codex app-server` run through npm's launcher is Node.js starting the CLI's own program, and killing the
/// first process alone would leave the second running.
pub struct KillOnDrop {
    /// Held for its closing: closing the last handle of the job ends every process in it.
    _job: OwnedHandle,
}

impl KillOnDrop {
    /// Puts `child` into a new job. Processes it starts afterwards are in the job too; one it started before (in the
    /// microseconds since the spawn) is not, which Node.js's start-up time makes unlikely.
    pub fn contain(child: &std::process::Child) -> io::Result<KillOnDrop> {
        // SAFETY: an anonymous job with default security.
        let job = owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })?;
        // SAFETY: plain data.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: a valid job handle and a buffer of the stated type and size.
        let ok = unsafe {
            SetInformationJobObject(
                job.as_raw_handle() as HANDLE,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: valid job and process handles.
        if unsafe { AssignProcessToJobObject(job.as_raw_handle() as HANDLE, child.as_raw_handle() as HANDLE) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(KillOnDrop { _job: job })
    }
}
