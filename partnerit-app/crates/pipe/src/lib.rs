//! Named pipes and events on Windows that only this user can open: the core's link (`\\.\pipe\partnerit-core-…`), the
//! askpass endpoint and the agents' socket, each with the check of the process on the other end. Empty on every other
//! system, where private Unix sockets do the same work.
//!
//! The rule is the Unix socket's (a 0700 directory and a 0600 socket: only this user, only this machine), kept this
//! way:
//! - Every pipe and event has a DACL with one entry, full access for the user this process runs as, and inherits
//!   nothing (SDDL `O:<user SID>D:P(A;;GA;;;<user SID>)`, [`OwnerOnly`]). The default DACL of a named pipe would also give read
//!   access to Everyone and to the anonymous account. Processes of the same user at a lower integrity level (a
//!   sandboxed browser) cannot write to it either, by the default mandatory label, and app containers are not granted
//!   by the user's SID alone.
//! - `PIPE_REJECT_REMOTE_CLIENTS`: nobody connects over the network.
//! - The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`: when any process already has a pipe of that
//!   name, the server refuses to start instead of sharing the name ([`Listener::bind`]). Between clients there is
//!   always one waiting instance of the server's own, so the name is never free while it runs, and the DACL keeps
//!   other users from adding instances.
//! - Names carry 128 random bits ([`random_name`]), so nobody can take a name before the server does.
//! - The server accepts only clients whose process runs as this user ([`Listener::accept`]; the counterpart of
//!   `SO_PEERCRED`), and a client talks only to a server whose process runs as this user ([`connect`],
//!   [`PipeFile::open`]). A process whose user cannot be read (one of a higher integrity level) is refused.
//! - A client also checks who owns the pipe itself. The process id the system names is the one that created the pipe, and
//!   it can belong to another process once that one ended; the owner of the pipe stays the one who made it.
//!
//! None of this protects against a hostile program of the same user (plan, "Protection limits").
//!
//! The asynchronous server and client need the `tokio` feature (the core, the window); [`PipeFile`] is the blocking
//! client of the helper programs.
#![cfg(windows)]

mod blocking;
#[cfg(feature = "tokio")]
mod nonblocking;

pub use blocking::PipeFile;
#[cfg(feature = "tokio")]
pub use nonblocking::{client_pid, connect, server_pid, Listener};

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenEventW, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    INFINITE, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// The prefix of every local pipe name.
pub const PREFIX: &str = r"\\.\pipe\";
/// The longest pipe name Windows accepts.
pub const MAX_NAME: usize = 256;

/// A NUL-terminated UTF-16 copy of `s`.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle the caller owns and hands over.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

pub(crate) fn raw(h: &impl AsRawHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

/// The `TOKEN_USER` of a process's token, in a buffer aligned for it.
struct TokenUserBuf(Vec<u64>);

impl TokenUserBuf {
    fn of_process(process: HANDLE) -> io::Result<TokenUserBuf> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: plain out-parameter.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = owned(token)?;
        let mut len = 0u32;
        // The first call only reports the size.
        // SAFETY: a null buffer of length 0 is allowed for the size query.
        unsafe { GetTokenInformation(raw(&token), TokenUser, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: the buffer is at least `len` bytes long.
        if unsafe { GetTokenInformation(raw(&token), TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(TokenUserBuf(buf))
    }

    fn sid(&self) -> PSID {
        // SAFETY: the buffer holds a TOKEN_USER, aligned for it (u64 elements), whose SID points into the buffer.
        unsafe { (*(self.0.as_ptr() as *const TOKEN_USER)).User.Sid }
    }
}

/// The user this process runs as, read once.
fn this_user() -> io::Result<&'static TokenUserBuf> {
    static ME: OnceLock<TokenUserBuf> = OnceLock::new();
    if let Some(me) = ME.get() {
        return Ok(me);
    }
    // SAFETY: the pseudo-handle of this process needs no closing.
    let me = TokenUserBuf::of_process(unsafe { GetCurrentProcess() })?;
    let _ = ME.set(me);
    Ok(ME.get().expect("set above"))
}

/// The string SID (`S-1-5-21-…`) of the user this process runs as.
pub fn user_sid_string() -> io::Result<String> {
    let sid = this_user()?.sid();
    let mut s: *mut u16 = std::ptr::null_mut();
    // SAFETY: a valid SID; the call allocates the string.
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a NUL-terminated string allocated by the call, freed below.
    let text = unsafe {
        let n = (0..).take_while(|&i| *s.add(i) != 0).count();
        let t = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s as HLOCAL);
        t
    };
    Ok(text)
}

/// Whether process `pid` runs as this user. An error when its user cannot be read (the process ended, or it runs at a
/// higher integrity level): the callers refuse it then.
pub fn process_is_this_user(pid: u32) -> io::Result<bool> {
    // SAFETY: plain arguments; the handle is owned below.
    let process = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    let theirs = TokenUserBuf::of_process(raw(&process))?;
    // SAFETY: two valid SIDs.
    Ok(unsafe { EqualSid(this_user()?.sid(), theirs.sid()) } != 0)
}

/// Whether a pipe owned by `owner` is one of this user's servers. The owner is this user ([`OwnerOnly`] names it), or the
/// administrators: the pipe of an elevated process made by a version before 0.3.0 has them as its owner, which is the
/// system's default there, and nobody can give an object to them without being one.
///
/// # Safety
/// `owner` is a valid SID.
unsafe fn is_our_owner(owner: PSID) -> io::Result<bool> {
    Ok(EqualSid(this_user()?.sid(), owner) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0)
}

/// Whether the pipe behind the client's handle `pipe` belongs to this user ([`is_our_owner`]).
fn pipe_is_ours(pipe: HANDLE) -> io::Result<bool> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a valid handle opened with GENERIC_READ (which has READ_CONTROL) and out-parameters; `owner` points into
    // `sd`, which the call allocates and which is freed after its last use.
    unsafe {
        let rc = GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let ours = if owner.is_null() { Ok(false) } else { is_our_owner(owner) };
        LocalFree(sd as HLOCAL);
        ours
    }
}

/// The process id of the server behind the client's handle `pipe`.
pub(crate) fn server_of(pipe: HANDLE) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: a valid pipe handle and an out-parameter.
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// The checks of a client that just opened the pipe `name`, before it sends anything: the pipe belongs to this user and its
/// server runs as this user. What cannot be read is refused. Gives the server's process id.
pub(crate) fn check_server(pipe: HANDLE, name: &str) -> io::Result<u32> {
    let refused = |what: &str| io::Error::new(io::ErrorKind::PermissionDenied, format!("{what} {name} does not belong to this user"));
    if !pipe_is_ours(pipe).unwrap_or(false) {
        return Err(refused("the pipe"));
    }
    let pid = server_of(pipe)?;
    if !process_is_this_user(pid).unwrap_or(false) {
        return Err(refused("the process serving"));
    }
    Ok(pid)
}

/// The executable of process `pid`.
pub fn process_image(pid: u32) -> io::Result<PathBuf> {
    // SAFETY: plain arguments; the handle is owned below.
    let process = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY: the buffer holds `len` characters.
    if unsafe { QueryFullProcessImageNameW(raw(&process), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// A security descriptor that belongs to this user (also when the process is elevated, where the default owner is the
/// administrators' group), gives full access to this user only and inherits nothing.
pub struct OwnerOnly(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is plain memory that is only read after it is made, and freed once.
unsafe impl Send for OwnerOnly {}
unsafe impl Sync for OwnerOnly {}

impl Drop for OwnerOnly {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once.
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

impl OwnerOnly {
    pub fn new() -> io::Result<OwnerOnly> {
        let sid = user_sid_string()?;
        let sddl = wide(format!("O:{sid}D:P(A;;GA;;;{sid})"));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string; the call allocates the descriptor.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnerOnly(sd))
    }

    /// Security attributes that point at this descriptor; valid while it lives. Not inheritable.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.0 as *mut c_void, bInheritHandle: 0 }
    }
}

/// `\\.\pipe\<prefix>-<pid>-<32 hex digits>`: 128 random bits, a new name for every server.
pub fn random_name(prefix: &str) -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the system's random source");
    format!("{PREFIX}{prefix}-{}-{}", std::process::id(), b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// Checks that `name` is a local pipe name `\\.\pipe\<name>` Windows accepts.
pub fn check_name(name: &str) -> Result<(), String> {
    let lower = name.to_ascii_lowercase();
    if !lower.starts_with(PREFIX) || name.len() == PREFIX.len() || name[PREFIX.len()..].contains('\\') {
        return Err(format!("the pipe name {name} must be {PREFIX}<name>"));
    }
    if name.len() > MAX_NAME {
        return Err(format!("the pipe name is {} characters long; the limit is {MAX_NAME}", name.len()));
    }
    Ok(())
}

/// A manual-reset event that only this user can open, by a name in the session's namespace (`Local\…`).
pub struct Event(OwnedHandle);

impl Event {
    /// Creates the event `name`; refused when any process already has an object of that name.
    pub fn create(name: &str) -> io::Result<Event> {
        let descriptor = OwnerOnly::new()?;
        let sa = descriptor.attributes();
        let w = wide(name);
        // SAFETY: valid attributes and a NUL-terminated name.
        let h = unsafe { CreateEventW(&sa, 1, 0, w.as_ptr()) };
        let already = io::Error::last_os_error().raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32);
        let event = owned(h)?;
        if already {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("another process already has an object named {name}")));
        }
        Ok(Event(event))
    }

    /// Blocks until the event is set.
    pub fn wait(&self) {
        // SAFETY: a valid event handle.
        unsafe { WaitForSingleObject(raw(&self.0), INFINITE) };
    }

    /// Sets the event `name` that another process of this user created.
    pub fn set(name: &str) -> io::Result<()> {
        let w = wide(name);
        // SAFETY: a NUL-terminated name; the handle is owned below.
        let event = owned(unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, w.as_ptr()) })?;
        // SAFETY: a valid event handle opened for EVENT_MODIFY_STATE.
        if unsafe { SetEvent(raw(&event)) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_random_and_valid() {
        let (a, b) = (random_name("partnerit-test"), random_name("partnerit-test"));
        assert_ne!(a, b);
        assert!(check_name(&a).is_ok(), "{a}");
        assert!(check_name(r"\\.\pipe\").is_err());
        assert!(check_name(r"\\.\pipe\a\b").is_err());
        assert!(check_name(r"C:\x").is_err());
    }

    #[test]
    fn this_process_runs_as_this_user() {
        assert!(process_is_this_user(std::process::id()).unwrap());
        assert!(user_sid_string().unwrap().starts_with("S-1-"));
        assert!(process_image(std::process::id()).unwrap().is_file());
    }

    #[test]
    fn a_pipe_of_another_account_is_not_ours() {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        let ours = |sid: &str| {
            let mut p: PSID = std::ptr::null_mut();
            // SAFETY: a NUL-terminated string; the call allocates the SID, freed after its last use.
            unsafe {
                assert_ne!(ConvertStringSidToSidW(wide(sid).as_ptr(), &mut p), 0, "{sid}");
                let r = is_our_owner(p).unwrap();
                LocalFree(p as HLOCAL);
                r
            }
        };
        assert!(ours(&user_sid_string().unwrap()));
        // The administrators: a server of a version before 0.3.0 that runs elevated.
        assert!(ours("S-1-5-32-544"));
        // Another account of this computer, the users' group, everyone, the network service.
        let me = user_sid_string().unwrap();
        for other in [format!("{}-4242", me.rsplit_once('-').unwrap().0).as_str(), "S-1-5-32-545", "S-1-1-0", "S-1-5-20"] {
            assert!(!ours(other), "{other}");
        }
    }

    #[test]
    fn an_event_is_set_by_its_name_and_its_name_is_taken() {
        let name = format!(r"Local\partnerit-test-{}", random_name("e").rsplit('-').next().unwrap());
        let e = Event::create(&name).unwrap();
        assert_eq!(Event::create(&name).err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));
        Event::set(&name).unwrap();
        e.wait();
    }
}
