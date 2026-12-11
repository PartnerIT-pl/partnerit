//! The listening endpoint on Windows: a named pipe, `--pipe \\.\pipe\<name>`.
//!
//! It keeps the Unix socket's rule (a 0700 directory and a 0600 socket: only this user, only this machine) this way:
//! - The pipe's DACL has one entry, full access for the user the core runs as, and inherits nothing (SDDL
//!   `D:P(A;;GA;;;<user SID>)`). The default DACL of a named pipe would also give read access to Everyone and to the
//!   anonymous account. Processes of the same user at a lower integrity level (a sandboxed browser) cannot write to
//!   it either, by the default mandatory label, and app containers are not granted by the user's SID alone.
//! - `PIPE_REJECT_REMOTE_CLIENTS`: nobody connects over the network.
//! - The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`: when any process already has a pipe of that
//!   name, the core refuses to start (exit code 2) instead of sharing the name, as it refuses a socket somebody
//!   listens on. Between clients there is always one waiting instance of the core's own, so the name is never free.
//! - The application chooses a new name with 128 random bits for every start, and its client checks that the server
//!   end of the pipe belongs to the core it started (`GetNamedPipeServerProcessId`), so it never talks to a pipe that
//!   somebody else made under that name.
//!
//! A named pipe is not a file: it goes away with its last handle, so there is nothing to remove at exit and the guard
//! does nothing.

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ACCESS_DENIED, HANDLE, HLOCAL};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The prefix every local pipe name has.
const PREFIX: &str = r"\\.\pipe\";
/// Longest pipe name Windows accepts.
const MAX_NAME: usize = 256;

pub type Reader = ReadHalf<NamedPipeServer>;
pub type Writer = WriteHalf<NamedPipeServer>;

/// Nothing to clean up (see the module documentation).
pub struct SocketGuard;

/// A security descriptor made by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
struct Descriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is plain memory that is only read after it is made, and freed once.
unsafe impl Send for Descriptor {}
unsafe impl Sync for Descriptor {}

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The string SID of the user this process runs as.
fn user_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle this function owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let h = std::os::windows::io::AsRawHandle::as_raw_handle(&token) as HANDLE;
    let mut len = 0u32;
    // The first call only reports the size.
    unsafe { GetTokenInformation(h, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    if unsafe { GetTokenInformation(h, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the buffer now holds a TOKEN_USER, aligned for it (u64 elements), whose SID points into the buffer.
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut s: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut s) } == 0 {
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

/// Full access for this user only, nothing inherited.
fn owner_only() -> io::Result<Descriptor> {
    let sddl = wide(&format!("D:P(A;;GA;;;{})", user_sid()?));
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Descriptor(sd))
}

/// The pipe the core serves on.
pub struct Listener {
    name: String,
    descriptor: Descriptor,
    /// The instance waiting for the next client.
    next: NamedPipeServer,
}

fn instance(name: &str, d: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: d.0, bInheritHandle: 0 };
    let mut o = ServerOptions::new();
    o.first_pipe_instance(first).reject_remote_clients(true);
    // SAFETY: `sa` and the descriptor it points to are valid for the call.
    unsafe { o.create_with_security_attributes_raw(OsStr::new(name), (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>()) }
}

/// Creates the pipe `name` (`\\.\pipe\...`) for this user only. A name that any process already uses is refused.
pub fn bind_private(name: &Path) -> Result<(Listener, SocketGuard), String> {
    let name = name.to_str().ok_or("the pipe name is not valid Unicode")?.to_string();
    let lower = name.to_ascii_lowercase();
    if !lower.starts_with(PREFIX) || name.len() == PREFIX.len() || name[PREFIX.len()..].contains('\\') {
        return Err(format!("the pipe name {name} must be {PREFIX}<name>"));
    }
    if name.len() > MAX_NAME {
        return Err(format!("the pipe name is {} characters long; the limit is {MAX_NAME}", name.len()));
    }
    let descriptor = owner_only().map_err(|e| format!("cannot make the pipe's security descriptor: {e}"))?;
    let next = instance(&name, &descriptor, true).map_err(|e| {
        if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            format!("another process already has a pipe named {name}")
        } else {
            format!("cannot listen on {name}: {e}")
        }
    })?;
    Ok((Listener { name, descriptor, next }, SocketGuard))
}

impl Listener {
    /// The next client, as its two halves.
    pub async fn accept(&mut self) -> io::Result<(Reader, Writer)> {
        let r = self.next.connect().await;
        // The next instance exists before the connected one is handed over, so the name always has one of ours.
        let fresh = instance(&self.name, &self.descriptor, false)?;
        let connected = std::mem::replace(&mut self.next, fresh);
        r?;
        Ok(tokio::io::split(connected))
    }
}
