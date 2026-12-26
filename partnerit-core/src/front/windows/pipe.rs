//! The hand-off pipe on Windows: how the front gives a TCP connection to the account's core.
//!
//! The front owns the message-mode named pipe [`PIPE`]; it creates the first instance with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`, refuses remote clients, and its descriptor lets every signed-in account connect but
//! only the front create instances ([`rules::pipe_sddl`]). Every core of an account connects and sends [`HELLO`]; the
//! front knows the core by the kernel's answer for the client's process (`GetNamedPipeClientProcessId`) and by the
//! client's token (impersonated at the identification level, which reads the account's SID and cannot act as it), not
//! by anything the core says. For each connection the front duplicates the socket into that process
//! (`WSADuplicateSocketW`), sends the socket's description ([`rules::connection_message`]), waits for the core's
//! answer and closes its own descriptor without shutting the connection down. Nothing of the connection was read: the
//! core reads the ClientHello itself.
//!
//! `WSADuplicateSocketW` needs `PROCESS_DUP_HANDLE` on the core's process, which an unprivileged front does not have:
//! a core whose WSS switch is set grants it to the front's SID alone ([`super::core_side`]). A core without the switch
//! grants nothing, so the front cannot put a socket into it.
//!
//! The front's end of the pipe is overlapped, so every wait on it has a time limit ([`within`]) and a core that does not
//! answer holds up neither the front nor another account's core. One account has one registered core, and only an
//! account the front serves gets registered.
//!
//! The core checks the other end too: the pipe's owner must be the front's virtual account, so a process of another
//! account that created the name before the front started does not receive the cores' registrations.

use super::sys::{self, Descriptor, Owned};
use crate::front::limits::{keys_message, known_message, parse_said, KnownSources, Said, LONGEST_MESSAGE, WANTS_KEYS};
use crate::front::rules::{self, HELLO, PIPE, PROTOCOL_INFO_LEN};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::Networking::WinSock::{WSADuplicateSocketW, WSAGetLastError, WSASocketW, WSAStartup, FROM_PROTOCOL_INFO, INVALID_SOCKET, SOCKET, WSADATA, WSAPROTOCOL_INFOW, WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{RevertToSelf, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, ReadFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, WriteFile, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING, READ_CONTROL, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeClientSessionId, ImpersonateNamedPipeClient, PeekNamedPipe, SetNamedPipeHandleState, PIPE_READMODE_MESSAGE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentThread, OpenThreadToken, WaitForSingleObject, INFINITE};

const _: () = assert!(std::mem::size_of::<WSAPROTOCOL_INFOW>() == PROTOCOL_INFO_LEN);

/// How often a core tries the front's pipe again while the front is not there.
pub const RETRY: Duration = Duration::from_secs(5);

/// The largest message either end reads.
const MAX_MESSAGE: usize = 4096;
const _: () = assert!(LONGEST_MESSAGE <= MAX_MESSAGE);

/// What a core may do with the front's pipe: read and write data and attributes, read its descriptor (to check its
/// owner), synchronise. Not `GENERIC_WRITE`: it includes `FILE_APPEND_DATA` (create a pipe instance), which the pipe's
/// descriptor does not grant other accounts.
const CLIENT_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

/// Winsock for this process (counted by Windows; the standard library and tokio start it too).
fn winsock() {
    // SAFETY: plain data filled by the call.
    let mut data: WSADATA = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    unsafe { WSAStartup(0x0202, &mut data) };
}

/// Runs one operation on the overlapped handle `h` and waits for it at most `limit` (`None`: as long as it takes):
/// how many bytes it moved, or `TimedOut` once it was cancelled. `start` starts it with the given `OVERLAPPED` and returns
/// what the call returned; what the operation reads into or writes from must outlive this call.
fn within(h: HANDLE, limit: Option<Duration>, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<u32> {
    // SAFETY: a new manual-reset event, not signalled, owned by this function.
    let event = Owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) });
    if event.0.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain data; the structure stays in place until the operation has ended (below).
    let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
    o.hEvent = event.0;
    let mut moved = 0u32;
    let mut cancelled = false;
    if start(&mut o) == 0 {
        // SAFETY: no preconditions.
        let e = unsafe { GetLastError() };
        if e != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(e as i32));
        }
        let ms = limit.map_or(INFINITE, |l| l.as_millis().min(u128::from(INFINITE - 1)) as u32);
        // SAFETY: an open event; `o` is the operation's own.
        cancelled = unsafe { WaitForSingleObject(event.0, ms) } != WAIT_OBJECT_0;
        if cancelled {
            // SAFETY: as above.
            unsafe { CancelIoEx(h, &o) };
        }
    }
    // The wait here ends at once, or as soon as the cancelled operation has ended: until then the system may still use
    // `o` and the buffer.
    // SAFETY: the operation's handle and structure.
    if unsafe { GetOverlappedResult(h, &o, &mut moved, 1) } == 0 {
        let e = io::Error::last_os_error();
        return Err(if cancelled { io::Error::new(io::ErrorKind::TimedOut, "no answer in time") } else { e });
    }
    Ok(moved)
}

/// Reads one message from the front's end of a pipe, within `limit`.
fn read_within(h: HANDLE, limit: Duration) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_MESSAGE];
    let (at, len) = (buf.as_mut_ptr(), buf.len() as u32);
    // SAFETY: the buffer is valid for its length and lives until `within` returns.
    let n = within(h, Some(limit), |o| unsafe { ReadFile(h, at, len, std::ptr::null_mut(), o) })
        .map_err(|e| if e.raw_os_error() == Some(ERROR_MORE_DATA as i32) { io::Error::other("a hand-off message was too long") } else { e })?;
    buf.truncate(n as usize);
    Ok(buf)
}

/// Writes one message to the front's end of a pipe, within `limit`.
fn write_within(h: HANDLE, data: &[u8], limit: Duration) -> io::Result<()> {
    // SAFETY: the data is valid for its length and lives until `within` returns.
    let n = within(h, Some(limit), |o| unsafe { WriteFile(h, data.as_ptr(), data.len() as u32, std::ptr::null_mut(), o) })?;
    if n as usize != data.len() {
        return Err(io::Error::other("a hand-off message was cut short"));
    }
    Ok(())
}

/// Reads one message from the core's end, however long it takes.
fn read_message(h: HANDLE) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_MESSAGE];
    let mut n = 0u32;
    // SAFETY: the buffer is valid for its length; a synchronous handle.
    if unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut n, std::ptr::null_mut()) } == 0 {
        // SAFETY: no preconditions.
        let e = unsafe { GetLastError() };
        if e == ERROR_MORE_DATA {
            return Err(io::Error::other("a hand-off message was too long"));
        }
        return Err(io::Error::from_raw_os_error(e as i32));
    }
    buf.truncate(n as usize);
    Ok(buf)
}

fn write_message(h: HANDLE, data: &[u8]) -> io::Result<()> {
    let mut n = 0u32;
    // SAFETY: the data is valid for its length; a synchronous handle.
    if unsafe { WriteFile(h, data.as_ptr(), data.len() as u32, &mut n, std::ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != data.len() {
        return Err(io::Error::other("a hand-off message was cut short"));
    }
    Ok(())
}

/// The front's link to one core.
pub struct CoreLink {
    pipe: Owned,
    pid: u32,
    /// One hand-off at a time: a message and its answer belong together. Awaited without a thread.
    busy: tokio::sync::Mutex<()>,
    /// Told what the core says between its answers.
    said: Box<dyn Fn(Said) + Send + Sync>,
}

impl CoreLink {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether the core still holds its end of the pipe. It does not wait: on an overlapped handle no other operation
    /// holds it up.
    pub fn alive(&self) -> bool {
        let mut available = 0u32;
        // SAFETY: a pipe handle this link owns; nothing is read.
        unsafe { PeekNamedPipe(self.pipe.0, std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut available, std::ptr::null_mut()) != 0 }
    }

    /// Hands `socket` to the core within `limit`: duplicates it into the core's process and waits for the core's answer.
    /// The caller keeps its own descriptor open until this returns and closes it afterwards. `Err(Refused)` means the
    /// core does not let the front put a socket into it (it granted nothing: its WSS switch is off).
    pub async fn hand(self: Arc<Self>, socket: usize, id: u64, limit: Duration) -> Result<(), HandError> {
        let deadline = Instant::now() + limit;
        let Ok(_one) = tokio::time::timeout_at(deadline.into(), self.busy.lock()).await else { return Err(HandError::Busy) };
        let link = self.clone();
        // One thread per core at most, and for at most `limit`.
        tokio::task::spawn_blocking(move || link.exchange(socket as SOCKET, id, deadline)).await.unwrap_or_else(|e| Err(HandError::Io(io::Error::other(e))))
    }

    /// The hand-off itself (blocking until `deadline`).
    fn exchange(&self, socket: SOCKET, id: u64, deadline: Instant) -> Result<(), HandError> {
        let left = || deadline.saturating_duration_since(Instant::now());
        let failed = |e: io::Error| if e.kind() == io::ErrorKind::TimedOut { HandError::Busy } else { HandError::Io(e) };
        // SAFETY: plain data, filled by the call.
        let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
        // SAFETY: a socket the caller holds open; `info` is valid for writing.
        if unsafe { WSADuplicateSocketW(socket, self.pid, &mut info) } != 0 {
            // SAFETY: no preconditions.
            let e = unsafe { WSAGetLastError() };
            // WSAEINVAL (10022): no PROCESS_DUP_HANDLE on the core's process.
            return Err(if e == 10022 { HandError::Refused } else { HandError::Io(io::Error::from_raw_os_error(e)) });
        }
        // SAFETY: WSAPROTOCOL_INFOW is plain data of PROTOCOL_INFO_LEN bytes (checked above).
        let bytes: &[u8; PROTOCOL_INFO_LEN] = unsafe { &*(&info as *const WSAPROTOCOL_INFOW as *const [u8; PROTOCOL_INFO_LEN]) };
        write_within(self.pipe.0, &rules::connection_message(id, bytes), left()).map_err(failed)?;
        loop {
            let answer = read_within(self.pipe.0, left()).map_err(failed)?;
            if let Some(what) = parse_said(&answer) {
                (self.said)(what);
                continue;
            }
            match rules::answered(&answer, id) {
                Some(true) => return Ok(()),
                Some(false) => return Err(HandError::NotTaken),
                // A late answer about a connection the front no longer waits for.
                None => {}
            }
        }
    }
}

#[derive(Debug)]
pub enum HandError {
    /// The core grants the front no right to put a socket into it.
    Refused,
    /// The core answered that it could not take the socket.
    NotTaken,
    /// The core did not answer within the time limit. Its link stays.
    Busy,
    /// The link is over.
    Io(io::Error),
}

impl std::fmt::Display for HandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandError::Refused => f.write_str("the core does not let the front give it a connection (its WSS switch is off)"),
            HandError::NotTaken => f.write_str("the core could not take the connection"),
            HandError::Busy => f.write_str("the core did not answer in time"),
            HandError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Whether the front serves the account with a SID (blocking).
pub type Serves = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Takes what the core of the account with a SID says of the sources and the window keys it knows.
pub type Told = Arc<dyn Fn(&str, Said) + Send + Sync>;

/// The cores connected to the front's pipe, by the SID of their account.
#[derive(Clone)]
pub struct Cores {
    serves: Serves,
    told: Told,
    /// Links whose hello is awaited, by the logon session of their process.
    pending: Arc<Mutex<HashMap<u32, usize>>>,
    by_sid: Arc<Mutex<HashMap<String, Arc<CoreLink>>>>,
    /// Counts registrations, so a connection waiting for its core wakes when one connects.
    registered: Arc<watch::Sender<u64>>,
}

impl Cores {
    /// The live core of the account `sid`; a core whose end of the pipe is closed is forgotten.
    pub fn get(&self, sid: &str) -> Option<Arc<CoreLink>> {
        // The lock is not held while the system is asked about the pipe: it is every account's.
        let link = self.by_sid.lock().unwrap_or_else(|p| p.into_inner()).get(sid)?.clone();
        if link.alive() {
            Some(link)
        } else {
            self.forget(sid, &link);
            None
        }
    }

    /// A place for one more link whose hello is awaited; `None` when its session or all together have too many.
    fn pending(&self, session: u32) -> Option<Pending> {
        let mut m = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        if m.get(&session).copied().unwrap_or(0) >= rules::PENDING_PER_SESSION || m.values().sum::<usize>() >= rules::PENDING {
            return None;
        }
        *m.entry(session).or_default() += 1;
        Some(Pending { session, of: self.pending.clone() })
    }

    pub fn forget(&self, sid: &str, link: &Arc<CoreLink>) {
        let mut m = self.by_sid.lock().unwrap_or_else(|p| p.into_inner());
        if m.get(sid).is_some_and(|l| Arc::ptr_eq(l, link)) {
            m.remove(sid);
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.registered.subscribe()
    }
}

/// One link whose hello is awaited; the count goes down when it is dropped.
struct Pending {
    session: u32,
    of: Arc<Mutex<HashMap<u32, usize>>>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut m = self.of.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.session) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.session);
            }
        }
    }
}

/// Creates one instance of the front's pipe.
fn instance(descriptor: &Descriptor, first: bool) -> io::Result<Owned> {
    let sa = descriptor.attributes();
    let open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY: a NUL-terminated name and security attributes valid for the call.
    let h = unsafe {
        CreateNamedPipeW(sys::wide(PIPE).as_ptr(), open, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, MAX_MESSAGE as u32, MAX_MESSAGE as u32, 0, &sa)
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(Owned(h))
}

/// The front's pipe: binds its first instance (failing when another process serves the name already) and accepts the
/// cores on a thread of its own from then on. Only the cores of accounts that `serves` names are registered.
pub fn listen(serves: Serves, told: Told) -> io::Result<Cores> {
    winsock();
    let descriptor = Descriptor::from_sddl(&rules::pipe_sddl(&sys::own_sid()?))?;
    let first = instance(&descriptor, true)?;
    let cores = Cores { serves, told, pending: Arc::default(), by_sid: Arc::default(), registered: Arc::new(watch::channel(0).0) };
    let accepting = cores.clone();
    std::thread::Builder::new().name("partnerit-front-pipe".into()).spawn(move || accept(accepting, descriptor, first))?;
    Ok(cores)
}

fn accept(cores: Cores, descriptor: Descriptor, mut next: Owned) {
    loop {
        // SAFETY: a pipe instance this thread owns.
        let connected = match within(next.0, None, |o| unsafe { ConnectNamedPipe(next.0, o) }) {
            Ok(_) => true,
            Err(e) => e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32),
        };
        let pipe = std::mem::replace(&mut next, loop {
            match instance(&descriptor, false) {
                Ok(i) => break i,
                Err(e) => {
                    partnerit_pty::log(&format!("the front's pipe could not take another core: {e}"));
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        });
        if !connected {
            continue;
        }
        let mut session = 0u32;
        // SAFETY: a connected pipe instance.
        if unsafe { GetNamedPipeClientSessionId(pipe.0, &mut session) } == 0 {
            continue;
        }
        let Some(place) = cores.pending(session) else {
            partnerit_pty::debug(&format!("session {session} has too many unfinished links to the front; another one is closed"));
            continue;
        };
        let cores = cores.clone();
        // Each core on a thread of its own: one that connects and says nothing holds only its own thread, for a while.
        let _ = std::thread::Builder::new().name("partnerit-front-core".into()).spawn(move || {
            let _place = place;
            register(cores, pipe)
        });
    }
}

/// Reads a core's hello, learns its process and account, and registers it.
fn register(cores: Cores, pipe: Owned) {
    let mut pid = 0u32;
    // SAFETY: a connected pipe instance.
    if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid) } == 0 {
        return;
    }
    // A pipe server may impersonate its client only after it has read from the pipe.
    match read_within(pipe.0, rules::HELLO_LIMIT) {
        Ok(m) if m == HELLO => {}
        _ => return,
    }
    let Ok(sid) = client_sid(pipe.0) else { return };
    if !(cores.serves)(&sid) {
        partnerit_pty::debug(&format!("the front does not serve {sid}; its core's link is closed"));
        return;
    }
    // Before the first connection, so that the core's keys come with its first answer. A core that does not take it takes
    // no connection either.
    if write_within(pipe.0, WANTS_KEYS, rules::HELLO_LIMIT).is_err() {
        return;
    }
    let (told, account) = (cores.told.clone(), sid.clone());
    let link = Arc::new(CoreLink { pipe, pid, busy: tokio::sync::Mutex::new(()), said: Box::new(move |what| told(&account, what)) });
    // A newer core of the same account replaces the older link (the older core has stopped, or is about to).
    cores.by_sid.lock().unwrap_or_else(|p| p.into_inner()).insert(sid.clone(), link);
    partnerit_pty::debug(&format!("the core of {sid} (pid {pid}) linked to the front"));
    cores.registered.send_modify(|n| *n += 1);
}

/// The account of the pipe's client, read from its token at the identification level.
fn client_sid(pipe: HANDLE) -> io::Result<String> {
    // SAFETY: a connected pipe from which a message was read; the impersonation is this thread's and is reverted
    // before the function returns.
    unsafe {
        if ImpersonateNamedPipeClient(pipe) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let r = if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0 {
            let token = Owned(token);
            sys::token_user(token.0)
        } else {
            Err(io::Error::last_os_error())
        };
        RevertToSelf();
        r
    }
}

/// The SID of the owner of a kernel object.
fn owner_of(h: HANDLE) -> io::Result<String> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: an open handle; the descriptor is LocalAlloc'd by the call and freed below, `owner` points into it.
    unsafe {
        let rc = GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let r = sys::sid_text(owner);
        windows_sys::Win32::Foundation::LocalFree(sd);
        r
    }
}

/// The core's end: connects to the front's pipe, checks that the front's virtual account owns it, and says hello.
fn connect() -> io::Result<Owned> {
    // SAFETY: a NUL-terminated name; the identification level lets the front read this process's account and nothing more.
    let h = unsafe { CreateFileW(sys::wide(PIPE).as_ptr(), CLIENT_ACCESS, 0, std::ptr::null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let pipe = Owned(h);
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: a pipe handle this function owns.
    if unsafe { SetNamedPipeHandleState(pipe.0, &mode, std::ptr::null(), std::ptr::null()) } == 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("message mode: {e}")));
    }
    let owner = owner_of(pipe.0).map_err(|e| io::Error::new(e.kind(), format!("the pipe's owner: {e}")))?;
    let front = rules::front_sid();
    if owner != front {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{PIPE} belongs to {owner}, not to the front's account {front}; not the front's pipe")));
    }
    write_message(pipe.0, HELLO)?;
    Ok(pipe)
}

/// The core's side for as long as it runs, on a thread of its own: connects to the front's pipe (again every
/// [`RETRY`] while it is not there, and after it went away) and passes every connection the front hands over to
/// `handle` (non-blocking is not set; its ClientHello unread). What is `known` goes to the front before the core's next
/// answer: the handle is synchronous, so nothing can be written while the thread waits for the front, and the front
/// reads nothing while it hands nothing over.
pub fn serve_handed<F>(known: Arc<KnownSources>, handle: F)
where
    F: Fn(std::net::TcpStream) + Send + 'static,
{
    winsock();
    let spawned = std::thread::Builder::new().name("partnerit-core-front".into()).spawn(move || {
        let mut said = false;
        loop {
            match connect() {
                Ok(pipe) => {
                    partnerit_pty::debug(&format!("linked to the front listener at {PIPE}"));
                    said = false;
                    if let Err(e) = take(&pipe, &known, &handle) {
                        if e.raw_os_error() != Some(ERROR_BROKEN_PIPE as i32) {
                            partnerit_pty::log(&format!("the front listener's link failed: {e}"));
                        }
                    }
                }
                // No front (not installed, disabled or not started), or busy: normal, and tried again quietly.
                Err(e) if matches!(e.raw_os_error(), Some(2) | Some(231)) => {
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                }
                Err(e) if !said => {
                    partnerit_pty::log(&format!("the front listener at {PIPE} is not used: {e}"));
                    said = true;
                }
                Err(_) => {}
            }
            std::thread::sleep(RETRY);
        }
    });
    if let Err(e) = spawned {
        partnerit_pty::log(&format!("the front listener's link could not start: {e}"));
    }
}

/// Takes connections from the front until it closes the pipe.
fn take<F: Fn(std::net::TcpStream)>(pipe: &Owned, known: &KnownSources, handle: &F) -> io::Result<()> {
    use std::os::windows::io::FromRawSocket;
    let mut added = known.subscribe();
    added.mark_changed();
    let mut wants_keys = false;
    let mut told_keys = None;
    loop {
        let m = read_message(pipe.0)?;
        if m == WANTS_KEYS {
            wants_keys = true;
            continue;
        }
        let Some((id, info)) = rules::parse_connection(&m) else { continue };
        if added.has_changed().unwrap_or(false) {
            added.mark_unchanged();
            let all = known.all();
            if !all.is_empty() {
                write_message(pipe.0, &known_message(&all))?;
            }
        }
        if wants_keys {
            let keys = known.keys();
            if told_keys.as_ref() != Some(&keys) {
                write_message(pipe.0, &keys_message(&keys))?;
                told_keys = Some(keys);
            }
        }
        // SAFETY: the bytes are a WSAPROTOCOL_INFOW the front wrote for this process.
        let info: WSAPROTOCOL_INFOW = unsafe { std::ptr::read_unaligned(info.as_ptr() as *const WSAPROTOCOL_INFOW) };
        // SAFETY: `info` describes a socket duplicated into this process.
        let socket = unsafe { WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT) };
        if socket == INVALID_SOCKET {
            // SAFETY: no preconditions.
            partnerit_pty::log(&format!("a connection from the front listener could not be taken: Winsock error {}", unsafe { WSAGetLastError() }));
            write_message(pipe.0, &rules::answer(id, false))?;
            continue;
        }
        // SAFETY: a socket this process now owns, given to the stream that closes it.
        let stream = unsafe { std::net::TcpStream::from_raw_socket(socket as u64) };
        write_message(pipe.0, &rules::answer(id, true))?;
        handle(stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One instance of a pipe of the test's own and its client's end, both as the front and a core open theirs.
    fn pair(name: &str) -> (Owned, Owned) {
        let name = sys::wide(&format!(r"\\.\pipe\partnerit-test-{name}-{}", std::process::id()));
        // SAFETY: a NUL-terminated name; default security for a pipe of the test's own.
        let server = Owned(unsafe {
            CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, MAX_MESSAGE as u32, MAX_MESSAGE as u32, 0, std::ptr::null())
        });
        assert_ne!(server.0, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
        // SAFETY: as above.
        let client = Owned(unsafe { CreateFileW(name.as_ptr(), CLIENT_ACCESS, 0, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) });
        assert_ne!(client.0, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
        let mode = PIPE_READMODE_MESSAGE;
        // SAFETY: the client's own handle.
        assert_ne!(unsafe { SetNamedPipeHandleState(client.0, &mode, std::ptr::null(), std::ptr::null()) }, 0);
        (server, client)
    }

    #[test]
    fn a_wait_on_the_pipe_ends_at_its_limit_and_loses_nothing() {
        let (server, client) = pair("limit");
        let t = Instant::now();
        assert_eq!(read_within(server.0, Duration::from_millis(200)).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        write_message(client.0, HELLO).unwrap();
        assert_eq!(read_within(server.0, Duration::from_secs(5)).unwrap(), HELLO);
        // The other side reads nothing: once the pipe is full a write ends at its limit too.
        let block = vec![0u8; MAX_MESSAGE];
        let full = (0..64).find_map(|_| write_within(server.0, &block, Duration::from_millis(100)).err()).expect("a full pipe");
        assert_eq!(full.kind(), io::ErrorKind::TimedOut);
        drop(client);
        assert_ne!(read_within(server.0, Duration::from_secs(5)).unwrap_err().kind(), io::ErrorKind::TimedOut, "a closed pipe is no slow one");
    }

    #[tokio::test]
    async fn a_core_that_does_not_answer_keeps_its_link_and_holds_up_nobody() {
        winsock();
        let (server, client) = pair("busy");
        let heard = Arc::new(Mutex::new(Vec::new()));
        let to = heard.clone();
        let link = Arc::new(CoreLink { pipe: server, pid: std::process::id(), busy: tokio::sync::Mutex::new(()), said: Box::new(move |s| to.lock().unwrap().push(s)) });
        let cores = Cores { serves: Arc::new(|_| true), told: Arc::new(|_, _| {}), pending: Arc::default(), by_sid: Arc::default(), registered: Arc::new(watch::channel(0).0) };
        cores.by_sid.lock().unwrap().insert("S-1-5-21-1".into(), link.clone());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = std::os::windows::io::AsRawSocket::as_raw_socket(&listener) as usize;
        let slow = tokio::spawn(link.clone().hand(socket, 1, Duration::from_millis(600)));
        tokio::time::sleep(Duration::from_millis(100)).await;
        // While the core is awaited, asking for it or for another account's core does not wait.
        let t = Instant::now();
        assert!(cores.get("S-1-5-21-1").is_some() && cores.get("S-1-5-21-2").is_none());
        assert!(t.elapsed() < Duration::from_millis(200), "{:?}", t.elapsed());
        assert!(matches!(link.clone().hand(socket, 2, Duration::from_millis(100)).await, Err(HandError::Busy)));
        assert!(matches!(slow.await.unwrap(), Err(HandError::Busy)));
        assert!(cores.get("S-1-5-21-1").is_some(), "the link stays");
        // The core wakes up: it answers the first connection late, then the third, whose answer counts.
        let core = std::thread::spawn(move || {
            for _ in 0..2 {
                let (id, _) = rules::parse_connection(&read_message(client.0).unwrap()).unwrap();
                write_message(client.0, &known_message(&["192.0.2.7".parse().unwrap()])).unwrap();
                write_message(client.0, &rules::answer(id, true)).unwrap();
            }
            client
        });
        link.clone().hand(socket, 3, Duration::from_secs(5)).await.unwrap();
        let once = Said::Known(vec!["192.0.2.7".parse().unwrap()]);
        assert_eq!(*heard.lock().unwrap(), [once.clone(), once], "the sources the core knows arrive between its answers");
        drop(core.join().unwrap());
        assert!(cores.get("S-1-5-21-1").is_none(), "a core that is gone is forgotten");
    }

    #[test]
    fn links_that_say_nothing_have_a_limit_per_session() {
        let cores = Cores { serves: Arc::new(|_| true), told: Arc::new(|_, _| {}), pending: Arc::default(), by_sid: Arc::default(), registered: Arc::new(watch::channel(0).0) };
        let held: Vec<_> = (0..rules::PENDING_PER_SESSION).map(|_| cores.pending(1).unwrap()).collect();
        assert!(cores.pending(1).is_none());
        assert!(cores.pending(2).is_some(), "another session has its own places");
        drop(held);
        assert!(cores.pending(1).is_some());
    }
}
