//! What is on a display, asked from its X server directly: the top-level windows and the processes they belong to.
//!
//! One connection per display is kept and answers a look once a second (`crate::RunningDisplay::look`) with a handful of
//! small requests; it replaced `xwininfo`, a program no package of the core requires. The connection makes no window and
//! selects no events, so it is never among the programs it lists, and neither is the core's VNC client, which reads the
//! display over RFB and is no X client at all. A look never hangs: every wait on the socket ends at the look's deadline
//! ([`LOOK_LIMIT`]), also the connect (the socket never blocks). After any error the connection is dropped and the look
//! says [`WindowsLook::Unknown`]; the next look connects again, and once the server is gone that fails at once.
//!
//! Which windows count: the root window's children, mapped or not, whose sides are both at least [`MIN_WINDOW_SIDE`]
//! (the rule the look through `xwininfo` had).
//!
//! Whose they are: the X-Resource extension (1.2) tells the pid the server read from the client's socket when it
//! connected (`SO_PEERCRED`), so it is the kernel's word, not the program's. What a pid alone cannot tell:
//! - the pid can be reused. The process is identified ([`Ident`]) at the first look that sees the client and kept as long
//!   as the client is there, so a number that changes hands later is noticed;
//! - the process may have handed its connection to a child and ended. Such a client is listed without a process, as is
//!   one of another account and every client of a server without the extension: it is known to be there and cannot be
//!   signalled. Its connection ends with the server.
//!
//! `_NET_WM_PID` is not used: a program writes it itself, so it may name any process.

use crate::{Client, Look, WindowsLook};
use partnerit_pty::pty::Ident;
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use x11rb::connection::{Connection, RequestConnection};
use x11rb::errors::{ConnectError, ReplyError};
use x11rb::protocol::res::{self, ClientIdMask, ClientIdSpec, ConnectionExt as _};
use x11rb::protocol::xproto::ConnectionExt as _;
use x11rb::rust_connection::{DefaultStream, PollMode, RustConnection, Stream};
use x11rb::utils::RawFdContainer;

/// The longest one look takes, the connect included.
const LOOK_LIMIT: Duration = Duration::from_secs(2);
/// The smallest side of a top-level window that counts as a program's window: the helper windows toolkits keep
/// (1x1 or 10x10) are not.
const MIN_WINDOW_SIDE: u16 = 16;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The X socket whose waits end at a deadline.
struct Timed {
    inner: DefaultStream,
    deadline: Mutex<Instant>,
}

impl Timed {
    fn until(&self, deadline: Instant) {
        *lock(&self.deadline) = deadline;
    }
}

impl Stream for Timed {
    fn poll(&self, mode: PollMode) -> io::Result<()> {
        let deadline = *lock(&self.deadline);
        let mut events = 0;
        if mode.readable() {
            events |= libc::POLLIN;
        }
        if mode.writable() {
            events |= libc::POLLOUT;
        }
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the X server did not answer in time"));
            }
            let mut p = libc::pollfd { fd: self.inner.as_fd().as_raw_fd(), events, revents: 0 };
            // SAFETY: one valid `pollfd`. The wait is rounded up, so a rest below a millisecond does not spin.
            let n = unsafe { libc::poll(&mut p, 1, left.as_millis() as i32 + 1) };
            if n > 0 {
                return Ok(());
            }
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }

    fn read(&self, buf: &mut [u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        self.inner.read(buf, fds)
    }

    fn write(&self, buf: &[u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        self.inner.write(buf, fds)
    }
}

/// Connects to the X server's socket without blocking: its abstract name first (it exists also where the server could
/// not make the file), then the file. Only to the process `server`: once this display's server is gone, its number may
/// be another X server's, also the person's own desktop.
fn connect_socket(number: u32, server: u32) -> io::Result<UnixStream> {
    let path = crate::xnumber::socket_file(number);
    let socket = connect_unix(&path, true).or_else(|_| connect_unix(&path, false))?;
    if peer_of(&socket)? != server {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "the display's number belongs to another X server"));
    }
    Ok(socket)
}

/// The process that listens on the other end of `socket`.
pub(crate) fn peer_of(socket: &UnixStream) -> io::Result<u32> {
    // SAFETY: the result goes into a `ucred` of exactly the length given.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.pid as u32)
    }
}

/// The address of a unix socket, with its length: an abstract name is exactly as long as given; a file's path ends with its
/// NUL.
pub(crate) fn unix_address(path: &str, abstract_name: bool) -> (libc::sockaddr_un, libc::socklen_t) {
    // SAFETY: plain data; every bit pattern is a value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let at = usize::from(abstract_name);
    for (to, from) in addr.sun_path[at..].iter_mut().zip(path.bytes()) {
        *to = from as libc::c_char;
    }
    (addr, (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1) as libc::socklen_t)
}

pub(crate) fn connect_unix(path: &str, abstract_name: bool) -> io::Result<UnixStream> {
    let (addr, len) = unix_address(path, abstract_name);
    // SAFETY: the descriptor is owned from the moment it is returned; `addr` has room for the path (a short fixed prefix
    // and a number) and is passed with its exact length.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        // With the listen queue full a blocking connect would wait; this one fails.
        if libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(UnixStream::from(fd))
    }
}

/// The looks at one display.
pub(crate) struct Windows {
    number: u32,
    cookie: PathBuf,
    /// The X server's process, never one of the programs.
    server: u32,
    connection: Mutex<Option<Conn>>,
}

impl Windows {
    pub(crate) fn new(number: u32, cookie: &Path, server: u32) -> Windows {
        Windows { number, cookie: cookie.to_path_buf(), server, connection: Mutex::new(None) }
    }

    /// Whether the display's number still leads to its own server.
    pub(crate) fn server_answers(&self) -> io::Result<()> {
        connect_socket(self.number, self.server).map(|_| ())
    }

    /// Looks at the display now; at most [`LOOK_LIMIT`] (and that of a look already running).
    pub(crate) fn look(&self) -> Look {
        let deadline = Instant::now() + LOOK_LIMIT;
        let mut held = lock(&self.connection);
        let mut conn = match held.take() {
            Some(c) => c,
            None => match Conn::open(self.number, &self.cookie, self.server, deadline) {
                Ok(c) => c,
                Err(_) => return Look::unknown(),
            },
        };
        conn.x.stream().until(deadline);
        match conn.look(self.server) {
            Ok(look) => {
                *held = Some(conn);
                look
            }
            Err(_) => Look::unknown(),
        }
    }

    /// Closes the connection (the display is stopping).
    pub(crate) fn close(&self) {
        lock(&self.connection).take();
    }
}

/// The process of a client, as it was when a look first saw the client.
struct Known {
    pid: u32,
    process: Option<Ident>,
    name: String,
}

struct Conn {
    x: RustConnection<Timed>,
    root: u32,
    /// The server has X-Resource 1.2, which tells the pids.
    pids: bool,
    /// By client (the base of its resource numbers). A client that is gone is forgotten at the next look.
    known: BTreeMap<u32, Known>,
}

impl Conn {
    fn open(number: u32, cookie: &Path, server: u32, deadline: Instant) -> Result<Conn, ConnectError> {
        let (inner, _) = DefaultStream::from_unix_stream(connect_socket(number, server)?)?;
        let stream = Timed { inner, deadline: Mutex::new(deadline) };
        // The last 16 bytes of the display's own cookie file (`xvnc::cookie_entry`).
        let entry = std::fs::read(cookie)?;
        let secret = entry.len().checked_sub(16).map(|at| entry[at..].to_vec()).unwrap_or_default();
        let x = RustConnection::connect_to_stream_with_auth_info(stream, 0, b"MIT-MAGIC-COOKIE-1".to_vec(), secret)?;
        let root = x.setup().roots[0].root;
        let pids = pids_told(&x).unwrap_or(false);
        Ok(Conn { x, root, pids, known: BTreeMap::new() })
    }

    fn look(&mut self, server: u32) -> Result<Look, ReplyError> {
        // The server sends some events to every client unasked; they would pile up unread.
        while self.x.poll_for_raw_event()?.is_some() {}
        let tree = self.x.query_tree(self.root)?.reply()?;
        // The requests go out together; their answers are read after that.
        let mut asked = Vec::with_capacity(tree.children.len());
        for w in &tree.children {
            asked.push((*w, self.x.get_geometry(*w)?));
        }
        let own = !self.x.setup().resource_id_mask;
        let (mut boxes, mut clients) = (Vec::new(), Vec::new());
        for (w, cookie) in asked {
            let g = match cookie.reply() {
                Ok(g) => g,
                // The window went between the two questions.
                Err(ReplyError::X11Error(_)) => continue,
                Err(e) => return Err(e),
            };
            let client = w & own;
            // Client 0 is the server itself.
            if client == 0 || g.width < MIN_WINDOW_SIDE || g.height < MIN_WINDOW_SIDE {
                continue;
            }
            boxes.push((g.width, g.height, g.x, g.y));
            if !clients.contains(&client) {
                clients.push(client);
            }
        }
        let pids = self.pids_of(&clients)?;
        self.known.retain(|c, _| clients.contains(c));
        let mut programs: Vec<Client> = Vec::new();
        for c in clients {
            let pid = pids.get(&c).copied();
            if pid.is_some_and(|p| p == server || p == std::process::id()) {
                continue;
            }
            let client = match pid {
                Some(pid) => {
                    if self.known.get(&c).is_none_or(|k| k.pid != pid) {
                        self.known.insert(c, identify(pid));
                    }
                    let k = &self.known[&c];
                    Client { process: k.process.filter(Ident::alive), name: k.name.clone() }
                }
                None => Client { process: None, name: String::new() },
            };
            // A program with two connections is one program.
            if client.process.is_none() || !programs.iter().any(|p| p.process == client.process) {
                programs.push(client);
            }
        }
        Ok(Look { windows: extent_of(&boxes).map_or(WindowsLook::None, |(w, h)| WindowsLook::Extent(w, h)), programs })
    }

    fn pids_of(&self, clients: &[u32]) -> Result<BTreeMap<u32, u32>, ReplyError> {
        if !self.pids || clients.is_empty() {
            return Ok(BTreeMap::new());
        }
        let specs: Vec<ClientIdSpec> = clients.iter().map(|c| ClientIdSpec { client: *c, mask: ClientIdMask::LOCAL_CLIENT_PID }).collect();
        match self.x.res_query_client_ids(&specs)?.reply() {
            Ok(r) => Ok(r.ids.into_iter().filter_map(|v| Some((v.spec.client, *v.value.first()?))).collect()),
            Err(ReplyError::X11Error(_)) => Ok(BTreeMap::new()),
            Err(e) => Err(e),
        }
    }
}

fn pids_told(x: &RustConnection<Timed>) -> Result<bool, ReplyError> {
    if x.extension_information(res::X11_EXTENSION_NAME)?.is_none() {
        return Ok(false);
    }
    let v = x.res_query_version(1, 2)?.reply()?;
    Ok((v.server_major, v.server_minor) >= (1, 2))
}

/// The process `pid` now: identified only when it is this account's.
fn identify(pid: u32) -> Known {
    use std::os::unix::fs::MetadataExt;
    let process = i32::try_from(pid).ok().and_then(Ident::of);
    // SAFETY: geteuid has no preconditions.
    let ours = std::fs::metadata(format!("/proc/{pid}")).is_ok_and(|m| m.uid() == unsafe { libc::geteuid() });
    Known { pid, process: process.filter(|_| ours), name: program_of(pid) }
}

/// The file name of the process's program, never its arguments or a title; its short name when the file cannot be read
/// (another account's).
fn program_of(pid: u32) -> String {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    let name = match exe {
        Some(n) => n.strip_suffix(" (deleted)").unwrap_or(&n).to_string(),
        None => std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default(),
    };
    name.trim().chars().filter(|c| !c.is_control()).take(64).collect()
}

/// The right and bottom edges of the windows (width, height, x, y) that count: the parts left of or above the origin do
/// not. `None` when there is no window.
fn extent_of(windows: &[(u16, u16, i16, i16)]) -> Option<(u16, u16)> {
    let edge = |at: i16, size: u16| u16::try_from(i32::from(at.max(0)) + i32::from(size)).unwrap_or(u16::MAX);
    let right = windows.iter().map(|(w, _, x, _)| edge(*x, *w)).max()?;
    let bottom = windows.iter().map(|(_, h, _, y)| edge(*y, *h)).max()?;
    Some((right, bottom))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extent_is_the_bounding_box_of_the_windows_from_the_origin() {
        // The dialog's top edge is above the origin: only its part inside the desktop counts.
        assert_eq!(extent_of(&[(300, 200, 0, 0), (150, 120, 200, -30)]), Some((350, 200)));
        assert_eq!(extent_of(&[(65535, 20, 32767, 0)]), Some((u16::MAX, 20)));
        assert_eq!(extent_of(&[]), None);
    }

    /// A server that takes connections and never answers: the look ends at its deadline and says it cannot tell.
    #[test]
    fn a_server_that_does_not_answer_is_a_look_that_cannot_tell_in_bounded_time() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let (inner, _) = DefaultStream::from_unix_stream(ours).unwrap();
        let t = Instant::now();
        let stream = Timed { inner, deadline: Mutex::new(t + Duration::from_millis(200)) };
        assert!(RustConnection::connect_to_stream(stream, 0).is_err());
        assert!(t.elapsed() >= Duration::from_millis(200) && t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    /// The number of a display that is gone may be another server's: that one is not spoken to.
    #[test]
    fn a_socket_of_another_process_is_refused() {
        let number = 900_000 + std::process::id() % 90_000;
        let addr = <std::os::unix::net::SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(format!("/tmp/.X11-unix/X{number}")).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
        assert!(connect_socket(number, std::process::id()).is_ok(), "this process listens");
        assert_eq!(connect_socket(number, 1).err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
    }

    #[test]
    fn the_process_is_identified_by_its_program_file_and_only_for_this_account() {
        let me = identify(std::process::id());
        assert_eq!(me.process, Ident::of(std::process::id() as i32));
        assert_eq!(me.name, std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy());
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(identify(1).process, None, "another account's process");
        }
        assert_eq!(identify(u32::MAX).process, None);
    }
}
