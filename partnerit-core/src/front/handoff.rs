//! The hand-off socket: how the front gives a TCP connection to the account's core.
//!
//! The front owns a Unix `SOCK_SEQPACKET` socket ([`SOCKET`], in the runtime directory of its unit). Every core of an
//! account connects to it and sends [`HELLO`]; the front knows the core by the socket's peer credentials (its uid), not
//! by anything the core says. For each connection of that account the front sends one message of one byte with the
//! connection's descriptor attached (`SCM_RIGHTS`) and closes its own copy. Nothing of the connection was read: the
//! core reads the ClientHello itself.
//!
//! The socket is open to every local account (0666): connecting gives an account only the connections whose server name
//! names that same account, so a core of one account never receives another account's connection. The front keeps one
//! link per account and only of accounts it serves, and gives each hand-over a time limit
//! ([`CoreLink::hand`]): a core that takes nothing costs only its own account the connection.
//!
//! In the other direction only small messages without descriptors go: the hello, the sources the core's links
//! authenticated from ([`super::limits::known_message`]) and, once the front said that it takes them
//! ([`super::limits::WANTS_KEYS`]), the window keys the core accepts ([`super::limits::keys_message`]). Closing a descriptor somebody else opened can take as long as they
//! like, so the front never takes one: the kernel refuses to pass it (`SO_PASSRIGHTS`, Linux 6.16), and on an older
//! kernel the front looks at each message before it receives it, leaves one with a descriptor where it is, closes that
//! link on a thread of its own ([`Closer`]) and does not let the account connect again ([`Listener::bar`]).
//!
//! The core checks the other end too: the front's uid must own the socket file, and the socket's directory must belong
//! to that uid or to root and be writable by its owner alone, so no other account can put a socket there in the front's
//! place. A core keeps reconnecting while the front is not running ([`serve_handed`]).

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use super::limits::{keys_message, known_message, parse_said, KnownSources, Said, KNOWN_PER_MESSAGE, LONGEST_MESSAGE, WANTS_KEYS};
use partnerit_link::WindowKey;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

/// The hand-off socket of the system's front: the unit's runtime directory (`RuntimeDirectory=partnerit-core-front`).
pub const SOCKET: &str = "/run/partnerit-core-front/handoff.sock";

/// What a core sends first: the hand-off protocol it speaks.
pub const HELLO: &[u8] = b"partnerit-core-handoff 1";

/// How often a core tries the front's socket again while the front is not there.
pub const RETRY: Duration = Duration::from_secs(5);

/// The one data byte that carries a descriptor.
const CONNECTION: u8 = b'C';

/// The send buffer of the front's end of a link (the kernel doubles it): room for some twenty connections the core has
/// not taken yet. The system counts descriptors on their way against the front's user as a whole, so what one core
/// leaves lying must stay small.
const SEND_BUFFER: libc::c_int = 8 * 1024;

/// How long the front waits before it tries a hand-over again that the system had no room for.
const ROOM_RETRY: Duration = Duration::from_millis(50);

/// Why a connection was not handed over.
#[derive(Debug)]
pub enum NotTaken {
    /// The link is over: the core stopped or closed it.
    Gone(io::Error),
    /// The core took nothing within the time limit, or the system had no room for the descriptor. The link stays.
    Busy(io::Error),
}

/// Whether the system lacked room for the message or the descriptor, which says nothing about the link.
fn no_room(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ETOOMANYREFS | libc::ENOBUFS | libc::ENOMEM | libc::EMFILE | libc::ENFILE | libc::EINTR))
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Registers a descriptor this process owns with the runtime's reactor.
fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: the `OwnedFd` is open, the `AsyncFd` owns it until it is dropped, and its `as_raw_fd` always returns it.
    Ok(unsafe { AsyncFd::register(fd) }?)
}

fn seqpacket() -> io::Result<OwnedFd> {
    // SAFETY: socket takes plain integers; a non-negative result is a new descriptor this process owns.
    let fd = cvt(unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: just created, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn address(path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    // SAFETY: plain data.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} cannot be a socket's path", path.display())));
    }
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

/// The uid of the other end of a Unix socket.
pub fn peer_uid(fd: BorrowedFd<'_>) -> io::Result<u32> {
    // SAFETY: plain data, filled by getsockopt.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` is valid for `len` bytes.
    cvt(unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) })?;
    Ok(cred.uid)
}

/// Sends one message: `data`, with `fd` attached when given.
fn send(sock: RawFd, data: &[u8], fd: Option<RawFd>) -> io::Result<()> {
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
    // SAFETY: plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // Room for one descriptor, aligned as cmsghdr needs.
    let mut control = [0u64; 4];
    if let Some(fd) = fd {
        // SAFETY: CMSG_SPACE is a size computation.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        assert!(space <= std::mem::size_of_val(&control));
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: msg_control points to `space` zeroed, aligned bytes, enough for one header and one descriptor.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
        }
    }
    // SAFETY: every pointer in `msg` is valid for the call. MSG_NOSIGNAL: a core that is gone is an error, not SIGPIPE.
    let n = cvt(unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) } as libc::c_int)?;
    if n as usize != data.len() {
        return Err(io::Error::other("a hand-off message was cut short"));
    }
    Ok(())
}

/// Receives one message into `buf`: its length (0 at the end) and the descriptor it carried, if any. Descriptors beyond
/// the first are closed.
fn recv(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut control = [0u64; 8];
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: every pointer in `msg` is valid for the call; received descriptors are close-on-exec at once.
    let n = cvt(unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) } as libc::c_int)? as usize;
    let mut first = None;
    // SAFETY: the kernel filled `msg_controllen` bytes of `control` with well-formed headers; each SCM_RIGHTS header's
    // data is an array of descriptors this process now owns.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c);
                let count = ((*c).cmsg_len as usize - (data as usize - c as usize)) / std::mem::size_of::<RawFd>();
                for i in 0..count {
                    let fd = OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.cast::<RawFd>().add(i)));
                    if first.is_none() {
                        first = Some(fd);
                    }
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::other("a hand-off message did not fit"));
    }
    Ok((n, first))
}

/// Why the front ends a link to a core.
#[derive(Debug)]
pub enum Ended {
    /// A message carried a descriptor.
    Descriptor,
    /// The core closed its end, or the link failed.
    Closed,
    /// A message that is not of the protocol.
    Unknown,
}

/// The length of the next message, without taking it (0 at the end of the link). The kernel says that the message
/// carries something beside its bytes by `MSG_CTRUNC`, as there is no place for it here.
fn peek(sock: RawFd, buf: &mut [u8]) -> io::Result<Result<usize, Ended>> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: every pointer in `msg` is valid for the call.
    let n = cvt(unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_PEEK | libc::MSG_DONTWAIT) } as libc::c_int)?;
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Ok(Err(Ended::Descriptor));
    }
    if msg.msg_flags & libc::MSG_TRUNC != 0 {
        return Ok(Err(Ended::Unknown));
    }
    Ok(Ok(n as usize))
}

/// Receives one message that carries no descriptor; one that does stays in the socket.
fn recv_plain(sock: RawFd, buf: &mut [u8]) -> io::Result<Result<usize, Ended>> {
    match peek(sock, buf)? {
        // This process is the only reader, so the message taken is the one looked at.
        // SAFETY: `buf` is valid for its length.
        Ok(n) => cvt(unsafe { libc::recv(sock, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) } as libc::c_int).map(|_| Ok(n)),
        end => Ok(end),
    }
}

/// Closes descriptors whose closing may wait for somebody else, each on a small thread of its own. Beyond
/// [`Closer::THREADS`] at once they wait for a thread to become free; nobody waits for them.
struct Closer {
    waiting: Mutex<(usize, Vec<OwnedFd>)>,
}

impl Closer {
    const THREADS: usize = 64;

    const fn new() -> Closer {
        Closer { waiting: Mutex::new((0, Vec::new())) }
    }

    fn close(&'static self, fd: OwnedFd) {
        let lock = || self.waiting.lock().unwrap_or_else(|p| p.into_inner());
        {
            let mut w = lock();
            w.1.push(fd);
            if w.0 >= Closer::THREADS {
                return;
            }
            w.0 += 1;
        }
        let work = move || loop {
            let next = {
                let mut w = lock();
                let next = w.1.pop();
                if next.is_none() {
                    w.0 -= 1;
                }
                next
            };
            let Some(fd) = next else { return };
            drop(fd);
        };
        if std::thread::Builder::new().name("partnerit-close".into()).stack_size(64 * 1024).spawn(work).is_err() {
            // The descriptor stays in the list for the next thread.
            lock().0 -= 1;
        }
    }
}

/// Closes the front's copy of a connection it handed over. The core shares the socket's settings and may have asked for a
/// close that waits until everything is sent; the last copy to go waits.
pub fn close_handed(stream: tokio::net::TcpStream) {
    static HANDED: Closer = Closer::new();
    if let Ok(stream) = stream.into_std() {
        HANDED.close(stream.into());
    }
}

/// `SO_PASSRIGHTS` (Linux 6.16) in the numbering x86-64 and AArch64 share; the libc crate does not have it yet.
const SO_PASSRIGHTS: libc::c_int = 83;

/// Tells the kernel to refuse descriptors sent to this socket, or to the ones accepted from it. An older kernel does not know
/// the option.
fn refuse_descriptors(fd: BorrowedFd<'_>) {
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        let off: libc::c_int = 0;
        // SAFETY: the option's value is an int, valid for the call.
        unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, SO_PASSRIGHTS, (&off as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    }
}

/// The access list (`system.posix_acl_access`) of the hand-off socket's file: everybody may connect but the accounts in
/// `barred`.
fn access_list(barred: &BTreeSet<u32>) -> Vec<u8> {
    const NOBODY: u32 = u32::MAX;
    let mut list = 2u32.to_le_bytes().to_vec();
    let mut entry = |tag: u16, perm: u16, id: u32| {
        list.extend(tag.to_le_bytes());
        list.extend(perm.to_le_bytes());
        list.extend(id.to_le_bytes());
    };
    entry(0x01, 6, NOBODY); // the owner: the front
    barred.iter().for_each(|uid| entry(0x02, 0, *uid));
    entry(0x04, 6, NOBODY); // the group
    entry(0x10, 6, NOBODY); // the mask
    entry(0x20, 6, NOBODY); // everybody else
    list
}

/// The front's end: the listening socket.
pub struct Listener {
    fd: AsyncFd<OwnedFd>,
    path: PathBuf,
    kernel_refuses: bool,
    barred: Mutex<BTreeSet<u32>>,
}

impl Listener {
    /// Binds `path` (a stale socket there is replaced) and opens it to every local account (see the module).
    ///
    /// `kernel_refuses` is `false` only in the tests of the way of kernels before `SO_PASSRIGHTS`.
    pub fn bind(path: &Path, kernel_refuses: bool) -> io::Result<Listener> {
        if std::fs::symlink_metadata(path).is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type())) {
            std::fs::remove_file(path)?;
        }
        let fd = seqpacket()?;
        let (addr, len) = address(path)?;
        // SAFETY: `addr` is a valid sockaddr_un of `len` bytes.
        cvt(unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) })?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        if kernel_refuses {
            refuse_descriptors(fd.as_fd());
        }
        // SAFETY: plain integers.
        cvt(unsafe { libc::listen(fd.as_raw_fd(), 64) })?;
        Ok(Listener { fd: register(fd)?, path: path.to_path_buf(), kernel_refuses, barred: Mutex::default() })
    }

    /// The account of `uid` sent a descriptor: until the front starts again it may not connect. The links it has
    /// opened already are closed as they are accepted.
    pub fn bar(&self, uid: u32) {
        let mut barred = self.barred.lock().unwrap_or_else(|p| p.into_inner());
        if !barred.insert(uid) {
            return;
        }
        partnerit_pty::log(&format!("uid {uid} sent a descriptor to the hand-off socket; it may not connect again until the front starts anew"));
        let list = access_list(&barred);
        let Ok(path) = std::ffi::CString::new(self.path.as_os_str().as_bytes()) else { return };
        // SAFETY: NUL-terminated names and a value valid for its length.
        if let Err(e) = cvt(unsafe { libc::setxattr(path.as_ptr(), c"system.posix_acl_access".as_ptr(), list.as_ptr().cast(), list.len(), 0) }) {
            partnerit_pty::log(&format!("the hand-off socket's access list could not be set: {e}"));
        }
    }

    /// The next core: its connection and its uid. The core's hello is read by [`CoreLink::hello`].
    pub async fn accept(&self) -> io::Result<(CoreLink, u32)> {
        loop {
            let mut guard = self.fd.readable().await?;
            // SAFETY: plain integers; a non-negative result is a new descriptor this process owns.
            match cvt(unsafe { libc::accept4(self.fd.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) }) {
                Ok(fd) => {
                    // SAFETY: just accepted, owned by nobody else.
                    let link = CoreLink { fd: Some(register(unsafe { OwnedFd::from_raw_fd(fd) })?) };
                    let fd = link.fd().get_ref();
                    let uid = peer_uid(fd.as_fd())?;
                    if self.barred.lock().unwrap_or_else(|p| p.into_inner()).contains(&uid) {
                        continue;
                    }
                    if self.kernel_refuses {
                        refuse_descriptors(fd.as_fd());
                    }
                    // SAFETY: the option's value is an int, valid for the call.
                    cvt(unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, (&SEND_BUFFER as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) })?;
                    return Ok((link, uid));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) => return Err(e),
            }
        }
    }
}

/// The front's connection to one core. Dropping it never waits, whatever is still in it.
pub struct CoreLink {
    /// Taken by `drop` alone.
    fd: Option<AsyncFd<OwnedFd>>,
}

impl Drop for CoreLink {
    fn drop(&mut self) {
        static LINKS: Closer = Closer::new();
        let Some(fd) = self.fd.take().map(AsyncFd::into_inner) else { return };
        // SAFETY: plain integers. Nothing arrives after it, so the socket holds what is looked at next.
        unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
        let mut buf = [0u8; LONGEST_MESSAGE];
        for _ in 0..64 {
            match recv_plain(fd.as_raw_fd(), &mut buf) {
                Ok(Ok(0)) | Err(_) => return,
                Ok(Ok(_)) => {}
                Ok(Err(_)) => break,
            }
        }
        LINKS.close(fd);
    }
}

impl CoreLink {
    fn fd(&self) -> &AsyncFd<OwnedFd> {
        self.fd.as_ref().expect("taken by drop alone")
    }

    /// The next message, into `buf`: its length.
    async fn message(&self, buf: &mut [u8]) -> Result<usize, Ended> {
        match self.fd().async_io(Interest::READABLE, |s| recv_plain(s.as_raw_fd(), buf)).await {
            Ok(Ok(0)) | Err(_) => Err(Ended::Closed),
            Ok(r) => r,
        }
    }

    /// Reads the core's hello; anything else ends the link.
    pub async fn hello(&self) -> Result<(), Ended> {
        let mut buf = [0u8; 64];
        let n = self.message(&mut buf).await?;
        if &buf[..n] == HELLO { Ok(()) } else { Err(Ended::Unknown) }
    }

    /// Hands `connection` to the core, within `limit`. The caller closes its own copy afterwards.
    pub async fn hand(&self, connection: BorrowedFd<'_>, limit: Duration) -> Result<(), NotTaken> {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let sent = self.fd().async_io(Interest::WRITABLE, |s| send(s.as_raw_fd(), &[CONNECTION], Some(connection.as_raw_fd())));
            match tokio::time::timeout_at(deadline, sent).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) if no_room(&e) => {
                    if tokio::time::Instant::now() + ROOM_RETRY >= deadline {
                        return Err(NotTaken::Busy(e));
                    }
                    tokio::time::sleep(ROOM_RETRY).await;
                }
                Ok(Err(e)) => return Err(NotTaken::Gone(e)),
                Err(_) => return Err(NotTaken::Busy(io::Error::new(io::ErrorKind::TimedOut, "the core takes no connections"))),
            }
        }
    }

    /// Ends the link: [`CoreLink::closed`] resolves, and a core that still runs sees the end and links itself again.
    /// Connections it has not taken yet stay readable for it.
    pub fn close(&self) {
        // SAFETY: plain integers; the descriptor is open for as long as `self` lives.
        unsafe { libc::shutdown(self.fd().as_raw_fd(), libc::SHUT_RDWR) };
    }

    /// Tells the core that this front takes the window keys it accepts. A core that does not read has none to tell.
    pub fn want_keys(&self) {
        let _ = send(self.fd().as_raw_fd(), WANTS_KEYS, None);
    }

    /// Reads what the core says for as long as it is linked; resolves when the core has closed its end (it stopped, or it
    /// was killed) or sent anything that is not of the protocol.
    pub async fn listen(&self, said: impl Fn(Said)) -> Ended {
        let mut buf = [0u8; LONGEST_MESSAGE];
        loop {
            match self.message(&mut buf).await {
                Ok(n) => match parse_said(&buf[..n]) {
                    Some(what) => said(what),
                    None => return Ended::Unknown,
                },
                Err(end) => return end,
            }
        }
    }
}

/// What the front sent to a core.
pub enum FromFront {
    Connection(std::net::TcpStream),
    /// It takes the window keys the core accepts.
    WantsKeys,
}

/// The core's end, connected to the front.
pub struct FrontLink {
    fd: AsyncFd<OwnedFd>,
}

impl FrontLink {
    /// Connects to the front's socket at `path`, checks that the front owns it (see the module) and says hello.
    pub async fn connect(path: &Path) -> io::Result<FrontLink> {
        let fd = seqpacket()?;
        let (addr, len) = address(path)?;
        // SAFETY: `addr` is a valid sockaddr_un of `len` bytes. A Unix socket connects at once or fails (or EAGAIN when
        // the listener's backlog is full, an error here).
        cvt(unsafe { libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) })?;
        let front = peer_uid(fd.as_fd())?;
        check_owner(path, front)?;
        let link = FrontLink { fd: register(fd)? };
        link.fd.async_io(Interest::WRITABLE, |s| send(s.as_raw_fd(), HELLO, None)).await?;
        Ok(link)
    }

    /// Tells the front the sources this core's links authenticated from. A front that does not read costs nothing: what
    /// does not fit is not sent.
    pub fn tell_known(&self, sources: &[IpAddr]) -> io::Result<()> {
        for some in sources.chunks(KNOWN_PER_MESSAGE) {
            match send(self.fd.as_raw_fd(), &known_message(some), None) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                r => r?,
            }
        }
        Ok(())
    }

    /// Tells the front the window keys this core accepts, once the front wants them; `false` when the message did not fit.
    pub fn tell_keys(&self, keys: &[WindowKey]) -> io::Result<bool> {
        match send(self.fd.as_raw_fd(), &keys_message(keys), None) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            r => r.map(|()| true),
        }
    }

    /// The next connection the front hands over; `None` when the front closed the link.
    pub async fn next(&self) -> io::Result<Option<std::net::TcpStream>> {
        loop {
            match self.next_message().await? {
                Some(FromFront::Connection(stream)) => return Ok(Some(stream)),
                Some(FromFront::WantsKeys) => {}
                None => return Ok(None),
            }
        }
    }

    /// The next message of the front; `None` when it closed the link.
    pub async fn next_message(&self) -> io::Result<Option<FromFront>> {
        let mut buf = [0u8; 16];
        loop {
            let (n, fd) = self.fd.async_io(Interest::READABLE, |s| recv(s.as_raw_fd(), &mut buf)).await?;
            if n == 0 {
                return Ok(None);
            }
            match fd {
                Some(fd) if buf[..n] == [CONNECTION] && is_tcp(fd.as_fd()) => {
                    let stream = std::net::TcpStream::from(fd);
                    stream.set_nonblocking(true)?;
                    return Ok(Some(FromFront::Connection(stream)));
                }
                None if &buf[..n] == WANTS_KEYS => return Ok(Some(FromFront::WantsKeys)),
                // Not of the protocol: dropped (and its descriptor, if any, closed).
                _ => {}
            }
        }
    }
}

/// Whether `fd` is a TCP stream socket.
fn is_tcp(fd: BorrowedFd<'_>) -> bool {
    let get = |opt: libc::c_int| -> Option<libc::c_int> {
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `v` is valid for `len` bytes.
        let r = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, opt, (&mut v as *mut libc::c_int).cast(), &mut len) };
        (r == 0).then_some(v)
    };
    get(libc::SO_TYPE) == Some(libc::SOCK_STREAM) && matches!(get(libc::SO_DOMAIN), Some(libc::AF_INET | libc::AF_INET6)) && get(libc::SO_PROTOCOL) == Some(libc::IPPROTO_TCP)
}

/// The socket at `path` is the front's: `front` (the peer's uid) owns it, and its directory belongs to `front` or root
/// and is writable by its owner alone.
fn check_owner(path: &Path, front: u32) -> io::Result<()> {
    let refuse = |why: String| Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{}: {why}; not the front's socket", path.display())));
    let socket = std::fs::symlink_metadata(path)?;
    if socket.uid() != front {
        return refuse(format!("the socket belongs to user {}, the listener runs as user {front}", socket.uid()));
    }
    let dir = std::fs::metadata(path.parent().unwrap_or(Path::new("/")))?;
    if dir.uid() != front && dir.uid() != 0 {
        return refuse(format!("its directory belongs to user {}", dir.uid()));
    }
    if dir.mode() & 0o022 != 0 {
        return refuse(format!("its directory is writable by others (mode {:o})", dir.mode() & 0o7777));
    }
    Ok(())
}

/// The core's side for as long as it runs: connects to the front at `path` (again every `retry` while it is not there,
/// and after it went away), tells it what is `known` and passes every connection the front hands over to `handle`.
pub async fn serve_handed<F>(path: PathBuf, retry: Duration, known: Arc<KnownSources>, handle: F)
where
    F: Fn(std::net::TcpStream) + Send + Sync + 'static,
{
    let mut said = false;
    loop {
        match FrontLink::connect(&path).await {
            Ok(link) => {
                partnerit_pty::debug(&format!("linked to the front listener at {}", path.display()));
                said = false;
                let mut added = known.subscribe();
                added.mark_changed();
                let mut told = BTreeSet::new();
                let mut wants_keys = false;
                let mut told_keys = None;
                let ended = loop {
                    tokio::select! {
                        message = link.next_message() => match message {
                            Ok(Some(FromFront::Connection(stream))) => {
                                handle(stream);
                                continue;
                            }
                            Ok(Some(FromFront::WantsKeys)) => wants_keys = true,
                            Ok(None) => break Ok(()),
                            Err(e) => break Err(e),
                        },
                        Ok(()) = added.changed() => {
                            let new: Vec<IpAddr> = known.all().into_iter().filter(|s| told.insert(*s)).collect();
                            if let Err(e) = link.tell_known(&new) {
                                break Err(e);
                            }
                        }
                    }
                    let keys = Some(known.keys()).filter(|k| wants_keys && told_keys.as_ref() != Some(k));
                    if let Some(keys) = keys {
                        match link.tell_keys(&keys) {
                            Ok(true) => told_keys = Some(keys),
                            Ok(false) => {}
                            Err(e) => break Err(e),
                        }
                    }
                };
                if let Err(e) = ended {
                    partnerit_pty::log(&format!("the front listener's link failed: {e}"));
                }
            }
            // No front (it is disabled or not started): normal, and tried again quietly.
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {}
            Err(e) if !said => {
                partnerit_pty::log(&format!("the front listener at {} is not used: {e}", path.display()));
                said = true;
            }
            Err(_) => {}
        }
        tokio::time::sleep(retry).await;
    }
}

/// What the account's core does with a connection the front handed over (non-blocking, its ClientHello unread): the
/// WSS link ([`crate::wss::WssLinks::hand`]). TLS with the core's own authority (or its configured certificate),
/// WebSocket inside, and the link's handshake with the window key bound to the exporter value of that TLS connection.
/// A core whose WSS switch is off refuses it.
pub fn handed(stream: std::net::TcpStream, wss: &crate::wss::WssLinks) {
    wss.hand(stream);
}
