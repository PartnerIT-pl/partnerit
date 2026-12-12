//! The hand-off socket: how the front gives a TCP connection to the account's core.
//!
//! The front owns a Unix `SOCK_SEQPACKET` socket ([`SOCKET`], in the runtime directory of its unit). Every core of an
//! account connects to it and sends [`HELLO`]; the front knows the core by the socket's peer credentials (its uid), not
//! by anything the core says. For each connection of that account the front sends one message of one byte with the
//! connection's descriptor attached (`SCM_RIGHTS`) and closes its own copy. Nothing of the connection was read: the
//! core reads the ClientHello itself.
//!
//! The socket is open to every local account (0666): connecting gives an account only the connections whose server name
//! names that same account, so a core of one account never receives another account's connection.
//!
//! The core checks the other end too: the front's uid must own the socket file, and the socket's directory must belong
//! to that uid or to root and be writable by its owner alone, so no other account can put a socket there in the front's
//! place. A core keeps reconnecting while the front is not running ([`serve_handed`]).

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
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

/// The front's end: the listening socket.
pub struct Listener {
    fd: AsyncFd<OwnedFd>,
}

impl Listener {
    /// Binds `path` (a stale socket there is replaced) and opens it to every local account (see the module).
    pub fn bind(path: &Path) -> io::Result<Listener> {
        if std::fs::symlink_metadata(path).is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type())) {
            std::fs::remove_file(path)?;
        }
        let fd = seqpacket()?;
        let (addr, len) = address(path)?;
        // SAFETY: `addr` is a valid sockaddr_un of `len` bytes.
        cvt(unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) })?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        // SAFETY: plain integers.
        cvt(unsafe { libc::listen(fd.as_raw_fd(), 64) })?;
        Ok(Listener { fd: register(fd)? })
    }

    /// The next core: its connection and its uid. The core's hello is read by [`CoreLink::hello`].
    pub async fn accept(&self) -> io::Result<(CoreLink, u32)> {
        loop {
            let mut guard = self.fd.readable().await?;
            // SAFETY: plain integers; a non-negative result is a new descriptor this process owns.
            match cvt(unsafe { libc::accept4(self.fd.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) }) {
                Ok(fd) => {
                    // SAFETY: just accepted, owned by nobody else.
                    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                    let uid = peer_uid(fd.as_fd())?;
                    return Ok((CoreLink { fd: register(fd)? }, uid));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) => return Err(e),
            }
        }
    }
}

/// The front's connection to one core.
pub struct CoreLink {
    fd: AsyncFd<OwnedFd>,
}

impl CoreLink {
    /// Reads the core's hello; anything else is an error.
    pub async fn hello(&self) -> io::Result<()> {
        let mut buf = [0u8; 64];
        let (n, fd) = self.fd.async_io(Interest::READABLE, |s| recv(s.as_raw_fd(), &mut buf)).await?;
        drop(fd);
        if &buf[..n] != HELLO {
            return Err(io::Error::other("the core did not say the hand-off protocol it speaks"));
        }
        Ok(())
    }

    /// Hands `connection` to the core. The caller closes its own copy afterwards.
    pub async fn hand(&self, connection: BorrowedFd<'_>) -> io::Result<()> {
        self.fd.async_io(Interest::WRITABLE, |s| send(s.as_raw_fd(), &[CONNECTION], Some(connection.as_raw_fd()))).await
    }

    /// Resolves when the core has closed its end (it stopped, or it was killed).
    pub async fn closed(&self) {
        let mut buf = [0u8; 64];
        loop {
            match self.fd.async_io(Interest::READABLE, |s| recv(s.as_raw_fd(), &mut buf)).await {
                Ok((0, _)) | Err(_) => return,
                // A core sends nothing after its hello; whatever it sends is dropped.
                Ok(_) => {}
            }
        }
    }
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

    /// The next connection the front hands over; `None` when the front closed the link.
    pub async fn next(&self) -> io::Result<Option<std::net::TcpStream>> {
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
                    return Ok(Some(stream));
                }
                // Not a connection: dropped (and its descriptor, if any, closed).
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
/// and after it went away) and passes every connection the front hands over to `handle`.
pub async fn serve_handed<F>(path: std::path::PathBuf, retry: Duration, handle: F)
where
    F: Fn(std::net::TcpStream) + Send + Sync + 'static,
{
    let mut said = false;
    loop {
        match FrontLink::connect(&path).await {
            Ok(link) => {
                partnerit_pty::debug(&format!("linked to the front listener at {}", path.display()));
                said = false;
                loop {
                    match link.next().await {
                        Ok(Some(stream)) => handle(stream),
                        Ok(None) => break,
                        Err(e) => {
                            partnerit_pty::log(&format!("the front listener's link failed: {e}"));
                            break;
                        }
                    }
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

/// What the account's core does with a connection the front handed over. A core whose WSS switch is off refuses it.
/// With the switch on, the connection belongs to the WSS link: TLS with the core's own authority, WebSocket inside, and
/// the link's handshake with the window key bound to the TLS exporter value (work package 9.8a, in progress); until
/// that exists the core closes the connection and says so in its log.
pub fn handed(stream: std::net::TcpStream, switches: crate::config::Switches) {
    let source = stream.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "an unknown source".into());
    if switches.wss {
        partnerit_pty::log(&format!("a WSS connection from {source} is closed: this core does not serve WSS links yet"));
    } else {
        partnerit_pty::log(&format!("a WSS connection from {source} is refused: this core's WSS switch is off"));
    }
    drop(stream);
}
