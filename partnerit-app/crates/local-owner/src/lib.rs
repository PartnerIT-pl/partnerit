//! Which account of this computer listens on a loopback port.
//!
//! Any account may listen on a free port, and whoever does gets what is sent to it. Two parts of the application connect to
//! such a port with a password or a key of the person to follow, and ask here first, after the TCP connect and before
//! anything is sent:
//!
//! - **The VNC client** ([`foreign`]): a server on this computer that the person named. A VNC server proves nothing about
//!   itself: the client answers the challenge of whoever accepts the connection. Over the network that is what a direct
//!   connection is; on this computer it can be told apart. This account, the system and its service accounts are fine:
//!   only an administrator installs those (libvirt's virtual machines, for example, serve their consoles as `qemu` or
//!   `libvirt-qemu`). Another person's account is refused, and so is a process whose account cannot be read. It is asked of
//!   the program that holds the connection and of the one that listens, as for a tunnel. There is no "connect anyway": who means that server can reach
//!   it through an SSH tunnel signed in as that account, which proves the right to it.
//! - **A web session's tunnel** ([`connect`], [`connect_blocking`], [`taken`], job-2hcv): the local port of a command line
//!   tool that PartnerIT started (`kubectl port-forward`, `aws ssm start-session`, `gcloud compute start-iap-tunnel`, `az
//!   network bastion tunnel`; `ssh -L` on Windows, whose tunnel counts as ready by [`listens`]). The core picks a free port and the tool binds it a moment, or some
//!   seconds, later, and again after a restart, so the port is free in between while the session is already using it. The
//!   tool runs as this account, so the rule is stricter: only this account's listener (on Linux also root's, which may do
//!   anything here anyway: Docker's proxy, for a tool that is a wrapper around a container). It is asked at every
//!   connection, not only when the tool is ready. Which program of this account it is, is not asked: a program of the same
//!   account can read the tool's login itself.
//!
//! When no owner can be found, the connection goes on as before.
//!
//! The other loopback tunnels of the application do not need this. On Linux and macOS an SSH tunnel ends in a Unix
//! socket in a directory only this account may open, and the link to a core compares the peer's account (`SO_PEERCRED`,
//! the pipe's server process on Windows). TCP has no such question, so the system's list of sockets is read:
//!
//! - Linux: `/proc/net/tcp` and `tcp6` give every account the user id of each socket. A port that the kernel itself
//!   forwards (a container's without Docker's proxy) has no listener here; only root sets that up. A user id says which
//!   kind of account it is by its range; an account of `/etc/passwd` in the range of the services that has a login shell is
//!   a person's. An account of a directory (LDAP) with such a low id cannot be told from a service.
//! - Windows: `GetExtendedTcpTable` gives every account the process id of each socket. Whose process it is can be asked
//!   for one's own; for the others the list of processes names the account when the system shows it, and the service
//!   manager says which processes are services and which account they run as. Session 0 is no answer: a scheduled task
//!   or a remote login of any person runs there too. The table keeps the id of a process that has ended while another
//!   one still holds its socket. Windows keeps that process, and so its id, for as long: one of this account still counts
//!   as this account's (`tests/ended.rs`), another account's is in no list any more and so nobody known.
//! - macOS: another account's sockets are shown to root only (`proc_pidinfo`, `lsof`), so the owner is not found
//!   and nothing is refused.

use std::io;
use std::time::Duration;
use std::net::{IpAddr, SocketAddr};

/// One TCP socket of this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Socket {
    local: SocketAddr,
    /// `None`: it listens.
    remote: Option<SocketAddr>,
    /// The user id (Linux) or the process id (Windows).
    owner: u32,
}

/// The owners of the best matching listeners for a connection to `server`: the exact address before a wildcard, the same IP
/// version before the other. `[::]` takes IPv4 connections too; `0.0.0.0` takes no IPv6 ones.
fn listeners(sockets: &[Socket], server: SocketAddr) -> Vec<u32> {
    let rank = |s: &Socket| {
        let ip = s.local.ip();
        if s.remote.is_some() || s.local.port() != server.port() {
            None
        } else if ip.to_canonical() == server.ip().to_canonical() {
            Some(0)
        } else if ip.is_unspecified() {
            match (ip.is_ipv4(), server.ip().to_canonical().is_ipv4()) {
                (true, true) | (false, false) => Some(1),
                (false, true) => Some(2),
                (true, false) => None,
            }
        } else {
            None
        }
    };
    let best = sockets.iter().filter_map(rank).min();
    sockets.iter().filter(|s| best.is_some() && rank(s) == best).map(|s| s.owner).collect()
}

/// The owners of the accepted end of a connection from `client` to `server`.
fn accepted(sockets: &[Socket], server: SocketAddr, client: SocketAddr) -> Vec<u32> {
    let same = |a: SocketAddr, b: SocketAddr| a.port() == b.port() && a.ip().to_canonical() == b.ip().to_canonical();
    sockets.iter().filter(|s| same(s.local, server) && s.remote.is_some_and(|r| same(r, client))).map(|s| s.owner).collect()
}

/// The owners of the socket that a connection from `client` to `server` reached: the listener's and the accepted
/// connection's. Both count: the program that took the connection may have stopped listening since, and another one may
/// listen now.
fn owners(sockets: &[Socket], server: SocketAddr, client: SocketAddr) -> Vec<u32> {
    let mut found = listeners(sockets, server);
    found.extend(accepted(sockets, server, client));
    found
}

/// The other person's account that listens at `server`, for a connection from `client` that is already established;
/// `None` when it is this account's or the system's, on another computer, or not known.
pub fn foreign(server: SocketAddr, client: SocketAddr) -> Option<String> {
    // Also this computer's own address in a network: both ends have it then.
    let here = |ip: IpAddr| ip.to_canonical().is_loopback() || ip.to_canonical() == client.ip().to_canonical();
    if !here(server.ip()) {
        return None;
    }
    let found = owners(&sys::sockets(), server, client);
    if found.is_empty() {
        tracing::info!("whose program listens on port {} of this computer is not known", server.port());
    }
    found.into_iter().find(|o| !sys::trusted(*o)).map(sys::describe)
}

/// Whether the system says whose a socket is. Not on macOS: there nothing is known of any connection.
const TELLS_OWNERS: bool = cfg!(any(target_os = "linux", windows));

/// [`foreign`] for a port of this computer that only the person's own programs use: a connection whose program is not known (it
/// has let go of the socket already, or the system's table could not be read) is refused as well. Where the system tells no
/// owners at all (macOS) that would refuse every connection, so there none is refused and the port stays open to the computer's
/// other accounts.
pub fn foreign_or_unknown(server: SocketAddr, client: SocketAddr) -> Option<String> {
    refused(&owners(&sys::sockets(), server, client), TELLS_OWNERS, sys::trusted)
}

fn refused(found: &[u32], tells_owners: bool, trusted: impl Fn(u32) -> bool) -> Option<String> {
    match found.iter().find(|o| !trusted(**o)) {
        Some(o) => Some(sys::describe(*o)),
        None => (found.is_empty() && tells_owners).then(|| "an account that is not known".to_string()),
    }
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// The account that listens on `port` of 127.0.0.1 when it is not this one; `None` when it is, when nobody listens (yet) or
/// when it is not known. Connects to nothing. For a tool that says it is ready: [`connect`] asks again each time.
pub fn taken(port: u16) -> Option<String> {
    listeners(&sys::sockets(), loopback(port)).into_iter().find(|o| !sys::ours(*o)).map(sys::describe)
}

/// Whether a program of this account, and no other's, listens on `port` of 127.0.0.1. Connects to nothing, so it can tell that a
/// tunnel is ready without reaching what is behind it. False as well where the system does not tell whose a socket is
/// (macOS): no tunnel of the application has a TCP end there that would be asked about.
pub fn listens(port: u16) -> bool {
    all_of(&listeners(&sys::sockets(), loopback(port)), sys::ours)
}

fn all_of(found: &[u32], ours: impl Fn(u32) -> bool) -> bool {
    !found.is_empty() && found.iter().all(|o| ours(*o))
}

/// Refuses an established connection to `port` whose other end is not this account's ([`owners`]).
fn check(sockets: &[Socket], port: u16, client: SocketAddr, ours: impl Fn(u32) -> bool) -> io::Result<()> {
    let server = loopback(port);
    let found = owners(sockets, server, client).into_iter().find(|o| !ours(*o));
    let Some(owner) = found else { return Ok(()) };
    let who = sys::describe(owner);
    tracing::warn!("another account of this computer ({who}) listens on the local port {port} of a tunnel; nothing was sent to it");
    Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("another account of this computer ({who}) listens on the tunnel's local port {port}; nothing was sent to it")))
}

/// Connects to a tunnel's local `port` on 127.0.0.1. `PermissionDenied`, before anything is sent, when another account
/// listens there.
pub async fn connect(port: u16) -> io::Result<tokio::net::TcpStream> {
    let s = tokio::net::TcpStream::connect(loopback(port)).await?;
    let client = s.local_addr()?;
    // Reads files of `/proc` or a table of the system: a millisecond or so.
    tokio::task::spawn_blocking(move || check(&sys::sockets(), port, client, sys::ours)).await.map_err(io::Error::other)??;
    Ok(s)
}

/// [`connect`] for blocking code.
pub fn connect_blocking(port: u16, timeout: Duration) -> io::Result<std::net::TcpStream> {
    let s = std::net::TcpStream::connect_timeout(&loopback(port), timeout)?;
    check(&sys::sockets(), port, s.local_addr()?, sys::ours)?;
    Ok(s)
}

#[cfg(any(target_os = "linux", test))]
mod proc_net {
    use super::Socket;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// `0100007F:170C` of `/proc/net/tcp`: the address as 32-bit words in this machine's byte order, and the port.
    fn address(s: &str) -> Option<SocketAddr> {
        let (ip, port) = s.split_once(':')?;
        let word = |i: usize| u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16).ok().map(u32::to_ne_bytes);
        let ip = match ip.len() {
            8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
            32 => {
                let mut b = [0u8; 16];
                for i in 0..4 {
                    b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
                }
                IpAddr::V6(Ipv6Addr::from(b))
            }
            _ => return None,
        };
        Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
    }

    /// A line of `/proc/net/tcp` or `tcp6`. A connection no program holds (inode 0: not accepted yet, or closed) has no
    /// owner: its user id is shown as 0.
    pub(super) fn parse(line: &str) -> Option<Socket> {
        const LISTEN: &str = "0A";
        let f: Vec<&str> = line.split_whitespace().collect();
        let (local, remote, state, owner, inode) = (address(f.get(1)?)?, address(f.get(2)?)?, f.get(3)?, f.get(7)?.parse().ok()?, f.get(9)?);
        if *inode == "0" {
            return None;
        }
        Some(Socket { local, remote: (*state != LISTEN).then_some(remote), owner })
    }
}

#[cfg(any(target_os = "linux", test))]
mod accounts {
    /// Whether a user id is a service's, from the texts of `/etc/login.defs` and `/etc/passwd`: below the first id of the
    /// people (`UID_MIN`, at most 1000), or 61184 to 65519, where systemd's dynamic services and Debian's `libvirt-qemu`
    /// (64055) are. An account with a login shell is a person's whatever its id.
    pub(super) fn service(uid: u32, login_defs: &str, passwd: &str) -> bool {
        let people = login_defs.lines().find_map(|l| l.trim().strip_prefix("UID_MIN")?.trim().parse::<u32>().ok()).unwrap_or(1000).min(1000);
        (uid < people || (61184..=65519).contains(&uid)) && !passwd.lines().any(|l| logs_in(l, uid))
    }

    /// Whether this line of `/etc/passwd` is the account's and has a shell to log in with (an empty one is `/bin/sh`).
    fn logs_in(line: &str, uid: u32) -> bool {
        let f: Vec<&str> = line.split(':').collect();
        let [_, _, id, _, _, _, shell] = f[..] else { return false };
        id.parse() == Ok(uid) && !matches!(shell.trim().rsplit('/').next(), Some("nologin" | "false" | "true" | "sync" | "halt" | "shutdown"))
    }
}

/// Which Windows accounts are the system's and its services', by the text form of their SID.
#[cfg(any(windows, test))]
fn service_sid(sid: &str) -> bool {
    // LocalSystem, LocalService, NetworkService, and the services' own accounts (`NT SERVICE\...`).
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") || sid.strip_prefix("S-1-5-80-").is_some_and(|r| !r.is_empty())
}

/// [`service_sid`] by the name the service manager has for the account a service runs as.
#[cfg(any(windows, test))]
fn service_name(account: &str) -> bool {
    let a = account.to_ascii_lowercase();
    matches!(a.as_str(), "localsystem" | r".\localsystem" | r"nt authority\system" | r"nt authority\localservice" | r"nt authority\networkservice") || a.starts_with(r"nt service\")
}

#[cfg(target_os = "linux")]
mod sys {
    use super::Socket;

    pub(super) fn sockets() -> Vec<Socket> {
        ["/proc/net/tcp", "/proc/net/tcp6"].iter().filter_map(|p| std::fs::read_to_string(p).ok()).flat_map(|t| t.lines().filter_map(super::proc_net::parse).collect::<Vec<_>>()).collect()
    }

    /// This account, or one that is not a person's: root and the service accounts.
    pub(super) fn trusted(uid: u32) -> bool {
        let text = |f: &str| std::fs::read_to_string(f).unwrap_or_default();
        ours(uid) || super::accounts::service(uid, &text("/etc/login.defs"), &text("/etc/passwd"))
    }

    /// This account or root (see the module).
    pub(super) fn ours(uid: u32) -> bool {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        uid == 0 || uid == unsafe { libc::geteuid() }
    }

    pub(super) fn describe(uid: u32) -> String {
        let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let name = users.lines().find_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            (f.nth(1)?.parse() == Ok(uid)).then_some(name)
        });
        name.map_or_else(|| format!("user id {uid}"), |n| format!("{n}, user id {uid}"))
    }
}

#[cfg(windows)]
mod sys {
    use super::Socket;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_MORE_DATA};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{IsValidSid, PSID};
    use windows_sys::Win32::System::RemoteDesktop::{WTSEnumerateProcessesW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_QUERY_CONFIG, SERVICE_WIN32,
    };

    /// Bits of a service's type (winnt.h): a service of each login session, and its copy that runs in one.
    const SERVICE_USER_SERVICE: u32 = 0x40;
    const SERVICE_USERSERVICE_INSTANCE: u32 = 0x80;

    /// The table of one address family, as the system writes it (aligned for its rows); empty when it cannot be read.
    fn table(family: u16) -> Vec<u32> {
        let mut size = 0u32;
        // The table may grow between the two calls: a few attempts.
        for _ in 0..5 {
            let mut buf = vec![0u32; (size as usize).div_ceil(4)];
            let p = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr().cast() };
            // SAFETY: `buf` has at least `size` bytes; a null buffer with size 0 only asks for the size.
            let r = unsafe { GetExtendedTcpTable(p, &mut size, 0, u32::from(family), TCP_TABLE_OWNER_PID_ALL, 0) };
            if r == 0 && !buf.is_empty() {
                return buf;
            }
        }
        Vec::new()
    }

    /// The rows of a table: a count, then the rows from `first` on.
    fn rows<R: Copy>(buf: &[u32], first: usize) -> Vec<R> {
        let bytes = std::mem::size_of_val(buf);
        let n = buf.first().map_or(0, |n| *n as usize).min(bytes.saturating_sub(first) / std::mem::size_of::<R>());
        // SAFETY: row `i` ends within `buf` by the bound on `n`; the rows are plain integers.
        (0..n).map(|i| unsafe { buf.as_ptr().cast::<u8>().add(first).cast::<R>().add(i).read_unaligned() }).collect()
    }

    /// A port is in the low 16 bits, in network byte order.
    fn port(p: u32) -> u16 {
        u16::from_be(p as u16)
    }

    pub(super) fn sockets() -> Vec<Socket> {
        let v4 = rows::<MIB_TCPROW_OWNER_PID>(&table(AF_INET), std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table)).into_iter().map(|r| {
            let at = |a: u32, p: u32| SocketAddr::from((Ipv4Addr::from(a.to_ne_bytes()), port(p)));
            Socket {
                local: at(r.dwLocalAddr, r.dwLocalPort),
                remote: (r.dwState != MIB_TCP_STATE_LISTEN as u32).then(|| at(r.dwRemoteAddr, r.dwRemotePort)),
                owner: r.dwOwningPid,
            }
        });
        let v6 = rows::<MIB_TCP6ROW_OWNER_PID>(&table(AF_INET6), std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table)).into_iter().map(|r| {
            let at = |a: [u8; 16], p: u32| SocketAddr::from((Ipv6Addr::from(a), port(p)));
            Socket {
                local: at(r.ucLocalAddr, r.dwLocalPort),
                remote: (r.dwState != MIB_TCP_STATE_LISTEN as u32).then(|| at(r.ucRemoteAddr, r.dwRemotePort)),
                owner: r.dwOwningPid,
            }
        });
        // A closed connection waits in the table as process 0: no program holds it.
        v4.chain(v6).filter(|s| s.owner != 0).collect()
    }

    /// This account's process, or one that runs as the system or as a service's account. A process whose account cannot be
    /// read, or that has ended, is not.
    pub(super) fn trusted(pid: u32) -> bool {
        ours(pid) || account_of(pid).is_some_and(|sid| super::service_sid(&sid)) || is_service(pid)
    }

    /// This account's process. One whose account cannot be read is not: a tool that PartnerIT started can be.
    pub(super) fn ours(pid: u32) -> bool {
        partnerit_pipe::process_is_this_user(pid).unwrap_or(false)
    }

    /// The SID of a process's account. From the list of all processes: opening another account's process is refused. The
    /// system may leave the account out of the list for a caller that is no administrator.
    fn account_of(pid: u32) -> Option<String> {
        let mut list: *mut WTS_PROCESS_INFOW = std::ptr::null_mut();
        let mut n = 0u32;
        // SAFETY: both outputs outlive the call; the list has `n` entries, and it and the SIDs in it are freed after the last
        // use.
        unsafe {
            if WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut n) == 0 || list.is_null() {
                return None;
            }
            let found = std::slice::from_raw_parts(list, n as usize).iter().find(|p| p.ProcessId == pid && !p.pUserSid.is_null() && IsValidSid(p.pUserSid) != 0).and_then(|p| sid_text(p.pUserSid));
            WTSFreeMemory(list.cast());
            found
        }
    }

    /// # Safety
    /// `sid` is a valid SID.
    unsafe fn sid_text(sid: PSID) -> Option<String> {
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            return None;
        }
        let t = text(s);
        LocalFree(s.cast());
        Some(t)
    }

    /// # Safety
    /// `s` is null or a NUL-terminated string.
    unsafe fn text(s: *const u16) -> String {
        if s.is_null() {
            return String::new();
        }
        let n = (0..).take_while(|&i| *s.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
    }

    /// A handle of the service manager, closed when it is dropped.
    struct Service(SC_HANDLE);

    impl Drop for Service {
        fn drop(&mut self) {
            // SAFETY: opened by the owner of this value, closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    /// Whether the process is a running service that the system runs as itself or as a service's account. Every account may ask
    /// the service manager; only an administrator installs a service. A service of a person's login session (they run as the
    /// person) does not count.
    fn is_service(pid: u32) -> bool {
        // SAFETY: plain arguments; the handle is owned below.
        let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) };
        if manager.is_null() {
            return false;
        }
        let manager = Service(manager);
        // Aligned for the rows; the strings they point to are in the same buffer.
        let mut buf = vec![0u64; 32 * 1024];
        let mut resume = 0u32;
        loop {
            let (mut needed, mut n) = (0u32, 0u32);
            // SAFETY: the buffer has the given size, and every output outlives the call.
            let done = unsafe { EnumServicesStatusExW(manager.0, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf[..]) as u32, &mut needed, &mut n, &mut resume, std::ptr::null()) } != 0;
            // SAFETY: as above; asked right after the call.
            if !done && unsafe { GetLastError() } != ERROR_MORE_DATA {
                return false;
            }
            // SAFETY: the call wrote `n` rows at the start of the buffer.
            let rows = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), n as usize) };
            let of_a_login = |t: u32| t & (SERVICE_USER_SERVICE | SERVICE_USERSERVICE_INSTANCE) != 0;
            let mine = rows.iter().filter(|r| r.ServiceStatusProcess.dwProcessId == pid && !of_a_login(r.ServiceStatusProcess.dwServiceType));
            for r in mine {
                if runs_as(&manager, r.lpServiceName).is_some_and(|a| super::service_name(&a)) {
                    return true;
                }
            }
            if done || n == 0 {
                return false;
            }
        }
    }

    /// The account the configuration of a service names.
    fn runs_as(manager: &Service, name: *const u16) -> Option<String> {
        // SAFETY: a NUL-terminated name from the service manager; the handle is owned below.
        let service = unsafe { OpenServiceW(manager.0, name, SERVICE_QUERY_CONFIG) };
        if service.is_null() {
            return None;
        }
        let service = Service(service);
        // The largest configuration is 8 KiB.
        let mut buf = vec![0u64; 1024];
        let mut needed = 0u32;
        // SAFETY: the buffer has the given size and is aligned for the structure, whose strings point into it.
        unsafe {
            let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            (QueryServiceConfigW(service.0, config, std::mem::size_of_val(&buf[..]) as u32, &mut needed) != 0).then(|| text((*config).lpServiceStartName))
        }
    }

    pub(super) fn describe(pid: u32) -> String {
        format!("process id {pid}")
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod sys {
    use super::Socket;

    pub(super) fn sockets() -> Vec<Socket> {
        Vec::new()
    }

    pub(super) fn trusted(_: u32) -> bool {
        true
    }

    pub(super) fn ours(_: u32) -> bool {
        true
    }

    pub(super) fn describe(owner: u32) -> String {
        owner.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listener or, with a remote address, a connection.
    fn socket(local: &str, remote: Option<&str>, owner: u32) -> Socket {
        Socket { local: local.parse().unwrap(), remote: remote.map(|r| r.parse().unwrap()), owner }
    }

    #[test]
    fn the_listener_that_takes_the_connection_is_found() {
        let (server, client) = ("127.0.0.1:5901".parse().unwrap(), "127.0.0.1:40000".parse().unwrap());
        let all = [
            socket("127.0.0.1:5902", None, 1),
            socket("192.0.2.1:5901", None, 2),
            socket("[::1]:5901", None, 3),
            socket("[::]:5901", None, 4),
            socket("0.0.0.0:5901", None, 5),
            socket("127.0.0.1:5901", None, 6),
            socket("127.0.0.1:5901", Some("127.0.0.1:40000"), 7),
            socket("127.0.0.1:40000", Some("127.0.0.1:5901"), 8),
            socket("127.0.0.1:5901", Some("127.0.0.1:40001"), 9),
        ];
        assert_eq!(owners(&all, server, client), [6, 7], "the exact address, and who holds the connection");
        let without = |gone: &[u32]| all.iter().filter(|s| !gone.contains(&s.owner)).copied().collect::<Vec<_>>();
        assert_eq!(owners(&without(&[6, 7]), server, client), [5], "the wildcard of the same IP version");
        assert_eq!(owners(&without(&[6, 5, 7]), server, client), [4], "a listener of both versions");
        assert_eq!(owners(&without(&[6]), server, client), [5, 7], "another listener does not hide who took the connection");
        assert_eq!(owners(&without(&[6, 5, 4]), server, client), [7], "no listener any more");
        assert_eq!(owners(&without(&[6, 5, 4, 7]), server, client), [0u32; 0]);
        // A program that listens on the same port beside the first one counts too.
        assert_eq!(owners(&[all[5], socket("127.0.0.1:5901", None, 10)], server, client), [6, 10]);
        let v6 = |sockets: &[Socket]| owners(sockets, "[::1]:5901".parse().unwrap(), "[::1]:40000".parse().unwrap());
        assert_eq!(v6(&all), [3]);
        assert_eq!(v6(&without(&[3])), [4]);
        assert_eq!(v6(&without(&[3, 4])), [0u32; 0], "0.0.0.0 takes no IPv6 connection");
        assert_eq!(v6(&[socket("0.0.0.0:5901", None, 5), socket("[::1]:5901", Some("[::1]:40000"), 11)]), [11]);
    }

    #[test]
    fn a_tunnel_is_used_only_when_both_ends_of_the_question_are_ours() {
        let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let (ours, theirs) = (7, 8);
        let ask = |sockets: &[Socket]| check(sockets, 5901, client, |o| o == ours);
        let listens = |o| socket("127.0.0.1:5901", None, o);
        let holds = |o| socket("127.0.0.1:5901", Some("127.0.0.1:40000"), o);
        assert!(ask(&[listens(ours)]).is_ok());
        assert!(ask(&[listens(ours), holds(ours)]).is_ok());
        assert!(ask(&[]).is_ok(), "not known: as before");
        assert!(ask(&[listens(ours), socket("0.0.0.0:5902", None, theirs), socket("127.0.0.1:5901", Some("127.0.0.1:40001"), theirs)]).is_ok(), "another port, another connection");
        for refused in [vec![listens(theirs)], vec![socket("0.0.0.0:5901", None, theirs)], vec![socket("[::]:5901", None, theirs)], vec![holds(theirs)], vec![listens(ours), holds(theirs)]] {
            let e = ask(&refused).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{refused:?}");
            assert!(e.to_string().contains("nothing was sent"), "{e}");
        }
    }

    #[test]
    fn a_tunnel_is_ready_only_when_every_listener_is_ours() {
        assert!(all_of(&[7], |o| o == 7) && all_of(&[7, 7], |o| o == 7));
        for not in [vec![], vec![8], vec![7, 8]] {
            assert!(!all_of(&not, |o| o == 7), "{not:?}");
        }
    }

    /// Lines of the kernel (Linux 7.3); the addresses are in the byte order of a little-endian machine.
    #[cfg(target_endian = "little")]
    #[test]
    fn a_line_of_the_kernels_list_is_read() {
        let l = "   0: 0100007F:170D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 12345 1 0000000000000000 100 0 0 10 0";
        assert_eq!(proc_net::parse(l), Some(socket("127.0.0.1:5901", None, 1001)));
        let l = "   3: 00000000000000000000000001000000:170D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 777 1 0";
        assert_eq!(proc_net::parse(l), Some(socket("[::1]:5901", None, 0)));
        let l = "   4: 0100007F:170D 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1001        0 888 1 0";
        assert_eq!(proc_net::parse(l), Some(socket("127.0.0.1:5901", Some("127.0.0.1:40000"), 1001)));
        let l = "   5: 0100007F:170D 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 0 1 0";
        assert_eq!(proc_net::parse(l), None, "not accepted yet: the 0 is not root");
        assert_eq!(proc_net::parse("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"), None);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn a_listener_of_this_account_is_found_and_trusted() {
        for bind in ["127.0.0.1:0", "0.0.0.0:0", "[::1]:0"] {
            // Windows Firewall asks the person about a new program that listens on every address, and keeps two rules for it.
            if cfg!(windows) && bind.starts_with("0.") {
                continue;
            }
            let Ok(l) = std::net::TcpListener::bind(bind) else { continue };
            let mut server = l.local_addr().unwrap();
            if server.ip().is_unspecified() {
                server.set_ip("127.0.0.1".parse().unwrap());
            }
            let c = std::net::TcpStream::connect(server).unwrap();
            let client = c.local_addr().unwrap();
            let found = owners(&sys::sockets(), server, client);
            assert!(!found.is_empty() && found.iter().all(|o| *o == found[0]), "{bind}: {found:?}");
            assert!(sys::trusted(found[0]));
            assert_eq!(foreign(server, client), None);
            assert!(sys::ours(found[0]));
            if server.is_ipv4() {
                assert_eq!(taken(server.port()), None);
                assert!(listens(server.port()));
                drop(l);
                assert!(!listens(server.port()), "{bind}: only the connection is left, nobody listens");
                let Ok(_l) = std::net::TcpListener::bind(server) else { continue };
                assert!(connect_blocking(server.port(), Duration::from_secs(5)).is_ok());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn service_accounts_are_the_system_and_other_people_are_not() {
        for uid in [0, 36, 107, 999, 64055, 65519] {
            assert!(sys::trusted(uid), "{uid}");
        }
        for uid in [59_999, 60_000, 65_534, 100_000] {
            assert!(!sys::trusted(uid), "{uid}");
        }
        assert!(sys::describe(0).contains("root"));
    }

    #[test]
    fn a_service_account_is_told_by_its_range_and_its_shell() {
        let passwd = "root:x:0:0::/root:/bin/bash\nqemu:x:107:107::/:/sbin/nologin\nold:x:501:100::/home/old:/bin/bash\nplain:x:502:100::/home/plain:\ndaemon:x:2:2::/:/usr/bin/false\nalice:x:1000:1000::/home/alice:/bin/zsh\n";
        let service = |uid, defs| accounts::service(uid, defs, passwd);
        for uid in [2, 107, 999, 64055] {
            assert!(service(uid, ""), "{uid}");
        }
        for uid in [501, 502, 1000, 1001, 60_000, 65_534] {
            assert!(!service(uid, ""), "{uid}");
        }
        let defs = "# UID_MIN 100\nUID_MIN\t\t\t  500\nUID_MAX 60000\n";
        assert!(service(499, defs) && !service(503, defs), "an older system's people start at 500");
        assert!(!service(1500, "UID_MIN 2000"), "never above 1000");
    }

    #[test]
    fn a_windows_service_is_told_by_its_account() {
        for sid in ["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"] {
            assert!(service_sid(sid), "{sid}");
        }
        for sid in ["", "S-1-5-21-1-2-3-1001", "S-1-5-181", "S-1-5-80-", "S-1-5-7", "S-1-5-32-544"] {
            assert!(!service_sid(sid), "{sid}");
        }
        for name in ["LocalSystem", r"NT AUTHORITY\LocalService", r"NT Authority\NetworkService", r"NT SERVICE\TermService"] {
            assert!(service_name(name), "{name}");
        }
        for name in ["", r".\alice", r"EXAMPLE\svc-vnc", "alice@example.test"] {
            assert!(!service_name(name), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_process_that_is_not_there_is_not_trusted() {
        // Process ids are multiples of four.
        assert!(!sys::trusted(0xFFFF_FFF3));
        assert!(!sys::ours(0xFFFF_FFF3));
    }

    /// Nobody named is not the person's own, except where the system names nobody at all.
    #[test]
    fn a_connection_of_nobody_known_is_refused_where_the_system_tells_owners() {
        let mine = |o: u32| o == 1000;
        assert_eq!(refused(&[1000], true, mine), None);
        assert!(refused(&[1000, 1001], true, mine).is_some());
        assert!(refused(&[], true, mine).is_some());
        assert_eq!(refused(&[], false, mine), None);
    }

    /// The RPC endpoint mapper: a service of `NetworkService` on every Windows. Run as a standard user, whom the system may not
    /// show the accounts of other processes.
    #[cfg(windows)]
    #[test]
    #[ignore = "needs a real Windows"]
    fn a_service_of_windows_is_trusted() {
        let c = std::net::TcpStream::connect(("127.0.0.1", 135)).unwrap();
        let (server, client) = (c.peer_addr().unwrap(), c.local_addr().unwrap());
        let found = owners(&sys::sockets(), server, client);
        assert!(!found.is_empty() && found.iter().all(|o| sys::trusted(*o)), "{found:?}");
        assert_eq!(foreign(server, client), None);
    }
}
