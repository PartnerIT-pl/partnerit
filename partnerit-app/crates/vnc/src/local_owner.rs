//! Which account of this computer listens on a VNC port the client has just connected to.
//!
//! A VNC server proves nothing about itself: the client answers the challenge of whoever accepts the connection. Over the
//! network that is what a direct connection is. On this computer it can be told apart: any account may listen
//! on a free port such as 5901, and a password typed for one's own VNC server would go to another person's program. So
//! after the TCP connect and before anything is sent, the listener's owner is looked up:
//!
//! - this account (also an `ssh` that PartnerIT started for a tunnel, which runs as this account), the system
//!   and its service accounts are fine: only an administrator installs those (libvirt's virtual machines, for example, serve
//!   their consoles as `qemu` or `libvirt-qemu`);
//! - another person's account is refused ([`crate::ConnectError::ForeignListener`]). There is no "connect anyway": who
//!   means that server can reach it through an SSH tunnel signed in as that account, which proves the right to it;
//! - when no owner can be found, the connection goes on as before.
//!
//! The other loopback tunnels of the application do not need this. On Linux and macOS an SSH tunnel for VNC ends in a Unix
//! socket in a directory only this account may open, and the link to a core compares the peer's account (`SO_PEERCRED`,
//! the pipe's server process on Windows). TCP has no such question, so the system's list of sockets is read:
//!
//! - Linux: `/proc/net/tcp` and `tcp6` give every account the user id of each socket. A port that the kernel itself
//!   forwards (a container's without Docker's proxy) has no listener here; only root sets that up.
//! - Windows: `GetExtendedTcpTable` gives every account the process id of each socket. Whose process it is can be asked
//!   for one's own; of the others the session is known: session 0 holds only services, any other one is a person's.
//! - macOS: another account's sockets are shown to root only (`proc_pidinfo`, `lsof`), so the owner is not found
//!   and nothing is refused.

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

/// The owners of the socket that a connection from `client` to `server` reached: the best matching listener's (the
/// exact address before a wildcard, the same IP version before the other), or, when it has stopped listening since, the
/// accepted connection's.
fn owners(sockets: &[Socket], server: SocketAddr, client: SocketAddr) -> Vec<u32> {
    let rank = |s: &Socket| {
        let ip = s.local.ip();
        if s.remote.is_some() || s.local.port() != server.port() {
            None
        } else if ip.to_canonical() == server.ip().to_canonical() {
            Some(0)
        } else if ip.is_unspecified() {
            Some(if ip.is_ipv4() == server.ip().to_canonical().is_ipv4() { 1 } else { 2 })
        } else {
            None
        }
    };
    if let Some(best) = sockets.iter().filter_map(rank).min() {
        return sockets.iter().filter(|s| rank(s) == Some(best)).map(|s| s.owner).collect();
    }
    let same = |a: SocketAddr, b: SocketAddr| a.port() == b.port() && a.ip().to_canonical() == b.ip().to_canonical();
    sockets.iter().filter(|s| same(s.local, server) && s.remote.is_some_and(|r| same(r, client))).map(|s| s.owner).collect()
}

/// The other person's account that listens at `server`, for a connection from `client` that is already established;
/// `None` when it is this account's or the system's, on another computer, or not known.
pub(crate) fn foreign(server: SocketAddr, client: SocketAddr) -> Option<String> {
    // Also this computer's own address in a network: both ends have it then.
    let here = |ip: IpAddr| ip.to_canonical().is_loopback() || ip.to_canonical() == client.ip().to_canonical();
    if !here(server.ip()) {
        return None;
    }
    let found = owners(&sys::sockets(), server, client);
    if found.is_empty() {
        tracing::info!(target: "partnerit_vnc", "whose VNC server listens on port {} of this computer is not known", server.port());
    }
    found.into_iter().find(|o| !sys::trusted(*o)).map(sys::describe)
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

#[cfg(target_os = "linux")]
mod sys {
    use super::Socket;
    use std::os::unix::fs::MetadataExt;

    pub(super) fn sockets() -> Vec<Socket> {
        ["/proc/net/tcp", "/proc/net/tcp6"].iter().filter_map(|p| std::fs::read_to_string(p).ok()).flat_map(|t| t.lines().filter_map(super::proc_net::parse).collect::<Vec<_>>()).collect()
    }

    /// This account, or one that is not a person's: root and the service accounts (below 1000, and 61184 to 65519, where
    /// systemd's dynamic services and Debian's `libvirt-qemu`, 64055, are).
    pub(super) fn trusted(uid: u32) -> bool {
        let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
        uid < 1000 || (61184..=65519).contains(&uid) || Some(uid) == me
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
    use windows_sys::Win32::System::RemoteDesktop::{WTSEnumerateProcessesW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW};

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
        v4.chain(v6).collect()
    }

    /// This account's process, or one of session 0, where Windows runs only services. A process that has ended since is
    /// nobody's.
    pub(super) fn trusted(pid: u32) -> bool {
        if partnerit_pipe::process_is_this_user(pid).unwrap_or(false) {
            return true;
        }
        session_of(pid).is_none_or(|s| s == 0)
    }

    /// The session of a process. From the list of all processes: `ProcessIdToSessionId` opens the process, which another
    /// person's refuses.
    fn session_of(pid: u32) -> Option<u32> {
        let mut list: *mut WTS_PROCESS_INFOW = std::ptr::null_mut();
        let mut n = 0u32;
        // SAFETY: both outputs outlive the call; the list has `n` entries and is freed after the last use.
        unsafe {
            if WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut n) == 0 || list.is_null() {
                return None;
            }
            let found = std::slice::from_raw_parts(list, n as usize).iter().find(|p| p.ProcessId == pid).map(|p| p.SessionId);
            WTSFreeMemory(list.cast());
            found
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
        assert_eq!(owners(&all, server, client), [6], "the exact address");
        let without = |gone: &[u32]| all.iter().filter(|s| !gone.contains(&s.owner)).copied().collect::<Vec<_>>();
        assert_eq!(owners(&without(&[6]), server, client), [5], "the wildcard of the same IP version");
        assert_eq!(owners(&without(&[6, 5]), server, client), [4], "a listener of both versions");
        assert_eq!(owners(&without(&[6, 5, 4]), server, client), [7], "no listener any more: who holds the connection");
        assert_eq!(owners(&without(&[6, 5, 4, 7]), server, client), [0u32; 0]);
        // A program that listens on the same port beside the first one counts too.
        assert_eq!(owners(&[all[5], socket("127.0.0.1:5901", None, 10)], server, client), [6, 10]);
        assert_eq!(owners(&all, "[::1]:5901".parse().unwrap(), "[::1]:40000".parse().unwrap()), [3]);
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
            let Ok(l) = std::net::TcpListener::bind(bind) else { continue };
            let mut server = l.local_addr().unwrap();
            if server.ip().is_unspecified() {
                server.set_ip("127.0.0.1".parse().unwrap());
            }
            let c = std::net::TcpStream::connect(server).unwrap();
            let client = c.local_addr().unwrap();
            let found = owners(&sys::sockets(), server, client);
            assert_eq!(found.len(), 1, "{bind}");
            assert!(sys::trusted(found[0]));
            assert_eq!(foreign(server, client), None);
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
}
