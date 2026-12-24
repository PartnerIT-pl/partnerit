//! The number of an X display: chosen by the core, and kept after the display ended.
//!
//! A program knows its display by the number alone (`DISPLAY=:<n>`), and shows itself and its cookie to whoever answers
//! there. So a number must lead to the display it was given for, or nowhere:
//! - **Chosen here.** With `-displayfd` alone, Xvnc takes the first number whose names it can make, and it replaces the
//!   socket file of a server that has only the file: on a Wayland desktop that is the person's own `:0` (its Xwayland), and
//!   the person's next programs would open on an agent's display. The core therefore names a number nobody uses; the
//!   server then takes the number's lock file as well.
//! - **Kept.** A shell, or a tmux server started from it, keeps `DISPLAY` after the display ended. The core then holds
//!   the number's names bound without listening: a program is refused, and no other account can take them. The names are
//!   the abstract socket, the socket file, and the TCP port 6000+n of this computer, which libxcb tries last. A kept number
//!   ends with the core; only its socket file stays, which the next start of a display may use again.

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, MutexGuard};

use crate::xclients::{connect_unix, peer_of, unix_address};

const SOCKETS: &str = "/tmp/.X11-unix";
/// Above the numbers of desktops (from 0) and of the X forwarding of sshd (from 10).
const FIRST: u32 = 100;
const LAST: u32 = 999;
/// The kept numbers; the oldest is given back first. Each takes up to four descriptors.
const KEPT_MAX: usize = 64;

struct Kept {
    number: u32,
    _names: Vec<OwnedFd>,
}

static KEPT: Mutex<VecDeque<Kept>> = Mutex::new(VecDeque::new());
static CHOOSING: Mutex<()> = Mutex::new(());

pub(crate) fn socket_file(number: u32) -> String {
    format!("{SOCKETS}/X{number}")
}

fn kept() -> MutexGuard<'static, VecDeque<Kept>> {
    KEPT.lock().unwrap_or_else(|p| p.into_inner())
}

fn own_uid() -> u32 {
    // SAFETY: always succeeds.
    unsafe { libc::geteuid() }
}

/// A number nobody uses. Keep the guard until the server has it: the next start then sees it taken.
pub(crate) fn choose() -> Result<(u32, MutexGuard<'static, ()>), String> {
    let guard = CHOOSING.lock().unwrap_or_else(|p| p.into_inner());
    let n = (FIRST..=LAST).find(|n| is_free(*n)).ok_or_else(|| format!("no free X display number from {FIRST} to {LAST}"))?;
    Ok((n, guard))
}

fn is_free(number: u32) -> bool {
    !kept().iter().any(|k| k.number == number) && lock_file_is_free(number) && socket_file_is_free(number) && abstract_name_is_free(number)
}

/// Read from the kernel's list. Binding the name to try it would hold it for a moment, longer when another thread forks then.
fn abstract_name_is_free(number: u32) -> bool {
    let name = format!("@{}", socket_file(number));
    !std::fs::read_to_string("/proc/net/unix").unwrap_or_default().lines().any(|l| l.split_whitespace().last() == Some(name.as_str()))
}

/// No lock file, or one that a server of this account left when it was killed (the next server takes it over).
fn lock_file_is_free(number: u32) -> bool {
    let path = format!("/tmp/.X{number}-lock");
    let Ok(meta) = std::fs::symlink_metadata(&path) else { return true };
    let pid = std::fs::read_to_string(&path).ok().and_then(|t| t.trim().parse::<libc::pid_t>().ok()).filter(|p| *p > 0);
    // SAFETY: signal 0 only asks whether the process exists.
    meta.uid() == own_uid() && pid.is_some_and(|p| unsafe { libc::kill(p, 0) } == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH))
}

/// No socket file, or one of this account that nobody listens on.
fn socket_file_is_free(number: u32) -> bool {
    let path = socket_file(number);
    match std::fs::symlink_metadata(&path) {
        Err(e) => e.kind() == io::ErrorKind::NotFound,
        Ok(meta) => meta.uid() == own_uid() && connect_unix(&path, false).is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused),
    }
}

/// Whether other accounts can put their own socket in the place of a display's: they can when the directory of the sockets
/// is theirs, or is open to all without the sticky bit. A directory that is not there yet is made by the server.
pub(crate) fn directory_is_safe() -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(SOCKETS) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{SOCKETS}: {e}")),
    };
    judge_directory(meta.is_dir(), meta.uid(), meta.mode(), own_uid())
}

fn judge_directory(is_dir: bool, owner: u32, mode: u32, me: u32) -> Result<(), String> {
    let fix = "a display's programs could be led to another account's X server. Remove it as root and create it again: mkdir -m 1777 /tmp/.X11-unix";
    if !is_dir || (owner != 0 && owner != me) {
        return Err(format!("{SOCKETS} belongs to the account with the id {owner} instead of root: {fix}"));
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(format!("{SOCKETS} is open to every account and has no sticky bit: {fix}"));
    }
    Ok(())
}

/// Whether the number leads to the process `server`: the directory is safe, and the socket file, when there is one (the
/// server may be unable to make it), is that process's.
pub(crate) fn leads_to(number: u32, server: u32) -> Result<(), String> {
    directory_is_safe()?;
    let path = socket_file(number);
    match connect_unix(&path, false).and_then(|s| peer_of(&s)) {
        Ok(pid) if pid == server => Ok(()),
        Ok(_) => Err(format!("{path} belongs to another X server")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// Keeps the number of a display that has ended (see the module's documentation).
pub(crate) fn keep(number: u32) {
    let path = socket_file(number);
    let mut kept = kept();
    if kept.iter().any(|k| k.number == number) {
        return;
    }
    if socket_file_is_free(number) {
        let _ = std::fs::remove_file(&path);
    }
    let mut names: Vec<OwnedFd> = [true, false].into_iter().filter_map(|abstract_name| bind_unix(&path, abstract_name).ok()).collect();
    if let Some(port) = u16::try_from(number).ok().and_then(|n| n.checked_add(6000)) {
        names.extend(bind_tcp(port));
    }
    kept.push_back(Kept { number, _names: names });
    while kept.len() > KEPT_MAX {
        let Some(old) = kept.pop_front() else { break };
        if socket_file_is_free(old.number) {
            let _ = std::fs::remove_file(socket_file(old.number));
        }
    }
}

fn socket(family: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: the descriptor is owned from the moment it is returned.
    unsafe {
        let fd = libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// A socket with the name, on which nobody listens.
fn bind_unix(path: &str, abstract_name: bool) -> io::Result<OwnedFd> {
    let fd = socket(libc::AF_UNIX)?;
    let (addr, len) = unix_address(path, abstract_name);
    // SAFETY: `addr` is a whole `sockaddr_un`, passed with the length of its name.
    if unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// The port on this computer's own addresses, without `SO_REUSEADDR`: with it, another socket could be bound beside this one.
fn bind_tcp(port: u16) -> Vec<OwnedFd> {
    let v4 = socket(libc::AF_INET).and_then(|fd| {
        // SAFETY: plain data, filled below and passed with its size.
        let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
        // SAFETY: as above.
        let r = unsafe { libc::bind(fd.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of_val(&a) as libc::socklen_t) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
    });
    let v6 = socket(libc::AF_INET6).and_then(|fd| {
        // SAFETY: plain data, filled below and passed with its size.
        let mut a: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        a.sin6_port = port.to_be();
        a.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();
        // SAFETY: as above.
        let r = unsafe { libc::bind(fd.as_raw_fd(), (&a as *const libc::sockaddr_in6).cast(), std::mem::size_of_val(&a) as libc::socklen_t) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
    });
    v4.into_iter().chain(v6).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_of_the_sockets_is_roots_or_the_accounts_own() {
        assert!(judge_directory(true, 0, 0o41777, 1000).is_ok());
        assert!(judge_directory(true, 1000, 0o41777, 1000).is_ok(), "made by a server of this account");
        assert!(judge_directory(true, 0, 0o40755, 1000).is_ok());
        assert!(judge_directory(true, 1001, 0o41777, 1000).unwrap_err().contains("1001"));
        assert!(judge_directory(true, 0, 0o40777, 1000).unwrap_err().contains("sticky"));
        assert!(judge_directory(false, 0, 0o120777, 1000).is_err(), "a link");
    }

    /// A number whose names somebody has is not chosen, whichever of the names it is.
    #[test]
    fn a_number_in_use_is_not_chosen() {
        if directory_is_safe().is_err() || !std::path::Path::new(SOCKETS).is_dir() {
            println!("SKIP: no directory for X sockets");
            return;
        }
        let (n, guard) = choose().unwrap();
        assert!(n >= FIRST);
        // A kept number's file of an earlier run.
        let _ = std::fs::remove_file(socket_file(n));
        let file = std::os::unix::net::UnixListener::bind(socket_file(n)).unwrap();
        assert!(!is_free(n), "a server with the socket file only");
        drop(file);
        assert!(is_free(n), "a file left by a server that is gone");
        std::fs::remove_file(socket_file(n)).unwrap();
        let name = bind_unix(&socket_file(n), true).unwrap();
        assert!(!is_free(n), "a server with the abstract name only");
        drop(name);
        drop(guard);
    }
}
