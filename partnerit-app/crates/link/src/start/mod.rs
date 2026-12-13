//! One core per account, started on demand: the core's lock and the accepting side's attach-or-start.
//!
//! **The lock.** A running core holds a lock on `core.lock` for its whole life ([`CoreLock`]). For the account's core
//! the file is at one fixed place: `~/.local/state/partnerit-core/core.lock` on Linux and macOS, the home read from the
//! account database, not from `HOME`; `%LOCALAPPDATA%\PartnerIT\core\core.lock` on Windows, the folder asked of the
//! system, not read from the variable. The file names the core: `pid <n>` from the moment it holds the lock, then
//! `socket <path>` once it listens (on Windows the name of its named pipe). A reader tests the lock without taking it
//! ([`probe`]); the system releases it when the core ends in any way, a crash or a kill included, and the core's
//! children never hold it. How each system locks is in `unix.rs` and `windows.rs`.
//!
//! **Attach or start.** An accepting side (the window on this computer, `partnerit-core stdio`, the front listener,
//! the tests) calls [`attach_or_start`]: it reads the socket's name from the lock file, or starts
//! `partnerit-core serve` detached and waits until the new core names its socket. It never computes the socket's path
//! itself, so a different `XDG_RUNTIME_DIR` or any other variable cannot lead it to a second core. Two starts at the
//! same moment may both start a `serve`; one takes the lock, the other ends at once, and both starters attach to the
//! one that holds it.
//!
//! **Detaching.** The started core takes nothing from its starter's environment: it gets one made from the account
//! alone ([`core_environment`]), so no `DISPLAY`, no `XAUTHORITY` and no `PARTNERIT_CORE_*` setting. Linux and macOS
//! (spike 9.0a): the three standard streams on `/dev/null`, a new session, and, when the account's user manager is
//! reachable (its bus socket exists in `/run/user/<uid>`), a scope of its own (`systemd-run --user --scope`), which
//! outlives the login that started it when lingering is on. Windows: the standard streams on `NUL`, a console of its
//! own without a window, a new process group, and out of the starter's job object when that job allows it.
//!
//! **Places.** [`Places::Account`] is the account's core at the fixed places; [`Places::Dirs`] is a core of the tests
//! or a development build with explicit state and data directories, its lock in the state directory, so it never meets
//! the account's core.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

/// The lock file's name, in the lock directory.
pub const LOCK_FILE: &str = "core.lock";

/// The directory of the account's core's runtime files under its lock directory, where the core has no better place
/// (no `/run/user/<uid>` on Linux; always on Windows).
pub const RUNTIME_DIR: &str = "runtime";

/// How long [`attach_or_start`] waits by default for a core to name its socket (a first start makes the core's data).
pub const START_TIME_LIMIT: Duration = Duration::from_secs(30);

/// How often a starter looks at the lock while it waits.
const POLL: Duration = Duration::from_millis(25);

/// Which core: the account's, or one with explicit directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Places {
    /// The account's core: its lock at [`Account::lock_dir`], its other directories chosen by the core.
    Account,
    /// A core of the tests or of a development build: the lock and the socket in `state_dir`, the data in `data_dir`.
    Dirs { state_dir: PathBuf, data_dir: PathBuf },
}

impl Places {
    /// The directory of the lock file.
    pub fn lock_dir(&self) -> io::Result<PathBuf> {
        match self {
            Places::Account => Ok(Account::current()?.lock_dir()),
            Places::Dirs { state_dir, .. } => Ok(state_dir.clone()),
        }
    }

    /// The arguments of `partnerit-core serve` for these places.
    pub fn serve_args(&self) -> Vec<OsString> {
        match self {
            Places::Account => Vec::new(),
            Places::Dirs { state_dir, data_dir } => vec!["--state-dir".into(), state_dir.into(), "--data-dir".into(), data_dir.into()],
        }
    }
}

/// What the lock in a lock directory says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// No core runs.
    None,
    /// A core holds the lock and has not named its socket yet.
    Starting { pid: Option<u32> },
    /// A core holds the lock and listens on `socket`.
    Ready { pid: u32, socket: PathBuf },
}

impl Holder {
    pub fn pid(&self) -> Option<u32> {
        match self {
            Holder::None => None,
            Holder::Starting { pid } => *pid,
            Holder::Ready { pid, .. } => Some(*pid),
        }
    }
}

/// `(pid, socket)` from the lock file's content.
fn parse(content: &[u8]) -> (Option<u32>, Option<PathBuf>) {
    let (mut pid, mut socket) = (None, None);
    for line in content.split(|b| *b == b'\n') {
        if let Some(v) = line.strip_prefix(b"pid ") {
            pid = std::str::from_utf8(v).ok().and_then(|v| v.parse().ok());
        } else if let Some(v) = line.strip_prefix(b"socket ") {
            socket = Some(path_from_bytes(v));
        }
    }
    (pid, socket)
}

/// The lock file's content that names `socket`, for [`CoreLock::publish`].
fn content_naming(socket: &Path) -> io::Result<Vec<u8>> {
    let bytes = path_bytes(socket);
    if bytes.contains(&b'\n') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the socket's path contains a line break"));
    }
    let mut content = format!("pid {}\nsocket ", std::process::id()).into_bytes();
    content.extend_from_slice(&bytes);
    content.push(b'\n');
    Ok(content)
}

/// What the lock file says, given whether a process holds the lock and, when the system tells, which one.
fn holder_of(locked: bool, locker: Option<u32>, content: &[u8]) -> Holder {
    if !locked {
        return Holder::None;
    }
    let (pid, socket) = parse(content);
    // The content is the holder's when the numbers agree; a holder whose number the system does not tell is taken at
    // its word.
    let current = match (locker, pid) {
        (Some(l), Some(p)) => l == p,
        (None, Some(_)) => true,
        (_, None) => false,
    };
    match (current, pid, socket) {
        (true, Some(pid), Some(socket)) => Holder::Ready { pid, socket },
        _ => Holder::Starting { pid: locker.or(pid) },
    }
}

/// The core an accepting side links to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    /// The socket the core named in its lock (on Windows the name of its named pipe).
    pub socket: PathBuf,
    pub pid: u32,
    /// Whether this call started it.
    pub started: bool,
    /// The directory of the core's pairing code file (`partnerit_link::link_local`): its state directory.
    pub pairing_dir: PathBuf,
}

/// Attaches to the core of `places`, or starts `program serve` detached and waits (at most `time_limit`) until a core
/// names its socket (see the module). `program` is the `partnerit-core` to start: the window's own copy, or the
/// running program itself for `partnerit-core stdio` and `start`. `serve_args` (the server mode: `--server <url>`,
/// `--refresh-token key-store|window`) are given to the `serve` this call starts; a core that already runs keeps the
/// mode it was started with.
pub async fn attach_or_start(program: &Path, places: &Places, serve_args: &[OsString], time_limit: Duration) -> io::Result<Attached> {
    let lock_dir = places.lock_dir()?;
    let mut starter = Starter::new()?;
    let deadline = Instant::now() + time_limit;
    // The core this call started.
    let mut child: Option<Child> = None;
    loop {
        match probe(&lock_dir)? {
            Holder::Ready { pid, socket } => {
                let started = matches!(&child, Some(c) if c.id() == pid);
                if let Some(c) = child.take() {
                    reap(c);
                }
                let pairing_dir = pairing_dir(places, &socket)?;
                return Ok(Attached { socket, pid, started, pairing_dir });
            }
            Holder::Starting { .. } => {}
            Holder::None => {
                let exited = match &mut child {
                    Some(c) => c.try_wait()?,
                    None => None,
                };
                match (&child, exited) {
                    (None, _) => child = Some(starter.start(program, places, serve_args)?),
                    (Some(_), Some(status)) => match starter.again(program, places, serve_args)? {
                        Some(c) => child = Some(c),
                        None => return Err(io::Error::other(format!("{} serve ended ({status}) without starting a core", program.display()))),
                    },
                    (Some(_), None) => {}
                }
            }
        }
        if Instant::now() >= deadline {
            if let Some(c) = child.take() {
                reap(c);
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no core named its socket in {} within {time_limit:?}", lock_dir.join(LOCK_FILE).display())));
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Waits for a started process on a thread of its own, so it never stays a zombie of a long-lived starter (the
/// window). A short-lived starter ends first and the process passes to the system.
fn reap(mut child: Child) {
    let _ = std::thread::Builder::new().name("partnerit-core-reaper".into()).spawn(move || {
        let _ = child.wait();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_file_names_the_pid_and_the_socket() {
        assert_eq!(parse(b"pid 42\nsocket /run/user/1/partnerit-core/core.sock\n"), (Some(42), Some(PathBuf::from("/run/user/1/partnerit-core/core.sock"))));
        assert_eq!(parse(b"pid 42\n"), (Some(42), None));
        assert_eq!(parse(b""), (None, None));
        let named = content_naming(Path::new("/s/core.sock")).unwrap();
        assert_eq!(parse(&named), (Some(std::process::id()), Some(PathBuf::from("/s/core.sock"))));
        assert!(content_naming(Path::new("/s/a\nb")).is_err());
    }

    #[test]
    fn the_holder_is_the_process_that_holds_the_lock() {
        let ready = b"pid 42\nsocket /s/core.sock\n";
        assert_eq!(holder_of(false, None, ready), Holder::None, "content without a lock is a core that ended");
        assert_eq!(holder_of(true, Some(42), ready), Holder::Ready { pid: 42, socket: "/s/core.sock".into() });
        assert_eq!(holder_of(true, None, ready), Holder::Ready { pid: 42, socket: "/s/core.sock".into() });
        assert_eq!(holder_of(true, Some(43), ready), Holder::Starting { pid: Some(43) }, "the content of a core before");
        assert_eq!(holder_of(true, Some(42), b"pid 42\n"), Holder::Starting { pid: Some(42) });
    }

    #[test]
    fn a_missing_or_unlocked_lock_file_means_no_core() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(probe(dir.path()).unwrap(), Holder::None);
        std::fs::write(dir.path().join(LOCK_FILE), "pid 1\nsocket /nowhere\n").unwrap();
        assert_eq!(probe(dir.path()).unwrap(), Holder::None, "content without a lock is a core that ended");
    }

    // Windows only: a process does not see its own `fcntl` lock, so on Unix the holder must be another process (the
    // core's tests do that).
    #[cfg(windows)]
    #[test]
    fn a_held_lock_names_its_core() {
        let dir = tempfile::tempdir().unwrap();
        let lock = match CoreLock::take(dir.path()).unwrap() {
            Ok(l) => l,
            Err(pid) => panic!("held by {pid:?}"),
        };
        assert_eq!(probe(dir.path()).unwrap(), Holder::Starting { pid: Some(std::process::id()) });
        let socket = dir.path().join("core.sock");
        lock.publish(&socket).unwrap();
        assert_eq!(probe(dir.path()).unwrap(), Holder::Ready { pid: std::process::id(), socket });
        drop(lock);
        assert_eq!(probe(dir.path()).unwrap(), Holder::None);
    }

    #[test]
    fn places_of_the_tests_keep_the_lock_in_the_state_directory() {
        let p = Places::Dirs { state_dir: "/s".into(), data_dir: "/d".into() };
        assert_eq!(p.lock_dir().unwrap(), PathBuf::from("/s"));
        assert_eq!(p.serve_args(), ["--state-dir", "/s", "--data-dir", "/d"].map(OsString::from).to_vec());
        assert_eq!(pairing_dir(&p, Path::new("/s/core.sock")).unwrap(), PathBuf::from("/s"));
        assert!(Places::Account.serve_args().is_empty());
    }
}
