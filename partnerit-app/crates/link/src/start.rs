//! One core per account, started on demand: the core's lock and the accepting side's attach-or-start.
//!
//! **The lock.** A running core holds a write lock on `core.lock` for its whole life ([`CoreLock`]). For the account's
//! core the file is at one fixed place under the account's home, `~/.local/state/partnerit-core/core.lock`, the home
//! read from the account database, not from `HOME`. The file names the core: `pid <n>` from the moment it holds the
//! lock, then `socket <path>` once it listens. The lock is an `fcntl` record lock, so a reader tests it without taking
//! it ([`probe`]); the kernel releases it when the core ends in any way, a crash or a SIGKILL included, and the core's
//! children never hold it. A process must never open the lock file while it holds the lock (closing any descriptor of
//! the file would release a record lock), so only the core itself takes it, and nothing in the core reads it.
//!
//! **Attach or start.** An accepting side (the window on this computer, `partnerit-core stdio`, the front listener,
//! the tests) calls [`attach_or_start`]: it reads the socket's name from the lock file, or starts
//! `partnerit-core serve` detached and waits until the new core names its socket. It never computes the socket's path
//! itself, so a different `XDG_RUNTIME_DIR` or any other variable cannot lead it to a second core. Two starts at the
//! same moment may both start a `serve`; one takes the lock, the other ends at once, and both starters attach to the
//! one that holds it.
//!
//! **Detaching** (spike 9.0a): the three standard streams on `/dev/null`, a new session, and, when the account's user
//! manager is reachable (its bus socket exists in `/run/user/<uid>`), a scope of its own (`systemd-run --user
//! --scope`), which outlives the login that started it when lingering is on. The started core gets an environment made
//! from the account alone ([`core_environment`]): nothing of the starter's, so no `DISPLAY`, no `XAUTHORITY` and no
//! `PARTNERIT_CORE_*` setting.
//!
//! **Places.** [`Places::Account`] is the account's core at the fixed places; [`Places::Dirs`] is a core of the tests
//! or a development build with explicit state and data directories, its lock in the state directory, so it never meets
//! the account's core.

use std::ffi::{CStr, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The lock file's name, in the lock directory.
pub const LOCK_FILE: &str = "core.lock";

/// How long [`attach_or_start`] waits by default for a core to name its socket (a first start makes the core's data).
pub const START_TIME_LIMIT: Duration = Duration::from_secs(30);

/// How often a starter looks at the lock while it waits.
const POLL: Duration = Duration::from_millis(25);

/// The search path of a started core: the account's own `~/.local/bin` when it exists, then these.
const SYSTEM_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Where `systemd-run` may be. Fixed places, not the starter's `PATH`.
const SYSTEMD_RUN: &[&str] = &["/usr/bin/systemd-run", "/bin/systemd-run", "/usr/sbin/systemd-run", "/usr/local/bin/systemd-run"];

pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The account this process runs as, from the account database.
#[derive(Debug, Clone)]
pub struct Account {
    pub uid: u32,
    pub name: OsString,
    pub home: PathBuf,
    pub shell: Option<PathBuf>,
}

impl Account {
    pub fn current() -> io::Result<Account> {
        let uid = euid();
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        // SAFETY: plain data, filled by getpwuid_r.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the stated size; the strings it sets point into `buf`.
        let r = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found) };
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
        if found.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("the account database has no entry for uid {uid}")));
        }
        // SAFETY: getpwuid_r succeeded, so the fields are NUL-terminated strings in `buf` (or null).
        let text = |p: *const libc::c_char| if p.is_null() { OsString::new() } else { OsStr::from_bytes(unsafe { CStr::from_ptr(p) }.to_bytes()).to_os_string() };
        let home = PathBuf::from(text(pwd.pw_dir));
        if !home.is_absolute() {
            return Err(io::Error::other(format!("the account's home {} is not an absolute path", home.display())));
        }
        let shell = text(pwd.pw_shell);
        Ok(Account { uid, name: text(pwd.pw_name), home, shell: (!shell.is_empty()).then(|| PathBuf::from(shell)) })
    }

    /// Where the account's core keeps its lock: `~/.local/state/partnerit-core`.
    pub fn lock_dir(&self) -> PathBuf {
        self.home.join(".local/state/partnerit-core")
    }

    /// `/run/user/<uid>`, when it exists as this account's private directory. Tested directly: `XDG_RUNTIME_DIR` is
    /// not read, since its presence depends on how the starter logged in.
    pub fn runtime_dir(&self) -> Option<PathBuf> {
        let dir = PathBuf::from(format!("/run/user/{}", self.uid));
        let m = std::fs::symlink_metadata(&dir).ok()?;
        (m.file_type().is_dir() && m.uid() == self.uid && m.mode() & 0o077 == 0).then_some(dir)
    }

    /// The bus socket of the account's user manager, when it exists.
    pub fn user_bus(&self) -> Option<PathBuf> {
        let bus = self.runtime_dir()?.join("bus");
        let m = std::fs::symlink_metadata(&bus).ok()?;
        (m.file_type().is_socket() && m.uid() == self.uid).then_some(bus)
    }
}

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

/// Makes `dir` (and its missing parents) and checks that it is a real directory of this account, closed to others;
/// a directory open to others is closed (0700).
pub fn private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = std::fs::symlink_metadata(dir)?;
    if !m.file_type().is_dir() || m.uid() != euid() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is not a directory of this account", dir.display())));
    }
    if m.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn whole_file_lock(kind: libc::c_int) -> libc::flock {
    // SAFETY: plain data; every field that matters is set below.
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = kind as _;
    fl.l_whence = libc::SEEK_SET as _;
    fl.l_start = 0;
    fl.l_len = 0;
    fl
}

/// The process that holds a write lock on `file`, if any: `Some(None)` when it is held by a process whose number
/// this process cannot see (another pid namespace).
fn holder(file: &File) -> io::Result<Option<Option<u32>>> {
    let mut fl = whole_file_lock(libc::F_WRLCK);
    // SAFETY: `fl` is a valid flock for F_GETLK, which only writes into it.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut fl) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if fl.l_type as libc::c_int == libc::F_UNLCK {
        return Ok(None);
    }
    Ok(Some((fl.l_pid > 0).then_some(fl.l_pid as u32)))
}

/// The lock a running core holds for its whole life (see the module).
#[derive(Debug)]
pub struct CoreLock {
    file: File,
    path: PathBuf,
}

impl CoreLock {
    /// Takes the lock in `dir` (made private when missing) and writes this process's number into it. `Ok(Err(pid))`
    /// when another process holds it (`None`: a process this one cannot see).
    pub fn take(dir: &Path) -> io::Result<Result<CoreLock, Option<u32>>> {
        private_dir(dir)?;
        let path = dir.join(LOCK_FILE);
        let file = OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path)?;
        if file.metadata()?.uid() != euid() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} does not belong to this account", path.display())));
        }
        let fl = whole_file_lock(libc::F_WRLCK);
        // SAFETY: `fl` is a valid flock for F_SETLK.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &fl) } < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EACCES) => Ok(Err(holder(&file)?.flatten())),
                _ => Err(e),
            };
        }
        let lock = CoreLock { file, path };
        lock.write(&format!("pid {}\n", std::process::id()).into_bytes())?;
        Ok(Ok(lock))
    }

    fn write(&self, content: &[u8]) -> io::Result<()> {
        self.file.set_len(0)?;
        self.file.write_all_at(content, 0)
    }

    /// Names the socket the core listens on, for every starter: call it once the socket accepts connections.
    pub fn publish(&self, socket: &Path) -> io::Result<()> {
        let bytes = socket.as_os_str().as_bytes();
        if bytes.contains(&b'\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the socket's path contains a line break"));
        }
        let mut content = format!("pid {}\nsocket ", std::process::id()).into_bytes();
        content.extend_from_slice(bytes);
        content.push(b'\n');
        self.write(&content)
    }

    pub fn path(&self) -> &Path {
        &self.path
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
            socket = Some(PathBuf::from(OsStr::from_bytes(v)));
        }
    }
    (pid, socket)
}

/// Reads the lock in `dir` without taking it. Never call it in a process that holds that lock (see the module).
pub fn probe(dir: &Path) -> io::Result<Holder> {
    let path = dir.join(LOCK_FILE);
    let mut file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Holder::None),
        Err(e) => return Err(e),
    };
    if file.metadata()?.uid() != euid() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} does not belong to this account", path.display())));
    }
    let Some(locker) = holder(&file)? else { return Ok(Holder::None) };
    let mut content = Vec::new();
    file.read_to_end(&mut content)?;
    let (pid, socket) = parse(&content);
    // The content is the holder's when the numbers agree; a holder this process cannot see is taken at its word.
    let current = match (locker, pid) {
        (Some(l), Some(p)) => l == p,
        (None, Some(_)) => true,
        (_, None) => false,
    };
    Ok(match (current, pid, socket) {
        (true, Some(pid), Some(socket)) => Holder::Ready { pid, socket },
        _ => Holder::Starting { pid: locker.or(pid) },
    })
}

/// The system's locale (`LANG` in `/etc/locale.conf`), else `C.UTF-8`.
fn system_lang() -> OsString {
    std::fs::read_to_string("/etc/locale.conf")
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("LANG=").map(|v| v.trim().trim_matches('"').to_string())))
        .filter(|v| !v.is_empty() && !v.contains(['\n', '\0']))
        .map(OsString::from)
        .unwrap_or_else(|| "C.UTF-8".into())
}

/// The whole environment of a started core, made from the account alone: `HOME`, `USER`, `LOGNAME`, `SHELL` from the
/// account database, a fixed search path (with the account's `~/.local/bin` first when it exists), the system's
/// locale, and the account's runtime directory and user bus when they exist. Nothing comes from the starter.
pub fn core_environment(account: &Account) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = vec![
        ("HOME".into(), account.home.clone().into()),
        ("USER".into(), account.name.clone()),
        ("LOGNAME".into(), account.name.clone()),
    ];
    if let Some(shell) = &account.shell {
        env.push(("SHELL".into(), shell.clone().into()));
    }
    let local_bin = account.home.join(".local/bin");
    let mut path = OsString::new();
    if local_bin.is_dir() {
        path.push(&local_bin);
        path.push(":");
    }
    path.push(SYSTEM_PATH);
    env.push(("PATH".into(), path));
    env.push(("LANG".into(), system_lang()));
    if let Some(run) = account.runtime_dir() {
        env.push(("XDG_RUNTIME_DIR".into(), run.into()));
        if let Some(bus) = account.user_bus() {
            let mut addr = OsString::from("unix:path=");
            addr.push(bus);
            env.push(("DBUS_SESSION_BUS_ADDRESS".into(), addr));
        }
    }
    env
}

/// How a core was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Detach {
    /// In a scope of its own under the account's user manager.
    Scope,
    /// In a new session only.
    Session,
}

fn systemd_run() -> Option<&'static Path> {
    SYSTEMD_RUN.iter().map(Path::new).find(|p| p.is_file())
}

/// A unit name of its own for each start: `partnerit-core-<16 hex>` (the scope is `<name>.scope`).
fn scope_name() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    format!("partnerit-core-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// Starts `program serve` detached (see the module); the child is the core itself (`systemd-run --scope` execs it).
fn spawn(program: &Path, places: &Places, serve_args: &[OsString], account: &Account, how: Detach) -> io::Result<Child> {
    let mut cmd = match (how, systemd_run()) {
        (Detach::Scope, Some(run)) => {
            let mut c = Command::new(run);
            c.args(["--user", "--scope", "--quiet", "--collect", "--unit"]).arg(scope_name()).arg("--").arg(program);
            c
        }
        _ => Command::new(program),
    };
    cmd.arg("serve")
        .args(places.serve_args())
        .args(serve_args)
        .env_clear()
        .envs(core_environment(account))
        .current_dir(if account.home.is_dir() { account.home.as_path() } else { Path::new("/") })
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: only an async-signal-safe call between fork and exec.
    unsafe {
        cmd.pre_exec(|| if libc::setsid() < 0 { Err(io::Error::last_os_error()) } else { Ok(()) });
    }
    cmd.spawn()
}

/// The core an accepting side links to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    /// The socket the core named in its lock.
    pub socket: PathBuf,
    pub pid: u32,
    /// Whether this call started it.
    pub started: bool,
}

/// Attaches to the core of `places`, or starts `program serve` detached and waits (at most `time_limit`) until a core
/// names its socket (see the module). `program` is the `partnerit-core` to start: the window's own copy, or the
/// running program itself for `partnerit-core stdio` and `start`. `serve_args` (the server mode: `--server <url>`,
/// `--refresh-token key-store|window`) are given to the `serve` this call starts; a core that already runs keeps the
/// mode it was started with.
pub async fn attach_or_start(program: &Path, places: &Places, serve_args: &[OsString], time_limit: Duration) -> io::Result<Attached> {
    let lock_dir = places.lock_dir()?;
    let account = Account::current()?;
    let deadline = Instant::now() + time_limit;
    // The core this call started, and how; a scope is tried first when the user manager is reachable.
    let mut child: Option<(Child, Detach)> = None;
    let mut tried_session = false;
    loop {
        match probe(&lock_dir)? {
            Holder::Ready { pid, socket } => {
                let started = matches!(&child, Some((c, _)) if c.id() == pid);
                if let Some((c, _)) = child.take() {
                    reap(c);
                }
                return Ok(Attached { socket, pid, started });
            }
            Holder::Starting { .. } => {}
            Holder::None => {
                let exited = match &mut child {
                    Some((c, _)) => c.try_wait()?,
                    None => None,
                };
                match (&child, exited) {
                    (None, _) => {
                        let how = if account.user_bus().is_some() && systemd_run().is_some() { Detach::Scope } else { Detach::Session };
                        tried_session |= how == Detach::Session;
                        child = Some((spawn(program, places, serve_args, &account, how)?, how));
                    }
                    // `systemd-run` could not make the scope (the user manager refused, or is going away): a new
                    // session alone.
                    (Some((_, Detach::Scope)), Some(_)) if !tried_session => {
                        tried_session = true;
                        child = Some((spawn(program, places, serve_args, &account, Detach::Session)?, Detach::Session));
                    }
                    (Some(_), Some(status)) => {
                        return Err(io::Error::other(format!("{} serve ended ({status}) without starting a core", program.display())));
                    }
                    (Some(_), None) => {}
                }
            }
        }
        if Instant::now() >= deadline {
            if let Some((c, _)) = child.take() {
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
    fn the_started_core_takes_nothing_from_the_starter() {
        let account = Account::current().unwrap();
        let env = core_environment(&account);
        let names: Vec<String> = env.iter().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
        for k in &names {
            assert!(["HOME", "USER", "LOGNAME", "SHELL", "PATH", "LANG", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"].contains(&k.as_str()), "{k}");
        }
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("HOME"), Some(account.home.clone().into()));
        assert!(get("PATH").unwrap().to_string_lossy().ends_with(SYSTEM_PATH));
    }

    #[test]
    fn the_lock_file_names_the_pid_and_the_socket() {
        assert_eq!(parse(b"pid 42\nsocket /run/user/1/partnerit-core/core.sock\n"), (Some(42), Some(PathBuf::from("/run/user/1/partnerit-core/core.sock"))));
        assert_eq!(parse(b"pid 42\n"), (Some(42), None));
        assert_eq!(parse(b""), (None, None));
    }

    #[test]
    fn a_missing_or_unlocked_lock_file_means_no_core() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(probe(dir.path()).unwrap(), Holder::None);
        std::fs::write(dir.path().join(LOCK_FILE), "pid 1\nsocket /nowhere\n").unwrap();
        assert_eq!(probe(dir.path()).unwrap(), Holder::None, "content without a lock is a core that ended");
    }

    #[test]
    fn places_of_the_tests_keep_the_lock_in_the_state_directory() {
        let p = Places::Dirs { state_dir: "/s".into(), data_dir: "/d".into() };
        assert_eq!(p.lock_dir().unwrap(), PathBuf::from("/s"));
        assert_eq!(p.serve_args(), ["--state-dir", "/s", "--data-dir", "/d"].map(OsString::from).to_vec());
        assert!(Places::Account.serve_args().is_empty());
        assert!(Places::Account.lock_dir().unwrap().ends_with(".local/state/partnerit-core"));
    }
}
