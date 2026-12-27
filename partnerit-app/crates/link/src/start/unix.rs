//! The lock and the detached start on Linux and macOS.
//!
//! The lock is an `fcntl` record lock on the whole file, so a reader tests it without taking it (`F_GETLK`). A process
//! must never open the lock file while it holds the lock (closing any descriptor of the file would release a record
//! lock), so only the core itself takes it, and nothing in the core reads it.

use super::{content_naming, holder_of, Holder, Places, LOCK_FILE};
use std::ffi::{CStr, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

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
        // A test build's account lives in the test's directory (job-52v5).
        #[cfg(feature = "test-fence")]
        let home = crate::fence::root().join("home");
        Ok(Account { uid, name: text(pwd.pw_name), home, shell: (!shell.is_empty()).then(|| PathBuf::from(shell)) })
    }

    /// Where the account's core keeps its lock: `~/.local/state/partnerit-core`.
    pub fn lock_dir(&self) -> PathBuf {
        self.home.join(".local/state/partnerit-core")
    }

    /// `/run/user/<uid>`, when it exists as this account's private directory. Tested directly: `XDG_RUNTIME_DIR` is
    /// not read, since its presence depends on how the starter logged in.
    pub fn runtime_dir(&self) -> Option<PathBuf> {
        #[cfg(feature = "test-fence")]
        return self.private(crate::fence::root().join("run"));
        #[cfg(not(feature = "test-fence"))]
        self.system_runtime_dir()
    }

    /// The system's `/run/user/<uid>`. A test build uses it only for the user manager's bus, to start a core in a scope.
    fn system_runtime_dir(&self) -> Option<PathBuf> {
        self.private(PathBuf::from(format!("/run/user/{}", self.uid)))
    }

    /// `dir`, when it is a directory of this account, closed to others.
    fn private(&self, dir: PathBuf) -> Option<PathBuf> {
        let m = std::fs::symlink_metadata(&dir).ok()?;
        (m.file_type().is_dir() && m.uid() == self.uid && m.mode() & 0o077 == 0).then_some(dir)
    }

    /// The bus socket of the account's user manager, when it exists.
    pub fn user_bus(&self) -> Option<PathBuf> {
        let bus = self.system_runtime_dir()?.join("bus");
        let m = std::fs::symlink_metadata(&bus).ok()?;
        (m.file_type().is_socket() && m.uid() == self.uid).then_some(bus)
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
        self.write(&content_naming(socket)?)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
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
    Ok(holder_of(true, locker, &content))
}

pub(super) fn path_from_bytes(v: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(v))
}

pub(super) fn path_bytes(p: &Path) -> Vec<u8> {
    p.as_os_str().as_bytes().to_vec()
}

/// The directory of the pairing code file of the core listening on `socket`: the socket's own (the core's state
/// directory, which only the core chooses for the account's core).
pub(super) fn pairing_dir(_places: &Places, socket: &Path) -> io::Result<PathBuf> {
    socket.parent().map(Path::to_path_buf).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("the core's socket {} has no directory", socket.display())))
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
/// account database, a fixed bootstrap search path (with the account's `~/.local/bin` first when it exists; the core
/// replaces it at its start with the path of the `path` setting or of the account's login shell, see
/// [`crate::login_path`]), the system's locale, and the account's runtime directory and user bus when they exist.
/// Nothing comes from the starter.
pub fn core_environment(account: &Account) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = vec![
        ("HOME".into(), account.home.clone().into()),
        ("USER".into(), account.name.clone()),
        ("LOGNAME".into(), account.name.clone()),
    ];
    if let Some(shell) = &account.shell {
        env.push(("SHELL".into(), shell.clone().into()));
    }
    env.push(("PATH".into(), crate::login_path::fallback_path(account)));
    env.push(("LANG".into(), system_lang()));
    if let Some(run) = account.runtime_dir() {
        env.push(("XDG_RUNTIME_DIR".into(), run.into()));
    }
    // Lies in the runtime directory, so there is none without it.
    if let Some(bus) = account.user_bus() {
        let mut addr = OsString::from("unix:path=");
        addr.push(bus);
        env.push(("DBUS_SESSION_BUS_ADDRESS".into(), addr));
    }
    #[cfg(feature = "test-fence")]
    env.push((crate::fence::ROOT.into(), crate::fence::root().into()));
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

/// The starts of one [`super::attach_or_start`]: a scope first when the user manager is reachable, then a new session
/// alone when `systemd-run` could not make the scope (the user manager refused, or is going away).
pub(super) struct Starter {
    account: Account,
    last: Option<Detach>,
    tried_session: bool,
}

impl Starter {
    pub(super) fn new() -> io::Result<Starter> {
        Ok(Starter { account: Account::current()?, last: None, tried_session: false })
    }

    pub(super) fn start(&mut self, program: &Path, places: &Places, serve_args: &[OsString]) -> io::Result<Child> {
        let how = if self.account.user_bus().is_some() && systemd_run().is_some() { Detach::Scope } else { Detach::Session };
        self.tried_session |= how == Detach::Session;
        self.last = Some(how);
        spawn(program, places, serve_args, &self.account, how)
    }

    /// The started process ended without a core: the next way to start it, when there is one.
    pub(super) fn again(&mut self, program: &Path, places: &Places, serve_args: &[OsString]) -> io::Result<Option<Child>> {
        if self.last != Some(Detach::Scope) || self.tried_session {
            return Ok(None);
        }
        self.tried_session = true;
        self.last = Some(Detach::Session);
        spawn(program, places, serve_args, &self.account, Detach::Session).map(Some)
    }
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
            assert!(["HOME", "USER", "LOGNAME", "SHELL", "PATH", "LANG", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "PARTNERIT_TEST_ROOT"].contains(&k.as_str()), "{k}");
        }
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("HOME"), Some(account.home.clone().into()));
        assert!(get("PATH").unwrap().to_string_lossy().ends_with("/usr/local/bin:/usr/bin:/bin"));
    }

    #[test]
    fn the_accounts_lock_is_under_its_home() {
        assert!(Places::Account.lock_dir().unwrap().ends_with(".local/state/partnerit-core"));
        // The tests' account is not the person's (job-52v5): its lock, and so its core, are in the test's directory.
        assert!(Places::Account.lock_dir().unwrap().starts_with(crate::fence::root()));
        assert_eq!(probe(&Places::Account.lock_dir().unwrap()).unwrap(), Holder::None);
    }
}
