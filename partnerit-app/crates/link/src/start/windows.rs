//! The lock and the detached start on Windows.
//!
//! **The lock** is a byte-range lock (`LockFileEx`) on one byte far past the file's content, so the content stays
//! readable while the core holds it. A reader tests it by taking a shared lock of that byte without waiting and
//! releasing it at once ([`probe`]); since a reader holds it for that moment only, the core tries its exclusive lock a
//! few times before it concludes that another core holds it. Windows releases the lock when the handle that took it
//! closes, which a process's end does in any way, a crash and a kill included; the core's children do not inherit the
//! handle. Unlike an `fcntl` lock, it is the handle's and not the process's, so the core may read its own lock file.
//!
//! **The places** are asked of the system (`SHGetKnownFolderPath`), never read from `LOCALAPPDATA` or `USERPROFILE`:
//! the lock directory is `%LOCALAPPDATA%\PartnerIT\core`, the runtime files are in its `runtime` directory. Both are
//! private by the access list they inherit from the account's local application data, which only the account, the
//! administrators and the system can open; nothing is changed on them (the counterpart of the Unix 0700).
//!
//! **The started core** gets the account's own environment as a new logon would (`CreateEnvironmentBlock` without the
//! starter's variables), minus every `PARTNERIT_*` variable, its standard streams on `NUL`, a console of its own that has
//! no window (its console programs then open none either), a new process group (a Ctrl+C of the starter's console does
//! not reach it), and it leaves the starter's job object when that job allows it, so it outlives the window. When the
//! job does not allow it, the core starts inside it and ends with that job.

use super::{content_naming, holder_of, parse, Holder, Places, LOCK_FILE, RUNTIME_DIR};
use std::ffi::{c_void, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::Foundation::{GetHandleInformation, SetHandleInformation, ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, HANDLE, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    LockFileEx, UnlockFileEx, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
use windows_sys::Win32::System::IO::{OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0};
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_RoamingAppData, SHGetKnownFolderPath};

/// The high half of the locked byte's offset: far past any content the file will have.
const LOCK_OFFSET_HIGH: u32 = 0x7fff_ffff;
/// How often, and how far apart, the core tries its lock while a reader may hold it for a moment.
const TAKE_TRIES: u32 = 40;
const TAKE_PAUSE: Duration = Duration::from_millis(5);

fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut p: PWSTR = std::ptr::null_mut();
    // SAFETY: a valid folder id and an out-parameter; no token (this process's user).
    let hr = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) };
    let r = if hr < 0 || p.is_null() {
        Err(io::Error::other(format!("the system did not name the folder (HRESULT {hr:#010x})")))
    } else {
        // SAFETY: a NUL-terminated string allocated by the call.
        let n = unsafe { (0..).take_while(|&i| *p.add(i) != 0).count() };
        Ok(PathBuf::from(OsString::from_wide(unsafe { std::slice::from_raw_parts(p, n) })))
    };
    // SAFETY: the string of the call above (null is allowed), freed once.
    unsafe { CoTaskMemFree(p as *const c_void) };
    r
}

/// The account this process runs as: its profile, its local and roaming application data, and the computer's
/// application data, as the system names them.
#[derive(Debug, Clone)]
pub struct Account {
    pub home: PathBuf,
    pub local_app_data: PathBuf,
    /// `%APPDATA%`: the user's configuration file of the core is here.
    pub app_data: PathBuf,
    /// `%ProgramData%`: the system's configuration file of the core is here.
    pub program_data: PathBuf,
}

impl Account {
    pub fn current() -> io::Result<Account> {
        // A test build's account lives in the test's directory (job-52v5).
        #[cfg(feature = "test-fence")]
        {
            let root = crate::fence::root();
            Ok(Account { home: root.join("home"), local_app_data: root.join("local"), app_data: root.join("roaming"), program_data: root.join("program-data") })
        }
        #[cfg(not(feature = "test-fence"))]
        Account::of_the_system()
    }

    /// The account as the system names it.
    #[cfg_attr(feature = "test-fence", allow(dead_code))]
    fn of_the_system() -> io::Result<Account> {
        Ok(Account {
            home: known_folder(&FOLDERID_Profile)?,
            local_app_data: known_folder(&FOLDERID_LocalAppData)?,
            app_data: known_folder(&FOLDERID_RoamingAppData)?,
            program_data: known_folder(&FOLDERID_ProgramData)?,
        })
    }

    /// Where the account's core keeps its lock: `%LOCALAPPDATA%\PartnerIT\core`.
    pub fn lock_dir(&self) -> PathBuf {
        self.local_app_data.join("PartnerIT").join("core")
    }
}

/// Makes `dir` (and its missing parents) and checks that it is a real directory, not a link. Its privacy comes from
/// the access list it inherits (see the module).
pub fn private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let m = std::fs::symlink_metadata(dir)?;
    if !m.file_type().is_dir() || m.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is not a directory of this account", dir.display())));
    }
    Ok(())
}

fn raw(f: &File) -> HANDLE {
    f.as_raw_handle() as HANDLE
}

fn lock_byte() -> OVERLAPPED {
    OVERLAPPED { Anonymous: OVERLAPPED_0 { Anonymous: OVERLAPPED_0_0 { Offset: 0, OffsetHigh: LOCK_OFFSET_HIGH } }, ..Default::default() }
}

/// Takes the lock byte without waiting (`exclusive`, else shared); `false` when another handle holds it.
fn try_lock(file: &File, exclusive: bool) -> io::Result<bool> {
    let mut ov = lock_byte();
    let flags = LOCKFILE_FAIL_IMMEDIATELY | if exclusive { LOCKFILE_EXCLUSIVE_LOCK } else { 0 };
    // SAFETY: a valid file handle and OVERLAPPED; the call does not wait.
    if unsafe { LockFileEx(raw(file), flags, 0, 1, 0, &mut ov) } != 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        Ok(false)
    } else {
        Err(e)
    }
}

fn unlock(file: &File) {
    let mut ov = lock_byte();
    // SAFETY: a valid file handle and OVERLAPPED.
    unsafe { UnlockFileEx(raw(file), 0, 1, 0, &mut ov) };
}

fn open_lock_file(path: &Path, write: bool) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if write {
        // Readers may open it while the core holds it; nobody may delete or rename it meanwhile.
        o.write(true).create(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    let file = o.open(path)?;
    if file.metadata()?.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is a link, not the core's lock file", path.display())));
    }
    Ok(file)
}

/// The lock a running core holds for its whole life (see the module).
#[derive(Debug)]
pub struct CoreLock {
    file: File,
    path: PathBuf,
}

impl CoreLock {
    /// Takes the lock in `dir` (made when missing) and writes this process's number into it. `Ok(Err(pid))` when
    /// another core holds it (`None` when its number is not readable yet).
    pub fn take(dir: &Path) -> io::Result<Result<CoreLock, Option<u32>>> {
        private_dir(dir)?;
        let path = dir.join(LOCK_FILE);
        let mut file = open_lock_file(&path, true)?;
        let mut tries = 0;
        while !try_lock(&file, true)? {
            tries += 1;
            if tries >= TAKE_TRIES {
                let mut content = Vec::new();
                file.read_to_end(&mut content)?;
                return Ok(Err(parse(&content).0));
            }
            std::thread::sleep(TAKE_PAUSE);
        }
        let lock = CoreLock { file, path };
        lock.write(format!("pid {}\n", std::process::id()).as_bytes())?;
        Ok(Ok(lock))
    }

    fn write(&self, content: &[u8]) -> io::Result<()> {
        self.file.set_len(0)?;
        let mut done = 0;
        while done < content.len() {
            match self.file.seek_write(&content[done..], done as u64)? {
                0 => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                n => done += n,
            }
        }
        Ok(())
    }

    /// Names the pipe the core listens on, for every starter: call it once the pipe accepts connections.
    pub fn publish(&self, socket: &Path) -> io::Result<()> {
        self.write(&content_naming(socket)?)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Reads the lock in `dir` without taking it (see the module).
pub fn probe(dir: &Path) -> io::Result<Holder> {
    let path = dir.join(LOCK_FILE);
    let mut file = match open_lock_file(&path, false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Holder::None),
        Err(e) => return Err(e),
    };
    if try_lock(&file, false)? {
        unlock(&file);
        return Ok(Holder::None);
    }
    let mut content = Vec::new();
    file.read_to_end(&mut content)?;
    // Windows does not tell who holds a byte-range lock: the content names it.
    Ok(holder_of(true, None, &content))
}

pub(super) fn path_from_bytes(v: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(v).into_owned())
}

pub(super) fn path_bytes(p: &Path) -> Vec<u8> {
    p.to_string_lossy().into_owned().into_bytes()
}

/// The directory of the pairing code file: the core's state directory, which the places fix on Windows (a pipe's name
/// has no directory).
pub(super) fn pairing_dir(places: &Places, _socket: &Path) -> io::Result<PathBuf> {
    match places {
        Places::Dirs { state_dir, .. } => Ok(state_dir.clone()),
        Places::Account => Ok(Account::current()?.lock_dir().join(RUNTIME_DIR)),
    }
}

/// The name of the event that asks the core listening on `pipe` to stop (`partnerit-core stop`):
/// `Local\<the pipe's own name>-stop`, as unguessable as the pipe's name.
pub fn stop_event_name(pipe: &Path) -> String {
    let name = pipe.to_string_lossy();
    let base = name.rsplit('\\').next().unwrap_or(&name);
    format!(r"Local\{base}-stop")
}

/// Whether a variable is one of the application's own, which no started core takes.
fn is_own(name: &OsString) -> bool {
    name.to_string_lossy().to_ascii_uppercase().starts_with("PARTNERIT_")
}

/// The whole environment of a started core: the account's own, as a new logon of it would have it, without the
/// starter's variables (see the module).
pub fn core_environment() -> io::Result<Vec<(OsString, OsString)>> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle of this process and an out-parameter.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle the call above opened for this function.
    let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
    let mut block: *mut c_void = std::ptr::null_mut();
    // SAFETY: a valid token; the call allocates the block.
    if unsafe { CreateEnvironmentBlock(&mut block, token.as_raw_handle() as HANDLE, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut env = Vec::new();
    let mut p = block as *const u16;
    // SAFETY: the block is a sequence of NUL-terminated strings ended by an empty one.
    unsafe {
        loop {
            let n = (0..).take_while(|&i| *p.add(i) != 0).count();
            if n == 0 {
                break;
            }
            let entry = std::slice::from_raw_parts(p, n);
            // `NAME=value`; the hidden per-drive entries (`=C:=C:\`) begin with `=` and are left out.
            if let Some(eq) = entry.iter().skip(1).position(|&c| c == u16::from(b'=')).map(|i| i + 1) {
                let name = OsString::from_wide(&entry[..eq]);
                if !is_own(&name) {
                    env.push((name, OsString::from_wide(&entry[eq + 1..])));
                }
            }
            p = p.add(n + 1);
        }
        DestroyEnvironmentBlock(block);
    }
    Ok(env)
}

/// Starts `program serve` detached (see the module).
fn spawn(program: &Path, places: &Places, serve_args: &[OsString], account: &Account, breakaway: bool) -> io::Result<Child> {
    let mut cmd = Command::new(program);
    cmd.arg("serve")
        .args(places.serve_args())
        .args(serve_args)
        .env_clear()
        .envs(core_environment()?)
        .current_dir(if account.home.is_dir() { account.home.as_path() } else { program.parent().unwrap_or(Path::new(r"C:\")) })
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    if breakaway {
        flags |= CREATE_BREAKAWAY_FROM_JOB;
    }
    cmd.creation_flags(flags);
    let _kept = StdHandlesKept::new();
    cmd.spawn()
}

/// The starter's standard handles, not inheritable while the core starts. The system lets a new process inherit every
/// inheritable handle of its starter, whatever its own standard streams are; a detached core would then hold the
/// starter's output open for its whole life, and a shell that reads `partnerit-core start` would wait for its end
/// forever. (On Unix the descriptors are closed at `exec`.) Their marks come back when the start is done.
struct StdHandlesKept(Vec<HANDLE>);

impl StdHandlesKept {
    fn new() -> StdHandlesKept {
        let mut cleared = Vec::new();
        for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: plain calls on this process's own standard handles; a missing one is skipped.
            unsafe {
                let h = GetStdHandle(which);
                let mut flags = 0u32;
                if !h.is_null() && h as isize != -1 && GetHandleInformation(h, &mut flags) != 0 && flags & HANDLE_FLAG_INHERIT != 0 && SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) != 0 {
                    cleared.push(h);
                }
            }
        }
        StdHandlesKept(cleared)
    }
}

impl Drop for StdHandlesKept {
    fn drop(&mut self) {
        for &h in &self.0 {
            // SAFETY: a standard handle of this process whose mark was cleared above.
            unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        }
    }
}

/// The starts of one [`super::attach_or_start`]: out of the starter's job object, else inside it when the job forbids
/// leaving (the system refuses the start then).
pub(super) struct Starter {
    account: Account,
}

impl Starter {
    pub(super) fn new() -> io::Result<Starter> {
        Ok(Starter { account: Account::current()? })
    }

    pub(super) fn start(&mut self, program: &Path, places: &Places, serve_args: &[OsString]) -> io::Result<Child> {
        match spawn(program, places, serve_args, &self.account, true) {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => spawn(program, places, serve_args, &self.account, false),
            r => r,
        }
    }

    /// The started process ended without a core: there is no other way to start it.
    pub(super) fn again(&mut self, _program: &Path, _places: &Places, _serve_args: &[OsString]) -> io::Result<Option<Child>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_started_core_takes_the_accounts_environment_without_the_applications_variables() {
        std::env::set_var("PARTNERIT_CORE_WSS", "1");
        std::env::set_var("PARTNERIT_START_TEST_STARTER_ONLY", "1");
        let env = core_environment().unwrap();
        let has = |k: &str| env.iter().any(|(n, _)| n.to_string_lossy().eq_ignore_ascii_case(k));
        assert!(has("SystemRoot") && has("USERPROFILE") && has("Path"), "{env:?}");
        assert!(!has("PARTNERIT_CORE_WSS") && !has("PARTNERIT_START_TEST_STARTER_ONLY"));
        std::env::remove_var("PARTNERIT_CORE_WSS");
        std::env::remove_var("PARTNERIT_START_TEST_STARTER_ONLY");
    }

    #[test]
    fn the_accounts_places_are_the_systems_folders() {
        let a = Account::of_the_system().unwrap();
        assert!(a.home.is_dir() && a.local_app_data.is_dir());
        assert!(Places::Account.lock_dir().unwrap().ends_with(r"PartnerIT\core"));
        assert!(pairing_dir(&Places::Account, Path::new(r"\\.\pipe\x")).unwrap().ends_with(r"PartnerIT\core\runtime"));
    }

    #[test]
    fn the_stop_event_is_named_after_the_pipe() {
        assert_eq!(stop_event_name(Path::new(r"\\.\pipe\partnerit-core-1-ab")), r"Local\partnerit-core-1-ab-stop");
    }
}
