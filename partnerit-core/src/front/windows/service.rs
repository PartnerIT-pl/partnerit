//! The front as a Windows service: `partnerit-core front install` and `uninstall` (run elevated by the administrator),
//! and `partnerit-core front service`, which the service control manager runs.
//!
//! `install` puts a copy of the program in `%ProgramFiles%\PartnerIT\front` (a directory only administrators can
//! write: a service that ran the account's own copy would let the account replace the service's program), registers
//! the service [`rules::SERVICE_NAME`] **disabled**, as the service's own virtual account `NT SERVICE\PartnerITFront`
//! (no password, no privileges, its own SID; not LocalSystem, since the front parses what anyone who reaches the port
//! sends before any authentication), makes its log directory `%ProgramData%\PartnerIT\front`, and adds the inbound
//! firewall rule for the port, bound to that program. The administrator enables it with
//! `Set-Service PartnerITFront -StartupType Automatic` (or `Manual`) and `Start-Service PartnerITFront`. `uninstall`
//! stops and removes the service, the rule and both directories.

use super::sys;
use crate::front::rules::{self, FIREWALL_RULE, SERVICE_ACCOUNT, SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
    StartServiceCtrlDispatcherW, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_DISABLED, SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

/// A service-manager handle, closed when dropped.
struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: a handle this value owns, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> io::Result<Sc> {
    // SAFETY: local machine, default database.
    let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if h.is_null() {
        let e = io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(5) { io::Error::new(io::ErrorKind::PermissionDenied, "run it in an elevated prompt (as administrator)") } else { e });
    }
    Ok(Sc(h))
}

fn known_folder(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(fallback))
}

/// Where the service's program is.
pub fn program_dir() -> PathBuf {
    known_folder("ProgramFiles", r"C:\Program Files").join(r"PartnerIT\front")
}

/// Where the service writes its log (`front.log`).
pub fn log_dir() -> PathBuf {
    known_folder("ProgramData", r"C:\ProgramData").join(r"PartnerIT\front")
}

fn netsh(args: &[&str]) -> io::Result<std::process::Output> {
    let root = known_folder("SystemRoot", r"C:\Windows");
    Command::new(root.join(r"System32\netsh.exe")).args(args).stdin(Stdio::null()).output()
}

/// The allowed group, by name or SID, as its SID; it must exist and be a group.
fn group_sid(group: &str) -> Result<(String, String), String> {
    if group.starts_with("S-1-") {
        let name = sys::lookup_sid(group).map_err(|e| format!("the group {group}: {e}"))?.ok_or(format!("no group has the SID {group}"))?;
        return Ok((group.to_string(), name));
    }
    match sys::lookup_name(group).map_err(|e| format!("the group {group:?}: {e}"))? {
        Some(a) if !a.is_user => Ok((a.sid, a.name)),
        Some(_) => Err(format!("{group:?} is an account, not a group")),
        None => Err(format!("there is no group {group:?}; create it (for example New-LocalGroup) and add the accounts the front may serve")),
    }
}

/// `partnerit-core front install --group <group> [--listen <address>]`.
pub fn install(group: &str, listen: Option<&str>) -> Result<(), String> {
    let (group_sid, group_name) = group_sid(group)?;
    if let Some(l) = listen {
        l.parse::<std::net::SocketAddr>().map_err(|e| format!("the address {l:?}: {e}"))?;
    }
    let scm = manager().map_err(|e| format!("the service manager: {e}"))?;
    // SAFETY: an open manager handle and a NUL-terminated name.
    let existing = unsafe { OpenServiceW(scm.0, sys::wide(SERVICE_NAME).as_ptr(), SERVICE_ALL_ACCESS) };
    if !existing.is_null() {
        drop(Sc(existing));
        return Err(format!("the service {SERVICE_NAME} is installed already; `partnerit-core front uninstall` removes it"));
    }
    let r = install_parts(&scm, &group_sid, listen);
    if r.is_err() {
        // Nothing half-installed stays behind.
        let _ = uninstall();
    } else {
        println!("installed the service {SERVICE_NAME} (disabled), serving the accounts of the group {group_name} ({group_sid})");
        println!("program: {}", program_dir().join("partnerit-core.exe").display());
        println!("log: {}", log_dir().join(LOG).display());
        println!("firewall rule: {FIREWALL_RULE} (TCP {})", port_of(listen));
        println!("Enable it with: Set-Service {SERVICE_NAME} -StartupType Automatic; Start-Service {SERVICE_NAME}");
    }
    r
}

fn port_of(listen: Option<&str>) -> u16 {
    listen.unwrap_or(rules::LISTEN).parse::<std::net::SocketAddr>().map(|a| a.port()).unwrap_or(7443)
}

fn install_parts(scm: &Sc, group_sid: &str, listen: Option<&str>) -> Result<(), String> {
    let dir = program_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let exe = dir.join("partnerit-core.exe");
    let me = std::env::current_exe().map_err(|e| format!("this program's path: {e}"))?;
    std::fs::copy(&me, &exe).map_err(|e| format!("the program could not be copied to {}: {e}", exe.display()))?;
    make_shared_dirs()?;
    make_log_dir().map_err(|e| format!("{}: {e}", log_dir().display()))?;

    let mut command = format!("\"{}\" front service --group {group_sid}", exe.display());
    if let Some(l) = listen {
        command.push_str(&format!(" --listen {l}"));
    }
    // Created as LocalService, then given its unrestricted service SID and moved to its virtual account: the order
    // spike 9.0g found to work (setting the virtual account first fails).
    // SAFETY: an open manager handle and NUL-terminated strings that outlive the call.
    let service = unsafe {
        CreateServiceW(
            scm.0,
            sys::wide(SERVICE_NAME).as_ptr(),
            sys::wide(SERVICE_DISPLAY_NAME).as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DISABLED,
            SERVICE_ERROR_NORMAL,
            sys::wide(&command).as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            sys::wide(r"NT AUTHORITY\LocalService").as_ptr(),
            std::ptr::null(),
        )
    };
    if service.is_null() {
        return Err(format!("the service could not be created: {}", io::Error::last_os_error()));
    }
    let service = Sc(service);
    let sid_info = SERVICE_SID_INFO { dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED };
    let mut description = sys::wide(SERVICE_DESCRIPTION);
    let description_info = SERVICE_DESCRIPTIONW { lpDescription: description.as_mut_ptr() };
    // SAFETY: an open service handle and structures valid for the calls.
    unsafe {
        if ChangeServiceConfig2W(service.0, SERVICE_CONFIG_SERVICE_SID_INFO, (&sid_info as *const SERVICE_SID_INFO).cast()) == 0 {
            return Err(format!("the service's SID type could not be set: {}", io::Error::last_os_error()));
        }
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&description_info as *const SERVICE_DESCRIPTIONW).cast());
        if ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            sys::wide(SERVICE_ACCOUNT).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ) == 0
        {
            return Err(format!("the service could not be given its virtual account: {}", io::Error::last_os_error()));
        }
    }
    let program = format!("program={}", exe.display());
    let port = format!("localport={}", port_of(listen));
    let name = format!("name={FIREWALL_RULE}");
    let out = netsh(&["advfirewall", "firewall", "add", "rule", &name, "dir=in", "action=allow", "protocol=TCP", &port, &program, "profile=any", "enable=yes"]).map_err(|e| format!("netsh: {e}"))?;
    if !out.status.success() {
        return Err(format!("the firewall rule could not be added: {}", String::from_utf8_lossy(&out.stdout).trim()));
    }
    Ok(())
}

/// `%ProgramData%\PartnerIT` and the folder of the system's configuration file in it, the administrators' alone, so an
/// administrator can put a `core.toml` there and no other account can (`crate::system_file`).
fn make_shared_dirs() -> Result<(), String> {
    let shared = known_folder("ProgramData", r"C:\ProgramData").join("PartnerIT");
    for dir in [shared.clone(), shared.join("core")] {
        let moved = crate::system_file::protect_folder(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        say_moved(&dir, moved);
    }
    Ok(())
}

/// The administrator has to know: a configuration file of theirs in the old folder counts only once it is in the new one.
fn say_moved(dir: &Path, moved: Option<PathBuf>) {
    if let Some(to) = moved {
        println!("other accounts could write {}: it was moved to {} and made anew; look at what is in it before you copy anything back", dir.display(), to.display());
    }
}

/// The log directory, open to SYSTEM, Administrators and the front's account only. One that another account could write is moved
/// aside. Log files in a directory that is kept are removed, because a file keeps the owner and list it was made with.
fn make_log_dir() -> io::Result<()> {
    let dir = log_dir();
    let front = rules::front_sid();
    let moved = crate::system_file::protect_folder_as(&dir, &rules::log_dir_sddl(&front), &[&front])?;
    say_moved(&dir, moved);
    for name in [LOG, PREVIOUS_LOG] {
        match std::fs::remove_file(dir.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io::Error::new(e.kind(), format!("{name} could not be removed: {e}"))),
            _ => {}
        }
    }
    Ok(())
}

fn status(service: &Sc) -> Option<u32> {
    // SAFETY: plain data filled by the call.
    let mut s: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: an open service handle.
    (unsafe { QueryServiceStatus(service.0, &mut s) } != 0).then_some(s.dwCurrentState)
}

/// `partnerit-core front uninstall`: stops and removes the service, its firewall rule, its program and its log.
pub fn uninstall() -> Result<(), String> {
    let scm = manager().map_err(|e| format!("the service manager: {e}"))?;
    // SAFETY: an open manager handle and a NUL-terminated name.
    let h = unsafe { OpenServiceW(scm.0, sys::wide(SERVICE_NAME).as_ptr(), SERVICE_ALL_ACCESS) };
    if h.is_null() {
        println!("the service {SERVICE_NAME} is not installed");
    } else {
        let service = Sc(h);
        // SAFETY: plain data filled by the call.
        let mut s: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: an open service handle.
        unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut s) };
        let t = Instant::now();
        while status(&service).is_some_and(|s| s != SERVICE_STOPPED) && t.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(200));
        }
        // SAFETY: an open service handle.
        if unsafe { DeleteService(service.0) } == 0 {
            return Err(format!("the service could not be removed: {}", io::Error::last_os_error()));
        }
        println!("removed the service {SERVICE_NAME}");
    }
    let name = format!("name={FIREWALL_RULE}");
    match netsh(&["advfirewall", "firewall", "delete", "rule", &name]) {
        Ok(o) if o.status.success() => println!("removed the firewall rule {FIREWALL_RULE}"),
        Ok(_) => println!("the firewall rule {FIREWALL_RULE} is not there"),
        Err(e) => return Err(format!("netsh: {e}")),
    }
    for dir in [program_dir(), log_dir()] {
        remove_dir(&dir)?;
    }
    Ok(())
}

/// Removes a directory and its `PartnerIT` parent when that is empty; tries for a few seconds while the stopped
/// service's program is still held open.
fn remove_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let t = Instant::now();
    loop {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => break,
            Err(_) if t.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(300)),
            Err(e) => return Err(format!("{} could not be removed: {e}", dir.display())),
        }
    }
    println!("removed {}", dir.display());
    if let Some(parent) = dir.parent() {
        // Only when empty: other PartnerIT programs may live there.
        let _ = std::fs::remove_dir(parent);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------
// The service itself.

static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static STOP: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();
/// What the service runs once the service manager has started it.
static RUN: OnceLock<Box<dyn Fn(Arc<tokio::sync::Notify>) -> i32 + Send + Sync>> = OnceLock::new();

fn set_status(state: u32, exit_code: u32) {
    let s = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 5000 },
    };
    // SAFETY: the status handle the service manager gave this process.
    unsafe { SetServiceStatus(STATUS_HANDLE.load(Ordering::SeqCst) as _, &s) };
}

unsafe extern "system" fn control(control: u32, _event: u32, _data: *mut core::ffi::c_void, _context: *mut core::ffi::c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_status(SERVICE_STOP_PENDING, 0);
            if let Some(stop) = STOP.get() {
                stop.notify_one();
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        // ERROR_CALL_NOT_IMPLEMENTED
        _ => 120,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let handle = RegisterServiceCtrlHandlerExW(sys::wide(SERVICE_NAME).as_ptr(), Some(control), std::ptr::null());
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 0);
    let stop = STOP.get_or_init(|| Arc::new(tokio::sync::Notify::new())).clone();
    let code = match RUN.get() {
        Some(run) => run(stop),
        None => 1,
    };
    set_status(SERVICE_STOPPED, code as u32);
}

/// Tells the service manager the service runs (called by `run` once the front listens).
pub fn running() {
    set_status(SERVICE_RUNNING, 0);
}

/// `partnerit-core front service`: hands this process to the service manager, which calls `run` with the stop signal.
/// Fails at once when the process was not started by the service manager.
pub fn dispatch(run: Box<dyn Fn(Arc<tokio::sync::Notify>) -> i32 + Send + Sync>) -> io::Result<()> {
    let _ = RUN.set(run);
    let mut name = sys::wide(SERVICE_NAME);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) }, SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None }];
    // SAFETY: a table ended by an empty entry; it blocks until the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The service's log lines go to `front.log` in [`log_dir`]: a service has no console. The standard library reads the
/// error handle at every write, so replacing it is enough (as `crate::daemon` does for a detached core). A new file is
/// started at every start and whenever the current one has reached [`rules::LOG_SIZE`]; the one before is kept.
pub fn log_to_file() {
    let dir = log_dir();
    let Some(mut current) = next_log(&dir) else { return };
    let _ = std::thread::Builder::new().name("partnerit-front-log".into()).spawn(move || {
        // The file before the current one. A line may still be on its way to it when the handle is replaced, so it is
        // closed a round later.
        let mut _before = None;
        loop {
            std::thread::sleep(Duration::from_secs(10));
            _before = None;
            if current.metadata().is_ok_and(|m| m.len() >= rules::LOG_SIZE) {
                let Some(next) = next_log(&dir) else { continue };
                _before = Some(std::mem::replace(&mut current, next));
            }
        }
    });
}

const LOG: &str = "front.log";
const PREVIOUS_LOG: &str = "front.log.1";

/// Starts a new log file and points the error handle to it; the caller keeps the file open while it is in use. When the
/// old file cannot be renamed, it is emptied and used again.
fn next_log(dir: &Path) -> Option<std::fs::File> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
    let _ = std::fs::rename(dir.join(LOG), dir.join(PREVIOUS_LOG));
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(dir.join(LOG)).ok()?;
    // SAFETY: a valid handle that stays open until another one has taken its place.
    unsafe { SetStdHandle(STD_ERROR_HANDLE, file.as_raw_handle() as _) };
    Some(file)
}
