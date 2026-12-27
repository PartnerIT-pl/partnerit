//! The browser process on Windows (job-k9mu): the start on a pipe, the job object that ends it with its helpers, and
//! the owner check of the profile sweep.
//!
//! Windows has no `pre_exec`, no `PR_SET_PDEATHSIG` and no process groups, so the Unix start in `browser.rs` cannot be
//! ported as it is:
//! - **The pipe.** Two anonymous pipes; the browser's two ends are made inheritable and their handle values are passed
//!   with `--remote-debugging-io-pipes=<read>,<write>` next to `--remote-debugging-pipe` (Chromium's Windows form of
//!   descriptors 3 and 4: `devtools_agent_host_impl.cc` maps the two handles to C runtime descriptors). Inheritance is
//!   limited to those handles and the three standard ones with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, so nothing else
//!   of this process reaches the browser.
//! - **The death signal and the process group.** The browser is started suspended, put into a job object with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and then resumed, so every helper it starts is in the job. The job's only
//!   handle is this process's: when this process dies for any reason, Windows closes it and ends the browser with all
//!   its helpers. [`kill_group`] terminates the job; the job is also closed when the main process has exited, which
//!   ends helpers that outlived it.
//! - **The owner stamp.** The start time is the creation time from `GetProcessTimes`, so a reused process id does not
//!   keep a profile.
//!
//! Accepted limit: between making the browser's ends inheritable and `CreateProcessW` (a few microseconds), a program
//! another thread of this process starts with the standard library (which inherits every inheritable handle) could
//! inherit them too. The browser would then see its pipe close only when that program ends, but [`kill_group`] still
//! ends it when the session closes.

use crate::error::{Result, WebError};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::Mutex;
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, ERROR_ACCESS_DENIED, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    STILL_ACTIVE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, GetProcessTimes, InitializeProcThreadAttributeList, OpenProcess, ResumeThread, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW, CREATE_UNICODE_ENVIRONMENT,
};

/// The jobs of the browsers this process started, by the main process's id ([`kill_group`]).
static JOBS: Mutex<Option<HashMap<u32, OwnedHandle>>> = Mutex::new(None);

fn jobs() -> std::sync::MutexGuard<'static, Option<HashMap<u32, OwnedHandle>>> {
    JOBS.lock().unwrap_or_else(|p| p.into_inner())
}

fn last_error(what: &str) -> WebError {
    WebError::LaunchFailed(format!("{what}: {}", std::io::Error::last_os_error()))
}

fn owned(h: HANDLE, what: &str) -> Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(last_error(what));
    }
    // SAFETY: a valid handle this process owns and no one else closes.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

fn inheritable(h: &OwnedHandle, what: &str) -> Result<()> {
    if unsafe { SetHandleInformation(raw(h), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(last_error(what));
    }
    Ok(())
}

/// An anonymous pipe: (read end, write end), neither inheritable.
fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let (mut r, mut w): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    if unsafe { CreatePipe(&mut r, &mut w, std::ptr::null(), 0) } == 0 {
        return Err(last_error("pipe"));
    }
    Ok((owned(r, "pipe")?, owned(w, "pipe")?))
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// `NUL`, opened for one standard handle of the browser.
fn null_device() -> Result<OwnedHandle> {
    let name = wide(std::ffi::OsStr::new("NUL"));
    let h = unsafe { CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    owned(h, "NUL")
}

/// Appends `arg` quoted the way the Microsoft C runtime splits a command line back (as `partnerit-pty`'s `winargs`):
/// in double quotes when it is empty or holds white space or a quote; backslashes doubled only before a quote.
pub(crate) fn quote_arg(arg: &str, out: &mut String) {
    let needs = arg.is_empty() || arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'));
    if !needs {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        let n = if c == '"' { backslashes * 2 + 1 } else { backslashes };
        out.extend(std::iter::repeat_n('\\', n));
        backslashes = 0;
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

/// The attribute list that limits inheritance to `handles`.
struct HandleList {
    _buf: Vec<u64>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    _handles: Box<[HANDLE]>,
}

impl HandleList {
    fn new(handles: Vec<HANDLE>) -> Result<HandleList> {
        let mut size = 0usize;
        // The first call only reports the size; it fails with ERROR_INSUFFICIENT_BUFFER by design.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
        let mut buf = vec![0u64; size.div_ceil(8).max(1)];
        let list = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
            return Err(last_error("attribute list"));
        }
        // The list must stay where it is until the process is created: it is boxed and kept with the attribute list.
        let handles = handles.into_boxed_slice();
        let l = HandleList { _buf: buf, list, _handles: handles };
        let ok = unsafe {
            UpdateProcThreadAttribute(
                l.list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                l._handles.as_ptr().cast(),
                std::mem::size_of_val(&*l._handles),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last_error("handle list"));
        }
        Ok(l)
    }
}

impl Drop for HandleList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

fn kill_on_close_job() -> Result<OwnedHandle> {
    let job = owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) }, "job object")?;
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("job object"));
    }
    Ok(job)
}

/// A started browser: its id, the two ends of the pipe that stay here, and whether its main process has exited.
pub(crate) struct Spawned {
    pub pid: u32,
    pub to_browser: File,
    pub from_browser: File,
    pub exited: watch::Receiver<bool>,
}

/// Starts `exe` with `args` and the pipe (see the module documentation).
pub(crate) fn spawn(exe: &Path, args: &[String]) -> Result<Spawned> {
    // Commands go from here into the browser's read end; its answers come from its write end.
    let (browser_read, to_browser) = pipe()?;
    let (from_browser, browser_write) = pipe()?;
    let stdin = null_device()?;
    let stdout = null_device()?;
    let stderr = match std::env::var_os("PARTNERIT_WEB_BROWSER_LOG").and_then(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).ok()) {
        Some(f) => OwnedHandle::from(f),
        None => null_device()?,
    };
    for h in [&browser_read, &browser_write, &stdin, &stdout, &stderr] {
        inheritable(h, "inheritable handle")?;
    }
    let mut line = String::new();
    quote_arg(&exe.to_string_lossy(), &mut line);
    // The browser's read end first: Chromium reads its commands from the first handle and writes to the second.
    let io_pipes = format!("--remote-debugging-io-pipes={},{}", raw(&browser_read) as usize, raw(&browser_write) as usize);
    for a in args.iter().chain(std::iter::once(&io_pipes)) {
        line.push(' ');
        quote_arg(a, &mut line);
    }
    let mut cmdline: Vec<u16> = line.encode_utf16().chain(std::iter::once(0)).collect();
    let app = wide(exe.as_os_str());
    // The browser's own temporary directory, inside its profile, so what it leaves there (Edge: folders such as
    // `Importer_0_4`) goes with the profile and nothing gathers in the person's `%TEMP%` (job-fc7q). Without the
    // directory the browser inherits this process's environment as before.
    let env = args.iter().find_map(|a| a.strip_prefix("--user-data-dir=")).map(|profile| Path::new(profile).join("tmp")).filter(|tmp| std::fs::create_dir_all(tmp).is_ok()).map(|tmp| env_with_temp(std::env::vars_os(), tmp.as_os_str()));
    let list = HandleList::new(vec![raw(&browser_read), raw(&browser_write), raw(&stdin), raw(&stdout), raw(&stderr)])?;
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = raw(&stdin);
    si.StartupInfo.hStdOutput = raw(&stdout);
    si.StartupInfo.hStdError = raw(&stderr);
    si.lpAttributeList = list.list;
    let job = kill_on_close_job()?;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.as_ref().map_or(std::ptr::null(), |e| e.as_ptr().cast()),
            std::ptr::null(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(WebError::LaunchFailed(format!("{}: {}", exe.display(), std::io::Error::last_os_error())));
    }
    drop(list);
    // The browser has its own copies of its ends; ours must close, or the pipe never reports its end.
    drop((browser_read, browser_write, stdin, stdout, stderr));
    let process = owned(pi.hProcess, "process")?;
    let thread = owned(pi.hThread, "thread")?;
    if unsafe { AssignProcessToJobObject(raw(&job), raw(&process)) } == 0 || unsafe { ResumeThread(raw(&thread)) } == u32::MAX {
        let e = last_error("job object");
        unsafe { TerminateProcess(raw(&process), 1) };
        return Err(e);
    }
    drop(thread);
    let pid = pi.dwProcessId;
    jobs().get_or_insert_with(HashMap::new).insert(pid, job);
    let (exited_tx, exited_rx) = watch::channel(false);
    std::thread::Builder::new()
        .name("partnerit-web-browser".into())
        .spawn(move || {
            unsafe { WaitForSingleObject(raw(&process), INFINITE) };
            // Closing the job ends helpers that outlived the main process.
            if let Some(map) = jobs().as_mut() {
                map.remove(&pid);
            }
            exited_tx.send_replace(true);
        })
        .map_err(|e| {
            kill_group(pid);
            WebError::LaunchFailed(e.to_string())
        })?;
    Ok(Spawned { pid, to_browser: File::from(to_browser), from_browser: File::from(from_browser), exited: exited_rx })
}

/// The environment block of `CreateProcessW` (UTF-16, `CREATE_UNICODE_ENVIRONMENT`): `inherited` with `TEMP` and `TMP`
/// replaced by `temp`, sorted by name without regard to case as Windows expects.
fn env_with_temp(inherited: impl Iterator<Item = (OsString, OsString)>, temp: &OsStr) -> Vec<u16> {
    let mut vars: Vec<(OsString, OsString)> = inherited.filter(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP")).collect();
    vars.extend(["TEMP", "TMP"].map(|k| (OsString::from(k), temp.to_os_string())));
    vars.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut block = Vec::new();
    for (k, v) in &vars {
        block.extend(k.encode_wide().chain(std::iter::once(u16::from(b'='))).chain(v.encode_wide()).chain(std::iter::once(0)));
    }
    block.push(0);
    block
}

/// Ends the browser `pid` and all its helpers (its job). A browser that already exited has no job left.
pub(crate) fn kill_group(pid: u32) {
    if let Some(job) = jobs().as_mut().and_then(|m| m.remove(&pid)) {
        unsafe { TerminateJobObject(raw(&job), 1) };
    }
}

/// Whether process `pid` runs. One this account may not open counts as running (as `partnerit-agents`'s
/// `win::process_alive`), so nothing is removed by mistake.
pub(crate) fn process_exists(pid: u32) -> bool {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    }
    let mut code = 0u32;
    let ok = unsafe { GetExitCodeProcess(h, &mut code) };
    unsafe { CloseHandle(h) };
    ok == 0 || code == STILL_ACTIVE as u32
}

/// The creation time of process `pid` (100 ns units since 1601), as text.
pub(crate) fn start_time(pid: u32) -> Option<String> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    let ok = unsafe { GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) };
    unsafe { CloseHandle(h) };
    (ok != 0).then(|| ((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_s_temporary_directory_replaces_the_person_s() {
        let inherited = [("tmp", "C:\\T"), ("=C:", "C:\\x"), ("Path", "p"), ("TEMP", "C:\\T")].map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let block = env_with_temp(inherited.into_iter(), OsStr::new("D:\\p\\tmp"));
        assert_eq!(String::from_utf16(&block).unwrap(), "=C:=C:\\x\0Path=p\0TEMP=D:\\p\\tmp\0TMP=D:\\p\\tmp\0\0");
    }
}
