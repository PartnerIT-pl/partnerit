//! Windows pseudo-consoles (ConPTY, Windows 10 1809 and later).
//!
//! Each terminal is a pseudo-console (`CreatePseudoConsole`) with two anonymous pipes: the core writes the program's
//! input into one and reads the console's VT output from the other. The program is started suspended with the
//! pseudo-console attribute, put into a job object of its own and only then resumed, so everything it starts is in
//! the job from the first instruction on.
//!
//! Differences from the POSIX side, each for a reason of the platform:
//! - There are no process groups or sessions. The job object takes their place: `terminal.kill` closes the
//!   pseudo-console first (the console's programs get `CTRL_CLOSE_EVENT`, the counterpart of SIGHUP), then terminates
//!   the job (Windows has no polite terminate between the two). The job is created with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: when the terminal is finished and dropped, or the core itself ends in any way
//!   (a crash and a kill included), the system ends what is left of the program's processes. On Linux a leftover in
//!   another session can outlive the core; here none can, unless it broke away from the job.
//! - The output pipe does not reach end-of-file when the program ends: the console host keeps it open until the
//!   pseudo-console is closed. The core therefore closes the pseudo-console once the program has ended and its
//!   output has gone quiet ([`Master::program_ended`]); the console host then flushes and closes the pipe.
//! - Anonymous pipes have no overlapped I/O, so a thread per terminal reads the output into a bounded channel (a
//!   program that prints faster than the clients take it is held back by the pipe, as on Unix), and input is written
//!   on the blocking pool.
//! - "Foreground process": a console has no foreground process group. The newest process of the job stands in for
//!   it, with its image name only (no argv, no working directory: reading them needs another process's memory).

use super::winargs;
use super::{Foreground, Stop};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, InitializeProcThreadAttributeList, OpenProcess,
    OpenThread, QueryFullProcessImageNameW, ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, THREAD_SUSPEND_RESUME,
};

/// Chunks of output the reading thread may have waiting before it stops reading (and the console host, then the
/// program, wait). With 64 KiB reads that is at most half a megabyte per terminal.
const CHUNKS: usize = 8;
const READ_SIZE: usize = 64 * 1024;
/// Exit code of the processes ended by `terminal.kill` (Windows has no signals to report instead).
const KILLED_EXIT_CODE: u32 = 1;

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

fn hresult(hr: i32) -> io::Result<()> {
    if hr < 0 {
        Err(io::Error::other(format!("HRESULT {hr:#010x}")))
    } else {
        Ok(())
    }
}

fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: a valid handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

/// An anonymous pipe: (read end, write end), neither inheritable.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut r, mut w): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    check(unsafe { CreatePipe(&mut r, &mut w, std::ptr::null(), 0) })?;
    Ok((owned(r)?, owned(w)?))
}

fn coord(cols: u16, rows: u16) -> COORD {
    COORD { X: cols.min(i16::MAX as u16) as i16, Y: rows.min(i16::MAX as u16) as i16 }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// A pseudo-console. Closing it may wait until the console host has written its last output, so it is closed on a
/// thread of its own while the terminal's reading thread keeps draining the pipe.
struct Console(HPCON);

impl Drop for Console {
    fn drop(&mut self) {
        let h = self.0;
        let _ = std::thread::Builder::new().name("pty-close".into()).spawn(move || unsafe { ClosePseudoConsole(h) });
    }
}

/// The creation flags of a program for [`Job::start`]: suspended, and without a console window of its own.
pub const CONTAINED: u32 = CREATE_SUSPENDED | CREATE_NO_WINDOW;

/// A job object whose processes end when its last handle closes. Its handle is not inherited, so it closes when this
/// process drops it or ends in any way.
pub struct Job(OwnedHandle);

impl Job {
    /// Puts `process` (id `pid`), started with [`CONTAINED`] by the standard library or tokio, into a job of its own and
    /// lets it run. It was suspended until now, so everything it starts is in the job; nothing in a job of ours may leave
    /// it (no breakaway limit is set). The job is nested in the one this process may be in
    /// ([`end_programs_with_this_process`], or a job of whatever started the core), which Windows 8 and later allow for a
    /// job without user interface limits. After an error the process is still suspended: the caller ends it.
    pub fn start(process: BorrowedHandle<'_>, pid: u32) -> io::Result<Job> {
        let job = Job::new()?;
        check(unsafe { AssignProcessToJobObject(raw(&job.0), process.as_raw_handle() as HANDLE) })?;
        resume(pid)?;
        Ok(job)
    }

    fn new() -> io::Result<Job> {
        let job = owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })?;
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        check(unsafe {
            SetInformationJobObject(
                raw(&job),
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        })?;
        Ok(Job(job))
    }

    /// The processes now in the job.
    pub fn pids(&self) -> Vec<u32> {
        // The list structure: two u32 counts, then the ids as pointer-sized numbers.
        const MAX: usize = 1024;
        let mut buf = vec![0usize; 1 + MAX];
        let size = (buf.len() * std::mem::size_of::<usize>()) as u32;
        let ok = unsafe { QueryInformationJobObject(raw(&self.0), JobObjectBasicProcessIdList, buf.as_mut_ptr().cast(), size, std::ptr::null_mut()) };
        if ok == 0 {
            return Vec::new();
        }
        // SAFETY: the buffer starts with the two counts (8 bytes, the first usize on a 64-bit system).
        let listed = unsafe { *(buf.as_ptr() as *const u32).add(1) } as usize;
        buf[1..1 + listed.min(MAX)].iter().map(|p| *p as u32).collect()
    }

    /// Ends every process in the job.
    pub fn terminate(&self) -> bool {
        unsafe { TerminateJobObject(raw(&self.0), KILLED_EXIT_CODE) != 0 }
    }
}

/// Lets a process that was created suspended run. The standard library closes the handle of its first thread, so the
/// thread is found in the system's list. The caller holds a handle of the process, so its id is not another's.
fn resume(pid: u32) -> io::Result<()> {
    let threads = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) })?;
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut failed = io::Error::other("the suspended program has no thread to resume");
    let mut resumed = false;
    let mut more = unsafe { Thread32First(raw(&threads), &mut entry) } != 0;
    while more {
        // Another program (a virus scanner) may have put a thread of its own into the process: that one is not suspended,
        // so only a thread that was counts.
        if entry.th32OwnerProcessID == pid {
            match owned(unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) }) {
                Ok(thread) => match unsafe { ResumeThread(raw(&thread)) } {
                    u32::MAX => failed = last_error(),
                    count => resumed |= count > 0,
                },
                Err(e) => failed = e,
            }
        }
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        more = unsafe { Thread32Next(raw(&threads), &mut entry) } != 0;
    }
    if resumed {
        Ok(())
    } else {
        Err(failed)
    }
}

struct Output {
    rx: mpsc::Receiver<Vec<u8>>,
    chunk: Vec<u8>,
    at: usize,
}

/// The core's side of one terminal.
pub struct Master {
    output: tokio::sync::Mutex<Output>,
    input: Arc<File>,
    console: Mutex<Option<Console>>,
    job: Job,
}

/// The program of a terminal, as a process handle (the counterpart of `tokio::process::Child` on Unix).
pub struct Child {
    process: Arc<OwnedHandle>,
}

impl Child {
    /// Waits for the program to end; its exit status.
    pub async fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        let p = self.process.clone();
        tokio::task::spawn_blocking(move || wait_process(&p)).await.map_err(io::Error::other)?
    }
}

fn wait_process(p: &OwnedHandle) -> io::Result<std::process::ExitStatus> {
    if unsafe { WaitForSingleObject(raw(p), INFINITE) } != WAIT_OBJECT_0 {
        return Err(last_error());
    }
    let mut code = 0u32;
    check(unsafe { GetExitCodeProcess(raw(p), &mut code) })?;
    Ok(std::process::ExitStatus::from_raw(code))
}

pub struct Spawned {
    pub master: Master,
    pub child: Child,
    pub pid: u32,
}

/// The attribute list that hands the pseudo-console to the new process.
struct Attributes {
    _buf: Vec<u64>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl Attributes {
    fn with_console(hpc: HPCON) -> io::Result<Attributes> {
        let mut size = 0usize;
        // The first call only reports the size; it fails with ERROR_INSUFFICIENT_BUFFER by design.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
        let mut buf = vec![0u64; size.div_ceil(8).max(1)];
        let list = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        check(unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) })?;
        let a = Attributes { _buf: buf, list };
        // The value of this attribute is the console handle itself, not a pointer to it.
        check(unsafe {
            UpdateProcThreadAttribute(
                a.list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                hpc as *const std::ffi::c_void,
                std::mem::size_of::<HPCON>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        })?;
        Ok(a)
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

/// Starts `argv` on a new pseudo-console of `cols` x `rows`. `env` is the whole environment of the program.
///
/// `argv[0]` is found the way `CreateProcessW` finds a program named on its command line (the core's directory, the
/// system directories, then the core's `PATH`; `.exe` is added when the name has no extension).
pub fn spawn(argv: &[String], cwd: &Path, env: &[(OsString, OsString)], cols: u16, rows: u16) -> io::Result<Spawned> {
    let (in_read, in_write) = pipe()?;
    let (out_read, out_write) = pipe()?;
    let mut hpc: HPCON = 0;
    hresult(unsafe { CreatePseudoConsole(coord(cols, rows), raw(&in_read), raw(&out_write), 0, &mut hpc) })?;
    let console = Console(hpc);
    // The console host holds its own copies; ours must close, or the output never reaches end-of-file.
    drop(in_read);
    drop(out_write);

    let attrs = Attributes::with_console(hpc)?;
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    // Explicitly invalid handles keep the program from picking up the core's own standard handles instead of the
    // pseudo-console's.
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
    si.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
    si.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
    si.lpAttributeList = attrs.list;

    let mut cmdline: Vec<u16> = winargs::command_line(argv).encode_utf16().chain(std::iter::once(0)).collect();
    let env_block = winargs::env_block(env);
    let cwd_w = wide(cwd.as_os_str());
    let job = Job::new()?;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    check(unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            env_block.as_ptr().cast(),
            cwd_w.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    })?;
    drop(attrs);
    let process = owned(pi.hProcess)?;
    let thread = owned(pi.hThread)?;
    let started = (|| {
        check(unsafe { AssignProcessToJobObject(raw(&job.0), raw(&process)) })?;
        if unsafe { ResumeThread(raw(&thread)) } == u32::MAX {
            return Err(last_error());
        }
        Ok(())
    })();
    drop(thread);
    if let Err(e) = started {
        unsafe { TerminateProcess(raw(&process), KILLED_EXIT_CODE) };
        return Err(e);
    }

    let (tx, rx) = mpsc::channel::<Vec<u8>>(CHUNKS);
    let mut reader = File::from(out_read);
    std::thread::Builder::new().name("pty-read".into()).spawn(move || {
        let mut buf = vec![0u8; READ_SIZE];
        let mut wanted = true;
        loop {
            match reader.read(&mut buf) {
                // End-of-file or a broken pipe: the console host has closed its side.
                Ok(0) | Err(_) => return,
                // Nobody reads any more (the terminal is finished): keep draining until the console host closes the
                // pipe, so closing the pseudo-console never waits on a full pipe.
                Ok(n) => {
                    if wanted && tx.blocking_send(buf[..n].to_vec()).is_err() {
                        wanted = false;
                    }
                }
            }
        }
    })?;

    Ok(Spawned {
        master: Master {
            output: tokio::sync::Mutex::new(Output { rx, chunk: Vec::new(), at: 0 }),
            input: Arc::new(File::from(in_write)),
            console: Mutex::new(Some(console)),
            job,
        },
        child: Child { process: Arc::new(process) },
        pid: pi.dwProcessId,
    })
}

impl Master {
    /// Reads output. 0 means the console host has closed the pipe (the pseudo-console was closed).
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut o = self.output.lock().await;
        if o.at >= o.chunk.len() {
            match o.rx.recv().await {
                Some(c) => {
                    o.chunk = c;
                    o.at = 0;
                }
                None => return Ok(0),
            }
        }
        let n = (o.chunk.len() - o.at).min(buf.len());
        buf[..n].copy_from_slice(&o.chunk[o.at..o.at + n]);
        o.at += n;
        Ok(n)
    }

    pub async fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
        let f = self.input.clone();
        let b = bytes.to_vec();
        tokio::task::spawn_blocking(move || (&*f).write_all(&b)).await.map_err(io::Error::other)?
    }

    /// Sets the size; the console host tells the programs and repaints.
    pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        if let Some(c) = &*self.console.lock().unwrap_or_else(|e| e.into_inner()) {
            hresult(unsafe { ResizePseudoConsole(c.0, coord(cols, rows)) })?;
        }
        Ok(())
    }

    /// The newest process of the terminal's job (see the module documentation).
    pub fn foreground_group(&self) -> Option<i32> {
        self.job.pids().into_iter().filter_map(|pid| created(pid).map(|t| (t, pid))).max().map(|(_, pid)| pid as i32)
    }

    /// Ends the program's processes by `stop`: a hangup closes the pseudo-console, terminate and kill end the job.
    /// False when there was nothing to do.
    pub fn stop(&self, stop: Stop) -> bool {
        match stop {
            Stop::Hangup => self.console.lock().unwrap_or_else(|e| e.into_inner()).take().is_some(),
            Stop::Terminate | Stop::Kill => self.job.terminate(),
        }
    }

    /// The program has ended and its output has gone quiet: close the pseudo-console, so the console host writes what
    /// it still has and closes the output pipe (see the module documentation).
    pub fn program_ended(&self) {
        self.console.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// Creation time of process `pid` (100 ns units), if it can be read.
fn created(pid: u32) -> Option<u64> {
    let h = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }).ok()?;
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
    check(unsafe { GetProcessTimes(raw(&h), &mut c, &mut e, &mut k, &mut u) }).ok()?;
    Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
}

/// Puts this process into a job object of its own that ends every process still in it when the job's last handle
/// closes. The core calls it at its start: every program it starts afterwards is in the job (a terminal's own job is
/// nested in it), and when the core ends in any way, a crash and a kill included, the system closes its handle and ends
/// them all. The counterpart of the session sweep and `PR_SET_PDEATHSIG` on Linux. The handle stays open for the
/// process's whole life and is not inherited.
pub fn end_programs_with_this_process() -> io::Result<()> {
    let job = Job::new()?;
    check(unsafe { AssignProcessToJobObject(raw(&job.0), GetCurrentProcess()) })?;
    std::mem::forget(job);
    Ok(())
}

/// No process groups on Windows: nothing to identify. The job object does what the session sweep does on Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ident;

impl Ident {
    pub fn of(_pid: i32) -> Option<Ident> {
        None
    }

    pub fn pid(&self) -> i32 {
        0
    }

    pub fn alive(&self) -> bool {
        false
    }

    pub fn session(&self) -> Option<i32> {
        None
    }

    pub fn signal(&self, _stop: Stop) -> bool {
        false
    }
}

pub fn session_members(_sid: i32) -> Vec<Ident> {
    Vec::new()
}

pub fn kill_session(_sid: i32, _anchors: &[Ident]) {}

/// Resolves once process `pid` (a program of this core, whose handle the core holds, so the number is not reused)
/// has ended.
pub async fn exited(pid: u32) {
    let Ok(h) = owned(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) }) else { return };
    let _ = tokio::task::spawn_blocking(move || unsafe { WaitForSingleObject(raw(&h), INFINITE) }).await;
}

/// The process `pid` as `terminal.get`'s `foreground`: its image name without `.exe` (so `ssh.exe` reads `ssh`, as on
/// Linux); argv and the working directory stay empty.
pub fn foreground_info(pid: i32) -> Option<Foreground> {
    let h = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid as u32) }).ok()?;
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    check(unsafe { QueryFullProcessImageNameW(raw(&h), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) }).ok()?;
    let path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
    let file = path.file_name()?.to_string_lossy().into_owned();
    let name = match file.len().checked_sub(4) {
        Some(i) if file.is_char_boundary(i) && file[i..].eq_ignore_ascii_case(".exe") => file[..i].to_string(),
        _ => file,
    };
    Some(Foreground { pid: pid as u32, name, argv: Vec::new(), cwd: String::new() })
}

/// How a program ended: (exit code, signal). Windows has no signals.
pub fn exit_parts(status: &std::process::ExitStatus) -> (Option<i32>, Option<i32>) {
    (status.code(), None)
}

/// The program of `terminal.run` without an `argv`: PowerShell 7 (`pwsh.exe`) when it is on the program's `PATH`, else
/// Windows PowerShell from the system directory. `cmd.exe` and anything else is chosen by giving `argv`.
pub fn default_shell(env: &[(OsString, OsString)]) -> String {
    if let Some(path) = winargs::env_get(env, "PATH") {
        for dir in std::env::split_paths(path) {
            let p = dir.join("pwsh.exe");
            if p.is_absolute() && p.is_file() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    let root = winargs::env_get(env, "SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let ps = root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if ps.is_file() {
        return ps.to_string_lossy().into_owned();
    }
    "powershell.exe".into()
}
