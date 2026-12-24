//! POSIX pseudo-terminals (Linux, macOS).

use super::{Foreground, Stop};
use std::ffi::{CString, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;
use tokio::io::unix::AsyncFd;

/// Serialises opening a terminal and starting its program. On macOS `posix_openpt` cannot set close-on-exec and
/// `ptsname` is not thread-safe; with every fork of this process under this lock, no other program can inherit a
/// terminal descriptor in the moment before close-on-exec is set.
static SPAWN: Mutex<()> = Mutex::new(());

/// The core's side of one terminal.
pub struct Master {
    fd: AsyncFd<OwnedFd>,
}

/// The program of a terminal.
pub type Child = tokio::process::Child;

pub struct Spawned {
    pub master: Master,
    pub child: Child,
    pub pid: u32,
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn set_cloexec(fd: libc::c_int) -> io::Result<()> {
    let flags = cvt(unsafe { libc::fcntl(fd, libc::F_GETFD) })?;
    cvt(unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) })?;
    Ok(())
}

fn set_nonblocking(fd: libc::c_int) -> io::Result<()> {
    let flags = cvt(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    cvt(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn slave_name(master: libc::c_int) -> io::Result<CString> {
    let mut buf = vec![0 as libc::c_char; 256];
    let r = unsafe { libc::ptsname_r(master, buf.as_mut_ptr(), buf.len()) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_owned())
}

#[cfg(not(target_os = "linux"))]
fn slave_name(master: libc::c_int) -> io::Result<CString> {
    // Not thread-safe: called only under `SPAWN`.
    let p = unsafe { libc::ptsname(master) };
    if p.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(p) }.to_owned())
}

fn winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 }
}

/// A new terminal: (master, slave), both close-on-exec.
fn open_pair(cols: u16, rows: u16) -> io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(target_os = "linux")]
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::O_RDWR | libc::O_NOCTTY;
    let m = cvt(unsafe { libc::posix_openpt(flags) })?;
    let master = unsafe { OwnedFd::from_raw_fd(m) };
    set_cloexec(m)?;
    cvt(unsafe { libc::grantpt(m) })?;
    cvt(unsafe { libc::unlockpt(m) })?;
    let name = slave_name(m)?;
    let s = cvt(unsafe { libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) })?;
    let slave = unsafe { OwnedFd::from_raw_fd(s) };
    let ws = winsize(cols, rows);
    cvt(unsafe { libc::ioctl(m, libc::TIOCSWINSZ, &ws) })?;
    Ok((master, slave))
}

/// Starts `argv` on a new terminal of `cols` x `rows`, in a new session whose controlling terminal it is. `env` is the
/// whole environment of the program. Call it inside a tokio runtime.
///
/// On Linux the program's leader gets SIGKILL when the core ends in any way, a crash or a SIGKILL included
/// (`PR_SET_PDEATHSIG`). The kernel sends that signal when the *thread* that forked the program ends, not the
/// process, so every program is forked on one thread that lives as long as the process ([`on_spawner_thread`]): a
/// runtime's worker thread may end long before the core does.
#[cfg(target_os = "linux")]
pub fn spawn(argv: &[String], cwd: &Path, env: &[(OsString, OsString)], cols: u16, rows: u16) -> io::Result<Spawned> {
    let runtime = tokio::runtime::Handle::current();
    let (argv, cwd, env) = (argv.to_vec(), cwd.to_path_buf(), env.to_vec());
    on_spawner_thread(move || {
        let _runtime = runtime.enter();
        spawn_here(&argv, &cwd, &env, cols, rows)
    })
}

#[cfg(not(target_os = "linux"))]
pub fn spawn(argv: &[String], cwd: &Path, env: &[(OsString, OsString)], cols: u16, rows: u16) -> io::Result<Spawned> {
    spawn_here(argv, cwd, env, cols, rows)
}

/// Runs `f` on the thread that forks every program of this process, and returns its result.
#[cfg(target_os = "linux")]
fn on_spawner_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    type Job = Box<dyn FnOnce() + Send>;
    static SPAWNER: std::sync::OnceLock<std::sync::mpsc::Sender<Job>> = std::sync::OnceLock::new();
    let jobs = SPAWNER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("partnerit-pty-spawner".into())
            .spawn(move || {
                for job in rx {
                    job();
                }
            })
            .expect("the thread that starts the terminals' programs");
        tx
    });
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    jobs.send(Box::new(move || {
        let _ = tx.send(f());
    }))
    .expect("the spawner thread lives as long as the process");
    rx.recv().expect("the spawner thread answers every job")
}

fn spawn_here(argv: &[String], cwd: &Path, env: &[(OsString, OsString)], cols: u16, rows: u16) -> io::Result<Spawned> {
    let _turn = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(target_os = "linux")]
    // SAFETY: getpid has no preconditions.
    let core = unsafe { libc::getpid() };
    let (master, slave) = open_pair(cols, rows)?;
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave))
        .kill_on_drop(false);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            // An ignored signal stays ignored across exec, and a shell cannot undo that: in a core started with `nohup` or in
            // the background of a script, Ctrl+C would not stop any program in any terminal.
            for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGTERM, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
                if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(io::Error::last_os_error());
                }
            }
            // Standard input is the terminal now; make it the session's controlling terminal.
            #[allow(clippy::useless_conversion)]
            if libc::ioctl(0, libc::TIOCSCTTY.into(), 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            // The leader ends with the core, also when the core is killed. A core that ended before this point
            // would never send the signal, so the program does not start then.
            #[cfg(target_os = "linux")]
            {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != core {
                    return Err(io::Error::other("the core ended while the program was starting"));
                }
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    // The command holds this process's copies of the terminal's other side; they must close, or reading the
    // terminal never ends when the program does.
    drop(cmd);
    let pid = child.id().ok_or_else(|| io::Error::other("the program ended before its pid was read"))?;
    set_nonblocking(master.as_raw_fd())?;
    // SAFETY: the `OwnedFd` is open and stays the same descriptor until the `AsyncFd` drops it.
    let fd = unsafe { AsyncFd::register(master) }.map_err(io::Error::from)?;
    Ok(Spawned { master: Master { fd }, child, pid })
}

impl Master {
    /// Reads output. An error (EIO on Linux) or 0 means no process holds the terminal's other side any more.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|fd| {
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(r) => return r,
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn write_all(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|fd| {
                let n = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => bytes = &bytes[n..],
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
        Ok(())
    }

    /// Sets the size; the kernel sends SIGWINCH to the terminal's foreground process group.
    pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let ws = winsize(cols, rows);
        cvt(unsafe { libc::ioctl(self.fd.get_ref().as_raw_fd(), libc::TIOCSWINSZ, &ws) })?;
        Ok(())
    }

    /// The process group in the foreground of the terminal.
    pub fn foreground_group(&self) -> Option<i32> {
        let g = unsafe { libc::tcgetpgrp(self.fd.get_ref().as_raw_fd()) };
        (g > 0).then_some(g)
    }
}

fn signal_number(stop: Stop) -> libc::c_int {
    match stop {
        Stop::Hangup => libc::SIGHUP,
        Stop::Terminate => libc::SIGTERM,
        Stop::Kill => libc::SIGKILL,
    }
}

/// Sends `stop` to process group `pgid`. False when there is no such group.
pub fn signal_group(pgid: i32, stop: Stop) -> bool {
    pgid > 1 && unsafe { libc::killpg(pgid, signal_number(stop)) } == 0
}

/// One process, exactly: its pid and its start time (clock ticks since boot). A pid can be reused by another
/// process once the first is reaped; the pair cannot (the new process would have to get the same number within the
/// same tick, which takes the kernel cycling through the whole pid space).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ident {
    pid: i32,
    start: u64,
}

/// (state, session, start time) of a process, from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn stat_of(pid: i32) -> Option<(char, i32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The fields after the command name (in parentheses, which may contain spaces) start with field 3, the state;
    // field 6 is the session and field 22 the start time.
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some((f.first()?.chars().next()?, f.get(3)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

impl Ident {
    /// The process that has `pid` now.
    #[cfg(target_os = "linux")]
    pub fn of(pid: i32) -> Option<Ident> {
        stat_of(pid).map(|(_, _, start)| Ident { pid, start })
    }

    /// macOS has no `/proc` (a deliberate difference from the Linux path): the start time is the microseconds since the
    /// epoch from `proc_pidinfo(PROC_PIDTBSDINFO)`. `session_members` and `kill_session` stay empty there, so this
    /// only lets the anchors be recorded.
    #[cfg(target_os = "macos")]
    pub fn of(pid: i32) -> Option<Ident> {
        // SAFETY: `info` is plain data, valid for the stated size; the call writes at most that many bytes.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
        (n == size).then(|| Ident { pid, start: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn of(_pid: i32) -> Option<Ident> {
        None
    }

    /// This very process still exists (a zombie too: it holds its session until it is reaped) and is in `sid`.
    #[cfg(target_os = "linux")]
    fn in_session(&self, sid: i32) -> bool {
        matches!(stat_of(self.pid), Some((_, s, start)) if s == sid && start == self.start)
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// This very process still runs (a zombie does not).
    #[cfg(target_os = "linux")]
    pub fn alive(&self) -> bool {
        matches!(stat_of(self.pid), Some((state, _, start)) if start == self.start && state != 'Z' && state != 'X')
    }

    #[cfg(not(target_os = "linux"))]
    pub fn alive(&self) -> bool {
        Ident::of(self.pid) == Some(*self)
    }

    /// The session this very process is in (Linux; elsewhere `None`).
    #[cfg(target_os = "linux")]
    pub fn session(&self) -> Option<i32> {
        stat_of(self.pid).filter(|(_, _, start)| *start == self.start).map(|(_, sid, _)| sid)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn session(&self) -> Option<i32> {
        None
    }

    /// Sends `stop` to this very process alone, never to another one that got its number. On Linux the process is held
    /// by a pidfd while it is compared, so the number cannot change hands in between (a kernel without pidfds compares
    /// and then signals at once). False when the process is gone or may not be signalled.
    pub fn signal(&self, stop: Stop) -> bool {
        if self.pid <= 1 {
            return false;
        }
        let sig = signal_number(stop);
        #[cfg(target_os = "linux")]
        {
            // SAFETY: plain system calls; the descriptor is owned from the moment it is returned.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid as libc::c_long, 0 as libc::c_long) };
            if fd >= 0 {
                let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
                return self.alive()
                    && unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd() as libc::c_long, sig as libc::c_long, std::ptr::null::<libc::siginfo_t>(), 0 as libc::c_long) } == 0;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
                return false;
            }
        }
        self.alive() && unsafe { libc::kill(self.pid, sig) } == 0
    }

    /// `<pid>:<start>`, the form of the session records (`crate::sessions`).
    pub fn to_text(&self) -> String {
        format!("{}:{}", self.pid, self.start)
    }

    pub fn from_text(text: &str) -> Option<Ident> {
        let (pid, start) = text.split_once(':')?;
        Some(Ident { pid: pid.parse().ok()?, start: start.parse().ok()? })
    }
}

/// Those of `anchors` that are still in session `sid` (Linux; elsewhere none, since nothing can prove it there).
#[cfg(target_os = "linux")]
pub fn still_in_session(sid: i32, anchors: &[Ident]) -> Vec<Ident> {
    anchors.iter().filter(|a| a.in_session(sid)).copied().collect()
}

#[cfg(not(target_os = "linux"))]
pub fn still_in_session(_sid: i32, _anchors: &[Ident]) -> Vec<Ident> {
    Vec::new()
}

/// Every process now in session `sid` (Linux; elsewhere none).
#[cfg(target_os = "linux")]
pub fn session_members(sid: i32) -> Vec<Ident> {
    let Ok(rd) = std::fs::read_dir("/proc") else { return Vec::new() };
    rd.flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()))
        .filter_map(|pid| match stat_of(pid) {
            Some((_, s, start)) if s == sid => Some(Ident { pid, start }),
            _ => None,
        })
        .collect()
}

#[cfg(not(target_os = "linux"))]
pub fn session_members(_sid: i32) -> Vec<Ident> {
    Vec::new()
}

/// Kills every process of session `sid`, a program's session (its background jobs live in other process groups of
/// it), but only while that session is provably still the program's own.
///
/// The danger is a reused number: once the program's leader is reaped and every member of its session has ended,
/// the kernel may give the number `sid` to an unrelated process, which may start a session of its own with that id
/// (any shell or terminal of the user). So the session is swept only while one of `anchors` is still in it: a
/// process known to belong to the program's session (the leader, or a member noted while the leader was still
/// unreaped). A process in a session keeps the session's id in use, and a process cannot rejoin a session it left, so
/// an anchor found in session `sid` proves that the session has been the program's own, never empty, all along;
/// everything found in it is then the program's. Each process is killed only if it is still the same process
/// ([`Ident`]) that was found in the session. With no anchor left, nothing is killed: a leftover may then outlive
/// the core, which is the safe side.
///
/// Linux reads `/proc`; elsewhere this does nothing and the process groups signalled by the caller are all that is
/// ended. A process that left the session with `setsid` is never found, as with the previous core.
#[cfg(target_os = "linux")]
pub fn kill_session(sid: i32, anchors: &[Ident]) {
    if sid <= 1 {
        return;
    }
    let mut known: Vec<Ident> = anchors.to_vec();
    // A few rounds, for processes forked while the sweep runs.
    for _ in 0..4 {
        let members = session_members(sid);
        if members.is_empty() || !known.iter().any(|a| a.in_session(sid)) {
            return;
        }
        // Found in the session before an anchor was seen in it again: the program's.
        for m in &members {
            if m.in_session(sid) {
                unsafe {
                    libc::kill(m.pid, libc::SIGKILL);
                }
            }
        }
        known.extend(members);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn kill_session(_sid: i32, _anchors: &[Ident]) {}

/// Resolves once process `pid` (a child of this process) has ended, without reaping it: until the caller reaps it,
/// its number and its session's id stay in use. Linux waits on a pidfd; elsewhere, or on a kernel without pidfds, a
/// blocking thread waits with `waitid(WNOWAIT)` (not verified on macOS).
pub async fn exited(pid: u32) {
    #[cfg(target_os = "linux")]
    {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long) };
        if fd >= 0 {
            let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
            // SAFETY: the `OwnedFd` is open and stays the same descriptor until the `AsyncFd` drops it.
            if let Ok(a) = unsafe { AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) } {
                while let Ok(mut g) = a.readable().await {
                    if matches!(stat_of(pid as i32), Some(('Z', _, _)) | None) {
                        return;
                    }
                    g.clear_ready();
                }
            }
        }
    }
    let _ = tokio::task::spawn_blocking(move || loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT) };
        if r == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
        }
    })
    .await;
}

/// The foreground process: the leader of the terminal's foreground process group. Linux reads `/proc`; elsewhere
/// only the pid is known (name, argv and cwd stay empty; not verified on macOS).
pub fn foreground_info(pgid: i32) -> Option<Foreground> {
    #[cfg(target_os = "linux")]
    {
        let base = format!("/proc/{pgid}");
        let cmdline = std::fs::read(format!("{base}/cmdline")).ok()?;
        let argv: Vec<String> =
            cmdline.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
        let name = std::fs::read_to_string(format!("{base}/comm")).map(|s| s.trim_end().to_string()).unwrap_or_default();
        let cwd = std::fs::read_link(format!("{base}/cwd")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        Some(Foreground { pid: pgid as u32, name, argv, cwd })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(Foreground { pid: pgid as u32, name: String::new(), argv: Vec::new(), cwd: String::new() })
    }
}

/// The program of `terminal.run` without an `argv`, as the previous core chose it: the `SHELL` of the run's
/// environment, else the core's, else `/bin/sh`; only an absolute path counts.
pub fn default_shell(env: &[(OsString, OsString)]) -> String {
    env.iter()
        .rev()
        .find(|(k, _)| k == "SHELL")
        .map(|(_, v)| v.to_string_lossy().into_owned())
        .or_else(|| std::env::var("SHELL").ok())
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| "/bin/sh".into())
}

/// How a program ended: (exit code, signal).
pub fn exit_parts(status: &std::process::ExitStatus) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    (status.code(), status.signal())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    /// A shell in a session of its own, as the core starts programs (and as the user's own terminals run).
    fn new_session(script: &str) -> Child {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]).stdin(Stdio::null()).stdout(Stdio::null());
        unsafe {
            c.pre_exec(|| if libc::setsid() < 0 { Err(io::Error::last_os_error()) } else { Ok(()) });
        }
        c.spawn().unwrap()
    }

    fn live_members(sid: i32) -> Vec<Ident> {
        session_members(sid).into_iter().filter(|m| matches!(stat_of(m.pid), Some((s, _, _)) if s != 'Z')).collect()
    }

    fn wait_until(mut f: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// Ends a session this test started, by the same proof the core uses, also when an assertion fails.
    struct Cleanup {
        sid: i32,
        anchors: Vec<Ident>,
        child: Option<Child>,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(c) = self.child.as_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
            kill_session(self.sid, &self.anchors);
        }
    }

    /// A signal reaches exactly the process that was identified: not one with the same number and another start.
    #[test]
    fn a_signal_goes_to_the_identified_process_alone() {
        let mut child = new_session("exec sleep 30");
        let me = Ident::of(child.id() as i32).unwrap();
        assert!(me.alive() && wait_until(|| me.session() == Some(me.pid())));
        let other = Ident { pid: me.pid, start: me.start + 1 };
        assert!(!other.alive() && other.session().is_none() && !other.signal(Stop::Kill));
        std::thread::sleep(Duration::from_millis(50));
        assert!(me.alive(), "a process that only has the number was not touched");
        assert!(me.signal(Stop::Terminate) && wait_until(|| !me.alive()));
        child.wait().unwrap();
        assert!(!me.signal(Stop::Kill), "gone");
    }

    /// The number of a finished leader now belongs to an unrelated session leader (a shell or terminal of the user):
    /// the sweep for the finished program must leave it alone.
    #[test]
    fn a_session_that_reuses_a_finished_leaders_number_is_left_alone() {
        let stranger = new_session("exec sleep 30");
        let n = stranger.id() as i32;
        let now = Ident::of(n).expect("the stranger");
        let _cleanup = Cleanup { sid: n, anchors: vec![now], child: Some(stranger) };
        // The program's leader had this number before, and was reaped: same pid, an earlier start.
        let finished_leader = Ident { pid: n, start: now.start - 1 };
        kill_session(n, &[finished_leader]);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(live_members(n), vec![now], "the stranger's session was touched");
    }

    /// The program's leader has ended and been reaped; its background job is still in the session. A member noted
    /// before the reap proves the session is the program's, so the job is killed.
    #[test]
    fn leftovers_are_swept_while_a_noted_member_proves_the_session() {
        let mut leader = new_session("sleep 30 & sleep 0.3");
        let n = leader.id() as i32;
        assert!(wait_until(|| live_members(n).len() >= 3), "the job started");
        // Noted while the leader is an unreaped child: everything in the session is the program's.
        let anchors = session_members(n);
        let _cleanup = Cleanup { sid: n, anchors: anchors.clone(), child: None };
        assert!(leader.wait().unwrap().success());
        let left = live_members(n);
        assert_eq!(left.len(), 1, "only the job is left: {left:?}");
        kill_session(n, &anchors);
        assert!(wait_until(|| live_members(n).is_empty()), "the job survived: {:?}", live_members(n));
    }

    /// Only the reaped leader is known: nothing proves the session is still the program's, so nothing is killed
    /// (the leftover outlives the sweep, the safe side).
    #[test]
    fn without_proof_nothing_is_killed() {
        let mut leader = new_session("sleep 30 & sleep 0.3");
        let n = leader.id() as i32;
        let leader_ident = Ident::of(n).unwrap();
        assert!(wait_until(|| live_members(n).len() >= 3), "the job started");
        let _cleanup = Cleanup { sid: n, anchors: session_members(n), child: None };
        assert!(leader.wait().unwrap().success());
        let left = live_members(n);
        assert_eq!(left.len(), 1);
        kill_session(n, &[leader_ident]);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(live_members(n), left, "a session without proof was swept");
    }

    /// A core started with `nohup` or by a script in the background ignores signals; its terminals' programs do not.
    #[tokio::test]
    async fn an_interrupt_ends_a_program_also_when_the_core_ignores_it() {
        use std::os::unix::process::ExitStatusExt;
        // SAFETY: only the disposition of the signal changes, and it is put back below.
        let old = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        let argv: Vec<String> = ["sh", "-c", "kill -INT $$; sleep 1"].map(String::from).to_vec();
        let env = [("PATH".into(), std::env::var_os("PATH").unwrap_or_default())];
        let r = spawn(&argv, Path::new("/"), &env, 80, 24);
        let status = r.unwrap().child.wait().await.unwrap();
        // SAFETY: as above.
        unsafe { libc::signal(libc::SIGINT, old) };
        assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?}");
    }
}
