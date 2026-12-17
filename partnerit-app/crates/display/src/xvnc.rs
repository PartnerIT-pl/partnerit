//! The Linux source: TigerVNC `Xvnc`, as spike 9.16a measured it.
//!
//! Each display lives in its own private directory (0700):
//! - `xauth`: the cookie, written BEFORE the server starts (an empty `-auth` file means no access control). The display
//!   number is not known before the start, so the entry is a wildcard one (family 65535, empty address and number,
//!   `MIT-MAGIC-COOKIE-1`, 16 random bytes), created with `O_EXCL` and mode 0600. X clients with `XAUTHORITY` set to
//!   it match it for any display number;
//! - `rfb.sock`: the RFB socket (mode 0600), the only way to the pixels; no RFB port and no X TCP port (`-rfbport -1`,
//!   `-nolisten tcp`), and `-SecurityTypes None`, because only the account can reach the socket;
//! - `xvnc.log`: the server's output;
//! - `pid`: the server's pid and start time, so a later run of the core can stop a server this one left.
//!
//! The server is started with `-displayfd 3` and reports its display number through a pipe as soon as it accepts
//! clients (46 to 68 ms in the spike); only then do programs get `DISPLAY=:<n>` and `XAUTHORITY=<dir>/xauth`. It runs in
//! a session of its own, so a signal meant for the core's terminal does not reach it; the core stops it with SIGTERM
//! (and SIGKILL after a grace time) and removes the directory. It is tied to the core's life as well: on Linux the
//! server asks for SIGKILL when the thread that started it ends (`PR_SET_PDEATHSIG`), and that thread lives as long as
//! the display does, so a core that is killed or panics does not leave its server running until the next start's sweep.
//!
//! The X sockets (`/tmp/.X11-unix/X<n>` and its abstract twin) cannot be moved into the private directory: Xvnc has no
//! option for it. Other accounts of a shared computer see them by name; only the cookie keeps them out.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::{Endpoint, RfbSource, RunningDisplay, StartError, StartRequest, WindowsLook, START_LIMIT};

/// The names the TigerVNC X server is installed under (Debian's `Xvnc` is a link to `Xtigervnc`).
const NAMES: &[&str] = &["Xvnc", "Xtigervnc"];
/// Where it is looked for when it is not on `PATH` (a core started detached may have a short `PATH`).
const FIXED_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin", "/usr/sbin", "/opt/TigerVNC/bin"];
const HINT: &str = "install the TigerVNC server package (tigervnc-standalone-server on Debian and Ubuntu, tigervnc-server on Fedora and RHEL, tigervnc on Arch)";

const SOCKET: &str = "rfb.sock";
const COOKIE: &str = "xauth";
const LOG: &str = "xvnc.log";
const PID: &str = "pid";

/// How long a stopped server gets after SIGTERM before SIGKILL.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// How long the RFB socket may take to appear after the server reported its number.
const SOCKET_WAIT: Duration = Duration::from_secs(2);

/// The `Xvnc` source.
#[derive(Debug, Clone, Default)]
pub struct XvncSource {
    /// The server program, when the caller names it; otherwise it is looked for ([`find_xvnc`]) at every start.
    program: Option<PathBuf>,
}

impl XvncSource {
    pub fn new() -> XvncSource {
        XvncSource { program: None }
    }

    /// A source that runs `program` (tests).
    pub fn with_program(program: impl Into<PathBuf>) -> XvncSource {
        XvncSource { program: Some(program.into()) }
    }

    fn program(&self) -> Result<PathBuf, StartError> {
        match &self.program {
            Some(p) if is_executable(p) => Ok(p.clone()),
            Some(_) => Err(StartError::NotInstalled { program: "Xvnc", hint: HINT }),
            None => find_xvnc(std::env::var_os("PATH").as_deref()).ok_or(StartError::NotInstalled { program: "Xvnc", hint: HINT }),
        }
    }
}

fn is_executable(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The TigerVNC X server: on `path` (absolute entries only), else in the usual directories.
pub fn find_xvnc(path: Option<&OsStr>) -> Option<PathBuf> {
    let on_path = path.into_iter().flat_map(std::env::split_paths).filter(|d| d.is_absolute());
    let dirs: Vec<PathBuf> = on_path.chain(FIXED_DIRS.iter().map(PathBuf::from)).collect();
    dirs.iter().flat_map(|d| NAMES.iter().map(move |n| d.join(n))).find(|p| is_executable(p))
}

impl RfbSource for XvncSource {
    fn kind(&self) -> &'static str {
        "xvnc"
    }

    fn check(&self) -> Result<(), StartError> {
        self.program().map(|_| ())
    }

    fn start(&self, request: &StartRequest<'_>) -> Result<Box<dyn RunningDisplay>, StartError> {
        let program = self.program()?;
        let dir = request.dir;
        let failed = |what: &str, e: std::io::Error| StartError::Failed(format!("{what} {}: {e}", dir.display()));
        fresh_private_dir(dir).map_err(|e| failed("the directory", e))?;
        let started = start_in(&program, request);
        if started.is_err() {
            let _ = fs::remove_dir_all(dir);
        }
        started
    }

    fn sweep(&self, root: &Path) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(root) else { return Vec::new() };
        let mut removed = Vec::new();
        for e in entries.flatten() {
            let dir = e.path();
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if let Some(server) = fs::read_to_string(dir.join(PID)).ok().and_then(|t| ServerId::parse(&t)) {
                if server.is_xvnc() {
                    terminate(server.pid, || server.is_xvnc());
                }
            }
            if fs::remove_dir_all(&dir).is_ok() {
                removed.push(dir);
            }
        }
        removed
    }
}

/// Makes `dir` anew, private: whatever an earlier display left there is removed first.
fn fresh_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.exists() {
        fs::remove_dir_all(dir)?;
    }
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    fs::create_dir(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// The wildcard cookie entry of an Xauthority file (family 65535, empty address, empty display number).
fn cookie_entry(cookie: &[u8; 16]) -> Vec<u8> {
    const NAME: &[u8] = b"MIT-MAGIC-COOKIE-1";
    let mut rec = Vec::with_capacity(8 + NAME.len() + 2 + cookie.len());
    rec.extend_from_slice(&0xFFFFu16.to_be_bytes()); // FamilyWild
    rec.extend_from_slice(&0u16.to_be_bytes()); // address: empty
    rec.extend_from_slice(&0u16.to_be_bytes()); // display number: empty
    rec.extend_from_slice(&(NAME.len() as u16).to_be_bytes());
    rec.extend_from_slice(NAME);
    rec.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
    rec.extend_from_slice(cookie);
    rec
}

fn write_cookie(path: &Path) -> Result<(), StartError> {
    let mut cookie = [0u8; 16];
    getrandom::fill(&mut cookie).map_err(|e| StartError::Failed(format!("no random cookie: {e}")))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| StartError::Failed(format!("the cookie file {}: {e}", path.display())))?;
    let written = f.write_all(&cookie_entry(&cookie)).and_then(|_| f.sync_all());
    cookie.fill(0);
    written.map_err(|e| StartError::Failed(format!("the cookie file {}: {e}", path.display())))
}

fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` has room for the two descriptors `pipe2` writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just made and are owned by nobody else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn start_in(program: &Path, request: &StartRequest<'_>) -> Result<Box<dyn RunningDisplay>, StartError> {
    let dir = request.dir;
    let (socket, cookie, log) = (dir.join(SOCKET), dir.join(COOKIE), dir.join(LOG));
    write_cookie(&cookie)?;
    fn io(what: &'static str) -> impl Fn(std::io::Error) -> StartError {
        move |e| StartError::Failed(format!("{what}: {e}"))
    }
    let out = OpenOptions::new().append(true).create(true).mode(0o600).open(&log).map_err(io("the log file"))?;
    let err = out.try_clone().map_err(io("the log file"))?;
    let (read, write) = pipe().map_err(io("the pipe of -displayfd"))?;
    let write_fd = write.as_raw_fd();
    let geometry = format!("{}x{}", request.width.max(64), request.height.max(64));
    let mut cmd = Command::new(program);
    cmd.arg("-displayfd")
        .arg("3")
        .arg("-auth")
        .arg(&cookie)
        .args(["-nolisten", "tcp", "-rfbport", "-1", "-rfbunixpath"])
        .arg(&socket)
        .args(["-SecurityTypes", "None", "-geometry", &geometry, "-depth", "24", "-noreset", "-desktop", request.name])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .current_dir(dir);
    // SAFETY: only async-signal-safe calls between fork and exec: the pipe's write end becomes descriptor 3 without
    // close-on-exec, the server gets a session of its own and, on Linux, asks to be killed with its parent thread.
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "linux")]
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if write_fd == 3 {
                if libc::fcntl(3, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(write_fd, 3) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            libc::setsid();
            Ok(())
        });
    }
    // The parent-death signal follows the THREAD that forked the server, not the process: a thread of a pool that ends
    // after it has been idle would kill the server. So a thread of its own forks it and waits until the display ends
    // (its sender is dropped by `stop` or with the display); the thread ends at the latest with the process.
    let (spawned_tx, spawned_rx) = std::sync::mpsc::channel();
    let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("xvnc-parent".into())
        .spawn(move || {
            let spawned = cmd.spawn();
            let started = spawned.is_ok();
            let _ = spawned_tx.send(spawned);
            if started {
                let _ = hold_rx.recv();
            }
        })
        .map_err(io("the thread that starts the server"))?;
    let spawned = spawned_rx.recv().map_err(|_| StartError::Failed("the thread that starts the server ended".into()))?;
    let mut child = spawned.map_err(|e| StartError::Failed(format!("{}: {e}", program.display())))?;
    drop(write);
    let number = match read_number(&read, START_LIMIT).and_then(|n| wait_for(&socket, SOCKET_WAIT).map(|_| n)) {
        Ok(n) => n,
        Err(why) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(StartError::Failed(with_log(&why, &log)));
        }
    };
    if let Some(id) = ServerId::of(child.id()) {
        let _ = fs::write(dir.join(PID), id.to_text());
    }
    Ok(Box::new(Display { number, dir: dir.to_path_buf(), socket, cookie, child: Mutex::new(Some(child)), _parent: Mutex::new(Some(hold_tx)) }))
}

/// The display number the server writes to its `-displayfd` (digits and a newline).
fn read_number(read: &OwnedFd, limit: Duration) -> Result<u32, String> {
    let deadline = Instant::now() + limit;
    let mut text = Vec::new();
    // SAFETY: the descriptor stays owned by `read`; the file is forgotten, not closed, below.
    let mut file = unsafe { File::from_raw_fd(read.as_raw_fd()) };
    let result = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break Err(format!("the server did not report its display number within {} s", limit.as_secs()));
        }
        let mut pfd = libc::pollfd { fd: read.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid `pollfd`.
        let n = unsafe { libc::poll(&mut pfd, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break Err(format!("waiting for the display number: {e}"));
        }
        if n == 0 {
            continue;
        }
        let mut buf = [0u8; 32];
        match file.read(&mut buf) {
            Ok(0) => break Err("the server ended before it reported its display number".into()),
            Ok(k) => {
                text.extend_from_slice(&buf[..k]);
                if let Some(end) = text.iter().position(|b| *b == b'\n') {
                    break std::str::from_utf8(&text[..end])
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                        .ok_or_else(|| "the server reported a display number that is not a number".to_string());
                }
                if text.len() > 16 {
                    break Err("the server reported a display number that is not a number".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break Err(format!("reading the display number: {e}")),
        }
    };
    std::mem::forget(file);
    result
}

fn wait_for(path: &Path, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    while !path.exists() {
        if Instant::now() >= deadline {
            return Err(format!("the RFB socket {} did not appear", path.display()));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// `why`, with the last lines of the server's log (its own messages: no secret is in them).
fn with_log(why: &str, log: &Path) -> String {
    let text = fs::read_to_string(log).unwrap_or_default();
    let tail: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).rev().take(3).collect();
    if tail.is_empty() {
        return why.to_string();
    }
    let tail: String = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
    let tail: String = tail.chars().take(400).collect();
    format!("{why} (Xvnc: {tail})")
}

/// A server process identified exactly: its pid and its start time (field 22 of `/proc/<pid>/stat`), so a reused pid
/// is never taken for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ServerId {
    pid: u32,
    start: u64,
}

impl ServerId {
    fn of(pid: u32) -> Option<ServerId> {
        start_time(pid).map(|start| ServerId { pid, start })
    }

    fn parse(text: &str) -> Option<ServerId> {
        let mut it = text.split_whitespace();
        Some(ServerId { pid: it.next()?.parse().ok()?, start: it.next()?.parse().ok()? })
    }

    fn to_text(self) -> String {
        format!("{} {}\n", self.pid, self.start)
    }

    /// The same process is alive and is an Xvnc.
    fn is_xvnc(&self) -> bool {
        start_time(self.pid) == Some(self.start)
            && fs::read_to_string(format!("/proc/{}/comm", self.pid)).is_ok_and(|c| NAMES.contains(&c.trim()))
    }
}

/// The start time of a live (not zombie) process.
fn start_time(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may contain spaces: fields are counted after the last `)`.
    let rest = &text[text.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if matches!(fields.first(), Some(&"Z") | Some(&"X")) {
        return None;
    }
    fields.get(19)?.parse().ok()
}

/// SIGTERM, a grace time while `alive` holds, then SIGKILL.
fn terminate(pid: u32, alive: impl Fn() -> bool) {
    let Ok(pid) = libc::pid_t::try_from(pid) else { return };
    // SAFETY: plain system calls on a pid checked by the caller.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let deadline = Instant::now() + STOP_GRACE;
    while alive() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    if alive() {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

/// One running `Xvnc`.
struct Display {
    number: u32,
    dir: PathBuf,
    socket: PathBuf,
    cookie: PathBuf,
    /// Taken by the stop.
    child: Mutex<Option<Child>>,
    /// Keeps the thread that forked the server alive (see `start_in`); dropped by the stop or with the display.
    _parent: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl RunningDisplay for Display {
    fn label(&self) -> String {
        format!(":{}", self.number)
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint::Unix(self.socket.clone())
    }

    fn child_env(&self) -> Vec<(String, String)> {
        vec![("DISPLAY".into(), self.label()), ("XAUTHORITY".into(), self.cookie.to_string_lossy().into_owned())]
    }

    fn alive(&self) -> bool {
        let mut child = self.child.lock().unwrap_or_else(|p| p.into_inner());
        child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }

    fn resize(&self, width: u16, height: u16) -> Result<(), String> {
        resize_with(Path::new(XRANDR), &self.label(), &self.cookie, width, height)
    }

    fn look_at_windows(&self) -> WindowsLook {
        let Some(out) = Command::new(XWININFO)
            .args(["-root", "-tree"])
            .env("DISPLAY", self.label())
            .env("XAUTHORITY", &self.cookie)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
        else {
            return WindowsLook::Unknown;
        };
        extent_of_tree(&String::from_utf8_lossy(&out.stdout)).map_or(WindowsLook::None, |(w, h)| WindowsLook::Extent(w, h))
    }

    fn stop(&self) {
        let child = self.child.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(mut child) = child {
            if matches!(child.try_wait(), Ok(None)) {
                let child = Mutex::new(child);
                let pid = child.lock().unwrap_or_else(|p| p.into_inner()).id();
                terminate(pid, || matches!(child.lock().unwrap_or_else(|p| p.into_inner()).try_wait(), Ok(None)));
                let mut child = child.into_inner().unwrap_or_else(|p| p.into_inner());
                let _ = child.wait();
            }
        }
        self._parent.lock().unwrap_or_else(|p| p.into_inner()).take();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The window lister, found on `PATH` (the package `x11-utils` on Debian and Ubuntu).
const XWININFO: &str = "xwininfo";
/// The smallest side of a top-level window that counts as a program's window: the helper windows toolkits keep
/// (1x1 or 10x10) are not.
const MIN_WINDOW_SIDE: u32 = 16;

/// The right and bottom edges of the top-level windows in the output of `xwininfo -root -tree`: those lines are the
/// root's children, indented by five spaces, and end with the window's geometry (`420x260+0+0`) and its absolute
/// position (`+0+0`). Windows with a side below [`MIN_WINDOW_SIDE`] and the parts left of or above the origin do not
/// count. `None` when no window counts.
pub fn extent_of_tree(tree: &str) -> Option<(u16, u16)> {
    let (mut right, mut bottom) = (0i64, 0i64);
    for line in tree.lines() {
        let Some(rest) = line.strip_prefix("     ").filter(|r| r.starts_with("0x")) else { continue };
        let mut tokens = rest.split_whitespace().rev();
        let (Some(_position), Some(geometry)) = (tokens.next(), tokens.next()) else { continue };
        let Some((w, h, x, y)) = parse_geometry(geometry) else { continue };
        if w < MIN_WINDOW_SIDE || h < MIN_WINDOW_SIDE {
            continue;
        }
        right = right.max(i64::from(x.max(0)) + i64::from(w));
        bottom = bottom.max(i64::from(y.max(0)) + i64::from(h));
    }
    (right > 0 && bottom > 0).then(|| (u16::try_from(right).unwrap_or(u16::MAX), u16::try_from(bottom).unwrap_or(u16::MAX)))
}

/// `420x260+0+0` or `100x80-5+10`: width, height, x, y.
fn parse_geometry(text: &str) -> Option<(u32, u32, i32, i32)> {
    let (size, position) = text.split_at(text.find(['+', '-'])?);
    let (w, h) = size.split_once('x')?;
    let sign_at = position[1..].find(['+', '-'])? + 1;
    let (x, y) = position.split_at(sign_at);
    Some((w.parse().ok()?, h.parse().ok()?, x.parse().ok()?, y.parse().ok()?))
}

/// The RandR client, found on `PATH` (the package `x11-xserver-utils` on Debian and Ubuntu).
const XRANDR: &str = "xrandr";
/// The output of the TigerVNC server's screen.
const OUTPUT: &str = "VNC-0";
/// The smallest side of a desktop the core sets (the start's own minimum).
pub const MIN_SIDE: u16 = 64;

/// Sets the screen size with RandR (`xrandr`, spike 9.16a): a mode of the wanted size is added to the output and
/// selected, and the server sends the new size to its RFB clients. The core is an X client of its own display. After
/// the first request for a size its mode exists, so a failed `--newmode` is not a failure; `--addmode` tells.
fn resize_with(xrandr: &Path, display: &str, cookie: &Path, width: u16, height: u16) -> Result<(), String> {
    if width < MIN_SIDE || height < MIN_SIDE {
        return Err(format!("the size {width}x{height} is below the smallest desktop ({MIN_SIDE}x{MIN_SIDE})"));
    }
    let (w, h) = (u32::from(width), u32::from(height));
    let mode = format!("pit-{w}x{h}");
    let run = |args: &[String]| -> Result<std::process::Output, String> {
        Command::new(xrandr)
            .args(args)
            .env("DISPLAY", display)
            .env("XAUTHORITY", cookie)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{}: {e}", xrandr.display()))
    };
    let text = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).trim().to_string();
    // The timings only have to be valid: the server has no real scan-out.
    let newmode: Vec<String> = ["--newmode", &mode, "25.0"]
        .iter()
        .map(|s| s.to_string())
        .chain([w, w + 8, w + 16, w + 32, h, h + 3, h + 8, h + 15].iter().map(|n| n.to_string()))
        .collect();
    run(&newmode)?;
    let added = run(&["--addmode".into(), OUTPUT.into(), mode.clone()])?;
    if !added.status.success() {
        return Err(format!("xrandr --addmode: {}", text(&added)));
    }
    let set = run(&["--output".into(), OUTPUT.into(), "--mode".into(), mode])?;
    if !set.status.success() {
        return Err(format!("xrandr --output: {}", text(&set)));
    }
    Ok(())
}

impl Drop for Display {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extent_is_the_bounding_box_of_the_top_level_windows_without_helper_windows() {
        let tree = "\nxwininfo: Window id: 0x44 (the root window) (has no name)\n\n  Root window id: 0x44 (the root window) (has no name)\n  Parent window id: 0x0 (none)\n     3 children:\n     0x200002 \"PartnerIT test button\": (\"x\" \"X\")  300x200+0+0  +0+0\n        1 child:\n        0x200003 (has no name): ()  900x900+5+5  +5+5\n     0x600001 (has no name): ()  10x10+700+700  +700+700\n     0x800002 \"A dialog\": (\"d\" \"D\")  150x120+200-30  +200-30\n";
        // The dialog's top edge is above the origin: only its part inside the desktop counts. The 10x10 helper window
        // and the child of the first window do not count.
        assert_eq!(extent_of_tree(tree), Some((350, 200)));
        assert_eq!(extent_of_tree("     1 child:\n     0x1 (has no name): ()  1x1+0+0  +0+0\n"), None);
        assert_eq!(extent_of_tree(""), None);
    }

    #[test]
    fn a_geometry_is_read_with_signed_positions() {
        assert_eq!(parse_geometry("420x260+0+0"), Some((420, 260, 0, 0)));
        assert_eq!(parse_geometry("100x80-5+10"), Some((100, 80, -5, 10)));
        assert_eq!(parse_geometry("100x80"), None);
        assert_eq!(parse_geometry("nonsense"), None);
    }

    #[test]
    fn the_cookie_is_a_wildcard_entry_for_any_display_number() {
        let rec = cookie_entry(&[7u8; 16]);
        assert_eq!(&rec[..2], &[0xFF, 0xFF], "FamilyWild");
        assert_eq!(&rec[2..6], &[0, 0, 0, 0], "an empty address and an empty display number");
        assert_eq!(&rec[6..8], &[0, 18]);
        assert_eq!(&rec[8..26], b"MIT-MAGIC-COOKIE-1");
        assert_eq!(&rec[26..28], &[0, 16]);
        assert_eq!(&rec[28..], &[7u8; 16]);
    }

    #[test]
    fn the_cookie_file_is_new_and_owner_only() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("xauth");
        write_cookie(&p).unwrap();
        let meta = fs::metadata(&p).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 44);
        assert!(write_cookie(&p).is_err(), "an existing file is never reused");
    }

    #[test]
    fn xvnc_is_found_on_path_or_reported_missing() {
        let d = tempfile::tempdir().unwrap();
        let fake = d.path().join("Xtigervnc");
        fs::write(&fake, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths([d.path()]).unwrap();
        assert_eq!(find_xvnc(Some(&path)), Some(fake));
        let missing = XvncSource::with_program(d.path().join("no-such-xvnc"));
        let e = missing.check().unwrap_err();
        assert_eq!(e.code(), "display_source_missing");
        assert!(e.to_string().contains("TigerVNC"), "{e}");
    }

    #[test]
    fn a_server_that_ends_at_once_is_a_failed_start_with_its_message() {
        let d = tempfile::tempdir().unwrap();
        let fake = d.path().join("Xvnc");
        fs::write(&fake, "#!/bin/sh\necho 'fatal: no screens here' >&2\nexit 1\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let dir = d.path().join("displays").join("one");
        let e = XvncSource::with_program(&fake).start(&StartRequest { dir: &dir, name: "test", width: 640, height: 480, person: false }).err().unwrap();
        assert_eq!(e.code(), "display_start_failed");
        assert!(e.to_string().contains("no screens here"), "{e}");
        assert!(!dir.exists(), "the directory of a failed start is removed");
    }

    #[test]
    fn a_display_number_is_read_up_to_the_newline() {
        let (r, w) = pipe().unwrap();
        let mut f = File::from(w);
        f.write_all(b"17\n").unwrap();
        assert_eq!(read_number(&r, Duration::from_secs(1)), Ok(17));
        let (r, w) = pipe().unwrap();
        drop(w);
        assert!(read_number(&r, Duration::from_secs(1)).unwrap_err().contains("ended"));
        let (r, _w) = pipe().unwrap();
        assert!(read_number(&r, Duration::from_millis(50)).unwrap_err().contains("within"));
    }

    #[test]
    fn a_pid_record_round_trips_and_names_only_a_live_xvnc() {
        let me = ServerId::of(std::process::id()).unwrap();
        assert_eq!(ServerId::parse(&me.to_text()), Some(me));
        assert!(!me.is_xvnc(), "the test process is not an Xvnc");
        assert!(!ServerId { pid: me.pid, start: me.start + 1 }.is_xvnc());
    }
}
