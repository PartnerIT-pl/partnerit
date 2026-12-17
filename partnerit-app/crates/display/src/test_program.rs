//! Test-only (feature `test-program`): a small X program for the tests of the display sessions, so that they need no
//! installed X tool. A test binary runs itself again as the program ([`command`]); its test [`HELPER`] calls
//! [`run_if_asked`], which does nothing in an ordinary run.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt as _, CreateWindowAux, WindowClass};

/// What the program does, as words separated by commas: `window` (a red window of 240x160 at the top left), `small`
/// (a helper window of 10x10), `splash` (a window, gone after 1 s, and another one after another 1.5 s), `once` (a window
/// for 1.5 s, then the program ends), none of them: a client without a window; `stubborn`: the program ignores SIGHUP and
/// SIGTERM and goes on when its display is lost.
pub const WHAT: &str = "PARTNERIT_TEST_X_PROGRAM";
/// A file the program writes its pid to once its windows are there.
pub const PID: &str = "PARTNERIT_TEST_X_PID";
/// The name of the test that calls [`run_if_asked`], in every test binary that uses [`command`].
pub const HELPER: &str = "the_x_program_helper";

/// The arguments that run the helper test alone; `module` is the path of the module it is in (empty for none).
pub fn helper_args(module: &str) -> Vec<String> {
    let name = if module.is_empty() { HELPER.to_string() } else { format!("{module}::{HELPER}") };
    vec!["--exact".into(), name, "--nocapture".into(), "--test-threads=1".into()]
}

/// This test binary as an X program on the display of `env`; `pid` is the file it reports its pid in.
pub fn command(module: &str, what: &str, env: &[(String, String)], pid: &Path) -> Command {
    let mut c = Command::new(std::env::current_exe().expect("the test's own file"));
    c.args(helper_args(module)).envs(env.iter().map(|(k, v)| (k, v))).env(WHAT, what).env(PID, pid);
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    c
}

/// The same as a shell command line, for a program that a tool starts.
pub fn shell_command(module: &str, what: &str, pid: &Path) -> String {
    let exe = std::env::current_exe().expect("the test's own file");
    format!("{WHAT}={what} {PID}={} exec {} {}", pid.display(), exe.display(), helper_args(module).join(" "))
}

/// The pid the program wrote, waited for.
pub fn wait_pid(file: &Path) -> i32 {
    for _ in 0..200 {
        if let Some(pid) = std::fs::read_to_string(file).ok().and_then(|t| t.trim().parse().ok()) {
            return pid;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the X program did not report its pid in {}", file.display());
}

/// Runs the program and ends the process, when the environment asks for it.
pub fn run_if_asked() {
    let Ok(what) = std::env::var(WHAT) else { return };
    let has = |w: &str| what.split(',').any(|x| x == w);
    if has("stubborn") {
        // SAFETY: plain system calls.
        unsafe {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
    }
    let end = run(&has);
    if has("stubborn") {
        std::thread::sleep(Duration::from_secs(120));
    }
    std::process::exit(if end.is_ok() { 0 } else { 1 });
}

fn run(has: &dyn Fn(&str) -> bool) -> Result<(), Box<dyn std::error::Error>> {
    let (x, screen) = x11rb::connect(None)?;
    let s = &x.setup().roots[screen];
    let open = |w: u16, h: u16| -> Result<u32, Box<dyn std::error::Error>> {
        let id = x.generate_id()?;
        x.create_window(x11rb::COPY_DEPTH_FROM_PARENT, id, s.root, 0, 0, w, h, 0, WindowClass::INPUT_OUTPUT, x11rb::COPY_FROM_PARENT, &CreateWindowAux::new().background_pixel(0xff0000))?;
        x.map_window(id)?.check()?;
        Ok(id)
    };
    let mut first = None;
    if has("window") || has("splash") || has("once") {
        first = Some(open(240, 160)?);
    }
    if has("small") {
        open(10, 10)?;
    }
    if let Some(file) = std::env::var_os(PID) {
        std::fs::write(file, std::process::id().to_string())?;
    }
    if has("once") {
        std::thread::sleep(Duration::from_millis(1500));
        return Ok(());
    }
    if let (true, Some(w)) = (has("splash"), first) {
        std::thread::sleep(Duration::from_secs(1));
        x.destroy_window(w)?.check()?;
        std::thread::sleep(Duration::from_millis(1500));
        open(240, 160)?;
    }
    // Until the display is lost.
    loop {
        x.wait_for_event()?;
    }
}
