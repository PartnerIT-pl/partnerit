//! The Xvnc source against the TigerVNC `Xvnc` of this computer: the display starts on its private socket with no TCP
//! port, only a client with the cookie gets in, the stop ends the server and removes its directory, and the sweep of a
//! later run stops a server a killed core left. Without `Xvnc` (or `xsetroot` for the cookie check) the test prints
//! SKIP and passes. The core chooses a free display number of 100 and above: nobody's own display is touched.
#![cfg(target_os = "linux")]

use partnerit_display::{find_xvnc, test_program, Endpoint, Look, RfbSource, RunningDisplay, StartRequest, WindowsLook, XvncSource};
use partnerit_pty::pty::{Ident, Stop};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn xvnc() -> Option<XvncSource> {
    match find_xvnc(std::env::var_os("PATH").as_deref()) {
        Some(p) => Some(XvncSource::with_program(p)),
        None => {
            println!("SKIP: Xvnc (TigerVNC) is not installed on this computer");
            None
        }
    }
}

fn which(name: &str) -> bool {
    Command::new("sh").args(["-c", &format!("command -v {name}")]).stdout(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// `xsetroot` with only the given variables: whether the X server let it in.
fn xsetroot(env: &[(String, String)]) -> bool {
    let mut cmd = Command::new("xsetroot");
    cmd.arg("-solid").arg("#204060").env_clear().stdout(Stdio::null()).stderr(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.status().is_ok_and(|s| s.success())
}

#[test]
fn a_display_runs_on_its_private_socket_takes_only_its_cookie_and_stops_cleanly() {
    let Some(source) = xvnc() else { return };
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("display-test");
    let t = Instant::now();
    let display = source.start(&StartRequest { dir: &dir, name: "PartnerIT test", width: 640, height: 480, person: false }).unwrap();
    println!("started {} in {:?}", display.label(), t.elapsed());
    assert!(display.alive());
    let Endpoint::Unix(socket) = display.endpoint();
    assert!(socket.starts_with(&dir));
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let meta = std::fs::metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o077, 0, "the RFB socket is the account's only");
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);

    let env = display.child_env();
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(get("DISPLAY"), Some(display.label()));
    assert_eq!(get("XAUTHORITY").map(std::path::PathBuf::from), Some(dir.join("xauth")));

    if which("xsetroot") {
        let display_only: Vec<(String, String)> =
            vec![("DISPLAY".into(), display.label()), ("XAUTHORITY".into(), root.path().join("no-cookie").to_string_lossy().into_owned())];
        assert!(!xsetroot(&display_only), "a client without the cookie is refused");
        assert!(xsetroot(&env), "a client with the display's variables gets in");
    } else {
        println!("SKIP of the cookie check: xsetroot is not installed");
    }

    display.stop();
    assert!(!display.alive());
    assert!(!dir.exists(), "the stop removes the directory");
    display.stop();
}

/// A shell keeps `DISPLAY` after its display ended: the number then leads to nobody, and nobody else can take it.
#[test]
fn the_number_of_an_ended_display_stays_taken() {
    let Some(source) = xvnc() else { return };
    let root = tempfile::tempdir().unwrap();
    let start = |name: &str| {
        let dir = root.path().join(name);
        source.start(&StartRequest { dir: &dir, name: "PartnerIT test", width: 640, height: 480, person: false }).unwrap()
    };
    let first = start("one");
    let number: u16 = first.label()[1..].parse().unwrap();
    assert!(number >= 100, "not a number of the person's own desktop: {number}");
    let env = first.child_env();
    let path = format!("/tmp/.X11-unix/X{number}");
    first.stop();
    use std::os::linux::net::SocketAddrExt;
    let name = std::os::unix::net::SocketAddr::from_abstract_name(&path).unwrap();
    assert!(std::os::unix::net::UnixListener::bind_addr(&name).is_err(), "the abstract name");
    assert!(std::os::unix::net::UnixListener::bind(&path).is_err(), "the socket file");
    assert!(std::net::TcpListener::bind(("127.0.0.1", 6000 + number)).is_err(), "the port libxcb tries last");
    if which("xsetroot") {
        assert!(!xsetroot(&env));
    }
    assert!(first.resize(800, 600).is_err());
    let second = start("two");
    assert_ne!(second.label(), first.label());
    second.stop();
}

/// The X program of the tests below: this test binary run again. It does nothing in an ordinary run.
#[test]
fn the_x_program_helper() {
    test_program::run_if_asked();
}

/// Looks until `good` holds; the last look.
fn look_until(display: &dyn RunningDisplay, good: impl Fn(&Look) -> bool) -> Look {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let look = display.look();
        if good(&look) || Instant::now() > deadline {
            return look;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_look_tells_the_windows_and_the_processes_they_belong_to() {
    let Some(source) = xvnc() else { return };
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("display-look");
    let display = source.start(&StartRequest { dir: &dir, name: "PartnerIT test", width: 640, height: 480, person: false }).unwrap();
    assert!(display.can_look());
    let env = display.child_env();
    let start = |what: &str| {
        let file = root.path().join(format!("{what}.pid"));
        let child = test_program::command("", what, &env, &file).spawn().unwrap();
        let pid = test_program::wait_pid(&file);
        assert_eq!(pid, child.id() as i32);
        (child, pid)
    };
    let nothing = Look { windows: WindowsLook::None, programs: vec![] };
    assert_eq!(display.look(), nothing, "an empty display: the look's own connection is no program");

    // A client without a window and one with a helper window of 10x10 do not count.
    let (mut quiet, _) = start("none");
    let (mut small, _) = start("small");
    assert_eq!(display.look(), nothing);

    let (mut program, pid) = start("window");
    let look = display.look();
    assert_eq!(look.windows, WindowsLook::Extent(240, 160));
    assert_eq!(look.programs.len(), 1, "{look:?}");
    assert_eq!(look.programs[0].process, Ident::of(pid), "the program's pid and start time");
    let file = std::env::current_exe().unwrap();
    assert_eq!(look.programs[0].name, file.file_name().unwrap().to_string_lossy());

    // A look is cheap on the kept connection.
    let t = Instant::now();
    for _ in 0..50 {
        assert_eq!(display.look(), look);
    }
    println!("50 looks in {:?}", t.elapsed());
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());

    assert!(look.programs[0].process.unwrap().signal(Stop::Terminate));
    program.wait().unwrap();
    assert_eq!(look_until(&*display, |l| *l == nothing), nothing);

    // A server that does not answer (stopped): the look says it cannot tell within its limit, also when it has to
    // connect anew, and the next one works when the server goes on.
    let server = Ident::of(std::fs::read_to_string(dir.join("pid")).unwrap().split_whitespace().next().unwrap().parse().unwrap()).unwrap();
    unsafe { kill(server.pid(), 19) };
    for _ in 0..2 {
        let t = Instant::now();
        assert_eq!(display.look(), Look::unknown());
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    }
    unsafe { kill(server.pid(), 18) };
    assert_eq!(look_until(&*display, |l| *l == nothing), nothing);

    // A server that goes ends the looks at once, and the programs lose their display.
    assert!(server.signal(Stop::Kill));
    quiet.wait().unwrap();
    small.wait().unwrap();
    let t = Instant::now();
    assert_eq!(display.look(), Look::unknown());
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    display.stop();
    assert_eq!(display.look(), Look::unknown());
}

extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

#[test]
fn the_sweep_stops_a_server_an_earlier_core_left_and_removes_its_directory() {
    let Some(source) = xvnc() else { return };
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("left-over");
    let display = source.start(&StartRequest { dir: &dir, name: "PartnerIT test", width: 320, height: 240, person: false }).unwrap();
    let pid: u32 = std::fs::read_to_string(dir.join("pid")).unwrap().split_whitespace().next().unwrap().parse().unwrap();
    // A core killed with its displays running: the handle is forgotten, its server and directory stay.
    std::mem::forget(display);
    std::fs::create_dir(root.path().join("empty-left-over")).unwrap();
    let removed = source.sweep(root.path());
    assert_eq!(removed.len(), 2, "{removed:?}");
    assert!(!dir.exists());
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        // The server is a child of this test process: reap it so it does not stay a zombie.
        unsafe { libc_waitpid(pid) };
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists(), "the left server was stopped");
}

/// `waitpid(pid, WNOHANG)` without a libc dependency in the tests.
unsafe fn libc_waitpid(pid: u32) {
    extern "C" {
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    }
    let mut status = 0;
    waitpid(pid as i32, &mut status, 1);
}

const CHILD_ENV: &str = "PARTNERIT_XVNC_DEATH_CHILD";

/// Whether process `pid` runs (a zombie waiting for its reaper does not).
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|t| t.rsplit(')').next().is_some_and(|rest| !rest.trim_start().starts_with('Z')))
}

/// The "core" of the test below: this test binary run again. It starts a display, reports the server's pid and waits
/// to be killed. It does nothing in an ordinary run.
#[test]
fn the_core_that_dies_with_its_display_running_helper() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let Some(source) = xvnc() else { return };
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("display-death");
    let display = source.start(&StartRequest { dir: &dir, name: "PartnerIT test", width: 320, height: 240, person: false }).unwrap();
    let pid = std::fs::read_to_string(dir.join("pid")).unwrap();
    println!("XVNC-PID {}", pid.split_whitespace().next().unwrap());
    std::thread::sleep(Duration::from_secs(120));
    drop(display);
}

#[test]
fn a_server_does_not_outlive_the_core_that_was_killed() {
    if xvnc().is_none() {
        return;
    }
    use std::io::{BufRead, BufReader};
    let mut core = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_core_that_dies_with_its_display_running_helper", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = BufReader::new(core.stdout.take().unwrap());
    let pid: u32 = out.lines().map_while(Result::ok).find_map(|l| l.split_once("XVNC-PID ").and_then(|(_, p)| p.trim().parse().ok())).expect("the helper reports the server's pid");
    assert!(runs(pid), "the server runs while its core does");
    core.kill().unwrap();
    core.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while runs(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!runs(pid), "the server of a killed core ends with it");
}
