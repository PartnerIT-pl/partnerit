//! The core's configuration: a link over a switched-off transport is refused with the reason, `config show` prints the
//! effective values and their sources, the settings of a `serve` started directly follow the precedence (a locked system
//! setting wins over the flag, the variable and the user's file), and a core started on demand reads the files alone.
//! Each process test uses its own directories and its own configuration files, never the account's.
#![cfg(target_os = "linux")]

mod program;

use partnerit_core::config::Switches;
use partnerit_link::{HandshakeError, Transport, WindowKeyPair};
use partnerit_services::rt;
use program::*;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_partnerit-core")
}

fn refusal(r: Result<impl Sized, HandshakeError>) -> (String, String) {
    match r.err().expect("the link is refused") {
        HandshakeError::Refused { code, message } => (code, message),
        e => panic!("{e:?}"),
    }
}

#[test]
fn a_link_over_a_switched_off_transport_is_refused_with_the_reason() {
    let core = Core::start_switched(Switches { ssh: false, wss: false });
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (code, message) = refusal(link_over(&socket, &key, Transport::Ssh).await);
        assert_eq!(code, "transport_off");
        assert!(message.contains("SSH switch is off"), "{message}");
        assert!(!core.program().window_attached());
        // The window on this computer has no switch, and the refusal left the core as it was.
        assert!(link(&socket, &key).await.is_ok());
    });
    core.stop();
}

#[test]
fn ssh_is_on_by_default_and_wss_is_never_stated_on_the_stream() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        assert!(link_over(&socket, &key, Transport::Ssh).await.is_ok());
        // WSS reaches a core only through the front listener, which states it itself.
        let (code, _) = refusal(link_over(&socket, &key, Transport::Wss).await);
        assert_eq!(code, "transport_refused");
    });
    core.stop();
}

/// A temporary directory for one test: short, so the sockets fit.
fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("pc-cf-").tempdir_in("/tmp").unwrap()
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

/// `partnerit-core <args>` with a cleared environment plus `env`.
fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(exe());
    c.args(args).env_clear().envs(env.iter().copied()).stdin(Stdio::null());
    c.output().unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn config_show_prints_every_setting_with_its_source() {
    let d = dir();
    let user = write(d.path(), "user.toml", "wss = true\ndisplay = false\nserver = \"https://user.example\"\n");
    let system = write(d.path(), "system.toml", "ssh = false\nwss = false\n[front]\ngroup = \"ops\"\n");
    let (u, s) = (user.to_str().unwrap(), system.to_str().unwrap());
    let base = ["config", "show", "--user-config", u, "--system-config", s];
    // As a `serve` started directly sees it: the flag over the variable over the files.
    let mut args = base.to_vec();
    args.extend(["--no-web-local", "--data-dir", "/flag/data"]);
    let out = run(&args, &[("PARTNERIT_CORE_DISPLAY", "1"), ("PARTNERIT_CORE_WEB_LOCAL", "1"), ("PARTNERIT_CORE_SSH", "1")]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let shown = text(&out);
    for want in [
        "ssh = true  [environment]",
        "wss = true  [user file]",
        "display = true  [environment]",
        "web_local = false  [command line]",
        "data = /flag/data  [command line]",
        "server = https://user.example  [user file]",
        "tls_cert = (not set)  [default]",
        "behind_proxy = false  [default]",
        "front.group = ops  [system file]",
    ] {
        assert!(shown.contains(want), "{want} in\n{shown}");
    }
    // What a core started on demand has: the files alone.
    let mut args = base.to_vec();
    args.push("--on-demand");
    let shown = text(&run(&args, &[("PARTNERIT_CORE_DISPLAY", "1"), ("PARTNERIT_CORE_SSH", "1")]));
    for want in ["ssh = false  [system file]", "display = false  [user file]", "wss = true  [user file]"] {
        assert!(shown.contains(want), "{want} in\n{shown}");
    }
    // A bad value is an error that names where it is, and never a silent default.
    let bad = write(d.path(), "bad.toml", "wss = \"yes\"\n");
    let out = run(&["config", "show", "--user-config", bad.to_str().unwrap(), "--system-config", s], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("bad.toml"), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["config", "show"], &[("PARTNERIT_CORE_WSS", "yes")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("PARTNERIT_CORE_WSS"));
}

#[test]
fn a_locked_system_setting_shows_as_locked_and_beats_the_flag_the_variable_and_the_user_file() {
    let d = dir();
    let user = write(d.path(), "user.toml", "wss = true\n");
    let system = write(d.path(), "system.toml", "lock = true\nwss = false\n");
    let out = run(&["config", "show", "--user-config", user.to_str().unwrap(), "--system-config", system.to_str().unwrap(), "--wss"], &[("PARTNERIT_CORE_WSS", "1")]);
    let shown = text(&out);
    assert!(shown.contains("wss = false  [system file, locked]"), "{shown}");
    assert!(shown.contains("# wss from the command line is ignored"), "{shown}");
}

/// A `serve` run directly in the background, stopped when the test ends.
struct Serving {
    state: PathBuf,
    child: std::process::Child,
}

impl Serving {
    fn start(state: &Path, args: &[&str], env: &[(&str, &str)]) -> Serving {
        let mut c = Command::new(exe());
        c.arg("serve").arg("--state-dir").arg(state).args(args).env_clear().envs(env.iter().copied()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let child = c.spawn().unwrap();
        let s = Serving { state: state.to_path_buf(), child };
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if matches!(partnerit_link::start::probe(state), Ok(partnerit_link::start::Holder::Ready { .. })) {
                return s;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the core did not name its socket");
    }

    fn socket(&self) -> PathBuf {
        match partnerit_link::start::probe(&self.state).unwrap() {
            partnerit_link::start::Holder::Ready { socket, .. } => socket,
            h => panic!("{h:?}"),
        }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let _ = self.child.wait();
    }
}

#[test]
fn a_serve_started_directly_applies_the_precedence_and_the_lock() {
    let d = dir();
    let (state, data) = (d.path().join("s"), d.path().join("d"));
    let key = WindowKeyPair::generate().unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join(partnerit_core::authorized::FILE), format!("{} test\n", key.public().to_text())).unwrap();
    // The system file locks SSH off; the user's file, the variable and the flag all ask for it on.
    let user = write(d.path(), "user.toml", "ssh = true\n");
    let system = write(d.path(), "system.toml", "lock = true\nssh = false\n");
    let serving = Serving::start(
        &state,
        &["--data-dir", data.to_str().unwrap(), "--user-config", user.to_str().unwrap(), "--system-config", system.to_str().unwrap(), "--ssh"],
        &[("PARTNERIT_CORE_SSH", "1"), ("PATH", "/usr/bin:/bin")],
    );
    let socket = serving.socket();
    rt::block_on(async {
        let (code, message) = refusal(link_over(&socket, &key, Transport::Ssh).await);
        assert_eq!(code, "transport_off");
        assert!(message.contains("SSH switch is off"), "{message}");
        assert!(link(&socket, &key).await.is_ok());
    });
}

#[test]
fn a_serve_started_directly_reads_the_variables_and_a_core_started_on_demand_does_not() {
    let d = dir();
    let (configured, elsewhere) = (d.path().join("configured"), d.path().join("elsewhere"));
    let user = write(d.path(), "user.toml", &format!("data = \"{}\"\n", configured.display()));
    let system = write(d.path(), "system.toml", "");
    let files = ["--user-config", user.to_str().unwrap(), "--system-config", system.to_str().unwrap()];

    // Started directly: the variable names the data directory.
    let direct = Serving::start(&d.path().join("s1"), &files, &[("PARTNERIT_CORE_DATA", elsewhere.to_str().unwrap())]);
    assert!(elsewhere.is_dir() && !configured.exists(), "the variable is read by a serve started directly");
    drop(direct);
    std::fs::remove_dir_all(&elsewhere).unwrap();

    // Started on demand (`start` runs `serve` with a cleared environment): the same variable in the starter's
    // environment changes nothing, the file names the directory.
    let state = d.path().join("s2");
    let mut c = Command::new(exe());
    c.arg("start").arg("--state-dir").arg(&state).args(files).env_clear().env("PARTNERIT_CORE_DATA", &elsewhere).env("PATH", "/usr/bin:/bin").stdin(Stdio::null());
    let out = c.output().unwrap();
    assert!(out.status.success(), "{} {}", text(&out), String::from_utf8_lossy(&out.stderr));
    assert!(configured.is_dir(), "the configured directory is used");
    assert!(!elsewhere.exists(), "the starter's variable is not read");
    let out = run(&["stop", "--state-dir", state.to_str().unwrap()], &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// The command line of a `serve` is stored (a unit, a start script): an http address of another computer in it is one the
/// core was configured with, and the account keeps its core. `start` refuses it, and starts nothing.
#[test]
fn a_serve_with_an_http_server_in_its_command_starts_and_start_refuses_it() {
    let d = dir();
    let data = d.path().join("d");
    let (user, system) = (write(d.path(), "user.toml", ""), write(d.path(), "system.toml", ""));
    let flags = ["--data-dir", data.to_str().unwrap(), "--user-config", user.to_str().unwrap(), "--system-config", system.to_str().unwrap(), "--server", "http://server.example.test"];
    let key = WindowKeyPair::generate().unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join(partnerit_core::authorized::FILE), format!("{} test\n", key.public().to_text())).unwrap();

    let state = d.path().join("s1");
    let mut args = vec!["start", "--state-dir", state.to_str().unwrap()];
    args.extend(flags);
    let out = run(&args, &[("PATH", "/usr/bin:/bin")]);
    let error = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        run(&["stop", "--state-dir", state.to_str().unwrap()], &[]);
    }
    assert!(!out.status.success() && error.contains("--server: ") && error.contains("https://"), "{error}");

    let serving = Serving::start(&d.path().join("s2"), &flags, &[("PATH", "/usr/bin:/bin")]);
    let socket = serving.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        let status = call(&window, "auth.status", serde_json::json!({})).await;
        assert_eq!((&status["mode"], &status["renewal_failed"]), (&serde_json::json!("server"), &serde_json::json!("server_url_insecure")), "{status}");
    });
}
