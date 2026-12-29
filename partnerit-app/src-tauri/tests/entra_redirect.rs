//! The window's own executable started by the desktop with the end of a Microsoft sign-in (`src/entra_return.rs`), and no window
//! running: it exits at once and quietly, whatever it was given. Run without a display and without a session bus, as
//! `askpass_mode.rs`: a start that reached the Tauri builder would fail or stay here.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_start_with_the_option_never_becomes_a_window() {
    let dir = tempfile::tempdir().unwrap();
    let address = "ms-appx-web://microsoft.aad.brokerplugin/a85cf173-4192-42f8-81fa-777a763e6e2c?code=FAKE-CODE&state=FAKE";
    for args in [&["--entra-redirect", address][..], &["--entra-redirect"], &["--entra-redirect", "https://example.test/"], &["--entra-redirect", address, "more"], &["more", "--entra-redirect"]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_partnerit-app"))
            .args(args)
            .envs([("HOME", dir.path()), ("XDG_RUNTIME_DIR", dir.path()), ("TMPDIR", dir.path())])
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/partnerit-test-bus")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                panic!("{args:?}: it stayed");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!((out.status.code(), out.stdout.as_slice(), String::from_utf8_lossy(&out.stderr).as_ref()), (Some(0), &b""[..], ""), "{args:?}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "{args:?}: nothing is written");
    }
}
