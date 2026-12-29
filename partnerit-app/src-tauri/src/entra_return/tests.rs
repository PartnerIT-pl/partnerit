//! The start with an address, against a session bus of the test: never the person's own (its configuration names no service
//! directories, so it can start nothing either).

use super::*;

const ADDRESS: &str = "ms-appx-web://microsoft.aad.brokerplugin/a85cf173-4192-42f8-81fa-777a763e6e2c?code=FAKE-CODE&state=FAKE-STATE";

fn args(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

#[test]
fn the_option_takes_one_address_of_the_scheme_and_never_starts_a_window() {
    for ordinary in [&[][..], &["--hidden"], &[ADDRESS], &["--entra-redirect-other", ADDRESS]] {
        assert!(read(&args(ordinary), false).is_none(), "{ordinary:?}");
    }
    let taken = read(&args(&[OPTION, ADDRESS]), false).unwrap().unwrap();
    assert_eq!((taken.address.expose(), &taken.token), (ADDRESS, &None));
    assert!(!format!("{taken:?}").contains("FAKE-CODE"));
    let long = format!("{ADDRESS}{}", "a".repeat(MAX_ADDRESS));
    // With the option, but wrong: `Some(None)`, a start that ends at once.
    for wrong in [
        &[OPTION][..],
        &[OPTION, ""],
        &[OPTION, "not an address"],
        &[OPTION, "https://login.microsoftonline.com/common/oauth2/nativeclient?code=FAKE-CODE"],
        &[OPTION, "file:///etc/passwd"],
        &[OPTION, &long],
        &[OPTION, ADDRESS, "more"],
        &["more", OPTION, ADDRESS],
        &[ADDRESS, OPTION],
    ] {
        assert!(matches!(read(&args(wrong), false), Some(None)), "{wrong:?}");
    }
}

#[test]
fn a_second_start_may_carry_the_token_of_the_click() {
    let given = |a: &[&str]| handed_over(&args(a));
    assert!(given(&[]).is_none() && given(&["partnerit-app"]).is_none());
    assert_eq!(given(&["partnerit-app", OPTION, ADDRESS, "token"]).unwrap().unwrap().token.as_deref(), Some("token"));
    for none in ["", &"t".repeat(MAX_TOKEN + 1)] {
        assert_eq!(given(&["partnerit-app", OPTION, ADDRESS, none]).unwrap().unwrap().token, None);
    }
    assert!(matches!(given(&["partnerit-app", OPTION, "https://example.test/"]), Some(None)));
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io::BufRead as _;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    const ROLE: &str = "PARTNERIT_TEST_ENTRA_RETURN";
    const ENTRY: &str = include_str!("../../../../packaging/desktop/partnerit-entra.desktop");

    /// Ends the process with the test.
    struct Process(Child);

    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Reads the first line of the child that starts with `mark`.
    fn line(child: &mut Child, mark: &str) -> String {
        let out = std::io::BufReader::new(child.stdout.take().unwrap());
        out.lines().map_while(Result::ok).find_map(|l| l.split_once(mark).map(|(_, rest)| rest.trim().to_string())).expect("the child's line")
    }

    /// This test program again, as another process: only [`as_another_process`], in `role`, with nothing of the person's
    /// desktop. What the session bus and the desktop files are is read from the environment, which the test's own process
    /// shares with the other tests.
    fn another(role: &str, dir: &Path, bus: Option<&str>) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "entra_return::tests::linux::as_another_process", "--nocapture", "--test-threads=1"]);
        c.env(ROLE, role).env("HOME", dir).env("XDG_CONFIG_HOME", dir.join("config")).env("XDG_CONFIG_DIRS", dir.join("etc")).env("XDG_DATA_HOME", dir.join("home")).env("XDG_DATA_DIRS", dir.join("share")).env("XDG_RUNTIME_DIR", dir);
        for gone in ["DISPLAY", "WAYLAND_DISPLAY", "XDG_CURRENT_DESKTOP"] {
            c.env_remove(gone);
        }
        c.env("DBUS_SESSION_BUS_ADDRESS", bus.unwrap_or("unix:path=/nonexistent/partnerit-test-bus")).stdout(Stdio::piped());
        c
    }

    fn said(role: &str, dir: &Path, bus: Option<&str>) -> String {
        line(&mut Process(another(role, dir, bus).spawn().unwrap()).0, "SAYS ")
    }

    /// Not a test: what [`another`] runs.
    #[test]
    fn as_another_process() {
        let Ok(role) = std::env::var(ROLE) else { return };
        match role.as_str() {
            // The real plugin, on the mock runtime.
            "window" => {
                let (tell, told) = std::sync::mpsc::channel();
                let plugin = tauri_plugin_single_instance::Builder::new()
                    .dbus_id("pl.partnerit.app_test-1")
                    .callback(move |_: &tauri::AppHandle<tauri::test::MockRuntime>, argv, _| tell.send(argv).unwrap())
                    .build();
                let _app = tauri::test::mock_builder().plugin(plugin).build(tauri::test::mock_context(tauri::test::noop_assets())).unwrap();
                println!("SAYS up");
                let got = handed_over(&told.recv_timeout(std::time::Duration::from_secs(30)).unwrap()).unwrap().unwrap();
                println!("SAYS {} {:?}", got.address.expose(), got.token);
            }
            "deliver" => println!("SAYS {}", deliver("pl.partnerit.app_test-1", &Secret::new(ADDRESS), Some("token".into())).is_ok()),
            "reachable" => println!("SAYS {}", is_reachable("pl.partnerit.app_test-1")),
            "default" => println!("SAYS {}", is_the_default()),
            other => panic!("{other}"),
        }
    }

    /// `None` without `dbus-daemon` on the computer.
    fn bus(dir: &Path) -> Option<(Process, String)> {
        let config = dir.join("bus.conf");
        std::fs::write(&config, format!("<busconfig><type>session</type><listen>unix:dir={}</listen><auth>EXTERNAL</auth><policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>", dir.display())).unwrap();
        let started = Command::new("dbus-daemon").arg(format!("--config-file={}", config.display())).args(["--nofork", "--print-address=1"]).env_remove("DBUS_SESSION_BUS_ADDRESS").stdout(Stdio::piped()).spawn();
        let mut daemon = match started {
            Ok(d) => Process(d),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("SKIP: dbus-daemon is not installed");
                return None;
            }
            Err(e) => panic!("{e}"),
        };
        let address = format!("unix:{}", line(&mut daemon.0, "unix:"));
        assert!(address.contains(dir.to_str().unwrap()), "the test's own bus: {address}");
        Some((daemon, address))
    }

    #[test]
    fn the_address_reaches_the_running_window_through_its_single_instance_guard() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(said("deliver", dir.path(), None), "false", "no session bus");
        assert_eq!(said("reachable", dir.path(), None), "false");
        let Some((_daemon, address)) = bus(dir.path()) else { return };
        let on = |role: &str| said(role, dir.path(), Some(&address));
        assert_eq!((on("deliver").as_str(), on("reachable").as_str()), ("false", "false"), "no window runs");

        let mut window = Process(another("window", dir.path(), Some(&address)).spawn().unwrap());
        let mut lines = std::io::BufReader::new(window.0.stdout.take().unwrap()).lines().map_while(Result::ok).filter_map(|l| l.split_once("SAYS ").map(|(_, r)| r.to_string()));
        assert_eq!(lines.next().as_deref(), Some("up"));
        assert_eq!((on("reachable").as_str(), on("deliver").as_str()), ("true", "true"));
        assert_eq!(lines.next().unwrap(), format!("{ADDRESS} {:?}", Some("token")));
    }

    #[test]
    fn the_way_back_is_used_only_while_our_entry_is_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("share/applications");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        let is = |what: &str, want: &str| assert_eq!(said("default", dir.path(), None), want, "{what}");
        is("nothing is installed", "false");
        // The program of the entry has to be there. The cache is what `update-desktop-database` writes.
        let entry = |program: &str| ENTRY.replace("/usr/bin/partnerit-app", program);
        let cache = |ids: &str| std::fs::write(apps.join("mimeinfo.cache"), format!("[MIME Cache]\nx-scheme-handler/ms-appx-web={ids}\n")).unwrap();
        std::fs::write(apps.join(DESKTOP_ENTRY), entry("/bin/sh")).unwrap();
        cache("partnerit-entra.desktop;");
        is("the package is installed", "true");
        std::fs::write(apps.join("other.desktop"), entry("/bin/sh")).unwrap();
        cache("partnerit-entra.desktop;other.desktop;");
        std::fs::write(dir.path().join("config/mimeapps.list"), "[Default Applications]\nx-scheme-handler/ms-appx-web=other.desktop\n").unwrap();
        is("the person chose another program", "false");
        std::fs::remove_file(dir.path().join("config/mimeapps.list")).unwrap();
        std::fs::write(apps.join(DESKTOP_ENTRY), entry("/nonexistent/partnerit-app")).unwrap();
        cache("partnerit-entra.desktop;");
        is("the program is gone", "false");
    }

    #[test]
    fn a_window_of_a_development_build_never_waits_for_the_installed_entry() {
        assert!(!tauri::async_runtime::block_on(comes_back()));
    }

    #[test]
    fn the_packages_entry_is_hidden_and_starts_this_option() {
        let has = |l: &str| assert!(ENTRY.lines().any(|x| x == l), "{l}");
        has(&format!("Exec=/usr/bin/partnerit-app {OPTION} %u"));
        has(&format!("MimeType=x-scheme-handler/{APP_SCHEME};"));
        has("NoDisplay=true");
        let release = include_str!("../../../../scripts/release.sh");
        assert!(release.contains(&format!("/usr/share/applications/{DESKTOP_ENTRY}")), "the packages install it");
    }
}
