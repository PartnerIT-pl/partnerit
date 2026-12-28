//! The thread of the notifications with a window of the test: with a desktop of the test, and on Linux against a private
//! D-Bus daemon with a notification service of the test. The person's own session bus is never used.

use super::decide::{Key, PERIOD, SETTLE};
use super::*;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Default)]
struct State {
    waiting: Vec<Waiting>,
    here: bool,
    off: bool,
    attention: Vec<bool>,
    opened: Vec<Option<String>>,
}

#[derive(Clone, Default)]
struct TestWindow(Arc<Mutex<State>>);

impl Window for TestWindow {
    fn waiting(&self) -> Vec<Waiting> {
        lock(&self.0).waiting.clone()
    }
    fn here(&self) -> bool {
        lock(&self.0).here
    }
    fn on(&self) -> bool {
        !lock(&self.0).off
    }
    fn core_name(&self, _core: &str) -> Option<String> {
        None
    }
    fn several(&self) -> bool {
        false
    }
    fn locale(&self) -> Locale {
        Locale::En
    }
    fn attention(&self, on: bool) {
        lock(&self.0).attention.push(on);
    }
    fn open(&self, token: Option<String>) {
        lock(&self.0).opened.push(token);
    }
}

fn held(id: &str) -> Waiting {
    Waiting { key: Key { core: "local".into(), instance: "i".into(), id: id.into() }, target: Some(format!("<b>{id}</b>")) }
}

fn until(what: &str, ready: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A desktop that writes down what it is asked for, or refuses everything.
struct Recorder(Arc<Mutex<Vec<String>>>, bool);

impl Desktop for Recorder {
    fn show(&mut self, note: &Note) -> Result<(), String> {
        lock(&self.0).push(format!("show {} | {}", note.title, note.body));
        if self.1 { Err("no service".into()) } else { Ok(()) }
    }
    fn withdraw(&mut self) {
        lock(&self.0).push("withdraw".into());
    }
}

fn running(window: &TestWindow, refuse: bool) -> (Sender<Event>, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let (tx, rx) = channel();
    let calls = Arc::<Mutex<Vec<String>>>::default();
    let (w, desktop) = (window.clone(), Recorder(calls.clone(), refuse));
    let thread = std::thread::spawn(move || run(&rx, &w, desktop));
    (tx, calls, thread)
}

#[test]
fn a_waiting_command_is_shown_opened_and_withdrawn_and_the_taskbar_asks_until_the_focus() {
    let window = TestWindow::default();
    let (tx, calls, thread) = running(&window, false);
    lock(&window.0).waiting = vec![held("a")];
    tx.send(Event::Look).unwrap();
    until("the notification", || lock(&calls).len() == 1);
    assert_eq!(*lock(&calls), ["show A command is waiting for approval | Where: ba/b"]);
    assert_eq!(lock(&window.0).attention, [true]);
    tx.send(Event::Focused).unwrap();
    until("the taskbar to be quiet", || lock(&window.0).attention == [true, false]);
    assert_eq!(lock(&calls).last().unwrap(), "withdraw", "it does not lie over the panel");
    tx.send(Event::Look).unwrap();
    tx.send(Event::Desktop(Signal::Clicked { token: Some("t".into()) })).unwrap();
    until("the panel", || lock(&window.0).opened == [Some("t".to_string())]);
    assert_eq!(lock(&calls).iter().filter(|c| c.starts_with("show")).count(), 1, "the same command is not announced again");
    drop(tx);
    thread.join().unwrap();
}

#[test]
fn without_a_service_everything_goes_on_and_the_taskbar_still_asks() {
    let window = TestWindow::default();
    let (tx, calls, thread) = running(&window, true);
    lock(&window.0).waiting = vec![held("a")];
    tx.send(Event::Look).unwrap();
    until("the try", || lock(&calls).len() == 1);
    lock(&window.0).waiting.clear();
    tx.send(Event::Look).unwrap();
    until("the taskbar to be quiet", || lock(&window.0).attention == [true, false]);
    assert_eq!(lock(&calls).len(), 1, "nothing to withdraw and nothing tried again");
    drop(tx);
    thread.join().unwrap();
}

#[test]
fn nothing_is_shown_to_a_person_in_the_window() {
    let window = TestWindow::default();
    let (tx, calls, thread) = running(&window, false);
    {
        let mut w = lock(&window.0);
        w.waiting = vec![held("a")];
        w.here = true;
    }
    tx.send(Event::Look).unwrap();
    std::thread::sleep(SETTLE + Duration::from_millis(500));
    drop(tx);
    thread.join().unwrap();
    assert!(lock(&calls).is_empty());
    assert!(lock(&window.0).attention.is_empty());
    assert!(PERIOD > SETTLE);
}

#[cfg(target_os = "linux")]
mod bus {
    use super::*;
    use std::collections::HashMap;
    use std::io::BufRead as _;
    use std::process::{Child, Command, Stdio};
    use zbus::zvariant::OwnedValue;

    /// A D-Bus daemon of the test. Its configuration names no service directories, so it can start no real
    /// notification service.
    struct Bus {
        daemon: Child,
        address: String,
        _dir: tempfile::TempDir,
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.daemon.kill();
            let _ = self.daemon.wait();
        }
    }

    /// `None` without `dbus-daemon` on the computer.
    fn bus() -> Option<Bus> {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("bus.conf");
        let text = format!(
            "<busconfig><type>session</type><listen>unix:dir={}</listen><auth>EXTERNAL</auth><policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
            dir.path().display()
        );
        std::fs::write(&config, text).unwrap();
        let started = Command::new("dbus-daemon").arg(format!("--config-file={}", config.display())).args(["--nofork", "--print-address=1"]).env_remove("DBUS_SESSION_BUS_ADDRESS").stdout(Stdio::piped()).spawn();
        let mut daemon = match started {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("SKIP: dbus-daemon is not installed");
                return None;
            }
            Err(e) => panic!("{e}"),
        };
        let mut address = String::new();
        std::io::BufReader::new(daemon.stdout.take().unwrap()).read_line(&mut address).unwrap();
        let address = address.trim().to_string();
        assert!(address.contains(dir.path().to_str().unwrap()), "the test's own bus: {address}");
        assert_ne!(Some(&address), std::env::var("DBUS_SESSION_BUS_ADDRESS").ok().as_ref());
        Some(Bus { daemon, address, _dir: dir })
    }

    #[derive(Debug, Clone, PartialEq)]
    enum Call {
        Notify { replaces: u32, title: String, body: String, actions: Vec<String> },
        Close(u32),
    }

    struct Service(Arc<Mutex<Vec<Call>>>);

    #[zbus::interface(name = "org.freedesktop.Notifications")]
    impl Service {
        #[allow(clippy::too_many_arguments)]
        fn notify(&self, app_name: String, replaces_id: u32, app_icon: String, summary: String, body: String, actions: Vec<String>, hints: HashMap<String, OwnedValue>, expire_timeout: i32) -> u32 {
            assert_eq!((app_name.as_str(), app_icon.as_str(), expire_timeout), ("PartnerIT", "partnerit-app", -1));
            assert!(hints.contains_key("desktop-entry"));
            let mut calls = lock(&self.0);
            calls.push(Call::Notify { replaces: replaces_id, title: summary, body, actions });
            if replaces_id != 0 { replaces_id } else { 40 + calls.len() as u32 }
        }
        fn close_notification(&self, id: u32) {
            lock(&self.0).push(Call::Close(id));
        }
    }

    fn signal(service: &zbus::blocking::Connection, name: &str, body: &(impl serde::Serialize + zbus::zvariant::DynamicType)) {
        service.emit_signal(None::<&str>, "/org/freedesktop/Notifications", "org.freedesktop.Notifications", name, body).unwrap();
    }

    #[test]
    fn a_real_service_is_told_once_reports_the_click_and_is_asked_to_close() {
        let Some(bus) = bus() else { return };
        let calls = Arc::<Mutex<Vec<Call>>>::default();
        let service = zbus::blocking::connection::Builder::address(bus.address.as_str()).unwrap().serve_at("/org/freedesktop/Notifications", Service(calls.clone())).unwrap().name("org.freedesktop.Notifications").unwrap().build().unwrap();
        let window = TestWindow::default();
        let (tx, rx) = channel();
        let sender = tx.clone();
        let report: Report = Arc::new(move |s| drop(sender.send(Event::Desktop(s))));
        let (w, address) = (window.clone(), bus.address.clone());
        std::thread::spawn(move || run(&rx, &w, linux::Linux::at(report, &address)));

        // Two commands that come together: one notification, plain text.
        lock(&window.0).waiting = vec![held("a")];
        tx.send(Event::Look).unwrap();
        lock(&window.0).waiting.push(held("b"));
        tx.send(Event::Look).unwrap();
        until("Notify", || !lock(&calls).is_empty());
        let first = Call::Notify { replaces: 0, title: "Commands waiting for approval: 2".into(), body: "Where: ba/b, bb/b".into(), actions: vec!["default".into(), "Open PartnerIT".into()] };
        assert_eq!(*lock(&calls), std::slice::from_ref(&first));

        // A click on another program's notification is not ours; one on ours opens the panel with its token.
        signal(&service, "ActionInvoked", &(7u32, "default"));
        signal(&service, "ActivationToken", &(41u32, "token-41"));
        signal(&service, "ActionInvoked", &(41u32, "default"));
        until("the click", || !lock(&window.0).opened.is_empty());
        assert_eq!(lock(&window.0).opened, [Some("token-41".to_string())]);
        until("CloseNotification", || lock(&calls).len() == 2);
        assert_eq!(lock(&calls)[1], Call::Close(41));

        // The answered command and the one that still waits say nothing new; a third one is announced after the period.
        lock(&window.0).waiting.remove(0);
        tx.send(Event::Look).unwrap();
        lock(&window.0).waiting.push(held("c"));
        tx.send(Event::Look).unwrap();
        std::thread::sleep(SETTLE + Duration::from_secs(1));
        assert_eq!(lock(&calls).len(), 2, "not before the period is over");
        until("the second Notify", || lock(&calls).len() == 3);
        assert!(matches!(&lock(&calls)[2], Call::Notify { replaces: 0, title, .. } if title == "Commands waiting for approval: 2"));

        // Everything is answered: withdrawn.
        lock(&window.0).waiting.clear();
        tx.send(Event::Look).unwrap();
        until("the withdrawal", || lock(&calls).len() == 4);
        assert_eq!(lock(&calls)[3], Call::Close(43));
        assert_eq!(lock(&window.0).attention, [true, true, false]);
    }

    #[test]
    fn a_bus_without_a_notification_service_or_no_bus_is_an_error_and_no_panic() {
        let words = Note { title: "t".into(), body: "b".into(), open: "o".into() };
        let quiet: Report = Arc::new(|_| {});
        let mut none = linux::Linux::at(quiet.clone(), "unix:path=/nonexistent/partnerit-test-bus");
        assert!(none.show(&words).is_err());
        none.withdraw();
        let Some(bus) = bus() else { return };
        let mut silent = linux::Linux::at(quiet, &bus.address);
        assert!(silent.show(&words).is_err());
        silent.withdraw();
    }
}
