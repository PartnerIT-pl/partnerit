//! The Windows capture source in the account's interactive session: run on a Windows machine from a process of a
//! connected session (the win11 VM's RDP session). The picture comes through the owner-only pipe to the core's own VNC
//! client, the person's display session shares the one desktop with one conversation's and a second conversation is
//! refused, the pipe cannot be opened by its network path, and the server stops with its last display.
#![cfg(windows)]

use partnerit_display::{Endpoint, RfbSource, SourceState, StartError, StartRequest, WindowsSource};
use partnerit_vnc::{CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource};
use std::path::Path;
use std::time::Duration;

struct NoCredentials;

impl CredentialSource<CredentialRequest, CredentialAnswer> for NoCredentials {
    fn credentials(&self, _request: CredentialRequest) -> CredentialFuture {
        Box::pin(async { CredentialAnswer::Cancel })
    }
}

/// The tests share the one desktop of the session, and Windows gives its picture to one capture of a process at a time.
static DESKTOP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn request<'a>(dir: &'a Path, person: bool) -> StartRequest<'a> {
    StartRequest { dir, name: "PartnerIT test", width: 1280, height: 800, person }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_desktop_comes_through_the_pipe_and_is_shared_by_the_person_and_one_conversation() {
    let _desktop = DESKTOP.lock().await;
    let source = WindowsSource::new();
    if let Err(e) = source.check() {
        println!("SKIP: {e}");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let person = source.start(&request(&root.path().join("display-person"), true)).expect("the person's display");
    let first = source.start(&request(&root.path().join("display-conv0001"), false)).expect("a conversation's display");
    let second = source.start(&request(&root.path().join("display-conv0002"), false)).err().expect("a second conversation is refused");
    assert_eq!(second, StartError::Held { by: "display-conv0001".into() });
    assert_eq!(second.code(), "display_desktop_held");
    println!("label={} state={:?}", first.label(), first.state());
    assert_eq!(first.state(), SourceState::Active, "the test runs in a connected, unlocked session");
    assert!(first.child_env().is_empty());
    assert!(first.resize(800, 600).is_err());

    let Endpoint::Pipe(pipe) = first.endpoint();
    assert_eq!(person.endpoint(), first.endpoint(), "one server for the one desktop");
    println!("pipe={pipe}");
    assert!(pipe.starts_with(r"\\.\pipe\partnerit-core-display."));
    // The network path of the same pipe is refused (PIPE_REJECT_REMOTE_CLIENTS), also from this computer.
    let remote = pipe.replacen(r"\\.\", r"\\localhost\", 1);
    let refused = std::fs::OpenOptions::new().read(true).write(true).open(&remote);
    println!("remote path {remote}: {:?}", refused.as_ref().err());
    assert!(refused.is_err(), "the pipe refuses its network path");

    let stream = partnerit_display::connect_pipe(&pipe).await.expect("the core's end of the pipe");
    let target = partnerit_vnc::Target::new("localhost", partnerit_vnc::DEFAULT_PORT).unwrap();
    let vnc = partnerit_vnc::connect_stream(stream, &target, &partnerit_vnc::ConnectOptions::default(), &NoCredentials).await.expect("RFB over the pipe");
    let (w, h) = vnc.wait_ready(Duration::from_secs(10)).await.expect("the first picture");
    println!("desktop {w}x{h}");
    assert!(w >= 640 && h >= 480);
    let t = std::time::Instant::now();
    let lit = loop {
        let f = vnc.frame();
        let lit = f.rgba.chunks_exact(4).filter(|p| p[0] > 16 || p[1] > 16 || p[2] > 16).count();
        if lit > 1000 || t.elapsed() > Duration::from_secs(10) {
            break lit;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    println!("pixels that are not black: {lit}");
    assert!(lit > 1000, "the picture shows the desktop, not black");

    // The conversation's display ends; another conversation may take the desktop, and the server goes on for the person.
    first.stop();
    let other = source.start(&request(&root.path().join("display-conv0002"), false)).expect("the desktop is free again");
    assert!(person.alive() && other.alive());
    other.stop();
    person.stop();
    assert!(!person.alive());
    let ended = tokio::time::timeout(Duration::from_secs(10), vnc.wait_ended()).await.expect("the client ends with the server");
    println!("client ended: {}", ended.message());
}

/// The window shows the approvals: while it runs on the desktop, no conversation gets that desktop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conversation_does_not_get_the_desktop_of_the_partnerit_window() {
    let _desktop = DESKTOP.lock().await;
    let source = WindowsSource::new();
    if let Err(e) = source.check() {
        println!("SKIP: {e}");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("display-conv0001");
    let mine = source.start(&request(&dir, false)).expect("no window yet");
    assert_eq!(mine.state(), SourceState::Active);
    // Another program under the window's name: a copy of the ping of Windows.
    let window = root.path().join("partnerit-app.exe");
    std::fs::copy(r"C:\Windows\System32\PING.EXE", &window).unwrap();
    let mut running = std::process::Command::new(&window).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    let e = source.start(&request(&root.path().join("display-conv0002"), false)).err().expect("refused");
    assert!(e.code() == "display_unsupported" && e.to_string().contains("approvals"), "{e}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(mine.state(), SourceState::WindowHere, "also a display session from before");
    let person = source.start(&request(&root.path().join("display-person"), true)).expect("the person's display");
    assert_eq!(person.state(), SourceState::Active);
    running.kill().unwrap();
    running.wait().unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(mine.state(), SourceState::Active);
    mine.stop();
    person.stop();
}

/// Ends the test's programs, also when it fails.
struct Programs(Vec<std::process::Child>);

impl Drop for Programs {
    fn drop(&mut self) {
        for p in &mut self.0 {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
}

/// job-4e9f: the window of a program the core starts comes up without the keyboard; the display gives it the keyboard, and
/// what is typed first is in it. Until the window is there the display says so. The windows of the starts before have the
/// keyboard when the next program starts, and a key pressed there after the start makes Windows withhold it from the new
/// window (checked: without the display's help the program got nothing).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_text_goes_to_the_program_that_was_started() {
    // A window with one field that writes its text to a file; it comes a moment after the start.
    const PROGRAM: &str = r#"param($out)
Add-Type -AssemblyName System.Windows.Forms
Start-Sleep -Milliseconds 1500
$f = New-Object Windows.Forms.Form; $f.Text = 'PartnerIT test'; $f.StartPosition = 'CenterScreen'
$t = New-Object Windows.Forms.TextBox; $t.Dock = 'Fill'; $f.Controls.Add($t)
$t.Add_TextChanged({ [IO.File]::WriteAllText($out, $t.Text) })
[Windows.Forms.Application]::Run($f)"#;
    let _desktop = DESKTOP.lock().await;
    let source = WindowsSource::new();
    if let Err(e) = source.check() {
        println!("SKIP: {e}");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let display = source.start(&request(&root.path().join("display-conv0001"), false)).expect("a display");
    let Endpoint::Pipe(pipe) = display.endpoint();
    let stream = partnerit_display::connect_pipe(&pipe).await.expect("the core's end of the pipe");
    let target = partnerit_vnc::Target::new("localhost", partnerit_vnc::DEFAULT_PORT).unwrap();
    let vnc = partnerit_vnc::connect_stream(stream, &target, &partnerit_vnc::ConnectOptions::default(), &NoCredentials).await.expect("RFB over the pipe");
    let (w, h) = vnc.wait_ready(Duration::from_secs(10)).await.expect("the first picture");
    assert!(display.focus_program(), "no program was started: nothing is waited for");

    let script = root.path().join("program.ps1");
    std::fs::write(&script, PROGRAM).unwrap();
    let mut programs = Programs(Vec::new());
    for n in 0..3 {
        let out = root.path().join(format!("typed{n}.txt"));
        display.program_starts();
        let program = std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File"])
            .args([&script, &out])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        programs.0.push(program);
        for down in [true, false] {
            vnc.key(0xffe1, down).await.unwrap(); // Shift: it writes nothing
        }
        assert!(!display.focus_program(), "its window cannot be there yet");
        let t = std::time::Instant::now();
        while !display.focus_program() {
            assert!(t.elapsed() < Duration::from_secs(30), "the program's window did not get the keyboard");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        vnc.type_text("typed at once").await.unwrap();
        let t = std::time::Instant::now();
        while std::fs::read_to_string(&out).unwrap_or_default() != "typed at once" && t.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let typed = std::fs::read_to_string(&out).unwrap_or_default();
        println!("start {n}: the program got {typed:?}");
        assert_eq!(typed, "typed at once");
    }
    // A click chooses the window with the keyboard; a program that did not start has none.
    display.program_starts();
    assert!(!display.focus_program());
    vnc.click(partnerit_vnc::MouseButton::Left, w - 2, h / 2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(display.focus_program());
    display.program_starts();
    display.program_failed();
    assert!(display.focus_program());
    display.stop();
}
