//! The local-browser mode in one process: a browser started as the window starts it (`local::LocalBrowser`, its gate and
//! its proxy), the core's DevTools connection over a window channel, the records carried between them as the link
//! carries them, and the proxy's connections opened directly. Needs an installed Chromium-family browser; skipped
//! without one.
#![cfg(feature = "window")]

use partnerit_web::framing::Framer;
use partnerit_web::local::proxy::{OpenError, Opener, Upstream};
use partnerit_web::local::{LocalBrowser, LocalOptions};
use partnerit_web::{find_browser, Browser, BrowserKind, LaunchOptions, MouseButton, SessionOptions, UserInput, WebSession, WindowChannel};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How long the browser sits idle after the page has loaded before the requested hosts are counted.
const IDLE_SECONDS: u64 = 30;

const PAGE: &str = "<!doctype html><title>Local page</title><h1>Virtual machines</h1>";

/// A server that answers every request with [`PAGE`].
async fn pages() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}", PAGE.len());
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

/// The core's session on the window's browser: the records carried between them as the link carries them.
async fn core_session(lb: &LocalBrowser, root: &std::path::Path) -> WebSession {
    // The link: the core's records to the window's gate, the browser's records to the core.
    let bridge = lb.bridge().clone();
    let (channel, records) = WindowChannel::new();
    let (cgen, mut to_window) = channel.attach().unwrap();
    let (bgen, mut to_core) = bridge.attach().unwrap();
    let b = bridge.clone();
    tokio::spawn(async move {
        let mut f = Framer::default();
        while let Some(r) = to_window.recv().await {
            for rec in f.push(&r) {
                if std::env::var_os("TRACE_LOCAL").is_some() { eprintln!("core> {}", String::from_utf8_lossy(&rec).chars().take(300).collect::<String>()); }
                b.from_core(bgen, &rec);
            }
        }
    });
    let c = channel.clone();
    tokio::spawn(async move {
        let mut f = Framer::default();
        while let Some(r) = to_core.recv().await {
            for rec in f.push(&r) {
                if std::env::var_os("TRACE_LOCAL").is_some() { eprintln!("<win {}", String::from_utf8_lossy(&rec).chars().take(300).collect::<String>()); }
                c.deliver(cgen, rec).await;
            }
        }
    });

    let (browser, events) = Browser::in_window(channel.clone(), records, lb.executable().clone(), Duration::from_secs(10)).await.expect("the core connects");
    let opts = SessionOptions { launch: LaunchOptions::new(root.join("core")), download_dir: root.join("downloads"), viewport: (1024, 700), routes: Default::default() };
    let (ws, mut session_events) = WebSession::start(browser, events, opts).await.expect("the session starts");
    tokio::spawn(async move { while session_events.recv().await.is_some() {} });
    ws
}

#[tokio::test(flavor = "multi_thread")]
async fn a_local_browser_opens_a_page_through_its_relays() {
    if find_browser(None).is_err() {
        eprintln!("SKIPPED: no Chromium-family browser is installed");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let port = pages().await;
    let opened = Arc::new(Mutex::new(Vec::new()));
    let seen = opened.clone();
    let opener: Opener = Arc::new(move |host: String, p: u16| {
        let seen = seen.clone();
        Box::pin(async move {
            seen.lock().unwrap().push(format!("{host}:{p}"));
            if p != port {
                return Err(OpenError::Refused("not the test page".into()));
            }
            let s = TcpStream::connect(("127.0.0.1", p)).await.map_err(|e| OpenError::Failed(e.to_string()))?;
            Ok(Box::new(s) as Box<dyn Upstream>)
        })
    });
    let mut opts = LocalOptions::new(root.path().join("window"));
    opts.headless = true;
    opts.extra_switches = vec!["--no-sandbox".into()];
    let lb = LocalBrowser::start(&opts, "ai-web-local", "w1", opener).await.expect("the window starts the browser");

    let ws = core_session(&lb, root.path()).await;
    let tab = ws.tabs()[0].tab.clone();
    ws.decide_origin(&format!("http://127.0.0.1:{port}"), true);
    let n = ws.navigate(&tab, &format!("http://127.0.0.1:{port}/"), Duration::from_secs(20)).await;
    assert!(n.is_ok(), "the navigation: {n:?}; relays opened: {:?}", opened.lock().unwrap());
    let snap = ws.snapshot(&tab).await.expect("the snapshot").text;
    assert!(snap.contains("Virtual machines"), "{snap}");
    // Idle: the browser has no page to load, and nothing it does by itself may reach the relay. The opener sees every
    // host the browser asks for before the relay rule decides (nothing is hidden by `BACKGROUND_HOSTS`).
    tokio::time::sleep(Duration::from_secs(IDLE_SECONDS)).await;
    let asked: Vec<String> = opened.lock().unwrap().clone();
    eprintln!("hosts the browser asked the relay for: {asked:?}");
    assert!(asked.contains(&format!("127.0.0.1:{port}")), "the page's host was relayed: {asked:?}");
    let own = format!("127.0.0.1:{port}");
    let strangers: Vec<&String> = asked.iter().filter(|h| **h != own).collect();
    assert!(strangers.is_empty(), "the browser asked for hosts of its own after {IDLE_SECONDS} s: {strangers:?}");
    let _ = ws.close().await;
    lb.close();
}

/// The browsers of this computer, each kind once.
fn browsers() -> Vec<std::path::PathBuf> {
    let mut all: Vec<_> = ["chromium", "google-chrome-stable", "microsoft-edge-stable"]
        .into_iter()
        .flat_map(|n| std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).map(move |d| d.join(n)).collect::<Vec<_>>())
        .filter(|p| p.is_file())
        .collect();
    all.dedup_by(|a, b| a.file_name() == b.file_name());
    if all.is_empty() {
        all.extend(find_browser(None).ok().map(|b| b.path));
    }
    all
}

/// job-a9rl: no page gathers a UDP candidate, however its tab was opened. Edge gives a tab that opens with an address the
/// WebRTC setting only after its first page has run, and the person opens such tabs with a middle, Ctrl or Shift click.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_in_a_new_tab_gathers_no_udp_candidate() {
    // The page gathers for itself and for an empty frame it makes, and reports the number.
    const GATHER: &str = "<!doctype html><title>Opened</title><body><script>(async()=>{let udp=0;const f=document.createElement('iframe');document.body.append(f);
        await Promise.all([window,f.contentWindow].map(async w=>{if(!w.RTCPeerConnection)return;const pc=new w.RTCPeerConnection({iceServers:[]});pc.createDataChannel('c');
        pc.onicecandidate=e=>{if(e.candidate&&/ udp /i.test(e.candidate.candidate))udp++};await pc.setLocalDescription(await pc.createOffer());
        await new Promise(r=>{const t=setTimeout(r,3000);pc.onicegatheringstatechange=()=>{if(pc.iceGatheringState==='complete'){clearTimeout(t);r()}}})}));
        fetch('/report'+location.search+'&udp='+udp)})()</script>";
    const START: &str = "<!doctype html><title>Links</title><a id=a href='/open?how=x' style='position:fixed;inset:0;background:#ddd'>open</a>
        <script>let n=0;a.onmousedown=()=>{a.href='/open?how='+['middle','ctrl','shift','plain'][n++]}</script>";
    let all = browsers();
    if all.is_empty() {
        eprintln!("SKIPPED: no Chromium-family browser is installed");
    }
    for exe in all {
        let reports = Arc::new(Mutex::new(Vec::<String>::new()));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let got = reports.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let got = got.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&req).into_owned();
                    let path = text.split(' ').nth(1).unwrap_or_default();
                    let body = match path.split('?').next().unwrap_or_default() {
                        "/start" => START,
                        "/open" => GATHER,
                        "/report" => {
                            got.lock().unwrap().push(path.split_once('?').unwrap().1.to_string());
                            ""
                        }
                        _ => "",
                    };
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                });
            }
        });
        let opener: Opener = Arc::new(move |_: String, p: u16| {
            Box::pin(async move {
                if p != port {
                    return Err(OpenError::Refused("not the test page".into()));
                }
                TcpStream::connect(("127.0.0.1", p)).await.map(|s| Box::new(s) as Box<dyn Upstream>).map_err(|e| OpenError::Failed(e.to_string()))
            })
        });
        let root = tempfile::tempdir().unwrap();
        let mut opts = LocalOptions::new(root.path().join("window"));
        opts.headless = true;
        opts.executable = Some(exe.clone());
        opts.extra_switches = vec!["--no-sandbox".into()];
        let lb = LocalBrowser::start(&opts, "ai-web-local", "w1", opener).await.unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
        let ws = core_session(&lb, root.path()).await;
        let tab = ws.tabs()[0].tab.clone();
        ws.decide_origin(&format!("http://127.0.0.1:{port}"), true);
        ws.navigate(&tab, &format!("http://127.0.0.1:{port}/start"), Duration::from_secs(20)).await.expect("the page with the link");
        let key = |code: &str, down| UserInput::Key { code: code.into(), key: None, down };
        let press = |button| [UserInput::Button { button, down: true }, UserInput::Button { button, down: false }];
        for (n, (button, held)) in [(MouseButton::Middle, None), (MouseButton::Left, Some("ControlLeft")), (MouseButton::Left, Some("ShiftLeft")), (MouseButton::Left, None)].into_iter().enumerate() {
            let mut events = vec![UserInput::Move { x: 200.0, y: 200.0 }];
            events.extend(held.map(|c| key(c, true)));
            events.extend(press(button));
            events.extend(held.map(|c| key(c, false)));
            ws.input_from_user(&tab, &events).unwrap();
            let until = std::time::Instant::now() + Duration::from_secs(20);
            while reports.lock().unwrap().len() <= n && std::time::Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        let got = reports.lock().unwrap().clone();
        eprintln!("{}: {got:?}", exe.display());
        assert_eq!(got, ["how=middle&udp=0", "how=ctrl&udp=0", "how=shift&udp=0", "how=plain&udp=0"], "{}", exe.display());
        let _ = ws.close().await;
        lb.close();
    }
}

/// The core's browser of a tunnelled session, started as `partnerit-web-tools` does; with the relays it asked for.
async fn core_browser(root: &std::path::Path, exe: Option<std::path::PathBuf>, switches: &[&str]) -> (partnerit_web::Result<partnerit_web::Browser>, Vec<String>) {
    use partnerit_web::proxy::{Credential, LocalProxy};
    let opened = Arc::new(Mutex::new(Vec::new()));
    let seen = opened.clone();
    let opener: Opener = Arc::new(move |host: String, p: u16| {
        seen.lock().unwrap().push(format!("{host}:{p}"));
        Box::pin(async { Err::<Box<dyn Upstream>, _>(OpenError::Refused("the check needs no relay".into())) })
    });
    let check = partnerit_web::egress::ProxyCheck::start().await.unwrap();
    let proxy = LocalProxy::start_checked(Arc::new(Credential::random().unwrap()), opener, Some(check.clone())).await.unwrap();
    let mut opts = partnerit_web::LaunchOptions::new(root);
    opts.executable = exe;
    opts.extra_switches = partnerit_web::proxied::local_switches(proxy.port());
    opts.extra_switches.push("--no-sandbox".into());
    opts.extra_switches.extend(switches.iter().map(|s| s.to_string()));
    opts.proxied = Some(check);
    let r = partnerit_web::Browser::launch(&opts).await.map(|(b, mut events)| {
        assert!(events.try_recv().is_err(), "the check left an event for the session");
        b
    });
    let opened = opened.lock().unwrap().clone();
    (r, opened)
}

/// The core's browser behind a tunnel gets the same check, and its session never starts when it may go past the proxy. The
/// browser under the name of Edge has WebRTC taken out of its pages by an extension; a comma in the path of the profiles
/// keeps the extension from loading.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_core_browser_that_bypasses_its_proxy_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let Ok(exe) = find_browser(None) else {
        eprintln!("SKIPPED: no Chromium-family browser is installed");
        return;
    };
    const UDP: &str = "--webrtc-ip-handling-policy=default_public_and_private_interfaces";
    let dir = tempfile::tempdir().unwrap();
    let as_edge = dir.path().join("edge");
    std::fs::write(&as_edge, format!("#!/bin/sh\nexec {} \"$@\"\n", exe.path.display())).unwrap();
    std::fs::set_permissions(&as_edge, std::fs::Permissions::from_mode(0o755)).unwrap();
    let obeys = matches!(exe.kind, BrowserKind::Chromium | BrowserKind::Chrome);
    for (what, exe, profiles, switches, refused) in [
        ("as it is", None, "a", &[][..], false),
        ("WebRTC over UDP", None, "a", &[UDP][..], obeys),
        ("loopback past the proxy", None, "a", &["--proxy-bypass-list=127.0.0.1"][..], true),
        ("WebRTC taken out", Some(as_edge.clone()), "a", &[UDP][..], false),
        ("the extension not loaded", Some(as_edge), "a,b", &[UDP][..], true),
    ] {
        // Chrome takes no extension from the command line.
        if exe.is_some() && find_browser(None).unwrap().kind == BrowserKind::Chrome {
            continue;
        }
        let started = std::time::Instant::now();
        let (r, opened) = core_browser(&dir.path().join(profiles), exe, switches).await;
        eprintln!("{what}: {:?} after {:?}", r.as_ref().map(|_| "started").map_err(ToString::to_string), started.elapsed());
        assert!(opened.is_empty(), "{what}: the check opened relays: {opened:?}");
        match r {
            Ok(b) => {
                assert!(!refused, "{what}: a way past the proxy was not noticed");
                b.close().await.unwrap();
            }
            Err(e) => assert!(refused && e.code() == "proxy_bypassed", "{what}: {e}"),
        }
    }
}

/// job-5hx2: a managed policy that lets single sites use WebRTC over UDP is refused too, although the check's own page does
/// not see it; one that keeps them to the proxy is not. The browser runs in a mount namespace of its own with the policy in
/// place of the system's; where the system does not let a user make one, the test is skipped.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_for_single_sites_is_noticed() {
    use std::os::unix::fs::PermissionsExt;
    let Ok(exe) = find_browser(None) else {
        eprintln!("SKIPPED: no Chromium-family browser is installed");
        return;
    };
    // Where this browser looks for its policies: the first directory that exists.
    let Some(at) = ["/etc/chromium", "/etc/opt/chrome", "/etc/chromium-browser"].into_iter().find(|d| {
        let chrome = exe.path.to_string_lossy().contains("chrome");
        std::path::Path::new(d).is_dir() && chrome == d.ends_with("chrome")
    }) else {
        eprintln!("SKIPPED: this browser has no directory for policies");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/policies/managed")).unwrap();
    let script = dir.path().join("chromium");
    let body = format!("#!/bin/sh\nexec unshare -Urm sh -c 'mount --bind {}/etc {at} && exec {} \"$@\"' sh \"$@\"\n", dir.path().display(), exe.path.display());
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !std::process::Command::new(&script).arg("--version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("SKIPPED: no mount namespace for an ordinary user here");
        return;
    }
    for (handling, refused) in [("default", true), ("disable_non_proxied_udp", false)] {
        std::fs::write(dir.path().join("etc/policies/managed/test.json"), format!("{{\"WebRtcIPHandlingUrl\":[{{\"url\":\"https://meet.example.test\",\"handling\":\"{handling}\"}}]}}")).unwrap();
        let opener: Opener = Arc::new(|_: String, _: u16| Box::pin(async { Err::<Box<dyn Upstream>, _>(OpenError::Refused("the check needs no relay".into())) }));
        let mut opts = LocalOptions::new(dir.path().join("window"));
        opts.headless = true;
        opts.executable = Some(script.clone());
        opts.extra_switches = vec!["--no-sandbox".into()];
        let started = std::time::Instant::now();
        let r = LocalBrowser::start(&opts, "ai-web-local", "w1", opener).await;
        eprintln!("{handling}: {:?} after {:?}", r.as_ref().map(|_| "started").map_err(ToString::to_string), started.elapsed());
        match r {
            Ok(b) => {
                b.close();
                assert!(!refused, "a policy that lets a site past the proxy was not noticed");
            }
            Err(e) => assert!(refused && e.to_string().contains("https://meet.example.test"), "{e}"),
        }
        // The core's browser of a tunnelled session.
        match core_browser(&dir.path().join("core"), Some(script.clone()), &[]).await.0 {
            Ok(b) => {
                b.close().await.unwrap();
                assert!(!refused, "a policy that lets a site past the core's proxy was not noticed");
            }
            Err(e) => assert!(refused && e.code() == "proxy_bypassed" && e.to_string().contains("https://meet.example.test"), "{e}"),
        }
    }
}

/// job-as27's check (audit finding F-836534da7c): a browser whose settings send its connections past the session's
/// proxy is refused before the core gets it. A managed browser policy cannot be set in a test, so later switches,
/// which take priority over the local mode's own the way a policy does, stand in for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_browser_that_bypasses_its_proxy_is_refused() {
    if find_browser(None).is_err() {
        eprintln!("SKIPPED: no Chromium-family browser is installed");
        return;
    }
    for (what, switch) in [
        ("no proxy at all", "--no-proxy-server"),
        ("loopback past the proxy", "--proxy-bypass-list=127.0.0.1"),
        ("WebRTC over UDP", "--webrtc-ip-handling-policy=default_public_and_private_interfaces"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let opened = Arc::new(Mutex::new(Vec::new()));
        let seen = opened.clone();
        let opener: Opener = Arc::new(move |host: String, p: u16| {
            let seen = seen.clone();
            Box::pin(async move {
                seen.lock().unwrap().push(format!("{host}:{p}"));
                Err::<Box<dyn Upstream>, _>(OpenError::Refused("the check needs no relay".into()))
            })
        });
        let mut opts = LocalOptions::new(root.path().join("window"));
        opts.headless = true;
        opts.extra_switches = vec!["--no-sandbox".into(), switch.into()];
        let started = std::time::Instant::now();
        let r = LocalBrowser::start(&opts, "ai-web-local", "w1", opener).await;
        if what == "WebRTC over UDP" && !matches!(find_browser(None).unwrap().kind, BrowserKind::Chromium | BrowserKind::Chrome) {
            // The window takes WebRTC out of this browser's pages (job-a9rl), so its own setting opens no way out.
            r.expect("nothing is left to refuse").close();
            continue;
        }
        let e = r.expect_err(what);
        assert_eq!(e.code(), "proxy_bypassed", "{what}: {e}");
        assert!(e.to_string().contains("proxy"), "{what}: {e}");
        eprintln!("{what}: refused after {:?}: {e}", started.elapsed());
        assert!(opened.lock().unwrap().is_empty(), "{what}: the check opened relays: {:?}", opened.lock().unwrap());
    }
}
