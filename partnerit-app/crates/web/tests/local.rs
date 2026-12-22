//! The local-browser mode in one process: a browser started as the window starts it (`local::LocalBrowser`, its gate and
//! its proxy), the core's DevTools connection over a window channel, the records carried between them as the link
//! carries them, and the proxy's connections opened directly. Needs an installed Chromium-family browser; skipped
//! without one.
#![cfg(feature = "window")]

use partnerit_web::framing::Framer;
use partnerit_web::local::proxy::{OpenError, Opener, Upstream};
use partnerit_web::local::{LocalBrowser, LocalOptions};
use partnerit_web::{find_browser, Browser, LaunchOptions, SessionOptions, WebSession, WindowChannel};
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

    // The link: the core's records to the window's gate, the browser's records to the core.
    let bridge = lb.bridge().clone();
    let (channel, records) = WindowChannel::new();
    let (cgen, mut to_window) = channel.attach().unwrap();
    let (bgen, mut to_core) = bridge.attach().unwrap();
    let b = bridge.clone();
    tokio::spawn(async move {
        let mut f = Framer::default();
        while let Some(r) = to_window.recv().await {
            for rec in f.push(&r).unwrap() {
                if std::env::var_os("TRACE_LOCAL").is_some() { eprintln!("core> {}", String::from_utf8_lossy(&rec).chars().take(300).collect::<String>()); }
                b.from_core(bgen, &rec);
            }
        }
    });
    let c = channel.clone();
    tokio::spawn(async move {
        let mut f = Framer::default();
        while let Some(r) = to_core.recv().await {
            for rec in f.push(&r).unwrap() {
                if std::env::var_os("TRACE_LOCAL").is_some() { eprintln!("<win {}", String::from_utf8_lossy(&rec).chars().take(300).collect::<String>()); }
                c.deliver(cgen, rec).await;
            }
        }
    });

    let (browser, events) = Browser::in_window(channel.clone(), records, lb.executable().clone(), Duration::from_secs(10)).await.expect("the core connects");
    let opts = SessionOptions { launch: LaunchOptions::new(root.path().join("core")), download_dir: root.path().join("downloads"), viewport: (1024, 700), routes: Default::default() };
    let (ws, mut session_events) = WebSession::start(browser, events, opts).await.expect("the session starts");
    tokio::spawn(async move { while session_events.recv().await.is_some() {} });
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
        let e = r.expect_err(what);
        assert_eq!(e.code(), "launch_failed", "{what}: {e}");
        assert!(e.to_string().contains("proxy"), "{what}: {e}");
        eprintln!("{what}: refused after {:?}: {e}", started.elapsed());
        assert!(opened.lock().unwrap().is_empty(), "{what}: the check opened relays: {:?}", opened.lock().unwrap());
    }
}
