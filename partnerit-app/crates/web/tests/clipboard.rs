//! Copying from a page and pasting into it (`src/clipboard.rs`), on pages of the test's own server in a real browser: the
//! core's own, and, with the feature `window`, one behind the window's gate. Skipped without a Chromium-family browser.
//!
//! The browsers are headless and then have a clipboard of their own, so the desktop's is not touched. To see a local browser
//! with a window, start a nested display (`Xvnc`, or sway with the headless backend) and run
//! `a_visible_local_browser` in its environment only (its `DISPLAY` or `WAYLAND_DISPLAY`, never the desktop's) with
//! `PARTNERIT_CLIPBOARD_READ` and `PARTNERIT_CLIPBOARD_WRITE`: shell commands that print that display's clipboard and set
//! it to their first argument. Without them the test does nothing. The copied texts are visibly fake.

use partnerit_web::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Longer than an agent's guard and than a page may copy after a press.
const LATER: Duration = Duration::from_millis(6500);

/// Every control has a place of its own (left 10, 30 apart), so the person's clicks need no lookup. `/frame` shows the page
/// of another site; `/own` handles the paste itself, as a web terminal does.
const PAGE: &str = "<!doctype html><title>Panel</title><style>button,input,textarea{position:absolute;left:10px;width:200px;height:20px;box-sizing:border-box}</style>\
<button style=top:10px onclick=\"copy('FAKE-written')\">Write</button>\
<button style=top:40px onclick=\"old('FAKE-old-way')\">Old</button>\
<input id=field aria-label=Field style=top:70px value=FAKE-field>\
<button style=top:100px onclick=\"copy('FAKE-first');setTimeout(()=>copy('FAKE-second'),900);setTimeout(()=>copy('FAKE-third'),1800)\">Thrice</button>\
<button style=top:130px onclick=\"copy('x'.repeat(1100000))\">Huge</button>\
<button style=top:160px onclick=\"navigator.clipboard.readText().then(t=>log('read:'+t),e=>log('read:'+e.name))\">Read</button>\
<input id=password type=password aria-label=Password style=top:190px>\
<div id=host style='position:absolute;top:220px'></div>\
<button style=top:250px onclick=\"copy('FAKE-late-'+(window.n=(window.n??0)+1),6000)\">Late</button>\
<button style=top:280px onclick=\"navigator.clipboard.write([new ClipboardItem({'text/plain':new Blob(['FAKE-item'],{type:'text/plain'})})])\">Item</button>\
<script>if(location.pathname=='/early')addEventListener('paste',e=>log('early:'+e.clipboardData.getData('text/plain')+';'),true);\
function log(w){fetch('/log',{method:'POST',body:w+' '})}\
function copy(t,after=0){setTimeout(()=>navigator.clipboard?navigator.clipboard.writeText(t).then(()=>log('wrote'),e=>log(e.name)):log('no-clipboard'),after)}\
function old(t){const a=document.createElement('textarea');a.value=t;document.body.append(a);a.select();log('old:'+document.execCommand('copy'));a.remove()}\
const r=host.attachShadow({mode:'open'});r.innerHTML='<button>In the shadow</button><input value=FAKE-shadow>';r.querySelector('button').onclick=()=>copy('FAKE-from-shadow');\
for(const f of[field,password])f.addEventListener('input',e=>log(f.id+'='+f.value+';'+e.inputType));\
if(location.pathname=='/own')document.addEventListener('paste',e=>{e.preventDefault();log('own:'+e.isTrusted+':'+e.clipboardData.getData('text/plain'))})</script>";

const FRAME: &str = "<!doctype html><title>Frame</title><iframe src='http://localhost:{port}/' allow=clipboard-write style='position:absolute;left:0;top:0;border:0;width:700px;height:600px'></iframe>";

/// A page that says all the time that it was copied from, and the page above with it in a frame of another site.
const FORGER: &str = "<!doctype html><title>Forger</title><script>setInterval(()=>dispatchEvent(new CustomEvent('partnerit-copied',{detail:'FAKE-forged'})),20)</script>";
const BESIDE: &str = "<iframe src='http://localhost:{port}/forger' style='position:absolute;left:400px;top:0;border:0;width:200px;height:200px'></iframe>";

/// What the pages wrote down, in the order it came.
type Log = std::sync::Arc<std::sync::Mutex<String>>;

async fn serve() -> (u16, Log) {
    let log = Log::default();
    let seen = log.clone();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let (mut buf, mut got) = (vec![0u8; 8192], Vec::new());
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                if got.starts_with(b"POST /log") {
                    let head = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let length: usize = String::from_utf8_lossy(&got[..head]).lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").and_then(|n| n.parse().ok())).unwrap();
                    while got.len() < head + length {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    seen.lock().unwrap().push_str(&String::from_utf8_lossy(&got[head..]));
                }
                let body = match got.get(..9).unwrap_or_default() {
                    b"GET /fram" => FRAME.replace("{port}", &port.to_string()),
                    b"GET /forg" => FORGER.into(),
                    b"GET /besi" => format!("{PAGE}{}", BESIDE.replace("{port}", &port.to_string())),
                    _ => PAGE.into(),
                };
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
            });
        }
    });
    (port, log)
}

/// A session with what keeps it alive.
struct Panel {
    ws: WebSession,
    tab: String,
    port: u16,
    log: Log,
    _root: tempfile::TempDir,
    #[cfg(feature = "window")]
    _local: Option<std::sync::Arc<local::LocalBrowser>>,
}

/// A name that is no secure context, as a panel on plain http.
const PLAIN: &str = "panel.test";

async fn core() -> Panel {
    let root = tempfile::tempdir().unwrap();
    let (port, log) = serve().await;
    let mut opts = SessionOptions::new(root.path().join("profiles"), root.path().join("downloads"));
    opts.launch.extra_switches = vec![format!("--host-resolver-rules=MAP {PLAIN} 127.0.0.1")];
    let (ws, events) = WebSession::launch(opts).await.expect("the browser starts");
    follow(&ws, events, port);
    let tab = ws.first_tab().unwrap();
    Panel { ws, tab, port, log, _root: root, #[cfg(feature = "window")] _local: None }
}

fn follow(ws: &WebSession, mut events: tokio::sync::mpsc::Receiver<SessionEvent>, port: u16) {
    for host in ["127.0.0.1", "localhost", PLAIN] {
        ws.decide_origin(&format!("http://{host}:{port}"), true);
    }
    tokio::spawn(async move { while events.recv().await.is_some() {} });
}

#[cfg(feature = "window")]
async fn local(headless: bool) -> Panel {
    use partnerit_web::local::proxy::{OpenError, Opener, Upstream};
    let root = tempfile::tempdir().unwrap();
    let (port, log) = serve().await;
    let opener: Opener = std::sync::Arc::new(move |_host: String, p: u16| {
        Box::pin(async move {
            if p != port {
                return Err(OpenError::Refused("not the test page".into()));
            }
            let s = tokio::net::TcpStream::connect(("127.0.0.1", p)).await.map_err(|e| OpenError::Failed(e.to_string()))?;
            Ok(Box::new(s) as Box<dyn Upstream>)
        })
    });
    let mut opts = local::LocalOptions::new(root.path().join("window"));
    opts.headless = headless;
    if !headless && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        // A workstation's own flags may name Wayland.
        opts.extra_switches.push("--ozone-platform=x11".into());
    }
    let lb = local::LocalBrowser::start(&opts, "ai-web-local", "w1", opener).await.expect("the window starts the browser");
    // The link between them: every command passes the window's gate.
    let bridge = lb.bridge().clone();
    let (channel, records) = WindowChannel::new();
    let (cgen, mut to_window) = channel.attach().unwrap();
    let (bgen, mut to_core) = bridge.attach().unwrap();
    tokio::spawn(async move {
        let mut f = framing::Framer::default();
        while let Some(r) = to_window.recv().await {
            f.push(&r).iter().for_each(|rec| bridge.from_core(bgen, rec));
        }
    });
    let c = channel.clone();
    tokio::spawn(async move {
        let mut f = framing::Framer::default();
        while let Some(r) = to_core.recv().await {
            for rec in f.push(&r) {
                c.deliver(cgen, rec).await;
            }
        }
    });
    let (browser, events) = Browser::in_window(channel, records, lb.executable().clone(), Duration::from_secs(10)).await.expect("the core connects");
    let opts = SessionOptions { launch: LaunchOptions::new(root.path().join("core")), download_dir: root.path().join("downloads"), viewport: (1024, 700), routes: Default::default() };
    let (ws, events) = WebSession::start(browser, events, opts).await.expect("the session starts");
    follow(&ws, events, port);
    let tab = ws.first_tab().unwrap();
    Panel { ws, tab, port, log, _root: root, _local: Some(lb) }
}

impl Panel {
    async fn go(&self, host: &str, path: &str) {
        self.log.lock().unwrap().clear();
        self.ws.navigate(&self.tab, &format!("http://{host}:{}{path}", self.port), Duration::from_secs(20)).await.expect("the page opens");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    fn input(&self, events: &[UserInput]) {
        self.ws.input_from_user(&self.tab, events).unwrap();
    }

    fn click(&self, y: f64) {
        self.click_at(60.0, y);
    }

    fn click_at(&self, x: f64, y: f64) {
        let press = |down| UserInput::Button { button: MouseButton::Left, down };
        self.input(&[UserInput::Move { x, y }, press(true), press(false)]);
    }

    /// A key with Ctrl, as the window's view sends it.
    fn ctrl(&self, key: &str) {
        let k = |code: String, key: &str, down| UserInput::Key { code, key: Some(key.into()), down };
        let code = format!("Key{}", key.to_uppercase());
        self.input(&[k("ControlLeft".into(), "Control", true), k(code.clone(), key, true), k(code, key, false), k("ControlLeft".into(), "Control", false)]);
    }

    fn paste(&self, text: &str) {
        self.input(&[UserInput::Paste { text: text.into() }]);
    }

    /// The copy the window is told about, within three seconds.
    async fn copied(&self, before: u64) -> Option<Copied> {
        for _ in 0..60 {
            if self.ws.copies() > before {
                return self.ws.take_copy();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        None
    }

    /// The copy that follows what the person does.
    async fn copies(&self, act: impl FnOnce(&Panel)) -> Option<String> {
        let before = self.ws.copies();
        act(self);
        match self.copied(before).await {
            Some(Copied::Text(t)) => Some(t),
            other => {
                assert_eq!(other, None);
                None
            }
        }
    }

    /// What the page wrote down since it was opened.
    /// The log once it holds `what`: a busy computer handles the last input later than [`Panel::log`] waits. After 10 s as it is.
    async fn log_with(&self, what: &str) -> String {
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let log = self.log().await;
            if log.contains(what) || tokio::time::Instant::now() > until {
                return log;
            }
        }
    }

    async fn log(&self) -> String {
        tokio::time::sleep(Duration::from_millis(400)).await;
        self.log.lock().unwrap().clone()
    }

    async fn reference(&self, head: &str) -> String {
        let snap = self.ws.snapshot(&self.tab).await.unwrap().text;
        let line = snap.lines().find(|l| l.contains(head)).unwrap_or_else(|| panic!("no {head} in {snap}"));
        line.rsplit_once("[ref=").unwrap().1.split(']').next().unwrap().to_owned()
    }
}

/// What the person copies in a page reaches the window, whatever way the page or the browser copies it.
async fn copies_of_the_person(p: &Panel) {
    for host in ["127.0.0.1", PLAIN] {
        p.go(host, "/").await;
        let shadow = p.reference("FAKE-shadow").await;
        let (x, _, w, _) = p.ws.bounds(&shadow).await.unwrap();
        p.ws.begin_user_control().await;
        let secure = host != PLAIN;
        assert_eq!(p.copies(|p| p.click(20.0)).await.as_deref(), secure.then_some("FAKE-written"), "{host}");
        assert_eq!(p.copies(|p| p.click(50.0)).await.as_deref(), Some("FAKE-old-way"), "{host}");
        // The same text again is a copy again: the computer's clipboard may hold something else by now.
        assert_eq!(p.copies(|p| p.click(50.0)).await.as_deref(), Some("FAKE-old-way"), "{host}");
        p.click(80.0);
        p.ctrl("a");
        assert_eq!(p.copies(|p| p.ctrl("c")).await.as_deref(), Some("FAKE-field"), "{host}");
        assert_eq!(p.copies(|p| p.ctrl("x")).await.as_deref(), Some("FAKE-field"), "{host}");
        assert!(p.log().await.contains("field=;deleteByCut"), "{host}: the text was cut");
        // The field in the shadow root, beside its button.
        p.click_at(x + w / 2.0, 230.0);
        p.ctrl("a");
        assert_eq!(p.copies(|p| p.ctrl("c")).await.as_deref(), Some("FAKE-shadow"), "{host}");
        p.ws.end_user_control().await;
    }
    p.go("127.0.0.1", "/").await;
    p.ws.begin_user_control().await;
    assert_eq!(p.copies(|p| p.click(230.0)).await.as_deref(), Some("FAKE-from-shadow"));
    assert_eq!(p.copies(|p| p.click(290.0)).await.as_deref(), Some("FAKE-item"));
    // Nothing is chosen: nothing is copied.
    assert_eq!(p.copies(|p| p.ctrl("c")).await, None);
    let before = p.ws.copies();
    p.click(140.0);
    let huge = p.copied(before).await;
    assert_eq!(huge, Some(Copied::TooLarge(1_100_000)));
    assert_eq!(p.ws.take_copy(), None, "a copy is given once");
    p.ws.end_user_control().await;
    // A frame of another site.
    p.go("127.0.0.1", "/frame").await;
    p.ws.begin_user_control().await;
    assert_eq!(p.copies(|p| p.click(20.0)).await.as_deref(), Some("FAKE-written"));
    assert_eq!(p.copies(|p| p.click(50.0)).await.as_deref(), Some("FAKE-old-way"));
    p.click(80.0);
    p.ctrl("a");
    assert_eq!(p.copies(|p| p.ctrl("c")).await.as_deref(), Some("FAKE-field"));
    p.ws.end_user_control().await;
}

/// One copy a press, and none that the person did not cause.
async fn copies_that_do_not_count(p: &Panel) {
    p.go("127.0.0.1", "/").await;
    // An agent's click, and then the person takes control at once.
    let button = p.reference("button \"Old\"").await;
    p.ws.click(&button).await.unwrap();
    p.ws.begin_user_control().await;
    assert_eq!(p.copied(0).await, None, "an agent's copy");
    assert_eq!(p.ws.copies(), 0);
    tokio::time::sleep(LATER).await;
    // One press, three copies.
    let before = p.ws.copies();
    p.click(110.0);
    assert_eq!(p.copied(before).await, Some(Copied::Text("FAKE-first".into())));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(p.ws.copies(), before + 1, "one copy a press");
    // What the page put there meanwhile is not taken for the next press's.
    assert_eq!(p.copies(|p| p.click(380.0)).await, None);
    // A page that copies on a timer after the press no longer counts.
    p.click(260.0);
    tokio::time::sleep(LATER).await;
    assert_eq!(p.ws.copies(), before + 1, "a page's own copy");
    assert!(p.log().await.trim_end().ends_with("NotAllowedError"));
    // Control given back: the copy is forgotten.
    p.click(50.0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    p.ws.end_user_control().await;
    assert_eq!(p.ws.take_copy(), None);
}

/// The person's paste is a paste for the page, in order with the keys around it, and stays with the page it was made in.
async fn pastes_of_the_person(p: &Panel) {
    let text = "FAKE pasted ąż";
    for host in ["127.0.0.1", PLAIN] {
        p.go(host, "/").await;
        p.ws.begin_user_control().await;
        p.click(80.0);
        p.ctrl("a");
        let key = |down| UserInput::Key { code: "KeyZ".into(), key: Some("z".into()), down };
        p.input(&[UserInput::Paste { text: text.into() }, key(true), key(false), UserInput::Paste { text: "FAKE-2".into() }]);
        p.click(200.0);
        p.paste("FAKE-password");
        let log = p.log_with("password=FAKE-password").await;
        assert!(log.contains(&format!("field={text};insertFromPaste field={text}z;insertText field={text}zFAKE-2;insertFromPaste")), "{host}: {log}");
        assert!(log.contains("password=FAKE-password"), "{host}: {log}");
        p.ws.end_user_control().await;
    }
    p.go("127.0.0.1", "/own").await;
    p.ws.begin_user_control().await;
    p.click(380.0);
    p.paste("FAKE line 1\nFAKE line 2");
    let log = p.log_with("own:true").await;
    assert!(log.contains("own:true:FAKE line 1\nFAKE line 2") && log.matches("own:").count() == 1, "{log}");
    // A page cannot read it, also right after.
    p.click(170.0);
    assert!(p.log_with("read:NotAllowedError").await.contains("read:NotAllowedError"));
    // Longer than one `text` event carries.
    p.paste(&"FAKE ".repeat(10_000));
    assert!(p.log().await.matches("FAKE").count() > 1000);
    p.ws.end_user_control().await;
    p.go("127.0.0.1", "/frame").await;
    p.ws.begin_user_control().await;
    p.click(80.0);
    // The focus moves to another process.
    tokio::time::sleep(Duration::from_millis(300)).await;
    p.ctrl("a");
    p.paste(text);
    let log = p.log().await;
    assert!(log.contains(&format!("field={text};insertFromPaste")), "{log}");
    p.ws.end_user_control().await;
}

/// A page whose listener was there before ours sees the pasted text and not what the browser's clipboard held before.
async fn a_paste_shows_only_its_own_text(p: &Panel) {
    p.go("127.0.0.1", "/early").await;
    p.ws.begin_user_control().await;
    assert_eq!(p.copies(|p| p.click(50.0)).await.as_deref(), Some("FAKE-old-way"));
    p.click(80.0);
    p.ctrl("a");
    p.paste("FAKE-new");
    let log = p.log().await;
    assert!(log.contains("early:FAKE-new;") && log.contains("field=FAKE-new;insertFromPaste"), "{log}");
    p.click(200.0);
    p.paste("FAKE-password");
    let log = p.log().await;
    assert!(log.contains("password=FAKE-password"), "{log}");
    assert!(!log.contains("early:FAKE-old-way") && log.matches("early:FAKE-new;").count() == 1, "{log}");
    p.ws.end_user_control().await;
}

/// An agent that pastes gets nothing the person copied or pasted.
async fn an_agent_does_not_get_it(p: &Panel) {
    p.go("127.0.0.1", "/own").await;
    p.ws.begin_user_control().await;
    p.click(50.0);
    p.paste("FAKE-pasted");
    tokio::time::sleep(Duration::from_millis(500)).await;
    p.ws.end_user_control().await;
    p.go("127.0.0.1", "/own").await;
    let field = p.reference("textbox \"Field\"").await;
    p.ws.focus(&field).await.unwrap();
    p.ws.key(&p.tab, &KeyPress::parse("Control+V").unwrap()).await.unwrap();
    let log = p.log().await;
    assert!(!log.contains("FAKE"), "{log}");
}

macro_rules! need_browser {
    () => {
        if let Err(e) = find_browser(None) {
            eprintln!("SKIPPED: no Chromium-family browser: {e}");
            return;
        }
    };
}

macro_rules! in_both {
    ($($name:ident),*) => {
        mod in_the_core {
            use super::*;
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                need_browser!();
                let p = core().await;
                super::$name(&p).await;
                assert_eq!(p.ws.tabs().len(), 1, "the clipboard's own tab is not listed");
                p.ws.close().await.unwrap();
            })*
        }
        #[cfg(feature = "window")]
        mod behind_the_windows_gate {
            use super::*;
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                need_browser!();
                let p = local(true).await;
                super::$name(&p).await;
                p.ws.close().await.unwrap();
            })*
        }
    };
}
in_both!(copies_of_the_person, copies_that_do_not_count, pastes_of_the_person, a_paste_shows_only_its_own_text, an_agent_does_not_get_it);

/// Two sessions of the core have two clipboards.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_stays_in_its_own_browser() {
    need_browser!();
    let (a, b) = (core().await, core().await);
    for p in [&a, &b] {
        p.go("127.0.0.1", "/own").await;
        p.ws.begin_user_control().await;
    }
    b.click(80.0);
    assert_eq!(a.copies(|p| p.click(50.0)).await.as_deref(), Some("FAKE-old-way"));
    a.click(50.0);
    b.ctrl("v");
    assert!(!b.log().await.contains("FAKE"));
    assert_eq!(b.ws.copies(), 0);
}

/// A report of a copy counts from the tab the person pressed in and from a frame with their activation, not from a frame of
/// another site beside what they pressed, nor from another tab.
#[cfg(feature = "window")]
#[tokio::test(flavor = "multi_thread")]
async fn a_forged_copy_does_not_count() {
    need_browser!();
    let p = local(true).await;
    p.go("127.0.0.1", "/beside").await;
    p.ws.begin_user_control().await;
    assert_eq!(p.copies(|p| p.click(380.0)).await, None, "a press beside the frame");
    assert_eq!(p.copies(|p| p.click(20.0)).await.as_deref(), Some("FAKE-written"));
    assert_eq!(p.copies(|p| p.click(50.0)).await.as_deref(), Some("FAKE-old-way"));
    p.click(80.0);
    p.ctrl("a");
    assert_eq!(p.copies(|p| p.ctrl("c")).await.as_deref(), Some("FAKE-field"));
    // Pressed in, the frame could copy the text itself; and so the reports above did reach us.
    assert_eq!(p.copies(|p| p.click_at(500.0, 100.0)).await.as_deref(), Some("FAKE-forged"));
    // Another tab, also one the person pressed in a moment ago.
    let other = p.ws.new_tab().await.unwrap();
    p.ws.navigate(&other, &format!("http://127.0.0.1:{}/forger", p.port), Duration::from_secs(20)).await.unwrap();
    p.go("127.0.0.1", "/").await;
    let press = |down| UserInput::Button { button: MouseButton::Left, down };
    p.ws.input_from_user(&other, &[UserInput::Move { x: 60.0, y: 60.0 }, press(true), press(false)]).unwrap();
    assert_eq!(p.copies(|p| p.click(380.0)).await, None, "a press in another tab");
    p.ws.end_user_control().await;
    p.ws.close().await.unwrap();
}

/// See the head of the file.
#[cfg(feature = "window")]
#[tokio::test(flavor = "multi_thread")]
async fn a_visible_local_browser() {
    let (Ok(read), Ok(write)) = (std::env::var("PARTNERIT_CLIPBOARD_READ"), std::env::var("PARTNERIT_CLIPBOARD_WRITE")) else {
        eprintln!("SKIPPED: no nested display was named");
        return;
    };
    let sh = |c: &str, a: &str| {
        let o = std::process::Command::new("sh").args(["-c", c, "sh", a]).stderr(std::process::Stdio::null()).output().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        String::from_utf8_lossy(&o.stdout).trim_end().to_owned()
    };
    let p = local(false).await;
    for host in ["127.0.0.1", PLAIN] {
        p.go(host, "/").await;
        for button in ["button \"Old\"", "button \"Write\""] {
            sh(&write, "FAKE-owner");
            let r = p.reference(button).await;
            p.ws.click(&r).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(sh(&read, ""), "FAKE-owner", "{host}: an agent's click on {button}");
        }
        let field = p.reference("textbox \"Field\"").await;
        p.ws.focus(&field).await.unwrap();
        for key in ["Control+A", "Control+C", "Control+V"] {
            p.ws.key(&p.tab, &KeyPress::parse(key).unwrap()).await.unwrap();
        }
        assert_eq!(sh(&read, ""), "FAKE-owner", "{host}: an agent's Ctrl+C");
        assert!(!p.log().await.contains("FAKE-owner"), "{host}: an agent's Ctrl+V");
        p.ws.begin_user_control().await;
        tokio::time::sleep(LATER).await;
        assert_eq!(p.copies(|p| p.click(50.0)).await.as_deref(), Some("FAKE-old-way"), "{host}");
        if host != PLAIN {
            assert_eq!(p.copies(|p| p.click(20.0)).await.as_deref(), Some("FAKE-written"));
        }
        eprintln!("{host}: the display's clipboard after the person's copy: {:?}", sh(&read, ""));
        sh(&write, "FAKE-from-elsewhere");
        p.click(80.0);
        p.ctrl("a");
        p.paste("FAKE-from-elsewhere");
        p.click(200.0);
        p.paste("FAKE-from-elsewhere");
        let log = p.log().await;
        assert!(log.contains("field=FAKE-from-elsewhere;insertFromPaste") && log.contains("password=FAKE-from-elsewhere"), "{host}: {log}");
        assert_eq!(sh(&read, ""), "FAKE-from-elsewhere", "{host}");
        p.ws.end_user_control().await;
    }
    p.ws.close().await.unwrap();
}
