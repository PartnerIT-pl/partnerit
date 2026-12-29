//! What the gate asks about and what the tools show, on pages of the test's own HTTP server in a real browser (job-6gq4).
//! Every page writes what reached it into `<p id=log>` ("log: …"). Skips without a Chromium-family browser, as
//! `tests/web_tools.rs`.

use super::*;
use partnerit_approvals::{Config, Panel, PanelDecision};
use partnerit_audit::{SystemClock, WriterConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The pages by path; `{port}` in a page is the server's port.
pub(super) type Pages = &'static [(&'static str, &'static str)];

pub(super) const LOG: &str = "<p id=log>log:</p><script>function log(w){document.getElementById('log').textContent+=' '+w}\
document.addEventListener('click',e=>{const t=e.composedPath()[0].closest?.('[id]');log('click:'+(t?t.id:'?'))},true);\
document.addEventListener('submit',e=>{e.preventDefault();log('submit:'+(e.submitter?e.submitter.id:'none'))})</script>";

/// Serves the pages on 127.0.0.1; a path that ends in `.xhtml` as XHTML. Its port.
pub(super) async fn serve(pages: Pages) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let path = String::from_utf8_lossy(&req).split(' ').nth(1).unwrap_or_default().split('?').next().unwrap_or_default().to_string();
                let body = pages.iter().find(|p| p.0 == path).map(|p| p.1.replace("{port}", &port.to_string()).replace("{log}", LOG));
                let status = if body.is_some() { "200 OK" } else { "404 Not Found" };
                let kind = if path.ends_with(".xhtml") { "application/xhtml+xml" } else { "text/html" };
                let body = body.unwrap_or_default();
                let head = format!("HTTP/1.1 {status}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
            });
        }
    });
    port
}

pub(super) struct Fx {
    pub dir: tempfile::TempDir,
    pub m: Arc<WebManager>,
    pub panel: Panel,
    pub who: ConversationId,
    pub s: Arc<Session>,
    pub port: u16,
}

pub(super) async fn fx(pages: Pages, path: &str) -> Option<Fx> {
    if let Err(e) = partnerit_web::find_browser(None) {
        eprintln!("SKIPPED: no Chromium-family browser: {e}");
        return None;
    }
    let port = serve(pages).await;
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(Writer::open(dir.path().join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap());
    let (approvals, panel) = Approvals::new(audit.clone(), Config::new(Arc::new(partnerit_secrets::AuditRedactor), Some("user-test".into())));
    let m = WebManager::new(audit, Arc::new(gate_tests::Allow), WebSettings::new(dir.path().join("runtime"), dir.path().join("known-web-certificates")));
    m.set_approvals(approvals);
    let who = ConversationId::external("conversation-6gq4-web").unwrap();
    m.open(&who, &format!("http://127.0.0.1:{port}{path}"), "look at the page", None).await.unwrap_or_else(|f| panic!("open: {} {}", f.kind, f.message));
    let s = m.resolve(&who, None).unwrap();
    Some(Fx { dir, m, panel, who, s, port })
}

/// The reference of the first line of a snapshot that starts with `- <head>`.
pub(super) fn find(snap: &str, head: &str) -> Option<String> {
    let line = snap.lines().map(str::trim_start).find(|l| l.starts_with(&format!("- {head}")))?;
    Some(line.rsplit_once("[ref=")?.1.split(']').next()?.to_string())
}

impl Fx {
    pub async fn go(&self, path: &str) {
        self.m.navigate(&self.who, None, &format!("http://127.0.0.1:{}{path}", self.port)).await.unwrap_or_else(|f| panic!("navigate: {} {}", f.kind, f.message));
    }

    pub async fn snapshot(&self) -> String {
        let v = self.m.snapshot(&self.who, None).await.unwrap_or_else(|f| panic!("snapshot: {} {}", f.kind, f.message));
        v["text"].as_str().unwrap().to_string()
    }

    /// The element's reference; waits for it (a frame loads after its page).
    pub async fn reference(&self, head: &str) -> String {
        let mut snap = String::new();
        for _ in 0..50 {
            snap = self.snapshot().await;
            if let Some(r) = find(&snap, head) {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no {head:?} in\n{snap}")
    }

    /// What the page recorded.
    pub async fn logged(&self) -> String {
        let snap = self.snapshot().await;
        snap.lines().find_map(|l| l.split_once("log:").map(|(_, r)| r.split('"').next().unwrap_or_default().trim().to_string())).unwrap_or_else(|| panic!("no log line in\n{snap}"))
    }

    /// The text the approval panel shows for the call that was just held.
    pub fn held(&self, r: Result<Value, Fail>) -> String {
        let f = match r {
            Ok(v) => panic!("not held: {v}"),
            Err(f) => f,
        };
        assert_eq!(f.kind, "held_for_approval", "{}", f.message);
        let id = f.data["approval"].as_str().or_else(|| f.data["id"].as_str()).unwrap_or_else(|| panic!("no approval id: {}", f.data)).to_string();
        self.panel.pending().into_iter().find(|p| p.id.as_str() == id).map(|p| p.command).unwrap_or_else(|| panic!("{id} is not pending"))
    }

    pub fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    /// Gives an element the focus the way a script of the page would.
    pub async fn focus(&self, reference: &str) {
        self.s.web.focus(reference).await.unwrap();
    }
}

fn refused(r: Result<Value, Fail>, kind: &str) -> String {
    match r {
        Ok(v) => panic!("done: {v}"),
        Err(f) => {
            assert_eq!(f.kind, kind, "{}", f.message);
            f.message
        }
    }
}

const KEYS: Pages = &[
    ("/", "<!doctype html><title>Keys</title><form><label>User <input id=user></label><label>Keep <input type=checkbox id=keep></label><label>One <input type=radio id=one></label>\
        <label>Size <input type=range id=size></label><input type=image id=del alt=Delete src=x></form>\
        <form><label>Kind <select id=kind size=2><option>a<option>b</select></label><button type=odd id=rem>Remove host</button></form>\
        <form><label>Name <input id=name></label><button id=save>Save</button></form>\
        <div role=listbox tabindex=0 aria-label=Actions aria-activedescendant=o2 id=list><div role=option id=o1>Open</div><div role=option id=o2>Delete</div></div>{log}"),
    ("/broken", "<!doctype html><title>Broken</title><form><label>User <input id=user></label><button id=del>Delete</button></form>{log}\
        <script>const f=document.forms[0];Object.defineProperty(f,'elements',{get(){throw 1}});Object.defineProperty(document.getElementById('user'),'form',{value:null});\
        Object.defineProperty(document,'activeElement',{get(){return document.body}})</script>"),
];

/// Enter clicks the default button of a form from every kind of field, in every spelling of the key and with Shift, and it
/// acts on the active option of a list. The gate asks about that button.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enter_is_judged_by_the_button_it_clicks() {
    let Some(fx) = fx(KEYS, "/").await else { return };
    for (field, key) in [
        ("textbox \"User\"", "Enter"), ("textbox \"User\"", "Shift+Enter"), ("textbox \"User\"", "\r"), ("textbox \"User\"", "NumpadEnter"),
        ("checkbox \"Keep\"", "Enter"), ("radio \"One\"", "Enter"), ("slider \"Size\"", "Enter"), ("listbox \"Kind\"", "Enter"), ("listbox \"Actions\"", "Enter"),
    ] {
        let r = fx.reference(field).await;
        let shown = fx.held(fx.m.key(&fx.who, None, key, Some(&r), None).await);
        assert!(shown.contains("Delete") || shown.contains("Remove host"), "{field} {key:?}: {shown}");
        // The same without a reference, on the focused element.
        fx.focus(&r).await;
        fx.held(fx.m.key(&fx.who, None, key, None, None).await);
    }
    assert_eq!(fx.logged().await, "", "nothing reached the page");
    // A harmless default button is pressed, and the record names it.
    let r = fx.reference("textbox \"Name\"").await;
    fx.m.key(&fx.who, None, "Shift+Enter", Some(&r), None).await.unwrap();
    assert_eq!(fx.logged().await, "click:save submit:save");
    let rec = fx.audit().into_iter().rfind(|r| r.to_string().contains("\"web_key\"")).unwrap();
    assert!(rec.to_string().contains("Save"), "{rec}");
    // A character that no key types.
    assert!(refused(fx.m.key(&fx.who, None, "\u{1}", Some(&r), None).await, "usage").contains("not a key"));
    fx.m.end_all("ended_all", "test finished").await;
}

/// The page's own scripts change neither where the focus is nor which button Enter clicks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_page_does_not_say_what_a_key_does() {
    let Some(fx) = fx(KEYS, "/broken").await else { return };
    let user = fx.reference("textbox \"User\"").await;
    assert!(fx.held(fx.m.key(&fx.who, None, "Enter", Some(&user), None).await).contains("Delete"));
    fx.focus(&user).await;
    assert!(fx.held(fx.m.key(&fx.who, None, "Enter", None, None).await).contains("Delete"));
    fx.m.end_all("ended_all", "test finished").await;
}

const FRAMES: Pages = &[
    ("/", "<!doctype html><title>Portal</title><iframe id=same src='/inner?a' title=Same width=300 height=60></iframe><iframe id=f title=Cross width=300 height=60></iframe>\
        <object data='/inner?b' type='text/html' width=300 height=60></object><div id=host></div>{log}\
        <script>document.getElementById('f').src='http://localhost:{port}/inner?c';const h=document.getElementById('host').attachShadow({mode:'closed'});\
        h.innerHTML='<button>Delete shadow</button>'</script>"),
    ("/inner", "<!doctype html><title>Inner</title><script>const n={a:'same',b:'object',c:'cross',d:'left',e:'right'}[location.search.slice(1)];\
        document.write('<button onclick=\"this.textContent=1\">Delete '+n+'</button>')</script>"),
    ("/set", "<!doctype html><title>Set</title><frameset cols='50%,50%'><frame src='/inner?d'><frame src='/inner?e'></frameset>"),
    ("/scaled", "<!doctype html><title>Scaled</title><iframe id=f width=600 height=120 style='transform:scale(.5);transform-origin:0 0'></iframe>\
        <script>document.getElementById('f').src='http://localhost:{port}/inner?c'</script>"),
    ("/over", "<!doctype html><title>Over</title><body style='margin:0'><iframe id=f width=600 height=120></iframe><div style='position:absolute;top:0;left:0;width:600px;height:120px;background:#eee'>banner</div>\
        <script>document.getElementById('f').src='http://localhost:{port}/plain'</script>"),
    ("/plain", "<!doctype html><button>Refresh</button>{log}"),
];

/// A key on the focused element is judged by it wherever it is: a frame of the same process, a cross-process frame, an
/// `<object>`, a `<frame>`, a closed shadow root. The approval names the frame's own origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_is_judged_by_the_focused_element_in_every_frame() {
    let Some(fx) = fx(FRAMES, "/").await else { return };
    for name in ["same", "cross", "object", "shadow"] {
        let r = fx.reference(&format!("button \"Delete {name}\"")).await;
        fx.focus(&r).await;
        for key in ["Enter", "Space"] {
            let shown = fx.held(fx.m.key(&fx.who, None, key, None, None).await);
            assert!(shown.contains(&format!("Delete {name}")), "{shown}");
            assert_eq!(shown.contains(&format!("inside a frame of http://localhost:{}", fx.port)), name == "cross", "{shown}");
        }
        let shown = fx.held(fx.m.click(&fx.who, None, &r, None).await);
        assert_eq!(shown.contains(&format!("http://localhost:{}", fx.port)), name == "cross", "{shown}");
    }
    fx.go("/set").await;
    for name in ["left", "right"] {
        let r = fx.reference(&format!("button \"Delete {name}\"")).await;
        fx.focus(&r).await;
        assert!(fx.held(fx.m.key(&fx.who, None, "Enter", None, None).await).contains(&format!("Delete {name}")));
    }
    fx.m.end_all("ended_all", "test finished").await;
}

const DOCUMENTS: Pages = &[
    ("/", "<!doctype html><title>Portal</title><button>Outside</button><iframe id=same title=Same src='/quiet'></iframe><iframe id=cross title=Cross></iframe>\
        <script>document.getElementById('cross').src='http://localhost:{port}/quiet'</script>"),
    ("/quiet", "<!doctype html><title>Quiet</title><button onclick='this.blur()'>Leave</button>"),
];

/// job-2jwa: a held key names the frame whose document has the focus, also when nothing in that document has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_for_a_document_only_names_the_frame() {
    let Some(fx) = fx(DOCUMENTS, "/").await else { return };
    let inside = format!("a frame of http://localhost:{}", fx.port);
    let pressed = || async { fx.held(fx.m.key(&fx.who, None, "Control+Alt+Delete", None, None).await) };
    assert!(!pressed().await.contains(&inside), "nothing has the focus yet");
    // The buttons of the two frames, in the order of the page: a click gives the frame the focus, and the button drops it.
    let mut leave = Vec::new();
    for _ in 0..50 {
        leave = fx.snapshot().await.lines().filter_map(|l| find(l, "button \"Leave\"")).collect();
        if leave.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(leave.len(), 2, "{}", fx.snapshot().await);
    for (button, cross) in leave.iter().zip([false, true]) {
        fx.m.click(&fx.who, None, button, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
        let shown = pressed().await;
        assert_eq!(shown.contains(&inside), cross, "{shown}");
        assert_eq!(fx.s.web.focused(&fx.s.current_tab()).await.unwrap().map(|e| e.name), None, "no element has it");
    }
    fx.m.end_all("ended_all", "test finished").await;
}

const MOVING: Pages = &[
    ("/", "<!doctype html><title>Portal</title><button onfocus=\"document.getElementById('f').src='/moved'\">Move</button><iframe id=f title=Inner width=400 height=120></iframe>\
        <script>document.getElementById('f').src='http://localhost:{port}/inner'</script>"),
    ("/inner", "<!doctype html><title>Inner</title><button>Delete all</button><textarea aria-label=Command></textarea>"),
    ("/moved", "<!doctype html><title>Inner</title><button>Delete all</button><textarea aria-label=Command></textarea><h1>Moved</h1>"),
];

/// job-kr4r: text typed into a frame is approved for the frame's own origin, and no approval holds for the same key or the same
/// place when the frame shows another origin. The page moves the frame by itself: nothing is counted as
/// input, so only the origin differs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_is_for_the_origin_in_the_frame() {
    let Some(fx) = fx(MOVING, "/").await else { return };
    let inside = format!("http://localhost:{}", fx.port);
    let field = fx.reference("textbox \"Command\"").await;
    let shown = fx.held(fx.m.type_text(&fx.who, None, &field, "rm -rf /srv/data", false, None).await);
    assert!(shown.contains(&inside), "{shown}");
    let button = fx.reference("button \"Delete all\"").await;
    fx.focus(&button).await;
    let shown = fx.held(fx.m.key(&fx.who, None, "Enter", None, None).await);
    assert!(shown.contains(&inside), "{shown}");
    let id = |command: &str| fx.panel.pending().into_iter().find(|p| p.command == command).unwrap().id;
    let approved = id(&shown);
    fx.panel.decide(&approved, PanelDecision::Approve).unwrap();
    fx.focus(&fx.reference("button \"Move\"").await).await;
    fx.reference("heading \"Moved\"").await;
    let button = fx.reference("button \"Delete all\"").await;
    fx.focus(&button).await;
    refused(fx.m.key(&fx.who, None, "Enter", None, Some(approved.as_str())).await, "approval_not_valid");
    let shown = fx.held(fx.m.key(&fx.who, None, "Enter", None, None).await);
    assert!(!shown.contains(&inside), "{shown}");
    fx.m.end_all("ended_all", "test finished").await;
}

/// In a cross-process frame a click is refused when the parent page covers the frame or shows it scaled: it would land
/// elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_click_in_a_frame_lands_on_its_element_or_is_refused() {
    let Some(fx) = fx(FRAMES, "/over").await else { return };
    let r = fx.reference("button \"Refresh\"").await;
    assert!(refused(fx.m.click(&fx.who, None, &r, None).await, "wrong_element").contains(COVERED));
    fx.go("/scaled").await;
    let r = fx.reference("button \"Delete cross\"").await;
    refused(fx.m.click(&fx.who, None, &r, None).await, "undetermined");
    fx.m.end_all("ended_all", "test finished").await;
}

const CLICKS: Pages = &[
    ("/", "<!doctype html><title>Clicks</title><style>div,label,a{display:block;margin:4px}</style>\
        <div role=group aria-label=Card style='width:200px;height:40px'><button id=del style='width:200px;height:40px'>Delete</button></div>\
        <my-row role=group aria-label=Row><i id=slotted style='display:inline-block;width:150px'>Remove host</i></my-row>\
        <label id=l for=rm><u role=note aria-label=Word style='display:inline-block;width:100px'>Disk</u></label><button id=rm aria-label='Delete disk'>x</button>\
        <a href='#x' id=link aria-label='Delete all'><span role=note aria-label=Note style='display:inline-block;width:100px'>all</span></a>\
        <div role=group aria-label=Quiet style='width:300px'><span aria-hidden=true><button id=hid style='width:300px'>Delete quietly</button></span></div>\
        <button id=under style='position:absolute;left:400px;top:10px;width:120px;height:30px'>Delete below</button>\
        <button id=none style='position:absolute;left:400px;top:10px;width:120px;height:30px;pointer-events:none'>Refresh</button>\
        <button id=ok><span role=img aria-label=Icon>ok</span></button><label id=lc for=c><b style='display:inline-block;width:80px'>Monitor</b></label><input type=checkbox id=c>{log}\
        <script>customElements.define('my-row',class extends HTMLElement{connectedCallback(){this.attachShadow({mode:'closed'}).innerHTML='<button style=\"width:200px\"><slot></slot></button>'}})</script>"),
    ("/x.xhtml", "<html xmlns='http://www.w3.org/1999/xhtml'><head><title>XHTML</title></head><body><form><label>User <input id='user'/></label><label>Key <input type='password' id='pw' value='FAKE-xhtml-password'/></label>\
        <button id='del'>Delete</button></form></body></html>"),
];

/// A click is judged by what lies under its point: a control inside the element (also through a closed shadow root, a label
/// or `aria-hidden`), the link around it, and the element below one that takes no pointer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_click_is_judged_by_what_it_hits() {
    let Some(fx) = fx(CLICKS, "/").await else { return };
    for (target, hits) in [("group \"Card\"", "Delete"), ("group \"Row\"", "Remove host"), ("note \"Word\"", "Delete disk"), ("note \"Note\"", "Delete all"), ("group \"Quiet\"", "Delete quietly")] {
        let r = fx.reference(target).await;
        let shown = fx.held(fx.m.click(&fx.who, None, &r, None).await);
        assert!(shown.contains("acts on") && shown.contains(hits), "{target}: {shown}");
    }
    let refresh = fx.reference("button \"Refresh\"").await;
    refused(fx.m.click(&fx.who, None, &refresh, None).await, "wrong_element");
    assert_eq!(fx.logged().await, "", "nothing reached the page");
    // What is harmless goes through, also on an icon inside a button.
    let icon = fx.reference("image \"Icon\"").await;
    let v = fx.m.click(&fx.who, None, &icon, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert_eq!(v["activates"][0]["role"], "button", "{v}");
    let c = fx.reference("checkbox \"Monitor\"").await;
    fx.m.click(&fx.who, None, &c, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert_eq!(fx.logged().await, "click:ok click:c");
    fx.m.end_all("ended_all", "test finished").await;
}

const PLAIN: Pages = &[("/", "<!doctype html><title>Plain</title><style>.p{width:200px;height:40px;margin:4px}.p>*,.p>*>*{display:block;width:200px;height:40px}</style>\
    <div class=p role=group aria-label=web01><span id=span onclick=\"log('ran')\">Delete</span></div>\
    <div class=p role=group aria-label=web02><div id=outer onclick=\"log('ran')\" title='Remove host'><i>x</i></div></div>\
    <div class=p role=group aria-label=web03><span id=calm onclick=\"log('ran')\">Refresh</span></div>\
    <div class=p role=group aria-label=web04 id=box><b style='display:none'>Delete</b></div>\
    <button class=p id=go><span>Go on</span></button>\
    <ul><li class=p id=li onclick=\"log('ran')\">Delete</li></ul><div class=p role=group id=bare onclick=\"log('ran')\">Remove host</div>\
    <div class=p role=group aria-label=web05 id=card style='height:60px'>Disk<button style='width:40px;height:16px'>Delete</button></div>\
    <div class=p role=textbox contenteditable aria-label=Notes id=notes><p>delete the old notes</p></div>{log}")];

/// A control drawn without a role (a `span` with a click handler, or one of a framework further up) is judged by what it
/// shows, and the approval, the result and the record name it. Text that is not shown, that the element's own name says, or
/// that is being edited adds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_click_on_a_control_without_a_role_is_judged_by_its_text() {
    let Some(fx) = fx(PLAIN, "/").await else { return };
    for (target, hits) in [("group \"web01\"", "span \"Delete\""), ("group \"web02\"", "div \"x Remove host\""), ("listitem \"\"", "listitem \"Delete\""), ("group \"\"", "group \"Remove host\"")] {
        let r = fx.reference(target).await;
        let shown = fx.held(fx.m.click(&fx.who, None, &r, None).await);
        assert!(shown.contains("acts on") && shown.contains(hits), "{target}: {shown}");
    }
    assert_eq!(fx.logged().await, "", "nothing reached the page");
    let r = fx.reference("group \"web03\"").await;
    let v = fx.m.click(&fx.who, None, &r, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert_eq!(v["activates"][0]["name"], "Refresh", "{v}");
    let rec = fx.audit().into_iter().rfind(|r| r["kind"] == "web_click").unwrap();
    assert_eq!(rec["data"]["activates"][0]["name"], "Refresh", "{rec}");
    // A button beside the point is not what is pressed.
    let r = fx.reference("group \"web05\"").await;
    let v = fx.m.click(&fx.who, None, &r, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert_eq!(v["activates"][0]["name"], "web05 Disk", "{v}");
    for target in ["group \"web04\"", "button \"Go on\"", "textbox \"Notes\""] {
        let r = fx.reference(target).await;
        let v = fx.m.click(&fx.who, None, &r, None).await.unwrap_or_else(|f| panic!("{target}: {} {}", f.kind, f.message));
        assert!(v.get("activates").is_none(), "{target}: {v}");
    }
    assert_eq!(fx.logged().await, "click:calm ran click:card click:box click:go click:notes");
    fx.m.end_all("ended_all", "test finished").await;
}

const ABOVE: Pages = &[("/", "<!doctype html><title>Icons</title><style>.i{display:inline-block;width:40px;height:30px}</style>\
    <div id=trash onclick=\"log('ran')\" title='Delete the machine'><span class=i role=img aria-label=Bin></span></div>\
    <div id=far title='Remove host'><div><span class=i role=img aria-label=Cross></span></div></div>\
    <div id=hand style='cursor:pointer'><span class=i role=img aria-label=Sweep></span><small>Delete all</small></div>\
    <div role=dialog aria-label='Delete the machine?'><section title='Delete'><span class=i role=img aria-label=Picture></span></section><p>Delete everything on it</p></div>\
    <div title='Delete the list'><button id=ok><span class=i role=img aria-label=Fine></span></button></div>\
    <div id=calm onclick=\"log('ran')\" title=Refresh><span class=i role=img aria-label=Turn></span></div>\
    <div id=host title='Remove host'></div>{log}<script>document.getElementById('host').attachShadow({mode:'closed'}).innerHTML='<span role=img aria-label=Inner style=\"display:inline-block;width:40px;height:30px\"></span>'</script>")];

/// job-qa9t: what the elements around the clicked one say of a click counts, when the clicked one does not act by itself. A
/// dialog's or a section's own name does not, and nothing above a real control.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_click_is_judged_by_a_named_element_above() {
    let Some(fx) = fx(ABOVE, "/").await else { return };
    for (icon, says) in [("Bin", "Delete the machine"), ("Cross", "Remove host"), ("Sweep", "Delete all"), ("Inner", "Remove host")] {
        let r = fx.reference(&format!("image \"{icon}\"")).await;
        let shown = fx.held(fx.m.click(&fx.who, None, &r, None).await);
        assert!(shown.contains("acts on") && shown.contains(says), "{icon}: {shown}");
    }
    assert_eq!(fx.logged().await, "", "nothing reached the page");
    for icon in ["Picture", "Fine", "Turn"] {
        let r = fx.reference(&format!("image \"{icon}\"")).await;
        let v = fx.m.click(&fx.who, None, &r, None).await.unwrap_or_else(|f| panic!("{icon}: {} {}", f.kind, f.message));
        if icon == "Turn" {
            assert_eq!(v["activates"][0]["name"], "Refresh", "{v}");
        }
    }
    assert_eq!(fx.logged().await, "click:? click:ok click:calm ran");
    fx.m.end_all("ended_all", "test finished").await;
}

/// Icons as a panel of a storage device draws them (seen 2026-12-29): no role, so the text below the icon is all a snapshot shows.
const TEXTS: Pages = &[("/", "<!doctype html><title>Texts</title><style>.t{width:120px;height:50px;margin:4px;position:relative}.t i{display:block;height:20px}</style>\
    <div class=t id=info onclick=\"log('ran')\"><i></i><div>Information centre</div></div>\
    <div class=t id=wipe onclick=\"log('ran')\"><i></i><div>Delete the volume</div></div>\
    <div class=t id=named title='Remove host' onclick=\"log('ran')\"><div>Storage</div></div>\
    <div class=t id=over>Shared folder<button style='position:absolute;inset:0;width:120px'>Delete it</button></div>\
    <div class=t><span>Behind a veil</span><b style='position:absolute;inset:0;z-index:1'></b></div>\
    <div id=host></div>{log}<script>document.getElementById('host').attachShadow({mode:'closed'}).innerHTML='<i>Text of a root</i>'</script>")];

/// A click on a text goes to the element the text is in; the browser names that one under the point, never the text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_click_on_a_text_is_a_click_on_its_element() {
    let Some(fx) = fx(TEXTS, "/").await else { return };
    for (text, says) in [("Delete the volume", "Delete the volume"), ("Storage", "Remove host"), ("Shared folder", "Delete it")] {
        let r = fx.reference(&format!("StaticText \"{text}\"")).await;
        let shown = fx.held(fx.m.click(&fx.who, None, &r, None).await);
        assert!(shown.contains(says), "{text}: {shown}");
    }
    let r = fx.reference("StaticText \"Behind a veil\"").await;
    assert!(refused(fx.m.click(&fx.who, None, &r, None).await, "wrong_element").contains(COVERED));
    assert_eq!(fx.logged().await, "", "nothing reached the page");
    for text in ["Information centre", "Text of a root"] {
        let r = fx.reference(&format!("StaticText \"{text}\"")).await;
        fx.m.click(&fx.who, None, &r, None).await.unwrap_or_else(|f| panic!("{text}: {} {}", f.kind, f.message));
    }
    assert_eq!(fx.logged().await, "click:info ran click:host");
    fx.m.end_all("ended_all", "test finished").await;
}

/// An XHTML document names its elements in lower case: its fields and buttons are the same ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_xhtml_page_is_judged_like_an_html_one() {
    let Some(fx) = fx(CLICKS, "/x.xhtml").await else { return };
    let snap = fx.snapshot().await;
    assert!(!snap.contains("FAKE-xhtml-password"), "{snap}");
    let pw = find(&snap, "textbox \"Key\" password").unwrap_or_else(|| panic!("{snap}"));
    refused(fx.m.type_text(&fx.who, None, &pw, "x", false, None).await, "refused_field");
    let user = find(&snap, "textbox \"User\"").unwrap();
    assert!(fx.held(fx.m.key(&fx.who, None, "Enter", Some(&user), None).await).contains("Delete"));
    fx.m.end_all("ended_all", "test finished").await;
}

/// A page that navigates all the time writes a bounded number of records, and the log says how many are missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pages_records_are_bounded_and_counted() {
    let Some(fx) = fx(&[("/", "<!doctype html><title>One</title><p>x</p>")], "/").await else { return };
    let long = format!("http://127.0.0.1/{}", "a".repeat(20_000));
    for _ in 0..500 {
        fx.m.on_event(&fx.s, SessionEvent::Navigation(partnerit_web::NavigationRequest {
            id: 1, tab: fx.s.current_tab(), url: long.clone(), origin: "http://127.0.0.1".into(), top_level: true, frame_id: String::new(), cause: None, redirect: false, question: false, unanswered: false, refused: false,
        }));
    }
    fx.m.end_all("ended_all", "test finished").await;
    let audit = fx.audit();
    let of_page: Vec<&Value> = audit.iter().filter(|r| r["kind"] == "web_navigated" && r["data"]["by"] == "page").collect();
    assert_eq!(of_page.len(), PAGE_RECORDS + 1);
    assert_eq!(of_page.last().unwrap()["data"]["left_out"], 500 - PAGE_RECORDS);
    assert!(of_page.iter().all(|r| r.to_string().len() < 3000));
}

/// Questions of a page above the limit are declined; the open ones stay, and their end makes room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pages_open_questions_are_bounded() {
    let Some(fx) = fx(&[("/", "<!doctype html><title>One</title><p>x</p>")], "/").await else { return };
    let (stop, open) = (Arc::new(tokio::sync::Notify::new()), Arc::new(AtomicUsize::new(0)));
    let declined = Arc::new(AtomicUsize::new(0));
    for _ in 0..100 {
        let (stop, open, declined) = (stop.clone(), open.clone(), declined.clone());
        fx.m.page_question(&fx.s, move |_, _| async move {
            open.fetch_add(1, Ordering::SeqCst);
            stop.notified().await;
        }, move |_| async move {
            declined.fetch_add(1, Ordering::SeqCst);
        });
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!((open.load(Ordering::SeqCst), declined.load(Ordering::SeqCst)), (MAX_PAGE_QUESTIONS, 100 - MAX_PAGE_QUESTIONS));
    stop.notify_waiters();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fx.s.page_questions.load(Ordering::SeqCst), 0);
    fx.m.end_all("ended_all", "test finished").await;
}

/// A certificate the person replaces in one session is accepted in no other one any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_certificate_is_withdrawn_from_every_session() {
    let Some(fx) = fx(&[("/", "<!doctype html><title>One</title><p>x</p>")], "/").await else { return };
    let origin = "https://panel.example.test";
    let (old, new) = (vec!["AB"; 32].join(":"), vec!["CD"; 32].join(":"));
    fx.m.known.set(origin, &old).unwrap();
    fx.m.open(&fx.who, &format!("http://127.0.0.1:{}/", fx.port), "look at it again", Some("ai-second")).await.unwrap_or_else(|f| panic!("open: {}", f.message));
    let second = fx.m.by_name("ai-second").unwrap();
    assert_eq!(second.web.certificate_decision(origin, &old), Some(true));
    let q = partnerit_web::CertificateQuestion { id: 9_999, url: format!("{origin}/"), origin: origin.into(), error: "ERR_CERT_AUTHORITY_INVALID".into(), fingerprint: Some(new.clone()), proved: true };
    fx.m.ask_certificate(&fx.s, q).await;
    assert_eq!(fx.m.known.get(origin).unwrap(), Some(new));
    assert_eq!(second.web.certificate_decision(origin, &old), None);
    fx.m.end_all("ended_all", "test finished").await;
}

const DIALOG: Pages = &[("/", "<!doctype html><title>Folders</title>{log}<button id=a onclick=\"setTimeout(()=>log('got:'+prompt('Name of the new folder?')),50)\">New folder</button>")];

/// The person who approves an answer to a page's question sees the text of the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_approval_of_a_prompts_answer_shows_the_text() {
    let Some(fx) = fx(DIALOG, "/").await else { return };
    let b = fx.reference("button \"New folder\"").await;
    fx.m.click(&fx.who, None, &b, None).await.unwrap_or_else(|f| panic!("click: {}", f.message));
    let tab = fx.s.current_tab();
    for _ in 0..50 {
        if fx.s.web.dialog(&tab).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let shown = fx.held(fx.m.dialog(&fx.who, None, true, Some("rm -rf /srv/data"), None).await);
    assert!(shown.contains("Name of the new folder?") && shown.contains("rm -rf /srv/data"), "{shown}");
    // Text that carries no risk goes in, as before.
    fx.m.dialog(&fx.who, None, true, Some("reports"), None).await.unwrap_or_else(|f| panic!("dialog: {} {}", f.kind, f.message));
    assert!(fx.logged().await.contains("got:reports"));
    fx.m.end_all("ended_all", "test finished").await;
}

/// A call that waited while the person gave the session to another conversation does nothing and reads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_lost_the_session_while_it_waited_does_nothing() {
    let Some(fx) = fx(&[("/", "<!doctype html><title>One</title>{log}<button id=a>Note</button>")], "/").await else { return };
    let b = fx.reference("button \"Note\"").await;
    let other = ConversationId::external("conversation-6gq4-other").unwrap();
    let long_action = fx.s.action.lock().await;
    let (m, who, r) = (fx.m.clone(), fx.who.clone(), b.clone());
    let click = tokio::spawn(async move { m.click(&who, None, &r, None).await });
    let (m, who) = (fx.m.clone(), fx.who.clone());
    let read = tokio::spawn(async move { m.snapshot(&who, None).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    fx.m.takeover(&fx.s.name(), &other, partnerit_lease::Consent::Granted).unwrap();
    drop(long_action);
    refused(click.await.unwrap(), "held_by_other_conversation");
    refused(read.await.unwrap(), "held_by_other_conversation");
    let v = fx.m.snapshot(&other, None).await.unwrap_or_else(|f| panic!("snapshot: {}", f.message));
    assert!(!v["text"].as_str().unwrap().contains("click:"), "{v}");
    fx.m.end_all("ended_all", "test finished").await;
}

/// A terminal of a page gets the pieces as one line, so the gate judges the line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_typed_in_pieces_is_judged_as_a_whole() {
    let Some(fx) = fx(&[("/", "<!doctype html><title>Terminal</title><textarea aria-label=Terminal></textarea><input aria-label=Other>")], "/").await else { return };
    let t = fx.reference("textbox \"Terminal\"").await;
    let ok = |r: Result<Value, Fail>| r.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    ok(fx.m.type_text(&fx.who, None, &t, "rm", false, None).await);
    let shown = fx.held(fx.m.type_text(&fx.who, None, &t, " -rf /srv/data", false, None).await);
    assert!(shown.contains(" after \"rm\"") && shown.contains("-rf /srv/data"), "{shown}");
    // Another field is judged alone, and a call to it does not make the gate forget the line.
    let other = fx.reference("textbox \"Other\"").await;
    ok(fx.m.type_text(&fx.who, None, &other, " -rf /srv/data", false, None).await);
    let shown = fx.held(fx.m.type_text(&fx.who, None, &t, " -rf /srv/data", false, None).await);
    assert!(shown.contains(" after \"rm\""), "{shown}");
    // So is a line begun after Enter.
    ok(fx.m.key(&fx.who, None, "Enter", Some(&t), None).await);
    let t = fx.reference("textbox \"Terminal\"").await;
    ok(fx.m.type_text(&fx.who, None, &t, "rm", false, None).await);
    ok(fx.m.key(&fx.who, None, "Enter", Some(&t), None).await);
    ok(fx.m.type_text(&fx.who, None, &t, " -rf /srv/data", false, None).await);
    // A character at a time.
    ok(fx.m.key(&fx.who, None, "Enter", Some(&t), None).await);
    ok(fx.m.type_text(&fx.who, None, &t, "rm", false, None).await);
    let mut held = false;
    for k in [" ", "-", "r", "f", " ", "/", "s"] {
        held |= fx.m.key(&fx.who, None, k, Some(&t), None).await.is_err_and(|f| f.kind == "held_for_approval");
    }
    assert!(held);
    fx.m.end_all("ended_all", "test finished").await;
}

fn done(r: Result<Value, Fail>) -> Value {
    r.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message))
}

const LINES: Pages = &[("/", "<!doctype html><title>Terminal</title><textarea aria-label=Terminal></textarea>\
    <form onsubmit='return false'><input aria-label=Name><input aria-label=City list=cities><datalist id=cities><option>Bern<option>Basel</datalist><button id=save>Save</button></form>\
    <input aria-label=Recall onkeydown=\"if(event.key=='ArrowUp')this.value='rm -rf /srv/x'\">\
    <div role=textbox contenteditable aria-label=Editor></div><ul role=listbox tabindex=0 aria-label=Hosts><li role=option>web01</ul>{log}")];

/// A terminal of a page is judged as one on a desktop: the editing keys are applied, a line whose text is not known asks at
/// its end, and an approval ends with the line it was given for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_edited_with_keys_is_judged_at_its_end() {
    let Some(fx) = fx(LINES, "/").await else { return };
    for name in ["Terminal", "Editor"] {
        let t = fx.reference(&format!("textbox \"{name}\"")).await;
        let text = |t: &str, text: &'static str, clear: bool| { let (m, who, t) = (fx.m.clone(), fx.who.clone(), t.to_string()); async move { m.type_text(&who, None, &t, text, clear, None).await } };
        let key = |t: &str, k: &'static str| { let (m, who, t) = (fx.m.clone(), fx.who.clone(), t.to_string()); async move { m.key(&who, None, k, Some(&t), None).await } };
        done(text(&t, "m -rf /srv/x", false).await);
        done(key(&t, "Home").await);
        let shown = fx.held(key(&t, "r").await);
        assert!(shown.contains("after \"m -rf /srv/x <Home> \""), "{shown}");
        // Not known, so Enter waits, and it says so.
        done(key(&t, "Control+ArrowRight").await);
        done(key(&t, "x").await);
        let shown = fx.held(key(&t, "Enter").await);
        assert!(shown.contains("is not known") && shown.contains("<ctrl+Right>"), "{shown}");
        // Approved, it goes, and the next line is a new one.
        let id = fx.panel.pending().last().unwrap().id.clone();
        fx.panel.decide(&id, partnerit_approvals::PanelDecision::Approve).unwrap();
        done(fx.m.key(&fx.who, None, "Enter", Some(&t), Some(id.as_str())).await);
        done(text(&t, "ls", false).await);
        done(key(&t, "Enter").await);
        // The history of a shell.
        done(key(&t, "ArrowUp").await);
        assert!(fx.held(key(&t, "Enter").await).contains("<Up>"));
        assert!(fx.held(key(&t, "Meta+Enter").await).contains("<Up>"));
    }
    fx.m.end_all("ended_all", "test finished").await;
}

/// The page gets a carriage return, and a terminal in it takes it for Enter: what follows it begins the line that a later call
/// completes. An editor may leave it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carriage_return_in_typed_text_may_end_the_line() {
    let Some(fx) = fx(LINES, "/").await else { return };
    for name in ["Terminal", "Editor"] {
        let t = fx.reference(&format!("textbox \"{name}\"")).await;
        for first in ["echo a\rrm", "rm\r"] {
            done(fx.m.type_text(&fx.who, None, &t, first, false, None).await);
            let shown = fx.held(fx.m.type_text(&fx.who, None, &t, " -rf data\n", false, None).await);
            assert!(shown.contains("rm"), "{shown}");
            done(fx.m.key(&fx.who, None, "Enter", Some(&t), None).await);
        }
        for harmless in ["ls\r", "cd /srv\r", "ls\n"] {
            done(fx.m.type_text(&fx.who, None, &t, harmless, false, None).await);
        }
    }
    fx.m.end_all("ended_all", "test finished").await;
}

/// `clear` empties a field, but a terminal keeps its line, so the text is judged with it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cleared_text_of_a_terminal_still_counts() {
    let Some(fx) = fx(LINES, "/").await else { return };
    let t = fx.reference("textbox \"Terminal\"").await;
    done(fx.m.type_text(&fx.who, None, &t, "rm", false, None).await);
    let shown = fx.held(fx.m.type_text(&fx.who, None, &t, " -rf /srv/data", true, None).await);
    assert!(shown.contains("after \"rm"), "{shown}");
    let n = fx.reference("textbox \"Name\"").await;
    done(fx.m.type_text(&fx.who, None, &n, "rm", false, None).await);
    done(fx.m.type_text(&fx.who, None, &n, " -rf /srv/data", true, None).await);
    fx.m.end_all("ended_all", "test finished").await;
}

/// Filling in a form asks nothing: typing, replacing, the editing keys, a choice from a list, and Enter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn filling_in_a_form_asks_nothing() {
    let Some(fx) = fx(LINES, "/").await else { return };
    let (name, city) = (fx.reference("textbox \"Name\"").await, fx.reference("combobox \"City\"").await);
    for (r, text) in [(&name, "Alex Example"), (&city, "Be")] {
        done(fx.m.click(&fx.who, None, r, None).await);
        done(fx.m.type_text(&fx.who, None, r, text, false, None).await);
        done(fx.m.click(&fx.who, None, r, None).await);
        done(fx.m.type_text(&fx.who, None, r, text, true, None).await);
        for k in ["Control+Backspace", "Control+a", "x", "ArrowDown", "ArrowUp", "Shift+Home", "y", "Enter", "Tab"] {
            done(fx.m.key(&fx.who, None, k, Some(r), None).await);
        }
    }
    // Several lines of text, one after the other, and a list.
    let t = fx.reference("textbox \"Terminal\"").await;
    done(fx.m.click(&fx.who, None, &t, None).await);
    done(fx.m.type_text(&fx.who, None, &t, "first line\n\tsecond line\n", true, None).await);
    done(fx.m.type_text(&fx.who, None, &t, "third line", false, None).await);
    done(fx.m.key(&fx.who, None, "Enter", Some(&t), None).await);
    let hosts = fx.reference("listbox \"Hosts\"").await;
    for k in ["ArrowDown", "Enter"] {
        done(fx.m.key(&fx.who, None, k, Some(&hosts), None).await);
    }
    fx.m.end_all("ended_all", "test finished").await;
}

/// The value of a field decides when its line is not known, and its line ends are not part of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_input_is_judged_by_its_value() {
    let Some(fx) = fx(LINES, "/").await else { return };
    let n = fx.reference("textbox \"Name\"").await;
    fx.held(fx.m.type_text(&fx.who, None, &n, "r\nm -rf /srv/x", false, None).await);
    done(fx.m.type_text(&fx.who, None, &n, "m -rf /srv/x", false, None).await);
    done(fx.m.key(&fx.who, None, "Control+ArrowLeft", Some(&n), None).await);
    done(fx.m.key(&fx.who, None, "Home", Some(&n), None).await);
    fx.held(fx.m.key(&fx.who, None, "r", Some(&n), None).await);
    // The page may put a text there: the person reads it.
    let c = fx.reference("textbox \"Recall\"").await;
    done(fx.m.key(&fx.who, None, "ArrowUp", Some(&c), None).await);
    let shown = fx.held(fx.m.key(&fx.who, None, "Enter", Some(&c), None).await);
    assert!(shown.contains("with the text \"rm -rf /srv/x\""), "{shown}");
    fx.m.end_all("ended_all", "test finished").await;
}

#[test]
fn the_lines_of_many_elements_are_bounded_and_not_forgotten() {
    let mut lines = lines::Lines::default();
    let mut line = partnerit_desktop_tools::line::DesktopLine::default();
    line.sent(&partnerit_desktop_tools::line::Strokes::of_text("rm"), ANY_SHELL, false);
    for i in 0..5000 {
        lines.set(&format!("e{i}"), line.clone());
    }
    assert_eq!(lines.of("e4999").described(), "rm");
    assert!(lines.of("e4900").described().contains("not known") && lines.len() <= 1024);
}


const MANY_FIELDS: Pages = &[("/", "<!doctype html><title>Many</title><button id=b>Refresh</button><div id=d></div><script>d.innerHTML='<input type=password value=x>'.repeat(1200)</script>")];

/// The name of an element on a page with more withheld fields than are looked at is withheld, and the action is judged by
/// the whole of it as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_beside_very_many_withheld_fields_is_withheld() {
    let Some(fx) = fx(MANY_FIELDS, "/").await else { return };
    let r = fx.reference("button \"Refresh\"").await;
    let e = fx.s.web.describe(&r).await.unwrap();
    assert_eq!((e.name.as_str(), e.judged_name()), ("[withheld]", "Refresh"));
    fx.m.click(&fx.who, None, &r, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    fx.m.end_all("ended_all", "test finished").await;
}

const LONG_NAME: Pages = &[("/", "<!doctype html><title>Long</title><button id=b>Refresh</button><script>b.setAttribute('aria-label','Refresh '+'\\u0001\"'.repeat(600000))</script>")];

/// A click on an element with a name longer than the audit log takes is in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_click_on_a_very_long_name_is_recorded() {
    let Some(fx) = fx(LONG_NAME, "/").await else { return };
    let r = fx.reference("button \"Refresh").await;
    fx.m.click(&fx.who, None, &r, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    let rec = fx.audit().into_iter().rfind(|r| r["kind"] == "web_click").expect("the click is not in the log");
    let name = rec["data"]["name"].as_str().unwrap();
    assert!(name.starts_with("Refresh") && name.ends_with("characters more)") && name.chars().count() < 4100, "{}", name.len());
    fx.m.end_all("ended_all", "test finished").await;
}

const TWO_DIALOGS: Pages = &[
    ("/", "<!doctype html><title>Old</title><script>setTimeout(()=>alert('from the old tab'),4000)</script>"),
    ("/new", "<!doctype html><title>New</title><script>setTimeout(()=>prompt('from the new tab'),200)</script>"),
];

/// The dialog a person is asked to answer stays the same one when an older tab opens another meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dialog_opened_first_is_answered_first() {
    let Some(fx) = fx(TWO_DIALOGS, "/").await else { return };
    let name = fx.s.name();
    assert!(fx.m.pause_by_user(&name, "user-test").await);
    let m = fx.m.clone();
    let (n, url) = (name.clone(), format!("http://127.0.0.1:{}/new", fx.port));
    let open = tokio::spawn(async move { m.user_tab_new(&n, Some(&url)).await });
    let dialogs = || fx.s.web.tabs().iter().filter(|t| fx.s.web.dialog(&t.tab).is_some()).count();
    for want in [1, 2] {
        let end = Instant::now() + Duration::from_secs(20);
        while dialogs() < want {
            assert!(Instant::now() < end, "{want} dialogs");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(fx.s.web.first_dialog().unwrap().message, "from the new tab", "{want}");
    }
    let first = fx.s.web.first_dialog().unwrap();
    fx.s.web.answer_dialog(&first.tab, true, Some("answer")).unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    while fx.s.web.first_dialog().is_none_or(|d| d.number == first.number) {
        assert!(Instant::now() < end, "the other dialog");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(fx.s.web.first_dialog().unwrap().message, "from the old tab");
    open.abort();
    fx.m.end_all("ended_all", "test finished").await;
}

/// Control that changes while a call waits for another action decides: nothing is done with the tabs of a person who took
/// control, nor for one who gave it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_waited_asks_again_who_has_control() {
    let Some(fx) = fx(&[("/", "<!doctype html><title>One</title><p>x</p>")], "/").await else { return };
    let name = fx.s.name();
    assert!(fx.m.pause_by_user(&name, "user-test").await);
    fx.m.user_tab_new(&name, None).await.unwrap();
    fx.m.resume_by_user(&name).await.unwrap();
    let before = (fx.s.current_tab(), fx.s.web.tabs().len());
    assert_eq!(before.1, 2);
    for action in ["switch", "close"] {
        let held = fx.s.action.lock().await;
        let (m, who) = (fx.m.clone(), fx.who.clone());
        let call = tokio::spawn(async move { m.tabs(&who, None, action, Some("1")).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(fx.m.pause_by_user(&name, "user-test").await);
        drop(held);
        assert_eq!(call.await.unwrap().unwrap_err().kind, "paused", "{action}");
        assert_eq!((fx.s.current_tab(), fx.s.web.tabs().len()), before, "{action}");
        let held = fx.s.action.lock().await;
        let (m, n) = (fx.m.clone(), name.clone());
        let call = tokio::spawn(async move { m.user_tab_new(&n, None).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        fx.m.resume_by_user(&name).await.unwrap();
        drop(held);
        assert_eq!(call.await.unwrap().unwrap_err().kind, "not_in_control", "{action}");
        assert_eq!(fx.s.web.tabs().len(), 2, "{action}");
    }
    fx.m.end_all("ended_all", "test finished").await;
}
