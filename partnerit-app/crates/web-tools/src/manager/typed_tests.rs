//! What the person typed stays out of names, snapshots and pictures (job-6gq4), on pages of the test's own server in a real
//! browser. The typed texts are visibly fake.

use super::page_tests::{find, fx, Fx, Pages};
use super::*;
use partnerit_web::{MouseButton, UserInput};

/// Where the person clicks: an element's centre in frame pixels.
async fn at(fx: &Fx, reference: &str) -> (f64, f64) {
    let (x, y, w, h) = fx.s.web.bounds(reference).await.unwrap();
    (x + w / 2.0, y + h / 2.0)
}

fn click_and_type(fx: &Fx, (x, y): (f64, f64), text: &str) {
    let press = |down| UserInput::Button { button: MouseButton::Left, down };
    fx.m.user_input(&fx.s.name(), &[UserInput::Move { x, y }, press(true), press(false), UserInput::Text { text: text.into() }]).unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
}

impl Fx {
    /// The person takes control, types into the elements and gives control back at once.
    async fn person_types(&self, into: &[(&str, &str)]) -> usize {
        let mut places = Vec::new();
        for (head, text) in into {
            places.push((at(self, &self.reference(head).await).await, *text));
        }
        assert!(self.m.pause_by_user(&self.s.name(), "user-test").await);
        for (p, text) in places {
            click_and_type(self, p, text);
        }
        self.m.resume_by_user(&self.s.name()).await.unwrap()
    }

    /// The whole result of a snapshot, title and address too.
    async fn seen(&self) -> String {
        self.m.snapshot(&self.who, None).await.unwrap_or_else(|f| panic!("snapshot: {} {}", f.kind, f.message)).to_string()
    }

    async fn press_button(&self, name: &str) {
        let b = self.reference(&format!("button \"{name}\"")).await;
        self.m.click(&self.who, None, &b, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    }
}

const EDITORS: Pages = &[
    ("/", "<!doctype html><title>Editors</title><style>div,h1,iframe,p{width:500px;height:40px;margin:4px;font:16px sans-serif}</style>\
        <div id=a contenteditable role=textbox aria-label=Rich><p>old text</p></div>\
        <div contenteditable=false><div id=b contenteditable=plaintext-only aria-label=Plain role=textbox>x</div></div>\
        <h1 id=c contenteditable>Heading</h1><iframe id=f title=Design src=/design></iframe><p>Beside the editors</p>"),
    ("/design", "<!doctype html><title>D</title><body><p>in the frame</p><script>document.designMode='on'</script>"),
];

/// Every kind of editable element holds what the person typed, not only form controls: none of it is in a snapshot or a
/// picture, and what the person did not touch stays readable.
#[tokio::test(flavor = "multi_thread")]
async fn typed_text_in_any_editor_is_withheld() {
    let Some(fx) = fx(EDITORS, "/").await else { return };
    fx.reference("StaticText \"in the frame\"").await;
    let n = fx.person_types(&[("textbox \"Rich\"", "FAKE-alpha"), ("textbox \"Plain\"", "FAKE-beta"), ("heading \"\"", "FAKE-gamma"), ("StaticText \"in the frame\"", "FAKE-delta")]).await;
    assert_eq!(n, 4);
    let seen = fx.seen().await;
    assert!(!seen.contains("FAKE"), "{seen}");
    assert!(seen.contains("Beside the editors") && seen.contains("textbox \\\"Rich\\\" edited-by-user"), "{seen}");
    let (v, _) = fx.m.screenshot(&fx.who, None, None).await.unwrap();
    assert_eq!(v["masked_fields"], 4, "{v}");
}

const NAMES: Pages = &[(
    "/",
    "<!doctype html><title>Names</title><table><tr><td id=cell>Note <input id=n aria-label=Note2 size=40></td></tr></table>\
     <button aria-labelledby=n id=by>x</button><div role=button tabindex=-1 id=wrap style='width:240px'>Do <span contenteditable style='display:inline-block;width:200px;height:20px'></span></div>\
     <a href='#k'>web01</a>",
)];

/// A name made of a field's content repeats it. The names of a cell around the field and of a button named after it leave
/// the text out, also in an action's result, while another element with the same text keeps its name. The gate still judges
/// the whole name.
#[tokio::test(flavor = "multi_thread")]
async fn names_do_not_repeat_what_the_person_typed() {
    let Some(fx) = fx(NAMES, "/").await else { return };
    assert_eq!(fx.person_types(&[("textbox \"Note2\"", "web01")]).await, 1);
    let snap = fx.snapshot().await;
    assert!(snap.contains("Cell \"Note [withheld]\"") && snap.contains("button \"[withheld]\"") && snap.contains("link \"web01\""), "{snap}");
    assert_eq!(snap.matches("web01").count(), 1, "only the link: {snap}");
    let cell = find(&snap, "LayoutTableCell").unwrap();
    let r = fx.m.click(&fx.who, None, &cell, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    assert!(!r.to_string().contains("web01"), "{r}");
    // What the person typed is the button's name now, and it is destructive.
    fx.person_types(&[("button \"Do \"", "Delete")]).await;
    let snap = fx.snapshot().await;
    let button = find(&snap, "button \"Do [withheld]\"").unwrap_or_else(|| panic!("{snap}"));
    let f = fx.m.click(&fx.who, None, &button, None).await.unwrap_err();
    assert_eq!(f.kind, "held_for_approval", "{}", f.message);
    assert!(!format!("{} {}", f.message, f.data).contains("Delete"), "{} {}", f.message, f.data);
    assert!(!fx.audit().iter().any(|l| l.to_string().contains("Do Delete")));
}

const HISTORY: Pages = &[
    ("/", "<!doctype html><title>First</title><label>Comment <input name=c></label><label>Zone <input name=z value=page-default></label><script>onunload=()=>{}</script>"),
    ("/cached", "<!doctype html><title>Cached</title><label>Comment <input name=c></label><div contenteditable role=textbox aria-label=Rich>text</div>"),
    ("/other", "<!doctype html><title>Other</title><p>Another page"),
];

/// The browser restores what was entered on a page of the history. It is recognised, also on a page the person left while
/// they had control.
#[tokio::test(flavor = "multi_thread")]
async fn text_restored_from_the_history_is_withheld() {
    let Some(fx) = fx(HISTORY, "/").await else { return };
    for path in ["/", "/cached"] {
        fx.go(path).await;
        assert_eq!(fx.person_types(&[("textbox \"Comment\"", "FAKE-first")]).await, 1);
        fx.go("/other").await;
        fx.m.back(&fx.who, None).await.unwrap();
        let seen = fx.seen().await;
        assert!(!seen.contains("FAKE") && seen.contains("Comment\\\" edited-by-user"), "{path}: {seen}");
        assert!(path != "/" || seen.contains("page-default"), "the page's own value stays readable: {seen}");
        // The person leaves the page themselves.
        fx.go(path).await;
        let field = at(&fx, &fx.reference("textbox \"Comment\"").await).await;
        assert!(fx.m.pause_by_user(&fx.s.name(), "user-test").await);
        click_and_type(&fx, field, "FAKE-second");
        fx.m.user_navigate(&fx.s.name(), &format!("http://127.0.0.1:{}/other", fx.port)).await.unwrap();
        fx.reference_of_title("Other").await;
        fx.m.resume_by_user(&fx.s.name()).await.unwrap();
        fx.m.back(&fx.who, None).await.unwrap();
        let seen = fx.seen().await;
        assert!(!seen.contains("FAKE") && seen.contains("Comment\\\" edited-by-user"), "{path}: {seen}");
    }
}

impl Fx {
    async fn reference_of_title(&self, title: &str) {
        // Up to 30 s: a page can take long on Windows while the other tests run their browsers.
        for _ in 0..600 {
            if self.s.web.tabs().iter().any(|t| t.title == title) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no page {title}");
    }
}

const RERENDER: Pages = &[("/", "<!doctype html><title>App</title><div id=root></div><script>const draw=v=>{root.innerHTML='<label>Name <input name=n></label>';root.querySelector('input').value=v};draw('')</script><button onclick=\"draw(root.querySelector('input').value)\">Again</button>")];

/// A page that draws its form again puts the text into a new field.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_drawn_again_keeps_the_text_withheld() {
    let Some(fx) = fx(RERENDER, "/").await else { return };
    assert_eq!(fx.person_types(&[("textbox \"Name\"", "FAKE-name")]).await, 1);
    fx.press_button("Again").await;
    let seen = fx.seen().await;
    assert!(!seen.contains("FAKE") && seen.contains("Name\\\" edited-by-user"), "{seen}");
}

const REDRAWN_WHILE_READ: Pages = &[(
    "/",
    "<!doctype html><title>App</title><div id=root><label>Name <input name=n></label></div><p>end\
     <script>let left=0;setInterval(()=>{if(left>0&&left--){const v=root.querySelector('input').value;root.innerHTML='<label>Name <input name=n></label>';root.querySelector('input').value=v+left}},1);\
     root.oninput=()=>{left=4000}</script>",
)];

/// A form that is drawn again while the page is read: the new field is not the one that was read, and what the person typed
/// is not shown with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_drawn_again_while_it_is_read_shows_nothing() {
    let Some(fx) = fx(REDRAWN_WHILE_READ, "/").await else { return };
    fx.person_types(&[("textbox \"Name\"", "FAKE-name")]).await;
    let mut refused = 0;
    for _ in 0..30 {
        match fx.m.snapshot(&fx.who, None).await {
            Ok(v) => assert!(!v.to_string().contains("FAKE"), "{v}"),
            Err(f) => {
                assert_eq!(f.kind, "element_changed", "{}", f.message);
                refused += 1;
            }
        }
    }
    println!("{refused} of 30 snapshots were refused");
}

const LOCKED: Pages = &[(
    "/",
    "<!doctype html><title>Editor</title><div id=e contenteditable role=textbox aria-label=Rich style='width:300px;height:40px'></div>\
     <button aria-labelledby=h id=by>x</button><input id=h aria-label=Hidden>\
     <script>const lock=()=>{e.removeAttribute('contenteditable');e.removeAttribute('role')};e.oninput=()=>setTimeout(lock,200);h.oninput=()=>{setTimeout(()=>h.style.display='none',200)}</script>",
)];

/// An element the page made read-only after the person typed in it, and a field that was hidden and names a button: neither
/// shows the text.
#[tokio::test(flavor = "multi_thread")]
async fn an_editor_that_is_locked_and_a_field_that_is_hidden_stay_withheld() {
    let Some(fx) = fx(LOCKED, "/").await else { return };
    let rich = fx.reference("textbox \"Rich\"").await;
    let places = [at(&fx, &rich).await, at(&fx, &fx.reference("textbox \"Hidden\"").await).await];
    assert!(fx.m.pause_by_user(&fx.s.name(), "user-test").await);
    for (p, text) in places.into_iter().zip(["FAKE-editor", "FAKE-hidden"]) {
        click_and_type(&fx, p, text);
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    fx.m.resume_by_user(&fx.s.name()).await.unwrap();
    let seen = fx.seen().await;
    assert!(!seen.contains("FAKE") && seen.contains("button \\\"[withheld]\\\""), "{seen}");
    // Nor does a click on it.
    let v = fx.m.click(&fx.who, None, &rich, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    let recorded = fx.audit().into_iter().rfind(|r| r["kind"] == "web_click").unwrap();
    assert!(!format!("{v}{recorded}").contains("FAKE"), "{v} {recorded}");
}

const ADDRESS: Pages = &[
    ("/", "<!doctype html><title>Search</title><form action=/found><input name=q aria-label=Find><button>Go</button></form>"),
    ("/found", "<!doctype html><title>Found</title><p>results"),
];

/// The address of a page the person's form led to has what they typed in its query. A result says where the page is without
/// it, and while the person has control nothing of the page.
#[tokio::test(flavor = "multi_thread")]
async fn results_have_no_query_and_nothing_of_a_page_the_person_is_on() {
    let Some(fx) = fx(ADDRESS, "/").await else { return };
    let field = at(&fx, &fx.reference("textbox \"Find\"").await).await;
    let (name, who) = (fx.s.name(), fx.who.clone());
    let waits = tokio::spawn({
        let (m, who) = (fx.m.clone(), who.clone());
        async move { m.wait(&who, None, WaitFor::Text("never there".into()), Duration::from_secs(5)).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fx.m.pause_by_user(&name, "user-test").await);
    assert_eq!(waits.await.unwrap().unwrap_err().kind, "paused");
    click_and_type(&fx, field, "FAKE-query");
    fx.m.user_navigate(&name, &format!("http://127.0.0.1:{}/found?q=FAKE-query#FAKE-part", fx.port)).await.unwrap();
    fx.reference_of_title("Found").await;
    let status = fx.m.status(&who, None).await.unwrap();
    assert!(status["page"]["not_read"].is_string() && status["page"].get("url").is_none(), "{status}");
    assert_eq!(fx.m.tabs(&who, None, "list", None).await.unwrap_err().kind, "paused");
    let sessions = fx.m.sessions(&who);
    assert!(!format!("{status}{sessions}").contains("/found"), "{status} {sessions}");
    fx.m.resume_by_user(&name).await.unwrap();
    let at = format!("http://127.0.0.1:{}/found", fx.port);
    let status = fx.m.status(&who, None).await.unwrap();
    let tabs = fx.m.tabs(&who, None, "list", None).await.unwrap();
    assert_eq!((&status["page"]["url"], &tabs["tabs"][0]["url"]), (&json!(at), &json!(at)));
    assert!(status["page"]["url_shortened"].is_string() && !format!("{status}{tabs}").contains("FAKE"), "{status} {tabs}");
}

/// A wait for an element does not confirm a secret that the snapshot withholds.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_does_not_confirm_a_secret() {
    let secret = format!("ghp_{}", "F4ke".repeat(9));
    let page: &'static str = Box::leak(format!("<!doctype html><title>T</title><button>Copy {secret}</button>").into_boxed_str());
    let pages: Pages = Box::leak(Box::new([("/", page)]));
    let Some(fx) = fx(pages, "/").await else { return };
    let found = |name: &str| WaitFor::Element { role: Some("button".into()), name: Some(name.into()) };
    let wait = |w: WaitFor| fx.m.wait(&fx.who, None, w, Duration::from_millis(400));
    assert_eq!(wait(found("Copy")).await.unwrap()["found"], true);
    assert_eq!(wait(found(&secret[..12])).await.unwrap()["found"], false);
}

const DIALOG: Pages = &[("/", "<!doctype html><title>Dialog</title><label>Comment <input id=c></label><script>c.oninput=()=>setTimeout(()=>{alert('Saved');document.title='closed'},300)</script>")];

/// A dialog of the page holds its scripts, so the edits cannot be marked when control is given back. Nothing is read until
/// they are.
#[tokio::test(flavor = "multi_thread")]
async fn edits_behind_a_dialog_are_marked_before_anything_is_read() {
    let Some(fx) = fx(DIALOG, "/").await else { return };
    let field = at(&fx, &fx.reference("textbox \"Comment\"").await).await;
    assert!(fx.m.pause_by_user(&fx.s.name(), "user-test").await);
    click_and_type(&fx, field, "FAKE-comment");
    let tab = fx.s.current_tab();
    for _ in 0..100 {
        if fx.s.web.dialog(&tab).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fx.s.web.dialog(&tab).is_some());
    fx.m.resume_by_user(&fx.s.name()).await.unwrap();
    assert_eq!(fx.m.snapshot(&fx.who, None).await.unwrap_err().kind, "dialog_open");
    fx.m.dialog(&fx.who, None, true, None, None).await.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    let seen = fx.seen().await;
    assert!(!seen.contains("FAKE") && seen.contains("Comment\\\" edited-by-user"), "{seen}");
    assert!(seen.contains("\"edited_by_user\":[{"), "{seen}");
    let (v, _) = fx.m.screenshot(&fx.who, None, None).await.unwrap();
    assert_eq!(v["masked_fields"], 1, "{v}");
}

const DEEP: Pages = &[("/", "<!doctype html><title>Deep</title><body><script>let e=document.body;for(let i=0;i<220;i++)e=e.appendChild(document.createElement('div'));\
    e.innerHTML='<label>Comment <input name=c></label><label>Password <input type=password></label>'</script>")];

/// A page nested deeper than one answer of the browser is read in parts.
#[tokio::test(flavor = "multi_thread")]
async fn a_deeply_nested_page_is_read_and_its_edits_are_marked() {
    let Some(fx) = fx(DEEP, "/").await else { return };
    assert_eq!(fx.person_types(&[("textbox \"Comment\"", "FAKE-deep")]).await, 1);
    let v = fx.m.snapshot(&fx.who, None).await.unwrap();
    assert!(!v.to_string().contains("FAKE") && v["secret_fields"] == 1 && v["edited_fields"] == 1, "{v}");
}

const ECHO: Pages = &[("/", "<!doctype html><title>Echo</title><label>Password <input type=password id=p></label><p id=o></p><script>p.oninput=()=>{o.textContent='You entered '+p.value+' here'}</script>")];

/// A page that shows an entered password as text: it is not in the snapshot, and the picture covers it.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_shown_as_text_is_withheld() {
    let Some(fx) = fx(ECHO, "/").await else { return };
    assert_eq!(fx.person_types(&[("textbox \"Password\"", "FAKE pass, word")]).await, 1);
    let seen = fx.seen().await;
    assert!(!seen.contains("FAKE") && seen.contains("You entered [withheld] here"), "{seen}");
    let (v, _) = fx.m.screenshot(&fx.who, None, None).await.unwrap();
    assert_eq!(v["masked_fields"], 2, "{v}");
}

/// The person's input is closed while the control changes hands, and keys sent just before are the last ones counted: what
/// is typed never falls between the two readings of the fields.
#[tokio::test(flavor = "multi_thread")]
async fn no_key_falls_between_the_sides() {
    let Some(fx) = fx(HISTORY, "/").await else { return };
    let field = at(&fx, &fx.reference("textbox \"Comment\"").await).await;
    let name = fx.s.name();
    for i in 0..5 {
        let turn = fx.s.turn.lock().await;
        let (m, n) = (fx.m.clone(), name.clone());
        let taking = tokio::spawn(async move { m.pause_by_user(&n, "user-test").await });
        while !fx.s.paused() {
            tokio::task::yield_now().await;
        }
        assert_eq!(fx.m.user_input(&name, &[UserInput::Text { text: "x".into() }]).unwrap_err().kind, "control_changes");
        drop(turn);
        assert!(taking.await.unwrap());
        for c in "FAKE-keys".chars() {
            click_and_type(&fx, field, &c.to_string());
        }
        assert_eq!(fx.m.resume_by_user(&name).await, Some(1), "round {i}");
        assert_eq!(fx.m.user_input(&name, &[UserInput::Text { text: "x".into() }]).unwrap_err().kind, "not_paused");
        let seen = fx.seen().await;
        assert!(!seen.contains("FAKE") && !seen.contains("keys"), "{seen}");
        fx.go("/").await;
    }
}

const MOVING: Pages = &[("/", "<!doctype html><title>Moving</title><style>#c{position:absolute;top:100px;left:0;width:200px;height:30px;font-size:20px;color:#f00}</style><input id=c aria-label=Comment>\
    <button onclick=\"let x=0;setInterval(()=>{x=(x+7)%600;c.style.left=x+'px'},1)\">Go</button>")];

/// A field that moves while the picture is taken is covered where it was before and after; the picture is not returned
/// without knowing where it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_moving_field_is_covered() {
    let Some(fx) = fx(MOVING, "/").await else { return };
    assert_eq!(fx.person_types(&[("textbox \"Comment\"", "FAKE")]).await, 1);
    fx.press_button("Go").await;
    let (v, _) = fx.m.screenshot(&fx.who, None, None).await.unwrap();
    assert_eq!(v["masked_fields"], 2, "{v}");
}

const REPEATS: Pages = &[("/", "<!doctype html><title>Repeats</title><label>Password <input type=password id=p></label><button id=b>Copy</button><div id=g role=group aria-label=Card style='width:200px;height:30px'><span id=s></span></div>\
    <select id=l aria-label=Kind><option>a<option id=o>b</select><button id=a>Ask</button><button id=q>Prompt</button>\
    <script>p.oninput=()=>{const v=p.value;b.textContent='Copy '+v;s.textContent='Now '+v;o.textContent='with '+v;document.title='Title '+v;\
    a.onclick=()=>setTimeout(()=>alert('It is '+v),50);q.onclick=()=>setTimeout(()=>prompt('Delete '+v+'?',v),50)}</script>")];

/// What a page makes of an entered password is in no result and no record: names, what a click acts on, options, the title,
/// dialogs, and the text of an approval.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_the_page_repeats_is_in_no_result_and_no_record() {
    let Some(fx) = fx(REPEATS, "/").await else { return };
    assert_eq!(fx.person_types(&[("textbox \"Password\"", "FAKE-pass")]).await, 1);
    let mut said = Vec::new();
    let ok = |r: Result<Value, Fail>| r.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message)).to_string();
    let copy = fx.reference("button \"Copy [withheld]\"").await;
    said.push(ok(fx.m.click(&fx.who, None, &copy, None).await));
    assert!(said[0].contains("Copy [withheld]") && said[0].contains("Title [withheld]"), "{}", said[0]);
    said.push(ok(fx.m.key(&fx.who, None, "Tab", Some(&copy), None).await));
    let card = fx.reference("group \"Card\"").await;
    said.push(ok(fx.m.click(&fx.who, None, &card, None).await));
    assert!(said[2].contains("Now [withheld]"), "{}", said[2]);
    let list = fx.reference("combobox \"Kind\"").await;
    said.push(ok(fx.m.select(&fx.who, None, &list, OptionChoice::Index(1), None).await));
    let f = fx.m.select(&fx.who, None, &list, OptionChoice::Index(9), None).await.unwrap_err();
    said.push(format!("{} {}", f.message, f.data));
    said.push(ok(fx.m.tabs(&fx.who, None, "list", None).await));
    said.push(fx.m.sessions(&fx.who).to_string());
    let tab = fx.s.current_tab();
    for name in ["Ask", "Prompt"] {
        let b = fx.reference(&format!("button \"{name}\"")).await;
        said.push(ok(fx.m.click(&fx.who, None, &b, None).await));
        for _ in 0..100 {
            if fx.s.web.dialog(&tab).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let v = ok(fx.m.status(&fx.who, None).await);
        assert!(v.contains(if name == "Ask" { "It is [withheld]" } else { "Delete [withheld]?" }), "{v}");
        said.push(v);
        if name == "Prompt" {
            said.push(fx.held(fx.m.dialog(&fx.who, None, true, None, None).await));
        }
        said.push(ok(fx.m.dialog(&fx.who, None, name == "Ask", None, None).await));
    }
    said.push(format!("{:?}", fx.panel.pending()));
    said.extend(fx.audit().iter().map(Value::to_string));
    for t in said {
        assert!(!t.contains("FAKE-pass"), "{t}");
    }
    fx.m.end_all("ended_all", "test finished").await;
}

const PATHS: Pages = &[
    ("/", "<!doctype html><title>Login</title><label>Password <input type=password id=p></label><button onclick=\"location.href='/in/'+encodeURIComponent(p.value)+'/panel'\">Go</button>\
        <button onclick=\"document.title='You typed '+encodeURIComponent(p.value)\">Show</button>"),
    ("/in/FAKE%20pass%2F1/panel", "<!doctype html><p>In</p>"),
];

/// job-qa9t: a page that puts the entered password into its path, where no result and no record repeats it; the rest of the
/// address stays readable.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_in_the_address_is_in_no_result_and_no_record() {
    let Some(fx) = fx(PATHS, "/").await else { return };
    assert_eq!(fx.person_types(&[("textbox \"Password\"", "FAKE pass/1")]).await, 1);
    let ok = |r: Result<Value, Fail>| r.unwrap_or_else(|f| panic!("{} {}", f.kind, f.message)).to_string();
    let mut said = Vec::new();
    let show = fx.reference("button \"Show\"").await;
    said.push(ok(fx.m.click(&fx.who, None, &show, None).await));
    assert!(said[0].contains("You typed [withheld]"), "{}", said[0]);
    let go = fx.reference("button \"Go\"").await;
    said.push(ok(fx.m.click(&fx.who, None, &go, None).await));
    // Waits for the next page; its title is its address.
    fx.reference("paragraph").await;
    let place = format!("http://127.0.0.1:{}/in/[withheld]/panel", fx.port);
    for v in [ok(fx.m.status(&fx.who, None).await), ok(fx.m.tabs(&fx.who, None, "list", None).await), fx.seen().await, fx.m.sessions(&fx.who).to_string()] {
        assert!(v.contains(&place), "{v}");
        said.push(v);
    }
    said.push(fx.held(fx.m.key(&fx.who, None, "Control+Alt+Delete", None, None).await));
    said.push(ok(fx.m.navigate(&fx.who, None, &format!("{}#top", place.replace("[withheld]", "FAKE%20pass%2F1"))).await));
    said.push(format!("{:?}", fx.panel.pending()));
    said.extend(fx.audit().iter().map(Value::to_string));
    for t in said {
        assert!(!t.contains("FAKE"), "{t}");
    }
    fx.m.end_all("ended_all", "test finished").await;
}

const TITLED: Pages = &[("/", "<!doctype html><title>Calm</title><label>Note <input id=n></label><script>n.addEventListener('input',()=>{document.title=n.value?'Now '+n.value:'Calm'})</script>")];

/// job-qa9t: a page that shows in its title what is being typed. While the person types, and in a call that began then and
/// ended after they gave control back, no result has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_title_made_of_what_the_person_types_is_not_given() {
    let Some(fx) = fx(TITLED, "/").await else { return };
    let (name, who) = (fx.s.name(), fx.who.clone());
    let place = at(&fx, &fx.reference("textbox \"Note\"").await).await;
    let done = Arc::new(AtomicBool::new(false));
    let asking = tokio::spawn({
        let (m, who, done) = (fx.m.clone(), who.clone(), done.clone());
        async move {
            let (mut said, mut read) = (Vec::new(), 0);
            while !done.load(Ordering::SeqCst) {
                let status = m.status(&who, None).await.map_or_else(|f| f.message, |v| v.to_string());
                let tabs = m.tabs(&who, None, "list", None).await.map_or_else(|f| f.message, |v| v.to_string());
                read += usize::from(status.contains("Calm"));
                said.extend([status, tabs, m.sessions(&who).to_string()]);
                tokio::task::yield_now().await;
            }
            (said, read)
        }
    });
    let titled = |want: &'static str| {
        let (web, tab) = (fx.s.web.clone(), fx.s.current_tab());
        async move {
            let until = Instant::now() + Duration::from_secs(10);
            while web.page_info(&tab).await.unwrap().title != want {
                assert!(Instant::now() < until, "the title is not {want:?}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    for _ in 0..15 {
        assert!(fx.m.pause_by_user(&name, "user-test").await);
        click_and_type(&fx, place, "FAKE-note");
        titled("Now FAKE-note").await;
        let keys: Vec<UserInput> = (0..9).flat_map(|_| [true, false].map(|down| UserInput::Key { code: "Backspace".into(), key: Some("Backspace".into()), down })).collect();
        fx.m.user_input(&name, &keys).unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
        titled("Calm").await;
        fx.m.resume_by_user(&name).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    done.store(true, Ordering::SeqCst);
    let (said, read) = asking.await.unwrap();
    assert!(read > 0, "no result had the page: {} results", said.len());
    for t in said {
        assert!(!t.contains("FAKE"), "{t}");
    }
    // One that stays: the list has it only as the page has it when control came back.
    fx.m.pause_by_user(&name, "user-test").await;
    click_and_type(&fx, place, "FAKE-more");
    titled("Now FAKE-more").await;
    assert!(!fx.m.sessions(&who).to_string().contains("FAKE"));
    fx.m.end_all("ended_all", "test finished").await;
}

const LEFT: Pages = &[
    ("/", "<!doctype html><title>Login</title><form action=/after onsubmit=\"sessionStorage.v=p.value\"><label>Password <input type=password id=p></label></form>"),
    ("/after", "<!doctype html><title>After</title><p id=o></p><script>o.textContent='You entered '+sessionStorage.v</script>"),
];

/// A password typed into a page that the person left by themselves is known when the next page shows it.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_typed_on_a_page_that_was_left_is_withheld() {
    let Some(fx) = fx(LEFT, "/").await else { return };
    let field = at(&fx, &fx.reference("textbox \"Password\"").await).await;
    assert!(fx.m.pause_by_user(&fx.s.name(), "user-test").await);
    for c in "FAKE-pass".chars() {
        click_and_type(&fx, field, &c.to_string());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let enter = |down| UserInput::Key { code: "Enter".into(), key: Some("Enter".into()), down };
    fx.m.user_input(&fx.s.name(), &[enter(true), enter(false)]).unwrap();
    fx.reference_of_title("After").await;
    fx.m.resume_by_user(&fx.s.name()).await.unwrap();
    let seen = fx.seen().await;
    assert!(seen.contains("You entered [withheld]"), "{seen}");
    fx.m.end_all("ended_all", "test finished").await;
}

const LOGIN: Pages = &[
    ("/", "<!doctype html><title>Login</title><form action=/panel method=get><label>User <input name=user></label></form>"),
    ("/panel", "<!doctype html><title>Panel</title><label>MTU <input name=mtu value=1500></label><label>State <select name=state><option>on<option selected>off</select></label>\
        <label>User <input name=user id=u></label><label>Lines <input name=lines id=l></label><script>u.value=new URLSearchParams(location.search).get('user')||'root';setTimeout(()=>l.value='25',300)</script>"),
];

/// A page that opens while the person has control has its own values: they are readable, at once and after a reload. What the
/// person typed on the page before is recognised in it.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_page_prefilled_is_not_the_persons() {
    let Some(fx) = fx(LOGIN, "/").await else { return };
    let field = at(&fx, &fx.reference("textbox \"User\"").await).await;
    assert!(fx.m.pause_by_user(&fx.s.name(), "user-test").await);
    click_and_type(&fx, field, "FAKE-user");
    // A person's keys are not all at once.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let enter = |down| UserInput::Key { code: "Enter".into(), key: Some("Enter".into()), down };
    fx.m.user_input(&fx.s.name(), &[enter(true), enter(false)]).unwrap();
    fx.reference_of_title("Panel").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    fx.m.user_input(&fx.s.name(), &[UserInput::Move { x: 30.0, y: 30.0 }]).unwrap();
    assert_eq!(fx.m.resume_by_user(&fx.s.name()).await, Some(1), "the user name");
    for round in ["at once", "loaded again"] {
        let seen = fx.seen().await;
        assert!(seen.contains("value=\\\"1500\\\"") && seen.contains("value=\\\"off\\\"") && seen.contains("User\\\" edited-by-user"), "{round}: {seen}");
        assert!(!seen.contains("value=\\\"FAKE-user"), "{round}: {seen}");
        if round == "at once" {
            assert!(seen.contains("value=\\\"25\\\""), "{seen}");
        }
        fx.go("/panel?user=FAKE-user").await;
    }
    // The person edits a prefilled field of a page that opened in their control.
    fx.go("/").await;
    assert!(fx.m.pause_by_user(&fx.s.name(), "user-test").await);
    fx.m.user_navigate(&fx.s.name(), &format!("http://127.0.0.1:{}/panel", fx.port)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    click_and_type(&fx, field, "7");
    assert_eq!(fx.m.resume_by_user(&fx.s.name()).await, Some(1));
    let seen = fx.seen().await;
    assert!(seen.contains("MTU\\\" edited-by-user") && seen.contains("value=\\\"root\\\""), "{seen}");
    fx.m.end_all("ended_all", "test finished").await;
}

const CLIPBOARD: Pages = &[(
    "/",
    "<!doctype html><title>Clipboard</title><button onclick=\"t.value='FAKE-copied';t.select();document.execCommand('copy');t.value=''\">Copy it</button>\
     <button onclick=\"t.value='x'.repeat(1100000);t.select();document.execCommand('copy');t.value=''\">Huge</button><textarea id=t aria-label=Hidden></textarea>\
     <input aria-label=Field>",
)];

/// What the page copies reaches the window only by the person's own press, and neither a copy nor a paste is in anything an
/// agent or a reader of the audit log sees.
#[tokio::test(flavor = "multi_thread")]
async fn the_persons_clipboard_is_only_the_persons() {
    let Some(fx) = fx(CLIPBOARD, "/").await else { return };
    let name = fx.s.name();
    let (copy, huge, field) = (at(&fx, &fx.reference("button \"Copy it\"").await).await, at(&fx, &fx.reference("button \"Huge\"").await).await, at(&fx, &fx.reference("textbox \"Field\"").await).await);
    let click = |(x, y)| {
        let press = |down| UserInput::Button { button: MouseButton::Left, down };
        fx.m.user_input(&name, &[UserInput::Move { x, y }, press(true), press(false)]).unwrap_or_else(|f| panic!("{} {}", f.kind, f.message));
    };
    let wait = || tokio::time::sleep(Duration::from_millis(1200));
    let paste = |text: String| fx.m.user_input(&name, &[UserInput::Paste { text }]);

    // An agent's click on the page's copy button, and the person takes control right after it.
    fx.press_button("Copy it").await;
    assert_eq!(fx.m.user_clipboard_get(&name).unwrap_err().kind, "not_paused");
    assert_eq!(paste("FAKE-pasted".into()).unwrap_err().kind, "not_paused");
    assert!(fx.m.pause_by_user(&name, "user-test").await);
    wait().await;
    assert_eq!(fx.m.user_clipboard_get(&name).unwrap(), None);

    click(copy);
    wait().await;
    assert_eq!(fx.m.user_clipboard_get(&name).unwrap().as_deref(), Some("FAKE-copied"));
    assert_eq!(fx.m.user_clipboard_get(&name).unwrap(), None, "given once");
    click(huge);
    wait().await;
    let f = fx.m.user_clipboard_get(&name).unwrap_err();
    assert_eq!((f.kind, &f.data["limit"]), ("too_large", &json!(1 << 20)));
    let f = paste("x".repeat((1 << 20) + 1)).unwrap_err();
    assert_eq!((f.kind, &f.data["limit"]), ("too_large", &json!(1 << 20)));
    click(field);
    paste("FAKE-pasted".into()).unwrap();
    // Copied and not fetched: control given back takes it away.
    click(copy);
    assert_eq!(fx.m.resume_by_user(&name).await.unwrap(), 1, "the paste counts as the person's edit");
    assert_eq!(fx.m.user_clipboard_get(&name).unwrap_err().kind, "not_paused");

    let seen = fx.seen().await;
    assert!(!seen.contains("FAKE") && seen.contains("Field\\\" edited-by-user"), "{seen}");
    let audit = fx.audit();
    assert!(!audit.iter().any(|l| l.to_string().contains("FAKE")), "{audit:?}");
    let lengths = |kind: &str| audit.iter().filter(|l| l["kind"] == kind).map(|l| l["data"]["length"].clone()).collect::<Vec<_>>();
    assert_eq!((lengths("clipboard_read"), lengths("clipboard_set")), (vec![json!(11)], vec![json!(11)]));
}
