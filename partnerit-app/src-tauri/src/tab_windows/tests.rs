use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
use tauri::Listener;

type Events = Arc<Mutex<Vec<(String, Value)>>>;

/// An application with its main window, and the events the windows were told.
fn app() -> (tauri::App<MockRuntime>, Arc<TabWindows>, Events) {
    let app = mock_builder().manage(Arc::new(Subscriptions::default())).manage(Arc::new(Views::default())).build(mock_context(noop_assets())).unwrap();
    if app.get_webview_window(MAIN).is_none() {
        WebviewWindowBuilder::new(&app, MAIN, WebviewUrl::App("index.html".into())).build().unwrap();
    }
    let seen: Events = Arc::default();
    for event in [PLACE_EVENT, OFFER_EVENT, OFFER_ENDED_EVENT, CLOSE_EVENT, GONE_EVENT] {
        let sink = seen.clone();
        app.listen(event, move |e| lock(&sink).push((event.to_string(), serde_json::from_str(e.payload()).unwrap())));
    }
    (app, Arc::new(TabWindows::default()), seen)
}

fn terminal(id: &str) -> Tab {
    Tab { kind: TabKind::Terminal, core: "local".into(), terminal: Some(id.into()), session: None, of: None, agent: None, host: None, name: Some("Deploy".into()), number: Some(3) }
}

fn desktop(session: &str) -> Tab {
    Tab { kind: TabKind::Rdp, terminal: None, session: Some(session.into()), name: None, ..terminal("") }
}

fn to_window<'a>(from: &'a str, tab: Tab, to: &'a str) -> Move<'a> {
    Move { from, tab, to, index: None, title: None, size: DEFAULT_SIZE, at: At::Beside }
}

/// Moves a tab the whole way: the window that has it now.
fn moved(app: &tauri::App<MockRuntime>, tabs: &Arc<TabWindows>, from: &str, tab: Tab, to: &str) -> Placed {
    let o = offer(app.handle(), tabs, to_window(from, tab, to)).unwrap();
    let target = o.offer.clone().unwrap();
    accept(app.handle(), tabs, &target.to, &o.id, target.offer).unwrap()
}

fn code<T: std::fmt::Debug>(r: Result<T, PageError>) -> String {
    r.unwrap_err().code
}

fn last(seen: &Events, event: &str) -> Value {
    lock(seen).iter().rev().find(|(e, _)| e == event).map(|(_, p)| p.clone()).unwrap_or_default()
}

/// The tab stays with its window until the other one takes it, and has exactly one owner at every step.
#[test]
fn a_tab_is_offered_to_a_new_window_and_changes_hands_when_that_window_takes_it() {
    let (app, tabs, seen) = app();
    let offered = offer(app.handle(), &tabs, to_window(MAIN, terminal("t1"), "new")).unwrap();
    let o = offered.offer.clone().unwrap();
    assert!(o.to.starts_with(LABEL_PREFIX) && app.get_webview_window(&o.to).is_some(), "the window is there: {o:?}");
    assert_eq!(offered.window, MAIN, "an offer changes no owner");
    assert_eq!(last(&seen, OFFER_EVENT)["offer"]["to"], o.to.as_str());
    // Until it is taken the old window streams and types, the new one does not.
    assert!(tabs.terminal_allowed(MAIN, "local", "t1").is_ok());
    assert!(tabs.typed(MAIN, "local", "t1").is_ok());
    assert_eq!(code(tabs.terminal_allowed(&o.to, "local", "t1")), "tab_elsewhere");
    assert_eq!(code(tabs.typed(&o.to, "local", "t1")), "tab_elsewhere");
    // Nobody but the window it is offered to takes it, and not with another number.
    assert_eq!(accept(app.handle(), &tabs, "tab-99", &offered.id, o.offer).unwrap_err().code, "tab_offer_gone");
    assert_eq!(accept(app.handle(), &tabs, &o.to, &offered.id, o.offer + 1).unwrap_err().code, "tab_offer_gone");

    let taken = accept(app.handle(), &tabs, &o.to, &offered.id, o.offer).unwrap();
    assert_eq!((taken.window.as_str(), taken.offer.clone(), &taken.tab), (o.to.as_str(), None, &terminal("t1")));
    assert!(taken.generation > offered.generation);
    assert!(tabs.terminal_allowed(&o.to, "local", "t1").is_ok());
    assert_eq!(code(tabs.terminal_allowed(MAIN, "local", "t1")), "tab_elsewhere");
    let told = last(&seen, PLACE_EVENT);
    assert_eq!((&told["from"], &told["window"], &told["why"], &told["id"]), (&json!(MAIN), &json!(o.to), &json!("moved"), &json!(offered.id)));
    // Taken once.
    assert_eq!(accept(app.handle(), &tabs, &o.to, &offered.id, o.offer).unwrap_err().code, "tab_offer_gone");
    assert!(tabs.terminal_allowed("display-1", "wss:op@jump:7443", "t1").is_ok(), "another core's terminal of that id is not this one");
}

#[test]
fn a_tab_goes_to_an_open_window_and_back_to_the_main_one() {
    let (app, tabs, seen) = app();
    let first = moved(&app, &tabs, MAIN, terminal("t1"), "new");
    let window = first.window.clone();
    let second = moved(&app, &tabs, MAIN, desktop("r1"), &window);
    assert_eq!(second.window, window, "two tabs in one window");
    assert!(!lock(&tabs.inner).empty(&window));
    let mut renamed = terminal("t1");
    renamed.name = Some("Deploy 2".into());
    let back = moved(&app, &tabs, &window, renamed, MAIN);
    assert_eq!((back.id.as_str(), back.window.as_str(), back.tab.name.as_deref()), (first.id.as_str(), MAIN, Some("Deploy 2")), "the same tab with its name");
    assert!(!lock(&tabs.inner).empty(&window), "the desktop is still there");
    moved(&app, &tabs, &window, desktop("r1"), MAIN);
    assert!(lock(&tabs.inner).empty(&window), "a window without tabs is closed");
    assert_eq!(lock(&seen).iter().filter(|(e, _)| e == PLACE_EVENT).count(), 4);
    // The window that has a tab is the one that can move it.
    let e = offer(app.handle(), &tabs, to_window("tab-50", terminal("t1"), "new")).unwrap_err();
    assert_eq!((e.code, &e.data["window"]), ("tab_elsewhere", &json!(MAIN)));
    assert_eq!(offer(app.handle(), &tabs, to_window(MAIN, terminal("t1"), MAIN)).unwrap_err().code, "tab_already_here");
    for no in ["tab-77", "display-1", "login", ""] {
        assert_eq!(offer(app.handle(), &tabs, to_window(MAIN, terminal("t1"), no)).unwrap_err().code, "window_not_found", "{no}");
    }
}

/// What the old window still sends after the hand-over does not reach the tab, except the text typed before it.
#[test]
fn late_calls_of_the_old_window_do_not_disturb_the_new_one() {
    let (app, tabs, _) = app();
    let window = moved(&app, &tabs, MAIN, terminal("t1"), "new").window;
    let desk = moved(&app, &tabs, MAIN, desktop("r1"), &window).window;
    let core = Some("local");
    let refused = |label: &str, command: &str, args: Value| tabs.refuses(label, core, command, &args).map(|e| e.code);
    let elsewhere = Some("tab_elsewhere".to_string());
    assert_eq!(refused(MAIN, "terminal_resize", json!({ "id": "t1", "cols": 80, "rows": 24 })), elsewhere);
    assert_eq!(refused(MAIN, "terminal_close", json!({ "id": "t1" })), elsewhere, "a tab that left closes nothing");
    assert_eq!(refused(MAIN, "terminal_close", json!({ "id": "t1", "tab": false })), None, "End in the Sessions panel is the person's own act");
    assert_eq!(code(tabs.view_allowed(MAIN, "local", ViewKind::Rdp, "r1")), "tab_elsewhere");
    assert!(tabs.view_allowed(&desk, "local", ViewKind::Rdp, "r1").is_ok());
    assert!(tabs.view_allowed(MAIN, "local", ViewKind::Vnc, "r1").is_ok(), "another kind's session of that name");
    // A stream that was being opened when the tab moved is not put in place.
    let put = AtomicUsize::new(0);
    let count = || put.fetch_add(1, Ordering::SeqCst);
    assert_eq!(code(tabs.while_terminal_allowed(MAIN, "local", "t1", count)), "tab_elsewhere");
    assert_eq!(code(tabs.while_view_allowed(MAIN, "local", ViewKind::Rdp, "r1", count)), "tab_elsewhere");
    assert_eq!(put.load(Ordering::SeqCst), 0);
    tabs.while_terminal_allowed(&window, "local", "t1", count).unwrap();
    assert_eq!(put.load(Ordering::SeqCst), 1);
    // Text the old window had typed goes through until the new one types.
    let text = || json!({ "id": "t1", "data": "ls" });
    assert_eq!(refused(MAIN, "terminal_input", text()), None);
    assert_eq!(refused("display-1", "terminal_input", text()), elsewhere);
    assert_eq!(refused(&window, "terminal_input", text()), None);
    assert_eq!(refused(MAIN, "terminal_input", text()), elsewhere, "not after what was typed later");
    // Terminals and commands that no moved tab is about pass.
    assert_eq!(refused(MAIN, "terminal_input", json!({ "id": "t2", "data": "ls" })), None);
    assert_eq!(refused(MAIN, "sessions_list", json!({})), None);
    assert_eq!(tabs.refuses(MAIN, None, "terminal_resize", &json!({ "id": "t1" })).map(|e| e.code), None, "no core: refused where the command is routed");
}

#[test]
fn late_text_is_let_through_for_a_moment_only() {
    let (app, tabs, _) = app();
    let placed = moved(&app, &tabs, MAIN, terminal("t1"), "new");
    lock(&tabs.inner).tabs.get_mut(&placed.id).unwrap().late = Some((MAIN.into(), Instant::now().checked_sub(LATE_INPUT).unwrap()));
    assert_eq!(code(tabs.typed(MAIN, "local", "t1")), "tab_elsewhere");
}

/// The window closed by its frame: its tabs are the main window's at once, whether or not its page listens.
#[test]
fn closing_a_tab_window_gives_its_tabs_back_to_the_main_window() {
    let (app, tabs, seen) = app();
    let a = moved(&app, &tabs, MAIN, terminal("t1"), "new");
    let window = a.window.clone();
    moved(&app, &tabs, MAIN, desktop("r1"), &window);
    let other = moved(&app, &tabs, MAIN, terminal("t2"), "new");
    // A third tab is on its way to the window that closes.
    let coming = offer(app.handle(), &tabs, to_window(&other.window, terminal("t2"), &window)).unwrap();
    app.get_webview_window(&window).unwrap().destroy().unwrap();
    // The mock runtime sends no `Destroyed`; the window's handler calls this.
    window_gone(app.handle(), &tabs, &window);
    let owners: Vec<(Option<String>, Option<String>, String)> = lock(&tabs.inner).all().into_iter().map(|p| (p.tab.terminal, p.tab.session, p.window)).collect();
    assert_eq!(owners.len(), 3, "nothing is lost and nothing is doubled: {owners:?}");
    assert!(owners.contains(&(Some("t1".into()), None, MAIN.into())) && owners.contains(&(None, Some("r1".into()), MAIN.into())), "{owners:?}");
    assert!(owners.contains(&(Some("t2".into()), None, other.window.clone())), "the other window's tab stays: {owners:?}");
    assert!(tabs.terminal_allowed(MAIN, "local", "t1").is_ok());
    let back: Vec<Value> = lock(&seen).iter().filter(|(e, p)| e == PLACE_EVENT && p["why"] == "window_closed").map(|(_, p)| p.clone()).collect();
    assert_eq!(back.len(), 2);
    assert!(back.iter().all(|p| p["window"] == MAIN && p["from"] == window.as_str()));
    let ended = last(&seen, OFFER_ENDED_EVENT);
    assert_eq!((&ended["id"], &ended["why"], &ended["window"]), (&json!(coming.id), &json!("window_closed"), &json!(other.window)));
    // Said once.
    window_gone(app.handle(), &tabs, &window);
    assert_eq!(lock(&seen).iter().filter(|(e, p)| e == PLACE_EVENT && p["why"] == "window_closed").count(), 2);
}

/// The window that offered a tab closes before the other one took it: the main window has the tab, and the offer holds.
#[test]
fn an_offer_outlives_the_window_that_made_it() {
    let (app, tabs, _) = app();
    let first = moved(&app, &tabs, MAIN, terminal("t1"), "new");
    let offered = offer(app.handle(), &tabs, to_window(&first.window, terminal("t1"), "new")).unwrap();
    let o = offered.offer.unwrap();
    window_gone(app.handle(), &tabs, &first.window);
    assert_eq!(lock(&tabs.inner).placed(&offered.id).unwrap().window, MAIN);
    assert_eq!(accept(app.handle(), &tabs, &o.to, &offered.id, o.offer).unwrap().window, o.to);
}

/// A window that closes while it docks its tab: the main window has the tab by the closing alone, and is not offered it as well.
#[test]
fn a_window_that_closes_while_docking_docks_once() {
    let (app, tabs, seen) = app();
    let p = moved(&app, &tabs, MAIN, terminal("t1"), "new");
    let offered = offer(app.handle(), &tabs, to_window(&p.window, terminal("t1"), MAIN)).unwrap();
    window_gone(app.handle(), &tabs, &p.window);
    assert_eq!(last(&seen, OFFER_ENDED_EVENT)["why"], "window_closed");
    assert_eq!(accept(app.handle(), &tabs, MAIN, &p.id, offered.offer.unwrap().offer).unwrap_err().code, "tab_offer_gone");
    let now = lock(&tabs.inner).placed(&p.id).unwrap();
    assert_eq!((now.window.as_str(), now.offer), (MAIN, None));
}

#[test]
fn an_offer_that_is_not_taken_leaves_the_tab_where_it_was() {
    let (app, tabs, seen) = app();
    let offered = offer(app.handle(), &tabs, to_window(MAIN, terminal("t1"), "new")).unwrap();
    let o = offered.offer.unwrap();
    assert!(end_offer(app.handle(), &tabs, &offered.id, o.offer, "timeout", None));
    assert!(!end_offer(app.handle(), &tabs, &offered.id, o.offer, "timeout", None));
    assert_eq!(accept(app.handle(), &tabs, &o.to, &offered.id, o.offer).unwrap_err().code, "tab_offer_gone");
    assert!(lock(&tabs.inner).tabs.is_empty(), "a tab that never left the main window is not kept");
    assert!(lock(&tabs.inner).empty(&o.to));
    assert_eq!(last(&seen, OFFER_ENDED_EVENT)["why"], "timeout");
    assert_eq!(last(&seen, GONE_EVENT), json!({ "id": offered.id }), "the other windows forget it too");
    // A second offer takes the place of the first.
    let one = offer(app.handle(), &tabs, to_window(MAIN, terminal("t1"), "new")).unwrap();
    let two = offer(app.handle(), &tabs, to_window(MAIN, terminal("t1"), "new")).unwrap();
    assert_eq!(one.id, two.id);
    let (one, two) = (one.offer.unwrap(), two.offer.unwrap());
    assert_eq!((&last(&seen, OFFER_ENDED_EVENT)["why"], &last(&seen, OFFER_ENDED_EVENT)["offer"]), (&json!("replaced"), &json!(one.offer)));
    assert!(accept(app.handle(), &tabs, &one.to, &offered.id, one.offer).is_err());
    assert_eq!(accept(app.handle(), &tabs, &two.to, "nobody", two.offer).unwrap_err().code, "tab_offer_gone");
}

#[test]
fn a_closed_tab_is_forgotten_by_its_own_window_only() {
    let (app, tabs, seen) = app();
    let p = moved(&app, &tabs, MAIN, terminal("t1"), "new");
    assert_eq!(closed(app.handle(), &tabs, MAIN, &p.id, false).unwrap_err().code, "tab_elsewhere");
    closed(app.handle(), &tabs, &p.window, &p.id, true).unwrap();
    assert!(lock(&tabs.inner).tabs.is_empty() && lock(&tabs.inner).empty(&p.window));
    assert_eq!(last(&seen, GONE_EVENT), json!({ "id": p.id }));
    assert_eq!(last(&seen, CLOSE_EVENT), json!({ "core": "local", "terminal": "t1" }), "the main window sends the close again");
    closed(app.handle(), &tabs, &p.window, &p.id, true).unwrap();
    assert_eq!(lock(&seen).iter().filter(|(e, _)| e == CLOSE_EVENT).count(), 1);
}

/// The workspace was left: the tab windows go, with the terminals they showed; the main window's page sees to its own.
#[test]
fn leaving_the_workspace_empties_the_tab_windows() {
    let (app, tabs, seen) = app();
    let window = moved(&app, &tabs, MAIN, terminal("t1"), "new").window;
    moved(&app, &tabs, MAIN, desktop("r1"), &window);
    let back = moved(&app, &tabs, MAIN, terminal("t2"), "new");
    moved(&app, &tabs, &back.window, terminal("t2"), MAIN);
    assert_eq!(tabs.reset(app.handle()), [("local".to_string(), "t1".to_string())]);
    let told = lock(&seen).len();
    window_gone(app.handle(), &tabs, &window);
    assert_eq!(lock(&seen).len(), told, "no tab goes back to a workspace that is gone");
    assert!(tabs.reset(app.handle()).is_empty());
}

/// Every question is asked in one window, the one with its tab, and only that window answers it.
#[test]
fn a_question_is_asked_and_answered_in_one_window() {
    let (app, tabs, _) = app();
    let p = moved(&app, &tabs, MAIN, terminal("t1"), "new");
    let q = |id: &str| ("ssh".to_string(), "local".to_string(), id.to_string());
    let answer = |label: &str, id: Value| tabs.refuses(label, Some("local"), "prompt_answer", &json!({ "id": id, "choice": "answer", "value": "not-a-real-password" })).map(|e| e.code);
    let refused = Some("question_elsewhere".to_string());
    // Nobody has it: the main window may answer as before, a tab window may not.
    assert_eq!((answer(MAIN, json!(7)), answer("display-1", json!(7)), answer(&p.window, json!(7))), (None, None, refused.clone()));
    // It belongs to the tab: the main window does not get it.
    assert_eq!(tabs.claim(MAIN, q("7"), Some(p.id.clone())), Claimed { mine: false, window: p.window.clone() });
    assert_eq!(tabs.claim(&p.window, q("7"), Some(p.id.clone())), Claimed { mine: true, window: p.window.clone() });
    assert_eq!(tabs.claim(MAIN, q("7"), None), Claimed { mine: false, window: p.window.clone() });
    assert_eq!((answer(&p.window, json!(7)), answer(MAIN, json!(7))), (None, refused.clone()));
    assert_eq!(tabs.refuses(MAIN, Some("wss:op@jump:7443"), "prompt_answer", &json!({ "id": 7 })).map(|e| e.code), None, "another core's question of that number");
    // The tab goes back: the question goes with it.
    moved(&app, &tabs, &p.window, terminal("t1"), MAIN);
    assert_eq!(tabs.claim(&p.window, q("7"), Some(p.id.clone())), Claimed { mine: false, window: MAIN.into() });
    assert!(tabs.claim(MAIN, q("7"), Some(p.id.clone())).mine);
    assert_eq!((answer(MAIN, json!(7)), answer(&p.window, json!(7))), (None, refused));
    // Only its window lets it go; a window that closes does too.
    tabs.release(&p.window, &q("7"));
    assert!(!tabs.claim("tab-60", q("7"), None).mine);
    tabs.release(MAIN, &q("7"));
    assert!(tabs.claim("tab-60", q("7"), None).mine);
    window_gone(app.handle(), &tabs, "tab-60");
    assert!(tabs.claim(MAIN, q("7"), None).mine);
    // Text ids, and the other queues.
    tabs.claim("tab-61", ("approvals".into(), "local".into(), "h-1".into()), None);
    assert_eq!(tabs.refuses(MAIN, Some("local"), "approval_decide", &json!({ "id": "h-1", "decision": "approve" })).map(|e| e.code), Some("question_elsewhere".into()));
    assert_eq!(tabs.refuses("tab-61", Some("local"), "approval_decide", &json!({ "id": "h-1", "decision": "approve" })).map(|e| e.code), None);
}

/// Only what the page needs to build the tab is kept: another field is refused, not dropped in silence.
#[test]
fn a_tab_is_kinds_ids_and_names() {
    let parse = |v: Value| serde_json::from_value::<Tab>(v);
    assert!(parse(json!({ "kind": "terminal", "core": "local", "terminal": "t1", "text": "$ cat" })).is_err());
    assert!(parse(json!({ "kind": "display", "core": "local", "session": "display-person" })).is_err(), "display sessions have windows of their own");
    let check = |v: Value| parse(v).unwrap().check().err().map(|e| (e.code, e.data["field"].as_str().unwrap_or_default().to_string()));
    assert_eq!(check(json!({ "kind": "agent", "core": "local", "terminal": "t1", "agent": "claude" })), None);
    assert_eq!(check(json!({ "kind": "session_view", "core": "local", "terminal": "t1", "session": "ai-web", "of": "console" })), None);
    assert_eq!(check(json!({ "kind": "terminal", "core": "local" })), Some(("tab_not_ready", String::new())));
    assert_eq!(check(json!({ "kind": "rdp", "core": "local" })), Some(("invalid_tab", "session".into())));
    assert_eq!(check(json!({ "kind": "agent", "core": "local", "terminal": "t1" })), Some(("invalid_tab", "agent".into())));
    assert_eq!(check(json!({ "kind": "terminal", "core": "local", "terminal": "t1", "name": "a\u{1b}[31m" })), Some(("invalid_tab", "name".into())));
    assert_eq!(check(json!({ "kind": "terminal", "core": "local", "terminal": "t1", "name": "x".repeat(201) })), Some(("invalid_tab", "name".into())));
    assert_eq!(check(json!({ "kind": "terminal", "core": "", "terminal": "t1" })), Some(("invalid_tab", "core".into())));
}

#[test]
fn the_title_names_the_tab_without_what_a_program_could_add() {
    assert_eq!(window_title(Some("Deploy")), "Deploy \u{2013} PartnerIT");
    assert_eq!(window_title(Some(" a\u{7}b\n ")), "ab \u{2013} PartnerIT");
    assert_eq!(window_title(Some("\u{1b}")), "PartnerIT");
    assert_eq!(window_title(None), "PartnerIT");
    assert_eq!(window_title(Some(&"\u{17c}".repeat(300))).chars().count(), TITLE_MAX + 1 + " \u{2013} PartnerIT".chars().count());
}

/// A dropped tab goes to the window that heard the pointer after the release; else to a new one, or nowhere.
#[test]
fn a_dropped_tab_goes_where_the_pointer_was_heard() {
    let (app, tabs, _) = app();
    let drop = |outside: bool| tauri::async_runtime::block_on(dropped(app.handle(), &tabs, "tab-5", outside));
    tabs.drag_begin("tab-5");
    tabs.drag_here("tab-5", true, Some(0));
    tabs.drag_here(MAIN, true, Some(2));
    // Also when the source took the release for one inside itself: the other window was on top of it.
    assert_eq!(drop(false), Dropped { to: Some(MAIN.into()), strip: true, index: Some(2) });
    assert_eq!(drop(false), Dropped { to: None, strip: false, index: None }, "one report is good for one drop");
    tabs.drag_here(MAIN, true, Some(2));
    assert_eq!(drop(false).to, None, "nothing is dragged: the pointer means nothing");
}

#[test]
fn of_two_windows_at_a_point_the_one_used_last_is_on_top() {
    let r = |x: i32| Rect { x, y: 0, w: 400, h: 300 };
    let windows = [("main".to_string(), r(0)), ("tab-1".to_string(), r(200))];
    let used = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(topmost((300, 10), &windows, &used(&["main", "tab-1"])).as_deref(), Some("tab-1"));
    assert_eq!(topmost((300, 10), &windows, &used(&["tab-1", "main"])).as_deref(), Some("main"));
    assert_eq!(topmost((100, 10), &windows, &used(&["main", "tab-1"])).as_deref(), Some("main"));
    assert_eq!(topmost((900, 10), &windows, &[]), None);
    let tabs = TabWindows::default();
    for l in ["main", "tab-1", "main"] {
        tabs.focused(l);
    }
    assert_eq!(lock(&tabs.inner).focused, ["tab-1", "main"]);
}

#[test]
fn a_new_window_has_a_size_within_limits() {
    assert_eq!(clamp_size(None, None), DEFAULT_SIZE);
    assert_eq!(clamp_size(Some(1), Some(99999)), (MIN_SIZE.0, MAX_SIDE));
}

/// The whole way with a real core and a real terminal: its program prints while its tab goes to a window of its own and,
/// when that window closes, back. The new window has every line exactly once, the old one gets nothing more, and the
/// program is the same one at the end.
#[cfg(unix)]
#[test]
fn a_running_terminal_moves_between_windows_without_losing_or_doubling_a_line() {
    use crate::core_link::Wanted;
    use crate::cores::tests::with_a_core::TestCore;
    use crate::links::tests::{dialer_of, pair_and_link, until};
    use crate::terminals::{terminal_ack, terminal_subscribe};
    use partnerit_link::WindowKeyPair;
    use partnerit_services::rt;
    use tauri::ipc::{Channel, InvokeResponseBody};

    const LINES: usize = 60;
    let c = TestCore::start_with(None, None);
    let shared = crate::core_link::Shared::for_test(Arc::new(|_, _| {}), WindowKeyPair::generate().unwrap(), dialer_of(vec![("a.test", c.dialer())]));
    let links = Links::new(shared);
    let core = rt::block_on(pair_and_link(&links, "a.test", &c, &Wanted { server: None, key_store: false }));
    let link = links.get(&core).unwrap();
    let (app, tabs, _) = app();
    app.manage(links.clone());
    app.manage(tabs.clone());

    // It prints once it is told to: opening a terminal can take longer than the lines do.
    let script = format!("read go; i=0; while [ $i -lt {LINES} ]; do i=$((i+1)); echo \"line-$i;\"; sleep 0.02; done; while read x; do echo \"pid-$$ got-$x;\"; done");
    let opened = rt::block_on(link.call_json("terminal_open", json!({ "request": { "argv": ["/bin/sh", "-c", script], "cols": 80, "rows": 24 } }))).expect("a terminal");
    let id = opened["id"].as_str().unwrap().to_string();
    // A window's page: what its subscription brought, and its number.
    let subscribe = |label: &str| {
        let got: Arc<Mutex<Vec<u8>>> = Arc::default();
        let sink = got.clone();
        let channel = Channel::new(move |body| {
            if let InvokeResponseBody::Raw(b) = body {
                lock(&sink).extend(b);
            }
            Ok(())
        });
        let webview = app.get_webview_window(label).unwrap().as_ref().clone();
        rt::block_on(terminal_subscribe(webview, app.state(), app.state(), app.state(), id.clone(), Some(core.clone()), channel)).map(|s| (got, s.subscription))
    };
    // Reads what came, and acknowledges it as a page does (the stream waits otherwise).
    let has = |(got, subscription): &(Arc<Mutex<Vec<u8>>>, u64), text: &str| {
        terminal_ack(app.state(), id.clone(), *subscription, 16);
        String::from_utf8_lossy(&lock(got)).matches(text).count()
    };

    let type_text = |text: &str| rt::block_on(link.call_json("terminal_input", json!({ "id": id, "data": text }))).unwrap();

    let old = subscribe(MAIN).unwrap();
    type_text("go\r");
    rt::block_on(until("the first lines", || has(&old, "line-10;") > 0));
    let mut tab = terminal(&id);
    tab.core = core.clone();
    let offered = offer(app.handle(), &tabs, to_window(MAIN, tab, "new")).unwrap();
    let o = offered.offer.clone().unwrap();
    assert_eq!(subscribe(&o.to).err().map(|e| e.code), Some("tab_elsewhere".into()), "not before it is taken");
    accept(app.handle(), &tabs, &o.to, &offered.id, o.offer).unwrap();
    std::thread::sleep(Duration::from_millis(100)); // what was already on its way to the old page
    let printed = has(&old, "line-");
    let at_move = lock(&old.0).len();
    assert!(printed < LINES, "the program still prints when the tab moves: {printed}");
    let new = subscribe(&o.to).unwrap();
    assert_eq!(subscribe(MAIN).err().map(|e| e.code), Some("tab_elsewhere".into()), "a late subscribe of the old window");
    rt::block_on(until("the last line", || has(&new, &format!("line-{LINES};")) > 0));
    for n in 1..=LINES {
        assert_eq!(has(&new, &format!("line-{n};")), 1, "line {n}: {}", String::from_utf8_lossy(&lock(&new.0)));
    }
    assert_eq!(lock(&old.0).len(), at_move, "the old window gets nothing more");

    type_text("one\r");
    rt::block_on(until("the answer", || has(&new, "got-one;") > 0));
    window_gone(app.handle(), &tabs, &o.to);
    let back = subscribe(MAIN).unwrap();
    type_text("two\r");
    rt::block_on(until("the answer in the main window", || has(&back, "got-two;") > 0));
    let text = String::from_utf8_lossy(&lock(&back.0)).to_string();
    let pid = |answer: &str| text.split("pid-").find(|s| s.contains(answer)).map(|s| s.split_whitespace().next().unwrap().to_string());
    assert!(pid("got-one;").is_some() && pid("got-one;") == pid("got-two;"), "the same program all the way: {text}");
}
