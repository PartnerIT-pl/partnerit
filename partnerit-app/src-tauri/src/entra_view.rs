//! The Microsoft sign-in of an RDP connection with an Entra account (job-eblc), for a core's RDP question of the kind
//! `entra` (`partnerit_services::rdp_prompts`): in a view with Microsoft's page, or in the system browser (job-jbtm). What is
//! asked for, checked and exchanged is in `partnerit_rdp::entra`; this module shows the page and carries the result to the core.
//!
//! # Contract with the page
//!
//! - Command `rdp_entra_sign_in {id, coreId?, shown}`: opens the view for the open question `id` of the core and returns.
//!   Device, account and key are read from the core's question, never from the arguments; `shown` is the question as the
//!   person read it, and only confirms it (see "The question the person read"). A second call for the same question brings
//!   the view to the front. Errors: `entra_question_changed` (nothing opens, the question stays), `entra_view_busy` (the view of another question is open), `prompt_not_found`,
//!   `prompt_answer_kind` (not an `entra` question), `question_elsewhere` (another window asks it), `entra_view_failed
//!   {detail}`, and those of the link (`core_not_linked`).
//! - Command `rdp_entra_browser {id, coreId?, shown, page, paste?}`: starts the sign-in in the system browser, and waits for the
//!   address at which it ends. `page` is `{lang, texts}` of the first page, see "The first page". The address comes back by
//!   itself or is pasted, see "The system browser"; the event's `returns` says which. A second call for the same question opens the same address again, so an answer of the first page still counts.
//!   With `paste: true` the address is pasted in any case: a sign-in that waits for its address to come back is replaced by a
//!   new one, with a page of its own, and an answer of the first page counts no more. That is for a browser that did not hand
//!   the address over; the calls after it keep to that way until the sign-in ends. Errors:
//!   `entra_browser_failed` (no browser could be started; the sign-in waits all the same, see "The system browser") and
//!   those of `rdp_entra_sign_in`.
//! - Command `rdp_entra_address {id, coreId?}`: Microsoft's address of the waiting sign-in in the system browser, for copying;
//!   for both ways back. Never the first page's, which only a browser on this computer reaches.
//!   Error: `entra_browser_not_waiting`.
//! - Command `rdp_entra_paste {id, coreId?, address}`: the address at which Microsoft ended, copied from the browser (it is
//!   taken for both ways back). It returns when the address is taken; the exchange follows. `entra_paste_not_the_address`, `entra_paste_other_sign_in` and
//!   `entra_paste_incomplete` ([`PasteError`]) leave the sign-in waiting for another paste; `entra_browser_not_waiting`: no
//!   sign-in in the browser waits for this question (never started, ended, or its address is taken already).
//! - Command `rdp_entra_cancel {id, coreId?}`: closes the view or stops waiting for the browser, and stops a sign-in being
//!   finished; the question stays open.
//! - Event [`EVENT`] `{core, id, state, returns?}`: `open` (the view), `browser` (the browser's last address is waited for;
//!   only here `returns`: `itself`, nothing is left for the person to do in PartnerIT, or `paste`), `finishing`
//!   (Microsoft's answer came; the view is closed and the token is being fetched) and, always last, `closed`: the person or
//!   `rdp_entra_cancel` closed the view, the question went, or the answer could not be sent. The question is then gone, or
//!   open for another try.
//!
//! A question has one sign-in at a time: starting one way ends the other, and the state goes from `open` to `browser` or back
//! without a `closed` between them. While a sign-in is `finishing`, starting either way changes nothing. A sign-in in the
//! browser that waits for another question is `entra_browser_busy`, as `entra_view_busy` for the view.
//!
//! The result, a failure from Microsoft too, goes to the core as the question's answer from here
//! ([`CoreLink::answer_entra`]). The page sees neither the token nor the code, and its own `text` answers to such a question
//! are refused (`core_link.rs`).
//!
//! # The question the person read
//!
//! A core that was taken over can send the same question id again with another computer and a key of its own, after the
//! person read the dialog. So both ways of starting compare the [`FACTS`] of the page's question with the kept one, and a
//! sign-in ends (`closed`, nothing is sent) as soon as the kept question has other facts than the one it was started for.
//!
//! # The system browser
//!
//! For what the view cannot do: WebKitGTK has no WebAuthn, so passkeys and security keys fail there. The window opens the
//! address of its own [`SignIn`], never one of the page. No local port can wait for the answer (`authority.rs` says why).
//! It has two ways back:
//!
//! - `itself`: the sign-in ends at an address of the scheme `ms-appx-web`, which the browser gives to the program registered
//!   for it, and that is a start of PartnerIT which hands it to this window (`entra_return.rs`). Used when that program is
//!   found to be ours; so on Linux only, with an installed package. The address can come from any web page or program:
//!   [`EntraViews::returned`] takes it only for a waiting sign-in with the same `state`, and drops any other without a word,
//!   Microsoft's errors for another sign-in too. When it is taken, the window that asked comes to the front.
//! - `paste`: the sign-in ends at Microsoft's page `nativeclient`, and the person copies its address. Microsoft made that
//!   hard: the page warns of phishing and replaces its address after three seconds. It is what is left elsewhere.
//!
//! The address can be copied too. On Linux `xdg-open` starts well also where it finds no browser, so a failure is not
//! always seen; and the browser with the person's passkey may not be the default one. The address is no secret: it holds
//! the computer, the account, the `state` and the PKCE challenge, and gives nothing without the verifier, which stays here.
//! It is not logged, because it names the account.
//!
//! The address at which it ends holds the one-time code. It is a [`Secret`] from its arrival on, and is in no log, event or error.
//!
//! # The first page
//!
//! The browser opens a page of ours at 127.0.0.1 (`entra_page.rs`), and a click there opens Microsoft's, so that page can close
//! Microsoft's at the end. It learns only whether the sign-in waits, was taken or ended. Each sign-in has its own; a second
//! call for the same sign-in opens the same page. When it cannot be served, or `page` is not what is expected, the browser
//! opens Microsoft's address directly, and Microsoft's page stays as it is at the end.
//!
//! # The view
//!
//! A window of its own like the login view (`login_view.rs`): in no capability file and refused by `caller.rs`, `incognito`,
//! new windows and downloads refused, the navigation judged by [`SignIn::navigation`]. Differences: no proxy (Microsoft is
//! reached from the person's computer, also for a core on another machine), and any `https` page may be shown, because an
//! organisation may keep its sign-in page elsewhere. So the title always names the computer the sign-in opens and the
//! host of the page that is shown.

use crate::core_link::{CoreLink, Emit, PageError};
use crate::entra_page::{Page, Texts};
use crate::links::Links;
use crate::log_file::window_log;
use crate::rdp_link::RdpPrompts;
use crate::tab_windows::TabWindows;
use partnerit_rdp::entra::authority::{Client, Navigation, SignIn};
#[cfg(doc)]
use partnerit_rdp::entra::authority::PasteError;
use partnerit_rdp::entra::{Device, EntraAnswer, EntraError};
use partnerit_rdp::Secret;
use serde_json::{json, Value};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tauri::webview::{NewWindowResponse, PageLoadEvent};
use tauri::{AppHandle, Manager as _, State, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};

/// A fake of Microsoft's sign-in authority at 127.0.0.1. In no release build.
#[cfg(any(test, feature = "ui-selftest"))]
pub mod fake_authority;

/// The label of the view is this prefix and a number. No capability names it.
pub const LABEL_PREFIX: &str = "entra-";
/// The event of the view's state.
pub const EVENT: &str = "rdp-entra";
/// The kind of the question.
pub const KIND: &str = "entra";
/// What the question says to the person, and the key the token is bound to. The rest of a question may change: the time left.
const FACTS: [&str; 9] = ["device_name", "account", "domain", "target", "session", "opened_by", "server_name", "fingerprint", "req_cnf"];
/// How long an answered question may still be on the core's list before the sign-in counts as ended.
const SETTLE: Duration = Duration::from_secs(5);
/// The most characters of a host in the title. The end is kept: it says whose host it is.
const HOST_MAX: usize = 60;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The question the view is for, as the core asked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    core: String,
    id: u64,
    device: Device,
    account: String,
    req_cnf: String,
    /// The [`FACTS`].
    facts: Vec<Value>,
}

/// A fact that is not there is the same as `null`.
fn facts_of(q: &Value) -> Vec<Value> {
    FACTS.iter().map(|key| q[*key].clone()).collect()
}

impl Question {
    fn read(core: &str, q: &Value) -> Result<Question, PageError> {
        if q["kind"] != KIND {
            return Err(PageError::new("prompt_answer_kind"));
        }
        let text = |key: &str| q[key].as_str().unwrap_or_default();
        Ok(Question {
            core: core.to_string(),
            id: q["id"].as_u64().ok_or_else(|| PageError::new("prompt_not_found"))?,
            device: Device::parse(text("device_name")).map_err(refused)?,
            account: text("account").to_string(),
            req_cnf: text("req_cnf").to_string(),
            facts: facts_of(q),
        })
    }

    /// The window's own knowledge of the core's questions, else the core's answer.
    async fn find(prompts: &RdpPrompts, link: &CoreLink, core: &str, id: u64) -> Result<Question, PageError> {
        if let Some(q) = prompts.core_question(core, id) {
            return Question::read(core, &q);
        }
        let asked = prompts.asking(core);
        prompts.pending(core, asked, link.call_json("rdp_prompts_pending", json!({})).await)?;
        Question::read(core, &prompts.core_question(core, id).ok_or_else(|| PageError::new("prompt_not_found"))?)
    }

    /// The question is the one the person read (`shown`, from the page).
    fn as_shown(self, shown: &Value) -> Result<Question, PageError> {
        if self.facts == facts_of(shown) { Ok(self) } else { Err(PageError::new("entra_question_changed")) }
    }

    /// The core still asks it, with the same facts. A core that was started again counts its questions from 1: the key
    /// tells them apart.
    fn still_asked(&self, prompts: &RdpPrompts) -> Result<(), PageError> {
        match prompts.core_question(&self.core, self.id) {
            None => Err(PageError::new("prompt_not_found")),
            Some(q) if q["kind"] == KIND && facts_of(&q) == self.facts => Ok(()),
            Some(_) => Err(PageError::new("entra_question_changed")),
        }
    }
}

fn failed(detail: impl std::fmt::Display) -> PageError {
    PageError { code: "entra_view_failed".into(), data: json!({ "detail": detail.to_string() }) }
}

fn refused(e: EntraError) -> PageError {
    failed(e.code())
}

/// The window of a view. A trait, so the rules below are tested without a screen.
pub trait View: Send + Sync {
    fn to_front(&self);
    fn close(&self);
}

struct Open {
    generation: u64,
    question: Question,
    in_browser: bool,
    /// The window whose person started it in the browser, for its return to the front.
    asked_by: String,
    /// The sign-in in the system browser, until its last address is there. The view's one is in its navigation handler.
    waiting: Option<SignIn>,
    /// The page the system browser started from. It goes with the sign-in, and tells the browser so.
    page: Option<Page>,
    finishing: bool,
    /// `None` while the window is being made, and after the redirect.
    view: Option<Box<dyn View>>,
    finish: Option<tauri::async_runtime::JoinHandle<()>>,
}

/// The sign-in of this window process: one at a time.
pub struct EntraViews {
    emit: Emit,
    open: Mutex<Option<Open>>,
    generation: AtomicU64,
}

impl EntraViews {
    pub fn new(emit: Emit) -> Arc<EntraViews> {
        Arc::new(EntraViews { emit, open: Mutex::new(None), generation: AtomicU64::new(0) })
    }

    /// The view closes when the core's question goes, however it goes: answered, expired, or with the link.
    pub fn follow(self: &Arc<Self>, prompts: &Arc<RdpPrompts>) {
        let (me, asked) = (Arc::downgrade(self), Arc::downgrade(prompts));
        prompts.on_core_questions(move |lost| {
            let (Some(me), Some(prompts)) = (me.upgrade(), asked.upgrade()) else { return };
            match lost {
                Some(core) => drop(me.end_if(|o| o.question.core == core)),
                None => me.check(&prompts),
            }
        });
    }

    fn tell(&self, q: &Question, state: &str) {
        (self.emit)(EVENT, json!({ "core": q.core, "id": q.id, "state": state }));
    }

    fn tell_browser(&self, q: &Question, sign_in: &SignIn) {
        let returns = if sign_in.ends_at_the_application() { "itself" } else { "paste" };
        (self.emit)(EVENT, json!({ "core": q.core, "id": q.id, "state": "browser", "returns": returns }));
    }

    /// Takes the place of the one sign-in for `q`: in the system browser with `browser`, else in a view. The other way for
    /// the same question ends, and with `renew` a sign-in in the browser too. `None`: `q` has this way already (its view is in
    /// front now), or is being finished.
    fn begin(&self, q: &Question, browser: Option<SignIn>, renew: impl FnOnce(&SignIn) -> bool) -> Result<Option<u64>, PageError> {
        let mut open = lock(&self.open);
        let in_browser = browser.is_some();
        match open.as_ref() {
            Some(o) if o.question != *q => return Err(PageError::new(if o.in_browser { "entra_browser_busy" } else { "entra_view_busy" })),
            Some(o) if o.finishing || (o.in_browser == in_browser && !o.waiting.as_ref().is_some_and(renew)) => {
                if let Some(view) = &o.view {
                    view.to_front();
                }
                // Again, for a window that came after the first time.
                if let Some(waiting) = &o.waiting {
                    self.tell_browser(q, waiting);
                }
                return Ok(None);
            }
            _ => {}
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(sign_in) = &browser {
            self.tell_browser(q, sign_in);
        }
        let before = open.replace(Open { generation, question: q.clone(), in_browser, asked_by: String::new(), waiting: browser, page: None, finishing: false, view: None, finish: None });
        // As in `end_if`.
        drop(open);
        if let Some(view) = before.and_then(|o| o.view) {
            view.close();
        }
        Ok(Some(generation))
    }

    /// `rdp_entra_browser` of the window `asked_by`: `start` opens an address in the system browser and says whether it could.
    /// `page` serves the first page for Microsoft's address; without one the browser opens that address itself.
    /// With `paste` a waiting sign-in whose address would come back by itself gives way to `sign_in`.
    #[allow(clippy::too_many_arguments)]
    fn sign_in_in_browser(&self, prompts: &RdpPrompts, q: &Question, sign_in: SignIn, paste: bool, asked_by: &str, page: impl FnOnce(&str) -> Option<Page>, start: impl FnOnce(&str) -> bool) -> Result<(), PageError> {
        self.begin(q, Some(sign_in), |waiting| paste && waiting.ends_at_the_application())?;
        // The question may have gone or changed since it was read.
        self.check(prompts);
        q.still_asked(prompts)?;
        let url = match lock(&self.open).as_mut().filter(|o| o.question == *q) {
            Some(Open { waiting: Some(s), asked_by: by, page: served, .. }) => {
                *by = asked_by.to_string();
                if served.is_none() {
                    *served = page(s.url());
                }
                served.as_ref().map_or(s.url(), Page::url).to_string()
            }
            Some(_) => return Ok(()),
            None => return Err(PageError::new("prompt_not_found")),
        };
        if start(&url) { Ok(()) } else { Err(PageError::new("entra_browser_failed")) }
    }

    /// `rdp_entra_address`.
    fn address(&self, core: &str, id: u64) -> Result<String, PageError> {
        let open = lock(&self.open);
        let waiting = open.as_ref().filter(|o| o.question.core == core && o.question.id == id).and_then(|o| o.waiting.as_ref());
        Ok(waiting.ok_or_else(|| PageError::new("entra_browser_not_waiting"))?.url().to_string())
    }

    /// `rdp_entra_paste`: a text that is not the end of this sign-in leaves it waiting.
    fn pasted<F, S>(self: &Arc<Self>, core: &str, id: u64, text: &Secret, send: F) -> Result<(), PageError>
    where
        F: FnOnce(Secret) -> S + Send + 'static,
        S: Future<Output = Result<(), PageError>> + Send,
    {
        let (generation, sign_in, code) = {
            let mut open = lock(&self.open);
            let o = open.as_mut().filter(|o| o.question.core == core && o.question.id == id).ok_or_else(|| PageError::new("entra_browser_not_waiting"))?;
            let sign_in = o.waiting.take().ok_or_else(|| PageError::new("entra_browser_not_waiting"))?;
            match sign_in.pasted(text) {
                Ok(code) => (o.generation, sign_in, code),
                Err(e) => {
                    o.waiting = Some(sign_in);
                    return Err(PageError::new(e.code()));
                }
            }
        };
        self.redirected(generation, sign_in, code, send);
        Ok(())
    }

    /// An address that came back by itself, from anywhere: taken like a pasted one, for the waiting sign-in whose end it is.
    /// Returns the window that asked. `None`: no sign-in waits for it, and nothing changed. `link` gives the way to a core.
    fn returned<F, S>(self: &Arc<Self>, address: &Secret, link: impl FnOnce(&str, u64) -> Option<F>) -> Option<String>
    where
        F: FnOnce(Secret) -> S + Send + 'static,
        S: Future<Output = Result<(), PageError>> + Send,
    {
        let (core, id, asked_by) = {
            let open = lock(&self.open);
            // One that waits for a pasted address gets none this way.
            let o = open.as_ref().filter(|o| o.waiting.as_ref().is_some_and(SignIn::ends_at_the_application))?;
            (o.question.core.clone(), o.question.id, o.asked_by.clone())
        };
        self.pasted(&core, id, address, link(&core, id)?).ok()?;
        Some(asked_by)
    }

    /// The window is there. When the sign-in ended meanwhile, it goes again.
    fn opened(&self, generation: u64, view: Box<dyn View>) {
        let mut open = lock(&self.open);
        match open.as_mut().filter(|o| o.generation == generation && !o.finishing) {
            Some(o) => {
                o.view = Some(view);
                self.tell(&o.question, "open");
            }
            None => {
                drop(open);
                view.close();
            }
        }
    }

    /// Ends the sign-in `generation`; false when it ended before.
    fn end(&self, generation: u64) -> bool {
        self.end_if(|o| o.generation == generation)
    }

    /// The person closed the window. After the redirect the window goes by itself, and the sign-in goes on.
    fn window_gone(&self, generation: u64) {
        self.end_if(|o| o.generation == generation && !o.finishing);
    }

    /// `rdp_entra_cancel`.
    fn cancel(&self, core: &str, id: u64) {
        self.end_if(|o| o.question.core == core && o.question.id == id);
    }

    fn check(&self, prompts: &RdpPrompts) {
        self.end_if(|o| o.question.still_asked(prompts).is_err());
    }

    fn end_if(&self, which: impl Fn(&Open) -> bool) -> bool {
        let gone = {
            let mut open = lock(&self.open);
            let Some(gone) = open.take_if(|o| which(o)) else { return false };
            self.tell(&gone.question, "closed");
            gone
        };
        // Without the lock: a window that goes reports it to `window_gone`.
        if let Some(finish) = gone.finish {
            finish.abort();
        }
        if let Some(view) = gone.view {
            view.close();
        }
        true
    }

    /// The redirect came, in the view or pasted: the view closes, the code is exchanged and `send` gets the answer's value.
    fn redirected<F, S>(self: &Arc<Self>, generation: u64, sign_in: SignIn, code: Result<Secret, EntraError>, send: F)
    where
        F: FnOnce(Secret) -> S + Send + 'static,
        S: Future<Output = Result<(), PageError>> + Send,
    {
        let view = {
            let mut open = lock(&self.open);
            let Some(o) = open.as_mut().filter(|o| o.generation == generation && !o.finishing) else { return };
            o.finishing = true;
            if let Some(page) = &o.page {
                page.done();
            }
            self.tell(&o.question, "finishing");
            let me = self.clone();
            o.finish = Some(tauri::async_runtime::spawn(async move {
                let answer = sign_in.finish(code).await;
                match &answer {
                    EntraAnswer::Failed(e) => window_log!("the Microsoft sign-in ended with {}", e.message()),
                    _ => window_log!("the Microsoft sign-in is done"),
                }
                if let Some(value) = answer.to_value() {
                    match send(value).await {
                        // The core takes the question off its list, which ends the sign-in here (`check`).
                        Ok(()) => tokio::time::sleep(SETTLE).await,
                        Err(e) => window_log!("the answer of the Microsoft sign-in did not reach the core: {}", e.code),
                    }
                }
                me.end(generation);
            }));
            o.view.take()
        };
        if let Some(view) = view {
            view.close();
        }
    }
}

/// The host of a page as the title and the log name it; never more of the address, which may hold the code.
fn host_of(url: &Url) -> String {
    let host = url.host_str().unwrap_or(url.scheme());
    let n = host.chars().count();
    if n <= HOST_MAX {
        return host.to_string();
    }
    format!("\u{2026}{}", host.chars().skip(n - HOST_MAX).collect::<String>())
}

fn title(locale: partnerit_i18n::Locale, device: &Device, url: &Url) -> String {
    partnerit_i18n::t_args(locale, "entra.view.title", &[("computer", device.as_str()), ("host", &host_of(url))])
}

/// What the navigation handler does with an address: whether the view may go there. A redirect takes `sign_in` out, so there
/// is one, and hands it over with the code.
fn judge(sign_in: &Mutex<Option<SignIn>>, url: &Url, redirect: impl FnOnce(SignIn, Result<Secret, EntraError>)) -> bool {
    let mut slot = lock(sign_in);
    match slot.as_ref().map(|s| s.navigation(url.as_str())) {
        Some(Navigation::Allow) => return true,
        Some(Navigation::Finished(code)) => {
            let sign_in = slot.take().expect("checked");
            drop(slot);
            redirect(sign_in, code);
        }
        // `None`: the redirect came already.
        Some(Navigation::Block) | None => window_log!("the Microsoft sign-in view was kept from going to {}://{}", url.scheme(), host_of(url)),
    }
    false
}

struct Window {
    window: WebviewWindow,
    #[cfg(windows)]
    dir: std::path::PathBuf,
}

impl View for Window {
    fn to_front(&self) {
        let _ = self.window.unminimize();
        let _ = self.window.set_focus();
    }

    fn close(&self) {
        let _ = self.window.destroy();
    }
}

/// However the window went, also by the person's hand.
#[cfg(windows)]
impl Drop for Window {
    fn drop(&mut self) {
        crate::login_view::remove_data_directory(self.dir.clone());
    }
}

/// Microsoft's authority; the self-test's fake one while that runs.
fn client() -> Client {
    #[cfg(feature = "ui-selftest")]
    if let Some(port) = fake_authority::running() {
        return Client::at_loopback(port);
    }
    Client::default()
}

/// Sends the answer of a sign-in to the core that asks the question `id`.
async fn answer(core: Arc<CoreLink>, id: u64, value: Secret) -> Result<(), PageError> {
    // The self-test asks a question no core has (selftest_tools.rs).
    #[cfg(feature = "ui-selftest")]
    crate::selftest_tools::entra_answered(&value);
    core.answer_entra(id, value).await
}

/// Opens an address in the system browser. The self-test opens none.
fn start_browser(url: &str) -> bool {
    #[cfg(feature = "ui-selftest")]
    if let Some(started) = crate::selftest_tools::entra_browser_started(url) {
        return started;
    }
    crate::system_browser::launch(url).is_ok()
}

fn build(app: &AppHandle, parent: Option<WebviewWindow>, views: &Arc<EntraViews>, link: &Arc<CoreLink>, generation: u64, q: &Question, sign_in: SignIn) -> Result<Window, PageError> {
    let start = Url::parse(sign_in.url()).map_err(failed)?;
    let locale = partnerit_i18n::detect();
    let slot = Mutex::new(Some(sign_in));
    let (me, core, id) = (Arc::downgrade(views), link.clone(), q.id);
    let on_navigation = move |url: &Url| {
        judge(&slot, url, |sign_in, code| {
            // Not from inside the view's own handler: the view is destroyed there.
            let (me, core) = (me.clone(), core.clone());
            tauri::async_runtime::spawn(async move {
                if let Some(me) = me.upgrade() {
                    me.redirected(generation, sign_in, code, move |value| answer(core, id, value));
                }
            });
        })
    };
    let device = q.device.clone();
    let builder = WebviewWindowBuilder::new(app, format!("{LABEL_PREFIX}{generation}"), WebviewUrl::External(start.clone()))
        .title(title(locale, &q.device, &start))
        .inner_size(520.0, 680.0)
        .min_inner_size(360.0, 440.0)
        .center()
        .focused(true)
        .incognito(true)
        .initialization_script(crate::login_view::NO_BROWSER_KEYS)
        .on_navigation(on_navigation)
        // `Started` comes once the page of the main frame is there, not when it is asked for: the title names what is shown,
        // and a frame of another host does not change it (the navigation handler hears of frames too on Linux).
        .on_page_load(move |window, page| {
            if page.event() == PageLoadEvent::Started {
                let _ = window.set_title(&title(locale, &device, page.url()));
            }
        })
        // Microsoft's sign-in stays in one window; what would open another one are links to help and terms.
        .on_new_window(|url, _| {
            window_log!("the Microsoft sign-in view was kept from opening a window for {}", host_of(&url));
            NewWindowResponse::Deny
        })
        .on_download(|_, _| false);
    let builder = match &parent {
        Some(p) => builder.parent(p).map_err(failed)?,
        None => builder,
    };
    // As the login view: a browser environment of its own, which leaves nothing behind.
    #[cfg(windows)]
    let dir = std::env::temp_dir().join(format!("partnerit-entra-view-{}-{generation}", std::process::id()));
    #[cfg(windows)]
    let builder = builder.data_directory(dir.clone());
    let window = builder.build().map_err(failed)?;
    // The view goes with the window that asked. The windowing system does not do that everywhere.
    for w in [Some(&window), parent.as_ref()].into_iter().flatten() {
        let me = Arc::downgrade(views);
        w.on_window_event(move |event| {
            if matches!(event, WindowEvent::Destroyed) {
                if let Some(me) = me.upgrade() {
                    me.window_gone(generation);
                }
            }
        });
    }
    Ok(Window {
        window,
        #[cfg(windows)]
        dir,
    })
}

/// The core of a command, when the calling window may answer the question `id` (`tab_windows.rs`).
fn core_of(webview: &tauri::Webview, links: &Links, tabs: &TabWindows, core_id: Option<&str>, id: u64) -> Result<String, PageError> {
    let core = links.core_or_active(core_id).ok_or_else(|| PageError::new("core_not_linked"))?;
    match tabs.refuses(webview.label(), Some(&core), "rdp_prompt_answer", &json!({ "id": id })) {
        Some(e) => Err(e),
        None => Ok(core),
    }
}

/// Opens the view for a question (see the module). `async`: a window made in a synchronous command hangs on Windows.
#[tauri::command]
pub async fn rdp_entra_sign_in(app: AppHandle, webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, views: State<'_, Arc<EntraViews>>, id: u64, core_id: Option<String>, shown: Value) -> Result<(), PageError> {
    let core = core_of(&webview, &links, &tabs, core_id.as_deref(), id)?;
    let link = links.route(Some(&core))?;
    let prompts = links.shared().rdp().prompts().clone();
    let q = Question::find(&prompts, &link, &core, id).await?.as_shown(&shown)?;
    let sign_in = SignIn::new(&client(), &q.device, &q.account, &q.req_cnf).map_err(refused)?;
    let Some(generation) = views.begin(&q, None, |_| false)? else { return Ok(()) };
    // The question may have gone or changed since it was read.
    if let Err(e) = q.still_asked(&prompts) {
        views.end(generation);
        return Err(e);
    }
    let parent = app.get_webview_window(webview.label());
    match build(&app, parent, &views, &link, generation, &q, sign_in) {
        Ok(window) => {
            window_log!("the Microsoft sign-in view for {} is open", q.device.as_str());
            views.opened(generation, Box::new(window));
            // The question may have gone while the window was made.
            views.check(&prompts);
            Ok(())
        }
        Err(e) => {
            window_log!("the Microsoft sign-in view could not be opened: {}", e.data);
            views.end(generation);
            Err(e)
        }
    }
}

/// Starts the sign-in in the system browser (see the module).
#[tauri::command]
pub async fn rdp_entra_browser(webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, views: State<'_, Arc<EntraViews>>, id: u64, core_id: Option<String>, shown: Value, page: Option<Value>, paste: Option<bool>) -> Result<(), PageError> {
    let core = core_of(&webview, &links, &tabs, core_id.as_deref(), id)?;
    let link = links.route(Some(&core))?;
    let prompts = links.shared().rdp().prompts().clone();
    let q = Question::find(&prompts, &link, &core, id).await?.as_shown(&shown)?;
    let paste = paste.unwrap_or(false);
    let mut sign_in = SignIn::new(&client(), &q.device, &q.account, &q.req_cnf).map_err(refused)?.in_own_browser();
    if !paste && crate::entra_return::comes_back().await {
        sign_in = sign_in.back_to_the_application();
    }
    let first_page = |authorize: &str| match page.and_then(Texts::read).map(|t| Page::start(&t, q.device.as_str(), authorize)) {
        Some(Ok(page)) => Some(page),
        why => {
            let why = why.map_or("its texts are missing".to_string(), |r| r.err().map(|e| e.kind().to_string()).unwrap_or_default());
            window_log!("the first page of the Microsoft sign-in could not be served, the browser opens Microsoft's: {why}");
            None
        }
    };
    let started = views.sign_in_in_browser(&prompts, &q, sign_in, paste, webview.label(), first_page, start_browser);
    match &started {
        Ok(()) => window_log!("the Microsoft sign-in for {} goes on in the system browser", q.device.as_str()),
        Err(e) => window_log!("the Microsoft sign-in in the system browser did not start: {}", e.code),
    }
    started
}

/// The address of the sign-in in the system browser, for copying (see the module).
#[tauri::command]
pub fn rdp_entra_address(webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, views: State<'_, Arc<EntraViews>>, id: u64, core_id: Option<String>) -> Result<String, PageError> {
    views.address(&core_of(&webview, &links, &tabs, core_id.as_deref(), id)?, id)
}

/// Takes the address the person copied from the system browser (see the module).
#[tauri::command]
pub fn rdp_entra_paste(webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, views: State<'_, Arc<EntraViews>>, id: u64, core_id: Option<String>, address: String) -> Result<(), PageError> {
    let address = Secret::new(address);
    let core = core_of(&webview, &links, &tabs, core_id.as_deref(), id)?;
    let link = links.route(Some(&core))?;
    views.pasted(&core, id, &address, move |value| answer(link, id, value))
}

/// The desktop handed over an address of the scheme `ms-appx-web` (`entra_return.rs`); `None`: something that is none. Called on
/// a thread of the session bus.
pub fn returned(app: &AppHandle, returned: Option<crate::entra_return::Returned>) {
    // Nothing is logged for one that is dropped: a web page could fill the log.
    let (Some(returned), Some(views), Some(links)) = (returned, app.try_state::<Arc<EntraViews>>(), app.try_state::<Arc<Links>>()) else { return };
    let link = |core: &str, id: u64| links.route(Some(core)).ok().map(|link| move |value| answer(link, id, value));
    let Some(asked_by) = views.returned(&returned.address, link) else { return };
    window_log!("the Microsoft sign-in came back from the system browser");
    let (handle, token) = (app.clone(), returned.token);
    let _ = app.run_on_main_thread(move || {
        #[cfg(target_os = "linux")]
        if let Some(token) = &token {
            crate::approval_notice::use_activation_token(token);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = token;
        // The window of a tab may have gone meanwhile; its question is in the main window then.
        let label = if handle.get_webview_window(&asked_by).is_some() { &asked_by } else { crate::tab_windows::MAIN };
        crate::bring_window_forward(&handle, label);
    });
}

/// Ends the sign-in of a question (see the module).
#[tauri::command]
pub fn rdp_entra_cancel(webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, views: State<'_, Arc<EntraViews>>, id: u64, core_id: Option<String>) -> Result<(), PageError> {
    views.cancel(&core_of(&webview, &links, &tabs, core_id.as_deref(), id)?, id);
    Ok(())
}

#[cfg(test)]
mod tests;
