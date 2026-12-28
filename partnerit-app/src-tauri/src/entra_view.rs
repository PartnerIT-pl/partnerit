//! The Microsoft sign-in of an RDP connection with an Entra account (job-eblc): the view with Microsoft's page, for a core's
//! RDP question of the kind `entra` (`partnerit_services::rdp_prompts`). What is asked for, checked and exchanged is in
//! `partnerit_rdp::entra`; this module shows the page and carries the result to the core.
//!
//! # Contract with the page
//!
//! - Command `rdp_entra_sign_in {id, coreId?}`: opens the view for the open question `id` of the core and returns. Device,
//!   account and key are read from the core's question, never from the arguments. A second call for the same question brings
//!   the view to the front. Errors: `entra_view_busy` (the view of another question is open), `prompt_not_found`,
//!   `prompt_answer_kind` (not an `entra` question), `question_elsewhere` (another window asks it), `entra_view_failed
//!   {detail}`, and those of the link (`core_not_linked`).
//! - Command `rdp_entra_cancel {id, coreId?}`: closes the view and stops a sign-in being finished; the question stays open.
//! - Event [`EVENT`] `{core, id, state}`: `open`, `finishing` (Microsoft's answer came; the view is closed and the token is
//!   being fetched) and, always last, `closed`: the person or `rdp_entra_cancel` closed the view, the question went, or
//!   the answer could not be sent. The question is then gone, or open for another try.
//!
//! The result, a failure from Microsoft too, goes to the core as the question's answer from here
//! ([`CoreLink::answer_entra`]). The page sees neither the token nor the code, and its own `text` answers to such a question
//! are refused (`core_link.rs`).
//!
//! # The view
//!
//! A window of its own like the login view (`login_view.rs`): in no capability file and refused by `caller.rs`, `incognito`,
//! new windows and downloads refused, the navigation judged by [`SignIn::navigation`]. Differences: no proxy (Microsoft is
//! reached from the person's computer, also for a core on another machine), and any `https` page may be shown, because an
//! organisation may keep its sign-in page elsewhere. So the title always names the computer the sign-in opens and the
//! host of the page that is shown.

use crate::core_link::{CoreLink, Emit, PageError};
use crate::links::Links;
use crate::log_file::window_log;
use crate::rdp_link::RdpPrompts;
use crate::tab_windows::TabWindows;
use partnerit_rdp::entra::authority::{Client, Navigation, SignIn};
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
        })
    }

    /// The window's own knowledge of the core's questions, else the core's answer.
    async fn find(prompts: &RdpPrompts, link: &CoreLink, core: &str, id: u64) -> Result<Question, PageError> {
        if let Some(q) = prompts.core_question(core, id) {
            return Question::read(core, &q);
        }
        prompts.pending(core, link.call_json("rdp_prompts_pending", json!({})).await)?;
        Question::read(core, &prompts.core_question(core, id).ok_or_else(|| PageError::new("prompt_not_found"))?)
    }

    /// Whether the core still asks it. A core that was started again counts its questions from 1: the key tells them apart.
    fn is_open(&self, prompts: &RdpPrompts) -> bool {
        prompts.core_question(&self.core, self.id).is_some_and(|q| q["req_cnf"] == self.req_cnf.as_str())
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

    /// Takes the place of the one view for `q`. `None`: it has it already, and the view is in front now.
    fn begin(&self, q: &Question) -> Result<Option<u64>, PageError> {
        let mut open = lock(&self.open);
        match open.as_ref() {
            Some(o) if o.question == *q => {
                if let Some(view) = &o.view {
                    view.to_front();
                }
                Ok(None)
            }
            Some(_) => Err(PageError::new("entra_view_busy")),
            None => {
                let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
                *open = Some(Open { generation, question: q.clone(), finishing: false, view: None, finish: None });
                Ok(Some(generation))
            }
        }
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
        self.end_if(|o| !o.question.is_open(prompts));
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

    /// The redirect came: the view closes, the code is exchanged and `send` gets the answer's value.
    fn redirected<F, S>(self: &Arc<Self>, generation: u64, sign_in: SignIn, code: Result<Secret, EntraError>, send: F)
    where
        F: FnOnce(Secret) -> S + Send + 'static,
        S: Future<Output = Result<(), PageError>> + Send,
    {
        let view = {
            let mut open = lock(&self.open);
            let Some(o) = open.as_mut().filter(|o| o.generation == generation && !o.finishing) else { return };
            o.finishing = true;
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
                    me.redirected(generation, sign_in, code, move |value| async move {
                        // The self-test asks a question no core has (selftest_tools.rs).
                        #[cfg(feature = "ui-selftest")]
                        crate::selftest_tools::entra_answered(&value);
                        core.answer_entra(id, value).await
                    });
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
pub async fn rdp_entra_sign_in(app: AppHandle, webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, views: State<'_, Arc<EntraViews>>, id: u64, core_id: Option<String>) -> Result<(), PageError> {
    let core = core_of(&webview, &links, &tabs, core_id.as_deref(), id)?;
    let link = links.route(Some(&core))?;
    let prompts = links.shared().rdp().prompts().clone();
    let q = Question::find(&prompts, &link, &core, id).await?;
    let sign_in = SignIn::new(&client(), &q.device, &q.account, &q.req_cnf).map_err(refused)?;
    let Some(generation) = views.begin(&q)? else { return Ok(()) };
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

/// Closes the view of a question (see the module).
#[tauri::command]
pub fn rdp_entra_cancel(webview: tauri::Webview, links: State<'_, Arc<Links>>, tabs: State<'_, Arc<TabWindows>>, views: State<'_, Arc<EntraViews>>, id: u64, core_id: Option<String>) -> Result<(), PageError> {
    views.cancel(&core_of(&webview, &links, &tabs, core_id.as_deref(), id)?, id);
    Ok(())
}

#[cfg(test)]
mod tests;
