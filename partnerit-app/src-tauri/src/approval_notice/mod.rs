//! The operating system's notification that a command of an agent waits for the person's approval while they work in
//! another program (GitHub issue 6).
//!
//! - **Decided here, not in the page:** a hidden page's timers may be throttled. `decide.rs` has the rules and the words.
//! - **What waits** is read from the links: every held command of a core is its open link question of the kind `approval`
//!   (`core_link.rs`), which the core asks on every link again and withdraws when the command is answered or expires; a
//!   link that ends has none. A change only wakes the thread here, which then reads what waits at that moment, so
//!   changes that overtake each other do no harm.
//! - **A thread of its own** calls the desktop: a notification service that hangs holds nothing else up.
//! - **A click** brings the window to the front and tells the page to open the approvals panel ([`OPEN_EVENT`]). A
//!   notification never approves or refuses anything and has no buttons for it: that needs the panel's view of the
//!   command.
//! - **The taskbar entry** asks for attention with the notification, until the window gets the focus or nothing waits.
//! - **No service** (no session bus, notifications turned off) is a line in the window's log, once.
//!
//! No connection leaves the computer: the desktop's own service is called over the session bus (Linux) or the system's
//! interfaces (Windows, macOS).

pub mod decide;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::use_activation_token;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

use crate::app_state::Controller;
use crate::links::Links;
use crate::log_file::window_log;
use decide::{note, Decider, Note, Step, Waiting};
use partnerit_i18n::Locale;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Instant;
use tauri::{AppHandle, Manager as _, UserAttentionType};

/// The page opens the approvals panel (no payload). The window's own event, not one of a core.
pub const OPEN_EVENT: &str = "approvals-open";
/// A self-test window shows no notifications (it runs on the desktop of the person who tests), unless this is `1`.
const SELFTEST_VAR: &str = "PARTNERIT_SELFTEST_NOTIFICATIONS";

/// What became of the shown notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// The person clicked it; `token` lets the window take the focus (Wayland).
    Clicked { token: Option<String> },
    /// The person closed it.
    Closed,
}

pub type Report = Arc<dyn Fn(Signal) + Send + Sync>;

/// The notification service of the operating system. One notification is shown at a time.
trait Desktop {
    /// Shows `note` in the place of the notification before it.
    fn show(&mut self, note: &Note) -> Result<(), String>;
    /// Takes the shown notification back.
    fn withdraw(&mut self);
}

/// The window, as far as the notifications need it.
trait Window {
    /// Every command that waits on a linked core.
    fn waiting(&self) -> Vec<Waiting>;
    /// The person works in the main window.
    fn here(&self) -> bool;
    /// The person's setting.
    fn on(&self) -> bool;
    /// The name of a core of the list; `None` for this computer's own.
    fn core_name(&self, core: &str) -> Option<String>;
    /// More than one core is linked.
    fn several(&self) -> bool;
    fn locale(&self) -> Locale;
    fn attention(&self, on: bool);
    /// Brings the window to the front with the approvals panel.
    fn open(&self, token: Option<String>);
}

enum Event {
    /// Something that decides about notifications may have changed.
    Look,
    /// The main window got the focus.
    Focused,
    Desktop(Signal),
}

/// Wakes the thread of the notifications.
#[derive(Clone)]
pub struct Notifier {
    events: Sender<Event>,
    #[cfg(windows)]
    app_id: String,
}

impl Notifier {
    pub fn look(&self) {
        let _ = self.events.send(Event::Look);
    }

    pub fn focused(&self) {
        let _ = self.events.send(Event::Focused);
    }

    /// The application ends, and with it the commands that waited: their toast does not stay in the notification centre.
    #[cfg(windows)]
    pub fn ended(&self) {
        windows::clear(&::windows::core::HSTRING::from(self.app_id.as_str()));
    }
}

/// Starts the notifications. `app_id`: the application's id for the desktop; `dir`: the window's configuration directory.
pub fn start(app: &AppHandle, links: Arc<Links>, controller: Arc<Controller>, app_id: String, dir: PathBuf) -> Notifier {
    let (tx, rx) = channel();
    let notifier = Notifier {
        events: tx.clone(),
        #[cfg(windows)]
        app_id: app_id.clone(),
    };
    if cfg!(feature = "ui-selftest") && std::env::var(SELFTEST_VAR).as_deref() != Ok("1") {
        return notifier;
    }
    let changed = notifier.clone();
    links.shared().on_waiting(Arc::new(move || changed.look()));
    let window = MainWindow { app: app.clone(), links, controller };
    let report: Report = Arc::new(move |s| {
        let _ = tx.send(Event::Desktop(s));
    });
    let started = std::thread::Builder::new().name("notifications".into()).spawn(move || {
        #[cfg(target_os = "linux")]
        let (desktop, _) = (linux::Linux::new(report), (app_id, dir));
        #[cfg(windows)]
        let desktop = windows::Windows::new(report, &app_id, &dir);
        #[cfg(target_os = "macos")]
        let (desktop, _) = (macos::MacOs::new(report), (app_id, dir));
        run(&rx, &window, desktop);
    });
    if let Err(e) = started {
        window_log!("no notifications about waiting commands: their thread could not be started: {e}");
    }
    notifier
}

/// The thread of the notifications, until every sender is gone.
fn run(events: &Receiver<Event>, window: &dyn Window, mut desktop: impl Desktop) {
    let mut decider = Decider::default();
    let mut asking = false;
    let mut failed = false;
    loop {
        let first = match decider.due() {
            Some(at) => match events.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(e) => Some(e),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            },
            None => match events.recv() {
                Ok(e) => Some(e),
                Err(_) => return,
            },
        };
        let mut focused = false;
        for event in first.into_iter().chain(events.try_iter()) {
            match event {
                Event::Look => {}
                Event::Focused => focused = true,
                Event::Desktop(Signal::Closed) => decider.closed(),
                Event::Desktop(Signal::Clicked { token }) => {
                    // Not every desktop takes a clicked notification away.
                    desktop.withdraw();
                    decider.closed();
                    window.open(token);
                }
            }
        }
        if focused {
            // The person came back by themselves and the window shows what waits. On Windows the toast would lie over the
            // buttons of the approvals panel.
            desktop.withdraw();
            decider.closed();
        }
        let waiting = window.waiting();
        match decider.step(Instant::now(), &waiting, !waiting.is_empty() && window.here(), window.on()) {
            Some(Step::Show(waiting)) => {
                asking = true;
                window.attention(true);
                if let Err(e) = desktop.show(&note(&waiting, &|core| window.core_name(core), window.several(), window.locale())) {
                    decider.closed();
                    if !std::mem::replace(&mut failed, true) {
                        window_log!("no notification that a command waits for approval could be shown: {e}");
                    }
                }
            }
            Some(Step::Withdraw) => desktop.withdraw(),
            None => {}
        }
        if asking && (focused || waiting.is_empty() || !window.on()) {
            asking = false;
            window.attention(false);
        }
    }
}

struct MainWindow {
    app: AppHandle,
    links: Arc<Links>,
    controller: Arc<Controller>,
}

impl Window for MainWindow {
    fn waiting(&self) -> Vec<Waiting> {
        self.links.all().iter().flat_map(|l| l.waiting_approvals()).collect()
    }

    fn here(&self) -> bool {
        // The main window only: a tab's window (`tab_windows.rs`) does not show the held commands of other tabs, so work there
        // does not count.
        // Without a window, or one that no longer answers, the application is ending: nothing is announced.
        let Some(window) = self.app.get_webview_window("main") else { return true };
        #[cfg(windows)]
        return window.hwnd().map_or(true, |h| windows::in_front(h.0));
        #[cfg(not(windows))]
        window.is_focused().unwrap_or(true)
    }

    fn on(&self) -> bool {
        self.controller.approval_notifications() == crate::settings::Switch::On
    }

    fn core_name(&self, core: &str) -> Option<String> {
        self.controller.core_name(core)
    }

    fn several(&self) -> bool {
        self.links.all().iter().filter(|l| l.is_linked()).count() > 1
    }

    fn locale(&self) -> Locale {
        partnerit_i18n::detect()
    }

    fn attention(&self, on: bool) {
        if let Some(window) = self.app.get_webview_window("main") {
            let _ = window.request_user_attention(on.then_some(UserAttentionType::Informational));
        }
    }

    fn open(&self, token: Option<String>) {
        let app = self.app.clone();
        let _ = self.app.run_on_main_thread(move || {
            #[cfg(target_os = "linux")]
            if let Some(token) = &token {
                linux::use_activation_token(token);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = token;
            crate::bring_forward(&app);
            crate::page::emit(&app, OPEN_EVENT, ());
        });
    }
}

#[cfg(test)]
mod tests;
