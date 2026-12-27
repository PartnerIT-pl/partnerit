//! What the display tools need from the core that owns the display sessions. The tools (`manager.rs`) hold the
//! guard, the lease, the approval gate and the audit; the session manager of the services (`partnerit-services`,
//! `display.rs`) implements [`DisplayBackend`]: it starts and ends the conversation's display, and starts a program in
//! a terminal of the core with the display's variables.

use partnerit_identity::ConversationId;
use partnerit_vnc::Session;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// A future of the backend's calls.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Refusal>> + Send + 'a>>;

/// Why the backend does not do what the tool asked: a short code (`display_sessions_off`, `display_source_missing`,
/// `display_session_disconnected`, ...) and a text for the agent. The text never holds what a person typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub detail: String,
}

impl Refusal {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Refusal {
        Refusal { code, detail: detail.into() }
    }
}

/// One conversation's display session as the tools see it.
#[derive(Clone)]
pub struct Desktop {
    /// The display session's name (`display-<the conversation's first 8 characters>`).
    pub name: String,
    /// The core's VNC client on the display: its frame is the screenshot, its input is the mouse and the keyboard.
    pub vnc: Arc<Session>,
    /// The display as programs name it (`:5`).
    pub label: String,
}

/// A program started by `tmux_display_run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// The core's terminal the program runs in (the person sees it in the window).
    pub terminal: String,
    /// The exit code, when the terminal's program had already ended when the start was reported (a program that did
    /// not start ends at once).
    pub exit_code: Option<i32>,
    /// Whether the keyboard is with the program's window. False: no window of it was there yet ([`DisplayBackend::focus`]).
    pub focused: bool,
}

/// The display sessions of a core, as the tools use them.
pub trait DisplayBackend: Send + Sync {
    /// The conversation's display session, started when it is not running.
    fn open<'a>(&'a self, who: &'a ConversationId) -> BackendFuture<'a, Desktop>;

    /// The conversation's running display session, if there is one (an agent launch may have started it).
    fn current(&self, who: &ConversationId) -> Option<Desktop>;

    /// `Err` with `display_session_disconnected` while the display's desktop is gone (a Windows session that is
    /// disconnected or locked), with `display_window_here` while the PartnerIT window runs on it.
    fn shown(&self, desktop: &Desktop) -> Result<(), Refusal>;

    /// Starts `command` (a command line of the core's shell) in a terminal of the core with the display's variables.
    /// The terminal belongs to the person's window: they see the program's output there.
    fn run<'a>(&'a self, desktop: &'a Desktop, command: &'a str) -> BackendFuture<'a, Program>;

    /// Before keys or text are sent: waits a moment until the program started last has its window and the keyboard. `Err`
    /// with `display_program_not_ready` when it has not: what is typed would go to another window.
    fn focus<'a>(&'a self, desktop: &'a Desktop) -> BackendFuture<'a, ()> {
        let _ = desktop;
        Box::pin(async { Ok(()) })
    }

    /// Ends the conversation's display session with its programs: those `run` started and every other program with a
    /// window on it. Returns how many ran. The programs of a display that ends any other way are the owner's of the
    /// display sessions as well, never the tools'.
    fn close<'a>(&'a self, who: &'a ConversationId) -> BackendFuture<'a, usize>;
}
