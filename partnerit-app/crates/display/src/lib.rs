//! `partnerit-display`: the RFB sources of the core's display sessions (plan: "Programs with a graphical interface").
//!
//! A display session is a desktop the core owns for programs with a graphical interface. Its pixels and its input
//! travel as RFB (the VNC protocol) inside the core: an [`RfbSource`] starts a [`RunningDisplay`], the core's own VNC
//! client (`partnerit-vnc`) reads its [`Endpoint`], and the frames go to the window through the desktop view like
//! those of every other session. No RFB port leaves the core's computer.
//!
//! The sources differ only in how the pixels are made:
//! - **Linux**: [`XvncSource`], TigerVNC `Xvnc`, an X server that is its own RFB server, one per display session, on a
//!   Unix socket in the core's private directory, with its own cookie and its display number from `-displayfd`
//!   (spike 9.16a). Programs started with its [`RunningDisplay::child_env`] (`DISPLAY`, `XAUTHORITY`) appear in it.
//! - **Windows**: `WindowsSource`, the core's own capture source inside the account's interactive session (spike
//!   9.16b): Desktop Duplication for the pixels, `SendInput` for input and the Win32 clipboard for text, served by the
//!   RFB server of [`rfb`] on a named pipe that only the account can open and that refuses remote clients. The account
//!   has one desktop, so every display session of the core shows it: the person's display session and the display
//!   session of one conversation at a time (a second conversation is refused with [`StartError::Held`]). Programs
//!   need no variables to appear on it. Its session can be disconnected or locked; [`RunningDisplay::state`] then says
//!   [`SourceState::Disconnected`] and the display tools answer `display_session_disconnected`. While the PartnerIT window
//!   runs on that desktop, a conversation's display session says [`SourceState::WindowHere`] (`display_window_here`).
//!
//! A later source that is one program plus one RFB socket (a headless Wayland compositor with its own RFB server for a
//! program that only speaks Wayland) fits the same two traits.
//!
//! The crate starts and stops the display servers and nothing more: which display a program gets, the VNC client, the
//! views and the end of a session belong to the session manager of the services (`partnerit-services`, `display.rs`).

pub mod rfb;
#[cfg(all(target_os = "linux", feature = "test-program"))]
pub mod test_program;
#[cfg(windows)]
mod win;
#[cfg(target_os = "linux")]
mod xclients;
#[cfg(target_os = "linux")]
mod xnumber;
#[cfg(target_os = "linux")]
mod xvnc;

#[cfg(windows)]
pub use win::{connect_pipe, WindowsSource};

#[cfg(target_os = "linux")]
pub use xvnc::{find_xvnc, XvncSource};

use partnerit_pty::pty::Ident;
use std::fmt;
use std::path::{Path, PathBuf};

/// The size a display starts with.
pub const DEFAULT_WIDTH: u16 = 1280;
pub const DEFAULT_HEIGHT: u16 = 800;

/// Where the core's VNC client reads a display's RFB stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A Unix stream socket in the core's private directory, read with `partnerit_vnc::connect_unix`.
    #[cfg(unix)]
    Unix(PathBuf),
    /// A named pipe (`\\.\pipe\…`) that only the account can open, read with `partnerit_pipe::connect` and
    /// `partnerit_vnc::connect_stream`.
    #[cfg(windows)]
    Pipe(String),
}

/// Whether a display shows a desktop now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceState {
    /// Pictures and input work.
    Active,
    /// The desktop is not there for now (a Windows session that is disconnected or locked): pictures and input pause
    /// until it comes back, and the display tools answer `display_session_disconnected`.
    Disconnected,
    /// The PartnerIT window runs on the desktop, so no conversation gets it (it could answer the window's approvals itself):
    /// pictures and input pause until that window is closed, and the display tools answer `display_window_here`.
    WindowHere,
}

impl SourceState {
    /// The state of a display on the account's one desktop (Windows). `gone`: the desktop is disconnected or locked;
    /// `window`: the PartnerIT window runs on it; `person`: the display session is the person's, which the window does not
    /// affect. The window comes first: with it there, unlocking the desktop brings nothing back.
    pub fn of_desktop(gone: bool, window: bool, person: bool) -> SourceState {
        match (window && !person, gone) {
            (true, _) => SourceState::WindowHere,
            (false, true) => SourceState::Disconnected,
            (false, false) => SourceState::Active,
        }
    }
}

/// What a display is started with.
#[derive(Debug, Clone)]
pub struct StartRequest<'a> {
    /// The display's own directory, made private (0700) by the source; it holds the RFB socket, the cookie and the
    /// server's log. Anything already there is removed first.
    pub dir: &'a Path,
    /// The desktop's name (shown by VNC clients; no secret).
    pub name: &'a str,
    pub width: u16,
    pub height: u16,
    /// Whether the display session is the person's (otherwise a conversation's). A source whose displays all show one
    /// desktop (Windows) lets the person's share it with the display session of one conversation.
    pub person: bool,
}

/// A source of displays: one per platform.
pub trait RfbSource: Send + Sync {
    /// A short name for logs (`xvnc`).
    fn kind(&self) -> &'static str;

    /// Whether a display can start here: the server program is installed. Cheap; asked before every start.
    fn check(&self) -> Result<(), StartError>;

    /// Starts a display. Blocks for the server's start (Xvnc: about 50 ms, at most [`START_LIMIT`]): call it outside
    /// an async runtime's workers.
    fn start(&self, request: &StartRequest<'_>) -> Result<Box<dyn RunningDisplay>, StartError>;

    /// Removes what displays of an earlier run of the core left in `root` (a core that was killed cannot stop its
    /// displays): their servers are stopped and their directories removed. Returns the directories removed.
    fn sweep(&self, root: &Path) -> Vec<PathBuf>;
}

/// What a look says about the windows of a display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsLook {
    /// At least one window counts; the box that holds them: the size the desktop needs to show every window (the right
    /// and bottom edges of the top-level windows measured from the desktop's origin; spike 9.16a: no window manager, so a
    /// program's window sits at (0,0) and the box is exact).
    Extent(u16, u16),
    /// The look succeeded and the display has no window.
    None,
    /// The source cannot tell, or the look failed.
    Unknown,
}

/// A program with a window on a display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Its process. `None` when the server cannot tell it, when it is another account's, and when the process that
    /// connected has ended and left its connection to another one: nobody may be signalled for such a program.
    pub process: Option<Ident>,
    /// The file name of its program; empty when it is not known. Never a window's title.
    pub name: String,
}

/// One look at a display ([`RunningDisplay::look`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    pub windows: WindowsLook,
    /// The programs whose windows count, each process once. Empty while `windows` is [`WindowsLook::Unknown`].
    pub programs: Vec<Client>,
}

impl Look {
    pub fn unknown() -> Look {
        Look { windows: WindowsLook::Unknown, programs: Vec::new() }
    }
}

/// One running display.
pub trait RunningDisplay: Send + Sync {
    /// How the display is named to a person and in logs (`:5` for an X display).
    fn label(&self) -> String;

    /// Where the core's VNC client reads it.
    fn endpoint(&self) -> Endpoint;

    /// The variables a program needs to appear in this display (`DISPLAY`, `XAUTHORITY`). Paths and numbers only: the
    /// cookie itself stays in its file.
    fn child_env(&self) -> Vec<(String, String)>;

    /// Whether the desktop is there now.
    fn state(&self) -> SourceState {
        SourceState::Active
    }

    /// Whether the display server still runs.
    fn alive(&self) -> bool;

    /// Sets the desktop's size (a display that holds one program is sized to that program). The core's VNC client
    /// follows the change as a resize of the desktop. Blocking: it may run a helper program; call it outside an async
    /// runtime's workers. The default is a source that cannot resize.
    fn resize(&self, width: u16, height: u16) -> Result<(), String> {
        let _ = (width, height);
        Err("this display source cannot change the desktop's size".into())
    }

    /// Looks at the windows of the programs in this display and at whose they are. Blocking, at most a few seconds: call
    /// it outside an async runtime's workers. The default is a source that cannot tell ([`WindowsLook::Unknown`]).
    fn look(&self) -> Look {
        Look::unknown()
    }

    /// Whether this source can look at all; when it cannot, [`RunningDisplay::look`] always says it does not know.
    fn can_look(&self) -> bool {
        false
    }

    /// A program is about to be started in this display. A source on which a new window does not get the keyboard by itself
    /// (Windows) notes the windows there are, for [`RunningDisplay::focus_program`].
    fn program_starts(&self) {}

    /// The program did not start: no window of it is waited for.
    fn program_failed(&self) {}

    /// Gives the window of the program started last the keyboard. False while the program has shown no window yet: what is
    /// typed now would go to another one. Quick; ask again for a while. The default is a source where the keyboard needs
    /// nothing (an X display: the keys go to the window under the pointer).
    fn focus_program(&self) -> bool {
        true
    }

    /// The conversation this display was started for has ended and the display goes on as the person's: a source that
    /// gives one conversation at a time its desktop (Windows) may give it to the next one.
    fn leave_conversation(&self) {}

    /// Stops the server and removes the display's directory. Bounded (a few seconds); harmless to call again.
    fn stop(&self);
}

/// Longest wait for a display server to report that it is ready.
pub const START_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Why a display did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// The display server is not installed on this computer.
    NotInstalled { program: &'static str, hint: &'static str },
    /// This operating system has no display source in this core.
    Unsupported(String),
    /// The server did not start (its own message, when it gave one).
    Failed(String),
    /// The computer's one desktop is held by the display session `by` of another conversation (Windows).
    Held { by: String },
}

impl StartError {
    /// The stable code the services answer with.
    pub fn code(&self) -> &'static str {
        match self {
            StartError::NotInstalled { .. } => "display_source_missing",
            StartError::Unsupported(_) => "display_unsupported",
            StartError::Failed(_) => "display_start_failed",
            StartError::Held { .. } => "display_desktop_held",
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::NotInstalled { program, hint } => {
                write!(f, "display sessions need {program}, which is not installed on this computer; {hint}")
            }
            StartError::Unsupported(why) => f.write_str(why),
            StartError::Failed(why) => write!(f, "the display could not start: {why}"),
            StartError::Held { by } => write!(
                f,
                "this computer has one desktop for display sessions and the display session {by} of another conversation holds it; it is free again when that conversation closes it (tmux_display_close) or ends"
            ),
        }
    }
}

impl std::error::Error for StartError {}

/// The source of this platform.
pub fn platform_source() -> Box<dyn RfbSource> {
    #[cfg(target_os = "linux")]
    {
        Box::new(XvncSource::new())
    }
    #[cfg(windows)]
    {
        Box::new(WindowsSource::new())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Box::new(NoSource)
    }
}

/// The source of a platform this core has no display source for: every start is refused with the reason.
#[cfg(not(any(target_os = "linux", windows)))]
struct NoSource;

#[cfg(not(any(target_os = "linux", windows)))]
impl RfbSource for NoSource {
    fn kind(&self) -> &'static str {
        "none"
    }

    fn check(&self) -> Result<(), StartError> {
        Err(StartError::Unsupported("this core has no display source for this operating system".into()))
    }

    fn start(&self, _request: &StartRequest<'_>) -> Result<Box<dyn RunningDisplay>, StartError> {
        Err(self.check().unwrap_err())
    }

    fn sweep(&self, _root: &Path) -> Vec<PathBuf> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::SourceState;

    /// job-fy51: the reason a desktop is withheld decides what the person is told to do.
    #[test]
    fn the_window_on_the_desktop_is_a_state_of_its_own() {
        use SourceState::*;
        for (gone, window, person, want) in [
            (false, false, false, Active),
            (true, false, false, Disconnected),
            (false, true, false, WindowHere),
            // Locked as well: unlocking alone would bring nothing back.
            (true, true, false, WindowHere),
            // The person's own display session goes on beside the window.
            (false, true, true, Active),
            (true, true, true, Disconnected),
        ] {
            assert_eq!(SourceState::of_desktop(gone, window, person), want, "gone {gone}, window {window}, person {person}");
        }
    }
}
