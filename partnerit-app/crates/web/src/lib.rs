//! The web interface's engine (work package 8.1): an installed Chromium-family browser (Chrome, Chromium or Edge),
//! headless, started as the application's child with a fresh profile and driven over the DevTools protocol on a pipe
//! by this crate's own client; and a page session for the tools (8.2), the window (8.3, 8.4) and the agent launch
//! (8.5). The owner chose this engine after spike 8.0 (`docs/PLAN.md`, "Web interface").
//!
//! A library only, like `partnerit-rdp` and `partnerit-vnc`: the lease, the gate, the audit and secret control are
//! the tool layer's (`web-tools`, 8.2).
//!
//! - [`find_browser`], [`Browser`]: discovery, the start on `--remote-debugging-pipe` (no TCP port, ever), the end with
//!   the owning process (the pipe closes; `PR_SET_PDEATHSIG`; its own process group), [`Browser::close`] and
//!   [`sweep`] of profiles left by dead owners.
//! - [`cdp::Connection`]: calls with ids and timeouts, events, targets multiplexed by session id, backpressure.
//! - [`WebSession`]: tabs (pop-ups arrive paused and are set up before they run), the navigation hold (every document
//!   request waits at the request stage; an origin new to the session is a question, remembered once answered), the
//!   snapshot with references ([`WebSession::snapshot`]), password-field detection ([`WebSession::secret_fields`]),
//!   actions by reference with the element's role and name ([`WebSession::describe`], [`WebSession::click`],
//!   [`WebSession::type_text`] which refuses secret fields, [`WebSession::fill_secret`] for the window's password
//!   question), user-edited fields ([`WebSession::begin_user_control`], [`WebSession::end_user_control`]), screenshots,
//!   questions for script dialogs, HTTP authentication, file choosers, downloads and certificates ([`SessionEvent`]),
//!   the text the person copies and pastes ([`WebSession::take_copy`], `clipboard.rs`), the view source ([`WebSession::view`], [`WebSession::input_from_user`]) and the `<select>` options
//!   ([`WebSession::focused_select`]).
//! - [`WebError`]: one enum with stable codes.
//!
//! # Platforms
//!
//! Linux is built and tested. The start on a pipe uses `pre_exec` on Unix; Windows passes the pipe's handles with
//! `--remote-debugging-io-pipes` and ends the browser with a job object (`win.rs`, job-k9mu). macOS shares the Unix
//! path but is not tested.
//!
//! # Limits
//!
//! The guards protect against mistakes, not against a hostile agent with a shell of its own. The library runs short
//! functions in the page's main world to hash field state and to set a `<select>`; a hostile page could interfere with
//! them (it already holds its own field values).

mod activation;
mod clipboard;
pub mod browser;
#[cfg(windows)]
mod win;
pub mod cdp;
pub mod dom;
#[cfg(feature = "proxy")]
pub mod egress;
mod error;
mod events;
pub mod framing;
pub mod input;
pub mod origin;
mod page;
pub mod proxied;
#[cfg(feature = "proxy")]
pub mod proxy;
pub mod route;
mod session;
pub mod snapshot;
pub mod tls;
mod possession;
mod tls12;
mod typed;
mod view;
pub mod window_channel;
#[cfg(feature = "window")]
pub mod local;

pub use browser::{find_browser, sweep, Browser, BrowserExe, BrowserKind, LaunchOptions, SweepReport};
pub use clipboard::{Copied, MAX_BYTES as MAX_CLIPBOARD_BYTES};
pub use dom::{FrameKind, ShadowKind};
pub use error::{Result, SecretKind, WebError};
pub use events::*;
pub use input::{KeyPress, MouseButton, UserInput};
pub use origin::{origin_and_path, origin_of};
pub use session::{SessionOptions, WebSession, CERT_DIFFERS_FROM_CHECK};
pub use typed::Rect;
pub use view::{png_size, Frame, FrameStream, Screencast, SETTLE};
pub use window_channel::WindowChannel;

/// The canonical path of `p` in the form a browser takes. On Windows without `\\?\`: given a download directory with that
/// prefix, Edge 159 receives the whole file and then reports the download as cancelled (win11, 2026-12-27).
pub(crate) fn canonical(p: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let full = std::fs::canonicalize(p)?;
    if !cfg!(windows) {
        return Ok(full);
    }
    let text = full.to_string_lossy();
    Ok(match text.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}").into(),
        None => text.strip_prefix(r"\\?\").map(Into::into).unwrap_or_else(|| full.clone()),
    })
}
