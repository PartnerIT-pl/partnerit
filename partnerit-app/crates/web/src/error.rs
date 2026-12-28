//! The library's errors: one closed enum with a stable code for each kind, so the tool layer and the window can tell
//! the user and the agent what happened without parsing English text.

use std::fmt;

/// What went wrong. [`WebError::code`] is stable; the `Display` text is English detail for logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebError {
    /// No Chromium-family browser was found (the configured path, then the known names on `PATH`).
    NoBrowser(String),
    /// The browser could not be started, or did not answer its first protocol call.
    LaunchFailed(String),
    /// The local-browser mode's browser does not go out only through PartnerIT's proxy ([`crate::local`]), so it was ended.
    ProxyBypassed(String),
    /// This platform cannot start the browser on a pipe yet (see `browser.rs`, Windows).
    UnsupportedPlatform,
    /// The browser has ended (its pipe closed, it exited or [`crate::WebSession::close`] ran).
    BrowserEnded,
    /// The browser runs on the operator's computer (the opt-in local-browser mode) and that computer's window is not
    /// linked now: the call was refused at once. The session stays; a link that comes back continues it.
    WindowDetached,
    /// The browser did not answer a protocol call in time (the method's name).
    ProtocolTimeout(String),
    /// The browser answered a call with an error (method, the protocol's message).
    Protocol(String, String),
    /// The tab (or the frame target behind a reference) is gone.
    TargetGone(String),
    /// No tab with this id.
    NoSuchTab(String),
    /// The reference was never given by a snapshot of this session.
    UnknownReference(String),
    /// The reference belongs to a document that has been replaced (a reload or a navigation), or its element is gone.
    StaleReference(String),
    /// The element is a password or one-time-code field: this library does not type into it (the kind).
    RefusedField(SecretKind),
    /// The navigation was refused (by the caller's decision or the browser's error text).
    NavigationRefused(String),
    /// The navigation was refused because nobody decided about its new origin (the URL).
    NavigationUnanswered(String),
    /// The navigation is still held for an answer about its origin after the time given (the URL).
    NavigationPending(String),
    /// There is no earlier page in the tab's history.
    NoHistory,
    /// A script dialog is open on the tab: input would block until it is answered.
    DialogOpen,
    /// No script dialog is open on the tab.
    NoDialog,
    /// The element is not of the kind the call needs (for example not a `<select>`).
    WrongElement(String),
    /// It cannot be told what an input would activate, or which element would get it: the input was not sent.
    Undetermined(String),
    /// The input would now activate something else than what it was checked for: it was not sent.
    Changed(String),
    /// The person has control of the page, or took it during the call: nothing read from the page is returned.
    UserInControl,
    /// The `<select>` has no such option.
    NoSuchOption(String),
    /// The `<select>` does not show the chosen option after the input that should have chosen it (the labels
    /// selected now): the page changed it back, or the browser's keyboard did not reach it.
    NotSelected(String),
    /// No question with this id is waiting for an answer (already answered, or never asked).
    NoSuchQuestion(u64),
    /// A URL the library cannot use.
    InvalidUrl(String),
    /// A local file or directory operation failed.
    Io(String),
}

/// The kind of a field whose value is never shown and never typed by the library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretKind {
    Password,
    OneTimeCode,
}

impl SecretKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::OneTimeCode => "one-time-code",
        }
    }
}

impl WebError {
    /// The stable code of the error.
    pub fn code(&self) -> &'static str {
        match self {
            WebError::NoBrowser(_) => "no_browser",
            WebError::LaunchFailed(_) => "launch_failed",
            WebError::ProxyBypassed(_) => "proxy_bypassed",
            WebError::UnsupportedPlatform => "unsupported_platform",
            WebError::BrowserEnded => "browser_ended",
            WebError::WindowDetached => "web_window_detached",
            WebError::ProtocolTimeout(_) => "protocol_timeout",
            WebError::Protocol(..) => "protocol_error",
            WebError::TargetGone(_) => "target_gone",
            WebError::NoSuchTab(_) => "no_such_tab",
            WebError::UnknownReference(_) => "unknown_reference",
            WebError::StaleReference(_) => "stale_reference",
            WebError::RefusedField(_) => "refused_field",
            WebError::NavigationRefused(_) => "navigation_refused",
            WebError::NavigationUnanswered(_) => "navigation_unanswered",
            WebError::NavigationPending(_) => "navigation_pending",
            WebError::NoHistory => "no_history",
            WebError::DialogOpen => "dialog_open",
            WebError::NoDialog => "no_dialog",
            WebError::WrongElement(_) => "wrong_element",
            WebError::Undetermined(_) => "undetermined",
            WebError::Changed(_) => "element_changed",
            WebError::UserInControl => "user_in_control",
            WebError::NoSuchOption(_) => "no_such_option",
            WebError::NotSelected(_) => "not_selected",
            WebError::NoSuchQuestion(_) => "no_such_question",
            WebError::InvalidUrl(_) => "invalid_url",
            WebError::Io(_) => "io_error",
        }
    }
}

impl fmt::Display for WebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebError::NoBrowser(d) => write!(f, "no Chromium-family browser (Chrome, Chromium or Edge) is installed: {d}"),
            WebError::LaunchFailed(d) => write!(f, "the browser could not be started: {d}"),
            WebError::ProxyBypassed(d) => write!(f, "the browser does not keep to PartnerIT's proxy: {d}"),
            WebError::UnsupportedPlatform => write!(f, "starting the browser on a pipe is not supported on this platform yet"),
            WebError::BrowserEnded => write!(f, "the browser has ended"),
            WebError::WindowDetached => write!(f, "the operator's window is not connected; this session's browser runs on that window's computer"),
            WebError::ProtocolTimeout(m) => write!(f, "the browser did not answer {m} in time"),
            WebError::Protocol(m, e) => write!(f, "{m}: {e}"),
            WebError::TargetGone(t) => write!(f, "the tab or frame {t} is gone"),
            WebError::NoSuchTab(t) => write!(f, "no tab {t}"),
            WebError::UnknownReference(r) => write!(f, "unknown reference {r}: take a snapshot first"),
            WebError::StaleReference(r) => write!(f, "stale reference {r}: the page changed or was loaded again; take a new snapshot"),
            WebError::RefusedField(k) => write!(f, "the element is a {} field: only the user enters its value", k.as_str()),
            WebError::NavigationRefused(d) => write!(f, "the navigation was refused: {d}"),
            WebError::NavigationUnanswered(u) => write!(f, "the navigation to {u} was refused: nobody decided about its origin"),
            WebError::NavigationPending(u) => write!(f, "the navigation to {u} is still waiting for an answer about its origin"),
            WebError::NoHistory => write!(f, "there is no earlier page in this tab"),
            WebError::DialogOpen => write!(f, "a script dialog is open on the page and must be answered first"),
            WebError::NoDialog => write!(f, "no script dialog is open"),
            WebError::WrongElement(d) => write!(f, "wrong element: {d}"),
            WebError::Undetermined(d) => write!(f, "it cannot be told what this input would act on: {d}"),
            WebError::Changed(d) => write!(f, "the page changed meanwhile: {d}"),
            WebError::UserInControl => write!(f, "the user has control of the page: it is not read meanwhile"),
            WebError::NoSuchOption(o) => write!(f, "no option {o:?}"),
            WebError::NotSelected(d) => write!(f, "the choice did not take effect: {d}"),
            WebError::NoSuchQuestion(id) => write!(f, "no open question {id}"),
            WebError::InvalidUrl(u) => write!(f, "invalid URL {u:?}"),
            WebError::Io(d) => write!(f, "{d}"),
        }
    }
}

impl std::error::Error for WebError {}

pub type Result<T> = std::result::Result<T, WebError>;
