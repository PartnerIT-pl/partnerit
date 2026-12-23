//! `partnerit-web-tools`: the `tmux_web_*` MCP tools (work package 8.2). An agent works in a system's web panel through
//! the application's own browser session (`partnerit-web`: an installed Chromium-family browser over a DevTools pipe),
//! with the same layers the RDP tools put on their client: leases, the guard and the approval gate, secret control,
//! the audit, the questions to the user.
//!
//! - [`manager::WebManager`]: sessions by name, a fresh browser profile each (removed at the end), the lease, the
//!   questions ([`responder::WebResponder`]), the gate, pause by the user, ending.
//! - [`tools::register_tools`]: the tools on a `partnerit-mcp` registry. No tool runs a script in the page.
//! - [`guard`]: what is refused or held (destructive text and labels, dangerous keys) and where a typed secret is seen.
//! - [`ctx`]: the session's audit context; its documentation lists the audit kinds of the web path. The context,
//!   the leases and the redaction of results are the desktop tools' (`partnerit-desktop-tools`, job-jmb).
//! - [`certs`]: the file of known web certificates (origin and fingerprint).
//! - [`mask`]: covering the fields the user edited in a screenshot.
//!
//! What a tool result never carries: what the user typed (passwords, one-time codes, the content of fields the user
//! edited while they had control) and secrets the detector finds in the page (replaced by a marker, with an incident).
//! The guards protect against mistakes; an agent with its own shell can reach the same pages without them.

pub mod certs;
pub mod ctx;
pub mod guard;
pub mod local;
pub mod manager;
pub mod mask;
pub mod relay_rule;
pub mod responder;
pub mod tools;
pub mod tunnel;

pub use manager::{default_name, find_element, DownloadListener, KeptDownload, OpeningTunnel, PersonInfo, PersonOpen, PersonOpened, RelayRefusal, RelayTarget, Session, SessionInfo, TunnelInfo, TunnelView, WaitFor, WebManager, WebSettings};
pub use tunnel::{WebBastion, WebIap, WebKube, WebSsm, WebThrough, WebVia};
pub use local::{LocalBrowsers, Placement, Plugged, WindowLink};
pub use partnerit_desktop_tools::{code, Fail};
pub use responder::*;
pub use tools::{register_tools, TOOL_NAMES};
