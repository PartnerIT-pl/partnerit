//! The questions of a web session to the user: the window answers them (work package 8.3), the test driver answers
//! them from a script. Shaped like `partnerit-rdp-tools`' `RdpResponder`: each question is a future; the manager waits for it
//! at most [`crate::WebSettings::question_timeout`] (120 s, as the SSH password window) and then drops it, which the
//! window sees as the answer channel closing (a `tokio::sync::oneshot::Sender::closed`), so it can take the question
//! down. A question that times out is answered the safe way (refuse, cancel) and recorded as `timeout`.
//!
//! What the user enters (a password, a one-time code, an HTTP account and password) goes from the answer to the
//! browser only: [`crate::WebManager`] passes it to `partnerit_web::WebSession::fill_secret` or `answer_auth` and drops it.
//! It is never in a tool result, an audit record, an event or a log.
//!
//! Defaults of this first version (decided in work package 8.2): a file chooser and a download are refused unless the
//! window's answer allows them; the trait's default methods refuse without asking, so an answerer that does not
//! implement them never lets a page read a local file or write one.

use partnerit_web::SecretKind;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

/// A question's answer, later.
pub type Answer<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// A value the user typed (a password, a one-time code). Not printable; zeroed when dropped.
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Secret {
        Secret(s.into())
    }

    /// The value, for the one place that gives it to the browser.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Overwrite the bytes before the allocation is freed.
        let mut v = std::mem::take(&mut self.0).into_bytes();
        for b in v.iter_mut() {
            // SAFETY: `b` is a valid, aligned and exclusive reference into the vector. The volatile write keeps the
            // compiler from removing the zeroing as a dead store.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        drop(v);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(hidden)")
    }
}

/// The tunnel a site is reached through, so that a question also says which machine answers under the site's name. The
/// address is whoever opened the session's own words; this is what the tunnel was opened with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachedThrough {
    /// As [`crate::TunnelInfo::kind`], [`crate::TunnelInfo::via`] and [`crate::TunnelInfo::remote`].
    pub kind: &'static str,
    pub through: String,
    pub remote: String,
}

impl ReachedThrough {
    /// As a sentence for the agent, an approval or a record names it.
    pub fn label(&self) -> String {
        let (through, remote) = (&self.through, &self.remote);
        match self.kind {
            "kubernetes" => format!("the kubectl port-forward to {remote} with the context {through:?}, run by the core"),
            "aws_ssm" => format!("the Session Manager port forward to {remote} with the AWS profile {through:?}, run by the core"),
            "gcp_iap" => format!("the IAP TCP forward to {remote} in the Google Cloud project {through:?}, run by the core"),
            "azure_bastion" => format!("the Azure Bastion tunnel to {remote} in the subscription {through:?}, run by the core"),
            _ => format!("the SSH tunnel through {through} to {remote}"),
        }
    }
}

/// An origin new to the session: the request is held until the answer. With `before_opening` there is no session yet: the agent
/// wants a tunnel that ends elsewhere than the address says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginQuestion {
    pub session: String,
    /// The conversation that works in the session (it holds it, or it opened it), so the window can say when the origin
    /// belongs to a host outside its workspace. Not shown.
    pub conversation: Option<partnerit_identity::ConversationId>,
    /// What the agent opened the session for.
    pub purpose: String,
    /// The requested URL as origin and path (no query, no fragment).
    pub url: String,
    pub origin: String,
    /// The tab's own document (not a frame inside it).
    pub top_level: bool,
    /// The frame's id (for a frame: which one).
    pub frame: String,
    /// `api` (an agent's tool), `redirect`, or the browser's reason (`anchorClick`, `scriptInitiated`, ...).
    pub cause: Option<String>,
    pub redirect: bool,
    pub tunnel: Option<ReachedThrough>,
    /// A yes counts for this address and this end of the tunnel until the core ends, and a no is not remembered; for any other
    /// question both count for the session.
    pub before_opening: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginAnswer {
    Allow,
    Refuse,
}

/// A TLS certificate the browser does not trust, for one origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateQuestion {
    pub session: String,
    pub purpose: String,
    pub origin: String,
    /// The URL as origin and path.
    pub url: String,
    /// The browser's error (`ERR_CERT_AUTHORITY_INVALID`, ...).
    pub error: String,
    /// SHA-256 of the certificate the server presented (`AA:BB:…`).
    pub fingerprint: String,
    /// The fingerprint accepted earlier for this origin and the same `tunnel`, when the certificate has changed.
    pub known: Option<String>,
    /// The certificates accepted before could not be read, so a changed certificate cannot be told from a new one.
    pub unread: bool,
    pub tunnel: Option<ReachedThrough>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateAnswer {
    /// Accept, and remember the origin with this fingerprint in the known certificates.
    Accept,
    Refuse,
}

/// A password or one-time-code field an agent tried to type into: only the user enters its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretQuestion {
    pub session: String,
    pub purpose: String,
    /// Where the value goes: the origin of the document the field is in, a frame's own. For a sandboxed document the origin
    /// of its address; for a document without one its scheme (`about:srcdoc`).
    pub origin: String,
    /// The origin of the page in the tab, when it is another one or the frame is sandboxed: the field is in a frame of
    /// `origin` inside that page.
    pub page_origin: Option<String>,
    /// The field's document has no origin of its own: `origin` only says where it was loaded from. A sandboxed frame,
    /// or, without `page_origin`, the page itself (its server sent `Content-Security-Policy: sandbox`).
    pub sandboxed: bool,
    pub kind: SecretKind,
    /// The field's accessible role and name (`textbox`, `Password`).
    pub role: String,
    pub name: String,
    /// The field's reference, so the window can mark it in the picture.
    pub reference: String,
    /// What the origin is reached through: the value goes to that end.
    pub tunnel: Option<ReachedThrough>,
}

#[derive(Debug)]
pub enum SecretAnswer {
    /// The value goes into the field (`fill_secret`) and nowhere else.
    Provide(Secret),
    Cancel,
}

/// HTTP authentication asked by a server (or a proxy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthQuestion {
    pub session: String,
    pub purpose: String,
    pub origin: String,
    /// The URL as origin and path.
    pub url: String,
    pub realm: String,
    /// `basic`, `digest`, `ntlm`, `negotiate`.
    pub scheme: String,
    pub proxy: bool,
    /// The site of the page, when the login is asked by another one it loads something from.
    pub page_origin: Option<String>,
    /// As [`SecretQuestion::tunnel`].
    pub tunnel: Option<ReachedThrough>,
}

#[derive(Debug)]
pub enum AuthAnswer {
    Provide { username: String, password: Secret },
    Cancel,
}

/// The page opened a file chooser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileQuestion {
    pub session: String,
    /// The origin of the document that gets the files, with [`SecretQuestion::page_origin`].
    pub origin: String,
    pub page_origin: Option<String>,
    /// As [`SecretQuestion::sandboxed`].
    pub sandboxed: bool,
    pub multiple: bool,
    /// As [`SecretQuestion::tunnel`].
    pub tunnel: Option<ReachedThrough>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAnswer {
    /// The files the user chose, given to the page.
    Files(Vec<PathBuf>),
    Refuse,
}

/// A download started into the session's download directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadQuestion {
    pub session: String,
    pub origin: String,
    /// The URL as origin and path.
    pub url: String,
    pub suggested_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadAnswer {
    /// Keep it: the finished file stays in the session's download directory until the session ends; the window moves
    /// it where the user wants it (`partnerit_web::SessionEvent::DownloadFinished` gives the path).
    Keep,
    Refuse,
}

/// An agent's request to the user (`tmux_web_ask_user`): log in, confirm something on the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRequest {
    pub session: String,
    pub purpose: String,
    /// The current page's origin.
    pub origin: String,
    /// The conversation that asks.
    pub conversation: String,
    /// The agent's words (checked for secrets before they are shown).
    pub message: String,
    /// How long the call waits for the answer (`timeout_s` of the tool, at most [`crate::manager::MAX_ASK`]); the
    /// window shows the time left.
    pub wait: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAnswer {
    /// The user did it and gave control back.
    Done,
    Declined,
}

/// A connection a page of a local-browser session wants to a host the relay rule does not allow by itself (a public
/// host that is neither an approved origin's nor of its site; `relay_rule.rs`): the connection is held until the
/// answer, which counts for the host for the rest of the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostQuestion {
    pub session: String,
    pub purpose: String,
    /// The host the page asked for (a name, or an address literal).
    pub host: String,
    /// The port of the first connection that asked.
    pub port: u16,
    /// The tab's current origin (what the page belongs to).
    pub origin: String,
}

/// Whoever answers a web session's questions: the application's window, or the test driver's script.
pub trait WebResponder: Send + Sync {
    fn origin(&self, q: OriginQuestion) -> Answer<OriginAnswer>;
    fn certificate(&self, q: CertificateQuestion) -> Answer<CertificateAnswer>;
    fn secret(&self, q: SecretQuestion) -> Answer<SecretAnswer>;
    fn auth(&self, q: AuthQuestion) -> Answer<AuthAnswer>;
    fn ask_user(&self, q: UserRequest) -> Answer<UserAnswer>;
    /// Refused by default (the first version gives pages no local files).
    fn file_chooser(&self, _q: FileQuestion) -> Answer<FileAnswer> {
        Box::pin(async { FileAnswer::Refuse })
    }
    /// Refused by default: an answerer that does not know the local-browser mode lets no page reach another host.
    fn host(&self, _q: HostQuestion) -> Answer<OriginAnswer> {
        Box::pin(async { OriginAnswer::Refuse })
    }
    /// Refused by default (the first version saves no files from pages).
    fn download(&self, _q: DownloadQuestion) -> Answer<DownloadAnswer> {
        Box::pin(async { DownloadAnswer::Refuse })
    }
    /// Whether an operator window is attached. Without one the responder answers every question at once with its
    /// refusal (`Refuse`, `Cancel`, `Declined`) and records the refused step; the tools then report
    /// `no_operator_window`, not the human's choice. The file chooser and the download are refused whether or not a
    /// window is attached (nobody is asked about them).
    fn operator_attached(&self) -> bool {
        true
    }
    /// Records a refused call of a local session (`web_window_detached`) in the list of refused steps, when no window
    /// is attached. `summary` is public text only. Nothing by default.
    fn record_refused(&self, _kind: &str, _session: &str, _conversation: Option<&str>, _summary: &str) {}
}
