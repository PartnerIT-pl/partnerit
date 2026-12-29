//! The page from which a Microsoft sign-in in the person's own browser starts (job-ybgh), and the small server at 127.0.0.1
//! that shows it. A browser lets a page close a tab only when that page opened it: opened from here, Microsoft's page can go
//! when the sign-in has come back, instead of staying on its waiting state for ever.
//!
//! It is only a way to open and to close. The sign-in comes back as before (`entra_view.rs`, "The system browser"): Microsoft
//! takes no redirect to a port of this computer for this client.
//!
//! # What it serves
//!
//! One [`Page`] is one sign-in, with a port chosen by the system and a random path. `GET /<path>/` is `entra_page.html` with
//! its placeholders filled ([`Shown::render`]), `GET /<path>/state` is `{"state":"waiting"|"done"|"ended"}`: `done` when the
//! address at which Microsoft ended was taken for this sign-in, `ended` when it stopped before. Everything else is 404. It
//! answers for [`LINGER`] after the end, so the page learns of it, and is gone then.
//!
//! # What passes through it
//!
//! The computer's name, the page's texts and Microsoft's address without the account. The one-time code, a pasted address and
//! the token never do. The account is a part of Microsoft's address (`login_hint`), so it is taken out ([`without_account`])
//! and put into the fragment of the page's address: a browser keeps a fragment to itself, and the page's script puts the
//! account back. Without its script the page still works, and the person chooses the account at Microsoft.
//! Nothing of a request is logged.
//!
//! # Who may ask
//!
//! Any program and any web page can reach a port of this computer. The random path keeps them out, and a request whose `Host`
//! is not this address is refused, so no name that a foreign page points at 127.0.0.1 gets through (DNS rebinding). Another user
//! of this computer can read the path from the browser's command line for a moment, as Microsoft's address before; it gives
//! nothing that signs anybody in. There is no `Cross-Origin-Opener-Policy`: it would cut the page off from the tab it opened.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use url::Url;

const HTML: &str = include_str!("entra_page.html");
/// How long the page can still learn how its sign-in ended. A browser slows a page down that is in a background tab.
const LINGER: Duration = Duration::from_secs(120);
/// For one connection, from its first byte to its last. A browser also opens some that it never uses.
const REQUEST_TIME: Duration = Duration::from_secs(5);
/// The most bytes of a request. A browser sends the cookies of every server at 127.0.0.1, whatever its port.
const MAX_REQUEST: usize = 32 * 1024;
/// The most connections at a time; more wait for their turn.
const MAX_CONNECTIONS: usize = 16;
const MAX_TEXTS: usize = 32;
/// The most bytes of a text, or of its key.
const MAX_TEXT: usize = 1024;
/// The parameter of Microsoft's address that names the account.
const ACCOUNT: &str = "login_hint";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Lang {
    En,
    Pl,
}

/// The page's language and texts, from the window's catalogue (`rdp.entra.browserPage.*`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Texts {
    lang: Lang,
    texts: BTreeMap<String, String>,
}

impl Texts {
    /// `None`: not what the window sends. The sign-in then starts without the page.
    pub fn read(argument: Value) -> Option<Texts> {
        let t: Texts = serde_json::from_value(argument).ok()?;
        let fits = t.texts.len() <= MAX_TEXTS && t.texts.iter().all(|(key, text)| key.len() <= MAX_TEXT && text.len() <= MAX_TEXT);
        fits.then_some(t)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Done,
    Ended,
}

impl State {
    fn json(self) -> &'static str {
        match self {
            State::Waiting => r#"{"state":"waiting"}"#,
            State::Done => r#"{"state":"done"}"#,
            State::Ended => r#"{"state":"ended"}"#,
        }
    }
}

/// The page of one sign-in. Dropping it ends the sign-in for the page; one that is done stays done.
pub struct Page {
    url: String,
    state: watch::Sender<State>,
}

impl Page {
    /// Starts the server for the sign-in at Microsoft's address `authorize`, which opens `computer`.
    pub fn start(texts: &Texts, computer: &str, authorize: &str) -> std::io::Result<Page> {
        Page::start_for(texts, computer, authorize, LINGER)
    }

    fn start_for(texts: &Texts, computer: &str, authorize: &str, linger: Duration) -> std::io::Result<Page> {
        let (authorize, account) = without_account(authorize).ok_or(std::io::ErrorKind::InvalidInput)?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let host = listener.local_addr()?.to_string();
        let path = random()?;
        // Bound and listening before the browser starts. The listener belongs to the runtime it is made in.
        let runtime = tauri::async_runtime::handle();
        let listener = {
            let _inside = runtime.inner().enter();
            TcpListener::from_std(listener)?
        };
        let mut url = format!("http://{host}/{path}/");
        if let Some(account) = account {
            url.push('#');
            url.push_str(&url::form_urlencoded::Serializer::new(String::new()).append_pair(ACCOUNT, &account).finish());
        }
        let (state, told) = watch::channel(State::Waiting);
        let shown = Shown { host, path, lang: texts.lang, computer: computer.to_string(), authorize, texts: script_json(&texts.texts), state: told };
        runtime.spawn(serve(listener, Arc::new(shown), linger));
        Ok(Page { url, state })
    }

    /// The address for the browser.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The address at which Microsoft ended was taken for this sign-in.
    pub fn done(&self) {
        self.leave_waiting(State::Done);
    }

    fn leave_waiting(&self, to: State) {
        self.state.send_if_modified(|s| {
            let waiting = *s == State::Waiting;
            if waiting {
                *s = to;
            }
            waiting
        });
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.leave_waiting(State::Ended);
    }
}

/// 256 random bits as they may stand in an address and in an attribute.
fn random() -> std::io::Result<String> {
    let mut b = [0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(&mut b).map_err(|_| std::io::Error::other("no random bytes"))?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

/// Microsoft's address without the account, and the account.
fn without_account(authorize: &str) -> Option<(String, Option<String>)> {
    let mut url = Url::parse(authorize).ok()?;
    let (account, rest): (Vec<_>, Vec<_>) = url.query_pairs().into_owned().partition(|(k, _)| k == ACCOUNT);
    url.query_pairs_mut().clear().extend_pairs(rest);
    Some((url.into(), account.into_iter().next().map(|(_, v)| v)))
}

/// Safe in the text of an element and in an attribute.
fn html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// JSON that is safe inside a script: these characters stand only in its strings, where an escape means the same.
fn script_json(texts: &BTreeMap<String, String>) -> String {
    let json = serde_json::to_string(texts).expect("a map of strings");
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Puts the values in their places in one pass, so a value that looks like a placeholder stays a value.
fn fill(template: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len() * 2);
    let mut rest = template;
    while let Some((before, after)) = rest.split_once("{{") {
        out.push_str(before);
        rest = match after.split_once("}}").and_then(|(name, tail)| Some((value(name)?, tail))) {
            Some((value, tail)) => {
                out.push_str(&value);
                tail
            }
            None => {
                out.push_str("{{");
                after
            }
        };
    }
    out + rest
}

/// What the server knows of its sign-in.
struct Shown {
    /// `127.0.0.1:<port>`.
    host: String,
    path: String,
    lang: Lang,
    computer: String,
    authorize: String,
    /// JSON, safe inside a script.
    texts: String,
    state: watch::Receiver<State>,
}

struct Answer {
    status: &'static str,
    content_type: &'static str,
    body: String,
    /// Of the page's style and script.
    nonce: Option<String>,
}

fn refusal(status: &'static str) -> Answer {
    Answer { status, content_type: "text/plain; charset=utf-8", body: String::new(), nonce: None }
}

impl Shown {
    fn render(&self, nonce: &str) -> String {
        fill(HTML, |name| {
            Some(match name {
                "lang" => if self.lang == Lang::Pl { "pl" } else { "en" }.to_string(),
                "nonce" => nonce.to_string(),
                "computer" => html(&self.computer),
                "authorize" => html(&self.authorize),
                "texts" => self.texts.clone(),
                _ => return None,
            })
        })
    }

    /// `head`: the request up to its empty line.
    fn answer(&self, head: &str) -> Answer {
        let mut lines = head.split("\r\n");
        let first: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
        let [method, target, "HTTP/1.1" | "HTTP/1.0"] = first[..] else { return refusal("400 Bad Request") };
        let hosts: Vec<&str> = lines.filter_map(|l| l.split_once(':')).filter(|(name, _)| name.trim().eq_ignore_ascii_case("host")).map(|(_, v)| v.trim()).collect();
        if hosts != [self.host.as_str()] {
            return refusal("403 Forbidden");
        }
        if method != "GET" {
            return refusal("405 Method Not Allowed");
        }
        match target.strip_prefix('/').and_then(|t| t.strip_prefix(self.path.as_str())) {
            Some("/") => match random() {
                Ok(nonce) => Answer { status: "200 OK", content_type: "text/html; charset=utf-8", body: self.render(&nonce), nonce: Some(nonce) },
                Err(_) => refusal("500 Internal Server Error"),
            },
            Some("/state") => Answer { status: "200 OK", content_type: "application/json", body: self.state.borrow().json().to_string(), nonce: None },
            _ => refusal("404 Not Found"),
        }
    }
}

impl Answer {
    fn bytes(&self) -> Vec<u8> {
        let own = self.nonce.as_ref().map(|n| format!("style-src 'nonce-{n}'; script-src 'nonce-{n}'; connect-src 'self'; ")).unwrap_or_default();
        let allow = if self.status.starts_with("405") { "Allow: GET\r\n" } else { "" };
        format!(
            "HTTP/1.1 {}\r\n{allow}Content-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\
             Content-Security-Policy: default-src 'none'; {own}frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\
             Referrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\r\n{}",
            self.status,
            self.content_type,
            self.body.len(),
            self.body
        )
        .into_bytes()
    }
}

/// Serves until `linger` after the end of the sign-in.
async fn serve(listener: TcpListener, shown: Arc<Shown>, linger: Duration) {
    let mut state = shown.state.clone();
    let over = async {
        let _ = state.wait_for(|s| *s != State::Waiting).await;
        tokio::time::sleep(linger).await;
    };
    let accept = async {
        let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let Ok(place) = places.clone().acquire_owned().await else { return };
            match listener.accept().await {
                Ok((stream, _)) => {
                    let shown = shown.clone();
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(REQUEST_TIME, connection(stream, &shown)).await;
                        drop(place);
                    });
                }
                // Such as too many open files: not a reason to give up, nor to spin.
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    };
    tokio::select! {
        () = over => {}
        () = accept => {}
    }
}

/// One request per connection; one that is too long gets no answer.
async fn connection(mut stream: TcpStream, shown: &Shown) -> std::io::Result<()> {
    let mut got = Vec::new();
    let head = loop {
        let mut b = [0; 4096];
        let n = stream.read(&mut b).await?;
        got.extend_from_slice(&b[..n]);
        if n == 0 || got.len() > MAX_REQUEST {
            return Ok(());
        }
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break String::from_utf8_lossy(&got[..end]).into_owned();
        }
    };
    stream.write_all(&shown.answer(&head).bytes()).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests;
