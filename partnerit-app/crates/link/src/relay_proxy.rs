//! The window's proxy for the login view (`PROTOCOL.md`, section 5.7): an HTTP proxy on `127.0.0.1` whose only way out
//! is `relay.open {"target":"server"}` on the link of the core that began the login. The login view is given its
//! address as `proxy_url`, so the view's whole network goes through it and from there through the core to the server;
//! the process itself opens no connection to the server.
//!
//! - `CONNECT host:port` (https): allowed only for the one authority the proxy was started for; the reply `200` is sent
//!   once the core has opened the relay, then bytes flow both ways untouched (TLS runs from the view to the server, the
//!   core sees ciphertext).
//! - An absolute-form request (`GET http://host:port/path HTTP/1.1`, plain http): allowed only for that authority with
//!   the scheme `http`; it is sent on as an origin-form request with `Connection: close`, one request per connection.
//! - Everything else is answered `403` (another host, another method form, a head larger than [`MAX_HEAD`]); a relay
//!   the core refuses or cannot open is answered `502`. Both answers carry a small HTML page ([`ProxyTexts`]: the
//!   texts are the caller's, in the window's language) with no text of the request, no address and no header.
//!
//! Each decision is reported to the caller's log with the method and the authority only: a path or a query of the
//! login may carry a code.
//!
//! The proxy and every connection it carries end when the [`RelayProxy`] is dropped or stopped.

use crate::msg::StreamItem;
use crate::stream::ByteStream;
use crate::window::WindowEnd;
use serde_json::value::RawValue;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

/// The largest request head the proxy reads before it refuses the connection.
pub const MAX_HEAD: usize = 16 * 1024;

/// The texts of the two error pages. The crate has no catalogue of its own (it stays free of the window's crates): the
/// caller gives the texts in the window's language. [`Default`] is English.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTexts {
    /// The page's language tag (`en`, `pl`).
    pub lang: String,
    /// The title and the sentence of the `403` page (another address, or a request that is not allowed).
    pub forbidden_title: String,
    pub forbidden_body: String,
    /// The title and the sentence of the `502` page (the relay to the server could not be opened).
    pub bad_gateway_title: String,
    pub bad_gateway_body: String,
}

impl Default for ProxyTexts {
    fn default() -> Self {
        ProxyTexts {
            lang: "en".into(),
            forbidden_title: "Address not allowed".into(),
            forbidden_body: "The login window can reach only the PartnerIT server it was opened for.".into(),
            bad_gateway_title: "The server cannot be reached".into(),
            bad_gateway_body: "The connection to the PartnerIT server through the core failed. Close this window and try again.".into(),
        }
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A complete response: the status line, the fixed headers and a small page made of the given texts only.
fn error_response(status: &str, lang: &str, title: &str, body: &str) -> Vec<u8> {
    let page = format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><p>{}</p></body></html>",
        escape(lang),
        escape(title),
        escape(title),
        escape(body)
    );
    format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\r\n{page}", page.len()).into_bytes()
}

impl ProxyTexts {
    fn forbidden(&self) -> Vec<u8> {
        error_response("403 Forbidden", &self.lang, &self.forbidden_title, &self.forbidden_body)
    }

    fn bad_gateway(&self) -> Vec<u8> {
        error_response("502 Bad Gateway", &self.lang, &self.bad_gateway_title, &self.bad_gateway_body)
    }
}
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// One decision of the proxy, for the window's log. Holds no path and no query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyDecision {
    /// A relay was opened for `method` (`CONNECT` or the method of a plain-http request) to the allowed authority.
    Allowed { method: String, authority: String },
    /// The request was answered `403`: another authority, another form, or a head that could not be read.
    Refused { method: String, authority: String },
    /// The core refused the relay or could not open it (`code`, as the core answered it); answered `502`.
    RelayFailed { authority: String, code: String },
}

/// Where the proxy writes its decisions.
pub type ProxyLog = Arc<dyn Fn(&ProxyDecision) + Send + Sync>;

/// A running proxy. Dropping it stops the listener and ends every connection it carries.
pub struct RelayProxy {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl RelayProxy {
    /// Starts the proxy on `127.0.0.1` with a port the system picks. `authority` is the server's `host:port` (the host
    /// as in a URL, an IPv6 address in brackets; compared without regard to case). Must be called inside a tokio
    /// runtime.
    /// `texts` are the contents of the `403` and `502` pages.
    ///
    /// Every account of the computer can reach the port, and a relay goes out through the person's own core, so a
    /// connection whose program belongs to another person's account, or is not known, is closed unread. macOS does not say whose
    /// a connection is: there every account of the computer can use the port while the login view is open.
    pub async fn start(end: WindowEnd, authority: &str, log: ProxyLog, texts: ProxyTexts) -> io::Result<RelayProxy> {
        RelayProxy::start_for(end, authority, log, texts, |client, port| partnerit_local_owner::foreign_or_unknown(client, SocketAddr::from(([127, 0, 0, 1], port)))).await
    }

    /// [`RelayProxy::start`] with the check given: it names the foreign account behind a client's address.
    async fn start_for(end: WindowEnd, authority: &str, log: ProxyLog, texts: ProxyTexts, foreign: fn(SocketAddr, u16) -> Option<String>) -> io::Result<RelayProxy> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let allowed: Arc<str> = authority.to_ascii_lowercase().into();
        let texts = Arc::new(texts);
        let task = tokio::spawn(async move {
            // The connections live in this set: when the listener's task is aborted the set is dropped and every
            // connection task with it.
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((client, from)) => {
                            let (end, allowed, log, texts) = (end.clone(), allowed.clone(), log.clone(), texts.clone());
                            connections.spawn(async move {
                                // It reads a table of the system: a millisecond or so.
                                if !matches!(tokio::task::spawn_blocking(move || foreign(from, port)).await, Ok(None)) {
                                    return;
                                }
                                handle(client, &end, &allowed, &log, &texts).await
                            });
                        }
                        Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(RelayProxy { port, task })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The address to give the login view as its proxy.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Stops the listener and ends every connection.
    pub fn stop(self) {}
}

impl Drop for RelayProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The request line's method and target, and the rest of the head (header lines without the final empty line).
struct Head {
    method: String,
    target: String,
    headers: Vec<String>,
}

fn parse_head(bytes: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let method = parts.next().filter(|m| !m.is_empty())?.to_string();
    let target = parts.next().filter(|t| !t.is_empty())?.to_string();
    let headers = lines.filter(|l| !l.is_empty()).map(str::to_string).collect();
    Some(Head { method, target, headers })
}

/// Reads up to the end of the request head; the head and the bytes after it. `None` when the client closed first or
/// the head is larger than [`MAX_HEAD`].
async fn read_head(client: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buffer.split_off(pos + 4);
            buffer.truncate(pos);
            return Some((buffer, rest));
        }
        if buffer.len() > MAX_HEAD {
            return None;
        }
        match client.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The authority and the origin-form target of an absolute `http://` URL; `None` for anything else.
fn absolute_http(target: &str) -> Option<(String, String)> {
    let rest = target.get(..7).filter(|s| s.eq_ignore_ascii_case("http://")).map(|_| &target[7..])?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    // An authority without a port is the scheme's default.
    let has_port = match authority.rfind(':') {
        Some(i) => !authority[i..].contains(']'),
        None => false,
    };
    let authority = if has_port { authority.to_string() } else { format!("{authority}:80") };
    let path = if path.starts_with('?') { format!("/{path}") } else { path.to_string() };
    Some((authority, path))
}

async fn open_relay(end: &WindowEnd) -> Result<ByteStream, String> {
    let params = RawValue::from_string(r#"{"target":"server"}"#.into()).expect("valid");
    match end.relay(&params).await {
        Ok((_, stream)) => Ok(stream),
        Err(crate::msg::CallError::Api { code, .. }) => Err(code),
        Err(crate::msg::CallError::Lost) => Err("core_not_linked".into()),
        Err(crate::msg::CallError::Refused { kind, .. }) => Err(kind),
    }
}

async fn handle(mut client: TcpStream, end: &WindowEnd, allowed: &str, log: &ProxyLog, texts: &ProxyTexts) {
    let refuse = |method: &str, authority: &str| ProxyDecision::Refused { method: method.to_string(), authority: authority.to_string() };
    let Some((head, rest)) = read_head(&mut client).await else {
        log(&refuse("", ""));
        let _ = client.write_all(&texts.forbidden()).await;
        return;
    };
    let Some(head) = parse_head(&head) else {
        log(&refuse("", ""));
        let _ = client.write_all(&texts.forbidden()).await;
        return;
    };
    if head.method.eq_ignore_ascii_case("CONNECT") {
        let authority = head.target.to_ascii_lowercase();
        if authority != allowed {
            log(&refuse("CONNECT", &authority));
            let _ = client.write_all(&texts.forbidden()).await;
            return;
        }
        let relay = match open_relay(end).await {
            Ok(r) => r,
            Err(code) => {
                log(&ProxyDecision::RelayFailed { authority, code });
                let _ = client.write_all(&texts.bad_gateway()).await;
                return;
            }
        };
        log(&ProxyDecision::Allowed { method: "CONNECT".into(), authority });
        if client.write_all(ESTABLISHED).await.is_err() {
            relay.sender.close(None);
            return;
        }
        pipe(client, rest, relay).await;
        return;
    }
    let Some((authority, path)) = absolute_http(&head.target) else {
        log(&refuse(&head.method, ""));
        let _ = client.write_all(&texts.forbidden()).await;
        return;
    };
    let authority = authority.to_ascii_lowercase();
    if authority != allowed {
        log(&refuse(&head.method, &authority));
        let _ = client.write_all(&texts.forbidden()).await;
        return;
    }
    let relay = match open_relay(end).await {
        Ok(r) => r,
        Err(code) => {
            log(&ProxyDecision::RelayFailed { authority, code });
            let _ = client.write_all(&texts.bad_gateway()).await;
            return;
        }
    };
    log(&ProxyDecision::Allowed { method: head.method.clone(), authority });
    let mut origin = format!("{} {} HTTP/1.1\r\n", head.method, path);
    for line in &head.headers {
        let name = line.split(':').next().unwrap_or_default().trim().to_ascii_lowercase();
        // One request per connection: the engine opens another connection for the next one.
        if !matches!(name.as_str(), "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive") {
            origin.push_str(line);
            origin.push_str("\r\n");
        }
    }
    origin.push_str("Connection: close\r\n\r\n");
    let mut first = origin.into_bytes();
    first.extend_from_slice(&rest);
    pipe(client, first, relay).await;
}

/// Carries bytes between the engine's connection and the relay until either side ends; then ends both. The link has
/// no half-close: the engine closing its side ends the relay.
async fn pipe(client: TcpStream, first: Vec<u8>, relay: ByteStream) {
    let (mut from_client, mut to_client) = client.into_split();
    let ByteStream { sender, mut receiver } = relay;
    let up_sender = sender.clone();
    let up = async move {
        if !first.is_empty() && up_sender.write(&first).await.is_err() {
            return;
        }
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            match from_client.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if up_sender.write(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        up_sender.close(None);
    };
    let down = async move {
        while let Some(item) = receiver.recv().await {
            match item {
                StreamItem::Data(bytes) => {
                    if to_client.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                StreamItem::Closed(_) => break,
                _ => {}
            }
        }
        let _ = to_client.shutdown().await;
    };
    // When the server's side ends first, the engine sees the connection close and the upward half ends on its own;
    // when the engine's side ends first, `close` ends the receiver too.
    tokio::join!(up, down);
    sender.close(None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absolute_http_target_gives_its_authority_and_origin_form() {
        assert_eq!(absolute_http("http://Server.test:8080/a/b?c=1"), Some(("Server.test:8080".into(), "/a/b?c=1".into())));
        assert_eq!(absolute_http("http://server.test"), Some(("server.test:80".into(), "/".into())));
        assert_eq!(absolute_http("http://server.test?x"), Some(("server.test:80".into(), "/?x".into())));
        assert_eq!(absolute_http("http://[::1]:9/x"), Some(("[::1]:9".into(), "/x".into())));
        assert_eq!(absolute_http("http://[::1]/x"), Some(("[::1]:80".into(), "/x".into())));
        assert_eq!(absolute_http("https://server.test/"), None, "https goes by CONNECT");
        assert_eq!(absolute_http("/login"), None, "origin form is not a proxy request");
        assert_eq!(absolute_http("http://user@server.test/"), None, "no user information");
    }

    #[test]
    fn an_error_page_holds_only_the_given_texts_and_escapes_them() {
        let texts = ProxyTexts { forbidden_title: "A <b>&".into(), ..ProxyTexts::default() };
        let out = String::from_utf8(texts.forbidden()).unwrap();
        assert!(out.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{out}");
        assert!(out.contains("<h1>A &lt;b&gt;&amp;</h1>"), "{out}");
        let (head, page) = out.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}", page.len())), "{head}");
    }

    #[test]
    fn a_head_gives_method_target_and_headers() {
        let h = parse_head(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: keep-alive").unwrap();
        assert_eq!((h.method.as_str(), h.target.as_str()), ("CONNECT", "a.test:443"));
        assert_eq!(h.headers, ["Host: a.test:443", "Proxy-Connection: keep-alive"]);
        assert!(parse_head(b"").is_none());
    }

    #[tokio::test]
    async fn a_program_of_another_account_gets_no_answer() {
        let (a, _core) = tokio::io::duplex(4096);
        let (r, w) = tokio::io::split(a);
        let (end, _questions) = WindowEnd::from_parts(r, w, crate::Options::default(), false);
        let decided = Arc::new(std::sync::Mutex::new(0));
        let seen = decided.clone();
        let log: ProxyLog = Arc::new(move |_| *seen.lock().unwrap() += 1);
        // The answer to an authority that is not the server's needs no core.
        let ask = |port: u16| async move {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let _ = c.write_all(b"CONNECT other.test:443 HTTP/1.1\r\n\r\n").await;
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out).await;
            String::from_utf8_lossy(&out).into_owned()
        };
        let foreign = RelayProxy::start_for(end.clone(), "server.test:443", log.clone(), ProxyTexts::default(), |_, _| Some("somebody".into())).await.unwrap();
        assert_eq!(ask(foreign.port()).await, "");
        assert_eq!(*decided.lock().unwrap(), 0);
        let own = RelayProxy::start(end, "server.test:443", log, ProxyTexts::default()).await.unwrap();
        assert!(ask(own.port()).await.starts_with("HTTP/1.1 403"));
        assert_eq!(*decided.lock().unwrap(), 1);
    }
}
