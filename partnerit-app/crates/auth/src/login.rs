//! The interactive part of the login: PKCE, the one-shot loopback listener and the page shown in the browser.
//!
//! The browser is opened through [`BrowserOpener`]. The listener binds `127.0.0.1` (or `[::1]` when that fails) on a
//! port the system picks, answers only `GET /callback` addressed to the loopback host, and stops accepting after the
//! first callback that carries the expected `state` (or at the time limit or on cancellation). Requests that do not fit
//! (other path, other method, other `Host`, wrong `state`) are answered and ignored: a local process must not be able
//! to end a login by sending garbage. The pages never repeat anything taken from the request.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use partnerit_i18n::{t, Locale};
use sha2::{Digest, Sha256};

use crate::error::AuthError;

const CALLBACK_PATH: &str = "/callback";
const MAX_REQUEST_BYTES: usize = 8 * 1024;
const POLL: Duration = Duration::from_millis(25);
const CONNECTION_READ_LIMIT: Duration = Duration::from_secs(2);

/// Opens a URL in the user's system browser. The caller provides it (Tauri's opener in the product, test code in tests).
pub trait BrowserOpener: Send + Sync {
    fn open(&self, url: &str) -> Result<(), String>;
}

/// Lets the caller stop a login that waits for the browser.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

pub(crate) fn random_urlsafe(bytes: usize) -> Result<String, AuthError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_| AuthError::Listener("the system random generator failed".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

/// PKCE S256 (RFC 7636): BASE64URL(SHA-256(verifier)).
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub(crate) struct Listener {
    listener: TcpListener,
    pub redirect_uri: String,
    host: String,
}

/// Tries the addresses in order and takes the first that binds.
pub(crate) fn bind_first(candidates: &[SocketAddr]) -> Result<Listener, AuthError> {
    let mut last = String::from("no address to bind");
    for address in candidates {
        match TcpListener::bind(address) {
            Ok(listener) => {
                let port = listener.local_addr().map_err(|e| AuthError::Listener(format!("{:?}", e.kind())))?.port();
                listener.set_nonblocking(true).map_err(|e| AuthError::Listener(format!("{:?}", e.kind())))?;
                let host = if address.is_ipv4() { format!("127.0.0.1:{port}") } else { format!("[::1]:{port}") };
                return Ok(Listener { redirect_uri: format!("http://{host}{CALLBACK_PATH}"), listener, host });
            }
            Err(error) => last = format!("{:?}", error.kind()),
        }
    }
    Err(AuthError::Listener(last))
}

pub(crate) fn bind_loopback() -> Result<Listener, AuthError> {
    bind_first(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), SocketAddr::from((Ipv6Addr::LOCALHOST, 0))])
}

/// A callback that carried the right `state`. The browser's connection stays open until [`Callback::respond`], so that
/// the page tells the truth about the outcome of the token exchange.
pub(crate) struct Callback {
    pub code: String,
    stream: TcpStream,
    locale: Locale,
}

impl Callback {
    pub fn respond(mut self, success: bool) {
        let _ = write_page(&mut self.stream, 200, self.locale, success);
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn write_page(stream: &mut TcpStream, status: u16, locale: Locale, success: bool) -> std::io::Result<()> {
    let (title, body) = if success { (t(locale, "auth.page.success.title"), t(locale, "auth.page.success.body")) } else { (t(locale, "auth.page.error.title"), t(locale, "auth.page.error.body")) };
    let html = format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title></head><body style=\"font-family:sans-serif;max-width:32em;margin:4em auto\"><h1>{}</h1><p>{}</p></body></html>",
        locale.as_tag(),
        escape(title),
        escape(title),
        escape(body)
    );
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Method Not Allowed",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nConnection: close\r\n\r\n",
        html.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(html.as_bytes())?;
    stream.flush()
}

struct Request {
    method: String,
    target: String,
    host: String,
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(CONNECTION_READ_LIMIT)).ok()?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
        if buffer.len() > MAX_REQUEST_BYTES {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_string(), first.next()?.to_string());
    let host = lines.find_map(|line| line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("host")).map(|(_, value)| value.trim().to_string())).unwrap_or_default();
    Some(Request { method, target, host })
}

impl Listener {
    /// Waits for the callback. `expected_state` is the random value of this login, `issuer` the server's address (the
    /// `iss` parameter of RFC 9207 is checked when present).
    pub fn wait(&self, expected_state: &str, issuer: &str, limit: Duration, cancel: &CancelToken, locale: Locale) -> Result<Callback, AuthError> {
        let deadline = Instant::now() + limit;
        loop {
            if cancel.is_cancelled() {
                return Err(AuthError::LoginCancelled);
            }
            if Instant::now() >= deadline {
                return Err(AuthError::LoginTimeout);
            }
            let mut stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL);
                    continue;
                }
                Err(error) => return Err(AuthError::Listener(format!("{:?}", error.kind()))),
            };
            let Some(request) = read_request(&mut stream) else { continue };
            let host_ok = self.host.eq_ignore_ascii_case(&request.host);
            let Ok(url) = url::Url::parse(&format!("http://loopback{}", request.target)) else {
                let _ = write_page(&mut stream, 400, locale, false);
                continue;
            };
            if url.path() != CALLBACK_PATH {
                let _ = write_page(&mut stream, 404, locale, false);
                continue;
            }
            if request.method != "GET" {
                let _ = write_page(&mut stream, 405, locale, false);
                continue;
            }
            if !host_ok {
                let _ = write_page(&mut stream, 400, locale, false);
                continue;
            }
            let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
            if param("state").as_deref() != Some(expected_state) {
                let _ = write_page(&mut stream, 400, locale, false);
                continue;
            }
            // From here on the callback is the one of this login.
            if let Some(error) = param("error") {
                let _ = write_page(&mut stream, 200, locale, false);
                let safe: String = error.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(64).collect();
                return Err(AuthError::AuthorizationDenied(safe));
            }
            if let Some(iss) = param("iss") {
                if iss.trim_end_matches('/') != issuer.trim_end_matches('/') {
                    let _ = write_page(&mut stream, 200, locale, false);
                    return Err(AuthError::IssuerMismatch);
                }
            }
            let Some(code) = param("code").filter(|c| !c.is_empty()) else {
                let _ = write_page(&mut stream, 200, locale, false);
                return Err(AuthError::Protocol("the callback has no authorization code"));
            };
            return Ok(Callback { code, stream, locale });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_the_rfc_7636_example() {
        assert_eq!(code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn random_values_differ_and_are_long_enough() {
        let (a, b) = (random_urlsafe(32).unwrap(), random_urlsafe(32).unwrap());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
    }

    #[test]
    fn binding_falls_back_to_ipv6_when_the_ipv4_address_is_taken() {
        let Ok(v6_probe) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) else {
            eprintln!("skipped: no IPv6 loopback on this machine");
            return;
        };
        drop(v6_probe);
        let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let taken_address = taken.local_addr().unwrap();
        let listener = bind_first(&[taken_address, SocketAddr::from((Ipv6Addr::LOCALHOST, 0))]).unwrap();
        assert!(listener.redirect_uri.starts_with("http://[::1]:"), "{}", listener.redirect_uri);
        assert!(listener.redirect_uri.ends_with("/callback"));
        assert!(bind_first(&[taken_address]).is_err());
    }

    #[test]
    fn the_default_binding_is_ipv4_loopback() {
        let listener = bind_loopback().unwrap();
        assert!(listener.redirect_uri.starts_with("http://127.0.0.1:"));
    }
}
