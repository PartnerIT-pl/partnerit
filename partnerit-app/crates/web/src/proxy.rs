//! The HTTP proxy of one web session's browser: on `127.0.0.1` at a random port, the browser's only way out. Its
//! [`Opener`] decides where each connection goes; the proxy itself never connects anywhere and never looks a name up.
//!
//! - The window's local-browser session (spike 9.19a, checks 1 to 5): every connection is a relay stream of the
//!   authenticated link to the core, which resolves the name and opens the TCP connection (`relay.open {target:
//!   "web"}`); `crate::local` starts it.
//! - The core's own browser of a session that reaches a panel through a tunnel (job-vygv): the tunnelled `host:port`
//!   goes to the tunnel's local end ([`crate::route`]), every other one straight to the host, as the browser itself
//!   would connect without a proxy. Moved out of `local` (and out of the `window` feature, into `proxy`) for this; the
//!   behaviour is unchanged.
//!
//! - **The credential.** A random per-session credential (HTTP Basic). Every request without it, and every request
//!   with another, is answered `407` and the connection closed, so no other process of the workstation can use the
//!   proxy. The window answers the browser's `Fetch.authRequired` for it (`gate.rs`), so the credential never enters
//!   the protocol stream the core sees. It is compared in constant time and never logged.
//! - **`CONNECT host:port`** (https, WebSocket): one relay stream for the rest of the connection; the bytes pass
//!   untouched (TLS runs from the browser to the target, the core sees ciphertext).
//! - **Absolute-form requests** (`GET http://host:port/path HTTP/1.1`, plain http): sent on in origin form on a relay
//!   stream to that authority, kept open for the next request to the same authority (HTTP/1.1 keep-alive). Request
//!   and response bodies are framed by `Content-Length`, `chunked` or the end of the connection; `HEAD`, `1xx`, `204`
//!   and `304` answers have none; a `101` answer turns the connection into a tunnel. A request for another authority
//!   on the same connection opens a stream to it once the previous answer has ended. The proxy differs here on
//!   purpose from the login view's `RelayProxy` (one request per connection with `Connection: close`), as the spike
//!   recommended: a page of many plain-http resources would otherwise open a relay stream per resource.
//! - **Refusals.** A relay the core refuses (the relay rule) is answered `403`, one it cannot open `502`, a request the
//!   proxy cannot read `400`; each with a short fixed body and no text of the request.

use base64::Engine;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The largest request or response head the proxy reads.
pub const MAX_HEAD: usize = 64 * 1024;
/// The largest chunk-size or trailer line.
const MAX_LINE: usize = 8 * 1024;

/// Pages the proxy answers itself, before the credential is checked and without opening anything (the local-browser
/// mode's launch check, `crate::local::egress`).
pub trait OwnPages: Send + Sync {
    /// The whole answer to a request, or `None` when the request is not one of these pages.
    fn answer(&self, method: &str, target: &str) -> Option<Vec<u8>>;
}

/// A relay stream to a target, as the window's link gives it.
pub trait Upstream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upstream for T {}

/// Why a relay stream did not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// The core refused it (the relay rule): `403`.
    Refused(String),
    /// It could not be opened (the target, the link): `502`.
    Failed(String),
}

/// Opens a relay stream to `host:port`.
pub type Opener = Arc<dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Result<Box<dyn Upstream>, OpenError>> + Send>> + Send + Sync>;

/// The random credential of one session.
pub struct Credential {
    pub username: String,
    pub password: String,
    header: Vec<u8>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential(hidden)")
    }
}

impl Credential {
    /// A fresh credential from the system's random source.
    pub fn random() -> io::Result<Credential> {
        let mut bytes = [0u8; 24];
        getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        Ok(Credential::new("partnerit", &password))
    }

    pub fn new(username: &str, password: &str) -> Credential {
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        Credential { username: username.into(), password: password.into(), header: format!("Basic {b64}").into_bytes() }
    }

    /// Whether a `Proxy-Authorization` value is this credential (constant time in the value's content).
    fn matches(&self, value: &[u8]) -> bool {
        let value = value.trim_ascii();
        if value.len() != self.header.len() {
            return false;
        }
        value.iter().zip(&self.header).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

/// The running proxy; it stops when dropped.
pub struct LocalProxy {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl LocalProxy {
    /// Starts the proxy on `127.0.0.1` at a port the system chooses.
    pub async fn start(credential: Arc<Credential>, opener: Opener) -> io::Result<LocalProxy> {
        LocalProxy::start_checked(credential, opener, None).await
    }

    /// [`LocalProxy::start`] that also answers the pages of the launch check (`crate::local::egress`) while it runs.
    pub async fn start_checked(credential: Arc<Credential>, opener: Opener, check: Option<Arc<dyn OwnPages>>) -> io::Result<LocalProxy> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    a = listener.accept() => match a {
                        Ok((s, _)) => {
                            let (c, o, k) = (credential.clone(), opener.clone(), check.clone());
                            conns.spawn(async move {
                                let _ = s.set_nodelay(true);
                                serve(s, &c, &o, k.as_deref()).await
                            });
                        }
                        Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                    },
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                }
            }
        });
        Ok(LocalProxy { port, task })
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        // Aborting the accept loop drops its JoinSet, which aborts every connection.
        self.task.abort();
    }
}

/// A reader with a buffer, for heads, lines and framed bodies.
struct Buffered<R> {
    r: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Buffered<R> {
    fn new(r: R) -> Self {
        Buffered { r, buf: Vec::new() }
    }

    /// Reads more; false at the end.
    async fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.r.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    /// A head up to and with its blank line; `None` at a clean end before any byte.
    async fn head(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n\r\n") {
                return Ok(Some(self.buf.drain(..i + 4).collect()));
            }
            if self.buf.len() > MAX_HEAD {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
            }
            if !self.fill().await? {
                return if self.buf.is_empty() { Ok(None) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
            }
        }
    }

    async fn line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n") {
                return Ok(self.buf.drain(..i + 2).collect());
            }
            if self.buf.len() > MAX_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            if !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Copies exactly `n` bytes to `w`.
    async fn copy_exact<W: AsyncWrite + Unpin>(&mut self, mut n: u64, w: &mut W) -> io::Result<()> {
        while n > 0 {
            if self.buf.is_empty() && !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let take = (self.buf.len() as u64).min(n) as usize;
            w.write_all(&self.buf[..take]).await?;
            self.buf.drain(..take);
            n -= take as u64;
        }
        Ok(())
    }

    /// Copies a chunked body, chunk lines and trailers included, to `w`.
    async fn copy_chunked<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> io::Result<()> {
        loop {
            let line = self.line().await?;
            w.write_all(&line).await?;
            let text = std::str::from_utf8(&line).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            let size = text.trim_end().split(';').next().unwrap_or_default().trim();
            let size = u64::from_str_radix(size, 16).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            if size == 0 {
                // Trailers, then the blank line.
                loop {
                    let t = self.line().await?;
                    w.write_all(&t).await?;
                    if t == b"\r\n" {
                        return Ok(());
                    }
                }
            }
            self.copy_exact(size + 2, w).await?;
        }
    }

    /// Copies everything to the end of the stream to `w`.
    async fn copy_to_end<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> io::Result<()> {
        loop {
            if !self.buf.is_empty() {
                w.write_all(&self.buf).await?;
                self.buf.clear();
            }
            if !self.fill().await? {
                return Ok(());
            }
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A request or response head, parsed.
struct Head {
    /// Method (request) or empty (response).
    method: String,
    /// Target (request) or empty.
    target: String,
    /// Status (response) or 0.
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
}

impl Head {
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice())
    }

    fn has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .any(|(_, v)| String::from_utf8_lossy(v).split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    }

    /// The body's framing: chunked, a length, or none known.
    fn framing(&self) -> io::Result<Framing> {
        if self.has_token("transfer-encoding", "chunked") {
            return Ok(Framing::Chunked);
        }
        match self.get("content-length") {
            Some(v) => std::str::from_utf8(v).ok().and_then(|s| s.trim().parse().ok()).map(Framing::Length).ok_or_else(|| io::ErrorKind::InvalidData.into()),
            None => Ok(Framing::Unknown),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Chunked,
    Length(u64),
    Unknown,
}

fn parse_request(raw: &[u8]) -> Option<Head> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(raw) {
        Ok(httparse::Status::Complete(_)) => Some(Head {
            method: req.method?.to_string(),
            target: req.path?.to_string(),
            status: 0,
            headers: req.headers.iter().map(|h| (h.name.to_string(), h.value.to_vec())).collect(),
        }),
        _ => None,
    }
}

fn parse_response(raw: &[u8]) -> Option<Head> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut res = httparse::Response::new(&mut headers);
    match res.parse(raw) {
        Ok(httparse::Status::Complete(_)) => Some(Head {
            method: String::new(),
            target: String::new(),
            status: res.code?,
            headers: res.headers.iter().map(|h| (h.name.to_string(), h.value.to_vec())).collect(),
        }),
        _ => None,
    }
}

/// `host:port` of a `CONNECT` target (a bracketed IPv6 host keeps its brackets off).
pub fn authority(target: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port?,
            None => return None,
        };
        (h.to_string(), port)
    } else {
        match target.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().ok()?),
            None => (target.to_string(), default_port?),
            _ => return None,
        }
    };
    let ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    (ok && port > 0).then(|| (host.to_ascii_lowercase(), port))
}

/// The authority and the origin-form target of an absolute-form `http://` request target.
pub fn absolute_http(target: &str) -> Option<((String, u16), String)> {
    let (scheme, rest) = target.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(cut);
    if auth.contains('@') {
        return None;
    }
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    Some((authority(auth, Some(80))?, path))
}

fn response(status: &str, extra: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\n{extra}Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        .into_bytes()
}

fn auth_required() -> Vec<u8> {
    response("407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"PartnerIT\"\r\n", "")
}

fn open_failure(e: &OpenError) -> Vec<u8> {
    match e {
        OpenError::Refused(_) => response("403 Forbidden", "", "PartnerIT: this address is not allowed for the session.\n"),
        OpenError::Failed(_) => response("502 Bad Gateway", "", "PartnerIT: the address could not be reached through the core.\n"),
    }
}

/// One connection of the browser to the proxy.
async fn serve(client: TcpStream, credential: &Credential, opener: &Opener, check: Option<&dyn OwnPages>) {
    let (cr, mut cw) = client.into_split();
    let mut cr = Buffered::new(cr);
    // The relay stream kept for the next request to the same authority.
    let mut kept: Option<((String, u16), Buffered<tokio::io::ReadHalf<Box<dyn Upstream>>>, tokio::io::WriteHalf<Box<dyn Upstream>>)> = None;
    loop {
        let raw = match cr.head().await {
            Ok(Some(raw)) => raw,
            Ok(None) | Err(_) => return,
        };
        let Some(head) = parse_request(&raw) else {
            let _ = cw.write_all(&response("400 Bad Request", "", "")).await;
            return;
        };
        // The launch check's pages are answered here, without the credential and without a relay (`crate::local::egress`).
        if let Some(answer) = check.and_then(|c| c.answer(&head.method, &head.target)) {
            let _ = cw.write_all(&answer).await;
            return;
        }
        if !head.get("proxy-authorization").is_some_and(|v| credential.matches(v)) {
            let _ = cw.write_all(&auth_required()).await;
            return;
        }
        if head.method.eq_ignore_ascii_case("CONNECT") {
            let Some((host, port)) = authority(&head.target, None) else {
                let _ = cw.write_all(&response("400 Bad Request", "", "")).await;
                return;
            };
            drop(kept.take());
            let up = match opener(host, port).await {
                Ok(u) => u,
                Err(e) => {
                    let _ = cw.write_all(&open_failure(&e)).await;
                    return;
                }
            };
            if cw.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err() {
                return;
            }
            tunnel(cr, cw, up).await;
            return;
        }
        let Some((auth, path)) = absolute_http(&head.target) else {
            let _ = cw.write_all(&response("400 Bad Request", "", "")).await;
            return;
        };
        let request_framing = match head.framing() {
            Ok(Framing::Unknown) => Framing::Length(0),
            Ok(f) => f,
            Err(_) => {
                let _ = cw.write_all(&response("400 Bad Request", "", "")).await;
                return;
            }
        };
        let close_after = head.has_token("connection", "close") || head.has_token("proxy-connection", "close");
        let (mut ur, mut uw) = match kept.take() {
            Some((a, ur, uw)) if a == auth => (ur, uw),
            _ => match opener(auth.0.clone(), auth.1).await {
                Ok(u) => {
                    let (r, w) = tokio::io::split(u);
                    (Buffered::new(r), w)
                }
                Err(e) => {
                    let _ = cw.write_all(&open_failure(&e)).await;
                    return;
                }
            },
        };
        // The request in origin form, without the proxy's own headers.
        let mut out = format!("{} {} HTTP/1.1\r\n", head.method, path).into_bytes();
        for (n, v) in &head.headers {
            if n.eq_ignore_ascii_case("proxy-authorization") || n.eq_ignore_ascii_case("proxy-connection") {
                continue;
            }
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        let sent = async {
            uw.write_all(&out).await?;
            match request_framing {
                Framing::Chunked => cr.copy_chunked(&mut uw).await,
                Framing::Length(n) => cr.copy_exact(n, &mut uw).await,
                Framing::Unknown => Ok(()),
            }?;
            uw.flush().await
        };
        if sent.await.is_err() {
            let _ = cw.write_all(&open_failure(&OpenError::Failed(String::new()))).await;
            return;
        }
        // The answer: informational heads first, then the final one and its body.
        let res = loop {
            let raw = match ur.head().await {
                Ok(Some(r)) => r,
                _ => {
                    let _ = cw.write_all(&open_failure(&OpenError::Failed(String::new()))).await;
                    return;
                }
            };
            let Some(res) = parse_response(&raw) else {
                let _ = cw.write_all(&open_failure(&OpenError::Failed(String::new()))).await;
                return;
            };
            if cw.write_all(&raw).await.is_err() {
                return;
            }
            if res.status == 101 {
                // An upgrade: the rest of both connections is one tunnel.
                if !ur.buf.is_empty() && cw.write_all(&ur.buf).await.is_err() {
                    return;
                }
                tunnel(cr, cw, ur.r.unsplit(uw)).await;
                return;
            }
            if (100..200).contains(&res.status) {
                continue;
            }
            break res;
        };
        let bodyless = head.method.eq_ignore_ascii_case("HEAD") || res.status == 204 || res.status == 304;
        let framing = if bodyless { Ok(Framing::Length(0)) } else { res.framing() };
        let copied = match framing {
            Ok(Framing::Length(n)) => ur.copy_exact(n, &mut cw).await,
            Ok(Framing::Chunked) => ur.copy_chunked(&mut cw).await,
            Ok(Framing::Unknown) => {
                // Delimited by the end of the connection: the browser's connection ends with it.
                let _ = ur.copy_to_end(&mut cw).await;
                let _ = cw.shutdown().await;
                return;
            }
            Err(e) => Err(e),
        };
        if copied.is_err() || close_after || res.has_token("connection", "close") {
            let _ = cw.shutdown().await;
            return;
        }
        kept = Some((auth, ur, uw));
    }
}

/// Carries bytes both ways until either side ends; what the client sent beyond the head goes first.
async fn tunnel<C: AsyncRead + Unpin>(mut cr: Buffered<C>, mut cw: tokio::net::tcp::OwnedWriteHalf, up: Box<dyn Upstream>) {
    let (mut ur, mut uw) = tokio::io::split(up);
    let pending = std::mem::take(&mut cr.buf);
    let upward = async move {
        if !pending.is_empty() {
            uw.write_all(&pending).await?;
        }
        tokio::io::copy(&mut cr.r, &mut uw).await?;
        uw.shutdown().await
    };
    let downward = async move {
        tokio::io::copy(&mut ur, &mut cw).await?;
        cw.shutdown().await
    };
    // Either direction ending ends the tunnel: the link has no half-close.
    tokio::select! {
        _ = upward => {}
        _ = downward => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn targets_and_authorities() {
        assert_eq!(authority("a.test:443", None), Some(("a.test".into(), 443)));
        assert_eq!(authority("[::1]:8443", None), Some(("::1".into(), 8443)));
        assert_eq!(authority("a.test", None), None, "CONNECT needs a port");
        assert_eq!(authority("a.test:0", None), None);
        assert_eq!(authority("a test:80", None), None);
        assert_eq!(absolute_http("http://A.test:8080/x?y"), Some((("a.test".into(), 8080), "/x?y".into())));
        assert_eq!(absolute_http("http://a.test"), Some((("a.test".into(), 80), "/".into())));
        assert_eq!(absolute_http("http://a.test?q"), Some((("a.test".into(), 80), "/?q".into())));
        assert_eq!(absolute_http("https://a.test/"), None);
        assert_eq!(absolute_http("http://u@a.test/"), None);
        assert_eq!(absolute_http("/x"), None);
    }

    #[test]
    fn the_credential_is_compared_whole() {
        let c = Credential::new("partnerit", "pw");
        let good = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("partnerit:pw"));
        assert!(c.matches(good.as_bytes()));
        assert!(!c.matches(b"Basic cGFydG5lcml0OnB4"));
        assert!(!c.matches(b""));
        assert_eq!(format!("{c:?}"), "Credential(hidden)");
        let r = Credential::random().unwrap();
        assert!(r.password.len() >= 30 && r.password != Credential::random().unwrap().password);
    }

    /// A target that answers each request on a connection in turn, and counts the connections it got.
    async fn origin(conns: Arc<Mutex<u32>>) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                *conns.lock().unwrap() += 1;
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let mut r = Buffered::new(r);
                    while let Ok(Some(raw)) = r.head().await {
                        let h = parse_request(&raw).unwrap();
                        let mut sink = Vec::new();
                        match h.framing().unwrap() {
                            Framing::Chunked => r.copy_chunked(&mut sink).await.unwrap(),
                            Framing::Length(n) => r.copy_exact(n, &mut sink).await.unwrap(),
                            Framing::Unknown => {}
                        }
                        assert!(h.get("proxy-authorization").is_none(), "the credential never leaves the window");
                        assert!(h.target.starts_with('/'), "origin form");
                        let reply = match h.target.as_str() {
                            "/chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_string(),
                            "/empty" => "HTTP/1.1 204 No Content\r\n\r\n".to_string(),
                            // A HEAD reply announces a length but has no body.
                            "/head" => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_string(),
                            "/close" => "HTTP/1.1 200 OK\r\n\r\nuntil-close".to_string(),
                            t => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}{}", t.len() + sink.len(), t, String::from_utf8_lossy(&sink)),
                        };
                        w.write_all(reply.as_bytes()).await.unwrap();
                        if h.target == "/close" {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    fn opener(port: u16, opened: Arc<Mutex<Vec<String>>>) -> Opener {
        Arc::new(move |host: String, p: u16| {
            let opened = opened.clone();
            Box::pin(async move {
                opened.lock().unwrap().push(format!("{host}:{p}"));
                if host == "refused.test" {
                    return Err(OpenError::Refused("relay rule".into()));
                }
                let s = TcpStream::connect(("127.0.0.1", port)).await.map_err(|e| OpenError::Failed(e.to_string()))?;
                Ok(Box::new(s) as Box<dyn Upstream>)
            })
        })
    }

    async fn exchange(s: &mut TcpStream, req: &str) -> String {
        s.write_all(req.as_bytes()).await.unwrap();
        let mut b = Buffered::new(&mut *s);
        let raw = b.head().await.unwrap().unwrap();
        let res = parse_response(&raw).unwrap();
        let mut body = Vec::new();
        if req.starts_with("HEAD ") {
            return format!("{} ", res.status);
        }
        match res.framing().unwrap() {
            Framing::Length(n) if res.status != 204 => b.copy_exact(n, &mut body).await.unwrap(),
            Framing::Chunked => b.copy_chunked(&mut body).await.unwrap(),
            Framing::Unknown if res.status != 204 => b.copy_to_end(&mut body).await.unwrap(),
            _ => {}
        }
        format!("{} {}", res.status, String::from_utf8_lossy(&body))
    }

    #[tokio::test]
    async fn requests_are_authenticated_framed_and_kept_alive() {
        let conns = Arc::new(Mutex::new(0));
        let port = origin(conns.clone()).await;
        let opened = Arc::new(Mutex::new(Vec::new()));
        let cred = Arc::new(Credential::new("partnerit", "secret-test-value"));
        let auth = format!("Proxy-Authorization: Basic {}\r\n", base64::engine::general_purpose::STANDARD.encode("partnerit:secret-test-value"));
        let proxy = LocalProxy::start(cred, opener(port, opened.clone())).await.unwrap();
        let addr = ("127.0.0.1", proxy.port());

        // No credential, or another one: 407 and the connection closed.
        let mut s = TcpStream::connect(addr).await.unwrap();
        assert!(exchange(&mut s, "GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n").await.starts_with("407"));
        let mut s = TcpStream::connect(addr).await.unwrap();
        assert!(exchange(&mut s, "GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\nProxy-Authorization: Basic eDp5\r\n\r\n").await.starts_with("407"));
        assert!(opened.lock().unwrap().is_empty(), "nothing was relayed");

        // One connection: several requests, one relay stream while the authority stays the same.
        let mut s = TcpStream::connect(addr).await.unwrap();
        assert_eq!(exchange(&mut s, &format!("GET http://a.test/one HTTP/1.1\r\nHost: a.test\r\n{auth}Proxy-Connection: keep-alive\r\n\r\n")).await, "200 /one");
        assert_eq!(exchange(&mut s, &format!("POST http://a.test/two HTTP/1.1\r\nHost: a.test\r\n{auth}Content-Length: 4\r\n\r\nbody")).await, "200 /twobody");
        assert_eq!(exchange(&mut s, &format!("GET http://a.test/chunked HTTP/1.1\r\nHost: a.test\r\n{auth}\r\n")).await, "200 3\r\nabc\r\n0\r\n\r\n");
        assert_eq!(exchange(&mut s, &format!("HEAD http://a.test/head HTTP/1.1\r\nHost: a.test\r\n{auth}\r\n")).await, "200 ");
        assert_eq!(exchange(&mut s, &format!("GET http://a.test/empty HTTP/1.1\r\nHost: a.test\r\n{auth}\r\n")).await, "204 ");
        // Another authority on the same connection: a new stream.
        assert_eq!(exchange(&mut s, &format!("GET http://b.test:81/three HTTP/1.1\r\nHost: b.test\r\n{auth}\r\n")).await, "200 /three");
        assert_eq!(*opened.lock().unwrap(), ["a.test:80", "b.test:81"]);
        // A body delimited by the end of the connection.
        assert_eq!(exchange(&mut s, &format!("GET http://b.test:81/close HTTP/1.1\r\nHost: b.test\r\n{auth}\r\n")).await, "200 until-close");

        // A refused relay: 403 with no text of the request.
        let mut s = TcpStream::connect(addr).await.unwrap();
        let r = exchange(&mut s, &format!("GET http://refused.test/secret-path HTTP/1.1\r\nHost: refused.test\r\n{auth}\r\n")).await;
        assert!(r.starts_with("403") && !r.contains("secret-path"), "{r}");

        // CONNECT: a tunnel through one stream.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{auth}\r\n").as_bytes()).await.unwrap();
        let mut b = Buffered::new(&mut s);
        let raw = b.head().await.unwrap().unwrap();
        assert!(raw.starts_with(b"HTTP/1.1 200"));
        drop(b);
        assert_eq!(exchange(&mut s, "GET /in-tunnel HTTP/1.1\r\nHost: a.test\r\n\r\n").await, "200 /in-tunnel");
        assert_eq!(opened.lock().unwrap().last().map(String::as_str), Some("a.test:443"));
    }
}
