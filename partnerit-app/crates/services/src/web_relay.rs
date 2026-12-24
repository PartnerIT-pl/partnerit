//! The core's ends of the opt-in local-browser mode on the link (`partnerit-link`'s `PROTOCOL.md` 5.3): the streams a
//! window opens for a web session whose browser runs on its computer (`partnerit-web-tools`' `local.rs`).
//!
//! - `relay.open {target: "cdp", session, token, browser}`: the browser's DevTools records (NUL-terminated JSON, both
//!   ways). The core is the DevTools client; the window's gate passes only what it allows. The stream's end detaches
//!   the session (its calls are refused with `web_window_detached`) until the window opens it again; the session's end
//!   closes it with `{"ended": true}`, after which the window closes the browser. The window closes it with
//!   `{"browser_ended": true}` when the browser ended on its side.
//! - `relay.open {target: "web", session, token, host, port}`: one connection of the browser's proxy. The relay rule
//!   (`relay_rule.rs`) decides; the core connects only to an address the rule saw. A refusal is `relay_refused` with
//!   the rule's `reason`. The tunnelled `host:port` of a session opened with `via` (job-vygv) goes to its tunnel's
//!   local end instead (a Unix socket in the private directory, or a port on 127.0.0.1), without a lookup. The link has no
//!   half-closed streams, so the end of either side ends the connection: the core keeps no socket the window has closed. A
//!   session has at most [`MAX_CONNECTIONS`] of them.
//!
//! Every other relay target is refused by the core program as before.

use crate::services::Services;
pub use partnerit_web_tools::local::BROWSER_QUESTION;
pub use partnerit_web_tools::WindowLink;
use partnerit_link::{ByteReceiver, ByteSender, ByteStream, OpenStream, StreamItem};
use partnerit_web::framing::Framer;
use partnerit_web::route::LocalEnd;
use partnerit_web_tools::RelayTarget;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A connection the relay carries: TCP to the host, or the local end of the session's tunnel.
trait Conn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Conn for T {}

/// The longest wait for a connection of a local session to open.
const CONNECT_LIMIT: Duration = Duration::from_secs(15);
/// The connections of one session at once. A browser opens 32 through one proxy.
const MAX_CONNECTIONS: usize = 256;
/// How long the target may take nothing of what the window sends before the connection ends.
const STALLED: Duration = Duration::from_secs(60);
/// The size of one read from the target.
const CHUNK: usize = 16 * 1024;

/// The open connections by session.
static CONNECTIONS: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

/// One of the [`MAX_CONNECTIONS`] of a session, given back when it is dropped.
struct Slot(String);

impl Slot {
    fn take(session: &str) -> Option<Slot> {
        let mut all = CONNECTIONS.lock().unwrap_or_else(|p| p.into_inner());
        let n = all.entry(session.to_string()).or_default();
        if *n >= MAX_CONNECTIONS {
            return None;
        }
        *n += 1;
        Some(Slot(session.to_string()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut all = CONNECTIONS.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = all.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                all.remove(&self.0);
            }
        }
    }
}

/// What the window sends on a connection.
trait FromWindow {
    /// The next bytes; `None` at the end.
    async fn next(&mut self) -> Option<Vec<u8>>;
}

/// Where the target's bytes go.
trait ToWindow {
    /// False when the window takes no more.
    async fn give(&self, bytes: &[u8]) -> bool;
}

impl FromWindow for ByteReceiver {
    async fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.recv().await? {
                StreamItem::Data(b) => return Some(b),
                StreamItem::Closed(_) => return None,
                _ => {}
            }
        }
    }
}

impl ToWindow for ByteSender {
    async fn give(&self, bytes: &[u8]) -> bool {
        self.write(bytes).await.is_ok()
    }
}

/// Carries both directions until one side ends, or the target takes nothing for `stalled`; then the socket is closed, whatever
/// the target does with it.
async fn carry(conn: Box<dyn Conn>, mut window: impl FromWindow, out: &impl ToWindow, stalled: Duration) {
    let (mut from, mut to) = tokio::io::split(conn);
    let inward = async {
        while let Some(b) = window.next().await {
            if !matches!(tokio::time::timeout(stalled, to.write_all(&b)).await, Ok(Ok(()))) {
                break;
            }
        }
        // Before the socket goes: what a TLS connection still has to send.
        let _ = tokio::time::timeout(Duration::from_secs(1), to.shutdown()).await;
    };
    let outward = async {
        let mut buf = vec![0u8; CHUNK];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            if !out.give(&buf[..n]).await {
                break;
            }
        }
    };
    tokio::select! {
        _ = inward => {}
        _ = outward => {}
    }
}

fn refuse(open: OpenStream, reason: &str) {
    open.refuse("relay_refused", json!({ "reason": reason }));
}

/// Refuses the stream and, while no window is attached, records the refused step `relay_refused` with the relay's
/// `reason`. The summary names the session's purpose only: no host, no port, no URL.
fn refuse_recorded(services: &Arc<Services>, open: OpenStream, session: &str, reason: &str) {
    if let Some(r) = services.running() {
        let purpose = r.web.mgr.session(session).map(|s| s.purpose().to_string());
        let known = purpose.is_some().then_some(session);
        let summary = match purpose {
            Some(p) => format!("{p}: a connection of a local session's browser was refused"),
            None => "a connection of a local session's browser was refused".to_string(),
        };
        r.web.prompts.record_step("relay_refused", known, None, Some(reason), &summary);
    }
    refuse(open, reason);
}

fn raw(v: serde_json::Value) -> Box<serde_json::value::RawValue> {
    serde_json::value::to_raw_value(&v).expect("serialises")
}

/// Whether a relay's target is one of the local-browser mode's (`cdp`, `web`).
pub fn is_local_target(params: &serde_json::value::RawValue) -> Option<String> {
    #[derive(Deserialize)]
    struct Target {
        target: Option<String>,
    }
    let t: Target = serde_json::from_str(params.get()).ok()?;
    t.target.filter(|t| t == "cdp" || t == "web")
}

/// `relay.open {target: "cdp", ...}`.
pub async fn cdp(services: &Arc<Services>, open: OpenStream) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Params {
        target: String,
        session: String,
        token: String,
        browser: String,
    }
    let Ok(p) = serde_json::from_str::<Params>(open.params.get()) else { return refuse_recorded(services, open, "", "invalid_target") };
    let Some(r) = services.running() else { return refuse(open, "no_session") };
    let plugged = match r.web.mgr.local_browsers().plug(&p.session, &p.token, &p.browser) {
        Ok(x) => x,
        Err(detail) => {
            eprintln!("[PartnerIT] a DevTools stream was refused: {detail}");
            return refuse_recorded(services, open, &p.session, "no_session");
        }
    };
    let (channel, generation, mut out) = (plugged.channel, plugged.generation, plugged.out);
    let stream = open.accept(&raw(json!({ "target": "cdp" })));
    let (sender, mut receiver) = (stream.sender, stream.receiver);
    // The window's records to the connection; the stream's end detaches the session.
    let ch = channel.clone();
    let reading = crate::rt::spawn(async move {
        let mut framer = Framer::default();
        let mut browser_ended = false;
        'read: while let Some(item) = receiver.recv().await {
            match item {
                StreamItem::Data(b) => {
                    for rec in framer.push(&b) {
                        if !ch.deliver(generation, rec).await {
                            break 'read;
                        }
                    }
                }
                StreamItem::Closed(partnerit_link::CloseReason::Closed(Some(v))) if v.get("browser_ended").and_then(|b| b.as_bool()) == Some(true) => {
                    browser_ended = true;
                    break;
                }
                StreamItem::Closed(_) => break,
                _ => {}
            }
        }
        if browser_ended {
            ch.end();
        } else {
            ch.detach(generation);
        }
    });
    // The connection's records to the window, in order, nothing dropped.
    while let Some(rec) = out.recv().await {
        if sender.write(&rec).await.is_err() {
            break;
        }
    }
    if channel.is_ended() {
        sender.close(Some(&json!({ "ended": true })));
    } else {
        sender.close(None);
    }
    channel.detach(generation);
    let _ = reading.await;
}

/// `relay.open {target: "web", ...}`.
pub async fn web(services: &Arc<Services>, open: OpenStream) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Params {
        target: String,
        session: String,
        token: String,
        host: String,
        port: u16,
    }
    let Ok(p) = serde_json::from_str::<Params>(open.params.get()) else { return refuse_recorded(services, open, "", "invalid_target") };
    let Some(r) = services.running() else { return refuse(open, "no_session") };
    let target = match r.web.mgr.relay_decide(&p.session, &p.token, &p.host, p.port).await {
        Ok(a) => a,
        Err(e) => return refuse_recorded(services, open, &p.session, e.reason),
    };
    let Some(_slot) = Slot::take(&p.session) else { return refuse(open, "too_many_connections") };
    let connected = tokio::time::timeout(CONNECT_LIMIT, async {
        match target {
            RelayTarget::Addresses(addrs) => {
                let tcp = tokio::net::TcpStream::connect(&addrs[..]).await?;
                let _ = tcp.set_nodelay(true);
                Ok::<Box<dyn Conn>, std::io::Error>(Box::new(tcp))
            }
            RelayTarget::Tunnel(LocalEnd::Tcp(port)) => {
                let tcp = partnerit_web::route::connect_tcp(port).await?;
                let _ = tcp.set_nodelay(true);
                Ok(Box::new(tcp) as Box<dyn Conn>)
            }
            #[cfg(unix)]
            RelayTarget::Tunnel(LocalEnd::Unix(path)) => Ok(Box::new(tokio::net::UnixStream::connect(path).await?) as Box<dyn Conn>),
            #[cfg(not(unix))]
            RelayTarget::Tunnel(LocalEnd::Unix(_)) => Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no Unix sockets")),
        }
    })
    .await;
    let conn: Box<dyn Conn> = match connected {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return open.refuse("relay_failed", json!({ "detail": format!("{}", e.kind()) })),
        Err(_) => return open.refuse("relay_failed", json!({ "detail": "the host did not answer in time" })),
    };
    let stream = open.accept(&raw(json!({ "target": "web" })));
    let ByteStream { sender, receiver } = stream;
    carry(conn, receiver, &sender, STALLED).await;
    sender.close(None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    impl FromWindow for mpsc::UnboundedReceiver<Vec<u8>> {
        async fn next(&mut self) -> Option<Vec<u8>> {
            self.recv().await
        }
    }

    impl ToWindow for mpsc::UnboundedSender<Vec<u8>> {
        async fn give(&self, bytes: &[u8]) -> bool {
            self.send(bytes.to_vec()).is_ok()
        }
    }

    /// The socket of a connection goes with the window's side of it, also when the server neither answers nor closes.
    #[tokio::test]
    async fn the_end_of_the_windows_side_closes_the_targets_socket() {
        let (conn, mut server) = tokio::io::duplex(1024);
        let (window, from_window) = mpsc::unbounded_channel();
        let (out, mut to_window) = mpsc::unbounded_channel();
        let carried = tokio::spawn(async move { carry(Box::new(conn), from_window, &out, STALLED).await });
        window.send(b"GET /".to_vec()).unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).await.unwrap();
        server.write_all(b"200").await.unwrap();
        assert_eq!((&got, to_window.recv().await.unwrap().as_slice()), (b"GET /", b"200".as_slice()));
        drop(window);
        tokio::time::timeout(Duration::from_secs(5), carried).await.expect("the server's silence holds the connection").unwrap();
        assert!(server.write_all(b"late").await.is_err(), "the socket is still open");
        // A server that takes nothing.
        let (conn, _server) = tokio::io::duplex(4);
        let (window, from_window) = mpsc::unbounded_channel();
        let (out, _to_window) = mpsc::unbounded_channel();
        window.send(vec![0; 64]).unwrap();
        tokio::time::timeout(Duration::from_secs(5), carry(Box::new(conn), from_window, &out, Duration::from_millis(100))).await.expect("a stalled server holds the connection");
    }

    #[test]
    fn a_session_has_a_limit_of_connections() {
        let held: Vec<Slot> = (0..MAX_CONNECTIONS).map(|_| Slot::take("ai-limit-test").unwrap()).collect();
        assert!(Slot::take("ai-limit-test").is_none() && Slot::take("ai-limit-other").is_some());
        drop(held);
        assert!(Slot::take("ai-limit-test").is_some());
    }

    #[test]
    fn only_the_local_targets_come_here() {
        let t = |s: &str| is_local_target(&serde_json::value::RawValue::from_string(s.to_string()).unwrap());
        assert_eq!(t(r#"{"target":"cdp","session":"s","token":"t","browser":"chromium"}"#).as_deref(), Some("cdp"));
        assert_eq!(t(r#"{"target":"web","session":"s","token":"t","host":"a.test","port":443}"#).as_deref(), Some("web"));
        for other in [r#"{"target":"server"}"#, r#"{"session":"s","host":"127.0.0.1","port":22}"#, r#"{}"#, r#"{"target":"127.0.0.1:22"}"#, r#"[]"#] {
            assert_eq!(t(other), None, "{other}");
        }
    }
}
