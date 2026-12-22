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
//!   local end instead (a Unix socket in the private directory, or a port on 127.0.0.1), without a lookup.
//!
//! Every other relay target is refused by the core program as before.

use crate::services::Services;
pub use partnerit_web_tools::local::BROWSER_QUESTION;
pub use partnerit_web_tools::WindowLink;
use partnerit_link::{OpenStream, StreamItem};
use partnerit_web::framing::Framer;
use partnerit_web::route::LocalEnd;
use partnerit_web_tools::RelayTarget;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A connection the relay carries: TCP to the host, or the local end of the session's tunnel.
trait Conn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Conn for T {}

/// The longest wait for a connection of a local session to open.
const CONNECT_LIMIT: Duration = Duration::from_secs(15);
/// The size of one read from the target.
const CHUNK: usize = 16 * 1024;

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
                StreamItem::Data(b) => match framer.push(&b) {
                    Ok(records) => {
                        for rec in records {
                            if !ch.deliver(generation, rec).await {
                                break 'read;
                            }
                        }
                    }
                    Err(_) => break,
                },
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
    let connected = tokio::time::timeout(CONNECT_LIMIT, async {
        match target {
            RelayTarget::Addresses(addrs) => {
                let tcp = tokio::net::TcpStream::connect(&addrs[..]).await?;
                let _ = tcp.set_nodelay(true);
                Ok::<Box<dyn Conn>, std::io::Error>(Box::new(tcp))
            }
            RelayTarget::Tunnel(LocalEnd::Tcp(port)) => {
                let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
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
    let (sender, mut receiver) = (stream.sender, stream.receiver);
    let (mut from, mut to) = tokio::io::split(conn);
    let writing = crate::rt::spawn(async move {
        while let Some(item) = receiver.recv().await {
            match item {
                StreamItem::Data(b) => {
                    if to.write_all(&b).await.is_err() {
                        break;
                    }
                }
                StreamItem::Closed(_) => break,
                _ => {}
            }
        }
        let _ = to.shutdown().await;
    });
    let mut buf = vec![0u8; CHUNK];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if sender.write(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    sender.close(None);
    let _ = writing.await;
}

#[cfg(test)]
mod tests {
    use super::*;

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
