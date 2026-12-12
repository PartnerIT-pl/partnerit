//! The login view's proxy over a real link: the core's side serves `relay.open {"target":"server"}` by connecting to a
//! local TCP server, as partnerit-core does; the "engine" is a plain TCP client speaking to the proxy.

mod common;

use partnerit_link::*;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn pair() -> (CoreEnd, Requests, WindowEnd, Questions) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let (core_r, core_w) = tokio::io::split(a);
    let (window_r, window_w) = tokio::io::split(b);
    common::open(core_r, core_w, window_r, window_w, Options::default(), Options::default()).await
}

/// The core's side: every `relay.open {"target":"server"}` becomes a TCP connection to `server`; any other target is
/// refused with `relay_refused`. Counts the relays it opened.
fn serve_relays(mut requests: Requests, server: std::net::SocketAddr, opened: Arc<Mutex<usize>>) {
    tokio::spawn(async move {
        while let Some(request) = requests.recv().await {
            let Request::Relay(open) = request else { continue };
            if open.params.get() != r#"{"target":"server"}"# {
                open.refuse("relay_refused", json!({}));
                continue;
            }
            let Ok(tcp) = TcpStream::connect(server).await else {
                open.refuse("relay_failed", json!({}));
                continue;
            };
            *opened.lock().unwrap() += 1;
            let stream = open.accept(&serde_json::value::to_raw_value(&json!({"target": "server"})).unwrap());
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.into_split();
                let ByteStream { sender, mut receiver } = stream;
                let up = async move {
                    while let Some(StreamItem::Data(b)) = receiver.recv().await {
                        if w.write_all(&b).await.is_err() {
                            break;
                        }
                    }
                };
                let s2 = sender.clone();
                let down = async move {
                    let mut buf = vec![0u8; 8192];
                    loop {
                        match r.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s2.write(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    s2.close(None);
                };
                tokio::join!(up, down);
                sender.close(None);
            });
        }
    });
}

/// A server that records the first request head it reads on each connection and answers with `answer`, then closes.
async fn server(answer: &'static [u8]) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = listener.accept().await else { return };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                seen.lock().unwrap().push(String::from_utf8_lossy(&buf).into_owned());
                let _ = c.write_all(answer).await;
                let _ = c.shutdown().await;
            });
        }
    });
    (addr, heads)
}

fn recording() -> (ProxyLog, Arc<Mutex<Vec<ProxyDecision>>>) {
    let decisions = Arc::new(Mutex::new(Vec::new()));
    let d = decisions.clone();
    (Arc::new(move |x: &ProxyDecision| d.lock().unwrap().push(x.clone())), decisions)
}

async fn exchange(port: u16, request: &[u8]) -> String {
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(request).await.unwrap();
    let mut out = Vec::new();
    timeout(Duration::from_secs(10), c.read_to_end(&mut out)).await.expect("the proxy answers in time").unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn connect_to_the_server_authority_is_relayed_through_the_core() {
    let (_core, requests, window, _q) = pair().await;
    let (addr, heads) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let opened = Arc::new(Mutex::new(0));
    serve_relays(requests, addr, opened.clone());
    let authority = format!("Server.TEST:{}", addr.port());
    let (log, decisions) = recording();
    let proxy = RelayProxy::start(window, &authority, log, ProxyTexts::default()).await.unwrap();
    assert_eq!(proxy.url(), format!("http://127.0.0.1:{}", proxy.port()));

    // The tunnel: after 200 the bytes are the server's (here plain HTTP inside the tunnel stands for TLS).
    let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).await.unwrap();
    c.write_all(format!("CONNECT server.test:{} HTTP/1.1\r\nHost: server.test\r\n\r\nGET /inside HTTP/1.1\r\n\r\n", addr.port()).as_bytes()).await.unwrap();
    let mut out = Vec::new();
    timeout(Duration::from_secs(10), c.read_to_end(&mut out)).await.unwrap().unwrap();
    let out = String::from_utf8_lossy(&out);
    assert!(out.starts_with("HTTP/1.1 200 Connection Established\r\n\r\nHTTP/1.1 200 OK"), "{out}");
    assert!(out.ends_with("ok"), "{out}");
    assert_eq!(heads.lock().unwrap().as_slice(), ["GET /inside HTTP/1.1\r\n\r\n"], "the bytes after the CONNECT head reached the server untouched");
    assert_eq!(*opened.lock().unwrap(), 1);
    assert_eq!(decisions.lock().unwrap().as_slice(), [ProxyDecision::Allowed { method: "CONNECT".into(), authority: format!("server.test:{}", addr.port()) }]);
}

#[tokio::test]
async fn a_plain_http_request_goes_on_in_origin_form_with_connection_close() {
    let (_core, requests, window, _q) = pair().await;
    let (addr, heads) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    serve_relays(requests, addr, Arc::new(Mutex::new(0)));
    let authority = format!("127.0.0.1:{}", addr.port());
    let (log, _) = recording();
    let proxy = RelayProxy::start(window, &authority, log, ProxyTexts::default()).await.unwrap();
    let request = format!("POST http://127.0.0.1:{}/api/x?y=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n", addr.port());
    let out = exchange(proxy.port(), request.as_bytes()).await;
    assert!(out.ends_with("hello"), "{out}");
    let head = heads.lock().unwrap()[0].clone();
    assert!(head.starts_with("POST /api/x?y=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("keep-alive"), "{head}");
}

/// The answer is a complete small HTML page with the given title and nothing of the request in it: no authority, path
/// or header.
fn assert_readable_page(out: &str, title: &str, request: &str) {
    let (head, page) = out.split_once("\r\n\r\n").expect("a head and a page");
    assert!(head.contains("Content-Type: text/html; charset=utf-8"), "{head}");
    assert!(head.contains(&format!("Content-Length: {}", page.len())), "{head}");
    assert!(page.starts_with("<!doctype html>") && page.contains(&format!("<h1>{title}</h1>")), "{page}");
    for word in ["server.test", "other.test", "skype", "CONNECT", "GET", "Host", "/login", "xxxx"] {
        assert!(!page.contains(word), "the page repeats {word:?} of {request:.40}: {page}");
    }
}

#[tokio::test]
async fn every_other_authority_and_form_is_refused_without_a_relay() {
    let (_core, requests, window, _q) = pair().await;
    let (addr, heads) = server(b"HTTP/1.1 200 OK\r\n\r\n").await;
    let opened = Arc::new(Mutex::new(0));
    serve_relays(requests, addr, opened.clone());
    let (log, decisions) = recording();
    let proxy = RelayProxy::start(window, &format!("server.test:{}", addr.port()), log, ProxyTexts::default()).await.unwrap();
    for request in [
        "CONNECT config.edge.skype.com:443 HTTP/1.1\r\n\r\n".to_string(),
        format!("CONNECT server.test:{} HTTP/1.1\r\n\r\n", addr.port() + 1),
        format!("GET http://other.test:{}/ HTTP/1.1\r\n\r\n", addr.port()),
        format!("GET https://server.test:{}/ HTTP/1.1\r\n\r\n", addr.port()),
        "GET /login HTTP/1.1\r\nHost: server.test\r\n\r\n".to_string(),
        "garbage".to_string() + &"x".repeat(PROXY_MAX_HEAD + 10),
    ] {
        let out = exchange(proxy.port(), request.as_bytes()).await;
        assert!(out.starts_with("HTTP/1.1 403 Forbidden"), "{request:.60}: {out}");
        assert_readable_page(&out, &ProxyTexts::default().forbidden_title, &request);
    }
    assert_eq!(*opened.lock().unwrap(), 0, "no relay was opened");
    assert!(heads.lock().unwrap().is_empty());
    let d = decisions.lock().unwrap();
    assert_eq!(d.len(), 6);
    assert!(d.iter().all(|x| matches!(x, ProxyDecision::Refused { .. })), "{d:?}");
    assert_eq!(d[0], ProxyDecision::Refused { method: "CONNECT".into(), authority: "config.edge.skype.com:443".into() });
}

#[tokio::test]
async fn a_relay_the_core_cannot_open_is_a_bad_gateway() {
    let (_core, requests, window, _q) = pair().await;
    // Nothing listens there: the core answers relay_failed.
    let closed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap().local_addr().unwrap();
    serve_relays(requests, closed, Arc::new(Mutex::new(0)));
    let (log, decisions) = recording();
    let proxy = RelayProxy::start(window, &format!("server.test:{}", closed.port()), log, ProxyTexts::default()).await.unwrap();
    let out = exchange(proxy.port(), format!("CONNECT server.test:{} HTTP/1.1\r\n\r\n", closed.port()).as_bytes()).await;
    assert!(out.starts_with("HTTP/1.1 502 Bad Gateway"), "{out}");
    assert_readable_page(&out, &ProxyTexts::default().bad_gateway_title, "CONNECT server.test");
    assert_eq!(decisions.lock().unwrap().as_slice(), [ProxyDecision::RelayFailed { authority: format!("server.test:{}", closed.port()), code: "relay_failed".into() }]);
}

#[tokio::test]
async fn a_stopped_proxy_accepts_nothing() {
    let (_core, requests, window, _q) = pair().await;
    let (addr, _) = server(b"HTTP/1.1 200 OK\r\n\r\n").await;
    serve_relays(requests, addr, Arc::new(Mutex::new(0)));
    let (log, _) = recording();
    let proxy = RelayProxy::start(window, &format!("server.test:{}", addr.port()), log, ProxyTexts::default()).await.unwrap();
    let port = proxy.port();
    proxy.stop();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err(), "the port is closed");
}
