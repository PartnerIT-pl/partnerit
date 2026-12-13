//! The handshake: nothing of a window is acted on before its key is proved; wrong keys, replayed signatures, other
//! versions, slow handshakes and too many attempts are refused; secrets stay out of Debug output and logs.

mod common;

use common::*;
use partnerit_link::*;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::task::JoinHandle;
use tokio::time::timeout;

type Accepting = JoinHandle<Result<Verified<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>, HandshakeError>>;

/// A core accepting one connection; returns the window's stream.
fn accepting(acceptor: &Acceptor, incoming: Incoming) -> (Accepting, DuplexStream) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let acceptor = acceptor.clone();
    (tokio::spawn(async move { acceptor.accept_stream(a, incoming).await }), b)
}

async fn send(w: &mut (impl AsyncWriteExt + Unpin), v: Value) {
    w.write_all(&frame::encode(0, frame::DATA, v.to_string().as_bytes())).await.unwrap();
}

/// The next handshake message, or `None` when the stream has ended.
async fn recv(r: &mut (impl AsyncReadExt + Unpin)) -> Option<Value> {
    let f = timeout(Duration::from_secs(5), frame::read_frame(r)).await.expect("a message in time").ok()??;
    assert_eq!((f.channel, f.kind), (0, frame::DATA));
    Some(serde_json::from_slice(&f.payload).unwrap())
}

fn raw_hello(key: &WindowKeyPair) -> Value {
    json!({"type": "hello", "version": VERSION, "window": {"id": "window-raw", "key": key.public().to_text()}})
}

fn counting_acceptor(accepted: &WindowKey, config: CoreConfig, attempts: Attempts) -> (Acceptor, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let (a, k) = (asked.clone(), accepted.clone());
    (Acceptor::new(config, Arc::new(move |key: &WindowKey| {
        a.fetch_add(1, Ordering::SeqCst);
        *key == k
    }), attempts), asked)
}

#[tokio::test]
async fn a_window_with_an_accepted_key_is_welcomed_and_its_link_works() {
    let key = WindowKeyPair::generate().unwrap();
    let mut config = config();
    config.outlives_logout = false;
    config.interactive_session = false;
    let acceptor = acceptor_for(&key.public(), config, Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("ssh"));
    let (r, mut w) = tokio::io::split(b);

    // `partnerit-core stdio` states the transport, then passes the window's bytes.
    state_transport(&mut w, Transport::Ssh).await.unwrap();
    let resume = Resume { session: "ws-0".into(), token: Secret::new("visibly-fake-old-token") };
    let desktop = serde_json::value::to_raw_value(&json!({"DISPLAY": ":0"})).unwrap();
    let hello = WindowHello { id: "window-1", key: &key, resume: Some(&resume), desktop: Some(&desktop) };
    let window_side = connect(r, w, &hello, &[], WINDOW_TIME_LIMIT, Options::default());
    let core_side = async {
        let verified = core_side.await.unwrap().unwrap();
        assert_eq!(verified.transport(), Transport::Ssh);
        let h = verified.hello();
        assert_eq!((h.window_id.as_str(), &h.key), ("window-1", &key.public()));
        let r = h.resume.as_ref().unwrap();
        assert_eq!((r.session.as_str(), r.token.expose()), ("ws-0", "visibly-fake-old-token"));
        assert_eq!(h.desktop.as_ref().unwrap().get(), r#"{"DISPLAY":":0"}"#);
        let welcome = Welcome { window_session: "ws-0".into(), resume_token: Secret::new(TOKEN), generation: 7, key_changes: Vec::new(), events: Default::default() };
        verified.welcome(welcome, Options::default()).await.unwrap()
    };
    let (window_side, (_, core, mut requests)) = tokio::join!(window_side, core_side);
    let (welcomed, window, _questions) = window_side.unwrap();
    assert_eq!(welcomed.core, CoreInfo { instance: INSTANCE.into(), host: "jumphost.test".into(), account: "operator".into(), version: VERSION.into() });
    assert_eq!(welcomed.transport, Transport::Ssh);
    assert_eq!((welcomed.window_session.as_str(), welcomed.resume_token.expose(), welcomed.generation), ("ws-0", TOKEN, 7));
    assert!(!welcomed.outlives_logout);
    assert!(!welcomed.interactive_session, "the welcome carries whether the core runs in an interactive session");
    assert_eq!(welcomed.transports, vec![Transport::Local, Transport::Ssh]);

    let call = tokio::spawn(async move { window.call("version", &serde_json::value::to_raw_value(&json!({})).unwrap()).await });
    let Some(Request::Call(c)) = timeout(Duration::from_secs(5), requests.recv()).await.unwrap() else { panic!() };
    assert_eq!(c.command, "version");
    c.reply.ok_json(&json!("ok"));
    assert_eq!(call.await.unwrap().unwrap().get(), r#""ok""#);
    drop(core);
}

#[tokio::test]
async fn no_call_or_stream_is_answered_before_the_signature_checks() {
    let key = WindowKeyPair::generate().unwrap();
    let (acceptor, asked) = counting_acceptor(&key.public(), config(), Attempts::default());
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "ui.call", "params": {"command": "version", "args": {}}});
    let attach = json!({"jsonrpc": "2.0", "id": 2, "method": "terminal.attach", "params": {"id": "t1"}});

    // A call in place of the statement, of the hello and of the proof: each ends the handshake with a refusal, and the
    // core never answers the call, never opens the terminal and never asks whether it accepts the key.
    for at in 0..3 {
        let (core_side, b) = accepting(&acceptor, incoming(&format!("local-{at}")));
        let (mut r, mut w) = tokio::io::split(b);
        if at >= 1 {
            state_transport(&mut w, Transport::Local).await.unwrap();
        }
        if at >= 2 {
            send(&mut w, raw_hello(&key)).await;
            assert_eq!(recv(&mut r).await.unwrap()["type"], "challenge");
        }
        send(&mut w, call.clone()).await;
        send(&mut w, attach.clone()).await;
        let refused = recv(&mut r).await.unwrap();
        assert_eq!((refused["type"].as_str(), refused["code"].as_str()), (Some("refused"), Some("malformed_handshake")), "{refused}");
        assert!(refused.get("id").is_none() && refused.get("result").is_none());
        assert!(recv(&mut r).await.is_none(), "the core closes the stream after the refusal");
        assert_eq!(core_side.await.unwrap().unwrap_err().code(), "malformed_handshake");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "the key store is asked only about a proved key");

    // A window that pipelines a call right behind a good proof is answered only after the welcome opened the link.
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (mut r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    send(&mut w, raw_hello(&key)).await;
    let challenge = recv(&mut r).await.unwrap();
    let signature = signature_from_window(&key, &challenge, &[]).await;
    send(&mut w, json!({"type": "proof", "signature": signature})).await;
    send(&mut w, call.clone()).await;
    let verified = core_side.await.unwrap().unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(timeout(Duration::from_millis(200), frame::read_frame(&mut r)).await.is_err(), "nothing is answered before the welcome");
    let (_, _core, mut requests) = verified.welcome(welcome(), Options::default()).await.unwrap();
    assert_eq!(recv(&mut r).await.unwrap()["type"], "welcome");
    let Some(Request::Call(c)) = timeout(Duration::from_secs(5), requests.recv()).await.unwrap() else { panic!() };
    c.reply.ok_json(&json!(1));
    let reply = recv(&mut r).await.unwrap();
    assert_eq!((reply["id"].as_u64(), reply["result"].as_u64()), (Some(1), Some(1)));
}

#[tokio::test]
async fn a_key_the_core_does_not_accept_is_refused() {
    let paired = WindowKeyPair::generate().unwrap();
    let other = WindowKeyPair::generate().unwrap();
    let (acceptor, asked) = counting_acceptor(&paired.public(), config(), Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    let e = connect(r, w, &hello(&other), &[], WINDOW_TIME_LIMIT, Options::default()).await.unwrap_err();
    assert_eq!(e.code(), "window_key_not_accepted", "{e}");
    assert!(matches!(core_side.await.unwrap().unwrap_err(), HandshakeError::KeyNotAccepted));
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // A hello that names the paired key but is signed by another key fails the signature itself.
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (mut r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    send(&mut w, raw_hello(&paired)).await;
    let challenge = recv(&mut r).await.unwrap();
    assert_eq!(challenge["type"], "challenge");
    // The other key's real signature over this very challenge, obtained from a window that holds it.
    let signature = signature_from_window(&other, &challenge, &[]).await;
    send(&mut w, json!({"type": "proof", "signature": signature})).await;
    assert_eq!(recv(&mut r).await.unwrap()["code"], "bad_signature");
    assert!(matches!(core_side.await.unwrap().unwrap_err(), HandshakeError::BadSignature));
    assert_eq!(asked.load(Ordering::SeqCst), 1, "a failed signature is not followed by a key lookup");
}

/// Plays a core towards a real window: sends `challenge` and returns the window's signature from its proof.
async fn signature_from_window(key: &WindowKeyPair, challenge: &Value, binding: &[u8]) -> String {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (mut cr, mut cw) = tokio::io::split(a);
    let (mut wr, mut ww) = tokio::io::split(b);
    let h = hello(key);
    let window = window_handshake(&mut wr, &mut ww, &h, binding, Duration::from_secs(5));
    let impostor = async move {
        assert_eq!(recv(&mut cr).await.unwrap()["type"], "hello");
        send(&mut cw, challenge.clone()).await;
        let proof = recv(&mut cr).await.unwrap();
        // Both halves, so the window sees the stream end instead of waiting for a welcome.
        drop((cr, cw));
        proof["signature"].as_str().unwrap().to_string()
    };
    let (_, signature) = tokio::join!(window, impostor);
    signature
}

#[tokio::test]
async fn a_signature_of_another_nonce_instance_or_binding_is_refused() {
    let key = WindowKeyPair::generate().unwrap();
    let mut config = config();
    config.transports = vec![Transport::Wss];
    let acceptor = acceptor_for(&key.public(), config, Attempts::default());
    let wss = |binding: &[u8]| Incoming { stated: Stated::ByCore(Transport::Wss), binding: binding.to_vec(), source: "203.0.113.9".into(), authority: None };

    // Replays: a proof the window made for another challenge (an earlier nonce, another core's instance) or for another
    // TLS connection's exporter value.
    for case in ["nonce", "instance", "binding"] {
        let (core_side, b) = accepting(&acceptor, wss(b"exporter-of-this-connection"));
        let (mut r, mut w) = tokio::io::split(b);
        send(&mut w, raw_hello(&key)).await;
        let challenge = recv(&mut r).await.unwrap();
        let mut seen = challenge.clone();
        let mut binding: &[u8] = b"exporter-of-this-connection";
        match case {
            "nonce" => seen["nonce"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "instance" => seen["instance"] = json!("another-core"),
            _ => binding = b"exporter-of-another-connection",
        }
        let signature = signature_from_window(&key, &seen, binding).await;
        send(&mut w, json!({"type": "proof", "signature": signature})).await;
        assert_eq!(recv(&mut r).await.unwrap()["code"], "bad_signature", "{case}");
        assert!(matches!(core_side.await.unwrap().unwrap_err(), HandshakeError::BadSignature), "{case}");
    }

    // The same window over the right exporter value gets in, and the transport is the one the core knew.
    let (core_side, b) = accepting(&acceptor, wss(b"exporter-of-this-connection"));
    let (r, w) = tokio::io::split(b);
    let h = hello(&key);
    let window = connect(r, w, &h, b"exporter-of-this-connection", WINDOW_TIME_LIMIT, Options::default());
    let core = async { core_side.await.unwrap().unwrap().welcome(welcome(), Options::default()).await.unwrap() };
    let (window, _core) = tokio::join!(window, core);
    assert_eq!(window.unwrap().0.transport, Transport::Wss);
}

#[tokio::test]
async fn wss_and_rdp_cannot_be_stated_on_the_stream() {
    for transport in [Transport::Wss, Transport::Rdp] {
        let key = WindowKeyPair::generate().unwrap();
        let acceptor = acceptor_for(&key.public(), config(), Attempts::default());
        let (core_side, b) = accepting(&acceptor, incoming("local"));
        let (r, mut w) = tokio::io::split(b);
        state_transport(&mut w, transport).await.unwrap();
        let e = connect(r, w, &hello(&key), &[], WINDOW_TIME_LIMIT, Options::default()).await.unwrap_err();
        assert_eq!(e.code(), "transport_refused", "{transport}");
        assert!(matches!(core_side.await.unwrap().unwrap_err(), HandshakeError::TransportRefused), "{transport}");
    }
}

#[tokio::test]
async fn another_version_is_refused_with_both_versions() {
    let key = WindowKeyPair::generate().unwrap();
    let acceptor = acceptor_for(&key.public(), config(), Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (mut r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    // A hello of another version, in a shape this version does not know.
    send(&mut w, json!({"type": "hello", "version": "0.0.1-other", "id": "w", "keys": []})).await;
    let refused = recv(&mut r).await.unwrap();
    assert_eq!(refused["code"], "version_mismatch");
    assert_eq!(refused["versions"], json!({"core": VERSION, "window": "0.0.1-other"}));
    assert!(recv(&mut r).await.is_none());
    match core_side.await.unwrap().unwrap_err() {
        HandshakeError::VersionMismatch { core, window } => assert_eq!((core.as_str(), window.as_str()), (VERSION, "0.0.1-other")),
        e => panic!("{e}"),
    }

    // The window learns both versions from the refusal of a core of another version.
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (mut cr, mut cw) = tokio::io::split(a);
    let other_core = tokio::spawn(async move {
        recv(&mut cr).await.unwrap();
        let msg = json!({"type": "refused", "code": "version_mismatch", "message": "", "versions": {"core": "9.9.9", "window": VERSION}});
        send(&mut cw, msg).await;
    });
    let e = connect_stream(b, &hello(&key), &[], WINDOW_TIME_LIMIT, Options::default()).await.unwrap_err();
    other_core.await.unwrap();
    match e {
        HandshakeError::VersionMismatch { core, window } => assert_eq!((core.as_str(), window.as_str()), ("9.9.9", VERSION)),
        e => panic!("{e}"),
    }
}

#[tokio::test]
async fn too_many_failed_attempts_are_refused_until_the_period_passes() {
    let key = WindowKeyPair::generate().unwrap();
    let stranger = WindowKeyPair::generate().unwrap();
    let attempts = Attempts::new(AttemptLimits { max_failures: 3, period: Duration::from_millis(600), max_open: 2 });
    let acceptor = acceptor_for(&key.public(), config(), attempts);
    let try_key = |k: &WindowKeyPair, source: &str| {
        let (core_side, b) = accepting(&acceptor, incoming(source));
        let k = WindowKeyPair::from_secret_bytes(&k.secret_bytes());
        async move {
            let (r, mut w) = tokio::io::split(b);
            let _ = state_transport(&mut w, Transport::Local).await;
            let h = hello(&k);
            let window = connect(r, w, &h, &[], WINDOW_TIME_LIMIT, Options::default());
            let core = async {
                match core_side.await.unwrap() {
                    Ok(v) => Ok(v.welcome(welcome(), Options::default()).await.unwrap()),
                    Err(e) => Err(e),
                }
            };
            match tokio::join!(window, core) {
                (Ok(_), Ok(_)) => Ok(()),
                (window, Err(e)) => {
                    assert_eq!(window.unwrap_err().code(), e.code());
                    Err(e)
                }
                (Err(e), Ok(_)) => panic!("the core welcomed a window that failed: {e}"),
            }
        }
    };
    for _ in 0..3 {
        assert_eq!(try_key(&stranger, "source-a").await.unwrap_err().code(), "window_key_not_accepted");
    }
    // Past the limit even the paired key is refused from that source, at once; another source is not affected.
    assert_eq!(try_key(&key, "source-a").await.unwrap_err().code(), "too_many_attempts");
    try_key(&key, "source-b").await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    try_key(&key, "source-a").await.unwrap();

    // Handshakes open at the same time from one source are limited too.
    let (_stalled1, _b1) = accepting(&acceptor, incoming("source-c"));
    let (_stalled2, _b2) = accepting(&acceptor, incoming("source-c"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(try_key(&key, "source-c").await.unwrap_err().code(), "too_many_attempts");
}

#[tokio::test]
async fn a_slow_handshake_is_closed() {
    let key = WindowKeyPair::generate().unwrap();
    let mut config = config();
    config.time_limit = Duration::from_millis(300);
    let acceptor = acceptor_for(&key.public(), config, Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (mut r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    // The hello never comes.
    let refused = recv(&mut r).await.unwrap();
    assert_eq!(refused["code"], "handshake_timeout");
    assert!(recv(&mut r).await.is_none());
    assert!(matches!(core_side.await.unwrap().unwrap_err(), HandshakeError::Timeout));

    // A window gives up on a core that does not answer.
    let (_silent, b) = tokio::io::duplex(64 * 1024);
    let e = connect_stream(b, &hello(&key), &[], Duration::from_millis(200), Options::default()).await.unwrap_err();
    assert!(matches!(e, HandshakeError::Timeout), "{e}");
}

#[tokio::test]
async fn an_oversized_handshake_message_is_refused_before_it_is_read() {
    let key = WindowKeyPair::generate().unwrap();
    let acceptor = acceptor_for(&key.public(), config(), Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (mut r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    // Only the header of a 16 MiB message: the core refuses without waiting for the payload.
    let mut header = vec![0u8, 0, 0, 0, frame::DATA];
    header.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    w.write_all(&header).await.unwrap();
    assert_eq!(recv(&mut r).await.unwrap()["code"], "malformed_handshake");
    assert_eq!(core_side.await.unwrap().unwrap_err().code(), "malformed_handshake");
}

#[tokio::test]
async fn the_program_may_refuse_a_verified_window() {
    let key = WindowKeyPair::generate().unwrap();
    let acceptor = acceptor_for(&key.public(), config(), Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    let h = hello(&key);
    let window = connect(r, w, &h, &[], WINDOW_TIME_LIMIT, Options::default());
    let core = async { core_side.await.unwrap().unwrap().refuse("core_ending", "the core is ending").await };
    let (window, ()) = tokio::join!(window, core);
    match window.unwrap_err() {
        HandshakeError::Refused { code, message } => assert_eq!((code.as_str(), message.as_str()), ("core_ending", "the core is ending")),
        e => panic!("{e}"),
    }
}

#[tokio::test]
async fn the_secret_key_and_the_tokens_never_appear_in_debug_output_or_logs() {
    let key = WindowKeyPair::generate().unwrap();
    let secret = key.secret_bytes();
    let secret_forms = [
        base64_url(&secret[..]),
        secret.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        format!("{:?}", &secret[..]),
        format!("{:?}", &secret[..8]).trim_end_matches(']').to_string(),
    ];
    // The pair restored from its bytes is the same key.
    assert_eq!(WindowKeyPair::from_secret_bytes(&secret).public(), key.public());

    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = lines.clone();
    let mut config = config();
    config.log = Some(Arc::new(move |l: &str| sink.lock().unwrap().push(l.to_string())));
    let acceptor = acceptor_for(&key.public(), config, Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("local"));
    let (r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    let resume = Resume { session: "ws-0".into(), token: Secret::new("visibly-fake-old-token") };
    let desktop = serde_json::value::to_raw_value(&json!({"XAUTHORITY": "/home/operator/.Xauthority"})).unwrap();
    let hello = WindowHello { id: "window-1", key: &key, resume: Some(&resume), desktop: Some(&desktop) };
    let mut shown = vec![format!("{key:?} {key:#?}"), format!("{hello:?} {hello:#?}"), format!("{acceptor:?}")];
    let window = connect(r, w, &hello, &[], WINDOW_TIME_LIMIT, Options::default());
    let core = async {
        let v = core_side.await.unwrap().unwrap();
        let shown = format!("{v:?} {v:#?} {:?}", v.hello());
        let w = welcome();
        (shown.clone() + &format!("{w:?}"), v.welcome(w, Options::default()).await.unwrap())
    };
    let (window, (core_shown, _core)) = tokio::join!(window, core);
    let (welcomed, _end, _q) = window.unwrap();
    shown.push(core_shown);
    shown.push(format!("{welcomed:?} {welcomed:#?}"));
    shown.extend(lines.lock().unwrap().iter().cloned());
    assert!(shown.iter().any(|s| s.contains(&key.public().to_text())), "the public key is shown");
    for s in &shown {
        for f in &secret_forms {
            assert!(!s.contains(f.as_str()), "the secret key leaked into: {s}");
        }
        for t in ["visibly-fake-old-token", TOKEN, "/home/operator"] {
            assert!(!s.contains(t), "{t} leaked into: {s}");
        }
    }
}

fn base64_url(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &x)| n | (x as u32) << (16 - 8 * i));
        for i in 0..=c.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// The X11 values the core of an SSH link takes from the accepting side's statement, as a core reads them, and whether
/// the window's welcome says a display arrived.
async fn x11_of(statement: Value) -> (Vec<(String, String)>, bool) {
    let key = WindowKeyPair::generate().unwrap();
    let acceptor = acceptor_for(&key.public(), config(), Attempts::default());
    let (core_side, b) = accepting(&acceptor, incoming("ssh"));
    let (r, mut w) = tokio::io::split(b);
    send(&mut w, statement).await;
    let hello = WindowHello { id: "window-1", key: &key, resume: None, desktop: None };
    let window_side = connect(r, w, &hello, &[], WINDOW_TIME_LIMIT, Options::default());
    let core_side = async {
        let verified = core_side.await.unwrap().unwrap();
        let values = verified.hello().x11.clone();
        let _kept = verified.welcome(welcome(), Options::default()).await.unwrap();
        values
    };
    let (window_side, values) = tokio::join!(window_side, core_side);
    (values, window_side.unwrap().0.x11)
}

#[tokio::test]
async fn the_x11_display_of_an_ssh_link_comes_from_the_statement_and_the_welcome_says_it_arrived() {
    let display = || vec![("DISPLAY".to_string(), "localhost:10.0".to_string())];
    let (values, told) = x11_of(json!({"type": "transport", "transport": "ssh", "x11": {"DISPLAY": "localhost:10.0"}})).await;
    assert_eq!((values, told), (display(), true), "the display of the login, and the window is told it arrived");

    let (values, _) = x11_of(json!({"type": "transport", "transport": "ssh", "x11": {"DISPLAY": "localhost:10.0", "XAUTHORITY": "/home/op/.Xauthority", "LD_PRELOAD": "/tmp/evil.so", "PATH": "/tmp"}})).await;
    assert_eq!(values, [("DISPLAY".to_string(), "localhost:10.0".to_string()), ("XAUTHORITY".to_string(), "/home/op/.Xauthority".to_string())], "only the two names, nothing else");

    // Forwarding asked for and nothing arrived, a cookie path without a display, an unusable value, no statement of
    // values at all: no values, and the window is told that none arrived.
    for statement in [
        json!({"type": "transport", "transport": "ssh", "x11": {}}),
        json!({"type": "transport", "transport": "ssh", "x11": {"XAUTHORITY": "/home/op/.Xauthority"}}),
        json!({"type": "transport", "transport": "ssh", "x11": {"DISPLAY": ""}}),
        json!({"type": "transport", "transport": "ssh", "x11": {"DISPLAY": "localhost:10.0\n"}}),
        json!({"type": "transport", "transport": "ssh"}),
    ] {
        let (values, told) = x11_of(statement.clone()).await;
        assert_eq!((values.is_empty(), told), (true, false), "{statement}");
    }

    // Only an SSH statement carries a display: the window states `local` itself, and its values are not taken.
    let (values, told) = x11_of(json!({"type": "transport", "transport": "local", "x11": {"DISPLAY": "localhost:10.0"}})).await;
    assert_eq!((values.is_empty(), told), (true, false), "a local statement's display is ignored");
}
