//! Opening links for the tests: every link goes through the real handshake, with a window key the core accepts.

#![allow(dead_code)]

use partnerit_link::*;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadHalf, WriteHalf};

pub const INSTANCE: &str = "core-test-instance";
pub const TOKEN: &str = "visibly-fake-resume-token";

pub fn config() -> CoreConfig {
    let mut c = CoreConfig::new(INSTANCE, "jumphost.test", "operator");
    c.transports = vec![Transport::Local, Transport::Ssh];
    c
}

/// A core that accepts exactly `key`.
pub fn acceptor_for(key: &WindowKey, config: CoreConfig, attempts: Attempts) -> Acceptor {
    let accepted = key.clone();
    Acceptor::new(config, Arc::new(move |k: &WindowKey| *k == accepted), attempts)
}

pub fn incoming(source: &str) -> Incoming {
    Incoming { stated: Stated::OnStream, binding: Vec::new(), source: source.into(), authority: None }
}

pub fn welcome() -> Welcome {
    Welcome { window_session: "ws-1".into(), resume_token: Secret::new(TOKEN), generation: 1, key_changes: Vec::new(), events: Default::default() }
}

pub fn hello<'a>(key: &'a WindowKeyPair) -> WindowHello<'a> {
    WindowHello { id: "window-test", key, resume: None, desktop: None }
}

/// Both ends of one link over the given halves, opened by a local window.
pub async fn open<CR, CW, WR, WW>(core_r: CR, core_w: CW, window_r: WR, mut window_w: WW, core: Options, window: Options) -> (CoreEnd, Requests, WindowEnd, Questions)
where
    CR: AsyncRead + Unpin + Send + 'static,
    CW: AsyncWrite + Unpin + Send + 'static,
    WR: AsyncRead + Unpin + Send + 'static,
    WW: AsyncWrite + Unpin + Send + 'static,
{
    let key = WindowKeyPair::generate().unwrap();
    let acceptor = acceptor_for(&key.public(), config(), Attempts::default());
    let core_side = tokio::spawn(async move {
        let v = acceptor.accept(core_r, core_w, incoming("local")).await.unwrap();
        v.welcome(welcome(), core).await.unwrap()
    });
    state_transport(&mut window_w, Transport::Local).await.unwrap();
    let (_, w, q) = connect(window_r, window_w, &hello(&key), &[], WINDOW_TIME_LIMIT, window).await.unwrap();
    let (_, c, r) = core_side.await.unwrap();
    (c, r, w, q)
}

/// A core's end and the raw halves of a window whose handshake is done: for tests that write frames by hand.
pub async fn raw_window(core: Options) -> (CoreEnd, Requests, ReadHalf<DuplexStream>, WriteHalf<DuplexStream>) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let key = WindowKeyPair::generate().unwrap();
    let acceptor = acceptor_for(&key.public(), config(), Attempts::default());
    let core_side = tokio::spawn(async move {
        let v = acceptor.accept_stream(a, incoming("local")).await.unwrap();
        v.welcome(welcome(), core).await.unwrap()
    });
    let (mut r, mut w) = tokio::io::split(b);
    state_transport(&mut w, Transport::Local).await.unwrap();
    window_handshake(&mut r, &mut w, &hello(&key), Meant::Over(Transport::Local), &[], WINDOW_TIME_LIMIT).await.unwrap();
    let (_, c, requests) = core_side.await.unwrap();
    (c, requests, r, w)
}
