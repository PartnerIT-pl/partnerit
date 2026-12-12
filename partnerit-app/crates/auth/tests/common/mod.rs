//! Test support: an in-process fake of the server's OAuth endpoints, a "browser" that performs the redirect to the
//! loopback listener, and a rig that wires a manager to a manual clock, a memory store and an event list.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use partnerit_auth::{code_challenge, Clock, AuthConfig, AuthEvent, AuthManager, BrowserOpener, ManualClock, MemoryTokenStore, RESOURCE};
use serde_json::{json, Value};

pub const START: i64 = 1_800_000_000;

/// Visibly fake signing keys: the seed is a repeated byte.
pub fn signing_key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub fn jwks_json(keys: &[(String, SigningKey)]) -> String {
    let list: Vec<Value> = keys
        .iter()
        .map(|(kid, key)| json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()), "kid": kid}))
        .collect();
    json!({ "keys": list }).to_string()
}

/// Everything that goes into a test token; the defaults describe a good one.
#[derive(Clone)]
pub struct Mint {
    pub alg: String,
    pub kid: String,
    pub iss: String,
    pub aud: Value,
    pub device: String,
    pub sub: String,
    /// The `name` claim; left out of the token when `None`.
    pub name: Option<String>,
    pub roles: Vec<String>,
    pub iat: i64,
    pub exp: i64,
    pub key: SigningKey,
}

impl Mint {
    pub fn good(issuer: &str, device: &str, now: i64) -> Mint {
        Mint {
            alg: "EdDSA".into(),
            kid: "k1".into(),
            iss: issuer.into(),
            aud: json!([RESOURCE, format!("{issuer}/api/auth/oauth2/userinfo")]),
            device: device.into(),
            sub: "user-1".into(),
            name: Some("Visibly Fake".into()),
            roles: vec!["manager".into(), "operator".into()],
            iat: now,
            exp: now + 3600,
            key: signing_key(1),
        }
    }

    pub fn token(&self) -> String {
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": self.alg, "typ": "at+jwt", "kid": self.kid}).to_string());
        let mut claims = json!({"iss": self.iss, "sub": self.sub, "aud": self.aud, "exp": self.exp, "iat": self.iat, "roles": self.roles, "device_id": self.device, "client_id": self.device});
        if let Some(name) = &self.name {
            claims["name"] = json!(name);
        }
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signed = format!("{header}.{payload}");
        let signature = if self.alg == "none" { String::new() } else { URL_SAFE_NO_PAD.encode(self.key.sign(signed.as_bytes()).to_bytes()) };
        format!("{signed}.{signature}")
    }
}

pub struct FakeState {
    pub requests: Vec<(String, String, String)>,
    pub online: bool,
    pub device_id: String,
    pub registrations: u32,
    pub keys: Vec<(String, SigningKey)>,
    pub sign_kid: String,
    pub ttl: i64,
    pub roles: Vec<String>,
    pub codes: HashMap<String, (String, String)>,
    pub refresh_counter: u32,
    pub current: Option<String>,
    pub previous: Option<String>,
    pub last_answer: Option<String>,
    pub reuse_window_open: bool,
    /// When set, the token endpoint answers with this status and body instead of working.
    pub token_override: Option<(u16, String)>,
    /// While set, the token endpoint holds every request (it answers when the test clears the flag): a test decides
    /// when the answer comes, so it does not depend on how fast the machine is.
    pub token_hold: bool,
    pub revocation_endpoint: bool,
    pub revoked: Vec<String>,
    /// The user the issued tokens name (`sub`).
    pub sub: String,
}

pub struct Fake {
    pub url: String,
    pub state: Arc<Mutex<FakeState>>,
    clock: Arc<ManualClock>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Fake {
    pub fn start(clock: Arc<ManualClock>) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let state = Arc::new(Mutex::new(FakeState {
            requests: vec![],
            online: true,
            device_id: "partnerit_dev_test-device".into(),
            registrations: 0,
            keys: vec![("k1".into(), signing_key(1))],
            sign_kid: "k1".into(),
            ttl: 3600,
            roles: vec!["manager".into(), "operator".into()],
            codes: HashMap::new(),
            refresh_counter: 0,
            current: None,
            previous: None,
            last_answer: None,
            reuse_window_open: true,
            token_override: None,
            token_hold: false,
            revocation_endpoint: true,
            revoked: vec![],
            sub: "user-1".into(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, c, st, u) = (state.clone(), clock.clone(), stop.clone(), url.clone());
        let handle = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (s, c, u) = (s.clone(), c.clone(), u.clone());
                        std::thread::spawn(move || serve(stream, s, c, &u));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Fake { url, state, clock, stop, handle: Some(handle) }
    }

    pub fn set_online(&self, online: bool) {
        self.state.lock().unwrap().online = online;
    }

    pub fn count(&self, method: &str, path: &str) -> usize {
        self.state.lock().unwrap().requests.iter().filter(|(m, p, _)| m == method && p == path).count()
    }

    pub fn token_requests(&self) -> usize {
        self.count("POST", "/api/auth/oauth2/token")
    }

    pub fn last_body(&self, path: &str) -> Option<String> {
        self.state.lock().unwrap().requests.iter().rev().find(|(_, p, _)| p == path).map(|(_, _, b)| b.clone())
    }

    /// What the server does when the browser's user has logged in: remembers the PKCE challenge and hands out a code.
    pub fn issue_code(&self, challenge: &str, redirect_uri: &str) -> String {
        let mut state = self.state.lock().unwrap();
        let code = format!("fake-code-{}", state.codes.len() + 1);
        state.codes.insert(code.clone(), (challenge.to_string(), redirect_uri.to_string()));
        code
    }

    pub fn access_token(&self) -> String {
        let state = self.state.lock().unwrap();
        issue_access(&state, &self.url, self.clock.now())
    }

    pub fn current_refresh(&self) -> Option<String> {
        self.state.lock().unwrap().current.clone()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn issue_access(state: &FakeState, issuer: &str, now: i64) -> String {
    let key = state.keys.iter().find(|(kid, _)| *kid == state.sign_kid).map(|(_, k)| k.clone()).unwrap_or_else(|| signing_key(9));
    let mut mint = Mint::good(issuer, &state.device_id, now);
    mint.sub = state.sub.clone();
    mint.kid = state.sign_kid.clone();
    mint.key = key;
    mint.exp = now + state.ttl;
    mint.roles = state.roles.clone();
    mint.token()
}

fn issue(state: &mut FakeState, issuer: &str, now: i64) -> String {
    state.refresh_counter += 1;
    let refresh = format!("fake-refresh-{}", state.refresh_counter);
    state.previous = state.current.replace(refresh.clone());
    let answer = json!({"access_token": issue_access(state, issuer, now), "refresh_token": refresh, "expires_in": state.ttl, "token_type": "Bearer"}).to_string();
    state.last_answer = Some(answer.clone());
    answer
}

fn serve(mut stream: TcpStream, state: Arc<Mutex<FakeState>>, clock: Arc<ManualClock>, issuer: &str) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    if !state.lock().unwrap().online {
        return; // the connection is dropped: the client sees a failed request
    }
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
    while buffer.len() < header_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&buffer[header_end..]).to_string();
    let mut first = head.lines().next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
    state.lock().unwrap().requests.push((method.clone(), path.clone(), body.clone()));
    let (status, text) = route(&state, &clock, issuer, &method, &path, &body);
    let response = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
    let _ = stream.write_all(response.as_bytes());
}

fn route(state: &Arc<Mutex<FakeState>>, clock: &ManualClock, issuer: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let now = clock.now();
    match (method, path) {
        ("POST", "/api/auth/device/register") => {
            let mut s = state.lock().unwrap();
            s.registrations += 1;
            (200, json!({"device_id": s.device_id, "redirect_uris": ["http://127.0.0.1/callback", "http://[::1]/callback"]}).to_string())
        }
        ("GET", "/api/auth/jwks") => (200, jwks_json(&state.lock().unwrap().keys)),
        ("GET", "/.well-known/oauth-authorization-server") => {
            let s = state.lock().unwrap();
            let mut doc = json!({"issuer": issuer});
            if s.revocation_endpoint {
                doc["revocation_endpoint"] = json!(format!("{issuer}/api/auth/oauth2/revoke"));
            }
            (200, doc.to_string())
        }
        ("POST", "/api/auth/oauth2/revoke") => {
            let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
            let mut s = state.lock().unwrap();
            if let Some(token) = form.get("token") {
                s.revoked.push(token.clone());
                if s.current.as_deref() == Some(token.as_str()) {
                    s.current = None;
                }
            }
            (200, "{}".into())
        }
        ("POST", "/api/auth/oauth2/token") => {
            while state.lock().unwrap().token_hold {
                std::thread::sleep(Duration::from_millis(2));
            }
            let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
            let mut s = state.lock().unwrap();
            if let Some((status, text)) = s.token_override.clone() {
                return (status, text);
            }
            if form.get("resource").map(String::as_str) != Some(RESOURCE) {
                return (400, json!({"error": "invalid_target"}).to_string());
            }
            if form.get("client_id") != Some(&s.device_id) {
                return (401, json!({"error": "invalid_client"}).to_string());
            }
            match form.get("grant_type").map(String::as_str) {
                Some("authorization_code") => {
                    let ok = form.get("code").and_then(|c| s.codes.remove(c)).is_some_and(|(challenge, redirect)| {
                        form.get("code_verifier").is_some_and(|v| code_challenge(v) == challenge) && form.get("redirect_uri") == Some(&redirect)
                    });
                    if ok {
                        (200, issue(&mut s, issuer, now))
                    } else {
                        (400, json!({"error": "invalid_grant"}).to_string())
                    }
                }
                Some("refresh_token") => {
                    let presented = form.get("refresh_token").cloned();
                    if presented.is_some() && presented == s.current {
                        (200, issue(&mut s, issuer, now))
                    } else if presented.is_some() && presented == s.previous && s.reuse_window_open {
                        (200, s.last_answer.clone().unwrap_or_default())
                    } else {
                        (400, json!({"error": "invalid_grant"}).to_string())
                    }
                }
                _ => (400, json!({"error": "unsupported_grant_type"}).to_string()),
            }
        }
        _ => (404, "{}".into()),
    }
}

/// A raw HTTP GET like a browser's: returns the status and the body.
pub fn http_get(authority: &str, target: &str, host_header: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(authority).expect("the loopback listener accepts connections");
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    write!(stream, "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n").unwrap();
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    let status = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, text.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
}

#[derive(Clone)]
pub enum Behaviour {
    /// Redirect with the right state and a valid code.
    Normal,
    /// First a callback with another state, then, when `then_normal`, the right one.
    WrongState { then_normal: bool },
    /// A request to another path first, then the right callback.
    WrongPathThenNormal,
    /// The right state but an `iss` of another server.
    OtherIssuer,
    /// The right state and `error=access_denied` (with a description that must not be echoed).
    Denied,
    /// The browser never comes back.
    Silent,
    /// A callback with the right path and state but a foreign `Host` header, then the right callback.
    WrongHostThenNormal,
}

pub const EVIL: &str = "evil<script>alert(1)</script>";

/// The "browser": takes the authorization URL the application opened and performs the redirect to the loopback address.
pub struct TestBrowser {
    pub fake: Arc<Fake>,
    pub behaviour: Behaviour,
    pub opened: Mutex<Vec<String>>,
    /// (status, body) of every response the listener gave, in order.
    pub pages: Arc<Mutex<Vec<(u16, String)>>>,
    pub threads: Mutex<Vec<JoinHandle<()>>>,
}

impl TestBrowser {
    pub fn new(fake: &Arc<Fake>, behaviour: Behaviour) -> TestBrowser {
        TestBrowser { fake: fake.clone(), behaviour, opened: Mutex::new(vec![]), pages: Arc::new(Mutex::new(vec![])), threads: Mutex::new(vec![]) }
    }

    pub fn join(&self) {
        for handle in self.threads.lock().unwrap().drain(..) {
            let _ = handle.join();
        }
    }

    pub fn opened_url(&self) -> url::Url {
        url::Url::parse(&self.opened.lock().unwrap()[0]).unwrap()
    }
}

impl BrowserOpener for TestBrowser {
    fn open(&self, url: &str) -> Result<(), String> {
        self.opened.lock().unwrap().push(url.to_string());
        let parsed = url::Url::parse(url).unwrap();
        let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        let redirect = url::Url::parse(&q["redirect_uri"]).unwrap();
        let authority = format!("{}:{}", redirect.host_str().unwrap().trim_matches(['[', ']']), redirect.port().unwrap());
        let host = if authority.contains(':') && redirect.host_str().unwrap().starts_with('[') { format!("[::1]:{}", redirect.port().unwrap()) } else { authority.clone() };
        let state = q["state"].clone();
        let code = self.fake.issue_code(&q["code_challenge"], &q["redirect_uri"]);
        let pages = self.pages.clone();
        let behaviour = self.behaviour.clone();
        let handle = std::thread::spawn(move || {
            let visit = |target: String, host_header: &str| {
                let page = http_get(&authority, &target, host_header);
                pages.lock().unwrap().push(page);
            };
            let good = format!("/callback?code={code}&state={state}");
            match behaviour {
                Behaviour::Normal => visit(good, &host),
                Behaviour::WrongState { then_normal } => {
                    visit(format!("/callback?code={code}&state={EVIL}"), &host);
                    if then_normal {
                        visit(good, &host);
                    }
                }
                Behaviour::WrongPathThenNormal => {
                    visit(format!("/other?code={code}&state={state}"), &host);
                    visit(good, &host);
                }
                Behaviour::OtherIssuer => visit(format!("{good}&iss=https://other.example.invalid"), &host),
                Behaviour::Denied => visit(format!("/callback?error=access_denied&error_description={EVIL}&state={state}"), &host),
                Behaviour::Silent => {}
                Behaviour::WrongHostThenNormal => {
                    visit(good.clone(), "evil.example.invalid");
                    visit(good, &host);
                }
            }
        });
        self.threads.lock().unwrap().push(handle);
        Ok(())
    }
}

pub struct Rig {
    pub clock: Arc<ManualClock>,
    pub fake: Arc<Fake>,
    pub store: Arc<MemoryTokenStore>,
    pub events: Arc<Mutex<Vec<AuthEvent>>>,
    pub dir: tempfile::TempDir,
}

impl Rig {
    pub fn new() -> Rig {
        let clock = Arc::new(ManualClock::new(START));
        let fake = Arc::new(Fake::start(clock.clone()));
        Rig { clock, fake, store: Arc::new(MemoryTokenStore::new()), events: Arc::new(Mutex::new(vec![])), dir: tempfile::tempdir().unwrap() }
    }

    pub fn config(&self) -> AuthConfig {
        let mut config = AuthConfig::new(self.fake.url.clone(), self.dir.path().join("data"));
        config.login_timeout = Duration::from_secs(10);
        config.http_timeout = Duration::from_secs(5);
        config
    }

    pub fn manager(&self) -> AuthManager {
        self.manager_with(self.config())
    }

    pub fn manager_with(&self, config: AuthConfig) -> AuthManager {
        self.manager_with_store(config, self.store.clone())
    }

    /// A manager on the rig's data directory with a store of its own (a core that keeps its refresh token in memory).
    pub fn manager_with_store(&self, config: AuthConfig, store: Arc<MemoryTokenStore>) -> AuthManager {
        let events = self.events.clone();
        AuthManager::new(config, self.clock.clone(), store, Arc::new(move |e| events.lock().unwrap().push(e))).unwrap()
    }

    /// What the window's login view does after the person completed the server's page: the redirect address the
    /// server sends it to, for the authorization URL `begin` answered.
    pub fn redirect_for(&self, authorize_url: &str) -> String {
        let parsed = url::Url::parse(authorize_url).unwrap();
        let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        let code = self.fake.issue_code(&q["code_challenge"], &q["redirect_uri"]);
        format!("{}?code={code}&state={}", q["redirect_uri"], q["state"])
    }

    pub fn login(&self, manager: &AuthManager) -> partnerit_auth::Ticket {
        let browser = TestBrowser::new(&self.fake, Behaviour::Normal);
        let ticket = manager.login(&browser, &partnerit_auth::CancelToken::new()).expect("login succeeds");
        browser.join();
        ticket
    }

    pub fn take_events(&self) -> Vec<AuthEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}
