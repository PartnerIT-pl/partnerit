//! Test support: an in-process fake of the server's OAuth endpoints and a rig that wires a manager to a manual clock, a memory store and an event list.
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
use partnerit_auth::{code_challenge, Clock, AuthConfig, AuthEvent, AuthManager, ManualClock, MemoryTokenStore, RESOURCE};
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

/// The refresh family of one client (device): its current token, the one rotated last and the answer that rotated it.
#[derive(Default, Clone)]
pub struct Family {
    pub current: Option<String>,
    pub previous: Option<String>,
    pub last_answer: Option<String>,
}

/// An authorization code the fake issued: the challenge it is bound to, the redirect (none for a delegated code), the
/// client, and the window key the authorization request carried.
#[derive(Clone)]
pub struct Code {
    pub challenge: String,
    pub redirect: Option<String>,
    pub client: String,
    pub window_key: Option<String>,
}

pub struct FakeState {
    pub requests: Vec<(String, String, String)>,
    pub online: bool,
    /// The device id the next registration answers.
    pub device_id: String,
    /// Every device id the fake registered (a client the token endpoint knows); `device_id` is always known.
    pub known: Vec<String>,
    pub registrations: u32,
    pub keys: Vec<(String, SigningKey)>,
    pub sign_kid: String,
    pub ttl: i64,
    pub roles: Vec<String>,
    pub codes: HashMap<String, Code>,
    pub code_counter: u32,
    pub refresh_counter: u32,
    /// The keys registered for devices (`partnerit-server/server/lib/device-keys.ts`), per client.
    pub device_keys: HashMap<String, String>,
    /// The refresh families, per client.
    pub families: HashMap<String, Family>,
    pub reuse_window_open: bool,
    /// The window keys registered at an interactive login (a code whose authorization request carried `window_key`).
    pub window_keys: Vec<String>,
    /// The access tokens issued, with their client and `iat`: the bearer of a delegation must be one of them.
    pub access_issued: HashMap<String, (String, i64)>,
    /// The delegations the fake issued a code for: (from, to).
    pub delegations: Vec<(String, String)>,
    /// The oldest bearer (seconds since its `iat`) the delegation endpoint takes, as the server's two minutes.
    pub delegation_ticket_age: i64,
    /// When set, the token endpoint answers with this status and body instead of working.
    pub token_override: Option<(u16, String)>,
    /// While set, the token endpoint holds every request (it answers when the test clears the flag): a test decides
    /// when the answer comes, so it does not depend on how fast the machine is.
    pub token_hold: bool,
    /// The answer of `retire-tokens` is lost on its way; the server has done its part.
    pub retire_answer_lost: bool,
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
            known: vec![],
            registrations: 0,
            keys: vec![("k1".into(), signing_key(1))],
            sign_kid: "k1".into(),
            ttl: 3600,
            roles: vec!["manager".into(), "operator".into()],
            codes: HashMap::new(),
            code_counter: 0,
            refresh_counter: 0,
            device_keys: HashMap::new(),
            families: HashMap::new(),
            reuse_window_open: true,
            window_keys: vec![],
            access_issued: HashMap::new(),
            delegations: vec![],
            delegation_ticket_age: 120,
            token_override: None,
            token_hold: false,
            retire_answer_lost: false,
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

    /// What the server does when the browser's user has logged in: remembers the PKCE challenge and hands out a code
    /// for the device `device_id` names.
    pub fn issue_code(&self, challenge: &str, redirect_uri: &str) -> String {
        let client = self.state.lock().unwrap().device_id.clone();
        self.issue_code_for(&client, challenge, Some(redirect_uri), None)
    }

    pub fn issue_code_for(&self, client: &str, challenge: &str, redirect_uri: Option<&str>, window_key: Option<&str>) -> String {
        let mut state = self.state.lock().unwrap();
        state.code_counter += 1;
        let code = format!("fake-code-{}", state.code_counter);
        state.codes.insert(code.clone(), Code { challenge: challenge.to_string(), redirect: redirect_uri.map(str::to_string), client: client.to_string(), window_key: window_key.map(str::to_string) });
        code
    }

    pub fn access_token(&self) -> String {
        let mut state = self.state.lock().unwrap();
        let client = state.device_id.clone();
        issue_access(&mut state, &self.url, self.clock.now(), &client)
    }

    /// The current refresh token of the device `device_id` names.
    pub fn current_refresh(&self) -> Option<String> {
        let state = self.state.lock().unwrap();
        state.families.get(&state.device_id).and_then(|f| f.current.clone())
    }

    pub fn current_refresh_of(&self, client: &str) -> Option<String> {
        self.state.lock().unwrap().families.get(client).and_then(|f| f.current.clone())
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

fn issue_access(state: &mut FakeState, issuer: &str, now: i64, client: &str) -> String {
    let key = state.keys.iter().find(|(kid, _)| *kid == state.sign_kid).map(|(_, k)| k.clone()).unwrap_or_else(|| signing_key(9));
    let mut mint = Mint::good(issuer, client, now);
    mint.sub = state.sub.clone();
    mint.kid = state.sign_kid.clone();
    mint.key = key;
    mint.exp = now + state.ttl;
    mint.roles = state.roles.clone();
    let token = mint.token();
    state.access_issued.insert(token.clone(), (client.to_string(), now));
    token
}

fn issue(state: &mut FakeState, issuer: &str, now: i64, client: &str) -> String {
    state.refresh_counter += 1;
    let refresh = format!("fake-refresh-{}", state.refresh_counter);
    let access = issue_access(state, issuer, now, client);
    let answer = json!({"access_token": access, "refresh_token": refresh, "expires_in": state.ttl, "token_type": "Bearer"}).to_string();
    let family = state.families.entry(client.to_string()).or_default();
    family.previous = family.current.replace(refresh);
    family.last_answer = Some(answer.clone());
    answer
}

/// The device key a token request proves, as the server checks it.
fn proved_key(form: &HashMap<String, String>, s: &FakeState, issuer: &str, client: &str) -> Option<String> {
    let (key, signature) = (form.get("device_key")?, form.get("device_signature")?);
    let (purpose, spent) = match form.get("code") {
        Some(code) if s.codes.get(code).is_some_and(|c| c.redirect.is_none()) => ("delegation", code),
        Some(code) => ("login", code),
        None => ("renewal", form.get("refresh_token")?),
    };
    let hash = code_challenge(spent); // SHA-256 in base64url, like the hash in the proof
    let message = format!("partnerit-device-proof-v1\n{purpose}\n{issuer}\n{client}\n{hash}");
    let public = ed25519_dalek::VerifyingKey::from_bytes(&URL_SAFE_NO_PAD.decode(key).ok()?.try_into().ok()?).ok()?;
    let signature = ed25519_dalek::Signature::from_bytes(&URL_SAFE_NO_PAD.decode(signature).ok()?.try_into().ok()?);
    public.verify_strict(message.as_bytes(), &signature).ok().map(|()| key.clone())
}

/// `POST /api/auth/device/delegate` as the server answers it (`partnerit-server/server/lib/delegation.ts`): a fresh
/// bearer of a known client, the window's signature by a key registered at an interactive login, a target that is
/// another known device; the code is bound to the target and its challenge and carries no redirect.
fn delegate(state: &Arc<Mutex<FakeState>>, now: i64, bearer: Option<&str>, body: &str) -> (u16, String) {
    let refuse = |status: u16, error: &str| (status, json!({ "error": error }).to_string());
    let mut s = state.lock().unwrap();
    let Some((caller, iat)) = bearer.and_then(|b| s.access_issued.get(b).cloned()) else { return refuse(401, "invalid_token") };
    if now - iat > s.delegation_ticket_age {
        return refuse(401, "stale_ticket");
    }
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let text = |k: &str| body.get(k).and_then(Value::as_str).map(str::to_string);
    let (Some(target), Some(challenge)) = (text("client_id"), text("code_challenge")) else { return refuse(400, "invalid_request") };
    let (Some(key), Some(signature), Some(signed_at)) = (text("window_key"), text("signature"), body.get("signed_at").and_then(Value::as_i64)) else { return refuse(401, "signature_required") };
    if !s.window_keys.contains(&key) {
        return refuse(401, "unknown_window_key");
    }
    if now - signed_at > 60 || signed_at - now > 30 {
        return refuse(401, "stale_signature");
    }
    let message = format!("partnerit-delegation-v1\n{caller}\n{target}\n{challenge}\n{signed_at}");
    let verified = (|| {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&URL_SAFE_NO_PAD.decode(&key).ok()?.try_into().ok()?).ok()?;
        let signature = ed25519_dalek::Signature::from_slice(&URL_SAFE_NO_PAD.decode(&signature).ok()?).ok()?;
        key.verify_strict(message.as_bytes(), &signature).ok()
    })();
    if verified.is_none() {
        return refuse(401, "invalid_signature");
    }
    if target == caller || !(s.known.contains(&target) || s.device_id == target) {
        return refuse(403, "invalid_target");
    }
    s.code_counter += 1;
    let code = format!("fake-delegated-{}", s.code_counter);
    s.codes.insert(code.clone(), Code { challenge, redirect: None, client: target.clone(), window_key: None });
    s.delegations.push((caller, target));
    (200, json!({ "code": code, "expires_in": 60, "resource": RESOURCE }).to_string())
}

/// `POST /api/auth/device/retire-tokens` as the server answers it (`partnerit-server/server/lib/retire-tokens.ts`): the grant
/// goes on under the replacement when the token named (or the replacement, a repeated request) is the live one; every
/// other token of the client is unknown afterwards.
fn retire(state: &Arc<Mutex<FakeState>>, bearer: Option<&str>, body: &str) -> (u16, String) {
    let mut s = state.lock().unwrap();
    let Some((client, _)) = bearer.and_then(|b| s.access_issued.get(b).cloned()) else { return (401, json!({ "error": "invalid_token" }).to_string()) };
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let text = |k: &str| body.get(k).and_then(Value::as_str).map(str::to_string);
    let (held, new) = (text("refresh_token"), text("replacement"));
    let family = s.families.entry(client).or_default();
    let kept = held.is_some() && new.is_some() && (family.current == held || family.current == new);
    *family = Family { current: new.filter(|_| kept), ..Family::default() };
    (200, json!({ "kept": kept }).to_string())
}

fn serve(mut stream: TcpStream, state: Arc<Mutex<FakeState>>, clock: Arc<ManualClock>, issuer: &str) {
    // On Windows an accepted socket is non-blocking like its listener: a request that has not arrived yet would be an error.
    stream.set_nonblocking(false).unwrap();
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
    let bearer = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("authorization")).and_then(|(_, v)| v.trim().strip_prefix("Bearer ").map(str::to_string)));
    let (status, text) = if (method.as_str(), path.as_str()) == ("POST", "/api/auth/device/delegate") {
        delegate(&state, clock.now(), bearer.as_deref(), &body)
    } else if (method.as_str(), path.as_str()) == ("POST", "/api/auth/device/retire-tokens") {
        let answer = retire(&state, bearer.as_deref(), &body);
        if state.lock().unwrap().retire_answer_lost {
            return;
        }
        answer
    } else {
        route(&state, &clock, issuer, &method, &path, &body)
    };
    let response = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
    let _ = stream.write_all(response.as_bytes());
}

fn route(state: &Arc<Mutex<FakeState>>, clock: &ManualClock, issuer: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let now = clock.now();
    match (method, path) {
        ("POST", "/api/auth/device/register") => {
            let mut s = state.lock().unwrap();
            s.registrations += 1;
            let id = s.device_id.clone();
            // The server never gives an identifier out twice; a test that does means a new device, which has no key.
            s.device_keys.remove(&id);
            if !s.known.contains(&id) {
                s.known.push(id.clone());
            }
            (200, json!({"device_id": id, "redirect_uris": ["http://127.0.0.1/callback", "http://[::1]/callback"]}).to_string())
        }
        // The synchronisation: every item is stored.
        ("POST", "/api/sync/batch") => {
            let body: Value = serde_json::from_str(body).unwrap_or_default();
            let numbers: Vec<u64> = body["items"].as_array().map(|items| items.iter().filter_map(|i| i["number"].as_u64()).collect()).unwrap_or_default();
            let results: Vec<Value> = numbers.iter().map(|n| json!({"number": n, "status": "stored"})).collect();
            (200, json!({"acked": numbers.last().copied().unwrap_or(0), "results": results}).to_string())
        }
        ("GET", "/api/sync/state") => (200, json!({"streams": {}}).to_string()),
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
                for family in s.families.values_mut() {
                    if family.current.as_deref() == Some(token.as_str()) {
                        family.current = None;
                    }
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
            let Some(client) = form.get("client_id").filter(|c| **c == s.device_id || s.known.contains(c)).cloned() else {
                return (401, json!({"error": "invalid_client"}).to_string());
            };
            let proved = proved_key(&form, &s, issuer, &client);
            if let Some(registered) = s.device_keys.get(&client).filter(|_| form.contains_key("code")) {
                if proved.as_ref() != Some(registered) {
                    let error = if proved.is_some() { "device_proof_refused" } else if form.contains_key("device_key") { "device_proof_invalid" } else { "device_proof_required" };
                    return (401, json!({ "error": error }).to_string());
                }
            }
            let key_of = |s: &mut FakeState, answer: (u16, String)| {
                if let (200, Some(key)) = (answer.0, proved.clone()) {
                    s.device_keys.entry(client.clone()).or_insert(key);
                }
                answer
            };
            match form.get("grant_type").map(String::as_str) {
                Some("authorization_code") => {
                    let code = form.get("code").and_then(|c| s.codes.remove(c));
                    let ok = code.as_ref().is_some_and(|c| {
                        c.client == client && form.get("code_verifier").is_some_and(|v| code_challenge(v) == c.challenge) && form.get("redirect_uri") == c.redirect.as_ref()
                    });
                    if ok {
                        // An interactive login registers the window key its authorization request carried.
                        if let Some(key) = code.and_then(|c| c.window_key) {
                            if !s.window_keys.contains(&key) {
                                s.window_keys.push(key);
                            }
                        }
                        let answer = (200, issue(&mut s, issuer, now, &client));
                        key_of(&mut s, answer)
                    } else {
                        (400, json!({"error": "invalid_grant"}).to_string())
                    }
                }
                Some("refresh_token") => {
                    let presented = form.get("refresh_token").cloned();
                    let family = s.families.get(&client).cloned().unwrap_or_default();
                    if presented.is_some() && presented == family.current {
                        let answer = (200, issue(&mut s, issuer, now, &client));
                        key_of(&mut s, answer)
                    } else if presented.is_some() && presented == family.previous && s.reuse_window_open {
                        (200, family.last_answer.clone().unwrap_or_default())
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
        let code = self.fake.issue_code_for(&q["client_id"], &q["code_challenge"], Some(&q["redirect_uri"]), q.get("window_key").map(String::as_str));
        format!("{}?code={code}&state={}", q["redirect_uri"], q["state"])
    }

    /// Another core of the same user on this server: its own data directory and store; the fake registers it as
    /// `device_id`.
    pub fn other_core(&self, name: &str, device_id: &str, store: Arc<MemoryTokenStore>) -> AuthManager {
        self.fake.state.lock().unwrap().device_id = device_id.to_string();
        let mut config = self.config();
        config.data_dir = self.dir.path().join(name);
        self.manager_with_store(config, store)
    }

    /// The login of the window's first core: the authorization request carries the window's key, as the window adds it
    /// in its login view.
    pub fn login_with_window_key(&self, manager: &AuthManager, window_key: &str) -> partnerit_auth::Ticket {
        let mut url = url::Url::parse(&manager.begin().expect("begin")).unwrap();
        url.query_pairs_mut().append_pair("window_key", window_key);
        manager.complete(&self.redirect_for(url.as_str())).expect("login succeeds")
    }

    /// A core's login as the window drives it: `begin`, the server's page (the fake issues the code), `complete`.
    pub fn try_login(&self, manager: &AuthManager) -> Result<partnerit_auth::Ticket, partnerit_auth::FlowError> {
        let url = manager.begin()?;
        manager.complete(&self.redirect_for(&url))
    }

    pub fn login(&self, manager: &AuthManager) -> partnerit_auth::Ticket {
        self.try_login(manager).expect("login succeeds")
    }

    pub fn take_events(&self) -> Vec<AuthEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}
