//! The whole sign-in against a fake sign-in authority and a fake RDP server at 127.0.0.1: the server checks the
//! assertion as Windows would (the signature with the public key in it, both nonces, the token). A fake server ends the
//! connection after the client's next message: what follows a good sign-in is the ordinary connection sequence.

use super::authority::{Client, Navigation, PasteError, SignIn};
use super::*;
use crate::credentials::{CredentialAnswer, CredentialRequest, CredentialSource, Credentials};
use crate::trust::tests::Scripted;
use crate::{connect, connect_entra, ConnectOptions, TrustAnswer};
use aws_lc_rs::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use partnerit_credentials::CredentialFuture;
use serde_json::{json, Value as Json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls;

const TOKEN: &str = "FAKE-ACCESS-TOKEN-of-the-tests";
const CODE: &str = "FAKE-CODE-of-the-tests";
const AAD_NONCE: &str = "FAKE-AAD-NONCE";
const TS_NONCE: &str = "FAKE-TS-NONCE";
const ACCOUNT: &str = "tester@example.test";

// ---- the authority

#[derive(Default)]
struct Authority {
    port: u16,
    /// The `code_challenge` of the page that was opened.
    challenge: Mutex<String>,
    key_ids: Mutex<Vec<String>>,
    nonces: AtomicUsize,
    expires_in: u64,
    /// The token endpoint answers with this `AADSTS` error.
    refuse: Option<u32>,
    token_type: &'static str,
}

fn form(s: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(s.as_bytes()).into_owned().collect()
}

impl Authority {
    async fn start(mut a: Authority) -> Arc<Authority> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        a.port = listener.local_addr().unwrap().port();
        let a = Arc::new(a);
        let me = a.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(me.clone().serve(s));
            }
        });
        a
    }

    async fn serve(self: Arc<Authority>, mut s: TcpStream) {
        let mut got = Vec::new();
        loop {
            // One request after another on the kept connection.
            let (head, body) = loop {
                if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8(got[..i].to_vec()).unwrap();
                    let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                    if got.len() >= i + 4 + len {
                        let body = String::from_utf8(got[i + 4..i + 4 + len].to_vec()).unwrap();
                        got.drain(..i + 4 + len);
                        break (head, body);
                    }
                }
                let mut b = [0; 4096];
                match s.read(&mut b).await {
                    Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
                    _ => return,
                }
            };
            let (status, answer) = self.answer(head.lines().next().unwrap(), &form(&body));
            let answer = answer.to_string();
            // An authority whose clock says 2001: the assertion has to follow it.
            let head = format!("HTTP/1.1 {status} X\r\nDate: Sun, 09 Sep 2001 01:46:40 GMT\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", answer.len());
            s.write_all((head + &answer).as_bytes()).await.unwrap();
        }
    }

    fn answer(&self, request: &str, f: &HashMap<String, String>) -> (u16, Json) {
        match request {
            "POST /common/oauth2/v2.0/token HTTP/1.1" => {
                if let Some(n) = self.refuse {
                    return (400, json!({"error": "invalid_grant", "error_description": format!("AADSTS{n}: about {ACCOUNT}"), "error_codes": [n]}));
                }
                assert_eq!((f["grant_type"].as_str(), f["code"].as_str(), f["scope"].as_str()), ("authorization_code", CODE, "ms-device-service://termsrv.wvd.microsoft.com/name/srv01/user_impersonation"));
                assert_eq!(B64.encode(Sha256::digest(&f["code_verifier"])), *self.challenge.lock().unwrap());
                self.key_ids.lock().unwrap().push(f["req_cnf"].clone());
                (200, json!({"token_type": self.token_type, "access_token": TOKEN, "expires_in": self.expires_in, "scope": f["scope"]}))
            }
            "POST /common/oauth2/token HTTP/1.1" => {
                assert_eq!(f["grant_type"], "srv_challenge");
                self.nonces.fetch_add(1, Ordering::SeqCst);
                (200, json!({"Nonce": AAD_NONCE}))
            }
            other => panic!("not a request of the sign-in: {other}"),
        }
    }
}

// ---- the window

/// The person at the window: opens the page, signs in, and the window sends the answer over the link.
struct Window {
    authority: Arc<Authority>,
    asked: Mutex<Vec<EntraRequest>>,
    wrong_state: bool,
}

impl Window {
    fn new(authority: &Arc<Authority>) -> Window {
        Window { authority: authority.clone(), asked: Mutex::default(), wrong_state: false }
    }
}

impl CredentialSource<EntraRequest, EntraAnswer> for Window {
    fn credentials(&self, r: EntraRequest) -> CredentialFuture<EntraAnswer> {
        self.asked.lock().unwrap().push(r.clone());
        let authority = self.authority.clone();
        let wrong_state = self.wrong_state;
        Box::pin(async move {
            let s = SignIn::new(&Client::at_loopback(authority.port), &r.device, &r.account, &r.key_id).unwrap();
            let page = form(s.url().split_once('?').unwrap().1);
            *authority.challenge.lock().unwrap() = page["code_challenge"].clone();
            let state = if wrong_state { "somebody-else-s" } else { &page["state"] };
            let Navigation::Finished(code) = s.navigation(&format!("{}?code={CODE}&state={state}", page["redirect_uri"])) else { panic!("the redirect was not seen") };
            let value = s.finish(code).await.to_value().unwrap();
            EntraAnswer::from_value(&value).unwrap()
        })
    }
}

// ---- the server

#[derive(Clone, Copy)]
enum Server {
    /// Offers RDSAAD, sends one nonce and expects the other in the assertion, then answers the HRESULT (or its own refusal).
    Entra { expects: &'static str, result: u32 },
    /// RDP_NEG_FAILURE with this code.
    Fails(u8),
    /// Selects this protocol whatever was offered.
    Selects(u8),
}

#[derive(Default)]
struct Seen {
    protocols: Vec<u32>,
    assertions: Vec<Json>,
    /// The first byte after a good sign-in.
    after: Option<u8>,
}

async fn until_nul(s: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        match s.read_u8().await {
            Ok(0) => return Some(out),
            Ok(b) => out.push(b),
            Err(_) => return None,
        }
    }
}

fn verified(jws: &str) -> Option<Json> {
    let (signed, signature) = jws.rsplit_once('.')?;
    let (head, payload) = signed.split_once('.')?;
    let part = |p: &str| serde_json::from_slice::<Json>(&B64.decode(p).unwrap()).unwrap();
    let (head, payload) = (part(head), part(payload));
    assert_eq!(head["alg"], "RS256");
    let jwk = &payload["cnf"]["jwk"];
    let int = |k: &str| B64.decode(jwk[k].as_str().unwrap()).unwrap();
    RsaPublicKeyComponents { n: int("n"), e: int("e") }.verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &B64.decode(signature).unwrap()).ok()?;
    Some(payload)
}

async fn server(kind: Server) -> (Target, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let out = seen.clone();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["srv01".to_owned()]).unwrap().self_signed(&key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut head = [0u8; 4];
            s.read_exact(&mut head).await.unwrap();
            let mut rest = vec![0; usize::from(u16::from_be_bytes([head[2], head[3]])) - 4];
            s.read_exact(&mut rest).await.unwrap();
            // RDP_NEG_REQ is the end of the request: the protocols are its last four bytes.
            seen.lock().unwrap().protocols.push(u32::from_le_bytes(rest[rest.len() - 4..].try_into().unwrap()));
            let (kind_byte, value) = match kind {
                Server::Entra { .. } => (2, 0x10),
                Server::Fails(code) => (3, code),
                Server::Selects(p) => (2, p),
            };
            s.write_all(&[3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, kind_byte, 0, 8, 0, value, 0, 0, 0]).await.unwrap();
            let Server::Entra { expects, result } = kind else { continue };
            let Ok(mut s) = tls.accept(s).await else { continue };
            let _ = s.write_all(format!("{}\0", json!({"ts_nonce": TS_NONCE})).as_bytes()).await;
            let Some(request) = until_nul(&mut s).await else { continue };
            let request: Json = serde_json::from_slice(&request).unwrap();
            let payload = verified(request["rdp_assertion"].as_str().unwrap());
            let good = payload.as_ref().is_some_and(|p| p["nonce"] == expects && p["at"] == TOKEN && p["client_claims"] == json!({"aad_nonce": AAD_NONCE}).to_string());
            seen.lock().unwrap().assertions.push(payload.unwrap_or(Json::Null));
            let result = if good { result } else { 0x8009_0308 };
            s.write_all(format!("{}\0", json!({"authentication_result": result.to_string()})).as_bytes()).await.unwrap();
            let after = s.read_u8().await.ok();
            seen.lock().unwrap().after = after;
        }
    });
    (target, out)
}

// ---- the cases

fn entra() -> EntraTarget {
    EntraTarget { device: Device::parse("srv01.corp.example.test").unwrap(), account: ACCOUNT.into() }
}

fn good_authority() -> Authority {
    Authority { expires_in: 3599, token_type: "pop", ..Authority::default() }
}

const OK: Server = Server::Entra { expects: TS_NONCE, result: 0 };

async fn sign_in(target: &Target, window: &Window) -> ConnectError {
    let trust = Scripted::new(TrustAnswer::Accept);
    let e = connect_entra(target, &ConnectOptions::default(), &entra(), window, &trust).await.unwrap_err();
    let text = format!("{e} {e:?}");
    for secret in [TOKEN, CODE, AAD_NONCE, TS_NONCE] {
        assert!(!text.contains(secret), "{text}");
    }
    e
}

fn entra_error(e: ConnectError) -> EntraError {
    match e {
        ConnectError::AuthenticationFailed { evidence: AuthEvidence::Entra(e) } => e,
        other => panic!("{other}"),
    }
}

/// Everything the test process logs, at every level, IronRDP's and the HTTP client's lines included. For the whole
/// process: with a subscriber of one test, a log line first reached by another test at the same time stays switched off.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_signed_assertion_opens_the_connection_and_no_log_has_the_token() {
    let log = Log::default();
    let writer = log.clone();
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_writer(move || writer.clone()).finish()).unwrap();
    let authority = Authority::start(good_authority()).await;
    let window = Window::new(&authority);
    let (target, seen) = server(OK).await;
    let trust = Scripted::new(TrustAnswer::Accept);
    let e = connect_entra(&target, &ConnectOptions::default(), &entra(), &window, &trust).await.unwrap_err();
    // The fake server ends where the ordinary connection sequence begins, and nothing is tried again after the assertion.
    assert!(matches!(e, ConnectError::ServerEnded(_)), "{e}");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.after, Some(3), "the client went on with the connection sequence (a TPKT header)");
    assert_eq!(seen.protocols, [0x10, 0x10], "RDSAAD alone was offered, first to look and then to sign in");
    assert_eq!(trust.asked.load(Ordering::SeqCst), 1, "the certificate is decided once");
    assert_eq!((window.asked.lock().unwrap().len(), authority.nonces.load(Ordering::SeqCst)), (1, 1));
    assert_eq!(window.asked.lock().unwrap()[0].fingerprint, trust.last.lock().unwrap().as_ref().unwrap().presented);

    let p = &seen.assertions[0];
    assert_eq!(p["u"], "ms-device-service://termsrv.wvd.microsoft.com/name/srv01");
    assert!((1_000_000_000..1_000_000_030).contains(&p["ts"].as_u64().unwrap()), "the authority's clock: {}", p["ts"]);
    // The token was asked for with the thumbprint (RFC 7638) of the key that signed.
    let jwk = &p["cnf"]["jwk"];
    let thumbprint = B64.encode(Sha256::digest(format!(r#"{{"e":{},"kty":"RSA","n":{}}}"#, jwk["e"], jwk["n"])));
    let key_ids = authority.key_ids.lock().unwrap();
    assert_eq!(serde_json::from_slice::<Json>(&B64.decode(&key_ids[0]).unwrap()).unwrap(), json!({"kid": thumbprint}));

    let log = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    assert!(log.contains("certificate"), "the log was captured");
    for secret in [TOKEN, CODE, AAD_NONCE, &B64.encode(TOKEN)] {
        assert!(!log.contains(secret), "{secret} is in the log");
    }
}

#[tokio::test]
async fn the_server_s_refusals_are_named() {
    let authority = Authority::start(good_authority()).await;
    for (kind, want) in [
        (Server::Entra { expects: "another nonce", result: 0 }, EntraError::TokenRejected),
        (Server::Entra { expects: TS_NONCE, result: 0x8007_0005 }, EntraError::AccountNotAllowed { aadsts: None }),
        (Server::Entra { expects: TS_NONCE, result: 0x8009_0324 }, EntraError::ClockSkew),
        (Server::Entra { expects: TS_NONCE, result: 0xD000_006D }, EntraError::LogonFailed),
        (Server::Entra { expects: TS_NONCE, result: 0x8013_1500 }, EntraError::Server { hresult: 0x8013_1500 }),
    ] {
        let (target, seen) = server(kind).await;
        assert_eq!(entra_error(sign_in(&target, &Window::new(&authority)).await), want);
        assert_eq!(seen.lock().unwrap().assertions.len(), 1, "not tried again");
    }
    assert!(EntraError::Server { hresult: 0x8013_1500 }.message().contains("0x80131500"));
    let (target, _) = server(Server::Entra { expects: TS_NONCE, result: 0xD000_0072 }).await;
    assert_eq!(sign_in(&target, &Window::new(&authority)).await, ConnectError::AccountRestricted(AccountProblem::Disabled));
}

#[tokio::test]
async fn a_server_without_entra_is_told_before_anybody_signs_in() {
    let authority = Authority::start(good_authority()).await;
    // HYBRID_REQUIRED_BY_SERVER, SSL_NOT_ALLOWED_BY_SERVER; TLS and standard RDP security selected.
    for kind in [Server::Fails(5), Server::Fails(2), Server::Selects(1), Server::Selects(0)] {
        let (target, seen) = server(kind).await;
        let window = Window::new(&authority);
        assert_eq!(entra_error(sign_in(&target, &window).await), EntraError::NotOffered);
        assert!(window.asked.lock().unwrap().is_empty());
        assert_eq!(seen.lock().unwrap().protocols, [0x10]);
    }
}

#[tokio::test]
async fn an_untrusted_certificate_ends_it_before_the_sign_in() {
    let authority = Authority::start(good_authority()).await;
    let window = Window::new(&authority);
    let (target, seen) = server(OK).await;
    let trust = Scripted::new(TrustAnswer::Reject);
    let e = connect_entra(&target, &ConnectOptions::default(), &entra(), &window, &trust).await.unwrap_err();
    assert!(matches!(e, ConnectError::CertificateNotTrusted { .. }), "{e}");
    assert!(window.asked.lock().unwrap().is_empty() && seen.lock().unwrap().assertions.is_empty());
}

#[tokio::test]
async fn a_foreign_state_an_expired_token_and_the_authority_s_refusals_send_nothing_to_the_server() {
    let run = |a: Authority, wrong_state: bool| async move {
        let authority = Authority::start(a).await;
        let window = Window { wrong_state, ..Window::new(&authority) };
        let (target, seen) = server(OK).await;
        let e = entra_error(sign_in(&target, &window).await);
        assert!(seen.lock().unwrap().assertions.is_empty());
        let exchanged = authority.key_ids.lock().unwrap().len();
        (e, exchanged)
    };
    assert_eq!(run(good_authority(), true).await, (EntraError::BadRedirect, 0), "the code is not even exchanged");
    assert_eq!(run(Authority { expires_in: 0, ..good_authority() }, false).await.0, EntraError::TokenExpired);
    assert_eq!(run(Authority { token_type: "Bearer", ..good_authority() }, false).await.0, EntraError::BadAnswer);
    for (n, want) in [
        (293_004, EntraError::DeviceNotFound { aadsts: Some(293_004) }),
        (50_105, EntraError::AccountNotAllowed { aadsts: Some(50_105) }),
        (53_003, EntraError::ConditionalAccess { aadsts: Some(53_003) }),
        (65_001, EntraError::AppNotAllowed { aadsts: Some(65_001) }),
        (12_345, EntraError::Refused { aadsts: Some(12_345) }),
    ] {
        let (e, _) = run(Authority { refuse: Some(n), ..good_authority() }, false).await;
        assert_eq!(e, want);
        assert!(e.message().contains(&format!("AADSTS{n}")) && !e.message().contains(ACCOUNT), "{e}");
    }
}

struct Password(AtomicUsize);

impl CredentialSource<CredentialRequest, CredentialAnswer> for Password {
    fn credentials(&self, _: CredentialRequest) -> crate::CredentialFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { CredentialAnswer::Provided(Credentials { username: "tester".into(), domain: None, password: Secret::new("visibly-fake") }) })
    }
}

#[tokio::test]
async fn a_password_connection_offers_what_it_did_and_says_when_the_server_wants_entra() {
    // ENTRA_AUTH_REQUIRED_BY_SERVER.
    let (target, seen) = server(Server::Fails(7)).await;
    let source = Password(AtomicUsize::new(0));
    let e = connect(&target, &ConnectOptions::default(), &source, &Scripted::new(TrustAnswer::Accept)).await.unwrap_err();
    assert!(e.is_entra_required() && e.message().contains("connect with a Microsoft Entra account"), "{e}");
    assert_eq!(source.0.load(Ordering::SeqCst), 0, "no password was asked for");
    assert_eq!(seen.lock().unwrap().protocols, [0x01 | 0x02 | 0x08], "TLS and NLA, as before; not RDSAAD");
}

#[test]
fn a_device_is_a_name_or_an_id_never_an_address() {
    assert_eq!(Device::parse("SRV01.corp.example.test"), Ok(Device::Name("SRV01".into())));
    assert_eq!(Device::parse(" 00000000-AAAA-bbbb-cccc-000000000001 "), Ok(Device::Id("00000000-aaaa-bbbb-cccc-000000000001".into())));
    for bad in ["", "127.0.0.1", "[::1]", "2001:db8::5", "localhost", "a/b", "srv 1", "srv01%2Fx"] {
        assert_eq!(Device::parse(bad), Err(EntraError::DeviceNameNeeded), "{bad}");
    }
}

#[test]
fn the_page_asks_for_no_more_than_the_device_and_the_view_stops_at_the_redirect() {
    let key = PopKey::generate().unwrap();
    let s = SignIn::new(&Client::default(), &Device::parse("srv01").unwrap(), ACCOUNT, key.id()).unwrap();
    let (page, query) = s.url().split_once('?').unwrap();
    assert_eq!(page, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize");
    let q = form(query);
    assert_eq!(q["scope"], "ms-device-service://termsrv.wvd.microsoft.com/name/srv01/user_impersonation", "no offline_access");
    assert_eq!((q["login_hint"].as_str(), q["code_challenge_method"].as_str(), q["response_type"].as_str()), (ACCOUNT, "S256", "code"));
    assert!(!q.contains_key("prompt"));
    let own = SignIn::new(&Client::default(), &Device::parse("srv01").unwrap(), ACCOUNT, key.id()).unwrap().in_own_browser();
    assert_eq!(form(own.url().split_once('?').unwrap().1)["prompt"], "select_account");
    for bad in ["", "admin", "@example.test", "a@", "a@b@c"] {
        assert!(matches!(SignIn::new(&Client::default(), &Device::parse("srv01").unwrap(), bad, key.id()), Err(EntraError::AccountNeeded)), "{bad}");
    }
    assert_eq!(s.redirect_uri(), "https://login.microsoftonline.com/common/oauth2/nativeclient");

    let state = &q["state"];
    let at = |rest: &str| s.navigation(&format!("https://login.microsoftonline.com/common/oauth2/nativeclient{rest}"));
    assert!(matches!(at(&format!("?code=x&state={state}")), Navigation::Finished(Ok(c)) if c.expose() == "x"));
    for bad in ["".to_owned(), "?code=x".into(), "?code=x&state=y".into(), format!("?state={state}"), format!("?code=x&code=y&state={state}"), format!("?code=x&state={state}&state=y"), "?error=access_denied&state=y".into()] {
        assert!(matches!(at(&bad), Navigation::Finished(Err(EntraError::BadRedirect))), "{bad}");
    }
    assert!(matches!(at(&format!("?error=access_denied&state={state}")), Navigation::Finished(Err(EntraError::Declined))));
    assert!(matches!(at(&format!("?error=access_denied&error_description=AADSTS65004%3A+no&state={state}")), Navigation::Finished(Err(EntraError::Declined))));
    for (url, allowed) in [("https://login.microsoftonline.com/common/login", true), ("https://adfs.example.test/adfs/ls", true), ("about:blank", true), ("http://example.test/", false), ("file:///etc/passwd", false), ("ms-appx-web://x/y", false), ("javascript:1", false)] {
        assert_eq!(matches!(s.navigation(url), Navigation::Allow), allowed, "{url}");
    }
    assert!(!format!("{s:?}").contains(state.as_str()));
    assert!(SignIn::new(&Client::default(), &Device::parse("srv01").unwrap(), ACCOUNT, "not-a-key").is_err());
}

#[test]
fn the_answer_crosses_the_link_as_one_secret_value() {
    let signed = SignedIn::new(Secret::new(TOKEN), Secret::new(AAD_NONCE), 100, Some(7)).unwrap();
    let answer = EntraAnswer::SignedIn(signed);
    assert!(!format!("{answer:?}").contains(TOKEN) && !format!("{answer:?}").contains(AAD_NONCE));
    let Some(EntraAnswer::SignedIn(back)) = EntraAnswer::from_value(&answer.to_value().unwrap()) else { panic!("not read") };
    assert_eq!((back.access_token.expose(), back.aad_nonce.expose(), back.expires_in), (TOKEN, AAD_NONCE, 100));
    for e in [EntraError::ConditionalAccess { aadsts: Some(53_003) }, EntraError::Unreachable, EntraError::Declined] {
        assert!(matches!(EntraAnswer::from_value(&EntraAnswer::Failed(e).to_value().unwrap()), Some(EntraAnswer::Failed(b)) if b == e));
    }
    assert!(matches!(EntraAnswer::from_value(&Secret::new(r#"{"error":"something new","aadsts":5}"#)), Some(EntraAnswer::Failed(EntraError::Refused { aadsts: Some(5) }))));
    for bad in ["", "a password", "{}", r#"{"access_token":"x"}"#, r#"{"access_token":"","aad_nonce":"y","expires_in":1}"#] {
        assert!(EntraAnswer::from_value(&Secret::new(bad)).is_none(), "{bad}");
    }
    assert!(EntraAnswer::Cancel.to_value().is_none());
}

#[test]
fn a_pasted_address_is_taken_only_whole_and_of_this_sign_in() {
    let key = PopKey::generate().unwrap();
    let s = SignIn::new(&Client::default(), &Device::parse("srv01").unwrap(), ACCOUNT, key.id()).unwrap();
    let state = form(s.url().split_once('?').unwrap().1)["state"].clone();
    let end = "https://login.microsoftonline.com/common/oauth2/nativeclient";
    let read = |text: String| s.pasted(&Secret::new(text));
    assert_eq!(read(format!("\t{end}?code={CODE}&state={state}&session_state=x \n")).unwrap().unwrap().expose(), CODE);
    assert!(matches!(read(format!("{end}?error=access_denied&state={state}")), Ok(Err(EntraError::Declined))));
    for (text, why) in [
        ("about:blank".to_string(), PasteError::NotTheAddress),
        (s.url().to_string(), PasteError::NotTheAddress),
        (format!("https://login.example.test/common/oauth2/nativeclient?code={CODE}&state={state}"), PasteError::NotTheAddress),
        (format!("{end}?code={}&state={state}", "a".repeat(20_000)), PasteError::NotTheAddress),
        (format!("{end}?code={CODE}&state=another"), PasteError::OtherSignIn),
        (format!("{end}?error=access_denied&state=another"), PasteError::OtherSignIn),
        (format!("{end}?code={CODE}"), PasteError::Incomplete),
        (format!("{end}?state={state}"), PasteError::Incomplete),
        (format!("{end}?code={CODE}&code={CODE}&state={state}"), PasteError::Incomplete),
    ] {
        assert_eq!(read(text.clone()).unwrap_err(), why, "{text}");
    }
}

/// The redirect that the system hands to the application: the other rules are the same.
#[test]
fn the_address_for_the_application_is_taken_by_scheme_host_path_and_state() {
    let key = PopKey::generate().unwrap();
    let new = || SignIn::new(&Client::default(), &Device::parse("srv01").unwrap(), ACCOUNT, key.id()).unwrap().in_own_browser();
    let s = new().back_to_the_application();
    let own = "ms-appx-web://Microsoft.AAD.BrokerPlugin/a85cf173-4192-42f8-81fa-777a763e6e2c";
    assert_eq!((s.redirect_uri(), s.ends_at_the_application(), new().ends_at_the_application()), (own, true, false));
    let asked: Vec<(String, String)> = url::form_urlencoded::parse(s.url().split_once('?').unwrap().1.as_bytes()).into_owned().collect();
    let before: Vec<String> = url::form_urlencoded::parse(new().url().split_once('?').unwrap().1.as_bytes()).into_owned().map(|(k, _)| k).collect();
    assert_eq!(asked.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), before, "the request is the same but for the redirect");
    let asked: HashMap<_, _> = asked.into_iter().collect();
    assert_eq!((asked["redirect_uri"].as_str(), asked["prompt"].as_str()), (own, "select_account"));
    let state = &asked["state"];

    let read = |text: String| s.pasted(&Secret::new(text));
    // Microsoft lowers the case of the host.
    let end = "ms-appx-web://microsoft.aad.brokerplugin/a85cf173-4192-42f8-81fa-777a763e6e2c";
    for end in [end, own] {
        assert_eq!(read(format!("{end}?code={CODE}&state={state}&session_state=x")).unwrap().unwrap().expose(), CODE);
    }
    assert!(matches!(read(format!("{end}?error=access_denied&state={state}")), Ok(Err(EntraError::Declined))));
    for (text, why) in [
        (format!("{end}/?code={CODE}&state={state}"), PasteError::NotTheAddress),
        (format!("{}?code={CODE}&state={state}", end.replace("a85c", "A85C")), PasteError::NotTheAddress),
        (format!("ms-appx-web://microsoft.aad.brokerplugin?code={CODE}&state={state}"), PasteError::NotTheAddress),
        (format!("{}?code={CODE}&state={state}", end.replace("brokerplugin", "brokerplugin:99")), PasteError::NotTheAddress),
        (format!("{}?code={CODE}&state={state}", end.replace("ms-appx-web", "ms-appx")), PasteError::NotTheAddress),
        (format!("{}?code={CODE}&state={state}", end.replace("ms-appx-web", "https")), PasteError::NotTheAddress),
        (format!("https://login.microsoftonline.com/common/oauth2/nativeclient?code={CODE}&state={state}"), PasteError::NotTheAddress),
        (format!("{end}?code={}&state={state}", "a".repeat(20_000)), PasteError::NotTheAddress),
        (format!("{end}?code={CODE}&state=another"), PasteError::OtherSignIn),
        (format!("{end}?error=access_denied&state=another"), PasteError::OtherSignIn),
        (format!("{end}?error=access_denied"), PasteError::Incomplete),
        (format!("{end}?code={CODE}&state={state}&state={state}"), PasteError::Incomplete),
    ] {
        assert_eq!(read(text.clone()).unwrap_err(), why, "{text}");
    }
    // The other way round: a sign-in that ends at Microsoft's page does not take the application's address.
    let page = new();
    let state = form(page.url().split_once('?').unwrap().1)["state"].clone();
    assert_eq!(page.pasted(&Secret::new(format!("{end}?code={CODE}&state={state}"))).unwrap_err(), PasteError::NotTheAddress);
}
