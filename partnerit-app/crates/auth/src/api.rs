//! The HTTP side: the endpoints of the server, in blocking form. Call from a thread, not from an async task.
//! Nothing here logs; errors carry no response bodies and no URLs.

use std::sync::Once;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use crate::device_key::Proof;
use crate::error::AuthError;
use crate::jwt::KeySet;
use crate::server_address::server_address_allowed;
use partnerit_credentials::Secret;

/// The protected resource: must be named in every authorization and token request, otherwise the server issues an
/// opaque token that cannot be verified offline.
pub const RESOURCE: &str = "urn:partnerit:api";

static TLS_PROVIDER: Once = Once::new();

/// reqwest is built without a bundled crypto provider; this installs rustls' `aws-lc-rs` provider once. When the
/// application has installed another provider before, that one stays.
///
/// The provider was `ring` until job-yd4.5 (3): the RDP client (`partnerit-rdp`) links aws-lc-rs anyway, so the
/// application carried two providers; one is now used everywhere, and aws-lc-rs is the one rustls keeps supported
/// (ring is deprecated for lacking post-quantum key exchange).
fn install_tls_provider() {
    TLS_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

pub(crate) struct TokenResponse {
    pub access_token: Secret,
    pub refresh_token: Option<Secret>,
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    refresh_token: Option<String>,
}

pub(crate) struct Api {
    client: reqwest::blocking::Client,
    base: String,
    /// [`server_address_allowed`]: without it no request leaves this process.
    allowed: bool,
}

/// True when the TLS handshake failed because the server's certificate was not accepted (an unknown issuer, an expired
/// or a wrong-name certificate). Only a yes/no comes out: the texts of the chain may name the host.
fn certificate_refused(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut link = Some(error);
    while let Some(current) = link {
        if matches!(current.downcast_ref::<rustls::Error>(), Some(rustls::Error::InvalidCertificate(_))) || current.to_string().to_ascii_lowercase().contains("certificate") {
            return true;
        }
        link = current.source();
    }
    false
}

fn network(error: reqwest::Error) -> AuthError {
    let error = error.without_url();
    let kind = if error.is_timeout() {
        "timeout"
    } else if certificate_refused(&error) {
        return AuthError::Certificate;
    } else if error.is_connect() {
        "connection failed"
    } else {
        "request failed"
    };
    AuthError::Network(kind.to_string())
}

/// Turns an error answer into an error value without keeping the body: only a sanitised `error` member survives.
fn error_from(response: reqwest::blocking::Response) -> AuthError {
    let status = response.status().as_u16();
    let body: Option<Value> = response.json().ok();
    let code = body
        .as_ref()
        .and_then(|b| b.get("error"))
        .and_then(Value::as_str)
        .map(|s| s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(64).collect::<String>())
        .filter(|s| !s.is_empty());
    match code {
        Some(error) if (400..500).contains(&status) && status != 429 => AuthError::Rejected { error, status },
        _ => AuthError::ServerStatus(status),
    }
}

impl Api {
    pub fn new(base: &str, timeout: Duration) -> Result<Self, AuthError> {
        install_tls_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("partnerit-app")
            .build()
            .map_err(|_| AuthError::Network("the HTTP client could not be created".into()))?;
        Ok(Api { client, base: base.trim_end_matches('/').to_string(), allowed: server_address_allowed(base) })
    }

    /// Refuses a server the login must not talk to; every request asks it, and so does a login before its page is shown.
    pub fn check_address(&self) -> Result<(), AuthError> {
        if self.allowed { Ok(()) } else { Err(AuthError::InsecureServer) }
    }

    fn send(&self, request: reqwest::blocking::RequestBuilder) -> Result<reqwest::blocking::Response, AuthError> {
        self.check_address()?;
        request.send().map_err(network)
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// Registers this installation. `host` and `account` are the labels a core reports (the server shows them as
    /// "reported by the device").
    pub fn register_device(&self, name: &str, host: Option<&str>, account: Option<&str>) -> Result<String, AuthError> {
        let mut body = serde_json::json!({ "name": name });
        if let Some(host) = host {
            body["host"] = Value::from(host);
        }
        if let Some(account) = account {
            body["account"] = Value::from(account);
        }
        let response = self.send(self.client.post(self.url("/api/auth/device/register")).json(&body))?;
        if !response.status().is_success() {
            return Err(error_from(response));
        }
        let body: Value = response.json().map_err(|_| AuthError::Protocol("the registration answer is not JSON"))?;
        body.get("device_id").and_then(Value::as_str).filter(|id| !id.is_empty()).map(str::to_string).ok_or(AuthError::Protocol("the registration answer has no device_id"))
    }

    /// Returns the raw document (cached as it is) and the parsed keys.
    pub fn fetch_keys(&self) -> Result<(String, KeySet), AuthError> {
        let response = self.send(self.client.get(self.url("/api/auth/jwks")))?;
        if !response.status().is_success() {
            return Err(error_from(response));
        }
        let text = response.text().map_err(network)?;
        let keys = KeySet::from_jwks(&text)?;
        if keys.is_empty() {
            return Err(AuthError::Protocol("the key set holds no usable key"));
        }
        Ok((text, keys))
    }

    /// A token request, with the proof that it comes from the device it names when there is one.
    fn token(&self, form: &[(&str, &str)], proof: Option<&Proof>) -> Result<TokenResponse, AuthError> {
        let mut form = form.to_vec();
        if let Some(proof) = proof {
            form.extend([("device_key", proof.key.as_str()), ("device_signature", proof.signature.as_str())]);
        }
        let form = &form;
        let response = self.send(self.client.post(self.url("/api/auth/oauth2/token")).form(form))?;
        if !response.status().is_success() {
            return Err(error_from(response));
        }
        let raw: RawTokenResponse = response.json().map_err(|_| AuthError::Protocol("the token answer has an unexpected shape"))?;
        if raw.access_token.is_empty() {
            return Err(AuthError::Protocol("the token answer has no access token"));
        }
        Ok(TokenResponse { access_token: Secret::new(raw.access_token), refresh_token: raw.refresh_token.filter(|t| !t.is_empty()).map(Secret::new) })
    }

    pub fn exchange_code(&self, device_id: &str, code: &str, redirect_uri: &str, verifier: &str, proof: &Proof) -> Result<TokenResponse, AuthError> {
        self.token(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
            ("client_id", device_id),
            ("resource", RESOURCE),
        ], Some(proof))
    }

    /// Redeems a code another core obtained by delegation: no `redirect_uri` (the code was issued without one, and the
    /// server then refuses a request that names one), the target's own verifier and client id.
    pub fn exchange_delegated(&self, device_id: &str, code: &str, verifier: &str, proof: &Proof) -> Result<TokenResponse, AuthError> {
        self.token(&[("grant_type", "authorization_code"), ("code", code), ("code_verifier", verifier), ("client_id", device_id), ("resource", RESOURCE)], Some(proof))
    }

    /// Asks the server for a one-time code for another core of the same user (`POST /api/auth/device/delegate`), with
    /// this core's ticket as the bearer and the window's signature in the body. Answers the code and its lifetime.
    pub fn delegate(&self, access_token: &str, request: &crate::session::DelegationRequest) -> Result<(Secret, u64), AuthError> {
        let response = self.send(self.client.post(self.url("/api/auth/device/delegate")).bearer_auth(access_token).json(request))?;
        if !response.status().is_success() {
            return Err(error_from(response));
        }
        #[derive(Deserialize)]
        struct Answer {
            code: String,
            expires_in: u64,
        }
        let answer: Answer = response.json().map_err(|_| AuthError::Protocol("the delegation answer has an unexpected shape"))?;
        if answer.code.is_empty() {
            return Err(AuthError::Protocol("the delegation answer has no code"));
        }
        Ok((Secret::new(answer.code), answer.expires_in))
    }

    /// Makes every other refresh token of the device useless (`POST /api/auth/device/retire-tokens`): the grant of the
    /// first token of `tokens` goes on under the second, which the caller made. Answers whether a grant goes on; without
    /// `tokens` none does.
    pub fn retire(&self, access_token: &str, tokens: Option<(&Secret, &Secret)>) -> Result<bool, AuthError> {
        let body = match tokens {
            Some((held, replacement)) => serde_json::json!({ "refresh_token": held.expose(), "replacement": replacement.expose() }),
            None => serde_json::json!({}),
        };
        let response = self.send(self.client.post(self.url("/api/auth/device/retire-tokens")).bearer_auth(access_token).json(&body))?;
        if !response.status().is_success() {
            return Err(error_from(response));
        }
        let body: Value = response.json().map_err(|_| AuthError::Protocol("the answer about the retired tokens is not JSON"))?;
        body.get("kept").and_then(Value::as_bool).ok_or(AuthError::Protocol("the answer about the retired tokens has an unexpected shape"))
    }

    /// `proof` is only there to register the key of a device that was signed in before devices had keys; the server
    /// renews without it.
    pub fn refresh(&self, device_id: &str, refresh_token: &str, proof: Option<&Proof>) -> Result<TokenResponse, AuthError> {
        self.token(&[("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", device_id), ("resource", RESOURCE)], proof)
    }

    /// The revocation endpoint of the server's metadata (RFC 8414), when it has one on its own origin.
    pub fn revocation_endpoint(&self) -> Result<Option<String>, AuthError> {
        let response = self.send(self.client.get(self.url("/.well-known/oauth-authorization-server")))?;
        if !response.status().is_success() {
            return Err(error_from(response));
        }
        let body: Value = response.json().map_err(|_| AuthError::Protocol("the metadata is not JSON"))?;
        let endpoint = body.get("revocation_endpoint").and_then(Value::as_str);
        // Refresh tokens are only ever sent to the server the user logged in to.
        Ok(endpoint.filter(|e| e.starts_with(&format!("{}/", self.base))).map(str::to_string))
    }

    pub fn revoke(&self, endpoint: &str, device_id: &str, refresh_token: &str) -> Result<(), AuthError> {
        let response = self.send(self.client.post(endpoint).form(&[("token", refresh_token), ("token_type_hint", "refresh_token"), ("client_id", device_id)]))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(error_from(response))
        }
    }
}
