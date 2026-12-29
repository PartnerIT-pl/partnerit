//! Signing in to a Windows computer with a Microsoft Entra account: RDS AAD Auth ([MS-RDPBCGR] 5.4.5.4 and 2.2.18), the
//! counterpart of `enablerdsaadauth:i:1` in an .rdp file. `ironrdp-connector` has the messages; the key, the token and
//! the signed assertion are here.
//!
//! # Who does what
//!
//! The RDP client may run in a core on another machine (a jumphost), while the person and the web view are at the
//! window, so the sign-in is split:
//! - **the client** ([`crate::connect_entra`], this module) makes an RSA key for one sign-in ([`PopKey`]), asks its
//!   caller's source with an [`EntraRequest`] (the device, the account and the key's thumbprint: nothing secret), and
//!   signs the RDP assertion. The private key never leaves the client's memory;
//! - **the window** ([`authority`]) shows Microsoft's page, checks the redirect, exchanges the code and gets the nonce. The
//!   window alone talks to Microsoft, so a jumphost needs no way to the internet, and Conditional Access sees one
//!   address;
//! - what comes back ([`SignedIn`]) is an access token bound to the client's key. It goes only through the encrypted
//!   window-core channel as the secret value of an answer ([`EntraAnswer::to_value`]). Whoever else had it could not use
//!   it without the key. No refresh token is requested or kept.
//!
//! # The order
//!
//! The specification has the client get the token before the TLS handshake. Here the server is asked first: whether it
//! offers Entra at all, and which certificate it has (nothing goes to an untrusted one). That connection is closed before the
//! person is asked, because a server does not wait for minutes, and a second one, to the same certificate, carries the
//! assertion with the fresh nonces.
//!
//! # The assertion does not bind the TLS channel
//!
//! It names the device and the server's nonce, so somebody in the middle could pass a real server's nonce on. Only
//! the certificate decision stops that, which is why it comes first. For the same reason the device is always the one the
//! person named: FreeRDP takes a device id from the server's certificate when it can, which would let the presenter of an
//! accepted certificate choose the machine the token is for. A device id can be typed as the device name instead
//! ([`Device::parse`]).

pub mod authority;

use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use partnerit_credentials::{zero_bytes, Secret};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{AccountProblem, AuthEvidence, ConnectError};
use crate::target::Target;
use crate::tls::Fingerprint;

/// Longest wait for the person's sign-in: a password, a second factor and perhaps a phone. Longer than the other
/// questions; no server waits meanwhile.
pub const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);

/// The remote computer as Microsoft Entra knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Device {
    /// The computer's host name, its first label only: `srv01.corp.example` is `srv01` in Entra (as FreeRDP does).
    Name(String),
    /// The device id (a GUID, lower case).
    Id(String),
}

pub(crate) fn is_guid(s: &str) -> bool {
    s.len() == 36 && s.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

impl Device {
    /// A host name, a full DNS name or a device id. An IP address is refused: Entra knows no addresses.
    pub fn parse(s: &str) -> Result<Device, EntraError> {
        let s = s.trim().trim_end_matches('.');
        if is_guid(s) {
            return Ok(Device::Id(s.to_ascii_lowercase()));
        }
        if s.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok() {
            return Err(EntraError::DeviceNameNeeded);
        }
        let label = s.split('.').next().unwrap_or_default();
        let ok = !label.is_empty() && label.len() <= 63 && s.len() <= 253 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
        if !ok || label.eq_ignore_ascii_case("localhost") {
            return Err(EntraError::DeviceNameNeeded);
        }
        Ok(Device::Name(label.to_owned()))
    }

    /// What the person sees and what [`Device::parse`] reads back.
    pub fn as_str(&self) -> &str {
        match self {
            Device::Name(s) | Device::Id(s) => s,
        }
    }

    /// The resource the token is for ([MS-RDPBCGR] 4.11.4), without `/user_impersonation`.
    pub fn resource(&self) -> String {
        match self {
            Device::Name(n) => format!("ms-device-service://termsrv.wvd.microsoft.com/name/{n}"),
            Device::Id(i) => format!("ms-device-service://termsrv.wvd.microsoft.com/id/{i}"),
        }
    }
}

/// How to sign in with an Entra account: the counterpart of the credentials of a password connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntraTarget {
    /// A field of its own because the address may be a tunnel's local end.
    pub device: Device,
    /// The account's user principal name (`user@example.com`): fills in Microsoft's page and names the account to the
    /// server. The person may still sign in with another one.
    pub account: String,
}

/// What the person is asked to sign in for. Public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntraRequest {
    pub target: Target,
    pub device: Device,
    pub account: String,
    /// The `req_cnf` parameter of the token request: the thumbprint of the client's key.
    pub key_id: String,
    /// The trusted certificate of the server the assertion will go to.
    pub fingerprint: Fingerprint,
    /// The certificate's subject common name, for display.
    pub server_name: Option<String>,
}

/// The answer to an [`EntraRequest`].
#[derive(Debug)]
pub enum EntraAnswer {
    SignedIn(SignedIn),
    /// Microsoft refused, or the window could not finish.
    Failed(EntraError),
    /// The person closed the sign-in.
    Cancel,
}

pub type EntraFuture = partnerit_credentials::CredentialFuture<EntraAnswer>;

/// The access token bound to the client's key, and the authority's nonce.
#[derive(Debug, Clone)]
pub struct SignedIn {
    access_token: Secret,
    aad_nonce: Secret,
    expires_in: u64,
    /// The authority's clock when it answered (seconds since the epoch): the assertion's time comes from it, so a wrong
    /// clock on this machine does not matter.
    authority_time: Option<u64>,
    received: Instant,
}

/// The secret value of the answer, as it crosses the window-core channel.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Value {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aad_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aadsts: Option<u32>,
}

impl Drop for Value {
    fn drop(&mut self) {
        for s in [&mut self.access_token, &mut self.aad_nonce].into_iter().flatten() {
            partnerit_credentials::zero_string(s);
        }
    }
}

impl EntraAnswer {
    /// The value the window sends as the answer; `None` for a cancel, which has no value.
    pub fn to_value(&self) -> Option<Secret> {
        let v = match self {
            EntraAnswer::Cancel => return None,
            EntraAnswer::SignedIn(s) => Value {
                access_token: Some(s.access_token.expose().to_owned()),
                aad_nonce: Some(s.aad_nonce.expose().to_owned()),
                expires_in: Some(s.expires_in),
                authority_time: s.authority_time.map(|t| t + s.received.elapsed().as_secs()),
                error: None,
                aadsts: None,
            },
            EntraAnswer::Failed(e) => Value { access_token: None, aad_nonce: None, expires_in: None, authority_time: None, error: Some(e.code().to_owned()), aadsts: e.aadsts() },
        };
        // Reserved, so that no grown and freed copy of the token stays behind.
        let mut out = Vec::with_capacity(512 + 2 * v.access_token.as_ref().map_or(0, String::len) + 2 * v.aad_nonce.as_ref().map_or(0, String::len));
        serde_json::to_writer(&mut out, &v).ok()?;
        Some(Secret::new(String::from_utf8(out).ok()?))
    }

    /// Reads [`EntraAnswer::to_value`]. `None`: not an answer of a sign-in. The text of a failure is made here from its code,
    /// never taken from the value.
    pub fn from_value(value: &Secret) -> Option<EntraAnswer> {
        let mut v: Value = serde_json::from_str(value.expose()).ok()?;
        if let Some(code) = v.error.take() {
            return Some(EntraAnswer::Failed(EntraError::from_code(&code, v.aadsts)));
        }
        let (token, nonce) = (Secret::new(v.access_token.take()?), Secret::new(v.aad_nonce.take()?));
        SignedIn::new(token, nonce, v.expires_in?, v.authority_time).map(EntraAnswer::SignedIn)
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl SignedIn {
    pub(crate) fn new(access_token: Secret, aad_nonce: Secret, expires_in: u64, authority_time: Option<u64>) -> Option<SignedIn> {
        if access_token.expose().is_empty() || aad_nonce.expose().is_empty() {
            return None;
        }
        Some(SignedIn { access_token, aad_nonce, expires_in, authority_time, received: Instant::now() })
    }

    fn expired(&self) -> bool {
        self.received.elapsed().as_secs() >= self.expires_in
    }

    fn now(&self) -> u64 {
        self.authority_time.map_or_else(unix_now, |t| t + self.received.elapsed().as_secs())
    }
}

/// Why a sign-in with an Entra account failed. No message carries a token, a code, a nonce or a text of Microsoft's
/// answer (those name the tenant and the account).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntraError {
    /// The address cannot be the name of an Entra device, and no device name was given.
    DeviceNameNeeded,
    /// The account is not a user principal name.
    AccountNeeded,
    /// The server does not offer RDS AAD Auth.
    NotOffered,
    /// Entra knows no device of this name in the account's organisation.
    DeviceNotFound { aadsts: Option<u32> },
    /// The account may not sign in to this computer: Entra says so, or the server (`E_ACCESSDENIED`).
    AccountNotAllowed { aadsts: Option<u32> },
    ConditionalAccess { aadsts: Option<u32> },
    /// The organisation has to consent to the application first, or does not know it.
    AppNotAllowed { aadsts: Option<u32> },
    /// The person declined on Microsoft's page.
    Declined,
    TokenExpired,
    ClockSkew,
    /// The server did not take the assertion (`SEC_E_INVALID_TOKEN`); it does not say why.
    TokenRejected,
    LogonFailed,
    /// The redirect did not answer this sign-in (a wrong or missing `state`, no code).
    BadRedirect,
    /// The sign-in authority did not answer.
    Unreachable,
    /// The sign-in authority refused for a reason not listed above.
    Refused { aadsts: Option<u32> },
    /// The authority's answer cannot be used (no token, or one not bound to the key).
    BadAnswer,
    /// Any other HRESULT of the server.
    Server { hresult: u32 },
}

impl EntraError {
    /// The stable code: the `kind` of a failed connect.
    pub fn code(self) -> &'static str {
        match self {
            EntraError::DeviceNameNeeded => "entra_device_name_needed",
            EntraError::AccountNeeded => "entra_account_needed",
            EntraError::NotOffered => "entra_not_offered",
            EntraError::DeviceNotFound { .. } => "entra_device_not_found",
            EntraError::AccountNotAllowed { .. } => "entra_account_not_allowed",
            EntraError::ConditionalAccess { .. } => "entra_conditional_access",
            EntraError::AppNotAllowed { .. } => "entra_app_not_allowed",
            EntraError::Declined => "entra_declined",
            EntraError::TokenExpired => "entra_token_expired",
            EntraError::ClockSkew => "entra_clock_skew",
            EntraError::TokenRejected => "entra_token_rejected",
            EntraError::LogonFailed => "entra_logon_failed",
            EntraError::BadRedirect => "entra_bad_redirect",
            EntraError::Unreachable => "entra_unreachable",
            EntraError::Refused { .. } => "entra_refused",
            EntraError::BadAnswer => "entra_bad_answer",
            EntraError::Server { .. } => "entra_server_error",
        }
    }

    /// The number of Microsoft's `AADSTS` error, when there was one.
    pub fn aadsts(self) -> Option<u32> {
        match self {
            EntraError::DeviceNotFound { aadsts }
            | EntraError::AccountNotAllowed { aadsts }
            | EntraError::ConditionalAccess { aadsts }
            | EntraError::AppNotAllowed { aadsts }
            | EntraError::Refused { aadsts } => aadsts,
            _ => None,
        }
    }

    /// An error the window reported. An unknown code (a newer window) is a refusal.
    fn from_code(code: &str, aadsts: Option<u32>) -> EntraError {
        [
            EntraError::DeviceNotFound { aadsts },
            EntraError::AccountNotAllowed { aadsts },
            EntraError::ConditionalAccess { aadsts },
            EntraError::AppNotAllowed { aadsts },
            EntraError::Declined,
            EntraError::TokenExpired,
            EntraError::ClockSkew,
            EntraError::BadRedirect,
            EntraError::Unreachable,
            EntraError::BadAnswer,
        ]
        .into_iter()
        .find(|e| e.code() == code)
        .unwrap_or(EntraError::Refused { aadsts })
    }

    /// From the number of an `AADSTS` error (Microsoft Entra authentication and authorization error codes; 293004, "the
    /// target-device identifier in the request was not found in the tenant", is missing from that list and known from
    /// reports of `mstsc` users).
    fn from_aadsts(code: Option<u32>) -> EntraError {
        let aadsts = code;
        match code {
            Some(293_004) => EntraError::DeviceNotFound { aadsts },
            Some(50_020 | 50_034 | 50_057 | 50_105 | 90_072) => EntraError::AccountNotAllowed { aadsts },
            Some(50_074 | 50_076 | 50_079 | 50_097 | 50_158 | 53_000..=53_011 | 530_032 | 530_034) => EntraError::ConditionalAccess { aadsts },
            Some(50_011 | 65_001 | 90_094 | 500_011 | 650_057 | 700_016) => EntraError::AppNotAllowed { aadsts },
            Some(65_004) => EntraError::Declined,
            Some(70_008 | 54_005) => EntraError::TokenExpired,
            Some(500_133) => EntraError::ClockSkew,
            _ => EntraError::Refused { aadsts },
        }
    }

    pub fn message(self) -> String {
        let text: &str = match self {
            EntraError::DeviceNameNeeded => {
                "the name of the computer in Microsoft Entra is needed: an IP address or a tunnel's local address is not one. \
                 Give the device name (the computer's host name)"
            }
            EntraError::AccountNeeded => "the account has to be a Microsoft Entra user name of the form user@example.com, without a Windows domain",
            EntraError::NotOffered => {
                "the server does not offer Microsoft Entra sign-in. It needs Windows Server 2022, Windows 10 20H2 or later with the \
                 October 2022 updates, joined to Microsoft Entra; otherwise sign in with a password"
            }
            EntraError::DeviceNotFound { .. } => {
                "Microsoft Entra knows no computer of this name in the organisation of the account that signed in. The device name \
                 has to be the computer's host name in Entra, and guest accounts are not supported"
            }
            EntraError::AccountNotAllowed { .. } => {
                "the account is not allowed to sign in to this computer. An Azure virtual machine needs the role Virtual Machine \
                 User Login or Virtual Machine Administrator Login; Owner or Contributor is not enough"
            }
            EntraError::ConditionalAccess { .. } => "a Conditional Access or multifactor policy of the organisation refused the sign-in",
            EntraError::AppNotAllowed { .. } => "the organisation has not allowed the application that asks for the sign-in; an administrator has to consent",
            EntraError::Declined => "the sign-in was declined on Microsoft's page",
            EntraError::TokenExpired => "the sign-in expired before it reached the server; sign in again",
            EntraError::ClockSkew => "a clock is wrong: check the time on the remote computer and on this one",
            EntraError::TokenRejected => {
                "the server did not accept the sign-in. Usual causes: the device name is not this computer's name in Microsoft \
                 Entra, or the remote computer's clock is wrong, or it cannot reach login.microsoftonline.com. When the name is right, \
                 the computer's Entra device id can be given as the device name"
            }
            EntraError::LogonFailed => "Windows refused the logon of the signed-in account",
            EntraError::BadRedirect => "the answer of the sign-in page does not belong to this sign-in; nothing was used of it",
            EntraError::Unreachable => "Microsoft's sign-in service did not answer",
            EntraError::Refused { .. } => "Microsoft Entra refused the sign-in",
            EntraError::BadAnswer => "the answer of Microsoft's sign-in service cannot be used",
            EntraError::Server { hresult } => return format!("the server refused the sign-in with HRESULT 0x{hresult:08X}"),
        };
        match self.aadsts() {
            Some(n) => format!("{text} (AADSTS{n})"),
            None => text.to_owned(),
        }
    }
}

impl fmt::Display for EntraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for EntraError {}

impl From<EntraError> for ConnectError {
    fn from(e: EntraError) -> ConnectError {
        ConnectError::AuthenticationFailed { evidence: AuthEvidence::Entra(e) }
    }
}

/// The server's Authentication Result ([MS-RDPBCGR] 2.2.18.3). The `0xD…` values are NTSTATUS codes as HRESULTs.
pub(crate) fn result_error(hresult: u32) -> ConnectError {
    let account = ConnectError::AccountRestricted;
    match hresult {
        0x8009_0308 => EntraError::TokenRejected.into(),
        0x8007_0005 | 0xD000_015B => EntraError::AccountNotAllowed { aadsts: None }.into(),
        // SEC_E_TIME_SKEW, STATUS_TIME_DIFFERENCE_AT_DC.
        0x8009_0324 | 0xD000_0133 => EntraError::ClockSkew.into(),
        0xD000_006D => EntraError::LogonFailed.into(),
        0xD000_006E => account(AccountProblem::Restricted),
        0xD000_006F => account(AccountProblem::LogonHours),
        0xD000_0070 => account(AccountProblem::Workstation),
        0xD000_0071 => account(AccountProblem::PasswordExpired),
        0xD000_0072 => account(AccountProblem::Disabled),
        0xD000_0193 => account(AccountProblem::Expired),
        0xD000_0234 => account(AccountProblem::LockedOut),
        hresult => EntraError::Server { hresult }.into(),
    }
}

/// The proof-of-possession key of one sign-in: RSA 2048, made by the RDP client, never stored and never sent (aws-lc
/// clears its memory when it is freed).
pub(crate) struct PopKey {
    pair: KeyPair,
    n: String,
    e: String,
    /// `req_cnf`, also the `kid` of the assertion: base64url of `{"kid":"<RFC 7638 thumbprint>"}`.
    id: String,
}

/// The two numbers of an `RSAPublicKey` (RFC 8017, A.1.1), big-endian without leading zeros.
fn modulus_and_exponent(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use x509_cert::der::{asn1::UintRef, Decode as _, Reader as _, SliceReader};
    SliceReader::new(der)
        .ok()?
        .sequence(|r| Ok::<_, x509_cert::der::Error>((UintRef::decode(r)?.as_bytes().to_vec(), UintRef::decode(r)?.as_bytes().to_vec())))
        .ok()
}

impl PopKey {
    /// Takes some tens of milliseconds: not on an async thread.
    pub(crate) fn generate() -> Result<PopKey, ConnectError> {
        let failed = || ConnectError::Protocol("the key of the Entra sign-in could not be made".into());
        let pair = KeyPair::generate(KeySize::Rsa2048).map_err(|_| failed())?;
        let (n, e) = modulus_and_exponent(pair.public_key().as_ref()).ok_or_else(failed)?;
        let (n, e) = (B64.encode(n), B64.encode(e));
        // RFC 7638: the members in lexicographic order, no white space. Base64url needs no escapes.
        let thumbprint = B64.encode(Sha256::digest(format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#)));
        let id = B64.encode(format!(r#"{{"kid":"{thumbprint}"}}"#));
        Ok(PopKey { pair, n, e, id })
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// The RDP assertion ([MS-RDPBCGR] 2.2.18.2.1) for the server's nonce: a compact JWS signed with this key.
    pub(crate) fn assertion(&self, signed: &SignedIn, device: &Device, server_nonce: &str) -> Result<Secret, ConnectError> {
        #[derive(Serialize)]
        struct Jwk<'a> {
            kty: &'a str,
            e: &'a str,
            n: &'a str,
        }
        #[derive(Serialize)]
        struct Cnf<'a> {
            jwk: Jwk<'a>,
        }
        #[derive(Serialize)]
        struct Payload<'a> {
            // A number, as FreeRDP sends it; the specification's example shows it quoted.
            ts: u64,
            at: &'a str,
            u: &'a str,
            nonce: &'a str,
            cnf: Cnf<'a>,
            client_claims: &'a str,
        }
        if signed.expired() {
            return Err(EntraError::TokenExpired.into());
        }
        let failed = |_| ConnectError::Protocol("the Entra assertion could not be made".into());
        let claims = serde_json::json!({ "aad_nonce": signed.aad_nonce.expose() }).to_string();
        let resource = device.resource();
        let payload = Payload {
            ts: signed.now(),
            at: signed.access_token.expose(),
            u: &resource,
            nonce: server_nonce,
            cnf: Cnf { jwk: Jwk { kty: "RSA", e: &self.e, n: &self.n } },
            client_claims: &claims,
        };
        // Both buffers are reserved, so that no grown and freed copy of the token stays behind.
        let mut json = Vec::with_capacity(2048 + 2 * (signed.access_token.expose().len() + claims.len() + server_nonce.len()));
        serde_json::to_writer(&mut json, &payload).map_err(|_| failed(()))?;
        let mut jws = String::with_capacity(json.len() * 4 / 3 + 1024);
        B64.encode_string(format!(r#"{{"alg":"RS256","kid":"{}"}}"#, self.id), &mut jws);
        jws.push('.');
        B64.encode_string(&json, &mut jws);
        zero_bytes(&mut json);
        let mut jws = Secret::new(jws);
        let mut signature = vec![0; self.pair.public_modulus_len()];
        self.pair.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), jws.expose().as_bytes(), &mut signature).map_err(|_| failed(()))?;
        let mut whole = String::with_capacity(jws.expose().len() + 1 + signature.len() * 4 / 3 + 4);
        whole.push_str(jws.expose());
        whole.push('.');
        B64.encode_string(&signature, &mut whole);
        jws = Secret::new(whole);
        Ok(jws)
    }
}

#[cfg(test)]
#[path = "entra/tests.rs"]
mod tests;
