//! The window's side of an Entra sign-in: OAuth 2.0 authorization code with PKCE at Microsoft's sign-in authority
//! ([MS-RDPBCGR] 4.11.3 and 4.11.4), without any user interface.
//!
//! ```text
//! let sign_in = SignIn::new(&Client::default(), device, account, key_id)?;
//! // an empty (incognito) web view opens sign_in.url(); on every navigation:
//! match sign_in.navigation(url) {
//!     Navigation::Allow => let it go on,
//!     Navigation::Block => stop it,
//!     Navigation::Finished(code) => stop it, close the view, sign_in.finish(code).await,
//! }
//! ```
//!
//! # The client id and the redirect
//!
//! - The default client is Microsoft's own public client [`CLIENT_ID`], the one FreeRDP uses (`aad.c`, `client/common`).
//!   It needs no registration of ours and no secret. The person sees Microsoft's name on the page, not PartnerIT's, and
//!   Microsoft gives no promise that other programs may go on using it. That is why an organisation can use its own
//!   registration ([`Client::registered`]).
//! - The redirect is a property of one [`SignIn`]: the same in the request, in recognising the answer and in the exchange.
//!   This client accepts few, and none at `localhost` or 127.0.0.1 (tried on 2026-12-29), so no local port can wait for it.
//! - The usual one is Microsoft's `nativeclient` address, meant for an embedded web view
//!   (learn.microsoft.com/entra/identity-platform/msal-client-application-configuration). The view stops at it before it loads:
//!   Tauri's `on_navigation` runs before the request, for a server's redirect too (wry: `decide_policy` of WebKitGTK,
//!   `NavigationStarting` of WebView2).
//! - In the person's own browser that page does load. It warns of phishing and after three seconds replaces its own address
//!   (seen on 2026-12-29), so the code is gone from the address bar and from the history: copying it is a race.
//! - So there the redirect can be [`SignIn::back_to_the_application`]: `ms-appx-web://Microsoft.AAD.BrokerPlugin/<client id>`, a
//!   scheme the browser hands to the program registered for it. Microsoft sends the host back in lower case. Any program of
//!   the person can register for the scheme, and the address passes through a command line, which other users of the
//!   computer can read: the code is useless without the PKCE verifier, which stays in the [`SignIn`].
//! - Messages: [MS-RDPBCGR] 5.4.5.4, 2.2.18, 4.11
//!   (learn.microsoft.com/openspecs/windows_protocols/ms-rdpbcgr/dc43f040-d75d-49a9-90c6-0c9999281136). The approval of a client by
//!   the tenant: learn.microsoft.com/graph/api/resources/remotedesktopsecurityconfiguration.
//!
//! Requests go to one host only ([`AUTHORITY`]). The web view goes further: an organisation may keep its sign-in page at its
//! own provider (ADFS, Okta) or a second factor elsewhere, so every `https` page may be shown.

use std::time::Duration;

use base64::Engine as _;
use partnerit_credentials::Secret;
use rustls_platform_verifier::BuilderVerifierExt as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio_rustls::rustls::ClientConfig;
use url::Url;

use super::{Device, EntraAnswer, EntraError, SignedIn, B64};

/// Microsoft's sign-in authority of the public cloud: the one host this module sends requests to.
pub const AUTHORITY: &str = "https://login.microsoftonline.com";
/// Microsoft's own public client for remote desktops, the one FreeRDP uses. Organisations know it already, and it is
/// allowed to ask for the token of a device.
pub const CLIENT_ID: &str = "a85cf173-4192-42f8-81fa-777a763e6e2c";
/// Any organisation: the account decides.
pub const TENANT: &str = "common";
/// Microsoft's redirect for applications with an embedded web view, which never loads the page behind it.
const REDIRECT_PATH: &str = "/common/oauth2/nativeclient";

/// The scheme of the redirect that the system hands to an application ([`SignIn::back_to_the_application`]).
pub const APP_SCHEME: &str = "ms-appx-web";
const APP_HOST: &str = "Microsoft.AAD.BrokerPlugin";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ANSWER: usize = 256 * 1024;
/// The most bytes of the address at which a sign-in ends, when it comes from outside. Microsoft's codes have one or two thousand.
pub const MAX_ADDRESS: usize = 16 * 1024;

/// The application that asks for the sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    authority: String,
    id: String,
    tenant: String,
}

impl Default for Client {
    fn default() -> Client {
        Client { authority: AUTHORITY.into(), id: CLIENT_ID.into(), tenant: TENANT.into() }
    }
}

impl Client {
    /// An organisation's own app registration (a GUID) and tenant (a GUID or a domain). The registration needs the
    /// platform "Mobile and desktop applications" with the redirect `…/common/oauth2/nativeclient` (and
    /// `ms-appx-web://Microsoft.AAD.BrokerPlugin/<id>` for [`SignIn::back_to_the_application`]), and has to be among the
    /// approved client apps of the tenant's remote desktop configuration.
    pub fn registered(id: &str, tenant: &str) -> Option<Client> {
        let tenant_ok = !tenant.is_empty() && tenant.len() <= 253 && tenant.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)) && !tenant.contains("..") && !tenant.starts_with('.');
        (super::is_guid(id) && tenant_ok).then(|| Client { authority: AUTHORITY.into(), id: id.to_ascii_lowercase(), tenant: tenant.into() })
    }

    /// A fake authority at this computer, for tests: `http://127.0.0.1:<port>` only.
    #[cfg(any(test, feature = "test-authority"))]
    pub fn at_loopback(port: u16) -> Client {
        Client { authority: format!("http://127.0.0.1:{port}"), ..Client::default() }
    }
}

/// What to do with a navigation of the web view.
#[derive(Debug)]
pub enum Navigation {
    Allow,
    Block,
    /// The redirect came: stop the navigation, close the view and pass the code to [`SignIn::finish`].
    Finished(Result<Secret, EntraError>),
}

/// Why a pasted text is not the end of a sign-in. The sign-in goes on, and the person can paste again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteError {
    /// Not the address at which Microsoft ends (or far too long for it).
    NotTheAddress,
    /// That address, but of another sign-in: an earlier attempt, or somebody else's.
    OtherSignIn,
    /// That address without all of the answer: no `state`, or not one code.
    Incomplete,
}

impl PasteError {
    /// Stable, for the window. Nothing of the text is in it.
    pub fn code(self) -> &'static str {
        match self {
            PasteError::NotTheAddress => "entra_paste_not_the_address",
            PasteError::OtherSignIn => "entra_paste_other_sign_in",
            PasteError::Incomplete => "entra_paste_incomplete",
        }
    }
}

/// One sign-in. `state` and the PKCE verifier stay here; dropping it makes a late redirect useless.
pub struct SignIn {
    client: Client,
    scope: String,
    key_id: String,
    state: Secret,
    verifier: Secret,
    redirect: Url,
    url: Url,
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn").field("scope", &self.scope).finish_non_exhaustive()
    }
}

fn random() -> Result<Secret, EntraError> {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| EntraError::BadAnswer)?;
    Ok(Secret::new(B64.encode(b)))
}

/// `req_cnf`: base64url of an object with a `kid` only.
fn valid_key_id(s: &str) -> bool {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Kid {
        kid: String,
    }
    B64.decode(s).ok().and_then(|b| serde_json::from_slice::<Kid>(&b).ok()).is_some_and(|k| B64.decode(k.kid).is_ok_and(|t| t.len() == 32))
}

/// Whether an account is a Microsoft Entra user name, `user@example.com`.
pub fn is_user_name(account: &str) -> bool {
    account.split_once('@').is_some_and(|(user, org)| !user.is_empty() && !org.is_empty() && !org.contains('@'))
}

impl SignIn {
    /// `device`, `account` and `key_id` as the question of the RDP client gives them. They come from the core, so the
    /// window has to show the device to the person: the token opens that computer.
    pub fn new(client: &Client, device: &Device, account: &str, key_id: &str) -> Result<SignIn, EntraError> {
        if !valid_key_id(key_id) {
            return Err(EntraError::BadAnswer);
        }
        // Without a user name Microsoft would take whoever is signed in, not the account the person was shown.
        if !is_user_name(account) {
            return Err(EntraError::AccountNeeded);
        }
        let (state, verifier) = (random()?, random()?);
        let scope = format!("{}/user_impersonation", device.resource());
        let redirect = Url::parse(&format!("{}{REDIRECT_PATH}", client.authority)).map_err(|_| EntraError::BadAnswer)?;
        let mut url = Url::parse(&format!("{}/{}/oauth2/v2.0/authorize", client.authority, client.tenant)).map_err(|_| EntraError::BadAnswer)?;
        url.query_pairs_mut()
            .append_pair("client_id", &client.id)
            .append_pair("response_type", "code")
            .append_pair("response_mode", "query")
            .append_pair("redirect_uri", redirect.as_str())
            // No `offline_access`: no refresh token. No `openid`: nothing about the person.
            .append_pair("scope", &scope)
            .append_pair("state", state.expose())
            .append_pair("code_challenge", &B64.encode(Sha256::digest(verifier.expose())))
            .append_pair("code_challenge_method", "S256")
            .append_pair("login_hint", account);
        Ok(SignIn { client: client.clone(), scope, key_id: key_id.to_owned(), state, verifier, redirect, url })
    }

    /// The same for the person's own browser, where another account may be signed in: Microsoft shows which one it takes.
    pub fn in_own_browser(mut self) -> SignIn {
        self.url.query_pairs_mut().append_pair("prompt", "select_account");
        self
    }

    /// The same with the redirect that the browser hands to the application registered for [`APP_SCHEME`] (see the module).
    pub fn back_to_the_application(mut self) -> SignIn {
        let redirect = Url::parse(&format!("{APP_SCHEME}://{APP_HOST}/{}", self.client.id)).expect("the client id is a GUID");
        let pairs: Vec<(String, String)> = self.url.query_pairs().map(|(k, v)| if k == "redirect_uri" { (k.into(), redirect.to_string()) } else { (k.into(), v.into()) }).collect();
        self.url.query_pairs_mut().clear().extend_pairs(pairs);
        self.redirect = redirect;
        self
    }

    /// Whether the sign-in ends at the application registered for [`APP_SCHEME`].
    pub fn ends_at_the_application(&self) -> bool {
        self.redirect.scheme() == APP_SCHEME
    }

    /// The page to open.
    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    /// The address at which the sign-in ends.
    pub fn redirect_uri(&self) -> &str {
        self.redirect.as_str()
    }

    /// `u` is the redirect address, whatever its query. The host in any case: `Url` lowers it only for the schemes it knows.
    fn is_end(&self, u: &Url) -> bool {
        let (host, own) = (u.host_str().unwrap_or_default(), self.redirect.host_str().unwrap_or_default());
        u.scheme() == self.redirect.scheme() && host.eq_ignore_ascii_case(own) && u.port() == self.redirect.port() && u.path() == self.redirect.path()
    }

    /// Decides on a navigation of the web view (a server's redirect included; frames too, where the web view reports them).
    pub fn navigation(&self, url: &str) -> Navigation {
        if matches!(url, "about:blank" | "about:srcdoc") {
            return Navigation::Allow;
        }
        let Ok(u) = Url::parse(url) else { return Navigation::Block };
        if self.is_end(&u) {
            return Navigation::Finished(self.code(&u));
        }
        if u.scheme() == "https" || u.origin() == self.redirect.origin() {
            Navigation::Allow
        } else {
            Navigation::Block
        }
    }

    /// Reads the address at which the system browser ended, copied by the person or handed over by the system, by the rule of [`SignIn::navigation`]. It holds the
    /// one-time code, so it comes as a [`Secret`]. `Ok` is for [`SignIn::finish`], Microsoft's own refusal too.
    pub fn pasted(&self, text: &Secret) -> Result<Result<Secret, EntraError>, PasteError> {
        let text = text.expose().trim();
        if text.len() > MAX_ADDRESS {
            return Err(PasteError::NotTheAddress);
        }
        match self.navigation(text) {
            Navigation::Finished(Err(EntraError::BadRedirect)) => {
                let other = Url::parse(text).is_ok_and(|u| u.query_pairs().any(|(k, v)| k == "state" && v != self.state.expose()));
                Err(if other { PasteError::OtherSignIn } else { PasteError::Incomplete })
            }
            Navigation::Finished(code) => Ok(code),
            Navigation::Allow | Navigation::Block => Err(PasteError::NotTheAddress),
        }
    }

    fn code(&self, u: &Url) -> Result<Secret, EntraError> {
        // A parameter given twice is nobody's honest answer.
        let one = |name: &str| {
            let mut all = u.query_pairs().filter(|(k, _)| k == name).map(|(_, v)| v.into_owned());
            let first = all.next();
            if all.next().is_some() { Err(EntraError::BadRedirect) } else { Ok(first) }
        };
        // `state` first: nothing of a foreign answer is used, its error neither.
        if one("state")?.map(Secret::new).is_none_or(|s| s.expose() != self.state.expose()) {
            return Err(EntraError::BadRedirect);
        }
        if let Some(error) = one("error")? {
            let aadsts = one("error_description")?.and_then(|d| aadsts_in(&d));
            return Err(if error == "access_denied" && aadsts.is_none() { EntraError::Declined } else { EntraError::from_aadsts(aadsts) });
        }
        one("code")?.filter(|c| !c.is_empty()).map(Secret::new).ok_or(EntraError::BadRedirect)
    }

    /// Exchanges the code for the token and gets the authority's nonce. The result is the answer to the client's question.
    pub async fn finish(self, code: Result<Secret, EntraError>) -> EntraAnswer {
        match self.exchange(code).await {
            Ok(s) => EntraAnswer::SignedIn(s),
            Err(e) => EntraAnswer::Failed(e),
        }
    }

    async fn exchange(self, code: Result<Secret, EntraError>) -> Result<SignedIn, EntraError> {
        #[derive(Deserialize)]
        struct Token {
            token_type: String,
            access_token: String,
            expires_in: u64,
        }
        #[derive(Deserialize)]
        struct Nonce {
            #[serde(rename = "Nonce")]
            nonce: String,
        }
        let code = code?;
        let http = http_client(self.client.authority.starts_with("https://"))?;
        let form = [
            ("client_id", self.client.id.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", self.redirect_uri()),
            ("scope", &self.scope),
            ("code_verifier", self.verifier.expose()),
            ("req_cnf", &self.key_id),
        ];
        let (body, _) = post(&http, &format!("{}/{}/oauth2/v2.0/token", self.client.authority, self.client.tenant), &form).await?;
        let token: Token = serde_json::from_str(body.expose()).map_err(|_| EntraError::BadAnswer)?;
        let access_token = Secret::new(token.access_token);
        // A bearer token would open the computer for whoever has it: it is not sent anywhere.
        if !token.token_type.eq_ignore_ascii_case("pop") {
            return Err(EntraError::BadAnswer);
        }
        // Last, so that it is fresh: every handshake needs a new one.
        let (body, time) = post(&http, &format!("{}/common/oauth2/token", self.client.authority), &[("grant_type", "srv_challenge")]).await?;
        let nonce: Nonce = serde_json::from_str(body.expose()).map_err(|_| EntraError::BadAnswer)?;
        SignedIn::new(access_token, Secret::new(nonce.nonce), token.expires_in, time).ok_or(EntraError::BadAnswer)
    }
}

/// The number in `AADSTS50105: …`.
fn aadsts_in(description: &str) -> Option<u32> {
    let digits: String = description.split_once("AADSTS")?.1.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn http_client(https_only: bool) -> Result<reqwest::Client, EntraError> {
    // The crate's own provider, not the process default (see `tls.rs`), and the operating system's roots.
    let tls = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_platform_verifier())
        .map_err(|_| EntraError::Unreachable)?
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|_| EntraError::Unreachable)
}

/// Sends a form; returns the body and the authority's time. reqwest's errors are dropped: they name the address, and none
/// of their text is needed. Its own buffers of the body are freed, not zeroed.
async fn post(http: &reqwest::Client, url: &str, form: &[(&str, &str)]) -> Result<(Secret, Option<u64>), EntraError> {
    #[derive(Deserialize)]
    struct Refusal {
        #[serde(default)]
        error_codes: Vec<u32>,
        #[serde(default)]
        error_description: String,
    }
    let mut response = http.post(url).form(form).send().await.map_err(|_| EntraError::Unreachable)?;
    let status = response.status();
    let time = response.headers().get(reqwest::header::DATE).and_then(|d| d.to_str().ok()).and_then(http_date);
    let mut body = Vec::with_capacity(16 * 1024);
    while let Some(chunk) = response.chunk().await.map_err(|_| EntraError::Unreachable)? {
        if body.len() + chunk.len() > MAX_ANSWER {
            return Err(EntraError::BadAnswer);
        }
        body.extend_from_slice(&chunk);
    }
    let body = Secret::new(String::from_utf8(body).map_err(|_| EntraError::BadAnswer)?);
    if status.is_success() {
        return Ok((body, time));
    }
    if status.is_server_error() {
        return Err(EntraError::Unreachable);
    }
    let aadsts = serde_json::from_str::<Refusal>(body.expose()).ok().and_then(|r| r.error_codes.first().copied().or_else(|| aadsts_in(&r.error_description)));
    Err(EntraError::from_aadsts(aadsts))
}

/// `Mon, 28 Dec 2026 10:15:00 GMT` as seconds since the epoch.
fn http_date(s: &str) -> Option<u64> {
    let f: Vec<&str> = s.split([' ', ':']).collect();
    let [_, day, month, year, h, m, sec, "GMT"] = f[..] else { return None };
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|n| *n == month)? as u8 + 1;
    let t = x509_cert::der::DateTime::new(year.parse().ok()?, month, day.parse().ok()?, h.parse().ok()?, m.parse().ok()?, sec.parse().ok()?).ok()?;
    Some(t.unix_duration().as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_authority_s_date_is_read() {
        assert_eq!(http_date("Thu, 01 Jan 1970 00:01:05 GMT"), Some(65));
        assert_eq!(http_date("Mon, 28 Dec 2026 00:00:00 GMT"), Some(1_798_416_000));
        assert_eq!(http_date("yesterday"), None);
    }

    #[test]
    fn an_own_registration_is_a_guid_in_a_tenant() {
        assert!(Client::registered("00000000-aaaa-bbbb-cccc-000000000001", "example.test").is_some());
        for (id, tenant) in [("app", "example.test"), ("00000000-aaaa-bbbb-cccc-000000000001", "a/b"), ("00000000-aaaa-bbbb-cccc-000000000001", "..")] {
            assert!(Client::registered(id, tenant).is_none(), "{id} {tenant}");
        }
    }
}
