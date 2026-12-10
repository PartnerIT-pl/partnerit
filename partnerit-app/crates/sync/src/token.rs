/// Where the uploader gets its bearer access token. The window will adapt `partnerit-auth`'s ticket to this trait; the crate
/// itself does not depend on `partnerit-auth`, so it can be tested alone.
///
/// The token is used for one request and not kept or logged by this crate.
pub trait TokenSource: Send + Sync {
    /// The current access token. With `fresh` the caller must not return the token it returned last time: the server
    /// refused it, so renew it first (a refresh) if it can. An `Err` is shown to the user and retried later; it should
    /// say why there is no token (logged out, no ticket).
    fn access_token(&self, fresh: bool) -> Result<String, String>;
}
