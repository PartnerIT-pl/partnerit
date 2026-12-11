//! Where credentials come from: the caller (the application's window, or a test script), asked at the moment the
//! connection needs them. Never from a tool argument, never logged.

use std::future::Future;
use std::pin::Pin;

/// The answer of a [`CredentialSource`], as a future.
pub type CredentialFuture<Answer> = Pin<Box<dyn Future<Output = Answer> + Send>>;

/// Asked once per connection call (an automatic retry reuses the answer), dropped when the attempt ends first. Each
/// protocol library defines its own `Request` (what the server is about to ask for) and `Answer` (the credentials, or
/// a cancellation).
pub trait CredentialSource<Request, Answer>: Send + Sync {
    fn credentials(&self, request: Request) -> CredentialFuture<Answer>;
}
