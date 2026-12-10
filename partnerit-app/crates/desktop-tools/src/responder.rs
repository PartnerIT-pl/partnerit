//! The shape of the human's answer to a password question of a desktop connection. Each client has its own `Secret`
//! type (`partnerit_rdp::Secret`, `partnerit_vnc::Secret`: the client libraries must not depend on each other), so the answer is
//! generic over it.

use std::future::Future;
use std::pin::Pin;

/// The human's answer in the application's password window.
#[derive(Debug)]
pub enum PasswordAnswer<S> {
    Password(S),
    Cancel,
}

pub type PasswordFuture<S> = Pin<Box<dyn Future<Output = PasswordAnswer<S>> + Send>>;
