//! Transport abstraction. The pseudo-terminals are reached in the same process ([`InProcessTransport`]: the program
//! `partnerit-core` holds them itself).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

pub struct Duplex {
    pub read: BoxRead,
    pub write: BoxWrite,
}

pub trait Transport: Send + Sync + 'static {
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<Duplex>> + Send + '_>>;
}

/// The bytes one direction of an in-process stream may hold before the writer waits (the reader of each side takes
/// frames off at once, see `conn.rs`, so this only smooths bursts).
const IN_PROCESS_BUFFER: usize = 256 * 1024;

/// The far end of an in-process connection is handed to this function, which serves it (the pseudo-terminal library's
/// `Core::serve_connection` in `partnerit-core`).
pub type ServeFn = dyn Fn(Duplex) + Send + Sync;

/// A transport inside this process: every connect makes a pair of in-memory streams and hands the far end to the
/// serving function. No second process, no socket: the pseudo-terminals run in the same program as their client.
#[derive(Clone)]
pub struct InProcessTransport {
    serve: Arc<ServeFn>,
}

impl InProcessTransport {
    pub fn new(serve: impl Fn(Duplex) + Send + Sync + 'static) -> Self {
        InProcessTransport { serve: Arc::new(serve) }
    }
}

impl std::fmt::Debug for InProcessTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InProcessTransport")
    }
}

impl Transport for InProcessTransport {
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<Duplex>> + Send + '_>> {
        Box::pin(async move {
            let (near, far) = tokio::io::duplex(IN_PROCESS_BUFFER);
            let (fr, fw) = tokio::io::split(far);
            (self.serve)(Duplex { read: Box::new(fr), write: Box::new(fw) });
            let (nr, nw) = tokio::io::split(near);
            Ok(Duplex { read: Box::new(nr), write: Box::new(nw) })
        })
    }
}
