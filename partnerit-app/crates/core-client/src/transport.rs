//! Transport abstraction. The core is reached over a Unix socket today; a Windows named pipe can be added later by
//! implementing [`Transport`] (not implemented here).

use std::future::Future;
use std::io;
// Windows: used only by Unix code (job-8vg.26).
#[cfg_attr(not(unix), allow(unused_imports))]
use std::path::PathBuf;
use std::pin::Pin;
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

/// Unix domain socket transport.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UnixTransport {
    pub path: PathBuf,
}

#[cfg(unix)]
impl UnixTransport {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        UnixTransport { path: path.into() }
    }
}

#[cfg(unix)]
impl Transport for UnixTransport {
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<Duplex>> + Send + '_>> {
        Box::pin(async move {
            let s = tokio::net::UnixStream::connect(&self.path).await?;
            let (r, w) = s.into_split();
            Ok(Duplex { read: Box::new(r), write: Box::new(w) })
        })
    }
}
