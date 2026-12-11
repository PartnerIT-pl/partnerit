//! Transport abstraction. The core is reached over a Unix socket on Linux and macOS and over a named pipe on Windows
//! (`partnerit-app/crates/pty/src/socket/`).

use std::future::Future;
use std::io;
#[cfg(unix)]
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

/// Named pipe transport (Windows): `\\.\pipe\<name>`.
///
/// With `server_pid` set, a connection is used only when the server end of the pipe belongs to that process
/// (`GetNamedPipeServerProcessId`): the core this application started. Together with the core's owner-only pipe it
/// takes the place of the Unix socket's private directory, which keeps other users from listening where the
/// application connects.
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct NamedPipeTransport {
    pub name: String,
    pub server_pid: Option<u32>,
}

/// How long [`NamedPipeTransport`] waits while every instance of the pipe is busy (another client is connecting).
#[cfg(windows)]
const BUSY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(windows)]
impl NamedPipeTransport {
    pub fn new(name: impl Into<String>, server_pid: Option<u32>) -> Self {
        NamedPipeTransport { name: name.into(), server_pid }
    }

    /// Opens the pipe once, without waiting: `NotFound` while nobody listens, `ERROR_PIPE_BUSY` (raw OS error 231)
    /// while every instance is taken, `PermissionDenied` when the server is not `server_pid`.
    pub(crate) fn open(&self) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        use std::os::windows::io::AsRawHandle;
        let client = tokio::net::windows::named_pipe::ClientOptions::new().open(&self.name)?;
        if let Some(want) = self.server_pid {
            let mut pid = 0u32;
            // SAFETY: a valid pipe handle owned by `client`.
            let ok = unsafe { windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId(client.as_raw_handle() as _, &mut pid) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if pid != want {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("the pipe {} is served by process {pid}, not by the core this application started ({want})", self.name),
                ));
            }
        }
        Ok(client)
    }
}

#[cfg(windows)]
pub(crate) const ERROR_PIPE_BUSY: i32 = windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32;

#[cfg(windows)]
impl Transport for NamedPipeTransport {
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<Duplex>> + Send + '_>> {
        Box::pin(async move {
            let end = tokio::time::Instant::now() + BUSY_WAIT;
            let client = loop {
                match self.open() {
                    Ok(c) => break c,
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tokio::time::Instant::now() < end => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    Err(e) => return Err(e),
                }
            };
            let (r, w) = tokio::io::split(client);
            Ok(Duplex { read: Box::new(r), write: Box::new(w) })
        })
    }
}
