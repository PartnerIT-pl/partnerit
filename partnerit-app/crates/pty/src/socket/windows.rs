//! The listening endpoint on Windows: a named pipe, `\\.\pipe\<name>`, that only this user can open, and only from
//! this machine (`partnerit_pipe`, whose documentation gives the rules: an owner-only DACL, remote clients rejected,
//! the first instance or nothing, and only clients whose process runs as this user). The core chooses a new name with
//! 128 random bits at every start (`partnerit_pipe::random_name`).
//!
//! A named pipe is not a file: it goes away with its last handle, so there is nothing to remove at exit and the guard
//! does nothing.

use std::io;
use std::path::Path;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::NamedPipeServer;

pub type Reader = ReadHalf<NamedPipeServer>;
pub type Writer = WriteHalf<NamedPipeServer>;

/// Nothing to clean up (see the module documentation).
pub struct SocketGuard;

/// The pipe the core serves on.
pub struct Listener(partnerit_pipe::Listener);

/// Creates the pipe `name` (`\\.\pipe\...`) for this user only. A name that any process already uses is refused.
pub fn bind_private(name: &Path) -> Result<(Listener, SocketGuard), String> {
    let name = name.to_str().ok_or("the pipe name is not valid Unicode")?;
    let listener = partnerit_pipe::Listener::bind(name).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists | io::ErrorKind::InvalidInput => e.to_string(),
        _ => format!("cannot listen on {name}: {e}"),
    })?;
    Ok((Listener(listener), SocketGuard))
}

impl Listener {
    /// The next client of this user, as its two halves.
    pub async fn accept(&mut self) -> io::Result<(Reader, Writer)> {
        let (pipe, _pid) = self.0.accept().await?;
        Ok(tokio::io::split(pipe))
    }
}
