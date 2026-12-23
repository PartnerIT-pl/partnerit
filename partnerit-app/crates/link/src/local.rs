//! The window's side of the local transport: the link to the core of this account on this computer, over the core's
//! socket (a named pipe on Windows), with pairing by itself.
//!
//! The window checks the core by the socket's owner. On Linux and macOS the socket's directory and the process on the
//! other end must belong to this account. On Windows the pipe only this account can open (`partnerit_pipe`) must be
//! served by a process of this account. The window states the transport itself (`local`; the window is the accepting
//! side) and runs the handshake. When the core does not accept its key yet, it takes the pairing code from the code
//! file in the core's state directory (issuing one when there is none, as `partnerit-core pair` does) and pairs on a
//! second connection: the person types nothing. While another paired window is attached, the core asks that window to
//! confirm the pairing first.

use crate::conn::Options;
use crate::handshake::{connect_meant, pair_meant, state_transport, HandshakeError, Meant, Transport, Welcomed, WindowHello, WINDOW_TIME_LIMIT};
use crate::pairing::{CodeFile, PAIRING_TIME_LIMIT};
use crate::window::{Questions, WindowEnd};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite};

/// The refusal of a socket that is not this account's own.
fn foreign(what: &str) -> HandshakeError {
    HandshakeError::Refused { code: "foreign_core".into(), message: format!("{what} does not belong to this account, so it is not this account's core") }
}

/// Connects to the core's socket after checking that its directory is this account's and private (no access for the
/// group or others), and that the process listening on it runs as this account.
#[cfg(unix)]
pub(crate) async fn open(socket: &Path) -> Result<tokio::net::UnixStream, HandshakeError> {
    use crate::start::euid;
    use std::os::unix::fs::MetadataExt;
    let dir = socket.parent().ok_or_else(|| foreign("the socket's directory"))?;
    let meta = std::fs::metadata(dir).map_err(HandshakeError::Io)?;
    if meta.uid() != euid() || meta.mode() & 0o077 != 0 {
        return Err(foreign("the socket's directory"));
    }
    let stream = tokio::net::UnixStream::connect(socket).await.map_err(HandshakeError::Io)?;
    let peer = stream.peer_cred().map_err(HandshakeError::Io)?;
    if peer.uid() != euid() {
        return Err(foreign("the process on the core's socket"));
    }
    Ok(stream)
}

/// Connects to the core's named pipe after checking that the process serving it runs as this account.
#[cfg(windows)]
pub(crate) async fn open(pipe: &Path) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, HandshakeError> {
    let name = pipe.to_str().filter(|n| partnerit_pipe::check_name(n).is_ok()).ok_or_else(|| foreign("the core's pipe"))?;
    match partnerit_pipe::connect(name).await {
        Ok((client, _pid)) => Ok(client),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(foreign("the process on the core's pipe")),
        Err(e) => Err(HandshakeError::Io(e)),
    }
}

/// The two halves of a connection to the core, the transport stated on it.
async fn opened(socket: &Path) -> Result<(impl AsyncRead + Unpin + Send + 'static, impl AsyncWrite + Unpin + Send + 'static), HandshakeError> {
    #[cfg(unix)]
    let (r, mut w) = open(socket).await?.into_split();
    #[cfg(windows)]
    let (r, mut w) = tokio::io::split(open(socket).await?);
    state_transport(&mut w, Transport::Local).await.map_err(HandshakeError::Io)?;
    Ok((r, w))
}

/// The link to the account's core on `socket`; when the core does not accept the window's key yet, pairs with the code
/// file in `pairing_dir` first (see the module; [`crate::Attached::pairing_dir`]). [`Welcomed::paired`] says whether it
/// did.
pub async fn link_local(socket: &Path, pairing_dir: &Path, hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let (r, w) = opened(socket).await?;
    match connect_meant(r, w, hello, Meant::Over(Transport::Local), &[], WINDOW_TIME_LIMIT, opts.clone()).await {
        Err(e) if e.code() == "window_key_not_accepted" => {}
        other => return other,
    }
    let code = CodeFile::automatic_in_dir(pairing_dir).current_or_issue().map_err(|_| HandshakeError::PairingUnavailable)?;
    let (r, w) = opened(socket).await?;
    pair_meant(r, w, hello, &code, Meant::Over(Transport::Local), &[], PAIRING_TIME_LIMIT, opts).await
}

/// The link to the account's core on `socket` for a window whose key the core accepted before: it never pairs, so a key
/// revoked in the meantime ends in `window_key_not_accepted` instead of a new pairing. The window reconnects this way
/// after a link broke.
pub async fn link_local_paired_only(socket: &Path, hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let (r, w) = opened(socket).await?;
    connect_meant(r, w, hello, Meant::Over(Transport::Local), &[], WINDOW_TIME_LIMIT, opts).await
}
