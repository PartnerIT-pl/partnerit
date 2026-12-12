//! The window's side of the local transport: the link to the core of this account on this computer, over the core's
//! socket, with pairing by itself.
//!
//! The window checks the core by the socket's owner: the socket's directory and the process on the other end must
//! belong to this account. It states the transport itself (`local`; the window is the accepting side) and runs the
//! handshake. When the core does not accept its key yet, it takes the pairing code from the code file next to the
//! socket (issuing one when there is none, as `partnerit-core pair` does) and pairs on a second connection: the person
//! types nothing. While another paired window is attached, the core asks that window to confirm the pairing first.

use crate::conn::Options;
use crate::handshake::{connect, pair, state_transport, HandshakeError, Transport, Welcomed, WindowHello, WINDOW_TIME_LIMIT};
use crate::pairing::{CodeFile, PAIRING_TIME_LIMIT};
use crate::window::{Questions, WindowEnd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use tokio::net::UnixStream;

/// The refusal of a socket that is not this account's own.
fn foreign(what: &str) -> HandshakeError {
    HandshakeError::Refused { code: "foreign_core".into(), message: format!("{what} does not belong to this account, so it is not this account's core") }
}

use crate::start::euid;

/// Connects to the core's socket after checking that its directory is this account's and private (no access for the
/// group or others), and that the process listening on it runs as this account.
pub(crate) async fn open(socket: &Path) -> Result<UnixStream, HandshakeError> {
    let dir = socket.parent().ok_or_else(|| foreign("the socket's directory"))?;
    let meta = std::fs::metadata(dir).map_err(HandshakeError::Io)?;
    if meta.uid() != euid() || meta.mode() & 0o077 != 0 {
        return Err(foreign("the socket's directory"));
    }
    let stream = UnixStream::connect(socket).await.map_err(HandshakeError::Io)?;
    let peer = stream.peer_cred().map_err(HandshakeError::Io)?;
    if peer.uid() != euid() {
        return Err(foreign("the process on the core's socket"));
    }
    Ok(stream)
}

/// The link to the account's core on `socket`; when the core does not accept the window's key yet, pairs first (see
/// the module). [`Welcomed::paired`] says whether it did.
pub async fn link_local(socket: &Path, hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let (r, mut w) = open(socket).await?.into_split();
    state_transport(&mut w, Transport::Local).await.map_err(HandshakeError::Io)?;
    match connect(r, w, hello, &[], WINDOW_TIME_LIMIT, opts.clone()).await {
        Err(e) if e.code() == "window_key_not_accepted" => {}
        other => return other,
    }
    let dir = socket.parent().expect("checked by open");
    let code = CodeFile::in_dir(dir).current_or_issue().map_err(|_| HandshakeError::PairingUnavailable)?;
    let (r, mut w) = open(socket).await?.into_split();
    state_transport(&mut w, Transport::Local).await.map_err(HandshakeError::Io)?;
    pair(r, w, hello, &code, &[], PAIRING_TIME_LIMIT, opts).await
}

/// The link to the account's core on `socket` for a window whose key the core accepted before: it never pairs, so a key
/// revoked in the meantime ends in `window_key_not_accepted` instead of a new pairing. The window reconnects this way
/// after a link broke.
pub async fn link_local_paired_only(socket: &Path, hello: &WindowHello<'_>, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let (r, mut w) = open(socket).await?.into_split();
    state_transport(&mut w, Transport::Local).await.map_err(HandshakeError::Io)?;
    connect(r, w, hello, &[], WINDOW_TIME_LIMIT, opts).await
}
