//! The core's side of the SSH transport: `partnerit-core stdio` copies frames between its standard streams (the
//! `ssh` session of a window, which `sshd` connected to them) and the socket of the account's core.
//!
//! The program has already attached to the core or started it ([`crate::attach_or_start`]); [`proxy`] connects to the
//! socket the lock names, with the same checks the window makes of a local core (the socket's directory and the
//! process on it belong to this account), states the transport `ssh` as the first frame (the window cannot choose the
//! label, [`crate::state_transport`]) and then passes bytes both ways without reading them. The window key still
//! authenticates the window: the account's `sshd` login is the transport's proof, not the link's.
//!
//! The streams carry nothing but frames: no banner and no text on the output, so a program may write its diagnostics
//! to the error stream only.

use crate::handshake::{state_transport, Transport};
use std::io;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Links `input` and `output` to the core listening on `socket` until either side ends. The core's end of the link
/// closes when the input does (the window's `ssh` ended), and the output ends when the core closes the link.
pub async fn proxy<R, W>(socket: &Path, mut input: R, mut output: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let stream = crate::local::open(socket).await.map_err(|e| io::Error::other(e.to_string()))?;
    let (mut from_core, mut to_core) = stream.into_split();
    state_transport(&mut to_core, Transport::Ssh).await?;
    let up = async {
        let r = tokio::io::copy(&mut input, &mut to_core).await;
        let _ = to_core.shutdown().await;
        r
    };
    let down = async {
        let r = tokio::io::copy(&mut from_core, &mut output).await;
        let _ = output.flush().await;
        r
    };
    tokio::pin!(up, down);
    // The first end to finish ends the link: a window that went away leaves nothing to carry, and a core that closed
    // the link has nothing more to say.
    tokio::select! {
        r = &mut up => r.map(|_| ()),
        r = &mut down => r.map(|_| ()),
    }
}
