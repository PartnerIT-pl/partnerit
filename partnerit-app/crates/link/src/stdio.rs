//! The core's side of the SSH transport: `partnerit-core stdio` copies frames between its standard streams (the
//! `ssh` session of a window, which `sshd` connected to them) and the socket of the account's core.
//!
//! The program has already attached to the core or started it ([`crate::attach_or_start`]); [`proxy`] connects to the
//! socket the lock names, with the same checks the window makes of a local core (the socket's directory and the
//! process on it belong to this account), states the transport `ssh` as the first frame (the window cannot choose the
//! label, [`crate::state_transport`]; with `--x11` the statement also carries the login's forwarded `DISPLAY` and the
//! cookie file's path, [`crate::state_ssh_with_x11`]) and then passes bytes both ways without reading them. The window key still
//! authenticates the window: the account's `sshd` login is the transport's proof, not the link's.
//!
//! **Pairing in the same login.** The window's first link runs `partnerit-core stdio --pair-for <window key>`: when
//! the account's core does not accept that key yet, the program takes the core's pairing code (the valid one, or a new
//! one) and writes it to the window as one message before any byte of the core ([`offer_pairing_code`]); the window
//! then pairs in this same link. The SSH login is the proof for the first pairing, so the person answers `ssh`'s
//! questions once. Without `--pair-for` (a link after a break) nothing comes before the core's bytes.
//!
//! The streams carry nothing but frames: no banner and no text on the output, so a program may write its diagnostics
//! to the error stream only.

pub use crate::handshake::{offer_pairing_code, PairingOffer};
use crate::handshake::{state_ssh_with_x11, state_transport, Transport};
use std::io;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Links `input` and `output` to the core listening on `socket` until either side ends. The core's end of the link
/// closes when the input does (the window's `ssh` ended), and the output ends when the core closes the link.
///
/// `x11`: `None` when the window forwards no X11 (`partnerit-core stdio` without `--x11`): the statement carries no X11
/// values, whatever this process's environment has. `Some(values)` when it does: the values `ssh` set up for this login
/// ([`crate::x11_from_env`]; empty when forwarding brought no `DISPLAY`), which the core gives to the person's
/// terminals opened from this link only.
pub async fn proxy<R, W>(socket: &Path, mut input: R, mut output: W, x11: Option<&[(String, String)]>) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let stream = crate::local::open(socket).await.map_err(|e| io::Error::other(e.to_string()))?;
    let (mut from_core, mut to_core) = stream.into_split();
    match x11 {
        Some(values) => state_ssh_with_x11(&mut to_core, values).await?,
        None => state_transport(&mut to_core, Transport::Ssh).await?,
    }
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
