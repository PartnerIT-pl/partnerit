//! The VNC client compiled into the application, on the `vnc-rs` crate (work package 3.1).
//!
//! A library only: the `tmux_vnc_*` tools, the view in the window and the SSH tunnel are built on top of it later.
//!
//! - [`connect`] (or [`Manager::connect`]): TCP to a loopback address (see below), the RFB handshake, the password from
//!   the caller's [`CredentialSource`] when the server asks, then a [`Session`] whose task owns the connection.
//!   Failures are a closed [`ConnectError`].
//! - Image: [`Session::frame`] (the whole desktop, RGBA), [`Session::damage`] (damaged regions, bounded memory),
//!   [`Session::pointer`] (the cursor shape). A desktop size change by the server is followed ([`Event::Resized`]).
//! - Input: pointer, wheel, keys by X11 keysym, text, [`Combo`] key combinations, [`Session::release_all`],
//!   [`Session::pause_input`].
//! - Clipboard: text both ways, held by the library, with a size limit.
//! - Lifecycle: [`Session::disconnect`], [`Manager::end_all`], [`EndReason`] for a session that ends on its own,
//!   [`SessionObserver`] for events. Reconnecting is the caller's decision.
//!
//! # Not encrypted
//!
//! VNC authentication and the VNC session are **not encrypted**. VNC authentication sends a DES-encrypted response to
//! a challenge keyed by the first 8 bytes of the password: it keeps the password off the wire in clear and nothing
//! else; everything on the desktop (and every key typed, including passwords) crosses the network readable, and the
//! scheme is weak by modern standards. It must not be described as secure. Therefore [`connect`] refuses any target
//! that is not a literal loopback address ([`Target::is_loopback`]) with [`ConnectError::UnencryptedRefused`], before
//! any network traffic, unless [`ConnectOptions::allow_unencrypted`] is set. The intended use is an SSH tunnel; on
//! Unix its local end is a Unix stream socket in the application's private directory, reached with [`connect_unix`]
//! (job-rrg.3), and on Windows a loopback port. A name never counts as loopback.
//!
//! # What `vnc-rs` 0.6.1 does and does not do
//!
//! - Security types: None, VNC authentication, Apple Remote Desktop (account name and password). Not supported:
//!   VeNCrypt, TLS, RSA-AES, SASL, Ultra and the like. A server that offers only those fails with
//!   [`ConnectError::NoSupportedSecurity`], which names what it offered. Many administrators' servers (TigerVNC with
//!   its default `SecurityTypes`, RealVNC) offer VNC authentication too and work; servers set to VeNCrypt or TLS only
//!   do not.
//! - Encodings: Tight (without JPEG), ZRLE, CopyRect, Raw, plus the cursor and desktop-size pseudo-encodings. No
//!   Hextile, RRE, JPEG, H.264.
//! - Clipboard: classic cut text only (Latin-1 by the protocol, no extended clipboard). `vnc-rs` sends a Rust string as
//!   its UTF-8 bytes and decodes the server's bytes as UTF-8 with replacement, so only ASCII is exact both ways:
//!   [`Session::set_clipboard_text`] sends every other character as `?` and returns the count
//!   ([`ClipboardSent::replaced`]), and a received text with bytes above ASCII has [`ClipboardText::lossy`] set. A
//!   server text above 1 MiB ends the session inside `vnc-rs`.
//! - Cursor: the shape is reported. The server's pointer position is not (only the last position this client sent
//!   is). Because the shape is advertised, the server stops drawing the pointer into the framebuffer, so screenshots
//!   do not show it.
//! - Why a session ended: `vnc-rs` does not tell a connection closed by the server from a network failure
//!   ([`EndReason::ConnectionClosed`]).
//! - The desktop cannot be resized by the client in this library (`vnc-rs` can; it is not exposed).
//!
//! # Credentials
//!
//! The password is asked for when the server wants it (for an Apple Remote Desktop server, which `vnc-rs` needs to be
//! given the account before the handshake, right after the server's version string), held in a [`Secret`] (zeroed on
//! drop) and handed to `vnc-rs` as one `String`. Where copies exist, and for how long:
//! - `vnc-rs` keeps that `String` in a local variable of its handshake until the server's security result has been read
//!   (one network round trip) and then frees it without zeroing: a freed, not zeroed copy on the heap. It also derives
//!   an 8-byte DES key from it, in a struct dropped at the same moment, not zeroed;
//! - for Apple Remote Desktop with an account name, `vnc-rs` keeps the account name and the password in its connector
//!   until the exchange has run, and drops them without zeroing;
//! - this crate's `Secret` is zeroed when the handshake step that used it ends or the attempt fails;
//! - no password is written to the log by this crate or by `vnc-rs` (the integration test scans every line at TRACE).
//!   `vnc-rs` does log the *clipboard text* the server sends, at TRACE.
//!
//! Classic VNC authentication uses only the first 8 bytes of the password. That is not hidden: [`ConnectInfo`] says
//! the server used [`Security::VncAuth`] and [`ConnectInfo::password_truncated`] says whether the password was longer.
//!
//! # Platforms
//!
//! No platform-specific code: Linux, Windows and macOS. Only Linux was built and tested here (the Windows and macOS
//! targets are not installed on the build machine).

mod connect;
mod credentials;
mod error;
pub mod keys;
mod local_owner;
mod manager;
mod session;
mod target;
mod wire;

#[cfg(unix)]
pub use connect::connect_unix;
pub use connect::{connect, connect_stream, ConnectInfo, ConnectOptions, Security};
pub use credentials::{CredentialAnswer, CredentialFuture, CredentialKind, CredentialRequest, CredentialSource, Credentials};
pub use error::{security_type_name, ConnectError, EndReason, SessionError, Stage};
pub use keys::{char_keysym, text_events, Combo, InputEvent, Key, Modifier, MouseButton};
pub use manager::{Event, Manager, NoObserver, SessionObserver};
pub use partnerit_credentials::Secret;
pub use session::{
    live_session_tasks, ClipboardSent, ClipboardText, CursorShape, DamageStream, Frame, FrameUpdate, PointerState, Region,
    Session, DEFAULT_CLIPBOARD_LIMIT,
};
pub use target::{InvalidTarget, Target, DEFAULT_PORT};
