//! The RDP client compiled into the application, on the IronRDP crates (work package 2.1; spike: `docs/spikes/rdp.md`).
//!
//! A library only: the PowerShell worker, the MCP tools and the view in the window are built on top of it later.
//!
//! - [`connect`] (or [`Manager::connect`]): TCP, X.224, TLS with the application's own certificate verifier
//!   ([`TrustDecision`]), the credentials from the caller's [`CredentialSource`], NLA (CredSSP) when the server offers
//!   it, then a [`Session`] whose task owns the connection. Failures are a closed [`ConnectError`].
//! - Image: [`Session::frame`] (the whole desktop), [`Session::damage`] (damaged regions, bounded memory),
//!   [`Session::resize`] (Display Control), [`Session::pointer`] (shape and position).
//! - Input: mouse, wheel, keys by scan code, Unicode text, [`Combo`] key combinations, [`Session::release_all`].
//! - The Run box: [`type_into_run_box`] starts a line through Win+R, typing only what the picture proves to arrive there.
//! - Clipboard: text both ways, held by the library, with a size limit.
//! - Drive: a directory as a drive in the session ([`DriveOptions`]), confined to that directory, optionally read-only.
//! - The link channel: the dynamic virtual channel [`LINK_CHANNEL`] that carries a window's link to a core in the
//!   session ([`ConnectOptions::link_channel`], [`Session::link_stream`]), and a connection without the picture
//!   ([`ConnectOptions::suppress_graphics`], [`Session::suppress`]).
//! - Lifecycle: [`Session::disconnect`], [`Manager::end_all`], [`EndReason`] for a session that ends on its own,
//!   [`SessionObserver`] for events. Reconnecting is the caller's decision.
//!
//! # Image codecs
//!
//! Supported: bitmap updates (interleaved RLE, planar, the RDP 6 bitmap stream), RemoteFX surface commands (option
//! [`ConnectOptions::remotefx`]), and, with [`ConnectOptions::graphics_pipeline`], the graphics pipeline without H.264
//! (the codecs `ironrdp-egfx` decodes itself: uncompressed, planar, ClearCodec, progressive RemoteFX; seen on Windows 11
//! in the spike). Not supported: H.264 (AVC420, AVC444) — no decoder is configured, so the client does not advertise
//! it and the server does not use it; NSCodec; audio playback (the sound channel is advertised with a no-op backend,
//! only because Windows needs it for drive redirection).
//!
//! # Credentials
//!
//! The password is asked for after the certificate is trusted, held in a [`Secret`] (zeroed on drop) for the length of
//! [`connect`] (an automatic retry reuses it) and handed to IronRDP as a `String` in `ClientConnector::config`. Where
//! IronRDP 0.12 keeps copies, and for how long:
//! - `ClientConnector::config.credentials`: zeroed by this crate right after the Client Info PDU has been sent (before
//!   the connector clones its configuration for the capability exchange and the reactivation factory, which therefore
//!   hold an empty password), and on every error or timeout path;
//! - with NLA, `CredsspSequence::init` receives a clone of the credentials; it builds sspi's `AuthIdentity` (whose
//!   password is sspi's `Secret`, zeroed on drop when the sequence ends) and drops the clone without zeroing it, inside
//!   the call: a freed, not zeroed copy on the heap;
//! - the Client Info PDU (both with and without NLA, as IronRDP sends the configured password there): the connector
//!   builds a `ClientInfo` value with a copy of the password, encodes it and drops it without zeroing, inside the step:
//!   another freed, not zeroed copy. The encoded PDU in this crate's write buffer is zeroed after it was sent;
//! - CredSSP's write buffer (TSRequest messages, the credentials only encrypted) is zeroed after CredSSP;
//! - TLS: after the handshake, rustls encrypts the written data into its own records at once; it does not keep the
//!   plaintext.
//!
//! The password is never logged by this crate; the integration test scans every log line, IronRDP's included, for it.
//! Do not enable DEBUG logging for `ironrdp_rdpdr_native`: it logs file data. Nor for `sspi`: at DEBUG, sspi 0.23 logs
//! the input of `encrypt_message`, which in CredSSP is the plaintext TSCredentials, the password included (seen
//! against Windows 11 on 2026-12-11, job-yd4.3). The application installs no tracing subscriber.
//!
//! A sign-in with a Microsoft Entra account ([`connect_entra`], module [`entra`]) has no password. Its access token is a
//! [`Secret`] bound to a key made for that sign-in; the connector builds one freed, not zeroed copy of the signed assertion
//! while it encodes it, and this crate zeroes the write buffer after it was sent.
//!
//! # Platforms
//!
//! Linux, Windows and macOS. Only Linux was built and tested here (the Windows and macOS targets are not installed on
//! the build machine); the Windows drive backend is selected by `cfg(windows)` and was not exercised. `TCP_USER_TIMEOUT`
//! is set on Linux only.

mod clipboard;
mod connect;
mod credentials;
mod drive;
pub mod entra;
mod error;
mod input;
mod limits;
mod link;
mod manager;
mod run_box;
mod session;
mod target;
mod tls;
mod trust;

pub use clipboard::DEFAULT_CLIPBOARD_LIMIT;
pub use connect::{connect, connect_entra, ConnectInfo, ConnectOptions, Security};
pub use credentials::{CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Credentials};
pub use drive::{DriveOptions, DriveStatus, DEFAULT_DRIVE_NAME};
pub use error::{AccountProblem, AuthEvidence, ConnectError, EndReason, LogonNotice, SessionError, Stage};
pub use input::{us_scancode, Combo, InputEvent, Key, Modifier, MouseButton, Scancode, TextMode};
pub use link::{LINK_CHANNEL, LINK_MESSAGE_MAX};
pub use manager::{Event, Manager, NoObserver, SessionObserver};
pub use partnerit_credentials::Secret;
pub use run_box::{type_into_run_box, RunBoxError};
pub use session::{
    live_session_tasks, DamageStream, Frame, FrameUpdate, Hand, Liveness, PointerShape, PointerState, Readiness, Region, Session, TYPE_DELAY,
};
pub use target::{InvalidTarget, Target, DEFAULT_PORT};
pub use tls::{EntraDevice, Fingerprint};
pub use trust::{FileTrust, KnownDevice, KnownHostsFile, TrustAnswer, TrustDecision, TrustFuture, TrustOutcome, TrustQuestion};
