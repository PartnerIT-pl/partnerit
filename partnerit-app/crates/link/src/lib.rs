//! `partnerit-link`: everything a PartnerIT window and a partnerit-core exchange over one byte stream, for both ends.
//!
//! The protocol is in `PROTOCOL.md` next to this crate. One link carries five classes of traffic in the framed
//! format of the pseudo-terminal protocol (`[u32 channel][u8 kind][u32 length][payload]`, JSON-RPC on channel 0):
//! 1. **commands**: `ui.call {command, args}`, answered with the result or the `ApiError` ([`WindowEnd::call`],
//!    [`Request::Call`]);
//! 2. **events**: `ui.subscribe`, one channel of JSON lines with `seq` and a `missed` line ([`CoreEnd::emit`],
//!    [`EventReceiver`]);
//! 3. **byte streams**: terminal attaches (paint first, then live bytes) and relays, metered by CREDIT
//!    ([`ByteStream`]);
//! 4. **frame streams**: desktop views, at most [`VIEW_WINDOW`] binary messages unacknowledged, the latest whole
//!    picture replacing unsent ones ([`CoreView`], [`WindowView`]);
//! 5. **questions**: `question`, `answer`, `withdrawn`; an answer's value is a [`Secret`] ([`CoreEnd::ask`],
//!    [`WindowEnd::answer`]).
//!
//! Scheduling: channel 0, CREDIT and ACK go first, then terminal, relay and event bytes, then frames (`PROTOCOL.md`,
//! section 6).
//!
//! Every link opens with a handshake (`PROTOCOL.md`, section 2): the accepting side states the transport
//! ([`state_transport`]), the window sends its hello and signs the core's nonce, its instance id and the transport's
//! binding value with its window key ([`WindowKeyPair`]), and the core checks the version, the signature and whether it
//! accepts the key ([`Acceptor::accept`], [`WindowKeys`]). The core's end exists only after that
//! ([`Verified::welcome`]); the window opens its end with [`connect`]. A window whose key the core does not accept yet
//! pairs in the same handshake by proving a one-time code ([`pair`], [`pairing`]); on the local transport
//! [`link_local`] does that by itself.
//!
//! With the `wss` feature, module `wss` carries a link over TLS and WebSocket: the core's own certificate authority
//! and its side of a connection the front listener hands over, the binding value from the TLS exporter, and the
//! window's client that trusts only the authority it pinned when it paired with a typed code.
//!
//! Over SSH the window runs the system `ssh` to the jumphost ([`process`]: the command, pairing over the SSH login, the
//! process's end with the link) and `partnerit-core stdio` copies the link between its standard streams and the account's
//! core ([`stdio`]).
//!
//! One core runs per account, started on demand: the core holds a lock that names its socket ([`CoreLock`]), and an
//! accepting side attaches to that core or starts it detached ([`attach_or_start`], module [`start`]).
//!
//! The window side also runs the login view's proxy ([`RelayProxy`]): an HTTP proxy on `127.0.0.1` whose only way out is
//! `relay.open {"target":"server"}` on the link, for the one server authority.
//!
//! The window side also keeps the window key: one Ed25519 pair per window installation, made at first use, its secret
//! half in the workstation's key store ([`WindowKeyPair::load_or_create`], [`WindowKeyStore`]).
//!
//! The local transport runs over the core's private Unix socket, or on Windows over its named pipe that only the
//! account can open (`partnerit_pipe`).
//!
//! Both ends ([`CoreEnd`], [`WindowEnd`]) run over any `AsyncRead + AsyncWrite` (a Unix socket, a named pipe, ssh's
//! standard streams, a TLS stream, an RDP virtual channel) inside a tokio runtime, and depend on no window: the core
//! program, the window and a headless test client use them alike.

pub mod answer;
mod conn;
mod core;
pub mod early;
#[cfg(feature = "test-fence")]
pub mod fence;
pub mod files;
mod flow;
pub mod frame;
mod handshake;
mod key;
mod local;
#[cfg(unix)]
pub mod login_path;
mod msg;
mod pace;
pub mod pairing;
pub mod process;
mod relay_proxy;
mod sched;
pub mod start;
#[cfg(unix)]
pub mod stdio;
mod stream;
mod tcp;
mod window;
#[cfg(feature = "wss")]
pub mod wss;

pub use crate::conn::{CLOSE_TIME_LIMIT, EventSeq, Log, Options, EVENTS_BACKLOG, LINK_QUALITY_EVENT, MAX_VIEW_MESSAGE, TERMINAL_BACKLOG};
pub use crate::core::{Asked, Call, CoreEnd, OpenStream, OpenView, Reply, Request, Requests};
pub use crate::flow::WINDOW as CREDIT_WINDOW;
pub use crate::handshake::{
    connect, connect_meant, connect_stream, pair, pair_meant, pair_stream, state_ssh_with_x11, state_transport, x11_from_env, window_handshake, window_pairing_handshake, Acceptor, AttemptLimits, Attempts, CoreConfig,
    CoreInfo, HandshakeError, Hello, Incoming, KeyChange, Meant, Opening, Resume, Shown, Stated, Transport, Verified, Welcome, Welcomed, WindowHello, WindowKeys, CORE_TIME_LIMIT,
    MAX_CAPABILITIES, MAX_HANDSHAKE_MESSAGE, MAX_KEY_CHANGES, MIN_PROTOCOL, PROTOCOL, BUILD, VERSION, WINDOW_TIME_LIMIT, mismatch_core_version, mismatch_update, Protocols, Side,
};
pub use crate::key::{delegation_message, DelegationSignature, WindowKey, WindowKeyPair, WindowKeyStore, DELEGATION_V1};
pub use crate::local::{link_local, link_local_paired_only};
pub use crate::start::{attach_or_start, Attached, CoreLock, Places};
pub use crate::pairing::{CodeFile, PairingCode};
pub use crate::relay_proxy::{ProxyDecision, ProxyLog, ProxyTexts, RelayProxy, MAX_HEAD as PROXY_MAX_HEAD};
pub use crate::msg::{Answer, CallError, CloseReason, Closing, EventItem, Lost, Question, QuestionEnded, QuestionEvent, StreamItem, ViewEvent, ViewItem, ViewMessage};
pub use crate::pace::{LinkQuality, MIN_FRAME_WINDOW, PING_EVERY, QUEUE_TIME, TARGET};
pub use crate::sched::{is_whole_picture, COMPRESS_MIN, PIECE, VIEW_WINDOW};
pub use crate::tcp::{tune_tcp, NOTSENT_LOWAT};
pub use crate::stream::{ByteReceiver, ByteSender, ByteStream, CoreView, EventReceiver, FrameSender, PushError, ViewEvents, WindowView};
pub use crate::window::{Questions, WindowEnd};
pub use partnerit_credentials::Secret;
