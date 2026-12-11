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
//! ([`Verified::welcome`]); the window opens its end with [`connect`].
//!
//! Both ends ([`CoreEnd`], [`WindowEnd`]) run over any `AsyncRead + AsyncWrite` (a Unix socket, a named pipe, ssh's
//! standard streams, a TLS stream, an RDP virtual channel) inside a tokio runtime, and depend on no window: the core
//! program, the window and a headless test client use them alike.

mod conn;
mod core;
mod flow;
pub mod frame;
mod handshake;
mod key;
mod msg;
mod sched;
mod stream;
mod window;

pub use crate::conn::{Log, Options, EVENTS_BACKLOG, MAX_VIEW_MESSAGE, TERMINAL_BACKLOG};
pub use crate::core::{Asked, Call, CoreEnd, OpenStream, OpenView, Reply, Request, Requests};
pub use crate::flow::WINDOW as CREDIT_WINDOW;
pub use crate::handshake::{
    connect, connect_stream, state_transport, window_handshake, Acceptor, AttemptLimits, Attempts, CoreConfig, CoreInfo, HandshakeError, Hello, Incoming,
    Resume, Stated, Transport, Verified, Welcome, Welcomed, WindowHello, WindowKeys, CORE_TIME_LIMIT, MAX_HANDSHAKE_MESSAGE, VERSION, WINDOW_TIME_LIMIT,
};
pub use crate::key::{WindowKey, WindowKeyPair};
pub use crate::msg::{Answer, CallError, CloseReason, EventItem, Lost, Question, QuestionEnded, QuestionEvent, StreamItem, ViewEvent, ViewItem, ViewMessage};
pub use crate::sched::{is_whole_picture, PIECE, VIEW_WINDOW};
pub use crate::stream::{ByteReceiver, ByteSender, ByteStream, CoreView, EventReceiver, FrameSender, PushError, WindowView};
pub use crate::window::{Questions, WindowEnd};
pub use partnerit_credentials::Secret;
