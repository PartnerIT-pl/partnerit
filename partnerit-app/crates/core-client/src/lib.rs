//! `partnerit-core-client`: the only crate that talks to the pseudo-terminals of PartnerIT (`partnerit-core/PROTOCOL.md`).
//!
//! * The program `partnerit-core` holds the pseudo-terminals itself and reaches them through an
//!   [`InProcessTransport`]: the same protocol over an in-memory stream, no second process.
//! * [`Launcher`] starts the pseudo-terminal server as a child of this process on a private socket ([`CoreProcess`])
//!   and ends it (environment from an allow-list); the libraries' integration tests use it.
//! * [`Client`] is the typed API over one framed connection: terminals, `server.*`, shared attaches
//!   ([`AttachedTerminal`]) and events ([`EventStream`]).
//!
//! No SSH, agents, guards, UI or VT parsing here. The transport is behind [`Transport`]: in the same process, a Unix
//! socket on Linux and macOS, a named pipe on Windows.

pub mod attach;
pub mod client;
mod conn;
pub mod error;
pub mod events;
pub mod frame;
pub mod launcher;
pub mod transport;
pub mod types;

pub use attach::{AttachOptions, AttachedTerminal, CloseReason, Output, Repainter, Subscription};
pub use client::{Client, ClientOptions, OWNER_LABEL};
pub use error::{Error, Result, RpcError};
pub use events::{Event, EventFilter, EventStream, LostReason};
pub use launcher::{bundled_file_name, CoreProcess, EnvPolicy, Launcher, LauncherConfig, StopReport};
#[cfg(windows)]
pub use transport::NamedPipeTransport;
#[cfg(unix)]
pub use transport::UnixTransport;
pub use transport::{Duplex, InProcessTransport, Transport};
pub use types::{HistoryPolicy, ReadResult, RunSpec, ServerStatus, Terminal};
