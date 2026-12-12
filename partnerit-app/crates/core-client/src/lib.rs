//! `partnerit-core-client`: the only crate that talks to the pseudo-terminals of PartnerIT (`partnerit-core/PROTOCOL.md`).
//!
//! * The program `partnerit-core` holds the pseudo-terminals itself and reaches them through an
//!   [`InProcessTransport`]: the same protocol over an in-memory stream, no second process.
//! * [`EnvPolicy`] is the allow-listed environment the programs of the terminals start with.
//! * [`Client`] is the typed API over one framed connection: terminals, `server.*`, shared attaches
//!   ([`AttachedTerminal`]) and events ([`EventStream`]).
//!
//! No SSH, agents, guards, UI or VT parsing here. The transport is behind [`Transport`].

pub mod attach;
pub mod client;
mod conn;
mod env;
pub mod error;
pub mod events;
pub mod frame;
pub mod transport;
pub mod types;

pub use attach::{AttachOptions, AttachedTerminal, CloseReason, Output, Repainter, Subscription};
pub use client::{Client, ClientOptions, OWNER_LABEL};
pub use error::{Error, Result, RpcError};
pub use env::EnvPolicy;
pub use events::{Event, EventFilter, EventStream, LostReason};
pub use transport::{Duplex, InProcessTransport, Transport};
pub use types::{HistoryPolicy, ReadResult, RunSpec, ServerStatus, Terminal};
