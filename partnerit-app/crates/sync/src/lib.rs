//! Synchronisation transport of the desktop application: a local queue and an uploader towards the server's
//! `POST /api/sync/batch`. This crate only moves items; the producers (the audit log, Beads, the incident store, the
//! knowledge base) call [`Queue::enqueue`], and the window runs an [`Uploader`] on a thread it owns.
//!
//! # Wire format (version 1)
//!
//! One stream per request. Numbers are assigned by the queue, per stream, from 1, one after another.
//!
//! ```text
//! POST /api/sync/batch          Authorization: Bearer <access token>
//! {"v":1,"stream":"incidents","items":[{"number":1,"sha256":"<hex of the payload text>","payload":{"incident_id":"inc-1"}}]}
//!
//! 200 {"v":1,"stream":"incidents","acked":1,"results":[{"number":1,"status":"stored"}],"chain_breaks":[]}
//! 409 {"error":"gap","expected":6,"acked":5}          the batch starts beyond the next number; nothing was stored
//! 401 {"error":"device_revoked"|"user_disabled"|"invalid_token"|"missing_token"|"unknown_device"}
//! 413 {"error":"batch_too_large"|"item_too_large"|"request_too_large"}
//! 429 {"error":"rate_limited"} with Retry-After
//! GET /api/sync/state   ->   {"v":1,"streams":{"audit":{"acked":0},"beads":{"acked":0},"incidents":{"acked":1},"kb":{"acked":0},"registry":{"acked":0}}}
//! ```
//!
//! What each stream's payload must carry is listed in the server's `server/lib/sync.ts` (`indexOf`): `beads` needs
//! `database_id` (and `seq`, and `kind: "snapshot"` for a full export), `incidents` needs `incident_id`, `kb` needs
//! `system_id` and `fact_id` or `document_id`, `audit` is the audit record (`prev`, `hash`, `device`, `seq`, ...).
//! Payloads must already be redacted: the server refuses an obvious private key block or token field. `registry` needs
//! `kind` and `host_id` or `system_id` (the registry of hosts and systems, see `partnerit-feed`).
//!
//! The download side (a device asks which systems hold a host, and downloads one system's description) is
//! [`RegistryClient`]; its wire format is in the `registry` module.

mod error;
mod queue;
mod registry;
mod token;
mod transport;
mod uploader;

pub use error::{Error, Result};
pub use queue::{QueuedItem, Queue, Rewind, Stream, StreamCounts, MAX_ITEM_BYTES};
pub use registry::{
    DescriptionPages, FactPage, LookupAnswer, LookupCluster, LookupRequest, MatchedHost, Named, RegistryClient, RemoteAccessDeletion, RemoteAgentFact, RemoteFact, RemoteHost, RemoteNote, RemoteSystem, SeenBy,
    SystemDescription, SystemHeader, WireDeletedWorkspace, WireFingerprint, WireSystemWorkspace, WireWorkspace, WorkspacesAnswer, AGENT_FACTS_MAX_PAGE, FACTS_MAX_PAGE, LOOKUP_MAX_FINGERPRINTS, NOTES_MAX_PAGE,
};
pub use token::TokenSource;
pub use transport::{Answer, DeletedSystem, HttpTransport, ItemAnswer, ServerState, Transport, TransportError};
pub use uploader::{backoff_delay, Config, Control, Event, Halt, RunEnd, State, Status, StreamStatus, Uploader};
