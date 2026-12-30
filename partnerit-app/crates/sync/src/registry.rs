//! The download side of the registry: a device asks the server which systems of the organisation hold a host with
//! given fingerprints, and downloads the description of one system. Version 1 of the wire, both requests
//! authenticated like the intake (`Authorization: Bearer <access token>` of a registered device).
//!
//! ```text
//! POST /api/sync/registry/lookup
//! {"v":1,"fingerprints":[{"kind":"ssh-host-key","value":"SHA256:..."}],"machine_name":"web01"}
//!   the kinds are `ssh-host-key`, `rdp-certificate` (a machine), `k8s-cluster` (a cluster) and `cloud-account` (a cloud account); a
//!   fingerprint finds only a record of its own kind. A cluster whose UID could not be read has none: it is asked about with
//!   {"v":1,"cluster":{"address":"api.example.test:6443","authority":"SHA256:..."}} (both together; an address alone decides nothing)
//! 200 {"v":1,"systems":[{"system_id","name","prefix","areas","collision",
//!       "hosts":[{"host_id","record_kind","provider","machine_name","same_machine_name","matched":[{"kind","value"}],"matched_by",
//!                 "last_seen_at","last_seen_by":{"user":{"id","name"},"device":{"id","name"}}}]}]}
//!   `record_kind` is `host`, `cluster` or `cloud_account`; `matched_by` is `fingerprint` or `address_and_authority` (a candidate: the
//!   cluster's identity is not confirmed); for a cluster or an account `same_machine_name` is always null: its name is a label
//! (an older server sends neither field: a record is then a machine matched by fingerprint).
//!
//! GET /api/sync/registry/systems/<system id>?page=1&limit=500&notes_page=1&notes_limit=20&agent_facts_page=1&agent_facts_limit=50
//! 200 {"v":1,"system":{"system_id","name","prefix","areas","collision","first_seen_at","last_seen_at"},
//!      "hosts":[{"host_id","machine_name","addresses":["host:port"],"fingerprints":[{"kind","algorithm","value"}],"last_seen_at",
//!                "reachable_from":[{"instance","host","account","last_connected_at"}]}],
//!      "facts":{"items":[{"fact_id","host_id","key","value","collector","command","collected_at","confidence",
//!                         "supersedes","device":{"id","name"},"own"}],"page","limit","total"},
//!      "notes":[{"note_id","document_id","kind","text","basis","author","created_at","refs","revision","edited_at","deleted_at","account","own"}] (two accounts may have one under the same `note_id`),
//!      "notes_page","notes_limit","notes_total",
//!      "agent_facts":[{"fact_id","host_id","system_id" (null: the host in every system),"key","value","subject","basis",
//!                      "channel","session","author","recorded_at","device":{"id","name"},"own","retracted" (then "value" and "basis" are null)}],
//!      "agent_facts_page","agent_facts_limit","agent_facts_total"}
//! The first page also has "access_deletions":[{"host_id","protocol","entry","deleted_at"}]: the ways in that the caller's own
//! account deleted (an older server sends none).
//! 404 {"error":"not_found"}     the server knows no such system
//!
//! GET /api/sync/registry/workspaces
//! 200 {"v":1,"workspaces":[{"workspace_id","name","parent_id"|null,"name_at","parent_at","created_at","created_by"}],
//!      "deleted":[{"workspace_id","moved_to"|null,"deleted_at"}],
//!      "systems":[{"system_id","workspace_id"|null,"at"}],"truncated":false}
//! 404 an older server: it has no workspaces and the caller takes it for an empty answer
//! ```
//!
//! Everything in an answer is data other stations uploaded: the caller validates it (and checks it for secrets) like
//! local input before it stores anything; this module only parses the shapes.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::transport::TransportError;

/// The most fingerprints one lookup sends (the server refuses more).
pub const LOOKUP_MAX_FINGERPRINTS: usize = 20;
/// The largest page of facts the server gives.
pub const FACTS_MAX_PAGE: u32 = 500;
/// The page of notes a download asks for. A note may take 200 000 bytes and a page of the server's answer is read in one piece, so a
/// page holds few notes (20 of the largest size are about 4 MB); the number of pages is raised to match (`MAX_NOTE_PAGES` of the feed).
pub const NOTES_MAX_PAGE: u32 = 20;
/// The page of agents' facts a download asks for: the basis of a fact may take 200 000 bytes, so the page is small as that of notes.
pub const AGENT_FACTS_MAX_PAGE: u32 = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFingerprint {
    /// `ssh-host-key` or `rdp-certificate`.
    pub kind: String,
    pub value: String,
    /// Present in a description, absent in a lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LookupRequest {
    pub v: u32,
    pub fingerprints: Vec<WireFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_name: Option<String>,
    /// A cluster whose UID could not be read, by the API server's address and the fingerprint of its certificate authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster: Option<LookupCluster>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LookupCluster {
    pub address: String,
    pub authority: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub struct Named {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub struct SeenBy {
    #[serde(default)]
    pub user: Option<Named>,
    #[serde(default)]
    pub device: Option<Named>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MatchedHost {
    pub host_id: String,
    /// `host`, `cluster` or `cloud_account`; absent from an older server's answer, whose records are all machines.
    #[serde(default)]
    pub record_kind: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    /// `fingerprint`, or `address_and_authority` for a cluster whose identity is not confirmed (a candidate, not the same cluster).
    #[serde(default)]
    pub matched_by: Option<String>,
    #[serde(default)]
    pub machine_name: Option<String>,
    /// Whether the server's machine name equals the one asked about; `None` when either is unknown.
    #[serde(default)]
    pub same_machine_name: Option<bool>,
    #[serde(default)]
    pub matched: Vec<WireFingerprint>,
    #[serde(default)]
    pub last_seen_at: Option<String>,
    #[serde(default)]
    pub last_seen_by: SeenBy,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteSystem {
    pub system_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    /// The system groups, in the order the system lists them.
    #[serde(default)]
    pub areas: Vec<String>,
    /// Another system of the organisation holds the same host or uses the same prefix (see the server's registry).
    #[serde(default)]
    pub collision: bool,
    #[serde(default)]
    pub hosts: Vec<MatchedHost>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LookupAnswer {
    pub v: u32,
    #[serde(default)]
    pub systems: Vec<RemoteSystem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SystemHeader {
    pub system_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub areas: Vec<String>,
    #[serde(default)]
    pub collision: bool,
    #[serde(default)]
    pub first_seen_at: Option<String>,
    #[serde(default)]
    pub last_seen_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteHost {
    pub host_id: String,
    /// `host`, `cluster` or `cloud_account`; absent from an older server's answer. A core that does not read the field takes the
    /// record for a machine, and such a record never shares a fingerprint with one (a cluster's fingerprints are of other kinds).
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    /// For a cluster or an account: `confirmed` or `not_confirmed`.
    #[serde(default)]
    pub identity: Option<String>,
    /// For a cluster or an account: this system's part of it, `{namespaces, regions, tags, resource_groups (only when named)}`; an empty one is the whole record.
    #[serde(default)]
    pub scope: Option<Value>,
    /// For a cluster or an account: `{record, placement, confirmed}`, the marks "production".
    #[serde(default)]
    pub production: Option<Value>,
    #[serde(default)]
    pub authorities: Vec<String>,
    #[serde(default)]
    pub machine_name: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub fingerprints: Vec<WireFingerprint>,
    #[serde(default)]
    pub last_seen_at: Option<String>,
    /// The cores of the organisation that connected to this host record's machine, newest first.
    #[serde(default)]
    pub reachable_from: Vec<WireReach>,
}

/// A core a host is reached from, as the server's shared registry gives it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireReach {
    pub instance: String,
    /// The name of the computer the core runs on.
    pub host: String,
    pub account: String,
    /// The last connection (UTC, RFC 3339 with milliseconds).
    pub last_connected_at: String,
}

/// A fact as the server gives it. `value` stays a JSON value: the caller checks its shape.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct RemoteFact {
    pub fact_id: String,
    pub host_id: String,
    pub key: String,
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub collector: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub collected_at: Option<String>,
    #[serde(default)]
    pub confidence: Option<String>,
    #[serde(default)]
    pub supersedes: Option<String>,
    #[serde(default)]
    pub device: Option<Named>,
    /// The account that uploaded it is the one this device is signed in with. A server that predates the flag sends none.
    #[serde(default)]
    pub own: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct FactPage {
    #[serde(default)]
    pub items: Vec<RemoteFact>,
    pub page: u32,
    pub limit: u32,
    pub total: u64,
}

/// A way into a host that this account deleted (`partnerit-kb`'s `access_entry_deleted`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteAccessDeletion {
    pub host_id: String,
    pub protocol: String,
    pub entry: String,
    pub deleted_at: String,
}

/// A fact an agent of some core recorded, as the server gives it. `value` stays a JSON value: the caller checks its shape.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct RemoteAgentFact {
    pub fact_id: String,
    pub host_id: String,
    /// The system the fact was recorded in; `None` for a fact of the host in every system.
    #[serde(default)]
    pub system_id: Option<String>,
    pub key: String,
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub basis: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub recorded_at: Option<String>,
    #[serde(default)]
    pub device: Option<Named>,
    /// The account that uploaded it is the one this device is signed in with. A server that predates the flag sends none.
    #[serde(default)]
    pub own: bool,
    /// An agent took the fact of this key and place back at `recorded_at`; there is no value and no basis.
    #[serde(default)]
    pub retracted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteNote {
    pub note_id: String,
    pub document_id: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub basis: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub refs: Vec<String>,
    /// The version of a person's note that was changed or deleted; a server that predates them sends none.
    #[serde(default)]
    pub revision: u32,
    #[serde(default)]
    pub edited_at: Option<String>,
    #[serde(default)]
    pub deleted_at: Option<String>,
    /// The account that uploaded it, and whether it is the one this device is signed in with. An older server sends neither.
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub own: bool,
}

/// One page of a system's description (the hosts come with every page; the facts, the notes and the agents' facts are
/// paged, each by its own page number).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SystemDescription {
    pub v: u32,
    pub system: SystemHeader,
    #[serde(default)]
    pub hosts: Vec<RemoteHost>,
    pub facts: FactPage,
    #[serde(default)]
    pub notes: Vec<RemoteNote>,
    /// The total of the notes; `None` when the server does not page notes (an older one): `notes` is then all of them.
    #[serde(default)]
    pub notes_total: Option<u64>,
    /// What agents learned about the hosts, the current fact of each host and key as it holds in this system.
    #[serde(default)]
    pub agent_facts: Vec<RemoteAgentFact>,
    #[serde(default)]
    pub agent_facts_total: u64,
    /// The ways into the hosts that this account deleted on any of its cores.
    #[serde(default)]
    pub access_deletions: Vec<RemoteAccessDeletion>,
}

/// The page of each of the three lists of a description (each from 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptionPages {
    pub facts: u32,
    pub notes: u32,
    pub agent_facts: u32,
    /// The download repeats one this device made before (the periodic refresh of an attached system): the server then
    /// does not record it again in the managers' list of downloads. Ignored by the server for a device that never
    /// downloaded the system.
    pub refresh: bool,
}

/// A live workspace of the organisation as the server gives it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireWorkspace {
    pub workspace_id: String,
    #[serde(default)]
    pub name: String,
    /// `None`: at the top level.
    #[serde(default)]
    pub parent_id: Option<String>,
    pub name_at: String,
    pub parent_at: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub created_by: String,
}

/// The tombstone of a deleted workspace.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireDeletedWorkspace {
    pub workspace_id: String,
    /// `None`: its content went to "No workspace".
    #[serde(default)]
    pub moved_to: Option<String>,
    pub deleted_at: String,
}

/// The workspace somebody gave a system (`workspace_id` `None`: took it out of every workspace), and when.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireSystemWorkspace {
    pub system_id: String,
    #[serde(default)]
    pub workspace_id: Option<String>,
    pub at: String,
}

/// The answer of `GET /api/sync/registry/workspaces`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WorkspacesAnswer {
    pub v: u32,
    #[serde(default)]
    pub workspaces: Vec<WireWorkspace>,
    #[serde(default)]
    pub deleted: Vec<WireDeletedWorkspace>,
    #[serde(default)]
    pub systems: Vec<WireSystemWorkspace>,
    /// The server cut a list at its limit.
    #[serde(default)]
    pub truncated: bool,
}

/// Blocking HTTP client of the registry requests.
pub struct RegistryClient {
    client: reqwest::blocking::Client,
    base: String,
}

fn network(e: reqwest::Error) -> TransportError {
    TransportError::Network(e.without_url().to_string())
}

#[derive(Deserialize, Default)]
struct ErrorBody {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
    /// Of `system_deleted`.
    #[serde(default)]
    deleted_at: String,
}

fn answer(resp: reqwest::blocking::Response) -> Result<String, TransportError> {
    let status = resp.status().as_u16();
    let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    let text = resp.text().map_err(network)?;
    if status == 200 {
        return Ok(text);
    }
    let body: ErrorBody = serde_json::from_str(&text).unwrap_or_default();
    Err(match status {
        401 => TransportError::Unauthorized { code: if body.error.is_empty() { "invalid_token".into() } else { body.error } },
        429 => TransportError::RateLimited { retry_after },
        500..=599 => TransportError::Server { status },
        410 if body.error == "system_deleted" => TransportError::SystemDeleted { deleted_at: body.deleted_at },
        _ => TransportError::Refused { status, code: body.error, message: body.message },
    })
}

/// A server answer this client cannot use (a different version, or not the shape above).
fn parse<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, TransportError> {
    let v: Value = serde_json::from_str(text).map_err(|e| TransportError::Malformed(e.to_string()))?;
    if v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(TransportError::Malformed("the answer is not of version 1".into()));
    }
    serde_json::from_value(v).map_err(|e| TransportError::Malformed(e.to_string()))
}

impl RegistryClient {
    /// `base` is the server's address without a path.
    pub fn new(base: &str, timeout: Duration) -> Result<RegistryClient, TransportError> {
        crate::transport::install_tls_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("partnerit-registry")
            .build()
            .map_err(|_| TransportError::Network("the HTTP client could not be created".into()))?;
        Ok(RegistryClient { client, base: base.trim_end_matches('/').to_string() })
    }

    /// `POST /api/sync/registry/lookup`.
    pub fn lookup(&self, token: &str, request: &LookupRequest) -> Result<LookupAnswer, TransportError> {
        let resp = self.client.post(format!("{}/api/sync/registry/lookup", self.base)).bearer_auth(token).json(request).send().map_err(network)?;
        parse(&answer(resp)?)
    }

    /// `GET /api/sync/registry/workspaces`. `Refused { status: 404, .. }` from a server that predates workspaces.
    pub fn workspaces(&self, token: &str) -> Result<WorkspacesAnswer, TransportError> {
        let resp = self.client.get(format!("{}/api/sync/registry/workspaces", self.base)).bearer_auth(token).send().map_err(network)?;
        parse(&answer(resp)?)
    }

    /// `GET /api/sync/registry/systems/<id>?page=..&limit=..&notes_page=..&notes_limit=..&agent_facts_page=..&agent_facts_limit=..[&refresh=1]`,
    /// each list at its largest page size. `Refused { status: 404, .. }` when the server knows no such system (or does not tell
    /// this user), [`TransportError::SystemDeleted`] when it was deleted there.
    pub fn system(&self, token: &str, system_id: &str, pages: DescriptionPages) -> Result<SystemDescription, TransportError> {
        // The identifier is checked by the caller (a UUID); it is still encoded so nothing else reaches the path.
        let id: String = system_id.chars().filter(|c| c.is_ascii_hexdigit() || *c == '-').collect();
        let resp = self
            .client
            .get(format!("{}/api/sync/registry/systems/{id}?page={}&limit={FACTS_MAX_PAGE}&notes_page={}&notes_limit={NOTES_MAX_PAGE}&agent_facts_page={}&agent_facts_limit={AGENT_FACTS_MAX_PAGE}{}",
                self.base,
                pages.facts.max(1),
                pages.notes.max(1),
                pages.agent_facts.max(1),
                if pages.refresh { "&refresh=1" } else { "" }
            ))
            .bearer_auth(token)
            .send()
            .map_err(network)?;
        parse(&answer(resp)?)
    }
}
