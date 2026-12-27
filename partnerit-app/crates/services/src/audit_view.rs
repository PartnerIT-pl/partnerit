//! The audit view of the window (work package 1.8b): what the agents and the application did on this workstation,
//! read from the application's own audit log (`<data directory>/audit/<device id>.jsonl`, see `services.rs`).
//!
//! * [`audit_page`] returns records newest first, in pages, with filters. The page gets each record exactly as the log
//!   holds it (the writer redacted its free text before it was hashed); nothing is added from elsewhere and no field
//!   that is not in the record is returned. A record whose line is not a record (a recovered fragment) is skipped.
//! * [`audit_facets`] tells what the filters can offer: the conversations seen (with their CLI, first and last time),
//!   the sessions and the kinds present.
//! * [`audit_verify`] runs `partnerit_audit::verify` on a blocking thread and returns the head or the first problem.
//!
//! # How the work is bounded
//!
//! The file is never loaded as a whole. A page is read from the end in chunks of 128 KiB and ends as soon as it has
//! `limit` matching records (at most 500). The cursor is a sequence number (`before`): the position of the first record
//! with that number is found by a binary search over the file's bytes (sequence numbers grow along the file), so a
//! deep page costs the same as the first one. A filter that matches little could make a page read the whole file, so
//! one call examines at most [`SCAN_LINES`] lines; when that is used up the page is returned `partial` with the cursor
//! of the oldest line examined, and the page asks again from there. The cheap tests (time, conversation, kind) run on
//! a small typed view of the line; the line is parsed as a whole only for the filters that need its data (session,
//! outcome, text) and for the records that are returned.
//!
//! New records are found with `after`: the call reads from the end only as far as the first record the page already
//! has, and answers from the writer's head in memory when nothing was appended. The facets are kept in a cache that
//! reads only the bytes appended since the last call.
//!
//! # Gate
//!
//! The same gate as the other commands (`Gate::may_start_work`): refused while logged out and while the ticket is being
//! renewed. Reading does not need the services: the log of this workstation belongs to the logged-in user, so it is
//! readable between a login and the start of the services (and after they stop for any reason other than the end of the
//! login).

use crate::error::ApiError;
use crate::services::Services;
use crate::workspaces::Scope;
use partnerit_audit::{ProblemKind, VerifyError, MAX_LINE_LEN};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Most records in one page.
pub const MAX_LIMIT: usize = 500;
/// Records in a page when the page does not say.
const DEFAULT_LIMIT: usize = 100;
/// Most lines one call examines.
pub const SCAN_LINES: u64 = 40_000;
/// Bytes of records after which a page ends although fewer were found than asked for. A page travels to the window as one
/// message of the link, which has a limit, and one record may have a megabyte.
const PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Size of one read from the end of the file.
const CHUNK: u64 = 128 * 1024;
/// The binary search stops narrowing at this width and reads on line by line.
const SEARCH_WIDTH: u64 = 16 * 1024;
/// Length of the head's hash as the page shows it.
const SHORT_HASH: usize = 12;

// ---- the filter

/// What the filters of the view select. An empty field matches everything.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AuditFilter {
    /// Only records of this conversation (the whole identifier).
    pub conversation: Option<String>,
    /// Only records that name one of these in `data.session` (a session's name) or in their `session` field.
    pub sessions: Vec<String>,
    /// Also the records with one of these session keys. A key is unique to its session (`ssh-<uid>`, see
    /// [`is_unique_key`]), so it brings in the records that carry only the key (leases, approvals, incidents) and not
    /// the session's name. The facets give the keys that go with a session's name.
    pub session_keys: Vec<String>,
    /// Only records about one of these servers: those whose `data.context.server` is one of these addresses (a facet's
    /// `server`), or whose `host` field is one of these registry host ids (a facet's `host_ids`). A server the registry
    /// knows is picked by passing the facet's address and all its host ids together.
    pub servers: Vec<String>,
    /// Only these kinds.
    pub kinds: Vec<String>,
    /// Only these outcomes: `ok`, `failed`, `refused`, `held` (see [`outcome_of`]).
    pub outcomes: Vec<String>,
    /// Only records whose summary (see [`summary_of`]) contains this text, ignoring case.
    pub text: Option<String>,
    /// Only records at or after this time (RFC 3339, UTC, as the records write it).
    pub from: Option<String>,
    /// Only records at or before this time.
    pub to: Option<String>,
    /// Only the records of this workspace and the workspaces under it: those whose system or host is in it, or whose
    /// conversation was started in it (`workspaces.rs`). A record that has none of the three belongs to no workspace and is
    /// found only without this filter. An unknown workspace holds nothing. [`audit_page`] turns it into `scope`.
    pub workspace: Option<String>,
    /// The sets of identifiers of `workspace`, made by the core for one call; never read from the page.
    #[serde(skip)]
    pub scope: Option<Arc<Scope>>,
}

/// Whether a session key is unique to its session. Keys are `<transport>-<uid>` with a 12-digit hexadecimal uid since
/// job-8vg.51; records of older versions have `<transport>-<counter>`, and the counter restarted with every login, so
/// such a key says nothing about which session a record belongs to. Records with an old key are selected by the
/// session's name only (`data.session`), never by the key.
pub fn is_unique_key(key: &str) -> bool {
    key.rsplit_once('-').is_some_and(|(_, uid)| uid.len() == 12 && uid.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl AuditFilter {
    fn needs_data(&self) -> bool {
        self.scope.is_some()
            || !self.sessions.is_empty() || !self.session_keys.is_empty() || !self.servers.is_empty() || !self.outcomes.is_empty() || self.text.as_ref().is_some_and(|t| !t.is_empty())
    }
}

/// The few fields of a line the cheap tests need; the rest of the line is skipped without building values.
#[derive(Deserialize)]
struct Lite {
    seq: u64,
    ts: String,
    #[serde(default)]
    conversation: Option<String>,
    kind: String,
}


fn cheap_match(f: &AuditFilter, l: &Lite) -> bool {
    f.conversation.as_ref().is_none_or(|c| l.conversation.as_ref() == Some(c))
        && (f.kinds.is_empty() || f.kinds.contains(&l.kind))
        && f.from.as_ref().is_none_or(|t| l.ts.as_str() >= t.as_str())
        && f.to.as_ref().is_none_or(|t| l.ts.as_str() <= t.as_str())
}

fn str_field<'a>(v: &'a Value, name: &str) -> Option<&'a str> {
    v.get(name).and_then(Value::as_str)
}

/// The tests that need the record's data. `v` is the whole record.
fn data_match(f: &AuditFilter, v: &Value) -> bool {
    let kind = str_field(v, "kind").unwrap_or_default();
    let data = v.get("data").unwrap_or(&Value::Null);
    if !f.sessions.is_empty() || !f.session_keys.is_empty() {
        let key = str_field(v, "session");
        let name = str_field(data, "session");
        let named = f.sessions.iter().any(|s| Some(s.as_str()) == key || Some(s.as_str()) == name);
        if !named && !key.is_some_and(|k| f.session_keys.iter().any(|x| x == k)) {
            return false;
        }
    }
    if let Some(scope) = &f.scope {
        let by_address = data.get("context").and_then(|c| str_field(c, "server")).is_some_and(|a| scope.has_address(a));
        if !by_address && !scope.holds(str_field(v, "system"), str_field(v, "host"), str_field(v, "conversation")) {
            return false;
        }
    }
    if !f.servers.is_empty() {
        let label = data.get("context").and_then(|c| str_field(c, "server"));
        let host = str_field(v, "host");
        if !f.servers.iter().any(|x| Some(x.as_str()) == label || Some(x.as_str()) == host) {
            return false;
        }
    }
    if !f.outcomes.is_empty() && !outcome_of(kind, data).is_some_and(|o| f.outcomes.iter().any(|x| x == o)) {
        return false;
    }
    if let Some(t) = f.text.as_ref().filter(|t| !t.is_empty()) {
        if !summary_of(kind, data).to_lowercase().contains(&t.to_lowercase()) {
            return false;
        }
    }
    true
}

/// The outcome of a record, for the kinds that have one. The page derives the same value for its column
/// (`ui/src/audit.ts`, `outcomeOf`); keep the two in step.
pub fn outcome_of(kind: &str, data: &Value) -> Option<&'static str> {
    match kind {
        "tool_call_finished" => {
            let outcome = data.get("outcome")?;
            match str_field(outcome, "status")? {
                "ok" => Some("ok"),
                "refused" => Some("refused"),
                // Since job-mltw a hold is `pending`; older records carry it as an error with the same code.
                "pending" | "error" if str_field(outcome, "code") == Some("held_for_approval") => Some("held"),
                "error" => Some("failed"),
                // Another state that was not done yet (a job still running, a login waiting for the user, a paused
                // session): neither a success nor a failure, so no outcome.
                "pending" => None,
                _ => None,
            }
        }
        "ssh_command_result" | "ssh_job_result" | "rdp_exec_result" => data.get("exit_code").and_then(Value::as_i64).map(|c| if c == 0 { "ok" } else { "failed" }),
        "ssh_connect_failed" | "ticket_renewal_failed" | "rdp_connect_failed" | "vnc_connect_failed" | "console_connect_failed" | "rdp_exec_timeout" | "ssh_forward_failed" | "tools_start_failed" | "web_crashed" | "app_update_failed" => Some("failed"),
        // A tunnel of a web session the core runs that did not open (job-kps7, job-m9st, job-3ie8, job-jh8v); its restarts
        // and its close are steps without an outcome.
        "kube_forward_failed" | "ssm_forward_failed" | "iap_forward_failed" | "bastion_forward_failed" => Some("failed"),
        // The PowerShell worker: a start that failed or showed no heartbeat, and one that runs; `start` and `stop` are
        // steps without an outcome of their own (job-10b).
        "rdp_worker" => match str_field(data, "what") {
            Some("start failed") | Some("no heartbeat") => Some("failed"),
            Some("running") => Some("ok"),
            _ => None,
        },
        // The server's answer to the shared drive (`partnerit_rdp::DriveStatus` in its debug form).
        "rdp_drive" => match str_field(data, "status") {
            Some("Accepted") => Some("ok"),
            Some(s) if s.starts_with("Refused") => Some("failed"),
            _ => None,
        },
        // One `su` writes two records: `started`, which has no outcome yet, and then how it ended. Everything that is
        // not `ok` means the account was not switched. The page shows the same badge (`ui/src/audit.ts`, `outcomeOf`).
        "ssh_su" => match str_field(data, "outcome") {
            // `user_took_over`: the password was typed, and nobody looked what came of it.
            None | Some("" | "started" | "user_took_over") => None,
            Some("ok") => Some("ok"),
            Some(_) => Some("failed"),
        },
        "ssh_command_blocked" | "ssh_paused_refused" | "ssh_lease_refused" | "ssh_refused" | "approval_cancelled" | "approval_timed_out"
        | "rdp_input_blocked" | "vnc_input_blocked" | "rdp_lease_refused" | "vnc_lease_refused" => Some("refused"),
        // Every other kind that says by its name that something was refused (job-10b, job-7qhx.20; the check of
        // `scripts/audit-kinds.mjs` finds the kinds in the sources and wants each of them here and in `audit-rules.ts`).
        "app_connection_refused" | "approval_redeem_refused" | "operator_step_refused" | "clipboard_blocked" | "display_input_blocked" | "rdp_exec_refused"
        | "rdp_person_refused" | "ssh_person_refused" | "vnc_person_refused" | "console_input_blocked" | "console_lease_refused" | "console_person_refused" | "web_person_refused" | "web_input_blocked" | "web_lease_refused"
        | "web_origin_refused" | "web_relay_refused" | "web_host_refused" => Some("refused"),
        // The person's answer to a question about a secret: not entered because the question failed, or because it was
        // cancelled, timed out or no window was there to ask.
        "web_secret_cancelled" => Some(if str_field(data, "outcome") == Some("failed") { "failed" } else { "refused" }),
        "web_secret_provided" | "web_origin_allowed" | "web_host_allowed" => Some("ok"),
        // A command of the core for a cluster or an account. What the account may not read, or what is not there, is an ordinary
        // answer and has no outcome.
        "kb_local_command" => match str_field(data, "outcome") {
            Some("ok") => Some("ok"),
            None | Some("not_readable" | "not_found") => None,
            Some(_) => Some("failed"),
        },
        "approval_requested" => Some("held"),
        "approval_approved" => Some("ok"),
        _ => None,
    }
}

/// The text of a record the filter looks in and the column shows: the first of these data fields that holds a string,
/// or the exit code of a command. The page repeats the order (`ui/src/audit.ts`, `summaryOf`).
pub fn summary_of(kind: &str, data: &Value) -> String {
    const FIELDS: [&str; 9] = ["arguments_summary", "command", "text", "impact_summary", "reason", "purpose", "rule", "tool", "cli"];
    if matches!(kind, "ssh_command_result" | "ssh_job_result" | "rdp_exec_result") {
        if let Some(c) = data.get("exit_code").and_then(Value::as_i64) {
            return format!("exit code {c}");
        }
    }
    FIELDS.iter().find_map(|f| str_field(data, f).filter(|s| !s.is_empty())).unwrap_or_default().to_string()
}

// ---- reading a line

/// Reads one line (at most [`MAX_LINE_LEN`] bytes) and returns it without its newline; `None` at the end of the file or
/// when the line is not finished yet (the writer is in the middle of it).
fn read_complete_line<R: BufRead>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
    buf.clear();
    let n = r.by_ref().take(MAX_LINE_LEN as u64).read_until(b'\n', buf)?;
    if n == 0 || buf.last() != Some(&b'\n') {
        return Ok(None);
    }
    buf.pop();
    Ok(Some(n))
}

/// The start and the sequence number of the first record whose line starts at or after `offset`. A line that is not a
/// record is passed over.
fn first_record_from(file: &mut File, offset: u64) -> io::Result<Option<(u64, u64)>> {
    let mut r = BufReader::new(&*file);
    let mut pos = offset;
    if offset > 0 {
        // The line that contains `offset - 1` is not ours unless that byte ends a line.
        r.seek(SeekFrom::Start(offset - 1))?;
        let mut skipped = Vec::new();
        let n = r.by_ref().take(MAX_LINE_LEN as u64).read_until(b'\n', &mut skipped)?;
        if skipped.last() != Some(&b'\n') {
            return Ok(None);
        }
        pos = offset - 1 + n as u64;
    } else {
        r.seek(SeekFrom::Start(0))?;
    }
    let mut buf = Vec::new();
    loop {
        let start = pos;
        let Some(n) = read_complete_line(&mut r, &mut buf)? else { return Ok(None) };
        pos += n as u64;
        if let Ok(l) = serde_json::from_slice::<Lite>(&buf) {
            return Ok(Some((start, l.seq)));
        }
    }
}

/// The offset where the records with a sequence number below `before` end: the start of the first record that has
/// `before` or more, or the end of the file when there is none.
fn offset_before_seq(file: &mut File, len: u64, before: u64) -> io::Result<u64> {
    let (mut lo, mut hi) = (0u64, len);
    let mut best = len;
    // Sequence numbers grow along the file, so "this line has `before` or more" is monotonic.
    for _ in 0..64 {
        if hi.saturating_sub(lo) <= SEARCH_WIDTH {
            break;
        }
        let mid = lo + (hi - lo) / 2;
        match first_record_from(file, mid)? {
            None => hi = mid,
            Some((start, seq)) if seq >= before => {
                best = best.min(start);
                hi = mid;
            }
            Some((start, _)) => lo = start + 1,
        }
    }
    let mut from = lo;
    while from < best {
        match first_record_from(file, from)? {
            Some((start, seq)) if start < best => {
                if seq >= before {
                    return Ok(start);
                }
                from = start + 1;
            }
            _ => break,
        }
    }
    Ok(best)
}

/// Complete lines of a file from `end` towards the start, newest first.
struct BackLines<'a> {
    file: &'a mut File,
    pos: u64,
    /// The beginning of the line that goes on in the chunk read last.
    carry: Vec<u8>,
    /// Lines of the chunk read last, in file order; the next line is popped from the end.
    pending: Vec<Vec<u8>>,
    /// Bytes after the last newline of the first chunk are a line being written: they are dropped.
    drop_tail: bool,
    ended: bool,
}

impl<'a> BackLines<'a> {
    fn new(file: &'a mut File, end: u64) -> Self {
        BackLines { file, pos: end, carry: Vec::new(), pending: Vec::new(), drop_tail: true, ended: false }
    }

    fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(l) = self.pending.pop() {
                return Ok(Some(l));
            }
            if self.ended {
                return Ok(None);
            }
            if self.pos == 0 {
                self.ended = true;
                let first = std::mem::take(&mut self.carry);
                // While `drop_tail` is set, what is carried is a line that is not finished.
                return Ok(if first.is_empty() || self.drop_tail { None } else { Some(first) });
            }
            let n = self.pos.min(CHUNK);
            self.pos -= n;
            let mut buf = vec![0u8; n as usize];
            self.file.seek(SeekFrom::Start(self.pos))?;
            self.file.read_exact(&mut buf)?;
            buf.extend_from_slice(&self.carry);
            self.carry.clear();
            if self.drop_tail {
                match buf.iter().rposition(|b| *b == b'\n') {
                    Some(i) => {
                        buf.truncate(i + 1);
                        self.drop_tail = false;
                    }
                    // Nothing but the unfinished line so far: read on to find where it begins.
                    None => {
                        if buf.len() > MAX_LINE_LEN {
                            self.ended = true;
                            return Ok(None);
                        }
                        self.carry = buf;
                        continue;
                    }
                }
            }
            // `buf` ends with a newline (or is at the very start of a line), so the last piece is empty.
            let mut parts: Vec<&[u8]> = buf.split(|b| *b == b'\n').collect();
            if parts.last().is_some_and(|p| p.is_empty()) {
                parts.pop();
            }
            let mut parts = parts.into_iter();
            let first = if self.pos > 0 { parts.next().map(<[u8]>::to_vec) } else { None };
            if let Some(first) = first {
                if first.len() > MAX_LINE_LEN {
                    // A line longer than a record can be is damage; reading stops here.
                    self.ended = true;
                    self.pending.extend(parts.map(<[u8]>::to_vec));
                    continue;
                }
                self.carry = first;
            }
            self.pending = parts.map(<[u8]>::to_vec).collect();
        }
    }
}

// ---- the page

/// One page of records, newest first.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Page {
    /// The records exactly as the log holds them.
    pub records: Vec<Value>,
    /// Pass it as `before` to read the next older page; `None` when the start of the log is reached.
    pub next_before: Option<u64>,
    /// Sequence number of the newest record of the log (whatever the filter), for `after`.
    pub head_seq: u64,
    /// The call examined as many lines as it may, or its records reached the size one page may have ([`PAGE_BYTES`]),
    /// before it found `limit` matches: ask again from `next_before`. With
    /// `after` it means more than `limit` new records matched, so some are missing between the page and `after`.
    pub partial: bool,
}

fn empty_page() -> Page {
    Page { records: Vec::new(), next_before: None, head_seq: 0, partial: false }
}

/// Reads one page from `path` (a missing file is an empty log).
pub fn page_from(path: &Path, filter: &AuditFilter, before: Option<u64>, after: Option<u64>, limit: usize, scan_lines: u64) -> io::Result<Page> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(empty_page()),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    let limit = limit.clamp(1, MAX_LIMIT);
    let mut bytes = 0;
    let end = match before {
        Some(b) => offset_before_seq(&mut file, len, b)?,
        None => len,
    };
    let head_seq = newest_seq(&mut file, len)?.unwrap_or(0);
    let mut page = Page { head_seq, ..empty_page() };
    let mut lines = BackLines::new(&mut file, end);
    let mut examined = 0u64;
    let needs_data = filter.needs_data();
    while let Some(line) = lines.next()? {
        let Ok(lite) = serde_json::from_slice::<Lite>(&line) else { continue };
        if after.is_some_and(|a| lite.seq <= a) {
            return Ok(page);
        }
        examined += 1;
        if cheap_match(filter, &lite) {
            if let Ok(v) = serde_json::from_slice::<Value>(&line) {
                if !needs_data || data_match(filter, &v) {
                    page.records.push(v);
                    bytes += line.len();
                    if bytes >= PAGE_BYTES && page.records.len() < limit && lite.seq > 1 {
                        page.partial = true;
                        page.next_before = Some(lite.seq);
                        return Ok(page);
                    }
                    if page.records.len() >= limit {
                        page.partial = after.is_some();
                        page.next_before = (lite.seq > 1).then_some(lite.seq);
                        return Ok(page);
                    }
                }
            }
        }
        if examined >= scan_lines {
            page.partial = true;
            page.next_before = (lite.seq > 1).then_some(lite.seq);
            return Ok(page);
        }
    }
    // The start of the log was reached.
    Ok(page)
}

/// The sequence number of the newest record of the file.
fn newest_seq(file: &mut File, len: u64) -> io::Result<Option<u64>> {
    let mut lines = BackLines::new(file, len);
    let mut tried = 0;
    while let Some(line) = lines.next()? {
        if let Ok(l) = serde_json::from_slice::<Lite>(&line) {
            return Ok(Some(l.seq));
        }
        tried += 1;
        if tried > 16 {
            break;
        }
    }
    Ok(None)
}

// ---- the facets

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConversationFacet {
    pub id: String,
    /// `claude`, `copilot`, `codex`, `opencode`, `pi`, `grok` or `antigravity` when a record of the conversation names the CLI.
    pub cli: Option<String>,
    pub first: String,
    pub last: String,
    pub records: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionFacet {
    /// The session's name; for a session seen only by its key, the key.
    pub name: String,
    /// The name appears in the records' `data.session` (otherwise `name` is a key and only `keys` select).
    pub named: bool,
    /// The unique keys (`ssh-<uid>`) of the sessions that carried this name: they bring in the records that have only
    /// the key. Empty for a name seen only in records with an old key (see [`is_unique_key`]).
    pub keys: Vec<String>,
}

/// A server that records are about (`data.context.server`, see `partnerit_audit::server`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ServerFacet {
    /// The address the person would recognise: `host` or `host:port`.
    pub server: String,
    /// The registry's host ids that records of this address carry in their `host` field (none when the registry did not
    /// know the host).
    pub host_ids: Vec<String>,
    pub last: String,
    pub records: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KindFacet {
    pub kind: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Facets {
    pub head_seq: u64,
    pub conversations: Vec<ConversationFacet>,
    pub sessions: Vec<SessionFacet>,
    /// The servers seen, the most recently used first.
    pub servers: Vec<ServerFacet>,
    pub kinds: Vec<KindFacet>,
}

#[derive(Deserialize)]
struct FacetLine {
    seq: u64,
    ts: String,
    #[serde(default)]
    conversation: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    system: Option<String>,
    kind: String,
    #[serde(default)]
    data: FacetData,
}

#[derive(Deserialize, Default)]
struct FacetData {
    #[serde(default)]
    cli: Option<Value>,
    /// Of `agent_launch_workspace`: the workspace the conversation was started in.
    #[serde(default)]
    workspace: Option<Value>,
    #[serde(default)]
    session: Option<Value>,
    #[serde(default)]
    context: Option<FacetContext>,
}

#[derive(Deserialize, Default)]
struct FacetContext {
    #[serde(default)]
    server: Option<Value>,
}

#[derive(Default)]
struct FacetState {
    path: PathBuf,
    /// Bytes read so far (the end of the last complete line).
    offset: u64,
    head_seq: u64,
    conversations: BTreeMap<String, ConversationFacet>,
    /// Every session key seen and the names it carried (a session is renamed once after login).
    keys: BTreeMap<String, BTreeSet<String>>,
    kinds: BTreeMap<String, u64>,
    servers: BTreeMap<String, ServerFacet>,
    /// The workspace each conversation was started in (the records `agent_launch_workspace`), as it was stored.
    launches: BTreeMap<String, String>,
    /// What the records of each conversation and of each session key refer to, for the facets of a workspace.
    conversation_refs: BTreeMap<String, Refs>,
    key_refs: BTreeMap<String, Refs>,
}

/// The systems, hosts and conversations that the records of a conversation or of a session refer to.
#[derive(Default)]
struct Refs {
    systems: BTreeSet<String>,
    hosts: BTreeSet<String>,
    conversations: BTreeSet<String>,
}

impl Refs {
    fn add(&mut self, system: Option<&str>, host: Option<&str>, conversation: Option<&str>) {
        // Bounded: a conversation reaches a few hosts, and a runaway log must not grow the cache without limit.
        const MOST: usize = 2000;
        if let Some(s) = system.filter(|_| self.systems.len() < MOST) {
            self.systems.insert(s.to_string());
        }
        if let Some(h) = host.filter(|_| self.hosts.len() < MOST) {
            self.hosts.insert(h.to_string());
        }
        if let Some(c) = conversation.filter(|_| self.conversations.len() < MOST) {
            self.conversations.insert(c.to_string());
        }
    }

    fn in_scope(&self, scope: &Scope) -> bool {
        self.systems.iter().any(|s| scope.has_system(s)) || self.hosts.iter().any(|h| scope.has_host(h)) || self.conversations.iter().any(|c| scope.has_conversation(c))
    }
}

impl FacetState {
    fn add(&mut self, l: FacetLine) {
        self.head_seq = self.head_seq.max(l.seq);
        *self.kinds.entry(l.kind.clone()).or_default() += 1;
        let cli = l.data.cli.as_ref().and_then(Value::as_str).filter(|c| matches!(*c, "claude" | "copilot" | "codex" | "opencode" | "pi" | "grok" | "antigravity"));
        if let Some(c) = &l.conversation {
            let refs = self.conversation_refs.entry(c.clone()).or_default();
            refs.add(l.system.as_deref(), l.host.as_deref(), None);
            if l.kind == crate::workspaces::AGENT_LAUNCH_WORKSPACE {
                if let Some(w) = l.data.workspace.as_ref().and_then(Value::as_str) {
                    self.launches.insert(c.clone(), w.to_string());
                }
            }
        }
        if let Some(k) = &l.session {
            self.key_refs.entry(k.clone()).or_default().add(l.system.as_deref(), l.host.as_deref(), l.conversation.as_deref());
        }
        if let Some(c) = l.conversation {
            let e = self.conversations.entry(c.clone()).or_insert_with(|| ConversationFacet { id: c, cli: None, first: l.ts.clone(), last: l.ts.clone(), records: 0 });
            if l.ts < e.first {
                e.first = l.ts.clone();
            }
            if l.ts > e.last {
                e.last = l.ts.clone();
            }
            e.records += 1;
            if e.cli.is_none() {
                e.cli = cli.map(str::to_string);
            }
        }
        let server = l.data.context.as_ref().and_then(|c| c.server.as_ref()).and_then(Value::as_str).filter(|s| !s.is_empty());
        if let Some(server) = server {
            let e = self.servers.entry(server.to_string()).or_insert_with(|| ServerFacet { server: server.to_string(), host_ids: Vec::new(), last: l.ts.clone(), records: 0 });
            e.records += 1;
            if l.ts > e.last {
                e.last = l.ts.clone();
            }
            if let Some(h) = l.host.as_ref().filter(|h| !h.is_empty() && !e.host_ids.contains(h)) {
                e.host_ids.push(h.clone());
            }
        }
        let name = l.data.session.as_ref().and_then(Value::as_str).map(str::to_string);
        if let Some(k) = l.session {
            let names = self.keys.entry(k).or_default();
            if let Some(n) = name {
                names.insert(n);
            }
        }
    }

    /// Reads what was appended since the last call.
    fn update(&mut self, path: &Path) -> io::Result<()> {
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                *self = FacetState::default();
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        if self.path != path || len < self.offset {
            *self = FacetState { path: path.to_path_buf(), ..FacetState::default() };
        }
        file.seek(SeekFrom::Start(self.offset))?;
        let mut r = BufReader::new(file);
        let mut buf = Vec::new();
        while let Some(n) = read_complete_line(&mut r, &mut buf)? {
            self.offset += n as u64;
            if let Ok(l) = serde_json::from_slice::<FacetLine>(&buf) {
                self.add(l);
            }
        }
        Ok(())
    }

    fn view(&self, scope: Option<&Scope>) -> Facets {
        let mut by_name: BTreeMap<String, SessionFacet> = BTreeMap::new();
        for (key, names) in &self.keys {
            if scope.is_some_and(|s| !self.key_refs.get(key).is_some_and(|r| r.in_scope(s))) {
                continue;
            }
            let unique = is_unique_key(key);
            // A key without a name is a session of its own to pick, unless the key is an old one (it selects nothing).
            if names.is_empty() && unique {
                by_name.entry(key.clone()).or_insert_with(|| SessionFacet { name: key.clone(), named: false, keys: Vec::new() }).keys.push(key.clone());
            }
            for n in names {
                let e = by_name.entry(n.clone()).or_insert_with(|| SessionFacet { name: n.clone(), named: true, keys: Vec::new() });
                if unique {
                    e.keys.push(key.clone());
                }
            }
        }
        let sessions: Vec<SessionFacet> = by_name.into_values().collect();
        let mut conversations: Vec<ConversationFacet> = self
            .conversations
            .values()
            .filter(|c| scope.is_none_or(|s| s.has_conversation(&c.id) || self.conversation_refs.get(&c.id).is_some_and(|r| r.in_scope(s))))
            .cloned()
            .collect();
        conversations.sort_by(|a, b| b.last.cmp(&a.last));
        let mut servers: Vec<ServerFacet> = self.servers.values().filter(|f| scope.is_none_or(|s| s.has_address(&f.server) || f.host_ids.iter().any(|h| s.has_host(h)))).cloned().collect();
        servers.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.server.cmp(&b.server)));
        Facets {
            head_seq: self.head_seq,
            conversations,
            sessions,
            servers,
            kinds: self.kinds.iter().map(|(k, c)| KindFacet { kind: k.clone(), count: *c }).collect(),
        }
    }
}

/// The facets read so far (managed by Tauri).
#[derive(Default)]
pub struct FacetCache(Mutex<FacetState>);

// ---- the verification

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifyView {
    pub ok: bool,
    /// The records in the log; 0 when it is damaged (the verification stops at the first problem).
    pub count: u64,
    pub last_seq: u64,
    /// The first characters of the last record's hash.
    pub last_hash: String,
    /// The first problem: the number of the record (the line of the file) and what is wrong with it.
    pub record: Option<u64>,
    pub kind: Option<&'static str>,
    /// The file could not be read.
    pub error: Option<String>,
}

fn problem_name(k: ProblemKind) -> &'static str {
    match k {
        ProblemKind::BrokenHash => "broken_hash",
        ProblemKind::BrokenLink => "broken_link",
        ProblemKind::SequenceGap => "sequence_gap",
        ProblemKind::Reordered => "reordered",
        ProblemKind::Unparseable => "unparseable",
        ProblemKind::TornTail => "torn_tail",
        ProblemKind::UnsupportedVersion => "unsupported_version",
        ProblemKind::LineTooLong => "line_too_long",
        ProblemKind::DeviceChanged => "device_changed",
        ProblemKind::BadRecovery => "bad_recovery",
        ProblemKind::Truncated => "truncated",
        ProblemKind::HeadMismatch => "head_mismatch",
    }
}

/// Verifies the log at `path`. It reads the file without a lock and does not touch the writer, so appends go on. A last
/// line that is not finished (the writer was in the middle of it) looks like a torn tail, so that result is checked
/// again a few times.
pub fn verify_path(path: &Path) -> VerifyView {
    let mut result = partnerit_audit::verify(path);
    for _ in 0..3 {
        let torn = matches!(&result, Err(VerifyError::Problem(p)) if p.kind == ProblemKind::TornTail);
        if !torn {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
        result = partnerit_audit::verify(path);
    }
    let view = |ok, count, last_seq, last_hash: &str| VerifyView {
        ok,
        count,
        last_seq,
        last_hash: last_hash.chars().take(SHORT_HASH).collect(),
        record: None,
        kind: None,
        error: None,
    };
    match result {
        Ok(h) => view(true, h.count, h.last_seq, &h.last_hash),
        Err(VerifyError::Problem(p)) => VerifyView { record: Some(p.line), kind: Some(problem_name(p.kind)), ..view(false, 0, 0, "") },
        // No file yet: an empty log is a valid one.
        Err(VerifyError::Io(e)) if e.kind() == io::ErrorKind::NotFound => view(true, 0, 0, ""),
        Err(VerifyError::Io(e)) => VerifyView { error: Some(e.to_string()), ..view(false, 0, 0, "") },
    }
}

// ---- commands of the page

fn io_error(e: io::Error) -> ApiError {
    ApiError::with("audit_unreadable", serde_json::json!({ "detail": e.to_string() }))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, ApiError> {
    crate::rt::spawn_blocking(f).await.map_err(|e| ApiError::with("audit_unreadable", serde_json::json!({ "detail": e.to_string() })))
}

/// One page of records, newest first. `before` is the cursor of an older page (`next_before` of the last one); `after`
/// asks only for records newer than that sequence number (the live update); `limit` is at most 500.
pub async fn audit_page(services: &Arc<Services>, cache: &Arc<FacetCache>, filter: Option<AuditFilter>, before: Option<u64>, limit: Option<usize>, after: Option<u64>) -> Result<Page, ApiError> {
    let path = services.audit_path()?;
    // Nothing was appended since the page's newest record: answered from the writer's head, without reading the file.
    if let (Some(a), Some(head)) = (after, services.audit_head(&path)) {
        if head <= a {
            return Ok(Page { head_seq: head, ..empty_page() });
        }
    }
    let mut filter = filter.unwrap_or_default();
    filter.scope = crate::workspaces::scope_for(services, cache, filter.workspace.as_deref(), true).await?;
    blocking(move || page_from(&path, &filter, before, after, limit.unwrap_or(DEFAULT_LIMIT), SCAN_LINES)).await?.map_err(io_error)
}

/// What the filters can offer. With a `workspace`, only the conversations, sessions and servers that the records of that
/// workspace and the workspaces under it refer to (`AuditFilter::workspace`); the kinds are those of the whole log.
pub async fn audit_facets(services: &Arc<Services>, cache: &Arc<FacetCache>, workspace: Option<String>) -> Result<Facets, ApiError> {
    let scope = crate::workspaces::scope_for(services, cache, workspace.as_deref(), true).await?;
    let path = services.audit_path()?;
    let cache = cache.clone();
    blocking(move || {
        let mut state = cache.0.lock().unwrap_or_else(|p| p.into_inner());
        state.update(&path).map(|()| state.view(scope.as_deref()))
    })
    .await?
    .map_err(io_error)
}

/// The workspace each conversation was started in, from the records `agent_launch_workspace` read so far (the facet cache
/// reads only what was appended since the last call).
pub fn launch_workspaces(cache: &FacetCache, path: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut state = cache.0.lock().unwrap_or_else(|p| p.into_inner());
    state.update(path)?;
    Ok(state.launches.clone())
}

/// Verifies the chain of the whole log in the background.
pub async fn audit_verify(services: &Arc<Services>) -> Result<VerifyView, ApiError> {
    let path = services.audit_path()?;
    blocking(move || verify_path(&path)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_audit::chain;
    use std::io::Write;
    use std::time::Instant;

    const DEVICE: &str = "device-fake-1";
    /// Unique session keys (`<transport>-<12 hex digits>`).
    const KEY_A: &str = "ssh-aaaaaaaaaaaa";
    const KEY_B: &str = "ssh-bbbbbbbbbbbb";

    /// A valid chained line; `kind_of` and `data_of` choose the record's content from its number.
    fn line(seq: u64, prev: &str, ts: &str, conversation: Option<&str>, session: Option<&str>, kind: &str, data: &Value) -> (String, String) {
        let c = serde_json::to_string(&conversation).unwrap();
        let s = serde_json::to_string(&session).unwrap();
        let body = format!(
            "{{\"v\":1,\"seq\":{seq},\"prev\":\"{prev}\",\"ts\":\"{ts}\",\"device\":\"{DEVICE}\",\"user\":\"user-fake\",\"conversation\":{c},\"system\":null,\"host\":null,\"session\":{s},\"kind\":\"{kind}\",\"data\":{data}"
        );
        chain::seal(&body)
    }

    fn ts_of(seq: u64) -> String {
        let s = seq % 60;
        let m = (seq / 60) % 60;
        let h = (seq / 3600) % 24;
        let d = 1 + seq / 86_400;
        format!("2026-12-{d:02}T{h:02}:{m:02}:{s:02}.000Z")
    }

    /// Writes `n` records. Every 7th is a refused call of a session, every 5th belongs to conversation `conv-b`.
    fn generate(path: &Path, n: u64) {
        let mut f = std::io::BufWriter::new(File::create(path).unwrap());
        let mut prev = chain::genesis_hash(DEVICE);
        for seq in 1..=n {
            let conv = if seq % 5 == 0 { "conv-b" } else { "conv-a" };
            let (kind, data, session) = if seq % 7 == 0 {
                ("ssh_command_blocked", serde_json::json!({"session": "ai-host-1", "rule": "fake-rule", "send": "run"}), Some("ssh-1"))
            } else if seq % 2 == 0 {
                ("tool_call_started", serde_json::json!({"tool": "tmux_ssh_run", "call_id": format!("c{seq}"), "arguments_summary": format!("uptime {seq}")}), None)
            } else {
                ("tool_call_finished", serde_json::json!({"tool": "tmux_ssh_run", "call_id": format!("c{seq}"), "outcome": {"status": "ok"}, "duration_ms": 3, "output_bytes": 10}), None)
            };
            let (l, h) = line(seq, &prev, &ts_of(seq), Some(conv), session, kind, &data);
            writeln!(f, "{l}").unwrap();
            prev = h;
        }
        f.flush().unwrap();
    }

    fn seqs(p: &Page) -> Vec<u64> {
        p.records.iter().map(|r| r["seq"].as_u64().unwrap()).collect()
    }

    #[test]
    fn a_large_log_is_paged_from_the_end_in_bounded_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.jsonl");
        let n = 100_000;
        generate(&path, n);
        let size = std::fs::metadata(&path).unwrap().len();
        let none = AuditFilter::default();

        // The first page, a page from the middle (the cursor is found by search), the oldest page, and the walk of the
        // whole log page by page: every record once, in order.
        let t = Instant::now();
        let first = page_from(&path, &none, None, None, 100, SCAN_LINES).unwrap();
        let first_time = t.elapsed();
        assert_eq!(seqs(&first).first(), Some(&n));
        assert_eq!(seqs(&first).len(), 100);
        assert_eq!(first.head_seq, n);
        assert_eq!(first.next_before, Some(n - 99));

        let t = Instant::now();
        let mid = page_from(&path, &none, Some(50_001), None, 100, SCAN_LINES).unwrap();
        let mid_time = t.elapsed();
        assert_eq!(seqs(&mid).first(), Some(&50_000));
        assert_eq!(seqs(&mid).last(), Some(&49_901));
        assert_eq!(mid.head_seq, n);

        let oldest = page_from(&path, &none, Some(60), None, 100, SCAN_LINES).unwrap();
        assert_eq!(seqs(&oldest), (1..=59).rev().collect::<Vec<_>>());
        assert_eq!(oldest.next_before, None);

        let t = Instant::now();
        let mut seen = 0u64;
        let mut before = None;
        let mut expect = n;
        loop {
            let p = page_from(&path, &none, before, None, 500, SCAN_LINES).unwrap();
            for s in seqs(&p) {
                assert_eq!(s, expect);
                expect -= 1;
                seen += 1;
            }
            match p.next_before {
                Some(b) => before = Some(b),
                None => break,
            }
        }
        let walk_time = t.elapsed();
        assert_eq!(seen, n);

        // A filter that matches a dozen records in the whole log: the pages are partial where the scan limit ends them
        // and the walk still finds every match exactly once.
        let f = AuditFilter { text: Some("uptime 9999".into()), conversation: Some("conv-a".into()), ..Default::default() };
        let expected: Vec<u64> = (1..=n).filter(|s| s % 7 != 0 && s % 2 == 0 && s % 5 != 0 && format!("uptime {s}").contains("uptime 9999")).rev().collect();
        assert!(!expected.is_empty());
        let t = Instant::now();
        let (mut got, mut before, mut partials) = (Vec::new(), None, 0);
        loop {
            let p = page_from(&path, &f, before, None, 500, SCAN_LINES).unwrap();
            partials += u32::from(p.partial);
            got.extend(seqs(&p));
            match p.next_before {
                Some(b) => before = Some(b),
                None => break,
            }
        }
        let filtered_time = t.elapsed();
        assert_eq!(got, expected);
        assert!(partials >= 1, "a scan of the whole log must have been cut by the line limit at least once");

        println!(
            "audit log of {n} records, {} MiB: first page {first_time:?}, page from the middle {mid_time:?}, whole walk in pages of 500 {walk_time:?}, filtered walk {filtered_time:?} ({partials} partial pages)",
            size / (1024 * 1024)
        );
        // A page reads a few chunks from the end, whatever the size of the log; the bound is generous for a loaded machine.
        assert!(first_time.as_secs() < 5, "{first_time:?}");
        assert!(mid_time.as_secs() < 5, "{mid_time:?}");
        assert!(walk_time.as_secs() < 60, "{walk_time:?}");
        assert!(filtered_time.as_secs() < 60, "{filtered_time:?}");
    }

    #[test]
    fn the_cursor_search_agrees_with_a_linear_scan_and_survives_fragments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small.jsonl");
        generate(&path, 300);
        // A recovered fragment in the middle (a torn record, its separator) shifts the offsets but not the sequence.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.insert(150, "{\"v\":1,\"seq\":151,\"prev\":\"torn\0");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let mut file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        for before in [1u64, 2, 3, 77, 150, 151, 152, 299, 300, 301, 5000] {
            let end = offset_before_seq(&mut file, len, before).unwrap();
            let p = page_from(&path, &AuditFilter::default(), Some(before), None, 500, SCAN_LINES).unwrap();
            let want: Vec<u64> = (1..before.min(301)).rev().collect();
            assert_eq!(seqs(&p), want, "before {before}, end {end}");
        }
    }

    #[test]
    fn filters_select_by_conversation_session_kind_outcome_text_and_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.jsonl");
        generate(&path, 700);
        let run = |f: AuditFilter| -> Vec<u64> { seqs(&page_from(&path, &f, None, None, 500, SCAN_LINES).unwrap()) };
        let all: Vec<u64> = (1..=700).rev().collect();
        let pick = |p: &dyn Fn(u64) -> bool| -> Vec<u64> { all.iter().copied().filter(|s| p(*s)).collect() };

        assert_eq!(run(AuditFilter { conversation: Some("conv-b".into()), ..Default::default() }).len(), 140);
        assert_eq!(run(AuditFilter { sessions: vec!["ai-host-1".into()], ..Default::default() }), pick(&|s| s % 7 == 0));
        // The key matches through the record's own `session` field.
        assert_eq!(run(AuditFilter { sessions: vec!["ssh-1".into()], ..Default::default() }), pick(&|s| s % 7 == 0));
        assert_eq!(run(AuditFilter { sessions: vec!["nothing".into()], ..Default::default() }), Vec::<u64>::new());
        assert_eq!(
            run(AuditFilter { kinds: vec!["tool_call_finished".into(), "ssh_command_blocked".into()], ..Default::default() }),
            pick(&|s| s % 7 == 0 || s % 2 == 1)
        );
        assert_eq!(run(AuditFilter { outcomes: vec!["refused".into()], ..Default::default() }), pick(&|s| s % 7 == 0));
        assert_eq!(run(AuditFilter { outcomes: vec!["ok".into()], ..Default::default() }), pick(&|s| s % 7 != 0 && s % 2 == 1));
        assert_eq!(run(AuditFilter { outcomes: vec!["failed".into(), "held".into()], ..Default::default() }), Vec::<u64>::new());
        // The summary of a started call is its argument summary; of a blocked command its rule.
        assert_eq!(run(AuditFilter { text: Some("UPTIME 14".into()), ..Default::default() }), pick(&|s| s % 7 != 0 && s % 2 == 0 && format!("uptime {s}").contains("uptime 14")));
        assert_eq!(run(AuditFilter { text: Some("fake-rule".into()), ..Default::default() }), pick(&|s| s % 7 == 0));
        let f = AuditFilter { from: Some(ts_of(100)), to: Some(ts_of(200)), ..Default::default() };
        assert_eq!(run(f), (100..=200).rev().collect::<Vec<_>>());
        // Filters combine.
        let f = AuditFilter { conversation: Some("conv-b".into()), outcomes: vec!["refused".into()], from: Some(ts_of(100)), ..Default::default() };
        assert_eq!(run(f), pick(&|s| s >= 100 && s % 35 == 0));
    }

    /// A page of long records ends early and says where to go on: the walk over the pages still finds every record.
    #[test]
    fn a_page_has_a_limit_of_bytes_and_the_walk_misses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("long.jsonl");
        let mut f = std::io::BufWriter::new(File::create(&path).unwrap());
        let mut prev = "0".repeat(64);
        let long = "a".repeat(300 * 1024);
        for seq in 1..=60u64 {
            let (l, h) = line(seq, &prev, &ts_of(seq), None, None, "web_navigated", &serde_json::json!({ "url": format!("https://site.example/{long}") }));
            writeln!(f, "{l}").unwrap();
            prev = h;
        }
        f.flush().unwrap();
        let (mut got, mut before) = (Vec::new(), None);
        loop {
            let p = page_from(&path, &AuditFilter::default(), before, None, 100, SCAN_LINES).unwrap();
            let size = serde_json::to_vec(&p).unwrap().len();
            assert!(size < PAGE_BYTES + 1024 * 1024, "a page of {size} bytes");
            assert!(!p.records.is_empty());
            got.extend(seqs(&p));
            assert_eq!(p.partial, p.next_before.is_some(), "a page that was cut says so");
            match p.next_before {
                Some(b) => before = Some(b),
                None => break,
            }
        }
        assert_eq!(got, (1..=60).rev().collect::<Vec<_>>());
    }

    #[test]
    fn new_records_are_found_from_the_end_and_a_line_being_written_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.jsonl");
        generate(&path, 50);
        let none = AuditFilter::default();
        let nothing = page_from(&path, &none, None, Some(50), 100, SCAN_LINES).unwrap();
        assert!(nothing.records.is_empty() && nothing.head_seq == 50 && !nothing.partial);

        // Records 51 and 52, then the beginning of 53 without its newline: the writer is in the middle of it.
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        let prev = "p".repeat(64);
        for seq in [51u64, 52] {
            let (l, _) = line(seq, &prev, &ts_of(seq), Some("conv-a"), None, "login", &serde_json::json!({}));
            writeln!(f, "{l}").unwrap();
        }
        write!(f, "{{\"v\":1,\"seq\":53,\"prev\":\"").unwrap();
        let p = page_from(&path, &none, None, Some(50), 100, SCAN_LINES).unwrap();
        assert_eq!(seqs(&p), vec![52, 51]);
        assert_eq!(p.head_seq, 52);
        // More new matches than the limit: partial.
        let p = page_from(&path, &none, None, Some(10), 5, SCAN_LINES).unwrap();
        assert_eq!(seqs(&p).len(), 5);
        assert!(p.partial);
    }

    #[test]
    fn the_facets_follow_the_log_by_reading_only_what_was_appended() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("facets.jsonl");
        let mut f = File::create(&path).unwrap();
        let mut prev = chain::genesis_hash(DEVICE);
        let mut seq = 0;
        let mut put = |f: &mut File, conv: Option<&str>, session: Option<&str>, kind: &str, data: Value| {
            seq += 1;
            let (l, h) = line(seq, &prev, &ts_of(seq), conv, session, kind, &data);
            writeln!(f, "{l}").unwrap();
            prev = h;
        };
        put(&mut f, Some("conv-a"), None, "agent_launched", serde_json::json!({"cli": "claude", "guarded": true}));
        put(&mut f, Some("conv-a"), Some(KEY_A), "ssh_connect", serde_json::json!({"session": "ai-host-1"}));
        put(&mut f, Some("conv-a"), Some(KEY_A), "lease_acquired", serde_json::json!({}));
        put(&mut f, Some("conv-z"), Some(KEY_B), "lease_acquired", serde_json::json!({}));
        put(&mut f, None, None, "login", serde_json::json!({}));
        let mut state = FacetState::default();
        state.update(&path).unwrap();
        let v = state.view(None);
        assert_eq!(v.head_seq, 5);
        assert_eq!(v.conversations.len(), 2);
        let a = v.conversations.iter().find(|c| c.id == "conv-a").unwrap();
        assert_eq!((a.cli.as_deref(), a.records, a.first.as_str(), a.last.as_str()), (Some("claude"), 3, ts_of(1).as_str(), ts_of(3).as_str()));
        assert_eq!(v.conversations.iter().find(|c| c.id == "conv-z").unwrap().cli, None);
        assert_eq!(
            v.sessions,
            vec![
                SessionFacet { name: "ai-host-1".into(), named: true, keys: vec![KEY_A.into()] },
                SessionFacet { name: KEY_B.into(), named: false, keys: vec![KEY_B.into()] },
            ]
        );
        assert_eq!(v.kinds.iter().find(|k| k.kind == "lease_acquired").unwrap().count, 2);

        let before = state.offset;
        put(&mut f, Some("conv-a"), None, "agent_stopped", serde_json::json!({"cli": "claude", "guarded": true}));
        state.update(&path).unwrap();
        assert!(state.offset > before);
        assert_eq!(state.view(None).head_seq, 6);
        assert_eq!(state.view(None).conversations.iter().find(|c| c.id == "conv-a").unwrap().records, 4);
    }

    /// A session is renamed once after login; its records that carry only the key (a lease, a closing) still belong
    /// to it, and another session's do not (job-8vg.51: the key is unique to the session).
    #[test]
    fn a_session_is_selected_by_its_name_and_its_unique_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.jsonl");
        let mut f = File::create(&path).unwrap();
        let mut prev = chain::genesis_hash(DEVICE);
        let mut seq = 0;
        let mut put = |kind: &str, session: &str, data: Value| {
            seq += 1;
            let (l, h) = line(seq, &prev, &ts_of(seq), Some("conv-a"), Some(session), kind, &data);
            writeln!(f, "{l}").unwrap();
            prev = h;
        };
        // Session A: named at connect, renamed once; session B on another login; a session that never wrote a name.
        put("ssh_connect", KEY_A, serde_json::json!({"session": "ssh-host-a"}));
        put("lease_acquired", KEY_A, serde_json::json!({}));
        put("ssh_session_renamed", KEY_A, serde_json::json!({"session": "ai-host-a"}));
        put("session_closed", KEY_A, serde_json::json!({"reason": "x"}));
        put("ssh_connect", KEY_B, serde_json::json!({"session": "ai-host-b"}));
        put("lease_acquired", KEY_B, serde_json::json!({}));
        put("lease_acquired", "rdp-cccccccccccc", serde_json::json!({}));
        let mut state = FacetState::default();
        state.update(&path).unwrap();
        let facets = state.view(None);
        let of = |n: &str| facets.sessions.iter().find(|s| s.name == n).unwrap().clone();
        assert_eq!(of("ai-host-a").keys, vec![KEY_A.to_string()]);
        assert_eq!(of("ssh-host-a").keys, vec![KEY_A.to_string()], "the name before the rename selects the same session");
        assert_eq!(of("ai-host-b").keys, vec![KEY_B.to_string()]);
        let run = |s: &SessionFacet| {
            let f = AuditFilter { sessions: if s.named { vec![s.name.clone()] } else { vec![] }, session_keys: s.keys.clone(), ..Default::default() };
            seqs(&page_from(&path, &f, None, None, 100, SCAN_LINES).unwrap())
        };
        assert_eq!(run(&of("ai-host-a")), vec![4, 3, 2, 1], "the records with the key only come with the name");
        assert_eq!(run(&of("ai-host-b")), vec![6, 5]);
        assert_eq!(run(&of("rdp-cccccccccccc")), vec![7]);
    }

    /// Records of older versions have `<transport>-<counter>` keys that restart with every login: such a key selects
    /// nothing, the name does (the records that have it).
    #[test]
    fn an_old_session_key_is_not_used_to_select_records() {
        assert!(is_unique_key("ssh-0123456789ab") && is_unique_key("web-ffffffffffff") && !is_unique_key("ssh-1") && !is_unique_key("rdp-123") && !is_unique_key("ssh"));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.jsonl");
        let mut f = File::create(&path).unwrap();
        let mut prev = chain::genesis_hash(DEVICE);
        let mut seq = 0;
        let mut put = |kind: &str, session: &str, data: Value| {
            seq += 1;
            let (l, h) = line(seq, &prev, &ts_of(seq), Some("conv-a"), Some(session), kind, &data);
            writeln!(f, "{l}").unwrap();
            prev = h;
        };
        put("ssh_connect", "ssh-1", serde_json::json!({"session": "ai-host-a"}));
        put("lease_acquired", "ssh-1", serde_json::json!({}));
        put("ssh_connect", "ssh-1", serde_json::json!({"session": "ai-host-b"}));
        put("lease_acquired", "ssh-1", serde_json::json!({}));
        put("lease_acquired", "ssh-7", serde_json::json!({}));
        let mut state = FacetState::default();
        state.update(&path).unwrap();
        let facets = state.view(None);
        assert_eq!(
            facets.sessions,
            vec![
                SessionFacet { name: "ai-host-a".into(), named: true, keys: vec![] },
                SessionFacet { name: "ai-host-b".into(), named: true, keys: vec![] },
            ],
            "a nameless old key is not offered"
        );
        let f = AuditFilter { sessions: vec!["ai-host-a".into()], ..Default::default() };
        assert_eq!(seqs(&page_from(&path, &f, None, None, 100, SCAN_LINES).unwrap()), vec![1]);
    }

    /// The servers the records are about are offered, and a record of a server is selected by its address or by its
    /// registry host id; records written before the field existed are in no server.
    #[test]
    fn the_servers_are_offered_and_select_their_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("servers.jsonl");
        let mut f = File::create(&path).unwrap();
        let mut prev = chain::genesis_hash(DEVICE);
        let mut seq = 0;
        let mut put = |host: Option<&str>, server: Option<&str>, kind: &str| {
            seq += 1;
            let h = serde_json::to_string(&host).unwrap();
            let data = match server {
                Some(s) => serde_json::json!({"session": "ai-x", "context": {"server": s}}),
                None => serde_json::json!({"session": "ai-x"}),
            };
            let body = format!(
                "{{\"v\":1,\"seq\":{seq},\"prev\":\"{prev}\",\"ts\":\"{}\",\"device\":\"{DEVICE}\",\"user\":\"user-fake\",\"conversation\":\"conv-a\",\"system\":null,\"host\":{h},\"session\":\"ssh-aaaaaaaaaaaa\",\"kind\":\"{kind}\",\"data\":{data}",
                ts_of(seq)
            );
            let (l, hash) = chain::seal(&body);
            writeln!(f, "{l}").unwrap();
            prev = hash;
        };
        put(None, Some("web-01.example.test"), "ssh_connect");
        put(Some("host-fake-1"), Some("web-01.example.test"), "ssh_command_sent");
        put(None, Some("db-01.example.test:2222"), "ssh_connect");
        put(None, None, "ssh_command_sent");
        put(Some("host-fake-1"), None, "kb_note_added");
        let mut state = FacetState::default();
        state.update(&path).unwrap();
        let facets = state.view(None);
        assert_eq!(
            facets.servers,
            vec![
                ServerFacet { server: "db-01.example.test:2222".into(), host_ids: vec![], last: ts_of(3), records: 1 },
                ServerFacet { server: "web-01.example.test".into(), host_ids: vec!["host-fake-1".into()], last: ts_of(2), records: 2 },
            ]
        );
        let run = |servers: &[&str]| {
            let f = AuditFilter { servers: servers.iter().map(|s| s.to_string()).collect(), ..Default::default() };
            seqs(&page_from(&path, &f, None, None, 100, SCAN_LINES).unwrap())
        };
        assert_eq!(run(&["web-01.example.test"]), vec![2, 1], "by address");
        assert_eq!(run(&["web-01.example.test", "host-fake-1"]), vec![5, 2, 1], "by address and host id");
        assert_eq!(run(&["db-01.example.test:2222"]), vec![3]);
        assert_eq!(run(&["unknown.example.test"]), Vec::<u64>::new());
    }

    #[test]
    fn a_log_with_one_altered_line_is_reported_at_that_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("verify.jsonl");
        generate(&path, 40);
        let ok = verify_path(&path);
        assert!(ok.ok && ok.count == 40 && ok.last_seq == 40 && ok.last_hash.len() == SHORT_HASH && ok.record.is_none(), "{ok:?}");
        let head = partnerit_audit::verify(&path).unwrap();
        assert!(head.last_hash.starts_with(&ok.last_hash));

        let text = std::fs::read_to_string(&path).unwrap();
        let altered = text.replacen("uptime 24", "uptime 99", 1);
        assert_ne!(altered, text);
        std::fs::write(&path, altered).unwrap();
        let bad = verify_path(&path);
        // Record 24 is the 24th line: `uptime 24` is the call of sequence number 24.
        assert!(!bad.ok);
        assert_eq!((bad.record, bad.kind), (Some(24), Some("broken_hash")), "{bad:?}");

        assert!(verify_path(&dir.path().join("missing.jsonl")).ok);
    }

    #[test]
    fn a_missing_log_is_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let p = page_from(&dir.path().join("none.jsonl"), &AuditFilter::default(), None, None, 10, SCAN_LINES).unwrap();
        assert_eq!(p, empty_page());
    }

    /// The page derives the outcome and the summary again in TypeScript (`ui/src/audit-rules.ts`); the same cases run
    /// there (`npm run check:audit-rules`), so the two cannot differ without a test failing (job-8vg.51).
    #[test]
    fn the_outcome_and_summary_follow_the_cases_the_page_shares() {
        let cases: Vec<Value> = serde_json::from_str(include_str!("../../../tests/fixtures/audit-derive.json")).unwrap();
        assert!(cases.len() > 20);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let (kind, data) = (c["kind"].as_str().unwrap(), &c["data"]);
            assert_eq!(outcome_of(kind, data), c["outcome"].as_str(), "outcome of: {name}");
            assert_eq!(summary_of(kind, data), c["summary"].as_str().unwrap(), "summary of: {name}");
        }
    }

    #[test]
    fn the_outcome_and_summary_rules() {
        let finished = |o: Value| serde_json::json!({"outcome": o});
        assert_eq!(outcome_of("tool_call_finished", &finished(serde_json::json!({"status": "ok"}))), Some("ok"));
        assert_eq!(outcome_of("tool_call_finished", &finished(serde_json::json!({"status": "error", "code": "held_for_approval"}))), Some("held"));
        assert_eq!(outcome_of("tool_call_finished", &finished(serde_json::json!({"status": "pending", "code": "held_for_approval"}))), Some("held"));
        assert_eq!(outcome_of("tool_call_finished", &finished(serde_json::json!({"status": "pending", "code": "timeout"}))), None);
        assert_eq!(outcome_of("tool_call_finished", &finished(serde_json::json!({"status": "error", "code": "connect_failed"}))), Some("failed"));
        assert_eq!(outcome_of("tool_call_finished", &finished(serde_json::json!({"status": "refused", "reason": "x"}))), Some("refused"));
        assert_eq!(outcome_of("ssh_command_result", &serde_json::json!({"exit_code": 2})), Some("failed"));
        assert_eq!(outcome_of("login", &Value::Null), None);
        assert_eq!(outcome_of("ssh_su", &serde_json::json!({"outcome": "started"})), None);
        assert_eq!(outcome_of("ssh_su", &serde_json::json!({"outcome": "ok"})), Some("ok"));
        assert_eq!(outcome_of("ssh_su", &serde_json::json!({"outcome": "no_shell"})), Some("failed"));
        assert_eq!(outcome_of("ssh_su", &serde_json::json!({"outcome": "cancelled"})), Some("failed"));
        assert_eq!(outcome_of("ssh_su", &serde_json::json!({})), None);
        assert_eq!(outcome_of("ticket_renewal_failed", &Value::Null), Some("failed"));
        assert_eq!(summary_of("ssh_command_result", &serde_json::json!({"exit_code": 0})), "exit code 0");
        assert_eq!(summary_of("ssh_command_sent", &serde_json::json!({"text": "uptime", "session": "s"})), "uptime");
        assert_eq!(summary_of("secret_detected", &serde_json::json!({"rule": "r"})), "r");
    }
    /// A record with the references a workspace attributes it by.
    fn line_refs(seq: u64, prev: &str, conversation: Option<&str>, system: Option<&str>, host: Option<&str>, kind: &str, data: &Value) -> (String, String) {
        let c = serde_json::to_string(&conversation).unwrap();
        let s = serde_json::to_string(&system).unwrap();
        let h = serde_json::to_string(&host).unwrap();
        let body = format!(
            "{{\"v\":1,\"seq\":{seq},\"prev\":\"{prev}\",\"ts\":\"{}\",\"device\":\"{DEVICE}\",\"user\":\"user-fake\",\"conversation\":{c},\"system\":{s},\"host\":{h},\"session\":null,\"kind\":\"{kind}\",\"data\":{data}",
            ts_of(seq)
        );
        chain::seal(&body)
    }

    #[test]
    fn a_workspace_filters_the_page_and_the_facets_by_system_host_address_and_conversation() {
        use crate::workspaces::Scope;
        use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation, Registry};
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let a = registry.create_workspace("A", None, "alice.example").unwrap();
        let sub = registry.create_workspace("Sub", Some(&a.id), "alice.example").unwrap();
        let b = registry.create_workspace("B", None, "alice.example").unwrap();
        let mk = |name: &str, prefix: &str, w: &str| {
            let s = registry.create_system(name, prefix, &[], "alice.example").unwrap();
            registry.set_system_workspace(&s.id, Some(w)).unwrap();
            s.id
        };
        let (s_a, s_sub, s_b) = (mk("One", "one", &a.id), mk("Two", "two", &sub.id), mk("Three", "three", &b.id));
        let mut hosts = Vec::new();
        for (n, system) in [(1u8, &s_a), (2, &s_sub), (3, &s_b)] {
            let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", &format!("SHA256:fakeFingerprint{n}")).unwrap();
            let Observation::New { host } = registry.observe(&Evidence::new(&format!("h{n}.example.test"), 22, Some(&format!("h{n}")), vec![fp])).unwrap() else { panic!("a new host") };
            registry.assign(&host.id, system).unwrap();
            hosts.push(host.id);
        }
        let path = dir.path().join("ws.jsonl");
        let mut f = File::create(&path).unwrap();
        let mut prev = chain::genesis_hash(DEVICE);
        let mut seq = 0;
        let mut put = |conv: Option<&str>, system: Option<&str>, host: Option<&str>, kind: &str, data: Value| {
            seq += 1;
            let (l, h) = line_refs(seq, &prev, conv, system, host, kind, &data);
            writeln!(f, "{l}").unwrap();
            prev = h;
        };
        let launch = |w: &str| serde_json::json!({"workspace": w, "name": "x"});
        put(Some("conv-a"), None, None, "agent_launch_workspace", launch(&a.id)); // 1
        put(Some("conv-sub"), None, None, "agent_launch_workspace", launch(&sub.id)); // 2
        put(Some("conv-b"), None, None, "agent_launch_workspace", launch(&b.id)); // 3
        put(Some("conv-b"), Some(&s_b), None, "tool_call_started", serde_json::json!({})); // 4: only B
        put(None, Some(&s_sub), None, "kb_note", serde_json::json!({})); // 5: the sub-workspace's system
        put(None, None, Some(&hosts[0]), "kb_access", serde_json::json!({})); // 6: a host of A
        put(None, None, None, "ssh_connect", serde_json::json!({"context": {"server": "h1.example.test:22"}})); // 7: by address
        put(None, None, None, "login", serde_json::json!({})); // 8: no reference at all
        put(Some("conv-b"), None, Some(&hosts[0]), "tool_call_started", serde_json::json!({})); // 9: B's agent on a host of A
        put(Some("conv-sub"), None, None, "tool_call_started", serde_json::json!({})); // 10: by conversation only
        drop(put);

        let mut state = FacetState::default();
        state.update(&path).unwrap();
        let scope_of = |w: &str| Arc::new(Scope::build(&registry, w, &state.launches));
        let found = |w: Option<&str>| {
            let f = AuditFilter { scope: w.map(scope_of), ..Default::default() };
            let mut s = seqs(&page_from(&path, &f, None, None, 100, SCAN_LINES).unwrap());
            s.sort_unstable();
            s
        };
        assert_eq!(found(None).len(), 10, "without a workspace everything, also what has no reference");
        assert_eq!(found(Some(&a.id)), vec![1, 2, 5, 6, 7, 9, 10], "A holds the sub-workspace, the address and the guest agent");
        assert_eq!(found(Some(&sub.id)), vec![2, 5, 10]);
        assert_eq!(found(Some(&b.id)), vec![3, 4, 9]);
        assert_eq!(found(Some("no-such")), Vec::<u64>::new(), "an unknown workspace holds nothing");

        // The facets keep what the workspace's records refer to: the conversations, the servers.
        let ids = |w: &str| {
            let v = state.view(Some(&scope_of(w)));
            (v.conversations.iter().map(|c| c.id.clone()).collect::<BTreeSet<_>>(), v.servers.len())
        };
        let (convs, servers) = ids(&a.id);
        assert_eq!((convs.into_iter().collect::<Vec<_>>(), servers), (vec!["conv-a".to_string(), "conv-b".into(), "conv-sub".into()], 1));
        let (convs, servers) = ids(&sub.id);
        assert_eq!((convs.into_iter().collect::<Vec<_>>(), servers), (vec!["conv-sub".to_string()], 0));
        assert_eq!(state.view(None).conversations.len(), 3);
    }
}
