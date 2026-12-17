//! The library side of the three agent tools `kb_search`, `kb_system` and `kb_note`: argument and result types
//! (serde, so the MCP layer can take them from and give them to JSON) and one function each. Registering the tools
//! is the MCP server's job. Every result holds only stored text, which is already redacted.

use serde::{Deserialize, Serialize};

use crate::error::{invalid, Result};
use crate::kb::{Kb, NoteInput};
use crate::model::{NoteKind, Target};
use crate::scope::Sight;
use crate::search::{Scope, SearchHit, DEFAULT_SEARCH_LIMIT};

/// Default bound of `kb_system`'s document text.
pub const DEFAULT_DOCUMENT_BYTES: usize = 32 * 1024;
/// Default bound of a digest.
pub const DEFAULT_DIGEST_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbSearchArgs {
    pub query: String,
    /// Search only this system (UUID).
    #[serde(default)]
    pub system: Option<String>,
    /// Search only this host (UUID).
    #[serde(default)]
    pub host: Option<String>,
    /// At most this many hits (default 20, at most 100).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbSearchResult {
    pub hits: Vec<SearchHit>,
    /// How many matched in all.
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbSystemArgs {
    #[serde(default)]
    pub system: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    /// Bound of the document text (default 32 KiB).
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbSystemResult {
    pub document_id: String,
    pub digest: String,
    /// The generated `ARCHITECTURE.md` with its notes, cut to the bound.
    pub document: String,
    pub document_truncated: bool,
}

/// The note's place: `system` alone is a system's note, `host` alone an unplaced host note, `host` with `system` a
/// note of the placement (host, system), `area` alone an area's note. Whether the host is in that system is the
/// caller's check (the knowledge base keeps no copy of the placements).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbNoteArgs {
    #[serde(default)]
    pub system: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub area: Option<String>,
    pub kind: NoteKind,
    pub text: String,
    /// For an observation how it was seen; for a conclusion what it rests on.
    pub basis: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbNoteResult {
    pub note_id: String,
    pub document_id: String,
}

fn one_target(system: &Option<String>, host: &Option<String>, area: &Option<String>) -> Result<Target> {
    match (system, host, area) {
        (Some(s), None, None) => Target::system(s),
        (None, Some(h), None) => Target::host(h),
        (None, None, Some(a)) => Target::area(a),
        _ => Err(invalid("target", "", "give exactly one of system, host or area")),
    }
}

/// `kb_search`.
pub fn kb_search<'a>(kb: &Kb, catalog: impl Into<Sight<'a>>, args: &KbSearchArgs) -> Result<KbSearchResult> {
    let scope = match (&args.system, &args.host) {
        (None, None) => Scope::All,
        (Some(s), None) => Scope::System(Target::system(s)?.document_id()["system:".len()..].to_string()),
        (None, Some(h)) => Scope::Host(Target::host(h)?.document_id()["host:".len()..].to_string()),
        _ => return Err(invalid("scope", "", "give a system or a host, not both")),
    };
    let (hits, total) = kb.search(&args.query, &scope, catalog, args.limit.unwrap_or(DEFAULT_SEARCH_LIMIT));
    Ok(KbSearchResult { hits, total })
}

/// `kb_system`: the digest and the document of a system or a host.
pub fn kb_system<'a>(kb: &Kb, catalog: impl Into<Sight<'a>>, args: &KbSystemArgs) -> Result<KbSystemResult> {
    let catalog = catalog.into();
    let target = one_target(&args.system, &args.host, &None)?;
    let mut document = kb.render(&target, catalog)?;
    let max = args.max_bytes.unwrap_or(DEFAULT_DOCUMENT_BYTES).max(1024);
    let document_truncated = document.len() > max;
    if document_truncated {
        let total = document.len();
        let mut end = max;
        while !document.is_char_boundary(end) {
            end -= 1;
        }
        document.truncate(end);
        document.push_str(&format!("\n…(document cut: the first {end} of {total} bytes are shown because `max_bytes` was {max}; the notes are at the end. Ask again with a larger `max_bytes` (a tool result holds at most 200000 bytes); for what is still missing name one host of the system, or find one note or fact by its words with kb_search)"));
    }
    Ok(KbSystemResult { document_id: target.document_id(), digest: kb.system_digest(&target, catalog, DEFAULT_DIGEST_BYTES)?, document, document_truncated })
}

/// `kb_note`. `author` comes from the session (the user id, or `<cli>:<conversation>` for an agent), not from the
/// arguments.
pub fn kb_note(kb: &Kb, args: &KbNoteArgs, author: &str) -> Result<KbNoteResult> {
    let (target, system) = match (&args.system, &args.host, &args.area) {
        (Some(s), Some(h), None) => (Target::host(h)?, Some(s.as_str())),
        _ => (one_target(&args.system, &args.host, &args.area)?, None),
    };
    let note = kb.add_note(&target, system, &NoteInput { kind: args.kind, text: args.text.clone(), basis: args.basis.clone(), author: author.to_string(), refs: args.refs.clone() })?;
    Ok(KbNoteResult { note_id: note.id, document_id: note.document_id })
}
