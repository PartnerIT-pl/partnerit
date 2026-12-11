//! The agent tools `kb_collect`, `kb_system`, `kb_search` and `kb_note`.
//!
//! Results are JSON text for the model, bounded. The facts and notes they show were redacted when they were stored;
//! names from the registry pass the secret check before they are shown. The audit summary of a call names the
//! query, the target, and the kind and length of a note, never the note's text; an argument that holds a secret is
//! replaced by its rule.

use std::sync::Arc;

use partnerit_audit::{Reach, Reached};
use partnerit_kb::{KbNoteArgs, KbSearchArgs, KbSystemArgs, NoteKind, Target};
use partnerit_mcp::{ArgSummary, CallContext, Registry, RegistryError, ToolError, ToolHandler, ToolOutput, ToolSpec};
use partnerit_secrets::{incident_id, CommandSecret, Incident, Occurrence, Origin, Route, Where, Who};
use partnerit_systems::{Host, System};
use serde_json::{json, Map, Value};

use crate::collect::{Caller, CollectRequest, COLLECT_TOOL};
use crate::layer::{clean, host_label, HostOf, KnowledgeLayer};

/// Names of every tool this module registers.
pub const TOOL_NAMES: &[&str] = &["kb_collect", "kb_system", "kb_search", "kb_note"];

/// Most bytes of a tool result.
const MAX_RESULT_BYTES: usize = 48 * 1024;

/// A tool error. The agent sees only the message, so every message starts with its code word: `code: text`.
fn fail(code: &str, message: impl Into<String>) -> ToolError {
    ToolError::new(code, format!("{code}: {}", message.into()))
}

fn str_arg<'a>(a: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn usize_arg(a: &Map<String, Value>, k: &str, max: usize) -> Result<Option<usize>, ToolError> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n >= 1 && n as usize <= max => Ok(Some(n as usize)),
            _ => Err(fail("usage", format!("`{k}` must be a whole number from 1 to {max}"))),
        },
    }
}

fn output(v: &Value) -> ToolOutput {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    if s.len() > MAX_RESULT_BYTES {
        let mut end = MAX_RESULT_BYTES;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("\n…(result cut; ask for less, for example a smaller max_bytes or limit)");
    }
    ToolOutput::text(s)
}

fn caller(ctx: &CallContext) -> Caller {
    Caller { conversation: ctx.conversation.clone(), cli: ctx.cli.as_str().to_string(), call_id: ctx.call_id.clone() }
}

/// The audit summary: strings are checked for secrets (a hit is replaced by its rule); `lengths` are recorded only by
/// their length in bytes.
fn summarise(args: &Map<String, Value>, lengths: &[&str]) -> String {
    let mut out = Map::new();
    for (k, v) in args {
        let shown = if lengths.contains(&k.as_str()) {
            json!(format!("[{} bytes]", v.as_str().map_or(0, str::len)))
        } else {
            let withhold = |s: &str| partnerit_secrets::scan(s).first().map(|h| json!(format!("[withheld: secret, rule {}]", h.rule().id())));
            match v {
                Value::String(s) => withhold(s).unwrap_or_else(|| v.clone()),
                Value::Array(items) => Value::Array(items.iter().map(|i| i.as_str().and_then(withhold).unwrap_or_else(|| i.clone())).collect()),
                _ => v.clone(),
            }
        };
        out.insert(k.clone(), shown);
    }
    let mut s = Value::Object(out).to_string();
    if s.len() > 512 {
        let mut cut = 509;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

/// What a tool's target resolved to.
struct Resolved {
    target: Target,
    host: Option<Host>,
    /// The system a `system` argument named (no host then).
    system: Option<System>,
    /// The systems of the host, in placement order (empty for a system target or a host with none).
    systems: Vec<System>,
}

impl KnowledgeLayer {
    /// The list of what exists, for an unknown-target error.
    fn known_targets(&self, who: &partnerit_identity::ConversationId) -> String {
        let systems: Vec<String> = self.systems.systems().iter().map(|s| format!("{} ({}, id {})", s.prefix, clean(&s.name), s.id)).collect();
        let hosts: Vec<String> = self.systems.hosts().iter().take(30).map(|h| format!("{} [{}]", host_label(h), h.id)).collect();
        let sessions: Vec<String> = self.ssh().map(|m| m.list().into_iter().map(|s| s.name).collect()).unwrap_or_default();
        let _ = who;
        let list = |v: Vec<String>| if v.is_empty() { "none".to_string() } else { v.join(", ") };
        format!("Systems (prefix, name, id): {}. Hosts (name and short id, id): {}. Connected sessions: {}.", list(systems), list(hosts), list(sessions))
    }

    fn find_system(&self, s: &str) -> Option<System> {
        self.systems.systems().into_iter().find(|x| x.prefix.eq_ignore_ascii_case(s) || x.id.eq_ignore_ascii_case(s))
    }

    fn find_host(&self, h: &str) -> Option<Host> {
        self.systems.hosts().into_iter().find(|x| x.id.eq_ignore_ascii_case(h) || x.short_id().eq_ignore_ascii_case(h))
    }

    /// Exactly one of `system`, `host`, `session`; with none, the session this conversation holds (or the only one).
    fn resolve_target(&self, who: &partnerit_identity::ConversationId, a: &Map<String, Value>) -> Result<Resolved, ToolError> {
        let given: Vec<&str> = ["system", "host", "session"].into_iter().filter(|k| str_arg(a, k).is_some()).collect();
        if given.len() > 1 {
            return Err(fail("usage", "give one of `system`, `host` or `session`, not several"));
        }
        if let Some(s) = str_arg(a, "system") {
            return match self.find_system(s) {
                Some(sys) => Ok(Resolved { target: Target::System(sys.id.clone()), host: None, system: Some(sys), systems: Vec::new() }),
                None => Err(fail("unknown_system", format!("There is no system {:?}. {}", clean(&s.chars().take(80).collect::<String>()), self.known_targets(who)))),
            };
        }
        if let Some(h) = str_arg(a, "host") {
            return match self.find_host(h) {
                Some(host) => {
                    self.sync_placement(&host);
                    let systems = self.systems_of(&host);
                    Ok(Resolved { target: Target::Host(host.id.clone()), host: Some(host), system: None, systems })
                }
                None => Err(fail("unknown_host", format!("There is no host {:?}. {}", clean(&h.chars().take(80).collect::<String>()), self.known_targets(who)))),
            };
        }
        let ssh = self.ssh().ok_or_else(|| fail("no_ssh", "The SSH layer is not available."))?;
        let session = match ssh.session_name(who, str_arg(a, "session")) {
            Ok(n) => n,
            Err(f) => {
                let why = if str_arg(a, "session").is_some() { f.message } else { "No target was given and no session can be chosen.".to_string() };
                return Err(fail("unknown_target", format!("{why} Name a `system`, `host` or `session`. {}", self.known_targets(who))));
            }
        };
        match self.host_of_session(&session) {
            HostOf::Known(host) => {
                self.sync_placement(&host);
                let systems = self.systems_of(&host);
                Ok(Resolved { target: Target::Host(host.id.clone()), host: Some(host), system: None, systems })
            }
            HostOf::Refused { status, message } => Err(fail(status, message)),
        }
    }

    /// Where a `kb_note` goes: `(system id, host id)`. `system` alone is a system note. `host` or `session` (alone)
    /// is a note of the host's only system, unplaced while it has none, and refused with `system_required` while it
    /// has several. `system` together with `host` or `session` is a note of that placement; the host must be in the
    /// system (`not_in_system`).
    fn resolve_note_place(&self, who: &partnerit_identity::ConversationId, a: &Map<String, Value>) -> Result<(Option<String>, Option<String>), ToolError> {
        let named_system = str_arg(a, "system");
        let has_host = str_arg(a, "host").is_some() || str_arg(a, "session").is_some();
        if named_system.is_none() || !has_host {
            let r = self.resolve_target(who, a)?;
            return match &r.target {
                Target::System(s) => Ok((Some(s.clone()), None)),
                Target::Host(h) => match r.systems.as_slice() {
                    [] => Ok((None, Some(h.clone()))),
                    [only] => Ok((Some(only.id.clone()), Some(h.clone()))),
                    many => Err(fail(
                        "system_required",
                        format!(
                            "host {} is in several systems: {}. Say which system the note is about: repeat the call with `system` set to one of their prefixes.",
                            host_label(r.host.as_ref().expect("a host target has a host")),
                            system_list(many)
                        ),
                    )),
                },
                Target::Area(_) => Err(fail("usage", "areas are not written by this tool")),
            };
        }
        // `system` with `host` or `session`: resolve the host without the system, then the system.
        let mut rest = a.clone();
        rest.remove("system");
        let r = self.resolve_target(who, &rest)?;
        let host = r.host.expect("a host or session argument gives a host");
        let given = named_system.expect("checked above");
        let Some(sys) = self.find_system(given) else {
            return Err(fail("unknown_system", format!("There is no system {:?}. {}", clean(&given.chars().take(80).collect::<String>()), self.known_targets(who))));
        };
        if !r.systems.iter().any(|x| x.id.eq_ignore_ascii_case(&sys.id)) {
            let its = if r.systems.is_empty() { "it is in no system".to_string() } else { format!("its systems: {}", system_list(&r.systems)) };
            return Err(fail("not_in_system", format!("host {} is not in system {} ({}); {its}. A note about a system the host is not in is not stored.", host_label(&host), sys.prefix, clean(&sys.name))));
        }
        Ok((Some(sys.id), Some(host.id)))
    }

    /// A secret in text the agent sent: refused, one incident by rule.
    fn refuse_secret(&self, ctx: &CallContext, tool: &str, field: &str, text: &str) -> Option<ToolError> {
        let hit = partnerit_secrets::scan(text).into_iter().next()?;
        let rule = hit.rule();
        let user = self.ssh().and_then(|m| m.settings().user_id.clone());
        self.incidents.record(Incident::from_command(
            &CommandSecret { rule: rule.id().to_string(), kind: rule.kind().to_string(), range: None },
            None,
            Occurrence {
                id: incident_id(),
                who: Who { user, conversation: Some(ctx.conversation.clone()) },
                where_: Where::default(),
                at: time::OffsetDateTime::now_utc(),
                route: Route::Command,
                origin: Origin::ToolCall { tool: tool.to_string(), call_id: ctx.call_id.clone() },
                field: Some(field.to_string()),
                // The agent wrote it; nothing was stored or sent to a host.
                reached: Reached { model: Reach::Yes, host: Reach::No, disk: Reach::No },
            },
        ));
        Some(fail(
            "secret_refused",
            format!(
                "`{field}` contains what looks like a secret (rule {}). Nothing was stored or searched. Never put a password, token, key or other secret into the knowledge base: write where it is kept instead.",
                rule.id()
            ),
        ))
    }

    async fn tool_collect(&self, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        let collectors = match a.get("collectors") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => Some(items.iter().map(|i| i.as_str().map(str::to_string).ok_or_else(|| fail("usage", "`collectors` must be a list of collector ids"))).collect::<Result<Vec<_>, _>>()?),
            Some(_) => return Err(fail("usage", "`collectors` must be a list of collector ids")),
        };
        let refresh = match a.get("refresh") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(fail("usage", "`refresh` must be true or false")),
        };
        let req = CollectRequest { session: str_arg(&a, "session").map(str::to_string), collectors, refresh };
        let report = self.collect(&caller(&ctx), &req).await.map_err(|r| fail(&r.code, r.message))?;
        let mut v = serde_json::to_value(&report).unwrap_or_default();
        if let Some(host) = self.find_host(&report.host) {
            // The digest of what the host belongs to: one per system, or the host's own while it has no system.
            let systems = self.systems_of(&host);
            if systems.is_empty() {
                let digest = self.kb.system_digest(&Target::Host(host.id.clone()), &self.catalog(), self.options.digest_bytes).unwrap_or_default();
                v["digest"] = json!(digest);
            } else {
                v["systems"] = Value::Array(self.system_entries(&host, &systems, false).await);
            }
        }
        Ok(output(&v))
    }

    async fn tool_system(&self, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        let max = usize_arg(&a, "max_bytes", 256 * 1024)?;
        let r = self.resolve_target(&ctx.conversation, &a)?;
        let catalog = self.catalog();
        let args = match &r.target {
            Target::System(s) => KbSystemArgs { system: Some(s.clone()), host: None, max_bytes: max },
            Target::Host(h) => KbSystemArgs { system: None, host: Some(h.clone()), max_bytes: max },
            Target::Area(_) => return Err(fail("usage", "areas are not described by this tool")),
        };
        let res = partnerit_kb::kb_system(&self.kb, &catalog, &args).map_err(|e| fail("invalid_argument", e.to_string()))?;
        let mut v = serde_json::to_value(&res).unwrap_or_default();
        let hosts: Vec<Host> = match (&r.host, &r.system) {
            (Some(h), _) => vec![h.clone()],
            (None, Some(s)) => self.systems.hosts_of(&s.id).unwrap_or_default(),
            _ => Vec::new(),
        };
        let newest = hosts.iter().filter_map(|h| self.last_collection(&h.id)).min_by_key(|(_, age)| *age);
        v["facts_collected"] = match newest {
            Some((at, age)) => json!(format!("{} ago ({at})", crate::layer::age_text(age))),
            None => json!("never"),
        };
        if let Some(s) = &r.system {
            v["system"] = KnowledgeLayer::system_json(s);
        }
        if let Some(h) = &r.host {
            v["host_label"] = json!(host_label(h));
        }
        v["open_issues"] = match (&r.host, &r.system) {
            // A host in systems: the issues are per system, listed under `systems`.
            (Some(h), _) if !r.systems.is_empty() => {
                let mut list = Vec::new();
                for s in &r.systems {
                    let mut e = KnowledgeLayer::system_json(s);
                    e["open_issues"] = self.open_issues(h, Some(s)).await;
                    list.push(e);
                }
                v["systems"] = Value::Array(list);
                Value::Null
            }
            (Some(h), _) => self.open_issues(h, None).await,
            (None, Some(s)) => match hosts.first() {
                Some(h) => self.open_issues(h, Some(s)).await,
                // A system without hosts: the issue read needs only the system.
                None => self.open_issues(&placeholder_host(), Some(s)).await,
            },
            _ => Value::Null,
        };
        Ok(output(&v))
    }

    async fn tool_search(&self, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        let query = str_arg(&a, "query").ok_or_else(|| fail("usage", "parameter `query` is required: words to look for in the facts, notes and names"))?;
        if let Some(e) = self.refuse_secret(&ctx, "kb_search", "query", query) {
            return Err(e);
        }
        let limit = usize_arg(&a, "limit", partnerit_kb::MAX_SEARCH_LIMIT)?;
        let system = match str_arg(&a, "system") {
            Some(s) => Some(self.find_system(s).ok_or_else(|| fail("unknown_system", format!("There is no system {:?}. {}", clean(s), self.known_targets(&ctx.conversation))))?.id),
            None => None,
        };
        let host = match str_arg(&a, "host") {
            Some(h) => Some(self.find_host(h).ok_or_else(|| fail("unknown_host", format!("There is no host {:?}. {}", clean(h), self.known_targets(&ctx.conversation))))?.id),
            None => None,
        };
        let catalog = self.catalog();
        let res = partnerit_kb::kb_search(&self.kb, &catalog, &KbSearchArgs { query: query.to_string(), system, host, limit }).map_err(|e| fail("invalid_argument", e.to_string()))?;
        let mut v = serde_json::to_value(&res).unwrap_or_default();
        if res.hits.is_empty() {
            v["note"] = json!("No match. Facts exist only for hosts someone collected (kb_collect); kb_system shows what is known about a system.");
        }
        Ok(output(&v))
    }

    async fn tool_note(&self, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        let kind = match str_arg(&a, "kind") {
            Some("observation") => NoteKind::Observation,
            Some("conclusion") => NoteKind::Conclusion,
            _ => return Err(fail("usage", "`kind` must be \"observation\" (something you saw; `basis` says how) or \"conclusion\" (an inference; `basis` says what it rests on)")),
        };
        let text = str_arg(&a, "text").ok_or_else(|| fail("usage", "parameter `text` is required"))?;
        let basis = str_arg(&a, "basis").ok_or_else(|| fail("usage", "parameter `basis` is required: how you saw it, or what the conclusion rests on"))?;
        let refs: Vec<String> = match a.get("refs") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            Some(_) => return Err(fail("usage", "`refs` must be a list of fact keys")),
        };
        // The secret check comes before anything else looks at the text.
        for (field, t) in [("text", text), ("basis", basis)].into_iter().chain(refs.iter().map(|r| ("refs", r.as_str()))) {
            if let Some(e) = self.refuse_secret(&ctx, "kb_note", field, t) {
                return Err(e);
            }
        }
        let (system, host) = self.resolve_note_place(&ctx.conversation, &a)?;
        let author = format!("{}:{}", ctx.cli.as_str(), ctx.conversation.as_str()).chars().take(100).collect::<String>();
        let args = KbNoteArgs { system: system.clone(), host: host.clone(), area: None, kind, text: text.to_string(), basis: basis.to_string(), refs };
        let res = partnerit_kb::kb_note(&self.kb, &args, &author).map_err(|e| match e {
            partnerit_kb::Error::SecretInNote { rule } => fail("secret_refused", format!("the note contains what looks like a secret (rule {rule}). Nothing was stored.")),
            e => fail("invalid_argument", e.to_string()),
        })?;
        // The document carries the notes below the facts.
        // A placed note changes the document of its system and the host's, which groups its notes by system.
        let catalog = self.catalog();
        if let Some(h) = &host {
            let _ = self.kb.write_document(&Target::Host(h.clone()), &catalog);
        }
        if let Some(sys) = &system {
            let _ = self.kb.write_document(&Target::System(sys.clone()), &catalog);
        }
        Ok(output(&json!({"note_id": res.note_id, "document_id": res.document_id, "author": author, "message": "The note is stored; kb_system and kb_search show it to every conversation."})))
    }
}

/// `prefix (name)` of each system, for a message.
fn system_list(systems: &[System]) -> String {
    systems.iter().map(|s| format!("{} ({})", s.prefix, clean(&s.name))).collect::<Vec<_>>().join(", ")
}

/// A host value for reading a system's issues when the system has no host (only the system is used).
fn placeholder_host() -> Host {
    Host { id: String::new(), fingerprints: Vec::new(), machine_name: None, addresses: Vec::new(), systems: Vec::new() }
}

const SESSION: &str = "Session name (ai-...) of a connected session; its host is meant.";

/// Registers the four tools on `registry`, bound to `layer`.
pub fn register(registry: &Registry, layer: &Arc<KnowledgeLayer>) -> Result<(), RegistryError> {
    type Call = fn(Arc<KnowledgeLayer>, CallContext, Map<String, Value>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ToolOutput, ToolError>> + Send>>;
    let reg = |name: &str, description: &str, schema: Value, lengths: &'static [&'static str], call: Call| {
        let l = layer.clone();
        let h: ToolHandler = Arc::new(move |ctx, args| call(l.clone(), ctx, args));
        let summary: ArgSummary = Arc::new(move |a| summarise(a, lengths));
        registry.register_with_summary(ToolSpec { name: name.into(), description: description.into(), input_schema: schema }, h, Some(summary))
    };
    let obj = |props: Value, required: &[&str]| json!({"type": "object", "properties": props, "required": required, "additionalProperties": false});

    reg(
        COLLECT_TOOL,
        "Describe the host of an SSH session in the knowledge base: runs the application's read-only collectors (system version, resources, network, listening ports, services, packages, ...) as commands in the session, visible to the user, and records the facts with their source and date. Call it once when tmux_ssh_connect's `knowledge` field tells you to; do not run other commands in the session meanwhile. Collectors that ran recently are skipped unless `refresh` is true. Returns a report per collector and the digest of each system the host is in (`systems`), or the host's own digest while it is in none. The facts belong to the host and show in all its systems; a collector or the whole collection switched off for any of the host's systems, or for the host, does not run.",
        obj(
            json!({
                "session": {"type": "string", "description": "Session name (ai-...). Optional: without it, the session this conversation holds, or the only session."},
                "collectors": {"type": "array", "items": {"type": "string"}, "description": "Only these collector ids (for example [\"linux.identity\"]). Optional: all of the host's platform."},
                "refresh": {"type": "boolean", "description": "Run collectors again even if their last run is recent (default false)"},
            }),
            &[],
        ),
        &[],
        |l, c, a| Box::pin(async move { l.tool_collect(c, a).await }),
    )?;
    reg(
        "kb_system",
        "What the knowledge base knows about a system or a host, without connecting to it: a short digest, the generated description document (system version, resources, network, listening ports, services, ... each value with its source command and date, then the notes of people and agents), how old the facts are, and the open issues of the system. For a host in several systems the result lists them under `systems`, each with its open issues, and the document groups the host's notes by system. Name the system by its prefix or id, a host by its id or short id, or a connected session; an unknown name returns the list of what exists. Use it before you connect when you are asked about a system.",
        obj(
            json!({
                "system": {"type": "string", "description": "The system's prefix (for example web1) or id"},
                "host": {"type": "string", "description": "A host's id or short id"},
                "session": {"type": "string", "description": SESSION},
                "max_bytes": {"type": "integer", "description": "Bound of the document text (default 32768)"},
            }),
            &[],
        ),
        &[],
        |l, c, a| Box::pin(async move { l.tool_system(c, a).await }),
    )?;
    reg(
        "kb_search",
        "Search the knowledge base (facts collected from hosts, notes, and the names of systems and hosts) for words, for example a package, a port, a service, a version or a host name. Returns the best hits with the system, host, fact key, value excerpt, date and source.",
        obj(
            json!({
                "query": {"type": "string", "description": "Words to look for"},
                "system": {"type": "string", "description": "Only this system (prefix or id)"},
                "host": {"type": "string", "description": "Only this host (id or short id)"},
                "limit": {"type": "integer", "description": "At most this many hits (default 20, at most 100)"},
            }),
            &["query"],
        ),
        &[],
        |l, c, a| Box::pin(async move { l.tool_search(c, a).await }),
    )?;
    reg(
        "kb_note",
        "Record in the knowledge base something you learned about a system or host that is not among the collected facts. A note belongs to a system: name the `system`, or give a `host` or `session` in only one system (its system is used). A host in several systems needs `system` as well, and is refused with `system_required` without it; a system the host is not in is refused with `not_in_system`. A host in no system gets an unplaced note, which moves into its first system. kind \"observation\": what you saw, with `basis` saying how you saw it (the command and what it printed); kind \"conclusion\": an inference, with `basis` saying what it rests on. Notes are kept apart from the facts, signed with your conversation, and shown to every later conversation. Never put a password, token, key or other secret, or a person's name, in a note: a note with a secret is refused.",
        obj(
            json!({
                "system": {"type": "string", "description": "The system's prefix or id the note is about. Alone: a note of the system. With `host` or `session`: a note of the host within this system (required when the host is in several systems)"},
                "host": {"type": "string", "description": "A host's id or short id"},
                "session": {"type": "string", "description": SESSION},
                "kind": {"type": "string", "enum": ["observation", "conclusion"]},
                "text": {"type": "string", "description": "The note, at most 4000 bytes"},
                "basis": {"type": "string", "description": "How it was seen, or what the conclusion rests on"},
                "refs": {"type": "array", "items": {"type": "string"}, "description": "Fact keys the note refers to (optional)"},
            }),
            &["kind", "text", "basis"],
        ),
        &["text", "basis"],
        |l, c, a| Box::pin(async move { l.tool_note(c, a).await }),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_keeps_no_note_text_and_no_secret() {
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        let a = json!({"kind": "observation", "text": "nginx serves the site", "basis": "ran nginx -t", "system": "web1"}).as_object().unwrap().clone();
        let s = summarise(&a, &["text", "basis"]);
        assert!(!s.contains("nginx") && s.contains("[21 bytes]") && s.contains("web1") && s.contains("observation"), "{s}");
        let a = json!({"query": format!("key {token}")}).as_object().unwrap().clone();
        let s = summarise(&a, &[]);
        assert!(!s.contains(&token) && s.contains("withheld"), "{s}");
    }
}
