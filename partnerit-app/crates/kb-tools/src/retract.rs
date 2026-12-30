//! `kb_retract` (job-7frg): an agent takes back what agents recorded by mistake. `kb_fact` replaces the value of a key; a wrong
//! key, a way into a host that does not exist and a wrong note need this.
//!
//! What is looked for is only what the call may see: the facts of `Kb::facts_seen` and the notes the host's or the system's
//! document shows this agent. The refusals name nothing else, so an agent of a workspace does not learn from them that
//! something exists. What a person wrote or a collector read is refused with what to do instead.

use std::collections::BTreeMap;

use partnerit_audit::{Context, Event};
use partnerit_kb::{is_connection_collector, parse_access_key, AgentFact, Error, Fact, Note, Target, MAX_RETRACT_WHY, PERSON_AUTHOR_PREFIX};
use partnerit_mcp::{CallContext, ToolError, ToolOutput};
use partnerit_systems::{Host, System, View};
use serde_json::{json, Map, Value};

use crate::layer::{clean, host_label, KnowledgeLayer};
use crate::reader::{granted, granted_refusal};
use crate::tools::{author_of, fail, kb_failure, output, str_arg, system_list};

pub(crate) const RETRACT_TOOL: &str = "kb_retract";

pub(crate) const DESCRIPTION: &str = "Take back something an agent recorded by mistake in the knowledge base: a fact under a wrong key (`key`), a whole way into a host that is wrong (`entry`, for example access.web[https-443], with all its fields), or a wrong note (`note`, by its id). Give exactly one of the three, the host or system it is recorded for, and `why`. It works for what any conversation recorded, also an earlier one or one on another core. A wrong value alone needs no retraction: record the right one with kb_fact under the same key. After a retraction record the right thing with kb_fact or kb_note, when there is one. What the user wrote is refused (ask the user, who changes it in the Systems view), and so is what a collector or a connection read (kb_collect with `refresh` reads it again); of a way in with several sources only the agents' fields go, and the result lists what remains. A retracted thing is no longer shown anywhere, its history is kept, and kb_fact with the same key brings the key back. When nothing matches, the refusal lists the agents' keys or notes there are.";

/// How many keys or notes of agents a refusal lists.
const LISTED: usize = 15;

pub(crate) fn schema(session: &str, protocol: &str) -> Value {
    json!({
        "key": {"type": "string", "description": "The key of one fact, as kb_system shows it, for example access.web[https-443].url or service[nginx]"},
        "entry": {"type": "string", "description": "A whole way into the host, access.<protocol>[<id>] without a field"},
        "note": {"type": "string", "description": "The id of a note, as kb_system and kb_search (`note_id`) show it"},
        "why": {"type": "string", "description": "What was wrong, one line (at most 500 characters); kept with the retraction. Never a secret"},
        "host": {"type": "string", "description": "The name, id or short id of the host, cluster or account it is recorded for"},
        "session": {"type": "string", "description": session},
        "protocol": {"type": "string", "description": protocol},
        "system": {"type": "string", "description": "The system's prefix or id. With `host` or `session`: what was recorded for the host within this system. Alone: a note of the system or of its hosts"},
    })
}

/// What the call takes back.
#[derive(Clone, Copy)]
enum What<'a> {
    Key(&'a str),
    /// The key prefix of the entry, `access.web[https-443].`.
    Entry(&'a str),
}

impl What<'_> {
    fn is(self, key: &str) -> bool {
        match self {
            What::Key(k) => key == k,
            What::Entry(p) => key.starts_with(p),
        }
    }

    /// What the agent named, for a message.
    fn named(self) -> String {
        let (What::Key(s) | What::Entry(s)) = self;
        format!("{:?}", clean(&s.trim_end_matches('.').chars().take(120).collect::<String>()))
    }
}

/// How much of the beginning and the end two keys share, in bytes: enough to put a mistyped key's neighbours first.
fn likeness(a: &str, b: &str) -> usize {
    let same = |x: &mut dyn Iterator<Item = (u8, u8)>| x.take_while(|(x, y)| x.eq_ignore_ascii_case(y)).count();
    let start = same(&mut a.bytes().zip(b.bytes()));
    let end = same(&mut a.bytes().rev().zip(b.bytes().rev()));
    (start + end).min(a.len().min(b.len()))
}

/// Something of the same key or entry that stays, and what to do about it.
fn collected_left(f: &Fact) -> Value {
    let connection = is_connection_collector(&f.collector);
    json!({
        "key": f.key, "value": f.value.display(), "source": if connection { "connection" } else { "collected" }, "by": f.collector, "at": f.collected_at,
        "what_to_do": if connection { "a connection that worked recorded it; when it is outdated, ask the user to retire the entry in the Systems view" } else { "a collector read it; when it is outdated, kb_collect with `refresh` reads it again" },
    })
}

fn recorded_left(f: &AgentFact, system: Option<String>) -> Value {
    let person = f.names_person();
    json!({
        "key": f.key, "value": f.value.display(), "source": if person { "person" } else { "agent" }, "by": f.author, "at": f.recorded_at, "system": system,
        "what_to_do": if person { "the user wrote it: ask the user, who changes it in the Systems view" } else { "an agent recorded it for another place: repeat the call with this `system`, or without `system` when none is given here" },
    })
}

fn quoted(s: &str) -> String {
    let short: String = s.chars().take(80).collect();
    format!("{:?}{}", clean(&short), if s.chars().count() > 80 { "…" } else { "" })
}

fn stored_failure(e: Error) -> ToolError {
    match e {
        Error::SecretInFact { rule } | Error::SecretInNote { rule } => fail("secret_refused", format!("the reason contains what looks like a secret (rule {rule}). Nothing was changed.")),
        Error::NotAnAgents(_) => fail("written_by_person", "The user wrote it, so no agent takes it back. Nothing was changed. Ask the user, who changes or deletes it in the Systems view."),
        e => fail("invalid_argument", kb_failure(&e)),
    }
}

impl KnowledgeLayer {
    /// `kb_retract`: see [`DESCRIPTION`].
    pub(crate) async fn tool_retract(&self, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        let given: Vec<&str> = ["key", "entry", "note"].into_iter().filter(|k| str_arg(&a, k).is_some()).collect();
        let [one] = given[..] else {
            return Err(fail("usage", "give exactly one of `key` (one fact), `entry` (a whole way into a host, access.<protocol>[<id>]) and `note` (the id of a note). Nothing was changed"));
        };
        let named = str_arg(&a, one).unwrap_or_default();
        let why = str_arg(&a, "why").ok_or_else(|| fail("usage", "parameter `why` is required: what was wrong, one line. Nothing was changed"))?;
        // The secret check comes before anything else looks at the text.
        for (field, t) in [("why", why), (one, named)] {
            if let Some(e) = self.refuse_secret(&ctx, RETRACT_TOOL, field, t) {
                return Err(e);
            }
        }
        if why.chars().count() > MAX_RETRACT_WHY || why.chars().any(char::is_control) {
            return Err(fail("usage", format!("`why` must be one line of at most {MAX_RETRACT_WHY} characters. Nothing was changed")));
        }
        let view = self.view(&ctx);
        if one == "note" {
            return self.retract_note(&ctx, &view, &a, named, why);
        }
        let prefix;
        let what = if one == "entry" {
            let k = parse_access_key(&format!("{}.label", named.trim_end_matches('.'))).ok().flatten();
            let k = k.ok_or_else(|| fail("usage", format!("`entry` is {}, and it must name a whole way into a host: access.<protocol>[<id>] without a field, for example access.web[https-443]. One field is a `key`. Nothing was changed", quoted(named))))?;
            prefix = partnerit_kb::AccessKey::entry_prefix(&k.protocol, &k.id);
            What::Entry(&prefix)
        } else {
            What::Key(named)
        };
        self.retract_facts(&ctx, &view, &a, what, why)
    }

    /// The host the call names, and the system when it names one that the host is in; `None` when it names a system alone.
    fn retract_place(&self, ctx: &CallContext, view: &View, a: &Map<String, Value>) -> Result<Option<(Host, Vec<System>, Option<System>)>, ToolError> {
        let system = str_arg(a, "system");
        if system.is_some() && str_arg(a, "host").is_none() && str_arg(a, "session").is_none() {
            return Ok(None);
        }
        let mut rest = a.clone();
        rest.remove("system");
        let r = self.resolve_target(&ctx.conversation, view, &rest)?;
        let host = r.host.expect("without `system` the target is a host");
        let Some(given) = system else { return Ok(Some((host, r.systems, None))) };
        if granted(view, &host.id) {
            return Err(granted_refusal(&host));
        }
        let sys = view.find_system(given).ok_or_else(|| self.unknown_system(&ctx.conversation, view, given))?;
        if !r.systems.iter().any(|x| x.id.eq_ignore_ascii_case(&sys.id)) {
            let its = if r.systems.is_empty() { "it is in no system".to_string() } else { format!("its systems: {}", system_list(&r.systems)) };
            return Err(fail("not_in_system", format!("{} is not in system {} ({}); {its}. Nothing was changed.", host_label(&host), sys.prefix, clean(&sys.name))));
        }
        Ok(Some((host, r.systems, Some(sys))))
    }

    fn retract_facts(&self, ctx: &CallContext, view: &View, a: &Map<String, Value>, what: What<'_>, why: &str) -> Result<ToolOutput, ToolError> {
        let Some((host, systems, system)) = self.retract_place(ctx, view, a)? else {
            return Err(fail("usage", "a fact belongs to a host: name the `host` or the `session` too; `system` then says that the fact was recorded for the host within that system. Nothing was changed"));
        };
        let seen = self.seen(view);
        // Any field tells whether the entry is one the agent may see.
        let asked = match what {
            What::Key(k) => k.to_string(),
            What::Entry(p) => format!("{p}label"),
        };
        if !self.kb.shows_key(seen.sight(), &host.id, &asked) {
            return Err(fail("not_in_scope", format!("{} is about a part of the {} that none of your systems has. Nothing was changed.", what.named(), host.kind.label())));
        }
        let (collected, recorded) = self.kb.facts_seen(seen.sight(), &host.id);
        let here = |f: &AgentFact| f.system_id.as_deref() == system.as_ref().map(|s| s.id.as_str());
        let prefix_of = |f: &AgentFact| f.system_id.as_ref().map(|id| systems.iter().find(|s| s.id == *id).map_or_else(|| id.clone(), |s| s.prefix.clone()));
        let ids: Vec<String> = recorded.iter().filter(|f| what.is(&f.key) && here(f) && !f.names_person()).map(|f| f.id.clone()).collect();
        let left: Vec<Value> = collected
            .iter()
            .filter(|f| what.is(&f.key))
            .map(collected_left)
            .chain(recorded.iter().filter(|f| what.is(&f.key) && !ids.contains(&f.id)).map(|f| recorded_left(f, prefix_of(f))))
            .collect();
        if ids.is_empty() {
            return Err(self.nothing_of_an_agent(&host, what, &left, &recorded, &prefix_of));
        }
        let author = author_of(ctx);
        let gone = self.kb.retract_agent_facts(&host.id, &ids, &author, why).map_err(stored_failure)?;
        if gone.is_empty() {
            return Err(fail("nothing_to_retract", "It was replaced or taken back a moment ago, so nothing was changed. Read it again with kb_system."));
        }
        // The documents that showed the facts, as after `kb_fact`: a fact of the whole host shows in every system of it, also in
        // one the agent may not see.
        let catalog = self.catalog();
        let _ = self.kb.write_document(&Target::Host(host.id.clone()), &catalog);
        let all = self.stored(&host.id).map(|h| h.systems).unwrap_or_default();
        for s in system.as_ref().map_or_else(|| all.clone(), |s| vec![s.id.clone()]) {
            let _ = self.kb.write_document(&Target::System(s), &catalog);
        }
        let of_system = match (&system, all.as_slice()) {
            (Some(s), _) => Some(s.id.clone()),
            (None, [only]) => Some(only.clone()),
            _ => None,
        };
        let data = json!({
            "what": match what { What::Key(_) => "fact", What::Entry(_) => "entry" }, "host": host.id, "system": system.as_ref().map(|s| &s.id),
            "keys": gone.iter().map(|g| &g.fact.key).collect::<Vec<_>>(), "facts": gone.iter().map(|g| &g.fact.id).collect::<Vec<_>>(), "retractions": gone.iter().map(|g| &g.retraction).collect::<Vec<_>>(),
            "value_bytes": gone.iter().map(|g| g.fact.value.display().len()).sum::<usize>(), "why_bytes": why.len(), "remaining": left.len(), "call_id": ctx.call_id,
        });
        self.audit_retraction(ctx, of_system, Some(host.id.clone()), data);
        let mut v = json!({
            "retracted": gone.iter().map(|g| json!({"key": g.fact.key, "value": g.fact.value.display(), "author": g.fact.author, "recorded_at": g.fact.recorded_at, "fact_id": g.fact.id})).collect::<Vec<_>>(),
            "host": host.id,
            "host_label": host_label(&host),
            "author": author,
        });
        if let Some(s) = &system {
            v["system"] = KnowledgeLayer::system_json(s);
        }
        let mut message = "Taken back: nothing shows it any more, and its history is kept. When there is a right one, record it now with kb_fact: the right `key`, `value`, `basis`, and this host. The same key recorded again comes back.".to_string();
        if !left.is_empty() {
            v["remaining"] = json!(left);
            message.push_str(" `remaining` lists what is still recorded under it from other sources, and what to do about each.");
        }
        v["message"] = json!(message);
        Ok(output(&v))
    }

    /// The refusal when no agent recorded what was named: whose it is, or the agents' keys that are most like it.
    fn nothing_of_an_agent(&self, host: &Host, what: What<'_>, left: &[Value], recorded: &[AgentFact], prefix_of: &dyn Fn(&AgentFact) -> Option<String>) -> ToolError {
        let from = |source: &str| left.iter().any(|l| l["source"] == source);
        if !left.is_empty() {
            let code = if from("agent") {
                "other_place"
            } else if from("person") {
                "written_by_person"
            } else {
                "collected_fact"
            };
            let list: Vec<String> = left
                .iter()
                .take(LISTED)
                .map(|l| {
                    let at = l["system"].as_str().map(|s| format!(", for system {s}")).unwrap_or_default();
                    let s = |k: &str| l[k].as_str().unwrap_or_default();
                    format!("{} ({} {}{at}): {}", s("key"), s("source"), clean(s("by")), s("what_to_do"))
                })
                .collect();
            return fail(code, format!("{} on {} holds nothing an agent recorded in this place, so nothing was changed. What is there: {}.", what.named(), host_label(host), list.join("; ")));
        }
        let (What::Key(asked) | What::Entry(asked)) = what;
        // One key may be held in several places: it is listed once, with them.
        let mut keys: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for f in recorded.iter().filter(|f| !f.names_person()) {
            keys.entry(&f.key).or_default().push(prefix_of(f).map_or_else(|| "the host".to_string(), |p| format!("system {p}")));
        }
        let mut near: Vec<(&str, Vec<String>)> = keys.into_iter().collect();
        near.sort_by_key(|(k, _)| std::cmp::Reverse(likeness(k, asked)));
        let total = near.len();
        let list: Vec<String> = near.iter().take(LISTED).map(|(k, places)| format!("{k} ({})", places.join(", "))).collect();
        let list = match total {
            0 => format!("No agent recorded a fact about {} that you can see.", host_label(host)),
            n if n > LISTED => format!("The keys agents recorded there, the most alike first ({LISTED} of {n}): {}.", list.join("; ")),
            _ => format!("The keys agents recorded there, the most alike first: {}.", list.join("; ")),
        };
        fail("nothing_to_retract", format!("There is no {} on {}. Nothing was changed. {list}", what.named(), host_label(host)))
    }

    /// The notes the call can name: those the document of the host or of the system shows the agent.
    fn notes_named(&self, ctx: &CallContext, view: &View, a: &Map<String, Value>) -> Result<(Vec<Note>, String), ToolError> {
        let of_host = |h: &str, s: Option<&str>| Target::host(h).map(|t| self.kb.notes_in(&t, s)).unwrap_or_default();
        match self.retract_place(ctx, view, a)? {
            Some((host, systems, system)) => {
                if granted(view, &host.id) {
                    return Err(granted_refusal(&host));
                }
                let mut notes: Vec<Note> = systems.iter().filter(|s| system.as_ref().is_none_or(|x| x.id == s.id)).flat_map(|s| of_host(&host.id, Some(&s.id))).collect();
                // An unplaced note may be about a system the agent does not see, so it is hidden as in the document.
                if system.is_none() && self.seen(view).sight().limits.is_none_or(|l| !l.partial.contains(&host.id)) {
                    notes.extend(of_host(&host.id, None));
                }
                Ok((notes, host_label(&host)))
            }
            None => {
                let given = str_arg(a, "system").unwrap_or_default();
                let sys = view.find_system(given).ok_or_else(|| self.unknown_system(&ctx.conversation, view, given))?;
                let mut notes = Target::system(&sys.id).map(|t| self.kb.notes_in(&t, Some(&sys.id))).unwrap_or_default();
                notes.extend(view.hosts_of(&sys.id).unwrap_or_default().iter().flat_map(|h| of_host(&h.id, Some(&sys.id))));
                Ok((notes, format!("the system {}", sys.prefix)))
            }
        }
    }

    fn retract_note(&self, ctx: &CallContext, view: &View, a: &Map<String, Value>, id: &str, why: &str) -> Result<ToolOutput, ToolError> {
        let (notes, place) = self.notes_named(ctx, view, a)?;
        let Some(note) = notes.iter().find(|n| n.id.eq_ignore_ascii_case(id)) else {
            let mut agents: Vec<&Note> = notes.iter().filter(|n| !n.author.starts_with(PERSON_AUTHOR_PREFIX)).collect();
            agents.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            let list: Vec<String> = agents.iter().take(LISTED).map(|n| format!("{} ({}): {}", n.id, &n.created_at[..10], quoted(&n.text))).collect();
            let list = if list.is_empty() { "No agent wrote a note there that you can see.".to_string() } else { format!("The agents' notes there, the newest first ({} of {}): {}.", list.len(), agents.len(), list.join("; ")) };
            return Err(fail("unknown_note", format!("There is no note {} of {place}. Nothing was changed. {list}", quoted(id))));
        };
        let author = author_of(ctx);
        let old = self.kb.retract_note(&note.id, &author, why).map_err(stored_failure)?;
        let host = old.document_id.strip_prefix("host:").map(str::to_string);
        let catalog = self.catalog();
        for t in host.iter().map(|h| Target::Host(h.clone())).chain(old.system_id.iter().map(|s| Target::System(s.clone()))) {
            let _ = self.kb.write_document(&t, &catalog);
        }
        let data = json!({"what": "note", "note": old.id, "document": old.document_id, "host": host, "system": old.system_id, "text_bytes": old.text.len(), "why_bytes": why.len(), "call_id": ctx.call_id});
        self.audit_retraction(ctx, old.system_id.clone(), host, data);
        Ok(output(&json!({
            "retracted": [{"note_id": old.id, "kind": old.kind, "text": old.text, "author": old.author, "created_at": old.created_at}],
            "document_id": old.document_id,
            "author": author,
            "message": "Taken back: nothing shows the note any more, and its history is kept. When there is a right one, write it now with kb_note, or with kb_fact when it is a single fact.",
        })))
    }

    fn audit_retraction(&self, ctx: &CallContext, system_id: Option<String>, host_id: Option<String>, data: Value) {
        let audit_ctx = Context { user_id: self.ssh().and_then(|m| m.settings().user_id.clone()), conversation: Some(ctx.conversation.clone()), system_id, host_id, session_key: None };
        let _ = self.audit.append(&audit_ctx, Event::Unknown { kind: "kb_retracted".into(), data });
    }
}

#[cfg(test)]
mod tests {
    use super::likeness;

    #[test]
    fn a_mistyped_key_is_closest_to_the_one_that_was_meant() {
        let mut keys = ["role", "access.ssh[22].port", "access.web[https-443].url", "access.web[cockpit].label"];
        keys.sort_by_key(|k| std::cmp::Reverse(likeness(k, "access.web[http-443].url")));
        assert_eq!(keys[0], "access.web[https-443].url");
        assert_eq!(keys[3], "role");
        assert_eq!(likeness("role", "role"), 4);
    }
}
