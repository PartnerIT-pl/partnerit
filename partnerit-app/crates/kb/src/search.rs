//! Search over the stored facts, notes and names, and the short digest for an agent that has just connected. Both
//! read only what is stored, which is already redacted. No index files: the current facts are in memory, and a
//! search walks them.

use std::collections::{BTreeMap, BTreeSet};

use partnerit_systems::RecordKind;
use serde::{Deserialize, Serialize};

use crate::kb::Inner;
use crate::model::{AgentFact, Confidence, Fact, Note, NoteKind, Target, Value};
use crate::render::{count_records, date, fact_route, host_name, hosts_of, scope_text, show, shown_systems, system_name};
use crate::scope::{agent_facts_in, state_in, systems_with, Sight};

/// Hits returned when the caller gives no limit.
pub const DEFAULT_SEARCH_LIMIT: usize = 20;
/// The most hits one search returns.
pub const MAX_SEARCH_LIMIT: usize = 100;
/// Longest excerpt of a value or a note in a hit, in characters.
pub const EXCERPT_CHARS: usize = 200;

/// Where to search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Scope {
    All,
    System(String),
    Host(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitKind {
    Fact,
    /// A fact an agent recorded (`kb_fact`).
    AgentFact,
    Note,
    /// A system or host name of the catalogue.
    Name,
}

/// A system a hit belongs to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SystemRef {
    pub id: String,
    pub name: String,
}

/// One search result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub kind: HitKind,
    /// For a fact the systems of its host (a host may be in several), for a note the note's system, for a name the
    /// system or the host's systems; empty for what belongs to no system.
    pub systems: Vec<SystemRef>,
    pub host_id: Option<String>,
    pub host_name: Option<String>,
    /// The fact key (facts and agents' facts).
    pub key: Option<String>,
    /// The id of a note, by which `kb_retract` names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_id: Option<String>,
    /// The value, the note text or the name, cut to [`EXCERPT_CHARS`].
    pub excerpt: String,
    /// `YYYY-MM-DD`: when the value was read or the note written (empty for a name).
    pub date: String,
    /// The collector (`linux.identity`), `agent <author> via <protocol> [session <name>]` for an agent's fact, the note's
    /// kind and author, or `catalogue`.
    pub source: String,
    pub confidence: Option<Confidence>,
    /// 0: the query equals a key, a value or a name; 1: every word of the query is present; 2: some are.
    pub rank: u8,
}

fn excerpt(s: &str) -> String {
    let mut out: String = s.chars().take(EXCERPT_CHARS).collect();
    if s.chars().count() > EXCERPT_CHARS {
        out.push('…');
    }
    out.replace('\n', " ")
}

struct Candidate {
    hit: SearchHit,
    exact: Vec<String>,
    haystack: String,
    /// Full timestamp, for ordering.
    at: String,
}

/// Searches; returns the best `limit` hits (bounded by [`MAX_SEARCH_LIMIT`]) and how many matched in all.
///
/// Scopes (placements come from the catalogue):
/// - `System(s)`: the facts of the hosts placed in `s` (the agents' facts of those hosts and of their placements in
///   `s`), the notes of `s` and the notes of those hosts in `s`. Of a cluster or an account only the facts in the scope of
///   its placement in `s` (see [`crate::scope`]);
/// - `Host(h)`: the facts of `h` (the agents' too, also of its current placements), its notes in its current systems
///   and its unplaced notes;
///   In both other scopes a hit names only the systems the fact belongs to.
/// - `All`: every fact, and every note a document shows (not the notes of a system a host has left).
///
/// For an agent in a workspace ([`Sight::limits`]) each of them is cut to the catalogue: no fact, note or name of a record or
/// a system that is not in it, the notes of a group only when the group is visible, and no such match in the number of
/// matches.
pub(crate) fn search(inner: &Inner, catalog: Sight<'_>, query: &str, scope: &Scope, limit: usize) -> (Vec<SearchHit>, usize) {
    let q = query.trim().to_lowercase();
    let tokens: Vec<String> = q.split_whitespace().take(10).map(|t| t.chars().take(100).collect()).collect();
    if tokens.is_empty() {
        return (Vec::new(), 0);
    }
    let refs = |ids: &[String]| -> Vec<SystemRef> { ids.iter().map(|s| SystemRef { id: s.clone(), name: system_name(catalog, s) }).collect() };
    let in_system = |h: &str, s: &str| catalog.systems_of(h).iter().any(|x| x == s);
    let mut cands: Vec<Candidate> = Vec::new();
    let limit_to = match scope {
        Scope::System(s) => Target::System(s.clone()),
        // No one system: nothing is left out.
        Scope::All | Scope::Host(_) => Target::Area(String::new()),
    };
    let fact_hit = |f: &Fact| {
        let hname = host_name(inner, catalog, &f.host_id);
        let systems = refs(&systems_with(inner, catalog, &f.host_id, &f.key));
        let snames: Vec<&str> = systems.iter().map(|s| s.name.as_str()).collect();
        let shown = show(&f.key, &f.value);
        let haystack = format!("{} {} {} {} {}", f.key, f.value.display(), shown, hname, snames.join(" ")).to_lowercase();
        Candidate {
            exact: vec![f.key.to_lowercase(), f.value.display().to_lowercase(), shown.to_lowercase()],
            hit: SearchHit {
                kind: HitKind::Fact,
                systems,
                host_id: Some(f.host_id.clone()),
                host_name: Some(hname),
                key: Some(f.key.clone()),
                note_id: None,
                excerpt: excerpt(&shown),
                date: date(&f.collected_at).to_string(),
                source: f.collector.clone(),
                confidence: Some(f.confidence),
                rank: 2,
            },
            haystack,
            at: f.collected_at.clone(),
        }
    };
    for h in inner.hosts.keys().filter(|h| catalog.shows(h)) {
        let keep = match scope {
            Scope::All => true,
            Scope::System(s) => in_system(h, s),
            Scope::Host(x) => x == h,
        };
        if keep {
            cands.extend(state_in(inner, catalog, &limit_to, h).current.values().map(fact_hit));
        }
    }
    let agent_hit = |f: &AgentFact| {
        let hname = host_name(inner, catalog, &f.host_id);
        let systems = match &f.system_id {
            Some(s) => refs(std::slice::from_ref(s)),
            None => refs(&systems_with(inner, catalog, &f.host_id, &f.key)),
        };
        let snames: Vec<&str> = systems.iter().map(|s| s.name.as_str()).collect();
        let shown = f.value.display();
        let haystack = format!("{} {} {} {} {} {}", f.key, f.subject.as_str(), shown, f.basis, hname, snames.join(" ")).to_lowercase();
        Candidate {
            exact: vec![f.key.to_lowercase(), shown.to_lowercase()],
            hit: SearchHit {
                kind: HitKind::AgentFact,
                systems,
                host_id: Some(f.host_id.clone()),
                host_name: Some(hname),
                key: Some(f.key.clone()),
                note_id: None,
                excerpt: excerpt(&shown),
                date: date(&f.recorded_at).to_string(),
                source: format!("agent {} via {}", f.author, fact_route(f)),
                confidence: None,
                rank: 2,
            },
            haystack,
            at: f.recorded_at.clone(),
        }
    };
    for ((h, system), facts) in inner.agent_facts.iter().filter(|((h, _), _)| catalog.shows(h)) {
        // A placement's fact shows while the host is in that system; a fact of the host always.
        let shown = system.as_deref().is_none_or(|s| in_system(h, s));
        let keep = shown
            && match scope {
                Scope::All => true,
                Scope::System(s) => in_system(h, s) && system.as_deref().is_none_or(|x| x == s.as_str()),
                Scope::Host(x) => x == h,
            };
        if keep {
            let visible: BTreeSet<&str> = agent_facts_in(inner, catalog, &limit_to, h, system.as_slice()).into_iter().map(|f| f.id.as_str()).collect();
            cands.extend(facts.values().filter(|f| visible.contains(f.id.as_str())).map(agent_hit));
        }
    }
    let note_hit = |n: &Note, system: Option<String>, host: Option<String>| {
        let systems = refs(&system.into_iter().collect::<Vec<_>>());
        let sname = systems.first().map(|s| s.name.clone()).unwrap_or_default();
        let hname = host.as_deref().map(|h| host_name(inner, catalog, h));
        let kind = match n.kind {
            NoteKind::Observation => "observation",
            NoteKind::Conclusion => "conclusion",
        };
        let haystack = format!("{} {} {} {} {}", n.text, n.basis, n.refs.join(" "), sname, hname.clone().unwrap_or_default()).to_lowercase();
        Candidate {
            exact: vec![n.text.to_lowercase()],
            hit: SearchHit {
                kind: HitKind::Note,
                systems,
                host_id: host,
                host_name: hname,
                key: None,
                note_id: Some(n.id.clone()),
                excerpt: excerpt(&n.text),
                date: date(&n.created_at).to_string(),
                source: format!("{kind} by {}", n.author),
                confidence: None,
                rank: 2,
            },
            haystack,
            at: n.created_at.clone(),
        }
    };
    for ((doc, system), notes) in &inner.notes {
        let host = doc.strip_prefix("host:");
        let keep = if let Some(sys) = doc.strip_prefix("system:") {
            catalog.shows_system(sys) && match scope {
                Scope::All => true,
                Scope::System(s) => s == sys,
                Scope::Host(_) => false,
            }
        } else if let Some(h) = host {
            // A placed note shows while the host is in that system; an unplaced note always.
            let shown = catalog.shows(h) && system.as_deref().map_or_else(|| catalog.shows_unplaced_notes(h), |s| in_system(h, s));
            shown
                && match scope {
                    Scope::All => true,
                    Scope::System(s) => system.as_deref() == Some(s.as_str()),
                    Scope::Host(x) => x == h,
                }
        } else {
            // An area's notes: only in the search over everything.
            matches!(scope, Scope::All) && catalog.shows_area(doc.strip_prefix("area:").unwrap_or(doc))
        };
        if keep {
            for n in notes {
                cands.push(note_hit(n, system.clone(), host.map(str::to_string)));
            }
        }
    }
    let name_hit = |name: &str, systems: Vec<SystemRef>, host: Option<String>, extra: &str| Candidate {
        exact: vec![name.to_lowercase()],
        haystack: format!("{name} {extra}").to_lowercase(),
        hit: SearchHit {
            kind: HitKind::Name,
            systems,
            host_name: host.as_ref().map(|_| name.to_string()),
            host_id: host,
            key: None,
            note_id: None,
            excerpt: excerpt(name),
            date: String::new(),
            source: "catalogue".into(),
            confidence: None,
            rank: 2,
        },
        at: String::new(),
    };
    for s in &catalog.systems {
        if matches!(scope, Scope::All) || matches!(scope, Scope::System(x) if *x == s.id) {
            cands.push(name_hit(&s.name, refs(std::slice::from_ref(&s.id)), None, s.role.as_deref().unwrap_or("")));
        }
    }
    for h in &catalog.hosts {
        if let Some(name) = &h.name {
            let keep = match scope {
                Scope::All => true,
                Scope::System(s) => h.systems.contains(s),
                Scope::Host(x) => *x == h.id,
            };
            if keep {
                cands.push(name_hit(name, refs(&h.systems), Some(h.id.clone()), ""));
            }
        }
    }
    let mut matched: Vec<(u8, usize, Candidate)> = Vec::new();
    for mut c in cands {
        let present = tokens.iter().filter(|t| c.haystack.contains(t.as_str())).count();
        if present == 0 {
            continue;
        }
        let rank = if c.exact.contains(&q) {
            0
        } else if present == tokens.len() {
            1
        } else {
            2
        };
        c.hit.rank = rank;
        matched.push((rank, present, c));
    }
    matched.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(b.1.cmp(&a.1))
            .then(b.2.at.cmp(&a.2.at))
            .then(a.2.hit.systems.cmp(&b.2.hit.systems))
            .then(a.2.hit.host_id.cmp(&b.2.hit.host_id))
            .then(a.2.hit.key.cmp(&b.2.hit.key))
            .then(a.2.hit.excerpt.cmp(&b.2.hit.excerpt))
    });
    let total = matched.len();
    let hits = matched.into_iter().take(limit.clamp(1, MAX_SEARCH_LIMIT)).map(|(_, _, c)| c.hit).collect();
    (hits, total)
}

/// Joins at most `max` items, adding "(+N more)".
fn some(items: &[String], max: usize) -> String {
    let mut s = items.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > max {
        s.push_str(&format!(" (+{} more)", items.len() - max));
    }
    s
}

/// The short text for an agent that has just connected; at most `max_bytes` (at least 200) bytes.
pub(crate) fn digest(inner: &Inner, catalog: Sight<'_>, target: &Target, max_bytes: usize) -> String {
    let hosts = hosts_of(inner, catalog, target);
    let mut lines: Vec<String> = Vec::new();
    let (what, notes): (String, Vec<&Note>) = match target {
        Target::System(s) => {
            let info = catalog.system(s);
            let mut w = format!("System \"{}\"", system_name(catalog, s));
            if let Some(r) = info.and_then(|i| i.role.as_deref()) {
                w.push_str(&format!(", role: {r}"));
            }
            match info.map(|i| i.areas.as_slice()).unwrap_or_default() {
                [] => {}
                [a] => w.push_str(&format!(", area {a}")),
                several => w.push_str(&format!(", areas {}", several.join(", "))),
            }
            let names: Vec<String> = hosts.iter().map(|h| host_name(inner, catalog, h)).collect();
            w.push_str(&format!(", {}{}{}.", count_records(catalog, &hosts), if names.is_empty() { "" } else { ": " }, names.join(", ")));
            // The system's notes and its hosts' notes in this system: never notes of another system.
            let mut notes: Vec<&Note> = inner.notes_of(&target.document_id(), Some(s)).iter().collect();
            notes.extend(hosts.iter().flat_map(|h| inner.notes_of(&format!("host:{h}"), Some(s))));
            (w, notes)
        }
        Target::Host(h) => {
            let systems = catalog.systems_of(h);
            let what = match catalog.kind(h) {
                RecordKind::Host => "Host",
                RecordKind::Cluster => "Cluster",
                RecordKind::CloudAccount => "Cloud account",
            };
            let w = match systems {
                _ if catalog.is_granted(h) => format!("{what} \"{}\", not in your workspace.", host_name(inner, catalog, h)),
                [] => format!("{what} \"{}\", not assigned to a system.", host_name(inner, catalog, h)),
                [s] => format!("{what} \"{}\" of the system \"{}\".", host_name(inner, catalog, h), system_name(catalog, s)),
                several => format!(
                    "{what} \"{}\" of the systems {}.",
                    host_name(inner, catalog, h),
                    several.iter().map(|s| format!("\"{}\"", system_name(catalog, s))).collect::<Vec<_>>().join(", ")
                ),
            };
            let mut notes = inner.host_notes(h, systems);
            notes.retain(|n| n.system_id.is_some() || catalog.shows_unplaced_notes(h));
            (w, notes)
        }
        Target::Area(a) => (format!("Area \"{a}\"."), inner.notes_of(&target.document_id(), None).iter().collect()),
    };
    lines.push(what);
    // The part of a shared cluster or account that this system has.
    if let Target::System(s) = target {
        lines.extend(hosts.iter().filter(|h| !catalog.kind(h).is_host()).take(10).map(|h| format!("- {} {}: {}.", catalog.kind(h).label(), host_name(inner, catalog, h), scope_text(catalog, h, s))));
    }
    let states: BTreeMap<&str, _> = hosts.iter().map(|h| (h.as_str(), state_in(inner, catalog, target, h))).collect();
    let runs: Vec<_> = hosts.iter().filter_map(|h| inner.hosts.get(h)).flat_map(|hs| hs.runs.values()).collect();
    let any_agent_fact = hosts.iter().any(|h| !agent_facts_in(inner, catalog, target, h, &shown_systems(catalog, target, h)).is_empty());
    let notes_hidden = matches!(target, Target::Host(h) if catalog.is_granted(h));
    if runs.is_empty() && notes.is_empty() && !any_agent_fact {
        let text = if notes_hidden { "No facts are known yet: no collector has run and no agent recorded a fact." } else { "Nothing is known yet: no collector has run, no agent recorded a fact and there are no notes." };
        lines.push(text.into());
        return bound(lines.join("\n"), max_bytes);
    }
    match runs.iter().map(|r| date(&r.collected_at)).max() {
        Some(d) => lines.push(format!("Last collection: {d} ({} collector run(s)). Facts below are read from the system; see the document for sources.", runs.len())),
        None => lines.push("No collector has run yet.".into()),
    }
    let mut to_confirm = Vec::new();
    for h in hosts.iter().take(10) {
        let hs = &states[h.as_str()];
        if hs.current.is_empty() {
            continue;
        }
        let get = |k: &str| hs.current.get(k).map(|f| show(k, &f.value));
        if !catalog.kind(h).is_host() {
            // Only which one it is. How this core reaches it, the rights and the workloads are in the digest that the
            // agents' tool adds (`partnerit-kb-tools`), because they differ from core to core.
            let known: Vec<String> = ["k8s.distribution", "k8s.version", "k8s.ns.count", "cloud.account", "cloud.partition", "cloud.alias"].iter().filter_map(|k| get(k).map(|v| format!("{k} = {v}"))).collect();
            if !known.is_empty() {
                lines.push(format!("- {}: {}.", host_name(inner, catalog, h), known.join(", ")));
            }
            continue;
        }
        let mut parts = Vec::new();
        if let Some(os) = get("os.release.pretty_name").or_else(|| match (get("os.release.name"), get("os.release.version_id")) {
            (Some(n), Some(v)) => Some(format!("{n} {v}")),
            (n, v) => n.or(v),
        }) {
            parts.push(os);
        }
        if let Some(k) = get("os.kernel.release") {
            parts.push(format!("kernel {k}"));
        }
        if let Some(a) = get("os.arch") {
            parts.push(a);
        }
        if let Some(c) = get("cpu.count") {
            parts.push(format!("{c} CPU(s)"));
        }
        if let Some(m) = get("mem.total_bytes") {
            parts.push(format!("{m} memory"));
        }
        if let Some(v) = get("virt.type") {
            parts.push(format!("virtualisation {v}"));
        }
        lines.push(format!("- {}: {}.", host_name(inner, catalog, h), if parts.is_empty() { "no identification yet".to_string() } else { parts.join(", ") }));
        let family = |base: &str, field: &str| -> Vec<(String, &Fact)> {
            hs.current
                .values()
                .filter_map(|f| {
                    let (b, i, fld) = crate::render::split_key(&f.key);
                    (b == base && fld == field).then(|| (i.unwrap_or("").to_string(), f))
                })
                .collect()
        };
        let mut ports: Vec<(String, String)> = family("net.listen", "addresses")
            .into_iter()
            .map(|(port, _)| {
                let prog = hs.current.get(&format!("net.listen[{port}].process")).map(|f| f.value.display());
                (port.clone(), prog.map(|p| format!("{port} ({p})")).unwrap_or(port))
            })
            .collect();
        ports.sort_by_key(|(p, _)| {
            let (proto, n) = p.split_once('/').unwrap_or((p, "0"));
            (proto.to_string(), n.parse::<u32>().unwrap_or(0))
        });
        if !ports.is_empty() {
            lines.push(format!("  Listening: {}.", some(&ports.into_iter().map(|(_, s)| s).collect::<Vec<_>>(), 20)));
        }
        let running: Vec<String> = family("svc", "state").into_iter().filter(|(_, f)| f.value == Value::text("running")).map(|(n, _)| n).collect();
        if !running.is_empty() {
            lines.push(format!("  Running services: {}.", some(&running, 15)));
        }
        let pkgs: Vec<String> = family("pkg.version", "").into_iter().map(|(n, f)| format!("{n} {}", f.value.display())).collect();
        if !pkgs.is_empty() {
            lines.push(format!("  Notable packages: {}.", some(&pkgs, 12)));
        }
        let containers: Vec<String> = family("container", "state").into_iter().map(|(n, f)| format!("{n} ({})", f.value.display())).collect();
        if !containers.is_empty() {
            lines.push(format!("  Containers: {}.", some(&containers, 10)));
        }
        for f in hs.current.values().filter(|f| f.confidence == Confidence::ToConfirm) {
            to_confirm.push(format!("{} {} = {}", host_name(inner, catalog, h), f.key, show(&f.key, &f.value)));
        }
    }
    // The facts of agents and of people: a different value of a key that was also collected is listed as a conflict.
    let mut agent_lines: Vec<String> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    let (mut agent_count, mut person_count) = (0, 0);
    for h in hosts.iter().take(10) {
        let facts = agent_facts_in(inner, catalog, target, h, &shown_systems(catalog, target, h));
        let of_people = facts.iter().filter(|f| f.names_person()).count();
        person_count += of_people;
        agent_count += facts.len() - of_people;
        let collected = states.get(h.as_str());
        let mut newest: Vec<&AgentFact> = facts.clone();
        newest.sort_by(|a, b| b.recorded_at.cmp(&a.recorded_at));
        for f in &facts {
            if let Some(c) = collected.and_then(|hs| hs.current.get(&f.key)).filter(|c| f.conflicts_with(c)) {
                conflicts.push(format!("{} {}: collected {}, {} {}", host_name(inner, catalog, h), f.key, show(&c.key, &c.value), if f.names_person() { "person" } else { "agent" }, f.value.display()));
            }
        }
        let shown: Vec<String> = newest
            .iter()
            .filter(|f| !collected.is_some_and(|hs| hs.current.contains_key(&f.key)))
            .map(|f| {
                let v: String = f.value.display().chars().take(80).collect();
                format!("{} = {v} ({}, {}{})", f.key, date(&f.recorded_at), if f.names_person() { "a person" } else { f.protocol.as_str() }, if f.origin.is_some() { ", on another core" } else { "" })
            })
            .collect();
        if !shown.is_empty() {
            agent_lines.push(format!("  {}: {}.", host_name(inner, catalog, h), some(&shown, 8)));
        }
    }
    if hosts.len() > 10 {
        lines.push(format!("- … and {} more host(s).", hosts.len() - 10));
    }
    if !to_confirm.is_empty() {
        lines.push(format!("To be confirmed: {}.", some(&to_confirm, 5)));
    }
    if agent_count + person_count > 0 {
        let people = if person_count > 0 { format!("Facts entered or confirmed by a person: {person_count}. ") } else { String::new() };
        lines.push(format!("{people}Facts recorded by agents: {agent_count}; a collected value of the same key wins.{}", if agent_lines.is_empty() { "" } else { " Newest not collected:" }));
        lines.extend(agent_lines);
    }
    if !conflicts.is_empty() {
        lines.push(format!("Conflicts (collected value shown, the recorded one differs): {}.", some(&conflicts, 5)));
    }
    if notes_hidden {
        lines.push("Notes: not shown.".into());
    } else if notes.is_empty() {
        lines.push("Notes: none.".into());
    } else {
        let mut sorted = notes.clone();
        sorted.sort_by(|a, b| (&b.created_at, &b.id).cmp(&(&a.created_at, &a.id)));
        lines.push(format!("Notes: {}. Newest:", notes.len()));
        for n in sorted.iter().take(3) {
            let kind = match n.kind {
                NoteKind::Observation => "observation",
                NoteKind::Conclusion => "conclusion",
            };
            let text: String = n.text.chars().take(160).collect();
            let more = if n.text.chars().count() > 160 { "…" } else { "" };
            lines.push(format!("  - {} {kind} by {}: {}{more} (note {})", date(&n.created_at), n.author, text.replace('\n', " "), n.id));
        }
    }
    bound(lines.join("\n"), max_bytes)
}

/// Cuts at a character boundary, marking the cut.
fn bound(text: String, max_bytes: usize) -> String {
    let max = max_bytes.max(200);
    if text.len() <= max {
        return text;
    }
    let total = text.len();
    let mark = format!("\n…(digest cut: {max} of {total} bytes are shown; the document of the same call and kb_search hold the rest)");
    let mut end = max.saturating_sub(mark.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{mark}", &text[..end])
}
