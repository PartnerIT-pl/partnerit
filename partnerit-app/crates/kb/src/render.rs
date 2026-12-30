//! The generated `ARCHITECTURE.md`: how things are, read from the systems, in the shape of the owner's knowledge
//! base (header with name, role, "State as of" and sources; identification, nodes and resources, storage, network
//! and addresses, listening ports, software with exact versions, services, containers, access and identity,
//! updates, firewall; the facts agents recorded, with their conflicts; "to be confirmed" items; sources), then the
//! notes, kept apart from the facts.
//!
//! The text depends only on the stored facts, runs and notes and on the caller's catalogue: no clock is read, so
//! rendering twice without new data gives the same bytes. "State as of" is the date of the newest collector run.
//!
//! Every value names its source as `S<n>`; the "Sources" list gives, for each `S<n>`, the collector, the host,
//! the date of its last run and the exact command. The first-read date and the command of each value are in
//! `facts.jsonl`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use partnerit_systems::RecordKind;

use crate::kb::{HostState, Inner};
use crate::scope::{agent_facts_in, divided, state_in, Sight};
use crate::model::{short_id, AgentFact, Confidence, Fact, Note, NoteKind, Target, Value};

/// The line between the generated facts and the notes.
/// The notes below it are rendered from `notes.jsonl`, which only grows (a change or a deletion of a person's note is a
/// further line): regeneration never loses a note, but text
/// typed into the file by hand is not kept (notes are added with `kb_note` / [`crate::Kb::add_note`]).
pub const NOTES_MARKER: &str = "<!-- partnerit-kb:notes - the facts above are regenerated from the fact store; the notes below are rendered from the notes record (notes.jsonl), which keeps every note; add notes with kb_note, text typed here by hand is not kept -->";

/// The name a host is shown with: the registry's machine name, else the name the host reported, else its short id.
pub(crate) fn host_name(inner: &Inner, catalog: Sight<'_>, host: &str) -> String {
    if let Some(n) = catalog.host(host).and_then(|h| h.name.clone()) {
        return n;
    }
    if let Some(Value::Text(n)) = inner.hosts.get(host).and_then(|h| h.current.get("host.name")).map(|f| &f.value) {
        return n.clone();
    }
    format!("host {}", short_id(host))
}

pub(crate) fn system_name(catalog: Sight<'_>, system: &str) -> String {
    catalog.system(system).map(|s| s.name.clone()).unwrap_or_else(|| format!("system {}", short_id(system)))
}

/// The hosts of a target, by name: the host itself, or the hosts the catalogue places in the system (with or without
/// data).
pub(crate) fn hosts_of(inner: &Inner, catalog: Sight<'_>, target: &Target) -> Vec<String> {
    let mut ids: BTreeSet<String> = BTreeSet::new();
    match target {
        Target::Host(h) => {
            ids.insert(h.clone());
        }
        Target::System(s) => {
            // The hosts placed in the system now; the knowledge base keeps no copy of the placements.
            ids.extend(catalog.hosts_in(s).map(|h| h.id.clone()));
        }
        Target::Area(_) => {}
    }
    let mut v: Vec<String> = ids.into_iter().collect();
    v.sort_by_key(|h| (host_name(inner, catalog, h), h.clone()));
    v
}

pub(crate) fn date(rfc3339: &str) -> &str {
    rfc3339.get(..10).unwrap_or(rfc3339)
}

/// Sections in document order: title and which keys belong there.
const SECTIONS: &[(&str, &[&str])] = &[
    ("Identification", &["host.", "os.", "virt.", "time."]),
    ("Resources", &["hw.", "cpu.", "mem."]),
    ("Storage", &["fs[", "disk[", "pool[", "lvm."]),
    ("Network and addresses", &["net.interfaces", "net.iface[", "net.ipv4_addresses", "net.route.", "net.dns."]),
    ("Listening ports", &["net.listen["]),
    ("Software", &["pkg.", "windows.features"]),
    ("Services", &["svc["]),
    ("Containers", &["container"]),
    ("Access and identity", &["accounts."]),
    ("Updates", &["updates."]),
    ("Firewall", &["firewall."]),
    // Of clusters and cloud accounts.
    ("Kubernetes", &["k8s."]),
    ("Namespaces", &["ns["]),
    ("Cloud account", &["cloud."]),
    ("Resources of the cloud account", &["region["]),
];

fn section_of(key: &str) -> usize {
    SECTIONS.iter().position(|(_, prefixes)| prefixes.iter().any(|p| key.starts_with(p))).unwrap_or(SECTIONS.len())
}

const SCALAR_LABELS: &[(&str, &str)] = &[
    ("host.name", "Host name"),
    ("host.fqdn", "FQDN"),
    ("host.domain", "Domain"),
    ("os.release.pretty_name", "Operating system"),
    ("os.release.name", "OS name"),
    ("os.release.version_id", "OS version"),
    ("os.release.version", "OS version (full)"),
    ("os.release.version_codename", "Code name"),
    ("os.release.id", "OS identifier"),
    ("os.release.id_like", "Related distributions"),
    ("os.release.platform_id", "Platform"),
    ("os.build", "Build"),
    ("os.kernel.name", "Kernel"),
    ("os.kernel.release", "Kernel release"),
    ("os.arch", "Architecture"),
    ("virt.type", "Virtualisation"),
    ("host.boot_time", "Boot time (UTC)"),
    ("time.zone", "Time zone"),
    ("hw.vendor", "Hardware vendor"),
    ("hw.product", "Hardware model"),
    ("cpu.count", "Processors"),
    ("cpu.model", "Processor model"),
    ("mem.total_bytes", "Memory"),
    ("mem.swap_bytes", "Swap"),
    ("net.interfaces", "Interfaces"),
    ("net.ipv4_addresses", "IPv4 addresses (interface not read)"),
    ("net.route.default_ipv4", "Default route (IPv4)"),
    ("net.dns.servers", "DNS servers"),
    ("net.dns.search", "DNS search domains"),
    ("pkg.manager", "Package manager"),
    ("pkg.count", "Installed packages"),
    ("windows.features", "Windows roles and features"),
    ("container.tools", "Container tools"),
    ("accounts.login_shell_count", "Accounts with a login shell"),
    ("accounts.enabled_local_count", "Enabled local accounts"),
    ("updates.pending_count", "Pending updates"),
    ("updates.source", "Counted from"),
    ("updates.hotfix_count", "Installed updates"),
    ("updates.newest_hotfix", "Newest update"),
    ("firewall.tools", "Firewall tools installed"),
    ("firewall.active_services", "Active firewall services"),
    ("firewall.loaded_modules", "Loaded firewall modules"),
    ("firewall.nft_rule_count", "nftables rules"),
    ("firewall.iptables_rule_count", "iptables rules"),
];

/// Family base: table title, index column, field columns in order (`""` is a value without a field).
/// Base, title, index column, columns.
type Family = (&'static str, &'static str, &'static str, &'static [(&'static str, &'static str)]);

const FAMILIES: &[Family] = &[
    ("fs", "File systems", "Mount point", &[("device", "Device"), ("type", "Type"), ("size_bytes", "Size"), ("use_percent", "Used")]),
    ("disk", "Disks", "Disk", &[("size_bytes", "Size")]),
    ("pool", "ZFS pools", "Pool", &[("size_bytes", "Size"), ("use_percent", "Used"), ("health", "Health")]),
    ("lvm.vg", "LVM volume groups", "Volume group", &[("size_bytes", "Size"), ("free_bytes", "Free")]),
    ("lvm.lv", "LVM logical volumes", "Volume", &[("size_bytes", "Size")]),
    ("net.iface", "Addresses per interface", "Interface", &[("ipv4", "IPv4"), ("ipv6", "IPv6")]),
    ("net.listen", "Listening ports", "Port", &[("addresses", "Addresses"), ("process", "Program")]),
    ("pkg.version", "Notable packages", "Package", &[("", "Version")]),
    ("svc", "Services", "Service", &[("state", "State"), ("enabled", "Enabled at boot")]),
    ("container", "Containers", "Container", &[("image", "Image"), ("state", "State"), ("tool", "Tool")]),
    ("accounts.group", "Administrator groups", "Group", &[("member_count", "Members")]),
    ("firewall.profile", "Firewall profiles", "Profile", &[("enabled", "Enabled")]),
    ("k8s.api", "Additional API groups", "API group", &[("kinds", "Kinds")]),
    ("k8s.storageclass", "Storage classes", "Class", &[]),
    ("k8s.ingressclass", "Ingress classes", "Class", &[("controller", "Controller")]),
    ("cloud.eks", "Kubernetes clusters of the account", "Cluster", &[]),
    ("ns", "Namespaces", "Namespace", &[("exists", "Exists"), ("workload_count", "Workloads")]),
    ("ns.workload", "Workloads", "Namespace / workload", &[("", "Images"), ("containers", "Containers"), ("owner", "Managed by")]),
    ("ns.gitops", "GitOps applications", "Namespace / application", &[]),
    ("ns.host", "Host names of ingresses and routes", "Namespace / host name", &[]),
    ("region.resource", "Resources", "Region / resource", &[]),
];

/// `base[index].field` → (base, index, field); a key without brackets → (key, None, "").
pub(crate) fn split_key(key: &str) -> (&str, Option<&str>, &str) {
    let Some(open) = key.find('[') else { return (key, None, "") };
    let Some(close) = key[open..].find(']').map(|c| open + c) else { return (key, None, "") };
    let rest = &key[close + 1..];
    (&key[..open], Some(&key[open + 1..close]), rest.strip_prefix('.').unwrap_or(rest))
}

/// Where a fact stands in the tables: family, index and column. A member inside a namespace or a region
/// (`ns[shop].workload[deploy/web].owner`) is a row of its own (`ns.workload`, `shop / deploy/web`, `owner`).
fn place_of(key: &str) -> (String, Option<String>, String) {
    if let Some((base, outer, rest)) = divided(key) {
        if let (inner_base, Some(index), field) = split_key(rest) {
            return (format!("{base}.{inner_base}"), Some(format!("{outer} / {index}")), field.to_string());
        }
    }
    let (base, index, field) = split_key(key);
    (base.to_string(), index.map(str::to_string), field.to_string())
}

/// Natural order: digit runs compare as numbers (`tcp/22` before `tcp/443`).
fn natural(s: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut text = String::new();
    let mut num: Option<u64> = None;
    for c in s.chars() {
        if let Some(d) = c.to_digit(10) {
            num = Some(num.unwrap_or(0).saturating_mul(10).saturating_add(u64::from(d)));
        } else {
            if let Some(n) = num.take() {
                out.push((std::mem::take(&mut text), n));
            }
            text.push(c);
        }
    }
    out.push((text, num.unwrap_or(0)));
    out
}

pub(crate) fn format_bytes(n: i64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v.abs() >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// A value as shown, by the last part of its key.
pub(crate) fn show(key: &str, v: &Value) -> String {
    match v {
        Value::Int(n) if key.ends_with("_bytes") => format_bytes(*n),
        Value::Int(n) if key.ends_with("use_percent") => format!("{n} %"),
        other => other.display(),
    }
}

fn cell(s: &str) -> String {
    s.replace(['\n', '\r'], " ").replace('|', "\\|")
}

fn code(s: &str) -> String {
    if s.contains('`') {
        format!("`` {s} ``")
    } else {
        format!("`{s}`")
    }
}

fn value_cell(f: &Fact) -> String {
    let mut s = cell(&show(&f.key, &f.value));
    if f.confidence == Confidence::ToConfirm {
        s.push_str(" (to be confirmed)");
    }
    s
}

struct Ctx {
    /// (host, collector) → source number.
    sources: BTreeMap<(String, String), usize>,
}

impl Ctx {
    fn src(&self, f: &Fact) -> String {
        self.sources.get(&(f.host_id.clone(), f.collector.clone())).map(|n| format!("S{n}")).unwrap_or_else(|| "-".into())
    }
}

fn render_host_section(ctx: &Ctx, section: &str, facts: &[&Fact], out: &mut String) {
    let mut scalars: Vec<&Fact> = Vec::new();
    let mut families: BTreeMap<String, BTreeMap<String, Vec<(String, &Fact)>>> = BTreeMap::new();
    for f in facts {
        match place_of(&f.key) {
            (base, Some(index), field) => families.entry(base).or_default().entry(index).or_default().push((field, f)),
            _ => scalars.push(f),
        }
    }
    if !scalars.is_empty() {
        scalars.sort_by_key(|f| (SCALAR_LABELS.iter().position(|(k, _)| *k == f.key).unwrap_or(usize::MAX), f.key.clone()));
        out.push_str("| Item | Value | Source |\n|---|---|---|\n");
        for f in scalars {
            let label = SCALAR_LABELS.iter().find(|(k, _)| *k == f.key).map(|(_, l)| l.to_string()).unwrap_or_else(|| code(&f.key));
            let _ = writeln!(out, "| {label} | {} | {} |", value_cell(f), ctx.src(f));
        }
        out.push('\n');
    }
    let mut bases: Vec<&str> = families.keys().map(String::as_str).collect();
    bases.sort_by_key(|b| (FAMILIES.iter().position(|(k, ..)| k == b).unwrap_or(usize::MAX), b.to_string()));
    for base in bases {
        let rows = &families[base];
        let (title, index_label, known): (String, String, &[(&str, &str)]) = match FAMILIES.iter().find(|(k, ..)| *k == base) {
            Some((_, t, i, cols)) => (t.to_string(), i.to_string(), cols),
            None => (code(base), "Name".to_string(), &[]),
        };
        let mut fields: Vec<String> = known.iter().map(|(f, _)| f.to_string()).filter(|f| rows.values().flatten().any(|(x, _)| x == f)).collect();
        let mut extra: BTreeSet<String> = rows.values().flatten().map(|(x, _)| x.clone()).collect();
        extra.retain(|f| !fields.contains(f));
        fields.extend(extra);
        let label = |f: &str| known.iter().find(|(k, _)| *k == f).map(|(_, l)| l.to_string()).unwrap_or_else(|| if f.is_empty() { "Value".into() } else { code(f) });
        if title != section {
            let _ = writeln!(out, "**{title}**\n");
        }
        let _ = write!(out, "| {index_label} |");
        for f in &fields {
            let _ = write!(out, " {} |", label(f));
        }
        out.push_str(" Source |\n|---|");
        for _ in &fields {
            out.push_str("---|");
        }
        out.push_str("---|\n");
        let mut indices: Vec<&str> = rows.keys().map(String::as_str).collect();
        indices.sort_by_key(|i| natural(i));
        for index in indices {
            let row = &rows[index];
            let _ = write!(out, "| {} |", cell(index));
            for f in &fields {
                let v = row.iter().find(|(x, _)| x == f).map(|(_, x)| value_cell(x)).unwrap_or_default();
                let _ = write!(out, " {v} |");
            }
            let refs: BTreeSet<String> = row.iter().map(|(_, x)| ctx.src(x)).collect();
            let _ = writeln!(out, " {} |", refs.into_iter().collect::<Vec<_>>().join(", "));
        }
        out.push('\n');
    }
}

/// The systems whose placement facts and notes a document shows for `host`: the system of a system's document, the
/// host's current systems in a host's document.
pub(crate) fn shown_systems(catalog: Sight<'_>, target: &Target, host: &str) -> Vec<String> {
    match target {
        Target::System(s) => vec![s.clone()],
        Target::Host(_) => catalog.systems_of(host).to_vec(),
        Target::Area(_) => Vec::new(),
    }
}

/// Where an agent's fact came from, for a reader: `rdp session ai-win11`, `web`; a fact learned on another core and
/// downloaded from the server says so (`ssh, on another core`).
pub(crate) fn fact_route(f: &AgentFact) -> String {
    let route = match &f.session {
        Some(s) => format!("{} session {s}", f.protocol),
        None => f.protocol.clone(),
    };
    if f.origin.is_some() {
        format!("{route}, on another core")
    } else {
        route
    }
}

/// The table of the agents' facts of one host: each value with what the collectors read for the same key.
fn render_agent_facts(ctx: &Ctx, catalog: Sight<'_>, state: &HostState, facts: &[&AgentFact], out: &mut String) {
    out.push_str("| Item | Value | Recorded | Basis |
|---|---|---|---|
");
    for f in facts {
        let cleared = crate::access::is_access_key(&f.key) && crate::access::is_cleared(&f.value);
        let mut value = if cleared { "(removed by the person)".to_string() } else { cell(&f.value.display()) };
        if let Some(c) = state.current.get(&f.key).filter(|_| !cleared) {
            if !f.conflicts_with(c) {
                let _ = write!(value, " (agrees with the collected value, {})", ctx.src(c));
            } else {
                let _ = write!(value, " (**conflict:** the collected value {} ({}) is the one shown above)", code(&cell(&show(&c.key, &c.value))), ctx.src(c));
            }
        }
        let place = match &f.system_id {
            Some(s) => format!(" · in the system {}", cell(&system_name(catalog, s))),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "| {} ({}) | {value} | {} · {} · {}{place} | {} |",
            code(&f.key),
            f.subject.as_str(),
            date(&f.recorded_at),
            code(&f.author),
            cell(&fact_route(f)),
            cell(&f.basis)
        );
    }
    out.push('\n');
}

fn note_line(n: &Note, out: &mut String) {
    let (kind, basis) = match n.kind {
        NoteKind::Observation => ("observation", "Seen"),
        NoteKind::Conclusion => ("conclusion", "Rests on"),
    };
    let mut b = n.basis.replace(['\n', '\r'], " ");
    if !b.ends_with(['.', '!', '?']) {
        b.push('.');
    }
    // A person's note that was changed says so: its text may be newer than its date.
    let when = match &n.edited_at {
        Some(at) => format!("{}, changed {}", date(&n.created_at), date(at)),
        None => date(&n.created_at).to_string(),
    };
    let _ = write!(out, "- {when} · {kind} · {} — {}  \n  {basis}: {b}", code(&n.author), n.text.replace(['\n', '\r'], " "));
    if !n.refs.is_empty() {
        let _ = write!(out, " Facts: {}.", n.refs.iter().map(|r| code(r)).collect::<Vec<_>>().join(", "));
    }
    // An agent names a note by its id when it takes it back (`kb_retract`).
    let _ = write!(out, " Note {}.", code(&n.id));
    out.push('\n');
}

fn sorted_notes(inner: &Inner, document_id: &str, system: Option<&str>) -> Vec<Note> {
    let mut v = inner.notes_of(document_id, system).to_vec();
    v.sort_by(|a, b| (&a.created_at, &a.id).cmp(&(&b.created_at, &b.id)));
    v
}

/// `2 host(s)`, and `, 1 cluster(s)` or `, 1 cloud account(s)` when there are any.
pub(crate) fn count_records(catalog: Sight<'_>, records: &[String]) -> String {
    let count = |k: RecordKind| records.iter().filter(|h| catalog.kind(h) == k).count();
    let mut out = format!("{} host(s)", count(RecordKind::Host));
    for k in [RecordKind::Cluster, RecordKind::CloudAccount] {
        if count(k) > 0 {
            let _ = write!(out, ", {} {}(s)", count(k), k.label());
        }
    }
    out
}

/// The scope of a placement as a reader sees it: `namespaces shop, shop-jobs`, or `the whole cluster`.
pub(crate) fn scope_text(catalog: Sight<'_>, host: &str, system: &str) -> String {
    let Some(scope) = catalog.host(host).and_then(|h| h.scopes.get(system)).filter(|s| !s.is_empty()) else {
        return format!("the whole {}", catalog.kind(host).label());
    };
    let mut parts = Vec::new();
    if !scope.namespaces.is_empty() {
        parts.push(format!("namespaces {}", scope.namespaces.join(", ")));
    }
    if !scope.regions.is_empty() {
        parts.push(format!("regions {}", scope.regions.join(", ")));
    }
    if !scope.resource_groups.is_empty() {
        parts.push(format!("resource groups {}", scope.resource_groups.join(", ")));
    }
    if !scope.tags.is_empty() {
        parts.push(format!("tags {}", scope.tags.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ")));
    }
    parts.join("; ")
}

/// The document of `target`. Rendered for an agent in a workspace it is not the stored document: `catalog` then holds only
/// what the agent may see.
pub(crate) fn render(inner: &Inner, target: &Target, catalog: Sight<'_>) -> String {
    let hosts = hosts_of(inner, catalog, target);
    // What this document shows of each record: for a system only its scope.
    let states: BTreeMap<&str, std::borrow::Cow<HostState>> = hosts.iter().map(|h| (h.as_str(), state_in(inner, catalog, target, h))).collect();
    let state = |h: &str| -> &HostState { &states[h] };
    let mut sources = BTreeMap::new();
    for h in &hosts {
        for c in state(h).runs.keys() {
            let n = sources.len() + 1;
            sources.insert((h.clone(), c.clone()), n);
        }
    }
    let ctx = Ctx { sources };
    let runs: Vec<_> = hosts.iter().flat_map(|h| state(h).runs.values()).collect();
    let newest = runs.iter().map(|r| date(&r.collected_at)).max();
    let oldest = runs.iter().map(|r| date(&r.collected_at)).min();

    let mut out = String::new();
    let title = match target {
        Target::System(s) => system_name(catalog, s),
        Target::Host(h) => host_name(inner, catalog, h),
        Target::Area(a) => format!("Area {a}"),
    };
    let what = if let Target::Host(h) = target { catalog.kind(h).label() } else { "" };
    let _ = writeln!(out, "# {}\n", title.replace(['\n', '\r'], " "));
    match target {
        Target::System(s) => {
            let info = catalog.system(s);
            let _ = writeln!(out, "- **Kind:** system `{s}` with {}", count_records(catalog, &hosts));
            if let Some(role) = info.and_then(|i| i.role.as_deref()) {
                let _ = writeln!(out, "- **Role:** {}", role.replace(['\n', '\r'], " "));
            }
            match info.map(|i| i.areas.as_slice()).unwrap_or_default() {
                [] => {}
                [area] => {
                    let _ = writeln!(out, "- **Area:** {area}");
                }
                several => {
                    let _ = writeln!(out, "- **Areas:** {}", several.join(", "));
                }
            }
        }
        Target::Host(h) => match catalog.systems_of(h) {
            // It looks like a host in no system, which would be wrong to say.
            _ if catalog.is_granted(h) => {
                let _ = writeln!(out, "- **Kind:** {what} `{h}`, not in your workspace");
            }
            [] => {
                let _ = writeln!(out, "- **Kind:** {what} `{h}`, not assigned to a system");
            }
            [s] => {
                let _ = writeln!(out, "- **Kind:** {what} `{h}` of the system {}", system_name(catalog, s));
            }
            several => {
                let names: Vec<String> = several.iter().map(|s| system_name(catalog, s)).collect();
                let _ = writeln!(out, "- **Kind:** {what} `{h}` of the systems {}", names.join(", "));
            }
        },
        Target::Area(a) => {
            let _ = writeln!(out, "- **Kind:** area `{a}`: what its systems share");
        }
    }
    if !matches!(target, Target::Area(_)) {
        match (newest, oldest) {
            (Some(new), Some(old)) => {
                let span = if new == old { format!("on {new}") } else { format!("between {old} and {new}") };
                let names: Vec<String> = hosts.iter().filter(|h| !state(h).runs.is_empty()).map(|h| host_name(inner, catalog, h)).collect();
                let _ = writeln!(
                    out,
                    "- **State as of {new}.** Read from the system by the application's read-only collectors over its guarded terminal channel: {} collector run(s) on {} {span}; each value names its source (`S1`, `S2`, …, listed under \"Sources\" with the exact command).",
                    runs.len(),
                    names.join(", ")
                );
                let _ = writeln!(out, "- Values marked \"to be confirmed\" were read but could not be checked.");
            }
            _ => {
                let _ = writeln!(out, "- **State as of: nothing collected yet.** No collector has run on {} yet.", if hosts.is_empty() { "any host".to_string() } else { hosts.iter().map(|h| host_name(inner, catalog, h)).collect::<Vec<_>>().join(", ") });
            }
        }
    }
    out.push('\n');

    if let Target::Area(a) = target {
        let mut systems: Vec<_> = catalog.systems.iter().filter(|s| s.areas.contains(a)).collect();
        systems.sort_by_key(|s| (s.name.clone(), s.id.clone()));
        out.push_str("## Systems\n\n");
        if systems.is_empty() {
            out.push_str("No system of this area is known.\n\n");
        }
        for s in systems {
            let _ = writeln!(out, "- {} (`{}`){}", s.name, s.id, s.role.as_deref().map(|r| format!(": {r}")).unwrap_or_default());
        }
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
    }

    let (nodes, others): (Vec<&String>, Vec<&String>) = hosts.iter().partition(|h| catalog.kind(h).is_host());
    if let (Target::System(_), true) = (target, !nodes.is_empty() || others.is_empty()) {
        out.push_str("## Nodes\n\n| Host | Identifier | Operating system | Kernel release | Processors | Memory | Last collection |\n|---|---|---|---|---|---|---|\n");
        for h in nodes {
            let st = state(h);
            let get = |k: &str| st.current.get(k).map(value_cell).unwrap_or_default();
            let os = [get("os.release.pretty_name"), get("os.release.name")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
            let last = st.runs.values().map(|r| date(&r.collected_at)).max().unwrap_or("no data yet");
            let _ = writeln!(
                out,
                "| {} | `{}` | {os} | {} | {} | {} | {last} |",
                cell(&host_name(inner, catalog, h)),
                short_id(h),
                get("os.kernel.release"),
                get("cpu.count"),
                get("mem.total_bytes")
            );
        }
        out.push('\n');
    }

    if let (Target::System(s), false) = (target, others.is_empty()) {
        out.push_str("## Clusters and cloud accounts\n\n| Name | Kind | Identifier | Part of this system | Last collection |\n|---|---|---|---|---|\n");
        for h in others {
            let last = state(h).runs.values().map(|r| date(&r.collected_at)).max().unwrap_or("no data yet");
            let _ = writeln!(out, "| {} | {} | `{}` | {} | {last} |", cell(&host_name(inner, catalog, h)), catalog.kind(h).label(), short_id(h), cell(&scope_text(catalog, h, s)));
        }
        out.push('\n');
    }

    let multi = hosts.len() > 1;
    for (i, (title, _)) in SECTIONS.iter().copied().chain(std::iter::once(("Other facts", &[] as &[&str]))).enumerate() {
        let mut body = String::new();
        for h in &hosts {
            let facts: Vec<&Fact> = state(h).current.values().filter(|f| section_of(&f.key) == i).collect();
            if facts.is_empty() {
                continue;
            }
            if multi {
                let _ = writeln!(body, "### {}\n", host_name(inner, catalog, h).replace(['\n', '\r'], " "));
            }
            render_host_section(&ctx, title, &facts, &mut body);
        }
        if !body.is_empty() {
            let _ = writeln!(out, "## {title}\n");
            out.push_str(&body);
        }
    }

    // The facts of people and of agents, beside the collected ones and never mixed with them: per host its own and those of
    // the placements this document shows.
    for (by_person, intro) in [
        (true, "## Facts entered or confirmed by a person\n\nWhat a person wrote or confirmed in the Systems view, each with the date and the author. For a way to reach a host, connections use the person's value. Elsewhere a collector's value of the same key is the one shown above, and a different value here is marked as a conflict.\n\n"),
        (false, "## Facts recorded by agents\n\nWhat agents learned about the architecture while they worked (over SSH, RDP, VNC, web panels or a local shell), each with the date, the conversation, the session it came from and its basis. A collector's value of the same key wins: it is the one shown above, and a different value here is marked as a conflict.\n\n"),
    ] {
        let mut body = String::new();
        for h in &hosts {
            let mut facts = agent_facts_in(inner, catalog, target, h, &shown_systems(catalog, target, h));
            facts.retain(|f| f.names_person() == by_person);
            if facts.is_empty() {
                continue;
            }
            if multi {
                let _ = writeln!(body, "### {}\n", host_name(inner, catalog, h).replace(['\n', '\r'], " "));
            }
            render_agent_facts(&ctx, catalog, state(h), &facts, &mut body);
        }
        if !body.is_empty() {
            out.push_str(intro);
            out.push_str(&body);
        }
    }

    let to_confirm: Vec<&Fact> = hosts.iter().flat_map(|h| state(h).current.values()).filter(|f| f.confidence == Confidence::ToConfirm).collect();
    if !to_confirm.is_empty() {
        out.push_str("## To be confirmed\n\nRead, but the meaning could not be checked (an unknown output format, a cache that may be old, an inference from indirect signs):\n\n");
        for f in to_confirm {
            let who = if multi { format!("{}: ", host_name(inner, catalog, &f.host_id)) } else { String::new() };
            let _ = writeln!(out, "- {who}{} = {} ({})", code(&f.key), cell(&show(&f.key, &f.value)), ctx.src(f));
        }
        out.push('\n');
    }

    if !ctx.sources.is_empty() {
        out.push_str("## Sources\n\nThe date is the collector's last run; a run that was cut or failed is not complete and marks nothing gone.\n\n");
        let mut list: Vec<(&(String, String), &usize)> = ctx.sources.iter().collect();
        list.sort_by_key(|(_, n)| **n);
        for ((h, c), n) in list {
            if let Some(r) = state(h).runs.get(c) {
                let _ = writeln!(
                    out,
                    "- **S{n}** `{c}` on {}, last run {}{}: {}",
                    host_name(inner, catalog, h),
                    date(&r.collected_at),
                    if r.complete { "" } else { " (not complete)" },
                    code(&r.command)
                );
            }
        }
        out.push('\n');
    }

    out.push_str(NOTES_MARKER);
    out.push_str("\n\n## Notes\n\nObservations and conclusions recorded by people and agents, kept apart from the facts above.\n\n");
    let mut any = false;
    match target {
        Target::System(s) => {
            let own = sorted_notes(inner, &target.document_id(), Some(s));
            any |= !own.is_empty();
            for n in &own {
                note_line(n, &mut out);
            }
            // Per host, only its notes in this system: a system's document holds no conclusions about another.
            for h in &hosts {
                let notes = sorted_notes(inner, &format!("host:{h}"), Some(s));
                if notes.is_empty() {
                    continue;
                }
                any = true;
                let _ = writeln!(out, "\n### Notes on {}\n", host_name(inner, catalog, h).replace(['\n', '\r'], " "));
                for n in &notes {
                    note_line(n, &mut out);
                }
            }
        }
        Target::Host(h) => {
            // Grouped by each current system, then the unplaced notes. A heading names the group only when there is
            // more than one, so a host in one system reads as before.
            let doc = target.document_id();
            let mut groups: Vec<(String, Vec<Note>)> = catalog
                .systems_of(h)
                .iter()
                .map(|s| (format!("In the system {}", system_name(catalog, s)), sorted_notes(inner, &doc, Some(s))))
                .collect();
            if catalog.shows_unplaced_notes(h) {
                groups.push(("Without a system".to_string(), sorted_notes(inner, &doc, None)));
            }
            groups.retain(|(_, v)| !v.is_empty());
            let headed = groups.len() > 1;
            for (title, notes) in &groups {
                any = true;
                if headed {
                    let _ = writeln!(out, "\n### {}\n", title.replace(['\n', '\r'], " "));
                }
                for n in notes {
                    note_line(n, &mut out);
                }
            }
        }
        Target::Area(_) => {
            let own = sorted_notes(inner, &target.document_id(), None);
            any |= !own.is_empty();
            for n in &own {
                note_line(n, &mut out);
            }
        }
    }
    if matches!(target, Target::Host(h) if catalog.is_granted(h)) {
        out.push_str("Not shown: this is not in your workspace.\n");
    } else if !any {
        out.push_str("No notes yet.\n");
    }
    out
}
