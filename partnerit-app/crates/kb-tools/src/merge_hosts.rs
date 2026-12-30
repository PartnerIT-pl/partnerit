//! Joining two host records of one machine (job-92xi): what every join does, whoever decided it, and the tool
//! `kb_merge_hosts`, with which an agent joins a second record it finds.
//!
//! # Who decides
//!
//! A merge cannot be undone, and it unites the keys and certificates by which PartnerIT later recognises machines. An agent's
//! word is therefore enough only when one of the two records has none and the machine names do not differ
//! ([`partnerit_systems::Registry::judge_claim`]); the record without a key is the one that goes, whichever was named. Two
//! records with keys are joined for an agent only on the evidence that joins them after a collection
//! ([`partnerit_systems::Registry::identify`] with the host keys the machine itself reported); otherwise the tool refuses
//! and names the person's action in the window (`host_merge` of `partnerit-services`). For an agent in a workspace both records
//! must be in it, as for an automatic join.
//!
//! An agent's word does not make an address a way into a host the person knows: their password may go there. So the record the
//! person knows is never the one that goes ([`Claim::Established`]); the addresses of the absorbed one count only after the
//! person vouched for them ([`partnerit_systems::AddressRecord::claimed`]), its ways in wait for the person
//! ([`Kb::merge_claimed_host`]), and a session to such an address is not taken for the kept host. The two become usual when the
//! person confirms or uses such a way in, or the machine shows its own key there.
//!
//! # What a join does ([`join`])
//!
//! In this order: the switches of the collection, the knowledge base (both can be repeated after a crash), the registry,
//! which removes the record and remembers where it went (the commit point); then the notes without a system, the documents of
//! the kept host and all its systems, and the binding of the open sessions in the audit log. The issues come last
//! ([`move_issues`]): the label `host:<short id>` of the absorbed record becomes the kept host's in every issue database of
//! this core. The registry keeps the merge marked until all of them are done, so a `bd` that is missing or a database
//! that is locked loses nothing: the next merge or the next start of the core goes on, and until then the old label is
//! read as the kept host's. An open session, a permission and an identifier an agent still has lead to the kept record through
//! the registry ([`partnerit_systems::MergedHost`]).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use partnerit_beads::{Beads, Filter, IssueUpdate};
use partnerit_kb::{Catalog, Value as FactValue, HostMerge, Kb, Target, SSH_HOST_KEYS_KEY};
use partnerit_mcp::{CallContext, ToolError, ToolOutput};
use partnerit_systems::{Claim, Host, Identification, Registry, View};
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::layer::{clean, host_label, KnowledgeLayer};
use crate::reader::{granted, granted_refusal};
use crate::settings::{Settings, SettingsTarget};
use crate::tools::{author_of, fail, output, registry_failure, str_arg};

/// The audit record of a join. The server reads `kept` and `absorbed` of it.
pub const MERGED_KIND: &str = "kb_host_merged";

/// How long a tool call or a command of the window waits for the issues; they are moved to the end in any case.
pub const ISSUES_WAIT: Duration = Duration::from_secs(20);

/// Where the person joins two records, in the words of a text for an agent.
pub(crate) const PERSONS_MERGE: &str = "the user can merge two host records in the Systems view of the PartnerIT window (open one of them, then \"Merge with another host\")";

/// What a join works with.
pub struct JoinStores<'a> {
    pub registry: &'a Registry,
    pub kb: &'a Kb,
    pub settings: &'a Settings,
    /// The names for the documents, read after the join.
    pub catalog: &'a dyn Fn() -> Catalog,
}

/// Two records that are one now.
#[derive(Debug, Clone)]
pub struct Joined {
    pub kept: Host,
    /// The record that disappeared, as it was.
    pub absorbed: Host,
    pub moved: HostMerge,
    /// What failed after the commit point; the join stands.
    pub problems: Vec<String>,
}

/// Holds off every other join of this process, so that what was judged is still so when the records are joined.
pub struct Joining(#[allow(dead_code)] MutexGuard<'static, ()>);

pub fn joining() -> Joining {
    static ONE: Mutex<()> = Mutex::new(());
    Joining(ONE.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Joins two records of one machine: everything but the issues ([`move_issues`]). `claimed`: only an agent said that they are
/// one ([`Registry::merge_claimed_hosts`]). What the person switched off on either stays off on the kept one.
pub fn join(s: &JoinStores<'_>, _held: &Joining, keep: &str, absorb: &str, claimed: bool) -> Result<Joined, String> {
    s.registry.check_merge(keep, absorb).map_err(|e| e.to_string())?;
    let absorbed = s.registry.host(absorb).ok_or("the record is gone")?;
    // Before the knowledge base, whose merge can be repeated after a crash; the registry's removes the record.
    s.settings.join_hosts(keep, absorb).map_err(|e| format!("the switches of the collection could not be written: {e}"))?;
    let moved = if claimed { s.kb.merge_claimed_host(keep, absorb) } else { s.kb.merge_host(keep, absorb) };
    let moved = moved.map_err(|e| e.to_string())?;
    let merged = if claimed { s.registry.merge_claimed_hosts(keep, absorb) } else { s.registry.merge_hosts(keep, absorb) };
    let kept = merged.map_err(|e| e.to_string())?;
    let mut problems = Vec::new();
    if let Err(e) = s.settings.remove(&SettingsTarget::Host(absorb.to_string())) {
        problems.push(format!("the collection settings of the absorbed record could not be removed: {e}"));
    }
    if let Some(first) = kept.systems.first() {
        if let Err(e) = s.kb.assign_host(&kept.id, first) {
            problems.push(format!("the notes without a system could not be moved into the first one: {e}"));
        }
    }
    let catalog = (s.catalog)();
    for t in std::iter::once(Target::host(&kept.id)).chain(kept.systems.iter().map(|id| Target::system(id))) {
        if let Err(e) = t.and_then(|t| s.kb.write_document(&t, &catalog)) {
            problems.push(format!("a document could not be written again: {e}"));
        }
    }
    partnerit_audit::server::rebind_host_id(absorb, &kept.id);
    Ok(Joined { kept, absorbed, moved, problems })
}

/// What [`move_issues`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IssuesMoved {
    pub moved: usize,
    /// They keep the old label until the next try.
    pub failed: usize,
    /// Databases that could not be read now.
    pub unread: usize,
    /// Everything of every merge is done; false also without the issue databases.
    pub done: bool,
}

/// Gives the issues of absorbed records the label of the kept host, for every merge that still waits for it. It runs `bd`, so
/// it takes seconds: never on a thread that a connect waits for.
pub fn move_issues(registry: &Registry, beads: Option<&Beads>) -> IssuesMoved {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let mut out = IssuesMoved { done: true, ..IssuesMoved::default() };
    let pending = registry.merges_with_issues_pending();
    if pending.is_empty() {
        return out;
    }
    let Some(beads) = beads else { return IssuesMoved { done: false, ..out } };
    for m in pending {
        let label = |id: &str| format!("host:{}", id.chars().filter(|c| *c != '-').take(8).collect::<String>());
        let (old, new) = (label(&m.absorbed), label(&m.kept));
        let filter = Filter { labels: vec![old.clone()], all: true, ..Filter::default() };
        let mut complete = true;
        for db in beads.databases() {
            let Ok(list) = db.list(&filter) else {
                (out.unread, complete) = (out.unread + 1, false);
                continue;
            };
            for issue in list {
                match db.update(&issue.id, &IssueUpdate { add_labels: vec![new.clone()], remove_labels: vec![old.clone()], ..IssueUpdate::default() }) {
                    Ok(_) => out.moved += 1,
                    Err(_) => (out.failed, complete) = (out.failed + 1, false),
                }
            }
        }
        if !complete || registry.merge_issues_done(&m.absorbed).is_err() {
            out.done = false;
        }
    }
    out
}

/// The way in which a record that holds the same machine was proved: the host keys that `host` reported over its own session
/// at the last collection, as the registry judges them. Contacts nothing.
fn proof(registry: &Registry, kb: &Kb, host: &str) -> Option<(String, String)> {
    let keys = reported_keys(kb, host);
    match registry.identify(host, &keys).ok()? {
        Identification::SameMachine { keep, absorb } => Some((keep, absorb)),
        _ => None,
    }
}

/// `(keep, absorb)` when the evidence PartnerIT has already proves that the two records are one machine.
pub fn proven(registry: &Registry, kb: &Kb, a: &str, b: &str) -> Option<(String, String)> {
    [a, b].into_iter().filter_map(|h| proof(registry, kb, h)).find(|(k, g)| (k == a && g == b) || (k == b && g == a))
}

pub(crate) fn reported_keys(kb: &Kb, host: &str) -> Vec<partnerit_systems::Fingerprint> {
    match kb.facts(host).into_iter().find(|f| f.key == SSH_HOST_KEYS_KEY).map(|f| f.value) {
        Some(FactValue::List(l)) => l.iter().filter_map(|k| crate::sources::parse_ssh_fingerprint(k)).collect(),
        _ => Vec::new(),
    }
}

/// A join the window is told of ([`KnowledgeLayer::on_hosts_joined`]).
#[derive(Debug, Clone)]
pub struct HostsJoined {
    pub kept: Host,
    pub absorbed: Host,
    /// The agent that joined them and its reason (its own words: data); `None`: PartnerIT did, on evidence of its own.
    pub by_agent: Option<(String, String)>,
}

pub type HostsJoinedCallback = Arc<dyn Fn(HostsJoined) + Send + Sync>;

impl KnowledgeLayer {
    /// Sets the function called once for each join this layer made; it must not block. It replaces one set earlier.
    pub fn on_hosts_joined(&self, f: HostsJoinedCallback) {
        *self.hosts_joined.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    pub(crate) fn join_records(&self, held: &Joining, keep: &str, absorb: &str, by_agent: Option<(String, String)>, claimed: bool) -> Result<Joined, String> {
        let stores = JoinStores { registry: self.systems.person(), kb: &self.kb, settings: &self.settings, catalog: &|| self.catalog() };
        let joined = join(&stores, held, keep, absorb, claimed)?;
        for p in &joined.problems {
            eprintln!("[PartnerIT] host {} was merged into {}, but {p}", joined.absorbed.short_id(), joined.kept.short_id());
        }
        let f = self.hosts_joined.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(f) = f {
            f(HostsJoined { kept: joined.kept.clone(), absorbed: joined.absorbed.clone(), by_agent });
        }
        Ok(joined)
    }

    /// Moves the issues of merged records on a thread of its own ([`move_issues`]): after a join nobody waits for, and when the
    /// core starts, for what an earlier run could not finish.
    pub fn move_issues_in_background(&self) {
        if self.beads.is_none() || self.systems.person().merges_with_issues_pending().is_empty() {
            return;
        }
        let (systems, beads) = (self.systems.clone(), self.beads.clone());
        let _ = std::thread::Builder::new().name("partnerit-merged-issues".into()).spawn(move || {
            let r = move_issues(systems.person(), beads.as_ref());
            if !r.done {
                eprintln!("[PartnerIT] {} issue(s) and {} issue database(s) of merged hosts are left for the next try", r.failed, r.unread);
            }
        });
    }

    /// The host an argument of `kb_merge_hosts` names, when an agent may join it.
    fn mergeable_host(&self, ctx: &CallContext, view: &View, given: &str) -> Result<Host, ToolError> {
        let h = self.find_host(view, given).ok_or_else(|| self.unknown_host(&ctx.conversation, view, given))?;
        if granted(view, &h.id) {
            return Err(granted_refusal(&h));
        }
        if !h.is_host() {
            return Err(fail("not_a_host", format!("{} is a {}, not a host: this tool merges two records of one machine. Nothing was changed.", host_label(&h), h.kind.label())));
        }
        Ok(h)
    }

    /// Judges and joins two records of the view on an agent's word, and records it. The second value is the evidence.
    fn join_for_agent(&self, ctx: &CallContext, keep: &Host, absorb: &Host, how: &str) -> Result<(Joined, &'static str), ToolError> {
        // person(): the judgement and the join are the application's own work, on two records of the view.
        let registry = self.systems.person();
        let agent = author_of(ctx);
        let held = joining();
        let pair = format!("{} [{}] and {} [{}]", host_label(keep), keep.id, host_label(absorb), absorb.id);
        let (kept_id, gone_id, evidence) = match registry.judge_claim(&keep.id, &absorb.id, &|h| self.kb.has_persons_facts(h)).map_err(|e| fail("registry_error", registry_failure(&e)))? {
            Claim::Join { swapped: false } => (keep.id.clone(), absorb.id.clone(), "agent-claim"),
            Claim::Join { swapped: true } => (absorb.id.clone(), keep.id.clone(), "agent-claim"),
            Claim::NamesDiffer => {
                return Err(fail(
                    "machine_names_differ",
                    format!("The two records have different machine names: {pair}. They may be two machines, or one that was renamed. Nothing was changed, and you cannot merge them. Tell the user what you found and why you think that it is one machine: {PERSONS_MERGE}."),
                ))
            }
            Claim::Established => {
                return Err(fail(
                    "needs_person",
                    format!("The merge would replace a record the user knows or that was used before, or take over what the user confirmed about it, on your word alone: {pair}. Nothing was changed. Ask the user, with your reason: {PERSONS_MERGE}."),
                ))
            }
            Claim::BothIdentified => match proven(registry, &self.kb, &keep.id, &absorb.id) {
                Some((k, g)) => (k, g, "ssh-host-key"),
                None => {
                    return Err(fail(
                        "needs_person",
                        format!("Both records have been connected to and have keys or certificates of their own: {pair}. A merge would unite them and cannot be undone, so only the user may decide it. Nothing was changed. Ask the user, with your reason: {PERSONS_MERGE}."),
                    ))
                }
            },
        };
        let joined = self.join_records(&held, &kept_id, &gone_id, Some((agent.clone(), how.to_string())), evidence == "agent-claim");
        let joined = joined.map_err(|e| fail("registry_error", format!("the two records could not be merged: {}. They are both still there; read them with kb_system before you repeat the call, and tell the user when it happens again.", partnerit_secrets::redact(&e).text)))?;
        let moved = &joined.moved;
        self.audit_addition(
            ctx,
            MERGED_KIND,
            if let [only] = joined.kept.systems.as_slice() { Some(only) } else { None },
            Some(&kept_id),
            json!({"kept": kept_id, "absorbed": gone_id, "facts": moved.facts, "agent_facts": moved.agent_facts, "notes": moved.notes, "evidence": evidence, "how": how, "agent": agent, "call_id": ctx.call_id}),
        );
        Ok((joined, evidence))
    }

    pub(crate) async fn tool_merge_hosts(self: Arc<Self>, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        self.refuse_secrets(&ctx, "kb_merge_hosts", &a)?;
        let how = str_arg(&a, "how").ok_or_else(|| fail("usage", "parameter `how` is required: how you know that the two records are one machine, one line. Nothing was changed."))?;
        if how.chars().count() > 500 || how.chars().any(char::is_control) {
            return Err(fail("invalid_argument", "`how` must be one line of 1 to 500 characters. Nothing was changed."));
        }
        let view = self.view(&ctx);
        let named = |k: &str| str_arg(&a, k).ok_or_else(|| fail("usage", format!("parameter `{k}` is required: the name, id or short id of a host. Nothing was changed.")));
        let keep = self.mergeable_host(&ctx, &view, named("keep")?)?;
        let absorb = self.mergeable_host(&ctx, &view, named("absorb")?)?;
        if keep.id == absorb.id {
            return Err(fail("usage", format!("`keep` and `absorb` name the same record, {} [{}]. Nothing was changed. Give the ids of the two records.", host_label(&keep), keep.id)));
        }
        let (joined, evidence) = self.join_for_agent(&ctx, &keep, &absorb, how)?;
        let (moved, kept_id, gone_id) = (&joined.moved, joined.kept.id.clone(), joined.absorbed.id.clone());
        let registry = self.systems.person().clone();
        let issues = {
            let (registry, beads) = (registry.clone(), self.beads.clone());
            tokio::time::timeout(ISSUES_WAIT, tokio::task::spawn_blocking(move || move_issues(&registry, beads.as_ref()))).await.ok().and_then(Result::ok)
        };
        let host = view.host(&kept_id).unwrap_or_else(|| joined.kept.clone());
        let mut message = format!(
            "The two records are one now. The record {} is gone; use the host {} from now on. The user is notified. A merge cannot be undone.",
            partnerit_kb::short_id(&gone_id),
            host.short_id()
        );
        if kept_id != keep.id {
            message.push_str(if evidence == "agent-claim" && !joined.kept.awaits_identity() {
                " The record you asked to keep has no key or certificate, so the other one, which has the machine's, was kept instead."
            } else if evidence == "agent-claim" {
                " The other record is the one the user knows, or that was used first, so it was kept instead."
            } else {
                " The older record was kept, not the one you named."
            });
        }
        if host.addresses.iter().any(|a| a.claimed) {
            message.push_str(" The addresses and ways in of the absorbed record wait until the user confirms them in the window: until then a session to such an address is not taken for this host.");
        }
        if !issues.as_ref().is_some_and(|i| i.done) {
            message.push_str(" Not every issue has the label of the kept host yet: PartnerIT goes on by itself, and until then the old label is read as this host.");
        }
        let mut v = json!({
            "merged": true,
            "host": host.id,
            "host_label": host_label(&host),
            "addresses": host.addresses.iter().map(|r| clean(&r.address)).collect::<Vec<_>>(),
            "systems": self.systems_of(&host, &view).iter().map(KnowledgeLayer::system_json).collect::<Vec<_>>(),
            "absorbed": {"host": gone_id, "host_label": host_label(&joined.absorbed)},
            "moved": {"facts": moved.facts, "agent_facts": moved.agent_facts, "notes": moved.notes, "issues": issues.map(|i| i.moved)},
        });
        self.add_connection_state(&mut v, &host);
        v["message"] = json!(message);
        Ok(output(&v))
    }
}
