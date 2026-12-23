//! What an agent is told when this core sees many cloud accounts (job-aojw): one login of an organisation can list hundreds of
//! subscriptions, projects or profiles, most of them somebody else's. The rule is the same for Azure, Google Cloud and AWS,
//! and it is only here:
//! - the start instructions have one line with the numbers and how to look for one ([`KnowledgeLayer::unlinked_profiles_text`]);
//! - `kb_targets` answers with one page of at most [`PAGE`] entries, the linked accounts first, then the profiles that are not
//!   linked, with the total and the call for the next page; a filter by name or id finds one ([`KnowledgeLayer::targets_json`]);
//! - an entry that its file calls disabled is left out unless it is asked for, and the answer says how many there are. Only the
//!   Azure CLI's file says it. A linked account is always listed;
//! - an error names at most [`NAMED`] of them ([`names_of`]).
//!
//! Which of them are the person's own is not decided: the files do not say it, and the role assignments are only known to the
//! cloud, which discovery does not contact.

use partnerit_mcp::ToolError;
use partnerit_systems::{Host, View};
use serde_json::{json, Map, Value as Json};

use crate::accounts::{profile_json, system_scope_json};
use crate::aws::{LinkedProfile, ProfileView, Profiles};
use crate::layer::KnowledgeLayer;
use crate::reader::{granted, granted_text};
use crate::targets::{label_of, name};
use crate::tools::{fail, str_arg};

/// Most accounts and profiles, together, in one answer of `kb_targets`.
pub(crate) const PAGE: usize = 50;
/// Most names that an error lists.
const NAMED: usize = 20;
/// A larger offset is a mistake.
const MAX_OFFSET: u64 = 1_000_000;

/// The part of the targets a call asks for.
#[derive(Debug, Clone, Default)]
pub(crate) struct Wanted {
    /// Lower-case words; an entry has every one of them in one of its names.
    words: Vec<String>,
    /// As it was given, for the call of the next page.
    filter: Option<String>,
    pub(crate) offset: usize,
    disabled: bool,
}

impl Wanted {
    pub(crate) fn of(a: &Map<String, Json>) -> Result<Wanted, ToolError> {
        let offset = match a.get("offset") {
            None | Some(Json::Null) => 0,
            Some(v) => v.as_u64().filter(|n| *n <= MAX_OFFSET).ok_or_else(|| fail("usage", format!("`offset` must be a whole number from 0 to {MAX_OFFSET}: the answer before says which one is next. Nothing was read")))? as usize,
        };
        let filter = str_arg(a, "filter").map(str::to_string);
        Ok(Wanted { words: filter.iter().flat_map(|f| f.split_whitespace()).map(str::to_lowercase).collect(), filter, offset, disabled: a.get("include_disabled").and_then(Json::as_bool).unwrap_or(false) })
    }

    /// Whether an entry with these names and ids is one that is looked for.
    pub(crate) fn fits<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> bool {
        if self.words.is_empty() {
            return true;
        }
        let names: Vec<String> = names.into_iter().map(str::to_lowercase).collect();
        self.words.iter().all(|w| names.iter().any(|n| n.contains(w)))
    }

    /// The call for the entries from `offset` on.
    fn next(&self, offset: usize) -> String {
        let mut v = json!({ "offset": offset });
        if let Some(f) = &self.filter {
            v["filter"] = json!(name(f));
        }
        if self.disabled {
            v["include_disabled"] = json!(true);
        }
        format!("kb_targets {v}")
    }
}

/// What the person calls the profiles of a provider.
fn kinds(provider: &str) -> (&'static str, &'static str) {
    match provider {
        "azure" => ("Azure subscription", "Azure subscriptions"),
        "gcp" => ("Google Cloud project", "Google Cloud projects"),
        _ => ("AWS profile", "AWS profiles"),
    }
}

/// The profiles that reach no account record, those of a filter: the ones that are offered and the number of disabled ones that
/// are not.
pub(crate) struct Unlinked {
    pub(crate) offered: Vec<ProfileView>,
    pub(crate) disabled: usize,
}

/// What the files of a CLI call a profile: a filter finds it by any of these, linked or not.
fn names_in_file(p: &ProfileView) -> impl Iterator<Item = &str> {
    [p.profile.as_str()].into_iter().chain(p.label.as_deref()).chain(p.other_names.iter().map(String::as_str)).chain(p.account.as_deref()).chain(p.role.as_deref())
}

fn unlinked_of(found: Profiles, w: &Wanted) -> Unlinked {
    let mut disabled = 0;
    let offered = found
        .profiles
        .into_iter()
        .filter(|p| p.record.is_none() && w.fits(names_in_file(p)))
        .filter(|p| {
            let out = p.disabled && !w.disabled;
            disabled += usize::from(out);
            !out
        })
        .collect();
    Unlinked { offered, disabled }
}

/// The names of the profiles of one provider for an error, a few of them.
pub(crate) fn names_of(found: &Profiles, provider: &str) -> String {
    let all: Vec<&ProfileView> = found.profiles.iter().filter(|p| p.provider == provider && (!p.disabled || p.record.is_some())).collect();
    if all.is_empty() {
        return "none".into();
    }
    let one = |p: &ProfileView| match provider {
        "azure" => format!("{} [{}]", p.label.as_deref().unwrap_or("no name"), p.profile),
        "gcp" => format!("{} [configuration {}]", p.profile, p.label.as_deref().unwrap_or("none")),
        _ => p.profile.clone(),
    };
    let names = all.iter().take(NAMED).map(|p| one(p)).collect::<Vec<_>>().join(", ");
    match all.len().saturating_sub(NAMED) {
        0 => names,
        more => format!("{names} and {more} more (kb_targets with `filter` finds one by its name or id)"),
    }
}

/// A profile that is not linked, for an agent. What is not known is left out.
fn unlinked_json(p: &ProfileView) -> Json {
    let mut v = json!({"provider": p.provider, "profile": name(&p.profile), "config": p.config, "login": p.login});
    let mut put = |k: &str, t: Option<&str>| {
        if let Some(t) = t {
            v[k] = json!(name(t));
        }
    };
    match p.provider {
        "azure" => put("subscription_name", p.label.as_deref()),
        // A project of Google Cloud is known by its id; the configuration that names it is how a person calls it.
        "gcp" => put("configuration", p.label.as_deref()),
        _ => {}
    }
    put("region", p.region.as_deref());
    put("account_in_file", p.account.as_deref().filter(|a| *a != p.profile));
    put("role_in_file", p.role.as_deref());
    if p.disabled {
        v["disabled"] = json!(true);
    }
    v
}

impl KnowledgeLayer {
    /// The profiles that an agent could link: without the disabled ones.
    pub(crate) fn unlinked(&self, view: &View) -> Unlinked {
        unlinked_of(self.profiles_in(view), &Wanted::default())
    }

    /// `N AWS profiles and M Azure subscriptions are not linked to an account ...` in one line, or nothing.
    pub(crate) fn unlinked_profiles_text(&self, view: &View) -> Option<String> {
        let Unlinked { offered, disabled } = self.unlinked(view);
        let parts: Vec<String> = ["aws", "azure", "gcp"]
            .into_iter()
            .filter_map(|provider| {
                let (one, many) = kinds(provider);
                match offered.iter().filter(|p| p.provider == provider).count() {
                    0 => None,
                    1 => Some(format!("1 {one}")),
                    n => Some(format!("{n} {many}")),
                }
            })
            .collect();
        let (last, before) = parts.split_last()?;
        let all = if before.is_empty() { last.clone() } else { format!("{} and {last}", before.join(", ")) };
        let left_out = if disabled > 0 { format!(" ({disabled} disabled not counted)") } else { String::new() };
        Some(match offered.len() {
            1 => format!("{all} is not linked to an account{left_out}: kb_targets lists it."),
            n if n <= PAGE => format!("{all} are not linked to an account{left_out}: kb_targets lists them."),
            _ => format!("{all} are not linked to an account{left_out}: look for one by its name or id with kb_targets and `filter`."),
        })
    }

    /// What `kb_targets` adds for the clouds: one page of the linked accounts and then of the profiles that are not linked, and on
    /// the first page the accounts that only other cores reach.
    pub(crate) fn targets_json(&self, view: &View, w: &Wanted) -> Json {
        let found = self.profiles_in(view);
        let (problems, left_out) = (found.problems.clone(), found.left_out);
        let mut linked: Vec<(Host, Vec<LinkedProfile>)> = Vec::new();
        let mut elsewhere: Vec<Host> = Vec::new();
        for a in self.accounts_in(view) {
            let profiles = self.linked_profiles_for(&a, view);
            let facts = if w.words.is_empty() { Vec::new() } else { self.kb.facts(&a.id) };
            let known: Vec<String> = facts.iter().filter(|f| matches!(f.key.as_str(), "cloud.account" | "cloud.alias")).map(|f| f.value.display()).collect();
            let (label, short) = (label_of(&a), a.short_id());
            let in_files = found.profiles.iter().filter(|p| p.record.as_deref() == Some(a.id.as_str())).flat_map(names_in_file);
            if !w.fits([label.as_str(), a.id.as_str(), short.as_str()].into_iter().chain(known.iter().map(String::as_str)).chain(profiles.iter().map(|p| p.profile.as_str())).chain(in_files)) {
                continue;
            }
            if profiles.is_empty() { elsewhere.push(a) } else { linked.push((a, profiles)) }
        }
        let Unlinked { offered, disabled } = unlinked_of(found, w);
        let total = linked.len() + offered.len();
        let accounts: Vec<Json> = linked.iter().skip(w.offset).take(PAGE).map(|(a, profiles)| self.linked_json(a, profiles, view)).collect();
        let free: Vec<Json> = offered.iter().skip(w.offset.saturating_sub(linked.len())).take(PAGE - accounts.len()).map(unlinked_json).collect();
        let end = w.offset + accounts.len() + free.len();
        let mut v = json!({"accounts": accounts, "accounts_total": linked.len(), "profiles_not_linked": free, "profiles_not_linked_total": offered.len()});
        if end < total {
            v["more_accounts"] = json!(format!("Entries {} to {end} of {total} are here (linked accounts first, then the profiles, subscriptions and projects that are not linked). Look for one by its name or id with `filter`; the next page is {}", w.offset + 1, w.next(end)));
        } else if w.offset > 0 {
            v["more_accounts"] = json!(if w.offset >= total { format!("There are only {total} entries, so nothing starts at `offset` {}.", w.offset) } else { format!("Entries {} to {end} of {total} are here: this is the last page.", w.offset + 1) });
        }
        if disabled > 0 {
            v["disabled_left_out"] = json!(format!("{disabled} disabled Azure subscription(s) are neither listed nor counted; `include_disabled` true lists them"));
        }
        if left_out > 0 {
            v["profiles_left_out"] = json!(format!("{left_out} profile(s) have a name that cannot be shown"));
        }
        if !problems.is_empty() {
            v["profile_problems"] = serde_json::to_value(&problems).unwrap_or_default();
        }
        if !elsewhere.is_empty() && w.offset == 0 {
            if elsewhere.len() > PAGE {
                v["accounts_not_reached_from_this_core_total"] = json!(elsewhere.len());
            }
            v["accounts_not_reached_from_this_core"] = elsewhere
                .iter()
                .take(PAGE)
                .map(|a| {
                    let (reach, advice) = self.reachable_from(a);
                    json!({"account": a.id, "name": name(&label_of(a)), "advice": advice, "reachable_from": reach})
                })
                .collect();
        }
        v
    }

    fn linked_json(&self, a: &Host, profiles: &[LinkedProfile], view: &View) -> Json {
        let mut v = json!({"account": a.id, "short_id": a.short_id(), "name": name(&label_of(a)), "profiles": profiles.iter().map(profile_json).collect::<Vec<_>>(), "systems": self.systems_of(a, view).iter().map(|s| system_scope_json(a, s)).collect::<Vec<_>>()});
        if granted(view, &a.id) {
            v["not_in_your_workspace"] = json!(granted_text(a.kind));
        }
        if a.is_production(None) {
            v["production"] = json!(true);
        }
        v
    }
}
