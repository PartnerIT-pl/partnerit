//! `kb_add_cloud_account`, and what `kb_targets`, `kb_set_scope`, `kb_collect` and `kb_system` do for an AWS account
//! (job-iwj4.11; design `cloud-systems`, sections 8 and 14a). The counterpart of [`crate::clusters`] for accounts.
//!
//! An agent links a profile and gives a system its regions and tags without a question, as it links a context
//! ([`crate::clusters`]): every step is recorded (`kb_account_linked`, `kb_account_placed`, `kb_scope_extended`) and a new
//! account is announced. What the registry cannot tell and everything that takes something away stays with the person.
//!
//! Also here: the digest of an account for one system ([`KnowledgeLayer::account_digest`]), the index of linked accounts for
//! the start instructions ([`KnowledgeLayer::account_index`]) and the account behind an `aws` command that a person is asked
//! about ([`KnowledgeLayer::command_accounts`]). All of it, except the tools that check or collect, comes from memory.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use partnerit_classify::cloud::{cloud_risks, CloudRisk, CloudTool, Scope};
use partnerit_classify::Dialect;
use partnerit_gate::measure::ClusterName;
use partnerit_kb::{aws as aws_kb, azure as azure_kb, gcp as gcp_kb, Fact, PlacementScope};
use partnerit_mcp::{CallContext, ToolError, ToolOutput};
use partnerit_systems::{Adder, Error as RegistryError, Host, Provider, RecordKind, ScopeChange, System, View};
use serde_json::{json, Map, Value as Json};

use crate::aws::{aws_message, LinkedAccountSystem, LinkedProfile};
use crate::azure::azure_message;
use crate::gcp::gcp_message;
use crate::aws_check::{AccountRequest, LinkedAccount, ProfileCheck, ProfileLink};
use crate::clusters::{how_arg, others_text};
use crate::collect::Caller;
use crate::kube::{Asker, Trouble};
use crate::layer::{age_text, parse_ts, KnowledgeLayer, FULL_DIGESTS};
use crate::reader::{granted, granted_refusal, granted_text, CLOUD, OUTSIDE};
use crate::targets::{command, few, label_of, name};
use crate::tools::{author_of, caller, fail, output, registry_failure, str_arg, system_list};

/// Most accounts and profiles that `kb_targets` lists.
const LISTED: usize = 50;

/// What a placement would give a system.
struct Wanted {
    system: System,
    scope: PlacementScope,
}

fn capitalised(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// A profile whose account is not certain must not be used.
fn unusable(state: Option<&str>) -> bool {
    matches!(state, Some("moved" | "ambiguous"))
}

/// What the state of a profile means for an agent: one sentence, or nothing while the account answered.
pub(crate) fn profile_advice(l: &LinkedProfile) -> Option<String> {
    let trouble = match l.state.as_deref() {
        Some("ok") => return None,
        Some("login_expired") => Trouble::LoginExpired,
        Some("needs_person") => Trouble::NeedsPerson,
        Some("unreachable") => Trouble::Unreachable,
        Some("tool_missing") => Trouble::ToolMissing,
        Some("moved") => return Some("Do not use this profile for this account: it reaches another account now, or its file names another one. Call kb_targets with `verify`.".into()),
        Some("ambiguous") => return Some("Do not use this profile for this account: PartnerIT cannot tell whether it is still the recorded one. Only the person decides that, in PartnerIT: ask them.".into()),
        Some(_) => return Some("The last check failed: call kb_targets with `verify` to read why.".into()),
        None => return Some("No check has confirmed this profile yet: call kb_targets with `verify`.".into()),
    };
    let text = match l.provider {
        "azure" => azure_message(&trouble, &name(&l.profile), l.login_command.as_deref()),
        "gcp" => gcp_message(&trouble, &name(&l.profile), l.login_command.as_deref()),
        _ => aws_message(&trouble, &name(&l.profile), l.login.as_deref()),
    };
    Some(format!("{}. What is recorded is from earlier checks.", capitalised(&text)))
}

/// A tag of a scope as it is written for people: the resource group of an Azure scope is no tag.
fn scope_tag_text(k: &str, v: &str) -> String {
    if k == azure_kb::RESOURCE_GROUP_TAG {
        format!("resource group {v}")
    } else {
        format!("{k}={v}")
    }
}

/// `shop (eu-central-1; Project=shop-example)`; `shop (whole account)`.
fn account_places(systems: &[LinkedAccountSystem]) -> String {
    if systems.is_empty() {
        return "no system yet".into();
    }
    let mut out: Vec<String> = systems
        .iter()
        .take(3)
        .map(|s| {
            let mut parts: Vec<String> = Vec::new();
            if !s.regions.is_empty() {
                parts.push(few(&s.regions, 3));
            }
            if !s.tags.is_empty() {
                parts.push(few(&s.tags.iter().map(|(k, v)| scope_tag_text(k, v)).collect::<Vec<_>>(), 2));
            }
            if parts.is_empty() { format!("{} (whole account)", s.prefix) } else { format!("{} ({})", s.prefix, parts.join("; ")) }
        })
        .collect();
    if systems.len() > 3 {
        out.push(format!("{} more systems", systems.len() - 3));
    }
    out.join("; ")
}

fn system_scope_json(account: &Host, s: &System) -> Json {
    let mut v = KnowledgeLayer::system_json(s);
    let PlacementScope { regions, tags, .. } = account.scope(&s.id);
    if regions.is_empty() && tags.is_empty() {
        v["scope"] = json!("the whole account");
    } else {
        if !regions.is_empty() {
            v["regions"] = json!(regions);
        }
        // The resource group of an Azure scope stands as a tag of its own key; an agent reads it as what it is.
        let (group, tags): (Vec<_>, Vec<_>) = tags.into_iter().partition(|(k, _)| k == azure_kb::RESOURCE_GROUP_TAG);
        if let Some((_, g)) = group.into_iter().next() {
            v["resource_groups"] = json!([g]);
        }
        if !tags.is_empty() {
            v["tags"] = json!(tags.into_iter().collect::<BTreeMap<_, _>>());
        }
    }
    v
}

impl KnowledgeLayer {
    /// An account by its id, its short id, or its name, when only one has it.
    pub(crate) fn find_account(&self, view: &View, given: &str) -> Option<Host> {
        let all = self.accounts_in(view);
        if let Some(h) = all.iter().find(|h| h.id.eq_ignore_ascii_case(given) || h.short_id().eq_ignore_ascii_case(given)) {
            return Some(h.clone());
        }
        match &all.into_iter().filter(|h| label_of(h) == given || name(&label_of(h)) == given).collect::<Vec<_>>()[..] {
            [only] => Some(only.clone()),
            _ => None,
        }
    }

    fn unknown_account(&self, view: &View, given: &str) -> ToolError {
        let mut known: Vec<String> = self.accounts_in(view).iter().map(|h| format!("{} [{}]", name(&label_of(h)), h.short_id())).collect();
        let more = known.len().saturating_sub(LISTED);
        known.truncate(LISTED);
        let list = if known.is_empty() { "none".to_string() } else { known.join(", ") };
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        fail("unknown_account", format!("There is no cloud account {:?}. Known accounts: {list}{more}. kb_targets lists the profiles of this core; kb_add_cloud_account links one. Nothing was changed.", name(given)))
    }

    // ---- arguments

    fn list_arg(a: &Map<String, Json>, key: &str) -> Result<Vec<String>, ToolError> {
        match a.get(key) {
            None | Some(Json::Null) => Ok(Vec::new()),
            Some(Json::Array(items)) => items.iter().map(|i| i.as_str().map(|s| s.trim().to_string()).ok_or_else(|| fail("usage", format!("`{key}` must be a list of names")))).collect(),
            Some(_) => Err(fail("usage", format!("`{key}` must be a list of names"))),
        }
    }

    fn tags_arg(a: &Map<String, Json>) -> Result<BTreeMap<String, String>, ToolError> {
        match a.get("tags") {
            None | Some(Json::Null) => Ok(BTreeMap::new()),
            Some(Json::Object(m)) => m.iter().map(|(k, v)| v.as_str().map(|v| (k.trim().to_string(), v.trim().to_string())).ok_or_else(|| fail("usage", "`tags` must be an object whose keys and values are all text, for example {\"Project\": \"shop\"}; a value of another type was sent. Nothing was changed. Send the tags as text"))).collect(),
            Some(_) => Err(fail("usage", "`tags` must be an object whose keys and values are all text, for example {\"Project\": \"shop\"}; a value of another type was sent. Nothing was changed. Send the tags as text")),
        }
    }

    /// The scope a call asks for. The whole account only when the call says so: an agent cannot narrow it again. Everything the
    /// collectors could not use is refused here, before anything is contacted.
    fn account_scope(&self, ctx: &CallContext, view: &View, a: &Map<String, Json>, system: &str, provider: Provider) -> Result<Wanted, ToolError> {
        let system = view.find_system(system).ok_or_else(|| self.unknown_system(&ctx.conversation, view, system))?;
        let azure = provider == Provider::Azure;
        let gcp = provider == Provider::Gcp;
        let regions = Self::list_arg(a, "regions")?;
        let mut tags = Self::tags_arg(a)?;
        let groups = Self::list_arg(a, "resource_groups")?;
        let whole = a.get("whole_account").and_then(Json::as_bool).unwrap_or(false);
        if azure {
            if tags.contains_key(azure_kb::RESOURCE_GROUP_TAG) {
                return Err(fail("invalid_argument", format!("{:?} is the key under which PartnerIT keeps a resource group; name the group in `resource_groups`. Nothing was changed.", azure_kb::RESOURCE_GROUP_TAG)));
            }
            if groups.len() > 1 {
                return Err(fail("one_resource_group", "A system names one resource group of a subscription: more would need a part of the subscription that is a union of groups, which a scope cannot say yet. Give the one that holds the system, and tags for the rest; or ask the user to place the system in PartnerIT. Nothing was changed."));
            }
            if let Some(g) = groups.iter().find(|g| !azure_kb::group_name(g)) {
                return Err(fail("invalid_argument", format!("{:?} is not a resource group name that the core can search with: use letters, digits and . _ - : + @ only. Nothing was changed.", name(g))));
            }
            if let Some(g) = groups.first() {
                tags.insert(azure_kb::RESOURCE_GROUP_TAG.to_string(), g.clone());
            }
        } else if !groups.is_empty() {
            return Err(fail("usage", "`resource_groups` is for an Azure subscription; an AWS account or a Google Cloud project is divided by `regions` and `tags` (for Google Cloud the labels). Nothing was changed."));
        }
        let named = !regions.is_empty() || !tags.is_empty();
        if azure {
            if let Some(r) = regions.iter().find(|r| !azure_kb::location_name(r)) {
                return Err(fail("invalid_argument", format!("{:?} is not a location as Azure names it, for example westeurope. Nothing was changed.", name(r))));
            }
            if tags.iter().any(|(k, v)| (k != azure_kb::RESOURCE_GROUP_TAG && !azure_kb::filter_word(k)) || !azure_kb::filter_word(v)) {
                return Err(fail("invalid_argument", "A tag key and a tag value are written with letters, digits and . _ - : / + @ only, so that the core can search with them. Nothing was changed."));
            }
        } else if gcp {
            if let Some(z) = regions.iter().find(|r| gcp_kb::zone_name(r)) {
                return Err(fail("invalid_argument", format!("{:?} is a zone. A system's part of a project is divided by region, because the facts of a collection are filed by region: give its region instead, and a label for the instances of one zone. Nothing was changed.", name(z))));
            }
            if let Some(r) = regions.iter().find(|r| !gcp_kb::region_name(r)) {
                return Err(fail("invalid_argument", format!("{:?} is not a region as Google Cloud names it, for example europe-west1. Nothing was changed.", name(r))));
            }
            if tags.iter().any(|(k, v)| !gcp_kb::filter_word(k) || !gcp_kb::filter_word(v)) {
                return Err(fail("invalid_argument", "A label key and a label value are written with lower-case letters, digits, _ and - only, as Google Cloud writes them, so that the core can search with them. Nothing was changed."));
            }
        } else {
            if let Some(r) = regions.iter().find(|r| !(aws_kb::region_name(r) && r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))) {
                return Err(fail("invalid_argument", format!("{:?} is not a region as AWS names it, for example eu-central-1. Nothing was changed.", name(r))));
            }
            if tags.iter().any(|(k, v)| !aws_kb::filter_word(k) || !aws_kb::filter_word(v)) {
                return Err(fail("invalid_argument", "A tag key and a tag value are written with letters, digits and . _ - : / = + @ only, so that the core can search with them. Nothing was changed."));
            }
        }
        match (named, whole) {
            (false, false) => Err(fail("scope_required", format!("Say which part of the account belongs to the system {}: give {}, or `whole_account` true when the account serves only this system. Nothing was changed. When you cannot tell, ask the user.", system_list(std::slice::from_ref(&system)), if azure { "`regions` (the locations, for example westeurope), `resource_groups` and `tags`" } else if gcp { "`regions` (for example europe-west1) and `tags` (the labels of its resources)" } else { "`regions` and `tags`" }))),
            (true, true) => Err(fail("usage", "`regions`, `resource_groups` or `tags` and `whole_account` were all given: naming parts and taking the whole account contradict each other. Nothing was changed. Give the parts, or `whole_account` true, not both")),
            _ => Ok(Wanted { system, scope: PlacementScope { regions, tags, ..PlacementScope::default() } }),
        }
    }

    /// The secret check also reads lists and objects.
    fn refuse_secrets_deep(&self, ctx: &CallContext, tool: &str, a: &Map<String, Json>) -> Result<(), ToolError> {
        self.refuse_secrets_in(ctx, tool, a)?;
        for (k, m) in a.iter().filter_map(|(k, v)| v.as_object().map(|m| (k, m))) {
            for (key, value) in m {
                if let Some(e) = self.refuse_secret(ctx, tool, k, key).or_else(|| value.as_str().and_then(|s| self.refuse_secret(ctx, tool, k, s))) {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    // ---- placing

    /// Places the account in a system, or adds regions to its place there. `Ok(None)`: it was all there already.
    fn add_account_place(&self, ctx: &CallContext, view: &View, account: &Host, w: &Wanted, how: &str) -> Result<Option<&'static str>, ToolError> {
        let registry = |e: RegistryError| match e {
            RegistryError::Invalid { .. } => fail("invalid_argument", format!("{e}. Nothing was added to the system.")),
            e => fail("registry_error", registry_failure(&e)),
        };
        let person = "Only the user changes this, in PartnerIT: ask them.";
        let data = || json!({"system": w.system.prefix, "account": name(&label_of(account)), "regions": w.scope.regions, "tags": w.scope.tags, "how": how, "agent": author_of(ctx), "call_id": ctx.call_id});
        // Asked of the registry again: the account may have been placed since it was read.
        let now = view.host(&account.id).unwrap_or_else(|| account.clone());
        if granted(view, &now.id) {
            return Err(granted_refusal(&now));
        }
        let placed = now.systems.contains(&w.system.id);
        // Systems outside the workspace count too: they are not named.
        let hidden = self.shared_outside(view, &now);
        if w.scope.is_empty() && !placed && (hidden || !now.systems.is_empty()) {
            return Err(fail("shared_account", format!("The account {} belongs to other systems too: {}. A system cannot get all of it from an agent: give its `regions` and `tags`. Nothing was changed. {person}", name(&label_of(&now)), others_text(&self.systems_of(&now, view), hidden))));
        }
        let done = if !placed && view.place(&account.id, &w.system.id, &w.scope).map_err(registry)? {
            self.audit_addition(ctx, "kb_account_placed", Some(&w.system.id), Some(&account.id), data());
            Some("placed")
        } else if w.scope.is_empty() {
            if !now.scope(&w.system.id).is_empty() {
                return Err(fail("scope_is_limited", format!("The system {} has named regions or tags of this account already. Giving it the whole account is not an addition, because an agent only adds to a scope and never replaces it. Nothing was changed. {person}", w.system.prefix)));
            }
            None
        } else {
            match view.extend_scope(&account.id, &w.system.id, &w.scope).map_err(registry)? {
                ScopeChange::Extended(_) => {
                    self.audit_addition(ctx, "kb_scope_extended", Some(&w.system.id), Some(&account.id), data());
                    Some("extended")
                }
                ScopeChange::Unchanged => None,
                ScopeChange::WholeRecord if now.scope(&w.system.id).is_empty() => {
                    return Err(fail("whole_account", format!("The system {} has the whole account already. Naming regions or tags would take the rest away. Nothing was changed. {person}", w.system.prefix)));
                }
                ScopeChange::WholeRecord => {
                    return Err(fail("would_narrow", format!("The system {} names its regions and tags already. A tag it does not name yet, or a region next to none, would take resources away from it, and an agent only adds: it can add regions to a system that names regions. Nothing was changed. {person}", w.system.prefix)));
                }
                ScopeChange::OtherTagValue(k) => {
                    return Err(fail("other_tag_value", format!("The system {} has another value of the tag {:?}, and an agent cannot change a value that is set: another value would take resources away from the system. Nothing was changed. {person}", w.system.prefix, name(&k))));
                }
            }
        };
        if done.is_some() {
            let account = view.host(&account.id).unwrap_or(now);
            self.sync_placement(&account);
            self.write_documents(&account);
        }
        Ok(done)
    }

    /// `kb_add_cloud_account`.
    pub(crate) async fn tool_add_cloud_account(&self, ctx: CallContext, a: Map<String, Json>) -> Result<ToolOutput, ToolError> {
        self.refuse_secrets_deep(&ctx, "kb_add_cloud_account", &a)?;
        let provider = match str_arg(&a, "provider") {
            None | Some("aws") => Provider::Aws,
            Some("azure") => Provider::Azure,
            Some("gcp") => Provider::Gcp,
            Some(_) => return Err(fail("usage", "`provider` is `aws` (the default), `azure` or `gcp`. Nothing was contacted or changed.")),
        };
        let profile = str_arg(&a, "profile").ok_or_else(|| fail("usage", "parameter `profile` is required: the name of an AWS profile of this core, for `azure` the id (or the name) of a subscription of this core, for `gcp` the id of a project (or the name of a gcloud configuration that names one) (kb_targets lists them)"))?;
        if provider != Provider::Aws && a.contains_key("region") {
            return Err(fail("usage", "`region` belongs to an AWS profile: a subscription or a project has no region of its own, and the locations or regions of a system are given as `regions` with `system`. Nothing was contacted or changed."));
        }
        let how = how_arg(&a)?;
        let mut scope = ctx.scope.clone();
        let mut view = self.view_of(&scope);
        // Everything that can be refused without AWS comes first: nothing is contacted or recorded then.
        let wanted = match str_arg(&a, "system") {
            Some(s) => Some(self.account_scope(&ctx, &view, &a, s, provider)?),
            None if ["regions", "tags", "whole_account", "resource_groups"].iter().any(|k| a.contains_key(*k)) => return Err(fail("usage", "`regions`, `resource_groups`, `tags` and `whole_account` say what belongs to a system, and no `system` was given, so they have nothing to apply to. Nothing was changed. Give `system` too, or leave them out")),
            None => None,
        };
        let who = caller(&ctx);
        let agent = author_of(&ctx);
        let req = ProfileLink { provider: Some(provider), profile, region: str_arg(&a, "region"), name: str_arg(&a, "name"), adder: Some(Adder { agent: &agent, why: how }) };
        // An Azure subscription may be named by its name: the profile of its link is its id.
        let id = match provider {
            Provider::Azure => self.found_subscriptions(|s| s.id.eq_ignore_ascii_case(profile) || s.label.as_deref() == Some(profile)).first().map(|n| n.profile.name.clone()),
            // A Google Cloud project may be named by a configuration that names it: the profile of its link is the project id.
            Provider::Gcp => self.found_projects(|p| p.id == profile || p.configurations.iter().any(|c| c == profile)).first().map(|n| n.profile.name.clone()),
            Provider::Aws => None,
        };
        let before = self.linked_profiles().iter().any(|l| l.profile == id.as_deref().unwrap_or(profile) && l.state.as_deref() == Some("ok") && req.region.is_none_or(|r| l.region.as_deref() == Some(r)));
        let linked: LinkedAccount = self.link_profile(Asker::Agent(&who), &req).await.map_err(|r| fail(&r.code, r.message))?;
        if view.standing(&linked.record.id).is_none() {
            // Linked after the person allowed the account, which the scope of this call does not say yet.
            scope.granted.push(linked.record.id.clone());
            view = self.view_of(&scope);
        }
        let placed = wanted.as_ref().map(|w| self.add_account_place(&ctx, &view, &linked.record, w, how));
        let record = view.host(&linked.record.id).unwrap_or_else(|| linked.record.clone());
        if linked.created {
            self.announce_host(&record);
        }
        let placed = match placed {
            None => None,
            // The link stays: it is true whatever the system has of the account.
            Some(p) => p.map_err(|e| fail("linked_not_placed", format!("The profile is linked to the account {}, but the system did not get its part: {}", name(&label_of(&linked.record)), e.message)))?,
        };
        let mut v = self.account_result(&view, &record, wanted.as_ref(), placed);
        v["created"] = json!(linked.created);
        v["linked"] = json!(!before);
        let what = match (linked.created, before) {
            (true, _) => "The account is in the registry and linked to the profile. The user is notified.",
            (false, false) => "The registry knew this account; the profile is linked to it. No second record was made.",
            (false, true) => "The profile was linked to this account already.",
        };
        v["message"] = json!(format!("{what}{}", v["message"].as_str().unwrap_or_default()));
        Ok(output(&v))
    }

    /// `kb_set_scope` with `account`.
    pub(crate) async fn set_account_scope(&self, ctx: &CallContext, a: &Map<String, Json>, system: &str, given: &str, how: &str) -> Result<ToolOutput, ToolError> {
        if ["namespaces", "whole_cluster"].iter().any(|k| a.contains_key(*k)) {
            return Err(fail("usage", "`namespaces` and `whole_cluster` describe the part of a cluster, and they came with an account, which has `regions`, `tags` and `whole_account` instead. Nothing was changed. Use the arguments of an account"));
        }
        let view = self.view(ctx);
        let account = self.find_account(&view, given).ok_or_else(|| self.unknown_account(&view, given))?;
        let wanted = self.account_scope(ctx, &view, a, system, account.provider.unwrap_or(Provider::Aws))?;
        let placed = self.add_account_place(ctx, &view, &account, &wanted, how)?;
        let account = view.host(&account.id).unwrap_or(account);
        Ok(output(&self.account_result(&view, &account, Some(&wanted), placed)))
    }

    /// The common part of the answers of `kb_add_cloud_account` and `kb_set_scope` for an account.
    fn account_result(&self, view: &View, account: &Host, w: Option<&Wanted>, placed: Option<&str>) -> Json {
        let systems = self.systems_of(account, view);
        let shared = w.and_then(|w| {
            let twice: Vec<System> = systems.iter().filter(|s| s.id != w.system.id && account.scope(&s.id).regions.iter().any(|r| w.scope.regions.contains(r))).cloned().collect();
            (!twice.is_empty()).then(|| format!(" One of the regions belongs to another system too: {}. Tell the user when that is not meant.", system_list(&twice)))
        });
        let permitted = granted(view, &account.id).then(|| format!(" {}", granted_text(account.kind)));
        let text = match (w, placed) {
            (None, _) if permitted.is_some() => permitted.as_deref().unwrap_or_default(),
            (None, _) if account.systems.is_empty() => " It belongs to no system yet: kb_set_scope gives a system its regions and tags.",
            (None, _) => "",
            (Some(_), Some("placed")) => " The system has its part of the account now.",
            (Some(_), Some(_)) => " The regions were added to the system's part of the account.",
            (Some(_), None) => " The system had all of this already. Nothing changed.",
        };
        let id = account.short_id();
        let next: Vec<String> = match w {
            Some(w) => {
                let p = &w.system.prefix;
                vec![format!("kb_collect {{\"account\": \"{id}\", \"system\": \"{p}\"}} reads what the system has in the account"), format!("kb_system {{\"system\": \"{p}\"}} gives the digest")]
            }
            None if permitted.is_some() => Vec::new(),
            None => vec![format!("kb_set_scope {{\"system\": \"<prefix>\", \"account\": \"{id}\", \"regions\": [\"...\"], \"how\": \"...\"}}")],
        };
        json!({
            "account": account.id, "short_id": id, "name": name(&label_of(account)),
            "profiles": self.linked_profiles_for(account, view).iter().map(profile_json).collect::<Vec<_>>(),
            "systems": systems.iter().map(|s| system_scope_json(account, s)).collect::<Vec<_>>(),
            "message": format!("{text}{}", shared.unwrap_or_default()), "next": next,
        })
    }

    // ---- kb_targets

    /// What `kb_targets` adds for AWS: the linked accounts, the profiles that are not linked, and the accounts that only other
    /// cores reach.
    pub(crate) fn targets_json(&self, view: &View) -> Json {
        let found = self.profiles_in(view);
        let accounts = self.accounts_in(view);
        let mut linked: Vec<Json> = Vec::new();
        let mut elsewhere: Vec<Json> = Vec::new();
        for a in &accounts {
            let profiles = self.linked_profiles_for(a, view);
            if profiles.is_empty() {
                if elsewhere.len() < LISTED {
                    let (reach, advice) = self.reachable_from(a);
                    elsewhere.push(json!({"account": a.id, "name": name(&label_of(a)), "advice": advice, "reachable_from": reach}));
                }
                continue;
            }
            if linked.len() < LISTED {
                let mut v = json!({"account": a.id, "short_id": a.short_id(), "name": name(&label_of(a)), "profiles": profiles.iter().map(profile_json).collect::<Vec<_>>(), "systems": self.systems_of(a, view).iter().map(|s| system_scope_json(a, s)).collect::<Vec<_>>()});
                if granted(view, &a.id) {
                    v["not_in_your_workspace"] = json!(granted_text(a.kind));
                }
                if a.is_production(None) {
                    v["production"] = json!(true);
                }
                linked.push(v);
            }
        }
        let free: Vec<_> = found.profiles.iter().filter(|p| p.record.is_none()).collect();
        let mut not_linked: Vec<Json> = free.iter().take(LISTED).map(|p| json!({"provider": p.provider, "profile": name(&p.profile), "subscription_name": p.label.as_deref().filter(|_| p.provider == "azure").map(name), "config": p.config, "region": p.region, "login": p.login, "account_in_file": p.account.as_deref().map(name), "role_in_file": p.role.as_deref().map(name)})).collect();
        // A project of Google Cloud is known by its id; the configuration that names it is how a person calls it.
        for (j, p) in not_linked.iter_mut().zip(free.iter()) {
            if p.provider == "gcp" {
                j["configuration"] = json!(p.label.as_deref().map(name));
            }
        }
        let mut v = json!({
            "accounts": linked,
            "accounts_total": accounts.iter().filter(|a| !self.linked_profiles_for(a, view).is_empty()).count(),
            "profiles_not_linked": not_linked,
            "profiles_not_linked_total": free.len(),
        });
        if found.left_out > 0 {
            v["profiles_left_out"] = json!(format!("{} profile(s) have a name that cannot be shown", found.left_out));
        }
        if !found.problems.is_empty() {
            v["profile_problems"] = serde_json::to_value(&found.problems).unwrap_or_default();
        }
        if !elsewhere.is_empty() {
            v["accounts_not_reached_from_this_core"] = json!(elsewhere);
        }
        v
    }

    /// `kb_targets` with `verify`, when it names a profile or an account: their live check. A profile of an account outside the
    /// workspace is checked after the person allowed it; the name of such an account is an unknown one.
    pub(crate) async fn verify_account_target(&self, who: &mut Caller, given: &str) -> Result<Option<Vec<ProfileCheck>>, ToolError> {
        let mut view = self.view_of(&who.scope);
        let named = |v: &View| self.linked_profiles_in(v).into_iter().find(|l| l.profile == given);
        let account = self.find_account(&view, given).filter(|a| !self.linked_profiles_for(a, &view).is_empty());
        if named(&view).is_none() && account.is_none() && !self.names_cluster(&view, given) {
            if let Some(outside) = named(&self.whole()).and_then(|l| self.stored(&l.record)) {
                let conversation = who.conversation.clone();
                self.ask_for_records(&conversation, &mut who.scope, CLOUD, &[outside]).await.map_err(|m| fail(OUTSIDE, m))?;
                view = self.view_of(&who.scope);
            }
        }
        let by = Asker::Agent(who);
        if let Some(account) = named(&view).and_then(|l| view.host(&l.record)) {
            return Ok(Some(self.check_profiles_now(by, &account, Some(given)).await));
        }
        Ok(match account {
            Some(a) => Some(self.check_profiles_now(by, &a, None).await),
            None => None,
        })
    }

    /// The error for `verify` of a profile that is not linked, or `None` when it is not a profile either.
    pub(crate) fn unlinked_profile(&self, view: &View, given: &str) -> Option<ToolError> {
        self.profiles_in(view).profiles.iter().any(|p| p.profile == given && p.record.is_none()).then(|| {
            fail("not_linked", format!("The profile {:?} is not linked to an account, and only linked ones are checked. Nothing was contacted. kb_add_cloud_account links it.", name(given)))
        })
    }

    // ---- kb_collect and kb_system

    /// `kb_collect` with `account`.
    pub(crate) async fn collect_for_account(&self, ctx: &CallContext, given: &str, a: &Map<String, Json>, collectors: Option<Vec<String>>, refresh: bool) -> Result<ToolOutput, ToolError> {
        if ["session", "protocol", "cluster", "context"].iter().any(|k| a.contains_key(*k)) {
            return Err(fail("usage", "`account`, `cluster` and `session` each name what to read, and more than one was given, but an account is read by the core with its own aws, so the call is unclear. Nothing was run. Give one of them"));
        }
        let view = self.view(ctx);
        let account = self.find_account(&view, given).ok_or_else(|| self.unknown_account(&view, given))?;
        let system = match str_arg(a, "system") {
            None => None,
            Some(s) => Some(view.find_system(s).ok_or_else(|| self.unknown_system(&ctx.conversation, &view, s))?),
        };
        let who = caller(ctx);
        let req = AccountRequest { system: system.as_ref().map(|s| s.id.clone()), profile: str_arg(a, "profile").map(str::to_string), collectors, refresh };
        let report = self.collect_account(Asker::Agent(&who), &account.id, &req).await.map_err(|r| fail(&r.code, r.message))?;
        let mut v = serde_json::to_value(&report).unwrap_or_default();
        self.keep_collection(&account.id, "agent", v.clone());
        // The commands name the tags of every system; the audit log has them.
        if let Some(o) = v.as_object_mut() {
            let n = o.remove("commands").and_then(|c| c.as_array().map(Vec::len)).unwrap_or(0);
            o.insert("commands_run".into(), json!(n));
        }
        let account = view.host(&account.id).unwrap_or(account);
        let systems = system.map(|s| vec![s]).unwrap_or_else(|| self.systems_of(&account, &view));
        v["digests"] = if systems.is_empty() {
            json!([self.account_digest(&account, None, self.options.digest_bytes, &view)])
        } else {
            systems
                .iter()
                .take(FULL_DIGESTS)
                .map(|s| {
                    let mut e = KnowledgeLayer::system_json(s);
                    e["digest"] = json!(self.account_digest(&account, Some(&s.id), self.options.digest_bytes, &view));
                    e
                })
                .collect()
        };
        Ok(output(&v))
    }

    /// Before `kb_system` answers: the live check of its accounts whose last one is older than a day, within what is left of
    /// `budget` after `started`. The accounts after the time is over are described as they were.
    pub(crate) async fn check_accounts(&self, ctx: &CallContext, hosts: &[Host], started: Instant, budget: Duration) -> Vec<ProfileCheck> {
        let who = caller(ctx);
        let mut out = Vec::new();
        for a in hosts.iter().filter(|h| h.kind == RecordKind::CloudAccount) {
            let left = budget.saturating_sub(started.elapsed());
            if left < Duration::from_secs(1) {
                break;
            }
            out.extend(self.ensure_account_checked_within(Asker::Agent(&who), a, left).await);
        }
        out
    }

    /// The digests of the accounts among `hosts` for a system (or for the account itself), together at most the size of one
    /// digest.
    pub(crate) fn account_digests(&self, hosts: &[Host], system: Option<&str>, checks: &[ProfileCheck], view: &View) -> Option<Json> {
        let accounts: Vec<&Host> = hosts.iter().filter(|h| h.kind == RecordKind::CloudAccount).collect();
        if accounts.is_empty() {
            return None;
        }
        let each = (self.options.digest_bytes / accounts.len()).max(500);
        Some(
            accounts
                .iter()
                .take(10)
                .map(|a| {
                    let mut v = json!({"account": a.id, "name": name(&label_of(a)), "digest": self.account_digest(a, system, each, view)});
                    let failed: Vec<&str> = checks.iter().filter(|k| k.record == a.id && k.state != "ok").map(|k| k.message.as_str()).collect();
                    if !failed.is_empty() {
                        v["check"] = json!(failed.join(" "));
                    }
                    v
                })
                .collect(),
        )
    }

    /// What `system` needs to know about its part of `account`, at most about `max` bytes: how to reach it from this core, the
    /// state of the login, the regions and tags of the system, its EKS clusters and its resources. Nothing about the regions,
    /// tags or resources of other systems. `None` for `system`: the account itself, without resources.
    pub(crate) fn account_digest(&self, account: &Host, system: Option<&str>, max: usize, view: &View) -> String {
        let scope = system.map(|s| account.scope(s)).unwrap_or_default();
        let facts: Vec<Fact> = match system {
            Some(s) => self.kb.facts_in_system(self.seen(view).sight(), &account.id, s).map(|(f, _)| f).unwrap_or_default(),
            None => self.kb.facts_seen(self.seen(view).sight(), &account.id).0.into_iter().filter(|f| f.key.starts_with("cloud.")).collect(),
        };
        let text = |k: &str| facts.iter().find(|f| f.key == k).map(|f| name(&f.value.display()));
        let provider = account.provider.unwrap_or(Provider::Aws);
        let (azure, gcp) = (provider == Provider::Azure, provider == Provider::Gcp);
        let (what, number, places, whole) = match provider {
            Provider::Aws => ("AWS account", "Number", "regions", "account"),
            Provider::Azure => ("Azure subscription", "Subscription id", "locations", "subscription"),
            Provider::Gcp => ("Google Cloud project", "Project number", "regions", "project"),
        };
        let mut head = format!("{what} {}.", name(&label_of(account)));
        if let Some(n) = text("cloud.account") {
            head.push_str(&format!(" {number} {n}."));
        }
        if let Some(a) = text("cloud.alias").filter(|_| gcp) {
            head.push_str(&format!(" Project id {a}."));
        }
        if let Some(t) = text("cloud.tenant").filter(|_| azure) {
            head.push_str(&format!(" Tenant {t}."));
        }
        if account.is_production(system) {
            head.push_str(" Marked as production.");
        }
        let mut must: Vec<String> = Vec::new();
        match self.linked_profiles_for(account, view).into_iter().next() {
            None => {
                let (_, advice) = self.reachable_from(account);
                must.push(format!("No profile on this core reaches this account. {advice} Do not create a profile."));
            }
            Some(l) => {
                if let Some(age) = l.verified_at.as_deref().and_then(parse_ts).map(|t| (time::OffsetDateTime::now_utc() - t).unsigned_abs()) {
                    head.push_str(&format!(" Last confirmed {} ago from this core.", age_text(age)));
                }
                must.extend(profile_advice(&l));
                if !unusable(l.state.as_deref()) && azure {
                    must.push(command(&l.command).map_or_else(|| format!("Subscription {:?}: kb_targets has the details.", name(&l.profile)), |c| format!("Use: {c} (the option goes in every az command)")));
                    must.push("Always write `--subscription`; ask for little with `--query` and `--output json`.".into());
                } else if !unusable(l.state.as_deref()) && gcp {
                    must.push(command(&l.command).map_or_else(|| format!("Project {:?}: kb_targets has the details.", name(&l.profile)), |c| format!("Use: {c} (the option goes in every gcloud command)")));
                    must.push("Always write `--project`; ask for little with `--format` (for example `json(name,zone)` or `value(name)`), `--filter` and `--limit`.".into());
                } else if !unusable(l.state.as_deref()) {
                    // The region of the system, not the profile's own: the profile may be used for several accounts' regions.
                    let start = scope.regions.first().map_or_else(|| l.command.clone(), |r| crate::aws::aws_for(&l.profile, r));
                    let also = if scope.regions.len() > 1 { format!("  (also region {})", few(&scope.regions[1..], 7)) } else { String::new() };
                    must.push(command(&format!("{start} ...")).map_or_else(|| format!("Profile {:?}: kb_targets has the details.", name(&l.profile)), |c| format!("Use: {c}{also}")));
                    must.push("Always write `--profile` and `--region`; ask for little with `--query` and `--max-items`.".into());
                }
            }
        }
        let mut rest: Vec<String> = Vec::new();
        if system.is_some() {
            if scope.is_empty() {
                must.push(format!("The system has the whole {whole}: no {} were named for it, so no resources are collected.", if azure { "locations, resource group or tags" } else if gcp { "regions or labels" } else { "regions or tags" }));
            } else {
                let mut part: Vec<String> = Vec::new();
                if !scope.regions.is_empty() {
                    part.push(format!("{places} {}", few(&scope.regions, 8)));
                }
                if let Some(g) = scope.tags.get(azure_kb::RESOURCE_GROUP_TAG).filter(|_| azure) {
                    part.push(format!("resource group {}", name(g)));
                }
                let real: Vec<String> = scope.tags.iter().filter(|(k, _)| k.as_str() != azure_kb::RESOURCE_GROUP_TAG).map(|(k, v)| format!("{k}={v}")).collect();
                if !real.is_empty() {
                    part.push(format!("{} {}", if gcp { "labels" } else { "tags" }, few(&real, 8)));
                }
                must.push(format!("The system's part of the {whole}: {}.", part.join("; ")));
            }
            rest.extend(self.eks_lines(&facts, view));
            rest.extend(group_lines(&facts));
            rest.extend(resource_lines(&facts));
            if scope.tags.is_empty() && !scope.is_empty() {
                rest.push(if azure { "No tags or resource group are named for this system, so only its resource groups and AKS clusters are collected, not its other resources.".into() } else if gcp { "No labels are named for this system, so only its GKE clusters are collected, not its instances.".into() } else { "No tags are named for this system, so only its EKS clusters are collected, not its other resources.".into() });
            }
            if rest.is_empty() && !scope.is_empty() {
                rest.push(format!("Nothing was collected yet: kb_collect with `account` and `system` reads the {places}."));
            }
        }
        let mut out = head;
        for l in must {
            out.push_str(&format!("\n  {l}"));
        }
        for l in rest {
            if out.len() + l.len() + 3 <= max {
                out.push_str(&format!("\n  {l}"));
            } else {
                out.push_str("\n  More in the document below.");
                break;
            }
        }
        out
    }

    /// One line per EKS cluster of the facts, with the cluster of the registry that has its address.
    fn eks_lines(&self, facts: &[Fact], view: &View) -> Vec<String> {
        let mut by: BTreeMap<(String, String, &'static str), BTreeMap<&str, String>> = BTreeMap::new();
        for f in facts {
            let Some((region, rest)) = f.key.strip_prefix("region[").and_then(|k| k.split_once("].resource[").map(|(r, rest)| (r, rest))) else { continue };
            let Some(rest) = rest.strip_prefix("eks:cluster/").map(|r| ("EKS", r)).or_else(|| rest.strip_prefix("aks:cluster/").map(|r| ("AKS", r))).or_else(|| rest.strip_prefix("gke:cluster/").map(|r| ("GKE", r))) else { continue };
            let Some((cluster, field)) = rest.1.split_once("].") else { continue };
            by.entry((region.to_string(), cluster.to_string(), rest.0)).or_default().insert(if field == "tags" { "tags" } else { field }, f.value.display());
        }
        let clusters = self.clusters_in(view);
        by.iter()
            .take(10)
            .map(|((region, cluster, service), fields)| {
                let version = fields.get("version").map(|v| format!(", Kubernetes {}", name(v))).unwrap_or_default();
                let known = fields.get("endpoint").and_then(|e| clusters.iter().find(|c| c.has_address(e))).map(|c| format!(" Registered as the cluster {}: use kb_system for its kubectl context.", name(&label_of(c)))).unwrap_or_default();
                format!("{service} cluster {} in {}{version}.{known}", name(cluster), name(region))
            })
            .collect()
    }

    /// The account an EKS cluster belongs to, for the digest of the cluster. `None` while no collection of an account found it.
    pub(crate) fn cluster_account_line(&self, cluster: &Host, view: &View) -> Option<String> {
        let a = self.account_of_cluster(cluster)?;
        // An account outside the workspace is not mentioned, nor is the number that the cluster has of it.
        let record = view.host(&a.record)?;
        if a.service == "gke" {
            return Some(format!("It is the GKE cluster {} of the Google Cloud project {} (number {}) in {}: gcloud needs that project.", name(&a.cluster), name(&label_of(&record)), name(&a.account), name(&a.region)));
        }
        if a.service == "aks" {
            return Some(format!("It is the AKS cluster {} of the Azure subscription {} (id {}) in {}: az needs that subscription.", name(&a.cluster), name(&label_of(&record)), name(&a.account), name(&a.region)));
        }
        Some(format!("It is the EKS cluster {} of the AWS account {} (number {}) in {}: aws needs that account's profile.", name(&a.cluster), name(&label_of(&record)), name(&a.account), name(&a.region)))
    }

    // ---- the start instructions and the guards

    /// The best linked profile of each linked account, those of a system first.
    pub(crate) fn account_index(&self, view: &View) -> Vec<LinkedProfile> {
        let mut best: Vec<LinkedProfile> = self.accounts_in(view).iter().filter_map(|a| self.linked_profiles_for(a, view).into_iter().next()).collect();
        best.sort_by(|a, b| (a.systems.is_empty(), &a.label, &a.record).cmp(&(b.systems.is_empty(), &b.label, &b.record)));
        best
    }

    /// `N AWS profiles are not linked to an account ...`, or nothing.
    pub(crate) fn unlinked_profiles_text(&self, view: &View) -> Option<String> {
        let all = self.profiles_in(view);
        let count = |provider: &str| all.profiles.iter().filter(|p| p.record.is_none() && p.provider == provider).count();
        let text = |n: usize, one: &str, many: &str| match n {
            0 => None,
            1 => Some(format!("1 {one} is not linked to an account: kb_targets lists it.")),
            n => Some(format!("{n} {many} are not linked to an account: kb_targets lists them.")),
        };
        let parts: Vec<String> = [text(count("aws"), "AWS profile", "AWS profiles"), text(count("azure"), "Azure subscription", "Azure subscriptions"), text(count("gcp"), "Google Cloud project", "Google Cloud projects")].into_iter().flatten().collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    /// The line of an account in the index of the start instructions.
    pub(crate) fn account_line(l: &LinkedProfile) -> String {
        let state = match l.state.as_deref() {
            Some("ok") => "",
            Some("login_expired") => " | login expired: ask the person",
            Some("needs_person") => " | the login waits for the person: ask them",
            Some("moved" | "ambiguous") => " | do not use: not certain which account it is",
            None => " | not checked yet",
            _ => " | did not answer at the last check",
        };
        let command = command(&l.command).unwrap_or_else(|| "see kb_targets".into());
        format!("- {}: {command} | {}{}{state}", name(&l.label), account_places(&l.systems), if l.production { " | production" } else { "" })
    }

    /// The account behind each `aws` command of `line` that names a linked profile, for the text of a held command. A command
    /// without `--profile` is not named: on a machine with an instance role or `AWS_PROFILE` it is right. From memory. For the question to the person, who sees
    /// everything; what of it reaches the agent passes [`KnowledgeLayer::hide_outside`].
    pub fn command_accounts(&self, line: &str, dialect: Dialect) -> Vec<(CloudRisk, ClusterName)> {
        let linked = self.linked_profiles();
        cloud_risks(line, dialect)
            .into_iter()
            .filter(|r| matches!(r.tool, CloudTool::Aws | CloudTool::Az | CloudTool::Gcloud))
            .filter_map(|risk| {
                let (azure, gcp) = (risk.tool == CloudTool::Az, risk.tool == CloudTool::Gcloud);
                let scope = if azure { Scope::Subscription } else if gcp { Scope::Project } else { Scope::Profile };
                let profile = risk.scopes.iter().find(|(s, _)| *s == scope).and_then(|(_, v)| v.clone()).filter(|p| !p.contains(['$', '`', '%']))?;
                let region = risk.scopes.iter().find(|(s, _)| *s == Scope::Region).and_then(|(_, v)| v.clone()).filter(|r| !r.contains(['$', '`', '%']));
                // A subscription is named by its id or by its name.
                let mut of = linked.iter().filter(|l| if azure { l.provider == "azure" && (l.profile.eq_ignore_ascii_case(&profile) || l.label == profile) } else if gcp { l.provider == "gcp" && l.profile == profile } else { l.provider == "aws" && l.profile == profile });
                let (l, other) = (of.next()?, of.next());
                if other.is_some_and(|o| o.record != l.record) {
                    return None;
                }
                let systems: Vec<&LinkedAccountSystem> = l.systems.iter().filter(|s| region.as_ref().is_none_or(|r| s.regions.is_empty() || s.regions.contains(r))).collect();
                let account = self.stored(&l.record)?;
                let production = account.is_production(None) || systems.iter().any(|s| account.is_production(Some(&s.id)));
                let doubt = match l.state.as_deref() {
                    Some("ok") => None,
                    Some("moved") => Some("The profile reaches another account than the one that was checked, so it may be another account now.".to_string()),
                    Some("ambiguous") => Some("It is not certain that this is still the recorded account.".to_string()),
                    _ => Some("The last check of this profile did not succeed, so the name is from an earlier one.".to_string()),
                };
                Some((risk, ClusterName { cluster: Some(name(&l.label)), systems: systems.iter().map(|s| name(&s.name)).collect(), production, doubt, account: true }))
            })
            .collect()
    }
}

/// A linked profile for an agent.
fn profile_json(l: &LinkedProfile) -> Json {
    let age = l.verified_at.as_deref().and_then(parse_ts).map(|t| age_text((time::OffsetDateTime::now_utc() - t).unsigned_abs()));
    let mut v = json!({
        "profile": name(&l.profile),
        "config": l.config,
        "use": l.command,
        "region": l.region,
        "login": l.login,
        "state": l.state,
        "last_confirmed": age.map_or_else(|| "never".to_string(), |a| format!("{a} ago")),
    });
    if let Some(t) = profile_advice(l) {
        v["advice"] = json!(t);
    }
    v
}

/// The resource groups of the facts, by location.
fn group_lines(facts: &[Fact]) -> Vec<String> {
    let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for f in facts {
        let Some((region, rest)) = f.key.strip_prefix("region[").and_then(|k| k.split_once("].resource[group:")) else { continue };
        if let Some(group) = rest.strip_suffix(']') {
            by.entry(region).or_default().push(group);
        }
    }
    by.iter().map(|(region, list)| format!("Resource groups of the system in {}: {}.", name(region), few(list, 20))).collect()
}

/// The resources of the facts other than EKS, AKS and GKE clusters and resource groups, by region.
fn resource_lines(facts: &[Fact]) -> Vec<String> {
    let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for f in facts {
        let Some((region, rest)) = f.key.strip_prefix("region[").and_then(|k| k.split_once("].resource[")) else { continue };
        let Some(resource) = rest.strip_suffix(']') else { continue };
        if !["eks:cluster/", "aks:cluster/", "gke:cluster/", "group:"].iter().any(|p| resource.starts_with(p)) {
            by.entry(region).or_default().push(resource);
        }
    }
    by.iter().map(|(region, list)| format!("Resources with the system's tags in {}: {}.", name(region), few(list, 20))).collect()
}
