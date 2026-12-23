//! What contacts Azure: the live check of a subscription, linking a subscription to an account of the registry, and the
//! collection of an account (job-n7uc). The counterpart of [`crate::aws_check`], on the same shapes: [`Run`], the checks, the
//! reports and the audit records are the ones of AWS, dispatched on the provider of the account record.
//!
//! An account is contacted in three cases and in no other:
//! 1. someone links a subscription to it ([`KnowledgeLayer::link_profile`] with the provider `azure`);
//! 2. an agent asks for a system of a linked account and the last check is older than [`crate::Options::freshness`] (24 hours),
//!    or the last check did not end well ([`KnowledgeLayer::ensure_account_checked`]);
//! 3. an explicit collection ([`KnowledgeLayer::collect_account`]).
//!
//! # Calls to Azure, all free of charge
//!
//! | Command | For | Needs |
//! |---|---|---|
//! | `account show` | every check; reads the profile file, contacts nothing | a subscription in the profile file |
//! | `group list` (count) | every check; proves the login | a valid login (the right to list groups is not needed) |
//! | `group list` (names, locations) | the resource groups of a system | `Microsoft.Resources/subscriptions/resourceGroups/read` |
//! | `aks list` | the AKS clusters | `Microsoft.ContainerService/managedClusters/read` |
//! | `resource list` | once for each system that names tags or a resource group | `Microsoft.Resources/subscriptions/resources/read` |
//!
//! They show in the activity log of the subscription as reads of the person's login only when the tenant logs reads. A
//! subscription that is not linked is never contacted, and `az login` is never started: an expired login is a state with a
//! sentence for the person.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use partnerit_kb::azure as azure_kb;
use partnerit_kb::aws::RegionRead;
use partnerit_kb::{BindingInput, ParseResult, Value};
use partnerit_systems::{AccountAddition, AccountEvidence, Host, PlacementScope, Provider, Recognised};

use crate::aws::Named;
use crate::aws_check::{fail, now, younger, AccountReport, AccountRequest, LinkedAccount, ProfileCheck, ProfileLink, Run};
use crate::azure::{azure_message, login_command};
use crate::collect::{CollectorReport, Refusal, Status};
use crate::kube::{Asker, Trouble};
use crate::layer::{clean, host_label, KnowledgeLayer};
use crate::reader::{scope_by, CLOUD};

/// What a check read.
struct Probe {
    identity: azure_kb::Identity,
}

/// What one system looks at in the subscription: its locations, its resource groups, its tags.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Plan {
    /// Empty: every location.
    locations: Vec<String>,
    /// A resource is in any of them (one `az` call is made for each). Empty: every group.
    groups: Vec<String>,
    /// All of them are needed; they are what a resource found for this plan is marked with.
    tags: Vec<(String, String)>,
}

impl Plan {
    fn of(scope: PlacementScope) -> Plan {
        Plan { locations: scope.regions, groups: scope.resource_groups, tags: scope.tags.into_iter().collect() }
    }

    /// Whether the plan narrows the resources of the subscription.
    fn filtered(&self) -> bool {
        !self.groups.is_empty() || !self.tags.is_empty()
    }

    /// The groups to ask for one by one: `None` for the whole subscription.
    fn group_calls(&self) -> Vec<Option<&str>> {
        if self.groups.is_empty() { vec![None] } else { self.groups.iter().map(|g| Some(g.as_str())).collect() }
    }
}

/// The commands of a collection that ask something of Azure.
fn runnable(id: &str) -> bool {
    matches!(id, azure_kb::AZURE_GROUPS | azure_kb::AZURE_AKS | azure_kb::AZURE_RESOURCES)
}

impl KnowledgeLayer {
    /// Asks Azure who the subscription is and whether the login works. The error is what stands in the way.
    async fn probe_subscription(&self, run: &mut Run<'_>, subscription: &str) -> Result<Probe, Trouble> {
        let reach = azure_kb::Reach { subscription };
        let a = run.ask(self, azure_kb::AZURE_IDENTITY, reach.account()).await.ok_or_else(|| Trouble::Failed("there was no time left for the check".into()))?;
        let text = a.text()?;
        let identity = azure_kb::parse_identity(&text, subscription).ok_or_else(|| Trouble::Failed("az gave no usable identity".into()))?;
        // The profile file is no proof: the second command is the one that asks Azure.
        let live = run.ask(self, azure_kb::AZURE_IDENTITY, reach.probe()).await.ok_or_else(|| Trouble::Failed("there was no time left for the check".into()))?;
        match live.text() {
            Ok(_) | Err(Trouble::NotReadable) => Ok(Probe { identity }),
            Err(t) => Err(t),
        }
    }

    /// The subscription answered and is this account: the binding, the facts of its identity, and that this core reaches it.
    fn confirmed_subscription(&self, by: Asker<'_>, account: &Host, c: &Named, p: &Probe) -> Host {
        self.write_account_binding(
            account,
            &c.config,
            &c.profile.name,
            BindingInput {
                identity: Some(format!("{} in tenant {}", p.identity.login, p.identity.tenant)),
                login: Some(p.identity.login.to_string()),
                state: Some("ok".into()),
                verified_at: Some(now()),
                last_used: matches!(by, Asker::Agent(_)).then(|| now()[..10].to_string()),
                command: "az account show; az group list".into(),
                ..BindingInput::default()
            },
        );
        let facts = azure_kb::identity_facts(&p.identity);
        if let Err(e) = self.kb.record_covering(&account.id, &facts, Some(0), None, &|_| true) {
            eprintln!("[PartnerIT] the identity of the account {} could not be recorded: {e}", account.short_id());
        }
        if let Some(core) = self.core.get() {
            if let Err(e) = self.registry().record_reach(&account.id, core) {
                eprintln!("[PartnerIT] the core could not be recorded for the account {}: {e}", account.short_id());
            }
        }
        let account = self.stored(&account.id).unwrap_or_else(|| account.clone());
        self.write_documents(&account);
        account
    }

    /// Checks one subscription that is or was linked to `account`, and writes what came of it.
    pub(crate) async fn verify_subscription(&self, run: &mut Run<'_>, account: &Host, c: &Named) -> ProfileCheck {
        let by = run.by;
        let id = c.profile.name.as_str();
        let tenant = self.subscription_tenant(id);
        let result = |record: &Host, state: &'static str, message: String| {
            if state != "ok" {
                self.aws_failed_now(c, "");
            }
            ProfileCheck { config: c.config.clone(), profile: id.to_string(), record: record.id.clone(), state, message }
        };
        let set = |state: &'static str| {
            if self.write_account_binding(account, &c.config, id, BindingInput { state: Some(state.into()), command: "az account show; az group list".into(), ..BindingInput::default() }) {
                self.write_documents(account);
            }
        };
        let p = match self.probe_subscription(run, id).await {
            Ok(p) => p,
            Err(t) => {
                set(t.state());
                let login = login_command(tenant.as_deref(), Some(c.profile.login));
                let message = format!("{}. What is recorded about the account is from earlier checks.", azure_message(&t, id, login.as_deref()));
                return result(account, t.state(), message);
            }
        };
        let found = AccountEvidence::new(Provider::Azure, p.identity.partition, &p.identity.subscription).map(|ev| self.registry().find_account(&ev));
        match found {
            Ok(Some(host)) if host.id == account.id => {
                let host = self.confirmed_subscription(by, &host, c, &p);
                result(&host, "ok", "The login answered and reaches the recorded subscription.".into())
            }
            Ok(Some(host)) => {
                // The subscription is another known account: the link follows it.
                if self.kb.binding_gone(&account.id, "cloud", &self.profile_binding_id(c)).unwrap_or(false) {
                    self.write_documents(account);
                }
                let host = self.confirmed_subscription(by, &host, c, &p);
                self.audit_account_link(by, &host, c, "", "followed", Some(&account.id));
                let message = format!("The subscription {:?} now reaches another account: {}, not {}.", id, host_label(&host), host_label(account));
                result(&host, "ok", message)
            }
            Ok(None) => {
                set("moved");
                result(account, "moved", format!("The subscription {:?} reaches an account that is not known now ({}), not {}. Nothing about it was recorded. Do not use it for {}; ask the person what it is for now.", id, p.identity.subscription, host_label(account), host_label(account)))
            }
            Err(e) => {
                set("failed");
                result(account, "failed", format!("The answer of Azure could not be used: {e}."))
            }
        }
    }

    /// Links a subscription of this core to the account it reaches; an account the registry does not know is added. Contacts Azure.
    /// A refusal says what stands in the way, and nothing was recorded.
    pub(crate) async fn link_subscription(&self, by: Asker<'_>, req: &ProfileLink<'_>) -> Result<LinkedAccount, Refusal> {
        if self.azure_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to the Azure files."));
        }
        self.discover_profiles(by).await;
        let mut scope = scope_by(by);
        let mut view = self.view_of(&scope);
        let found = self.profiles_in(&view);
        let given = req.profile.trim();
        // By id, or by name when only one subscription has it.
        let named = match &self.found_subscriptions(|s| s.id.eq_ignore_ascii_case(given))[..] {
            [one] => Some(one.clone()),
            _ => match &self.found_subscriptions(|s| s.label.as_deref() == Some(given))[..] {
                [one] => Some(one.clone()),
                _ => None,
            },
        };
        let Some(named) = named else {
            if let Some(p) = found.problems.first().filter(|p| p.config.ends_with("azureProfile.json")) {
                return Err(Refusal::new(p.state, format!("{}: {}. Nothing was contacted.", p.config, p.message)));
            }
            let all: Vec<_> = found.profiles.iter().filter(|p| p.provider == "azure").collect();
            let mut names: Vec<String> = all.iter().map(|p| format!("{} [{}]", p.label.as_deref().unwrap_or("no name"), p.profile)).collect();
            let more = names.len().saturating_sub(20);
            names.truncate(20);
            let names = if names.is_empty() { "none".to_string() } else { format!("{}{}", names.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() }) };
            return Err(Refusal::new("unknown_profile", format!("This core has no such Azure subscription. Its subscriptions: {names}. Nothing was contacted. Do not log in or add one; ask the person when one is missing.")));
        };
        let id = named.profile.name.clone();
        // The person is asked about an account of another workspace before it is contacted.
        if let Some(outside) = self.linked_profiles().into_iter().find(|l| l.profile == id).filter(|l| view.standing(&l.record).is_none()).and_then(|l| self.stored(&l.record)) {
            view = self.ask_to_link(by, &mut scope, CLOUD, &[outside]).await?;
        }
        // A subscription that is linked and checked already is not contacted again.
        let known = self.linked_profiles_in(&view).into_iter().find(|l| l.profile == id && l.state.as_deref() == Some("ok"));
        if let Some((l, record)) = known.and_then(|l| view.host(&l.record).map(|h| (l, h))) {
            return Ok(LinkedAccount { record, created: false, profile: Some(l) });
        }
        let mut run = Run::of(Provider::Azure, by, None, Duration::from_secs(40));
        let p = self.probe_subscription(&mut run, &id).await.map_err(|t| {
            self.aws_failed_now(&named, "");
            let login = login_command(self.subscription_tenant(&id).as_deref(), Some(named.profile.login));
            Refusal::new(t.state(), format!("The subscription {:?} was not linked: {}.", id, azure_message(&t, &id, login.as_deref())))
        })?;
        let evidence = AccountEvidence::new(Provider::Azure, p.identity.partition, &p.identity.subscription).map_err(|e| Refusal::new("failed", format!("The subscription was not linked: {e}.")))?;
        if let Recognised::Outside(hosts) = view.recognise_account(&evidence) {
            view = self.ask_to_link(by, &mut scope, CLOUD, &hosts).await?;
        }
        let name = req.name.or(p.identity.label.as_deref()).unwrap_or(&id);
        let (record, created) = match view.add_account(&evidence, name, req.adder).map_err(|e| Refusal::new("registry_error", crate::tools::registry_failure(&e)))? {
            AccountAddition::Created(h) => (h, true),
            AccountAddition::Known(h) => (h, false),
        };
        // The subscription was linked to another account before.
        for old in self.linked_profiles().into_iter().filter(|l| l.profile == id && l.record != record.id) {
            if let (Ok(true), Some(h)) = (self.kb.binding_gone(&old.record, "cloud", &old.binding), self.stored(&old.record)) {
                self.write_documents(&h);
            }
        }
        let record = self.confirmed_subscription(by, &record, &named, &p);
        self.audit_account_link(by, &record, &named, "", if created { "created" } else { "linked" }, None);
        let record = view.host(&record.id).unwrap_or(record);
        let profile = self.linked_profiles_for(&record, &view).into_iter().find(|l| l.profile == id);
        Ok(LinkedAccount { record, created, profile })
    }

    /// [`KnowledgeLayer::collect_account`] of an Azure subscription: a check first, then the resource groups, the AKS clusters
    /// and the tagged resources of the systems. One at a time per account.
    pub(crate) async fn collect_azure_account(&self, by: Asker<'_>, account: &Host, req: &AccountRequest, started: Instant) -> Result<AccountReport, Refusal> {
        let view = self.view_by(by);
        let runnable_ids = [azure_kb::AZURE_GROUPS, azure_kb::AZURE_AKS, azure_kb::AZURE_RESOURCES];
        if let Some(unknown) = req.collectors.iter().flatten().find(|c| !runnable_ids.contains(&c.as_str())) {
            return Err(Refusal::new("unknown_collector", format!("{:?} is no collector of an Azure subscription; there are {}. The identity is read by every check, the subscriptions by the discovery.", clean(&unknown.chars().take(60).collect::<String>()), runnable_ids.join(", "))));
        }
        if self.azure_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to the Azure files."));
        }
        let mut report = AccountReport { record: account.id.clone(), label: host_label(account), check: None, outcome: "disabled", message: String::new(), collectors: Vec::new(), commands: Vec::new(), clusters_linked: 0, seconds: 0.0 };
        let switches = self.settings.effective(&account.id, &account.systems).switches;
        if switches.collection_disabled {
            report.message = "The person switched the collection of this account off. Nothing ran. Do not collect by hand instead.".into();
            return Ok(report);
        }
        self.discover_profiles(by).await;
        let lock = self.account_lock(&account.id);
        let _one = lock.lock().await;
        let mut candidates = self.profile_candidates(account);
        if let Some(wanted) = &req.profile {
            candidates.retain(|(n, ..)| n.profile.name.eq_ignore_ascii_case(wanted));
        }
        if candidates.is_empty() {
            let (_, advice) = self.reachable_from(account);
            let what = if req.profile.is_some() { "No subscription of this id on this core is linked to" } else { "No login on this core reaches" };
            return Err(Refusal::new("no_profile", format!("{what} the account {}. {advice} Do not log in or add a subscription.", host_label(account))));
        }
        let (named, _, _) = candidates.remove(0);
        let mut run = Run::of(Provider::Azure, by, Some(account), self.options.budget);
        let check = self.profile_check_for(&view, account, self.verify_subscription(&mut run, account, &named).await);
        let usable = check.state == "ok" && check.record == account.id;
        report.check = Some(check);
        if usable {
            self.collect_azure_parts(&mut run, &view, account, &named, req, &switches.disabled, &mut report).await;
        } else {
            report.outcome = "not_collected";
            report.message = format!("Nothing was collected. {}", report.check.as_ref().map_or("", |c| c.message.as_str()));
        }
        report.commands = std::mem::take(&mut run.commands);
        report.seconds = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
        self.write_documents(account);
        self.record_account_collected(by, account, &named, &report);
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_azure_parts(&self, run: &mut Run<'_>, view: &partnerit_systems::View, account: &Host, c: &Named, req: &AccountRequest, disabled: &[String], report: &mut AccountReport) {
        let reach = azure_kb::Reach { subscription: &c.profile.name };
        // Only the systems of the one who asks are collected.
        let shown = view.host(&account.id).unwrap_or_else(|| account.clone());
        let permitted = crate::reader::granted(view, &account.id);
        let systems: Vec<String> = shown.systems.iter().filter(|s| req.system.as_ref().is_none_or(|w| w == *s)).cloned().collect();
        let mut plans: Vec<Plan> = systems.iter().map(|s| Plan::of(account.scope(s))).collect();
        plans.sort();
        plans.dedup();
        // What is not read now keeps its facts: only a collection that saw every system may take a fact away.
        let whole = req.system.is_none() && shown.systems.len() == account.systems.len();
        let runs = self.kb.runs(&account.id);
        let facts = self.kb.facts(&account.id);
        let mut notes: Vec<String> = Vec::new();
        let values: std::collections::HashMap<&str, &Value> = facts.iter().map(|f| (f.key.as_str(), &f.value)).collect();
        // Whether a read already found something for what the plan names: a resource (its list of tags), or a resource group.
        let seen = |p: &Plan, group_family: bool| {
            let scope = PlacementScope { resource_groups: p.groups.clone(), tags: p.tags.iter().cloned().collect(), ..PlacementScope::default() };
            facts.iter().any(|f| {
                f.key.starts_with("region[")
                    && if group_family { f.key.contains(".resource[group:") && f.key.ends_with(']') } else { f.key.ends_with(".tags") && !f.key.contains(".resource[group:") }
                    && partnerit_kb::scope::covers(&scope, &f.key, &|k| values.get(k).copied())
            })
        };

        for def in azure_kb::account_collectors().iter().filter(|d| runnable(d.id)) {
            if req.collectors.as_ref().is_some_and(|l| !l.iter().any(|x| x == def.id)) {
                continue;
            }
            if disabled.iter().any(|d| d == def.id) {
                report.collectors.push(CollectorReport::new(def.id, Status::Skipped, Some("switched off by the person".into())));
                continue;
            }
            // A run stands for the whole record, so a tag or a resource group that was added since has no facts yet. Only a filter that
            // found something can be seen from the facts; a filter that finds nothing is asked again, which costs nothing.
            let known = match def.id {
                azure_kb::AZURE_AKS => true,
                id => plans.iter().filter(|p| p.filtered()).all(|p| seen(p, id == azure_kb::AZURE_GROUPS)),
            };
            if !req.refresh && known && runs.iter().any(|r| r.collector == def.id && r.complete && younger(&r.collected_at, self.options.freshness)) {
                report.collectors.push(CollectorReport::new(def.id, Status::Fresh, None));
                continue;
            }
            let t0 = Instant::now();
            let mut entry = CollectorReport::new(def.id, Status::Run, None);
            if def.id == azure_kb::AZURE_GROUPS {
                self.read_groups(run, &reach, account, &plans, whole, &mut entry).await;
            } else if def.id == azure_kb::AZURE_AKS {
                report.clusters_linked += self.read_aks(run, &reach, account, &plans, whole, &mut entry).await;
            } else if plans.iter().all(|p| !p.filtered()) {
                if !permitted {
                    notes.push("Resources are read only with the tags or the resource groups of a system: name them first.".into());
                }
                let why = if permitted { "the tags of this account belong to systems outside your workspace" } else { "no system of this account names its tags or its resource groups" };
                entry = CollectorReport::new(def.id, Status::Skipped, Some(why.into()));
            } else {
                self.read_azure_resources(run, &reach, account, &plans, whole, &mut entry).await;
            }
            entry.seconds = (t0.elapsed().as_secs_f64() * 10.0).round() / 10.0;
            report.collectors.push(entry);
        }
        let count = |s: Status| report.collectors.iter().filter(|c| c.status == s).count();
        let (ran, failed, not_run) = (count(Status::Run), count(Status::Failed), count(Status::NotRun));
        report.outcome = match (ran + failed, failed + not_run) {
            (0, 0) => "nothing_to_run",
            (_, 0) => "collected",
            _ => "partial",
        };
        report.message = match report.outcome {
            "nothing_to_run" => "The account was checked. Every other part is younger than 24 hours or switched off; `refresh` reads it again.".into(),
            _ => format!("{ran} part(s) read, {failed} failed, {not_run} not started."),
        };
        if let Some(t) = &run.stopped {
            notes.push(format!("Stopped early: {}.", azure_message(t, &c.profile.name, login_command(self.subscription_tenant(&c.profile.name).as_deref(), Some(c.profile.login)).as_deref())));
        } else if run.out_of_budget {
            notes.push("Stopped early: the time or the number of commands of one collection was used up. Collect one system at a time.".into());
        }
        for n in notes {
            report.message.push(' ');
            report.message.push_str(&n);
        }
    }

    /// The resource groups of each system's part.
    async fn read_groups(&self, run: &mut Run<'_>, reach: &azure_kb::Reach<'_>, account: &Host, plans: &[Plan], whole: bool, entry: &mut CollectorReport) {
        let mut reads: BTreeMap<String, RegionRead> = BTreeMap::new();
        let mut troubles = Vec::<Trouble>::new();
        let mut complete = true;
        let plans: Vec<Plan> = if plans.is_empty() { vec![Plan::default()] } else { plans.to_vec() };
        run.allow(plans.iter().map(|p| p.group_calls().len()).sum());
        'plans: for plan in &plans {
            // One call for each named group; the tags of a plan are what a group is found with.
            for group in plan.group_calls() {
                let Some(args) = reach.groups(group, &plan.tags) else {
                    complete = false;
                    continue;
                };
                let Some(a) = run.ask(self, azure_kb::AZURE_GROUPS, args).await else {
                    complete = false;
                    break 'plans;
                };
                match a.text().map(|t| azure_kb::parse_items(&t, reach.subscription)) {
                    Ok(Some((items, more))) => {
                        complete &= !more;
                        azure_kb::add_items(&mut reads, &items, &plan.tags, !more);
                    }
                    Ok(None) => complete = false,
                    Err(t) => {
                        complete = false;
                        troubles.push(t);
                    }
                }
            }
        }
        let reads: Vec<RegionRead> = reads.into_values().collect();
        let mut parsed = azure_kb::group_facts(&reads);
        parsed.complete &= complete;
        if !complete && parsed.facts.is_empty() {
            return fail(entry, troubles.first().or(run.stopped.as_ref()));
        }
        let covered = complete && whole;
        self.file(run.by, account, &parsed, Some(0), &|_| covered, entry);
        note_trouble(entry, troubles.first(), "list resource groups");
    }

    /// The AKS clusters of the subscription in the locations of the systems, and the clusters of the registry that have their
    /// address. Returns how many clusters were linked.
    async fn read_aks(&self, run: &mut Run<'_>, reach: &azure_kb::Reach<'_>, account: &Host, plans: &[Plan], whole: bool, entry: &mut CollectorReport) -> usize {
        let Some(a) = run.ask(self, azure_kb::AZURE_AKS, reach.aks_clusters()).await else {
            fail(entry, run.stopped.as_ref());
            return 0;
        };
        let text = match a.text() {
            Ok(t) => t,
            Err(t) => {
                fail(entry, Some(&t));
                return 0;
            }
        };
        let Some((clusters, more)) = azure_kb::parse_aks(&text) else {
            entry.status = Status::Failed;
            entry.reason = Some("the list of clusters has another form".into());
            return 0;
        };
        // The locations of the systems, as AWS reads the regions of the systems; a system without them looks at every location.
        let limited = !plans.is_empty() && plans.iter().all(|p| !p.locations.is_empty());
        let kept: Vec<azure_kb::AksCluster> = clusters.into_iter().filter(|c| !limited || plans.iter().any(|p| p.locations.contains(&c.location))).collect();
        let parsed = azure_kb::aks_facts(&kept, !more);
        let covered = !more && whole;
        self.file(run.by, account, &parsed, Some(0), &|_| covered, entry);
        match self.kb.facts(&account.id).into_iter().find(|f| f.key == "cloud.account").map(|f| f.value.display()) {
            Some(subscription) => self.link_aks(account, &subscription, &kept),
            None => 0,
        }
    }

    /// The clusters of the registry whose API address an AKS cluster has: they learn their subscription. Returns how many.
    fn link_aks(&self, account: &Host, subscription: &str, clusters: &[azure_kb::AksCluster]) -> usize {
        let mut linked = 0;
        for c in clusters {
            for cluster in self.clusters().into_iter().filter(|h| c.addresses().any(|a| h.has_address(a))) {
                let facts = azure_kb::aks_link_facts(subscription, &account.id, &c.location, &c.name);
                if let Err(e) = self.kb.record_covering(&cluster.id, &facts, Some(0), None, &|_| false) {
                    eprintln!("[PartnerIT] the account of the cluster {} could not be recorded: {e}", cluster.short_id());
                    continue;
                }
                self.write_documents(&cluster);
                linked += 1;
            }
        }
        linked
    }

    /// The resources with the tags (or in the resource group) of each system.
    async fn read_azure_resources(&self, run: &mut Run<'_>, reach: &azure_kb::Reach<'_>, account: &Host, plans: &[Plan], whole: bool, entry: &mut CollectorReport) {
        let mut reads: BTreeMap<String, RegionRead> = BTreeMap::new();
        let mut troubles = Vec::<Trouble>::new();
        let mut complete = true;
        run.allow(plans.iter().filter(|p| p.filtered()).map(|p| p.group_calls().len()).sum());
        'plans: for plan in plans.iter().filter(|p| p.filtered()) {
            for group in plan.group_calls() {
                let Some(args) = reach.resources(group, &plan.tags) else {
                    complete = false;
                    continue;
                };
                let Some(a) = run.ask(self, azure_kb::AZURE_RESOURCES, args).await else {
                    complete = false;
                    break 'plans;
                };
                match a.text().map(|t| azure_kb::parse_items(&t, reach.subscription)) {
                    Ok(Some((items, more))) => {
                        complete &= !more;
                        azure_kb::add_items(&mut reads, &items, &plan.tags, !more);
                    }
                    Ok(None) => complete = false,
                    Err(t) => {
                        complete = false;
                        troubles.push(t);
                    }
                }
            }
        }
        let reads: Vec<RegionRead> = reads.into_values().collect();
        let mut parsed: ParseResult = azure_kb::resource_facts(&reads, Vec::new());
        parsed.complete &= complete;
        if !complete && parsed.facts.is_empty() {
            return fail(entry, troubles.first().or(run.stopped.as_ref()));
        }
        let covered = complete && whole;
        self.file(run.by, account, &parsed, Some(0), &|_| covered, entry);
        note_trouble(entry, troubles.first(), "search resources by tag");
    }
}

/// What to say of the first trouble that did not stop a collector.
fn note_trouble(entry: &mut CollectorReport, t: Option<&Trouble>, what: &str) {
    if let (None, Some(t)) = (&entry.reason, t) {
        entry.reason = Some(match t {
            Trouble::NotReadable => format!("not_readable: the login of this subscription may not {what}"),
            t => azure_message(t, "", None),
        });
    }
}
