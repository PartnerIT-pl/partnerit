//! What contacts Google Cloud: the live check of a project, linking a project to an account of the registry, and the
//! collection of an account (job-ip5j). The counterpart of [`crate::azure_check`], on the same shapes: [`Run`], the checks, the
//! reports and the audit records are the ones of AWS, dispatched on the provider of the account record.
//!
//! An account is contacted in three cases and in no other:
//! 1. someone links a project to it ([`KnowledgeLayer::link_profile`] with the provider `gcp`);
//! 2. an agent asks for a system of a linked account and the last check is older than [`crate::Options::freshness`] (24 hours),
//!    or the last check did not end well ([`KnowledgeLayer::ensure_account_checked`]);
//! 3. an explicit collection ([`KnowledgeLayer::collect_account`]).
//!
//! # Calls to Google Cloud, all free of charge
//!
//! | Command | For | Needs |
//! |---|---|---|
//! | `projects describe` | every check: the number of the project, and the proof that the login works | `resourcemanager.projects.get` |
//! | `container clusters list` | the GKE clusters | `container.clusters.list` and the Kubernetes Engine API |
//! | `compute instances list` | once for each system that names labels | `compute.instances.list` and the Compute Engine API |
//!
//! They show in the audit logs of the project as reads of the person's login only when the project logs data reads. A
//! project that is not linked is never contacted, and `gcloud auth login` is never started: an expired login is a state
//! with a sentence for the person.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use partnerit_kb::gcp as gcp_kb;
use partnerit_kb::{BindingInput, Value};
use partnerit_systems::{AccountAddition, AccountEvidence, Host, PlacementScope, Provider, Recognised};

use crate::aws::Named;
use crate::aws_check::{now, younger, AccountReport, AccountRequest, LinkedAccount, ProfileCheck, ProfileLink, Run};
use crate::collect::{CollectorReport, Refusal, Status};
use crate::gcp::{gcp_message, login_command};
use crate::kube::{Asker, Trouble};
use crate::layer::{clean, host_label, KnowledgeLayer};
use crate::reader::{scope_by, CLOUD};

/// What a check read.
struct Probe {
    identity: gcp_kb::Identity,
}

/// What one system looks at in the project: its regions and its labels.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Plan {
    /// Empty: every region.
    regions: Vec<String>,
    /// The labels of the scope (a resource belongs to the system when it has all of them).
    labels: Vec<(String, String)>,
}

impl Plan {
    fn of(scope: PlacementScope) -> Plan {
        Plan { regions: scope.regions, labels: scope.tags.into_iter().collect() }
    }

    fn filtered(&self) -> bool {
        !self.labels.is_empty()
    }

    fn wanted(&self) -> BTreeSet<String> {
        self.labels.iter().map(|(k, v)| format!("{k}={v}")).collect()
    }

    fn has_region(&self, region: &str) -> bool {
        self.regions.is_empty() || self.regions.iter().any(|r| r == region)
    }
}

/// The commands of a collection that ask something of Google.
fn runnable(id: &str) -> bool {
    matches!(id, gcp_kb::GCP_GKE | gcp_kb::GCP_INSTANCES)
}

/// What to say of a failed collector.
fn fail(entry: &mut CollectorReport, t: Option<&Trouble>) {
    match t {
        None => entry.status = Status::NotRun,
        Some(t) => {
            entry.status = Status::Failed;
            entry.reason = Some(match t {
                Trouble::NotReadable => "not_readable: the login of this project may not read it".into(),
                t => gcp_message(t, "", None),
            });
        }
    }
}

/// What to say of the first trouble that did not stop a collector.
fn note_trouble(entry: &mut CollectorReport, t: Option<&Trouble>, what: &str) {
    if let (None, Some(t)) = (&entry.reason, t) {
        entry.reason = Some(match t {
            Trouble::NotReadable => format!("not_readable: the login of this project may not {what}"),
            t => gcp_message(t, "", None),
        });
    }
}

impl KnowledgeLayer {
    /// Asks Google who the project is and whether the login works. The error is what stands in the way.
    async fn probe_project(&self, run: &mut Run<'_>, project: &str) -> Result<Probe, Trouble> {
        let reach = gcp_kb::Reach { project };
        let a = run.ask(self, gcp_kb::GCP_IDENTITY, reach.describe()).await.ok_or_else(|| Trouble::Failed("there was no time left for the check".into()))?;
        let text = a.text()?;
        let identity = gcp_kb::parse_identity(&text, project).ok_or_else(|| Trouble::Failed("gcloud gave no usable identity".into()))?;
        Ok(Probe { identity })
    }

    /// The project answered and is this account: the binding, the facts of its identity, and that this core reaches it.
    fn confirmed_project(&self, by: Asker<'_>, account: &Host, c: &Named, p: &Probe) -> Host {
        self.write_account_binding(
            account,
            &c.config,
            &c.profile.name,
            BindingInput {
                identity: Some(format!("{} of project number {}", c.profile.login, p.identity.number)),
                login: Some(c.profile.login.to_string()),
                state: Some("ok".into()),
                verified_at: Some(now()),
                last_used: matches!(by, Asker::Agent(_)).then(|| now()[..10].to_string()),
                command: "gcloud projects describe".into(),
                ..BindingInput::default()
            },
        );
        let facts = gcp_kb::identity_facts(&p.identity);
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

    /// Checks one project that is or was linked to `account`, and writes what came of it.
    pub(crate) async fn verify_project(&self, run: &mut Run<'_>, account: &Host, c: &Named) -> ProfileCheck {
        let by = run.by;
        let id = c.profile.name.as_str();
        let result = |record: &Host, state: &'static str, message: String| {
            if state != "ok" {
                self.aws_failed_now(c, "");
            }
            ProfileCheck { config: c.config.clone(), profile: id.to_string(), record: record.id.clone(), state, message }
        };
        let set = |state: &'static str| {
            if self.write_account_binding(account, &c.config, id, BindingInput { state: Some(state.into()), command: "gcloud projects describe".into(), ..BindingInput::default() }) {
                self.write_documents(account);
            }
        };
        let p = match self.probe_project(run, id).await {
            Ok(p) => p,
            Err(t) => {
                set(t.state());
                let login = login_command(Some(c.profile.login));
                let message = format!("{}. What is recorded about the account is from earlier checks.", gcp_message(&t, id, login.as_deref()));
                return result(account, t.state(), message);
            }
        };
        let found = AccountEvidence::new(Provider::Gcp, p.identity.partition, &p.identity.number).map(|ev| self.registry().find_account(&ev));
        match found {
            Ok(Some(host)) if host.id == account.id => {
                let host = self.confirmed_project(by, &host, c, &p);
                result(&host, "ok", "The login answered and reaches the recorded project.".into())
            }
            Ok(Some(host)) => {
                // The project is another known account: the link follows it.
                if self.kb.binding_gone(&account.id, "cloud", &self.profile_binding_id(c)).unwrap_or(false) {
                    self.write_documents(account);
                }
                let host = self.confirmed_project(by, &host, c, &p);
                self.audit_account_link(by, &host, c, "", "followed", Some(&account.id));
                let message = format!("The project {:?} now reaches another account: {}, not {}.", id, host_label(&host), host_label(account));
                result(&host, "ok", message)
            }
            Ok(None) => {
                set("moved");
                result(account, "moved", format!("The project {:?} reaches an account that is not known now (number {}), not {}. Nothing about it was recorded. Do not use it for {}; ask the person what it is for now.", id, p.identity.number, host_label(account), host_label(account)))
            }
            Err(e) => {
                set("failed");
                result(account, "failed", format!("The answer of Google Cloud could not be used: {e}."))
            }
        }
    }

    /// Links a project of this core to the account it reaches; an account the registry does not know is added. Contacts Google.
    /// A refusal says what stands in the way, and nothing was recorded.
    pub(crate) async fn link_project(&self, by: Asker<'_>, req: &ProfileLink<'_>) -> Result<LinkedAccount, Refusal> {
        if self.gcp_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to the Google Cloud files."));
        }
        self.discover_profiles(by).await;
        let mut scope = scope_by(by);
        let mut view = self.view_of(&scope);
        let found = self.profiles_in(&view);
        let given = req.profile.trim();
        // By the id of the project, or by the name of a configuration when it names exactly one project.
        let named = match &self.found_projects(|p| p.id == given)[..] {
            [one] => Some(one.clone()),
            _ => match &self.found_projects(|p| p.configurations.iter().any(|c| c == given))[..] {
                [one] => Some(one.clone()),
                _ => None,
            },
        };
        let Some(named) = named else {
            if let Some(p) = found.problems.first().filter(|p| p.config.ends_with("configurations")) {
                return Err(Refusal::new(p.state, format!("{}: {}. Nothing was contacted.", p.config, p.message)));
            }
            let all: Vec<_> = found.profiles.iter().filter(|p| p.provider == "gcp").collect();
            let mut names: Vec<String> = all.iter().map(|p| format!("{} [configuration {}]", p.profile, p.label.as_deref().unwrap_or("none"))).collect();
            let more = names.len().saturating_sub(20);
            names.truncate(20);
            let names = if names.is_empty() { "none".to_string() } else { format!("{}{}", names.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() }) };
            return Err(Refusal::new("unknown_profile", format!("This core has no such Google Cloud project in its gcloud configurations. Its projects: {names}. Nothing was contacted. Do not log in, add a configuration or set a project; ask the person when one is missing.")));
        };
        let id = named.profile.name.clone();
        // The person is asked about an account of another workspace before it is contacted.
        if let Some(outside) = self.linked_profiles().into_iter().find(|l| l.profile == id).filter(|l| view.standing(&l.record).is_none()).and_then(|l| self.stored(&l.record)) {
            view = self.ask_to_link(by, &mut scope, CLOUD, &[outside]).await?;
        }
        // A project that is linked and checked already is not contacted again.
        let known = self.linked_profiles_in(&view).into_iter().find(|l| l.profile == id && l.state.as_deref() == Some("ok"));
        if let Some((l, record)) = known.and_then(|l| view.host(&l.record).map(|h| (l, h))) {
            return Ok(LinkedAccount { record, created: false, profile: Some(l) });
        }
        let mut run = Run::of(Provider::Gcp, by, None, Duration::from_secs(40));
        let p = self.probe_project(&mut run, &id).await.map_err(|t| {
            self.aws_failed_now(&named, "");
            let login = login_command(Some(named.profile.login));
            Refusal::new(t.state(), format!("The project {:?} was not linked: {}.", id, gcp_message(&t, &id, login.as_deref())))
        })?;
        let evidence = AccountEvidence::new(Provider::Gcp, p.identity.partition, &p.identity.number).map_err(|e| Refusal::new("failed", format!("The project was not linked: {e}.")))?;
        if let Recognised::Outside(hosts) = view.recognise_account(&evidence) {
            view = self.ask_to_link(by, &mut scope, CLOUD, &hosts).await?;
        }
        let name = req.name.or(p.identity.label.as_deref()).unwrap_or(&id);
        let (record, created) = match view.add_account(&evidence, name, req.adder).map_err(|e| Refusal::new("registry_error", crate::tools::registry_failure(&e)))? {
            AccountAddition::Created(h) => (h, true),
            AccountAddition::Known(h) => (h, false),
        };
        // The project was linked to another account before.
        for old in self.linked_profiles().into_iter().filter(|l| l.profile == id && l.record != record.id) {
            if let (Ok(true), Some(h)) = (self.kb.binding_gone(&old.record, "cloud", &old.binding), self.stored(&old.record)) {
                self.write_documents(&h);
            }
        }
        let record = self.confirmed_project(by, &record, &named, &p);
        self.audit_account_link(by, &record, &named, "", if created { "created" } else { "linked" }, None);
        let record = view.host(&record.id).unwrap_or(record);
        let profile = self.linked_profiles_for(&record, &view).into_iter().find(|l| l.profile == id);
        Ok(LinkedAccount { record, created, profile })
    }

    /// [`KnowledgeLayer::collect_account`] of a Google Cloud project: a check first, then the GKE clusters and the labelled
    /// instances of the systems. One at a time per account.
    pub(crate) async fn collect_gcp_account(&self, by: Asker<'_>, account: &Host, req: &AccountRequest, started: Instant) -> Result<AccountReport, Refusal> {
        let view = self.view_by(by);
        let runnable_ids = [gcp_kb::GCP_GKE, gcp_kb::GCP_INSTANCES];
        if let Some(unknown) = req.collectors.iter().flatten().find(|c| !runnable_ids.contains(&c.as_str())) {
            return Err(Refusal::new("unknown_collector", format!("{:?} is no collector of a Google Cloud project; there are {}. The identity is read by every check, the projects by the discovery.", clean(&unknown.chars().take(60).collect::<String>()), runnable_ids.join(", "))));
        }
        if self.gcp_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to the Google Cloud files."));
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
            let what = if req.profile.is_some() { "No project of this id on this core is linked to" } else { "No login on this core reaches" };
            return Err(Refusal::new("no_profile", format!("{what} the account {}. {advice} Do not log in or add a project.", host_label(account))));
        }
        let (named, _, _) = candidates.remove(0);
        let mut run = Run::of(Provider::Gcp, by, Some(account), self.options.budget);
        let check = self.profile_check_for(&view, account, self.verify_project(&mut run, account, &named).await);
        let usable = check.state == "ok" && check.record == account.id;
        report.check = Some(check);
        if usable {
            self.collect_gcp_parts(&mut run, &view, account, &named, req, &switches.disabled, &mut report).await;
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
    async fn collect_gcp_parts(&self, run: &mut Run<'_>, view: &partnerit_systems::View, account: &Host, c: &Named, req: &AccountRequest, disabled: &[String], report: &mut AccountReport) {
        let reach = gcp_kb::Reach { project: &c.profile.name };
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
        // Whether the labels of every system that names some were seen on a resource of the family already.
        let seen = |family: &str| {
            plans.iter().filter(|p| p.filtered()).all(|p| {
                let wanted = p.wanted();
                facts.iter().any(|f| f.key.starts_with("region[") && f.key.ends_with(".tags") && f.key.contains(family) && matches!(&f.value, Value::List(have) if wanted.iter().all(|w| have.contains(w))))
            })
        };

        for def in gcp_kb::account_collectors().iter().filter(|d| runnable(d.id)) {
            if req.collectors.as_ref().is_some_and(|l| !l.iter().any(|x| x == def.id)) {
                continue;
            }
            if disabled.iter().any(|d| d == def.id) {
                report.collectors.push(CollectorReport::new(def.id, Status::Skipped, Some("switched off by the person".into())));
                continue;
            }
            // A run stands for the whole record, so a label that was added since has no facts yet. Only a filter that found
            // something can be seen from the facts; a filter that finds nothing is asked again, which costs nothing.
            let known = seen(if def.id == gcp_kb::GCP_GKE { ".resource[gke:cluster/" } else { ".resource[compute:instances/" });
            if !req.refresh && known && runs.iter().any(|r| r.collector == def.id && r.complete && younger(&r.collected_at, self.options.freshness)) {
                report.collectors.push(CollectorReport::new(def.id, Status::Fresh, None));
                continue;
            }
            let t0 = Instant::now();
            let mut entry = CollectorReport::new(def.id, Status::Run, None);
            if def.id == gcp_kb::GCP_GKE {
                report.clusters_linked += self.read_gke(run, &reach, account, &plans, whole, &mut entry).await;
            } else if plans.iter().all(|p| !p.filtered()) {
                if !permitted {
                    notes.push("Instances are read only with the labels of a system: name them first.".into());
                }
                let why = if permitted { "the labels of this account belong to systems outside your workspace" } else { "no system of this account names its labels" };
                entry = CollectorReport::new(def.id, Status::Skipped, Some(why.into()));
            } else {
                self.read_instances(run, &reach, account, &plans, whole, &mut entry).await;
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
            notes.push(format!("Stopped early: {}.", gcp_message(t, &c.profile.name, login_command(Some(c.profile.login)).as_deref())));
        } else if run.out_of_budget {
            notes.push("Stopped early: the time or the number of commands of one collection was used up. Collect one system at a time.".into());
        }
        for n in notes {
            report.message.push(' ');
            report.message.push_str(&n);
        }
    }

    /// The GKE clusters of the project in the regions of the systems, and the clusters of the registry that have their address.
    /// Returns how many clusters were linked.
    async fn read_gke(&self, run: &mut Run<'_>, reach: &gcp_kb::Reach<'_>, account: &Host, plans: &[Plan], whole: bool, entry: &mut CollectorReport) -> usize {
        let Some(a) = run.ask(self, gcp_kb::GCP_GKE, reach.clusters()).await else {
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
        let Some((clusters, more)) = gcp_kb::parse_gke(&text) else {
            entry.status = Status::Failed;
            entry.reason = Some("the list of clusters has another form".into());
            return 0;
        };
        // The regions of the systems, as AWS reads the regions of the systems; a system without them looks at every region.
        let limited = !plans.is_empty() && plans.iter().all(|p| !p.regions.is_empty());
        let kept: Vec<gcp_kb::GkeCluster> = clusters.into_iter().filter(|c| !limited || c.region().is_some_and(|r| plans.iter().any(|p| p.has_region(&r)))).collect();
        let wanted: Vec<BTreeSet<String>> = plans.iter().filter(|p| p.filtered()).map(Plan::wanted).collect();
        let parsed = gcp_kb::gke_facts(&kept, &wanted, !more);
        let covered = !more && whole;
        self.file(run.by, account, &parsed, Some(0), &|_| covered, entry);
        match self.kb.facts(&account.id).into_iter().find(|f| f.key == "cloud.account").map(|f| f.value.display()) {
            Some(number) => self.link_gke(account, &number, &kept),
            None => 0,
        }
    }

    /// The clusters of the registry whose API address a GKE cluster has: they learn their project. Returns how many.
    fn link_gke(&self, account: &Host, number: &str, clusters: &[gcp_kb::GkeCluster]) -> usize {
        let mut linked = 0;
        for c in clusters {
            for cluster in self.clusters().into_iter().filter(|h| c.addresses().any(|a| h.has_address(a))) {
                let facts = gcp_kb::gke_link_facts(number, &account.id, &c.location, &c.name);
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

    /// The instances with the labels of each system.
    async fn read_instances(&self, run: &mut Run<'_>, reach: &gcp_kb::Reach<'_>, account: &Host, plans: &[Plan], whole: bool, entry: &mut CollectorReport) {
        let mut reads: BTreeMap<String, gcp_kb::InstanceRead> = BTreeMap::new();
        let mut troubles = Vec::<Trouble>::new();
        let mut complete = true;
        run.allow(plans.len());
        for plan in plans.iter().filter(|p| p.filtered()) {
            let Some(args) = reach.instances(&plan.labels) else {
                complete = false;
                continue;
            };
            let Some(a) = run.ask(self, gcp_kb::GCP_INSTANCES, args).await else {
                complete = false;
                break;
            };
            match a.text().map(|t| gcp_kb::parse_instances(&t)) {
                Ok(Some((mut items, more))) => {
                    complete &= !more;
                    // The command lists the instances of every zone; the regions of the system narrow them here.
                    items.retain(|i| gcp_kb::region_of(&i.zone).is_some_and(|r| plan.has_region(&r)));
                    gcp_kb::add_instances(&mut reads, &items, &plan.labels, !more);
                }
                Ok(None) => complete = false,
                Err(t) => {
                    complete = false;
                    troubles.push(t);
                }
            }
        }
        let reads: Vec<gcp_kb::InstanceRead> = reads.into_values().collect();
        let mut parsed = gcp_kb::instance_facts(&reads);
        parsed.complete &= complete;
        if !complete && parsed.facts.is_empty() {
            return fail(entry, troubles.first().or(run.stopped.as_ref()));
        }
        let covered = complete && whole;
        self.file(run.by, account, &parsed, Some(0), &|_| covered, entry);
        note_trouble(entry, troubles.first(), "list instances");
    }
}
