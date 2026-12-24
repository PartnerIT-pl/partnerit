//! What contacts AWS: the live check of a profile, linking a profile to an account of the registry, and the collection of an
//! account (job-iwj4.10; design `cloud-systems`, sections 4, 5 and 7). The counterpart of [`crate::kube_check`].
//!
//! An account is contacted in three cases and in no other:
//! 1. someone links a profile to it ([`KnowledgeLayer::link_profile`]);
//! 2. an agent asks for a system of a linked account and the last check is older than [`crate::Options::freshness`] (24 hours),
//!    or the last check did not end well ([`KnowledgeLayer::ensure_account_checked`]);
//! 3. an explicit collection ([`KnowledgeLayer::collect_account`]).
//!
//! # Calls to AWS, all free of charge
//!
//! | Command | For | Needs |
//! |---|---|---|
//! | `sts get-caller-identity` | every check | no permission |
//! | `iam list-account-aliases` | every check | `iam:ListAccountAliases` (without it the alias is not known) |
//! | `eks list-clusters`, `eks describe-cluster` | A2, in each region of the systems | `eks:ListClusters`, `eks:DescribeCluster` |
//! | `resourcegroupstaggingapi get-resources` | A3, once for each tagged system in each of its regions | `tag:GetResources` |
//!
//! They show in CloudTrail as management events of the person's profile. An account that is not linked is never contacted, and
//! `aws sso login` is never started: an expired login is a state with a sentence for the person.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use partnerit_audit::{Context, Event};
use partnerit_kb::{aws as aws_kb, BindingInput, ParseResult, Value};
use partnerit_systems::{AccountAddition, AccountEvidence, Adder, Host, Provider, Recognised, RecordKind, View};
use serde::Serialize;
use serde_json::json;
use time::OffsetDateTime;

use crate::aws::{aws_message, LinkedProfile, Named};
use crate::collect::{CollectorReport, Refusal, Status};
use crate::kube::{Answer, Asker, CommandRun, Trouble};
use crate::layer::{clean, host_label, parse_ts, KnowledgeLayer};
use crate::reader::{scope_by, CLOUD};

/// The kind of the audit record of a profile that was linked to an account.
pub const LINKED_ACCOUNT_KIND: &str = "kb_account_linked";

/// Longest time a tool call waits for the checks of [`KnowledgeLayer::ensure_account_checked`].
pub(crate) const CHECK_BUDGET: Duration = Duration::from_secs(12);
/// A profile whose last check failed is tried again after this time.
pub(crate) const RETRY: Duration = Duration::from_secs(60);
/// Most `aws` processes of one collection (design: 40). A scope has no size limit, so a part that reads a place at a time (a namespace, a region) raises this by what it needs ([`Run::allow`]); the time of the collection still ends it, and what was not read is reported.
pub(crate) const MAX_COMMANDS: usize = 40;

/// What a live check of one profile found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileCheck {
    pub config: String,
    pub profile: String,
    /// The account the profile reaches now; another one than before when it was pointed at another known account.
    pub record: String,
    /// The state of the binding (see [`crate::aws`]).
    pub state: &'static str,
    /// What it means and what to do, for an agent and the person.
    pub message: String,
}

/// A profile to link.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProfileLink<'a> {
    /// The provider of the account; `None` is AWS. For Azure `profile` is the id of a subscription (or its name, when only one has it); for Google Cloud the id of a project (or the name of a gcloud configuration that names one).
    pub provider: Option<Provider>,
    pub profile: &'a str,
    /// The region the commands use; default the profile's own.
    pub region: Option<&'a str>,
    /// The label of a new record; default the alias of the account, else the name of the profile.
    pub name: Option<&'a str>,
    /// The agent that adds the account, `None` for the person.
    pub adder: Option<Adder<'a>>,
}

/// A linked profile.
#[derive(Debug, Clone)]
pub struct LinkedAccount {
    pub record: Host,
    /// The registry had no such account. The caller announces it ([`KnowledgeLayer::announce_host`]) when an agent did it, after it
    /// has placed the account: the window asks the person to place one that has no system.
    pub created: bool,
    /// `None` only when the knowledge base could not store the link.
    pub profile: Option<LinkedProfile>,
}

/// What to collect.
#[derive(Debug, Clone, Default)]
pub struct AccountRequest {
    /// Only the regions and tags of this system (id); `None`: of every system of the account.
    pub system: Option<String>,
    /// A profile of this name; `None`: the best one that is linked.
    pub profile: Option<String>,
    /// Only these collectors (`aws.eks`, `aws.resources`; for Azure `azure.groups`, `azure.aks`, `azure.resources`; for Google Cloud `gcp.gke`, `gcp.instances`); `None`: all.
    pub collectors: Option<Vec<String>>,
    /// Also what is younger than 24 hours.
    pub refresh: bool,
}

/// The result of a collection of an account.
#[derive(Debug, Clone, Serialize)]
pub struct AccountReport {
    pub record: String,
    pub label: String,
    /// The check of the profile, when one was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<ProfileCheck>,
    /// `collected`, `partial`, `nothing_to_run`, `disabled`, or `not_collected` (the state of the profile says why).
    pub outcome: &'static str,
    pub message: String,
    pub collectors: Vec<CollectorReport>,
    /// Every command, in order. For the person and the audit.
    pub commands: Vec<CommandRun>,
    /// How many clusters of the registry were linked to this account by their address.
    pub clusters_linked: usize,
    pub seconds: f64,
}

/// The account an EKS cluster of the registry belongs to, as the facts of the cluster say it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClusterAccount {
    /// The account record.
    pub record: String,
    /// The 12 digits of an AWS account, the id of an Azure subscription or the number of a Google Cloud project.
    pub account: String,
    /// The name of the cluster in EKS (or AKS, GKE) and its region (location).
    pub cluster: String,
    pub region: String,
    /// `eks`, `aks` or `gke`.
    pub service: &'static str,
}

/// What a check read.
struct Probe {
    identity: aws_kb::Identity,
    alias: Option<String>,
    /// The alias was asked for and the answer was readable (an account without an alias is not "not readable").
    alias_read: bool,
}

pub(crate) fn now() -> String {
    partnerit_audit::format_rfc3339_millis(OffsetDateTime::now_utc())
}

/// A run of commands for one profile, with its time and the number of its processes.
pub(crate) struct Run<'a> {
    pub(crate) provider: Provider,
    pub(crate) by: Asker<'a>,
    pub(crate) record: Option<&'a Host>,
    pub(crate) until: Instant,
    pub(crate) commands: Vec<CommandRun>,
    /// Why nothing more runs.
    pub(crate) stopped: Option<Trouble>,
    pub(crate) out_of_budget: bool,
    pub(crate) max_commands: usize,
}

impl<'a> Run<'a> {
    /// A run for the provider of `record` (AWS for none).
    pub(crate) fn new(by: Asker<'a>, record: Option<&'a Host>, budget: Duration) -> Self {
        Self::of(record.and_then(|r| r.provider).unwrap_or(Provider::Aws), by, record, budget)
    }

    pub(crate) fn of(provider: Provider, by: Asker<'a>, record: Option<&'a Host>, budget: Duration) -> Self {
        Run { provider, by, record, until: Instant::now() + budget, commands: Vec::new(), stopped: None, out_of_budget: false, max_commands: MAX_COMMANDS }
    }

    /// Room for `more` commands on top of those that ran: a scope with many places needs one or two for each.
    pub(crate) fn allow(&mut self, more: usize) {
        self.max_commands = self.max_commands.max(self.commands.len() + more);
    }

    /// `None` when the run is over; the reason is in the run.
    pub(crate) async fn ask(&mut self, layer: &KnowledgeLayer, collector: &str, args: Vec<String>) -> Option<Answer> {
        if self.stopped.is_some() || self.out_of_budget {
            return None;
        }
        let left = self.until.saturating_duration_since(Instant::now());
        if left < Duration::from_secs(1) || self.commands.len() >= self.max_commands {
            self.out_of_budget = true;
            return None;
        }
        // `az account show` only reads the profile file, so for Azure the first command that asks the service is the second one.
        let first = self.commands.len() < if self.provider == Provider::Azure { 2 } else { 1 };
        let a = layer.cloud_cli(self.provider, self.by, self.record, collector, &args, left, first).await;
        self.commands.push(a.run.clone());
        self.stopped = a.trouble.clone().filter(Trouble::ends_the_run);
        Some(a)
    }
}

/// The region the commands of a profile use: the one of its binding, else the one of the file.
fn region_of(named: &Named, bound: Option<&str>) -> Option<String> {
    bound.map(str::to_string).or_else(|| named.profile.region.clone())
}

impl KnowledgeLayer {
    /// Asks AWS who the profile is. The error is what stands in the way.
    async fn probe_profile(&self, run: &mut Run<'_>, profile: &str, region: &str) -> Result<Probe, Trouble> {
        let reach = aws_kb::Reach { profile, region };
        let a = run.ask(self, aws_kb::AWS_IDENTITY, reach.identity()).await.ok_or_else(|| Trouble::Failed("there was no time left for the check".into()))?;
        let text = a.text()?;
        let identity = aws_kb::parse_identity(&text).ok_or_else(|| Trouble::Failed("AWS gave no usable identity".into()))?;
        // An alias is a label: a profile that may not read it is no worse for it.
        let alias = run.ask(self, aws_kb::AWS_IDENTITY, reach.aliases()).await.map(Answer::text);
        let alias_read = matches!(alias, Some(Ok(_)));
        let alias = alias.and_then(Result::ok).and_then(|t| aws_kb::parse_alias(&t));
        Ok(Probe { identity, alias, alias_read })
    }

    /// The profile answered and is this account: the binding, the facts of its identity, and that this core reaches it.
    fn confirmed_profile(&self, by: Asker<'_>, account: &Host, c: &Named, region: &str, p: &Probe) -> Host {
        self.write_account_binding(
            account,
            &c.config,
            &c.profile.name,
            BindingInput {
                region: Some(region.to_string()),
                identity: Some(p.identity.identity.clone()),
                login: Some(c.profile.login.to_string()),
                state: Some("ok".into()),
                verified_at: Some(now()),
                last_used: matches!(by, Asker::Agent(_)).then(|| now()[..10].to_string()),
                command: "aws sts get-caller-identity; aws iam list-account-aliases".into(),
                ..BindingInput::default()
            },
        );
        let facts = aws_kb::identity_facts(&p.identity, p.alias.as_deref());
        if let Err(e) = self.kb.record_covering(&account.id, &facts, Some(0), None, &|k| p.alias_read || k != "cloud.alias") {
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

    pub(crate) fn audit_account_link(&self, by: Asker<'_>, record: &Host, c: &Named, region: &str, how: &str, from: Option<&str>) {
        let (conversation, call) = Self::asked_by(by);
        let ctx = Context { user_id: self.user_id(), conversation, host_id: Some(record.id.clone()), ..Context::default() };
        let data = json!({"record": record.id, "name": host_label(record), "profile": c.profile.name, "config": c.config, "region": region, "login": c.profile.login, "how": how, "from": from, "by": by.name(), "call_id": call});
        let _ = self.audit.append(&ctx, Event::Unknown { kind: LINKED_ACCOUNT_KIND.into(), data });
    }

    /// Checks one profile that is or was linked to `account`, and writes what came of it.
    async fn verify_profile(&self, run: &mut Run<'_>, account: &Host, c: &Named, region: &str) -> ProfileCheck {
        match c.provider {
            Provider::Azure => return self.verify_subscription(run, account, c).await,
            Provider::Gcp => return self.verify_project(run, account, c).await,
            Provider::Aws => {}
        }
        let by = run.by;
        let result = |record: &Host, state, message| {
            if state != "ok" {
                self.aws_failed_now(c, region);
            }
            ProfileCheck { config: c.config.clone(), profile: c.profile.name.clone(), record: record.id.clone(), state, message }
        };
        let set = |state: &'static str| {
            if self.write_account_binding(account, &c.config, &c.profile.name, BindingInput { state: Some(state.into()), command: "aws sts get-caller-identity".into(), ..BindingInput::default() }) {
                self.write_documents(account);
            }
        };
        let p = match self.probe_profile(run, &c.profile.name, region).await {
            Ok(p) => p,
            Err(t) => {
                set(t.state());
                let message = format!("{}. What is recorded about the account is from earlier checks.", aws_message(&t, &c.profile.name, Some(c.profile.login)));
                return result(account, t.state(), message);
            }
        };
        let found = AccountEvidence::new(Provider::Aws, &p.identity.partition, &p.identity.account).map(|ev| self.registry().find_account(&ev));
        match found {
            Ok(Some(host)) if host.id == account.id => {
                let host = self.confirmed_profile(by, &host, c, region, &p);
                result(&host, "ok", "The profile answered and reaches the recorded account.".into())
            }
            Ok(Some(host)) => {
                // The profile reaches another account that is known: the link follows it.
                if self.kb.binding_gone(&account.id, "cloud", &self.profile_binding_id(c)).unwrap_or(false) {
                    self.write_documents(account);
                }
                let host = self.confirmed_profile(by, &host, c, region, &p);
                self.audit_account_link(by, &host, c, region, "followed", Some(&account.id));
                let message = format!("The profile {:?} now reaches another account: {}, not {}.", c.profile.name, host_label(&host), host_label(account));
                result(&host, "ok", message)
            }
            Ok(None) => {
                set("moved");
                result(account, "moved", format!("The profile {:?} reaches an account that is not known now ({}), not {}. Nothing about it was recorded. Do not use this profile for {}; ask the person what it is for now.", c.profile.name, p.identity.account, host_label(account), host_label(account)))
            }
            Err(e) => {
                set("failed");
                result(account, "failed", format!("The answer of AWS could not be used: {e}."))
            }
        }
    }

    /// A check as the one who asked may read it: see [`KnowledgeLayer::check_now`].
    pub(crate) fn profile_check_for(&self, view: &View, asked: &Host, check: ProfileCheck) -> ProfileCheck {
        if check.record == asked.id || view.standing(&check.record).is_some() {
            return check;
        }
        let message = format!("The profile {:?} now reaches an account outside your workspace, not {}. Do not use it. When you need it, call kb_targets with `verify` and the name of the profile: that asks the person.", check.profile, host_label(asked));
        ProfileCheck { record: asked.id.clone(), state: "moved", message, ..check }
    }

    pub(crate) fn profile_binding_id(&self, c: &Named) -> String {
        partnerit_kb::binding_id(&self.core_label().0, &c.config, &c.profile.name)
    }

    /// The linked profiles of an account with what the files say now: (profile, region, linked).
    pub(crate) fn profile_candidates(&self, account: &Host) -> Vec<(Named, String, LinkedProfile)> {
        let provider = account.provider;
        self.linked_profiles_of(account)
            .into_iter()
            .filter_map(|l| {
                // A subscription and a project have no region: the commands name the subscription or the project.
                if provider == Some(Provider::Azure) {
                    return Some((self.found_subscriptions(|s| s.id == l.profile).pop()?, String::new(), l));
                }
                if provider == Some(Provider::Gcp) {
                    return Some((self.found_projects(|p| p.id == l.profile).pop()?, String::new(), l));
                }
                let named = self.found_profiles(|p| p.name == l.profile).pop()?;
                let region = region_of(&named, l.region.as_deref())?;
                Some((named, region, l))
            })
            .collect()
    }

    /// Before the knowledge of a system is given to an agent: checks the profiles of its account whose last check is older than
    /// 24 hours or did not end well, within a budget of 12 seconds. Returns what was checked; nothing is a failure of the call.
    /// Does nothing when the person switched the collection of this account off.
    ///
    /// A profile that waited for a person is not tried again by itself for 24 hours: it could open a browser each time.
    pub async fn ensure_account_checked(&self, by: Asker<'_>, account: &Host) -> Vec<ProfileCheck> {
        self.ensure_account_checked_within(by, account, CHECK_BUDGET).await
    }

    /// [`KnowledgeLayer::ensure_account_checked`] with the time that is left of a larger budget (the tool that checks a whole
    /// system shares it between its clusters and accounts).
    pub async fn ensure_account_checked_within(&self, by: Asker<'_>, account: &Host, budget: Duration) -> Vec<ProfileCheck> {
        // The work is on the whole record; what the checks say is made for the one who asks.
        let account = &self.stored(&account.id).unwrap_or_else(|| account.clone());
        let view = self.view_by(by);
        if !self.has_cloud_cli_for(account) || account.kind != RecordKind::CloudAccount || self.settings.effective(&account.id, &account.systems).switches.collection_disabled {
            return Vec::new();
        }
        self.discover_profiles(by).await;
        let lock = self.account_lock(&account.id);
        let _one = lock.lock().await;
        let run_until = Instant::now() + budget;
        let mut out = Vec::new();
        for (named, region, linked) in self.profile_candidates(account) {
            let fresh = linked.verified_at.as_deref().is_some_and(|t| younger(t, self.options.freshness));
            let wait = match linked.state.as_deref() {
                Some("ok") if fresh => continue,
                Some("needs_person") => self.options.freshness,
                Some("ok") | None => Duration::ZERO,
                _ => RETRY,
            };
            if self.aws_last_failure(&named, &region).is_some_and(|t| t < wait) {
                continue;
            }
            let left = run_until.saturating_duration_since(Instant::now());
            if left < Duration::from_secs(1) {
                break;
            }
            let mut run = Run::new(by, Some(account), left);
            out.push(self.profile_check_for(&view, account, self.verify_profile(&mut run, account, &named, &region).await));
        }
        out
    }

    /// The live check of the linked profiles of an account now, whatever the age of the last one: all of them, or the one named. At
    /// most three. Empty when the person switched the collection of the account off, or no such profile is linked.
    pub async fn check_profiles_now(&self, by: Asker<'_>, account: &Host, profile: Option<&str>) -> Vec<ProfileCheck> {
        let account = &self.stored(&account.id).unwrap_or_else(|| account.clone());
        let view = self.view_by(by);
        if !self.has_cloud_cli_for(account) || self.settings.effective(&account.id, &account.systems).switches.collection_disabled {
            return Vec::new();
        }
        self.discover_profiles(by).await;
        let lock = self.account_lock(&account.id);
        let _one = lock.lock().await;
        let mut out = Vec::new();
        for (named, region, _) in self.profile_candidates(account).into_iter().filter(|(n, ..)| profile.is_none_or(|p| n.profile.name == p)).take(3) {
            let mut run = Run::new(by, Some(account), CHECK_BUDGET);
            out.push(self.profile_check_for(&view, account, self.verify_profile(&mut run, account, &named, &region).await));
        }
        out
    }

    /// Links a profile of this core to the account it reaches; an account the registry does not know is added. Contacts AWS. A
    /// refusal says what stands in the way, and nothing was recorded.
    pub async fn link_profile(&self, by: Asker<'_>, req: &ProfileLink<'_>) -> Result<LinkedAccount, Refusal> {
        match req.provider {
            Some(Provider::Azure) => return self.link_subscription(by, req).await,
            Some(Provider::Gcp) => return self.link_project(by, req).await,
            _ => {}
        }
        if self.aws_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to the AWS files."));
        }
        self.discover_profiles(by).await;
        let mut scope = scope_by(by);
        let mut view = self.view_of(&scope);
        let found = self.profiles_in(&view);
        let named = match &self.found_profiles(|p| p.name == req.profile)[..] {
            [one] => one.clone(),
            _ => {
                if let Some(p) = found.problems.first() {
                    return Err(Refusal::new(p.state, format!("{}: {}. Nothing was contacted.", p.config, p.message)));
                }
                let names = crate::many::names_of(&found, "aws");
                return Err(Refusal::new("unknown_profile", format!("This core has no such profile. Its profiles: {names}. Nothing was contacted. Do not create one; ask the person when one is missing.")));
            }
        };
        let region = match req.region.map(str::to_string).or_else(|| named.profile.region.clone()) {
            Some(r) if aws_kb::region_name(&r) => r,
            Some(_) => return Err(Refusal::new("bad_region", "The region is not written as AWS names it, for example eu-central-1. Nothing was contacted.")),
            None => return Err(Refusal::new("no_region", format!("The profile {} has no region, and none was given. Name one, for example eu-central-1. Nothing was contacted.", named.profile.name))),
        };
        // The person is asked about an account of another workspace before it is contacted.
        if let Some(outside) = self.linked_profiles().into_iter().find(|l| l.provider == "aws" && l.profile == named.profile.name).filter(|l| view.standing(&l.record).is_none()).and_then(|l| self.stored(&l.record)) {
            view = self.ask_to_link(by, &mut scope, CLOUD, &[outside]).await?;
        }
        // A profile that is linked and checked already is not contacted again.
        let known = self.linked_profiles_in(&view).into_iter().find(|l| l.provider == "aws" && l.profile == named.profile.name && l.state.as_deref() == Some("ok") && l.region.as_deref() == Some(region.as_str()));
        if let Some((l, record)) = known.and_then(|l| view.host(&l.record).map(|h| (l, h))) {
            return Ok(LinkedAccount { record, created: false, profile: Some(l) });
        }
        for l in self.linked_profiles().iter().filter(|l| l.provider == "aws" && l.profile == named.profile.name) {
            self.may_contact(by, &l.record)?;
        }
        let mut run = Run::new(by, None, Duration::from_secs(30));
        let p = self.probe_profile(&mut run, &named.profile.name, &region).await.map_err(|t| {
            self.aws_failed_now(&named, &region);
            Refusal::new(t.state(), format!("The profile {:?} was not linked: {}.", named.profile.name, aws_message(&t, &named.profile.name, Some(named.profile.login))))
        })?;
        let evidence = AccountEvidence::new(Provider::Aws, &p.identity.partition, &p.identity.account).map_err(|e| Refusal::new("failed", format!("The profile was not linked: {e}.")))?;
        if let Recognised::Outside(hosts) = view.recognise_account(&evidence) {
            view = self.ask_to_link(by, &mut scope, CLOUD, &hosts).await?;
        }
        if let Recognised::Visible(hosts) = view.recognise_account(&evidence) {
            hosts.iter().try_for_each(|h| self.may_contact(by, &h.id))?;
        }
        let name = req.name.or(p.alias.as_deref()).unwrap_or(&named.profile.name);
        let (record, created) = match view.add_account(&evidence, name, req.adder).map_err(|e| Refusal::new("registry_error", crate::tools::registry_failure(&e)))? {
            AccountAddition::Created(h) => (h, true),
            AccountAddition::Known(h) => (h, false),
        };
        // The profile was linked to another account before.
        for old in self.linked_profiles().into_iter().filter(|l| l.provider == "aws" && l.profile == named.profile.name && l.record != record.id) {
            if let (Ok(true), Some(h)) = (self.kb.binding_gone(&old.record, "cloud", &old.binding), self.stored(&old.record)) {
                self.write_documents(&h);
            }
        }
        let record = self.confirmed_profile(by, &record, &named, &region, &p);
        self.audit_account_link(by, &record, &named, &region, if created { "created" } else { "linked" }, None);
        let record = view.host(&record.id).unwrap_or(record);
        let profile = self.linked_profiles_for(&record, &view).into_iter().find(|l| l.provider == "aws" && l.profile == named.profile.name);
        Ok(LinkedAccount { record, created, profile })
    }

    /// Runs the collectors of an account through one linked profile: a check first, then the EKS clusters and the tagged resources
    /// in the regions of the systems. One at a time per account.
    pub async fn collect_account(&self, by: Asker<'_>, account: &str, req: &AccountRequest) -> Result<AccountReport, Refusal> {
        let started = Instant::now();
        let view = self.view_by(by);
        let account = self.stored(account).filter(|h| view.standing(&h.id).is_some()).filter(|h| h.kind == RecordKind::CloudAccount).ok_or_else(|| Refusal::new("not_an_account", "There is no such cloud account in the registry."))?;
        if let Some(s) = req.system.as_ref().filter(|s| !account.systems.contains(s)) {
            return Err(Refusal::new("not_in_system", format!("The account {} does not belong to the system {}.", host_label(&account), clean(s))));
        }
        match account.provider {
            Some(Provider::Azure) => return self.collect_azure_account(by, &account, req, started).await,
            Some(Provider::Gcp) => return self.collect_gcp_account(by, &account, req, started).await,
            _ => {}
        }
        let runnable = [aws_kb::AWS_EKS, aws_kb::AWS_RESOURCES];
        if let Some(unknown) = req.collectors.iter().flatten().find(|c| !runnable.contains(&c.as_str())) {
            return Err(Refusal::new("unknown_collector", format!("{:?} is no collector of an account; there are {}. The identity is read by every check, the profiles by the discovery.", clean(&unknown.chars().take(60).collect::<String>()), runnable.join(", "))));
        }
        if self.aws_setup().is_none() {
            return Err(Refusal::new("unavailable", "This core has no access to the AWS files."));
        }
        let mut report = AccountReport { record: account.id.clone(), label: host_label(&account), check: None, outcome: "disabled", message: String::new(), collectors: Vec::new(), commands: Vec::new(), clusters_linked: 0, seconds: 0.0 };
        let switches = self.settings.effective(&account.id, &account.systems).switches;
        if switches.collection_disabled {
            report.message = "The person switched the collection of this account off. Nothing ran. Do not collect by hand instead.".into();
            return Ok(report);
        }
        self.discover_profiles(by).await;
        let lock = self.account_lock(&account.id);
        let _one = lock.lock().await;
        let mut candidates = self.profile_candidates(&account);
        if let Some(wanted) = &req.profile {
            candidates.retain(|(n, ..)| n.profile.name == *wanted);
        }
        if candidates.is_empty() {
            let (_, advice) = self.reachable_from(&account);
            let what = if req.profile.is_some() { "No profile of this name on this core is linked to" } else { "No profile on this core reaches" };
            return Err(Refusal::new("no_profile", format!("{what} the account {}. {advice} Do not create a profile.", host_label(&account))));
        }
        let (named, region, _) = candidates.remove(0);
        let mut run = Run::new(by, Some(&account), self.options.budget);
        let check = self.profile_check_for(&view, &account, self.verify_profile(&mut run, &account, &named, &region).await);
        let usable = check.state == "ok" && check.record == account.id;
        report.check = Some(check);
        if usable {
            self.collect_account_parts(&mut run, &view, &account, &named, &region, req, &switches.disabled, &mut report).await;
        } else {
            report.outcome = "not_collected";
            report.message = format!("Nothing was collected. {}", report.check.as_ref().map_or("", |c| c.message.as_str()));
        }
        report.commands = std::mem::take(&mut run.commands);
        report.seconds = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
        self.write_documents(&account);
        self.record_account_collected(by, &account, &named, &report);
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_account_parts(&self, run: &mut Run<'_>, view: &View, account: &Host, c: &Named, region: &str, req: &AccountRequest, disabled: &[String], report: &mut AccountReport) {
        let reach = aws_kb::Reach { profile: &c.profile.name, region };
        // Only the systems of the one who asks are collected.
        let shown = view.host(&account.id).unwrap_or_else(|| account.clone());
        let permitted = crate::reader::granted(view, &account.id);
        let systems: Vec<String> = shown.systems.iter().filter(|s| req.system.as_ref().is_none_or(|w| w == *s)).cloned().collect();
        // What each system looks at: its regions (the profile's own when none) and its tags.
        let plans: Vec<(Vec<String>, Vec<(String, String)>)> = systems
            .iter()
            .map(|s| {
                let scope = account.scope(s);
                (if scope.regions.is_empty() { vec![region.to_string()] } else { scope.regions }, scope.tags.into_iter().collect())
            })
            .collect();
        let regions: BTreeSet<String> = if plans.is_empty() { BTreeSet::from([region.to_string()]) } else { plans.iter().flat_map(|(r, _)| r.clone()).collect() };
        let runs = self.kb.runs(&account.id);
        let facts = self.kb.facts(&account.id);
        let mut notes: Vec<String> = Vec::new();

        for def in partnerit_kb::account_collectors().iter().filter(|d| runnable(d.id)) {
            if req.collectors.as_ref().is_some_and(|l| !l.iter().any(|x| x == def.id)) {
                continue;
            }
            if disabled.iter().any(|d| d == def.id) {
                report.collectors.push(CollectorReport::new(def.id, Status::Skipped, Some("switched off by the person".into())));
                continue;
            }
            // A run stands for the whole record, so a tag or a region that was added since has no facts yet. Only a filter that
            // found something can be seen from the facts; a filter that finds nothing is asked again, which costs nothing.
            let known = def.id != aws_kb::AWS_RESOURCES
                || plans.iter().filter(|(_, tags)| !tags.is_empty()).all(|(rs, tags)| {
                    let wanted: Vec<String> = tags.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    rs.iter().all(|r| facts.iter().any(|f| f.key.starts_with(&format!("region[{r}].resource[")) && f.key.ends_with(".tags") && matches!(&f.value, Value::List(have) if wanted.iter().all(|w| have.contains(w)))))
                });
            if !req.refresh && known && runs.iter().any(|r| r.collector == def.id && r.complete && younger(&r.collected_at, self.options.freshness)) {
                report.collectors.push(CollectorReport::new(def.id, Status::Fresh, None));
                continue;
            }
            let t0 = Instant::now();
            let mut entry = CollectorReport::new(def.id, Status::Run, None);
            if def.id == aws_kb::AWS_EKS {
                report.clusters_linked += self.read_eks(run, &reach, account, &regions, &mut entry).await;
            } else if plans.iter().all(|(_, tags)| tags.is_empty()) {
                if !permitted {
                    notes.push("Resources are read only with the tags of a system: name the system's tags first.".into());
                }
                let why = if permitted { "the tags of this account belong to systems outside your workspace" } else { "no system of this account names its tags" };
                entry = CollectorReport::new(def.id, Status::Skipped, Some(why.into()));
            } else {
                self.read_resources(run, &reach, account, &plans, &mut entry).await;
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
            notes.push(format!("Stopped early: {}.", aws_message(t, &c.profile.name, Some(c.profile.login))));
        } else if run.out_of_budget {
            notes.push("Stopped early: the time or the number of commands of one collection was used up. Collect one system at a time.".into());
        }
        for n in notes {
            report.message.push(' ');
            report.message.push_str(&n);
        }
    }

    /// A2: the EKS clusters of each region, and the clusters of the registry that have their address. Returns how many clusters
    /// were linked.
    async fn read_eks(&self, run: &mut Run<'_>, reach: &aws_kb::Reach<'_>, account: &Host, regions: &BTreeSet<String>, entry: &mut CollectorReport) -> usize {
        let mut parsed = ParseResult { collector: aws_kb::AWS_EKS.into(), complete: true, facts: vec![], unparsed: vec![], secrets: vec![] };
        let (mut read, mut troubles, mut linked) = (Vec::<String>::new(), Vec::<Trouble>::new(), 0);
        let number = self.kb.facts(&account.id).into_iter().find(|f| f.key == "cloud.account").map(|f| f.value.display());
        for region in regions {
            let there = aws_kb::Reach { region, ..*reach };
            let Some(a) = run.ask(self, aws_kb::AWS_EKS, there.eks_clusters()).await else { break };
            let text = match a.text() {
                Ok(t) => t,
                Err(t) => {
                    troubles.push(t);
                    continue;
                }
            };
            let Some((names, more)) = aws_kb::parse_eks_names(&text) else {
                parsed.unparsed.push(partnerit_kb::Unparsed { part: "eks".into(), reason: "the list of clusters has another form".into() });
                continue;
            };
            let mut clusters = Vec::new();
            let mut all = !more && names.len() <= aws_kb::MAX_EKS;
            for name in names.iter().take(aws_kb::MAX_EKS) {
                let Some(a) = run.ask(self, aws_kb::AWS_EKS, there.eks_cluster(name)).await else {
                    all = false;
                    break;
                };
                match a.text() {
                    Ok(t) => match aws_kb::parse_eks_cluster(name, &t) {
                        Some(c) => clusters.push(c),
                        None => all = false,
                    },
                    Err(t) => {
                        troubles.push(t);
                        all = false;
                    }
                }
            }
            let one = aws_kb::eks_facts(region, &clusters, all);
            parsed.facts.extend(one.facts);
            parsed.unparsed.extend(one.unparsed);
            if all {
                read.push(region.clone());
            }
            if let Some(number) = &number {
                linked += self.link_eks(account, number, region, &clusters);
            }
        }
        parsed.complete = read.len() == regions.len();
        if read.is_empty() && parsed.facts.is_empty() {
            fail(entry, troubles.first().or(run.stopped.as_ref()));
            return linked;
        }
        self.file(run.by, account, &parsed, Some(0), &|k| region_in_key(k).is_some_and(|r| read.iter().any(|x| x == r)), entry);
        if let (None, Some(t)) = (&entry.reason, troubles.first()) {
            entry.reason = Some(match t {
                Trouble::NotReadable => "not_readable: the credentials of this profile may not list clusters in some region".into(),
                t => aws_message(t, "", None),
            });
        }
        linked
    }

    /// The clusters of the registry whose API address an EKS cluster has: they learn their account. Returns how many.
    fn link_eks(&self, account: &Host, number: &str, region: &str, clusters: &[aws_kb::EksCluster]) -> usize {
        let mut linked = 0;
        for c in clusters {
            let Some(endpoint) = &c.endpoint else { continue };
            for cluster in self.clusters().into_iter().filter(|h| h.has_address(endpoint)) {
                let facts = aws_kb::eks_link_facts(number, &account.id, region, &c.name);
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

    /// The account an EKS cluster belongs to, once an account that lists it has been collected. From memory.
    pub fn account_of_cluster(&self, cluster: &Host) -> Option<ClusterAccount> {
        let facts = self.kb.facts(&cluster.id);
        let get = |k: &str| facts.iter().find(|f| f.key == k).map(|f| f.value.display());
        // Records written before AKS was read have no service: they are EKS clusters.
        let service = match get("k8s.cloud.service").as_deref() {
            Some("aks") => "aks",
            Some("gke") => "gke",
            _ => "eks",
        };
        Some(ClusterAccount { record: get("k8s.cloud.record")?, account: get("k8s.cloud.account")?, cluster: get("k8s.cloud.cluster")?, region: get("k8s.cloud.region")?, service })
    }

    /// A3: the resources with the tags of each system, in each of its regions.
    async fn read_resources(&self, run: &mut Run<'_>, reach: &aws_kb::Reach<'_>, account: &Host, plans: &[(Vec<String>, Vec<(String, String)>)], entry: &mut CollectorReport) {
        let mut reads: BTreeMap<String, aws_kb::RegionRead> = BTreeMap::new();
        let mut troubles = Vec::<Trouble>::new();
        run.allow(plans.iter().map(|(r, t)| r.len() * aws_kb::tag_chunks(t).count()).sum());
        for (regions, tags) in plans.iter().filter(|(_, t)| !t.is_empty()) {
            for region in regions {
                let r = reads.entry(region.clone()).or_insert_with(|| aws_kb::RegionRead { region: region.clone(), complete: true, resources: BTreeMap::new() });
                let there = aws_kb::Reach { region, ..*reach };
                // The tagging API takes at most 50 tag filters in a request and a request asks for resources that have
                // all of them: a larger scope is asked in several requests, and a resource counts when each found it.
                let mut found: Option<std::collections::BTreeSet<String>> = None;
                let mut read = true;
                for chunk in aws_kb::tag_chunks(tags) {
                    let Some(args) = there.resources(chunk) else {
                        read = false;
                        break;
                    };
                    let Some(a) = run.ask(self, aws_kb::AWS_RESOURCES, args).await else {
                        read = false;
                        break;
                    };
                    match a.text().map(|t| aws_kb::parse_arns(&t)) {
                        Ok(Some((arns, more))) => {
                            r.complete &= !more;
                            let arns: std::collections::BTreeSet<String> = arns.into_iter().collect();
                            found = Some(match found {
                                None => arns,
                                Some(before) => before.intersection(&arns).cloned().collect(),
                            });
                        }
                        Ok(None) => {
                            read = false;
                            break;
                        }
                        Err(t) => {
                            read = false;
                            troubles.push(t);
                            break;
                        }
                    }
                }
                match found {
                    Some(arns) if read => r.add(&arns.into_iter().collect::<Vec<_>>(), tags),
                    _ => r.complete = false,
                }
            }
        }
        let reads: Vec<aws_kb::RegionRead> = reads.into_values().collect();
        let parsed = aws_kb::resource_facts(&reads, Vec::new());
        let complete: Vec<&str> = reads.iter().filter(|r| r.complete).map(|r| r.region.as_str()).collect();
        if complete.is_empty() && parsed.facts.is_empty() {
            return fail(entry, troubles.first().or(run.stopped.as_ref()));
        }
        self.file(run.by, account, &parsed, Some(0), &|k| region_in_key(k).is_some_and(|r| complete.contains(&r)), entry);
        if let (None, Some(t)) = (&entry.reason, troubles.first()) {
            entry.reason = Some(match t {
                Trouble::NotReadable => "not_readable: the credentials of this profile may not search resources by tag in some region".into(),
                t => aws_message(t, "", None),
            });
        }
    }

    pub(crate) fn record_account_collected(&self, by: Asker<'_>, account: &Host, c: &Named, r: &AccountReport) {
        let (conversation, call) = Self::asked_by(by);
        let ctx = Context { user_id: self.user_id(), conversation, system_id: if let [only] = account.systems.as_slice() { Some(only.clone()) } else { None }, host_id: Some(account.id.clone()), session_key: None };
        let count = |st: Status| r.collectors.iter().filter(|c| c.status == st).count();
        let sum = |f: fn(&CollectorReport) -> usize| r.collectors.iter().map(f).sum::<usize>();
        let data = json!({
            "protocol": "cloud", "host": account.id, "systems": account.systems, "profile": c.profile.name, "config": c.config, "state": r.check.as_ref().map(|c| c.state), "outcome": r.outcome,
            "run": count(Status::Run), "fresh": count(Status::Fresh), "skipped": count(Status::Skipped), "failed": count(Status::Failed), "not_run": count(Status::NotRun),
            "added": sum(|c| c.added), "superseded": sum(|c| c.superseded), "gone": sum(|c| c.gone), "to_confirm": sum(|c| c.to_confirm), "secrets": sum(|c| c.secrets),
            "commands": r.commands.len(), "clusters_linked": r.clusters_linked, "seconds": r.seconds, "by": by.name(), "call_id": call,
        });
        let _ = self.audit.append(&ctx, Event::Unknown { kind: "kb_collected".into(), data });
    }
}

/// The collectors that run on request; the profiles are read by the discovery and the identity by every check.
fn runnable(id: &str) -> bool {
    matches!(id, aws_kb::AWS_EKS | aws_kb::AWS_RESOURCES)
}

pub(crate) fn fail(entry: &mut CollectorReport, t: Option<&Trouble>) {
    match t {
        None => entry.status = Status::NotRun,
        Some(t) => {
            entry.status = Status::Failed;
            entry.reason = Some(match t {
                Trouble::NotReadable => "not_readable: the credentials of this profile may not read it".into(),
                t => aws_message(t, "", None),
            });
        }
    }
}

pub(crate) fn younger(at: &str, than: Duration) -> bool {
    parse_ts(at).is_some_and(|t| OffsetDateTime::now_utc() - t < than)
}

/// The region of `region[<name>]...`.
fn region_in_key(key: &str) -> Option<&str> {
    key.strip_prefix("region[")?.split(']').next()
}
