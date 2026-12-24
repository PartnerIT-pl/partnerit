//! The AWS profiles of this core: where they are found, which of them are linked to an account of the registry, and how an
//! `aws` command of PartnerIT runs (job-iwj4.10; design `cloud-systems`, sections 5 and 7). The counterpart of [`crate::kube`]
//! for cloud accounts; [`crate::aws_check`] has what contacts AWS.
//!
//! # Binding
//!
//! A *binding* is one profile of the AWS files on this core that reaches one account record. It is an access entry of the
//! record (`access.cloud[<id>]...`, [`partnerit_kb::AccessBinding`]) with the profile, the region the commands use, the
//! identity AWS gave, how the profile logs in (`sso`, `role`, `instance`, `static`, `process`, `unknown`) and the state of the
//! last check. Never the content of a file, a key, a token or the text of a credential helper.
//!
//! # Discovery contacts nothing
//!
//! [`KnowledgeLayer::discover_profiles`] reads the AWS configuration file and the names of the sections of the credentials file
//! in the program (see [`partnerit_kb::aws`]); it does not start `aws`, so it works on a core without it, and it never opens
//! the cache of SSO tokens. It runs when the core starts, when an agent is launched and on request, and a file that has not
//! changed is not read again. It compares what a linked profile now says about its account with the recorded one: another
//! account is the state `moved` until a live check has passed; a profile that left the files loses its binding.
//!
//! # States of a binding
//!
//! The same as for a context ([`crate::kube`]), with these meanings for a profile:
//!
//! | State | Meaning |
//! |---|---|
//! | `ok` | the last check found this account |
//! | `moved` | the profile says it reaches another account than the recorded one, or its credentials do |
//! | `login_expired` | the SSO login or the session of a role has expired or was never made; the person runs `aws sso login --profile <name>`. PartnerIT never starts it |
//! | `needs_person` | the profile waits for a person: an MFA code, a browser, a credential helper that does not end |
//! | `unreachable` | AWS does not answer from this core |
//! | `tool_missing` | there is no `aws` on this core; nothing was contacted |
//! | `failed` | another error, named in the result of the check (no credentials, keys that are not accepted, no such profile) |
//!
//! An account the keys of which may not read something (`AccessDenied`) is no failed binding: that part is "not readable".
//!
//! # Nothing runs without [`KnowledgeLayer::set_aws`]
//!
//! The layer knows no file until the core gives it one, so a test never reads the person's own.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use partnerit_audit::{Context, Event};
use partnerit_kb::{aws as aws_kb, AccessEntry, AwsProfile, BindingInput};
use partnerit_systems::{Host, PlacementScope, Provider, RecordKind, System, View};
use serde::Serialize;
use serde_json::json;

use crate::kube::{Answer, Asker, CommandRun, FileProblem, KubeSetup, Trouble};
use crate::layer::{clean, host_label, KnowledgeLayer};
use crate::local::{shown_command, Limits, LocalOutput, LocalProgram, StartError, LOCAL_COMMAND_KIND};

/// The largest configuration file that is read.
const MAX_FILE: u64 = 1024 * 1024;

/// The `aws` of the core and its files.
#[derive(Debug, Clone)]
pub struct AwsSetup {
    pub program: LocalProgram,
    /// The configuration file (`AWS_CONFIG_FILE`, else `~/.aws/config`), absolute. It need not exist.
    pub config_file: Option<PathBuf>,
    /// The credentials file; only the names of its sections are read.
    pub credentials_file: Option<PathBuf>,
    /// A path below it is stored and shown as `~/...`.
    pub home: Option<PathBuf>,
}

impl AwsSetup {
    /// From the environment of the core (`get`). A relative path of `AWS_CONFIG_FILE` is left out: it means another file in every
    /// directory.
    pub fn from_env(get: impl Fn(&str) -> Option<OsString>) -> AwsSetup {
        let var = |k: &str| get(k).filter(|v| !v.is_empty());
        let home = var("HOME").or_else(|| if cfg!(windows) { var("USERPROFILE") } else { None }).map(PathBuf::from);
        let file = |name: &str, own: &str| var(name).map(PathBuf::from).filter(|p| p.is_absolute()).or_else(|| home.as_ref().map(|h| h.join(".aws").join(own)));
        AwsSetup {
            program: LocalProgram { program: "aws".into(), env: aws_kb::AWS_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect(), directory: home.clone() },
            config_file: file("AWS_CONFIG_FILE", "config"),
            credentials_file: file("AWS_SHARED_CREDENTIALS_FILE", "credentials"),
            home,
        }
    }

    /// The setup of a core that has `kube`: from the same environment, but without a file where the Kubernetes setup has no
    /// home. A build or a test that discovers nothing for `kubectl` reads no file of the person for `aws` either.
    pub fn following(kube: &KubeSetup, get: impl Fn(&str) -> Option<OsString>) -> AwsSetup {
        match &kube.home {
            Some(_) => Self::from_env(get),
            None => AwsSetup { program: Self::from_env(|_| None).program, config_file: None, credentials_file: None, home: None },
        }
    }

    /// The path as it is stored. `~/` only on Unix, as for a kubeconfig.
    fn shown(&self, file: &Path) -> String {
        match self.home.as_ref().and_then(|h| file.strip_prefix(h).ok()) {
            Some(rest) if cfg!(unix) && !rest.as_os_str().is_empty() => format!("~/{}", rest.display()),
            _ => file.display().to_string(),
        }
    }
}

/// What was read of the files.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Read {
    stamp: [Option<(SystemTime, u64)>; 2],
    profiles: Vec<AwsProfile>,
    left_out: usize,
    problem: Option<FileProblem>,
}

/// What the layer remembers about profiles; nothing of it is stored.
#[derive(Default)]
pub struct AwsState {
    setup: OnceLock<AwsSetup>,
    read: Mutex<Option<Read>>,
    discovering: tokio::sync::Mutex<()>,
    /// One check or collection at a time per account.
    running: Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// When a check of a profile last ended without a confirmed account, by profile and region.
    failed: Mutex<std::collections::HashMap<String, Instant>>,
}

pub(crate) fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A profile of this core, linked or not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileView {
    /// `aws`, `azure` or `gcp`.
    pub provider: &'static str,
    pub config: String,
    /// The name of the profile; for Azure the id of the subscription, for Google Cloud the id of the project.
    pub profile: String,
    /// For Azure the name people gave the subscription, for Google Cloud the configuration that names the project, when it can be shown.
    pub label: Option<String>,
    /// For Google Cloud the other configurations that name the project: a person may know it by any of them.
    pub other_names: Vec<String>,
    /// Its file says that it cannot be used now. Only Azure's does (the subscription is disabled, deleted or expired).
    pub disabled: bool,
    /// The profile a command without `--profile` uses (AWS: `default`), or the subscription of a command without `--subscription`.
    pub default: bool,
    pub region: Option<String>,
    /// `sso`, `role`, `instance`, `static`, `process` or `unknown`.
    pub login: &'static str,
    /// The account the file says the profile reaches, when it says it.
    pub account: Option<String>,
    pub role: Option<String>,
    /// The account record it reaches.
    pub record: Option<String>,
    pub binding: Option<String>,
    pub state: Option<String>,
}

/// The profiles of this core and the file that could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Profiles {
    pub profiles: Vec<ProfileView>,
    pub problems: Vec<FileProblem>,
    /// Profiles whose name cannot be used (a leading dash, control characters, or it looks like a secret).
    pub left_out: usize,
}

/// A system a linked account belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkedAccountSystem {
    pub id: String,
    pub name: String,
    pub prefix: String,
    /// Empty: every region.
    pub regions: Vec<String>,
    /// Of an Azure subscription: a resource belongs to the system when it is in any of them. Empty: every group.
    pub resource_groups: Vec<String>,
    /// A resource belongs to the system when it has all of them. Empty: no filter.
    pub tags: BTreeMap<String, String>,
}

/// A profile of this core that reaches an account record. From memory, without a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkedProfile {
    /// `aws`, `azure` or `gcp`.
    pub provider: &'static str,
    pub record: String,
    pub label: String,
    pub binding: String,
    pub config: String,
    pub profile: String,
    pub region: Option<String>,
    /// How a command for it starts: `aws --profile shop --region eu-central-1`; for Azure `az ... --subscription <id>` (the
    /// subscription is an option of every command, not a prefix).
    pub command: String,
    pub state: Option<String>,
    pub verified_at: Option<String>,
    pub identity: Option<String>,
    pub login: Option<String>,
    /// For an expired login: what the person runs. PartnerIT never starts it.
    pub login_command: Option<String>,
    pub systems: Vec<LinkedAccountSystem>,
    /// The person's confirmed mark on the record.
    pub production: bool,
}

/// A profile in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    pub provider: Provider,
    /// The path of the configuration file as stored (`~/.aws/config`).
    pub config: String,
    /// For Azure a subscription in the shape of a profile: its id as the name and as the account, no region, no role.
    pub profile: AwsProfile,
    /// For Azure the name of the subscription.
    pub label: Option<String>,
}

/// `aws --profile <p> --region <r>`.
pub fn aws_for(profile: &str, region: &str) -> String {
    shown_command("aws", &["--profile".to_string(), profile.to_string(), "--region".to_string(), region.to_string()])
}

/// The words of the sentence that tells the person how to log in again.
pub fn login_command(profile: &str, login: Option<&str>) -> Option<String> {
    (login == Some("sso")).then(|| shown_command("aws", &["sso".to_string(), "login".to_string(), "--profile".to_string(), profile.to_string()]))
}

/// What a failure of `aws` says to a person and an agent.
pub fn aws_message(t: &Trouble, profile: &str, login: Option<&str>) -> String {
    match t {
        Trouble::ToolMissing => "the aws CLI is not installed on this core, or not in the core's PATH".into(),
        Trouble::LoginExpired => match login_command(profile, login) {
            Some(c) => format!("the login of the profile {profile} has expired or was never made; the person has to log in again with: {c}. PartnerIT never starts the login"),
            None => format!("the credentials of the profile {profile} have expired or are not there; the person has to log in again. PartnerIT never starts the login"),
        },
        Trouble::NeedsPerson => format!("the profile {profile} waits for a person (an MFA code, a browser or a credential helper that does not end); the person has to run an aws command with this profile once"),
        Trouble::Unreachable => "AWS does not answer from this core".into(),
        Trouble::NotReadable => format!("the credentials of the profile {profile} may not read it"),
        Trouble::NotFound => format!("the profile {profile} or the object does not exist"),
        Trouble::Failed(m) => m.clone(),
    }
}

/// What the output of an `aws` command says about its failure; `None` when it succeeded. `first`: nothing of this profile has
/// answered yet, so a command that is still running at its time limit waits for a person.
///
/// Only a line that the CLI wrote itself is classified, and only fixed sentences are kept: the text of a credential helper
/// (which goes to standard error) can hold anything, and an error of a service can name users and keys.
pub(crate) fn aws_trouble_of(o: &LocalOutput, first: bool) -> Option<Trouble> {
    if o.timed_out {
        return Some(if first { Trouble::NeedsPerson } else { Trouble::Failed("aws gave no answer within its time limit".into()) });
    }
    if o.exit_code == Some(0) {
        return None;
    }
    let all = &o.stderr;
    let has = |list: &[&str]| list.iter().any(|t| all.contains(t));
    Some(if has(&["SSO session associated with this profile has expired", "Error loading SSO Token", "The SSO access token has either expired", "Token has expired and refresh failed", "ExpiredToken", "security token included in the request is expired", "The provided token has expired", "Error when retrieving token from sso"]) {
        Trouble::LoginExpired
    } else if has(&["MFA", "EOFError", "Unable to read from stdin"]) {
        Trouble::NeedsPerson
    } else if has(&["Error when retrieving credentials from custom-process"]) {
        Trouble::Failed("the credential helper of the profile failed".into())
    } else if has(&["Unable to locate credentials", "Partial credentials"]) {
        Trouble::Failed("the profile has no credentials, or only a part of them".into())
    } else if has(&["InvalidClientTokenId", "SignatureDoesNotMatch", "security token included in the request is invalid", "AuthFailure"]) {
        Trouble::Failed("the access key of the profile is not accepted".into())
    } else if has(&["(AccessDenied", "(UnauthorizedOperation", "(UnauthorizedAccess", "is not authorized to perform", "(AccessDeniedException"]) {
        Trouble::NotReadable
    } else if has(&["could not be found", "(ResourceNotFoundException)", "(NoSuchEntity)", "(NotFoundException)"]) {
        Trouble::NotFound
    } else if has(&["Could not connect to the endpoint URL", "Connect timeout on endpoint URL", "Read timeout on endpoint URL", "HTTPSConnectionPool", "Name or service not known", "Could not resolve"]) {
        Trouble::Unreachable
    } else if has(&["Throttling", "RequestLimitExceeded", "TooManyRequests"]) {
        Trouble::Failed("AWS asked to slow down; try again later".into())
    } else {
        // The error of a service, short and without a quoted user or key.
        let line = all.lines().map(str::trim).find(|l| l.starts_with("An error occurred ("));
        match line.filter(|l| partnerit_secrets::scan(l).is_empty()) {
            Some(l) => Trouble::Failed(short(&l.split(" when calling").next().unwrap_or(l).replace("An error occurred", "AWS answered"))),
            None => Trouble::Failed(match o.exit_code {
                Some(c) => format!("aws ended with exit code {c}"),
                None => "aws was ended by a signal".into(),
            }),
        }
    })
}

fn short(line: &str) -> String {
    let l: String = clean(line).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    l.chars().take(160).collect()
}

impl KnowledgeLayer {
    /// Gives the layer its `aws` and its files. Until then nothing is discovered, checked or collected. Set once.
    pub fn set_aws(&self, setup: AwsSetup) {
        let _ = self.aws.setup.set(setup);
    }

    pub fn has_aws(&self) -> bool {
        self.aws_setup().is_some()
    }

    /// Whether a file of the AWS setup changed since it was read, or was not read yet. Looks only at the time and the size.
    pub(crate) fn aws_files_changed(&self) -> bool {
        let Some(setup) = self.aws_setup() else { return false };
        let stamp = [setup.config_file.clone(), setup.credentials_file.clone()].map(|f| f.and_then(|f| std::fs::metadata(f).ok()).filter(|m| m.is_file()).map(|m| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len())));
        held(&self.aws.read).as_ref().is_none_or(|r| r.stamp != stamp)
    }

    pub(crate) fn aws_setup(&self) -> Option<&AwsSetup> {
        self.aws.setup.get()
    }

    pub(crate) fn account_lock(&self, record: &str) -> Arc<tokio::sync::Mutex<()>> {
        held(&self.aws.running).entry(record.to_string()).or_default().clone()
    }

    fn profile_key(c: &Named, region: &str) -> String {
        format!("{}\0{}\0{region}", c.config, c.profile.name)
    }

    /// How long ago a check of this profile in this region last ended without a confirmed account, since the core started.
    pub(crate) fn aws_last_failure(&self, c: &Named, region: &str) -> Option<Duration> {
        held(&self.aws.failed).get(&Self::profile_key(c, region)).map(Instant::elapsed)
    }

    pub(crate) fn aws_failed_now(&self, c: &Named, region: &str) {
        held(&self.aws.failed).insert(Self::profile_key(c, region), Instant::now());
    }

    /// Runs one `aws` or `az` command and records it. `collector` gives the limits and is the label of the record; `record` is the
    /// account, when it is known. Both CLIs leave the same audit record (`kb_local_command`).
    pub(crate) async fn cloud_cli(&self, provider: Provider, by: Asker<'_>, record: Option<&Host>, collector: &str, args: &[String], most: Duration, first: bool) -> Answer {
        let program = match provider {
            Provider::Azure => self.azure_setup().map(|s| &s.program),
            Provider::Gcp => self.gcp_setup().map(|s| &s.program),
            Provider::Aws => self.aws_setup().map(|s| &s.program),
        };
        let def = partnerit_kb::account_collector(collector);
        let limits = Limits { time: most.min(Duration::from_secs(def.map_or(10, |c| u64::from(c.timeout_secs)))), output: def.map_or(16 * 1024, |c| c.max_output_bytes) };
        let tool = match provider {
            Provider::Azure => "az",
            Provider::Gcp => "gcloud",
            Provider::Aws => "aws",
        };
        let name = program.map(|p| p.name()).unwrap_or_else(|| tool.into());
        let command = shown_command(&name, args);
        let nothing = |t: Trouble| Answer { out: LocalOutput::default(), run: CommandRun { command: command.clone(), outcome: t.state(), seconds: 0.0 }, trouble: Some(t) };
        let Some(program) = program else { return nothing(Trouble::ToolMissing) };
        let out = match program.run(args, limits).await {
            Ok(o) => o,
            Err(StartError::NotFound) => return nothing(Trouble::ToolMissing),
            Err(StartError::Failed(why)) => return nothing(Trouble::Failed(format!("{tool} could not be started: {why}"))),
        };
        let trouble = match provider {
            Provider::Azure => crate::azure::azure_trouble_of(&out, first),
            Provider::Gcp => crate::gcp::gcp_trouble_of(&out, first),
            Provider::Aws => aws_trouble_of(&out, first),
        };
        let outcome = match &trouble {
            None => "ok",
            Some(Trouble::NotReadable) => "not_readable",
            Some(Trouble::NotFound) => "not_found",
            Some(t) => t.state(),
        };
        let (conversation, call) = Self::asked_by(by);
        let ctx = Context {
            user_id: self.user_id(),
            conversation,
            system_id: record.and_then(|r| if let [only] = r.systems.as_slice() { Some(only.clone()) } else { None }),
            host_id: record.map(|r| r.id.clone()),
            session_key: None,
        };
        let data = json!({
            "program": name, "command": command, "label": collector, "by": by.name(), "call_id": call, "outcome": outcome,
            "exit_code": out.exit_code, "timed_out": out.timed_out, "duration_ms": out.duration.as_millis() as u64, "output_bytes": out.bytes,
        });
        let _ = self.audit.append(&ctx, Event::Unknown { kind: LOCAL_COMMAND_KIND.into(), data });
        let run = CommandRun { command, outcome, seconds: (out.duration.as_secs_f64() * 10.0).round() / 10.0 };
        Answer { out, trouble, run }
    }

    /// Every account of the registry, for the application's own work and the person; an agent gets [`Self::accounts_in`].
    pub(crate) fn accounts(&self) -> Vec<Host> {
        self.accounts_in(&self.whole())
    }

    pub(crate) fn accounts_in(&self, view: &View) -> Vec<Host> {
        view.hosts().into_iter().filter(|h| h.kind == RecordKind::CloudAccount).collect()
    }

    /// The bindings of this core on an account record. `gone`: those whose profile left the files instead of the current
    /// ones. What the person retired is in neither list, and neither is an entry whose profile or file rests on an agent's fact
    /// or on another core's: no check of this core and no person said that this profile reaches the account.
    pub(crate) fn own_profile_bindings(&self, record: &Host, gone: bool) -> Vec<AccessEntry> {
        let Some(core) = self.core.get() else { return Vec::new() };
        let mine = format!("({})", core.instance);
        let mut list = self.kb.access_entries(&record.id, &record.systems, false);
        list.retain(|e| e.protocol == "cloud" && e.outdated.is_some() == gone && e.binding.as_ref().is_some_and(|b| b.core.as_deref().is_some_and(|c| c.ends_with(&mine)) && b.profile.is_some() && b.config.is_some()) && e.settled(&["core", "config", "profile"]));
        list
    }

    /// Reads the AWS files when they changed since the last time, and brings the bindings in step with them (see the module).
    /// Contacts nothing and starts nothing.
    pub async fn discover_profiles(&self, _by: Asker<'_>) -> Profiles {
        self.discover_aws_files().await;
        self.discover_azure_files().await;
        self.discover_gcp_files().await;
        self.profiles()
    }

    /// The AWS half of [`KnowledgeLayer::discover_profiles`].
    async fn discover_aws_files(&self) {
        let Some(setup) = self.aws_setup() else { return };
        let one = self.aws.discovering.lock().await;
        let files = [setup.config_file.clone(), setup.credentials_file.clone()];
        let stamp = files.clone().map(|f| f.and_then(|f| std::fs::metadata(f).ok()).filter(|m| m.is_file()).map(|m| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len())));
        if held(&self.aws.read).as_ref().is_none_or(|r| r.stamp != stamp) {
            let shown = setup.config_file.as_ref().map(|f| setup.shown(f)).unwrap_or_default();
            let mut read = Read { stamp, profiles: Vec::new(), left_out: 0, problem: None };
            let sections = match (&files[1], stamp[1]) {
                (Some(f), Some(_)) => section_names(f),
                _ => Ok(Vec::new()),
            };
            let config = match (&files[0], stamp[0]) {
                (Some(f), Some((_, size))) if size <= MAX_FILE => std::fs::read_to_string(f).map_err(|_| ()),
                (Some(_), Some(_)) => Err(()),
                _ => Ok(String::new()),
            };
            match (config, sections) {
                (Ok(config), Ok(sections)) => (read.profiles, read.left_out) = aws_kb::parse_config(&config, &sections),
                // Not the system's message: it can quote the path.
                _ => read.problem = Some(FileProblem { config: shown, state: "unreadable", message: "the AWS files cannot be read".into() }),
            }
            *held(&self.aws.read) = Some(read);
        }
        for a in self.accounts().iter().filter(|a| matches!(a.provider, None | Some(Provider::Aws))) {
            self.follow_profiles(a);
        }
        drop(one);
    }

    /// The bindings of one account against the files as they were read.
    fn follow_profiles(&self, account: &Host) {
        let mut changed = false;
        let recorded = self.kb.facts(&account.id).into_iter().find(|f| f.key == "cloud.account").map(|f| f.value.display());
        for e in self.own_profile_bindings(account, false) {
            let Some(b) = &e.binding else { continue };
            let Some(name) = &b.profile else { continue };
            let found = {
                let read = held(&self.aws.read);
                let Some(r) = read.as_ref().filter(|r| r.problem.is_none()) else { continue };
                r.profiles.iter().find(|p| p.name == *name).cloned()
            };
            let Some(profile) = found else {
                changed |= self.kb.binding_gone(&account.id, "cloud", &e.id).unwrap_or(false);
                continue;
            };
            // What the file says it reaches against what the last check found. A profile that does not say keeps its state.
            let state = match (&profile.account, &recorded, b.state.as_deref()) {
                (_, _, Some("ambiguous")) | (None, ..) | (_, None, _) => continue,
                (Some(a), Some(r), Some("moved")) if a == r => "ok",
                (Some(a), Some(r), _) if a != r => "moved",
                _ => continue,
            };
            if b.state.as_deref() != Some(state) {
                changed |= self.write_account_binding(account, &b.config.clone().unwrap_or_default(), name, BindingInput { state: Some(state.into()), command: "reads the AWS files".into(), ..BindingInput::default() });
            }
        }
        if changed {
            self.write_documents(account);
        }
    }

    /// Writes what is known about a profile of this core; whether something was new.
    pub(crate) fn write_account_binding(&self, account: &Host, config: &str, profile: &str, input: BindingInput) -> bool {
        let (core, _) = self.core_label();
        match self.kb.record_binding(&account.id, &BindingInput { protocol: "cloud".into(), core, config: config.into(), name: profile.into(), ..input }, None) {
            Ok(o) => {
                if !o.refused.is_empty() {
                    eprintln!("[PartnerIT] the profile of the account {} was recorded without: {}", account.short_id(), o.refused.join(", "));
                }
                o.written > 0
            }
            Err(e) => {
                eprintln!("[PartnerIT] the profile of the account {} could not be recorded: {e}", account.short_id());
                false
            }
        }
    }

    /// The profiles found by the last discovery and what each is linked to. From memory.
    pub fn profiles(&self) -> Profiles {
        let mut all = self.aws_profiles();
        let azure = self.azure_profiles();
        all.profiles.extend(azure.profiles);
        all.problems.extend(azure.problems);
        all.left_out += azure.left_out;
        let gcp = self.gcp_profiles();
        all.profiles.extend(gcp.profiles);
        all.problems.extend(gcp.problems);
        all.left_out += gcp.left_out;
        all
    }

    /// The AWS half of [`KnowledgeLayer::profiles`].
    fn aws_profiles(&self) -> Profiles {
        let Some(setup) = self.aws_setup() else { return Profiles::default() };
        let linked: Vec<LinkedProfile> = self.linked_profiles().into_iter().filter(|l| l.provider == "aws").collect();
        let config = setup.config_file.as_ref().map(|f| setup.shown(f)).unwrap_or_default();
        let read = held(&self.aws.read);
        let Some(r) = read.as_ref() else { return Profiles::default() };
        Profiles {
            profiles: r
                .profiles
                .iter()
                .map(|p| {
                    let l = linked.iter().find(|l| l.profile == p.name);
                    ProfileView { provider: "aws", config: config.clone(), profile: p.name.clone(), label: None, other_names: Vec::new(), disabled: false, default: p.name == "default", region: p.region.clone(), login: p.login, account: p.account.clone(), role: p.role.clone(), record: l.map(|l| l.record.clone()), binding: l.map(|l| l.binding.clone()), state: l.and_then(|l| l.state.clone()) }
                })
                .collect(),
            problems: r.problem.clone().into_iter().collect(),
            left_out: r.left_out,
        }
    }

    /// [`KnowledgeLayer::profiles`] for the one who asks: a profile of an account outside the view is neither listed nor counted.
    pub(crate) fn profiles_in(&self, view: &View) -> Profiles {
        let mut all = self.profiles();
        if view.workspace().is_some() {
            all.profiles.retain(|p| p.record.as_ref().is_none_or(|r| view.standing(r).is_some()));
        }
        all
    }

    /// The profiles of the last discovery that fit `pick`.
    pub(crate) fn found_profiles(&self, pick: impl Fn(&AwsProfile) -> bool) -> Vec<Named> {
        let Some(setup) = self.aws_setup() else { return Vec::new() };
        let config = setup.config_file.as_ref().map(|f| setup.shown(f)).unwrap_or_default();
        held(&self.aws.read).as_ref().map(|r| r.profiles.iter().filter(|p| pick(p)).map(|p| Named { provider: Provider::Aws, config: config.clone(), profile: p.clone(), label: None }).collect()).unwrap_or_default()
    }

    /// Every profile of this core that is linked to an account, by the account's name. From memory, without a command. For the
    /// application's own work and the person; an agent gets [`Self::linked_profiles_in`].
    pub fn linked_profiles(&self) -> Vec<LinkedProfile> {
        self.linked_profiles_in(&self.whole())
    }

    pub(crate) fn linked_profiles_in(&self, view: &View) -> Vec<LinkedProfile> {
        let mut out: Vec<LinkedProfile> = self.accounts_in(view).iter().flat_map(|a| self.linked_profiles_for(a, view)).collect();
        out.sort_by(|a, b| (&a.label, &a.record, &a.profile).cmp(&(&b.label, &b.record, &b.profile)));
        out
    }

    /// [`KnowledgeLayer::linked_profiles`] of one account, the one to use first.
    pub fn linked_profiles_of(&self, account: &Host) -> Vec<LinkedProfile> {
        self.linked_profiles_for(account, &self.whole())
    }

    /// [`KnowledgeLayer::linked_profiles_of`] with the systems of the view.
    pub(crate) fn linked_profiles_for(&self, account: &Host, view: &View) -> Vec<LinkedProfile> {
        let systems: Vec<System> = self.systems_of(account, view);
        let azure = account.provider == Some(Provider::Azure);
        let gcp = account.provider == Some(Provider::Gcp);
        let provider = if azure { "azure" } else if gcp { "gcp" } else { "aws" };
        let tenant = if azure { self.kb.facts(&account.id).into_iter().find(|f| f.key == "cloud.tenant").map(|f| f.value.display()).filter(|t| partnerit_kb::azure::uuid(t)) } else { None };
        let mut entries = self.own_profile_bindings(account, false);
        entries.sort_by_key(|e| {
            let b = e.binding.clone().unwrap_or_default();
            let rank = match b.state.as_deref() {
                Some("ok") => 0,
                Some("moved" | "ambiguous") => 2,
                _ => 1,
            };
            (rank, std::cmp::Reverse(b.verified_at), e.id.clone())
        });
        entries
            .into_iter()
            .filter_map(|e| {
                let b = e.binding?;
                let (config, profile) = (b.config?, b.profile?);
                let command = match (&b.region, azure, gcp) {
                    (_, true, _) => crate::azure::azure_for(&profile),
                    (_, _, true) => crate::gcp::gcp_for(&profile),
                    (Some(r), ..) => aws_for(&profile, r),
                    (None, ..) => shown_command("aws", &["--profile".to_string(), profile.clone()]),
                };
                let login_command = match (b.state.as_deref() == Some("login_expired"), azure, gcp) {
                    (false, ..) => None,
                    (true, true, _) => crate::azure::login_command(tenant.as_deref(), b.login.as_deref()),
                    (true, _, true) => crate::gcp::login_command(b.login.as_deref()),
                    (true, false, false) => login_command(&profile, b.login.as_deref()),
                };
                Some(LinkedProfile {
                    provider,
                    record: account.id.clone(),
                    label: account.machine_name.as_deref().map(clean).unwrap_or_else(|| host_label(account)),
                    binding: e.id,
                    command,
                    login_command,
                    config,
                    region: b.region,
                    profile,
                    state: b.state,
                    verified_at: b.verified_at,
                    identity: b.identity,
                    login: b.login,
                    systems: systems
                        .iter()
                        .map(|s| {
                            let PlacementScope { regions, tags, resource_groups, .. } = account.scope(&s.id);
                            LinkedAccountSystem { id: s.id.clone(), name: clean(&s.name), prefix: s.prefix.clone(), regions, resource_groups, tags }
                        })
                        .collect(),
                    production: account.is_production(None),
                })
            })
            .collect()
    }
}

/// The names of the sections of a credentials file; nothing else of its lines is kept.
fn section_names(path: &Path) -> Result<Vec<String>, ()> {
    let file = std::fs::File::open(path).map_err(|_| ())?;
    let mut names = Vec::new();
    for line in std::io::BufReader::new(std::io::Read::take(file, MAX_FILE)).lines() {
        let line = line.map_err(|_| ())?;
        if let Some(n) = aws_kb::credential_sections(&line) {
            names.push(n);
        }
    }
    Ok(names)
}
