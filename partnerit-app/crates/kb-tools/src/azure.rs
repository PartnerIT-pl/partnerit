//! The Azure subscriptions of this core: where they are found, which of them are linked to an account of the registry, and
//! how an `az` command of PartnerIT runs (job-n7uc). The counterpart of [`crate::aws`] for Azure; [`crate::azure_check`]
//! has what contacts Azure. What both share (the bindings, the states, the audit record of a command, the account
//! records) is in [`crate::aws`] and [`crate::aws_check`], dispatched on the provider of the account record.
//!
//! # Binding
//!
//! A binding is one subscription of the profile file of the Azure CLI on this core that reaches one account record. It is an
//! access entry of the record (`access.cloud[<id>]...`) whose *profile* is the subscription's id, with how the CLI is logged
//! in (`user`, `service_principal`, `unknown`), the identity (the kind of login and the tenant) and the state of the last
//! check. Never the content of a file, the name of a user or a token.
//!
//! # Discovery contacts nothing
//!
//! [`KnowledgeLayer::discover_profiles`] reads `azureProfile.json` in the program (see [`partnerit_kb::azure`]); it does not
//! start `az`, so it works on a core without it, and it never opens the token caches that lie beside the file
//! (`msal_token_cache.*`, `accessTokens.json`, `service_principal_entries.*`). A file that has not changed is not read again.
//! A subscription that left the file loses its binding.
//!
//! # The check
//!
//! `az account show` prints what the profile file says and contacts nothing, so a check that stopped there could not tell
//! an expired login. The check therefore also asks Azure for the number of resource groups (the only call that needs
//! a valid login but no role beyond the reading of the subscription's groups): an expired login or a refused token shows
//! there, and an account that may not list groups is still a login that works.
//!
//! # States
//!
//! The same as for an AWS profile ([`crate::aws`]); an expired login is the state `login_expired` with `az login` for the
//! person to run (with `--tenant` once the tenant is known). PartnerIT never starts it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use partnerit_kb::azure as azure_kb;
use partnerit_kb::AzureSubscription;
use partnerit_systems::{Host, Provider};

use crate::aws::{held, Named, ProfileView, Profiles};
use crate::kube::{FileProblem, KubeSetup, Trouble};
use crate::layer::{clean, KnowledgeLayer};
use crate::local::{shown_command, LocalOutput, LocalProgram};

/// The largest profile file that is read.
const MAX_FILE: u64 = 1024 * 1024;

/// The `az` of the core and its profile file.
#[derive(Debug, Clone)]
pub struct AzureSetup {
    pub program: LocalProgram,
    /// `azureProfile.json` (in `AZURE_CONFIG_DIR`, else in `~/.azure`), absolute. It need not exist. No other file of the
    /// directory is ever looked at.
    pub profile_file: Option<PathBuf>,
    /// A path below it is stored and shown as `~/...`.
    pub home: Option<PathBuf>,
}

impl AzureSetup {
    /// From the environment of the core (`get`). A relative path of `AZURE_CONFIG_DIR` is left out: it means another directory
    /// in every working directory. When the variable is set, every `az` gets the directory that was chosen here, so that the
    /// commands use the login of the subscriptions that were read.
    pub fn from_env(get: impl Fn(&str) -> Option<OsString>) -> AzureSetup {
        let var = |k: &str| get(k).filter(|v| !v.is_empty());
        let home = var("HOME").or_else(|| if cfg!(windows) { var("USERPROFILE") } else { None }).map(PathBuf::from);
        let dir = var("AZURE_CONFIG_DIR").map(PathBuf::from).filter(|p| p.is_absolute()).or_else(|| home.as_ref().map(|h| h.join(".azure")));
        let mut env: Vec<(OsString, OsString)> = azure_kb::AZURE_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
        env.extend(dir.as_ref().filter(|_| var("AZURE_CONFIG_DIR").is_some()).map(|d| ("AZURE_CONFIG_DIR".into(), d.into())));
        AzureSetup {
            // On Windows the CLI is a batch file.
            program: LocalProgram { program: if cfg!(windows) { "az.cmd".into() } else { "az".into() }, env, directory: home.clone() },
            profile_file: dir.map(|d| d.join("azureProfile.json")),
            home,
        }
    }

    /// The setup of a core that has `kube`: from the same environment, but without a file where the Kubernetes setup has no
    /// home. A build or a test that discovers nothing for `kubectl` reads no file of the person for `az` either.
    pub fn following(kube: &KubeSetup, get: impl Fn(&str) -> Option<OsString>) -> AzureSetup {
        match &kube.home {
            Some(_) => Self::from_env(get),
            None => AzureSetup { program: Self::from_env(|_| None).program, profile_file: None, home: None },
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

/// What was read of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Read {
    stamp: Option<(SystemTime, u64)>,
    subscriptions: Vec<AzureSubscription>,
    left_out: usize,
    problem: Option<FileProblem>,
}

/// What the layer remembers about subscriptions; nothing of it is stored.
#[derive(Default)]
pub struct AzureState {
    setup: OnceLock<AzureSetup>,
    read: Mutex<Option<Read>>,
    discovering: tokio::sync::Mutex<()>,
}

/// `az ... --subscription <id>`: how a command for the subscription is written (the option belongs to every command).
pub fn azure_for(subscription: &str) -> String {
    shown_command("az", &["...".to_string(), "--subscription".to_string(), subscription.to_string()])
}

/// What the person runs when the login has expired. `None` for a service principal: its secret is the person's.
pub fn login_command(tenant: Option<&str>, login: Option<&str>) -> Option<String> {
    if login == Some("service_principal") {
        return None;
    }
    Some(match tenant.filter(|t| azure_kb::uuid(t)) {
        Some(t) => shown_command("az", &["login".to_string(), "--tenant".to_string(), t.to_string()]),
        None => "az login".to_string(),
    })
}

/// What a failure of `az` says to a person and an agent. `login_command`: what the person runs, when there is such a command.
pub fn azure_message(t: &Trouble, subscription: &str, login_command: Option<&str>) -> String {
    match t {
        Trouble::ToolMissing => "the az CLI is not installed on this core, or not in the core's PATH".into(),
        Trouble::LoginExpired => match login_command {
            Some(c) => format!("the login for the subscription {subscription} has expired or was never made; the person has to log in again with: {c}. PartnerIT never starts the login"),
            None => format!("the credentials for the subscription {subscription} have expired or are not there; the person has to sign in again. PartnerIT never starts the login"),
        },
        Trouble::NeedsPerson => format!("az waits for a person (a code or a browser) for the subscription {subscription}; the person has to run an az command with it once"),
        Trouble::Unreachable => "Azure does not answer from this core".into(),
        Trouble::NotReadable => format!("the login for the subscription {subscription} may not read it"),
        Trouble::NotFound => format!("the subscription {subscription} or the object does not exist"),
        Trouble::Failed(m) => m.clone(),
    }
}

/// What the output of an `az` command says about its failure; `None` when it succeeded. `first`: nothing of this subscription
/// has answered yet, so a command that is still running at its time limit waits for a person.
///
/// Only fixed sentences are kept, and of an error of a service only its code: the text of an error names users, object ids
/// and scopes.
pub(crate) fn azure_trouble_of(o: &LocalOutput, first: bool) -> Option<Trouble> {
    if o.timed_out {
        return Some(if first { Trouble::NeedsPerson } else { Trouble::Failed("az gave no answer within its time limit".into()) });
    }
    if o.exit_code == Some(0) {
        return None;
    }
    let all = &o.stderr;
    let has = |list: &[&str]| list.iter().any(|t| all.contains(t));
    Some(if has(&[
        "AADSTS70043",
        "AADSTS700082",
        "AADSTS70008",
        "AADSTS50173",
        "AADSTS50132",
        "AADSTS50076",
        "AADSTS50079",
        "refresh token has expired",
        "Please run 'az login'",
        "Run 'az login'",
        "run 'az login'",
        "Interactive authentication is needed",
        "az login --scope",
        "doesn't exist in cloud",
        "No subscription found",
        // The real text of a subscription that is not in the profile file (a logout, or no access any more).
        "not found. Check the spelling and casing",
    ]) {
        Trouble::LoginExpired
    } else if has(&["To sign in, use a web browser", "Enter the code", "enter the code"]) {
        Trouble::NeedsPerson
    } else if has(&["AuthorizationFailed", "does not have authorization", "AuthorizationPermissionMismatch", "ClientAuthorizationFailed", "LinkedAuthorizationFailed", "(Forbidden)", "Forbidden"]) {
        Trouble::NotReadable
    } else if has(&["SubscriptionNotFound", "ResourceGroupNotFound", "ResourceNotFound", "could not be found", "was not found"]) {
        Trouble::NotFound
    } else if has(&["Connection error", "Failed to establish a new connection", "ConnectionError", "Max retries exceeded", "Name or service not known", "Temporary failure in name resolution", "HTTPSConnectionPool", "Connection aborted", "ReadTimeout", "ConnectTimeout", "getaddrinfo failed"]) {
        Trouble::Unreachable
    } else if has(&["TooManyRequests", "Throttl", "(429)"]) {
        Trouble::Failed("Azure asked to slow down; try again later".into())
    } else {
        // The code of a service error: `ERROR: (Code) text`.
        let code = all.lines().map(str::trim).find_map(|l| l.strip_prefix("ERROR: (")).and_then(|r| r.split_once(')')).map(|(c, _)| c).filter(|c| !c.is_empty() && c.len() <= 60 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        match code {
            Some(c) => Trouble::Failed(format!("Azure answered ({c})")),
            None => Trouble::Failed(match o.exit_code {
                Some(c) => format!("az ended with exit code {c}"),
                None => "az was ended by a signal".into(),
            }),
        }
    })
}

impl KnowledgeLayer {
    /// Gives the layer its `az` and its profile file. Until then nothing of Azure is discovered, checked or collected. Set once.
    pub fn set_azure(&self, setup: AzureSetup) {
        let _ = self.azure.setup.set(setup);
    }

    pub fn has_azure(&self) -> bool {
        self.azure_setup().is_some()
    }

    pub(crate) fn azure_setup(&self) -> Option<&AzureSetup> {
        self.azure.setup.get()
    }

    fn azure_stamp(setup: &AzureSetup) -> Option<(SystemTime, u64)> {
        setup.profile_file.as_ref().and_then(|f| std::fs::metadata(f).ok()).filter(|m| m.is_file()).map(|m| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len()))
    }

    /// Whether the profile file changed since it was read, or was not read yet. Looks only at the time and the size.
    pub(crate) fn azure_files_changed(&self) -> bool {
        let Some(setup) = self.azure_setup() else { return false };
        let stamp = Self::azure_stamp(setup);
        held(&self.azure.read).as_ref().is_none_or(|r| r.stamp != stamp)
    }

    /// Reads the profile file when it changed since the last time, and brings the bindings in step with it. Contacts nothing
    /// and starts nothing.
    pub(crate) async fn discover_azure_files(&self) {
        let Some(setup) = self.azure_setup() else { return };
        let one = self.azure.discovering.lock().await;
        let stamp = Self::azure_stamp(setup);
        if held(&self.azure.read).as_ref().is_none_or(|r| r.stamp != stamp) {
            let shown = setup.profile_file.as_ref().map(|f| setup.shown(f)).unwrap_or_default();
            let mut read = Read { stamp, subscriptions: Vec::new(), left_out: 0, problem: None };
            let text = match (&setup.profile_file, stamp) {
                (Some(f), Some((_, size))) if size <= MAX_FILE => std::fs::read_to_string(f).map_err(|_| ()),
                (Some(_), Some(_)) => Err(()),
                _ => Ok(String::new()),
            };
            match text {
                Ok(t) if t.trim().is_empty() => {}
                Ok(t) => match azure_kb::parse_profile(&t) {
                    Some((subscriptions, left_out)) => (read.subscriptions, read.left_out) = (subscriptions, left_out),
                    None => read.problem = Some(FileProblem { config: shown, state: "unreadable", message: "the Azure profile file has another form than expected".into() }),
                },
                // Not the system's message: it can quote the path.
                Err(()) => read.problem = Some(FileProblem { config: shown, state: "unreadable", message: "the Azure profile file cannot be read".into() }),
            }
            *held(&self.azure.read) = Some(read);
        }
        for a in self.accounts().iter().filter(|a| a.provider == Some(Provider::Azure)) {
            self.follow_subscriptions(a);
        }
        drop(one);
    }

    /// The bindings of one account against the file as it was read: a subscription that left it loses its binding.
    fn follow_subscriptions(&self, account: &Host) {
        let mut changed = false;
        for e in self.own_profile_bindings(account, false) {
            let Some(b) = &e.binding else { continue };
            let Some(id) = &b.profile else { continue };
            let there = {
                let read = held(&self.azure.read);
                let Some(r) = read.as_ref().filter(|r| r.problem.is_none()) else { continue };
                r.subscriptions.iter().any(|s| s.id == *id)
            };
            if !there {
                changed |= self.kb.binding_gone(&account.id, "cloud", &e.id).unwrap_or(false);
            }
        }
        if changed {
            self.write_documents(account);
        }
    }

    /// The subscriptions found by the last discovery and what each is linked to. From memory.
    pub(crate) fn azure_profiles(&self) -> Profiles {
        let Some(setup) = self.azure_setup() else { return Profiles::default() };
        let linked: Vec<_> = self.linked_profiles().into_iter().filter(|l| l.provider == "azure").collect();
        let config = setup.profile_file.as_ref().map(|f| setup.shown(f)).unwrap_or_default();
        let read = held(&self.azure.read);
        let Some(r) = read.as_ref() else { return Profiles::default() };
        Profiles {
            profiles: r
                .subscriptions
                .iter()
                .map(|s| {
                    let l = linked.iter().find(|l| l.profile == s.id);
                    ProfileView {
                        provider: "azure",
                        config: config.clone(),
                        profile: s.id.clone(),
                        label: s.label.as_deref().map(clean),
                        other_names: Vec::new(),
                        disabled: s.disabled(),
                        default: s.default,
                        region: None,
                        login: s.login,
                        account: Some(s.id.clone()),
                        role: None,
                        record: l.map(|l| l.record.clone()),
                        binding: l.map(|l| l.binding.clone()),
                        state: l.and_then(|l| l.state.clone()),
                    }
                })
                .collect(),
            problems: r.problem.clone().into_iter().collect(),
            left_out: r.left_out,
        }
    }

    /// The subscriptions of the last discovery that fit `pick`, in the shape of a profile.
    pub(crate) fn found_subscriptions(&self, pick: impl Fn(&AzureSubscription) -> bool) -> Vec<Named> {
        let Some(setup) = self.azure_setup() else { return Vec::new() };
        let config = setup.profile_file.as_ref().map(|f| setup.shown(f)).unwrap_or_default();
        held(&self.azure.read)
            .as_ref()
            .map(|r| {
                r.subscriptions
                    .iter()
                    .filter(|s| pick(s))
                    .map(|s| Named {
                        provider: Provider::Azure,
                        config: config.clone(),
                        profile: partnerit_kb::AwsProfile { name: s.id.clone(), region: None, login: s.login, account: Some(s.id.clone()), role: None },
                        label: s.label.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The tenant of a subscription of the last discovery.
    pub(crate) fn subscription_tenant(&self, id: &str) -> Option<String> {
        held(&self.azure.read).as_ref().and_then(|r| r.subscriptions.iter().find(|s| s.id == id).and_then(|s| s.tenant.clone()))
    }
}

impl KnowledgeLayer {
    /// Whether this core has the CLI that reads `account`: `az` for an Azure subscription, `gcloud` for a Google Cloud project,
    /// `aws` for the rest.
    pub(crate) fn has_cloud_cli_for(&self, account: &Host) -> bool {
        match account.provider {
            Some(Provider::Azure) => self.has_azure(),
            Some(Provider::Gcp) => self.has_gcp(),
            _ => self.has_aws(),
        }
    }

    /// Whether this core has any CLI of a cloud.
    pub fn has_cloud(&self) -> bool {
        self.has_aws() || self.has_azure() || self.has_gcp()
    }

    /// Whether a file of any cloud's setup changed since it was read, or was not read yet.
    pub(crate) fn cloud_files_changed(&self) -> bool {
        self.aws_files_changed() || self.azure_files_changed() || self.gcp_files_changed()
    }
}
