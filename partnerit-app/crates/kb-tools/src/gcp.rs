//! The Google Cloud projects of this core: where they are found, which of them are linked to an account of the registry, and
//! how a `gcloud` command of PartnerIT runs (job-ip5j). The counterpart of [`crate::azure`] for Google Cloud;
//! [`crate::gcp_check`] has what contacts Google. What all providers share (the bindings, the states, the audit record of a
//! command, the account records) is in [`crate::aws`] and [`crate::aws_check`], dispatched on the provider of the account
//! record.
//!
//! # What a binding is named after
//!
//! A binding is one project of a configuration of the Google Cloud CLI on this core that reaches one account record. Its
//! *profile* is the **project id**, not the name of a configuration: every command names the project (`--project <id>`), the
//! gate and the start instructions recognise a command by it, and several configurations (a `prod` and a `prod-admin` with
//! another login) can name the same project. A person or an agent may still give the name of a configuration when linking:
//! it is resolved to the project it names, when it names one. The binding is an access entry of the record
//! (`access.cloud[<id>]...`) with how the CLI is logged in (`user`, `service_principal`, `unknown`), never the name of the
//! account, and the state of the last check.
//!
//! # Discovery contacts nothing and reads four keys
//!
//! [`KnowledgeLayer::discover_profiles`] reads `active_config` and the files `configurations/config_*` in the program (see
//! [`partnerit_kb::gcp`]); it does not start `gcloud`, so it works on a core without it, and it never opens the files that
//! hold credentials beside them (`credentials.db`, `access_tokens.db`, `legacy_credentials/`,
//! `application_default_credentials.json`). A file that has not changed is not read again. A project that left the
//! configurations loses its binding.
//!
//! # The check
//!
//! A configuration does not say that the login works, so one command asks Google (`gcloud projects describe`): it gives the
//! number of the project (what identifies the account) and shows an expired login. Commands run with the *active*
//! configuration of the person, so its login is the one that is tested; PartnerIT never changes it.
//!
//! # States
//!
//! The same as for an AWS profile ([`crate::aws`]); an expired login is the state `login_expired` with `gcloud auth login`
//! for the person to run. PartnerIT never starts it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use partnerit_kb::gcp as gcp_kb;
use partnerit_kb::GcpProject;
use partnerit_systems::{Host, Provider};

use crate::aws::{held, Named, ProfileView, Profiles};
use crate::kube::{FileProblem, KubeSetup, Trouble};
use crate::layer::{clean, KnowledgeLayer};
use crate::local::{shown_command, LocalOutput, LocalProgram};

/// The largest configuration file that is read.
const MAX_FILE: u64 = 64 * 1024;

/// The `gcloud` of the core and its configurations.
#[derive(Debug, Clone)]
pub struct GcpSetup {
    pub program: LocalProgram,
    /// The directory of the CLI (`CLOUDSDK_CONFIG`, else `%APPDATA%\gcloud` on Windows, else `~/.config/gcloud`), absolute. It
    /// need not exist. Of it only `active_config` and the files `configurations/config_*` are ever opened.
    pub config_dir: Option<PathBuf>,
    /// The configuration that the environment names (`CLOUDSDK_ACTIVE_CONFIG_NAME`); it wins over the file `active_config`.
    pub active: Option<String>,
    /// A path below it is stored and shown as `~/...`.
    pub home: Option<PathBuf>,
}

impl GcpSetup {
    /// From the environment of the core (`get`). A relative path of `CLOUDSDK_CONFIG` is left out: it means another directory
    /// in every working directory. When the variable is set, every `gcloud` gets the directory that was chosen here, so that
    /// the commands use the login of the configurations that were read.
    pub fn from_env(get: impl Fn(&str) -> Option<OsString>) -> GcpSetup {
        let var = |k: &str| get(k).filter(|v| !v.is_empty());
        let home = var("HOME").or_else(|| if cfg!(windows) { var("USERPROFILE") } else { None }).map(PathBuf::from);
        let default = if cfg!(windows) { var("APPDATA").map(|a| PathBuf::from(a).join("gcloud")) } else { home.as_ref().map(|h| h.join(".config").join("gcloud")) };
        let dir = var("CLOUDSDK_CONFIG").map(PathBuf::from).filter(|p| p.is_absolute()).or(default);
        let mut env: Vec<(OsString, OsString)> = gcp_kb::GCLOUD_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
        env.extend(dir.as_ref().filter(|_| var("CLOUDSDK_CONFIG").is_some()).map(|d| ("CLOUDSDK_CONFIG".into(), d.into())));
        GcpSetup {
            // On Windows the CLI is a batch file.
            program: LocalProgram { program: if cfg!(windows) { "gcloud.cmd".into() } else { "gcloud".into() }, env, directory: home.clone() },
            config_dir: dir,
            active: var("CLOUDSDK_ACTIVE_CONFIG_NAME").and_then(|n| n.into_string().ok()).filter(|n| gcp_kb::configuration_name(n)),
            home,
        }
    }

    /// The setup of a core that has `kube`: from the same environment, but without a directory where the Kubernetes setup has no
    /// home. A build or a test that discovers nothing for `kubectl` reads no file of the person for `gcloud` either.
    pub fn following(kube: &KubeSetup, get: impl Fn(&str) -> Option<OsString>) -> GcpSetup {
        match &kube.home {
            Some(_) => Self::from_env(get),
            None => GcpSetup { program: Self::from_env(|_| None).program, config_dir: None, active: None, home: None },
        }
    }

    /// The directory of the configurations, where a binding says its configuration lives.
    fn configurations(&self) -> Option<PathBuf> {
        self.config_dir.as_ref().map(|d| d.join("configurations"))
    }

    /// The path as it is stored. `~/` only on Unix, as for a kubeconfig.
    fn shown(&self, file: &Path) -> String {
        match self.home.as_ref().and_then(|h| file.strip_prefix(h).ok()) {
            Some(rest) if cfg!(unix) && !rest.as_os_str().is_empty() => format!("~/{}", rest.display()),
            _ => file.display().to_string(),
        }
    }
}

/// Which files were read and when: the name, the modification time and the size of what was looked at.
type Stamp = Vec<(String, SystemTime, u64)>;

/// What was read of the files.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Read {
    stamp: Stamp,
    projects: Vec<GcpProject>,
    left_out: usize,
    problem: Option<FileProblem>,
}

/// What the layer remembers about projects; nothing of it is stored.
#[derive(Default)]
pub struct GcpState {
    setup: OnceLock<GcpSetup>,
    read: Mutex<Option<Read>>,
    discovering: tokio::sync::Mutex<()>,
}

/// `gcloud ... --project <id>`: how a command for the project is written (the option belongs to every command).
pub fn gcp_for(project: &str) -> String {
    shown_command("gcloud", &["...".to_string(), "--project".to_string(), project.to_string()])
}

/// What the person runs when the login has expired. `None` for a service account: its key is the person's.
pub fn login_command(login: Option<&str>) -> Option<String> {
    (login != Some("service_principal")).then(|| "gcloud auth login".to_string())
}

/// What a failure of `gcloud` says to a person and an agent. `login_command`: what the person runs, when there is such a command.
pub fn gcp_message(t: &Trouble, project: &str, login_command: Option<&str>) -> String {
    match t {
        Trouble::ToolMissing => "the gcloud CLI is not installed on this core, or not in the core's PATH".into(),
        Trouble::LoginExpired => match login_command {
            Some(c) => format!("the login for the project {project} has expired or was never made; the person has to log in again with: {c}. PartnerIT never starts the login"),
            None => format!("the credentials for the project {project} have expired or are not there; the person has to sign in again. PartnerIT never starts the login"),
        },
        Trouble::NeedsPerson => format!("gcloud waits for a person (a code or a browser) for the project {project}; the person has to run a gcloud command with it once"),
        Trouble::Unreachable => "Google Cloud does not answer from this core".into(),
        Trouble::NotReadable => format!("the login for the project {project} may not read it"),
        Trouble::NotFound => format!("the project {project} or the object does not exist"),
        Trouble::Failed(m) => m.clone(),
    }
}

/// What the output of a `gcloud` command says about its failure; `None` when it succeeded. `first`: nothing of this project has
/// answered yet, so a command that is still running at its time limit waits for a person.
///
/// Only fixed sentences are kept, and of an error of a service only its status: the text of an error names accounts, projects
/// and roles.
pub(crate) fn gcp_trouble_of(o: &LocalOutput, first: bool) -> Option<Trouble> {
    if o.timed_out {
        return Some(if first { Trouble::NeedsPerson } else { Trouble::Failed("gcloud gave no answer within its time limit".into()) });
    }
    if o.exit_code == Some(0) {
        return None;
    }
    let all = &o.stderr;
    let has = |list: &[&str]| list.iter().any(|t| all.contains(t));
    Some(if has(&[
        "gcloud auth login",
        "gcloud auth application-default login",
        "Reauthentication required",
        "Reauthentication failed",
        "invalid_grant",
        "do not currently have an active account",
        "does not have any valid credentials",
        "problem refreshing your current auth tokens",
        "Your credentials are no longer valid",
        "credentials are invalid",
    ]) {
        Trouble::LoginExpired
    } else if has(&["Go to the following link in your browser", "Enter authorization code", "Enter verification code", "Enter the code"]) {
        Trouble::NeedsPerson
    } else if has(&["SERVICE_DISABLED", "has not been used in project", "API [", "is not enabled"]) {
        // Before the permission: the answer of a disabled API says PERMISSION_DENIED as well.
        Trouble::Failed("an API that the command needs is not enabled in the project".into())
    } else if has(&["PERMISSION_DENIED", "does not have permission", "Permission denied", "Required '", "(403)", "403 Forbidden", "HTTPError 403"]) {
        Trouble::NotReadable
    } else if has(&["NOT_FOUND", "was not found", "Could not find", "does not exist", "(404)"]) {
        Trouble::NotFound
    } else if has(&["Unable to connect", "Connection refused", "Name or service not known", "Temporary failure in name resolution", "ServerNotFoundError", "ConnectionError", "Max retries exceeded", "Network is unreachable", "timed out", "getaddrinfo failed"]) {
        Trouble::Unreachable
    } else if has(&["RESOURCE_EXHAUSTED", "Quota exceeded", "(429)", "rateLimitExceeded"]) {
        Trouble::Failed("Google Cloud asked to slow down; try again later".into())
    } else {
        Trouble::Failed(match o.exit_code {
            Some(c) => format!("gcloud ended with exit code {c}"),
            None => "gcloud was ended by a signal".into(),
        })
    })
}

impl KnowledgeLayer {
    /// Gives the layer its `gcloud` and its configurations. Until then nothing of Google Cloud is discovered, checked or
    /// collected. Set once.
    pub fn set_gcp(&self, setup: GcpSetup) {
        let _ = self.gcp.setup.set(setup);
    }

    pub fn has_gcp(&self) -> bool {
        self.gcp_setup().is_some()
    }

    pub(crate) fn gcp_setup(&self) -> Option<&GcpSetup> {
        self.gcp.setup.get()
    }

    /// The names, times and sizes of `active_config` and the configuration files, without opening them.
    fn gcp_stamp(setup: &GcpSetup) -> Stamp {
        let mut stamp = Stamp::new();
        let mut add = |name: String, path: &Path| {
            // A link is no file here: it could lead to a file that this reader must not open.
            if let Some(m) = std::fs::symlink_metadata(path).ok().filter(|m| m.is_file()) {
                stamp.push((name, m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len()));
            }
        };
        if let Some(d) = &setup.config_dir {
            add("active_config".into(), &d.join("active_config"));
        }
        if let Some(dir) = setup.configurations() {
            let mut names: Vec<String> = std::fs::read_dir(&dir).map(|r| r.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.starts_with("config_")).collect()).unwrap_or_default();
            names.sort();
            for n in names.into_iter().take(gcp_kb::MAX_CONFIGURATIONS * 2) {
                add(n.clone(), &dir.join(&n));
            }
        }
        stamp
    }

    /// Whether the configurations changed since they were read, or were not read yet. Looks only at names, times and sizes.
    pub(crate) fn gcp_files_changed(&self) -> bool {
        let Some(setup) = self.gcp_setup() else { return false };
        let stamp = Self::gcp_stamp(setup);
        held(&self.gcp.read).as_ref().is_none_or(|r| r.stamp != stamp)
    }

    /// Reads the configurations when they changed since the last time, and brings the bindings in step with them. Contacts
    /// nothing and starts nothing.
    pub(crate) async fn discover_gcp_files(&self) {
        let Some(setup) = self.gcp_setup() else { return };
        let one = self.gcp.discovering.lock().await;
        let stamp = Self::gcp_stamp(setup);
        if held(&self.gcp.read).as_ref().is_none_or(|r| r.stamp != stamp) {
            let shown = setup.configurations().map(|d| setup.shown(&d)).unwrap_or_default();
            let mut read = Read { stamp, projects: Vec::new(), left_out: 0, problem: None };
            let mut files: Vec<(String, String)> = Vec::new();
            let mut unreadable = false;
            for (file, _, size) in &read.stamp {
                let Some(name) = file.strip_prefix("config_") else { continue };
                let Some(dir) = setup.configurations() else { continue };
                if *size > MAX_FILE {
                    unreadable = true;
                    continue;
                }
                match std::fs::read_to_string(dir.join(file)) {
                    Ok(t) => files.push((name.to_string(), t)),
                    Err(_) => unreadable = true,
                }
            }
            let active = setup
                .active
                .clone()
                .or_else(|| {
                    let d = setup.config_dir.as_ref()?;
                    // The file is one short word; anything larger is not an `active_config`.
                    let t = std::fs::read_to_string(d.join("active_config")).ok().filter(|t| t.len() <= 256)?;
                    Some(t.trim().to_string()).filter(|n| gcp_kb::configuration_name(n))
                })
                .unwrap_or_else(|| "default".into());
            let (projects, left_out) = gcp_kb::projects_of(&files, &active);
            (read.projects, read.left_out) = (projects, left_out);
            // Not the system's message: it can quote the path.
            if unreadable {
                read.problem = Some(FileProblem { config: shown, state: "unreadable", message: "a configuration of gcloud cannot be read".into() });
            }
            *held(&self.gcp.read) = Some(read);
        }
        for a in self.accounts().iter().filter(|a| a.provider == Some(Provider::Gcp)) {
            self.follow_projects(a);
        }
        drop(one);
    }

    /// The bindings of one account against the configurations as they were read: a project that left them loses its binding.
    fn follow_projects(&self, account: &Host) {
        let mut changed = false;
        for e in self.own_profile_bindings(account, false) {
            let Some(b) = &e.binding else { continue };
            let Some(id) = &b.profile else { continue };
            let there = {
                let read = held(&self.gcp.read);
                let Some(r) = read.as_ref().filter(|r| r.problem.is_none()) else { continue };
                r.projects.iter().any(|p| p.id == *id)
            };
            if !there {
                changed |= self.kb.binding_gone(&account.id, "cloud", &e.id).unwrap_or(false);
            }
        }
        if changed {
            self.write_documents(account);
        }
    }

    /// The projects found by the last discovery and what each is linked to. From memory.
    pub(crate) fn gcp_profiles(&self) -> Profiles {
        let Some(setup) = self.gcp_setup() else { return Profiles::default() };
        let linked: Vec<_> = self.linked_profiles().into_iter().filter(|l| l.provider == "gcp").collect();
        let config = setup.configurations().map(|d| setup.shown(&d)).unwrap_or_default();
        let read = held(&self.gcp.read);
        let Some(r) = read.as_ref() else { return Profiles::default() };
        Profiles {
            profiles: r
                .projects
                .iter()
                .map(|p| {
                    let l = linked.iter().find(|l| l.profile == p.id);
                    ProfileView {
                        provider: "gcp",
                        config: config.clone(),
                        profile: p.id.clone(),
                        // The configuration that names the project, the active one first.
                        label: p.configurations.first().map(|c| clean(c)),
                        other_names: p.configurations.iter().skip(1).map(|c| clean(c)).collect(),
                        disabled: false,
                        default: p.default,
                        region: p.region.clone(),
                        login: p.login,
                        account: None,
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

    /// The projects of the last discovery that fit `pick`, in the shape of a profile.
    pub(crate) fn found_projects(&self, pick: impl Fn(&GcpProject) -> bool) -> Vec<Named> {
        let Some(setup) = self.gcp_setup() else { return Vec::new() };
        let config = setup.configurations().map(|d| setup.shown(&d)).unwrap_or_default();
        held(&self.gcp.read)
            .as_ref()
            .map(|r| {
                r.projects
                    .iter()
                    .filter(|p| pick(p))
                    .map(|p| Named {
                        provider: Provider::Gcp,
                        config: config.clone(),
                        profile: partnerit_kb::AwsProfile { name: p.id.clone(), region: None, login: p.login, account: None, role: None },
                        label: p.configurations.first().cloned(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}
