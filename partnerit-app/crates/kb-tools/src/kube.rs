//! The Kubernetes contexts of this core: where they are found, which of them are linked to a cluster of the registry,
//! and how a `kubectl` command of PartnerIT runs (job-iwj4.4; design `cloud-systems`, sections 5 and 7).
//!
//! # Binding
//!
//! A *binding* is one context of one configuration file on this core that reaches one cluster record. It is an access
//! entry of the record (`access.k8s[<id>]...`, [`partnerit_kb::AccessBinding`]). It holds names, the server's address and
//! what the last check found, never the content of the file.
//!
//! # Discovery contacts nothing
//!
//! [`KnowledgeLayer::discover_contexts`] reads the files in `KUBECONFIG`, `~/.kube/config` and the file of every binding,
//! through `kubectl config view` and only the named fields. It runs when the core starts, when an agent is launched
//! and on request, and a file that has not changed is not read again. It compares the server of each linked context with the
//! stored one, so a context that was pointed at another cluster is noticed without contacting either:
//! - another server: the state `moved`, until a live check has passed ([`crate::kube_check`]);
//! - the context is no longer in the file: the binding is gone; a live check follows a renamed context.
//!
//! # States of a binding
//!
//! | State | Meaning | Reached by |
//! |---|---|---|
//! | `ok` | the last check found this cluster | a live check; a `moved` context whose server is the checked one again |
//! | `moved` | the file names another server than the checked one | discovery |
//! | `ambiguous` | the registry cannot tell whether it is this cluster; the person decides | a live check |
//! | `login_expired` | the API server or a credential plugin asks for a new login | a live check |
//! | `needs_person` | a credential plugin waits for input or a browser | a live check |
//! | `unreachable` | the API server does not answer | a live check |
//! | `tool_missing` | there is no `kubectl` on this core; nothing was contacted | a live check |
//! | `failed` | another error, named in the result of the check | a live check |
//!
//! None of them is an error of PartnerIT, and none blocks the start of an agent: discovery runs beside it.
//!
//! # Nothing runs without [`KnowledgeLayer::set_kube`]
//!
//! The layer knows no configuration file until the core gives it one, so a test never reads the person's own.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use partnerit_audit::{Context, Event};
use partnerit_kb::{kubernetes as k8s, rights_in_scopes, AccessEntry, BindingInput, KubeContext, PlacementScope};
use partnerit_systems::{Host, RecordKind, System, View};
use serde::Serialize;
use serde_json::json;

use crate::collect::Caller;
use crate::layer::{clean, KnowledgeLayer};
use crate::local::{shown_command, Limits, LocalOutput, LocalProgram, StartError, LOCAL_COMMAND_KIND};

/// The `kubectl` of the core and its configuration files.
#[derive(Debug, Clone)]
pub struct KubeSetup {
    pub program: LocalProgram,
    /// The files searched for contexts, absolute. Those that do not exist are not an error.
    pub files: Vec<PathBuf>,
    /// A path below it is stored and shown as `~/...`.
    pub home: Option<PathBuf>,
    /// The file `kubectl` uses when a command names none; commands for an agent name every other one.
    pub default_file: Option<PathBuf>,
}

impl KubeSetup {
    /// From the environment of the core (`get`). `KUBECONFIG` is split as the system splits a path list; its relative
    /// entries are left out, because they mean another file in every directory.
    pub fn from_env(get: impl Fn(&str) -> Option<OsString>) -> KubeSetup {
        let var = |k: &str| get(k).filter(|v| !v.is_empty());
        let home = var("HOME").or_else(|| if cfg!(windows) { var("USERPROFILE") } else { None }).map(PathBuf::from);
        let own = home.as_ref().map(|h| h.join(".kube").join("config"));
        let named: Vec<PathBuf> = var("KUBECONFIG").map(|v| std::env::split_paths(&v).filter(|p| p.is_absolute()).collect()).unwrap_or_default();
        let default_file = if named.is_empty() { own.clone() } else { Some(named[0].clone()).filter(|_| named.len() == 1) };
        let mut files = named;
        files.extend(own);
        let mut seen = std::collections::HashSet::new();
        files.retain(|f| seen.insert(f.clone()));
        KubeSetup { program: LocalProgram { program: "kubectl".into(), env: k8s::KUBECTL_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect(), directory: home.clone() }, files, home, default_file }
    }

    /// The path as it is stored. `~/` only on Unix: no Windows shell gives a program the expanded path.
    pub(crate) fn shown(&self, file: &Path) -> String {
        match self.home.as_ref().and_then(|h| file.strip_prefix(h).ok()) {
            Some(rest) if cfg!(unix) && !rest.as_os_str().is_empty() => format!("~/{}", rest.display()),
            _ => file.display().to_string(),
        }
    }

    /// The absolute path of a stored or given one; `None` for a relative one.
    fn path_of(&self, shown: &str) -> Option<PathBuf> {
        match shown.strip_prefix("~/") {
            Some(rest) => self.home.as_ref().map(|h| h.join(rest)),
            None => Some(PathBuf::from(shown)).filter(|p| p.is_absolute()),
        }
    }
}

/// Who asked for a check or a collection; the audit records say it.
#[derive(Debug, Clone, Copy)]
pub enum Asker<'a> {
    /// The core by itself: the discovery at its start and at the launch of an agent.
    Core,
    Agent(&'a Caller),
    /// The person, in the window.
    Person,
}

impl Asker<'_> {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Asker::Core => "core",
            Asker::Agent(_) => "agent",
            Asker::Person => "person",
        }
    }
}

/// A context in use: its file, its name and what the file says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    /// The path as stored (`~/.kube/config`).
    pub config: String,
    pub context: KubeContext,
}

impl Named {
    fn key(&self) -> String {
        format!("{}\0{}\0{}", self.config, self.context.name, self.context.server.as_deref().unwrap_or(""))
    }
}

/// Why a command gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trouble {
    ToolMissing,
    LoginExpired,
    NeedsPerson,
    Unreachable,
    /// The account may not read this. It concerns one command, not the context.
    NotReadable,
    /// The object does not exist.
    NotFound,
    /// Another error: `kubectl`'s own message, checked for secrets.
    Failed(String),
}

impl Trouble {
    /// The state of a binding whose check met it.
    pub fn state(&self) -> &'static str {
        match self {
            Trouble::ToolMissing => "tool_missing",
            Trouble::LoginExpired => "login_expired",
            Trouble::NeedsPerson => "needs_person",
            Trouble::Unreachable => "unreachable",
            Trouble::NotReadable | Trouble::NotFound | Trouble::Failed(_) => "failed",
        }
    }

    /// For an agent and the person.
    pub fn message(&self) -> String {
        match self {
            Trouble::ToolMissing => "kubectl is not installed on this core, or not in the core's PATH".into(),
            Trouble::LoginExpired => "the login of this context has expired or is not accepted; the person has to log in again".into(),
            Trouble::NeedsPerson => "the credential plugin of this context waits for input or a browser; the person has to run a kubectl command with this context once".into(),
            Trouble::Unreachable => "the API server does not answer from this core".into(),
            Trouble::NotReadable => "the account of this context may not read it".into(),
            Trouble::NotFound => "it does not exist in the cluster".into(),
            Trouble::Failed(m) => m.clone(),
        }
    }

    /// Whether every further command of the run would meet it too.
    pub(crate) fn ends_the_run(&self) -> bool {
        matches!(self, Trouble::ToolMissing | Trouble::LoginExpired | Trouble::NeedsPerson | Trouble::Unreachable)
    }
}

/// What the output of a command says about its failure; `None` when it succeeded. `first`: nothing of this context has
/// answered yet, so a command that is still running at its time limit waits for a person (its request has a shorter limit of
/// its own, see [`k8s::Reach::version`]).
///
/// Standard error also carries what a credential plugin printed, for example an address and a code for a login. Only the
/// line `kubectl` wrote itself is ever kept; the rest is compared with known texts and dropped.
pub(crate) fn trouble_of(o: &LocalOutput, first: bool) -> Option<Trouble> {
    if o.timed_out {
        return Some(if first { Trouble::NeedsPerson } else { Trouble::Failed("kubectl gave no answer within its time limit".into()) });
    }
    if o.exit_code == Some(0) {
        return None;
    }
    let own = ["error: ", "Error from server", "Unable to connect to the server", "The connection to the server"];
    let Some(line) = o.stderr.lines().map(str::trim).find(|l| own.iter().any(|p| l.starts_with(p))) else {
        return Some(Trouble::Failed(match o.exit_code {
            Some(c) => format!("kubectl ended with exit code {c}"),
            None => "kubectl was ended by a signal".into(),
        }));
    };
    let has = |list: &[&str]| list.iter().any(|t| line.contains(t));
    let plugin = line.contains("getting credentials");
    // The AWS CLI's two texts and the OAuth 2 error code for a refresh token that no longer counts.
    let expired = ["SSO session associated with this profile has expired", "Token has expired and refresh failed", "invalid_grant"];
    Some(if has(&["Unauthorized", "asked for the client to provide credentials", "You must be logged in"]) || (plugin && expired.iter().any(|t| o.stderr.contains(t))) {
        Trouble::LoginExpired
    } else if plugin && line.contains("interactive mode") {
        Trouble::NeedsPerson
    } else if plugin {
        Trouble::Failed(short(line))
    } else if line.contains("(Forbidden)") {
        Trouble::NotReadable
    } else if line.contains("(NotFound)") || line.contains("the server doesn't have a resource type") {
        // A kind that the cluster does not have (no Argo CD, no Flux, no Gateway API) is no more an error than an object that is not there.
        Trouble::NotFound
    } else if has(&["x509", "tls:"]) {
        Trouble::Failed(short(line))
    } else if has(&["The connection to the server", "Unable to connect to the server", "(ServiceUnavailable)", "(Timeout)", "context deadline exceeded", "Client.Timeout", "connection refused", "no route to host", "i/o timeout"]) {
        Trouble::Unreachable
    } else {
        Trouble::Failed(short(line))
    })
}

fn short(line: &str) -> String {
    let l: String = clean(line).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let cut: String = l.chars().take(240).collect();
    if cut.len() < l.len() {
        format!("{cut}…")
    } else {
        cut
    }
}

/// A file that could not be searched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileProblem {
    pub config: String,
    /// `tool_missing` or `unreadable`.
    pub state: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileState {
    /// The time of the last change and the size when it was read; `None` when the file does not exist.
    stamp: Option<(SystemTime, u64)>,
    contexts: Vec<KubeContext>,
    left_out: usize,
    problem: Option<FileProblem>,
}

/// What the layer remembers about contexts; nothing of it is stored.
#[derive(Default)]
pub struct KubeState {
    setup: OnceLock<KubeSetup>,
    files: Mutex<BTreeMap<String, FileState>>,
    discovering: tokio::sync::Mutex<()>,
    /// One check or collection at a time per cluster.
    running: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// When a check of a context last ended without a confirmed cluster, by file, context and server.
    failed: Mutex<HashMap<String, Instant>>,
}

/// The time of the last change and the size of a file; `None` when it does not exist.
fn stamp_of(path: &Path) -> Option<(SystemTime, u64)> {
    std::fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len()))
}

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A context of this core, linked or not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContextView {
    pub config: String,
    pub context: String,
    pub namespace: Option<String>,
    pub server: Option<String>,
    /// The current context of its file. No command relies on it.
    pub current: bool,
    /// The cluster record it reaches.
    pub record: Option<String>,
    pub binding: Option<String>,
    pub state: Option<String>,
}

/// The contexts of this core and the files that could not be searched.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Contexts {
    pub contexts: Vec<ContextView>,
    pub problems: Vec<FileProblem>,
    /// Contexts whose name cannot be shown (control characters, or it looks like a secret).
    pub left_out: usize,
}

/// A system a linked cluster belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkedSystem {
    pub id: String,
    pub name: String,
    pub prefix: String,
    /// Empty: the whole cluster.
    pub namespaces: Vec<String>,
}

/// A context of this core that reaches a cluster record. From memory, without a command: for the index, the digest, the
/// correction of a command and the guards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkedContext {
    pub record: String,
    pub label: String,
    pub binding: String,
    pub config: String,
    pub context: String,
    pub server: Option<String>,
    /// How a command for it starts: `kubectl --context prod`, with `--kubeconfig` when `kubectl` would not read the file by
    /// itself.
    pub command: String,
    /// See the module; `None` only when the person wrote the entry and no check has run.
    pub state: Option<String>,
    pub verified_at: Option<String>,
    pub identity: Option<String>,
    /// For a reader of one system reduce it with [`partnerit_kb::rights_in_scope`].
    pub rights: Option<String>,
    pub client_version: Option<String>,
    pub systems: Vec<LinkedSystem>,
    /// The person's confirmed mark on the record.
    pub production: bool,
}

/// A command of one run of `kubectl`, for the list of a collection.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommandRun {
    pub command: String,
    /// `ok` or the trouble it met.
    pub outcome: &'static str,
    pub seconds: f64,
}

/// One `kubectl` command as it ended.
pub(crate) struct Answer {
    /// Empty when nothing ran.
    pub out: LocalOutput,
    pub trouble: Option<Trouble>,
    pub run: CommandRun,
}

impl Answer {
    /// The output, when the command succeeded.
    pub fn text(self) -> Result<String, Trouble> {
        match self.trouble {
            Some(t) => Err(t),
            None => Ok(self.out.stdout),
        }
    }
}

impl KnowledgeLayer {
    /// Gives the layer its `kubectl` and its files. Until then nothing is discovered, checked or collected. Set once.
    pub fn set_kube(&self, setup: KubeSetup) {
        let _ = self.kube.setup.set(setup);
    }

    pub fn has_kube(&self) -> bool {
        self.kube_setup().is_some()
    }

    pub(crate) fn kube_setup(&self) -> Option<&KubeSetup> {
        self.kube.setup.get()
    }

    pub(crate) fn cluster_lock(&self, record: &str) -> Arc<tokio::sync::Mutex<()>> {
        held(&self.kube.running).entry(record.to_string()).or_default().clone()
    }

    /// How long ago a check of this context at this server last ended without a confirmed cluster, since the core started.
    pub(crate) fn last_failure(&self, c: &Named) -> Option<Duration> {
        held(&self.kube.failed).get(&c.key()).map(Instant::elapsed)
    }

    pub(crate) fn failed_now(&self, c: &Named) {
        held(&self.kube.failed).insert(c.key(), Instant::now());
    }

    /// Runs one `kubectl` command and records it. `collector` gives the limits and is the label of the record; `record` is
    /// the cluster, when it is known.
    pub(crate) async fn kubectl(&self, by: Asker<'_>, record: Option<&Host>, collector: &str, args: &[String], most: Duration, first: bool) -> Answer {
        let setup = self.kube_setup();
        let def = partnerit_kb::cluster_collector(collector);
        let limits = Limits { time: most.min(Duration::from_secs(def.map_or(10, |c| u64::from(c.timeout_secs)))), output: def.map_or(16 * 1024, |c| c.max_output_bytes) };
        let name = setup.map(|s| s.program.name()).unwrap_or_else(|| "kubectl".into());
        let command = shown_command(&name, args);
        let nothing = |t: Trouble| Answer { out: LocalOutput::default(), run: CommandRun { command: command.clone(), outcome: t.state(), seconds: 0.0 }, trouble: Some(t) };
        let Some(setup) = setup else { return nothing(Trouble::ToolMissing) };
        let out = match setup.program.run(args, limits).await {
            Ok(o) => o,
            // Nothing ran, so there is nothing to record.
            Err(StartError::NotFound) => return nothing(Trouble::ToolMissing),
            Err(StartError::Failed(why)) => return nothing(Trouble::Failed(format!("kubectl could not be started: {why}"))),
        };
        let trouble = trouble_of(&out, first);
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

    /// The conversation and the call of the agent that asked.
    pub(crate) fn asked_by(by: Asker<'_>) -> (Option<partnerit_identity::ConversationId>, Option<&str>) {
        match by {
            Asker::Agent(c) => (Some(c.conversation.clone()), Some(c.call_id.as_str())),
            _ => (None, None),
        }
    }

    pub(crate) fn user_id(&self) -> Option<String> {
        self.ssh().and_then(|m| m.settings().user_id.clone())
    }

    /// The bindings of this core on a cluster record. `gone`: those whose context left the file instead of the current ones.
    /// What the person retired is in neither list, and neither is an entry whose context or file rests on an agent's fact or on
    /// another core's: no check of this core and no person said that this context reaches the cluster.
    pub(crate) fn own_bindings(&self, record: &Host, gone: bool) -> Vec<AccessEntry> {
        let Some(core) = self.core.get() else { return Vec::new() };
        let mine = format!("({})", core.instance);
        let mut list = self.kb.access_entries(&record.id, &record.systems, false);
        list.retain(|e| e.protocol == "k8s" && e.outdated.is_some() == gone && e.binding.as_ref().is_some_and(|b| b.core.as_deref().is_some_and(|c| c.ends_with(&mine)) && b.context.is_some() && b.config.is_some()) && e.settled(&["core", "config", "context"]));
        list
    }

    /// Whether the person knows this configuration file: it is one the core searches, or a context of it is linked. `kubectl`
    /// runs the credential plugin a file names, so a file that only an agent named is not used.
    pub(crate) fn known_config(&self, config: &str) -> bool {
        let Some(setup) = self.kube_setup() else { return false };
        let Some(path) = setup.path_of(config) else { return false };
        setup.files.contains(&path) || self.clusters().iter().flat_map(|c| self.own_bindings(c, false)).any(|e| e.binding.and_then(|b| b.config).and_then(|c| setup.path_of(&c)).is_some_and(|p| p == path))
    }

    /// Every cluster of the registry, for the application's own work and the person; an agent gets [`Self::clusters_in`].
    pub(crate) fn clusters(&self) -> Vec<Host> {
        self.registry().hosts().into_iter().filter(|h| h.kind == RecordKind::Cluster).collect()
    }

    pub(crate) fn clusters_in(&self, view: &View) -> Vec<Host> {
        view.hosts().into_iter().filter(|h| h.kind == RecordKind::Cluster).collect()
    }

    /// Whether a configuration file changed since it was read, or was not read yet. Looks only at the time and the size.
    pub(crate) fn kube_files_changed(&self) -> bool {
        let Some(setup) = self.kube_setup() else { return false };
        let files = held(&self.kube.files);
        let new = setup.files.iter().any(|f| !files.contains_key(&setup.shown(f)));
        new || files.iter().any(|(shown, state)| setup.path_of(shown).is_some_and(|p| stamp_of(&p) != state.stamp))
    }

    /// Reads the configuration files that changed since the last time, and brings the bindings in step with them (see the
    /// module). Contacts no cluster.
    pub async fn discover_contexts(&self, by: Asker<'_>) -> Contexts {
        self.discover_also(by, None).await
    }

    /// [`KnowledgeLayer::discover_contexts`] with one more file (absolute or `~/...`), which the person named, or an agent when it is
    /// a [`Self::known_config`].
    pub(crate) async fn discover_also(&self, by: Asker<'_>, also: Option<&str>) -> Contexts {
        let Some(setup) = self.kube_setup() else { return Contexts::default() };
        let one = self.kube.discovering.lock().await;
        let clusters = self.clusters();
        let mut wanted: BTreeMap<String, PathBuf> = setup.files.iter().map(|f| (setup.shown(f), f.clone())).collect();
        let bound = clusters.iter().flat_map(|c| self.own_bindings(c, false)).filter_map(|e| e.binding.and_then(|b| b.config));
        wanted.extend(bound.chain(also.map(str::to_string)).filter_map(|s| setup.path_of(&s).map(|p| (setup.shown(&p), p))));
        // A file that was named once for a context that was not linked in the end is not searched for ever.
        held(&self.kube.files).retain(|k, _| wanted.contains_key(k));
        for (shown, path) in wanted {
            let stamp = stamp_of(&path);
            let known = held(&self.kube.files).get(&shown).cloned();
            // Without `kubectl` the file was not read; it may be installed by now.
            if known.as_ref().is_some_and(|k| k.stamp == stamp && k.problem.as_ref().is_none_or(|p| p.state != "tool_missing")) {
                continue;
            }
            let mut state = FileState { stamp, contexts: Vec::new(), left_out: 0, problem: None };
            if stamp.is_some() {
                let answer = self.kubectl(by, None, k8s::K8S_CONFIG, &k8s::config_args(&path.display().to_string()), Duration::MAX, false).await;
                match answer.text() {
                    Ok(text) => (state.contexts, state.left_out) = k8s::parse_contexts(&text),
                    Err(Trouble::ToolMissing) => state.problem = Some(FileProblem { config: shown.clone(), state: "tool_missing", message: Trouble::ToolMissing.message() }),
                    // Not kubectl's message: it can quote the file.
                    _ => state.problem = Some(FileProblem { config: shown.clone(), state: "unreadable", message: "kubectl cannot read this file as a kubeconfig".into() }),
                }
            }
            held(&self.kube.files).insert(shown, state);
        }
        for c in &clusters {
            self.follow_files(c);
        }
        drop(one);
        self.contexts()
    }

    /// The bindings of one cluster against the files as they were read.
    fn follow_files(&self, cluster: &Host) {
        let mut changed = false;
        for e in self.own_bindings(cluster, false) {
            let Some(b) = &e.binding else { continue };
            let (Some(config), Some(name)) = (&b.config, &b.context) else { continue };
            let found = {
                let files = held(&self.kube.files);
                let Some(file) = files.get(config).filter(|f| f.problem.is_none()) else { continue };
                file.contexts.iter().find(|c| c.name == *name).map(|c| c.server.clone())
            };
            let state = match found {
                None => {
                    changed |= self.kb.binding_gone(&cluster.id, "k8s", &e.id).unwrap_or(false);
                    continue;
                }
                // An entry that was never checked has no server to compare with, and one that the registry cannot tell is
                // not to be trusted whatever the file says: only a live check ends that state.
                Some(_) if b.server.is_none() || b.state.as_deref() == Some("ambiguous") => continue,
                Some(server) if server != b.server => "moved",
                Some(_) if b.state.as_deref() == Some("moved") => "ok",
                Some(_) => continue,
            };
            changed |= self.write_binding(cluster, config, name, BindingInput { state: Some(state.into()), command: "kubectl config view".into(), ..BindingInput::default() });
        }
        if changed {
            self.write_documents(cluster);
        }
    }

    /// Writes what is known about a context of this core; whether something was new.
    pub(crate) fn write_binding(&self, cluster: &Host, config: &str, context: &str, input: BindingInput) -> bool {
        let (core, _) = self.core_label();
        match self.kb.record_binding(&cluster.id, &BindingInput { protocol: "k8s".into(), core, config: config.into(), name: context.into(), ..input }, None) {
            Ok(o) => {
                if !o.refused.is_empty() {
                    eprintln!("[PartnerIT] the context of the cluster {} was recorded without: {}", cluster.short_id(), o.refused.join(", "));
                }
                o.written > 0
            }
            Err(e) => {
                eprintln!("[PartnerIT] the context of the cluster {} could not be recorded: {e}", cluster.short_id());
                false
            }
        }
    }

    /// The contexts found by the last discovery and what each is linked to. From memory.
    pub fn contexts(&self) -> Contexts {
        let linked = self.linked_contexts();
        let files = held(&self.kube.files);
        let mut out = Contexts::default();
        for (config, f) in files.iter() {
            out.left_out += f.left_out;
            out.problems.extend(f.problem.clone());
            out.contexts.extend(f.contexts.iter().map(|c| {
                let l = linked.iter().find(|l| l.config == *config && l.context == c.name);
                ContextView { config: config.clone(), context: c.name.clone(), namespace: c.namespace.clone(), server: c.server.clone(), current: c.current, record: l.map(|l| l.record.clone()), binding: l.map(|l| l.binding.clone()), state: l.and_then(|l| l.state.clone()) }
            }));
        }
        out
    }

    /// [`KnowledgeLayer::contexts`] for the one who asks: a context of a cluster outside the view is neither listed nor counted.
    pub(crate) fn contexts_in(&self, view: &View) -> Contexts {
        let mut all = self.contexts();
        if view.workspace().is_some() {
            all.contexts.retain(|c| c.record.as_ref().is_none_or(|r| view.standing(r).is_some()));
        }
        all
    }

    /// The contexts of the last discovery that fit `pick`.
    pub(crate) fn found_contexts(&self, pick: impl Fn(&str, &KubeContext) -> bool) -> Vec<Named> {
        held(&self.kube.files).iter().flat_map(|(config, f)| f.contexts.iter().map(move |c| (config, c))).filter(|(f, c)| pick(f, c)).map(|(f, c)| Named { config: f.clone(), context: c.clone() }).collect()
    }

    /// Every context of this core that is linked to a cluster, by the cluster's name. From memory, without a command. For the
    /// application's own work and the person; an agent gets [`Self::linked_contexts_in`].
    pub fn linked_contexts(&self) -> Vec<LinkedContext> {
        self.linked_contexts_in(&self.whole())
    }

    pub(crate) fn linked_contexts_in(&self, view: &View) -> Vec<LinkedContext> {
        let mut out: Vec<LinkedContext> = self.clusters_in(view).iter().flat_map(|c| self.linked_contexts_for(c, view)).collect();
        out.sort_by(|a, b| (&a.label, &a.record, &a.context).cmp(&(&b.label, &b.record, &b.context)));
        out
    }

    /// [`KnowledgeLayer::linked_contexts`] of one cluster, the one to use first.
    pub fn linked_contexts_of(&self, cluster: &Host) -> Vec<LinkedContext> {
        self.linked_contexts_for(cluster, &self.whole())
    }

    /// [`KnowledgeLayer::linked_contexts_of`] with the systems of the view. The rights name namespaces, so of a cluster that also
    /// belongs to systems outside the view only the rights in the visible systems' namespaces are left.
    pub(crate) fn linked_contexts_for(&self, cluster: &Host, view: &View) -> Vec<LinkedContext> {
        let systems: Vec<System> = self.systems_of(cluster, view);
        let partial = crate::reader::granted(view, &cluster.id) || self.shared_outside(view, cluster);
        let scopes: Vec<PlacementScope> = cluster.systems.iter().map(|s| cluster.scope(s)).collect();
        let mut entries = self.own_bindings(cluster, false);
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
                let (config, context) = (b.config?, b.context?);
                Some(LinkedContext {
                    record: cluster.id.clone(),
                    label: crate::targets::label_of(cluster),
                    binding: e.id,
                    command: self.kubectl_for(&config, &context),
                    config,
                    context,
                    server: b.server,
                    state: b.state,
                    verified_at: b.verified_at,
                    identity: b.identity,
                    rights: if partial { b.rights.map(|r| rights_in_scopes(&r, &scopes)) } else { b.rights },
                    client_version: b.client_version,
                    systems: systems.iter().map(|s| LinkedSystem { id: s.id.clone(), name: clean(&s.name), prefix: s.prefix.clone(), namespaces: cluster.scope(&s.id).namespaces }).collect(),
                    production: cluster.is_production(None),
                })
            })
            .collect()
    }

    /// `kubectl --context <name>`, with `--kubeconfig` for a file that `kubectl` does not read by itself.
    pub fn kubectl_for(&self, config: &str, context: &str) -> String {
        let default = self.kube_setup().and_then(|s| s.default_file.as_ref().map(|f| s.shown(f)));
        let mut args = Vec::new();
        if default.as_deref() != Some(config) {
            args.extend(["--kubeconfig".to_string(), config.to_string()]);
        }
        args.extend(["--context".to_string(), context.to_string()]);
        shown_command("kubectl", &args)
    }

    /// The absolute path of the file of a context.
    pub(crate) fn config_path(&self, config: &str) -> Option<String> {
        self.kube_setup()?.path_of(config).map(|p| p.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(stderr: &str) -> LocalOutput {
        LocalOutput { exit_code: Some(1), stderr: stderr.into(), ..LocalOutput::default() }
    }

    /// The texts are recorded from kubectl 1.37.3, names and addresses replaced.
    #[test]
    fn each_failure_is_told_apart() {
        use Trouble::*;
        let plugin = "Unable to connect to the server: getting credentials: exec: executable aws failed with exit code 255";
        for (text, want) in [
            ("error: You must be logged in to the server (the server has asked for the client to provide credentials)", LoginExpired),
            ("error: You must be logged in to the server (Unauthorized)", LoginExpired),
            (&*format!("The SSO session associated with this profile has expired or is otherwise invalid. To refresh this SSO session run aws sso login with the corresponding profile.\n{plugin}"), LoginExpired),
            ("Unable to connect to the server: getting credentials: exec plugin cannot support interactive mode: standard input is not a terminal", NeedsPerson),
            ("The connection to the server k8s.example.test:6443 was refused - did you specify the right host or port?", Unreachable),
            ("Unable to connect to the server: context deadline exceeded (Client.Timeout exceeded while awaiting headers)", Unreachable),
            ("Unable to connect to the server: dial tcp: lookup k8s.example.test: no such host", Unreachable),
            ("Error from server (Forbidden): namespaces is forbidden: User \"system:serviceaccount:shop:viewer\" cannot list resource \"namespaces\" in API group \"\" at the cluster scope", NotReadable),
            ("Error from server (NotFound): namespaces \"shop\" not found", NotFound),
        ] {
            assert_eq!(trouble_of(&failed(text), true), Some(want), "{text}");
        }
        for text in ["Unable to connect to the server: tls: failed to verify certificate: x509: certificate signed by unknown authority", "Unable to connect to the server: getting credentials: exec: executable no-such-plugin not found", "error: context \"nope\" does not exist", plugin] {
            assert_eq!(trouble_of(&failed(text), true), Some(Failed(text.into())));
        }
        assert_eq!(trouble_of(&LocalOutput { timed_out: true, ..failed("") }, true), Some(NeedsPerson));
        assert!(matches!(trouble_of(&LocalOutput { timed_out: true, ..failed("") }, false), Some(Failed(_))));
        assert_eq!(trouble_of(&LocalOutput { exit_code: Some(0), ..failed("Warning: something") }, true), None);
    }

    #[test]
    fn what_a_plugin_prints_is_not_kept() {
        let t = trouble_of(&failed("open https://login.example.test and enter FAKE-CODE\nfatal: FAKE-CODE"), true).unwrap();
        assert_eq!(t, Trouble::Failed("kubectl ended with exit code 1".into()));
        let t = trouble_of(&failed("enter FAKE-CODE\nUnable to connect to the server: getting credentials: exec: executable /opt/login failed with exit code 1"), true).unwrap();
        assert!(!t.message().contains("FAKE-CODE") && t.message().contains("/opt/login"));
    }

    #[cfg(unix)]
    #[test]
    fn the_files_come_from_the_environment() {
        let setup = |kubeconfig: Option<&str>| KubeSetup::from_env(|k| match k {
            "HOME" => Some("/home/ops".into()),
            "KUBECONFIG" => kubeconfig.map(Into::into),
            _ => None,
        });
        let s = setup(None);
        assert_eq!((s.files.clone(), s.default_file.clone()), (vec![PathBuf::from("/home/ops/.kube/config")], Some("/home/ops/.kube/config".into())));
        assert_eq!((s.shown(&s.files[0]), s.path_of("~/.kube/config"), s.path_of("config")), ("~/.kube/config".into(), Some("/home/ops/.kube/config".into()), None));
        let s = setup(Some("/etc/kube/a.yaml:relative:/home/ops/.kube/config:"));
        assert_eq!(s.files, [PathBuf::from("/etc/kube/a.yaml"), "/home/ops/.kube/config".into()]);
        assert_eq!(s.default_file, None, "several files: every command names its file");
        assert_eq!(setup(Some("/etc/kube/a.yaml")).default_file, Some("/etc/kube/a.yaml".into()));
        assert_eq!(setup(None).program.name(), "kubectl");
    }
}
