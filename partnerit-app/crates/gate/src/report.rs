//! The structured result of a measurement and its one-line English summary.
//!
//! The original builds Polish sentences (`summary`, `note`) in each measurement function. Here a
//! section carries typed data ([`Outcome`], [`Note`]); the window renders it through its
//! translation layer, and [`Report::summary_en`] gives the plain English line for the audit log and
//! the agent (the original's `report.summary`: section summaries joined with `; `).

use serde::Serialize;

use crate::format::{count, size};

/// The report of one hold: one section per measured (or deliberately unmeasured) fragment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub sections: Vec<Section>,
}

impl Report {
    /// The original's `summary`: every section's summary, joined with `; `.
    pub fn summary_en(&self) -> String {
        self.sections.iter().map(Section::summary_en).collect::<Vec<_>>().join("; ")
    }

    /// Distinct servers of the sections (the original's `where` in its messages).
    pub fn servers(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for s in &self.sections {
            if let Some(server) = &s.server {
                if !out.contains(server) {
                    out.push(server.clone());
                }
            }
        }
        out
    }
}

/// One fragment of the held command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Section {
    /// What is risky: the risk label (`rm -rf`, `git reset --hard`), with the origin in front for a
    /// remote command (`ssh run --force · rm -rf`).
    pub title: String,
    /// `host:directory` for a remote POSIX measurement, the host for a remote desktop.
    pub server: Option<String>,
    /// The command as the caller gave it (already redacted).
    pub command: String,
    pub outcome: Outcome,
    /// At most `LIST_MAX` items (paths, commits, migrations, lines of the PowerShell measurement).
    pub items: Vec<String>,
    /// How many more items there are beyond `items` (0 when unknown or none).
    pub more: u64,
    pub notes: Vec<Note>,
}

impl Section {
    pub fn summary_en(&self) -> String {
        self.outcome.summary_en()
    }

    /// The notes as one English text (the original had one note per section).
    pub fn notes_en(&self) -> String {
        self.notes.iter().map(Note::en).collect::<Vec<_>>().join(" ")
    }
}

/// A Windows service as the PowerShell measurement reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PsService {
    pub name: String,
    pub display_name: String,
    pub status: String,
    pub start_type: String,
    /// Running services that depend on this one.
    pub running_dependents: Vec<String>,
}

/// What the fragment would do, as far as the measurement found out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    // ---- rm ----
    /// `rm` with no path arguments.
    RemoveNoPaths,
    /// A path with a variable or substitution, or one in a place that cannot be read: not measured.
    RemoveDynamicPath { label: String },
    /// No path exists.
    RemoveNothing { targets: Vec<String> },
    /// The paths exist but contain no files.
    RemoveEmptyPaths { paths: u64 },
    /// Files (and symbolic links) that would be deleted. `capped_at` is set when counting stopped.
    RemoveFiles { files: u64, bytes: u64, capped_at: Option<u64> },
    // ---- git ----
    /// `git clean -n` failed.
    CleanDryRunFailed,
    /// Untracked paths `git clean` would delete.
    CleanPaths { paths: u64 },
    /// `git status` failed.
    NotARepository { label: String },
    /// Files whose uncommitted changes would be discarded.
    DiscardChanges { files: u64 },
    /// No local copy of the remote branch.
    ForcePushUnknownRef { reference: String },
    /// Commits on the remote branch the push would drop.
    ForcePush { reference: String, dropped: u64 },
    /// A push that deletes refs on the remote, without telling which ones.
    PushDeleteUnknown { remote: String },
    /// Refs a push deletes on the remote (`name`: the only one). `lost`: how many commits are on no other known remote branch,
    /// `None` when that is not known of every ref.
    PushDelete { remote: String, name: Option<String>, refs: u64, lost: Option<u64> },
    // ---- migrations ----
    MigrationsUnknownTool,
    /// The status command of the tool runs code of the project, so it is only named.
    MigrationsNotListed { label: String },
    // ---- PowerShell ----
    /// The risk itself, without a result (not measured, or nothing to count).
    PsRisk { label: String },
    PsNoResult { label: String },
    PsFailed { label: String },
    PsRemoveNothing,
    PsRemove { files: u64, bytes: u64, directories: u64, capped_at: Option<u64> },
    PsRegistryValues { values: u64 },
    PsServiceNotFound,
    PsServices { label: String, services: Vec<PsService> },
    PsComputer { label: String, name: String, boot: Option<String>, sessions: u64 },
    // ---- clusters and clouds (job-iwj4.2, the port's own) ----
    /// A dangerous command of `kubectl`, `helm`, `aws`, … (`effect`: [`partnerit_classify::cloud::CloudEffect::name`]).
    /// The items are the objects that the command line names; of a `kubectl` command that was measured (`measured`), those that the
    /// cluster names.
    Cloud {
        label: String,
        effect: String,
        /// The known cluster it acts on, with what it names there: `namespace shop on prod-eu (system Web shop)`
        /// ([`crate::measure::name_clusters`]).
        #[serde(skip_serializing_if = "Option::is_none")]
        place: Option<String>,
        /// What the cluster answered (job-yi5c).
        #[serde(skip_serializing_if = "Option::is_none")]
        measured: Option<CloudCount>,
    },
    // ---- general ----
    /// The directory of the command does not exist.
    DirectoryNotFound { label: String, dir: String },
    /// The directory is not told by the line: `cd -`, or `-` from `partnerit_classify::indirect`.
    CdDash { label: String },
    /// A command held only because it was forced, without a measurement rule.
    Forced,
    /// Over the `MEASURE_MAX` budget.
    TooManyFragments { title: String },
    /// The measurement could not run (the note says why).
    Failed { title: String },
    /// Text typed into a session or a desktop action: no measurement exists.
    Unmeasured { action: UnmeasuredAction, labels: Vec<String> },
}

/// What an unmeasured fragment does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmeasuredAction {
    /// Text typed into a terminal session as it is.
    TypeIntoTerminal,
    /// Text typed into the active window of a remote desktop.
    TypeIntoDesktop,
    ClickElement,
    SendKeys,
    /// The same three actions and a dialog answer in a web session (`partnerit-web-tools`): the origin is the section's
    /// `server`, so the summary names a web page, not a remote desktop.
    TypeIntoWebPage,
    ClickWebElement,
    SendWebKeys,
    AnswerWebDialog,
    /// Any other forced action.
    Other,
}

impl Outcome {
    /// The English summary (the original's `summary`, translated).
    pub fn summary_en(&self) -> String {
        match self {
            Outcome::RemoveNoPaths => "rm without paths".into(),
            Outcome::RemoveDynamicPath { label } => format!("{label}: cannot be measured"),
            Outcome::RemoveNothing { targets } => format!("delete nothing: no file matches {}", targets.join(" ")),
            Outcome::RemoveEmptyPaths { paths } => format!("delete {} with no files inside", count(*paths, "path", "paths")),
            Outcome::RemoveFiles { files, bytes, capped_at } => {
                let n = match capped_at {
                    Some(limit) => format!("more than {limit} files"),
                    None => count(*files, "file", "files"),
                };
                format!("delete {n} (about {})", size(*bytes))
            }
            Outcome::CleanDryRunFailed => "git clean (dry run failed)".into(),
            Outcome::CleanPaths { paths: 0 } => "delete nothing: no matching untracked files".into(),
            Outcome::CleanPaths { paths } => format!("delete {}", count(*paths, "untracked path", "untracked paths")),
            Outcome::NotARepository { label } => format!("{label} (not a git repository?)"),
            Outcome::DiscardChanges { files: 0 } => "discard nothing: no uncommitted changes".into(),
            Outcome::DiscardChanges { files } => format!("discard uncommitted changes in {}", count(*files, "file", "files")),
            Outcome::ForcePushUnknownRef { reference } => format!("force-push to {reference}"),
            Outcome::ForcePush { reference, dropped: 0 } => format!("force-push to {reference}: drops no commits"),
            Outcome::ForcePush { reference, dropped } => format!("force-push to {reference}: drops {}", count(*dropped, "commit", "commits")),
            Outcome::PushDeleteUnknown { remote } => format!("delete branches or tags on {remote}: which ones is not known"),
            Outcome::PushDelete { remote, refs: 0, .. } => format!("delete no known branch on {remote}"),
            Outcome::PushDelete { remote, name, refs, lost } => {
                let what = name.clone().unwrap_or_else(|| count(*refs, "branch or tag", "branches or tags"));
                let lost = match lost {
                    None => "it is not known which commits go with it".into(),
                    Some(0) => "every commit is on another known remote branch".into(),
                    Some(1) => "1 commit is on no other known remote branch".into(),
                    Some(n) => format!("{n} commits are on no other known remote branch"),
                };
                format!("delete {what} on {remote}: {lost}")
            }
            Outcome::MigrationsUnknownTool => "run migrations".into(),
            Outcome::MigrationsNotListed { label } => format!("run {label}: pending migrations not listed"),
            Outcome::PsRisk { label } => label.clone(),
            Outcome::PsNoResult { label } => format!("{label} (measurement returned nothing)"),
            Outcome::PsFailed { label } => format!("{label} (measurement failed)"),
            Outcome::PsRemoveNothing => "delete nothing: the path does not exist".into(),
            Outcome::PsRemove { files, bytes, directories, capped_at } => {
                let n = match capped_at {
                    Some(limit) => format!("more than {limit} items"),
                    None if *files > 0 => {
                        let dirs = if *directories > 0 { format!(" and {}", count(*directories, "directory", "directories")) } else { String::new() };
                        format!("{} (about {}){dirs}", count(*files, "file", "files"), size(*bytes))
                    }
                    None => format!("{} (keys/directories)", count(*directories, "item", "items")),
                };
                format!("delete {n}")
            }
            Outcome::PsRegistryValues { values: 0 } => "delete nothing: the value does not exist".into(),
            Outcome::PsRegistryValues { values } => format!("delete {}", count(*values, "registry value", "registry values")),
            Outcome::PsServiceNotFound => "service not found".into(),
            Outcome::PsServices { label, services } => {
                let list = services.iter().map(|s| format!("{} ({})", s.name, s.status)).collect::<Vec<_>>().join(", ");
                let deps: usize = services.iter().map(|s| s.running_dependents.len()).sum();
                let deps = if deps > 0 { format!("; running dependent services: {deps}") } else { String::new() };
                format!("{label}: {list}{deps}")
            }
            Outcome::PsComputer { label, name, sessions, .. } => {
                let s = if *sessions > 0 { format!(", logged-on sessions: {sessions}") } else { ", no logged-on sessions".into() };
                format!("{label}: {name}{s}")
            }
            Outcome::Cloud { label, effect, place, measured } => {
                let what = match place {
                    Some(place) if effect == "delete" => format!("deletes {place}"),
                    Some(place) => format!("{}: {place}", cloud_effect_en(effect)),
                    None => cloud_effect_en(effect).to_string(),
                };
                let measured = measured.map(|m| format!("; {}", m.en())).unwrap_or_default();
                format!("{label}: {what}{measured}")
            }
            Outcome::DirectoryNotFound { label, dir } => format!("{label} in {dir}"),
            Outcome::CdDash { label } => label.clone(),
            Outcome::Forced => "run a command the guard lets through only with force".into(),
            Outcome::TooManyFragments { title } => format!("{title} (not measured: too many fragments in one command)"),
            Outcome::Failed { title } => format!("{title} (could not be measured)"),
            Outcome::Unmeasured { action, labels } => {
                let what = match action {
                    UnmeasuredAction::TypeIntoTerminal => "type text into the terminal session",
                    UnmeasuredAction::TypeIntoDesktop => "type text into the active window on the remote desktop",
                    UnmeasuredAction::ClickElement => "click an element on the remote desktop",
                    UnmeasuredAction::SendKeys => "send a key combination to the remote desktop",
                    UnmeasuredAction::TypeIntoWebPage => "type text into an element of the web page",
                    UnmeasuredAction::ClickWebElement => "click an element on the web page",
                    UnmeasuredAction::SendWebKeys => "send a key combination to the web page",
                    UnmeasuredAction::AnswerWebDialog => "answer a dialog of the web page",
                    UnmeasuredAction::Other => "run a command without a measurement rule",
                };
                if labels.is_empty() {
                    what.into()
                } else {
                    format!("{what}: {}", labels.join(", "))
                }
            }
        }
    }
}

fn cloud_effect_en(effect: &str) -> &'static str {
    match effect {
        "delete" => "deletes what it names in the cluster or the cloud account",
        "stop" => "stops or restarts running machines or services",
        "evict" => "ends the pods that run on the node",
        "replace" => "deletes the objects and creates them again",
        "rollback" => "puts an earlier state or default values in place of the present ones",
        "unprotect" => "turns off a protection, a backup or a log",
        "public" => "opens it to everyone on the internet",
        "run_inside" => "runs this command inside a container or a machine",
        _ => "changes the cluster or the cloud account",
    }
}

/// Why a PowerShell fragment is not measured (`psMeasureFor`'s `skip`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum PsSkip {
    /// Removal behind a pipe from something that is not `Get-ChildItem`/`Get-Item`
    /// (`command` is empty for an expression).
    PipedFrom { command: String },
    LeftSideExpression,
    PathExpression,
    ServiceNameExpression,
    OtherComputer { computers: Vec<String> },
    RegistryKeyUnknown,
    RegistryValueNameUnknown,
    PathOrNameExpression,
    IdentityExpression,
    NoDiskGiven,
    NoRule,
}

impl PsSkip {
    pub fn en(&self) -> String {
        match self {
            PsSkip::PipedFrom { command } => {
                format!("removal behind a pipe from {}: the left side is not reproduced", if command.is_empty() { "an expression" } else { command })
            }
            PsSkip::LeftSideExpression => "the left side of the pipe contains an expression".into(),
            PsSkip::PathExpression => "the path contains an expression or is missing".into(),
            PsSkip::ServiceNameExpression => "the service name contains an expression or is missing".into(),
            PsSkip::OtherComputer { computers } => format!("the command concerns another computer (-ComputerName {})", computers.join(",")),
            PsSkip::RegistryKeyUnknown => "registry key not recognised".into(),
            PsSkip::RegistryValueNameUnknown => "value name not recognised".into(),
            PsSkip::PathOrNameExpression => "the path or the name contains an expression".into(),
            PsSkip::IdentityExpression => "the identity contains an expression or is missing".into(),
            PsSkip::NoDiskGiven => "no disk or drive letter given".into(),
            PsSkip::NoRule => "no measurement rule for this command".into(),
        }
    }
}

/// Why a PowerShell measurement that could run did not (`measureRdpExec`'s `blocked`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Unavailable {
    TooManyFragments,
    /// The caller has no session state (the original: no session, several sessions, or the state
    /// could not be read).
    NoSession,
    SessionStateUnknown,
    /// A person has control of the desktop (pause).
    HumanInControl,
    WorkerNotRunning,
}

impl Unavailable {
    pub fn en(&self) -> &'static str {
        match self {
            Unavailable::TooManyFragments => "too many fragments in one command",
            Unavailable::NoSession => "no remote desktop session",
            Unavailable::SessionStateUnknown => "could not read the state of the remote desktop session",
            Unavailable::HumanInControl => "a person has control (pause)",
            Unavailable::WorkerNotRunning => "the PowerShell worker is not running",
        }
    }
}

/// How much a `kubectl` command affects, as the cluster says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "of", rename_all = "snake_case")]
pub enum CloudCount {
    Objects { count: u64 },
    /// Pods on the nodes that it empties.
    Pods { count: u64 },
}

impl CloudCount {
    pub fn en(self) -> String {
        match self {
            CloudCount::Objects { count: n } => count(n, "object", "objects"),
            CloudCount::Pods { count: n } => count(n, "pod", "pods"),
        }
    }
}

/// Where the names and the count of a measured `kubectl` command come from, and what they leave out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudBasis {
    DryRun,
    SomeMissing,
    Pruned,
    Existing,
    Pods,
    Namespace,
    NamespaceUnread,
}

impl CloudBasis {
    pub const ALL: [CloudBasis; 7] =
        [CloudBasis::DryRun, CloudBasis::SomeMissing, CloudBasis::Pruned, CloudBasis::Existing, CloudBasis::Pods, CloudBasis::Namespace, CloudBasis::NamespaceUnread];

    pub fn en(self) -> &'static str {
        match self {
            CloudBasis::DryRun => "From a dry run on the cluster, which changed nothing. What goes along with these objects, such as the pods of a deployment, is not listed.",
            CloudBasis::SomeMissing => "Some of what the command names is not in the cluster.",
            CloudBasis::Pruned => "From a dry run on the cluster, which changed nothing: the objects that the manifests no longer name.",
            CloudBasis::Existing => "The objects of the manifests that are in the cluster now.",
            CloudBasis::Pods => "The pods on the node now, without those of a DaemonSet.",
            CloudBasis::Namespace => "With what the namespace holds now: workloads, volume claims, configuration and ingresses. Objects of other kinds go too and are not listed.",
            CloudBasis::NamespaceUnread => "What the namespace holds could not be read; all of it goes too.",
        }
    }
}

/// Why a cluster or cloud command is not measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudSkip {
    /// Another tool than kubectl.
    OtherTool,
    Elsewhere,
    ClusterUnknown,
    EarlierPart,
    StandardInput,
    ShellOnly,
    RemoteManifest,
    UnknownOption,
    NoDryRun,
    DirectoryUnknown,
    /// The command names the file of its program.
    OtherProgram,
    /// The command names a kubeconfig that the person has not added, or any on a server.
    OtherKubeconfig,
    /// In a remote desktop session, whose worker runs PowerShell.
    RemoteDesktop,
    CannotStart,
    Forbidden,
    Login,
    DryRunRefused,
    Unreachable,
    NoAnswer,
    SessionBusy,
    TooMany,
    Failed,
}

impl CloudSkip {
    pub const ALL: [CloudSkip; 22] = [
        CloudSkip::OtherTool, CloudSkip::Elsewhere, CloudSkip::ClusterUnknown, CloudSkip::EarlierPart, CloudSkip::StandardInput, CloudSkip::ShellOnly, CloudSkip::RemoteManifest,
        CloudSkip::UnknownOption, CloudSkip::NoDryRun, CloudSkip::DirectoryUnknown, CloudSkip::OtherProgram, CloudSkip::OtherKubeconfig, CloudSkip::RemoteDesktop, CloudSkip::CannotStart,
        CloudSkip::Forbidden, CloudSkip::Login, CloudSkip::DryRunRefused, CloudSkip::Unreachable, CloudSkip::NoAnswer, CloudSkip::SessionBusy, CloudSkip::TooMany, CloudSkip::Failed,
    ];

    pub fn en(self) -> &'static str {
        match self {
            CloudSkip::OtherTool => "PartnerIT measures only kubectl commands; it runs nothing against a cloud account for a hold.",
            CloudSkip::Elsewhere => "the command runs on another machine, as another user, or with a client that has a cluster of its own.",
            CloudSkip::ClusterUnknown => "the command line does not tell for certain which cluster it reaches.",
            CloudSkip::EarlierPart => "an earlier part of the command may change the cluster or the files that this part uses.",
            CloudSkip::StandardInput => "the command reads what it acts on from another command or from its input.",
            CloudSkip::ShellOnly => "only the shell that runs the command knows its variables, patterns and aliases.",
            CloudSkip::RemoteManifest => "its manifests come from a web address or a kustomization, which PartnerIT does not fetch for you.",
            CloudSkip::UnknownOption => "the command has an option that the measurement does not know.",
            CloudSkip::NoDryRun => "nothing that only reads shows the effect of this command.",
            CloudSkip::DirectoryUnknown => "it is not known from which directory the command reads its files.",
            CloudSkip::OtherProgram => "the command names the file of its kubectl; the measurement starts only the installed one.",
            CloudSkip::OtherKubeconfig => "the command names its own kubeconfig, which can start other programs; the measurement uses only the files that PartnerIT knows on this machine.",
            CloudSkip::RemoteDesktop => "a kubectl command in a remote desktop session is not measured.",
            CloudSkip::CannotStart => "kubectl could not be started.",
            CloudSkip::Forbidden => "the cluster does not allow this login to do it, or to read it.",
            CloudSkip::Login => "the login to the cluster has expired or needs a person to sign in.",
            CloudSkip::DryRunRefused => "a component of the cluster (an admission webhook) allows no dry run.",
            CloudSkip::Unreachable => "the cluster could not be reached.",
            CloudSkip::NoAnswer => "the cluster did not answer in time.",
            CloudSkip::SessionBusy => "the session could not run the measurement now.",
            CloudSkip::TooMany => "it would take too many reads.",
            CloudSkip::Failed => "kubectl refused the dry run or the read.",
        }
    }
}

impl From<partnerit_classify::cloud::KubeSkip> for CloudSkip {
    fn from(skip: partnerit_classify::cloud::KubeSkip) -> CloudSkip {
        use partnerit_classify::cloud::KubeSkip;
        match skip {
            KubeSkip::Elsewhere => CloudSkip::Elsewhere,
            KubeSkip::ClusterUnknown => CloudSkip::ClusterUnknown,
            KubeSkip::EarlierPart => CloudSkip::EarlierPart,
            KubeSkip::StandardInput => CloudSkip::StandardInput,
            KubeSkip::ShellOnly => CloudSkip::ShellOnly,
            KubeSkip::RemoteManifest => CloudSkip::RemoteManifest,
            KubeSkip::UnknownOption => CloudSkip::UnknownOption,
            KubeSkip::NoDryRun => CloudSkip::NoDryRun,
            KubeSkip::DirectoryUnknown => CloudSkip::DirectoryUnknown,
            KubeSkip::OtherProgram => CloudSkip::OtherProgram,
        }
    }
}

/// Why the name of the cluster or the account of a held command may be wrong ([`Note::CloudCluster`]). A code for the window, which
/// has its own text for it; [`ClusterDoubt::en`] is the sentence for the agent and the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterDoubt {
    /// The command names no context, so the current one applies (never of an account: a command without a profile is not named).
    Current,
    /// The context or the profile leads to another server or account than the one that was checked.
    Moved,
    /// More than one record fits.
    Ambiguous,
    /// The last check did not succeed; the name is from an earlier one.
    Earlier,
}

impl ClusterDoubt {
    pub fn en(self, account: bool) -> &'static str {
        match (self, account) {
            (ClusterDoubt::Current, _) => "The command names no context; this is the current one, and it can change before the command runs.",
            (ClusterDoubt::Moved, false) => "The context points at another server than the one that was checked, so it may be another cluster now.",
            (ClusterDoubt::Moved, true) => "The profile reaches another account than the one that was checked, so it may be another account now.",
            (ClusterDoubt::Ambiguous, false) => "It is not certain that this is still the recorded cluster.",
            (ClusterDoubt::Ambiguous, true) => "It is not certain that this is still the recorded account.",
            (ClusterDoubt::Earlier, false) => "The last check of this context did not succeed, so the name is from an earlier one.",
            (ClusterDoubt::Earlier, true) => "The last check of this profile did not succeed, so the name is from an earlier one.",
        }
    }
}

/// A remark under a section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Note {
    NoPaths,
    DynamicPath { paths: Vec<String> },
    PathsMissing,
    /// Whether the paths exist, or what is in them, could not be found out.
    PathsUnseen { targets: Vec<String> },
    /// Part of the tree was not counted.
    CountIncomplete,
    Paths { targets: Vec<String> },
    CountCapped { limit: u64 },
    CleanUnrecoverable,
    /// Standard error of the measuring command (cut to 200 characters).
    CommandError { text: String },
    Shortstat { text: String },
    FromGitStatus,
    NoLocalCopy { reference: String },
    PushBasis { reference: String, source: String },
    /// What a deletion on the remote is counted from.
    DeleteBasis { remote: String },
    /// Why it is not known which refs a push deletes.
    DeleteRefsUnknown,
    /// `--mirror` deletes more than branches.
    MirrorDeletes,
    UnknownMigrationTool,
    /// The command that lists the pending migrations.
    StatusCommand { command: String },
    DirectoryNotFound { dir: String },
    CdDash,
    TimedOut { seconds: u64 },
    TooManyFragments,
    MeasurementFailed { reason: String },
    NoRuleForced,
    NoRule,
    PsSkip { skip: PsSkip },
    PsFilterIgnored { filters: Vec<String> },
    PsUnavailable { why: Unavailable },
    PsRunFailed { code: i32, reason: String },
    PsNoResult,
    PsError { error: String },
    PsNoAdModule,
    TypedWithoutGuard,
    LastScreenshot { path: Option<String>, age_secs: Option<u64> },
    GuiLabel { label: String },
    GuiUnmeasured,
    /// A command for a device's console, which has no shell to measure with.
    ConsoleUnmeasured,
    /// A held web action (`partnerit-web-tools`): no read-only measurement of a web page exists. Its own kind since
    /// job-jmb; the web tools used `CommandError` with this text before.
    WebUnmeasured,
    /// Where a cluster or cloud command acts ([`partnerit_classify::cloud::Scope::name`]); without a value the command names
    /// none, so the current one applies.
    CloudScope { scope: String, value: Option<String> },
    /// The cluster that a command of the agent's own shell acts on, from the knowledge base (job-iwj4.5); without `cluster` it is not known,
    /// which is never shown as harmless. `doubt`: why the name may be wrong.
    /// `account`: an AWS account behind a profile, not a cluster (job-iwj4.11).
    CloudCluster { cluster: Option<String>, systems: Vec<String>, production: bool, doubt: Option<ClusterDoubt>, account: bool },
    /// What goes along with a deleted object of this kind ([`partnerit_classify::cloud::Warning::name`]).
    CloudWarning { about: String },
    /// What a measured `kubectl` command's count rests on.
    CloudBasis { basis: CloudBasis },
    /// Why a cluster or cloud command is not measured, and the command that shows the effect without changing anything. Without a
    /// `reason` it is not measured yet (only in the text for the agent).
    CloudUnmeasured { preview: Option<String>, reason: Option<CloudSkip> },
}

impl Note {
    pub fn en(&self) -> String {
        match self {
            Note::NoPaths => "No paths to expand.".into(),
            Note::DynamicPath { paths } => {
                format!("The path contains a variable or a substitution ({}); only the shell that runs the command knows its value.", paths.join(" "))
            }
            Note::PathsMissing => "The paths do not exist, so rm has nothing to delete.".into(),
            Note::PathsUnseen { targets } => {
                format!("Paths: {}. It is not known what is there: a directory cannot be read by the account that measures, or only the shell that runs the command expands the path.", targets.join(" "))
            }
            Note::CountIncomplete => "Part of the paths could not be read, so there may be more files.".into(),
            Note::Paths { targets } => format!("Paths: {}", targets.join(" ")),
            Note::CountCapped { limit } => format!("Counting stopped after {limit} files."),
            Note::CleanUnrecoverable => "From git clean -n. Untracked files are not in git and cannot be recovered.".into(),
            Note::CommandError { text } => text.clone(),
            Note::Shortstat { text } => format!("{text}. Uncommitted changes cannot be recovered."),
            Note::FromGitStatus => "From git status --porcelain.".into(),
            Note::NoLocalCopy { reference } => {
                format!("There is no local copy of {reference}, so it is unknown which commits the push would drop. Run git fetch first.")
            }
            Note::PushBasis { reference, source } => format!("Commits on {reference} that {source} does not have, as of the last fetch."),
            Note::DeleteBasis { remote } => format!("From the branches of {remote} as of the last fetch; the remote was not asked. A deleted branch or tag is gone for everyone who uses the remote."),
            Note::DeleteRefsUnknown => "The command line does not tell which branches or tags of the remote go, or there is no local copy of them. The remote was not asked.".into(),
            Note::MirrorDeletes => "Every ref of the remote that is not here goes, tags too; only the branches are known here.".into(),
            Note::UnknownMigrationTool => "Cannot list pending migrations for this tool.".into(),
            Note::StatusCommand { command } => {
                format!("Not measured: the command that lists the pending migrations ({command}) loads code of the project, so nothing runs before you decide.")
            }
            Note::DirectoryNotFound { dir } => format!("Directory {dir} not found, so the effect cannot be measured."),
            Note::CdDash => "The command line does not tell the directory this runs in, so the effect cannot be measured.".into(),
            Note::TimedOut { seconds } => format!("The measurement was stopped after {seconds} s (limit); the result may be incomplete."),
            Note::TooManyFragments => "The first fragments of the command are measured; read this one yourself.".into(),
            Note::MeasurementFailed { reason } => format!("Measurement failed: {reason}"),
            Note::NoRuleForced => "No measurement rule for this command; read its text above. Run it only if you mean to.".into(),
            Note::NoRule => "No measurement rule; read the command and decide.".into(),
            Note::PsSkip { skip } => format!("Not measuring: {}.", skip.en()),
            Note::PsFilterIgnored { filters } => {
                format!("Filter -{} ignored in the measurement; the count may be too high.", filters.join("/-"))
            }
            Note::PsUnavailable { why } => format!("Not measured: {}.", why.en()),
            Note::PsRunFailed { code, reason } => format!("Measurement failed (code {code}): {reason}"),
            Note::PsNoResult => "The worker returned no measurement result.".into(),
            Note::PsError { error } => format!("A PowerShell error stopped the measurement ({error})."),
            Note::PsNoAdModule => "No ActiveDirectory module on the server; cannot be measured.".into(),
            Note::TypedWithoutGuard => {
                "The text is typed into the session as it is, without the guard and without checking what is on the screen, so it is not measured.".into()
            }
            Note::LastScreenshot { path: Some(p), age_secs: Some(a) } => format!("Last screenshot: {p} ({a} s ago)."),
            Note::LastScreenshot { path: Some(p), age_secs: None } => format!("Last screenshot: {p}."),
            Note::LastScreenshot { path: None, .. } => "No screenshot.".into(),
            Note::GuiLabel { label } => format!("Label: {label}."),
            Note::GuiUnmeasured => "Not measured: the effect depends on what is on the screen; look at the last screenshot.".into(),
            Note::ConsoleUnmeasured => "Not measured: a device's console has no way to try a command. The approval is for this command, once, on this device.".into(),
            Note::CloudScope { scope, value } => {
                let name = match scope.as_str() {
                    "resource_group" => "resource group",
                    s => s,
                };
                match (scope.as_str(), value) {
                    ("all_namespaces", _) => "It acts in all namespaces.".into(),
                    ("manifest_namespace", _) => "The command names no namespace: the one in the manifest applies, or the current one.".into(),
                    (_, Some(v)) => format!("Named {name}: {v}."),
                    (_, None) => format!("The command names no {name}, so the current one applies."),
                }
            }
            Note::CloudCluster { cluster: None, .. } => "PartnerIT does not know which cluster this is: check the context before you decide.".into(),
            Note::CloudCluster { cluster: Some(c), systems, production, doubt, account } => {
                let of = if systems.is_empty() { "in no known system".to_string() } else { format!("system {}", systems.join(", ")) };
                let mark = if *production { " Marked as production." } else { "" };
                let doubt = doubt.map(|d| format!(" {}", d.en(*account))).unwrap_or_default();
                format!("{}: {c} ({of}).{mark}{doubt}", if *account { "Account" } else { "Cluster" })
            }
            Note::CloudWarning { about } => match about.as_str() {
                "namespace" => "Everything in the namespace is deleted with it.".into(),
                "crd" => "Every object of this kind in the whole cluster is deleted with its definition.".into(),
                _ => "The data on the volume may be deleted with it.".into(),
            },
            Note::CloudBasis { basis } => basis.en().into(),
            Note::CloudUnmeasured { preview, reason } => {
                let why = reason.map_or("Not measured yet.".to_string(), |r| format!("Not measured: {}", r.en()));
                preview.as_ref().map_or(why.clone(), |p| format!("{why} To look first: {p}"))
            }
            Note::WebUnmeasured => {
                "Not measurable on a web page: what the action does is known only to the web application. Look at the element and its page.".into()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summaries() {
        assert_eq!(Outcome::RemoveFiles { files: 3, bytes: 3072, capped_at: None }.summary_en(), "delete 3 files (about 3.0 KB)");
        assert_eq!(Outcome::RemoveFiles { files: 20_001, bytes: 0, capped_at: Some(20_000) }.summary_en(), "delete more than 20000 files (about 0 B)");
        assert_eq!(Outcome::DiscardChanges { files: 1 }.summary_en(), "discard uncommitted changes in 1 file");
        assert_eq!(Outcome::ForcePush { reference: "origin/main".into(), dropped: 2 }.summary_en(), "force-push to origin/main: drops 2 commits");
        let r = Report {
            sections: vec![
                Section { title: "rm -rf".into(), server: None, command: "rm -rf a".into(), outcome: Outcome::RemoveNoPaths, items: vec![], more: 0, notes: vec![] },
                Section { title: "git clean".into(), server: Some("h:/x".into()), command: "git clean -fd".into(), outcome: Outcome::CleanPaths { paths: 0 }, items: vec![], more: 0, notes: vec![] },
            ],
        };
        assert_eq!(r.summary_en(), "rm without paths; delete nothing: no matching untracked files");
        assert_eq!(r.servers(), ["h:/x"]);
    }
}
