//! `partnerit-kb-tools`: the knowledge base (`partnerit-kb`) at work for the agents.
//!
//! - **Collection** ([`collect`]): the read-only collectors of `partnerit-kb` run on a Linux or FreeBSD host through the
//!   host's SSH session, and on a Windows host through the PowerShell worker of its RDP session (a [`SessionSource`]), with the checks of `tmux_ssh_run` (the user's pause, the lease of the calling conversation,
//!   the guard, the free prompt), visible in the terminal and recorded per command with the collector id. Only the
//!   command's own output (the marker protocol of `partnerit-term-proto`) reaches the parser. A time budget, the freshness
//!   window and the user's switches ([`settings`]) bound what runs.
//! - **Kubernetes** ([`kube`], [`kube_check`]): the contexts of the core's machine, their links to the clusters of the registry,
//!   and the collectors of a cluster. The core runs `kubectl` itself, without a shell ([`local`]): one `kb_local_command`
//!   audit record per command, and `kb_cluster_linked` when a context is linked.
//! - **Cloud accounts for the agents** ([`accounts`]): the tool `kb_add_cloud_account`, and what `kb_targets`, `kb_set_scope`,
//!   `kb_collect` and `kb_system` do for an AWS account, with its digest and its line in the start instructions.
//! - **Tools** ([`tools`]): `kb_collect`, `kb_system`, `kb_search`, `kb_note`, and `kb_fact`, with which an agent records
//!   at once what it learned about a host's architecture during any work, kept beside the collected facts with its
//!   source and audited as `kb_fact_added`; `kb_retract` ([`retract`]), which takes back what an agent recorded by mistake
//!   and is audited as `kb_retracted`; `kb_add_system` and `kb_add_host` ([`add`]), with which an agent adds a system
//!   and hosts it found to the registry, without a connection; `kb_merge_hosts` ([`merge_hosts`]), with which it joins a second
//!   record of a machine to the first when nothing but its word is needed for it.
//! - **Clusters for the agents** ([`targets`], [`clusters`]): the index in the start instructions, the digest of a cluster in
//!   `kb_system`, the correction of a `kubectl` command without a context, the cluster's name for a held command, and the
//!   tools `kb_targets`, `kb_add_cluster` and `kb_set_scope`.
//! - **Digest after a connect** ([`hook`]): the `knowledge` field of `tmux_ssh_connect`'s result (the SSH manager's
//!   connect hook): the digest, the open issues, how old the facts are, and the instruction to call `kb_collect` when
//!   nothing or only old facts are known. The connect types nothing more than before.
//! - **Secrets**: a secret in a collector's output is stored as its marker by `partnerit-kb` and becomes one incident by rule
//!   (route `tool_result`, tool `kb_collect`); a note or a query with a secret is refused with an incident (route
//!   `command`). Names from the registry pass the secret check before they are shown.
//! - **Audit**: the host records each tool call with a summary of its arguments (the query, the target, the note's
//!   kind and length, never its text); a collection writes `kb_collected` with its counts; each collector command is
//!   an `ssh_command_sent` / `ssh_command_result` record of the SSH layer (`rdp_exec_sent` / `rdp_exec_result` over
//!   RDP) with `tool` and `label`; an agent's fact writes `kb_fact_added`.
//!
//! Hosts are the registry's (`partnerit-systems`): an SSH session's host is found from the host key the connect saw, the
//! host of an RDP, VNC or web session from what its [`SessionSource`] says about the far end ([`sources`]). A host whose
//! key changed, whose machine name changed, whose key could not be read, or that several hosts match is not collected
//! and not described until the person decides.
//!
//! Every session of the core that is resolved to a host records the core in the host's `reachable_from`
//! ([`KnowledgeLayer::set_core`], `partnerit_systems::Registry::record_reach`), and `kb_system`, `kb_search` and the
//! connect digest list the cores a host is reached from with `this_core` marking the core the tools run on, and say
//! what to do: connect from this core when it is listed, otherwise tell the person which core to use.
//!
//! Not here: the window's wiring of the sources (`partnerit-services`) and the view of the documents.

pub mod accounts;
pub mod add;
pub mod clusters;
pub mod aws;
pub mod aws_check;
pub mod azure;
pub mod azure_check;
pub mod gcp;
pub mod gcp_check;
pub mod collect;
mod connection;
mod hook;
pub mod merge_hosts;
pub mod kube;
pub mod kube_check;
pub mod kube_forward;
pub mod ssm_forward;
pub mod iap_forward;
pub mod bastion_forward;
mod layer;
mod many;
mod reader;
mod retract;
pub mod local;
pub mod person;
pub mod settings;
pub mod sources;
pub mod targets;
pub mod tools;
mod tree;

use std::sync::Arc;

use partnerit_audit::Writer;
use partnerit_beads::Beads;
use partnerit_kb::Kb;
use partnerit_mcp::{Registry, RegistryError};
use partnerit_secrets::IncidentSink;
use partnerit_ssh::SshManager;

pub use collect::{wrapped_command, Caller, CollectReport, CollectRequest, CollectorReport, Refusal, Status, COLLECT_TOOL, PLATFORM_PROBE};
pub use aws::{AwsSetup, LinkedAccountSystem, LinkedProfile, ProfileView, Profiles};
pub use azure::AzureSetup;
pub use gcp::GcpSetup;
pub use aws_check::{AccountReport, AccountRequest, ClusterAccount, LinkedAccount, ProfileCheck, ProfileLink};
pub use kube::{Asker, CommandRun, ContextView, Contexts, KubeSetup, LinkedContext, LinkedSystem};
pub use kube_forward::{ForwardBy, ForwardRequest, ForwardTarget, PortForward};
pub use ssm_forward::{SsmForward, SsmRequest};
pub use iap_forward::{IapForward, IapRequest};
pub use bastion_forward::{BastionForward, BastionRequest};
pub use kube_check::{ClusterReport, ClusterRequest, ContextCheck, Decision, LinkRequest, Linked, Undecided};
pub use reader::LaunchScopes;
pub use layer::{KnowledgeLayer, NewHostCallback, NewSystemCallback, Options};
pub use settings::{Effective, Settings, SettingsTarget, Switches, SETTINGS_FILE};
pub use sources::{Connection, FarEnd, PsOutput, SessionSource, SourceFail};
pub use targets::{ClusterGuide, CommandCluster, KnownCluster};
pub use tools::TOOL_NAMES;

/// Builds the knowledge layer, attaches it to the SSH manager as its connect hook and registers the tools, with
/// the default [`Options`] and the settings file next to the knowledge base. Returns the layer (for the window's
/// settings and views).
pub fn register_tools(
    registry: &Registry,
    kb: Arc<Kb>,
    ssh: &Arc<SshManager>,
    systems: partnerit_systems::AgentRegistry,
    beads: Option<Beads>,
    audit: Arc<Writer>,
    incidents: Arc<dyn IncidentSink>,
) -> Result<Arc<KnowledgeLayer>, RegistryError> {
    let settings = Settings::new(kb.root().join(SETTINGS_FILE));
    register_tools_with(registry, kb, ssh, systems, beads, audit, incidents, settings, Options::default())
}

/// [`register_tools`] with explicit settings and options.
#[allow(clippy::too_many_arguments)]
pub fn register_tools_with(
    registry: &Registry,
    kb: Arc<Kb>,
    ssh: &Arc<SshManager>,
    systems: partnerit_systems::AgentRegistry,
    beads: Option<Beads>,
    audit: Arc<Writer>,
    incidents: Arc<dyn IncidentSink>,
    settings: Settings,
    options: Options,
) -> Result<Arc<KnowledgeLayer>, RegistryError> {
    let layer = Arc::new(KnowledgeLayer { kb, ssh: Arc::downgrade(ssh), systems, beads, audit, incidents, settings, options, new_host: Default::default(), new_system: Default::default(), hosts_joined: Default::default(), sources: Default::default(), core: Default::default(), kube: Default::default(), aws: Default::default(), azure: Default::default(), gcp: Default::default(), last_collections: Default::default(), pages: Default::default(), gate: Default::default(), scopes: Default::default() });
    tools::register(registry, &layer)?;
    // Without a hook the connect result is as before; a second layer does not replace the first.
    ssh.set_connect_hook(layer.clone());
    Ok(layer)
}
