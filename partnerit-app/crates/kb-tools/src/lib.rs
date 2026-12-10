//! `partnerit-kb-tools`: the knowledge base (`partnerit-kb`) at work for the agents.
//!
//! - **Collection** ([`collect`]): the read-only collectors of `partnerit-kb` run on a Linux or FreeBSD host through the
//!   host's SSH session, with the checks of `tmux_ssh_run` (the user's pause, the lease of the calling conversation,
//!   the guard, the free prompt), visible in the terminal and recorded per command with the collector id. Only the
//!   command's own output (the marker protocol of `partnerit-term-proto`) reaches the parser. A time budget, the freshness
//!   window and the user's switches ([`settings`]) bound what runs.
//! - **Tools** ([`tools`]): `kb_collect`, `kb_system`, `kb_search`, `kb_note`.
//! - **Digest after a connect** ([`hook`]): the `knowledge` field of `tmux_ssh_connect`'s result (the SSH manager's
//!   connect hook): the digest, the open issues, how old the facts are, and the instruction to call `kb_collect` when
//!   nothing or only old facts are known. The connect types nothing more than before.
//! - **Secrets**: a secret in a collector's output is stored as its marker by `partnerit-kb` and becomes one incident by rule
//!   (route `tool_result`, tool `kb_collect`); a note or a query with a secret is refused with an incident (route
//!   `command`). Names from the registry pass the secret check before they are shown.
//! - **Audit**: the host records each tool call with a summary of its arguments (the query, the target, the note's
//!   kind and length, never its text); a collection writes `kb_collected` with its counts; each collector command is
//!   an `ssh_command_sent` / `ssh_command_result` record of the SSH layer with `tool` and `label`.
//!
//! Hosts are the registry's (`partnerit-systems`): a session's host is found from the host key the connect saw. A host whose
//! key changed, whose machine name changed, or whose key could not be read is not collected and not described.
//!
//! Not here: the window's wiring and a view of the documents (a later package), the RDP route for Windows hosts.

pub mod collect;
mod hook;
mod layer;
pub mod settings;
pub mod tools;

use std::sync::Arc;

use partnerit_audit::Writer;
use partnerit_beads::Beads;
use partnerit_kb::Kb;
use partnerit_mcp::{Registry, RegistryError};
use partnerit_secrets::IncidentSink;
use partnerit_ssh::SshManager;

pub use collect::{wrapped_command, Caller, CollectReport, CollectRequest, CollectorReport, Refusal, Status, COLLECT_TOOL, PLATFORM_PROBE};
pub use layer::{KnowledgeLayer, NewHostCallback, Options};
pub use settings::{Effective, Settings, SettingsTarget, Switches, SETTINGS_FILE};
pub use tools::TOOL_NAMES;

/// Builds the knowledge layer, attaches it to the SSH manager as its connect hook and registers the four tools, with
/// the default [`Options`] and the settings file next to the knowledge base. Returns the layer (for the window's
/// settings and views).
pub fn register_tools(
    registry: &Registry,
    kb: Arc<Kb>,
    ssh: &Arc<SshManager>,
    systems: Arc<partnerit_systems::Registry>,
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
    systems: Arc<partnerit_systems::Registry>,
    beads: Option<Beads>,
    audit: Arc<Writer>,
    incidents: Arc<dyn IncidentSink>,
    settings: Settings,
    options: Options,
) -> Result<Arc<KnowledgeLayer>, RegistryError> {
    let layer = Arc::new(KnowledgeLayer { kb, ssh: Arc::downgrade(ssh), systems, beads, audit, incidents, settings, options, new_host: Default::default() });
    tools::register(registry, &layer)?;
    // Without a hook the connect result is as before; a second layer does not replace the first.
    ssh.set_connect_hook(layer.clone());
    Ok(layer)
}
