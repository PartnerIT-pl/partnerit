//! What the knowledge base knows about the clusters behind the agent's own shell commands, as the pre-tool hook uses it
//! (job-iwj4.5). The knowledge layer (`partnerit-kb-tools`) implements it; without one the hook does as before.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use partnerit_classify::cloud::CloudRisk;
use partnerit_classify::Dialect;
use partnerit_gate::measure::ClusterName;

use crate::launch::LaunchScope;

/// Longest time a command waits until a changed configuration file was read: the hook bridge gives the whole answer 15 s.
pub(crate) const REFRESH_LIMIT: Duration = Duration::from_millis(2500);

/// A command that is refused with what the agent should run instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correction {
    /// For the audit record: `no_context`, `switches_context`, `context_moved` or `context_ambiguous`.
    pub reason: &'static str,
    /// For the agent.
    pub message: String,
}

pub trait ClusterKnowledge: Send + Sync {
    /// Reads the configuration files again when one of them changed; `None` when none did.
    fn refresh(self: Arc<Self>) -> Option<Pin<Box<dyn Future<Output = ()> + Send>>>;

    /// The correction of a command line that leaves the choice of the cluster to the current context. A help, not a guard:
    /// in doubt `None`. `scope` is the launch's: only what it may see is named, and a command for a target of another
    /// workspace is corrected too.
    fn correct(&self, line: &str, dialect: Dialect, cwd: Option<&str>, scope: &LaunchScope) -> Option<Correction>;

    /// The cluster of each held command of the line that runs on this machine. From memory. It is for the question to the
    /// person, who sees everything.
    fn clusters(&self, line: &str, dialect: Dialect, cwd: Option<&str>) -> Vec<(CloudRisk, ClusterName)>;

    /// Whether the person knows this configuration file (absolute or `~/…`): the measurement of a held command uses no other one that
    /// the command names, because `kubectl` starts the credential plugin of its file.
    fn knows_kubeconfig(&self, _file: &str) -> bool {
        false
    }

    /// A text about a held command (the refusal in the hook, the result of `approval_wait`) as the agent may read it. It is
    /// made from the question to the person, so it can name systems outside the launch's workspace.
    fn for_agent(&self, text: String, _scope: &LaunchScope) -> String {
        text
    }
}
