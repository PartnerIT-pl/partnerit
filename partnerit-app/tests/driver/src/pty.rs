//! The pseudo-terminals of the driver: in the driver's own process, reached over an in-process stream, as the core
//! program runs them (`partnerit_services::pty_host`). Test code only.

use super::R;
use partnerit_core_client::{Client, EnvPolicy};
use partnerit_services::pty_host::Manager;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct Pty {
    manager: Arc<Manager>,
    client: Client,
}

/// How the end of the terminals went, for the summaries.
pub(crate) struct Stopped {
    /// The stop finished within its limit.
    pub(crate) stopped: bool,
    /// Programs of the driver's terminals still running after it.
    pub(crate) programs_left: usize,
}

impl Pty {
    /// Starts the terminals with the private environment of `base` (`EnvPolicy::private`: its own HOME, no bus).
    pub(crate) async fn start(base: &Path) -> R<Pty> {
        let env = EnvPolicy::private(base)?.vars().iter().map(|(k, v)| (k.into(), v.into())).collect();
        let manager = Arc::new(Manager::new(env, PathBuf::from("/")));
        let terminals = manager.start().await.map_err(|e| format!("the terminals could not start: {}", e.code))?;
        Ok(Pty { client: terminals.client.clone(), manager })
    }

    pub(crate) fn client(&self) -> Client {
        self.client.clone()
    }

    /// Ends every program of the terminals (hangup, terminate, kill) and counts what still runs.
    pub(crate) async fn stop(&self) -> Stopped {
        let stopped = tokio::time::timeout(Duration::from_secs(15), self.manager.shutdown()).await.is_ok();
        // `list` still answers after the stop; only new programs are refused.
        let programs_left = self.client.list_owned(false).await.map(|l| l.len()).unwrap_or(usize::MAX);
        Stopped { stopped, programs_left }
    }
}
