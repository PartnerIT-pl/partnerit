//! The RDP, VNC and web sessions as sources of the knowledge layer (`partnerit_kb_tools::SessionSource`), so the `kb_*`
//! tools find the host of such a session as they do for SSH, and `kb_collect` runs the Windows collectors through an
//! RDP session's PowerShell worker.
//!
//! Each far end is the one the plan names (job-4lj.73): an RDP session's server certificate with the computer name it
//! names; a VNC session's tunnel end (the SSH host key when the VNC server runs on the tunnel's host, else the
//! server's address); a web session's page origin. The matching rules are `partnerit_kb_tools::sources`'.

use std::sync::Arc;
use std::time::Duration;

use partnerit_identity::ConversationId;
use partnerit_kb_tools::sources::{rdp_far_end, vnc_far_end, web_far_end, BoxFuture};
use partnerit_kb_tools::{FarEnd, KnowledgeLayer, PsOutput, SessionSource, SourceFail};
use partnerit_rdp_tools::RdpManager;
use partnerit_vnc_tools::VncManager;
use partnerit_web_tools::WebManager;

/// Attaches the three sources to the knowledge layer.
pub fn attach(layer: &KnowledgeLayer, rdp: &Arc<RdpManager>, vnc: &Arc<VncManager>, web: &Arc<WebManager>) {
    layer.add_session_source(Arc::new(RdpSource(rdp.clone())));
    layer.add_session_source(Arc::new(VncSource(vnc.clone())));
    layer.add_session_source(Arc::new(WebSource(web.clone())));
}

const ENDED: &str = "ENDED";

pub struct RdpSource(pub Arc<RdpManager>);

impl SessionSource for RdpSource {
    fn protocol(&self) -> &'static str {
        "rdp"
    }

    fn sessions(&self) -> Vec<String> {
        self.0.list().into_iter().filter(|s| s.state != ENDED).map(|s| s.name).collect()
    }

    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        self.0.list().into_iter().filter(|s| s.state != ENDED && s.holder.as_ref() == Some(who)).map(|s| s.name).collect()
    }

    fn far_end(&self, session: &str) -> Option<FarEnd> {
        let s = self.0.session(session)?;
        let info = s.rdp().info();
        Some(rdp_far_end(&s.target.host, s.target.port, info.server_name.as_deref(), &info.fingerprint.hex()))
    }

    fn session_key(&self, session: &str) -> Option<String> {
        self.0.list().into_iter().find(|s| s.name == session).map(|s| s.key)
    }

    fn runs_powershell(&self) -> bool {
        true
    }

    fn run_powershell<'a>(&'a self, who: &'a ConversationId, session: &'a str, command: &'a str, timeout: Duration, tool: &'static str, label: &'a str) -> BoxFuture<'a, Result<PsOutput, SourceFail>> {
        Box::pin(async move {
            match self.0.exec_labelled(who, session, command, timeout, tool, label).await {
                Ok(r) => Ok(PsOutput { output: r.output.unwrap_or_default(), exit_code: Some(r.exit_code) }),
                Err(f) => Err(SourceFail { kind: f.kind.to_string(), message: f.message }),
            }
        })
    }
}

pub struct VncSource(pub Arc<VncManager>);

impl SessionSource for VncSource {
    fn protocol(&self) -> &'static str {
        "vnc"
    }

    fn sessions(&self) -> Vec<String> {
        self.0.list().into_iter().filter(|s| s.state != ENDED).map(|s| s.name).collect()
    }

    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        self.0.list().into_iter().filter(|s| s.state != ENDED && s.holder.as_ref() == Some(who)).map(|s| s.name).collect()
    }

    fn far_end(&self, session: &str) -> Option<FarEnd> {
        let s = self.0.session(session)?;
        let view = s.tunnel_view();
        Some(vnc_far_end(view.as_ref().map(|v| (v.ssh_target.as_str(), v.remote.as_str(), v.host_fingerprints.as_slice()))))
    }

    fn session_key(&self, session: &str) -> Option<String> {
        self.0.list().into_iter().find(|s| s.name == session).map(|s| s.key)
    }
}

pub struct WebSource(pub Arc<WebManager>);

impl SessionSource for WebSource {
    fn protocol(&self) -> &'static str {
        "web"
    }

    fn sessions(&self) -> Vec<String> {
        self.0.list().into_iter().filter(|s| s.state != ENDED).map(|s| s.name).collect()
    }

    fn held_by(&self, who: &ConversationId) -> Vec<String> {
        self.0.list().into_iter().filter(|s| s.state != ENDED && s.holder.as_ref() == Some(who)).map(|s| s.name).collect()
    }

    fn far_end(&self, session: &str) -> Option<FarEnd> {
        let s = self.0.list().into_iter().find(|s| s.name == session && s.state != ENDED)?;
        Some(web_far_end(&s.origin))
    }

    fn session_key(&self, session: &str) -> Option<String> {
        self.0.list().into_iter().find(|s| s.name == session).map(|s| s.key)
    }
}
