//! The Session Manager port forwards of the web sessions' `aws_ssm` (job-m9st): the web tools' opener
//! ([`partnerit_web_tools::tunnel::SsmTunnels`]) on the knowledge layer's [`KnowledgeLayer::open_ssm_forward`], which knows
//! the linked AWS profiles of this core, the workspace rules of an account and writes the `ssm_forward_*` records. A
//! wrapper here, as `web_kube.rs` is for `kubectl port-forward`: neither the web tools nor the knowledge layer depends on
//! the other.
//!
//! The forward is named after the web session; the sessions panel shows it as the session's `tunnel` row (kind
//! `aws_ssm`, `sessions.rs`), and it ends with the session.

use crate::tunnel_watch::{end_code, Followed, TunnelWatch};
use partnerit_desktop_tools::{code, Fail};
use partnerit_identity::ConversationId;
use partnerit_kb_tools::{ForwardBy, KnowledgeLayer, Refusal, SsmForward, SsmRequest};
use partnerit_tool_common::attempt::Attempt;
use partnerit_web::route::LocalEnd;
use partnerit_web_tools::tunnel::{BoxFuture, SsmTunnels, Tunnel, TunnelRestarts};
use partnerit_web_tools::WebSsm;
use std::sync::{Arc, Weak};

/// The web tools' Session Manager opener on the knowledge layer.
pub struct SsmForwards(pub Weak<KnowledgeLayer>, pub Arc<TunnelWatch>);

/// One Session Manager forward as a web session's tunnel.
struct SsmTunnel(SsmForward, Followed);

fn request(ssm: &WebSsm, name: &str) -> SsmRequest {
    SsmRequest { profile: ssm.profile.clone(), target: ssm.target.clone(), port: ssm.port, remote_host: ssm.remote_host.clone(), session: name.to_string() }
}

/// The refusal as the web tools' failure: `usage` for a malformed request, `outside_workspace` and the gate's own kinds as
/// they are, the profile's and the login's states as usage errors (the agent or the person changes something first),
/// `not_available` for the rest (nothing was opened in every case).
fn fail(r: Refusal) -> Fail {
    let (c, kind) = match r.code.as_str() {
        "usage" => return Fail::usage(r.message),
        "outside_workspace" => (code::BLOCKED, "outside_workspace"),
        "timed_out" => (code::TIMEOUT, "timed_out"),
        "no_operator_window" => (code::BLOCKED, "no_operator_window"),
        "unknown_profile" => (code::USAGE, "unknown_profile"),
        "not_linked" => (code::USAGE, "not_linked"),
        "profile_unusable" => (code::USAGE, "profile_unusable"),
        "login_expired" => (code::BLOCKED, "login_expired"),
        "tool_missing" => (code::NOT_AVAILABLE, "tool_missing"),
        "unavailable" => (code::NOT_AVAILABLE, "no_tunnel"),
        _ => (code::NOT_AVAILABLE, "forward_failed"),
    };
    Fail::new(c, kind, r.message)
}

impl SsmForwards {
    async fn open_by(&self, by: ForwardBy<'_>, ssm: &WebSsm, name: &str) -> Result<Box<dyn Tunnel>, Fail> {
        let layer = self.0.upgrade().ok_or_else(|| Fail::new(code::NOT_AVAILABLE, "no_tunnel", "The knowledge layer has ended, so no Session Manager forward can be opened. Nothing was opened."))?;
        let f = layer.open_ssm_forward(by, &request(ssm, name)).await.map_err(|r| self.1.with_code(name, fail(r)))?;
        let followed = self.1.follow(name, f.local_port());
        Ok(Box::new(SsmTunnel(f, followed)) as Box<dyn Tunnel>)
    }
}

impl SsmTunnels for SsmForwards {
    fn open<'a>(&'a self, who: &'a ConversationId, ssm: &'a WebSsm, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(self.open_by(ForwardBy::Agent(who), ssm, name))
    }

    fn open_for_person<'a>(&'a self, ssm: &'a WebSsm, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async move {
            let t = self.open_by(ForwardBy::Person, ssm, name).await?;
            // The person cancelled while the CLI started: the forward goes at once.
            if attempt.is_cancelled() {
                t.close("the person cancelled the connection").await;
                return Err(Fail::new(code::BUSY, "cancelled", "The person cancelled the connection. Nothing was opened."));
            }
            Ok(t)
        })
    }
}

impl Tunnel for SsmTunnel {
    fn local_end(&self) -> LocalEnd {
        LocalEnd::Tcp(self.0.local_port())
    }
    fn kind(&self) -> &'static str {
        "aws_ssm"
    }
    fn through(&self) -> String {
        self.0.profile().to_string()
    }
    fn remote(&self) -> String {
        self.0.remote().to_string()
    }
    fn record(&self) -> Option<String> {
        Some(self.0.record().to_string())
    }
    fn host_fingerprints(&self) -> Vec<String> {
        Vec::new()
    }
    fn restarts(&self) -> Option<TunnelRestarts> {
        self.1.restarts()
    }
    fn end_code(&self) -> (&'static str, Option<String>) {
        end_code(self.0.ended())
    }
    fn ended(&self) -> Option<String> {
        self.0.ended()
    }
    fn wait_ended(&self) -> BoxFuture<'_, String> {
        Box::pin(self.0.wait_ended())
    }
    fn close<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(self.0.close(reason))
    }
}

/// The opener of `layer`, held weakly (the layer's sources hold the web manager), with the restarts `watch` sees in the
/// layer's audit log.
pub fn forwards(layer: &Arc<KnowledgeLayer>, watch: &Arc<TunnelWatch>) -> Arc<SsmForwards> {
    Arc::new(SsmForwards(Arc::downgrade(layer), watch.clone()))
}
