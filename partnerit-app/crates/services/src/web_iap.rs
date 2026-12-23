//! The IAP TCP forwards of the web sessions' `gcp_iap` (job-3ie8): the web tools' opener
//! ([`partnerit_web_tools::tunnel::IapTunnels`]) on the knowledge layer's [`KnowledgeLayer::open_iap_forward`], which knows
//! the linked Google Cloud projects of this core, the workspace rules of an account and writes the `iap_forward_*`
//! records. A wrapper here, as `web_ssm.rs` is for Session Manager: neither the web tools nor the knowledge layer depends
//! on the other.
//!
//! The forward is named after the web session; the sessions panel shows it as the session's `tunnel` row (kind
//! `gcp_iap`, `sessions.rs`), and it ends with the session.

use crate::tunnel_watch::{end_code, Followed, TunnelWatch};
use partnerit_desktop_tools::{code, Fail};
use partnerit_identity::ConversationId;
use partnerit_kb_tools::{ForwardBy, KnowledgeLayer, Refusal, IapForward, IapRequest};
use partnerit_tool_common::attempt::Attempt;
use partnerit_web::route::LocalEnd;
use partnerit_web_tools::tunnel::{BoxFuture, IapTunnels, Tunnel, TunnelRestarts};
use partnerit_web_tools::WebIap;
use std::sync::{Arc, Weak};

/// The web tools' IAP opener on the knowledge layer.
pub struct IapForwards(pub Weak<KnowledgeLayer>, pub Arc<TunnelWatch>);

/// One IAP forward as a web session's tunnel.
struct IapTunnel(IapForward, Followed);

fn request(iap: &WebIap, name: &str) -> IapRequest {
    IapRequest { project: iap.project.clone(), zone: iap.zone.clone(), instance: iap.instance.clone(), port: iap.port, session: name.to_string() }
}

/// The refusal as the web tools' failure: `usage` for a malformed request, `outside_workspace` and the gate's own kinds as
/// they are, the project's and the login's states as usage errors (the agent or the person changes something first),
/// `not_available` for the rest (nothing was opened in every case).
fn fail(r: Refusal) -> Fail {
    let (c, kind) = match r.code.as_str() {
        "usage" => return Fail::usage(r.message),
        "outside_workspace" => (code::BLOCKED, "outside_workspace"),
        "timed_out" => (code::TIMEOUT, "timed_out"),
        "no_operator_window" => (code::BLOCKED, "no_operator_window"),
        "unknown_project" => (code::USAGE, "unknown_project"),
        "not_linked" => (code::USAGE, "not_linked"),
        "project_unusable" => (code::USAGE, "project_unusable"),
        "login_expired" => (code::BLOCKED, "login_expired"),
        "tool_missing" => (code::NOT_AVAILABLE, "tool_missing"),
        "unavailable" => (code::NOT_AVAILABLE, "no_tunnel"),
        _ => (code::NOT_AVAILABLE, "forward_failed"),
    };
    Fail::new(c, kind, r.message)
}

impl IapForwards {
    async fn open_by(&self, by: ForwardBy<'_>, iap: &WebIap, name: &str) -> Result<Box<dyn Tunnel>, Fail> {
        let layer = self.0.upgrade().ok_or_else(|| Fail::new(code::NOT_AVAILABLE, "no_tunnel", "The knowledge layer has ended, so no IAP forward can be opened. Nothing was opened."))?;
        let f = layer.open_iap_forward(by, &request(iap, name)).await.map_err(|r| self.1.with_code(name, fail(r)))?;
        let followed = self.1.follow(name, f.local_port());
        Ok(Box::new(IapTunnel(f, followed)) as Box<dyn Tunnel>)
    }
}

impl IapTunnels for IapForwards {
    fn open<'a>(&'a self, who: &'a ConversationId, iap: &'a WebIap, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(self.open_by(ForwardBy::Agent(who), iap, name))
    }

    fn open_for_person<'a>(&'a self, iap: &'a WebIap, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async move {
            let t = self.open_by(ForwardBy::Person, iap, name).await?;
            // The person cancelled while gcloud started: the forward goes at once.
            if attempt.is_cancelled() {
                t.close("the person cancelled the connection").await;
                return Err(Fail::new(code::BUSY, "cancelled", "The person cancelled the connection. Nothing was opened."));
            }
            Ok(t)
        })
    }
}

impl Tunnel for IapTunnel {
    fn local_end(&self) -> LocalEnd {
        LocalEnd::Tcp(self.0.local_port())
    }
    fn kind(&self) -> &'static str {
        "gcp_iap"
    }
    fn through(&self) -> String {
        self.0.project().to_string()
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
pub fn forwards(layer: &Arc<KnowledgeLayer>, watch: &Arc<TunnelWatch>) -> Arc<IapForwards> {
    Arc::new(IapForwards(Arc::downgrade(layer), watch.clone()))
}
