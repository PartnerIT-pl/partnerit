//! The Azure Bastion tunnels of the web sessions' `azure_bastion` (job-jh8v): the web tools' opener
//! ([`partnerit_web_tools::tunnel::BastionTunnels`]) on the knowledge layer's [`KnowledgeLayer::open_bastion_forward`],
//! which knows the linked Azure subscriptions of this core, the workspace rules of an account and writes the
//! `bastion_forward_*` records. A wrapper here, as `web_iap.rs` is for IAP: neither the web tools nor the knowledge layer
//! depends on the other.
//!
//! The forward is named after the web session; the sessions panel shows it as the session's `tunnel` row (kind
//! `azure_bastion`, `sessions.rs`), and it ends with the session.

use crate::tunnel_watch::{end_code, Followed, TunnelWatch};
use partnerit_desktop_tools::{code, Fail};
use partnerit_identity::ConversationId;
use partnerit_kb_tools::{BastionForward, BastionRequest, ForwardBy, KnowledgeLayer, Refusal};
use partnerit_tool_common::attempt::Attempt;
use partnerit_web::route::LocalEnd;
use partnerit_web_tools::tunnel::{BastionTunnels, BoxFuture, Tunnel, TunnelRestarts};
use partnerit_web_tools::WebBastion;
use std::sync::{Arc, Weak};

/// The web tools' Azure Bastion opener on the knowledge layer.
pub struct BastionForwards(pub Weak<KnowledgeLayer>, pub Arc<TunnelWatch>);

/// One Azure Bastion tunnel as a web session's tunnel.
struct BastionTunnel(BastionForward, Followed);

fn request(b: &WebBastion, name: &str) -> BastionRequest {
    BastionRequest { subscription: b.subscription.clone(), bastion: b.bastion.clone(), resource_group: b.resource_group.clone(), target: b.target.clone(), port: b.port, session: name.to_string() }
}

/// The refusal as the web tools' failure: `usage` for a malformed request, `outside_workspace` and the gate's own kinds as
/// they are, the subscription's and the login's states as usage errors (the agent or the person changes something first),
/// `not_available` for the rest (nothing was opened in every case).
fn fail(r: Refusal) -> Fail {
    let (c, kind) = match r.code.as_str() {
        "usage" => return Fail::usage(r.message),
        "outside_workspace" => (code::BLOCKED, "outside_workspace"),
        "timed_out" => (code::TIMEOUT, "timed_out"),
        "no_operator_window" => (code::BLOCKED, "no_operator_window"),
        "unknown_subscription" => (code::USAGE, "unknown_subscription"),
        "not_linked" => (code::USAGE, "not_linked"),
        "subscription_unusable" => (code::USAGE, "subscription_unusable"),
        "login_expired" => (code::BLOCKED, "login_expired"),
        "tool_missing" => (code::NOT_AVAILABLE, "tool_missing"),
        "unavailable" => (code::NOT_AVAILABLE, "no_tunnel"),
        _ => (code::NOT_AVAILABLE, "forward_failed"),
    };
    Fail::new(c, kind, r.message)
}

impl BastionForwards {
    async fn open_by(&self, by: ForwardBy<'_>, b: &WebBastion, name: &str) -> Result<Box<dyn Tunnel>, Fail> {
        let layer = self.0.upgrade().ok_or_else(|| Fail::new(code::NOT_AVAILABLE, "no_tunnel", "The knowledge layer has ended, so no Azure Bastion tunnel can be opened. Nothing was opened."))?;
        let f = layer.open_bastion_forward(by, &request(b, name)).await.map_err(|r| self.1.with_code(name, fail(r)))?;
        let followed = self.1.follow(name, f.local_port());
        Ok(Box::new(BastionTunnel(f, followed)) as Box<dyn Tunnel>)
    }
}

impl BastionTunnels for BastionForwards {
    fn open<'a>(&'a self, who: &'a ConversationId, b: &'a WebBastion, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(self.open_by(ForwardBy::Agent(who), b, name))
    }

    fn open_for_person<'a>(&'a self, b: &'a WebBastion, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async move {
            let t = self.open_by(ForwardBy::Person, b, name).await?;
            // The person cancelled while az started: the tunnel goes at once.
            if attempt.is_cancelled() {
                t.close("the person cancelled the connection").await;
                return Err(Fail::new(code::BUSY, "cancelled", "The person cancelled the connection. Nothing was opened."));
            }
            Ok(t)
        })
    }
}

impl Tunnel for BastionTunnel {
    fn local_end(&self) -> LocalEnd {
        LocalEnd::Tcp(self.0.local_port())
    }
    fn kind(&self) -> &'static str {
        "azure_bastion"
    }
    fn through(&self) -> String {
        self.0.subscription().to_string()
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
pub fn forwards(layer: &Arc<KnowledgeLayer>, watch: &Arc<TunnelWatch>) -> Arc<BastionForwards> {
    Arc::new(BastionForwards(Arc::downgrade(layer), watch.clone()))
}
