//! The `kubectl port-forward` tunnels of the web sessions' `kubernetes` (job-kps7): the web tools' opener
//! ([`partnerit_web_tools::tunnel::KubeTunnels`]) on the knowledge layer's [`KnowledgeLayer::open_port_forward`], which knows
//! the linked contexts of this core, the workspace rules of a cluster and writes the `kube_forward_*` records. A wrapper
//! here, as `web_tunnel.rs` is for SSH: neither the web tools nor the knowledge layer depends on the other.
//!
//! The forward is named after the web session; the sessions panel shows it as the session's `tunnel` row (kind
//! `kubernetes`, `sessions.rs`), and it ends with the session.

use crate::tunnel_watch::{end_code, Followed, TunnelWatch};
use partnerit_desktop_tools::{code, Fail};
use partnerit_identity::ConversationId;
use partnerit_kb_tools::{ForwardBy, ForwardRequest, ForwardTarget, KnowledgeLayer, PortForward, Refusal};
use partnerit_tool_common::attempt::Attempt;
use partnerit_web::route::LocalEnd;
use partnerit_web_tools::tunnel::{BoxFuture, KubeTunnels, Tunnel, TunnelRestarts};
use partnerit_web_tools::WebKube;
use std::sync::{Arc, Weak};

/// The web tools' port-forward opener on the knowledge layer.
pub struct KubeForwards(pub Weak<KnowledgeLayer>, pub Arc<TunnelWatch>);

/// One port-forward as a web session's tunnel.
struct KubeTunnel(PortForward, Followed);

fn request(kube: &WebKube, name: &str) -> ForwardRequest {
    let target = match (&kube.service, &kube.pod) {
        (Some(s), _) => ForwardTarget::Service(s.clone()),
        (None, Some(p)) => ForwardTarget::Pod(p.clone()),
        (None, None) => ForwardTarget::Service(String::new()),
    };
    ForwardRequest { context: kube.context.clone(), kubeconfig: kube.kubeconfig.clone(), namespace: kube.namespace.clone(), target, port: kube.port, session: name.to_string() }
}

/// The refusal as the web tools' failure: `usage` for a malformed request, `outside_workspace` and the gate's own kinds as
/// they are, `not_available` for the rest (nothing was opened in every case).
fn fail(r: Refusal) -> Fail {
    let (c, kind) = match r.code.as_str() {
        "usage" => return Fail::usage(r.message),
        "outside_workspace" => (code::BLOCKED, "outside_workspace"),
        "timed_out" => (code::TIMEOUT, "timed_out"),
        "no_operator_window" => (code::BLOCKED, "no_operator_window"),
        "unknown_context" => (code::USAGE, "unknown_context"),
        "not_linked" => (code::USAGE, "not_linked"),
        "needs_kubeconfig" => (code::USAGE, "needs_kubeconfig"),
        "context_unusable" => (code::USAGE, "context_unusable"),
        "tool_missing" => (code::NOT_AVAILABLE, "tool_missing"),
        _ => (code::NOT_AVAILABLE, "forward_failed"),
    };
    Fail::new(c, kind, r.message)
}

impl KubeForwards {
    async fn open_by(&self, by: ForwardBy<'_>, kube: &WebKube, name: &str) -> Result<Box<dyn Tunnel>, Fail> {
        let layer = self.0.upgrade().ok_or_else(|| Fail::new(code::NOT_AVAILABLE, "no_tunnel", "The knowledge layer has ended, so no port-forward can be opened. Nothing was opened."))?;
        let f = layer.open_port_forward(by, &request(kube, name)).await.map_err(|r| self.1.with_code(name, fail(r)))?;
        let followed = self.1.follow(name, f.local_port());
        Ok(Box::new(KubeTunnel(f, followed)) as Box<dyn Tunnel>)
    }
}

impl KubeTunnels for KubeForwards {
    fn open<'a>(&'a self, who: &'a ConversationId, kube: &'a WebKube, name: &'a str) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(self.open_by(ForwardBy::Agent(who), kube, name))
    }

    fn open_for_person<'a>(&'a self, kube: &'a WebKube, name: &'a str, attempt: &'a Attempt) -> BoxFuture<'a, Result<Box<dyn Tunnel>, Fail>> {
        Box::pin(async move {
            let t = self.open_by(ForwardBy::Person, kube, name).await?;
            // The person cancelled while kubectl started: the forward goes at once.
            if attempt.is_cancelled() {
                t.close("the person cancelled the connection").await;
                return Err(Fail::new(code::BUSY, "cancelled", "The person cancelled the connection. Nothing was opened."));
            }
            Ok(t)
        })
    }
}

impl Tunnel for KubeTunnel {
    fn local_end(&self) -> LocalEnd {
        LocalEnd::Tcp(self.0.local_port())
    }
    fn kind(&self) -> &'static str {
        "kubernetes"
    }
    fn through(&self) -> String {
        self.0.context().to_string()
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
pub fn forwards(layer: &Arc<KnowledgeLayer>, watch: &Arc<TunnelWatch>) -> Arc<KubeForwards> {
    Arc::new(KubeForwards(Arc::downgrade(layer), watch.clone()))
}
