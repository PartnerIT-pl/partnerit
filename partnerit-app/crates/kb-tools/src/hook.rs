//! The `knowledge` field of `tmux_ssh_connect`'s result: what is known about the host the session reached. Nothing is
//! typed into the session: when the host has no facts yet, or only old ones, the field tells the agent to call
//! `kb_collect` once, so the collection is an explicit, visible tool call that never mixes with the agent's first
//! command.

use partnerit_identity::ConversationId;
use partnerit_mcp::LaunchScope;
use partnerit_ssh::{ConnectHook, HookFuture};
use serde_json::{json, Value};

use partnerit_kb::Target;

use crate::collect::source_name;
use crate::layer::{age_text, host_label, HostOf, KnowledgeLayer};

impl KnowledgeLayer {
    /// The `knowledge` value for a logged-in session, as a launch with `scope` may read it.
    pub async fn knowledge(&self, session: &str, scope: &LaunchScope) -> Value {
        let view = self.view_of(scope);
        let host = match self.host_of_session(session, &view) {
            HostOf::Known(h) => h,
            HostOf::Refused { status, message } => return json!({"status": status, "message": message}),
        };
        self.sync_placement(&host);
        let systems = self.systems_of(&host, &view);
        let granted = crate::reader::granted(&view, &host.id);
        // The host's own switches keep applying in its systems; the effective ones are the union (see `Settings`).
        let effective = self.settings.effective(&host.id, &self.stored(&host.id).map(|h| h.systems).unwrap_or_default());
        let switches = effective.switches;
        let last = self.last_collection(&host.id);
        let mut v = json!({
            "host": host.id,
            "host_label": host_label(&host),
            "systems": self.system_entries(&host, &systems, true, &view).await,
            "facts_collected": match &last {
                Some((at, age)) => json!(format!("{} ago ({at})", age_text(*age))),
                None => json!("never"),
            },
            "more": "kb_system gives the whole document of a system or of this host; kb_search finds facts and notes; kb_note records what you learn that is not in the facts (name the system the note is about when the host is in several).",
        });
        if granted {
            v["more"] = json!("kb_system gives the facts about this host; what you learn about the host itself goes to kb_fact.");
        }
        self.add_reach(&mut v, &host);
        if let Some(text) = self.not_joined(&host, &view) {
            v["not_joined"] = json!(text);
        }
        if systems.is_empty() {
            // Only a host with no system has a digest and issues of its own.
            let digest = self.kb.system_digest(&Target::Host(host.id.clone()), self.seen(&view).sight(), self.options.digest_bytes).unwrap_or_else(|e| format!("(the digest could not be made: {e})"));
            v["digest"] = json!(digest);
            if granted {
                v["not_in_your_workspace"] = json!(crate::reader::granted_text(host.kind));
            } else if view.workspace().is_some() {
                v["assignment"] = json!("This host is not in a system yet, so it has no issues. When you know which system it belongs to, place it with kb_add_host (`host` and `system`; kb_add_system creates a system that is missing); otherwise leave it, the user assigns it in the application.");
            } else {
                v["open_issues"] = self.open_issues(&host, None, &view).await;
                v["assignment"] = json!("This host is not in a system yet. When you know which system it belongs to, place it with kb_add_host (`host` and `system`; kb_add_system creates a system that is missing); otherwise leave it, the user assigns it in the application. Its issues are in the `general` database with the label host:<short id>.");
            }
        }
        if switches.collection_disabled {
            let off: Vec<String> = effective
                .sources
                .iter()
                .filter(|(_, sw)| sw.collection_disabled)
                .map(|(t, _)| source_name(t, &systems))
                .collect();
            v["collection"] = json!(format!("turned off by the user for {}: do not call kb_collect", off.join(", ")));
        } else {
            let stale = match &last {
                None => Some("Nothing has been collected about this host yet.".to_string()),
                Some((_, age)) if *age >= self.options.freshness => Some(format!("The facts about this host are {} old.", age_text(*age))),
                _ => None,
            };
            if let Some(why) = stale {
                v["instruction"] = json!(format!(
                    "{why} Call kb_collect once (session \"{session}\") before you start your work: it runs read-only commands in this session, visible to the user, and records what it finds. Do not run anything else in the session while it runs."
                ));
            }
        }
        v
    }
}

impl ConnectHook for KnowledgeLayer {
    fn after_connect<'a>(&'a self, who: &'a ConversationId, session: &'a str) -> HookFuture<'a> {
        Box::pin(async move { Some(self.knowledge(session, &self.scope_of(who)).await) })
    }
}
