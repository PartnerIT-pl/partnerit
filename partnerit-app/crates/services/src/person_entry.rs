//! The access entry of a person's opening (job-wkbx): one reading and one check for `user_ssh_open`, `user_rdp_open`,
//! `user_vnc_open`, `user_web_open` and `web_open_external`.
//!
//! The Connect dialog shows an entry, the person confirms what waits for a confirmation, and the window then names the
//! entry by its id. The entry can change in between: an agent or another core adds a fact, a collector reads a new value.
//! So the window sends in `shown` what the dialog showed, and [`read`] refuses an entry that is another one now:
//! - `needs_confirmation`: a value of the entry waits for the person's confirmation;
//! - `entry_changed`: a value differs from the one shown.
//!
//! What it returns is the entry that was checked: the opening takes every value from it and does not read it again. An
//! opening that names an entry without `shown` (a script, a window of an earlier version) is only held to the first rule.

use crate::error::ApiError;
use partnerit_feed::partnerit_kb::{AccessEntry, Kb};
use partnerit_feed::partnerit_systems::Host;
use serde::Deserialize;
use serde_json::json;

/// `shown`: the values of the entry as the dialog showed them; a value the entry did not have is left out or null.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Shown {
    pub address: Option<String>,
    pub port: Option<i64>,
    pub display: Option<i64>,
    pub url: Option<String>,
    pub account: Option<String>,
    pub domain: Option<String>,
    pub via: Option<String>,
    pub kubernetes: Option<String>,
    pub aws_ssm: Option<String>,
    pub gcp_iap: Option<String>,
    pub azure_bastion: Option<String>,
    pub core: Option<String>,
    pub serial_port: Option<String>,
    pub line: Option<String>,
    /// Serial: the recorded "ready" lines; absent means on.
    pub ready_lines: Option<bool>,
    /// The context, profile, project or subscription of this core that the dialog showed for the entry's forward. It is
    /// not part of the entry (it is the record's link on this core), so the opening checks it when it chooses the link.
    pub binding: Option<String>,
}

impl Shown {
    /// The first field in which the entry differs from what was shown.
    fn differs(&self, e: &AccessEntry) -> Option<&'static str> {
        let text = |a: &Option<String>, b: &Option<String>| a.as_deref().unwrap_or_default() != b.as_deref().unwrap_or_default();
        [
            ("address", text(&self.address, &e.address)),
            ("port", self.port != e.port),
            ("display", self.display != e.display),
            ("url", text(&self.url, &e.url)),
            ("account", text(&self.account, &e.account)),
            ("domain", text(&self.domain, &e.domain)),
            ("via", text(&self.via, &e.via)),
            ("kubernetes", text(&self.kubernetes, &e.kubernetes)),
            ("aws_ssm", text(&self.aws_ssm, &e.aws_ssm)),
            ("gcp_iap", text(&self.gcp_iap, &e.gcp_iap)),
            ("azure_bastion", text(&self.azure_bastion, &e.azure_bastion)),
            ("core", text(&self.core, &e.core)),
            ("serial_port", text(&self.serial_port, &e.serial_port)),
            ("line", text(&self.line, &e.line)),
            ("ready_lines", self.ready_lines.unwrap_or(true) != e.ready_lines.unwrap_or(true)),
        ]
        .into_iter()
        .find_map(|(field, other)| other.then_some(field))
    }
}

fn error(code: &'static str, kind: &str, detail: String) -> ApiError {
    ApiError::with(code, json!({ "kind": kind, "detail": detail }))
}

/// The refusal of an entry whose `what` is not the one the dialog showed. The detail names the field and no value: the
/// dialog shows the entry again.
pub(crate) fn changed(code: &'static str, what: &str) -> ApiError {
    error(code, "entry_changed", format!("The access entry changed after the dialog showed it ({what}); nothing was opened. Look at it again, then connect."))
}

/// The entry `id` of `protocol` on the host, when it is the one the person saw and nothing in it waits for a confirmation
/// (see the module). `code` is the error code of the command.
pub(crate) fn read(code: &'static str, protocol: &str, host: Option<&Host>, kb: Option<&Kb>, id: &str, shown: Option<&Shown>) -> Result<AccessEntry, ApiError> {
    let (Some(h), Some(kb)) = (host, kb) else {
        return Err(error(code, "no_entry", "The access entry cannot be read: the host or the knowledge base is not known on this core.".into()));
    };
    let e = kb
        .access_entries(&h.id, &h.systems, false)
        .into_iter()
        .find(|e| e.protocol == protocol && e.id == id)
        .ok_or_else(|| error(code, "no_entry", format!("Host {} has no {} access entry '{id}'.", h.short_id(), protocol.to_ascii_uppercase())))?;
    if let Some(field) = shown.and_then(|s| s.differs(&e)) {
        return Err(changed(code, field));
    }
    if e.needs_confirmation {
        return Err(error(code, "needs_confirmation", "A value of the access entry waits for the person's confirmation; nothing was opened. Look at it again and confirm it, then connect.".into()));
    }
    Ok(e)
}

/// The record's link the forward uses: the one the dialog showed while it is still a link of the record, else the first.
pub(crate) fn binding(code: &'static str, linked: Vec<String>, shown: Option<&Shown>) -> Result<Option<String>, ApiError> {
    match shown.and_then(|s| s.binding.as_deref()).map(str::trim).filter(|b| !b.is_empty()) {
        Some(b) if linked.iter().any(|l| l == b) => Ok(Some(b.to_string())),
        Some(_) => Err(changed(code, "the link of the record")),
        None => Ok(linked.into_iter().next()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{confirm, set, Fields};
    use partnerit_feed::partnerit_kb::{AgentFactInput, Subject};
    use partnerit_feed::partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation, Registry};

    const BY: &str = "alice.example";
    const CODE: &str = "user_web_open_failed";

    struct Fixture {
        _dir: tempfile::TempDir,
        registry: Registry,
        kb: Kb,
        host: Host,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("systems")).unwrap();
        let kb = Kb::open(&dir.path().join("kb")).unwrap();
        let fp = Fingerprint::new(FingerprintKind::SshHostKey, "SHA256", "SHA256:fakeFingerprint1").unwrap();
        let Observation::New { host } = registry.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap() else { panic!("a new host") };
        Fixture { _dir: dir, registry, kb, host }
    }

    impl Fixture {
        fn agent(&self, protocol: &str, field: &str, value: &str) {
            let fact = AgentFactInput {
                subject: Subject::Network,
                name: None,
                key: Some(format!("access.{protocol}[main].{field}")),
                value: value.into(),
                basis: "read from the runbook".into(),
                protocol: "ssh".into(),
                session: None,
                author: "claude:conv-example".into(),
            };
            self.kb.add_agent_fact(&self.host.id, None, &fact).unwrap();
        }
        fn person(&self, protocol: &str, fields: Fields) {
            set(&self.registry, &self.kb, BY, &self.host.id, protocol, Some("main"), &fields, None).unwrap();
        }
        fn read(&self, protocol: &str, shown: Option<&Shown>) -> Result<AccessEntry, ApiError> {
            read(CODE, protocol, Some(&self.host), Some(&self.kb), "main", shown)
        }
    }

    fn kind(r: Result<AccessEntry, ApiError>) -> String {
        r.unwrap_err().data["kind"].as_str().unwrap().to_string()
    }

    #[test]
    fn an_entry_opens_only_as_the_dialog_showed_it() {
        let f = fixture();
        let url = "https://pve.example.test:8006/";
        f.person("web", Fields { url: Some(url.into()), ..Fields::default() });
        // The dialog shows the URL in the form it is stored.
        let shown = Shown { url: f.read("web", None).unwrap().url, ..Shown::default() };
        assert!(shown.url.as_deref().is_some_and(|u| url.starts_with(u)));
        assert_eq!(f.read("web", Some(&shown)).unwrap().url, shown.url, "confirmed and unchanged: no question");

        // A route nobody confirmed arrives after the dialog was shown.
        f.agent("web", "via", "tester@jump.example.test:22");
        assert_eq!(kind(f.read("web", Some(&shown))), "entry_changed");
        assert_eq!(kind(f.read("web", None)), "needs_confirmation", "also without what was shown");
        let seen = Shown { via: Some("tester@jump.example.test:22".into()), ..shown.clone() };
        assert_eq!(kind(f.read("web", Some(&seen))), "needs_confirmation", "seen, not confirmed");
        let e = crate::access::host_access(&f.registry, &f.kb, &f.host.id, false).unwrap().entries.remove(0);
        let ids: Vec<String> = e.sources.iter().filter(|s| s.field == "via").map(|s| s.fact_id.clone()).collect();
        confirm(&f.registry, &f.kb, BY, &f.host.id, "web", "main", &ids).unwrap();
        assert!(f.read("web", Some(&seen)).is_ok(), "confirmed");
        assert_eq!(kind(f.read("web", Some(&shown))), "entry_changed", "a dialog that showed no route");
    }

    #[test]
    fn every_value_of_every_protocol_counts() {
        let f = fixture();
        for p in ["ssh", "rdp", "vnc"] {
            let first = Fields { address: Some("web01.example.test".into()), port: Some(2222), account: Some("admin".into()), ..Fields::default() };
            f.person(p, first);
            let shown = Shown { address: Some("web01.example.test".into()), port: Some(2222), account: Some("admin".into()), ..Shown::default() };
            assert!(f.read(p, Some(&shown)).is_ok(), "{p}");
            // The person's own edit in another window counts too: the dialog showed the old value.
            f.person(p, Fields { address: Some("other.example.test".into()), ..Fields::default() });
            let e = f.read(p, Some(&shown)).unwrap_err();
            assert_eq!(e.data["kind"], "entry_changed", "{p}");
            let detail = e.data["detail"].as_str().unwrap();
            assert!(detail.contains("(address)") && !detail.contains("example.test"), "{detail}");
        }
        assert_eq!(kind(read(CODE, "ssh", Some(&f.host), Some(&f.kb), "gone", None)), "no_entry");
        assert_eq!(kind(read(CODE, "ssh", None, Some(&f.kb), "main", None)), "no_entry");
    }

    #[test]
    fn a_forward_uses_the_link_that_was_shown() {
        let linked = || vec!["prod".to_string(), "test".to_string()];
        let shown = |b: &str| Shown { binding: Some(b.into()), ..Shown::default() };
        assert_eq!(binding(CODE, linked(), None).unwrap().as_deref(), Some("prod"));
        assert_eq!(binding(CODE, linked(), Some(&Shown::default())).unwrap().as_deref(), Some("prod"));
        assert_eq!(binding(CODE, linked(), Some(&shown("test"))).unwrap().as_deref(), Some("test"));
        assert_eq!(binding(CODE, linked(), Some(&shown("gone"))).unwrap_err().data["kind"], "entry_changed");
        assert_eq!(binding(CODE, vec![], None).unwrap(), None);
    }
}
