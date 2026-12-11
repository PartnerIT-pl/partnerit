//! The knowledge layer: what the collection, the connect hook and the tools share. It finds the registry's host of an
//! SSH session, builds the catalogue of names, keeps the knowledge base's placement of a host in step with the
//! registry, reads the open issues of a system without writing, and says how old the facts are.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use partnerit_audit::Writer;
use partnerit_beads::{Beads, Filter, Target as BeadsTarget};
use partnerit_kb::{Catalog, HostInfo, Kb, SystemInfo, Target};
use partnerit_secrets::IncidentSink;
use partnerit_ssh::SshManager;
use partnerit_systems::{Host, Observation, Registry, System};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::settings::Settings;

/// Tuning of the layer. The defaults are the plan's.
#[derive(Debug, Clone)]
pub struct Options {
    /// A collector whose last complete run is newer than this is not run again without `refresh`, and a host whose
    /// newest run is older gets the instruction to collect after a connect. Default 24 h.
    pub freshness: Duration,
    /// Time budget of one collection, checked between commands (a running command is never cut). Default 60 s.
    pub budget: Duration,
    /// Bound of the digest after a connect. Default 2 KiB.
    pub digest_bytes: usize,
    /// Open issues listed by title. Default 5.
    pub issues_shown: usize,
    /// Longest wait for the issue database. Default 10 s.
    pub issues_wait: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            freshness: Duration::from_secs(24 * 3600),
            budget: Duration::from_secs(60),
            digest_bytes: partnerit_kb::tools::DEFAULT_DIGEST_BYTES,
            issues_shown: 5,
            issues_wait: Duration::from_secs(10),
        }
    }
}

/// The knowledge base at work for the agents: see the crate documentation.
pub struct KnowledgeLayer {
    pub(crate) kb: Arc<Kb>,
    /// Weak: the SSH manager holds this layer as its connect hook.
    pub(crate) ssh: Weak<SshManager>,
    pub(crate) systems: Arc<Registry>,
    pub(crate) beads: Option<Beads>,
    pub(crate) audit: Arc<Writer>,
    pub(crate) incidents: Arc<dyn IncidentSink>,
    pub(crate) settings: Settings,
    pub(crate) options: Options,
    /// Told of a host this layer recorded for the first time (see [`KnowledgeLayer::on_new_host`]).
    pub(crate) new_host: Mutex<Option<NewHostCallback>>,
}

/// What the layer calls when its connect recorded a host the registry did not know.
pub type NewHostCallback = Arc<dyn Fn(Host) + Send + Sync>;

/// The registry's host of a session, or why there is none.
pub(crate) enum HostOf {
    Known(Host),
    Refused { status: &'static str, message: String },
}

/// How many of a host's systems get their whole digest in one result (see [`KnowledgeLayer::system_entries`]).
pub(crate) const FULL_DIGESTS: usize = 3;

/// A registry name before it goes into a text for a model: a secret is replaced by its marker.
pub(crate) fn clean(s: &str) -> String {
    if partnerit_secrets::scan(s).is_empty() {
        s.to_string()
    } else {
        partnerit_secrets::redact(s).text
    }
}

/// Parses the knowledge base's timestamps (`YYYY-MM-DDTHH:MM:SS.mmmZ`, UTC).
pub(crate) fn parse_ts(s: &str) -> Option<OffsetDateTime> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<u32>().ok());
    let month = time::Month::try_from(n(5..7)? as u8).ok()?;
    let date = time::Date::from_calendar_date(n(0..4)? as i32, month, n(8..10)? as u8).ok()?;
    let millis = if b.len() >= 23 && b[19] == b'.' { n(20..23)? as u16 } else { 0 };
    let t = time::Time::from_hms_milli(n(11..13)? as u8, n(14..16)? as u8, n(17..19)? as u8, millis).ok()?;
    Some(time::PrimitiveDateTime::new(date, t).assume_utc())
}

/// Whole days and hours, for an agent.
pub(crate) fn age_text(d: Duration) -> String {
    let h = d.as_secs() / 3600;
    match h {
        0 => format!("{} minute(s)", d.as_secs() / 60),
        1..=47 => format!("{h} hour(s)"),
        _ => format!("{} day(s)", h / 24),
    }
}

pub(crate) fn host_label(h: &Host) -> String {
    match &h.machine_name {
        Some(n) => format!("{} ({})", clean(n), h.short_id()),
        None => h.short_id(),
    }
}

impl KnowledgeLayer {
    pub fn kb(&self) -> &Arc<Kb> {
        &self.kb
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn options(&self) -> &Options {
        &self.options
    }

    /// Sets the function called once for each host this layer records for the first time. The `knowledge` field of
    /// `tmux_ssh_connect` is built while the connect runs, so the layer is always the first to observe a new host:
    /// whoever else observes the same connect afterwards sees it as known. The registry answers `New` exactly once
    /// per host, so the function is called exactly once; it must not block. It replaces a function set earlier.
    pub fn on_new_host(&self, f: NewHostCallback) {
        *self.new_host.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
    }

    pub(crate) fn ssh(&self) -> Option<Arc<SshManager>> {
        self.ssh.upgrade()
    }

    /// The registry's host of a logged-in session. Observing a known host again changes nothing; a new one is
    /// recorded (as the window does after every connect). Facts are filed only for a host the registry is sure of.
    pub(crate) fn host_of_session(&self, session: &str) -> HostOf {
        let Some(ssh) = self.ssh() else {
            return HostOf::Refused { status: "no_ssh", message: "The SSH layer is not available.".into() };
        };
        let Some(evidence) = ssh.host_evidence(session) else {
            return HostOf::Refused {
                status: "not_logged_in",
                message: format!("Session '{session}' has not finished its login, so its host is not known yet. Check it with tmux_ssh_status."),
            };
        };
        match self.systems.observe(&evidence) {
            Ok(Observation::New { host }) => {
                let f = self.new_host.lock().unwrap_or_else(|p| p.into_inner()).clone();
                if let Some(f) = f {
                    f(host.clone());
                }
                HostOf::Known(host)
            }
            Ok(Observation::Known { host, name_changed: None, .. }) => HostOf::Known(host),
            Ok(Observation::Known { host, name_changed: Some(_), .. }) => HostOf::Refused {
                status: "machine_name_changed",
                message: format!(
                    "The host of session '{session}' has the host key of the known host {} but reports another machine name. Until the user confirms in the application that it is the same machine, nothing is read from or written to the knowledge base for it.",
                    host.short_id()
                ),
            },
            Ok(Observation::KeyChanged { host }) => HostOf::Refused {
                status: "host_key_changed",
                message: format!(
                    "The host of session '{session}' has the address and name of the known host {} but a different host key (a reinstalled server, or another machine). The user decides in the application; until then nothing is read from or written to the knowledge base for it.",
                    host.short_id()
                ),
            },
            Ok(Observation::Ambiguous { hosts }) => HostOf::Refused {
                status: "host_ambiguous",
                message: format!(
                    "The host of session '{session}' matches {} known hosts equally well (clones with the same host key, name and address). The user decides in the application which one it is; until then nothing is read from or written to the knowledge base for it.",
                    hosts.len()
                ),
            },
            Ok(Observation::Unidentified) => HostOf::Refused {
                status: "host_not_identified",
                message: format!("The host key of session '{session}' could not be read, so the host cannot be identified and nothing is read from or written to the knowledge base for it."),
            },
            Err(e) => HostOf::Refused { status: "registry_error", message: format!("The registry of hosts could not record the host: {e}") },
        }
    }

    /// The names of the registry, each checked for secrets.
    pub(crate) fn catalog(&self) -> Catalog {
        Catalog {
            systems: self.systems.systems().into_iter().map(|s| SystemInfo { id: s.id, name: clean(&s.name), role: None, area: s.area }).collect(),
            hosts: self.systems.hosts().into_iter().map(|h| HostInfo { id: h.id, name: h.machine_name.as_deref().map(clean), systems: h.systems }).collect(),
        }
    }

    /// When the registry places the host in a system and the knowledge base still has unplaced notes of it (written
    /// before it had one, for example after a crash between the registry's write and the move), they move into the
    /// host's first system ([`partnerit_kb::Kb::assign_host`] does nothing when there are none).
    pub(crate) fn sync_placement(&self, host: &Host) {
        if let Some(first) = host.systems.first() {
            let _ = self.kb.assign_host(&host.id, first);
        }
    }

    /// The systems of a host, in the order the registry holds them (the order they were added). Empty while the host
    /// has none.
    pub(crate) fn systems_of(&self, host: &Host) -> Vec<System> {
        self.systems.systems_of(&host.id).unwrap_or_default()
    }

    /// One entry per system of a host for an agent: `{id, name, prefix, digest}` (and `open_issues` when `issues`).
    /// The first [`FULL_DIGESTS`] systems in placement order carry their digest; the others only name, prefix and a
    /// pointer to `kb_system`, so the result stays bounded however many systems a host has.
    pub(crate) async fn system_entries(&self, host: &Host, systems: &[System], issues: bool) -> Vec<Value> {
        let catalog = self.catalog();
        let mut out = Vec::new();
        for (i, s) in systems.iter().enumerate() {
            let mut e = Self::system_json(s);
            if i < FULL_DIGESTS {
                e["digest"] = json!(self.kb.system_digest(&Target::System(s.id.clone()), &catalog, self.options.digest_bytes).unwrap_or_else(|e| format!("(the digest could not be made: {e})")));
                if issues {
                    e["open_issues"] = self.open_issues(host, Some(s)).await;
                }
            } else {
                e["digest"] = Value::Null;
                if issues {
                    e["open_issues"] = Value::Null;
                }
                e["see"] = json!(format!("kb_system with system \"{}\" gives its digest, document and open issues", s.prefix));
            }
            out.push(e);
        }
        out
    }

    /// `{id, name, prefix}` of a system, the name checked for secrets.
    pub(crate) fn system_json(s: &System) -> Value {
        json!({"id": s.id, "name": clean(&s.name), "prefix": s.prefix})
    }

    /// The newest complete run on a host and its age.
    pub(crate) fn last_collection(&self, host: &str) -> Option<(String, Duration)> {
        let newest = self.kb.runs(host).into_iter().filter(|r| r.complete).map(|r| r.collected_at).max()?;
        let age = parse_ts(&newest).map(|t| (OffsetDateTime::now_utc() - t).unsigned_abs()).unwrap_or(Duration::MAX);
        Some((newest, age))
    }

    /// The open issues of a system (or of an unassigned host in the general database, by its label), read without
    /// writing: no database is created. Bounded in time.
    pub(crate) async fn open_issues(&self, host: &Host, system: Option<&System>) -> Value {
        let Some(beads) = self.beads.clone() else {
            return json!({"available": false, "message": "The issue databases are not available in this build."});
        };
        let (target, label, database) = match system {
            Some(s) => match BeadsTarget::system(&s.id) {
                Ok(t) => (t, None, s.prefix.clone()),
                Err(e) => return json!({"available": false, "message": e.to_string()}),
            },
            None => {
                let label = format!("host:{}", host.short_id());
                (BeadsTarget::General, Some(label.clone()), format!("general (label {label})"))
            }
        };
        let shown = self.options.issues_shown;
        let read = tokio::task::spawn_blocking(move || -> Result<Vec<partnerit_beads::Issue>, String> {
            match beads.existing(target).map_err(|e| e.to_string())? {
                None => Ok(Vec::new()),
                Some(db) => db.list(&Filter { labels: label.into_iter().collect(), ..Filter::default() }).map_err(|e| e.to_string()),
            }
        });
        match tokio::time::timeout(self.options.issues_wait, read).await {
            Ok(Ok(Ok(list))) => {
                let first: Vec<Value> = list
                    .iter()
                    .take(shown)
                    .map(|i| {
                        let mut t: String = partnerit_secrets::redact(&i.title).text.chars().take(120).collect();
                        if i.title.chars().count() > 120 {
                            t.push('…');
                        }
                        json!({"id": i.id, "title": t, "status": i.status})
                    })
                    .collect();
                json!({"database": database, "open": list.len(), "first": first, "read_with": "the bd tool (list, show)"})
            }
            Ok(Ok(Err(e))) => json!({"database": database, "available": false, "message": format!("the issues could not be read: {}", partnerit_secrets::redact(&e).text)}),
            Ok(Err(_)) => json!({"database": database, "available": false, "message": "the issue read was interrupted"}),
            Err(_) => json!({"database": database, "available": false, "message": "the issue database did not answer in time"}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_and_ages() {
        let t = parse_ts("2026-12-08T10:11:12.345Z").unwrap();
        assert_eq!((t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second(), t.millisecond()), (2026, 12, 8, 10, 11, 12, 345));
        assert!(parse_ts("2026-13-08T10:11:12.345Z").is_none());
        assert!(parse_ts("garbage").is_none());
        assert_eq!(age_text(Duration::from_secs(90)), "1 minute(s)");
        assert_eq!(age_text(Duration::from_secs(5 * 3600)), "5 hour(s)");
        assert_eq!(age_text(Duration::from_secs(72 * 3600)), "3 day(s)");
    }

    #[test]
    fn a_secret_in_a_name_is_replaced() {
        let token = ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat();
        let c = clean(&format!("web {token}"));
        assert!(!c.contains(&token) && c.contains("[REDACTED:"), "{c}");
        assert_eq!(clean("web01"), "web01");
    }
}
