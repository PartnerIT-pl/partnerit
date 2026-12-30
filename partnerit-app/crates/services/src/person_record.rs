//! What a session the person opened to a typed address leaves in the registry, when the protocol cannot identify the
//! machine: a web panel, and a VNC server that is reached directly or on another machine than the tunnel's SSH host
//! (owner's decision of 2026-12-16, point 6). SSH and RDP have a key or a certificate and go through the registry's
//! matching (`ssh_person.rs`, `desktop_person.rs`).
//!
//! Deliberate difference from the rule for agents, for whom an address alone never makes a host: the person chose the
//! address and the connection succeeded, so there is a host there and the person wants it in the list. The record has
//! no fingerprint and who opened it as `added_by_person`; the first connection that shows a key gives it its identity
//! (the registry's rule 3). What an agent's connect records is unchanged.
//!
//! - no host was reached at the address's host part before: a host is recorded;
//! - exactly one was: it is that host;
//! - several were: nothing is recorded, the person knows which one it is and can add the way in by hand;
//! - an address of this core's own computer is no host of the registry.

use crate::services::Services;
use partnerit_kb_tools::sources::{host_part, is_loopback};
use partnerit_kb_tools::Connection;
use partnerit_systems::{Host, PersonHostAddition, Registry};
use std::sync::Arc;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reached {
    Known(Host),
    New(Host),
}

/// The host of the registry at `address` (a host name or IP address, or an origin), recorded when there is none. `by` is
/// the person.
pub(crate) fn host_at(systems: &Registry, address: &str, by: &str) -> Option<Reached> {
    let part = host_part(address)?;
    if is_loopback(&part) {
        return None;
    }
    let mut there = systems.hosts().into_iter().filter(|h| h.is_host() && h.known_addresses().any(|a| host_part(&a.address).as_deref() == Some(&part)));
    match (there.next(), there.next()) {
        (Some(one), None) => return Some(Reached::Known(one)),
        (Some(_), Some(_)) => return None,
        _ => {}
    }
    // Port 22: the registry records where SSH answers, and a login there later finds this record. The port of this
    // connection is in the way in.
    match systems.add_host_by_person(&part, 22, None, None, None, by, false) {
        Ok(PersonHostAddition::Created(h)) => Some(Reached::New(h)),
        // Recorded by somebody else in this moment.
        Ok(PersonHostAddition::Conflict(_)) => None,
        Err(e) => {
            eprintln!("[PartnerIT] the host of a person's session could not be recorded: {e}");
            None
        }
    }
}

/// Records a connected session of `protocol` on the host at `address` (see the module).
pub(crate) fn record_by_address(services: &Arc<Services>, protocol: &str, address: &str, way: &Connection) {
    let Some(systems) = services.running().and_then(|r| r.systems.clone()) else { return };
    let id = match host_at(&systems, address, &services.user_label()) {
        None => return,
        Some(Reached::Known(h)) => h.id,
        Some(Reached::New(h)) => {
            // Reached before it is announced, so it is not told as "not connected yet".
            crate::services::record_reach(&systems, &h, &crate::services::core_ref(services.core()));
            if let Some(now) = systems.host(&h.id) {
                crate::services::announce_recorded(&Arc::downgrade(services), now);
            }
            h.id
        }
    };
    record_way(services, protocol, &id, way);
}

/// Records how this core reached the host `id` of its registry.
fn record_way(services: &Arc<Services>, protocol: &str, id: &str, way: &Connection) {
    let Some(r) = services.running() else { return };
    let Some(host) = r.systems.as_ref().and_then(|s| s.host(id)).filter(Host::is_host) else { return };
    if let Some(systems) = &r.systems {
        crate::services::record_reach(systems, &host, &crate::services::core_ref(services.core()));
    }
    if let Some(Err(e)) = r.knowledge.as_ref().map(|k| k.record_connection(&host, protocol, way)) {
        eprintln!("[PartnerIT] the connection to host {} could not be recorded: {e}", host.short_id());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation};

    #[test]
    fn a_typed_address_is_recorded_once_and_its_first_ssh_login_is_the_same_host() {
        let dir = tempfile::tempdir().unwrap();
        let r = Registry::open(&dir.path().join("systems")).unwrap();
        let Some(Reached::New(h)) = host_at(&r, "https://Panel.example.test:8443/login", "user-test") else { panic!("a new host") };
        assert_eq!((h.addresses[0].address.as_str(), h.added_by_person.as_ref().map(|p| p.user.as_str())), ("panel.example.test:22", Some("user-test")));
        assert!(h.awaits_identity() && h.systems.is_empty());
        let Some(Reached::Known(again)) = host_at(&r, "panel.example.test", "user-test") else { panic!("the same host") };
        assert_eq!((again.id.as_str(), r.hosts().len()), (h.id.as_str(), 1));
        let key = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", "SHA256:fakePanelKey").unwrap();
        let Observation::Known { host, .. } = r.observe(&Evidence::new("panel.example.test", 22, Some("panel"), vec![key])).unwrap() else { panic!("the added record") };
        assert_eq!(host.id, h.id);
    }

    #[test]
    fn loopback_and_an_address_of_several_hosts_record_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let r = Registry::open(&dir.path().join("systems")).unwrap();
        for a in ["localhost", "127.0.0.1", "http://[::1]:8080/", ""] {
            assert_eq!(host_at(&r, a, "user-test"), None, "{a}");
        }
        assert!(r.hosts().is_empty());
        for (port, key) in [(22, "SHA256:fakeKeyA"), (2222, "SHA256:fakeKeyB")] {
            r.observe(&Evidence::new("192.0.2.10", port, None, vec![Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", key).unwrap()])).unwrap();
        }
        assert_eq!(host_at(&r, "192.0.2.10", "user-test"), None);
        assert_eq!(r.hosts().len(), 2);
    }
}
