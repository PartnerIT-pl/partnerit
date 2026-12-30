//! Which server a session is about (job-7qhx.20, finding V01 of the UX audit).
//!
//! Every record of a session carries the session's key in its `session` field. The writer looks the key up here and,
//! when the session is bound to a server, adds `data.context.server` (the address the person would recognise:
//! `host`, or `host:port` for a port that is not the protocol's own) and, when the registry knows the host and the
//! caller did not name one, fills the record's `host` with the registry's host id. A caller cannot forget either: the
//! session binds itself once when it is made ([`bind_session`]), and every record written for its key from then on,
//! by any crate (a tool, an approval, a lease, an operator step), carries them.
//!
//! The binding is process-wide on purpose. A session key is unique (`<transport>-<48 random bits>`), so one map serves
//! every writer of the process (the user's log and a core's log), and the crates that make sessions do not need the
//! writer to bind them. The map is bounded: when it holds [`MAX_BOUND`] keys the oldest are dropped, so a session that
//! old writes records without a server, which is the state of records written before this field existed.
//!
//! What is stored is a host and a port only. [`server_label`] cuts a scheme, user information, a path, a query and a
//! fragment away, because an address or a URL can hold a secret there (`https://user:pass@host/?token=...`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

/// Most sessions kept bound at once.
pub const MAX_BOUND: usize = 4096;

/// What a session is bound to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Server {
    /// `host` or `host:port` (see [`server_label`]).
    pub label: String,
    /// The registry's host id, when the registry knows the host.
    pub host_id: Option<String>,
}

/// A bound session: its address now, and the host id with the address it was given for.
struct Entry {
    label: String,
    host_id: Option<(String, String)>,
}

#[derive(Default)]
struct Bound {
    map: HashMap<String, Entry>,
    order: VecDeque<String>,
}

fn bound() -> &'static Mutex<Bound> {
    static BOUND: OnceLock<Mutex<Bound>> = OnceLock::new();
    BOUND.get_or_init(|| Mutex::new(Bound::default()))
}

fn lock() -> std::sync::MutexGuard<'static, Bound> {
    bound().lock().unwrap_or_else(|p| p.into_inner())
}

/// Binds the session `key` to the server at `address` (a host name, an address, `host:port` or an origin; see
/// [`server_label`]). Binding again replaces the address (a web session moves between sites). The host id counts only for
/// the address it was given for: a page on another site is not that host, and it counts again when the session is back.
/// An address that [`server_label`] refuses leaves the session without a server.
pub fn bind_session(key: &str, address: &str) {
    let Some(label) = server_label(address) else {
        unbind(key);
        return;
    };
    let mut b = lock();
    if let Some(s) = b.map.get_mut(key) {
        s.label = label;
        return;
    }
    b.map.insert(key.to_string(), Entry { label, host_id: None });
    b.order.push_back(key.to_string());
    while b.order.len() > MAX_BOUND {
        if let Some(old) = b.order.pop_front() {
            b.map.remove(&old);
        }
    }
}

/// Records the registry's host id of the server the session is bound to now.
pub fn bind_host_id(key: &str, host_id: &str) {
    if let Some(s) = lock().map.get_mut(key) {
        s.host_id = Some((s.label.clone(), host_id.to_string()));
    }
}

/// The registry merged the record `old` into `new`: the records of the sessions bound to it name `new` from now on.
pub fn rebind_host_id(old: &str, new: &str) {
    for (_, id) in lock().map.values_mut().filter_map(|e| e.host_id.as_mut()).filter(|(_, id)| id == old) {
        *id = new.to_string();
    }
}

fn unbind(key: &str) {
    let mut b = lock();
    if b.map.remove(key).is_some() {
        b.order.retain(|k| k != key);
    }
}

/// The server a session is bound to.
pub fn server_of(key: &str) -> Option<Server> {
    lock().map.get(key).map(|e| Server {
        label: e.label.clone(),
        host_id: e.host_id.as_ref().filter(|(label, _)| *label == e.label).map(|(_, id)| id.clone()),
    })
}

/// The part of an address that is stored: a lower-case host and, when there is one that is not the scheme's default
/// (`http` 80, `https` 443, `ws` 80, `wss` 443), a port. `None` for text that is not a host (empty, spaces, a path
/// only). Everything else an address can hold is dropped: scheme, user information, path, query, fragment.
pub fn server_label(address: &str) -> Option<String> {
    let address = address.trim();
    let (scheme, rest) = match address.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, address),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // User information ends at the last `@` of the authority (a password may hold an `@`).
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (h, tail) = inner.split_once(']')?;
        (format!("[{h}]"), tail.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), Some(p)),
            Some(_) => return None,
            None => (hostport.to_string(), None),
        }
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']' | b'%'));
    if !host_ok {
        return None;
    }
    let port = match port {
        None | Some("") => None,
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p != 0)?),
    };
    let default = match scheme.as_deref() {
        Some("http") | Some("ws") => Some(80),
        Some("https") | Some("wss") => Some(443),
        _ => None,
    };
    let host = host.to_ascii_lowercase();
    Some(match port {
        Some(p) if Some(p) != default => format!("{host}:{p}"),
        _ => host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_keeps_the_host_and_a_port_that_is_not_the_default() {
        assert_eq!(server_label("web-01.example.test").as_deref(), Some("web-01.example.test"));
        assert_eq!(server_label("Web-01.Example.test:2222").as_deref(), Some("web-01.example.test:2222"));
        assert_eq!(server_label("https://shop.example.test").as_deref(), Some("shop.example.test"));
        assert_eq!(server_label("https://shop.example.test:443/a").as_deref(), Some("shop.example.test"));
        assert_eq!(server_label("http://shop.example.test:8080/").as_deref(), Some("shop.example.test:8080"));
        assert_eq!(server_label("[::1]:2222").as_deref(), Some("[::1]:2222"));
        assert_eq!(server_label("10.0.0.5").as_deref(), Some("10.0.0.5"));
    }

    #[test]
    fn user_information_a_path_a_query_and_a_fragment_are_never_kept() {
        let secret = "fake-secret-value";
        for a in [
            format!("https://admin:{secret}@shop.example.test/login?token={secret}#{secret}"),
            format!("https://admin:p@{secret}@shop.example.test:8443/x"),
            format!("shop.example.test/{secret}"),
            format!("shop.example.test?{secret}"),
        ] {
            let label = server_label(&a).unwrap_or_else(|| panic!("no label for {a}"));
            assert!(!label.contains(secret) && !label.contains("admin"), "{label}");
            assert!(label.starts_with("shop.example.test"), "{label}");
        }
    }

    #[test]
    fn text_that_is_not_a_host_has_no_label() {
        for a in ["", "  ", "/just/a/path", "two words", "host:notaport", "host:0", "host:99999", "a:b:c"] {
            assert_eq!(server_label(a), None, "{a:?}");
        }
    }

    #[test]
    fn the_host_id_counts_only_for_the_address_it_was_given_for() {
        let key = "web-test-bind-again";
        bind_session(key, "https://one.example.test");
        bind_host_id(key, "host-fake-1");
        bind_session(key, "https://two.example.test");
        assert_eq!(server_of(key), Some(Server { label: "two.example.test".into(), host_id: None }), "another site is another server");
        bind_session(key, "https://one.example.test/back");
        assert_eq!(server_of(key), Some(Server { label: "one.example.test".into(), host_id: Some("host-fake-1".into()) }));
        bind_session(key, "/not a host");
        assert_eq!(server_of(key), None);
    }

    #[test]
    fn a_session_of_a_merged_record_names_the_kept_one() {
        let (moved, other) = ("ssh-test-merged", "ssh-test-not-merged");
        for (key, host) in [(moved, "host-fake-absorbed"), (other, "host-fake-other")] {
            bind_session(key, "one.example.test");
            bind_host_id(key, host);
        }
        rebind_host_id("host-fake-absorbed", "host-fake-kept");
        let of = |key| server_of(key).unwrap().host_id.unwrap();
        assert_eq!((of(moved).as_str(), of(other).as_str()), ("host-fake-kept", "host-fake-other"));
    }

    #[test]
    fn the_oldest_binding_is_dropped_past_the_limit() {
        bind_session("ssh-test-oldest", "oldest.example.test");
        for i in 0..MAX_BOUND {
            bind_session(&format!("ssh-test-fill-{i}"), "fill.example.test");
        }
        assert_eq!(server_of("ssh-test-oldest"), None);
        assert!(server_of(&format!("ssh-test-fill-{}", MAX_BOUND - 1)).is_some());
    }
}
