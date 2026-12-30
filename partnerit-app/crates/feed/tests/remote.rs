//! Lookup and attach against a local stand-in of the server (a plain HTTP listener on 127.0.0.1 that answers with
//! fixed bodies). All values are fake.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::fake_token;
use partnerit_feed::{attach_host, download_system, lookup_host, refresh_system, AttachError, Lookup};
use partnerit_kb::{Kb, Target};
use partnerit_sync::{RegistryClient, TokenSource};
use partnerit_systems::{Evidence, Fingerprint, FingerprintKind, Observation, Registry};
use serde_json::{json, Value};

const FP: &str = "SHA256:Zm9vYmFyYmF6cXV4ZmFrZWZpbmdlcnByaW50MDAwMDE";
const SYS: &str = "5e5e5e5e-0000-4000-8000-000000000001";
const REMOTE_HOST: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const OTHER_HOST: &str = "aaaaaaaa-0000-4000-8000-000000000002";

struct Token;
impl TokenSource for Token {
    fn access_token(&self, _fresh: bool) -> Result<String, String> {
        Ok("test-only-fake-access".into())
    }
}

type Answer = Box<dyn Fn(&str, &str) -> (u16, Value) + Send + Sync>;

/// Serves until the test ends; records every request line and whether it carried the bearer token.
fn stand_in(answer: Answer) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let mut length = 0;
            let mut auth = false;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let l = line.trim_end();
                if l.is_empty() {
                    break;
                }
                let lower = l.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                if lower == "authorization: bearer test-only-fake-access" {
                    auth = true;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            log.lock().unwrap().push(format!("{} auth={auth}", first.trim()));
            let (status, value) = answer(&path, &String::from_utf8_lossy(&body));
            let text = value.to_string();
            let _ = write!(stream, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len());
        }
    });
    (base, seen)
}

fn fact(id: &str, host: &str, key: &str, value: Value) -> Value {
    json!({"fact_id": id, "host_id": host, "key": key, "value": value, "collector": "linux.identity", "command": "uname -n",
           "collected_at": "2026-12-01T12:00:00.000Z", "confidence": "read", "supersedes": null, "device": {"id": "device-a", "name": "laptop a"}})
}

fn agent_fact(id: &str, host: &str, system: Option<&str>, key: &str, value: &str) -> Value {
    json!({"fact_id": id, "host_id": host, "system_id": system, "key": key, "value": value, "subject": "service", "basis": "systemctl status nginx printed active",
           "channel": "rdp", "session": "ai-web-example", "author": "claude:conv-remote", "recorded_at": "2026-12-12T09:00:00.000Z", "device": {"id": "device-b", "name": "laptop b"}})
}

fn description(name: &str) -> Value {
    json!({
        "v": 1,
        "system": {"system_id": SYS, "name": name, "prefix": "bil", "areas": ["finance", "eu"], "collision": false},
        "hosts": [
            {"host_id": REMOTE_HOST, "machine_name": "web01", "addresses": ["web01.example.test:22"], "fingerprints": [{"kind": "ssh-host-key", "algorithm": "ED25519", "value": FP}],
             "reachable_from": [{"instance": "core-aaaa", "host": "jump1", "account": "account-fake", "last_connected_at": "2026-12-01T12:00:00.000Z"}]},
            {"host_id": OTHER_HOST, "machine_name": "db01", "addresses": [], "fingerprints": [{"kind": "ssh-host-key", "algorithm": "ED25519", "value": "SHA256:b3RoZXI"}],
             "reachable_from": [{"instance": "core-bbbb", "host": "jump2", "account": "account-fake", "last_connected_at": "2026-12-01T12:00:00.000Z"}]}
        ],
        "facts": {"items": [
            fact("f0000000-0000-4000-8000-000000000001", REMOTE_HOST, "os.release.pretty_name", json!("Debian GNU/Linux 12 (bookworm)")),
            fact("f0000000-0000-4000-8000-000000000002", REMOTE_HOST, "host.name", json!("web01")),
            fact("f0000000-0000-4000-8000-000000000003", REMOTE_HOST, "os.odd", json!({"an": "object"})),
            fact("f0000000-0000-4000-8000-000000000004", OTHER_HOST, "host.name", json!("db01")),
        ], "page": 1, "limit": 500, "total": 4},
        "notes": [
            {"note_id": "e0000000-0000-4000-8000-000000000001", "document_id": format!("system:{SYS}"), "kind": "observation", "text": "Invoices are printed at night",
             "basis": "crontab", "author": "user-a", "created_at": "2026-12-01T12:07:00.000Z", "refs": [], "account": "account-a", "own": false},
            {"note_id": "e0000000-0000-4000-8000-000000000002", "document_id": format!("host:{OTHER_HOST}"), "kind": "observation", "text": "Not this machine",
             "basis": "x", "author": "user-a", "created_at": "2026-12-01T12:07:00.000Z", "refs": []}
        ],
        "notes_total": 2,
        "agent_facts": [
            agent_fact("a0000000-0000-4000-8000-000000000001", REMOTE_HOST, None, "svc[nginx].role", "reverse proxy"),
            agent_fact("a0000000-0000-4000-8000-000000000002", REMOTE_HOST, Some(SYS), "net.listen[tcp/5432].process", "postgres"),
            agent_fact("a0000000-0000-4000-8000-000000000003", REMOTE_HOST, None, "host.name", "web-alias"),
            agent_fact("a0000000-0000-4000-8000-000000000004", OTHER_HOST, None, "svc[exim].role", "mail relay of the other machine"),
            agent_fact("a0000000-0000-4000-8000-000000000005", REMOTE_HOST, Some("5e5e5e5e-0000-4000-8000-0000000000ee"), "svc.other_system", "not here")
        ],
        "agent_facts_page": 1,
        "agent_facts_limit": 500,
        "agent_facts_total": 5
    })
}

fn local_host(r: &Registry) -> partnerit_systems::Host {
    let fp = Fingerprint::new(FingerprintKind::SshHostKey, "ED25519", FP).unwrap();
    match r.observe(&Evidence::new("web01.example.test", 22, Some("web01"), vec![fp])).unwrap() {
        Observation::New { host } => host,
        o => panic!("{o:?}"),
    }
}

#[test]
fn offline_lookup_answers_not_known_now() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let host = local_host(&r);
    // A port nothing listens on.
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let client = RegistryClient::new(&format!("http://127.0.0.1:{port}"), Duration::from_secs(2)).unwrap();
    assert!(matches!(lookup_host(&client, &Token, &r, &host), Lookup::NotKnownNow { .. }));
    struct NoToken;
    impl TokenSource for NoToken {
        fn access_token(&self, _: bool) -> Result<String, String> {
            Err("there is no login ticket".into())
        }
    }
    assert!(matches!(lookup_host(&client, &NoToken, &r, &host), Lookup::NotKnownNow { reason } if reason.contains("ticket")));
}

#[test]
fn lookup_sends_the_fingerprints_and_checks_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let host = local_host(&r);
    let token = fake_token();
    let asked = Arc::new(Mutex::new(Value::Null));
    let keep = asked.clone();
    let tok = token.clone();
    let (base, seen) = stand_in(Box::new(move |path, body| {
        assert_eq!(path, "/api/sync/registry/lookup");
        *keep.lock().unwrap() = serde_json::from_str(body).unwrap();
        (200, json!({"v": 1, "systems": [
            {"system_id": SYS.to_ascii_uppercase(), "name": format!("Billing {tok}"), "prefix": "bil", "areas": ["finance", "Bad Group"], "collision": true,
             "hosts": [{"host_id": REMOTE_HOST, "machine_name": "web01", "same_machine_name": true, "matched": [{"kind": "ssh-host-key", "value": FP}],
                        "last_seen_at": "2026-12-01T12:00:00.000Z", "last_seen_by": {"user": {"id": "u1", "name": "Ann"}, "device": {"id": "d1", "name": "laptop a"}}},
                       {"host_id": "../../x"}]},
            {"system_id": "not-a-uuid", "name": "x"}
        ]}))
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let Lookup::Known { systems } = lookup_host(&client, &Token, &r, &host) else { panic!("known") };
    assert_eq!(systems.len(), 1, "an entry with a bad identifier is dropped");
    let s = &systems[0];
    assert_eq!(s.system_id, SYS);
    assert!(s.collision && !s.local && !s.placed);
    assert_eq!(s.areas, ["finance"], "a group that fails the rule is left out");
    assert!(!s.name.as_ref().unwrap().contains(&token) && s.name.as_ref().unwrap().contains("[REDACTED:"), "a secret in a name is not shown");
    assert_eq!(s.hosts.len(), 1);
    assert_eq!((s.hosts[0].last_seen_by_user.as_deref(), s.hosts[0].last_seen_by_device.as_deref()), (Some("Ann"), Some("laptop a")));
    let a = asked.lock().unwrap().clone();
    assert_eq!(a, json!({"v": 1, "fingerprints": [{"kind": "ssh-host-key", "value": FP}], "machine_name": "web01"}));
    assert!(seen.lock().unwrap()[0].ends_with("auth=true"));

    // An answer of another version is not used.
    let (base, _) = stand_in(Box::new(|_, _| (200, json!({"v": 2, "systems": []}))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    assert!(matches!(lookup_host(&client, &Token, &r, &host), Lookup::NotKnownNow { .. }));
    // Nothing known.
    let (base, _) = stand_in(Box::new(|_, _| (200, json!({"v": 1, "systems": []}))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    assert_eq!(lookup_host(&client, &Token, &r, &host), Lookup::Unknown);
}

#[test]
fn attach_adopts_imports_regenerates_and_twice_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    let (base, seen) = stand_in(Box::new(|path, _| {
        assert!(path.starts_with(&format!("/api/sync/registry/systems/{SYS}?page=")), "{path}");
        (200, description("Billing"))
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let rep = attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    assert!(rep.created && rep.differs.is_empty());
    assert_eq!(rep.system.areas, ["finance", "eu"], "the groups are adopted in the server's order");
    assert_eq!(rep.matched_hosts, vec![REMOTE_HOST.to_string()], "only the remote host with this machine's fingerprint");
    assert_eq!((rep.import.facts_added, rep.import.notes_added, rep.unreadable_values), (2, 1, 1), "{rep:?}");
    assert_eq!(r.system(SYS).unwrap().prefix, "bil");
    assert_eq!(r.host(&host.id).unwrap().systems, [SYS]);
    let reached = r.host(&host.id).unwrap().reachable_from;
    assert_eq!(reached.iter().map(|x| (x.instance.as_str(), x.host.as_str())).collect::<Vec<_>>(), [("core-aaaa", "jump1")], "only the cores of the remote host that is this machine");
    let doc = std::fs::read_to_string(&rep.system_document.path).unwrap();
    assert!(doc.contains("Billing") && doc.contains("Debian GNU/Linux 12") && doc.contains("Invoices are printed at night") && !doc.contains("Not this machine"), "{doc}");
    assert!(kb.facts(&host.id).iter().all(|f| f.origin.is_some() && f.host_id == host.id));
    assert!(seen.lock().unwrap().iter().all(|l| l.ends_with("auth=true")));

    // What agents learned on other cores about this machine: its own facts and those of this system, with source,
    // channel, author and date, marked as coming from another core; nothing of another machine or another system.
    assert_eq!((rep.import.agent_facts_added, rep.import.agent_facts_rejected.len()), (3, 0), "{rep:?}");
    let learned = kb.agent_facts(&host.id, &[SYS.to_string()]);
    let mut keys: Vec<&str> = learned.iter().map(|f| f.key.as_str()).collect();
    keys.sort();
    assert_eq!(keys, ["host.name", "net.listen[tcp/5432].process", "svc[nginx].role"], "only this machine's, of the host or of this system");
    let role = learned.iter().find(|f| f.key == "svc[nginx].role").unwrap();
    assert_eq!((role.protocol.as_str(), role.session.as_deref(), role.author.as_str(), role.recorded_at.as_str(), role.system_id.as_deref()), ("rdp", Some("ai-web-example"), "claude:conv-remote", "2026-12-12T09:00:00.000Z", None));
    assert_eq!(role.origin.as_ref().map(|o| (o.from.as_str(), o.device.as_deref(), o.remote_host.as_deref())), Some(("server", Some("device-b"), Some(REMOTE_HOST))));
    assert_eq!(learned.iter().find(|f| f.key.starts_with("net.listen")).unwrap().system_id.as_deref(), Some(SYS));
    let host_doc = std::fs::read_to_string(&rep.host_document.path).unwrap();
    assert!(host_doc.contains("reverse proxy") && host_doc.contains("on another core") && !host_doc.contains("mail relay") && !host_doc.contains("not here"), "{host_doc}");
    assert!(host_doc.contains("**conflict:**") && host_doc.contains("web-alias"), "the collected host.name wins and the agent's value is a conflict: {host_doc}");

    let registry_seq = r.last_change();
    let kb_seq = kb.last_change();
    let again = attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    assert!(!again.created && again.import.is_empty() && !again.system_document.changed && !again.host_document.changed, "{again:?}");
    assert_eq!(again.import.agent_facts_known, 3);
    assert_eq!((r.last_change(), kb.last_change()), (registry_seq, kb_seq), "the second attach changed nothing, and the agents' facts of other cores are not uploaded");
    let notes = kb.notes(&Target::system(SYS).unwrap());
    assert_eq!(notes.iter().map(|n| n.origin.as_ref().and_then(|o| o.account.as_deref())).collect::<Vec<_>>(), [Some("account-a")], "who uploaded it is kept");
}

#[test]
fn clashes_and_hostile_descriptions_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    let token = fake_token();

    // A secret in the system's name: refused before anything is stored.
    let name = format!("Billing {token}");
    let (base, _) = stand_in(Box::new(move |_, _| (200, description(&name))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let err = attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap_err();
    assert!(matches!(err, AttachError::Invalid(_)) && !err.to_string().contains(&token), "{err}");
    assert!(r.system(SYS).is_none() && kb.last_change() == 0 && r.host(&host.id).unwrap().systems.is_empty());

    // A description of another system than the one asked for.
    let (base, _) = stand_in(Box::new(|_, _| (200, description("Billing"))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    assert!(matches!(attach_host(&client, &Token, &r, &kb, &host.id, "5e5e5e5e-0000-4000-8000-0000000000ff", "user-b"), Err(AttachError::Invalid(_))));
    assert!(matches!(attach_host(&client, &Token, &r, &kb, &host.id, "../../etc", "user-b"), Err(AttachError::Invalid(_))));

    // A local system already uses the prefix: refused, nothing adopted, nothing assigned.
    r.create_system("Local billing", "bil", &[], "user-b").unwrap();
    assert!(matches!(attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b"), Err(AttachError::Registry(partnerit_systems::Error::DuplicatePrefix(_)))));
    assert!(r.system(SYS).is_none() && r.host(&host.id).unwrap().systems.is_empty());

    // The server does not know the system.
    let (base, _) = stand_in(Box::new(|_, _| (404, json!({"error": "not_found", "message": "system not found"}))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    assert!(matches!(attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b"), Err(AttachError::UnknownSystem(_))));
}

#[test]
fn a_host_in_a_system_is_attached_to_a_second_one() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    let first = r.create_system("First system", "fst", &[], "user-b").unwrap();
    r.assign(&host.id, &first.id).unwrap();
    let (base, _) = stand_in(Box::new(|_, _| (200, description("Billing"))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();

    // The lookup says which systems the host has.
    let (lookup_base, _) = stand_in(Box::new(|_, _| {
        (200, json!({"v": 1, "systems": [
            {"system_id": SYS, "name": "Billing", "prefix": "bil", "collision": false, "hosts": [{"host_id": REMOTE_HOST}]},
            {"system_id": "5e5e5e5e-0000-4000-8000-000000000002", "name": "Other", "prefix": "oth", "collision": false, "hosts": []}
        ]}))
    }));
    let lookup_client = RegistryClient::new(&lookup_base, Duration::from_secs(5)).unwrap();
    let r2 = r.host(&host.id).unwrap();
    r.adopt_system("5e5e5e5e-0000-4000-8000-000000000002", "Other", "oth", &[], "user-b").unwrap();
    r.assign(&host.id, "5e5e5e5e-0000-4000-8000-000000000002").unwrap();
    let Lookup::Known { systems } = lookup_host(&lookup_client, &Token, &r, &r2) else { panic!("known") };
    let placed: Vec<(&str, bool)> = systems.iter().map(|s| (s.prefix.as_deref().unwrap(), s.placed)).collect();
    assert_eq!(placed, vec![("bil", false), ("oth", true)], "placed follows the registry's placements now, not the snapshot");
    r.unassign(&host.id, "5e5e5e5e-0000-4000-8000-000000000002").unwrap();

    // The attach adds the placement; the first one stays.
    let rep = attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    assert!(rep.created);
    assert_eq!(r.host(&host.id).unwrap().systems, [first.id.clone(), SYS.to_string()]);
    assert_eq!((rep.import.facts_added, rep.import.notes_added), (2, 1), "{rep:?}");
    assert_eq!(kb.notes(&Target::system(SYS).unwrap()).len(), 1);
    assert!(kb.notes(&Target::system(&first.id).unwrap()).is_empty(), "the system's note is not in the other system");
    assert!(kb.facts(&host.id).iter().all(|f| f.host_id == host.id));

    // Attaching again to a system the host has changes nothing.
    let registry_seq = r.last_change();
    let kb_seq = kb.last_change();
    let again = attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    assert!(!again.created && again.import.is_empty() && !again.system_document.changed && !again.host_document.changed, "{again:?}");
    assert_eq!((r.last_change(), kb.last_change()), (registry_seq, kb_seq));
    assert_eq!(r.host(&host.id).unwrap().systems, [first.id, SYS.to_string()]);
}

fn note(i: usize) -> Value {
    json!({"note_id": format!("e1000000-0000-4000-8000-{i:012}"), "document_id": format!("system:{SYS}"), "kind": "observation", "text": format!("note {i}"),
           "basis": "x", "author": "user-a", "created_at": "2026-12-01T12:07:00.000Z", "refs": []})
}

/// The value of a query parameter of a request path.
fn param(path: &str, name: &str) -> Option<usize> {
    path.split_once('?')?.1.split('&').find_map(|p| p.strip_prefix(&format!("{name}="))?.parse().ok())
}

#[test]
fn download_pages_the_notes_until_the_total() {
    // A server that pages notes: 1201 notes at the size of a page the download asks for (small: a note may be 200 kB).
    let size = partnerit_sync::NOTES_MAX_PAGE as usize;
    let (base, seen) = stand_in(Box::new(move |path, _| {
        let (page, limit) = (param(path, "notes_page").unwrap(), param(path, "notes_limit").unwrap());
        assert_eq!(limit, size, "{path}");
        let items: Vec<Value> = (0..1201).skip((page - 1) * limit).take(limit).map(note).collect();
        let mut d = description("Billing");
        d["notes"] = Value::Array(items);
        d["notes_page"] = json!(page);
        d["notes_limit"] = json!(limit);
        d["notes_total"] = json!(1201);
        (200, d)
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let d = download_system(&client, &Token, SYS).unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1201usize.div_ceil(size), "{:?}", seen.lock().unwrap());
    assert_eq!(d.notes.len(), 1201);
    assert_eq!(d.notes[0].text.as_deref(), Some("note 0"));
    assert_eq!(d.notes[1200].text.as_deref(), Some("note 1200"));
    assert_eq!(d.facts.items.len(), 4, "the facts came once");
}

#[test]
fn download_pages_the_agents_facts_until_the_total() {
    let size = partnerit_sync::AGENT_FACTS_MAX_PAGE as usize;
    let (base, seen) = stand_in(Box::new(move |path, _| {
        let (page, limit) = (param(path, "agent_facts_page").unwrap(), param(path, "agent_facts_limit").unwrap());
        assert_eq!(limit, size, "{path}");
        let items: Vec<Value> = (0..1201)
            .skip((page - 1) * limit)
            .take(limit)
            .map(|i| agent_fact(&format!("a1000000-0000-4000-8000-{i:012}"), REMOTE_HOST, None, &format!("svc[s{i}].role"), "x"))
            .collect();
        let mut d = description("Billing");
        d["agent_facts"] = Value::Array(items);
        d["agent_facts_page"] = json!(page);
        d["agent_facts_limit"] = json!(limit);
        d["agent_facts_total"] = json!(1201);
        (200, d)
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let d = download_system(&client, &Token, SYS).unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1201usize.div_ceil(size), "{:?}", seen.lock().unwrap());
    assert_eq!(d.agent_facts.len(), 1201);
    assert_eq!(d.agent_facts[1200].key, "svc[s1200].role");
    assert_eq!((d.facts.items.len(), d.notes.len()), (4, 2), "the facts and the notes came once");
}

#[test]
fn download_from_an_older_server_is_one_request() {
    // An older server ignores the parameters, sends every note and has no notes_total.
    let (base, seen) = stand_in(Box::new(|_, _| {
        let mut d = description("Billing");
        d.as_object_mut().unwrap().remove("notes_total");
        (200, d)
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let d = download_system(&client, &Token, SYS).unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!((d.notes.len(), d.notes_total), (2, None));
}

#[test]
fn download_stops_at_the_page_cap_when_the_server_never_ends() {
    // A broken server: a full page of notes and a total that is never reached.
    let (base, seen) = stand_in(Box::new(|_, _| {
        let mut d = description("Billing");
        d["notes"] = Value::Array((0..partnerit_sync::NOTES_MAX_PAGE as usize).map(note).collect());
        d["notes_total"] = json!(u64::MAX);
        (200, d)
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let d = download_system(&client, &Token, SYS).unwrap();
    assert_eq!(seen.lock().unwrap().len() as u32, partnerit_feed::MAX_NOTE_PAGES);
    assert_eq!(d.notes.len() as u32, partnerit_sync::NOTES_MAX_PAGE * partnerit_feed::MAX_NOTE_PAGES);
}

#[test]
fn refresh_brings_new_reach_and_agent_facts_marks_the_download_and_changes_nothing_when_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    let current = Arc::new(Mutex::new(description("Billing")));
    let served = current.clone();
    let (base, seen) = stand_in(Box::new(move |_, _| (200, served.lock().unwrap().clone())));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();

    // A host with no system is not refreshed: nothing is downloaded.
    let none = refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap();
    assert_eq!((none.hosts, none.added), (0, 0));
    assert!(seen.lock().unwrap().is_empty(), "no request for a system without a local host");

    attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    let after_attach = seen.lock().unwrap().len();
    assert!(seen.lock().unwrap().iter().all(|l| !l.contains("refresh=1")), "an attach is a download, not a refresh");
    assert_eq!(r.host(&host.id).unwrap().reachable_from.len(), 1);

    // Later another core connected to the machine and an agent there recorded a fact.
    {
        let mut d = current.lock().unwrap();
        d["hosts"][0]["reachable_from"].as_array_mut().unwrap().push(json!({"instance": "core-cccc", "host": "jump3", "account": "account-fake", "last_connected_at": "2026-12-12T10:00:00.000Z"}));
        d["agent_facts"].as_array_mut().unwrap().push(agent_fact("a0000000-0000-4000-8000-000000000009", REMOTE_HOST, None, "svc[exim].role", "mail relay"));
        d["agent_facts_total"] = json!(6);
    }
    let first = refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap();
    assert_eq!((first.hosts, first.added), (1, 1), "{first:?}");
    assert!(seen.lock().unwrap().iter().skip(after_attach).all(|l| l.contains("refresh=1")), "{:?}", seen.lock().unwrap());
    let mut instances: Vec<String> = r.host(&host.id).unwrap().reachable_from.iter().map(|x| x.instance.clone()).collect();
    instances.sort();
    assert_eq!(instances, ["core-aaaa", "core-cccc"], "the connection made after the attach is known now");
    assert!(kb.agent_facts(&host.id, &[SYS.to_string()]).iter().any(|f| f.key == "svc[exim].role"));

    // An agent there took it back: the server gives the retraction without a value, and the fact goes away here too.
    {
        let mut d = current.lock().unwrap();
        let mut gone = agent_fact("a0000000-0000-4000-8000-00000000000a", REMOTE_HOST, None, "svc[exim].role", "");
        for (k, v) in [("value", Value::Null), ("basis", Value::Null), ("retracted", json!(true)), ("recorded_at", json!("2026-12-12T09:30:00.000Z"))] {
            gone[k] = v;
        }
        *d["agent_facts"].as_array_mut().unwrap().last_mut().unwrap() = gone;
    }
    let retracted = refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap();
    assert_eq!((retracted.hosts, retracted.added), (1, 1), "{retracted:?}");
    assert!(!kb.agent_facts(&host.id, &[SYS.to_string()]).iter().any(|f| f.key == "svc[exim].role"));

    let registry_seq = r.last_change();
    let kb_seq = kb.last_change();
    let again = refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap();
    assert_eq!((again.hosts, again.added), (1, 0), "{again:?}");
    assert_eq!((r.last_change(), kb.last_change()), (registry_seq, kb_seq), "a repeat that finds nothing new writes nothing, so nothing is uploaded");

    // Refusals leave everything as it was: an unknown system is told apart, a refusal of the server is "not now".
    let (base404, _) = stand_in(Box::new(|_, _| (404, json!({"error": "not_found"}))));
    let c404 = RegistryClient::new(&base404, Duration::from_secs(5)).unwrap();
    assert!(matches!(refresh_system(&c404, &Token, &r, &kb, SYS, "user-b"), Err(AttachError::UnknownSystem(_))));
    let (base500, _) = stand_in(Box::new(|_, _| (500, json!({"error": "boom"}))));
    let c500 = RegistryClient::new(&base500, Duration::from_secs(5)).unwrap();
    assert!(matches!(refresh_system(&c500, &Token, &r, &kb, SYS, "user-b"), Err(AttachError::NotKnownNow(_))));
    assert_eq!((r.last_change(), kb.last_change()), (registry_seq, kb_seq));

    // Deleted on the server: the time comes with the refusal, the copy is untouched, and an attach says the same.
    let at = "2026-12-27T10:00:00.000Z";
    let (base410, _) = stand_in(Box::new(move |_, _| (410, json!({"v": 1, "error": "system_deleted", "message": "deleted", "system_id": SYS, "deleted_at": at}))));
    let c410 = RegistryClient::new(&base410, Duration::from_secs(5)).unwrap();
    for refused in [refresh_system(&c410, &Token, &r, &kb, SYS, "user-b").map(|_| ()), attach_host(&c410, &Token, &r, &kb, &host.id, SYS, "user-b").map(|_| ())] {
        assert!(matches!(&refused, Err(AttachError::DeletedOnServer { system, deleted_at }) if system == SYS && deleted_at == at), "{refused:?}");
    }
    r.mark_deleted_on_server(&[(SYS.into(), at.into())]).unwrap();
    assert!(refresh_system(&c404, &Token, &r, &kb, SYS, "user-b").is_err() && r.system(SYS).unwrap().deleted_on_server.is_some(), "404 does not take the mark off");
    // The server has it again: the mark goes, also from a copy without a host.
    r.unassign(&host.id, SYS).unwrap();
    let back = refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap();
    assert!(back.back && back.hosts == 0 && r.system(SYS).unwrap().deleted_on_server.is_none(), "{back:?}");
    assert!(!refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap().back);
}

/// Before the merge is uploaded the server still lists both records of this core in the system, each with its key.
#[test]
fn a_record_merged_here_does_not_come_back_from_the_server_and_its_content_is_not_doubled() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    // The record another core has of the machine, and the one this core had and merges.
    let certificate = Fingerprint::new(FingerprintKind::RdpCertificate, "x509", "SHA256:fakecert").unwrap();
    let gone = r.create_host(&Evidence::new("192.0.2.7", 3389, None, vec![certificate])).unwrap();
    let mut d: Value = serde_json::from_str(&description("Billing").to_string().replace(OTHER_HOST, &gone.id)).unwrap();
    d["hosts"][1]["machine_name"] = Value::Null;
    d["hosts"][1]["fingerprints"] = json!([{"kind": "rdp-certificate", "algorithm": "x509", "value": "SHA256:fakecert"}]);
    let d: partnerit_sync::SystemDescription = serde_json::from_value(d).unwrap();
    r.merge_hosts(&host.id, &gone.id).unwrap();
    let host = r.host(&host.id).unwrap();
    partnerit_feed::attach_described(&r, &kb, &host, SYS, "user-a", &d).unwrap();
    assert_eq!(r.hosts().len(), 1, "the absorbed record does not come back");
    assert!(kb.notes(&Target::host(&host.id).unwrap()).is_empty(), "its note was moved here by the merge; the server's copy is not imported");
    assert!(kb.agent_facts(&host.id, &[SYS.into()]).iter().any(|f| f.key == "svc[nginx].role"), "what other cores know of the machine is");
    assert!(!kb.agent_facts(&host.id, &[SYS.into()]).iter().any(|f| f.key == "svc[exim].role"));
}

#[test]
fn a_host_deleted_here_does_not_come_back_from_the_server_and_a_new_connection_is_a_new_record() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    // The server still lists the machine: another core has its own record of it (and this core's deletion may not have arrived).
    let (base, _) = stand_in(Box::new(|_, _| (200, description("Billing"))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    assert!(!kb.facts(&host.id).is_empty());

    r.delete_host(&host.id, "user-b").unwrap();
    assert!(kb.delete_host(&host.id).unwrap().facts > 0);
    let (registry_seq, kb_seq) = (r.last_change(), kb.last_change());
    let rep = refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap();
    assert_eq!((rep.hosts, rep.added), (0, 0), "{rep:?}");
    assert!(matches!(attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b"), Err(AttachError::UnknownHost(_))));
    assert!(r.hosts().is_empty() && kb.facts(&host.id).is_empty());
    assert_eq!((r.last_change(), kb.last_change()), (registry_seq, kb_seq), "nothing was written");

    let again = local_host(&r);
    assert_ne!(again.id, host.id);
    assert!(again.systems.is_empty());
}

const WS: &str = "7a7a7a7a-0000-4000-8000-000000000001";
const WS_CHILD: &str = "7a7a7a7a-0000-4000-8000-000000000002";

fn workspaces_answer(child_name: &str) -> Value {
    json!({
        "v": 1,
        "workspaces": [
            {"workspace_id": WS, "name": "Production", "parent_id": null, "name_at": "2026-12-16T10:00:00.000Z", "parent_at": "2026-12-16T10:00:00.000Z", "created_at": "2026-12-16T10:00:00.000Z", "created_by": "user-b"},
            {"workspace_id": WS_CHILD, "name": child_name, "parent_id": WS, "name_at": "2026-12-16T10:05:00.000Z", "parent_at": "2026-12-16T10:05:00.000Z", "created_at": "2026-12-16T10:05:00.000Z", "created_by": "user-b"}
        ],
        "deleted": [],
        "systems": [{"system_id": SYS, "workspace_id": WS_CHILD, "at": "2026-12-16T10:06:00.000Z"}],
        "truncated": false
    })
}

#[test]
fn the_workspaces_of_the_organisation_are_merged_and_a_repeat_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    r.adopt_system(SYS, "Billing", "bil", &[], "user-a").unwrap();
    let (base, seen) = stand_in(Box::new(|path, _| {
        assert_eq!(path, "/api/sync/registry/workspaces");
        (200, workspaces_answer("Web"))
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    assert!(partnerit_feed::refresh_workspaces(&client, &Token, &r).unwrap());
    let tree = r.workspace_tree();
    assert_eq!(tree.path(WS_CHILD), ["Production", "Web"]);
    assert_eq!(r.system(SYS).unwrap().workspace.as_deref(), Some(WS_CHILD));
    assert!(!partnerit_feed::refresh_workspaces(&client, &Token, &r).unwrap(), "the same answer is no change");
    assert!(seen.lock().unwrap().iter().all(|l| l.ends_with("auth=true")));
    // Nothing of it is in the change list: the cores that made the changes sent them.
    assert!(r.changes_since(0).iter().all(|c| !format!("{c:?}").contains("Workspace")));
}

#[test]
fn an_older_server_answers_404_and_an_unreachable_one_is_not_known_now() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let (base, _) = stand_in(Box::new(|_, _| (404, json!({"error": "not_found"}))));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    assert!(!partnerit_feed::refresh_workspaces(&client, &Token, &r).unwrap());
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let client = RegistryClient::new(&format!("http://127.0.0.1:{port}"), Duration::from_secs(2)).unwrap();
    assert!(matches!(partnerit_feed::refresh_workspaces(&client, &Token, &r), Err(AttachError::NotKnownNow(_))));
}

#[test]
fn a_clone_on_the_server_with_the_same_key_and_another_name_is_not_this_machine() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    // The server holds this machine (web01) and a clone of its image (web01-dev, the same key) with its own facts and cores.
    let (base, _) = stand_in(Box::new(|_, _| {
        let mut d = description("Billing");
        let clone = json!({"host_id": OTHER_HOST, "machine_name": "web01-dev.example.test", "addresses": [], "fingerprints": [{"kind": "ssh-host-key", "algorithm": "ED25519", "value": FP}],
             "reachable_from": [{"instance": "core-bbbb", "host": "jump2", "account": "account-fake", "last_connected_at": "2026-12-01T12:00:00.000Z"}]});
        d["hosts"][1] = clone;
        // A short and a qualified name of the same machine count as one name.
        d["hosts"][0]["machine_name"] = json!("web01.example.test");
        (200, d)
    }));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    let rep = attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    assert_eq!(rep.matched_hosts, vec![REMOTE_HOST.to_string()], "the clone is not this machine");
    let reached = r.host(&host.id).unwrap().reachable_from;
    assert_eq!(reached.iter().map(|x| x.instance.as_str()).collect::<Vec<_>>(), ["core-aaaa"], "the clone's core is not this machine's");
    assert_eq!(rep.import.facts_added, 2, "only the facts of the matched record: {rep:?}");
}

/// The person deleted a way in on another core: this one does it with the next refresh, and says so to the server only under
/// the identifier it knows the machine by itself.
#[test]
fn a_way_in_deleted_on_another_core_goes_here_too() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(&dir.path().join("systems")).unwrap();
    let kb = Kb::open(&dir.path().join("kb")).unwrap();
    let host = local_host(&r);
    let current = Arc::new(Mutex::new(description("Billing")));
    let served = current.clone();
    let (base, _) = stand_in(Box::new(move |_, _| (200, served.lock().unwrap().clone())));
    let client = RegistryClient::new(&base, Duration::from_secs(5)).unwrap();
    current.lock().unwrap()["agent_facts"].as_array_mut().unwrap().push(agent_fact("a0000000-0000-4000-8000-000000000009", REMOTE_HOST, None, "access.web[panel].url", "https://panel.example.test"));
    attach_host(&client, &Token, &r, &kb, &host.id, SYS, "user-b").unwrap();
    let entries = || kb.access_entries(&host.id, &[SYS.to_string()], true).len();
    assert_eq!(entries(), 1);
    // A server that does not know deletions yet sends none, and nothing changes.
    assert_eq!(refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap().added, 0);

    // One of a host that is not this machine is not this one's.
    let deleted = |host: &str| json!({"host_id": host, "protocol": "web", "entry": "panel", "deleted_at": "2026-12-13T09:00:00.000Z"});
    current.lock().unwrap()["access_deletions"] = json!([deleted(OTHER_HOST)]);
    assert_eq!(refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap().added, 0);
    let before = kb.last_change();
    current.lock().unwrap()["access_deletions"] = json!([deleted(OTHER_HOST), deleted(REMOTE_HOST)]);
    assert_eq!(refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap().added, 1);
    assert_eq!(entries(), 0);
    let told: Vec<_> = kb.changes_since(before).unwrap().iter().filter(|c| c.kind() == "access_entry_deleted").map(|c| c.event.host().unwrap().to_string()).collect();
    assert_eq!(told, std::slice::from_ref(&host.id));
    // The server still has the fact in this answer; it does not come back, and a repeat is quiet.
    let last = kb.last_change();
    assert_eq!((refresh_system(&client, &Token, &r, &kb, SYS, "user-b").unwrap().added, entries(), kb.last_change()), (0, 0, last));
}
