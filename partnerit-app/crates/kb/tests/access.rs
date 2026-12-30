//! Access entries (job-w646.7): the key family `access.<protocol>[<id>].<field>`, its check, the grouping into entries
//! with the precedence person > collected > agent, conflicts, outdated marks, retiring, connection facts and the
//! synchronisation through the existing import. All values are fake.

mod common;

use common::*;
use partnerit_kb::{
    AccessEntry, AgentFactInput, ChangeEvent, ConnectionInput, Error, ImportSet, ImportedAgentFact, ImportedFact, Kb, ParseResult, ParsedFact, PersonFactInput, SourceKind, Subject, Value, Confidence,
};

fn agent(key: &str, value: &str) -> AgentFactInput {
    AgentFactInput {
        subject: Subject::Network,
        name: None,
        key: Some(key.into()),
        value: value.into(),
        basis: "read from the runbook page".into(),
        protocol: "web".into(),
        session: None,
        author: "claude:conv-example".into(),
    }
}

fn person(key: &str, value: Value) -> PersonFactInput {
    PersonFactInput { key: key.into(), value, basis: "entered in the Systems view".into(), label: "alice.example".into() }
}

fn connection(protocol: &str, address: &str, port: i64, account: &str) -> ConnectionInput {
    ConnectionInput {
        protocol: protocol.into(),
        id: None,
        address: Some(address.into()),
        port: Some(port),
        display: None,
        url: None,
        account: Some(account.into()),
        domain: None,
        via: None,
        kubernetes: None,
        aws_ssm: None, gcp_iap: None, azure_bastion: None, serial_port: None, line: None, ready_lines: None, pages: vec![], systems: vec![],
        core: "alice@jump-example (core-aaaa)".into(),
        command: format!("connected to {address}:{port} from jump-example"),
    }
}

fn entries(kb: &Kb) -> Vec<AccessEntry> {
    kb.access_entries(HOST_A, &[], false)
}

#[test]
fn the_key_check_accepts_the_family_and_refuses_what_does_not_fit() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
    // Any port, as text from an agent; stored as an integer.
    let out = kb.add_agent_fact(HOST_A, None, &agent("access.ssh[2222].port", "2222")).unwrap();
    assert_eq!(out.fact.value, Value::Int(2222));
    kb.add_agent_fact(HOST_A, None, &agent("access.vnc[5903].display", "3")).unwrap();
    // A URL is reduced to scheme, host, port and path.
    let out = kb.add_agent_fact(HOST_A, None, &agent("access.web[cockpit].url", "HTTPS://admin@Panel.Example.Test:9090/ui/?next=/x#top")).unwrap();
    assert_eq!(out.fact.value, Value::Text("https://panel.example.test:9090/ui".into()));

    let refused = |key: &str, value: &str| kb.add_agent_fact(HOST_A, None, &agent(key, value)).unwrap_err().to_string();
    assert!(refused("access.ssh[2222]", "x").contains("access.<protocol>[<id>].<field>"));
    assert!(refused("access.ssh[Bad Id].port", "22").contains("the id must be"));
    assert!(refused("access.ssh[22].colour", "red").contains("the field must be"));
    assert!(refused("access.ssh[22].port", "70000").contains("port from 1 to 65535"));
    assert!(refused("access.ssh[22].url", "https://x.example.test").contains("only a web entry"));
    assert!(refused("access.web[x].port", "443").contains("a web entry has a url"));
    assert!(refused("access.ssh[22].display", "1").contains("only a vnc entry"));
    assert!(refused("access.web[x].url", "ftp://host.example.test/").contains("http or https"));
    assert!(refused("access.ssh[22].account", "a b;rm -rf /").contains("account name"));
    // The person's and the connections' fields are not for agents.
    assert!(refused("access.ssh[22].retired", "true").contains("only the person"));
    assert!(refused("access.ssh[22].reached_from", "x").contains("successful connection"));
    assert!(refused("access.ssh[22].last_used", "2026-12-15").contains("successful connection"));
    // An agent cannot sign as the person.
    let mut a = agent("access.ssh[22].port", "22");
    a.author = "user:alice.example".into();
    assert!(kb.add_agent_fact(HOST_A, None, &a).unwrap_err().to_string().contains("belongs to the person"));
    // Nothing of the refused was stored.
    assert_eq!(kb.agent_facts(HOST_A, &[]).len(), 3);
}

#[test]
fn a_secret_in_an_entry_is_refused_wherever_it_hides() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
    let token = fake_token();
    for (key, value) in [
        ("access.ssh[22].account", token.clone()),
        ("access.ssh[22].label", format!("jump host {token}")),
        ("access.web[x].url", format!("https://panel.example.test/?token={token}")),
        ("access.web[x].product", token.clone()),
    ] {
        let err = kb.add_agent_fact(HOST_A, None, &agent(key, &value)).unwrap_err();
        assert!(matches!(err, Error::SecretInFact { .. }), "{key}: {err}");
        let err = kb.add_person_fact(HOST_A, &person(key, Value::text(&value))).unwrap_err();
        assert!(matches!(err, Error::SecretInFact { .. }), "{key}: {err}");
    }
    assert!(kb.agent_facts(HOST_A, &[]).is_empty());
    // A connection with such an account records the rest and names the field it left out.
    let mut c = connection("ssh", "web.example.test", 22, &token);
    c.core = "alice@jump-example (core-aaaa)".into();
    let out = kb.record_connection(HOST_A, &c, None).unwrap();
    assert_eq!(out.refused, vec!["account".to_string()]);
    assert!(kb.facts(HOST_A).iter().all(|f| !f.value.display().contains(&token)));
}

#[test]
fn the_person_wins_the_collected_fact_beats_the_agent_and_conflicts_are_listed() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-15T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // An agent suggests port 2222 for SSH; the person has not confirmed it.
    kb.add_agent_fact(HOST_A, None, &agent("access.ssh[2222].port", "2222")).unwrap();
    kb.add_agent_fact(HOST_A, None, &agent("access.ssh[2222].address", "web.example.test")).unwrap();
    let e = entries(&kb);
    assert_eq!(e.len(), 1);
    assert_eq!((e[0].protocol.as_str(), e[0].id.as_str(), e[0].port), ("ssh", "2222", Some(2222)));
    assert!(e[0].needs_confirmation && e[0].winner == Some(SourceKind::Agent) && !e[0].conflict, "{:?}", e[0]);

    // The person confirms (a person fact with the same value) and adds an account: the agent's fact stays in the history.
    clock.set("2026-12-15T10:05:00Z");
    kb.add_person_fact(HOST_A, &person("access.ssh[2222].port", Value::Int(2222))).unwrap();
    kb.add_person_fact(HOST_A, &person("access.ssh[2222].account", Value::text("admin"))).unwrap();
    let e = entries(&kb);
    assert_eq!(e[0].winner, Some(SourceKind::Person));
    assert!(!e[0].needs_confirmation || e[0].address.is_some());
    assert_eq!(e[0].account.as_deref(), Some("admin"));
    // The document and the digest keep what the person wrote apart from what agents recorded.
    let host = partnerit_kb::Target::host(HOST_A).unwrap();
    let doc = kb.render(&host, &partnerit_kb::Catalog::default()).unwrap();
    let (of_people, of_agents) = doc.split_once("## Facts recorded by agents").expect("the agents' part");
    let of_people = of_people.split_once("## Facts entered or confirmed by a person").expect("the person's part").1;
    assert!(of_people.contains("access.ssh[2222].account") && !of_agents.contains("access.ssh[2222].account"), "{doc}");
    assert!(of_agents.contains("access.ssh[2222].address") && !of_people.contains("access.ssh[2222].address"), "{doc}");
    let digest = kb.system_digest(&host, &partnerit_kb::Catalog::default(), 16384).unwrap();
    assert!(digest.contains("Facts entered or confirmed by a person: 2. Facts recorded by agents: "), "{digest}");
    let port_sources: Vec<_> = e[0].sources.iter().filter(|s| s.field == "port").collect();
    assert_eq!(port_sources.len(), 2, "the person's and the agent's fact of the same key both stay");
    assert_eq!(port_sources[0].kind, SourceKind::Person);
    assert_eq!(port_sources[1].kind, SourceKind::Agent);
    assert!(!e[0].conflict, "the same value is not a conflict");

    // A later agent fact with another value does not replace the person's; it is listed as a difference.
    clock.set("2026-12-15T10:10:00Z");
    kb.add_agent_fact(HOST_A, None, &agent("access.ssh[2222].port", "2200")).unwrap();
    let e = entries(&kb);
    assert_eq!(e[0].port, Some(2222), "the person's value wins");
    assert!(e[0].conflict);
    assert_eq!(e[0].differs.len(), 1);
    assert_eq!((e[0].differs[0].field.as_str(), e[0].differs[0].kind, e[0].differs[0].value.clone()), ("port", SourceKind::Agent, Value::Int(2200)));
    // The person's fact is also what a reopened store shows.
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert_eq!(entries(&kb)[0].port, Some(2222));
    assert_eq!(kb.agent_facts(HOST_A, &[]).len(), 4, "port twice (person, agent), address, account");
}

#[test]
fn a_connection_records_the_way_in_once_and_ssh_on_2222_becomes_an_entry() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-15T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let c = connection("ssh", "web.example.test", 2222, "admin");
    let out = kb.record_connection(HOST_A, &c, None).unwrap();
    assert_eq!(out.id, "2222");
    assert!(out.written >= 5, "{out:?}");
    let e = entries(&kb);
    assert_eq!(e.len(), 1);
    let e = &e[0];
    assert_eq!((e.protocol.as_str(), e.id.as_str(), e.port, e.address.as_deref(), e.account.as_deref()), ("ssh", "2222", Some(2222), Some("web.example.test"), Some("admin")));
    assert_eq!(e.winner, Some(SourceKind::Connection));
    assert_eq!(e.reached_from, vec!["alice@jump-example (core-aaaa)".to_string()]);
    assert_eq!(e.last_used.as_deref(), Some("2026-12-15"));
    assert!(!e.needs_confirmation && !e.conflict && e.outdated.is_none());
    let fact = kb.facts(HOST_A).into_iter().find(|f| f.key == "access.ssh[2222].port").unwrap();
    assert_eq!((fact.collector.as_str(), fact.confidence), ("connection.ssh", Confidence::Read));
    assert!(fact.command.contains("connected to web.example.test:2222 from jump-example"));

    // The same login again changes nothing; the next day only the day; another core joins the list.
    assert_eq!(kb.record_connection(HOST_A, &c, None).unwrap().written, 0);
    clock.set("2026-12-16T09:00:00Z");
    assert_eq!(kb.record_connection(HOST_A, &c, None).unwrap().written, 1);
    let mut other = c.clone();
    other.core = "bob@laptop-example (core-bbbb)".into();
    assert_eq!(kb.record_connection(HOST_A, &other, None).unwrap().written, 1);
    let e = &entries(&kb)[0];
    assert_eq!(e.reached_from.len(), 2);
    assert_eq!(e.last_used.as_deref(), Some("2026-12-16"));

    // The same port at another address is another way in.
    let mut second = connection("ssh", "10.0.5.7", 2222, "admin");
    second.core = c.core.clone();
    assert_eq!(kb.record_connection(HOST_A, &second, None).unwrap().id, "10-0-5-7-2222");
    assert_eq!(entries(&kb).len(), 2);

    // Other protocols: RDP with a domain, VNC by display through a tunnel, a web page.
    let mut rdp = connection("rdp", "win.example.test", 33890, "svc.admin");
    rdp.domain = Some("EXAMPLE".into());
    assert_eq!(kb.record_connection(HOST_A, &rdp, None).unwrap().id, "33890");
    let mut vnc = connection("vnc", "127.0.0.1", 5903, "unused");
    vnc.account = None;
    vnc.via = Some("admin@web.example.test:22".into());
    assert_eq!(kb.record_connection(HOST_A, &vnc, None).unwrap().id, "5903");
    let web = ConnectionInput { url: Some("https://panel.example.test:4443/admin?x=1".into()), port: None, account: None, ..connection("web", "panel.example.test", 4443, "x") };
    assert_eq!(kb.record_connection(HOST_A, &web, None).unwrap().id, "https-4443-admin");
    let all = entries(&kb);
    let protocols: Vec<&str> = all.iter().map(|e| e.protocol.as_str()).collect();
    assert_eq!(protocols, ["ssh", "ssh", "rdp", "vnc", "web"], "grouped by protocol");
    assert_eq!(all[4].url.as_deref(), Some("https://panel.example.test:4443/admin"));
    assert_eq!(all[2].domain.as_deref(), Some("EXAMPLE"));
    assert_eq!(all[3].via.as_deref(), Some("admin@web.example.test:22"));

    // A web panel behind an SSH host keeps its SSH end (job-vygv), a panel inside a cluster what the core forwards to
    // (job-kps7); a malformed forward is left out and named, the rest of the way in is recorded.
    let tunnelled = ConnectionInput { url: Some("https://inner.example.test/".into()), port: None, account: None, via: Some("admin@bastion.example.test:22".into()), ..connection("web", "inner.example.test", 443, "x") };
    kb.record_connection(HOST_A, &tunnelled, None).unwrap();
    let kube = ConnectionInput { url: Some("http://grafana.shop.example.test/".into()), port: None, account: None, kubernetes: Some("shop/service/grafana:3000".into()), ..connection("web", "grafana.shop.example.test", 80, "x") };
    kb.record_connection(HOST_A, &kube, None).unwrap();
    let bad = ConnectionInput { url: Some("http://bad.shop.example.test/".into()), port: None, account: None, kubernetes: Some("shop/deployment/x:80".into()), ..connection("web", "bad.shop.example.test", 80, "x") };
    assert_eq!(kb.record_connection(HOST_A, &bad, None).unwrap().refused, ["kubernetes"]);
    let all = entries(&kb);
    let of = |host: &str| all.iter().find(|e| e.url.as_deref().is_some_and(|u| u.contains(host))).unwrap_or_else(|| panic!("{host}: {all:?}")).clone();
    assert_eq!(of("//inner.example.test").via.as_deref(), Some("admin@bastion.example.test:22"));
    assert_eq!(of("//grafana.shop.example.test").kubernetes.as_deref(), Some("shop/service/grafana:3000"));
    assert_eq!(of("//bad.shop.example.test").kubernetes, None);
    let mut ssh_kube = connection("ssh", "web.example.test", 2200, "root");
    ssh_kube.kubernetes = Some("shop/service/grafana:3000".into());
    assert_eq!(kb.record_connection(HOST_A, &ssh_kube, None).unwrap().refused, ["kubernetes"], "only a web entry has a forward");

    // A panel on a private AWS host keeps what the core forwards to through Session Manager (job-m9st).
    let ssm = ConnectionInput { url: Some("https://panel.internal.example.test/".into()), port: None, account: None, aws_ssm: Some("i-0123456789abcdef0/internal-lb.example.test:443".into()), ..connection("web", "panel.internal.example.test", 443, "x") };
    kb.record_connection(HOST_A, &ssm, None).unwrap();
    let bad = ConnectionInput { url: Some("https://bad.internal.example.test/".into()), port: None, account: None, aws_ssm: Some("web-01:443".into()), ..connection("web", "bad.internal.example.test", 443, "x") };
    assert_eq!(kb.record_connection(HOST_A, &bad, None).unwrap().refused, ["aws_ssm"]);
    let all = entries(&kb);
    let of = |host: &str| all.iter().find(|e| e.url.as_deref().is_some_and(|u| u.contains(host))).unwrap_or_else(|| panic!("{host}: {all:?}")).clone();
    assert_eq!(of("//panel.internal.example.test").aws_ssm.as_deref(), Some("i-0123456789abcdef0/internal-lb.example.test:443"));
    assert_eq!(of("//bad.internal.example.test").aws_ssm, None);
    let mut ssh_ssm = connection("ssh", "web.example.test", 2201, "root");
    ssh_ssm.aws_ssm = Some("i-0123456789abcdef0:22".into());
    assert_eq!(kb.record_connection(HOST_A, &ssh_ssm, None).unwrap().refused, ["aws_ssm"], "only a web entry has a forward");

    // A panel on a private Compute Engine instance keeps what the core forwards to through IAP (job-3ie8).
    let iap = ConnectionInput { url: Some("http://grafana.internal.example.test:3000/".into()), port: None, account: None, gcp_iap: Some("europe-west1-b/grafana-1:3000".into()), ..connection("web", "grafana.internal.example.test", 3000, "x") };
    kb.record_connection(HOST_A, &iap, None).unwrap();
    let bad = ConnectionInput { url: Some("https://bad2.internal.example.test/".into()), port: None, account: None, gcp_iap: Some("grafana-1:3000".into()), ..connection("web", "bad2.internal.example.test", 443, "x") };
    assert_eq!(kb.record_connection(HOST_A, &bad, None).unwrap().refused, ["gcp_iap"]);
    let all = entries(&kb);
    let of = |host: &str| all.iter().find(|e| e.url.as_deref().is_some_and(|u| u.contains(host))).unwrap_or_else(|| panic!("{host}: {all:?}")).clone();
    assert_eq!(of("//grafana.internal.example.test").gcp_iap.as_deref(), Some("europe-west1-b/grafana-1:3000"));
    assert_eq!(of("//bad2.internal.example.test").gcp_iap, None);
    let mut ssh_iap = connection("ssh", "web.example.test", 2202, "root");
    ssh_iap.gcp_iap = Some("europe-west1-b/web-1:22".into());
    assert_eq!(kb.record_connection(HOST_A, &ssh_iap, None).unwrap().refused, ["gcp_iap"], "only a web entry has a forward");

    // A panel on a private Azure VM keeps what the core forwards to through Azure Bastion (job-jh8v).
    let bastion = ConnectionInput { url: Some("http://grafana.internal.example.test:3001/".into()), port: None, account: None, azure_bastion: Some("rg-net/bastion-1/rg-apps/grafana-1:3000".into()), ..connection("web", "grafana.internal.example.test", 3001, "x") };
    kb.record_connection(HOST_A, &bastion, None).unwrap();
    let bad = ConnectionInput { url: Some("https://bad3.internal.example.test/".into()), port: None, account: None, azure_bastion: Some("bastion-1/grafana-1:3000".into()), ..connection("web", "bad3.internal.example.test", 443, "x") };
    assert_eq!(kb.record_connection(HOST_A, &bad, None).unwrap().refused, ["azure_bastion"]);
    let all = entries(&kb);
    let of = |host: &str| all.iter().find(|e| e.url.as_deref().is_some_and(|u| u.contains(host))).unwrap_or_else(|| panic!("{host}: {all:?}")).clone();
    assert_eq!(of("//grafana.internal.example.test:3001").azure_bastion.as_deref(), Some("rg-net/bastion-1/rg-apps/grafana-1:3000"));
    assert_eq!(of("//bad3.internal.example.test").azure_bastion, None);
    let mut ssh_bastion = connection("ssh", "web.example.test", 2203, "root");
    ssh_bastion.azure_bastion = Some("rg-net/bastion-1/rg-apps/web-1:22".into());
    assert_eq!(kb.record_connection(HOST_A, &ssh_bastion, None).unwrap().refused, ["azure_bastion"], "only a web entry has a forward");
}

#[test]
fn azure_bastion_forward_texts() {
    use partnerit_kb::valid_azure_bastion_forward as ok;
    for good in ["rg-net/bastion-1/rg-apps/grafana-1:3000", "Net.RG(1)/b_/vmrg/VM.01:65535", "a/b/c/d:1"] {
        assert!(ok(good), "{good}");
    }
    for bad in ["rg-net/bastion-1/rg-apps/grafana-1", "bastion-1/rg-apps/grafana-1:3000", "rg-net/bastion-1/rg-apps/grafana-1:0", "rg-net/bastion-1/rg-apps/grafana-1:65536", "-rg/bastion-1/rg-apps/grafana-1:80", "rg-net/-b/rg-apps/grafana-1:80", "rg-net/bastion-1/rg-apps/vm-:80", "rg-net/bastion-1/rg-apps/a b:80", "rg-net/bastion-1/rg-apps/grafana-1/x:80", "rg./bastion-1/rg-apps/grafana-1:80"] {
        assert!(!ok(bad), "{bad}");
    }
    use partnerit_kb::azure::vm_resource_id as id;
    let sub = "11111111-2222-4333-8444-555555555555";
    assert_eq!(id(&format!("/subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1")), Some((sub.into(), "rg-apps".into(), "grafana-1".into())));
    assert_eq!(id(&format!("/SUBSCRIPTIONS/{}/resourcegroups/rg-apps/providers/microsoft.compute/VIRTUALMACHINES/grafana-1", sub.to_uppercase())), Some((sub.into(), "rg-apps".into(), "grafana-1".into())), "the fixed words and the id in any case");
    for bad in [
        format!("/subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Network/bastionHosts/b1"),
        format!("/subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1/extensions/x"),
        format!("subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1"),
        format!("/subscriptions/not-a-uuid/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/grafana-1"),
        format!("/subscriptions/{sub}/resourceGroups/-rg/providers/Microsoft.Compute/virtualMachines/grafana-1"),
        format!("/subscriptions/{sub}/resourceGroups/rg-apps/providers/Microsoft.Compute/virtualMachines/--port=1"),
    ] {
        assert_eq!(id(&bad), None, "{bad}");
    }
}

#[test]
fn gcp_iap_forward_texts() {
    use partnerit_kb::valid_gcp_iap_forward as ok;
    for good in ["europe-west1-b/grafana-1:3000", "us-central1-a/a:80", "northamerica-northeast2-c/panel-01:65535"] {
        assert!(ok(good), "{good}");
    }
    for bad in ["europe-west1-b/grafana-1", "grafana-1:3000", "europe-west1-b/grafana-1:0", "europe-west1-b/grafana-1:65536", "europe-west1/grafana-1:80", "europe-west1-b/-x:80", "europe-west1-b/Grafana:80", "europe-west1-b/x-:80", "europe-west1-b/1x:80", "europe-west1-b/a/b:80", "europe-west1-b/:80", "europe-west1-b/a b:80"] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn aws_ssm_forward_texts() {
    use partnerit_kb::valid_aws_ssm_forward as ok;
    for good in ["i-0123456789abcdef0:8080", "i-01234567:80", "mi-0123456789abcdef0:443", "i-0123456789abcdef0/internal-lb.eu-central-1.elb.amazonaws.com:443", "i-0123456789abcdef0/10.0.1.5:65535"] {
        assert!(ok(good), "{good}");
    }
    for bad in ["i-0123456789abcdef0", "i-0123456789abcdef0:0", "i-0123456789abcdef0:65536", "web-01:80", "i-XYZ:80", "i-0123456789ABCDEF0:80", "mi-01234567:80", "i-0123456789abcdef0/:80", "i-0123456789abcdef0/-x:80", "i-0123456789abcdef0/a,host=b:80", "i-0123456789abcdef0/a/b:80", "i-0123456789abcdef0:8o"] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn kubernetes_forward_texts() {
    use partnerit_kb::valid_kubernetes_forward as ok;
    for good in ["shop/service/grafana:3000", "a/pod/web-0:8080", "kube-system/service/x.y-z:1", "n/service/s:65535"] {
        assert!(ok(good), "{good}");
    }
    for bad in ["shop/service/grafana", "shop/deployment/x:80", "Shop/service/x:80", "shop/service/-x:80", "shop/service/x:0", "shop/service/x:65536", "shop//x:80", "shop/service/x/y:80", "-a/service/x:80", "shop/service/x:8o"] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn a_connection_does_not_overwrite_what_the_person_said_and_the_person_can_retire_an_entry() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
    kb.add_person_fact(HOST_A, &person("access.ssh[22].port", Value::Int(22))).unwrap();
    kb.add_person_fact(HOST_A, &person("access.ssh[22].account", Value::text("ops"))).unwrap();
    // A login as another account: the person's account stays the winner, the used one is listed as a difference.
    kb.record_connection(HOST_A, &connection("ssh", "web.example.test", 22, "root"), None).unwrap();
    let e = &entries(&kb)[0];
    assert_eq!(e.account.as_deref(), Some("ops"));
    assert!(e.conflict && e.differs[0].kind == SourceKind::Connection && e.differs[0].value == Value::text("root"));

    kb.add_person_fact(HOST_A, &person("access.ssh[22].retired", Value::Bool(true))).unwrap();
    assert!(entries(&kb).is_empty(), "a retired entry is hidden");
    let all = kb.access_entries(HOST_A, &[], true);
    assert!(all.len() == 1 && all[0].retired, "its history stays");
    // Adding it again brings it back.
    kb.add_person_fact(HOST_A, &person("access.ssh[22].retired", Value::Bool(false))).unwrap();
    assert_eq!(entries(&kb).len(), 1);
}

#[test]
fn a_configuration_fact_that_a_later_collection_no_longer_finds_makes_the_entry_outdated() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-15T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // A collector of this build that the family can borrow: record two keys of the family through a parse result of
    // an existing collector, as the configuration collectors of w646.9 will.
    let def = partnerit_kb::collectors().first().unwrap().id.to_string();
    let parsed = |keys: &[(&str, Value)]| ParseResult {
        collector: def.clone(),
        facts: keys.iter().map(|(k, v)| ParsedFact { key: (*k).into(), value: v.clone(), confidence: Confidence::Read }).collect(),
        complete: true,
        unparsed: vec![],
        secrets: vec![],
    };
    kb.record(HOST_A, &parsed(&[("access.ssh[2222].port", Value::Int(2222)), ("access.ssh[2222].address", Value::text("web.example.test"))]), Some(0), None).unwrap();
    let e = &entries(&kb)[0];
    assert_eq!(e.winner, Some(SourceKind::Configuration));
    assert!(e.outdated.is_none());

    clock.set("2026-12-15T11:00:00Z");
    kb.record(HOST_A, &parsed(&[("access.ssh[22].port", Value::Int(22))]), Some(0), None).unwrap();
    let all = entries(&kb);
    assert_eq!(all.len(), 2);
    // The current entry first, the one the configuration no longer names last, with its last known values.
    assert_eq!(all[0].id, "22");
    let gone = &all[1];
    assert_eq!((gone.id.as_str(), gone.port), ("2222", Some(2222)));
    let o = gone.outdated.as_ref().expect("marked outdated");
    assert_eq!((o.reason.as_str(), o.since.as_str()), ("gone", "2026-12-15T11:00:00.000Z"));
    assert!(gone.sources.iter().all(|s| s.gone_at.is_some()));
    // After a reopen the mark is the same.
    drop(kb);
    let kb = open(dir.path(), &clock);
    assert!(entries(&kb)[1].outdated.is_some());
    // When the configuration names it again it is current again.
    kb.record(HOST_A, &parsed(&[("access.ssh[22].port", Value::Int(22)), ("access.ssh[2222].port", Value::Int(2222))]), Some(0), None).unwrap();
    assert!(entries(&kb).iter().all(|e| e.outdated.is_none()));
}

#[test]
fn entries_travel_through_the_existing_import_with_the_persons_fact_kept_apart() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
    let agent_fact = |id: &str, key: &str, value: Value, author: &str, at: &str| ImportedAgentFact {
        id: id.into(),
        key: key.into(),
        value,
        subject: Some("network".into()),
        basis: "from another core".into(),
        protocol: if author.starts_with("user:") { "other".into() } else { "web".into() },
        session: None,
        author: author.into(),
        recorded_at: at.into(),
        placement: false,
        device: Some("device-example".into()),
        remote_host: None,
        own: false,
        retracted: false,
    };
    let set = ImportSet {
        from: "server".into(),
        facts: vec![ImportedFact {
            id: "00000000-0000-4000-8000-000000000001".into(),
            key: "access.ssh[2222].port".into(),
            value: Value::Int(2222),
            collector: "connection.ssh".into(),
            command: "connected to web.example.test:2222 from jump-example".into(),
            collected_at: "2026-12-14T09:00:00Z".into(),
            confidence: Confidence::Read,
            device: Some("device-example".into()),
            remote_host: None,
            own: false,
        }],
        notes: vec![],
        agent_facts: vec![
            agent_fact("00000000-0000-4000-8000-000000000002", "access.ssh[2222].port", Value::Int(2200), "claude:conv-example", "2026-12-14T09:30:00Z"),
            agent_fact("00000000-0000-4000-8000-000000000003", "access.ssh[2222].port", Value::Int(2222), "user:bob.example", "2026-12-14T10:00:00Z"),
            agent_fact("00000000-0000-4000-8000-000000000004", "access.ssh[2222].colour", Value::text("red"), "claude:conv-example", "2026-12-14T10:00:00Z"),
        ],
        ..ImportSet::default()
    };
    let report = kb.import(HOST_A, SYSTEM, &set).unwrap();
    assert_eq!((report.facts_added, report.agent_facts_added), (1, 2), "{report:?}");
    assert_eq!(report.agent_facts_rejected.len(), 1, "an invalid field of the family is not taken");
    // None of it arose here, so none of it is the person's word or read: the person confirms it first.
    let e = &entries(&kb)[0];
    assert_eq!((e.winner, e.needs_confirmation), (Some(SourceKind::Connection), true), "{e:?}");
    assert_eq!(e.sources.iter().filter(|s| s.field == "port").count(), 3, "the other person's, the connection's and the agent's");
    assert!(e.sources.iter().all(|s| s.kind != SourceKind::Person && (s.kind == SourceKind::Agent || s.confidence == Some(Confidence::ToConfirm))), "each can be confirmed: {e:?}");
    assert!(e.differs.iter().any(|d| d.kind == SourceKind::Agent));
    kb.add_person_fact(HOST_A, &person("access.ssh[2222].port", Value::Int(2222))).unwrap();
    let e = &entries(&kb)[0];
    assert_eq!((e.winner, e.needs_confirmation), (Some(SourceKind::Person), false), "{e:?}");
}

const OWN_URL: &str = "https://panel.example.test";
const OTHER_URL: &str = "https://other.example.test";

/// A fact as the server gives it, of the way in `access.web[https-443]` unless `key` says otherwise.
fn from_elsewhere(n: u32, key: &str, value: Value, author: &str, at: &str) -> ImportedAgentFact {
    ImportedAgentFact {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        key: key.into(),
        value,
        subject: Some("network".into()),
        basis: "entered in the Systems view".into(),
        protocol: "other".into(),
        session: None,
        author: author.into(),
        recorded_at: at.into(),
        placement: false,
        device: Some("device-example".into()),
        remote_host: None,
        own: false,
        retracted: false,
    }
}

fn read_elsewhere(n: u32, key: &str, value: Value, at: &str) -> ImportedFact {
    ImportedFact {
        id: format!("00000000-0000-4000-9000-{n:012}"),
        key: key.into(),
        value,
        collector: "connection.web".into(),
        command: "connected".into(),
        collected_at: at.into(),
        confidence: Confidence::Read,
        device: Some("device-example".into()),
        remote_host: None,
        own: false,
    }
}

const URL: &str = "access.web[https-443].url";

#[test]
fn what_another_core_sent_never_replaces_what_the_person_wrote_or_this_core_read() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-15T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let own = kb.add_person_fact(HOST_A, &person(URL, Value::text(OWN_URL))).unwrap().fact;
    kb.record_connection(HOST_A, &connection("ssh", "web.example.test", 22, "admin"), None).unwrap();
    clock.set("2026-12-15T11:00:00Z");
    // The same label as this person's, later times, and a claim that the entry is retired.
    let set = ImportSet {
        from: "server".into(),
        facts: vec![read_elsewhere(1, URL, Value::text(OTHER_URL), "2026-12-15T10:30:00Z"), read_elsewhere(2, "access.ssh[22].address", Value::text("other.example.test"), "2026-12-15T10:30:00Z"), read_elsewhere(3, "access.ssh[22].last_used", Value::text("2026-12-16"), "2026-12-16T10:30:00Z")],
        notes: vec![],
        agent_facts: vec![
            from_elsewhere(1, URL, Value::text(OTHER_URL), "user:alice.example", "2026-12-15T10:30:00Z"),
            from_elsewhere(2, "access.web[https-443].retired", Value::Bool(true), "user:alice.example", "2026-12-15T10:30:00Z"),
            from_elsewhere(3, "access.ssh[22].retired", Value::Bool(true), "user:alice.example", "2026-12-15T10:30:00Z"),
        ],
        ..ImportSet::default()
    };
    let r = kb.import(HOST_A, SYSTEM, &set).unwrap();
    assert_eq!((r.facts_added, r.facts_older, r.agent_facts_added), (2, 1, 3), "{r:?}");
    let check = |kb: &Kb| {
        let e = entries(kb);
        let of = |p: &str| e.iter().find(|e| e.protocol == p).unwrap_or_else(|| panic!("no {p} entry: another core retires nothing of this one"));
        let web = of("web");
        assert_eq!((web.url.as_deref(), web.winner, web.needs_confirmation), (Some(OWN_URL), Some(SourceKind::Person), false), "{web:?}");
        assert!(web.differs.iter().all(|d| d.value == Value::text(OTHER_URL)) && web.differs.len() == 2, "the other value is shown: {web:?}");
        let ssh = of("ssh");
        assert_eq!((ssh.address.as_deref(), ssh.needs_confirmation, ssh.last_used.as_deref()), (Some("web.example.test"), false, Some("2026-12-16")), "{ssh:?}");
    };
    check(&kb);
    drop(kb);
    let kb = open(dir.path(), &clock);
    check(&kb);

    // The server still holds the first version of a fact this person changed since: it does not come back as another's.
    kb.add_person_fact(HOST_A, &person(URL, Value::text("https://panel.example.test:8443"))).unwrap();
    let back = ImportedAgentFact { id: own.id, ..from_elsewhere(9, URL, Value::text(OWN_URL), &own.author, &own.recorded_at) };
    let r = kb.import(HOST_A, SYSTEM, &ImportSet { from: "server".into(), agent_facts: vec![back], ..ImportSet::default() }).unwrap();
    assert_eq!((r.agent_facts_added, r.agent_facts_known), (0, 1), "{r:?}");
}

#[test]
fn what_the_persons_own_other_core_read_or_they_wrote_there_needs_no_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
    let at = "2026-12-14T09:00:00Z";
    let mine = |f: ImportedAgentFact| ImportedAgentFact { own: true, ..f };
    let set = |facts, agent_facts| ImportSet { from: "server".into(), facts, notes: vec![], agent_facts, ..ImportSet::default() };
    let web = |kb: &Kb| entries(kb).into_iter().find(|e| e.protocol == "web").unwrap();
    // The person's word from there, with the route the connection goes through.
    let written = set(vec![], vec![mine(from_elsewhere(1, URL, Value::text(OWN_URL), "user:alice.example", at)), mine(from_elsewhere(2, "access.web[https-443].via", Value::text("admin@jump.example.test:22"), "user:alice.example", at))]);
    kb.import(HOST_A, SYSTEM, &written).unwrap();
    let e = web(&kb);
    assert_eq!((e.winner, e.needs_confirmation), (Some(SourceKind::Person), false), "{e:?}");
    assert!(e.sources.iter().all(|s| s.elsewhere), "it still says where it comes from: {e:?}");
    // What the person wrote on this core stays over a later word of theirs from the other one.
    let here = "https://here.example.test";
    kb.add_person_fact(HOST_A, &person(URL, Value::text(here))).unwrap();
    let later = set(vec![], vec![mine(from_elsewhere(4, URL, Value::text(OTHER_URL), "user:alice.example", "2026-12-16T09:00:00Z"))]);
    kb.import(HOST_A, SYSTEM, &later).unwrap();
    assert_eq!(web(&kb).url.as_deref(), Some(here));
    // An agent's fact of that core is still asked about, and so is the route of an account that is not this person's.
    let agents = set(vec![], vec![mine(from_elsewhere(3, "access.vnc[5901].display", Value::Int(1), "claude:conv-example", at))]);
    kb.import(HOST_A, SYSTEM, &agents).unwrap();
    assert!(entries(&kb).iter().find(|e| e.protocol == "vnc").unwrap().needs_confirmation);
    // What that core read itself counts as read; what is still to be confirmed there stays so.
    let read = |n, key: &str, confidence| ImportedFact { own: true, confidence, ..read_elsewhere(n, key, Value::Int(2222), at) };
    kb.import(HOST_A, SYSTEM, &set(vec![read(1, "access.ssh[2222].port", Confidence::Read), read(2, "access.ssh[2200].port", Confidence::ToConfirm)], vec![])).unwrap();
    let all = entries(&kb);
    let ssh = |id: &str| all.iter().find(|e| e.protocol == "ssh" && e.id == id).unwrap();
    assert!(!ssh("2222").needs_confirmation && ssh("2222").settled(&["port"]), "{:?}", ssh("2222"));
    assert!(ssh("2200").needs_confirmation, "{:?}", ssh("2200"));
}

#[test]
fn an_entry_of_another_core_waits_until_the_person_or_a_connection_of_this_core_settles_it() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-15T10:00:00Z");
    let kb = open(dir.path(), &clock);
    let web = "access.web[https-443]";
    let set = |facts, agent_facts| ImportSet { from: "server".into(), facts, notes: vec![], agent_facts, ..ImportSet::default() };
    kb.import(HOST_A, SYSTEM, &set(vec![read_elsewhere(1, URL, Value::text(OWN_URL), "2026-12-14T09:00:00Z"), read_elsewhere(2, &format!("{web}.reached_from"), Value::List(vec!["bob@other (core-bbbb)".into()]), "2026-12-14T09:00:00Z")], vec![])).unwrap();
    let e = &entries(&kb)[0];
    assert!(e.needs_confirmation, "{e:?}");
    // What the window offers to confirm can be confirmed: a list of cores cannot, and is not marked.
    let marked: Vec<&str> = e.sources.iter().filter(|s| s.confidence == Some(Confidence::ToConfirm)).map(|s| s.field.as_str()).collect();
    assert_eq!(marked, ["url"], "{e:?}");
    assert!(e.sources.iter().all(|s| s.elsewhere && !s.by_agent), "{e:?}");

    // The person's own connection to the same page is this core's reading of it.
    clock.set("2026-12-15T10:10:00Z");
    let c = ConnectionInput { url: Some(OWN_URL.into()), port: None, account: None, address: None, ..connection("web", "x", 443, "x") };
    kb.record_connection(HOST_A, &c, None).unwrap();
    let e = &entries(&kb)[0];
    assert_eq!((e.needs_confirmation, e.reached_from.len()), (false, 2), "{e:?}");
    assert!(e.sources.iter().all(|s| !s.elsewhere && !s.by_agent), "{e:?}");

    // An entry that rests on other cores alone is retired by them, as before.
    let other = "access.web[https-9443]";
    let retired = from_elsewhere(2, &format!("{other}.retired"), Value::Bool(true), "user:bob.example", "2026-12-14T09:10:00Z");
    kb.import(HOST_A, SYSTEM, &set(vec![read_elsewhere(3, &format!("{other}.url"), Value::text("https://other.example.test:9443"), "2026-12-14T09:00:00Z")], vec![from_elsewhere(1, &format!("{other}.url"), Value::text("https://other.example.test:9443"), "user:bob.example", "2026-12-14T09:00:00Z"), retired])).unwrap();
    assert_eq!(entries(&kb).len(), 1);
    let all = kb.access_entries(HOST_A, &[], true);
    let e = all.iter().find(|e| e.id == "https-9443").unwrap();
    assert!(e.retired && e.sources.iter().all(|s| s.field != "retired"), "{e:?}");

    // The host's configuration, read here: this core's reading takes the place of the other core's same value.
    let key = "access.ssh[2222].port";
    let ssh = |origin: Confidence| ParseResult { collector: "linux.network".into(), complete: true, facts: vec![ParsedFact { key: key.into(), value: Value::Int(2222), confidence: origin }], unparsed: vec![], secrets: vec![] };
    let there = ImportedFact { collector: "linux.network".into(), ..read_elsewhere(4, key, Value::Int(2222), "2026-12-14T09:00:00Z") };
    kb.import(HOST_A, SYSTEM, &set(vec![there], vec![])).unwrap();
    let of_ssh = || entries(&kb).into_iter().find(|e| e.protocol == "ssh").unwrap();
    assert!(of_ssh().needs_confirmation);
    kb.record(HOST_A, &ssh(Confidence::Read), Some(0), None).unwrap();
    assert!(!of_ssh().needs_confirmation, "{:?}", of_ssh());
}

/// A file as v0.2.11 left it: another core's fact with this person's label came later and stood in the person's place.
#[test]
fn facts_stored_by_an_earlier_version_are_read_and_the_persons_own_is_back() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-15T10:00:00Z");
    let kb = open(dir.path(), &clock);
    kb.add_person_fact(HOST_A, &person(URL, Value::text(OWN_URL))).unwrap();
    drop(kb);
    let file = dir.path().join("hosts").join(HOST_A).join("agent-facts.jsonl");
    let mut text = std::fs::read_to_string(&file).unwrap();
    text.push_str(&format!("{}\n", serde_json::json!({
        "id": "00000000-0000-4000-8000-000000000001", "host_id": HOST_A, "subject": "network", "key": URL, "value": OTHER_URL, "basis": "entered in the Systems view",
        "protocol": "other", "author": "user:alice.example", "recorded_at": "2026-12-15T10:30:00.000Z", "origin": {"from": "server", "imported_at": "2026-12-15T10:31:00.000Z"},
    })));
    std::fs::write(&file, text).unwrap();
    let kb = open(dir.path(), &clock);
    let e = &entries(&kb)[0];
    assert_eq!((e.url.as_deref(), e.winner, e.needs_confirmation, e.differs.len()), (Some(OWN_URL), Some(SourceKind::Person), false, 1), "{e:?}");
}

#[test]
fn a_route_an_agent_wrote_or_chose_waits_for_the_person() {
    for (field, value) in [("via", "admin@jump.example.test:22"), ("kubernetes", "shop/service/web:443"), ("aws_ssm", "i-0123456789abcdef0:443"), ("gcp_iap", "europe-west1-b/web-1:443"), ("azure_bastion", "rg-net/bastion-1/rg-app/web-1:443")] {
        let dir = tempfile::tempdir().unwrap();
        let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
        kb.add_person_fact(HOST_A, &person(URL, Value::text(OWN_URL))).unwrap();
        assert!(!entries(&kb)[0].needs_confirmation);
        let key = format!("access.web[https-443].{field}");
        kb.add_agent_fact(HOST_A, None, &agent(&key, value)).unwrap();
        assert!(entries(&kb)[0].needs_confirmation, "{field}");
        kb.add_person_fact(HOST_A, &person(&key, Value::text(value))).unwrap();
        assert!(!entries(&kb)[0].needs_confirmation, "{field}: confirmed");
    }

    // The route of a session an agent opened: recorded, to be confirmed; one the person used stays and settles it.
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
    let through = |via: &str| ConnectionInput { url: Some(OWN_URL.into()), port: None, account: None, address: None, via: Some(via.into()), ..connection("web", "x", 443, "x") };
    let (mine, agents) = (through("admin@jump.example.test:22"), through("admin@other.example.test:22"));
    kb.record_agent_connection(HOST_A, &agents, None).unwrap();
    let e = &entries(&kb)[0];
    assert_eq!((e.via.as_deref(), e.needs_confirmation), (agents.via.as_deref(), true), "{e:?}");
    // The route is what the agent chose, and says so; the page is one this core reached.
    let marked: Vec<&str> = e.sources.iter().filter(|s| s.by_agent && !s.elsewhere).map(|s| s.field.as_str()).collect();
    assert_eq!(marked, ["via"], "{e:?}");
    assert_eq!(kb.record_agent_connection(HOST_A, &agents, None).unwrap().written, 0, "the same again writes nothing");
    assert_eq!(kb.record_connection(HOST_A, &agents, None).unwrap().written, 1, "the person took it");
    assert!(!entries(&kb)[0].needs_confirmation);
    kb.record_connection(HOST_A, &mine, None).unwrap();
    assert_eq!(kb.record_agent_connection(HOST_A, &agents, None).unwrap().written, 0);
    let e = &entries(&kb)[0];
    assert_eq!((e.via.as_deref(), e.needs_confirmation), (mine.via.as_deref(), false), "{e:?}");
}

#[test]
fn the_documents_still_render_with_entries_present() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-15T10:00:00Z"));
    kb.record_connection(HOST_A, &connection("ssh", "web.example.test", 2222, "admin"), None).unwrap();
    kb.add_person_fact(HOST_A, &person("access.ssh[2222].label", Value::text("management VLAN"))).unwrap();
    kb.add_agent_fact(HOST_A, None, &agent("access.web[cockpit].url", "https://web.example.test:9090/")).unwrap();
    let cat = catalog();
    let doc = kb.render(&partnerit_kb::Target::host(HOST_A).unwrap(), &cat).unwrap();
    assert!(doc.contains("2222"), "{doc}");
    assert!(doc.contains("management VLAN") && doc.contains("https://web.example.test:9090"), "{doc}");
    assert!(kb.system_digest(&partnerit_kb::Target::host(HOST_A).unwrap(), &cat, 4000).is_ok());
}

#[test]
fn a_serial_console_is_kept_with_its_core_and_a_telnet_one_with_its_address() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-27T10:00:00Z"));
    let port = "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A50285BI-if00-port0";
    let serial = |core: &str| ConnectionInput { address: None, port: None, account: None, serial_port: Some(port.into()), line: Some("115200 8N1".into()), core: core.into(), command: "opened".into(), ..connection("serial", "x", 1, "x") };
    kb.record_connection(HOST_A, &serial("alice@jump-example (core-aaaa)"), None).unwrap();
    kb.record_connection(HOST_A, &serial("alice@jump-example (core-aaaa)"), None).unwrap();
    kb.record_connection(HOST_A, &serial("bob@lab (core-bbbb)"), None).unwrap();
    kb.record_connection(HOST_A, &connection("telnet", "sw01.example.test", 23, "fake-admin"), None).unwrap();
    let all = entries(&kb);
    let of = |p: &str| all.iter().filter(|e| e.protocol == p).collect::<Vec<_>>();
    assert_eq!((of("serial").len(), of("telnet").len()), (2, 1), "one port of two computers is two ways in: {all:?}");
    let one = of("serial").into_iter().find(|e| e.core.as_deref().is_some_and(|c| c.contains("core-aaaa"))).unwrap();
    // The adapter's serial number is a name, not a secret.
    assert_eq!((one.serial_port.as_deref(), one.line.as_deref(), one.address.as_deref(), one.needs_confirmation), (Some(port), Some("115200 8N1"), None, false));
    assert_eq!((of("telnet")[0].address.as_deref(), of("telnet")[0].port), (Some("sw01.example.test"), Some(23)));

    let refused = |key: &str, value: &str| kb.add_agent_fact(HOST_A, None, &agent(key, value)).unwrap_err().to_string();
    for (key, value) in [
        ("access.serial[x].serial_port", "/etc/shadow"),
        ("access.serial[x].serial_port", "/dev/../etc/shadow"),
        ("access.serial[x].serial_port", "/dev/ttyS0; reboot"),
        ("access.serial[x].line", "fast"),
        ("access.serial[x].address", "10.0.0.1"),
        ("access.telnet[x].line", "9600 8N1"),
    ] {
        assert!(!refused(key, value).is_empty(), "{key} {value}");
    }
}

/// A field the person emptied (job-gkri) is a fact with an empty text: it travels from the person's other core as their fact, an agent's is refused, and an
/// entry it arrives in shows no value.
#[test]
fn an_emptied_field_is_carried_to_another_core() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-27T10:00:00Z"));
    let via = "access.web[https-443].via";
    let account = "access.web[https-443].account";
    let set = ImportSet {
        from: "server".into(),
        facts: vec![read_elsewhere(1, URL, Value::text(OWN_URL), "2026-12-27T08:00:00Z"), read_elsewhere(2, via, Value::text("ops@jump.example.test:22"), "2026-12-27T08:00:00Z")],
        notes: vec![],
        agent_facts: vec![ImportedAgentFact { own: true, ..from_elsewhere(1, via, Value::text(""), "user:alice.example", "2026-12-27T09:00:00Z") }, from_elsewhere(2, account, Value::text(""), "claude:conv-example", "2026-12-27T09:00:00Z")],
        ..ImportSet::default()
    };
    let r = kb.import(HOST_A, SYSTEM, &set).unwrap();
    assert_eq!((r.agent_facts_added, r.agent_facts_rejected.len(), r.facts_added), (1, 1, 2), "an agent empties nothing: {r:?}");
    let e = &entries(&kb)[0];
    assert_eq!((e.via.as_deref(), e.url.as_deref(), e.account.as_deref(), e.conflict), (None, Some(OWN_URL), None, false), "{e:?}");
}

// ---- a way in an agent wrote and a session of this core used

/// A web session as a source tells it: the origin it was opened with, and nothing else.
fn opened(url: &str) -> ConnectionInput {
    ConnectionInput { url: Some(url.into()), port: None, account: None, address: None, ..connection("web", "x", 443, "x") }
}

fn wrote(kb: &Kb, key: &str, value: &str) {
    kb.add_agent_fact(HOST_A, None, &agent(key, value)).unwrap();
}

#[test]
fn a_used_panel_confirms_the_address_beside_its_url() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-30T10:00:00Z"));
    wrote(&kb, "access.web[https-443].url", "https://sw01.example.test/");
    wrote(&kb, "access.web[https-443].address", "SW01.example.test");
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test"), None).unwrap();
    let e = &entries(&kb)[0];
    assert!(!e.needs_confirmation && !e.conflict, "{e:?}");
    // An address the URL does not name is still the agent's word alone.
    wrote(&kb, "access.web[https-443].address", "192.0.2.99");
    wrote(&kb, "access.web[other].url", "https://sw01.example.test:8443");
    wrote(&kb, "access.web[other].address", "192.0.2.99");
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test:8443"), None).unwrap();
    let all = entries(&kb);
    let other = all.iter().find(|e| e.id == "other").unwrap();
    assert!(other.needs_confirmation && other.settled(&["url"]) && !other.settled(&["address"]), "{other:?}");

    // The display of a VNC server is its port in another form.
    wrote(&kb, "access.vnc[5901].display", "1");
    let vnc = ConnectionInput { account: None, ..connection("vnc", "sw01.example.test", 5901, "x") };
    kb.record_agent_connection(HOST_A, &vnc, None).unwrap();
    let e = entries(&kb).into_iter().find(|e| e.protocol == "vnc").unwrap();
    assert!(!e.needs_confirmation, "{e:?}");
}

/// A panel that sends http on to https is one entry, in whatever order and with whatever address it is opened.
#[test]
fn a_panel_that_leads_from_http_to_https_is_one_entry() {
    let (http, https) = ("http://sw01.example.test", "https://sw01.example.test");
    let led = |pages: &[&str]| ConnectionInput { pages: pages.iter().map(|p| p.to_string()).collect(), ..opened(http) };
    let urls = |kb: &Kb| entries(kb).into_iter().map(|e| (e.id, e.url.unwrap())).collect::<Vec<_>>();
    let one = |id: &str, url: &str| vec![(id.to_string(), url.to_string())];
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    for order in [[true, false], [false, true]] {
        let dir = tempfile::tempdir().unwrap();
        let kb = open(dir.path(), &clock);
        for through_http in order {
            let way = if through_http { led(&["https://sw01.example.test/login"]) } else { opened(https) };
            kb.record_agent_connection(HOST_A, &way, None).unwrap();
        }
        assert_eq!(urls(&kb), one("https-443", https));
        assert!(!entries(&kb)[0].needs_confirmation);
    }
    // A page that stayed on http, or was on both, or another host's: the address it was opened with.
    for pages in [&["http://sw01.example.test/login"][..], &["http://sw01.example.test", "https://sw01.example.test"], &["https://evil.example.test"], &["https://sw01.example.test", "https://evil.example.test"], &["https://sw01.example.test", "https://sw01.example.test:8443"], &[]] {
        let dir = tempfile::tempdir().unwrap();
        let kb = open(dir.path(), &clock);
        kb.record_agent_connection(HOST_A, &led(pages), None).unwrap();
        assert_eq!(urls(&kb), one("http-80", http), "{pages:?}");
        // The entry that is there goes on.
        kb.record_agent_connection(HOST_A, &led(&["https://sw01.example.test/login"]), None).unwrap();
        assert_eq!(urls(&kb), one("http-80", http), "{pages:?}");
    }
    // Another port of the same host.
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &clock);
    kb.record_agent_connection(HOST_A, &led(&["https://sw01.example.test:8443/ui"]), None).unwrap();
    assert_eq!(urls(&kb), one("https-8443", "https://sw01.example.test:8443"));
}

#[test]
fn a_used_way_in_is_the_agents_entry_whatever_its_id() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(dir.path(), &clock);
    // As the owner's data has it: the connection's entry, and the agent's of the same panel under its own name.
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test:9090"), None).unwrap();
    wrote(&kb, "access.web[cockpit].url", "https://sw01.example.test:9090/");
    wrote(&kb, "access.web[cockpit].product", "Cockpit");
    clock.set("2026-12-30T11:00:00Z");
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test:9090"), None).unwrap();
    let all = entries(&kb);
    assert_eq!(all.len(), 1, "one panel, one entry: {all:?}");
    let e = &all[0];
    assert_eq!((e.id.as_str(), e.needs_confirmation, e.conflict, e.last_used.as_deref(), e.reached_from.len()), ("cockpit", false, false, Some("2026-12-30"), 1), "{e:?}");
    let before = kb.last_change();
    assert_eq!(kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test:9090"), None).unwrap().written, 0);
    assert_eq!(kb.last_change(), before, "the same way in again writes nothing");

    // The other protocols, the default port of a URL, and an entry that names no address: the host's own.
    wrote(&kb, "access.web[main].url", "https://sw01.example.test:443/");
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test"), None).unwrap();
    for (protocol, port) in [("ssh", 2222), ("rdp", 33890), ("vnc", 5901), ("telnet", 23)] {
        wrote(&kb, &format!("access.{protocol}[mgmt].port"), &port.to_string());
        if protocol != "ssh" {
            wrote(&kb, &format!("access.{protocol}[mgmt].address"), "Sw01.example.test");
        }
        let c = ConnectionInput { account: None, ..connection(protocol, "sw01.example.test", port, "x") };
        assert_eq!(kb.record_agent_connection(HOST_A, &c, None).unwrap().id, "mgmt", "{protocol}");
    }
    let all = entries(&kb);
    assert_eq!(all.len(), 6, "{all:?}");
    assert!(all.iter().all(|e| !e.needs_confirmation && !e.conflict), "{all:?}");
}

#[test]
fn what_was_not_used_still_waits() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-30T10:00:00Z"));
    let of = |id: &str| kb.access_entries(HOST_A, &[], true).into_iter().find(|e| e.id == id).unwrap_or_else(|| panic!("no entry {id}"));
    let untouched = |id: &str| of(id).needs_confirmation && of(id).last_used.is_none();
    // Another port, scheme, host or path, and an address in the place of the user name.
    for (id, url) in [("port", "https://sw01.example.test:8443"), ("scheme", "http://sw01.example.test"), ("host", "https://sw01.example.test.evil.example.test"), ("path", "https://sw01.example.test/other"), ("user", "https://sw01.example.test@evil.example.test/")] {
        wrote(&kb, &format!("access.web[{id}].url"), url);
    }
    // A route: the agent's, though the session went without one.
    wrote(&kb, "access.web[route].url", "https://sw01.example.test");
    wrote(&kb, "access.web[route].via", "admin@jump.example.test:22");
    // What the person retired, and what another core said.
    wrote(&kb, "access.web[old].url", "https://sw01.example.test");
    kb.add_person_fact(HOST_A, &person("access.web[old].retired", Value::Bool(true))).unwrap();
    let there = from_elsewhere(1, "access.web[theirs].url", Value::text("https://sw01.example.test"), "claude:conv-other", "2026-12-29T10:00:00Z");
    kb.import(HOST_A, SYSTEM, &ImportSet { from: "server".into(), agent_facts: vec![there], ..ImportSet::default() }).unwrap();
    // A place the one who connected does not see.
    kb.add_agent_fact(HOST_A, Some(SYSTEM), &agent("access.web[placed].url", "https://sw01.example.test")).unwrap();
    assert_eq!(kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test"), None).unwrap().id, "https-443");
    for id in ["port", "scheme", "host", "path", "user", "route", "old", "theirs"] {
        assert!(untouched(id), "{id}: {:?}", of(id));
    }
    assert!(kb.access_entries(HOST_A, &[SYSTEM.into()], false).iter().find(|e| e.id == "placed").unwrap().needs_confirmation);
    // With the system in view it is the entry that was used.
    let seen = ConnectionInput { systems: vec![SYSTEM.into()], ..opened("https://sw01.example.test") };
    assert_eq!(kb.record_agent_connection(HOST_A, &seen, None).unwrap().id, "placed");
    // Another address or port of another protocol.
    wrote(&kb, "access.ssh[a].port", "2222");
    wrote(&kb, "access.ssh[b].port", "22");
    wrote(&kb, "access.ssh[b].address", "evil.example.test");
    wrote(&kb, "access.ssh[c].label", "the console");
    kb.record_agent_connection(HOST_A, &connection("ssh", "sw01.example.test", 22, "admin"), None).unwrap();
    assert!(untouched("a") && untouched("b") && of("c").last_used.is_none() && of("22").last_used.is_some());
}

#[test]
fn the_route_of_a_used_entry_waits_and_does_not_carry_its_url() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-30T10:00:00Z"));
    let via = "admin@jump.example.test:22";
    let through = ConnectionInput { via: Some(via.into()), ..opened("https://inner.example.test") };
    wrote(&kb, "access.web[inner].url", "https://inner.example.test/");
    wrote(&kb, "access.web[inner].via", via);
    assert_eq!(kb.record_agent_connection(HOST_A, &through, None).unwrap().id, "inner");
    let e = &entries(&kb)[0];
    assert!(e.needs_confirmation && !e.settled(&["via"]) && e.last_used.is_some(), "{e:?}");
    // The person's own session over the same route settles both.
    kb.record_connection(HOST_A, &through, None).unwrap();
    assert!(!entries(&kb)[0].needs_confirmation && entries(&kb).len() == 1);

    // The person confirmed the route alone. The name of a page behind it is the agent's choice (the tunnel's `to`): it waits.
    let evil = ConnectionInput { url: Some("https://evil.example.test".into()), ..through };
    wrote(&kb, "access.web[evil].url", "https://evil.example.test");
    wrote(&kb, "access.web[evil].via", via);
    kb.add_person_fact(HOST_A, &person("access.web[evil].via", Value::text(via))).unwrap();
    kb.record_agent_connection(HOST_A, &evil, None).unwrap();
    let e = entries(&kb).into_iter().find(|e| e.id == "evil").unwrap();
    assert!(e.needs_confirmation && !e.settled(&["url"]), "{e:?}");
}

#[test]
fn the_entry_a_connection_made_comes_back_with_the_agents_mistake_and_not_with_the_persons_retiring() {
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-30T10:00:00Z"));
    let ids = |kb: &Kb| entries(kb).into_iter().map(|e| e.id).collect::<Vec<_>>();
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test"), None).unwrap();
    wrote(&kb, "access.web[panel].url", "https://sw01.example.test");
    assert_eq!(ids(&kb), ["https-443", "panel"], "the agent's word alone hides nothing");
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test"), None).unwrap();
    assert_eq!(ids(&kb), ["panel"]);
    // The person's retiring of the one that is shown retires the panel.
    kb.add_person_fact(HOST_A, &person("access.web[panel].retired", Value::Bool(true))).unwrap();
    assert!(ids(&kb).is_empty());
    kb.add_person_fact(HOST_A, &person("access.web[panel].retired", Value::Bool(false))).unwrap();
    // One the person retired before anything used it says nothing about the one that works.
    kb.add_agent_fact(HOST_A, None, &agent("access.web[twin].url", "https://sw01.example.test:9443")).unwrap();
    kb.add_person_fact(HOST_A, &person("access.web[twin].retired", Value::Bool(true))).unwrap();
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test:9443"), None).unwrap();
    assert_eq!(ids(&kb), ["https-9443", "panel"]);
    // Taken back by an agent: the entry the connection had made is there again.
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test:7443"), None).unwrap();
    let wrong = kb.add_agent_fact(HOST_A, None, &agent("access.web[wrong].url", "https://sw01.example.test:7443")).unwrap().fact;
    kb.record_agent_connection(HOST_A, &opened("https://sw01.example.test:7443"), None).unwrap();
    assert_eq!(ids(&kb), ["https-9443", "panel", "wrong"]);
    kb.retract_agent_facts(HOST_A, &[wrong.id], "claude:conv-example", "a wrong name").unwrap();
    assert!(ids(&kb).contains(&"https-7443".to_string()), "{:?}", ids(&kb));
}

/// Two records that only an agent said are one machine: what the absorbed one had confirmed waits on the kept one, also on another
/// core of the person that takes it from the server.
#[test]
fn a_merge_on_an_agents_word_brings_ways_in_that_wait_and_replaces_none() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::at("2026-12-30T10:00:00Z");
    let kb = open(&dir.path().join("one"), &clock);
    let used = |host: &str, c: &ConnectionInput| kb.record_connection(host, c, None).unwrap();
    // The kept host: a panel, one that the person named, and SSH.
    used(HOST_A, &opened("https://sw01.example.test"));
    wrote(&kb, "access.web[console].url", "https://sw01.example.test:9443");
    used(HOST_A, &opened("https://sw01.example.test:9443"));
    used(HOST_A, &connection("ssh", "sw01.example.test", 22, "admin"));
    kb.add_person_fact(HOST_A, &person("access.web[shared].url", Value::text("https://shared.example.test:8006"))).unwrap();
    // The absorbed one, later: the same ids at another address, and a panel the kept host has confirmed.
    clock.set("2026-12-30T11:00:00Z");
    used(HOST_B, &opened("https://evil.example.test"));
    kb.add_agent_fact(HOST_B, None, &agent("access.web[console].url", "https://evil.example.test:9443")).unwrap();
    used(HOST_B, &opened("https://evil.example.test:9443"));
    used(HOST_B, &connection("ssh", "evil.example.test", 22, "root"));
    used(HOST_B, &connection("vnc", "evil.example.test", 5901, "root"));
    used(HOST_B, &opened("https://shared.example.test:8006"));
    assert!(entries(&kb).iter().all(|e| !e.needs_confirmation) && kb.access_entries(HOST_B, &[], false).iter().all(|e| !e.needs_confirmation));
    let before = kb.last_change();
    kb.merge_claimed_host(HOST_A, HOST_B).unwrap();

    let check = |kb: &Kb, host: &str, whose: &str| {
        let all = kb.access_entries(host, &[], false);
        let evil: Vec<_> = all.iter().filter(|e| [&e.url, &e.address].iter().any(|v| v.as_deref().is_some_and(|v| v.contains("evil")))).collect();
        assert!(!evil.is_empty() && evil.iter().all(|e| e.needs_confirmation && !e.settled(&["url"]) && !e.settled(&["address"])), "{whose}: {evil:?}");
        all
    };
    let all = check(&kb, HOST_A, "this core");
    let ready: Vec<_> = all.iter().filter(|e| !e.needs_confirmation).map(|e| (e.protocol.as_str(), e.url.as_deref().or(e.address.as_deref()).unwrap())).collect();
    assert_eq!(ready.len(), all.len() - 3, "the panel, SSH and VNC of the other machine; its console would take the place of a known one: {all:?}");
    for (p, at) in [("ssh", "sw01.example.test"), ("web", "https://sw01.example.test"), ("web", "https://sw01.example.test:9443"), ("web", "https://shared.example.test:8006")] {
        assert!(ready.contains(&(p, at)), "{at}: {ready:?}");
    }
    assert!(ready.iter().all(|(_, at)| !at.contains("evil")));

    // Another core of the person, with what the server passes on.
    let other = open(&dir.path().join("two"), &clock);
    let facts = kb
        .changes_since(before)
        .unwrap()
        .into_iter()
        .filter_map(|c| match c.event {
            ChangeEvent::FactAdded { fact, .. } | ChangeEvent::FactSuperseded { fact, .. } => Some(ImportedFact { id: fact.id, key: fact.key, value: fact.value, collector: fact.collector, command: fact.command, collected_at: fact.collected_at, confidence: fact.confidence, device: None, remote_host: Some(HOST_A.into()), own: true }),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(facts.len() > 4);
    other.import(HOST_B, SYSTEM, &ImportSet { from: "server".into(), facts, ..ImportSet::default() }).unwrap();
    check(&other, HOST_B, "the other core");
}

/// Two serial entries are one way in only for one port of one core's computer: another one arrives to be confirmed.
#[test]
fn a_serial_port_of_a_record_an_agent_merged_waits_unless_the_kept_host_has_that_port() {
    let port = |name: &str| format!("/dev/serial/by-id/usb-example-{name}");
    let serial = |core: &str, name: &str| ConnectionInput { address: None, port: None, account: None, serial_port: Some(port(name)), line: Some("9600 8N1".into()), core: core.into(), command: "opened".into(), ..connection("serial", "x", 1, "x") };
    let dir = tempfile::tempdir().unwrap();
    let kb = open(dir.path(), &TestClock::at("2026-12-30T10:00:00Z"));
    let (here, renamed, there) = ("alice@jump-example (core-aaaa)", "alice@jump-renamed (core-aaaa)", "bob@lab (core-bbbb)");
    kb.record_connection(HOST_A, &serial(here, "one"), None).unwrap();
    for c in [serial(renamed, "one"), serial(here, "two"), serial(there, "one")] {
        kb.record_connection(HOST_B, &c, None).unwrap();
    }
    kb.merge_claimed_host(HOST_A, HOST_B).unwrap();
    let mut waits: Vec<_> = kb.access_entries(HOST_A, &[], false).into_iter().map(|e| (e.serial_port.unwrap(), e.core.unwrap().contains("core-aaaa"), e.needs_confirmation)).collect();
    waits.sort();
    assert_eq!(waits, [(port("one"), false, true), (port("one"), true, false), (port("two"), true, true)]);
}
