//! The configuration collectors `linux.access`, `freebsd.access` and `windows.access` (design `direct-connect.md`,
//! section 3.3 and the owner's decision 13): facts only for ports the host's own configuration names.
//! Outputs are hand-written from the documented formats (`sshd_config`, `xrdp.ini`, systemd drop-ins,
//! `miniserv.conf`, registry values, `Get-WebBinding`); not captured from real hosts.

use std::collections::BTreeMap;
use std::path::Path;

use partnerit_kb::{parse, Confidence};

fn facts(collector: &str, output: &str) -> (BTreeMap<String, (String, Confidence)>, bool) {
    let r = parse(collector, output, Some(0));
    assert!(r.secrets.is_empty());
    (r.facts.iter().map(|f| (f.key.clone(), (f.value.display(), f.confidence))).collect(), r.complete)
}

fn fixture(dir: &str, collector: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(dir).join(format!("{collector}.out"))).unwrap()
}

fn val<'a>(m: &'a BTreeMap<String, (String, Confidence)>, k: &str) -> &'a str {
    match m.get(k) {
        Some((v, _)) => v,
        None => panic!("no fact {k}; have {:?}", m.keys().collect::<Vec<_>>()),
    }
}

fn linux(body: &str) -> String {
    format!("== host\nweb01\n{body}== end\n")
}

#[test]
fn linux_fixture_gives_every_protocol() {
    let (m, complete) = facts("linux.access", &fixture("access-linux", "linux.access"));
    assert!(complete);
    // sshd_config Port 2222 plus the include's ListenAddress: one entry bound to that address.
    assert_eq!(val(&m, "access.ssh[10-0-5-7-2222].port"), "2222");
    assert_eq!(val(&m, "access.ssh[10-0-5-7-2222].address"), "10.0.5.7");
    // xrdp `tcp://.:33890`, a wildcard: no address; the `[Xorg]` section's `port=-1` is ignored.
    assert_eq!(val(&m, "access.rdp[33890].port"), "33890");
    assert!(!m.keys().any(|k| k.starts_with("access.rdp[33890].address")));
    // TigerVNC display :3, `localhost` set: loopback.
    assert_eq!(val(&m, "access.vnc[5903].display"), "3");
    assert_eq!(val(&m, "access.vnc[5903].address"), "127.0.0.1");
    // Cockpit override with a reset, then 9443; Webmin on 10443 with SSL.
    assert_eq!(val(&m, "access.web[cockpit].url"), "https://web01:9443");
    assert_eq!(val(&m, "access.web[cockpit].product"), "Cockpit");
    assert_eq!(val(&m, "access.web[webmin].url"), "https://web01:10443");
    assert!(m.values().all(|(_, c)| *c == Confidence::Read));
}

#[test]
fn ssh_include_and_match() {
    let (m, _) = facts(
        "linux.access",
        &linux("== sshd\n# file /etc/ssh/sshd_config\nPort 2222\nMatch User x\nPort 9\n# file /etc/ssh/sshd_config.d/a.conf\nport = 2223\n== ssh-socket\n"),
    );
    assert_eq!(val(&m, "access.ssh[2222].port"), "2222");
    assert_eq!(val(&m, "access.ssh[2223].port"), "2223");
    assert!(!m.contains_key("access.ssh[9].port"), "a Match block does not count");
}

#[test]
fn no_port_in_the_configuration_gives_no_entry() {
    // sshd_config without a Port line: sshd listens on 22 by default, but nothing names it.
    let (m, complete) = facts("linux.access", &linux("== sshd\n# file /etc/ssh/sshd_config\nListenAddress 10.0.0.1\n== xrdp\n== cockpit\n== webmin\n"));
    assert!(complete);
    assert!(m.is_empty(), "{m:?}");
    // Cockpit without an override, a missing config: nothing.
    let (m, _) = facts("linux.access", &linux(""));
    assert!(m.is_empty());
}

#[test]
fn ssh_wildcard_and_listen_address_with_port() {
    let (m, _) = facts("linux.access", &linux("== sshd\n# file /etc/ssh/sshd_config\nPort 2222\nListenAddress 0.0.0.0\nListenAddress [2001:db8::5]:2300\n"));
    assert_eq!(val(&m, "access.ssh[2222].port"), "2222");
    assert!(!m.contains_key("access.ssh[2222].address"));
    assert_eq!(val(&m, "access.ssh[2001-db8-5-2300].address"), "2001:db8::5");
}

#[test]
fn active_ssh_socket_with_override_wins_over_port() {
    let body = "== sshd\n# file /etc/ssh/sshd_config\nPort 22\n== ssh-socket\n# unit ssh\n# file /etc/systemd/system/ssh.socket.d/o.conf\nListenStream=\nListenStream=0.0.0.0:2022\nListenStream=[::]:2022\n";
    let (m, _) = facts("linux.access", &linux(body));
    assert_eq!(val(&m, "access.ssh[2022].port"), "2022");
    assert!(!m.contains_key("access.ssh[22].port"));
    // An active socket without an override: the file's Port is to be confirmed.
    let (m, _) = facts("linux.access", &linux("== sshd\n# file /etc/ssh/sshd_config\nPort 2200\n== ssh-socket\n# unit ssh\n"));
    assert_eq!(m.get("access.ssh[2200].port").map(|v| v.1), Some(Confidence::ToConfirm));
}

#[test]
fn xrdp_forms() {
    let body = "== xrdp\n# file /etc/xrdp/xrdp.ini\n[Globals]\naddress=192.0.2.9\nport=3389 tcp6://[::1]:3390 vsock://-1:3391 /run/x.sock\n[Other]\nport=4000\n";
    let (m, _) = facts("linux.access", &linux(body));
    assert_eq!(val(&m, "access.rdp[192-0-2-9-3389].address"), "192.0.2.9");
    assert_eq!(val(&m, "access.rdp[1-3390].address"), "::1");
    assert_eq!(m.keys().filter(|k| k.starts_with("access.rdp[")).count(), 4);
}

#[test]
fn tigervnc_port_and_two_displays() {
    let body = "== vnc-users\n# file /etc/tigervnc/vncserver.users\n:1=alice\n:2=bob\n== vnc-config\n# file /etc/tigervnc/vncserver-config-defaults\nrfbport=5999\n";
    let (m, _) = facts("linux.access", &linux(body));
    // Two displays: the port cannot be shared, so only displays are recorded.
    assert_eq!(val(&m, "access.vnc[5901].display"), "1");
    assert_eq!(val(&m, "access.vnc[5902].display"), "2");
    assert!(!m.keys().any(|k| k.ends_with(".port") && k.starts_with("access.vnc")));
}

#[test]
fn an_unreadable_file_makes_the_run_incomplete() {
    let r = parse("linux.access", &linux("== webmin\n# unreadable /etc/webmin/miniserv.conf\n"), Some(0));
    assert!(!r.complete);
}

#[test]
fn freebsd_fixture() {
    let (m, complete) = facts("freebsd.access", &fixture("access-freebsd", "freebsd.access"));
    assert!(complete);
    assert_eq!(val(&m, "access.ssh[22].port"), "22");
    assert_eq!(val(&m, "access.ssh[2200].port"), "2200");
    assert_eq!(val(&m, "access.web[webmin].url"), "http://192.0.2.10:10000");
}

#[test]
fn windows_fixture() {
    let (m, complete) = facts("windows.access", &fixture("access-windows", "windows.access"));
    assert!(complete);
    assert_eq!(val(&m, "access.rdp[33890].port"), "33890");
    assert_eq!(val(&m, "access.ssh[2222].port"), "2222");
    assert_eq!(val(&m, "access.vnc[5901].port"), "5901");
    assert_eq!(val(&m, "access.web[iis-https-8443].url"), "https://WIN-SRV01:8443");
    assert_eq!(val(&m, "access.web[iis-http-80-www-example].url"), "http://www.example.test:80");
    assert_eq!(val(&m, "access.web[wac].url"), "https://WIN-SRV01:6516");
}

#[test]
fn windows_rdp_off_or_unknown_gives_no_entry() {
    for deny in ["1", "null"] {
        let out = format!("{{\"computer\":\"W\",\"rdp_port\":3389,\"rdp_deny\":{deny},\"sshd_lines\":[],\"vnc\":[],\"iis\":[],\"iis_error\":false,\"wac_port\":null}}");
        let (m, complete) = facts("windows.access", &out);
        assert!(complete);
        assert!(m.is_empty(), "{m:?}");
    }
}

#[test]
fn windows_iis_unreadable_is_incomplete_and_one_object_is_a_list() {
    let r = parse("windows.access", "{\"computer\":\"W\",\"iis_error\":true,\"vnc\":{\"product\":\"RealVNC\",\"port\":5900,\"accept\":null,\"loopback\":1}}", Some(0));
    assert!(!r.complete);
    assert!(r.facts.iter().any(|f| f.key == "access.vnc[127-0-0-1-5900].address"));
}

#[test]
fn garbage_does_not_panic() {
    for c in ["linux.access", "freebsd.access", "windows.access"] {
        for o in ["", "== end\n", "\u{0}\u{1}binary", "{", "== sshd\nPort 99999\nPort x\nListenAddress\n== end"] {
            let _ = parse(c, o, Some(0));
        }
    }
}
