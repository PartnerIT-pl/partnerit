//! The evidence a connect hands to the system registry, against the test sshd containers: the fingerprint is the one
//! of the container's real host key, read on the workstation; a second container with another key at the same address
//! gives another fingerprint, which the registry reports as a changed key.

mod common;

use common::*;
use partnerit_ssh::askpass::PromptKind;
use partnerit_ssh::Target;
use partnerit_systems::{Observation, Registry};
use std::collections::BTreeSet;
use std::process::Command;
use std::time::Duration;

/// The SHA-256 fingerprints of the container's host keys, from its public key files, computed with the workstation's
/// `ssh-keygen`.
fn container_fingerprints(sshd: &Sshd, scratch: &std::path::Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (i, line) in sshd.exec("cat /etc/ssh/ssh_host_*_key.pub").lines().enumerate() {
        let f = scratch.join(format!("hostkey-{i}.pub"));
        std::fs::write(&f, format!("{line}\n")).unwrap();
        let o = Command::new("ssh-keygen").args(["-l", "-E", "sha256", "-f"]).arg(&f).output().unwrap();
        assert!(o.status.success(), "ssh-keygen: {}", String::from_utf8_lossy(&o.stderr));
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        out.insert(text.split_whitespace().nth(1).expect("fingerprint column").to_string());
    }
    assert!(!out.is_empty());
    out
}

async fn connect_and_read(sshd: &Sshd) -> (partnerit_systems::Evidence, serde_json::Value) {
    let script = Script::new();
    let fx = Fx::new(script.clone(), |s| s.connect_wait = Duration::from_secs(60)).await;
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let target = Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    let v = fx.mgr().connect(&conv(1), target, None, false, None).await.unwrap();
    assert_eq!(v["state"], "READY", "{v}");
    let session = v["session"].as_str().unwrap().to_string();
    let ev = fx.mgr().host_evidence(&session).expect("the session holds evidence");
    fx.finish().await;
    (ev, v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_has_the_real_host_key_and_a_changed_key_is_noticed() {
    let test = "evidence_has_the_real_host_key_and_a_changed_key_is_noticed";
    let Some(first) = Sshd::start(test) else { return };
    let scratch = tempfile::tempdir().unwrap();
    let real_first = container_fingerprints(&first, scratch.path());
    let (ev1, result1) = connect_and_read(&first).await;

    assert_eq!(ev1.address, format!("127.0.0.1:{}", first.port));
    assert_eq!(ev1.machine_name.as_deref(), Some(CONTAINER_HOSTNAME));
    assert!(!ev1.fingerprints.is_empty(), "no fingerprint was read");
    for f in &ev1.fingerprints {
        assert!(real_first.contains(&f.value), "{f} is not one of the container's host keys {real_first:?}");
    }
    // The tool result carries the printed form and the machine name only.
    let shown = result1["host_fingerprints"].as_array().unwrap();
    assert_eq!(shown.len(), ev1.fingerprints.len());
    assert!(shown[0].as_str().unwrap().starts_with("SHA256:"), "{result1}");
    assert_eq!(result1["host"], CONTAINER_HOSTNAME);

    // The registry takes it: a new host, and the same machine again is known.
    let dir = tempfile::tempdir().unwrap();
    let registry = Registry::open(dir.path()).unwrap();
    let host = match registry.observe(&ev1).unwrap() {
        Observation::New { host } => host,
        o => panic!("{o:?}"),
    };
    assert!(matches!(registry.observe(&ev1).unwrap(), Observation::Known { host: h, .. } if h.id == host.id));

    // The same address, another machine (fresh host keys, same name): another fingerprint, and a changed key.
    let port = first.port;
    drop(first);
    let Some(second) = Sshd::start_fresh_keys(test, Some(port)) else { return };
    assert_eq!(second.port, port);
    let real_second = container_fingerprints(&second, scratch.path());
    assert!(real_first.is_disjoint(&real_second), "the second container has the same keys");
    let (ev2, _) = connect_and_read(&second).await;
    assert_eq!(ev2.address, ev1.address);
    assert!(!ev2.fingerprints.is_empty());
    for f in &ev2.fingerprints {
        assert!(real_second.contains(&f.value), "{f} is not one of the second container's keys");
        assert!(!ev1.fingerprints.iter().any(|o| o.value == f.value), "the fingerprint did not change");
    }
    assert!(matches!(registry.observe(&ev2).unwrap(), Observation::KeyChanged { host: h } if h.id == host.id));
    assert_eq!(registry.hosts().len(), 1, "never merged on its own");
}

/// job-8vg.45 point 5: the user's configuration may store the key under an alias (`HostKeyAlias`), hash the names
/// (`HashKnownHosts`) and keep the file at a path with spaces (usual on Windows); the fingerprint is still read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_is_read_with_an_alias_hashed_names_and_a_known_hosts_path_with_spaces() {
    let test = "evidence_is_read_with_an_alias_hashed_names_and_a_known_hosts_path_with_spaces";
    let Some(sshd) = Sshd::start(test) else { return };
    let scratch = tempfile::tempdir().unwrap();
    let real = container_fingerprints(&sshd, scratch.path());
    let dir = tempfile::Builder::new().prefix("partnerit known hosts ").tempdir_in("/tmp").unwrap();
    let known_hosts = dir.path().join("my known hosts");

    let script = Script::new();
    let setting = format!("UserKnownHostsFile=\"{}\"", known_hosts.display());
    let fx = Fx::new(script.clone(), |s| {
        s.connect_wait = Duration::from_secs(60);
        for a in s.extra_args.iter_mut().filter(|a| a.starts_with("UserKnownHostsFile=")) {
            a.clone_from(&setting);
        }
        s.extra_args.extend(["-o", "HashKnownHosts=yes", "-o", "HostKeyAlias=partnerit-alias"].map(String::from));
    })
    .await;
    script.push(PromptKind::HostKeyUnknown, Answer::Yes);
    script.push(PromptKind::Password, Answer::Text(USER_PASSWORD));
    let target = Target::parse("tester@127.0.0.1", Some(sshd.port as i64)).unwrap();
    let v = fx.mgr().connect(&conv(1), target, None, false, None).await.unwrap();
    assert_eq!(v["state"], "READY", "{v}");
    let session = v["session"].as_str().unwrap().to_string();
    let ev = fx.mgr().host_evidence(&session).expect("the session holds evidence");
    fx.finish().await;

    let stored = std::fs::read_to_string(&known_hosts).expect("ssh wrote the file with spaces in its name");
    assert!(stored.starts_with("|1|"), "the name is hashed: {stored}");
    assert!(!ev.fingerprints.is_empty(), "no fingerprint was read");
    for f in &ev.fingerprints {
        assert!(real.contains(&f.value), "{f} is not one of the container's host keys {real:?}");
    }
}
