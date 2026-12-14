//! The run of an installation against stand-ins: an `ssh` that records its arguments and environment and runs the
//! remote command here, a `sudo` that asks with the given prompt and reads the answer from its standard input as sudo
//! does, a `partnerit-core` that answers `--version`. The password must reach the stand-in `sudo` and nothing else.

use super::*;
use plan::{Place, Step};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

const PASSWORD: &str = "fake-sudo-pw-0001";

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// The stand-ins in `dir`; returns the `ssh`.
fn stand_ins(dir: &Path, version: &str) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    script(
        &bin,
        "sudo",
        &format!(
            "#!/bin/sh\n\
             while [ $# -gt 0 ]; do case $1 in -p) prompt=$2; shift 2;; --) shift; break;; *) shift;; esac; done\n\
             n=0\n\
             while :; do printf '%s' \"$prompt\" >&2; IFS= read -r pw || exit 1; [ \"$pw\" = {PASSWORD} ] && break; n=$((n+1)); echo 'Sorry, try again.' >&2; [ $n -ge 3 ] && exit 1; done\n\
             exec \"$@\"\n"
        ),
    );
    script(&bin, "partnerit-core", "#!/bin/sh\n[ \"$1\" = --version ] && echo 'partnerit-core 0.1.0'\n");
    // The package database of the stand-in computer: the version the release stamped.
    script(&bin, "dpkg-query", &format!("#!/bin/sh\nprintf %s '{version}'\n"));
    script(
        dir,
        "ssh",
        &format!(
            "#!/bin/sh\n\
             for a; do last=$a; done\n\
             printf '%s\\n' \"$@\" >> '{d}/argv'\n\
             env >> '{d}/env'\n\
             PATH='{bin}':$PATH exec sh -c \"$last\"\n",
            d = dir.display(),
            bin = bin.display()
        ),
    )
}

fn step(id: usize, kind: &'static str, place: Place, commands: &[&str]) -> Step {
    Step { id, kind, place, condition: None, commands: commands.iter().map(|s| s.to_string()).collect() }
}

type Events = Arc<Mutex<Vec<(String, Value)>>>;

/// An `Installs` whose `ssh` is the stand-in, with a probe and a plan of `steps` put in place (the planner is tested
/// on its own: its real steps would run apt or pacman on this machine).
fn installs(dir: &Path, steps: Vec<Step>, privilege: &str, route: Route, file: Option<PathBuf>) -> (Arc<Installs>, Events, Arc<Mutex<Vec<String>>>) {
    let ssh_program = stand_ins(dir, "0.2.2");
    let events: Events = Arc::default();
    let sink = events.clone();
    let emit: Emit = Arc::new(move |name, payload| lock(&sink).push((name.to_string(), payload)));
    let logs: Arc<Mutex<Vec<String>>> = Arc::default();
    let l = logs.clone();
    let ssh = SshLinks::new(emit.clone(), dir.join("a"), dir.join("no-helper")).with_program(ssh_program.to_str().unwrap());
    let rdp = RdpLinks::new(emit.clone(), dir.join("known.json"));
    let i = Installs::with(emit, Arc::new(move |line: &str| lock(&l).push(line.to_string())), ssh, rdp, "0.2.2".into());
    let target = SshTarget { host: "db1.test".into(), user: Some("op".into()), port: Some(2222) };
    let system = System { kernel: "Linux".into(), arch: "x86_64".into(), privilege: privilege.into(), ..System::default() };
    lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register(), "rdp": { "port": 3389 } }), target, system: Some(system) });
    let chosen = file.map(|path| {
        let (sha256, _) = fetch::hash_file(&path).unwrap();
        Chosen { path, sha256, verified: true }
    });
    let planned = Planned {
        probe: "p1".into(),
        transport: "ssh",
        account: None,
        version: "0.2.2".into(),
        steps: Steps { route, routes: vec![route], steps, file: None, instructions: None },
        listed: None,
        chosen,
        running: None,
    };
    lock(&i.plans).insert("i1".into(), planned);
    (i, events, logs)
}

/// The person: answers every sudo question with `answer`.
fn person(i: &Arc<Installs>, events: &Events, answer: &'static str) -> tokio::task::JoinHandle<()> {
    let (i, events) = (i.clone(), events.clone());
    tokio::spawn(async move {
        let mut seen = 0;
        loop {
            let asked: Vec<u64> = lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").map(|(_, p)| p["id"].as_u64().unwrap()).collect();
            for id in asked.into_iter().skip(seen) {
                seen += 1;
                let _ = i.sudo_answer(id, "text", Some(Secret::new(answer)));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
}

fn outputs(events: &Events) -> Vec<String> {
    lock(events).iter().filter(|(n, _)| n == "core-install-output").map(|(_, p)| p["line"].as_str().unwrap_or_default().to_string()).collect()
}

/// The whole run over the stand-ins: sudo asks once, the password reaches only sudo, the file arrives after it, the
/// steps' output streams, the version is read; no argument, environment variable, event or log line carries the
/// password.
#[tokio::test]
async fn the_password_goes_only_to_sudo_and_the_file_after_it() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let file = base.path().join("partnerit-core_0.2.2_amd64.deb");
    std::fs::write(&file, b"0123456789-a-fake-package").unwrap();
    let steps = vec![
        step(1, "pick_file", Place::Window, &["the file"]),
        step(2, "repository", Place::RemoteRoot, &["echo as-root", "cat; echo stdin-was-empty"]),
        step(3, "receive", Place::RemoteRoot, &["cat <&3 > f", "wc -c < f"]),
        step(4, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""]),
    ];
    let (i, events, logs) = installs(base.path(), steps, "sudo_password", Route::WindowFile, Some(file));
    let answering = person(&i, &events, PASSWORD);
    let outcome = i.run("i1", false).await.unwrap();
    answering.abort();
    assert_eq!(outcome, json!({ "state": "installed", "version": "0.2.2", "core_reports": "0.1.0" }), "{:?}", lock(&events));
    let out = outputs(&events);
    assert!(out.iter().any(|l| l == "as-root"), "{out:?}");
    assert!(out.iter().any(|l| l == "stdin-was-empty"), "no command read the session's input: {out:?}");
    assert!(out.iter().any(|l| l.trim() == "25"), "the whole file arrived, without the password before it: {out:?}");
    let asked = lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").count();
    assert_eq!(asked, 1, "sudo asked once");
    let states: Vec<(u64, String)> = lock(&events).iter().filter(|(n, _)| n == "core-install-step").map(|(_, p)| (p["step"].as_u64().unwrap(), p["state"].as_str().unwrap().to_string())).collect();
    assert_eq!(states.iter().filter(|(_, s)| s == "done").map(|(n, _)| *n).collect::<Vec<_>>(), [1, 2, 3, 4]);
    for (what, text) in [
        ("argv", std::fs::read_to_string(base.path().join("argv")).unwrap()),
        ("env", std::fs::read_to_string(base.path().join("env")).unwrap()),
        ("events", format!("{:?}", lock(&events))),
        ("log", lock(&logs).join("\n")),
    ] {
        assert!(!text.contains(PASSWORD), "the password is in the {what}");
    }
    assert!(std::fs::read_to_string(base.path().join("argv")).unwrap().lines().any(|l| l == "--"), "the host follows the end of options");
    assert!(lock(&logs).iter().any(|l| l == "run i1 ended: installed"), "{:?}", lock(&logs));
    assert!(lock(&events).iter().any(|(n, _)| n == "core-install-sudo-prompt-withdrawn"));
}

/// A wrong password: sudo asks again, and the window does not answer a second time.
#[tokio::test]
async fn a_wrong_password_ends_the_run_at_sudo_s_second_question() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let steps = vec![step(1, "install", Place::RemoteRoot, &["echo never"]), step(2, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""])];
    let (i, events, logs) = installs(base.path(), steps, "sudo_password", Route::Repository, None);
    let answering = person(&i, &events, "fake-wrong-pw-0002");
    let outcome = i.run("i1", false).await.unwrap();
    answering.abort();
    assert_eq!(outcome["code"], "sudo_password_wrong", "{outcome}");
    assert!(!outputs(&events).iter().any(|l| l == "never"));
    assert_eq!(lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").count(), 1);
    assert!(!format!("{:?}{:?}", lock(&events), lock(&logs)).contains("fake-wrong-pw"));
}

/// A root account: no sudo, no question.
#[tokio::test]
async fn a_root_account_is_not_asked() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let steps = vec![step(1, "install", Place::RemoteRoot, &["echo direct"]), step(2, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""])];
    let (i, events, _) = installs(base.path(), steps, "root", Route::Repository, None);
    let outcome = i.run("i1", false).await.unwrap();
    assert_eq!(outcome["state"], "installed", "{outcome}");
    assert_eq!(lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").count(), 0);
    assert!(!std::fs::read_to_string(base.path().join("argv")).unwrap().contains("sudo"), "the script runs without sudo");
}

/// Cancel ends the login while a step runs; the sudo question cancelled ends it too.
#[tokio::test]
async fn cancel_ends_the_run() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let steps = vec![step(1, "install", Place::RemoteRoot, &["echo started", "sleep 30"]), step(2, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""])];
    let (i, events, _) = installs(base.path(), steps, "root", Route::Repository, None);
    let runner = { let i = i.clone(); tokio::spawn(async move { i.run("i1", false).await }) };
    while !outputs(&events).iter().any(|l| l == "started") {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(i.run("i1", false).await.unwrap_err().code, "install_running");
    i.cancel("i1").unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(10), runner).await.unwrap().unwrap().unwrap();
    assert_eq!(outcome, json!({ "state": "cancelled", "step": 1 }));

    let (i, events, _) = installs(base.path(), vec![step(1, "install", Place::RemoteRoot, &["echo never"])], "sudo_password", Route::Repository, None);
    let (i2, ev) = (i.clone(), events.clone());
    let refusing = tokio::spawn(async move {
        loop {
            if let Some(id) = lock(&ev).iter().find(|(n, _)| n == "core-install-sudo-prompt").map(|(_, p)| p["id"].as_u64().unwrap()) {
                let _ = i2.sudo_answer(id, "cancel", None);
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert_eq!(i.run("i1", false).await.unwrap()["state"], "cancelled");
    refusing.abort();
}

/// The person's file: its name must be the release's, its hash is checked against the checksum file they picked;
/// without one the run needs their acceptance.
#[tokio::test]
async fn the_person_s_file_is_checked_by_name_and_checksum() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let (i, _, _) = installs(base.path(), vec![], "root", Route::WindowFile, None);
    // A plan made the planner's way for an offline Debian, so the file and its route are real.
    let system = System { kernel: "Linux".into(), arch: "x86_64".into(), package_manager: Some("apt".into()), tools: vec!["dpkg".into()], glibc: Some("2.36".into()), privilege: "root".into(), internet: Some(false), ..System::default() };
    let steps = plan::plan(Target::Ssh(&system), "0.2.2", &Inputs::default());
    assert_eq!(steps.route, Route::WindowFile);
    lock(&i.probes).get_mut("p1").unwrap().system = Some(system);
    lock(&i.plans).get_mut("i1").unwrap().steps = steps;
    let wrong = base.path().join("partnerit-core_0.2.1_amd64.deb");
    std::fs::write(&wrong, b"x").unwrap();
    let e = i.choose_file("i1", wrong.to_str().unwrap(), None).await.unwrap_err();
    assert_eq!((e.code.as_str(), e.data["expected"].as_str()), ("install_file_name_mismatch", Some("partnerit-core_0.2.2_amd64.deb")));
    let good = base.path().join("partnerit-core_0.2.2_amd64.deb");
    std::fs::write(&good, b"abc").unwrap();
    let sums = base.path().join("SHA256SUMS-linux");
    std::fs::write(&sums, "0000000000000000000000000000000000000000000000000000000000000000  partnerit-core_0.2.2_amd64.deb\n").unwrap();
    assert_eq!(i.choose_file("i1", good.to_str().unwrap(), Some(sums.to_str().unwrap())).await.unwrap_err().code, "install_file_checksum_mismatch");
    let unverified = i.choose_file("i1", good.to_str().unwrap(), None).await.unwrap();
    assert_eq!(unverified["file"]["verified"], false);
    assert_eq!(unverified["file"]["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert!(unverified["plan"]["steps"].to_string().contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "the receiving step checks that hash");
    assert_eq!(unverified["plan"]["file"]["dialog"]["default_path"], "partnerit-core_0.2.2_amd64.deb");
    assert_eq!(i.run("i1", false).await.unwrap_err().code, "install_file_unverified", "an unverified file needs the person's acceptance");
    std::fs::write(&sums, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  partnerit-core_0.2.2_amd64.deb\n").unwrap();
    assert_eq!(i.choose_file("i1", good.to_str().unwrap(), Some(sums.to_str().unwrap())).await.unwrap()["file"]["verified"], true);
}

/// A real run against a container (`partnerit-app/tests/e2e-core-install.sh` starts them and sets the variables):
/// probe, plan and install of the published version over SSH with a key and a sudo password.
#[tokio::test]
#[ignore = "needs a container with sshd; run by tests/e2e-core-install.sh"]
async fn install_on_a_container() {
    let host = std::env::var("PIT_INSTALL_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("PIT_INSTALL_PORT").expect("PIT_INSTALL_PORT").parse().unwrap();
    let user = std::env::var("PIT_INSTALL_USER").unwrap_or_else(|_| "op".into());
    let password = std::env::var("PIT_INSTALL_SUDO").expect("PIT_INSTALL_SUDO");
    let version = std::env::var("PIT_INSTALL_VERSION").unwrap_or_else(|_| "0.2.2".into());
    let route = std::env::var("PIT_INSTALL_ROUTE").ok();
    let leaked: &'static str = Box::leak(password.clone().into_boxed_str());
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let events: Events = Arc::default();
    let sink = events.clone();
    let emit: Emit = Arc::new(move |name, payload| {
        if name == "core-install-output" {
            eprintln!("  | {}", payload["line"].as_str().unwrap_or_default());
        } else {
            eprintln!("{name} {payload}");
        }
        lock(&sink).push((name.to_string(), payload))
    });
    let logs: Arc<Mutex<Vec<String>>> = Arc::default();
    let l = logs.clone();
    let mut ssh = SshLinks::new(emit.clone(), base.path().join("a"), base.path().join("no-helper"));
    // The script's `ssh` with the test's key and known-hosts file (`ssh -F <config> "$@"`).
    if let Ok(p) = std::env::var("PIT_INSTALL_SSH") {
        ssh = ssh.with_program(&p);
    }
    let rdp = RdpLinks::new(emit.clone(), base.path().join("known.json"));
    let i = Installs::with(emit, Arc::new(move |line: &str| lock(&l).push(line.to_string())), ssh, rdp, version.clone());
    let probe = i.probe(&host, Some(&user), Some(port), Some(1), false).await.unwrap();
    eprintln!("probe {probe:#}");
    assert_eq!(probe["ssh"]["login"], "ok", "{probe}");
    let plan = i.plan(probe["id"].as_str().unwrap(), "ssh", route.as_deref(), None, Some(&version)).await.unwrap();
    eprintln!("plan {plan:#}");
    if let Some(r) = &route {
        assert_eq!(plan["route"], r.as_str(), "the chosen route is offered");
    }
    let answering = person(&i, &events, leaked);
    let outcome = i.run(plan["id"].as_str().unwrap(), false).await.unwrap();
    answering.abort();
    eprintln!("outcome {outcome}");
    assert_eq!((outcome["state"].as_str(), outcome["version"].as_str()), (Some("installed"), Some(version.as_str())), "{outcome}");
    assert!(!format!("{:?}{:?}", lock(&events), lock(&logs)).contains(&password), "the password is in no event or log line");
    let states: Vec<String> = lock(&events)
        .iter()
        .filter(|(n, p)| n == "core-install-step" && p["state"] != "running")
        .map(|(_, p)| format!("{}:{}", plan["steps"][p["step"].as_u64().unwrap() as usize - 1]["kind"].as_str().unwrap_or("?"), p["state"].as_str().unwrap_or("?")))
        .collect();
    println!("PIT-RESULT route={} internet={} steps=[{}] outcome={}", plan["route"], probe["ssh"]["system"]["internet"], states.join(" "), outcome);
}
