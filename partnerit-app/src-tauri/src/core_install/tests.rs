//! The run of an installation against stand-ins: an `ssh` that records its arguments and environment and runs the
//! remote command here, a `sudo` that asks with the given prompt and reads the answer from its standard input as sudo
//! does, a `partnerit-core` that answers `--version`. The password must reach the stand-in `sudo` and nothing else.

use super::*;
use crate::updates::tests::{fake_server, other_key, sign_with, test_key};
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
             export HOME='{d}/home' XDG_RUNTIME_DIR='{d}/run' XDG_DATA_HOME='{d}/data' XDG_CONFIG_HOME='{d}/config' {root}='{d}'\n\
             PATH='{bin}':$PATH exec sh -c \"$last\"\n",
            d = dir.display(),
            bin = bin.display(),
            root = partnerit_link::fence::ROOT,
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
    // No release is reached (nothing listens there), and the files' signatures are the test key's.
    let release = Release { base: "http://127.0.0.1:1".into(), key: test_key().public.clone() };
    let i = Installs::with_release(emit, Arc::new(move |line: &str| lock(&l).push(line.to_string())), ssh, rdp, "0.2.2".into(), release, Programs::stand_ins(&dir.join("bin")));
    let target = SshTarget { host: "db1.test".into(), user: Some("op".into()), port: Some(2222), options: vec![] };
    let system = System { kernel: "Linux".into(), arch: "x86_64".into(), privilege: privilege.into(), ..System::default() };
    lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register(), "rdp": { "port": 3389 } }), target, system: Some(system), windows: None });
    let chosen = file.map(|path| {
        let (sha256, _) = fetch::hash_file(&path).unwrap();
        Chosen { path, sha256, verified: true }
    });
    let planned = Planned {
        probe: "p1".into(),
        transport: "ssh",
        account: None,
        admin: None,
        version: "0.2.2".into(),
        steps: Steps { route, routes: vec![route], steps, file: None, instructions: None, install: Some(Install::System), installs: vec![Install::System], question: None },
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
    assert_eq!(outcome, json!({ "state": "installed", "version": "0.2.2", "core_reports": "0.1.0", "path": null }), "{:?}", lock(&events));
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

/// Closing the wizard (`core_install_close`) cancels its running plan and closes what it kept; another probe's runs go
/// on; closing again or an unknown probe does nothing.
#[tokio::test]
async fn closing_the_wizard_cancels_its_run() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let steps = vec![step(1, "install", Place::RemoteRoot, &["echo started", "sleep 30"]), step(2, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""])];
    let (i, events, logs) = installs(base.path(), steps, "root", Route::Repository, None);
    let runner = { let i = i.clone(); tokio::spawn(async move { i.run("i1", false).await }) };
    while !outputs(&events).iter().any(|l| l == "started") {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(i.close("p-other").await, 0);
    assert!(!runner.is_finished(), "another wizard's close leaves the run");
    assert_eq!(i.close("p1").await, 0, "nothing was kept over SSH");
    let outcome = tokio::time::timeout(Duration::from_secs(10), runner).await.unwrap().unwrap().unwrap();
    assert_eq!(outcome, json!({ "state": "cancelled", "step": 1 }));
    assert_eq!(i.close("p1").await, 0);
    assert!(lock(&logs).iter().any(|l| l == "wizard of p1 closed: 0 kept RDP connection(s) closed"), "{:?}", lock(&logs));
}

const ROOT_PASSWORD: &str = "fake-root-pw-0003";

/// Stand-ins for `script` (runs its command, as `script -qec <command> /dev/null`) and `su` (prints its prompt on the
/// terminal, here standard output, without a line end, reads one line, and runs `-c`'s command as `sh -c` when the line
/// is root's password; else `su: Authentication failure`, as util-linux says it).
fn su_stand_ins(dir: &Path) {
    let bin = dir.join("bin");
    script(&bin, "script", "#!/bin/sh\n[ \"$1\" = -qec ] || exit 2\nexec sh -c \"$2\"\n");
    script(
        &bin,
        "su",
        &format!("#!/bin/sh\n[ \"$1 $2 $3\" = '- root -c' ] || exit 2\nprintf 'Password: '\nIFS= read -r pw || exit 1\necho\n[ \"$pw\" = {ROOT_PASSWORD} ] || {{ echo 'su: Authentication failure'; exit 1; }}\nexec sh -c \"$4\"\n"),
    );
}

/// The person answers each question by its kind: `sudo` with `sudo`, `su` with `su`; and records what was asked.
fn person_by_kind(i: &Arc<Installs>, events: &Events, sudo: &'static str, su: &'static str) -> tokio::task::JoinHandle<()> {
    let (i, events) = (i.clone(), events.clone());
    tokio::spawn(async move {
        let mut seen = 0;
        loop {
            let asked: Vec<(u64, String)> = lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").map(|(_, p)| (p["id"].as_u64().unwrap(), p["kind"].as_str().unwrap_or_default().to_string())).collect();
            for (id, kind) in asked.into_iter().skip(seen) {
                seen += 1;
                let _ = i.sudo_answer(id, "text", Some(Secret::new(if kind == "su" { su } else { sudo })));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
}

/// `su -` with root's password over the account's own login: the account receives the file by its size (the input
/// stays open for `su`), `su` asks once and gets root's password at its prompt, root works on its own copy; the
/// password is in no argument, variable, event or log line, and no command before `su` read it.
#[tokio::test]
async fn su_gets_root_s_password_at_its_prompt_and_nothing_else_does() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let file = base.path().join("partnerit-core_0.2.2_amd64.deb");
    std::fs::write(&file, b"0123456789-a-fake-package").unwrap();
    let steps = vec![
        step(1, "pick_file", Place::Window, &["the file"]),
        step(2, "receive", Place::Remote, &["head -c \"$PIT_SIZE\" <&3 > partnerit-core_0.2.2_amd64.deb", "wc -c < partnerit-core_0.2.2_amd64.deb", "echo planted > partnerit-release_9_all.deb"]),
        step(3, "install_file", Place::RemoteRoot, &["echo as-root", "ls", "cat; echo stdin-was-empty", "wc -c < partnerit-core_0.2.2_amd64.deb"]),
        step(4, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""]),
    ];
    let (i, events, logs) = installs(base.path(), steps, "no_sudo", Route::WindowFile, Some(file));
    su_stand_ins(base.path());
    lock(&i.plans).get_mut("i1").unwrap().steps.install = Some(Install::ElevatedSu);
    let answering = person_by_kind(&i, &events, "fake-not-asked-0004", ROOT_PASSWORD);
    let outcome = tokio::time::timeout(Duration::from_secs(30), i.run("i1", false)).await.unwrap().unwrap();
    answering.abort();
    assert_eq!(outcome["state"], "installed", "{outcome} {:?}", lock(&events));
    let out = outputs(&events);
    assert!(out.iter().filter(|l| l.trim() == "25").count() == 2, "the account received the whole file, root has the same copy: {out:?}");
    assert!(out.iter().any(|l| l == "as-root") && out.iter().any(|l| l == "stdin-was-empty"), "{out:?}");
    assert!(out.iter().any(|l| l == "partnerit-core_0.2.2_amd64.deb") && !out.iter().any(|l| l == "root.sh"), "root's folder holds the file only: {out:?}");
    assert!(!out.iter().any(|l| l.contains("partnerit-release_9")), "another file of the account's folder is not root's: {out:?}");
    let asked: Vec<Value> = lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").map(|(_, p)| p.clone()).collect();
    assert_eq!(asked.len(), 1, "su asked once: {asked:?}");
    assert_eq!((asked[0]["kind"].as_str(), asked[0]["account"].as_str()), (Some("su"), Some("root")));
    for (what, text) in [
        ("argv", std::fs::read_to_string(base.path().join("argv")).unwrap()),
        ("env", std::fs::read_to_string(base.path().join("env")).unwrap()),
        ("events", format!("{:?}", lock(&events))),
        ("log", lock(&logs).join("\n")),
    ] {
        assert!(!text.contains(ROOT_PASSWORD), "root's password is in the {what}");
    }

    // A wrong password: `su` refuses, the window does not answer again, nothing ran as root.
    let file = base.path().join("partnerit-core_0.2.2_amd64.deb");
    let (i, events, _) = installs(base.path(), vec![step(1, "pick_file", Place::Window, &["f"]), step(2, "install_file", Place::RemoteRoot, &["echo never"])], "no_sudo", Route::WindowFile, Some(file));
    lock(&i.plans).get_mut("i1").unwrap().steps.install = Some(Install::ElevatedSu);
    let answering = person_by_kind(&i, &events, "x", "fake-wrong-root-0005");
    let outcome = tokio::time::timeout(Duration::from_secs(30), i.run("i1", false)).await.unwrap().unwrap();
    answering.abort();
    assert_eq!(outcome["code"], "su_password_wrong", "{outcome}");
    assert!(outcome["detail"].as_str().unwrap_or_default().contains("Authentication failure"), "{outcome}");
    assert!(!outputs(&events).iter().any(|l| l == "never"));
}

/// A plan that receives no file gives root nothing of the account's folder.
#[tokio::test]
async fn root_gets_no_folder_of_the_account_when_the_plan_receives_nothing() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let steps = vec![
        step(1, "repository", Place::RemoteRoot, &["echo \"root holds [$(ls)] and is given [$*]\""]),
        step(2, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""]),
    ];
    let (i, events, _) = installs(base.path(), steps, "no_sudo", Route::Repository, None);
    su_stand_ins(base.path());
    lock(&i.plans).get_mut("i1").unwrap().steps.install = Some(Install::ElevatedSu);
    let answering = person_by_kind(&i, &events, "fake-not-asked-0004", ROOT_PASSWORD);
    let outcome = tokio::time::timeout(Duration::from_secs(30), i.run("i1", false)).await.unwrap().unwrap();
    answering.abort();
    assert_eq!(outcome["state"], "installed", "{outcome} {:?}", lock(&events));
    assert!(outputs(&events).iter().any(|l| l == "root holds [] and is given []"), "{:?}", outputs(&events));
}

/// A `sudo` or `su` the login account can change ends the run before the person is asked for a password.
#[tokio::test]
async fn an_untrusted_sudo_or_su_ends_the_run_before_any_password() {
    for (install, privilege) in [(Install::System, "sudo_password"), (Install::ElevatedSu, "no_sudo")] {
        let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
        let (mut i, events, _) = installs(base.path(), vec![step(1, "install", Place::RemoteRoot, &["echo never"])], privilege, Route::Repository, None);
        su_stand_ins(base.path());
        // The stand-ins are this account's own, and now they are checked.
        Arc::get_mut(&mut i).expect("the only holder").programs = Programs::stand_ins(&base.path().join("bin")).checked();
        lock(&i.plans).get_mut("i1").unwrap().steps.install = Some(install);
        let outcome = tokio::time::timeout(Duration::from_secs(30), i.run("i1", false)).await.unwrap().unwrap();
        assert_eq!((outcome["state"].as_str(), outcome["code"].as_str()), (Some("failed"), Some("root_program_untrusted")), "{install:?} {outcome}");
        assert!(outcome["detail"].as_str().is_some_and(|d| d.contains(&base.path().display().to_string())), "{outcome}");
        assert!(!lock(&events).iter().any(|(n, _)| n == "core-install-sudo-prompt"), "nothing is asked");
        assert!(!outputs(&events).iter().any(|l| l == "never"));
    }
}

/// A second login as an administrator's account: `ssh` logs in as that account (`-l`), and sudo's question names it.
#[tokio::test]
async fn a_second_login_logs_in_as_the_administrator_and_sudo_asks_for_its_password() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let steps = vec![step(1, "install", Place::RemoteRoot, &["echo as-root"]), step(2, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""])];
    let (i, events, logs) = installs(base.path(), steps, "no_sudo", Route::Repository, None);
    {
        let mut plans = lock(&i.plans);
        let p = plans.get_mut("i1").unwrap();
        p.steps.install = Some(Install::ElevatedLogin);
        p.admin = Some("adm".into());
    }
    let answering = person(&i, &events, PASSWORD);
    let outcome = i.run("i1", false).await.unwrap();
    answering.abort();
    assert_eq!(outcome["state"], "installed", "{outcome}");
    let argv = std::fs::read_to_string(base.path().join("argv")).unwrap();
    let args: Vec<&str> = argv.lines().collect();
    assert!(args.windows(2).any(|w| w == ["-l", "adm"]) && !args.windows(2).any(|w| w == ["-l", "op"]), "{argv}");
    // This machine's account is not root: the script took the sudo branch (`id -u`).
    let asked: Vec<Value> = lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").map(|(_, p)| p.clone()).collect();
    assert_eq!((asked.len(), asked[0]["kind"].as_str(), asked[0]["account"].as_str()), (1, Some("sudo"), Some("adm")));
    let env = std::fs::read_to_string(base.path().join("env")).unwrap();
    assert!(!format!("{argv}{env}{:?}{:?}", lock(&events), lock(&logs)).contains(PASSWORD), "the password is in the argv, env, events or log");
}

/// The person's ssh options of the SSH step reach the `ssh` of the probe (`-G` and the login), of the run and of the
/// second login, where the administrator's account still wins over a `User=` among them; a refused option is refused
/// the way the link's entry refuses it.
#[tokio::test]
async fn the_ssh_options_reach_every_ssh_of_the_probe_and_the_run() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let options = vec!["ProxyJump=bastion.test".to_string(), "IdentityFile=~/.ssh/bastion-key".to_string()];
    let wanted: Vec<String> = options.iter().flat_map(|o| ["-o".to_string(), o.clone()]).collect();
    let has = |args: &[&str], pairs: &[String]| pairs.chunks(2).all(|c| args.windows(2).any(|w| w[0] == c[0] && w[1] == c[1]));
    // The probe: a listening port stands for the computer's sshd; the stand-in `ssh` answers the script.
    let (i, _events, _logs) = installs(base.path(), vec![], "sudo_password", Route::Repository, None);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let probe = i.probe("127.0.0.1", Some("op"), Some(port), Some(1), false, &[format!(" {} ", options[0]), String::new(), options[1].clone()]).await.unwrap();
    assert_eq!(probe["register"]["options"], json!([format!("Port={port}"), options[0], options[1]]), "{probe}");
    let argv = std::fs::read_to_string(base.path().join("argv")).unwrap();
    let args: Vec<&str> = argv.lines().collect();
    assert!(has(&args, &wanted), "{argv}");
    assert!(args.contains(&"-G") && args.iter().filter(|a| **a == "ProxyJump=bastion.test").count() == 2, "both the `ssh -G` and the login carry the options: {argv}");
    // A refused option is the link's `core_option_invalid`.
    for bad in ["-oProxyCommand=x", "ProxyCommand", "Key=", "Bad Key=1", "Key=a\nb"] {
        let e = i.probe("127.0.0.1", Some("op"), Some(port), Some(1), false, &[bad.to_string()]).await.unwrap_err();
        let linked = crate::cores::ssh_entry(&crate::cores::SshRequest { name: None, destination: "op@db1".into(), options: vec![bad.to_string()], forward_x11: false, x11_trusted: false, forward_agent: false, activate: false, connect_at_start: false }).unwrap_err();
        assert_eq!((e.code.as_str(), linked.code.as_str()), ("core_option_invalid", "core_option_invalid"), "{bad}");
    }
    // The run, and its second login: the same options, the administrator's account before them.
    std::fs::remove_file(base.path().join("argv")).unwrap();
    let steps = vec![step(1, "install", Place::RemoteRoot, &["echo as-root"]), step(2, "verify", Place::Remote, &["partnerit-core --version", "printf 'package %s\\n' \"$(dpkg-query -W partnerit-core)\""])];
    let (i, events, _logs) = installs(base.path(), steps, "no_sudo", Route::Repository, None);
    {
        lock(&i.probes).get_mut("p1").unwrap().target.options = vec!["User=other".into(), options[0].clone(), options[1].clone()];
        let mut plans = lock(&i.plans);
        let p = plans.get_mut("i1").unwrap();
        p.steps.install = Some(Install::ElevatedLogin);
        p.admin = Some("adm".into());
    }
    let answering = person(&i, &events, PASSWORD);
    let outcome = i.run("i1", false).await.unwrap();
    answering.abort();
    assert_eq!(outcome["state"], "installed", "{outcome}");
    let argv = std::fs::read_to_string(base.path().join("argv")).unwrap();
    let args: Vec<&str> = argv.lines().collect();
    assert!(has(&args, &wanted), "{argv}");
    let at = |x: &str| args.iter().position(|a| *a == x).unwrap();
    assert!(args.windows(2).any(|w| w == ["-l", "adm"]) && at("adm") < at("User=other"), "the account comes before a `User=` among the options: {argv}");
}

/// A plan that asks runs nothing.
#[tokio::test]
async fn a_plan_with_an_open_question_does_not_run() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let (i, _, _) = installs(base.path(), vec![], "no_sudo", Route::Repository, None);
    let s = System { kernel: "Linux".into(), arch: "x86_64".into(), package_manager: Some("apt".into()), tools: vec!["dpkg".into(), "dpkg-deb".into()], glibc: Some("2.36".into()), privilege: "no_sudo".into(), internet: Some(true), ..System::default() };
    let steps = plan::plan(Target::Ssh(&s), "0.2.2", &Inputs::default());
    assert!(steps.question.is_some());
    lock(&i.plans).get_mut("i1").unwrap().steps = steps;
    let e = i.run("i1", false).await.unwrap_err();
    assert_eq!(e.code, "install_choice_needed");
    assert_eq!(e.data["installs"], json!(["user", "elevated_login"]));
    // The page's arguments are checked before anything runs.
    lock(&i.probes).get_mut("p1").unwrap().system = Some(s);
    assert_eq!(i.plan_as("p1", "ssh", None, None, Some("elevated_login"), None, None).await.unwrap_err().code, "install_admin_needed");
    assert_eq!(i.plan_as("p1", "ssh", None, None, Some("elevated_login"), Some("-oProxyCommand=x"), None).await.unwrap_err().code, "install_admin_invalid");
    assert_eq!(i.plan_as("p1", "ssh", None, None, Some("root_please"), None, None).await.unwrap_err().code, "install_install_invalid");
}

/// Whether a process with `pid` exists (a zombie counts too: a cancelled probe waits for its `ssh`).
fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 sends nothing; it only asks whether the process is there.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Waits up to 10 s for `ready`.
async fn until<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    for _ in 0..500 {
        if let Some(t) = ready() {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not seen: {what}");
}

fn pid_in(file: &Path) -> Option<i32> {
    std::fs::read_to_string(file).ok().filter(|s| s.ends_with('\n')).and_then(|s| s.trim().parse().ok())
}

/// The error of a cancelled probe, which must end within seconds.
async fn cancelled(probe: tokio::task::JoinHandle<Result<Value, PageError>>) {
    let ended = tokio::time::timeout(Duration::from_secs(5), probe).await.expect("the cancelled probe ends").unwrap();
    assert_eq!(ended.unwrap_err().code, "install_probe_cancelled");
}

/// A cancelled SSH probe ends at once and its `ssh` is gone, not even a zombie (job-37qq).
#[tokio::test]
async fn a_cancelled_ssh_probe_leaves_no_process() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let (i, _events, _logs) = installs(base.path(), vec![], "sudo_password", Route::Repository, None);
    // In place of the stand-in: a login that never answers.
    let pid = base.path().join("pid");
    script(base.path(), "ssh", &format!("#!/bin/sh\ncase \" $* \" in *\" -G \"*) exit 0;; esac\necho $$ > '{}'\nexec sleep 600\n", pid.display()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let probe = tokio::spawn({
        let i = i.clone();
        async move { i.probe_attempt(Some("a1"), "127.0.0.1", Some("op"), Some(port), Some(1), false, &[]).await }
    });
    let pid = until("the login", || pid_in(&pid)).await;
    assert!(alive(pid));
    assert!(!i.cancel_probe("a2"), "another attempt");
    assert!(i.cancel_probe("a1"));
    cancelled(probe).await;
    assert!(!alive(pid), "the ssh of the cancelled probe is still there");
    assert!(!i.cancel_probe("a1"), "a finished attempt");
    assert_eq!(lock(&i.probes).len(), 1, "a cancelled probe is not kept (p1 is the fixture's)");
    assert!(lock(&i.attempts).running.is_empty());
}

/// A cancel that is faster than its probe still stops it (job-37qq): nothing is started, and only that probe.
#[tokio::test]
async fn a_cancel_before_its_probe_ends_it_at_once() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let (i, _events, _logs) = installs(base.path(), vec![], "sudo_password", Route::Repository, None);
    assert!(!i.cancel_probe("a1"), "nothing was stopped");
    assert!(!i.cancel_probe("r1"));
    let e = i.probe_attempt(Some("a1"), "127.0.0.1", Some("op"), Some(1), Some(1), false, &[]).await.unwrap_err();
    assert_eq!(e.code, "install_probe_cancelled");
    let e = i.probe_rdp_attempt(Some("r1"), "p1", "User").await.unwrap_err();
    assert_eq!(e.code, "install_probe_cancelled");
    assert!(!base.path().join("argv").exists(), "no ssh was started");
    assert_eq!(lock(&i.probes).len(), 1);
    // The cancel was for that one probe.
    i.probe_attempt(Some("a1"), "127.0.0.1", Some("op"), Some(1), Some(1), false, &[]).await.unwrap();
    // The list of early cancels is bounded, the newest kept.
    for n in 0..100 {
        i.cancel_probe(&format!("x{n}"));
    }
    let attempts = lock(&i.attempts);
    assert_eq!(attempts.early.len(), EARLY_MAX);
    assert_eq!(attempts.early.back().map(|(n, _)| n.as_str()), Some("x99"));
}

/// Cancelling a probe whose login asks the person withdraws the question, and the askpass program ends.
#[tokio::test]
async fn a_cancelled_probe_withdraws_its_ssh_question() {
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let pids = (base.path().join("ssh.pid"), base.path().join("askpass.pid"));
    let ssh_program = script(
        base.path(),
        "ssh",
        &format!(
            "#!/bin/sh\n\
             [ \"$1\" = -V ] && {{ echo 'OpenSSH_9.9p1 stand-in' >&2; exit 0; }}\n\
             case \" $* \" in *\" -G \"*) exit 0;; esac\n\
             echo $$ > '{}'\n\
             \"$SSH_ASKPASS\" \"op@db1's password: \" >/dev/null &\n\
             echo $! > '{}'\n\
             wait\n",
            pids.0.display(),
            pids.1.display()
        ),
    );
    let events: Events = Arc::default();
    let sink = events.clone();
    let emit: Emit = Arc::new(move |name, payload| lock(&sink).push((name.to_string(), payload)));
    let ssh = SshLinks::new(emit.clone(), base.path().join("a"), crate::ssh_link::tests::window_program()).with_program(ssh_program.to_str().unwrap());
    let rdp = RdpLinks::new(emit.clone(), base.path().join("known.json"));
    let i = Installs::with(emit, Arc::new(|_: &str| {}), ssh, rdp, "0.2.2".into());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let probe = tokio::spawn({
        let i = i.clone();
        async move { i.probe_attempt(Some("a1"), "127.0.0.1", Some("op"), Some(port), Some(1), true, &[]).await }
    });
    let id = until("the question", || lock(&events).iter().find(|(n, _)| n == "ssh-link-prompt").map(|(_, p)| p["id"].clone())).await;
    let (ssh_pid, askpass_pid) = (pid_in(&pids.0).unwrap(), until("the askpass program", || pid_in(&pids.1)).await);
    assert!(i.cancel_probe("a1"));
    cancelled(probe).await;
    until("the question withdrawn", || lock(&events).iter().any(|(n, p)| n == "ssh-link-prompt-withdrawn" && p["id"] == id).then_some(())).await;
    assert!(!alive(ssh_pid));
    // The askpass program is `ssh`'s child, not the window's: it ends when the endpoint closes its connection, and
    // whoever adopted it reaps it.
    until("the askpass program ended", || std::fs::read_to_string(format!("/proc/{askpass_pid}/stat")).map(|s| s.contains(") Z ")).unwrap_or(true).then_some(())).await;
}

/// A cancelled RDP probe ends at once, closes its connection and keeps none (job-37qq). The computer is a listener that
/// takes the connection and says nothing.
#[tokio::test]
async fn a_cancelled_rdp_probe_keeps_no_connection() {
    use tokio::io::AsyncReadExt as _;
    let base = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
    let (i, _events, _logs) = installs(base.path(), vec![], "sudo_password", Route::Repository, None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    {
        let mut probes = lock(&i.probes);
        let p = probes.get_mut("p1").unwrap();
        p.target.host = "127.0.0.1".into();
        p.view["rdp"]["port"] = json!(port);
    }
    let probe = tokio::spawn({
        let i = i.clone();
        async move { i.probe_rdp_attempt(Some("r1"), "p1", "User").await }
    });
    let (mut peer, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept()).await.expect("the logon connects").unwrap();
    assert!(i.cancel_probe("r1"));
    cancelled(probe).await;
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut rest)).await.expect("the connection is closed").unwrap();
    let target = RdpTarget { host: "127.0.0.1".into(), port, account: "User".into() };
    assert!(!i.rdp.has_kept(&target));
    assert!(!i.rdp.prompts().has("install:rdp:127.0.0.1"));
    assert!(lock(&i.probes)["p1"].windows.is_none());
}

struct PrintSink;

impl Sink for PrintSink {
    fn step(&self, id: usize, state: &str, rc: Option<i32>) {
        println!("PIT-WIN11 step {id} {state} {rc:?}");
    }
    fn output(&self, id: usize, line: &str) {
        println!("PIT-WIN11 [{id}] {line}");
    }
    fn ask_root(&self, _: &'static str) -> Pin<Box<dyn Future<Output = Option<Secret>> + Send>> {
        Box::pin(async { None })
    }
}

/// What this project left on the VM's C: and how much is free (read only; the owner's rule: clean C: first, leave
/// nothing unneeded).
const WIN11_INVENTORY: &str = "'free GB ' + [math]::Round((Get-PSDrive C).Free / 1GB, 1)\r\n\
    foreach ($p in 'C:\\build', (Join-Path $env:LOCALAPPDATA 'Programs\\PartnerIT'), (Join-Path $env:LOCALAPPDATA 'PartnerIT'), (Join-Path $env:ProgramFiles 'PartnerIT')) { if (Test-Path -LiteralPath $p) { 'present ' + $p + ' ' + [math]::Round(((Get-ChildItem -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum) / 1MB, 1) + ' MB' } }\r\n\
    Get-ChildItem -LiteralPath $env:TEMP, (Join-Path $env:USERPROFILE 'Downloads') -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*partnerit*' -or $_.Name -like 'pit-*' } | ForEach-Object { 'present ' + $_.FullName }";

/// The win11 VM, job-37qq: a check over RDP is cancelled while the certificate question is open, while the password question is
/// open, at three moments of the worker's start (which leave Start or the Run box open in the session) and while its job
/// runs. Each ends soon with `install_probe_cancelled` and leaves no directory of its connection, no open question and
/// no kept connection, and a whole check right after it works.
///
/// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app core_install::tests::win11_a_cancelled -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the win11 VM"]
async fn win11_a_cancelled_check_ends_soon_and_leaves_nothing() {
    let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
    let session = format!("install:rdp:{host}");
    let target = RdpTarget { host: host.clone(), port: 3389, account: "User".into() };
    /// The directories of this process's connections.
    fn dirs() -> std::collections::BTreeSet<PathBuf> {
        let ours = format!("pit-rdp-{}-", std::process::id());
        std::fs::read_dir(std::env::temp_dir()).unwrap().flatten().map(|e| e.path()).filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(&ours))).collect()
    }
    let installs = |links: &Arc<RdpLinks>, dir: &Path| {
        let ssh = SshLinks::new(Arc::new(|_, _| {}), dir.join("a"), dir.join("no-helper"));
        let i = Installs::with(Arc::new(|_, _| {}), Arc::new(|l: &str| println!("PIT-37QQ log: {l}")), ssh, links.clone(), win11_core().0);
        let target = SshTarget { host: host.clone(), user: None, port: None, options: Vec::new() };
        lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register(), "rdp": { "port": 3389 } }), target, system: None, windows: None });
        i
    };
    let (links, dir) = crate::rdp_link::tests::win11_links();
    // Nobody answers their questions: the first knows no certificate, the second the one that `links` accepted.
    let unanswered = RdpLinks::new(Arc::new(|_, _| {}), dir.join("no-certificates.json"));
    let password_only = RdpLinks::new(Arc::new(|_, _| {}), dir.join(crate::rdp_link::KNOWN_CERTIFICATES));
    let answered = installs(&links, &dir);
    let before = dirs();

    let asks = |links: &Arc<RdpLinks>, kind: &'static str| {
        let (links, session) = (links.clone(), session.clone());
        Box::new(move || links.prompts().view(&session)["questions"].as_array().is_some_and(|q| q.iter().any(|q| q["kind"] == kind))) as Box<dyn Fn() -> bool>
    };
    // A file the window puts on the connection's drive.
    let has = |file: &'static str| {
        let before = before.clone();
        Box::new(move || dirs().difference(&before).any(|d| d.join(file).exists())) as Box<dyn Fn() -> bool>
    };
    let cases = [
        ("the certificate question", installs(&unanswered, &dir), unanswered.clone(), asks(&unanswered, "certificate_unknown"), 0),
        ("the password question", installs(&password_only, &dir), password_only.clone(), asks(&password_only, "password"), 0),
        ("the worker's start", answered.clone(), links.clone(), has("agent.gen"), 0),
        ("the worker's start, 2 s later", answered.clone(), links.clone(), has("agent.gen"), 2000),
        ("the worker's start, 5 s later", answered.clone(), links.clone(), has("agent.gen"), 5000),
        ("the job", answered.clone(), links.clone(), has("queue.txt"), 0),
    ];
    for (what, i, links, ready, later) in cases {
        let check = tokio::spawn({
            let i = i.clone();
            async move { i.probe_rdp_attempt(Some("a1"), "p1", "User").await }
        });
        let t = Instant::now();
        while !ready() {
            assert!(!check.is_finished() && t.elapsed() < Duration::from_secs(90), "{what} was not reached");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(later)).await;
        let t = Instant::now();
        assert!(i.cancel_probe("a1"), "{what}: the check runs");
        let r = tokio::time::timeout(Duration::from_secs(5), check).await.unwrap_or_else(|_| panic!("{what}: the check does not end")).unwrap();
        println!("PIT-37QQ {what}: {:?} after {} ms", r.as_ref().map_err(|e| &e.code), t.elapsed().as_millis());
        assert_eq!(r.unwrap_err().code, "install_probe_cancelled", "{what}");
        assert!(!links.prompts().has(&session), "{what}: no question stays open");
        assert!(!links.has_kept(&target), "{what}: no connection is kept");
        while dirs() != before {
            assert!(t.elapsed() < Duration::from_secs(8), "{what}: left {:?}", dirs().difference(&before));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("PIT-37QQ {what}: no directory after {} ms", t.elapsed().as_millis());

        let t = Instant::now();
        let r = answered.probe_rdp_attempt(Some("a2"), "p1", "User").await;
        println!("PIT-37QQ {what}: the next check {:?} after {} ms", r.as_ref().map(|v| v["admin"].clone()).map_err(|e| (&e.code, &e.data)), t.elapsed().as_millis());
        assert_eq!(r.unwrap()["admin"], "yes", "{what}: the next check works");
        assert_eq!(answered.close("p1").await, 1, "the connection kept for the run");
    }
    assert_eq!(dirs(), before);
    let _ = std::fs::remove_dir_all(dir);
}

/// The win11 VM (the owner's RDP test machine, account `User`, the owner's test password): the RDP probe reads the
/// logon's facts with `whoami`'s SIDs and the UAC policy; when the logon is not elevated (an administrator under UAC,
/// or a standard account), an installation for all users stops at its first job, before anything is copied, with the
/// code that says why. The positive path (an elevated logon) needs UAC off or the built-in Administrator, which only the
/// owner may set up on the VM; this test then only prints the facts and installs nothing.
/// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app core_install::tests::win11_ -- --ignored --nocapture
#[tokio::test]
#[ignore = "needs the win11 VM"]
async fn win11_the_probe_reads_the_logon_and_an_unelevated_install_stops_before_copying() {
    let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
    let (links, dir) = crate::rdp_link::tests::win11_links();
    let target = RdpTarget { host, port: 3389, account: "User".into() };
    let inventory = |when: &'static str| {
        let (links, target) = (links.clone(), target.clone());
        async move {
            let ws = links.worker_session("core-install-win11", &target).await.unwrap_or_else(|e| panic!("logon: {} {e}", e.code()));
            let job = ws.run(WIN11_INVENTORY, Duration::from_secs(120)).await;
            ws.close().await;
            for l in job.unwrap().1.expose().lines().filter(|l| !l.trim().is_empty()) {
                println!("PIT-WIN11 {when}: {l}");
            }
        }
    };
    inventory("before").await;
    let facts = windows::probe(&links, "p-win11", "core-install-win11", &target, std::future::pending()).await.unwrap_or_else(|e| panic!("probe: {e:?}"));
    println!("PIT-WIN11 facts {}", serde_json::to_string(&facts).unwrap());
    let offered = plan::plan(Target::Windows(Some(&facts)), "0.2.2", &Inputs::default());
    println!("PIT-WIN11 offered {:?} default {:?} question {:?}", offered.installs, offered.install, offered.question.as_ref().map(|q| q.admin));
    if facts.elevated {
        println!("PIT-WIN11 the logon is elevated: nothing is installed by this test");
    } else {
        let name = "partnerit-core-v0.2.2-x86_64-pc-windows-msvc.zip";
        let file = dir.join(name);
        std::fs::write(&file, b"not a zip: the run must stop before it is opened").unwrap();
        let sha = super::fetch::hash_file(&file).unwrap().0;
        let steps = plan::plan(Target::Windows(Some(&facts)), "0.2.2", &Inputs { install: Some(Install::ElevatedLogin), sha256: Some(sha), ..Inputs::default() });
        assert_eq!(steps.install, Some(Install::ElevatedLogin), "offered to a logon that is not elevated: {:?}", steps.installs);
        let (_tx, cancel) = watch::channel(false);
        let outcome = windows::run(&links, "p-win11", "core-install-win11", &target, None, windows::After::Close, &steps.steps, &file, "0.2.2", Arc::new(PrintSink), cancel).await;
        let outcome = serde_json::to_value(&outcome).unwrap();
        println!("PIT-WIN11 outcome {outcome}");
        let expected = if facts.admin { "windows_elevation_needs_consent" } else { "windows_not_administrator" };
        assert_eq!(outcome["code"], expected, "{outcome}");
        assert_eq!(steps.steps.iter().find(|s| s.id == outcome["step"].as_u64().unwrap() as usize).map(|s| s.kind), Some("check_elevation"));
    }
    inventory("after").await;
}

/// The release's checksum file counts only with the project's signature (here the test key's): without it, or with
/// another, there is no plan, so nothing can be copied; with it the plan carries the hash.
#[tokio::test]
async fn a_release_without_the_project_s_signature_gets_no_plan() {
    let name = "partnerit-core_0.2.2_amd64.deb";
    let sums = format!("{}  {name}\n", "ab".repeat(32));
    let other = format!("{}  {name}\n", "cd".repeat(32));
    let good = sign_with(test_key(), sums.as_bytes());
    let cases = [
        ("signed", Some(good.clone()), &sums, None),
        ("not signed", None, &sums, Some("install_signature_missing")),
        ("other bytes", Some(good), &other, Some("install_signature_invalid")),
        ("another key", Some(sign_with(other_key(), sums.as_bytes())), &sums, Some("install_signature_invalid")),
        ("not a signature", Some(b"<html></html>".to_vec()), &sums, Some("install_signature_invalid")),
    ];
    for (what, sig, sums, refused) in cases {
        let sums = sums.clone();
        let (base, heads) = fake_server(move |path| match (path, &sig) {
            ("/v0.2.2/SHA256SUMS-linux", _) => ("200 OK".into(), sums.clone().into_bytes()),
            ("/v0.2.2/SHA256SUMS-linux.asc", Some(s)) => ("200 OK".into(), s.clone()),
            _ => ("404 Not Found".into(), Vec::new()),
        })
        .await;
        let dir = tempfile::Builder::new().prefix("pit-ci-").tempdir_in("/tmp").unwrap();
        let ssh = SshLinks::new(Arc::new(|_, _| {}), dir.path().join("a"), dir.path().join("no-helper"));
        let rdp = RdpLinks::new(Arc::new(|_, _| {}), dir.path().join("known.json"));
        let i = Installs::with_release(Arc::new(|_, _| {}), Arc::new(|_| {}), ssh, rdp, "0.2.2".into(), Release { base, key: test_key().public.clone() }, Programs::system());
        let system = System { kernel: "Linux".into(), arch: "x86_64".into(), package_manager: Some("apt".into()), tools: vec!["dpkg".into(), "curl".into(), "sha256sum".into()], glibc: Some("2.36".into()), privilege: "root".into(), internet: Some(true), ..System::default() };
        let target = SshTarget { host: "db1.test".into(), user: None, port: None, options: vec![] };
        lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register() }), target, system: Some(system), windows: None });
        for route in ["repository", "release_download", "window_file"] {
            let r = i.plan_as("p1", "ssh", Some(route), None, None, None, None).await;
            match (refused, r) {
                (None, Ok(plan)) => {
                    assert_eq!((plan["state"].as_str(), plan["file"]["sha256"].as_str()), (Some("ready"), Some("ab".repeat(32).as_str())), "{what}: {plan}");
                    if route != "window_file" {
                        assert!(plan["steps"].to_string().contains(&"ab".repeat(32)), "{what} {route}: {plan}");
                    }
                }
                (Some(code), Err(e)) => {
                    assert_eq!((e.code.as_str(), e.data["file"].as_str()), (code, Some("SHA256SUMS-linux.asc")), "{what} {route}");
                    assert!(lock(&i.plans).is_empty(), "{what}: no plan to run");
                }
                (_, r) => panic!("{what} {route}: {r:?}"),
            }
        }
        assert!(lock(&heads).iter().all(|h| h.contains("SHA256SUMS-linux")), "nothing but the checksum file and its signature was fetched");
    }
}

/// A window uses the project's releases and key, whatever the tests use.
#[test]
fn a_window_reads_the_project_s_releases_with_the_project_s_key() {
    let r = Release::github();
    assert_eq!(r.base, "https://github.com/PartnerIT-pl/partnerit/releases/download");
    assert_eq!(signature::fingerprint(&r.key), signature::PROJECT_FINGERPRINT);
}

/// The person's file: its name must be the release's, its hash is checked against the signed checksum file they picked;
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
    let asc = base.path().join("SHA256SUMS-linux.asc");
    let write_sums = |text: &str| {
        std::fs::write(&sums, text).unwrap();
        std::fs::write(&asc, sign_with(test_key(), text.as_bytes())).unwrap();
    };
    write_sums("0000000000000000000000000000000000000000000000000000000000000000  partnerit-core_0.2.2_amd64.deb\n");
    assert_eq!(i.choose_file("i1", good.to_str().unwrap(), Some(sums.to_str().unwrap())).await.unwrap_err().code, "install_file_checksum_mismatch");
    let unverified = i.choose_file("i1", good.to_str().unwrap(), None).await.unwrap();
    assert_eq!(unverified["file"]["verified"], false);
    assert_eq!(unverified["file"]["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert!(unverified["plan"]["steps"].to_string().contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "the receiving step checks that hash");
    assert_eq!(unverified["plan"]["file"]["dialog"]["default_path"], "partnerit-core_0.2.2_amd64.deb");
    assert_eq!(i.run("i1", false).await.unwrap_err().code, "install_file_unverified", "an unverified file needs the person's acceptance");
    // The right hash in a checksum file that is not signed, or signed by another key, proves nothing.
    let right = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  partnerit-core_0.2.2_amd64.deb\n";
    std::fs::write(&sums, right).unwrap();
    let pick = || i.choose_file("i1", good.to_str().unwrap(), Some(sums.to_str().unwrap()));
    assert_eq!(pick().await.unwrap_err().code, "install_signature_invalid", "the signature of other bytes");
    std::fs::write(&asc, sign_with(other_key(), right.as_bytes())).unwrap();
    assert_eq!(pick().await.unwrap_err().code, "install_signature_invalid", "another key");
    std::fs::remove_file(&asc).unwrap();
    assert_eq!(pick().await.unwrap_err().code, "install_sums_signature_missing");
    assert_eq!(i.run("i1", false).await.unwrap_err().code, "install_file_unverified", "a refused checksum file verifies nothing");
    write_sums(right);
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
    // Who installs (part 2): empty for the account's own rights; `user`, `elevated_login` (with the administrator's
    // account and its sudo password), `elevated_su` (with root's password).
    let install = std::env::var("PIT_INSTALL_INSTALL").ok().filter(|v| !v.is_empty());
    let admin = std::env::var("PIT_INSTALL_ADMIN").ok().filter(|v| !v.is_empty());
    let admin_sudo = std::env::var("PIT_INSTALL_ADMIN_SUDO").unwrap_or_default();
    let root_password = std::env::var("PIT_INSTALL_ROOT").unwrap_or_default();
    let leaked: &'static str = Box::leak(if admin.is_some() { admin_sudo.clone() } else { password.clone() }.into_boxed_str());
    let leaked_root: &'static str = Box::leak(root_password.clone().into_boxed_str());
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
    let options: Vec<String> = std::env::var("PIT_INSTALL_OPTIONS").map(|v| v.lines().map(str::to_string).collect()).unwrap_or_default();
    let probe = i.probe(&host, Some(&user), Some(port), Some(1), false, &options).await.unwrap();
    eprintln!("probe {probe:#}");
    assert_eq!(probe["ssh"]["login"], "ok", "{probe}");
    let probe_id = probe["id"].as_str().unwrap();
    // A second pass over a per-user core of another version (the script changed its recorded version): an update the
    // same way, without the question.
    let again = std::env::var("PIT_INSTALL_AGAIN").is_ok_and(|v| v == "1");
    if again {
        // Not `matches`: a core of another version with a compatible protocol matches the window (job-q38c), and is updated all the same.
        assert_eq!((probe["core"]["scope"].as_str(), probe["core"]["same_version"].as_bool()), (Some("user"), Some(false)), "{probe}");
        assert_eq!(probe["install"], "user", "{probe}");
        let p = i.plan_as(probe_id, "ssh", route.as_deref(), None, None, None, Some(&version)).await.unwrap();
        assert_eq!((p["state"].as_str(), p["install"].as_str()), (Some("ready"), Some("user")), "{p}");
        assert!(p["steps"].as_array().unwrap().iter().any(|s| s["kind"] == "stop_old_core"), "{p}");
        println!("PIT-AGAIN update planned: install user, the old core stopped after it");
    } else if install.is_some() {
        // An account without administrator rights: the window asks and does not pick.
        assert_ne!(probe["admin"], "yes", "{probe}");
        assert!(probe["install"].is_null(), "nothing is taken without asking: {probe}");
        let asked = i.plan_as(probe_id, "ssh", route.as_deref(), None, None, None, Some(&version)).await.unwrap();
        assert_eq!((asked["state"].as_str(), asked["question"]["kind"].as_str()), (Some("question"), Some("elevation")), "{asked}");
        assert!(asked["steps"].as_array().unwrap().is_empty());
        assert_eq!(i.run(asked["id"].as_str().unwrap(), false).await.unwrap_err().code, "install_choice_needed");
        println!("PIT-QUESTION admin={} installs={}", asked["question"]["admin"], asked["question"]["installs"]);
    }
    let plan = i.plan_as(probe_id, "ssh", route.as_deref(), None, install.as_deref(), admin.as_deref(), Some(&version)).await.unwrap();
    eprintln!("plan {plan:#}");
    if let Some(r) = &route {
        assert_eq!(plan["route"], r.as_str(), "the chosen route is offered");
    }
    let answering = person_by_kind(&i, &events, leaked, leaked_root);
    let outcome = i.run(plan["id"].as_str().unwrap(), false).await.unwrap();
    answering.abort();
    eprintln!("outcome {outcome}");
    assert_eq!((outcome["state"].as_str(), outcome["version"].as_str()), (Some("installed"), Some(version.as_str())), "{outcome}");
    let everything = format!("{:?}{:?}", lock(&events), lock(&logs));
    for (what, secret) in [("op's password", &password), ("adm's password", &admin_sudo), ("root's password", &root_password)] {
        assert!(secret.is_empty() || !everything.contains(secret.as_str()), "{what} is in an event or a log line");
    }
    let asked: Vec<String> = lock(&events).iter().filter(|(n, _)| n == "core-install-sudo-prompt").map(|(_, p)| format!("{}:{}", p["kind"].as_str().unwrap_or("?"), p["account"].as_str().unwrap_or("?"))).collect();
    println!("PIT-ASKED {}", asked.join(" "));
    if install.as_deref() == Some("user") {
        // The probe finds the per-user core where the link would, with its recorded version.
        let again = i.probe(&host, Some(&user), Some(port), Some(1), false, &options).await.unwrap();
        assert_eq!(again["core"]["scope"], "user", "{again}");
        assert!(again["core"]["path"].as_str().unwrap_or_default().ends_with("/.local/bin/partnerit-core"), "{again}");
        assert_eq!((again["core"]["installed"].as_str(), again["core"]["matches"].as_bool()), (Some(version.as_str()), Some(true)), "{again}");
        // The link's own remote command over the real `ssh`: it finds the core outside the login's PATH and runs
        // `stdio`, whose first message (the pairing offer) or refusal comes from the core itself.
        let program = std::env::var("PIT_INSTALL_SSH").unwrap_or_else(|_| "ssh".into());
        let link = partnerit_link::process::Ssh { destination: format!("{user}@{host}"), options: [vec![format!("Port={port}"), "BatchMode=yes".into()], options.clone()].concat(), forward_agent: false, x11: partnerit_link::process::X11Mode::Off };
        let spawn = move |remote: partnerit_link::process::Remote| link.command(std::ffi::OsStr::new(&program), remote);
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let hello = partnerit_link::WindowHello { id: "e2e-core-install", key: &key, resume: None, desktop: None };
        match tokio::time::timeout(Duration::from_secs(60), partnerit_link::process::link(&spawn, &hello, false, partnerit_link::Options::default())).await {
            Ok(Ok((welcomed, end, _))) => {
                println!("PIT-LINK found: linked, paired {}", welcomed.paired);
                drop(end);
            }
            Ok(Err(e)) => {
                assert!(!matches!(e.code(), "remote_core_missing" | "ssh_auth_failed" | "ssh_unreachable" | "ssh_host_key_failed"), "the link did not reach the core: {e}");
                println!("PIT-LINK found: the core answered and refused: {} ({e})", e.code());
            }
            Err(_) => panic!("the link did not end within a minute"),
        }
    }
    let states: Vec<String> = lock(&events)
        .iter()
        .filter(|(n, p)| n == "core-install-step" && p["state"] != "running")
        .map(|(_, p)| format!("{}:{}", plan["steps"][p["step"].as_u64().unwrap() as usize - 1]["kind"].as_str().unwrap_or("?"), p["state"].as_str().unwrap_or("?")))
        .collect();
    println!("PIT-RESULT route={} internet={} steps=[{}] outcome={}", plan["route"], probe["ssh"]["system"]["internet"], states.join(" "), outcome);
}

/// The core a win11 check installs: by default the published v0.2.11, which the window downloads (`window_download`;
/// releases before v0.2.10 have no signed checksum file, so the wizard does not install them).
/// With `PIT_CORE_FILE` (a release `.zip` on this computer) and `PIT_CORE_SUMS` (its `SHA256SUMS`), that file as the
/// person's file (`window_file`; a CI build's checksum file is not signed, so the test itself compares the hash and
/// accepts the unverified file as the person would), on the version its name carries, so a build that is
/// not published yet (a CI build) can be checked. A link to that core then needs a test build with the same
/// `PARTNERIT_VERSION`. Returns the version and the file with its checksum file.
fn win11_core() -> (String, Option<(String, String)>) {
    match std::env::var("PIT_CORE_FILE") {
        Ok(file) => {
            let name = Path::new(&file).file_name().unwrap().to_string_lossy().into_owned();
            let version = name.strip_prefix("partnerit-core-v").and_then(|n| n.strip_suffix("-x86_64-pc-windows-msvc.zip")).unwrap_or_else(|| panic!("not a Windows core release file: {name}"));
            (version.to_string(), Some((file.clone(), std::env::var("PIT_CORE_SUMS").expect("PIT_CORE_SUMS with PIT_CORE_FILE"))))
        }
        Err(_) => ("0.2.11".into(), None),
    }
}

/// [`Installs::plan_as`] over RDP with the core of [`win11_core`]: its local file chosen as the person's file when
/// there is one. The plan's view.
async fn win11_plan(i: &Installs, account: &str, install: &str, local: &Option<(String, String)>) -> Value {
    let route = local.as_ref().map(|_| "window_file");
    let plan = i.plan_as("p1", "rdp", route, Some(account), Some(install), None, None).await.unwrap_or_else(|e| panic!("plan: {} {}", e.code, e.data));
    match local {
        Some((file, sums)) => {
            let chosen = i.choose_file(plan["id"].as_str().unwrap(), file, None).await.unwrap_or_else(|e| panic!("file: {} {}", e.code, e.data));
            println!("PIT-WIN11 file {}", chosen["file"]);
            let name = Path::new(file).file_name().unwrap().to_string_lossy().into_owned();
            let listed = fetch::listed(&std::fs::read_to_string(sums).unwrap(), &name);
            assert_eq!(chosen["file"]["sha256"].as_str(), listed.as_deref(), "the file is checked against its SHA256SUMS");
            chosen["plan"].clone()
        }
        None => plan,
    }
}

/// The win11 VM, job-1q6w: an installation for all users through the UAC prompt, answered the way a person answers
/// it: the test opens the page's view of the run's session (`Installs::view_open`, the frames the page draws), saves
/// what the view shows when the prompt is up, and sends its answer through `Installs::view_input`, the command the
/// page's view calls with the person's mouse and keyboard. Nothing else touches the prompt.
///
/// `PIT_UAC_ACCOUNT`: `User` (an administrator: the consent prompt) or `pitstd` (a standard account: the credentials
/// prompt, answered with `User`'s name and the VM's test password). `PIT_UAC_ANSWER`: `yes` or `no`.
/// `PIT_UAC_INPUT`: the answer as the view's input events (JSON), to replace the default. `PIT_UAC_SHOTS`: where the
/// view's pictures go (PPM). A Yes installs the core of [`win11_core`] (the published v0.2.11 by default, or the
/// `PIT_CORE_FILE`) into Program Files; the test removes it again through
/// a second UAC prompt answered the same way, so C: keeps no leftovers. `PIT_UAC_KEEP=1` leaves it installed and running,
/// so that the next run is the update of a running core.
///
/// PARTNERIT_RDP_WIN_HOST=<address> PIT_UAC_ACCOUNT=User PIT_UAC_ANSWER=yes cargo test -p partnerit-app core_install::tests::win11_uac -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the win11 VM"]
async fn win11_uac_the_person_answers_the_prompt_in_the_shown_session() {
    use partnerit_picture::Decoder;
    let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
    let account = std::env::var("PIT_UAC_ACCOUNT").unwrap_or_else(|_| "User".into());
    let answer = std::env::var("PIT_UAC_ANSWER").unwrap_or_else(|_| "yes".into());
    let shots = PathBuf::from(std::env::var("PIT_UAC_SHOTS").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned()));
    let (links, dir) = crate::rdp_link::tests::win11_links();
    let (tx, mut events) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
    let emit: Emit = Arc::new(move |name, payload| drop(tx.send((name.to_string(), payload))));
    let ssh = SshLinks::new(emit.clone(), dir.join("a"), dir.join("no-helper"));
    let (version, local) = win11_core();
    let i = Installs::with(emit, Arc::new(|l: &str| println!("PIT-UAC log: {l}")), ssh, links.clone(), version);
    let target = SshTarget { host: host.clone(), user: None, port: None, options: Vec::new() };
    lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register(), "rdp": { "port": 3389 } }), target, system: None, windows: None });

    let probed = i.probe_rdp("p1", &account).await.unwrap_or_else(|e| panic!("rdp probe: {} {}", e.code, e.data));
    println!("PIT-UAC probe: admin {} windows {} installs {} install {}", probed["admin"], probed["windows"], probed["installs"], probed["install"]);
    assert_eq!(probed["installs"][0], "elevated_uac", "offered first to a session that is not elevated");
    let plan = win11_plan(&i, &account, "elevated_uac", &local).await;
    let kinds: Vec<&str> = plan["steps"].as_array().unwrap().iter().map(|s| s["kind"].as_str().unwrap()).collect();
    println!("PIT-UAC plan {} route {} steps {kinds:?} uac_prompt {}", plan["id"], plan["route"], plan["uac_prompt"]);
    let first = if local.is_some() { "pick_file" } else { "download" };
    assert_eq!(kinds, [first, "uac_install", "verify"], "the window brings the release (downloaded: it needs the internet)");
    let prompt = if account == "User" { "consent" } else { "credentials" };
    assert_eq!(plan["uac_prompt"], prompt);
    let id = plan["id"].as_str().unwrap().to_string();
    let run = tokio::spawn({
        let (i, id) = (i.clone(), id.clone());
        async move { i.run(&id, true).await }
    });

    // The prompt is up: the page shows the session.
    let waiting = tokio::time::timeout(Duration::from_secs(600), async {
        while let Some((name, p)) = events.recv().await {
            if name != "core-install-output" {
                println!("PIT-UAC event {name} {p}");
            }
            if name == "core-install-uac" && p["state"] == "waiting" {
                return p;
            }
            assert_ne!(name, "core-install-finished", "the run ended before the prompt: {p}");
        }
        panic!("the events ended");
    })
    .await
    .expect("the UAC prompt within 10 minutes");
    assert_eq!((waiting["prompt"].as_str(), waiting["account"].as_str()), (Some(prompt), Some(account.as_str())));
    let (frames_tx, mut frames) = tokio::sync::mpsc::unbounded_channel::<view::Message>();
    let sink: view::ViewSink = Arc::new(move |m| frames_tx.send(m).map_err(|_| ()));
    let opened = i.view_open(&id, sink).await.unwrap_or_else(|e| panic!("view: {} {}", e.code, e.data));
    println!("PIT-UAC view opened {opened:?}");
    let mut decoder = Decoder::new();
    let mut closed = None;
    /// Draws the view's messages for `until` as the page does (decode, acknowledge); the pictures drawn and the
    /// `closed` message, when it came.
    async fn receive(i: &Installs, view_id: u64, frames: &mut tokio::sync::mpsc::UnboundedReceiver<view::Message>, decoder: &mut Decoder, until: Duration) -> (u32, Option<String>) {
        let (mut got, mut closed) = (0u32, None);
        let deadline = tokio::time::Instant::now() + until;
        while let Ok(Some(m)) = tokio::time::timeout_at(deadline, frames.recv()).await {
            match m {
                view::Message::Binary(b) => {
                    // The Rust decoder leaves JPEG rectangles (photos, a wallpaper) to the page's browser; the
                    // prompt itself has few colours and arrives as palettes.
                    match decoder.apply(&b) {
                        Ok(_) | Err(partnerit_picture::DecodeError::Jpeg) => {}
                        Err(e) => panic!("a picture the page cannot draw: {e:?}"),
                    }
                    got += 1;
                    i.view_ack(view_id, 1);
                }
                view::Message::Json(t) if t.contains("\"closed\"") => closed = Some(t),
                view::Message::Json(_) => {}
            }
        }
        (got, closed)
    }
    let (got, _) = receive(&i, opened.view, &mut frames, &mut decoder, Duration::from_secs(8)).await;
    let save = |decoder: &Decoder, name: &str| {
        let (w, h) = decoder.size();
        let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
        for px in decoder.pixels().chunks(4) {
            ppm.extend_from_slice(&px[..3]);
        }
        let path = shots.join(format!("{name}.ppm"));
        std::fs::create_dir_all(&shots).unwrap();
        std::fs::write(&path, ppm).unwrap();
        println!("PIT-UAC picture {}", path.display());
    };
    println!("PIT-UAC {got} pictures while the prompt is up");
    assert!(got > 0, "the view shows the session");
    save(&decoder, &format!("uac-{account}-prompt"));

    // The person's answer, through the view's input.
    let input = match std::env::var("PIT_UAC_INPUT") {
        Ok(j) => serde_json::from_str::<Value>(&j).expect("PIT_UAC_INPUT is JSON"),
        Err(_) => match (prompt, answer.as_str()) {
            (_, "no") => json!([{ "type": "key", "code": "Escape", "down": true }, { "type": "key", "code": "Escape", "down": false }]),
            // A click on Yes (seen on the VM: the prompt is centred on the 1280x800 desktop, Yes at about 538,547;
            // the focus is on No, so Enter would decline).
            ("consent", _) => json!([{ "type": "move", "x": 538, "y": 547 }, { "type": "button", "button": "left", "down": true }, { "type": "button", "button": "left", "down": false }]),
            // The credentials prompt (seen on the VM) offers the administrator `User` already, with the focus in its
            // password box; Yes is at about 539,708.
            _ => json!([
                { "type": "text", "text": "testtest" },
                { "type": "move", "x": 539, "y": 708 }, { "type": "button", "button": "left", "down": true }, { "type": "button", "button": "left", "down": false },
            ]),
        },
    };
    // The input is not printed: it may hold a password.
    let again = input.clone();
    let skipped = i.view_input(&id, input).await.unwrap_or_else(|e| panic!("input: {} {}", e.code, e.data));
    assert_eq!(skipped, 0);
    let (_, c) = receive(&i, opened.view, &mut frames, &mut decoder, Duration::from_secs(4)).await;
    closed = closed.or(c);
    save(&decoder, &format!("uac-{account}-answered"));

    let outcome = tokio::time::timeout(Duration::from_secs(900), run).await.expect("the run ends").unwrap().unwrap();
    println!("PIT-UAC outcome {outcome}");
    let mut states = Vec::new();
    while let Ok((name, p)) = events.try_recv() {
        if name == "core-install-uac" {
            states.push(p["state"].as_str().unwrap_or_default().to_string());
        }
        if name == "core-install-session" || name == "core-install-step" {
            println!("PIT-UAC event {name} {p}");
        }
    }
    println!("PIT-UAC uac states after the answer: {states:?}");
    let (_, c) = receive(&i, opened.view, &mut frames, &mut decoder, Duration::from_secs(3)).await;
    closed = closed.or(c);
    println!("PIT-UAC the view's last message: {closed:?}");
    assert!(closed.is_some_and(|c| c.contains("client_disconnected")), "the view ends with the run's connection");
    i.view_close(&id, opened.view).await;
    assert_eq!(i.view_input(&id, json!([])).await.unwrap_err().code, "install_session_not_shown", "no input once the run ended");
    if answer == "no" {
        assert_eq!(outcome["code"], "windows_uac_declined", "{outcome}");
        assert_eq!(states, ["declined"]);
    } else {
        assert_eq!(outcome["state"], "installed", "{outcome}");
        assert_eq!(states, ["accepted"]);
        assert!(outcome["path"].as_str().unwrap_or_default().to_ascii_lowercase().contains("program files\\partnerit"), "{outcome}");
        let (_, pid) = win11_links_attach(&links, &RdpTarget { host: host.clone(), port: 3389, account: account.clone() }).await;
        if std::env::var("PIT_UAC_KEEP").is_ok() {
            return;
        }
        // Remove it again: a second prompt, answered through the session's input the same way (C: keeps no leftovers).
        // The worker does not always start on a logon right after the previous one ended (seen on the VM): retried.
        let mut tries = 0;
        let ws = loop {
            tries += 1;
            // The run's connection, kept for the new core's link (job-ds8r), serves the clean-up when it is still up.
            match links.kept_or_worker_session("core-install-win11", &RdpTarget { host: host.clone(), port: 3389, account: account.clone() }).await {
                Ok((ws, _)) => break ws,
                Err(e) if tries < 3 => println!("PIT-UAC cleanup logon {tries}: {} {e}", e.code()),
                Err(e) => panic!("cleanup logon: {} {e}", e.code()),
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        };
        let cores = ws.run(WIN11_CORES, Duration::from_secs(120)).await.unwrap().1.expose().trim().to_string();
        println!("PIT-UAC before the clean-up: {}", cores.replace('\n', " | "));
        assert!(cores.contains(&format!("core {pid} ")), "still the process the installation started ({pid})");
        // The core runs from the folder that goes; what it kept for the account goes too.
        println!("PIT-UAC {}", ws.run(WIN11_REMOVE_USER_CORE, Duration::from_secs(120)).await.unwrap().1.expose().trim().replace('\n', " | "));
        // The second prompt is asked from a new logon (job-cd2u): the kept connection's hidden worker is no longer the
        // foreground program, and Windows then only marks the taskbar instead of showing the prompt, so no answer
        // reaches it. A worker just started from the Run box is in the foreground, as the run's was.
        ws.close().await;
        let mut tries = 0;
        let ws = loop {
            tries += 1;
            tokio::time::sleep(Duration::from_secs(10)).await;
            match links.worker_session("core-install-win11", &RdpTarget { host: host.clone(), port: 3389, account: account.clone() }).await {
                Ok(ws) => break ws,
                Err(e) if tries < 3 => println!("PIT-UAC cleanup logon {tries}: {} {e}", e.code()),
                Err(e) => panic!("cleanup logon: {} {e}", e.code()),
            }
        };
        let s = ws.session().clone();
        let remove = "try { $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', 'Remove-Item -LiteralPath (Join-Path $env:ProgramFiles ''PartnerIT'') -Recurse -Force' -ErrorAction Stop; $p.WaitForExit(); 'removed ' + (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'PartnerIT'))) } catch { 'not removed ' + $_.Exception.Message }";
        let answer_again = async {
            let events: Vec<view::UserInput> = serde_json::from_value(again).unwrap();
            let (input, _) = view::to_events(&events, s.size()).unwrap();
            // No page shows this session, and Windows can drop input while no picture is asked for (job-28ir).
            s.suppress(false).await.unwrap();
            // The prompt may come later than one fixed wait, and nothing tells the test when: the answer is sent again
            // while the job still waits (on a desktop without the prompt it lands on nothing). The job ends the select.
            for attempt in 1..=4 {
                tokio::time::sleep(Duration::from_secs(if attempt == 1 { 8 } else { 20 })).await;
                println!("PIT-UAC cleanup: answering the prompt, attempt {attempt}");
                if s.input_from_user(&input).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await
        };
        // The job waits for the elevated removal at most its own limit; a clean-up that did not finish fails the test,
        // or what it installed would stay on the VM unnoticed (job-rku9).
        let cleaned = tokio::select! {
            r = ws.run(remove, Duration::from_secs(120)) => r,
            _ = answer_again => unreachable!("it never ends"),
        };
        ws.close().await;
        let left = "NOT removed, remove C:\\Program Files\\PartnerIT yourself";
        let (_, out) = cleaned.unwrap_or_else(|e| panic!("PIT-UAC cleanup: {left}: {} {e}", e.code()));
        assert_eq!(out.expose().trim(), "removed True", "PIT-UAC cleanup: {left}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The cores that run in this session (win11 checks): process id, account, integrity level, elevation, session, start time and path.
const WIN11_CORES: &str = r#"Add-Type -Namespace Pit -Name Tok -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
[DllImport("advapi32.dll", SetLastError=true)] public static extern bool GetTokenInformation(IntPtr t, int c, IntPtr b, int l, out int n);
[DllImport("advapi32.dll")] public static extern IntPtr GetSidSubAuthority(IntPtr s, uint i);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
public static string Of(IntPtr p) {
  IntPtr t; if (!OpenProcessToken(p, 8, out t)) return "unreadable";
  int n; IntPtr b = System.Runtime.InteropServices.Marshal.AllocHGlobal(256);
  string r = "integrity=";
  if (GetTokenInformation(t, 25, b, 256, out n)) r += "0x" + System.Runtime.InteropServices.Marshal.ReadInt32(GetSidSubAuthority(System.Runtime.InteropServices.Marshal.ReadIntPtr(b), 0)).ToString("x");
  if (GetTokenInformation(t, 20, b, 4, out n)) r += " elevated=" + System.Runtime.InteropServices.Marshal.ReadInt32(b);
  System.Runtime.InteropServices.Marshal.FreeHGlobal(b); CloseHandle(t); return r; }
'@
Get-CimInstance Win32_Process -Filter "Name='partnerit-core.exe'" | ForEach-Object { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner; $p = Get-Process -Id $_.ProcessId
  'core pid=' + $_.ProcessId + ' owner=' + $o.User + ' ' + [Pit.Tok]::Of($p.Handle) + ' session=' + $_.SessionId + ' started=' + $_.CreationDate.ToString('HH:mm:ss') + ' now=' + (Get-Date).ToString('HH:mm:ss') + ' path=' + $_.ExecutablePath }
'autostart ' + @(Get-CimInstance Win32_StartupCommand | Where-Object { $_.Command -like '*partnerit*' }).Count + ' tasks ' + @(Get-ScheduledTask | Where-Object { $_.TaskName -like '*partnerit*' }).Count + ' services ' + @(Get-Service | Where-Object { $_.Name -like '*partnerit*' }).Count"#;

/// The output of `command` on the connection kept for `rdp`, which stays kept.
async fn win11_kept_job(links: &Arc<RdpLinks>, rdp: &RdpTarget, command: &str) -> String {
    let typed = crate::rdp_link::RUN_BOX_STARTS.load(Ordering::SeqCst);
    let (ws, kept) = links.kept_or_worker_session("core-install-win11", rdp).await.unwrap_or_else(|e| panic!("kept connection: {} {e}", e.code()));
    assert!(kept && crate::rdp_link::RUN_BOX_STARTS.load(Ordering::SeqCst) == typed, "the run's connection and its worker are still there");
    let out = ws.run(command, Duration::from_secs(120)).await.unwrap().1.expose().trim().to_string();
    links.keep("p1", rdp, ws, windows::KEPT_AFTER_RUN);
    out
}

/// job-jyjg: right after an installation the core runs in the account's session, not elevated and with nothing that starts
/// it by itself; then a first link over the run's connection, and links that sign in again, attach to that same process
/// and type nothing into a Run box. Returns the window's key and the core's process id.
async fn win11_links_attach(links: &Arc<RdpLinks>, rdp: &RdpTarget) -> (partnerit_link::WindowKeyPair, String) {
    use crate::rdp_link::LinkAs;
    let cores = win11_kept_job(links, rdp, WIN11_CORES).await;
    println!("PIT-JYJG after the installation: {}", cores.replace('\n', " | "));
    let running: Vec<&str> = cores.lines().filter(|l| l.starts_with("core pid=")).collect();
    assert_eq!(running.len(), 1, "one core runs: {cores}");
    assert!(running[0].contains(&format!(" owner={} ", rdp.account)) && running[0].contains("integrity=0x2000 elevated=0"), "the person's account, medium integrity: {cores}");
    assert!(cores.contains("autostart 0 tasks 0 services 0"), "{cores}");
    let pid = running[0].split_whitespace().nth(1).unwrap().to_string();

    let typed = crate::rdp_link::RUN_BOX_STARTS.load(Ordering::SeqCst);
    let key = partnerit_link::WindowKeyPair::generate().unwrap();
    let mut instance = None;
    for (what, how) in [("first link, the run's connection", LinkAs::First), ("a new sign-in", LinkAs::First), ("a link after a break", LinkAs::Again)] {
        let hello = partnerit_link::WindowHello { id: "w-win11-jyjg", key: &key, resume: None, desktop: None };
        let t = std::time::Instant::now();
        let (welcomed, end, _questions) = links.link("rdp:win11-jyjg", rdp, &hello, partnerit_link::Options::default(), how).await.unwrap_or_else(|e| panic!("{what}: {} {e}", e.code()));
        println!("PIT-JYJG {what}: linked in {} ms, paired {} instance {} account {}", t.elapsed().as_millis(), welcomed.paired, welcomed.core.instance, welcomed.core.account);
        assert_eq!(*instance.get_or_insert(welcomed.core.instance.clone()), welcomed.core.instance, "the same core");
        if how == LinkAs::Again {
            let audit = crate::rdp_link::tests::win11_call(&end, "audit_page", json!({ "limit": 50 })).await.expect("audit_page");
            for r in audit["records"].as_array().or_else(|| audit["items"].as_array()).into_iter().flatten().filter(|r| r.to_string().contains("core_link") || r.to_string().contains("window_key")) {
                println!("PIT-JYJG audit {}", r.to_string().chars().take(330).collect::<String>());
            }
        }
        end.close();
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
    assert_eq!(crate::rdp_link::RUN_BOX_STARTS.load(Ordering::SeqCst), typed, "no link typed into the Run box");
    (key, pid)
}

/// Stops the per-user core and removes what a per-user installation and its first start leave (win11 checks).
const WIN11_REMOVE_USER_CORE: &str = "Get-Process partnerit-core -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\r\n\
    Start-Sleep -Seconds 2\r\n\
    foreach ($p in (Join-Path $env:LOCALAPPDATA 'Programs\\PartnerIT'), (Join-Path $env:LOCALAPPDATA 'PartnerIT')) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue; 'removed ' + $p + ' ' + (-not (Test-Path -LiteralPath $p)) } }";

/// The win11 VM, job-ds8r: one wizard, one sign-in. The RDP probe logs on (the password is asked), the run installs the
/// core of [`win11_core`] (the published v0.2.11 by default) for the account only over the probe's kept connection, and the new core's first link
/// (`RdpLinks::link`, what `core_register_rdp` makes) pairs over the run's kept connection: the password is asked once
/// for the three. The check then removes the core with a logon of its own.
///
/// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app core_install::tests::win11_one_sign_in -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the win11 VM"]
async fn win11_one_sign_in_for_the_probe_the_run_and_the_first_link() {
    let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
    let (links, dir, asked) = crate::rdp_link::tests::win11_links_counted();
    let (tx, mut events) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
    let emit: Emit = Arc::new(move |name, payload| drop(tx.send((name.to_string(), payload))));
    tokio::spawn(async move {
        while let Some((name, p)) = events.recv().await {
            println!("PIT-ONCE event {name} {p}");
        }
    });
    let ssh = SshLinks::new(emit.clone(), dir.join("a"), dir.join("no-helper"));
    let (version, local) = win11_core();
    let i = Installs::with(emit, Arc::new(|l: &str| println!("PIT-ONCE log: {l}")), ssh, links.clone(), version);
    let target = SshTarget { host: host.clone(), user: None, port: None, options: Vec::new() };
    lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register(), "rdp": { "port": 3389 } }), target, system: None, windows: None });
    let rdp = RdpTarget { host: host.clone(), port: 3389, account: "User".into() };

    let probed = i.probe_rdp("p1", "User").await.unwrap_or_else(|e| panic!("rdp probe: {} {}", e.code, e.data));
    println!("PIT-ONCE probe: admin {} installs {} core {}", probed["admin"], probed["installs"], probed["core"]);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the probe asked for the password");
    assert!(links.has_kept(&rdp), "the probe's connection is kept for the run");

    let plan = win11_plan(&i, "User", "user", &local).await;
    let kinds: Vec<&str> = plan["steps"].as_array().unwrap().iter().map(|s| s["kind"].as_str().unwrap()).collect();
    println!("PIT-ONCE plan {} route {} steps {kinds:?}", plan["id"], plan["route"]);
    let outcome = i.run(plan["id"].as_str().unwrap(), true).await.unwrap_or_else(|e| panic!("run: {} {}", e.code, e.data));
    println!("PIT-ONCE outcome {outcome}");
    assert_eq!(outcome["state"], "installed", "{outcome}");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the run used the probe's connection");
    assert!(links.has_kept(&rdp), "the run's connection is kept for the first link");

    // The registration's first link, as `core_register_rdp` makes it (the list of cores writes the host in lower case).
    let key = partnerit_link::WindowKeyPair::generate().unwrap();
    let hello = partnerit_link::WindowHello { id: "w-win11-once", key: &key, resume: None, desktop: None };
    let listed = RdpTarget { host: host.to_ascii_lowercase(), ..rdp.clone() };
    let linked = links.link(&format!("rdp:User@{host}:3389"), &listed, &hello, partnerit_link::Options::default(), crate::rdp_link::LinkAs::First).await;
    let paired = match &linked {
        Ok((welcomed, _, _)) => {
            println!("PIT-ONCE first link: transport {:?} paired {} core {} {}", welcomed.transport, welcomed.paired, welcomed.core.host, welcomed.core.account);
            welcomed.paired
        }
        Err(e) => {
            println!("PIT-ONCE first link failed: {} {e}", e.code());
            false
        }
    };
    let total = asked.load(Ordering::SeqCst);
    println!("PIT-ONCE password questions for the probe, the run and the first link: {total}");
    assert!(!links.has_kept(&rdp), "the link took the kept connection");
    if let Ok((_, end, _)) = linked {
        end.close();
        tokio::time::sleep(Duration::from_secs(3)).await;
    }

    // Clean-up with a logon of its own (after the count).
    let ws = links.worker_session("core-install-win11", &rdp).await.unwrap_or_else(|e| panic!("clean-up logon: {} {e}", e.code()));
    let r = ws.run(WIN11_REMOVE_USER_CORE, Duration::from_secs(120)).await;
    println!("PIT-ONCE clean-up: {}", r.map(|r| r.1.expose().trim().replace('\n', " | ")).unwrap_or_else(|e| e.to_string()));
    let r = ws.run(WIN11_INVENTORY, Duration::from_secs(120)).await;
    println!("PIT-ONCE after: {}", r.map(|r| r.1.expose().trim().replace('\n', " | ")).unwrap_or_else(|e| e.to_string()));
    ws.close().await;
    let _ = std::fs::remove_dir_all(dir);
    assert_eq!(total, 1, "one password question for the whole wizard");
    assert!(paired, "the first link paired over the kept connection");
}

/// The win11 VM, job-jyjg: an installation for `User` leaves the core running, and every link after it attaches without
/// typing ([`win11_links_attach`]). Then the update of that core: with a configuration the core refuses the start fails and
/// the installation is still a success; without it the new core runs, and the window it already knows links to it
/// with a new sign-in and types nothing (before, the update left no core, so that link needed the Run box).
///
/// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app core_install::tests::win11_an_installation -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the win11 VM"]
async fn win11_an_installation_leaves_the_core_running_for_the_links_after_it() {
    let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
    let (links, dir) = crate::rdp_link::tests::win11_links();
    let said: Arc<Mutex<Vec<String>>> = Arc::default();
    let lines = said.clone();
    let emit: Emit = Arc::new(move |name, p| {
        if name == "core-install-output" {
            println!("PIT-JYJG output {}", p["line"]);
            lock(&lines).push(p["line"].as_str().unwrap_or_default().to_string());
        }
    });
    let ssh = SshLinks::new(emit.clone(), dir.join("a"), dir.join("no-helper"));
    let (version, local) = win11_core();
    let i = Installs::with(emit, Arc::new(|l: &str| println!("PIT-JYJG log: {l}")), ssh, links.clone(), version);
    let target = SshTarget { host: host.clone(), user: None, port: None, options: Vec::new() };
    lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register(), "rdp": { "port": 3389 } }), target, system: None, windows: None });
    let rdp = RdpTarget { host, port: 3389, account: "User".into() };
    let install = || async {
        let plan = win11_plan(&i, "User", "user", &local).await;
        let outcome = i.run(plan["id"].as_str().unwrap(), true).await.unwrap_or_else(|e| panic!("run: {} {}", e.code, e.data));
        println!("PIT-JYJG outcome {outcome}");
        assert_eq!(outcome["state"], "installed", "{outcome}");
        assert!(links.has_kept(&rdp));
        lock(&said).drain(..).filter(|l| l.starts_with("partnerit-core ") && l.contains("run") || l.contains("not started")).collect::<Vec<_>>().join(" | ")
    };
    i.probe_rdp("p1", "User").await.unwrap_or_else(|e| panic!("rdp probe: {} {}", e.code, e.data));
    let line = install().await;
    assert!(line.contains("runs in this Windows session"), "{line}");
    let (key, first) = win11_links_attach(&links, &rdp).await;

    // The update, while the core of the installation before runs.
    i.probe_rdp("p1", "User").await.unwrap_or_else(|e| panic!("rdp probe: {} {}", e.code, e.data));
    let config = "(Join-Path $env:APPDATA 'PartnerIT\\core\\core.toml')";
    let put = format!("New-Item -ItemType Directory -Force -Path (Split-Path {config}) | Out-Null; Set-Content -LiteralPath {config} -Value 'not a setting' -Encoding ascii");
    let cores = win11_kept_job(&links, &rdp, &format!("{put}\r\n{WIN11_CORES}")).await;
    println!("PIT-JYJG after the links: {}", cores.replace('\n', " | "));
    assert!(cores.contains(&format!("core {first} ")), "still the process the installation started ({first})");
    let line = install().await;
    assert!(line.contains("was not started") && line.contains("configuration is not valid"), "the reason is said: {line}");
    let cores = win11_kept_job(&links, &rdp, &format!("Remove-Item -LiteralPath (Split-Path (Split-Path {config})) -Recurse -Force\r\n{WIN11_CORES}")).await;
    assert!(!cores.contains("core pid="), "{cores}");
    let line = install().await;
    assert!(line.contains("runs in this Windows session"), "{line}");
    let cores = win11_kept_job(&links, &rdp, WIN11_CORES).await;
    println!("PIT-JYJG after the update: {}", cores.replace('\n', " | "));
    assert!(cores.contains("core pid=") && !cores.contains(&format!("{first} ")), "a new core: {cores}");
    // The wizard ends without a link; the window links later, with a sign-in of its own.
    assert_eq!(i.close("p1").await, 1);
    let typed = crate::rdp_link::RUN_BOX_STARTS.load(Ordering::SeqCst);
    let hello = partnerit_link::WindowHello { id: "w-win11-jyjg", key: &key, resume: None, desktop: None };
    let (_, end, _questions) = links.link("rdp:win11-jyjg", &rdp, &hello, partnerit_link::Options::default(), crate::rdp_link::LinkAs::Again).await.unwrap_or_else(|e| panic!("the link after the update: {} {e}", e.code()));
    end.close();
    println!("PIT-JYJG the link after the update attached; Run box starts since: {}", crate::rdp_link::RUN_BOX_STARTS.load(Ordering::SeqCst) - typed);
    assert_eq!(crate::rdp_link::RUN_BOX_STARTS.load(Ordering::SeqCst), typed);
    tokio::time::sleep(Duration::from_secs(4)).await;

    let ws = links.worker_session("core-install-win11", &rdp).await.unwrap_or_else(|e| panic!("clean-up logon: {} {e}", e.code()));
    for job in [WIN11_CORES, WIN11_REMOVE_USER_CORE, WIN11_INVENTORY] {
        println!("PIT-JYJG clean-up: {}", ws.run(job, Duration::from_secs(120)).await.unwrap().1.expose().trim().replace('\n', " | "));
    }
    ws.close().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// The win11 VM, job-p4gc: `elevated_login` stops the person's own old core. `pitstd` (the person, a standard account)
/// installs the published core 0.2.10 for itself, which leaves it running; then the update to the core of [`win11_core`]
/// is installed by `User` through a second logon. The person's core is stopped over the person's kept connection before
/// that logon. On the VM `User`'s RDP logon is not elevated (UAC), so the run is expected to end at `check_elevation`,
/// after the stop; where the logon is elevated it installs into Program Files, which the test then tells to remove.
///
/// With `PIT_OLD_CORE_ENDED=1` the old core has ended before the update: nothing to stop is success, and the person reads only
/// the core's own words, no error of PowerShell (job-vc0y).
///
/// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app core_install::tests::win11_a_second_login -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the win11 VM"]
async fn win11_a_second_login_stops_the_person_s_old_core() {
    let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
    let (links, dir) = crate::rdp_link::tests::win11_links();
    let said: Arc<Mutex<Vec<String>>> = Arc::default();
    let lines = said.clone();
    let steps: Arc<Mutex<Vec<Value>>> = Arc::default();
    let all = steps.clone();
    let emit: Emit = Arc::new(move |name, p| {
        if name == "core-install-output" || name == "core-install-step" {
            println!("PIT-P4GC {name} {p}");
            lock(&lines).push(p["line"].as_str().unwrap_or_default().to_string());
            lock(&all).push(p);
        }
    });
    let (version, local) = win11_core();
    let target = SshTarget { host: host.clone(), user: None, port: None, options: Vec::new() };
    let installs = |version: String| {
        let i = Installs::with(emit.clone(), Arc::new(|l: &str| println!("PIT-P4GC log: {l}")), SshLinks::new(emit.clone(), dir.join("a"), dir.join("no-helper")), links.clone(), version);
        lock(&i.probes).insert("p1".into(), Probed { view: json!({ "register": target.register(), "rdp": { "port": 3389 } }), target: target.clone(), system: None, windows: None });
        i
    };
    let person = RdpTarget { host: host.clone(), port: 3389, account: "pitstd".into() };

    // The old core, installed by the person for themselves.
    let old = installs("0.2.10".into());
    old.probe_rdp("p1", "pitstd").await.unwrap_or_else(|e| panic!("rdp probe: {} {}", e.code, e.data));
    let plan = win11_plan(&old, "pitstd", "user", &None).await;
    let outcome = old.run(plan["id"].as_str().unwrap(), true).await.unwrap_or_else(|e| panic!("run: {} {}", e.code, e.data));
    assert_eq!(outcome["state"], "installed", "{outcome}");
    let cores = win11_kept_job(&links, &person, WIN11_CORES).await;
    println!("PIT-P4GC the old core: {}", cores.replace('\n', " | "));
    let running: Vec<&str> = cores.lines().filter_map(|l| l.strip_prefix("core pid=")).filter_map(|l| l.split_whitespace().next()).collect();
    assert_eq!(running.len(), 1, "one core runs: {cores}");
    let pid = running[0].to_string();

    let ended = std::env::var("PIT_OLD_CORE_ENDED").is_ok();
    if ended {
        println!("PIT-P4GC ended first: {}", win11_kept_job(&links, &person, &format!("Stop-Process -Id {pid} -Force; Start-Sleep -Seconds 2; [bool](Get-Process -Id {pid} -ErrorAction SilentlyContinue)")).await);
    }

    // The update by another account.
    let new = installs(version);
    new.probe_rdp("p1", "pitstd").await.unwrap_or_else(|e| panic!("rdp probe: {} {}", e.code, e.data));
    let route = local.as_ref().map(|_| "window_file");
    let mut plan = new.plan_as("p1", "rdp", route, Some("pitstd"), Some("elevated_login"), Some("User"), None).await.unwrap_or_else(|e| panic!("plan: {} {}", e.code, e.data));
    if let Some((file, _)) = &local {
        plan = new.choose_file(plan["id"].as_str().unwrap(), file, None).await.unwrap_or_else(|e| panic!("file: {} {}", e.code, e.data))["plan"].clone();
    }
    let kinds: Vec<&str> = plan["steps"].as_array().unwrap().iter().map(|s| s["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"stop_old_core"), "{kinds:?}");
    lock(&said).clear();
    lock(&steps).clear();
    let outcome = new.run(plan["id"].as_str().unwrap(), true).await.unwrap_or_else(|e| panic!("run: {} {}", e.code, e.data));
    println!("PIT-P4GC outcome {outcome}");
    let stop = plan["steps"].as_array().unwrap().iter().find(|s| s["kind"] == "stop_old_core").map(|s| s["id"].clone()).unwrap();
    let stopped: Vec<Value> = lock(&steps).iter().filter(|p| p["step"] == stop).map(|p| p.get("line").or(p.get("state")).cloned().unwrap_or_default()).collect();

    // The clean-up comes before the checks, so a failed one leaves nothing on the VM. A logon right after another
    // account's session does not always start the worker (seen on the VM): retried.
    let mut tries = 0;
    let ws = loop {
        tries += 1;
        match links.worker_session("core-install-win11", &person).await {
            Ok(ws) => break ws,
            Err(e) if tries < 3 => println!("PIT-P4GC clean-up logon {tries}: {} {e}", e.code()),
            Err(e) => panic!("clean-up logon: {} {e}", e.code()),
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    let left = ws.run(&format!("'running ' + [bool](Get-Process -Id {pid} -ErrorAction SilentlyContinue)"), Duration::from_secs(60)).await.map(|r| r.1.expose().trim().to_string()).map_err(|e| e.to_string());
    let r = ws.run(WIN11_REMOVE_USER_CORE, Duration::from_secs(120)).await;
    println!("PIT-P4GC clean-up: {}", r.map(|r| r.1.expose().trim().replace('\n', " | ")).unwrap_or_else(|e| e.to_string()));
    ws.close().await;
    if outcome["state"] == "installed" {
        println!("PIT-P4GC installed for all users: remove C:\\Program Files\\PartnerIT on the VM");
    }
    let _ = std::fs::remove_dir_all(dir);
    assert!(outcome["state"] == "installed" || outcome["code"] == "windows_elevation_needs_consent", "{outcome}");
    assert!(!lock(&said).iter().any(|l| l.contains("was not stopped")), "the person's connection served the stop");
    let words = if ended { "No core runs.".to_string() } else { format!("stopped {pid}") };
    assert_eq!(stopped, ["running", words.as_str(), "done"], "what the person reads of the stop");
    assert_eq!(left.as_deref(), Ok("running False"), "the person's old core (process {pid}) was stopped");
}

/// The win11 VM, job-a7bf: logons that alternate between `pitstd` and `User`, each right after the other account's
/// session was disconnected. No start of the worker may fail (job-28ir). A logon the server itself ends (seen: "the user logged off") cannot be tried again in its connection: the check
/// records it and logs on again, as the person would with "Try again".
///
/// PARTNERIT_RDP_WIN_HOST=<address> cargo test -p partnerit-app core_install::tests::win11_worker_after -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the win11 VM"]
async fn win11_worker_after_another_account_s_session_starts_in_one_logon() {
    let host = std::env::var("PARTNERIT_RDP_WIN_HOST").expect("PARTNERIT_RDP_WIN_HOST");
    let rounds: usize = std::env::var("PIT_A7BF_ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(4);
    let (links, dir) = crate::rdp_link::tests::win11_links();
    let mut failed = Vec::new();
    for n in 0..rounds * 2 {
        let account = if n % 2 == 0 { "pitstd" } else { "User" };
        let target = RdpTarget { host: host.clone(), port: 3389, account: account.into() };
        let mut tries = 0;
        loop {
            tries += 1;
            let t = std::time::Instant::now();
            match links.worker_session("core-install-win11", &target).await {
                Ok(ws) => {
                    let r = ws.run("whoami", Duration::from_secs(60)).await;
                    println!("PIT-A7BF logon {n} as {account} (try {tries}): worker in {} ms, whoami {:?}", t.elapsed().as_millis(), r.map(|r| r.1.expose().trim().to_string()).map_err(|e| e.to_string()));
                    ws.close().await;
                    break;
                }
                Err(e) => {
                    println!("PIT-A7BF logon {n} as {account} (try {tries}) failed after {} ms: {} {e}", t.elapsed().as_millis(), e.code());
                    failed.push((n, account, e.code().to_string(), e.to_string()));
                    assert!(tries < 2, "a new logon after the failure failed too");
                }
            }
        }
    }
    println!("PIT-A7BF failed logons: {failed:?}");
    let _ = std::fs::remove_dir_all(dir);
    assert!(failed.iter().all(|f| f.2 == "rdp_logon_ended"), "the worker starts in every session that stays: {failed:?}");
    // A logon Windows ends right after the sign-in is `rdp_logon_ended` with its advice, no longer `rdp_failed` with
    // "the user logged off".
    assert!(failed.iter().all(|f| !f.3.contains("logged off")), "the logoff during the logon is said as rdp_logon_ended: {failed:?}");
}
