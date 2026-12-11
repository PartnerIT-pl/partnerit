//! Live check that the Linux collectors really work: a local container (default `debian:stable-slim`, or the image
//! in `PARTNERIT_KB_LIVE_IMAGE`), a tiny TCP server started in it as an unprivileged user, every planned Linux command run
//! with `docker exec` (as user 65534 unless the collector needs root), then parse, store and render. The document
//! must name the container's real OS version and the server's port.
//!
//! The test is `#[ignore]`d: it needs Docker and an image, so a plain `cargo test` does not run it (and cannot pass
//! without exercising anything). Run it with
//! `cargo test -p partnerit-kb --test live_container -- --ignored`; without Docker (or without the image and no way
//! to pull it) it then fails with the reason. With `PARTNERIT_KB_SAVE_OUTPUTS=<dir>` it also writes each raw output to `<dir>/<collector>.out` (how the fixtures in
//! `tests/fixtures/linux-*` were captured, before they were checked and scrubbed).

use std::process::{Command, Output};
use std::time::{Duration, Instant};

use partnerit_kb::{plan, Catalog, CollectorRun, Kb, Platform, PlanOptions, Target};

const HOST: &str = "0b0e4c1a-5f2d-4c3b-9a1e-7d6c5b4a3f21";
const PORT: u16 = 8080;

/// Stops (and so removes, it runs with `--rm`) the container when the test ends, also on a failure.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["stop", "-t", "1", &self.0]).output();
    }
}

fn docker(args: &[&str]) -> Option<Output> {
    Command::new("docker").args(args).output().ok()
}

fn ok(args: &[&str]) -> bool {
    docker(args).is_some_and(|o| o.status.success())
}

fn exec(name: &str, user: &str, timeout: u32, script: &str) -> Output {
    let t = timeout.to_string();
    docker(&["exec", "-u", user, name, "timeout", &t, "sh", "-c", script]).expect("docker exec runs")
}

#[test]
#[ignore = "needs Docker and a Debian image (PARTNERIT_KB_LIVE_IMAGE); run with --ignored"]
fn collectors_work_in_a_linux_container() {
    if !ok(&["version", "--format", "{{.Server.Version}}"]) {
        panic!("Docker is not available (this test is ignored by default; run it only where Docker works)");
    }
    let image = std::env::var("PARTNERIT_KB_LIVE_IMAGE").unwrap_or_else(|_| "debian:stable-slim".into());
    if !ok(&["image", "inspect", &image]) && !ok(&["pull", "-q", &image]) {
        panic!("the image {image} is not available and could not be pulled");
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let name = format!("partnerit-kb-live-{}-{nanos}", std::process::id());
    let started = docker(&["run", "-d", "--rm", "--name", &name, "--hostname", "partnerit-kb-live", &image, "sleep", "600"]).expect("docker run");
    assert!(started.status.success(), "the container did not start: {}", String::from_utf8_lossy(&started.stderr));
    let _container = Container(name.clone());

    // A tiny server as an unprivileged user, where the image has Perl (Debian's base system does).
    let has_perl = exec(&name, "0", 10, "command -v perl").status.success();
    if has_perl {
        let server = format!("use IO::Socket::INET; my $s = IO::Socket::INET->new(LocalPort => {PORT}, Listen => 5, ReuseAddr => 1) or die; sleep 600;");
        assert!(ok(&["exec", "-d", "-u", "65534", &name, "perl", "-e", &server]));
        let hex = format!(":{PORT:04X} ");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !String::from_utf8_lossy(&exec(&name, "0", 5, "cat /proc/net/tcp /proc/net/tcp6").stdout).contains(&hex) {
            assert!(Instant::now() < deadline, "the test server did not start listening");
            std::thread::sleep(Duration::from_millis(100));
        }
    } else {
        eprintln!("note: {image} has no Perl; no test server, the port assertion is skipped");
    }

    let save = std::env::var("PARTNERIT_KB_SAVE_OUTPUTS").ok().map(std::path::PathBuf::from);
    if let Some(dir) = &save {
        std::fs::create_dir_all(dir).unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    let kb = Kb::open(dir.path()).unwrap();
    let commands = plan(Platform::Linux, &PlanOptions { privileged: true, disabled: vec![] });
    assert!(commands.len() >= 10);
    for c in &commands {
        let user = if c.privileged { "0" } else { "65534" };
        let o = exec(&name, user, c.timeout_secs, &c.command);
        let mut output = String::from_utf8_lossy(&o.stdout).into_owned();
        if output.len() > c.max_output_bytes {
            let mut end = c.max_output_bytes;
            while !output.is_char_boundary(end) {
                end -= 1;
            }
            output.truncate(end);
        }
        if let Some(d) = &save {
            std::fs::write(d.join(format!("{}.out", c.collector)), &output).unwrap();
        }
        let r = kb.record_run(HOST, &CollectorRun { collector: c.collector.clone(), output, exit_code: o.status.code() }, None).unwrap();
        eprintln!("{}: exit {:?}, complete {}, {} facts, unparsed {:?}", c.collector, o.status.code(), r.complete, r.added + r.superseded + r.unchanged, r.unparsed);
        assert!(r.secrets.is_empty(), "{}: unexpected secret hits {:?}", c.collector, r.secrets);
        assert_eq!(o.status.code(), Some(0), "{} ended with an error", c.collector);
        // In a terminal session standard error is mixed into the output: the commands keep it empty.
        assert!(o.stderr.is_empty(), "{} wrote to standard error: {}", c.collector, String::from_utf8_lossy(&o.stderr));
    }

    let version_id = String::from_utf8_lossy(&exec(&name, "0", 5, ". /etc/os-release; echo \"$VERSION_ID\"").stdout).trim().to_string();
    assert!(!version_id.is_empty());
    let doc = kb.render(&Target::host(HOST).unwrap(), &Catalog::default()).unwrap();
    eprintln!("{doc}");
    assert!(doc.contains(&format!("| OS version | {version_id} | S")), "the document names the container's OS version {version_id}");
    assert!(doc.contains("| Host name | partnerit-kb-live |"));
    if has_perl {
        assert!(doc.contains(&format!("| tcp/{PORT} | 0.0.0.0 | perl |")), "the document names the test server's port and program");
    }
    let facts = kb.facts(HOST);
    assert!(facts.iter().any(|f| f.key == "cpu.count"));
    assert!(facts.iter().any(|f| f.key == "pkg.count"));
    assert!(facts.iter().any(|f| f.key.starts_with("fs[")));
    assert!(facts.iter().all(|f| f.command.contains("== end")));
}
