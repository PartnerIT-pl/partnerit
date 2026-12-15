//! Parsers against fixture outputs, and their robustness.
//!
//! Fixtures (`tests/fixtures/`):
//! - `linux-debian`, `linux-rocky`: captured by running every Linux collector in `debian:stable-slim` and
//!   `rockylinux:9-minimal` containers (`tests/live_container.rs` with `PARTNERIT_KB_SAVE_OUTPUTS`), then scrubbed: the
//!   values the container showed of the workstation it ran on (kernel release, hardware vendor and model, processor
//!   model and count, memory, disk names and sizes, the root device, the boot time, a kernel socket pointer, the
//!   search domain) were replaced by fake ones. What remains is what a container shows: its host name and its
//!   private container addresses;
//! - `linux-handwritten`, `freebsd`, `windows`: NOT captured from a real system. Written by hand from the tools'
//!   documented output formats (systemd, Docker, iproute2, `/proc/net`, FreeBSD base tools, PowerShell
//!   `ConvertTo-Json` of the CIM classes and cmdlets used), with fake names and RFC 5737 / RFC 3849 addresses.

use std::collections::BTreeMap;
use std::path::Path;

use partnerit_kb::{collector, collectors, parse, Confidence, ParseResult, Platform, Value};

fn fixture(dir: &str, collector: &str) -> Option<String> {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(dir).join(format!("{collector}.out"))).ok()
}

fn run(dir: &str, collector: &str) -> ParseResult {
    let out = fixture(dir, collector).unwrap_or_else(|| panic!("no fixture {dir}/{collector}"));
    let r = parse(collector, &out, Some(0));
    assert!(r.complete, "{dir}/{collector} is complete: {:?}", r.unparsed);
    assert!(r.secrets.is_empty(), "{dir}/{collector}: no secret in a fixture, got {:?}", r.secrets);
    r
}

fn map(r: &ParseResult) -> BTreeMap<String, (Value, Confidence)> {
    r.facts.iter().map(|f| (f.key.clone(), (f.value.clone(), f.confidence))).collect()
}

fn text(m: &BTreeMap<String, (Value, Confidence)>, k: &str) -> String {
    match m.get(k) {
        Some((v, _)) => v.display(),
        None => panic!("no fact {k}; have {:?}", m.keys().collect::<Vec<_>>()),
    }
}

fn list(items: &[&str]) -> Value {
    Value::List(items.iter().map(|s| s.to_string()).collect())
}

const DIRS: &[(&str, Platform)] = &[
    ("linux-debian", Platform::Linux),
    ("linux-rocky", Platform::Linux),
    ("linux-handwritten", Platform::Linux),
    ("freebsd", Platform::Freebsd),
    ("windows", Platform::Windows),
    // The configuration collectors: hand-written, kept apart so the golden documents (built from the directories above) stay as they are.
    ("access-linux", Platform::Linux),
    ("access-freebsd", Platform::Freebsd),
    ("access-windows", Platform::Windows),
];

#[test]
fn every_fixture_parses_complete_and_without_secrets() {
    let mut n = 0;
    for (dir, platform) in DIRS {
        for c in collectors().iter().filter(|c| c.platform == *platform) {
            if fixture(dir, c.id).is_some() {
                run(dir, c.id);
                n += 1;
            }
        }
    }
    assert!(n >= 50, "{n} fixtures");
    // Every collector has at least one fixture.
    for c in collectors() {
        assert!(DIRS.iter().any(|(d, _)| fixture(d, c.id).is_some()), "no fixture for {}", c.id);
    }
}

#[test]
fn linux_captured_debian() {
    let m = map(&run("linux-debian", "linux.identity"));
    assert_eq!(text(&m, "os.release.version_id"), "13");
    assert_eq!(text(&m, "os.release.pretty_name"), "Debian GNU/Linux 13 (trixie)");
    assert_eq!(text(&m, "host.name"), "partnerit-kb-live");
    assert!(!m.contains_key("host.fqdn"), "a name without a dot is not an FQDN");
    assert_eq!(text(&m, "virt.type"), "docker");
    assert_eq!(text(&m, "time.zone"), "Etc/UTC");
    assert_eq!(text(&m, "host.boot_time"), "2026-11-30T00:53:20Z");
    let m = map(&run("linux-debian", "linux.resources"));
    assert_eq!(m["cpu.count"].0, Value::Int(4));
    assert_eq!(m["mem.total_bytes"].0, Value::Int(8_130_000 * 1024));
    assert_eq!(m["fs[/].type"].0, Value::text("overlay"));
    assert_eq!(m["fs[/].use_percent"].0, Value::Int(24));
    assert!(!m.keys().any(|k| k.starts_with("fs[/dev")), "pseudo file systems are left out");
    assert_eq!(m["disk[vda].size_bytes"].0, Value::Int(42_949_672_960));
    assert!(!m.contains_key("disk[loop0].size_bytes"));
    let m = map(&run("linux-debian", "linux.network"));
    assert_eq!(m["net.ipv4_addresses"].0, list(&["172.17.0.2"]), "from the routing trie, without `ip`");
    assert_eq!(m["net.route.default_ipv4"].0, list(&["172.17.0.1 (eth0)"]));
    assert_eq!(m["net.interfaces"].0, list(&["eth0"]));
    let m = map(&run("linux-debian", "linux.listening"));
    assert_eq!(m["net.listen[tcp/8080].addresses"].0, list(&["0.0.0.0"]));
    assert_eq!(m["net.listen[tcp/8080].process"].0, list(&["perl"]));
    let m = map(&run("linux-debian", "linux.packages"));
    assert_eq!(text(&m, "pkg.manager"), "dpkg");
    assert_eq!(m["pkg.count"].0, Value::Int(78));
    assert_eq!(text(&m, "pkg.version[libc6]"), "2.41-12+deb13u5");
    let m = map(&run("linux-debian", "linux.updates"));
    assert_eq!(m["updates.pending_count"], (Value::Int(0), Confidence::ToConfirm), "a cache count is to be confirmed");
    let r = run("linux-debian", "linux.services");
    assert!(r.facts.is_empty() && r.unparsed.iter().any(|u| u.reason.contains("no systemd")));
    let m = map(&run("linux-debian", "linux.accounts"));
    assert_eq!(m["accounts.login_shell_count"].0, Value::Int(1));
    assert_eq!(m["accounts.group[sudo].member_count"].0, Value::Int(0));
}

#[test]
fn linux_captured_rocky() {
    let m = map(&run("linux-rocky", "linux.identity"));
    assert_eq!(text(&m, "os.release.version_id"), "9.9");
    assert_eq!(text(&m, "os.release.id_like"), "rhel centos fedora");
    assert_eq!(text(&m, "os.release.platform_id"), "platform:el9");
    let m = map(&run("linux-rocky", "linux.packages"));
    assert_eq!(text(&m, "pkg.manager"), "rpm");
    assert_eq!(m["pkg.count"].0, Value::Int(120));
    assert_eq!(text(&m, "pkg.version[openssl]"), "3.5.9-1.el9_9");
    let r = run("linux-rocky", "linux.updates");
    assert!(r.facts.is_empty(), "microdnf only: no cheap count");
    let m = map(&run("linux-rocky", "linux.accounts"));
    assert_eq!(m["accounts.group[wheel].member_count"].0, Value::Int(0));
}

#[test]
fn linux_handwritten() {
    let m = map(&run("linux-handwritten", "linux.identity"));
    assert_eq!(text(&m, "host.fqdn"), "web-example-1.example.net");
    assert_eq!(text(&m, "virt.type"), "kvm");
    assert_eq!(m["virt.type"].1, Confidence::Read);
    let m = map(&run("linux-handwritten", "linux.resources"));
    assert_eq!(m["fs[/srv/data].type"].0, Value::text("xfs"));
    assert_eq!(m["pool[tank].health"].0, Value::text("ONLINE"));
    assert_eq!(m["pool[tank].use_percent"].0, Value::Int(1));
    assert!(!m.contains_key("disk[sr0].size_bytes"));
    let m = map(&run("linux-handwritten", "linux.network"));
    assert_eq!(m["net.iface[ens3].ipv4"].0, list(&["192.0.2.10/24"]));
    assert_eq!(m["net.iface[ens3].ipv6"].0, list(&["2001:db8:10::10/64"]), "link-local left out");
    assert_eq!(m["net.iface[ens4].ipv4"].0, list(&["198.51.100.10/24"]));
    assert!(!m.keys().any(|k| k.contains("[lo]")));
    assert_eq!(m["net.route.default_ipv4"].0, list(&["192.0.2.1 (ens3)"]));
    assert_eq!(m["net.dns.servers"].0, list(&["192.0.2.53", "2001:db8::53"]));
    let m = map(&run("linux-handwritten", "linux.listening"));
    assert_eq!(m["net.listen[tcp/22].addresses"].0, list(&["0.0.0.0", "::"]));
    assert_eq!(m["net.listen[tcp/22].process"].0, list(&["sshd"]));
    assert_eq!(m["net.listen[tcp/443].process"].0, list(&["nginx"]));
    assert_eq!(m["net.listen[tcp/5432].addresses"].0, list(&["127.0.0.1"]));
    assert!(!m.contains_key("net.listen[tcp/5432].process"), "not visible without root: no program");
    assert_eq!(m["net.listen[udp/53].addresses"].0, list(&["192.0.2.10"]));
    assert!(!m.contains_key("net.listen[udp/40000].addresses"), "ephemeral UDP left out");
    let m = map(&run("linux-handwritten", "linux.services"));
    assert_eq!(m["svc[nginx.service].state"].0, Value::text("running"));
    assert_eq!(m["svc[unattended-upgrades.service].enabled"].0, Value::Bool(true));
    assert!(!m.keys().any(|k| k.contains("user@")), "per-user units name a user");
    let m = map(&run("linux-handwritten", "linux.containers"));
    assert_eq!(text(&m, "container[web-proxy].image"), "nginx:1.27");
    assert_eq!(text(&m, "container[nightly-report].state"), "exited");
    assert_eq!(m["container.docker.image_count"].0, Value::Int(7));
    let m = map(&run("linux-handwritten", "linux.firewall"));
    assert_eq!(m["firewall.active_services"].0, list(&["nftables"]));
    assert_eq!(m["firewall.tools"].0, list(&["nft", "iptables"]));
    let m = map(&run("linux-handwritten", "linux.firewall-rules"));
    assert_eq!(m["firewall.nft_rule_count"], (Value::Int(12), Confidence::ToConfirm));
    let m = map(&run("linux-handwritten", "linux.lvm"));
    assert_eq!(m["lvm.lv[vg0/data].size_bytes"].0, Value::Int(42_945_478_656));
}

#[test]
fn container_tool_without_access_is_not_complete() {
    let out = "== docker\npermission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock\n== docker-images\n0\n== end\n";
    let r = parse("linux.containers", out, Some(0));
    assert!(!r.complete, "no key may be marked gone after such a run");
    assert!(!r.facts.iter().any(|f| f.key.starts_with("container[")));
}

#[test]
fn freebsd_handwritten() {
    let m = map(&run("freebsd", "freebsd.identity"));
    assert_eq!(text(&m, "os.release.version_id"), "14.1-RELEASE-p6");
    assert_eq!(text(&m, "os.kernel.release"), "14.1-RELEASE-p5");
    assert_eq!(text(&m, "host.name"), "fw-example-1");
    assert_eq!(text(&m, "host.fqdn"), "fw-example-1.example.org");
    assert_eq!(text(&m, "host.boot_time"), "2026-11-30T00:53:20Z");
    let m = map(&run("freebsd", "freebsd.resources"));
    assert_eq!(m["fs[/var/log].type"].0, Value::text("zfs"));
    assert!(!m.contains_key("fs[/dev].device"));
    assert_eq!(m["pool[zroot].use_percent"].0, Value::Int(15));
    let m = map(&run("freebsd", "freebsd.network"));
    assert_eq!(m["net.iface[vtnet0].ipv4"].0, list(&["192.0.2.20/24"]));
    assert_eq!(m["net.iface[vtnet0].ipv6"].0, list(&["2001:db8:20::20/64"]));
    assert_eq!(m["net.route.default_ipv4"].0, list(&["192.0.2.1 (vtnet0)"]));
    let m = map(&run("freebsd", "freebsd.listening"));
    assert_eq!(m["net.listen[tcp/22].addresses"].0, list(&["0.0.0.0", "::"]));
    assert_eq!(m["net.listen[udp/53].process"].0, list(&["unbound"]));
    let m = map(&run("freebsd", "freebsd.packages"));
    assert_eq!(text(&m, "pkg.version[nginx]"), "1.26.2_6,3");
    let m = map(&run("freebsd", "freebsd.services"));
    assert_eq!(m["svc[nginx].enabled"].0, Value::Bool(true));
    let m = map(&run("freebsd", "freebsd.firewall"));
    assert_eq!(m["firewall.loaded_modules"].0, list(&["pf"]));
}

#[test]
fn windows_handwritten() {
    let m = map(&run("windows", "windows.identity"));
    assert_eq!(text(&m, "os.release.name"), "Microsoft Windows Server 2022 Standard");
    assert_eq!(text(&m, "os.release.version_id"), "10.0.20348");
    assert_eq!(text(&m, "host.domain"), "example.test");
    assert_eq!(text(&m, "host.boot_time"), "2026-11-30T06:15:00Z");
    assert_eq!(m["virt.type"], (Value::text("microsoft"), Confidence::ToConfirm));
    let m = map(&run("windows", "windows.resources"));
    assert_eq!(m["fs[C:].use_percent"].0, Value::Int(50), "a bare object stands for a one-element list");
    let m = map(&run("windows", "windows.network"));
    assert_eq!(m["net.iface[Ethernet].ipv4"].0, list(&["192.0.2.30/24"]));
    assert_eq!(m["net.iface[Ethernet].ipv6"].0, list(&["2001:db8:30::30/64"]));
    assert_eq!(m["net.route.default_ipv4"].0, list(&["192.0.2.1 (Ethernet)"]));
    let m = map(&run("windows", "windows.listening"));
    assert_eq!(m["net.listen[tcp/3389].addresses"].0, list(&["0.0.0.0", "::"]));
    assert_eq!(m["net.listen[tcp/3389].process"].0, list(&["svchost"]));
    assert!(!m.contains_key("net.listen[udp/55123].addresses"));
    let m = map(&run("windows", "windows.software"));
    assert_eq!(text(&m, "pkg.version[OpenSSH]"), "9.5.0.0");
    let m = map(&run("windows", "windows.services"));
    assert_eq!(text(&m, "svc[W3SVC].state"), "running");
    assert_eq!(m["svc[wuauserv].enabled"].0, Value::Bool(true));
    assert!(!m.keys().any(|k| k.contains("CDPUserSvc")));
    let m = map(&run("windows", "windows.firewall"));
    assert_eq!(m["firewall.profile[Public].enabled"].0, Value::Bool(false));
    let m = map(&run("windows", "windows.accounts"));
    assert_eq!(m["accounts.group[Administrators].member_count"].0, Value::Int(3));
    run("windows", "windows.features");
    run("windows", "windows.updates");
}

/// A small deterministic generator (no extra dependency).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn parsers_survive_any_input() {
    let mut rng = Lcg(0x5eed);
    let mut cases = 0;
    for c in collectors() {
        let good = DIRS.iter().filter(|(_, p)| *p == c.platform).find_map(|(d, _)| fixture(d, c.id)).unwrap_or_default();
        let mut inputs: Vec<(String, Option<i32>, bool)> = vec![
            (String::new(), Some(0), false),
            (String::new(), None, false),
            (good.clone(), Some(1), false),
            (good.clone(), Some(-1), false),
            (format!("\u{feff}{}", good.replace('\n', "\r\n")), Some(0), true),
            ("== end\n".into(), Some(0), true),
            ("{}".into(), Some(0), c.platform == Platform::Windows),
            ("[1,2,3]".into(), Some(0), false),
            ("== \n== \n== end".into(), Some(0), c.platform != Platform::Windows),
            ("x".repeat(c.max_output_bytes + 1), Some(0), false),
        ];
        // Every prefix length class: cut inside lines and sections.
        for frac in [1, 2, 3, 5, 7, 9] {
            let mut end = good.len() * frac / 10;
            while !good.is_char_boundary(end) {
                end -= 1;
            }
            inputs.push((good[..end].to_string(), Some(0), false));
        }
        for len in [1, 7, 64, 300, 4096] {
            let garbage = String::from_utf8_lossy(&rng.bytes(len)).into_owned();
            inputs.push((garbage.clone(), Some(0), false));
            // Garbage inside every section.
            let spliced: String = good.lines().map(|l| format!("{l}\n{garbage}\n")).collect();
            inputs.push((spliced, Some(0), false));
        }
        for (input, exit, may_be_complete) in inputs {
            let r = parse(c.id, &input, exit);
            cases += 1;
            if !may_be_complete && (input.len() > c.max_output_bytes || exit.is_some_and(|e| e != 0) || input.is_empty()) {
                assert!(!r.complete, "{}: {} bytes, exit {exit:?} must not be complete", c.id, input.len());
            }
            for f in &r.facts {
                assert!(!f.key.is_empty());
                assert!(!f.key.chars().any(char::is_control), "{}: control character in key {:?}", c.id, f.key);
            }
        }
        // A cut output (end mark or JSON missing) is never complete.
        if !good.is_empty() {
            let cut = &good[..good.len() / 2];
            assert!(!parse(c.id, cut, Some(0)).complete, "{}: a cut output is not complete", c.id);
        }
    }
    assert!(cases >= 750, "{cases} cases");
    // Unknown collector.
    let r = parse("no.such", "anything", Some(0));
    assert!(!r.complete && r.facts.is_empty());
    assert!(collector("linux.identity").is_some());
}
