//! FreeBSD collectors. Written from the documented output formats of the base system tools (`freebsd-version`,
//! `sysctl`, `df`, `mount -p`, `ifconfig`, `netstat -rn`, `sockstat -l`, `pkg`, `service -e`, `kldstat`); not yet
//! run on a real FreeBSD host.

use std::collections::BTreeMap;

use super::linux::{emit_listening, package_lines, resolv, zpool_lines, Listen};
use super::util::{epoch_to_rfc3339, idx, int, sections, sorted, NOTABLE_PACKAGES};
use super::{Collector, Out, Platform};
use crate::model::Value;

const K: usize = 1024;

fn c(id: &'static str, purpose: &'static str, command: String, privileged: bool, timeout_secs: u32, max_output_bytes: usize, parser: fn(&str, &mut Out)) -> Collector {
    Collector { id, platform: Platform::Freebsd, purpose, command, privileged, timeout_secs, max_output_bytes, parser }
}

pub(super) fn collectors() -> Vec<Collector> {
    vec![
        c(
            "freebsd.identity",
            "Reads the FreeBSD kernel and userland versions, the host name, the virtualisation, the boot time and the time zone.",
            "echo '== version'; freebsd-version -ku; echo '== uname'; uname -s -r -m; echo '== hostname'; hostname; echo '== boottime'; \
sysctl -n kern.boottime; echo '== vm_guest'; sysctl -n kern.vm_guest; echo '== timezone'; cat /var/db/zoneinfo 2>/dev/null; echo '== end'"
                .into(),
            false,
            20,
            16 * K,
            identity,
        ),
        c(
            "freebsd.resources",
            "Reads the number of processors, the memory, the file systems with their sizes and use, and the ZFS pools.",
            "echo '== ncpu'; sysctl -n hw.ncpu; echo '== physmem'; sysctl -n hw.physmem; echo '== df'; df -k; echo '== mount'; mount -p; \
echo '== zpool'; zpool list -H -p -o name,size,alloc,free,health 2>/dev/null; echo '== end'"
                .into(),
            false,
            30,
            256 * K,
            resources,
        ),
        c(
            "freebsd.network",
            "Reads the network interfaces with their addresses, the default route and the DNS servers.",
            "echo '== ifconfig'; ifconfig -a; echo '== route'; netstat -rn -f inet | grep '^default'; echo '== resolv'; \
grep -E '^(nameserver|search|domain)[[:space:]]' /etc/resolv.conf 2>/dev/null; echo '== end'"
                .into(),
            false,
            20,
            512 * K,
            network,
        ),
        c(
            "freebsd.access",
            "Reads the SSH, RDP and web panel ports that the host's own configuration files name (never a port guessed from a listening socket or a product).",
            super::access::posix_command(false),
            false,
            30,
            64 * K,
            super::access::parse_posix,
        ),
        c(
            "freebsd.listening",
            "Reads the listening TCP and UDP ports with the name of the program that owns each (never its arguments).",
            "echo '== sockstat'; sockstat -46 -l; echo '== end'".into(),
            false,
            30,
            1024 * K,
            listening,
        ),
        c(
            "freebsd.packages",
            "Reads the number of installed packages and the versions of notable packages (web servers, databases, the SSH server).",
            format!(
                "re='^({re})$'; echo '== pkg'; pkg query '%n\\t%v' 2>/dev/null | awk -F'\\t' -v re=\"$re\" '{{n++; if ($1 ~ re) print \"pkg\\t\" $1 \"\\t\" $2}} END {{print \"count\\t\" n+0}}'; echo '== end'",
                re = NOTABLE_PACKAGES
            ),
            false,
            60,
            64 * K,
            packages,
        ),
        c(
            "freebsd.services",
            "Reads the names of the enabled rc services (not their settings).",
            "echo '== enabled'; service -e; echo '== end'".into(),
            false,
            30,
            64 * K,
            services,
        ),
        c(
            "freebsd.accounts",
            "Counts the accounts with a login shell and the members of the wheel and operator groups (counts only, no names).",
            "echo '== login-shells'; awk -F: '$1 !~ /^#/ && $7 ~ /(sh|fish)$/ {n++} END {print n+0}' /etc/passwd; echo '== admin-groups'; \
awk -F: '$1 == \"wheel\" || $1 == \"operator\" {print $1, ($4 == \"\" ? 0 : split($4, m, \",\"))}' /etc/group; echo '== end'"
                .into(),
            false,
            20,
            4 * K,
            accounts,
        ),
        c(
            "freebsd.firewall",
            "Reads which firewall modules (pf, ipfw, ipfilter) are loaded in the kernel.",
            "echo '== modules'; for m in pf ipfw ipfilter; do kldstat -q -m $m && echo $m; done; echo '== end'".into(),
            false,
            20,
            4 * K,
            firewall,
        ),
    ]
}

fn identity(text: &str, out: &mut Out) {
    let s = sections(text, out);
    out.read("os.release.name", Value::text("FreeBSD"));
    let v = s.lines("version");
    match v.as_slice() {
        [kernel, userland] => {
            out.read("os.kernel.release", Value::text(*kernel));
            out.read("os.release.version_id", Value::text(*userland));
        }
        [one] => out.read("os.release.version_id", Value::text(*one)),
        _ => out.unparsed("== version", "expected the kernel and the userland version"),
    }
    match s.first("uname").map(|l| l.split_whitespace().collect::<Vec<_>>()) {
        Some(w) if w.len() == 3 => {
            out.read("os.kernel.name", Value::text(w[0]));
            out.read("os.arch", Value::text(w[2]));
        }
        Some(_) => out.unparsed("== uname", "expected three words"),
        None => {}
    }
    if let Some(h) = s.first("hostname") {
        out.read("host.name", Value::text(h.split('.').next().unwrap_or(h)));
        if h.contains('.') {
            out.read("host.fqdn", Value::text(h));
        }
    }
    if let Some(line) = s.first("boottime") {
        // `{ sec = 1733650000, usec = 123456 } Sun Dec  8 10:00:00 2026`
        let sec = line.split("sec =").nth(1).and_then(|r| r.split(',').next()).and_then(int);
        match sec.and_then(epoch_to_rfc3339) {
            Some(t) => out.read("host.boot_time", Value::Text(t)),
            None => out.unparsed("== boottime", "no `sec =` field"),
        }
    }
    if let Some(g) = s.first("vm_guest") {
        out.read("virt.type", Value::text(g));
    }
    if let Some(tz) = s.first("timezone") {
        out.read("time.zone", Value::text(tz));
    }
}

const PSEUDO_FS: &[&str] = &["devfs", "fdescfs", "procfs", "linprocfs", "linsysfs", "tmpfs", "nullfs"];

fn resources(text: &str, out: &mut Out) {
    let s = sections(text, out);
    match s.first("ncpu").and_then(int) {
        Some(n) => out.read("cpu.count", Value::Int(n)),
        None if s.has("ncpu") => out.unparsed("== ncpu", "not a number"),
        None => {}
    }
    match s.first("physmem").and_then(int) {
        Some(n) => out.read("mem.total_bytes", Value::Int(n)),
        None if s.has("physmem") => out.unparsed("== physmem", "not a number"),
        None => {}
    }
    // `mount -p`: device mount-point type options dump pass.
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    for line in s.lines("mount") {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.len() >= 3 {
            types.insert(w[1].to_string(), w[2].to_string());
        }
    }
    for line in s.lines("df").iter().skip(1) {
        // Filesystem 1024-blocks Used Avail Capacity Mounted-on
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.len() < 6 {
            out.unparsed("== df", "a line with fewer than six columns");
            continue;
        }
        let mount = w[5..].join(" ");
        let fstype = types.get(&mount).cloned();
        if fstype.as_deref().is_some_and(|t| PSEUDO_FS.contains(&t)) {
            continue;
        }
        let (Some(blocks), Some(cap)) = (int(w[1]), int(w[4].trim_end_matches('%'))) else {
            out.unparsed("== df", "size or use is not a number");
            continue;
        };
        let m = idx(&mount);
        out.read(format!("fs[{m}].device"), Value::text(w[0]));
        if let Some(t) = fstype {
            out.read(format!("fs[{m}].type"), Value::Text(t));
        }
        out.read(format!("fs[{m}].size_bytes"), Value::Int(blocks.saturating_mul(1024)));
        out.read(format!("fs[{m}].use_percent"), Value::Int(cap));
    }
    zpool_lines(&s.lines("zpool"), out);
}

fn network(text: &str, out: &mut Out) {
    let s = sections(text, out);
    let mut current: Option<String> = None;
    let mut v4: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut v6: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut names = Vec::new();
    for raw in s.get("ifconfig").unwrap_or(&[]) {
        if raw.trim().is_empty() {
            continue;
        }
        if !raw.starts_with(char::is_whitespace) {
            // `em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500`
            let name = raw.split(':').next().unwrap_or("").trim();
            current = (!name.is_empty() && !name.starts_with("lo")).then(|| idx(name));
            if let Some(n) = &current {
                names.push(n.clone());
            }
            continue;
        }
        let Some(ifname) = &current else { continue };
        let w: Vec<&str> = raw.split_whitespace().collect();
        match w.as_slice() {
            ["inet", addr, "netmask", mask, ..] => {
                let prefix = mask.strip_prefix("0x").and_then(|m| u32::from_str_radix(m, 16).ok()).map(u32::count_ones);
                let a = match prefix {
                    Some(p) => format!("{addr}/{p}"),
                    None => addr.to_string(),
                };
                v4.entry(ifname.clone()).or_default().push(a);
            }
            ["inet6", addr, "prefixlen", len, ..] if !addr.starts_with("fe80") => {
                v6.entry(ifname.clone()).or_default().push(format!("{addr}/{len}"));
            }
            _ => {}
        }
    }
    if !names.is_empty() {
        out.read("net.interfaces", Value::List(sorted(names)));
    }
    for (i, l) in v4 {
        out.read(format!("net.iface[{i}].ipv4"), Value::List(sorted(l)));
    }
    for (i, l) in v6 {
        out.read(format!("net.iface[{i}].ipv6"), Value::List(sorted(l)));
    }
    let routes: Vec<String> = s
        .lines("route")
        .iter()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            match w.as_slice() {
                ["default", gw, _flags, ifname, ..] => Some(format!("{gw} ({ifname})")),
                _ => None,
            }
        })
        .collect();
    if !routes.is_empty() {
        out.read("net.route.default_ipv4", Value::List(routes));
    }
    resolv(&s.lines("resolv"), out);
}

fn listening(text: &str, out: &mut Out) {
    let s = sections(text, out);
    let mut ports: BTreeMap<(String, u16), Listen> = BTreeMap::new();
    for line in s.lines("sockstat") {
        // USER COMMAND PID FD PROTO LOCAL-ADDRESS FOREIGN-ADDRESS [...]
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.first() == Some(&"USER") {
            continue;
        }
        let Some(pi) = w.iter().position(|x| {
            let p = x.trim_end_matches(['4', '6']);
            (p == "tcp" || p == "udp") && x.len() <= 5
        }) else {
            out.unparsed("== sockstat", "a line without a tcp or udp protocol column");
            continue;
        };
        let (Some(local), Some(program)) = (w.get(pi + 1), w.get(1)) else {
            out.unparsed("== sockstat", "a line without a local address");
            continue;
        };
        let Some((addr, port)) = local.rsplit_once(':') else { continue };
        let Ok(port) = port.parse::<u16>() else {
            out.unparsed("== sockstat", "the local port is not a number");
            continue;
        };
        let proto = w[pi].trim_end_matches(['4', '6']).to_string();
        let addr = if addr == "*" { if w[pi].ends_with('6') { "::".to_string() } else { "0.0.0.0".to_string() } } else { addr.to_string() };
        let e = ports.entry((proto, port)).or_default();
        e.addresses.insert(addr);
        if *program != "?" {
            e.programs.insert(program.to_string());
        }
    }
    emit_listening(ports, out);
}

fn packages(text: &str, out: &mut Out) {
    let s = sections(text, out);
    if !package_lines("pkg", &s.lines("pkg"), out) {
        out.unparsed("(packages)", "pkg did not answer");
    }
}

fn services(text: &str, out: &mut Out) {
    let s = sections(text, out);
    for line in s.lines("enabled") {
        // `/etc/rc.d/sshd`, `/usr/local/etc/rc.d/nginx`
        let name = line.rsplit('/').next().unwrap_or(line);
        if !name.is_empty() {
            out.read(format!("svc[{}].enabled", idx(name)), Value::Bool(true));
        }
    }
}

fn accounts(text: &str, out: &mut Out) {
    let s = sections(text, out);
    match s.first("login-shells").and_then(int) {
        Some(n) => out.read("accounts.login_shell_count", Value::Int(n)),
        None => out.unparsed("== login-shells", "no count"),
    }
    for line in s.lines("admin-groups") {
        let w: Vec<&str> = line.split_whitespace().collect();
        match (w.first(), w.get(1).and_then(|n| int(n))) {
            (Some(group), Some(n)) => out.read(format!("accounts.group[{}].member_count", idx(group)), Value::Int(n)),
            _ => out.unparsed("== admin-groups", "expected a group name and a count"),
        }
    }
}

fn firewall(text: &str, out: &mut Out) {
    let s = sections(text, out);
    if s.has("modules") {
        let loaded: Vec<String> = s.lines("modules").into_iter().map(str::to_string).collect();
        out.read("firewall.loaded_modules", Value::List(if loaded.is_empty() { vec!["none".into()] } else { loaded }));
    }
}
