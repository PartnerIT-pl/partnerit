//! Linux collectors. They work in minimal installations and containers: where `ip`, `ss`, `systemctl` or
//! `hostname` are missing they read `/proc`, `/sys` and `/etc` instead (verified on Debian and Rocky Linux
//! containers, which have none of those tools).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::util::{
    ephemeral_udp, epoch_to_rfc3339, hex_ipv4_le, hex_ipv6, idx, int, kv_line, proc_net_address, sections, sorted, NOTABLE_PACKAGES,
};
use super::{Collector, Out, Platform};
use crate::model::Value;

const K: usize = 1024;

fn c(id: &'static str, purpose: &'static str, command: String, privileged: bool, timeout_secs: u32, max_output_bytes: usize, parser: fn(&str, &mut Out)) -> Collector {
    Collector { id, platform: Platform::Linux, purpose, command, privileged, timeout_secs, max_output_bytes, parser }
}

pub(super) fn collectors() -> Vec<Collector> {
    vec![
        c(
            "linux.identity",
            "Reads the operating system name and version, the kernel, the host name, the virtualisation, the boot time and the time zone.",
            "echo '== os-release'; cat /etc/os-release 2>/dev/null; echo '== uname'; uname -s -r -m; echo '== hostname'; uname -n; \
echo '== fqdn'; hostname -f 2>/dev/null; echo '== virt'; systemd-detect-virt 2>/dev/null; echo '== dmi'; \
cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null; echo '== container'; test -e /.dockerenv && echo docker; \
test -e /run/.containerenv && echo podman; echo '== btime'; grep '^btime' /proc/stat; echo '== timezone'; \
cat /etc/timezone 2>/dev/null || readlink /etc/localtime; echo '== end'"
                .into(),
            false,
            20,
            64 * K,
            identity,
        ),
        c(
            "linux.resources",
            "Reads the number of processors, the memory, the file systems with their sizes and use, the disks and the ZFS pools.",
            "echo '== nproc'; nproc; echo '== meminfo'; grep -E '^(MemTotal|SwapTotal):' /proc/meminfo; echo '== cpu'; \
grep -m1 '^model name' /proc/cpuinfo; echo '== df'; df -P -T -k 2>/dev/null; echo '== lsblk'; lsblk -b -d -n -o NAME,SIZE,TYPE 2>/dev/null; \
echo '== zpool'; zpool list -H -p -o name,size,alloc,free,health 2>/dev/null; echo '== end'"
                .into(),
            false,
            30,
            256 * K,
            resources,
        ),
        c(
            "linux.lvm",
            "Reads the LVM volume groups and logical volumes with their sizes (needs root).",
            "echo '== vgs'; vgs --noheadings --units b --nosuffix --separator '|' -o vg_name,vg_size,vg_free 2>/dev/null; echo '== lvs'; \
lvs --noheadings --units b --nosuffix --separator '|' -o lv_name,vg_name,lv_size 2>/dev/null; echo '== end'"
                .into(),
            true,
            30,
            256 * K,
            lvm,
        ),
        c(
            "linux.network",
            "Reads the network interfaces with their addresses, the default route and the DNS servers.",
            "echo '== ip-addr'; ip -o addr show 2>/dev/null; echo '== interfaces'; ls /sys/class/net; echo '== fib'; \
command -v ip >/dev/null 2>&1 || cat /proc/net/fib_trie 2>/dev/null; echo '== inet6'; cat /proc/net/if_inet6 2>/dev/null; \
echo '== route'; awk '$2 == \"00000000\"' /proc/net/route 2>/dev/null; echo '== resolv'; \
grep -E '^(nameserver|search|domain)[[:space:]]' /etc/resolv.conf 2>/dev/null; echo '== end'"
                .into(),
            false,
            20,
            1024 * K,
            network,
        ),
        c(
            "linux.listening",
            "Reads the listening TCP and UDP ports and, where visible without root, the name of the program that owns each (never its arguments).",
            "echo '== tcp'; awk '$4 == \"0A\"' /proc/net/tcp /proc/net/tcp6 2>/dev/null; echo '== udp'; \
awk '$4 == \"07\"' /proc/net/udp /proc/net/udp6 2>/dev/null; echo '== sockets'; \
find /proc/[0-9]*/fd -lname 'socket:*' -printf '%h %l\\n' 2>/dev/null; echo '== comm'; grep -H '' /proc/[0-9]*/comm 2>/dev/null; echo '== end'"
                .into(),
            false,
            30,
            2048 * K,
            listening,
        ),
        c(
            "linux.packages",
            "Reads the package manager, the number of installed packages and the versions of notable packages (web servers, databases, container runtimes, the SSH server).",
            format!(
                "re='^({re})$'; echo '== dpkg'; command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${{db:Status-Abbrev}}\\t${{Package}}\\t${{Version}}\\n' 2>/dev/null \
| awk -F'\\t' -v re=\"$re\" '$1 ~ /^ii/ {{n++; if ($2 ~ re) print \"pkg\\t\" $2 \"\\t\" $3}} END {{print \"count\\t\" n+0}}'; \
echo '== rpm'; command -v rpm >/dev/null 2>&1 && rpm -qa --qf '%{{NAME}}\\t%{{VERSION}}-%{{RELEASE}}\\n' 2>/dev/null \
| awk -F'\\t' -v re=\"$re\" '$1 != \"gpg-pubkey\" {{n++; if ($1 ~ re) print \"pkg\\t\" $1 \"\\t\" $2}} END {{print \"count\\t\" n+0}}'; \
echo '== apk'; command -v apk >/dev/null 2>&1 && apk info 2>/dev/null | awk 'END {{print \"count\\t\" NR}}'; \
echo '== pacman'; command -v pacman >/dev/null 2>&1 && pacman -Q 2>/dev/null \
| awk -v re=\"$re\" '{{n++; if ($1 ~ re) print \"pkg\\t\" $1 \"\\t\" $2}} END {{print \"count\\t\" n+0}}'; echo '== end'",
                re = NOTABLE_PACKAGES
            ),
            false,
            60,
            64 * K,
            packages,
        ),
        c(
            "linux.services",
            "Reads the names of the running and of the enabled systemd services (not their definitions).",
            "if test -d /run/systemd/system; then echo '== running'; systemctl list-units --type=service --state=running --no-legend --no-pager --plain 2>/dev/null; \
echo '== enabled'; systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager 2>/dev/null; else echo '== no-systemd'; fi; echo '== end'"
                .into(),
            false,
            30,
            512 * K,
            services,
        ),
        c(
            "linux.containers",
            "Reads the Docker and Podman containers as names, images and states, and the number of images (never their configuration or environment).",
            "if command -v docker >/dev/null 2>&1; then echo '== docker'; docker ps -a --format '{{.Names}}\\t{{.Image}}\\t{{.State}}' 2>&1 | head -n 500; \
echo '== docker-images'; docker images -q 2>&1 | head -n 5000 | wc -l; fi; if command -v podman >/dev/null 2>&1; then echo '== podman'; \
podman ps -a --format '{{.Names}}\\t{{.Image}}\\t{{.State}}' 2>&1 | head -n 500; echo '== podman-images'; podman images -q 2>&1 | head -n 5000 | wc -l; fi; \
echo '== end'"
                .into(),
            false,
            30,
            256 * K,
            containers,
        ),
        c(
            "linux.accounts",
            "Counts the accounts with a login shell and the members of the sudo, wheel and admin groups (counts only, no names).",
            "echo '== login-shells'; awk -F: '$7 ~ /(sh|fish)$/ {n++} END {print n+0}' /etc/passwd; \
echo '== admin-groups'; getent group sudo wheel admin 2>/dev/null | awk -F: '{print $1, ($4 == \"\" ? 0 : split($4, m, \",\"))}'; echo '== end'"
                .into(),
            false,
            20,
            4 * K,
            accounts,
        ),
        c(
            "linux.updates",
            "Counts the pending package updates from the local package cache (no download; the cache may be old).",
            "if command -v apt >/dev/null 2>&1; then echo '== apt'; LC_ALL=C apt list --upgradable 2>/dev/null | grep -c upgradable; \
elif command -v dnf >/dev/null 2>&1; then echo '== dnf'; LC_ALL=C dnf -q -C check-update 2>/dev/null | grep -c -E '^[[:alnum:]]'; fi; echo '== end'"
                .into(),
            false,
            60,
            4 * K,
            updates,
        ),
        c(
            "linux.access",
            "Reads the SSH, RDP, VNC and web panel ports that the host's own configuration files name (never a port guessed from a listening socket or a product).",
            super::access::posix_command(true),
            false,
            30,
            64 * K,
            super::access::parse_posix,
        ),
        c(
            "linux.firewall",
            "Reads which firewall tools are installed and which firewall services are active.",
            "echo '== tools'; for t in firewall-cmd ufw nft iptables; do command -v $t >/dev/null 2>&1 && echo $t; done; echo '== active'; \
test -d /run/systemd/system && systemctl is-active firewalld ufw nftables iptables 2>/dev/null; echo '== end'"
                .into(),
            false,
            20,
            4 * K,
            firewall,
        ),
        c(
            "linux.firewall-rules",
            "Counts the nftables and iptables rules (needs root).",
            "echo '== nft'; command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -c -E '(accept|drop|reject|jump|goto|return)$'; \
echo '== iptables'; command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -c '^-A'; echo '== end'"
                .into(),
            true,
            30,
            4 * K,
            firewall_rules,
        ),
    ]
}

/// os-release fields kept, as `os.release.<lower-case field>`.
const OS_RELEASE: &[&str] = &["NAME", "PRETTY_NAME", "ID", "ID_LIKE", "VERSION", "VERSION_ID", "VERSION_CODENAME", "PLATFORM_ID"];

fn identity(text: &str, out: &mut Out) {
    let s = sections(text, out);
    let mut any_release = false;
    for line in s.lines("os-release") {
        if let Some((k, v)) = kv_line(line) {
            if OS_RELEASE.contains(&k) {
                out.read(format!("os.release.{}", k.to_ascii_lowercase()), Value::Text(v));
                any_release = true;
            }
        }
    }
    if !any_release && s.has("os-release") {
        out.unparsed("== os-release", "no os-release fields (the file is missing or empty)");
    }
    match s.first("uname").map(|l| l.split_whitespace().collect::<Vec<_>>()) {
        Some(w) if w.len() == 3 => {
            out.read("os.kernel.name", Value::text(w[0]));
            out.read("os.kernel.release", Value::text(w[1]));
            out.read("os.arch", Value::text(w[2]));
        }
        Some(_) => out.unparsed("== uname", "expected three words: kernel name, release and machine"),
        None => {}
    }
    let name = s.first("hostname");
    if let Some(n) = name {
        out.read("host.name", Value::text(n));
    }
    if let Some(f) = s.first("fqdn") {
        if f.contains('.') && !f.contains(' ') && Some(f) != name {
            out.read("host.fqdn", Value::text(f));
        }
    }
    let virt = s.first("virt");
    let container = s.first("container");
    let dmi = s.lines("dmi");
    if let Some(v) = virt {
        out.read("virt.type", Value::text(v));
    } else if let Some(c) = container {
        out.read("virt.type", Value::text(c));
    } else if let Some(guess) = dmi_guess(&dmi) {
        out.unsure("virt.type", Value::text(guess));
    }
    if let Some(v) = dmi.first() {
        out.read("hw.vendor", Value::text(*v));
    }
    if let Some(p) = dmi.get(1) {
        out.read("hw.product", Value::text(*p));
    }
    if let Some(line) = s.first("btime") {
        match line.split_whitespace().nth(1).and_then(int).and_then(epoch_to_rfc3339) {
            Some(t) => out.read("host.boot_time", Value::Text(t)),
            None => out.unparsed("== btime", "no boot time in seconds"),
        }
    }
    if let Some(tz) = s.first("timezone") {
        let tz = tz.rsplit_once("zoneinfo/").map(|(_, z)| z).unwrap_or(tz);
        out.read("time.zone", Value::text(tz));
    }
}

/// A virtualisation guess from the DMI vendor and product, when `systemd-detect-virt` is missing.
fn dmi_guess(dmi: &[&str]) -> Option<&'static str> {
    let all = dmi.join(" ").to_ascii_lowercase();
    [("qemu", "qemu"), ("kvm", "kvm"), ("vmware", "vmware"), ("virtualbox", "oracle"), ("xen", "xen"), ("amazon ec2", "amazon"), ("google compute", "google")]
        .iter()
        .find(|(needle, _)| all.contains(needle))
        .map(|(_, v)| *v)
        .or_else(|| (all.contains("microsoft") && all.contains("virtual")).then_some("microsoft"))
}

/// File system types that describe no storage.
const PSEUDO_FS: &[&str] = &[
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "mqueue", "debugfs", "tracefs", "securityfs", "pstore", "bpf", "autofs",
    "hugetlbfs", "configfs", "fusectl", "efivarfs", "ramfs", "rpc_pipefs", "nsfs", "shm", "binfmt_misc", "fuse.gvfsd-fuse", "fuse.portal", "squashfs",
];

fn resources(text: &str, out: &mut Out) {
    let s = sections(text, out);
    if let Some(n) = s.first("nproc") {
        match int(n) {
            Some(n) => out.read("cpu.count", Value::Int(n)),
            None => out.unparsed("== nproc", "not a number"),
        }
    }
    for line in s.lines("meminfo") {
        let mut w = line.split_whitespace();
        let (Some(name), Some(n), unit) = (w.next(), w.next().and_then(int), w.next()) else { continue };
        let bytes = if unit == Some("kB") { n.saturating_mul(1024) } else { n };
        match name {
            "MemTotal:" => out.read("mem.total_bytes", Value::Int(bytes)),
            "SwapTotal:" => out.read("mem.swap_bytes", Value::Int(bytes)),
            _ => {}
        }
    }
    if let Some(line) = s.first("cpu") {
        if let Some((_, model)) = line.split_once(':') {
            out.read("cpu.model", Value::text(model.trim()));
        }
    }
    let df = s.lines("df");
    for line in df.iter().skip(1) {
        // Filesystem Type 1024-blocks Used Available Capacity Mounted-on; the mount point may hold spaces.
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.len() < 7 {
            out.unparsed("== df", "a line with fewer than seven columns");
            continue;
        }
        let (dev, fstype) = (w[0], w[1]);
        if PSEUDO_FS.contains(&fstype) {
            continue;
        }
        let mount = w[6..].join(" ");
        let (Some(blocks), Some(cap)) = (int(w[2]), int(w[5].trim_end_matches('%'))) else {
            out.unparsed("== df", "size or use is not a number");
            continue;
        };
        let m = idx(&mount);
        out.read(format!("fs[{m}].device"), Value::text(dev));
        out.read(format!("fs[{m}].type"), Value::text(fstype));
        out.read(format!("fs[{m}].size_bytes"), Value::Int(blocks.saturating_mul(1024)));
        out.read(format!("fs[{m}].use_percent"), Value::Int(cap));
    }
    for line in s.lines("lsblk") {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.len() != 3 {
            out.unparsed("== lsblk", "expected name, size and type");
            continue;
        }
        if w[2] != "disk" {
            continue;
        }
        if let Some(size) = int(w[1]) {
            out.read(format!("disk[{}].size_bytes", idx(w[0])), Value::Int(size));
        }
    }
    zpool_lines(&s.lines("zpool"), out);
}

/// `zpool list -H -p -o name,size,alloc,free,health` (Linux and FreeBSD).
pub(super) fn zpool_lines(lines: &[&str], out: &mut Out) {
    for line in lines {
        let w: Vec<&str> = line.split('\t').collect();
        if w.len() != 5 {
            out.unparsed("== zpool", "expected five tab-separated columns");
            continue;
        }
        let name = idx(w[0]);
        if let (Some(size), Some(alloc)) = (int(w[1]), int(w[2])) {
            out.read(format!("pool[{name}].size_bytes"), Value::Int(size));
            if size > 0 {
                out.read(format!("pool[{name}].use_percent"), Value::Int(alloc.saturating_mul(100) / size));
            }
        }
        out.read(format!("pool[{name}].health"), Value::text(w[4]));
    }
}

fn lvm(text: &str, out: &mut Out) {
    let s = sections(text, out);
    for line in s.lines("vgs") {
        let w: Vec<&str> = line.split('|').map(str::trim).collect();
        match (w.first(), w.get(1).and_then(|x| int(x)), w.get(2).and_then(|x| int(x))) {
            (Some(name), Some(size), Some(free)) => {
                out.read(format!("lvm.vg[{}].size_bytes", idx(name)), Value::Int(size));
                out.read(format!("lvm.vg[{}].free_bytes", idx(name)), Value::Int(free));
            }
            _ => out.unparsed("== vgs", "expected name|size|free"),
        }
    }
    for line in s.lines("lvs") {
        let w: Vec<&str> = line.split('|').map(str::trim).collect();
        match (w.first(), w.get(1), w.get(2).and_then(|x| int(x))) {
            (Some(lv), Some(vg), Some(size)) => out.read(format!("lvm.lv[{}/{}].size_bytes", idx(vg), idx(lv)), Value::Int(size)),
            _ => out.unparsed("== lvs", "expected lv|vg|size"),
        }
    }
}

fn network(text: &str, out: &mut Out) {
    let s = sections(text, out);
    let mut v4: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut v6: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let ip_lines = s.lines("ip-addr");
    for line in &ip_lines {
        // `2: eth0    inet 192.0.2.10/24 brd ... scope global eth0\       valid_lft ...`
        let w: Vec<&str> = line.split_whitespace().collect();
        let (Some(ifname), Some(family), Some(addr)) = (w.get(1), w.get(2), w.get(3)) else {
            out.unparsed("== ip-addr", "a line without interface, family and address");
            continue;
        };
        let ifname = idx(ifname.trim_end_matches(':').split('@').next().unwrap_or(ifname));
        if ifname == "lo" {
            continue;
        }
        let scope_global = !line.contains("scope link") && !line.contains("scope host");
        match *family {
            "inet" => v4.entry(ifname).or_default().push(addr.to_string()),
            "inet6" if scope_global => v6.entry(ifname).or_default().push(addr.to_string()),
            _ => {}
        }
    }
    let interfaces: Vec<String> = s.lines("interfaces").iter().flat_map(|l| l.split_whitespace()).filter(|n| *n != "lo").map(idx).collect();
    if !interfaces.is_empty() {
        out.read("net.interfaces", Value::List(sorted(interfaces)));
    }
    if ip_lines.is_empty() {
        // Without `ip`: the local IPv4 addresses from the routing trie (interface unknown), IPv6 per interface.
        let fib = s.lines("fib");
        let mut local = Vec::new();
        for pair in fib.windows(2) {
            if pair[1].starts_with("/32 host LOCAL") {
                if let Some(a) = pair[0].strip_prefix("|-- ") {
                    if !a.starts_with("127.") {
                        local.push(a.trim().to_string());
                    }
                }
            }
        }
        if !local.is_empty() {
            out.read("net.ipv4_addresses", Value::List(sorted(local)));
        }
        for line in s.lines("inet6") {
            let w: Vec<&str> = line.split_whitespace().collect();
            if w.len() != 6 {
                out.unparsed("== inet6", "expected six columns");
                continue;
            }
            let (Some(addr), Ok(prefix), scope, ifname) = (hex_ipv6(w[0]), u8::from_str_radix(w[2], 16), w[3], w[5]) else {
                out.unparsed("== inet6", "address or prefix not in hex");
                continue;
            };
            if scope == "00" && ifname != "lo" {
                v6.entry(idx(ifname)).or_default().push(format!("{addr}/{prefix}"));
            }
        }
    }
    for (ifname, list) in v4 {
        out.read(format!("net.iface[{ifname}].ipv4"), Value::List(sorted(list)));
    }
    for (ifname, list) in v6 {
        out.read(format!("net.iface[{ifname}].ipv6"), Value::List(sorted(list)));
    }
    let mut routes = Vec::new();
    for line in s.lines("route") {
        let w: Vec<&str> = line.split_whitespace().collect();
        match (w.first(), w.get(2).and_then(|g| hex_ipv4_le(g))) {
            (Some(ifname), Some(gw)) => routes.push(format!("{gw} ({ifname})")),
            _ => out.unparsed("== route", "expected interface, destination and gateway in hex"),
        }
    }
    if !routes.is_empty() {
        out.read("net.route.default_ipv4", Value::List(routes));
    }
    resolv(&s.lines("resolv"), out);
}

/// `nameserver`, `search` and `domain` lines of `resolv.conf`.
pub(super) fn resolv(lines: &[&str], out: &mut Out) {
    let (mut servers, mut search) = (Vec::new(), Vec::new());
    for line in lines {
        let mut w = line.split_whitespace();
        match w.next() {
            Some("nameserver") => servers.extend(w.next().map(str::to_string)),
            Some("search") | Some("domain") => search.extend(w.map(str::to_string)),
            _ => {}
        }
    }
    if !servers.is_empty() {
        out.read("net.dns.servers", Value::List(servers));
    }
    if !search.is_empty() {
        out.read("net.dns.search", Value::List(sorted(search)));
    }
}

/// One listening port as the store keys it: protocol and port, with every address and program name seen.
#[derive(Default)]
pub(super) struct Listen {
    pub addresses: BTreeSet<String>,
    pub programs: BTreeSet<String>,
}

pub(super) fn emit_listening(ports: BTreeMap<(String, u16), Listen>, out: &mut Out) {
    for ((proto, port), l) in ports {
        let base = format!("net.listen[{proto}/{port}]");
        out.read(format!("{base}.addresses"), Value::List(l.addresses.into_iter().collect()));
        if !l.programs.is_empty() {
            out.read(format!("{base}.process"), Value::List(l.programs.into_iter().collect()));
        }
    }
}

fn listening(text: &str, out: &mut Out) {
    let s = sections(text, out);
    // pid → program name, inode → pids.
    let mut comm: HashMap<&str, &str> = HashMap::new();
    for line in s.lines("comm") {
        // `/proc/123/comm:nginx`
        if let Some((path, name)) = line.split_once(":") {
            if let Some(pid) = path.strip_prefix("/proc/").and_then(|p| p.strip_suffix("/comm")) {
                comm.insert(pid, name.trim());
            }
        }
    }
    let mut owners: HashMap<&str, BTreeSet<String>> = HashMap::new();
    for line in s.lines("sockets") {
        // `/proc/123/fd socket:[4567]`
        let Some((dir, link)) = line.split_once(' ') else { continue };
        let (Some(pid), Some(inode)) = (dir.strip_prefix("/proc/").and_then(|p| p.strip_suffix("/fd")), link.strip_prefix("socket:[").and_then(|l| l.strip_suffix(']'))) else {
            continue;
        };
        if let Some(name) = comm.get(pid) {
            owners.entry(inode).or_default().insert(name.to_string());
        }
    }
    let mut ports: BTreeMap<(String, u16), Listen> = BTreeMap::new();
    for (section, proto) in [("tcp", "tcp"), ("udp", "udp")] {
        for line in s.lines(section) {
            let w: Vec<&str> = line.split_whitespace().collect();
            let (Some(local), Some(inode)) = (w.get(1).and_then(|a| proc_net_address(a)), w.get(9)) else {
                out.unparsed(format!("== {section}"), "a line without a local address and an inode");
                continue;
            };
            let (addr, port) = local;
            if proto == "udp" && ephemeral_udp(port) {
                continue;
            }
            // A loopback-only port is kept: its address says so.
            let entry = ports.entry((proto.to_string(), port)).or_default();
            entry.addresses.insert(addr);
            if let Some(names) = owners.get(inode) {
                entry.programs.extend(names.iter().cloned());
            }
        }
    }
    emit_listening(ports, out);
}

/// `pkg\t<name>\t<version>` and `count\t<n>` lines (Linux and FreeBSD).
pub(super) fn package_lines(manager: &str, lines: &[&str], out: &mut Out) -> bool {
    let mut seen = false;
    for line in lines {
        let w: Vec<&str> = line.split('\t').collect();
        match w.as_slice() {
            ["count", n] => {
                if let Some(n) = int(n) {
                    out.read("pkg.manager", Value::text(manager));
                    out.read("pkg.count", Value::Int(n));
                    seen = true;
                }
            }
            ["pkg", name, version] => out.read(format!("pkg.version[{}]", idx(name)), Value::text(*version)),
            _ => out.unparsed(format!("== {manager}"), "a line that is neither a count nor a package"),
        }
    }
    seen
}

fn packages(text: &str, out: &mut Out) {
    let s = sections(text, out);
    let mut found = false;
    for manager in ["dpkg", "rpm", "apk", "pacman"] {
        if !found {
            found = package_lines(manager, &s.lines(manager), out);
        }
    }
    if !found {
        out.unparsed("(packages)", "no known package manager answered (dpkg, rpm, apk, pacman)");
    }
}

/// Units that name a user (`user@1000.service`) or exist per login: left out.
fn per_user_unit(unit: &str) -> bool {
    unit.starts_with("user@") || unit.starts_with("user-runtime-dir@") || unit.starts_with("session-")
}

fn services(text: &str, out: &mut Out) {
    let s = sections(text, out);
    if s.has("no-systemd") {
        out.unparsed("(services)", "no systemd on this host: services are not listed");
        return;
    }
    for line in s.lines("running") {
        if let Some(unit) = line.split_whitespace().next().filter(|u| u.ends_with(".service") && !per_user_unit(u)) {
            out.read(format!("svc[{}].state", idx(unit)), Value::text("running"));
        }
    }
    for line in s.lines("enabled") {
        if let Some(unit) = line.split_whitespace().next().filter(|u| u.ends_with(".service") && !per_user_unit(u)) {
            out.read(format!("svc[{}].enabled", idx(unit)), Value::Bool(true));
        }
    }
}

fn containers(text: &str, out: &mut Out) {
    let s = sections(text, out);
    let mut tools = Vec::new();
    for tool in ["docker", "podman"] {
        let Some(lines) = s.get(tool) else { continue };
        tools.push(tool.to_string());
        for line in lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
            let w: Vec<&str> = line.split('\t').collect();
            if w.len() != 3 {
                // `permission denied while trying to connect to the Docker daemon socket`, `Cannot connect ...`
                out.incomplete(format!("{tool} did not list its containers (no access to its daemon or an unexpected answer)"));
                break;
            }
            let name = idx(w[0]);
            out.read(format!("container[{name}].image"), Value::text(w[1]));
            out.read(format!("container[{name}].state"), Value::text(w[2]));
            out.read(format!("container[{name}].tool"), Value::text(tool));
        }
        match s.first(&format!("{tool}-images")).and_then(int) {
            Some(n) => out.read(format!("container.{tool}.image_count"), Value::Int(n)),
            None => out.unparsed(format!("== {tool}-images"), "no image count"),
        }
    }
    if tools.is_empty() {
        out.unparsed("(containers)", "neither docker nor podman is installed");
    } else {
        out.read("container.tools", Value::List(tools));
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

fn updates(text: &str, out: &mut Out) {
    let s = sections(text, out);
    for source in ["apt", "dnf"] {
        if let Some(n) = s.first(source).and_then(int) {
            // From the local cache, which may be old: to be confirmed.
            out.unsure("updates.pending_count", Value::Int(n));
            out.read("updates.source", Value::Text(format!("{source} cache")));
            return;
        }
    }
    out.unparsed("(updates)", "neither apt nor dnf is available");
}

fn firewall(text: &str, out: &mut Out) {
    let s = sections(text, out);
    if s.has("tools") {
        let tools: Vec<String> = s.lines("tools").into_iter().map(str::to_string).collect();
        out.read("firewall.tools", Value::List(if tools.is_empty() { vec!["none".into()] } else { tools }));
    }
    let states = s.lines("active");
    if states.is_empty() {
        out.unparsed("== active", "no systemd: the state of firewall services is unknown");
        return;
    }
    let units = ["firewalld", "ufw", "nftables", "iptables"];
    if states.len() != units.len() {
        out.unparsed("== active", "expected one state per firewall service");
        return;
    }
    let active: Vec<String> = units.iter().zip(&states).filter(|(_, st)| **st == "active").map(|(u, _)| u.to_string()).collect();
    out.read("firewall.active_services", Value::List(if active.is_empty() { vec!["none".into()] } else { active }));
}

fn firewall_rules(text: &str, out: &mut Out) {
    let s = sections(text, out);
    if let Some(n) = s.first("nft").and_then(int) {
        // Counted by the rule's last word: an estimate.
        out.unsure("firewall.nft_rule_count", Value::Int(n));
    }
    if let Some(n) = s.first("iptables").and_then(int) {
        out.read("firewall.iptables_rule_count", Value::Int(n));
    }
}
