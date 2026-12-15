//! Windows collectors: PowerShell 5.1 or later, one JSON document per command (`ConvertTo-Json`). Written from
//! the documented properties of the CIM classes and cmdlets used; not yet run on a real Windows host.
//!
//! `ConvertTo-Json` turns a one-element array into a bare object and enums into numbers; the commands wrap lists in
//! `@(...)` and convert enums with `.ToString()`, and the parsers accept a bare object where a list is expected.

use std::collections::BTreeMap;

use serde_json::Value as J;

use super::linux::{emit_listening, Listen};
use super::util::{idx, sorted};
use super::{Collector, Out, Platform};
use crate::model::Value;

const K: usize = 1024;

fn c(id: &'static str, purpose: &'static str, command: &str, privileged: bool, timeout_secs: u32, max_output_bytes: usize, parser: fn(&str, &mut Out)) -> Collector {
    Collector { id, platform: Platform::Windows, purpose, command: command.to_string(), privileged, timeout_secs, max_output_bytes, parser }
}

const PRE: &str = "$ErrorActionPreference = 'SilentlyContinue'; ";

pub(super) fn collectors() -> Vec<Collector> {
    let cmd = |body: &str| format!("{PRE}{body}");
    vec![
        c(
            "windows.identity",
            "Reads the Windows edition and version, the computer name and domain, the virtualisation, the boot time and the time zone.",
            &cmd("$o = Get-CimInstance Win32_OperatingSystem; $c = Get-CimInstance Win32_ComputerSystem; [pscustomobject]@{ caption = $o.Caption; \
version = $o.Version; build = $o.BuildNumber; arch = $o.OSArchitecture; boot = $o.LastBootUpTime.ToUniversalTime().ToString('s'); name = $c.Name; \
domain = $c.Domain; part_of_domain = $c.PartOfDomain; manufacturer = $c.Manufacturer; model = $c.Model; hypervisor = $c.HypervisorPresent; \
timezone = (Get-TimeZone).Id } | ConvertTo-Json -Compress"),
            false,
            30,
            16 * K,
            identity,
        ),
        c(
            "windows.resources",
            "Reads the number of processors, the processor model, the memory and the local disks with their sizes and use.",
            &cmd("$c = Get-CimInstance Win32_ComputerSystem; [pscustomobject]@{ cpus = $c.NumberOfLogicalProcessors; memory = $c.TotalPhysicalMemory; \
cpu_model = @(Get-CimInstance Win32_Processor)[0].Name; disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { \
[pscustomobject]@{ id = $_.DeviceID; fs = $_.FileSystem; size = $_.Size; free = $_.FreeSpace } }) } | ConvertTo-Json -Depth 4 -Compress"),
            false,
            30,
            64 * K,
            resources,
        ),
        c(
            "windows.network",
            "Reads the IP addresses per interface, the default route and the DNS servers.",
            &cmd("[pscustomobject]@{ addresses = @(Get-NetIPAddress | ForEach-Object { [pscustomobject]@{ alias = $_.InterfaceAlias; address = $_.IPAddress; \
prefix = $_.PrefixLength; family = $_.AddressFamily.ToString() } }); routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | ForEach-Object { \
[pscustomobject]@{ next_hop = $_.NextHop; alias = $_.InterfaceAlias } }); dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | \
Where-Object { $_.ServerAddresses } | ForEach-Object { [pscustomobject]@{ alias = $_.InterfaceAlias; servers = @($_.ServerAddresses) } }) } | \
ConvertTo-Json -Depth 4 -Compress"),
            false,
            30,
            256 * K,
            network,
        ),
        c(
            "windows.listening",
            "Reads the listening TCP ports and UDP endpoints with the name of the owning process (never its command line).",
            &cmd("$p = @{}; Get-Process | ForEach-Object { $p[$_.Id] = $_.ProcessName }; [pscustomobject]@{ tcp = @(Get-NetTCPConnection -State Listen | \
ForEach-Object { [pscustomobject]@{ address = $_.LocalAddress; port = $_.LocalPort; process = $p[[int]$_.OwningProcess] } }); udp = @(Get-NetUDPEndpoint | \
ForEach-Object { [pscustomobject]@{ address = $_.LocalAddress; port = $_.LocalPort; process = $p[[int]$_.OwningProcess] } }) } | ConvertTo-Json -Depth 4 -Compress"),
            false,
            30,
            1024 * K,
            listening,
        ),
        c(
            "windows.software",
            "Counts the installed programs and reads the versions of notable ones (web servers, databases, container runtimes, the SSH server), from their display names only.",
            &cmd("$u = @(Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', \
'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | Where-Object { $_.DisplayName }); [pscustomobject]@{ count = $u.Count; \
programs = @($u | Where-Object { $_.DisplayName -match 'SQL Server|IIS|Apache|nginx|PostgreSQL|MySQL|MariaDB|Redis|Docker|OpenSSH|Java|Exchange|Veeam|Zabbix' } | \
ForEach-Object { [pscustomobject]@{ name = $_.DisplayName; version = $_.DisplayVersion } }) } | ConvertTo-Json -Depth 4 -Compress"),
            false,
            60,
            256 * K,
            software,
        ),
        c(
            "windows.features",
            "Reads the installed Windows Server roles and features (Windows Server only; needs an elevated administrator).",
            &cmd("if (Get-Command Get-WindowsFeature) { [pscustomobject]@{ features = @(Get-WindowsFeature | Where-Object { $_.Installed } | \
ForEach-Object { $_.Name }) } | ConvertTo-Json -Depth 3 -Compress } else { '{\"features\":null}' }"),
            true,
            120,
            128 * K,
            features,
        ),
        c(
            "windows.services",
            "Reads the names of the running services and of those that start automatically (not their command lines).",
            &cmd("[pscustomobject]@{ services = @(Get-Service | Where-Object { $_.Status -eq 'Running' -or $_.StartType -eq 'Automatic' } | ForEach-Object { \
[pscustomobject]@{ name = $_.Name; status = $_.Status.ToString(); start = $_.StartType.ToString() } }) } | ConvertTo-Json -Depth 4 -Compress"),
            false,
            30,
            512 * K,
            services,
        ),
        c(
            "windows.updates",
            "Counts the installed updates (hotfixes) and reads the date of the newest one.",
            &cmd("$h = @(Get-HotFix); [pscustomobject]@{ hotfix_count = $h.Count; newest = ($h | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | \
Select-Object -First 1 | ForEach-Object { $_.InstalledOn.ToString('yyyy-MM-dd') }) } | ConvertTo-Json -Compress"),
            false,
            60,
            16 * K,
            updates,
        ),
        c(
            "windows.accounts",
            "Counts the enabled local accounts and the members of the local Administrators group (counts only, no names).",
            &cmd("[pscustomobject]@{ enabled_users = @(Get-LocalUser | Where-Object { $_.Enabled }).Count; administrators = @(Get-LocalGroupMember -SID 'S-1-5-32-544').Count } | \
ConvertTo-Json -Compress"),
            false,
            30,
            4 * K,
            accounts,
        ),
        c(
            SSH_HOST_KEYS_COLLECTOR,
            "Asks the machine's own OpenSSH server for its public host keys (ssh-keyscan on the loopback address) and prints their SHA-256 fingerprints; no key file is opened.",
            &cmd("$k = @(); foreach ($l in @(& ssh-keyscan -T 5 127.0.0.1 2>$null)) { $p = \"$l\" -split '\\s+'; if ($p.Count -ge 3 -and -not $p[0].StartsWith('#')) { \
$d = [System.Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($p[2])); \
$k += [pscustomobject]@{ type = $p[1]; fingerprint = 'SHA256:' + [Convert]::ToBase64String($d).TrimEnd('=') } } }; [pscustomobject]@{ keys = @($k) } | ConvertTo-Json -Depth 3 -Compress"),
            false,
            30,
            4 * K,
            ssh_host_keys,
        ),
        c(
            "windows.access",
            "Reads the SSH, Remote Desktop, VNC, IIS and Windows Admin Center ports that the host's own configuration names (never a port guessed from a listening socket or a product).",
            &cmd(super::access::WINDOWS_BODY),
            false,
            45,
            32 * K,
            super::access::parse_windows,
        ),
        c(
            "windows.firewall",
            "Reads whether each Windows Firewall profile is enabled.",
            &cmd("[pscustomobject]@{ profiles = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ name = $_.Name; enabled = $_.Enabled.ToString() } }) } | \
ConvertTo-Json -Depth 3 -Compress"),
            false,
            30,
            4 * K,
            firewall,
        ),
    ]
}

/// The JSON document of an output; records why when there is none.
fn doc(text: &str, out: &mut Out) -> Option<J> {
    match serde_json::from_str::<J>(text.trim()) {
        Ok(v @ J::Object(_)) => Some(v),
        Ok(_) => {
            out.incomplete("the output is JSON but not an object");
            None
        }
        Err(_) => {
            out.incomplete("the output is not one JSON document: it was cut, interrupted or mixed with other text");
            None
        }
    }
}

/// A list, or a bare object standing for a one-element list (`ConvertTo-Json`), or nothing.
fn list(v: Option<&J>) -> Vec<&J> {
    match v {
        Some(J::Array(a)) => a.iter().collect(),
        Some(J::Null) | None => Vec::new(),
        Some(other) => vec![other],
    }
}

fn s(v: &J, k: &str) -> Option<String> {
    match v.get(k)? {
        J::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
        J::Number(n) => Some(n.to_string()),
        J::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn n(v: &J, k: &str) -> Option<i64> {
    match v.get(k)? {
        J::Number(x) => x.as_i64().or_else(|| x.as_u64().map(|u| i64::try_from(u).unwrap_or(i64::MAX))),
        J::String(x) => x.trim().parse().ok(),
        _ => None,
    }
}

fn b(v: &J, k: &str) -> Option<bool> {
    match v.get(k)? {
        J::Bool(x) => Some(*x),
        J::Number(x) => x.as_i64().map(|i| i == 1),
        J::String(x) => match x.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn identity(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    for (field, key) in [("caption", "os.release.name"), ("version", "os.release.version_id"), ("build", "os.build"), ("arch", "os.arch"), ("timezone", "time.zone")] {
        if let Some(v) = s(&d, field) {
            out.read(key, Value::Text(v));
        }
    }
    out.read("os.kernel.name", Value::text("Windows NT"));
    if let Some(boot) = s(&d, "boot") {
        out.read("host.boot_time", Value::Text(format!("{boot}Z")));
    }
    if let Some(name) = s(&d, "name") {
        out.read("host.name", Value::Text(name));
    }
    if b(&d, "part_of_domain") == Some(true) {
        if let Some(dom) = s(&d, "domain") {
            out.read("host.domain", Value::Text(dom));
        }
    }
    let vendor = s(&d, "manufacturer");
    let model = s(&d, "model");
    if let Some(v) = &vendor {
        out.read("hw.vendor", Value::text(v));
    }
    if let Some(m) = &model {
        out.read("hw.product", Value::text(m));
    }
    let both = format!("{} {}", vendor.unwrap_or_default(), model.unwrap_or_default()).to_ascii_lowercase();
    let guess = if both.contains("virtual machine") && both.contains("microsoft") {
        Some("microsoft")
    } else if both.contains("vmware") {
        Some("vmware")
    } else if both.contains("qemu") || both.contains("kvm") {
        Some("kvm")
    } else if both.contains("virtualbox") {
        Some("oracle")
    } else {
        None
    };
    match (guess, b(&d, "hypervisor")) {
        (Some(g), _) => out.unsure("virt.type", Value::text(g)),
        (None, Some(false)) => out.read("virt.type", Value::text("none")),
        // A hypervisor is present on a virtual machine and on a host with Hyper-V enabled alike.
        (None, Some(true)) => out.unsure("virt.type", Value::text("hypervisor present")),
        (None, None) => {}
    }
}

fn resources(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    if let Some(c) = n(&d, "cpus") {
        out.read("cpu.count", Value::Int(c));
    }
    if let Some(m) = n(&d, "memory") {
        out.read("mem.total_bytes", Value::Int(m));
    }
    if let Some(m) = s(&d, "cpu_model") {
        out.read("cpu.model", Value::Text(m));
    }
    for disk in list(d.get("disks")) {
        let Some(id) = s(disk, "id") else {
            out.unparsed("disks", "a disk without an identifier");
            continue;
        };
        let id = idx(&id);
        if let Some(fs) = s(disk, "fs") {
            out.read(format!("fs[{id}].type"), Value::Text(fs));
        }
        if let Some(size) = n(disk, "size") {
            out.read(format!("fs[{id}].size_bytes"), Value::Int(size));
            if let (Some(free), true) = (n(disk, "free"), size > 0) {
                out.read(format!("fs[{id}].use_percent"), Value::Int((size - free).max(0).saturating_mul(100) / size));
            }
        }
    }
}

fn network(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    let mut v4: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut v6: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for a in list(d.get("addresses")) {
        let (Some(alias), Some(addr)) = (s(a, "alias"), s(a, "address")) else {
            out.unparsed("addresses", "an address without an interface or a value");
            continue;
        };
        if alias.starts_with("Loopback") || addr == "127.0.0.1" || addr == "::1" || addr.starts_with("fe80") || addr.starts_with("169.254.") {
            continue;
        }
        let with_prefix = match n(a, "prefix") {
            Some(p) => format!("{addr}/{p}"),
            None => addr.clone(),
        };
        let family = s(a, "family").unwrap_or_default();
        let target = if family == "IPv6" || (family.is_empty() && addr.contains(':')) { &mut v6 } else { &mut v4 };
        target.entry(idx(&alias)).or_default().push(with_prefix);
    }
    let names: Vec<String> = v4.keys().chain(v6.keys()).cloned().collect();
    if !names.is_empty() {
        out.read("net.interfaces", Value::List(sorted(names)));
    }
    for (i, l) in v4 {
        out.read(format!("net.iface[{i}].ipv4"), Value::List(sorted(l)));
    }
    for (i, l) in v6 {
        out.read(format!("net.iface[{i}].ipv6"), Value::List(sorted(l)));
    }
    let routes: Vec<String> = list(d.get("routes")).into_iter().filter_map(|r| Some(format!("{} ({})", s(r, "next_hop")?, s(r, "alias")?))).collect();
    if !routes.is_empty() {
        out.read("net.route.default_ipv4", Value::List(sorted(routes)));
    }
    let mut servers = Vec::new();
    for entry in list(d.get("dns")) {
        for srv in list(entry.get("servers")) {
            if let J::String(x) = srv {
                servers.push(x.clone());
            }
        }
    }
    if !servers.is_empty() {
        out.read("net.dns.servers", Value::List(sorted(servers)));
    }
}

fn listening(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    let mut ports: BTreeMap<(String, u16), Listen> = BTreeMap::new();
    for proto in ["tcp", "udp"] {
        for e in list(d.get(proto)) {
            let (Some(addr), Some(port)) = (s(e, "address"), n(e, "port").and_then(|p| u16::try_from(p).ok())) else {
                out.unparsed(proto, "an endpoint without an address or a port");
                continue;
            };
            // UDP endpoints in the dynamic range are client sockets (DNS, discovery), not services.
            if proto == "udp" && port >= 49152 {
                continue;
            }
            let entry = ports.entry((proto.to_string(), port)).or_default();
            entry.addresses.insert(addr);
            if let Some(p) = s(e, "process") {
                entry.programs.insert(p);
            }
        }
    }
    emit_listening(ports, out);
}

fn software(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    if let Some(c) = n(&d, "count") {
        out.read("pkg.manager", Value::text("Windows installer registry"));
        out.read("pkg.count", Value::Int(c));
    }
    for p in list(d.get("programs")) {
        if let (Some(name), Some(version)) = (s(p, "name"), s(p, "version")) {
            out.read(format!("pkg.version[{}]", idx(&name)), Value::Text(version));
        }
    }
}

fn features(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    match d.get("features") {
        Some(J::Null) | None => out.unparsed("features", "Get-WindowsFeature is not available (not Windows Server)"),
        Some(v) => {
            let names: Vec<String> = list(Some(v)).into_iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
            out.read("windows.features", Value::List(sorted(names)));
        }
    }
}

/// Per-user services carry a random suffix per logon (`CDPUserSvc_4f3a1`): left out, they would change at every
/// run.
fn per_user_service(name: &str) -> bool {
    name.rsplit_once('_').is_some_and(|(_, suffix)| suffix.len() >= 4 && suffix.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn services(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    for svc in list(d.get("services")) {
        let Some(name) = s(svc, "name") else { continue };
        if per_user_service(&name) {
            continue;
        }
        let name = idx(&name);
        if let Some(st) = s(svc, "status") {
            out.read(format!("svc[{name}].state"), Value::Text(st.to_ascii_lowercase()));
        }
        if let Some(start) = s(svc, "start") {
            out.read(format!("svc[{name}].enabled"), Value::Bool(start == "Automatic"));
        }
    }
}

fn updates(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    if let Some(c) = n(&d, "hotfix_count") {
        out.read("updates.hotfix_count", Value::Int(c));
    }
    if let Some(newest) = s(&d, "newest") {
        out.read("updates.newest_hotfix", Value::Text(newest));
    }
}

fn accounts(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    if let Some(u) = n(&d, "enabled_users") {
        out.read("accounts.enabled_local_count", Value::Int(u));
    }
    match n(&d, "administrators") {
        // There is always at least one member; 0 means the cmdlet failed (a domain controller has no local groups).
        Some(0) => out.unsure("accounts.group[Administrators].member_count", Value::Int(0)),
        Some(a) => out.read("accounts.group[Administrators].member_count", Value::Int(a)),
        None => {}
    }
}

fn firewall(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    for p in list(d.get("profiles")) {
        if let (Some(name), Some(en)) = (s(p, "name"), b(p, "enabled")) {
            out.read(format!("firewall.profile[{}].enabled", idx(&name)), Value::Bool(en));
        }
    }
}

/// The collector that reads the SSH host-key fingerprints of a Windows machine from its own OpenSSH server.
pub const SSH_HOST_KEYS_COLLECTOR: &str = "windows.ssh_host_keys";

/// The fact key of those fingerprints: a list of `SHA256:<digest> (<ALGORITHM>)`, the form `ssh` prints and the
/// registry keeps. The registry matches them with the host key a connect over SSH saw.
pub const SSH_HOST_KEYS_KEY: &str = "ssh.host_keys";

fn ssh_host_keys(text: &str, out: &mut Out) {
    let Some(d) = doc(text, out) else { return };
    let mut keys = Vec::new();
    for k in list(d.get("keys")) {
        let (Some(kind), Some(fp)) = (s(k, "type"), s(k, "fingerprint")) else { continue };
        let algorithm = match kind.as_str() {
            "ssh-ed25519" => "ED25519",
            "ssh-rsa" => "RSA",
            "ssh-dss" => "DSA",
            t if t.starts_with("ecdsa-sha2-") => "ECDSA",
            t if t.starts_with("sk-") => "SK",
            _ => "unknown",
        };
        // Only the shape `ssh` prints: a value of another shape is not a fingerprint.
        if fp.starts_with("SHA256:") && fp.len() > 7 && fp.len() < 100 && fp.bytes().all(|b| b.is_ascii_graphic()) {
            keys.push(format!("{fp} ({algorithm})"));
        }
    }
    out.read(SSH_HOST_KEYS_KEY, Value::List(sorted(keys)));
}
