//! The configuration collectors `linux.access`, `freebsd.access` and `windows.access` (design `direct-connect.md`,
//! section 3.3): how the host itself says it can be reached. They write facts of the family
//! `access.<protocol>[<id>].<field>` (section 3.1) with the basis `read`.
//!
//! The rule (owner's decision 13 of 2026-12-15): a fact is written only for a port that the host's own configuration
//! names. A listening port (`net.listen`), a product name or a product's default port is never a source: an `sshd`
//! without a `Port` line, a Cockpit without a `ListenStream` override, a Proxmox VE and the like give no entry. A
//! remote desktop that the configuration turns off gives none either.
//!
//! This module only produces facts under the documented keys. The check of the family (allowed fields, value types,
//! id rule, secrets) belongs to the knowledge base's access module and runs when the facts are stored.
//!
//! Ids of entries: the port (`access.ssh[2222]`), prefixed by a slug of the listen address when the configuration binds
//! to one address (`access.ssh[10-0-5-7-22]`); a web entry takes the product (`access.web[cockpit]`), an IIS binding
//! `iis-<scheme>-<port>`. The address of a loopback binding is written as it is (`127.0.0.1`): the entry is
//! reachable only on the host. The URL of a web entry carries the host's own name when the configuration binds to
//! all addresses; the reader substitutes the address the host is known at.
//!
//! Deliberately not read, because the source can hold secrets or is not readable without the account's own files:
//! unit definitions of `x11vnc` (its arguments can contain `-passwd`), the per-user `~/.vnc/config`, `ultravnc.ini`
//! (it holds the password), and the `Include`s of an `Include`d `sshd_config` file (one level is followed).

use std::collections::BTreeSet;

use serde_json::Value as J;

use super::util::{int, sections, Sections};
use super::Out;
use crate::model::Value;

// ---- the shell side (Linux and FreeBSD)

/// `rd <file> <regex>`: prints `# file <path>` and the lines of the file that match, or `# unreadable <path>` when the
/// file exists and cannot be read. Only the matching directive lines leave the host, never the whole file.
const RD: &str = "rd() { if [ -r \"$1\" ]; then echo \"# file $1\"; grep -E -i \"$2\" \"$1\"; elif [ -e \"$1\" ]; then echo \"# unreadable $1\"; fi; }; ";

const SSH_RE: &str = "^[[:space:]]*(Port|ListenAddress|Match)([[:space:]]|=)";

/// The `sshd_config` section: the main file and the files its `Include` lines name (one level, globs expanded by
/// the shell, relative names under `/etc/ssh`).
fn sshd_section() -> String {
    format!(
        "echo '== sshd'; sre='{SSH_RE}'; rd /etc/ssh/sshd_config \"$sre\"; \
for g in $(sed -n -E 's/^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]=]+//p' /etc/ssh/sshd_config 2>/dev/null); do \
case \"$g\" in /*) ;; *) g=/etc/ssh/$g;; esac; for f in $g; do [ -f \"$f\" ] && rd \"$f\" \"$sre\"; done; done; "
    )
}

/// The command of `linux.access` and `freebsd.access`; `linux` adds the systemd sockets, TigerVNC and Cockpit.
pub(super) fn posix_command(linux: bool) -> String {
    let (xrdp, webmin, hostname) = if linux {
        ("/etc/xrdp/xrdp.ini", "/etc/webmin/miniserv.conf", "uname -n")
    } else {
        ("/usr/local/etc/xrdp/xrdp.ini", "/usr/local/etc/webmin/miniserv.conf", "hostname")
    };
    let mut c = String::from(RD);
    c.push_str(&format!("echo '== host'; {hostname}; "));
    c.push_str(&sshd_section());
    if linux {
        c.push_str(
            "echo '== ssh-socket'; lre='^[[:space:]]*ListenStream[[:space:]]*='; for u in ssh sshd; do \
systemctl is-active --quiet $u.socket 2>/dev/null && { echo \"# unit $u\"; rd /etc/systemd/system/$u.socket \"$lre\"; \
for f in /etc/systemd/system/$u.socket.d/*.conf; do [ -f \"$f\" ] && rd \"$f\" \"$lre\"; done; }; done; ",
        );
    }
    c.push_str(&format!("echo '== xrdp'; rd {xrdp} '^\\[|^[[:space:]]*(port|address)[[:space:]]*='; "));
    if linux {
        c.push_str(
            "echo '== vnc-users'; rd /etc/tigervnc/vncserver.users '^[[:space:]]*:[0-9]+[[:space:]]*='; echo '== vnc-config'; \
for f in /etc/tigervnc/vncserver-config-defaults /etc/tigervnc/vncserver-config-mandatory; do rd $f '^[[:space:]]*-?(rfbport|localhost)([[:space:]]|=|$)'; done; \
echo '== cockpit'; rd /etc/systemd/system/cockpit.socket \"$lre\"; for f in /etc/systemd/system/cockpit.socket.d/*.conf; do [ -f \"$f\" ] && rd \"$f\" \"$lre\"; done; ",
        );
    }
    c.push_str(&format!("echo '== webmin'; rd {webmin} '^(port|ssl|bind)='; echo '== end'"));
    c
}

// ---- helpers

fn wildcard(a: &str) -> bool {
    matches!(a.trim_matches(['[', ']']), "" | "*" | "0.0.0.0" | "::" | "." | "0")
}

/// A lowercase slug for an id: letters and digits, other runs become one `-`, at most `max` characters.
fn slug(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(max);
    out.trim_matches('-').to_string()
}

fn entry_id(addr: Option<&str>, port: u16) -> String {
    match addr {
        Some(a) => {
            let s = slug(a, 32 - 1 - port.to_string().len());
            if s.is_empty() {
                port.to_string()
            } else {
                format!("{s}-{port}")
            }
        }
        None => port.to_string(),
    }
}

fn port_of(s: &str) -> Option<u16> {
    int(s).and_then(|n| u16::try_from(n).ok()).filter(|p| *p > 0)
}

/// `host:port`, `[v6]:port` or a bare host.
fn split_listen(s: &str) -> (Option<String>, Option<u16>) {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            return (Some(h.to_string()), tail.strip_prefix(':').and_then(port_of));
        }
    }
    if s.matches(':').count() == 1 {
        if let Some((h, p)) = s.split_once(':') {
            return (Some(h.to_string()), port_of(p));
        }
    }
    (Some(s.to_string()), None)
}

fn fact(out: &mut Out, protocol: &str, id: &str, field: &str, v: Value, unsure: bool) {
    let key = format!("access.{protocol}[{id}].{field}");
    if unsure {
        out.unsure(key, v);
    } else {
        out.read(key, v);
    }
}

/// An entry with a port and, for a binding to one address, that address. A service binds to addresses: a name in that place
/// can be another machine's, and only the host says it, so the person confirms it before it is used.
fn emit_port_entry(out: &mut Out, protocol: &str, addr: Option<&str>, port: u16, unsure: bool) {
    let unsure = unsure || addr.is_some_and(|a| a != "localhost" && a.split('%').next().is_none_or(|a| a.parse::<std::net::IpAddr>().is_err()));
    let id = entry_id(addr, port);
    fact(out, protocol, &id, "port", Value::Int(i64::from(port)), unsure);
    if let Some(a) = addr {
        fact(out, protocol, &id, "address", Value::text(a), unsure);
    }
}

fn hostname_ok(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && (h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) || h.contains(':'))
}

fn emit_web(out: &mut Out, id: &str, product: &str, scheme: &str, host: &str, port: u16) {
    let bracket = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    fact(out, "web", id, "url", Value::text(format!("{scheme}://{bracket}:{port}")), false);
    fact(out, "web", id, "product", Value::text(product), false);
}

/// A file that exists and cannot be read makes the run incomplete: the entry may exist.
fn unreadable(s: &Sections, names: &[&str], out: &mut Out) {
    for n in names {
        for l in s.lines(n) {
            if let Some(p) = l.strip_prefix("# unreadable ") {
                out.incomplete(format!("{p} exists but cannot be read by this account"));
            }
        }
    }
}

// ---- SSH

/// The `Port` and `ListenAddress` directives of `sshd_config` lines: all values accumulate; after a `Match` line the
/// rest of its file is ignored. Returns the entries as (address, port).
fn sshd_entries(lines: &[&str]) -> Vec<(Option<String>, u16)> {
    let mut ports: Vec<u16> = Vec::new();
    let mut listens: Vec<(String, Option<u16>)> = Vec::new();
    let mut matched = false;
    for line in lines {
        let l = line.trim();
        if l.starts_with("# file ") {
            matched = false;
            continue;
        }
        if l.starts_with('#') || matched {
            continue;
        }
        let mut it = l.split(|c: char| c.is_whitespace() || c == '=').filter(|t| !t.is_empty());
        let (Some(kw), arg) = (it.next(), it.next()) else { continue };
        match (kw.to_ascii_lowercase().as_str(), arg) {
            ("match", _) => matched = true,
            ("port", Some(a)) => ports.extend(port_of(a)),
            ("listenaddress", Some(a)) => {
                if let (Some(h), p) = split_listen(a) {
                    listens.push((h, p));
                }
            }
            _ => {}
        }
    }
    entries_from(&ports, &listens)
}

/// Most entries of one service on one host. A configuration has a handful; every address applies to every port, so without a
/// bound a short text of a host would give millions.
const MAX_ENTRIES: usize = 32;

/// The first entries of a service, and the run is incomplete when there were more.
fn bounded(service: &str, entries: impl IntoIterator<Item = (Option<String>, u16)>, out: &mut Out) -> Vec<(Option<String>, u16)> {
    let mut e = entries.into_iter().filter(|(a, _)| a.as_ref().is_none_or(|a| a.len() <= 253));
    let first: Vec<_> = e.by_ref().take(MAX_ENTRIES).collect();
    if e.next().is_some() {
        out.incomplete(format!("more than {MAX_ENTRIES} addresses and ports of {service}: only the first are kept"));
    }
    first
}

/// Combines the configured ports with the listen addresses: an address without a port applies to every configured
/// port; a wildcard address (or none) gives an entry without an address. No port named: no entry for it.
///
/// Never more than one over [`MAX_ENTRIES`] of each kind are combined, so [`bounded`] still sees that there were more.
fn entries_from(ports: &[u16], listens: &[(String, Option<u16>)]) -> Vec<(Option<String>, u16)> {
    let mut set: BTreeSet<(Option<String>, u16)> = BTreeSet::new();
    let ports: Vec<u16> = ports.iter().copied().collect::<BTreeSet<_>>().into_iter().take(MAX_ENTRIES + 1).collect();
    let any_wild = listens.iter().any(|(a, p)| p.is_none() && wildcard(a));
    if listens.is_empty() || any_wild {
        set.extend(ports.iter().map(|p| (None, *p)));
    }
    for (a, p) in listens {
        if set.len() > MAX_ENTRIES {
            break;
        }
        let addr = (!wildcard(a)).then(|| a.trim_matches(['[', ']']).to_string());
        match p {
            Some(p) => {
                set.insert((addr, *p));
            }
            None if addr.is_some() => set.extend(ports.iter().map(|p| (addr.clone(), *p))),
            None => {}
        }
    }
    set.into_iter().collect()
}

/// The `ListenStream` values of a socket unit's files: the unit's own file in `/etc/systemd/system` replaces the
/// vendor one, drop-ins add, an empty `ListenStream=` resets the list. Groups start at `# unit <name>` headers (the
/// result is the union of the groups). Paths and other socket families are skipped.
fn listen_streams(lines: &[&str]) -> Vec<(Option<String>, u16)> {
    let mut all: BTreeSet<(Option<String>, u16)> = BTreeSet::new();
    let mut cur: Vec<(String, u16)> = Vec::new();
    for line in lines {
        let l = line.trim();
        if l.starts_with("# unit ") {
            flush_streams(&mut cur, &mut all);
        } else if let Some(p) = l.strip_prefix("# file ") {
            if p.ends_with(".socket") {
                cur.clear();
            }
        } else if let Some((k, v)) = l.split_once('=') {
            if !k.trim().eq_ignore_ascii_case("listenstream") {
                continue;
            }
            let v = v.trim();
            if v.is_empty() {
                cur.clear();
            } else if !v.starts_with('/') && !v.starts_with('@') && !v.contains("://") {
                match split_listen(v) {
                    (Some(a), Some(p)) => cur.push((a, p)),
                    (Some(a), None) => {
                        if let Some(p) = port_of(&a) {
                            cur.push((String::new(), p));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    flush_streams(&mut cur, &mut all);
    all.into_iter().collect()
}

fn flush_streams(cur: &mut Vec<(String, u16)>, all: &mut BTreeSet<(Option<String>, u16)>) {
    for (a, p) in cur.drain(..) {
        all.insert(((!wildcard(&a)).then(|| a.trim_matches(['[', ']']).to_string()), p));
    }
}

fn emit_ssh(sshd: &[&str], socket: Option<&[&str]>, out: &mut Out) {
    let from_socket = socket.map(listen_streams).unwrap_or_default();
    let socket_active = socket.is_some_and(|s| s.iter().any(|l| l.trim().starts_with("# unit ")));
    if !from_socket.is_empty() {
        // Socket activation decides the port; `Port` of the file is not used then.
        for (a, p) in bounded("sshd", from_socket, out) {
            emit_port_entry(out, "ssh", a.as_deref(), p, false);
        }
        return;
    }
    // An active socket unit without an override takes its port from the vendor unit, which is not read: the
    // file's `Port` may not be the one in use, so it is to be confirmed.
    for (a, p) in bounded("sshd", sshd_entries(sshd), out) {
        emit_port_entry(out, "ssh", a.as_deref(), p, socket_active);
    }
}

// ---- RDP (xrdp)

fn emit_xrdp(lines: &[&str], out: &mut Out) {
    let mut in_globals = false;
    let mut address: Option<String> = None;
    let mut tokens: Vec<String> = Vec::new();
    for l in lines {
        let l = l.trim();
        if l.starts_with("# ") {
            in_globals = false;
        } else if l.starts_with('[') {
            in_globals = l.eq_ignore_ascii_case("[globals]");
        } else if in_globals {
            if let Some((k, v)) = l.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "port" => tokens.extend(v.split_whitespace().map(str::to_string)),
                    "address" => address = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
    }
    let mut set: BTreeSet<(Option<String>, u16)> = BTreeSet::new();
    for t in tokens {
        let (addr, port) = if let Some(rest) = t.strip_prefix("tcp://").or_else(|| t.strip_prefix("tcp6://")) {
            // `tcp://.:3389`, `tcp6://[::]:3389`, `tcp://127.0.0.1:3389`
            match rest.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), port_of(p)),
                None => (String::new(), None),
            }
        } else if t.contains("://") || t.starts_with('/') {
            continue; // vsock, a local socket
        } else {
            (address.clone().unwrap_or_default(), port_of(&t))
        };
        if let Some(p) = port {
            set.insert(((!wildcard(&addr)).then(|| addr.trim_matches(['[', ']']).to_string()), p));
        }
    }
    for (a, p) in bounded("xrdp", set, out) {
        emit_port_entry(out, "rdp", a.as_deref(), p, false);
    }
}

// ---- VNC (TigerVNC)

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "" | "1" | "yes" | "true" | "on")
}

fn emit_tigervnc(users: &[&str], config: &[&str], out: &mut Out) {
    let mut displays: BTreeSet<i64> = BTreeSet::new();
    for l in users {
        if let Some(n) = l.trim().strip_prefix(':').and_then(|r| r.split_once('=')).and_then(|(d, _)| int(d)).filter(|n| (0..=59635).contains(n)) {
            displays.insert(n);
        }
    }
    let (mut rfbport, mut localhost) = (None, false);
    for l in config {
        let l = l.trim();
        if l.starts_with('#') {
            continue;
        }
        let l = l.trim_start_matches('-');
        let (k, v) = l.split_once(['=', ' ']).unwrap_or((l, ""));
        match k.trim().to_ascii_lowercase().as_str() {
            "rfbport" => rfbport = port_of(v.trim()).or(rfbport),
            "localhost" => localhost = truthy(v),
            _ => {}
        }
    }
    let single = displays.len() == 1;
    if displays.len() > MAX_ENTRIES {
        out.incomplete(format!("more than {MAX_ENTRIES} VNC displays: only the first are kept"));
    }
    for d in displays.iter().take(MAX_ENTRIES) {
        let port = rfbport.filter(|_| single);
        let id = port.map_or_else(|| (5900 + d).to_string(), |p| p.to_string());
        fact(out, "vnc", &id, "display", Value::Int(*d), false);
        if let Some(p) = port {
            fact(out, "vnc", &id, "port", Value::Int(i64::from(p)), false);
        }
        if localhost {
            // Loopback only: reachable on the host itself; the person adds the way in.
            fact(out, "vnc", &id, "address", Value::text("127.0.0.1"), false);
        }
    }
}

// ---- web panels

fn emit_cockpit(lines: &[&str], host: &str, out: &mut Out) {
    for (i, (a, p)) in bounded("cockpit", listen_streams(lines), out).iter().enumerate() {
        let id = if i == 0 { "cockpit".to_string() } else { format!("cockpit-{p}") };
        let h = a.as_deref().unwrap_or(host);
        if hostname_ok(h) {
            // Cockpit answers HTTPS (plain HTTP is redirected).
            emit_web(out, &id, "Cockpit", "https", h, *p);
        } else {
            out.unparsed("== cockpit", "no usable host name for the URL");
        }
    }
}

fn emit_webmin(lines: &[&str], host: &str, out: &mut Out) {
    let (mut port, mut ssl, mut bind) = (None, false, None);
    for l in lines {
        if let Some((k, v)) = l.trim().split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "port" => port = port_of(v.trim()).or(port),
                "ssl" => ssl = v.trim() == "1",
                "bind" => bind = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let Some(port) = port else { return };
    let h = bind.filter(|b| !wildcard(b)).unwrap_or_else(|| host.to_string());
    if hostname_ok(&h) {
        emit_web(out, "webmin", "Webmin", if ssl { "https" } else { "http" }, &h, port);
    } else {
        out.unparsed("== webmin", "no usable host name for the URL");
    }
}

// ---- parser of the two POSIX collectors

pub(super) fn parse_posix(text: &str, out: &mut Out) {
    let s = sections(text, out);
    unreadable(&s, &["sshd", "ssh-socket", "xrdp", "vnc-users", "vnc-config", "cockpit", "webmin"], out);
    let host = s.first("host").unwrap_or("").to_string();
    let sshd = s.lines("sshd");
    let socket = s.has("ssh-socket").then(|| s.lines("ssh-socket"));
    emit_ssh(&sshd, socket.as_deref(), out);
    emit_xrdp(&s.lines("xrdp"), out);
    emit_tigervnc(&s.lines("vnc-users"), &s.lines("vnc-config"), out);
    emit_cockpit(&s.lines("cockpit"), &host, out);
    emit_webmin(&s.lines("webmin"), &host, out);
}

// ---- Windows

/// The command of `windows.access` (after the common preamble): one JSON document.
pub(super) const WINDOWS_BODY: &str = r#"$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; $rp = Get-ItemProperty -Path "$ts\WinStations\RDP-Tcp" -Name PortNumber; $dn = Get-ItemProperty -Path $ts -Name fDenyTSConnections; $sf = Join-Path $env:ProgramData 'ssh\sshd_config'; $sl = @(); if (Test-Path $sf) { $sl = @([IO.File]::ReadAllLines($sf) | Where-Object { $_ -match '^\s*(Port|ListenAddress|Match)[\s=]' }) }; $vnc = @(); foreach ($v in @(@('TightVNC', 'HKLM:\SOFTWARE\TightVNC\Server'), @('RealVNC', 'HKLM:\SOFTWARE\RealVNC\vncserver'))) { $r = Get-ItemProperty -Path $v[1] -Name RfbPort; if ($r) { $a = Get-ItemProperty -Path $v[1] -Name AcceptRfbConnections; $l = Get-ItemProperty -Path $v[1] -Name LoopbackOnly; $vnc += [pscustomobject]@{ product = $v[0]; port = $r.RfbPort; accept = $a.AcceptRfbConnections; loopback = $l.LoopbackOnly } } }; $iis = @(); $ie = $false; if (Get-Module -ListAvailable WebAdministration) { try { Import-Module WebAdministration -ErrorAction Stop; $iis = @(Get-WebBinding -ErrorAction Stop | Where-Object { $_.protocol -in 'http', 'https' } | ForEach-Object { [pscustomobject]@{ protocol = $_.protocol; binding = $_.bindingInformation } }) } catch { $ie = $true } }; $wp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\ServerManagementGateway' -Name SmePort; [pscustomobject]@{ computer = $env:COMPUTERNAME; rdp_port = $rp.PortNumber; rdp_deny = $dn.fDenyTSConnections; sshd_lines = @($sl); vnc = @($vnc); iis = @($iis); iis_error = $ie; wac_port = $wp.SmePort } | ConvertTo-Json -Depth 4 -Compress"#;

fn jlist<'a>(d: &'a J, k: &str) -> Vec<&'a J> {
    match d.get(k) {
        Some(J::Array(a)) => a.iter().collect(),
        Some(v @ (J::Object(_) | J::String(_))) => vec![v],
        _ => Vec::new(),
    }
}

fn jport(v: Option<&J>) -> Option<u16> {
    v.and_then(J::as_i64).and_then(|n| u16::try_from(n).ok()).filter(|p| *p > 0)
}

pub(super) fn parse_windows(text: &str, out: &mut Out) {
    let d = match serde_json::from_str::<J>(text.trim()) {
        Ok(d @ J::Object(_)) => d,
        _ => {
            out.incomplete("the output is not one JSON document: it was cut, interrupted or mixed with other text");
            return;
        }
    };
    let computer = d.get("computer").and_then(J::as_str).unwrap_or("").to_string();
    // SSH: the OpenSSH server's file; its `Include` lines are not followed.
    let lines: Vec<String> = jlist(&d, "sshd_lines").iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    for (a, p) in bounded("sshd", sshd_entries(&refs), out) {
        emit_port_entry(out, "ssh", a.as_deref(), p, false);
    }
    // RDP: on only when `fDenyTSConnections` is 0.
    if d.get("rdp_deny").and_then(J::as_i64) == Some(0) {
        if let Some(p) = jport(d.get("rdp_port")) {
            emit_port_entry(out, "rdp", None, p, false);
        }
    }
    // VNC servers whose settings name a port.
    for v in jlist(&d, "vnc") {
        let Some(p) = jport(v.get("port")) else { continue };
        if v.get("accept").and_then(J::as_i64) == Some(0) {
            continue;
        }
        let loopback = v.get("loopback").and_then(J::as_i64).is_some_and(|n| n != 0);
        emit_port_entry(out, "vnc", loopback.then_some("127.0.0.1"), p, false);
    }
    // IIS bindings (`ip:port:host header`).
    if d.get("iis_error").and_then(J::as_bool) == Some(true) {
        out.incomplete("the IIS bindings could not be read by this account (an administrator is needed)");
    }
    let mut seen = BTreeSet::new();
    for b in jlist(&d, "iis") {
        let (Some(proto), Some(info)) = (b.get("protocol").and_then(J::as_str), b.get("binding").and_then(J::as_str)) else { continue };
        let parts: Vec<&str> = info.splitn(3, ':').collect();
        let [ip, port, header] = parts.as_slice() else { continue };
        let Some(port) = port_of(port) else { continue };
        let host = if !header.is_empty() {
            header.to_string()
        } else if !wildcard(ip) {
            ip.trim_matches(['[', ']']).to_string()
        } else {
            computer.clone()
        };
        if !hostname_ok(&host) {
            out.unparsed("iis", "a binding without a usable host name");
            continue;
        }
        let proto = proto.to_ascii_lowercase();
        let mut id = format!("iis-{proto}-{port}");
        if !header.is_empty() {
            id = format!("{id}-{}", slug(header, 12));
        }
        id.truncate(32);
        let id = id.trim_end_matches('-').to_string();
        if seen.len() >= 4 * MAX_ENTRIES {
            out.incomplete(format!("more than {} IIS bindings: only the first are kept", 4 * MAX_ENTRIES));
            break;
        }
        if seen.insert(id.clone()) {
            emit_web(out, &id, "IIS", &proto, &host, port);
        }
    }
    // Windows Admin Center: its gateway port, HTTPS.
    if let Some(p) = jport(d.get("wac_port")) {
        if hostname_ok(&computer) {
            emit_web(out, "wac", "Windows Admin Center", "https", &computer, p);
        } else {
            out.unparsed("wac_port", "no usable computer name for the URL");
        }
    }
}
