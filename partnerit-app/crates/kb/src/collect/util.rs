//! Helpers shared by the parsers. Nothing here panics on any input: every index is checked.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::Out;

/// Drops a byte-order mark, turns `\r\n` and lone `\r` into `\n`, and replaces other control characters (except
/// tab and newline) with a space, so binary garbage cannot reach a value.
pub(crate) fn normalize(text: &str) -> String {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    let t = t.replace("\r\n", "\n").replace('\r', "\n");
    t.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { ' ' } else { c }).collect()
}

/// An output of `== <name>` sections.
pub(crate) struct Sections<'a> {
    list: Vec<(&'a str, Vec<&'a str>)>,
    pub ended: bool,
}

impl<'a> Sections<'a> {
    pub fn parse(text: &'a str) -> Self {
        let mut list: Vec<(&str, Vec<&str>)> = Vec::new();
        let mut ended = false;
        for line in text.lines() {
            if let Some(name) = line.strip_prefix("== ") {
                let name = name.trim();
                if name == "end" {
                    ended = true;
                    break;
                }
                list.push((name, Vec::new()));
            } else if let Some((_, lines)) = list.last_mut() {
                lines.push(line);
            }
        }
        Sections { list, ended }
    }

    /// The lines of a section (the first one of that name); `None` when the section is missing.
    pub fn get(&self, name: &str) -> Option<&[&'a str]> {
        self.list.iter().find(|(n, _)| *n == name).map(|(_, l)| l.as_slice())
    }

    /// The non-empty, trimmed lines of a section (empty when missing).
    pub fn lines(&self, name: &str) -> Vec<&'a str> {
        self.get(name).unwrap_or(&[]).iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect()
    }

    /// The first non-empty line of a section.
    pub fn first(&self, name: &str) -> Option<&'a str> {
        self.lines(name).into_iter().next()
    }

    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
}

/// Parses the sections and records an incomplete output when the end mark is missing.
pub(crate) fn sections<'a>(text: &'a str, out: &mut Out) -> Sections<'a> {
    let s = Sections::parse(text);
    if !s.ended {
        out.incomplete("the output has no end mark: it was cut or interrupted");
    }
    s
}

/// A `name=value` line of an os-release file, the value unquoted.
pub(crate) fn kv_line(line: &str) -> Option<(&str, String)> {
    let (k, v) = line.split_once('=')?;
    let k = k.trim();
    if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let v = v.trim();
    let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))).unwrap_or(v);
    Some((k, v.replace("\\\"", "\"")))
}

/// Parses a decimal integer that fits `i64`.
pub(crate) fn int(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok()
}

/// Seconds since 1970 as `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn epoch_to_rfc3339(secs: i64) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(secs).ok()?;
    Some(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second()))
}

/// The address of `/proc/net/tcp*`: 8 hex digits (IPv4, little-endian) or 32 (IPv6, four little-endian words),
/// then `:` and the port in hex.
pub(crate) fn proc_net_address(s: &str) -> Option<(String, u16)> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match addr.len() {
        8 => {
            let n = u32::from_str_radix(addr, 16).ok()?;
            Ipv4Addr::from(n.swap_bytes()).to_string()
        }
        32 => {
            let mut bytes = [0u8; 16];
            for (w, chunk) in bytes.chunks_mut(4).enumerate() {
                let word = u32::from_str_radix(addr.get(w * 8..w * 8 + 8)?, 16).ok()?;
                chunk.copy_from_slice(&word.swap_bytes().to_be_bytes());
            }
            let v6 = Ipv6Addr::from(bytes);
            match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            }
        }
        _ => return None,
    };
    Some((ip, port))
}

/// 32 hex digits in network order (`/proc/net/if_inet6`) as an IPv6 address.
pub(crate) fn hex_ipv6(s: &str) -> Option<Ipv6Addr> {
    if s.len() != 32 {
        return None;
    }
    let n = u128::from_str_radix(s, 16).ok()?;
    Some(Ipv6Addr::from(n))
}

/// 8 hex digits, little-endian (`/proc/net/route`), as an IPv4 address.
pub(crate) fn hex_ipv4_le(s: &str) -> Option<Ipv4Addr> {
    if s.len() != 8 {
        return None;
    }
    Some(Ipv4Addr::from(u32::from_str_radix(s, 16).ok()?.swap_bytes()))
}

/// The local port range of Linux (`net.ipv4.ip_local_port_range` default): UDP sockets bound there are client
/// sockets that come and go, not services.
pub(crate) fn ephemeral_udp(port: u16) -> bool {
    (32768..=60999).contains(&port)
}

/// Sorted, without duplicates.
pub(crate) fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

/// Index text for a key: brackets and control characters cannot appear inside the brackets.
pub(crate) fn idx(s: &str) -> String {
    s.trim().chars().map(|c| if c == '[' || c == ']' || c.is_control() { '_' } else { c }).collect()
}

/// The package names whose versions are worth knowing (web servers, databases, container runtimes, the SSH
/// server and a few base components), as one extended regular expression for `awk` and `grep -E`.
pub(crate) const NOTABLE_PACKAGES: &str = "nginx|nginx-core|nginx-full|apache2|httpd|apache24|haproxy|varnish|lighttpd|caddy|tomcat[0-9]*|\
postgresql|postgresql-[0-9.]+|postgresql[0-9]+|postgresql[0-9]+-server|postgresql-server|mysql-server|mysql-community-server|mysql[0-9]+-server|\
mariadb-server|mariadb[0-9]+-server|redis|redis-server|valkey|mongodb-org-server|memcached|rabbitmq-server|elasticsearch|opensearch|\
docker-ce|docker[.]io|docker|containerd|containerd[.]io|podman|cri-o|kubelet|k3s|openssh-server|openssh|openssh-portable|bind9|bind|bind9[0-9]*|\
unbound|dnsmasq|postfix|exim4-daemon-heavy|exim4-daemon-light|exim|dovecot-core|dovecot|php[0-9.]*-fpm|php-fpm|php[0-9]+|nodejs|node|samba|samba4[0-9]*|\
nfs-kernel-server|nfs-utils|zabbix-agent|zabbix-agent2|zabbix[0-9]*-agent|prometheus-node-exporter|node_exporter|openvpn|wireguard-tools|keepalived|\
pacemaker|corosync|squid|openssl|systemd|libc6|glibc|bash|sudo|coreutils";
