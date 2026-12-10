//! Where to connect: host and port. Names, not secrets.

use std::fmt;
use std::net::IpAddr;

use crate::error::ConnectError;

/// The first VNC display's port.
pub const DEFAULT_PORT: u16 = 5900;

/// A validated VNC server address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// The same checks as `partnerit_rdp::Target::new` (a DNS name or an IP address; nothing that a program could take for an
    /// option, no spaces, no shell syntax; port 1-65535, default 5900).
    pub fn new(host: &str, port: Option<u16>) -> Result<Target, ConnectError> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !valid_host(host) {
            return Err(ConnectError::InvalidTarget(format!("bad host: '{}' (a DNS name or an IP address)", shown(host))));
        }
        let port = port.unwrap_or(DEFAULT_PORT);
        if port == 0 {
            return Err(ConnectError::InvalidTarget("port out of range 1-65535: 0".into()));
        }
        Ok(Target { host: host.to_owned(), port })
    }

    /// `host`, `host:port`, `[v6]` or `[v6]:port`.
    pub fn parse(s: &str) -> Result<Target, ConnectError> {
        if let Some(rest) = s.strip_prefix('[') {
            let Some((host, after)) = rest.split_once(']') else {
                return Err(ConnectError::InvalidTarget(format!("bad target: '{}'", shown(s))));
            };
            let port = match after.strip_prefix(':') {
                Some(p) => Some(parse_port(p)?),
                None if after.is_empty() => None,
                None => return Err(ConnectError::InvalidTarget(format!("bad target: '{}'", shown(s)))),
            };
            return Target::new(host, port);
        }
        match s.matches(':').count() {
            1 => {
                let (host, port) = s.split_once(':').unwrap_or((s, ""));
                Target::new(host, Some(parse_port(port)?))
            }
            _ => Target::new(s, None),
        }
    }

    /// `host:port` (`[v6]:port` for an IPv6 address).
    pub fn label(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The host as an IP address, when it is one.
    pub(crate) fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }

    /// Whether the host is a literal loopback address (`127.0.0.0/8`, `::1`). A name never counts, whatever it would
    /// resolve to: looking a name up is network traffic, and a name is the caller's to resolve (an SSH tunnel's end is
    /// given as `127.0.0.1`).
    pub fn is_loopback(&self) -> bool {
        self.ip().is_some_and(|ip| ip.is_loopback())
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

fn parse_port(p: &str) -> Result<u16, ConnectError> {
    match p.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
        _ => Err(ConnectError::InvalidTarget(format!("port out of range 1-65535: '{}'", shown(p)))),
    }
}

fn valid_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let dns = h.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    let v6 = h.contains(':') && h.chars().all(|c| c.is_ascii_hexdigit() || c == ':');
    dns || v6
}

fn shown(s: &str) -> String {
    s.chars().take(80).map(|c| if c.is_control() { '?' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_names_and_addresses() {
        assert_eq!(Target::parse("srv.lan").unwrap(), Target { host: "srv.lan".into(), port: 5900 });
        assert_eq!(Target::parse("127.0.0.1:5901").unwrap(), Target { host: "127.0.0.1".into(), port: 5901 });
        assert_eq!(Target::parse("[::1]:5902").unwrap().label(), "[::1]:5902");
    }

    #[test]
    fn refuses_what_could_be_an_option_or_syntax() {
        for bad in ["-oProxyCommand=x", "", "a b", "host;rm", "$(id)", "user@host", "host:0", "host:70000", "[::1"] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn loopback_is_a_literal_address_only() {
        for ok in ["127.0.0.1", "127.1.2.3", "::1"] {
            assert!(Target::new(ok, None).unwrap().is_loopback(), "{ok}");
        }
        for no in ["localhost", "10.0.0.5", "srv.lan", "fe80::1", "0.0.0.0"] {
            assert!(!Target::new(no, None).unwrap().is_loopback(), "{no}");
        }
    }
}
