//! Where to connect: host and port. Names, not secrets.

use std::fmt;

use crate::error::ConnectError;

/// The RDP port.
pub const DEFAULT_PORT: u16 = 3389;

/// A validated RDP server address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// The same checks as `partnerit_ssh::Target::parse` for the host (a DNS name or an IP address; nothing that a program
    /// could take for an option, no spaces, no shell syntax) and the port (1-65535, default 3389). The account is not
    /// part of an RDP target: it comes from the credential source.
    pub fn new(host: &str, port: Option<u16>) -> Result<Target, ConnectError> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !valid_host(host) {
            return Err(ConnectError::InvalidTarget(format!(
                "bad host: '{}' (a DNS name or an IP address)",
                shown(host)
            )));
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
            // A bare IPv6 address (no port) or a host without a port.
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

/// `^([A-Za-z0-9][A-Za-z0-9.-]*|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)$`, as in `partnerit-ssh`, and at most 253 characters.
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
        assert_eq!(Target::parse("win11.lan").unwrap(), Target { host: "win11.lan".into(), port: 3389 });
        assert_eq!(Target::parse("127.0.0.1:33890").unwrap(), Target { host: "127.0.0.1".into(), port: 33890 });
        assert_eq!(Target::parse("[::1]:3390").unwrap(), Target { host: "::1".into(), port: 3390 });
        assert_eq!(Target::parse("fe80::1").unwrap(), Target { host: "fe80::1".into(), port: 3389 });
        assert_eq!(Target::new("host", Some(1)).unwrap().label(), "host:1");
        assert_eq!(Target::new("::1", None).unwrap().label(), "[::1]:3389");
    }

    #[test]
    fn refuses_what_could_be_an_option_or_syntax() {
        for bad in ["-oProxyCommand=x", "", "a b", "host;rm", "$(id)", "user@host", "host:0", "host:70000", "host:x", "[::1"] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
        assert!(Target::new(&"a".repeat(254), None).is_err());
    }
}
