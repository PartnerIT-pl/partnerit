//! Where to connect: host and port. Names, not secrets.

use std::fmt;
use std::net::IpAddr;

/// Why a host, a port or a `host:port` string was refused. The text is safe to show (control characters replaced,
/// cut at 80 characters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidTarget(pub String);

impl fmt::Display for InvalidTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InvalidTarget {}

/// A validated server address (a DNS name or an IP address, and a port).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Checks the host (see [`valid_host`]; one pair of brackets around an IPv6 address is removed) and the port
    /// (1-65535).
    pub fn new(host: &str, port: u16) -> Result<Target, InvalidTarget> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !valid_host(host) {
            return Err(InvalidTarget(format!("bad host: '{}' (a DNS name or an IP address)", shown(host))));
        }
        if port == 0 {
            return Err(InvalidTarget("port out of range 1-65535: 0".into()));
        }
        Ok(Target { host: host.to_owned(), port })
    }

    /// `host`, `host:port`, `[v6]` or `[v6]:port`; `default_port` when the string has no port.
    pub fn parse(s: &str, default_port: u16) -> Result<Target, InvalidTarget> {
        if let Some(rest) = s.strip_prefix('[') {
            let Some((host, after)) = rest.split_once(']') else {
                return Err(InvalidTarget(format!("bad target: '{}'", shown(s))));
            };
            let port = match after.strip_prefix(':') {
                Some(p) => parse_port(p)?,
                None if after.is_empty() => default_port,
                None => return Err(InvalidTarget(format!("bad target: '{}'", shown(s)))),
            };
            return Target::new(host, port);
        }
        match s.matches(':').count() {
            1 => {
                let (host, port) = s.split_once(':').unwrap_or((s, ""));
                Target::new(host, parse_port(port)?)
            }
            // A bare IPv6 address (no port) or a host without a port.
            _ => Target::new(s, default_port),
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
    pub fn ip(&self) -> Option<IpAddr> {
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

fn parse_port(p: &str) -> Result<u16, InvalidTarget> {
    match p.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
        _ => Err(InvalidTarget(format!("port out of range 1-65535: '{}'", shown(p)))),
    }
}

/// `^([A-Za-z0-9][A-Za-z0-9.-]*|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)$` and at most 253 characters: a DNS name or an IP address,
/// nothing that a program could take for an option, no spaces, no shell syntax. The IPv6 branch needs at least one
/// character after the first colon.
pub fn valid_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let dns = h.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    let v6 = h.split_once(':').is_some_and(|(head, tail)| {
        head.chars().all(|c| c.is_ascii_hexdigit()) && !tail.is_empty() && tail.chars().all(|c| c.is_ascii_hexdigit() || c == ':')
    });
    dns || v6
}

/// `s` made safe to show in a message: control characters replaced by `?`, at most 80 characters.
pub fn shown(s: &str) -> String {
    s.chars().take(80).map(|c| if c.is_control() { '?' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_names_and_addresses() {
        assert_eq!(Target::parse("win11.lan", 3389).unwrap(), Target { host: "win11.lan".into(), port: 3389 });
        assert_eq!(Target::parse("127.0.0.1:33890", 3389).unwrap(), Target { host: "127.0.0.1".into(), port: 33890 });
        assert_eq!(Target::parse("[::1]:3390", 3389).unwrap(), Target { host: "::1".into(), port: 3390 });
        assert_eq!(Target::parse("[::1]", 5900).unwrap(), Target { host: "::1".into(), port: 5900 });
        assert_eq!(Target::parse("fe80::1", 5900).unwrap(), Target { host: "fe80::1".into(), port: 5900 });
        assert_eq!(Target::new("host", 1).unwrap().label(), "host:1");
        assert_eq!(Target::new("::1", 3389).unwrap().label(), "[::1]:3389");
        assert_eq!(Target::new("[::1]", 22).unwrap().host, "::1");
    }

    #[test]
    fn refuses_what_could_be_an_option_or_syntax() {
        for bad in ["-oProxyCommand=x", "", "a b", "host;rm", "$(id)", "user@host", "host:0", "host:70000", "host:x", "[::1", "[::1]x", "abc:"] {
            assert!(Target::parse(bad, 3389).is_err(), "{bad}");
        }
        assert!(Target::new(&"a".repeat(254), 22).is_err());
        assert!(Target::new(&"a".repeat(253), 22).is_ok());
        assert!(Target::new("host", 0).is_err());
        assert!(!valid_host("host\n"));
    }

    #[test]
    fn error_text_hides_control_characters_and_is_cut() {
        let e = Target::parse("a\nb", 22).unwrap_err();
        assert!(!e.0.contains('\n'), "{e}");
        assert!(shown(&"x".repeat(200)).len() == 80);
    }

    #[test]
    fn loopback_is_a_literal_address_only() {
        for ok in ["127.0.0.1", "127.1.2.3", "::1"] {
            assert!(Target::new(ok, 1).unwrap().is_loopback(), "{ok}");
        }
        for no in ["localhost", "10.0.0.5", "srv.lan", "fe80::1", "0.0.0.0"] {
            assert!(!Target::new(no, 1).unwrap().is_loopback(), "{no}");
        }
    }
}
