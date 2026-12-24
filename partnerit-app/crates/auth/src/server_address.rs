//! Which server addresses the login talks to: `https`, and `http` only to this computer.
//!
//! The login sends refresh tokens and one-time codes. Over plain `http` they cross the network readable, and an answer
//! can be anybody's. A loopback address (`localhost`, `127.0.0.0/8`, `::1`) does not leave the computer: a server that is
//! being developed, or a tunnel that ends here. The window's settings, the core's configuration and the HTTP client of
//! this crate ask this one rule.

use url::{Host, Url};

/// Whether the login may talk to the server at `address`.
pub fn server_address_allowed(address: &str) -> bool {
    let Ok(url) = Url::parse(address.trim()) else { return false };
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(host)) => match host {
            Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
            Host::Ipv4(ip) => ip.is_loopback(),
            Host::Ipv6(ip) => ip.is_loopback(),
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_everywhere_and_http_only_on_this_computer() {
        for ok in ["https://login.example.org", "https://10.0.5.7:8443/x", "http://localhost:3000", "http://LOCALHOST", "http://127.0.0.1:3000", "http://127.9.9.9", "http://[::1]:3000"] {
            assert!(server_address_allowed(ok), "{ok}");
        }
        for no in ["http://login.example.org", "http://10.0.5.7:3000", "http://localhost.example.org", "http://localhost.", "http://127.0.0.1.example.org", "http://[::2]", "http://[::ffff:10.0.0.1]", "http://0.0.0.0:3000", "HTTP://server:3000", "ftp://localhost", "localhost:3000", "https://", ""] {
            assert!(!server_address_allowed(no), "{no}");
        }
    }
}
