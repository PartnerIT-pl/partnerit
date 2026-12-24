//! The relay rule: which connections of a session's browser the core opens for it, in the opt-in local-browser mode (the
//! browser is on the operator's computer) and through the proxy of a tunnelled session (`manager/tunnelled.rs`: the tunnelled
//! `host:port` itself is not judged here, and a public host is not asked about there, as for any browser on the core).
//! The local mode's (plan: "Where the browser of a web session runs"; spike 9.19a, "The relay rule"). One function,
//! [`decide`], so the rule can change in one place; the caller resolves the name first and connects only to an address
//! that [`connects_to`] leaves of those this function saw ([`Facts::addresses`]), so a name that resolves differently later
//! cannot change the decision.
//!
//! In this order:
//! 1. A host of an origin approved in the session (the agent's starting origin, an origin the person allowed in a
//!    navigation question) passes, a private address included: the managed network's own panels are the point. What it
//!    reached first in the session stays the limit: a host first seen on the public internet does not become a way to the
//!    local network or to this computer, nor a panel of the local network one to this computer ([`Reach`]). An address
//!    that changes within the same reach passes. A name with public and other addresses at once counts as public, and one
//!    whose address becomes public passes and is public from then on: the page of a server on the internet may be open under
//!    it. An origin reached through the session's
//!    tunnel is approved at its own port only: its name means the far side's machine, not one the core reaches.
//! 2. Chromium's own background hosts ([`BACKGROUND_HOSTS`]) are refused quietly, without a question. This is a safety
//!    net: the browser is started with its automatic connections switched off (`partnerit_web::browser::SWITCHES`),
//!    and `crates/web/tests/local.rs` asserts that an idle browser asks the relay for no host of its own; what is
//!    left on the list is what some Chromium versions (156: `accounts.google.com`, `update.googleapis.com`) or
//!    other browsers (Edge) still request.
//! 3. Any other host whose address is not public (loopback, private, link-local, unique-local, CGNAT, unspecified,
//!    multicast, reserved, documentation) is refused, without a question: the page cannot reach the jumphost's own
//!    services or the managed network by a name of its own.
//! 4. A host of the same site as an approved host passes (owner's decision, 2026-12-13): the same registrable domain
//!    by the public-suffix list (`psl`, the list embedded at build time), so with `example.com` approved
//!    `static.example.com` passes, and with `a.github.io` approved `b.github.io` does not.
//! 5. Every other host is held behind a per-host question to the person (asked once per host and session; the answer
//!    is remembered for the session).
//!
//! Loosening the rule further (for example a switch "allow public hosts for this session" between steps 4 and 5) is
//! the owner's decision and is not built.

use std::net::IpAddr;

/// Chromium's own background endpoints that can still get through the browser's switches: refused quietly unless the
/// session approved one of them as an origin. A host is added here only after it was seen in a measured run.
pub const BACKGROUND_HOSTS: &[&str] = &[
    "accounts.google.com",
    "clients1.google.com",
    "clients2.google.com",
    "clients4.google.com",
    "clientservices.googleapis.com",
    "content-autofill.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "safebrowsing.googleapis.com",
    "sb-ssl.google.com",
    "update.googleapis.com",
    "www.googleapis.com",
    "edge.microsoft.com",
    "config.edge.skype.com",
    "msedge.api.cdp.microsoft.com",
];

/// What an address belongs to, as far as the rule tells addresses apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The public internet ([`is_public`]).
    Public,
    /// A local network: private, unique-local, CGNAT, and link-local of IPv6 (names of mDNS have such addresses).
    Local,
    /// The core's own computer; the unspecified address connects there too.
    Loopback,
    /// Any other: link-local of IPv4 (a cloud's metadata service), multicast, reserved.
    Other,
}

/// See [`Reach`].
pub fn reach(a: IpAddr) -> Reach {
    if is_public(a) {
        return Reach::Public;
    }
    match a {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() || o[0] == 0 {
                Reach::Loopback
            } else if v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64) {
                Reach::Local
            } else {
                Reach::Other
            }
        }
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => reach(IpAddr::V4(v4)),
            None if v6.is_loopback() || v6.is_unspecified() => Reach::Loopback,
            // The last one is site-local, deprecated but still a local network's.
            None if (v6.segments()[0] & 0xfe00) == 0xfc00 || matches!(v6.segments()[0] & 0xffc0, 0xfe80 | 0xfec0) => Reach::Local,
            // The translators and tunnels of a network's own lead to what the IPv4 address they carry reaches; a public one is
            // reached through that network all the same.
            None => match carried_v4(v6).map(|v4| reach(IpAddr::V4(v4))) {
                Some(Reach::Public) => Reach::Local,
                Some(r) => r,
                None => Reach::Other,
            },
        },
    }
}

/// The IPv4 address of two segments.
fn v4_of(high: u16, low: u16) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from((u32::from(high) << 16) | u32::from(low))
}

/// The IPv4 address an IPv6 one stands for: IPv4-mapped, or NAT64 (64:ff9b::/96).
fn embedded_v4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = v6.segments();
    v6.to_ipv4_mapped().or_else(|| (s[0..6] == [0x64, 0xff9b, 0, 0, 0, 0]).then(|| v4_of(s[6], s[7])))
}

/// The IPv4 address in the forms that are never an address of the public internet: a network's own NAT64 (64:ff9b:1::/48),
/// 6to4 (2002::/16), translated (::ffff:0:0:0/96) and IPv4-compatible (::/96).
fn carried_v4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = v6.segments();
    match s {
        [0x2002, high, low, ..] => Some(v4_of(high, low)),
        [0x64, 0xff9b, 1, ..] | [0, 0, 0, 0, 0xffff, 0, ..] | [0, 0, 0, 0, 0, 0, ..] => Some(v4_of(s[6], s[7])),
        _ => None,
    }
}

/// What the rule looks at for one connection.
#[derive(Debug, Clone)]
pub struct Facts<'a> {
    /// The host the browser asked for, lower case, an IPv6 literal without brackets.
    pub host: &'a str,
    /// The hosts of the origins approved in the session.
    pub approved_hosts: &'a [String],
    /// The host is approved only as the far side of the session's tunnel, at another port than this connection's.
    pub only_tunnelled: bool,
    /// What the host's addresses reached when the session connected to it first; empty before that.
    pub first: &'a [Reach],
    /// The person's earlier answer about this host in the session.
    pub answered: Option<bool>,
    /// The addresses the core resolved for the host (an address literal resolves to itself).
    pub addresses: &'a [IpAddr],
}

/// The rule's decision, with a stable reason for the audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Open the connection: `approved_origin`, `same_site`, `allowed_by_user`.
    Allow(&'static str),
    /// Hold the connection and ask the person about the host.
    Ask,
    /// Refuse it: `not_resolved`, `not_public`, `address_changed`, `refused_by_user`.
    Refuse(&'static str),
    /// Refuse it without a question and without a record per request: `browser_background`.
    RefuseQuietly(&'static str),
}

/// The relay rule (see the module's documentation for the order and the reasons).
pub fn decide(f: &Facts<'_>) -> Verdict {
    let host = f.host.trim_end_matches('.');
    if !f.only_tunnelled && f.approved_hosts.iter().any(|h| h.trim_end_matches('.').eq_ignore_ascii_case(host)) {
        // A set that holds [`Reach::Public`] beside another counts as public, whoever remembered it.
        let first: &[Reach] = if f.first.contains(&Reach::Public) { &[Reach::Public] } else { f.first };
        let moved = |a: &IpAddr| !matches!(reach(*a), Reach::Public) && !first.contains(&reach(*a));
        if !first.is_empty() && f.addresses.iter().any(moved) {
            return Verdict::Refuse("address_changed");
        }
        return Verdict::Allow("approved_origin");
    }
    if BACKGROUND_HOSTS.contains(&host) {
        return Verdict::RefuseQuietly("browser_background");
    }
    if f.addresses.is_empty() {
        return Verdict::Refuse("not_resolved");
    }
    if !f.addresses.iter().all(|a| is_public(*a)) {
        return Verdict::Refuse("not_public");
    }
    if let Some(site) = site_of(host) {
        if f.approved_hosts.iter().any(|h| site_of(h.trim_end_matches('.')).as_deref() == Some(site.as_str())) {
            return Verdict::Allow("same_site");
        }
    }
    match f.answered {
        Some(true) => Verdict::Allow("allowed_by_user"),
        Some(false) => Verdict::Refuse("refused_by_user"),
        None => Verdict::Ask,
    }
}

/// The addresses an allowed connection may go to; `first` as [`Facts::first`]. All of one kind: with public ones among them
/// only those, unless the host is known as a local one, which stays at its local addresses while it has any.
pub fn connects_to(first: &[Reach], addresses: &[IpAddr]) -> Vec<IpAddr> {
    let public = |a: &IpAddr| reach(*a) == Reach::Public;
    let known_local = !first.is_empty() && !first.contains(&Reach::Public);
    let (outside, inside): (Vec<IpAddr>, Vec<IpAddr>) = addresses.iter().copied().partition(public);
    if outside.is_empty() || known_local && !inside.is_empty() {
        inside
    } else {
        outside
    }
}

/// The registrable domain of a host name by the public-suffix list; `None` for an address literal or a name that is
/// itself a public suffix.
pub fn site_of(host: &str) -> Option<String> {
    let host = host.to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() || host.is_empty() {
        return None;
    }
    psl::domain_str(&host).map(str::to_string)
}

/// Whether an address is on the public internet: not loopback, private, link-local, unique-local, CGNAT, unspecified,
/// multicast, broadcast, reserved, benchmarking or documentation. IPv4-mapped and NAT64 IPv6 addresses are judged by
/// their IPv4 address. Of IPv6 only 2000::/3 is assigned to the public internet, and not all of it.
pub fn is_public(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || o[0] == 0
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                // The relays of 6to4, given up.
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || v4.is_documentation()
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || v4.is_multicast()
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4(v6) {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000
                // Protocol assignments (2001::/23, with the tunnels of Teredo), 6to4, and the two ranges of documentation.
                && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn verdict(host: &str, approved: &[&str], answered: Option<bool>, addrs: &[&str]) -> Verdict {
        let approved: Vec<String> = approved.iter().map(|s| s.to_string()).collect();
        let addresses: Vec<IpAddr> = addrs.iter().map(|a| ip(a)).collect();
        decide(&Facts { host, approved_hosts: &approved, only_tunnelled: false, first: &[], answered, addresses: &addresses })
    }

    #[test]
    fn approved_hosts_pass_whatever_their_address() {
        assert_eq!(verdict("panel.lan", &["panel.lan"], None, &["10.0.0.5"]), Verdict::Allow("approved_origin"));
        assert_eq!(verdict("172.20.0.4", &["172.20.0.4"], None, &["172.20.0.4"]), Verdict::Allow("approved_origin"));
        assert_eq!(verdict("Panel.LAN.", &["panel.lan"], None, &[]), Verdict::Allow("approved_origin"));
    }

    #[test]
    fn an_approved_host_reaches_what_it_reached_first() {
        let approved = ["panel.lan".to_string()];
        let v = |first: &[Reach], a: &str| decide(&Facts { host: "panel.lan", approved_hosts: &approved, only_tunnelled: false, first, answered: None, addresses: &[ip("93.184.216.34"), ip(a)] });
        for a in ["10.0.0.5", "127.0.0.1", "::1", "fd00::1", "169.254.169.254", "::ffff:127.0.0.1", "0.0.0.0"] {
            assert_eq!(v(&[Reach::Public], a), Verdict::Refuse("address_changed"), "{a}");
        }
        // A panel of the local network keeps working at another address of one, and at a public one.
        for a in ["10.0.0.6", "192.168.7.7", "100.64.0.9", "fd00::2", "fe80::2", "8.8.8.8"] {
            assert_eq!(v(&[Reach::Local], a), Verdict::Allow("approved_origin"), "{a}");
        }
        for a in ["127.0.0.1", "169.254.169.254"] {
            assert_eq!(v(&[Reach::Local], a), Verdict::Refuse("address_changed"), "{a}");
        }
        assert_eq!(v(&[Reach::Loopback], "::1"), Verdict::Allow("approved_origin"));
        // Remembered with a public address among others: public.
        assert_eq!(v(&[Reach::Public, Reach::Loopback], "127.0.0.1"), Verdict::Refuse("address_changed"));
    }

    /// One answer with public and other addresses does not make the name a way to the others.
    #[test]
    fn a_connection_goes_to_addresses_of_one_kind() {
        let to = |first: &[Reach], a: &[&str]| connects_to(first, &a.iter().map(|a| ip(a)).collect::<Vec<_>>()).iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert_eq!(to(&[], &["127.0.0.2", "93.184.216.34", "10.0.0.5", "2606:4700::1"]), ["93.184.216.34", "2606:4700::1"]);
        assert_eq!(to(&[], &["10.0.0.5", "fd00::5"]), ["10.0.0.5", "fd00::5"]);
        assert_eq!(to(&[Reach::Local], &["93.184.216.34", "10.0.0.5"]), ["10.0.0.5"], "a panel with both stays the panel");
        assert_eq!(to(&[Reach::Local], &["93.184.216.34"]), ["93.184.216.34"]);
        assert_eq!(to(&[Reach::Public, Reach::Loopback], &["127.0.0.1", "93.184.216.34"]), ["93.184.216.34"]);
        assert!(to(&[], &[]).is_empty());
    }

    #[test]
    fn the_far_side_of_a_tunnel_is_approved_at_its_own_port_only() {
        let approved = ["localhost".to_string(), "panel.example.com".to_string()];
        let v = |host: &str, a: &str| decide(&Facts { host, approved_hosts: &approved, only_tunnelled: true, first: &[], answered: None, addresses: &[ip(a)] });
        assert_eq!(v("localhost", "127.0.0.1"), Verdict::Refuse("not_public"));
        assert_eq!(v("panel.example.com", "10.0.0.7"), Verdict::Refuse("not_public"));
        assert_eq!(v("panel.example.com", "93.184.216.34"), Verdict::Allow("same_site"));
    }

    #[test]
    fn a_host_that_was_not_approved_is_refused_on_a_private_address() {
        for a in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::a00:1"] {
            assert_eq!(verdict("other.test", &["a.test"], Some(true), &[a]), Verdict::Refuse("not_public"), "{a}");
        }
        // Even a same-site name and an answered host: the address decides.
        assert_eq!(verdict("admin.example.com", &["example.com"], None, &["192.168.0.10"]), Verdict::Refuse("not_public"));
        assert_eq!(verdict("localhost", &["a.test"], None, &["127.0.0.1"]), Verdict::Refuse("not_public"));
        // One private address among public ones refuses it (the connection would go to a checked address only).
        assert_eq!(verdict("cdn.test", &["a.test"], Some(true), &["93.184.216.34", "10.0.0.1"]), Verdict::Refuse("not_public"));
        assert_eq!(verdict("nowhere.test", &["a.test"], None, &[]), Verdict::Refuse("not_resolved"));
    }

    #[test]
    fn same_site_hosts_pass_by_the_public_suffix_list() {
        let public = ["93.184.216.34"];
        assert_eq!(verdict("static.example.com", &["example.com"], None, &public), Verdict::Allow("same_site"));
        assert_eq!(verdict("example.com", &["www.example.com"], None, &public), Verdict::Allow("same_site"));
        assert_eq!(verdict("cdn.shop.co.uk", &["www.shop.co.uk"], None, &public), Verdict::Allow("same_site"));
        // Separate sites under one public suffix (github.io and co.uk are suffixes on the list).
        assert_eq!(verdict("b.github.io", &["a.github.io"], None, &public), Verdict::Ask);
        assert_eq!(verdict("other.co.uk", &["shop.co.uk"], None, &public), Verdict::Ask);
        assert_eq!(site_of("a.github.io").as_deref(), Some("a.github.io"));
        assert_eq!(site_of("github.io"), None);
        assert_eq!(site_of("10.0.0.1"), None, "no site of an address");
        assert_eq!(verdict("93.184.216.35", &["93.184.216.34"], None, &["93.184.216.35"]), Verdict::Ask, "addresses are never one site");
    }

    #[test]
    fn other_public_hosts_are_asked_once() {
        let public = ["93.184.216.34"];
        assert_eq!(verdict("cdn.test", &["a.test"], None, &public), Verdict::Ask);
        assert_eq!(verdict("cdn.test", &["a.test"], Some(true), &public), Verdict::Allow("allowed_by_user"));
        assert_eq!(verdict("cdn.test", &["a.test"], Some(false), &public), Verdict::Refuse("refused_by_user"));
        assert_eq!(verdict("2606:4700::1", &["a.test"], None, &["2606:4700::1"]), Verdict::Ask);
    }

    #[test]
    fn browser_background_hosts_are_refused_quietly() {
        assert_eq!(verdict("accounts.google.com", &["a.test"], None, &["142.250.0.1"]), Verdict::RefuseQuietly("browser_background"));
        assert_eq!(verdict("accounts.google.com", &["accounts.google.com"], None, &["142.250.0.1"]), Verdict::Allow("approved_origin"));
    }

    #[test]
    fn public_and_not_public_addresses() {
        for a in ["8.8.8.8", "93.184.216.34", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "2a00:1450::5", "2620:fe::fe", "2001:4860:4860::8888", "3ffe::1"] {
            assert!(is_public(ip(a)), "{a}");
        }
        for a in ["255.255.255.255", "224.0.0.251", "192.0.2.1", "198.18.0.1", "240.0.0.1", "2001:db8::1", "ff02::fb", "::", "::a00:1", "192.88.99.1", "64:ff9b::a00:5", "64:ff9b:1::808:808", "2002:808:808::1", "2001::1", "2001:2::1", "::ffff:0:808:808", "fec0::5", "3fff::1", "5f00::1", "100::1", "4000::1"] {
            assert!(!is_public(ip(a)), "{a}");
        }
        // What the address inside leads to.
        for (a, r) in [("64:ff9b:1::a00:5", Reach::Local), ("64:ff9b:1::7f00:1", Reach::Loopback), ("2002:a00:5::1", Reach::Local), ("2002:7f00:1::1", Reach::Loopback), ("::ffff:0:a9fe:a9fe", Reach::Other), ("fec0::5", Reach::Local), ("2002:808:808::1", Reach::Local), ("::a00:1", Reach::Local), ("2001:db8::1", Reach::Other)] {
            assert_eq!(reach(ip(a)), r, "{a}");
        }
    }
}
