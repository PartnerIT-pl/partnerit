//! The origin of a URL (`scheme://host[:port]`, the unit of the navigation question and of a certificate decision), and
//! the origin-and-path form of a URL for records (the query and the fragment carry tokens).

/// The origin of a URL: the scheme and the host lowercased, the port only when it is not the scheme's default, user
/// information dropped. A URL without an authority (`about:blank`, `data:…`, `file:///…`) gives `<scheme>:`, so each
/// such scheme is one origin for the question.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once(':')?;
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    let Some(after) = rest.strip_prefix("//") else { return Some(format!("{scheme}:")) };
    let authority = after.split(['/', '?', '#']).next().unwrap_or_default();
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        (format!("[{}]", h.to_ascii_lowercase()), tail.strip_prefix(':').unwrap_or_default())
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), p),
            None => (hostport.to_ascii_lowercase(), ""),
        }
    };
    if host.is_empty() {
        return Some(format!("{scheme}:"));
    }
    let port: Option<u16> = if port.is_empty() { None } else { Some(port.parse().ok()?) };
    let default = match scheme.as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    };
    match port {
        Some(p) if Some(p) != default => Some(format!("{scheme}://{host}:{p}")),
        _ => Some(format!("{scheme}://{host}")),
    }
}

/// The host and port to connect to for an `https` origin (`https://host[:port]`).
pub fn host_port(origin: &str) -> Option<(String, u16)> {
    let rest = origin.strip_prefix("https://")?;
    if let Some(v6) = rest.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        let port = tail.strip_prefix(':').map(|p| p.parse().ok()).unwrap_or(Some(443))?;
        return Some((h.to_owned(), port));
    }
    match rest.rsplit_once(':') {
        Some((h, p)) => Some((h.to_owned(), p.parse().ok()?)),
        None => Some((rest.to_owned(), 443)),
    }
}

/// The origin a certificate is decided for: a WebSocket's (`wss`) is the one of the pages at the same host and port, since
/// the same TLS server answers there (job-owwt). A panel that keeps its data coming over a WebSocket needs one decision.
pub(crate) fn certificate_origin(origin: String) -> String {
    match origin.strip_prefix("wss://") {
        Some(rest) => format!("https://{rest}"),
        None => origin,
    }
}

/// The host of an `http` or `https` origin, lower case, an IPv6 literal without its brackets.
pub fn origin_host(origin: &str) -> Option<String> {
    let rest = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"))?;
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.0,
        None => rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest),
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// A URL without its query, fragment and user information: what a record may keep. Of an address that is its own content
/// (`data:`, `javascript:`) only the scheme.
pub fn origin_and_path(url: &str) -> String {
    let scheme = url.split(':').next().unwrap_or_default().to_ascii_lowercase();
    if url.contains(':') && (scheme == "data" || scheme == "javascript") {
        return format!("{scheme}:");
    }
    let cut = url.split(['?', '#']).next().unwrap_or_default();
    match (origin_of(url), cut.split_once("//")) {
        (Some(o), Some((_, after))) if o.contains("//") => {
            let path = after.find('/').map(|i| &after[i..]).unwrap_or("/");
            format!("{o}{path}")
        }
        _ => cut.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_of_origins() {
        assert_eq!(origin_host("http://172.18.0.5:8701").as_deref(), Some("172.18.0.5"));
        assert_eq!(origin_host("https://Panel.Example.test").as_deref(), Some("panel.example.test"));
        assert_eq!(origin_host("https://[fd00::1]:8443").as_deref(), Some("fd00::1"));
        assert_eq!(origin_host("http://[::1]").as_deref(), Some("::1"));
        assert_eq!(origin_host("ftp://a.test"), None);
        assert_eq!(origin_host("http://"), None);
    }

    #[test]
    fn origins() {
        assert_eq!(origin_of("http://127.0.0.1:8701/table?x=1").as_deref(), Some("http://127.0.0.1:8701"));
        assert_eq!(origin_of("HTTPS://Example.ORG:443/a").as_deref(), Some("https://example.org"));
        assert_eq!(origin_of("http://example.org:80").as_deref(), Some("http://example.org"));
        assert_eq!(origin_of("https://user:pw@host.test:8443/#f").as_deref(), Some("https://host.test:8443"));
        assert_eq!(origin_of("http://[::1]:8080/").as_deref(), Some("http://[::1]:8080"));
        assert_eq!(origin_of("http://[::1]/").as_deref(), Some("http://[::1]"));
        assert_eq!(origin_of("about:blank").as_deref(), Some("about:"));
        assert_eq!(origin_of("file:///etc/passwd").as_deref(), Some("file:"));
        assert_eq!(origin_of("data:text/html,x").as_deref(), Some("data:"));
        assert_eq!(origin_of("http://localhost:8701?q").as_deref(), Some("http://localhost:8701"));
        assert_eq!(origin_of("no scheme"), None);
        assert_eq!(origin_of("http://h:port/"), None);
    }

    #[test]
    fn https_host_port() {
        assert_eq!(host_port("https://127.0.0.1:8702"), Some(("127.0.0.1".into(), 8702)));
        assert_eq!(host_port("https://example.org"), Some(("example.org".into(), 443)));
        assert_eq!(host_port("https://[::1]:9443"), Some(("::1".into(), 9443)));
        assert_eq!(host_port("http://example.org"), None);
    }

    #[test]
    fn a_websocket_has_the_certificate_of_its_pages() {
        let of = |url: &str| certificate_origin(origin_of(url).unwrap());
        assert_eq!(of("wss://panel.test:8443/live?x=1"), "https://panel.test:8443");
        assert_eq!(of("wss://panel.test/live"), of("https://panel.test:443/"));
        assert_eq!(of("wss://[::1]:9443/"), "https://[::1]:9443");
        assert_eq!(of("https://panel.test/"), "https://panel.test");
        assert_ne!(of("wss://panel.test:8443/"), of("https://panel.test/"));
    }

    #[test]
    fn records_drop_query_and_fragment() {
        assert_eq!(origin_and_path("https://u:p@h.test/a/b?token=1#x"), "https://h.test/a/b");
        assert_eq!(origin_and_path("http://h.test"), "http://h.test/");
        assert_eq!(origin_and_path("about:blank"), "about:blank");
        assert_eq!(origin_and_path("DATA:text/plain;base64,RkFLRQ=="), "data:");
        assert_eq!(origin_and_path("data://x/RkFLRQ"), "data:");
        assert_eq!(origin_and_path("javascript:alert(1)"), "javascript:");
    }
}
