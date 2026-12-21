//! Versions of PartnerIT as the releases name them (`v0.2.9`, `0.3.0-rc.1`) and their order (Semantic Versioning 2.0:
//! a pre-release is older than its release, its identifiers compare numerically when both are numbers).

use std::cmp::Ordering;

/// A version: `MAJOR.MINOR.PATCH`, optionally `-pre.release`; a leading `v` and build metadata (`+...`) are allowed
/// and ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// The pre-release identifiers (`rc`, `1` for `-rc.1`); empty for a release.
    pub pre: Vec<String>,
}

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim();
        let s = s.strip_prefix('v').unwrap_or(s);
        let s = s.split_once('+').map_or(s, |(v, _)| v);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        let mut parts = core.split('.');
        let num = |p: Option<&str>| -> Option<u64> {
            let p = p?;
            // No leading zeros, digits only, a sane length (the version goes into file names and URLs).
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
                return None;
            }
            p.parse().ok()
        };
        let (major, minor, patch) = (num(parts.next())?, num(parts.next())?, num(parts.next())?);
        if parts.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(p) => {
                let ids: Vec<String> = p.split('.').map(str::to_string).collect();
                if ids.iter().any(|i| i.is_empty() || i.len() > 32 || !i.bytes().all(|b| b.is_ascii_alphanumeric())) {
                    return None;
                }
                ids
            }
        };
        Some(Version { major, minor, patch, pre })
    }

    /// Whether this is a pre-release (`-rc.1`).
    pub fn is_pre_release(&self) -> bool {
        !self.pre.is_empty()
    }

    /// `MAJOR.MINOR.PATCH[-pre]`, without the `v`: the form the packages and the link use.
    pub fn plain(&self) -> String {
        let mut s = format!("{}.{}.{}", self.major, self.minor, self.patch);
        if !self.pre.is_empty() {
            s.push('-');
            s.push_str(&self.pre.join("."));
        }
        s
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)).then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(&other.pre) {
                    let o = match (a.parse::<u64>(), b.parse::<u64>()) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => a.cmp(b),
                    };
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Where a running version stands against the newest release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    /// The newest release, or the same version.
    Current,
    /// An older version: an update is offered.
    Outdated,
    /// Newer than the newest release (a development build or a pre-release of the next version): no update.
    Newer,
    /// Not known: one of the versions could not be read.
    Unknown,
}

/// How `running` stands against `latest` (both as text, with or without a `v`).
pub fn compare(running: &str, latest: &str) -> Freshness {
    match (Version::parse(running), Version::parse(latest)) {
        (Some(r), Some(l)) => match r.cmp(&l) {
            Ordering::Less => Freshness::Outdated,
            Ordering::Equal => Freshness::Current,
            Ordering::Greater => Freshness::Newer,
        },
        _ => Freshness::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_with_or_without_the_v() {
        let v = Version::parse("v0.2.9").unwrap();
        assert_eq!((v.major, v.minor, v.patch), (0, 2, 9));
        assert!(!v.is_pre_release());
        assert_eq!(Version::parse("1.10.0-rc.1+build.5").unwrap().plain(), "1.10.0-rc.1");
        for bad in ["", "0.2", "0.2.9.1", "01.2.3", "0.2.x", "0.2.9-", "0.2.9-rc..1", "v", "0.2.9-rc/1", "1.2.3 4"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_order_is_semantic_versioning() {
        let order = ["0.1.0", "0.2.0-alpha", "0.2.0-alpha.1", "0.2.0-alpha.beta", "0.2.0-beta.2", "0.2.0-beta.11", "0.2.0-rc.1", "0.2.0", "0.2.9", "0.2.10", "0.10.0", "1.0.0"];
        for w in order.windows(2) {
            assert!(Version::parse(w[0]).unwrap() < Version::parse(w[1]).unwrap(), "{} < {}", w[0], w[1]);
        }
    }

    #[test]
    fn a_running_version_is_current_outdated_newer_or_unknown() {
        assert_eq!(compare("0.2.9", "v0.2.9"), Freshness::Current);
        assert_eq!(compare("0.2.9", "v0.2.10"), Freshness::Outdated);
        assert_eq!(compare("0.3.0", "v0.2.10"), Freshness::Newer);
        assert_eq!(compare("0.3.0-rc.1", "v0.2.10"), Freshness::Newer);
        assert_eq!(compare("0.3.0-rc.1", "v0.3.0"), Freshness::Outdated);
        assert_eq!(compare("0.2.9", "latest"), Freshness::Unknown);
    }
}
