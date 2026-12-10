//! Which database: one per system, one per area, one general database of the workstation.

use std::{fmt, path::{Path, PathBuf}};

use crate::error::{Error, Result};

/// A database of the application.
///
/// Layout under the data root given by the caller:
///
/// | Target | Directory | Holds |
/// |---|---|---|
/// | [`Target::System`] | `<root>/systems/<system-uuid>/` | issues of one system |
/// | [`Target::Area`] | `<root>/areas/<area-id>/` | issues shared by several systems of an area |
/// | [`Target::General`] | `<root>/general/` | issues not assigned to a system |
///
/// The directory is the working directory of `bd`; the database itself is `<directory>/.beads`. Next to it the
/// library keeps `partnerit-beads.json` (prefix of the database) and `events-position.json` (upload position of the
/// event journal). The home directory of `bd` (its own settings, which we use only to switch its telemetry off) is
/// `<root>/.bd-home`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    System(String),
    Area(String),
    General,
}

impl Target {
    /// `uuid` is the stable identifier of the system, chosen by the caller (this library does not decide system
    /// identity). It must be a UUID in the usual 8-4-4-4-12 form; it is stored in lower case.
    pub fn system(uuid: &str) -> Result<Self> {
        let id = uuid.to_ascii_lowercase();
        let groups: Vec<&str> = id.split('-').collect();
        let shape = [8usize, 4, 4, 4, 12];
        let ok = groups.len() == 5
            && groups.iter().zip(shape).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
        if !ok {
            return Err(Error::InvalidName {
                what: "system identifier",
                value: uuid.to_string(),
                reason: "must be a UUID (8-4-4-4-12 hexadecimal digits)",
            });
        }
        Ok(Self::System(id))
    }

    /// An area identifier: 1 to 63 characters, lower-case letters, digits, `-` and `_`, starting with a letter or
    /// a digit.
    pub fn area(id: &str) -> Result<Self> {
        let ok = !id.is_empty()
            && id.len() <= 63
            && id.as_bytes()[0].is_ascii_alphanumeric()
            && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !ok {
            return Err(Error::InvalidName {
                what: "area identifier",
                value: id.to_string(),
                reason: "must be 1-63 characters of a-z, 0-9, '-' and '_', starting with a letter or a digit",
            });
        }
        Ok(Self::Area(id.to_string()))
    }

    /// The directory of the database below the data root (relative to it).
    pub fn relative_dir(&self) -> PathBuf {
        match self {
            Self::System(id) => Path::new("systems").join(id),
            Self::Area(id) => Path::new("areas").join(id),
            Self::General => PathBuf::from("general"),
        }
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::System(_) => "system",
            Self::Area(_) => "area",
            Self::General => "general",
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System(id) => write!(f, "system {id}"),
            Self::Area(id) => write!(f, "area {id}"),
            Self::General => write!(f, "the general database"),
        }
    }
}

/// Prefix of the issue identifiers of one database (`<prefix>-<hash>`): 2 to 12 characters, lower-case letters
/// and digits, starting with a letter. `bd` itself accepts almost anything (and silently rewrites some values), so
/// the library is stricter. Uniqueness across the data root is checked when a database is opened or created.
pub fn validate_prefix(prefix: &str) -> Result<()> {
    let bad = |reason| Err(Error::InvalidPrefix { prefix: prefix.to_string(), reason });
    if prefix.len() < 2 || prefix.len() > 12 {
        return bad("must be 2 to 12 characters long");
    }
    if !prefix.as_bytes()[0].is_ascii_lowercase() {
        return bad("must start with a lower-case letter");
    }
    if !prefix.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return bad("may contain only lower-case letters a-z and digits");
    }
    Ok(())
}

/// Validates an issue identifier before it becomes an argument: it must not be able to look like a flag.
pub(crate) fn validate_issue_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidName {
            what: "issue identifier",
            value: id.to_string(),
            reason: "must be letters, digits, '-', '_' and '.', starting with a letter or a digit",
        })
    }
}
