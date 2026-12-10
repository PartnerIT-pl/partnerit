//! Conversation identity: the identifier of one agent conversation, as used by leases, the audit log and
//! background jobs.
//!
//! Port of `tmux.sh:98-107` (the same rules in `rdp.sh`), with one deliberate difference. The original reads
//! the identifier from the environment (`CLAUDE_CODE_SESSION_ID`, `AI_AGENT_SESSION_ID`), so the agent's own
//! process names the conversation. In the application the identifier is assigned by the application when it
//! launches an agent and is bound to the connection by a one-time launch token; the agent must not be able to
//! name itself, so this crate has no access to the environment and only validates values handed to it.

use std::fmt;

/// Shortest identifier accepted by [`ConversationId::external`] (`{8,128}` in the original).
pub const MIN_EXTERNAL_LEN: usize = 8;
/// Longest accepted identifier.
pub const MAX_LEN: usize = 128;
/// Length of the short form of a [`ConversationId::native`] identifier (`OWNER8="${OWNER:0:8}"`).
pub const SHORT_LEN: usize = 8;

/// Why an identifier was rejected. The rejected text is not included: it may come from outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    Empty,
    TooShort { len: usize, min: usize },
    TooLong { len: usize, max: usize },
    /// Character outside `A-Za-z0-9_.:-` at this character index.
    InvalidCharacter { index: usize },
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "conversation id is empty"),
            Self::TooShort { len, min } => write!(f, "conversation id has {len} characters, at least {min} required"),
            Self::TooLong { len, max } => write!(f, "conversation id has {len} characters, at most {max} allowed"),
            Self::InvalidCharacter { index } => {
                write!(f, "conversation id has a character outside A-Za-z0-9_.:- at index {index}")
            }
        }
    }
}

impl std::error::Error for IdentityError {}

/// Which short form an identifier has. In the original the full identifier is used as the short form when it
/// comes from `AI_AGENT_SESSION_ID` without a Claude Code identifier: such identifiers (other harnesses) may
/// share a long prefix, so cutting them to 8 characters would merge distinct conversations in logs and job names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Short {
    Prefix,
    Full,
}

/// A validated conversation identifier. Equality and hashing use the full identifier, so two conversations
/// whose identifiers share their first 8 characters are different conversations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConversationId {
    id: String,
    short: Short,
}

fn allowed(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
}

impl ConversationId {
    /// Strict form (the `AI_AGENT_SESSION_ID` rule): 8 to 128 characters of `A-Za-z0-9_.:-`, anything else
    /// is rejected. The short form is the full identifier.
    pub fn external(id: &str) -> Result<Self, IdentityError> {
        if let Some(index) = id.chars().position(|c| !(c.is_ascii() && allowed(c as u8))) {
            return Err(IdentityError::InvalidCharacter { index });
        }
        let len = id.len();
        if len < MIN_EXTERNAL_LEN {
            return Err(IdentityError::TooShort { len, min: MIN_EXTERNAL_LEN });
        }
        if len > MAX_LEN {
            return Err(IdentityError::TooLong { len, max: MAX_LEN });
        }
        Ok(Self { id: id.to_owned(), short: Short::Full })
    }

    /// Lenient form (the `CLAUDE_CODE_SESSION_ID` rule): every byte outside `A-Za-z0-9_.:-` is replaced
    /// with `_` (`tr -c 'A-Za-z0-9_.:-' '_'`), because the identifier also goes into remote templates and
    /// file names. The short form is the first 8 characters.
    ///
    /// Difference from the original: it accepts any length; here the result must be 1 to 128 characters,
    /// because the identifier is kept in memory and written to the audit log. The application assigns its
    /// own identifiers, so a longer one would be a bug.
    pub fn native(id: &str) -> Result<Self, IdentityError> {
        let id: String = id.bytes().map(|b| if allowed(b) { b as char } else { '_' }).collect();
        if id.is_empty() {
            return Err(IdentityError::Empty);
        }
        if id.len() > MAX_LEN {
            return Err(IdentityError::TooLong { len: id.len(), max: MAX_LEN });
        }
        Ok(Self { id, short: Short::Prefix })
    }

    /// The full identifier.
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// The first 8 characters (all of it when shorter), regardless of the short form. The lease messages of
    /// the original always show this form (`${L_OWNER:0:8}`).
    pub fn id8(&self) -> &str {
        &self.id[..self.id.len().min(SHORT_LEN)]
    }

    /// The short form for logs and job names: 8 characters for [`ConversationId::native`], the full
    /// identifier for [`ConversationId::external`].
    pub fn short(&self) -> ShortId<'_> {
        ShortId(self)
    }
}

/// `Display` of the short form of a [`ConversationId`].
#[derive(Debug, Clone, Copy)]
pub struct ShortId<'a>(&'a ConversationId);

impl fmt::Display for ShortId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.short {
            Short::Prefix => f.write_str(self.0.id8()),
            Short::Full => f.write_str(&self.0.id),
        }
    }
}

/// The full form.
impl fmt::Display for ConversationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.id)
    }
}

/// Stored as the plain identifier.
#[cfg(feature = "serde")]
impl serde::Serialize for ConversationId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.id)
    }
}

/// Reading is lenient on purpose: it goes through [`ConversationId::native`], so a stored record does not fail to
/// parse because of a short or foreign identifier (an old log, a test value). Only an empty identifier or one longer
/// than [`MAX_LEN`] is an error.
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ConversationId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = <String as serde::Deserialize>::deserialize(deserializer)?;
        ConversationId::native(&id).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_external_identities_are_rejected() {
        assert_eq!(ConversationId::external("bad id"), Err(IdentityError::InvalidCharacter { index: 3 }));
        assert_eq!(ConversationId::external("short"), Err(IdentityError::TooShort { len: 5, min: 8 }));
        assert_eq!(
            ConversationId::external(&"a".repeat(129)),
            Err(IdentityError::TooLong { len: 129, max: 128 })
        );
        assert!(ConversationId::external("").is_err());
        assert!(ConversationId::external("zażółć-gęślą").is_err());
    }

    #[test]
    fn edge_lengths_are_accepted() {
        assert!(ConversationId::external(&"a".repeat(8)).is_ok());
        assert!(ConversationId::external(&"a".repeat(128)).is_ok());
        assert!(ConversationId::external("Az09_.:-").is_ok());
        assert!(ConversationId::native(&"a".repeat(128)).is_ok());
        assert!(ConversationId::native("x").is_ok());
        assert_eq!(ConversationId::native(""), Err(IdentityError::Empty));
        assert_eq!(
            ConversationId::native(&"a".repeat(129)),
            Err(IdentityError::TooLong { len: 129, max: 128 })
        );
    }

    #[test]
    fn native_replaces_other_characters() {
        let id = ConversationId::native("a b/c\n").unwrap();
        assert_eq!(id.as_str(), "a_b_c_");
        // Bytewise like `tr`: a two-byte character becomes two underscores.
        assert_eq!(ConversationId::native("ż").unwrap().as_str(), "__");
    }

    #[test]
    fn short_forms() {
        let native = ConversationId::native("sameprefix-agent-a").unwrap();
        assert_eq!(native.short().to_string(), "samepref");
        assert_eq!(native.to_string(), "sameprefix-agent-a");
        let external = ConversationId::external("sameprefix-agent-a").unwrap();
        assert_eq!(external.short().to_string(), "sameprefix-agent-a");
        assert_eq!(external.id8(), "samepref");
        assert_eq!(ConversationId::native("abc").unwrap().short().to_string(), "abc");
    }

    #[test]
    fn identifiers_sharing_a_prefix_are_distinct() {
        let a = ConversationId::external("sameprefix-agent-a").unwrap();
        let b = ConversationId::external("sameprefix-agent-b").unwrap();
        assert_ne!(a, b);
        assert_eq!(a.id8(), b.id8());
        // The same text through both constructors differs only in the short form, not in identity of text.
        assert_eq!(a.as_str(), ConversationId::native("sameprefix-agent-a").unwrap().as_str());
    }
}
