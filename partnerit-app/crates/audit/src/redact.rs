//! The redaction contract and the injected clock.

use time::{OffsetDateTime, UtcOffset};

use crate::model::SecretFormat;

/// One place where a redactor found a secret. Positions are byte offsets into the text the redactor received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Identifier of the rule that fired. Never the matched text.
    pub rule: String,
    /// Byte offset of the match in the original text.
    pub position: usize,
    /// Byte length of the match in the original text.
    pub length: usize,
    /// Whether the match can be a real token of its type, when the redactor checks that.
    pub format: Option<SecretFormat>,
}

/// Result of redacting one text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    /// The text with every match replaced (for example by `[REDACTED:<rule>:<n>]`).
    pub text: String,
    /// One entry per match.
    pub hits: Vec<Hit>,
}

/// Removes secrets from free text. The real rule set lives in other crates; the writer cannot be built without one.
pub trait Redactor: Send + Sync {
    /// Returns the redacted text and the hits. Must not keep or log the matched text.
    fn redact(&self, text: &str) -> Redacted;
}

/// Source of the record timestamps.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> OffsetDateTime;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Formats a time as `YYYY-MM-DDTHH:MM:SS.mmmZ` (RFC 3339, UTC, fixed width, millisecond precision).
pub fn format_rfc3339_millis(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}
