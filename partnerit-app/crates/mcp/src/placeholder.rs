//! PLACEHOLDER: a redactor that changes nothing.
//!
//! The audit writer requires a [`partnerit_audit::Redactor`]. The real secret rules are the secrets work package (stage 6);
//! until it exists, the window and the test driver pass this one. Replace every use of it when the rules exist.

use partnerit_audit::{Redacted, Redactor};

/// PLACEHOLDER until the secret rules exist: returns the text unchanged and reports no hits.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassThroughRedactor;

impl Redactor for PassThroughRedactor {
    fn redact(&self, text: &str) -> Redacted {
        Redacted { text: text.to_string(), hits: Vec::new() }
    }
}
