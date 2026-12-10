//! A string that must never reach a log: its `Debug` output is fixed text.

/// Holds token text. There is deliberately no `Display` and `Debug` prints a placeholder, so a token cannot end up in a
/// log line or a panic message by accident; callers use [`Secret::expose`] where the text is really needed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}
