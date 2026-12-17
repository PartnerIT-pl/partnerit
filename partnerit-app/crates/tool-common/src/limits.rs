//! The sentences of a refused argument, the same in every tool family (owner's request, 2026-12-17: every answer to an
//! agent carries a descriptive reason).
//!
//! Each helper names the argument, the value that came and what is accepted, says in one clause what the limit
//! protects, says that nothing was done, and ends with what to do instead. The texts are for agents (English); they
//! never carry text the person typed or a secret: `got` is a number, or a name already passed through `shown`.

use std::fmt::Display;

/// The sentence every refusal before an action carries.
pub const NOTHING_DONE: &str = "Nothing was done.";

/// A number outside `min..=max`: "`timeout_s` is 7200 seconds, the allowed range is 1 to 3600 seconds: <why>. Nothing was
/// done. <advice>". `unit` is the plural noun ("seconds", "lines", "bytes") or empty for a plain count.
pub fn out_of_range(arg: &str, got: impl Display, min: impl Display, max: impl Display, unit: &str, why: &str, advice: &str) -> String {
    let u = if unit.is_empty() { String::new() } else { format!(" {unit}") };
    format!("`{arg}` is {got}{u}, the allowed range is {min} to {max}{u}: {why}. {NOTHING_DONE} {advice}")
}

/// A value of the wrong kind or form: "`port` came as 'abc', but a whole number from 1 to 65535 is expected: <why>.
/// Nothing was done. <advice>".
pub fn wrong_value(arg: &str, got: impl Display, expected: &str, why: &str, advice: &str) -> String {
    format!("`{arg}` came as {got}, but {expected} is expected: {why}. {NOTHING_DONE} {advice}")
}

/// A missing required argument: "Parameter `command` is required: <what it is for>. Nothing was done. <advice>".
pub fn missing(arg: &str, what: &str, advice: &str) -> String {
    format!("Parameter `{arg}` is required: {what}. {NOTHING_DONE} {advice}")
}

/// A value outside a fixed list: "`button` is 'x', the accepted values are left, right: <why>. Nothing was done. Call
/// again with one of them."
pub fn not_one_of(arg: &str, got: impl Display, accepted: &str, why: &str) -> String {
    format!("`{arg}` is '{got}', the accepted values are {accepted}: {why}. {NOTHING_DONE} Call again with one of them.")
}

/// A result cut to a limit: how much is shown of how much, which part, and how to get the rest.
/// "The output is cut: the first 200000 of 450000 bytes are shown; the rest is not returned (<why>). <how>"
pub fn cut(what: &str, shown: usize, total: Option<usize>, unit: &str, part: &str, why: &str, how: &str) -> String {
    let of = total.map(|t| format!(" of {t}")).unwrap_or_default();
    format!("The {what} is cut: {part} {shown}{of} {unit} {} shown; the rest is not returned ({why}). {how}", if shown == 1 { "is" } else { "are" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_message_has_the_value_the_limit_a_reason_and_the_advice() {
        let m = out_of_range("timeout_s", 7200, 1, 3600, "seconds", "one call must not hold the session for longer", "Start it as a background job instead.");
        assert!(m.contains("`timeout_s` is 7200 seconds") && m.contains("1 to 3600 seconds"), "{m}");
        assert!(m.contains("one call must not hold") && m.contains(NOTHING_DONE) && m.contains("background job"), "{m}");
    }

    #[test]
    fn the_other_helpers_name_the_argument_and_say_that_nothing_was_done() {
        for m in [
            wrong_value("port", "'abc'", "a whole number from 1 to 65535", "ssh connects to a TCP port", "Ask the user for the port."),
            missing("command", "the command line to run", "Give it and call again."),
            not_one_of("button", "x", "left, right, middle, double", "only these buttons exist"),
        ] {
            assert!(m.contains(NOTHING_DONE) && m.contains(": "), "{m}");
        }
        let c = cut("output", 200_000, Some(450_000), "bytes", "the first", "a tool result has a size limit", "Redirect it to a file.");
        assert!(c.contains("the first 200000 of 450000 bytes are shown") && c.contains("Redirect"), "{c}");
    }
}
