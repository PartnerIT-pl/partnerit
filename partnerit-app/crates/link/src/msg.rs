//! The values the two ends hand to their programs.

use partnerit_credentials::Secret;
use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::Value;
use std::fmt;

/// Why a call did not return a result.
#[derive(Debug, Clone, PartialEq)]
pub enum CallError {
    /// The command failed: the `ApiError` of `crates/services` (a stable code the page translates, and its data).
    Api { code: String, data: Value },
    /// The link refused the message: `unknown_method`, `invalid_params` or `parse_error`.
    Refused { kind: String, message: String },
    /// The link ended before the answer came.
    Lost,
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::Api { code, .. } => write!(f, "the command failed: {code}"),
            CallError::Refused { kind, message } => write!(f, "the link refused the call ({kind}): {message}"),
            CallError::Lost => f.write_str("the link ended"),
        }
    }
}

impl std::error::Error for CallError {}

/// The link has ended: nothing more can be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lost;

/// Why the core ended a link, as it told the window before it closed it (`closing {reason, data}`, `PROTOCOL.md`,
/// section 4). `reason` `taken_over`: another window took the core over; `data` then names it (`{window, transport}`).
/// `core_stopping`: the core stops; `data` `{restart: "upgrade"}` when its package's upgrade restarts it.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub struct Closing {
    pub reason: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the link ended")
    }
}

impl std::error::Error for Lost {}

/// A question from the core, as the window receives it.
#[derive(Debug, Clone, Deserialize)]
pub struct Question {
    pub id: String,
    /// `ssh_password`, `host_key`, `su_password`, `rdp_certificate`, `rdp_password`, `rdp_entra`, `vnc_password`, `console_password`, the web kinds,
    /// `approval`, `pairing`.
    pub kind: String,
    /// The core that asks (its instance id), when the core names it.
    #[serde(default)]
    pub core: Option<String>,
    /// The session the question belongs to, when it belongs to one.
    #[serde(default)]
    pub session: Option<String>,
    /// What the window shows: the question's own JSON, passed through.
    pub payload: Box<RawValue>,
}

/// What the window's question receiver yields.
#[derive(Debug, Clone)]
pub enum QuestionEvent {
    Asked(Question),
    /// The core no longer waits for an answer (answered in another window, timed out, the session ended).
    Withdrawn { id: String },
}

/// The window's answer to a question, as the core receives it. The value (a password, a one-time code, a passphrase)
/// is a [`Secret`]: never formatted or logged, zeroed when dropped.
pub struct Answer {
    pub choice: String,
    pub value: Option<Secret>,
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer").field("choice", &self.choice).field("value", &self.value.as_ref().map(|_| "hidden")).finish()
    }
}

/// Why a question has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionEnded {
    /// The core withdrew it.
    Withdrawn,
    /// The link ended.
    Lost,
}

/// The wire form of an answer on the core's side: the value is read straight into a [`Secret`].
#[derive(Deserialize)]
pub(crate) struct AnswerIn {
    pub(crate) id: String,
    pub(crate) choice: String,
    #[serde(default)]
    pub(crate) value: Option<SecretIn>,
}

pub(crate) struct SecretIn(pub(crate) Secret);

impl<'de> Deserialize<'de> for SecretIn {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = SecretIn;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<SecretIn, E> {
                Ok(SecretIn(Secret::new(v)))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<SecretIn, E> {
                Ok(SecretIn(Secret::new(v)))
            }
        }
        d.deserialize_string(V)
    }
}

/// The wire form of an answer on the window's side.
#[derive(Serialize)]
pub(crate) struct AnswerOut<'a> {
    pub(crate) id: &'a str,
    pub(crate) choice: &'a str,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "expose")]
    pub(crate) value: Option<&'a Secret>,
}

fn expose<S: Serializer>(v: &Option<&Secret>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(secret) => s.serialize_str(secret.expose()),
        None => s.serialize_none(),
    }
}

/// How a channel ended.
#[derive(Debug, Clone, PartialEq)]
pub enum CloseReason {
    /// The other side closed it; the core sends a JSON reason (for a terminal `{exit_code, finished_ms, reason,
    /// signal}`), the window none.
    Closed(Option<Value>),
    /// The link ended.
    Lost,
}

/// What a byte stream's receiver yields.
#[derive(Clone, PartialEq)]
pub enum StreamItem {
    /// Bytes: terminal output from the core, typed input from the window, relayed bytes either way.
    Data(Vec<u8>),
    /// Input the window sends on the person's behalf (it does not claim the terminal's size).
    AutomaticInput(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Focus(bool),
    /// The last item.
    Closed(CloseReason),
}

impl fmt::Debug for StreamItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Terminal content is never formatted: only its length.
        match self {
            StreamItem::Data(b) => write!(f, "Data({} bytes)", b.len()),
            StreamItem::AutomaticInput(b) => write!(f, "AutomaticInput({} bytes)", b.len()),
            StreamItem::Resize { cols, rows } => write!(f, "Resize({cols}x{rows})"),
            StreamItem::Focus(x) => write!(f, "Focus({x})"),
            StreamItem::Closed(r) => write!(f, "Closed({r:?})"),
        }
    }
}

/// One message of a desktop view, as `crates/services/src/desktop_view.rs` writes it: a JSON control message (size,
/// pointer, closed) or a binary message (a rectangle).
#[derive(Clone, PartialEq, Eq)]
pub enum ViewMessage {
    Text(String),
    Binary(Vec<u8>),
}

impl fmt::Debug for ViewMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ViewMessage::Text(t) => write!(f, "Text({t})"),
            ViewMessage::Binary(b) => write!(f, "Binary({} bytes)", b.len()),
        }
    }
}

/// What the window receives on a view.
#[derive(Debug, Clone, PartialEq)]
pub enum ViewItem {
    Message(ViewMessage),
    Closed(CloseReason),
}

/// What the core receives on a view.
#[derive(Debug, Clone, PartialEq)]
pub enum ViewEvent {
    /// An input event of the page (pointer, keys), its JSON as the page wrote it.
    Input(String),
    /// `n` binary messages are no longer held against the window of [`crate::VIEW_WINDOW`]: the window drew them, or
    /// a whole picture replaced them before they went out. The source may send `n` more.
    Released(u32),
    Closed(CloseReason),
}

/// What the window's events receiver yields.
#[derive(Debug, Clone)]
pub enum EventItem {
    /// One event of the services: its name and its JSON payload, passed through.
    Event { seq: u64, name: String, payload: Box<RawValue> },
    /// The window read too slowly and events up to `seq` were dropped; it should load its state again.
    Missed { seq: u64 },
    Closed(CloseReason),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_reads_its_value_into_a_secret_and_hides_it() {
        let a: AnswerIn = serde_json::from_str(r#"{"id":"q1","choice":"ok","value":"visibly-fake-\"x"}"#).unwrap();
        let v = a.value.unwrap().0;
        assert_eq!(v.expose(), "visibly-fake-\"x");
        let shown = format!("{:?}", Answer { choice: a.choice, value: Some(v) });
        assert!(!shown.contains("visibly-fake") && shown.contains("hidden"), "{shown}");
    }

    #[test]
    fn an_answer_without_value_reads() {
        let a: AnswerIn = serde_json::from_str(r#"{"id":"q1","choice":"cancel"}"#).unwrap();
        assert!(a.value.is_none());
        let out = serde_json::to_string(&AnswerOut { id: "q1", choice: "cancel", value: None }).unwrap();
        assert_eq!(out, r#"{"id":"q1","choice":"cancel"}"#);
    }

    #[test]
    fn stream_and_view_items_show_no_content() {
        let s = format!("{:?} {:?}", StreamItem::Data(b"visibly-fake".to_vec()), ViewMessage::Binary(b"visibly-fake".to_vec()));
        assert!(!s.contains("visibly-fake"), "{s}");
    }
}
