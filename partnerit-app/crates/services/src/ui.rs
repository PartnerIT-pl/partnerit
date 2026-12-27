//! The only way the services reach a person: the [`UiPort`] the window implements, and the [`FrameSink`] of one open
//! stream (a terminal, a desktop view) that the window hands in when the page opens it.
//!
//! What goes through the port is what the page already gets today, unchanged:
//! - **events**: today's event names (`sessions`, `agents`, `sync`, `kb_changed`, ...) with their JSON payloads;
//! - **questions**: the open questions of one kind as the page shows them (`ssh-prompts`, `rdp-prompts`, `vnc-prompts`,
//!   `console-prompts`, `web-prompts`, `sessions-prompts`). The person's answer comes back through the services' answer functions (`prompt_answer`,
//!   `rdp_prompt_answer`, ...), deserialised straight into their secret types; a typed value never travels in an event;
//! - **approvals**: the pending holds of the approval gate (`approvals`); the decision comes back through
//!   `approval_decide`. How a hold ended is the event `approvals-ended` (`holds.rs`).
//!
//! Frames (terminal bytes and the pictures of RDP, VNC and web views) do not go through the port: each open stream has
//! its own [`FrameSink`], so a slow view cannot hold back an event or a question.

use serde::Serialize;
use serde_json::value::RawValue;

/// The event that carries the pending holds to the page.
pub const APPROVALS_EVENT: &str = "approvals";

/// A kind of question queue: which event carries it to the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionQueue {
    /// `ssh` and `su` (passwords, host keys): `ssh-prompts`.
    Ssh,
    /// RDP certificates and passwords: `rdp-prompts`.
    Rdp,
    /// VNC passwords: `vnc-prompts`.
    Vnc,
    /// The passwords the devices behind Telnet and serial consoles ask for: `console-prompts`.
    Console,
    /// The questions of the web sessions: `web-prompts`.
    Web,
    /// The agents' requests for the person's own sessions (`session_request`, `handover.rs`): `sessions-prompts`.
    Sessions,
}

impl QuestionQueue {
    pub fn event(self) -> &'static str {
        match self {
            QuestionQueue::Ssh => crate::prompts::EVENT,
            QuestionQueue::Rdp => crate::rdp_prompts::EVENT,
            QuestionQueue::Vnc => crate::vnc_prompts::EVENT,
            QuestionQueue::Console => crate::console_prompts::EVENT,
            QuestionQueue::Web => crate::web_prompts::EVENT,
            QuestionQueue::Sessions => crate::handover::EVENT,
        }
    }
}

/// The person's side of the services: the window implements it on the Tauri page, later the core on its link to a
/// window.
pub trait UiPort: Send + Sync + 'static {
    /// One event to the page: its name and its JSON payload, serialised once by the services.
    fn emit(&self, event: &str, payload: &RawValue);

    /// The queue of open questions of one kind changed; `view` is the whole queue as the page shows it.
    fn questions(&self, queue: QuestionQueue, view: &RawValue) {
        self.emit(queue.event(), view);
    }

    /// The pending holds of the approval gate changed; `holds` is the whole list as the panel shows it.
    fn approvals(&self, holds: &RawValue) {
        self.emit(APPROVALS_EVENT, holds);
    }

    /// Whether a person's window is attached now. Without one nothing waits for the person: a question is refused at
    /// once and a call the approval gate would hold is refused (`partnerit_approvals::operator`). A port whose page
    /// lives as long as the services is always attached.
    fn attached(&self) -> bool {
        true
    }
}

/// Serialises `payload` once and hands it to the port. A payload that does not serialise is not sent (the window did
/// the same: Tauri's `emit` failed and its error was ignored).
pub fn emit<S: Serialize>(ui: &dyn UiPort, event: &str, payload: S) {
    if let Some(raw) = raw(&payload) {
        ui.emit(event, &raw);
    }
}

/// [`UiPort::questions`] with a typed view.
pub fn questions<S: Serialize>(ui: &dyn UiPort, queue: QuestionQueue, view: S) {
    if let Some(raw) = raw(&view) {
        ui.questions(queue, &raw);
    }
}

/// [`UiPort::approvals`] with the typed holds.
pub fn approvals<S: Serialize>(ui: &dyn UiPort, holds: S) {
    if let Some(raw) = raw(&holds) {
        ui.approvals(&raw);
    }
}

fn raw<S: Serialize>(payload: &S) -> Option<Box<RawValue>> {
    serde_json::to_string(payload).ok().and_then(|s| RawValue::from_string(s).ok())
}

/// A port that sends nothing: services without a person (tests).
pub struct NoUi;

impl UiPort for NoUi {
    fn emit(&self, _event: &str, _payload: &RawValue) {}
}

/// One message of a stream to the page, as the Tauri channel carries it: a JSON text (control messages, kept in order
/// with the bytes) or raw bytes (terminal output, a picture's rectangle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Json(String),
    Raw(Vec<u8>),
}

/// The page is gone: nothing more can be sent on this stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkClosed;

/// The receiving end of one open stream (a terminal subscription, a desktop view).
pub trait FrameSink: Send + Sync + 'static {
    fn send(&self, frame: Frame) -> Result<(), SinkClosed>;
    /// A desktop view's levels (`desktop_view.rs`): their relative sizes, the best first, and the level it starts at.
    /// The link's frame stream follows the levels from then on; a sink without a link ignores them.
    fn adapt(&self, _sizes: Vec<f64>, _start: usize) {}
    /// New relative sizes of the levels (the view's share of JPEG bytes moved); the level stays.
    fn level_sizes(&self, _sizes: Vec<f64>) {}
    /// The level the view's next update should be sent at; `None` when the sink does not choose (the start level
    /// stays).
    fn level(&self) -> Option<usize> {
        None
    }
}

/// A closure is a sink (the tests record frames this way).
impl<F> FrameSink for F
where
    F: Fn(Frame) -> Result<(), SinkClosed> + Send + Sync + 'static,
{
    fn send(&self, frame: Frame) -> Result<(), SinkClosed> {
        self(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(String, String)>>);

    impl UiPort for Recorder {
        fn emit(&self, event: &str, payload: &RawValue) {
            self.0.lock().unwrap().push((event.to_string(), payload.get().to_string()));
        }
    }

    #[derive(Serialize)]
    struct View {
        zeta: u32,
        alpha: &'static str,
    }

    #[test]
    fn a_payload_keeps_the_bytes_the_window_sent_before() {
        let r = Recorder::default();
        emit(&r, "x", View { zeta: 1, alpha: "a" });
        questions(&r, QuestionQueue::Rdp, View { zeta: 2, alpha: "b" });
        approvals(&r, Vec::<u8>::new());
        let got = r.0.lock().unwrap().clone();
        // Field order as declared, exactly as `serde_json::to_string` writes it (Tauri's own serialisation).
        assert_eq!(got[0], ("x".into(), r#"{"zeta":1,"alpha":"a"}"#.into()));
        assert_eq!(got[1], ("rdp-prompts".into(), r#"{"zeta":2,"alpha":"b"}"#.into()));
        assert_eq!(got[2], ("approvals".into(), "[]".into()));
    }

    #[test]
    fn the_question_queues_keep_their_event_names() {
        assert_eq!(QuestionQueue::Ssh.event(), "ssh-prompts");
        assert_eq!(QuestionQueue::Vnc.event(), "vnc-prompts");
        assert_eq!(QuestionQueue::Console.event(), "console-prompts");
        assert_eq!(QuestionQueue::Web.event(), "web-prompts");
        assert_eq!(QuestionQueue::Sessions.event(), "sessions-prompts");
    }
}
