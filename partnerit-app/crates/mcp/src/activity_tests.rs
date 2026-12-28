//! The events are those that the installed programs sent (see the module's documentation), with fake identifiers and without the
//! fields that are not looked at.

use super::*;
use crate::{Host, HostConfig, HostEvent};
use partnerit_identity::ConversationId;
use serde_json::json;
use std::sync::Arc;
use ActivityState::{Done, NeedsPerson, None as Nothing, Working};

struct Run {
    host: Arc<Host>,
    conversation: ConversationId,
    cli: CliKind,
    key: String,
    events: tokio::sync::broadcast::Receiver<HostEvent>,
    _dir: tempfile::TempDir,
}

impl Run {
    fn of(cli: CliKind) -> Run {
        let dir = tempfile::tempdir().unwrap();
        let config = partnerit_audit::WriterConfig { device_id: "device-fake-activity".into() };
        let writer = partnerit_audit::Writer::open(dir.path().join("audit.jsonl"), config, Arc::new(crate::PassThroughRedactor), Arc::new(partnerit_audit::SystemClock));
        let audit = Arc::new(writer.unwrap());
        let host = Host::new(HostConfig { app_version: "0.0.0-test".into(), user_id: None }, audit);
        let conversation = ConversationId::native("conv-fake-activity").unwrap();
        let key = host.register_launch(&conversation, cli).unwrap().hook_key().to_string();
        let events = host.subscribe();
        Run { host, conversation, cli, key, events, _dir: dir }
    }

    fn send(&self, event: &str, payload: Value) -> Decision {
        self.host.handle_hook(&self.key, self.cli, event, payload.to_string().as_bytes())
    }

    fn state(&self) -> ActivityState {
        self.host.activity(&self.conversation).state
    }

    /// The state after the event.
    fn after(&self, event: &str, payload: Value) -> ActivityState {
        self.send(event, payload);
        self.state()
    }

    /// The states announced since the last look.
    fn heard(&mut self) -> Vec<ActivityState> {
        let mut out = Vec::new();
        while let Ok(e) = self.events.try_recv() {
            if let HostEvent::Activity { activity, .. } = e {
                out.push(activity.state);
            }
        }
        out
    }
}

fn bash(id: &str) -> Value {
    json!({"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "make test"}, "tool_use_id": id})
}

fn with(mut v: Value, more: Value) -> Value {
    v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    v
}

#[test]
fn a_turn_of_claude_code_is_heard_once_per_change() {
    let mut r = Run::of(CliKind::Claude);
    assert_eq!(r.after("SessionStart", json!({"source": "startup"})), Nothing);
    assert_eq!(r.after("UserPromptSubmit", json!({"prompt": "FAKE"})), Working);
    let since = r.host.activity(&r.conversation).since;
    assert!(since > 1_700_000_000_000);
    for id in ["a", "b", "c"] {
        assert_eq!(r.after("PreToolUse", bash(id)), Working);
        assert_eq!(r.after("PostToolUse", bash(id)), Working);
    }
    assert_eq!(r.host.activity(&r.conversation).since, since);
    // Compacting the conversation in the middle of a turn starts the session again.
    assert_eq!(r.after("SessionStart", json!({"source": "compact"})), Working);
    assert_eq!(r.after("Stop", json!({"stop_hook_active": false, "background_tasks": [], "session_crons": []})), Done);
    assert_eq!(r.heard(), [Working, Done]);
    // An API error, and /clear.
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    assert_eq!(r.after("StopFailure", json!({"error": "rate_limit"})), Done);
    assert_eq!(r.after("SessionEnd", json!({"reason": "clear"})), Nothing);
    assert_eq!(r.after("SessionStart", json!({"source": "clear"})), Nothing);
    assert_eq!(r.heard(), [Working, Done, Nothing]);
}

#[test]
fn claude_code_and_codex_tell_an_interruption() {
    for cli in [CliKind::Claude, CliKind::Codex] {
        let r = Run::of(cli);
        r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
        assert_eq!(r.after("Interrupt", json!({"source": "user", "reason": "stop", "via": "terminal"})), Done, "{cli}");
        r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
        r.send("PreToolUse", bash("a"));
        assert_eq!(r.after("PermissionRequest", with(bash("a"), json!({"tool_use_id": null}))), NeedsPerson, "{cli}");
        assert_eq!(r.after("Interrupt", json!({"source": "user", "reason": "permission_denied"})), Done, "{cli}");
    }
}

#[test]
fn a_permission_of_claude_code_is_asked_and_given() {
    let mut r = Run::of(CliKind::Claude);
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    r.send("PreToolUse", bash("a"));
    r.send("PreToolUse", bash("b"));
    assert_eq!(r.after("PermissionRequest", with(bash("b"), json!({"tool_use_id": null}))), NeedsPerson);
    assert_eq!(r.after("Notification", json!({"notification_type": "permission_prompt"})), NeedsPerson);
    // The other call ends while the question waits.
    assert_eq!(r.after("PostToolUse", bash("a")), NeedsPerson);
    assert_eq!(r.after("PostToolUse", bash("b")), Working);
    assert_eq!(r.heard(), [Working, NeedsPerson, Working]);
    // Its own question tool, and the notice of the automatic mode.
    let ask = json!({"tool_name": "AskUserQuestion", "tool_input": {}, "tool_use_id": "q"});
    assert_eq!(r.after("PreToolUse", ask.clone()), NeedsPerson);
    assert_eq!(r.after("PostToolUse", ask), Working);
    assert_eq!(r.after("Notification", json!({"notification_type": "agent_needs_input"})), NeedsPerson);
    assert_eq!(r.after("PreToolUse", bash("c")), Working);
    r.send("Stop", json!({}));
    assert_eq!(r.after("Notification", json!({"notification_type": "agent_needs_input"})), Done, "of another session");
}

#[test]
fn background_work_of_claude_code() {
    let r = Run::of(CliKind::Claude);
    let task = |kind: &str| json!({"background_tasks": [{"id": "ad1", "type": kind, "status": "running", "description": "bg"}], "session_crons": []});
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    let sub = with(bash("x"), json!({"agent_id": "ad1", "agent_type": "general-purpose"}));
    r.send("PreToolUse", sub.clone());
    assert_eq!(r.after("Stop", task("subagent")), Working);
    assert_eq!(r.after("PostToolUse", sub), Working);
    // Its end wakes the main agent.
    assert_eq!(r.after("UserPromptSubmit", json!({"prompt": "<task-notification>"})), Working);
    assert_eq!(r.after("Stop", json!({"background_tasks": []})), Done);
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    assert_eq!(r.after("Stop", task("shell")), Done, "a server left running is no work on the answer");
}

#[test]
fn a_refused_prompt_or_call_starts_no_work() {
    let mut r = Run::of(CliKind::Claude);
    // What the prompt guard answers; the event itself is the same.
    let mut t = Tracker::new(CliKind::Claude);
    let seen = Seen::default();
    t.arrived(HookEventKind::Prompt, &seen, Instant::now());
    t.decided(HookEventKind::Prompt, &seen, &Decision::Block { reason: "FAKE".into() });
    assert_eq!(t.changed(), None);
    let private_key = format!("-----BEGIN {k}-----\n{}\n-----END {k}-----", "FAKE".repeat(64), k = "RSA PRIVATE KEY");
    assert!(matches!(r.send("UserPromptSubmit", json!({"prompt": private_key})), Decision::Block { .. }));
    assert_eq!(r.heard(), []);
    // A refused call does not run on.
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    assert!(matches!(r.send("PreToolUse", json!({"tool_name": "Bash", "tool_input": {"command": "ssh gpu"}, "tool_use_id": "a"})), Decision::Deny { .. }));
    assert!(r.host.activity.lock().unwrap()[&r.conversation].tools.is_empty());
    // A turn that Antigravity CLI may not begin.
    let mut r = Run::of(CliKind::Antigravity);
    assert!(matches!(r.send("PreInvocation", json!({"conversationId": "m", "rootConversationId": "m"})), Decision::Stop { .. }));
    assert_eq!(r.heard(), []);
}

#[test]
fn copilot_events() {
    let r = Run::of(CliKind::Copilot);
    let main = |v: Value| with(json!({"sessionId": "main", "timestamp": 1}), v);
    let sub = |v: Value| with(json!({"sessionId": "3cf", "agentId": "3cf", "parentAgentId": "main"}), v);
    let call = json!({"toolCallId": "c1", "toolName": "bash", "toolArgs": {"command": "make"}});
    r.send("sessionStart", main(json!({"source": "new"})));
    r.send("userPromptSubmitted", main(json!({"prompt": "FAKE"})));
    r.send("preToolUse", main(call.clone()));
    assert_eq!(r.after("permissionRequest", main(json!({"toolName": "bash"}))), Working, "sent before every call");
    assert_eq!(r.after("notification", main(json!({"notification_type": "permission_prompt", "hook_event_name": "Notification"}))), NeedsPerson);
    // Its session log says that the person answered, or stopped the turn.
    r.host.note_answered(&r.conversation, "c1");
    assert_eq!(r.state(), Working);
    r.host.note_interrupted(&r.conversation);
    assert_eq!(r.state(), Done);
    // A sub-agent in the background ends after the main agent.
    r.send("userPromptSubmitted", main(json!({"prompt": "FAKE"})));
    r.send("userPromptSubmitted", sub(json!({"prompt": "FAKE"})));
    assert_eq!(r.after("agentStop", main(json!({"stopReason": "end_turn"}))), Working);
    r.send("preToolUse", sub(call.clone()));
    r.send("postToolUse", sub(call));
    assert_eq!(r.after("agentStop", sub(json!({"stopReason": "end_turn"}))), Done);
    assert_eq!(r.after("notification", main(json!({"notification_type": "agent_idle"}))), Done);
}

#[test]
fn a_stop_of_a_sub_agent_is_not_the_stop_of_the_agent() {
    for (cli, stop, sub) in [
        (CliKind::Copilot, "agentStop", json!({"agentId": "sub"})),
        (CliKind::OpenCode, "Stop", json!({"session_id": "sub", "agent_id": "sub"})),
        (CliKind::Antigravity, "Stop", json!({"conversationId": "sub", "rootConversationId": "main"})),
        (CliKind::Codex, "Stop", json!({"agent_id": "sub"})),
        (CliKind::Grok, "Stop", json!({"agent_id": "sub"})),
    ] {
        let r = Run::of(cli);
        r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
        assert_eq!(r.after(stop, sub), Working, "{cli}");
        assert_eq!(r.after(stop, json!({})), Done, "{cli}");
    }
}

#[test]
fn opencode_and_pi_events() {
    let r = Run::of(CliKind::OpenCode);
    let call = json!({"session_id": "ses_1", "tool_name": "shell", "tool_input": {"command": "make"}, "tool_use_id": "c1"});
    r.send("UserPromptSubmit", json!({"session_id": "ses_1", "prompt": "FAKE"}));
    r.send("PreToolUse", call.clone());
    let asked = |kind: &str| json!({"session_id": "ses_1", "tool_use_id": "c1", "notification_type": kind});
    assert_eq!(r.after("Notification", asked("permission_prompt")), NeedsPerson);
    assert_eq!(r.after("Notification", asked("permission_replied")), Working);
    r.send("PostToolUse", call);
    let child = json!({"session_id": "ses_2", "agent_id": "ses_2", "prompt": "FAKE"});
    r.send("UserPromptSubmit", child.clone());
    assert_eq!(r.after("Stop", json!({"session_id": "ses_1"})), Working);
    assert_eq!(r.after("Stop", child), Done);
    // The result of the child wakes the main agent without a prompt.
    assert_eq!(r.after("Notification", json!({"session_id": "ses_1", "notification_type": "turn_started"})), Working);
    assert_eq!(r.after("Stop", json!({"session_id": "ses_1"})), Done);

    let r = Run::of(CliKind::Pi);
    let ui = |kind: &str| json!({"session_id": "p", "message": "FAKE", "notification_type": kind});
    assert_eq!(r.after("Notification", ui("ui_prompt")), NeedsPerson, "outside a turn as well");
    assert_eq!(r.after("Notification", ui("ui_prompt_end")), Nothing);
    r.send("UserPromptSubmit", json!({"session_id": "p", "prompt": "FAKE"}));
    assert_eq!(r.after("Stop", json!({"session_id": "p"})), Done, "also after Escape");
}

#[test]
fn antigravity_events() {
    let r = Run::of(CliKind::Antigravity);
    let main = |v: Value| with(json!({"conversationId": "m", "rootConversationId": "m", "transcriptPath": "/x/transcript_full.jsonl"}), v);
    let call = |step: u64| main(json!({"stepIdx": step, "toolCall": {"id": format!("f{step}"), "name": "run_command", "args": {"CommandLine": "make"}}}));
    r.send("UserPromptSubmit", json!({"session_id": "m", "prompt": "FAKE"}));
    r.send("SessionStart", main(json!({})));
    assert_eq!(r.after("PreInvocation", main(json!({"invocationNum": 0}))), Working);
    assert_eq!(r.host.transcript(&r.conversation), Some("/x/transcript_full.jsonl".into()));
    // The command went to the background; the turn ends before it.
    r.send("PreToolUse", call(2));
    r.send("PreInvocation", main(json!({"invocationNum": 1})));
    assert_eq!(r.after("Stop", main(json!({"fullyIdle": false, "terminationReason": "NO_TOOL_CALL"}))), Done);
    assert_eq!(r.after("PostToolUse", with(call(2), json!({"result": "Duration: 25s", "error": ""}))), Done);
    assert_eq!(r.after("PreInvocation", main(json!({"invocationNum": 0}))), Working, "the end of the command wakes it");
    assert_eq!(r.after("Stop", main(json!({"fullyIdle": true}))), Done);
}

#[test]
fn a_still_terminal_ends_a_turn_but_never_a_tool() {
    let begin = Instant::now();
    let at = |s: u64| begin + Duration::from_secs(s);
    let mut t = Tracker::new(CliKind::Copilot);
    let (none, tool) = (Seen::default(), Seen::result_of("bash", Some("c1")));
    let prompt = |t: &mut Tracker, s: u64| {
        t.arrived(HookEventKind::Prompt, &none, at(s));
        t.decided(HookEventKind::Prompt, &none, &Decision::Allow);
    };
    prompt(&mut t, 0);
    t.terminal(QUIET * 2, false, at(30));
    assert_eq!(t.state(), Working, "still for longer than the turn is old");
    t.terminal(QUIET, false, at(70));
    assert_eq!(t.state(), Done);
    prompt(&mut t, 100);
    t.arrived(HookEventKind::PreTool, &tool, at(101));
    t.terminal(QUIET * 60, false, at(4000));
    assert_eq!(t.state(), Working, "a long quiet tool");
    t.arrived(HookEventKind::PostTool, &tool, at(4001));
    t.terminal(QUIET, false, at(4061));
    assert_eq!(t.state(), Done);
    // A prompt that waited for the end of the turn: it goes on, or was taken into the turn that ended.
    prompt(&mut t, 5000);
    prompt(&mut t, 5001);
    t.arrived(HookEventKind::Stop, &none, at(5002));
    assert_eq!(t.state(), Working);
    t.terminal(Duration::from_secs(1), true, at(5020));
    assert_eq!(t.state(), Working);
    t.terminal(QUIET_AFTER_STOP, false, at(5030));
    assert_eq!(t.state(), Done);
}

#[test]
fn a_program_that_draws_again_has_its_answer() {
    let begin = Instant::now();
    let at = |s: u64| begin + Duration::from_secs(s);
    let mut t = Tracker::new(CliKind::Codex);
    let tool = Seen::result_of("Bash", Some("c1"));
    let asked = Seen { tool_name: Some("Bash".into()), ..Seen::default() };
    t.arrived(HookEventKind::PreTool, &tool, at(0));
    t.arrived(HookEventKind::PermissionRequest, &asked, at(0));
    t.terminal(Duration::ZERO, true, at(2));
    assert_eq!(t.state(), NeedsPerson, "drawn before the question");
    t.terminal(QUIET * 5, false, at(400));
    assert_eq!(t.state(), NeedsPerson, "a question waits as long as it takes");
    t.terminal(Duration::ZERO, true, at(410));
    assert_eq!(t.state(), Working);
    // It was only the person who typed.
    t.terminal(Duration::from_secs(4), false, at(420));
    assert_eq!(t.state(), NeedsPerson);
    t.terminal(Duration::ZERO, true, at(430));
    t.arrived(HookEventKind::PostTool, &tool, at(431));
    assert_eq!(t.state(), Working);
    t.arrived(HookEventKind::Stop, &Seen::default(), at(432));
    assert_eq!(t.state(), Done);
}

/// The order of Codex CLI 0.180.0: the event, a second later the title, and the spinner again once the person has answered.
#[test]
fn a_shown_question_ends_when_it_is_gone() {
    let mut r = Run::of(CliKind::Codex);
    let sign = |r: &Run, s: Sign| {
        r.host.note_sign(&r.conversation, s);
        r.state()
    };
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    r.send("PreToolUse", bash("a"));
    assert_eq!(r.after("PermissionRequest", with(bash("a"), json!({"tool_use_id": null}))), NeedsPerson);
    assert_eq!(sign(&r, Sign::Clear), NeedsPerson, "not shown yet");
    for s in [Sign::Perhaps, Sign::Asks, Sign::Asks] {
        assert_eq!(sign(&r, s), NeedsPerson);
    }
    assert_eq!(sign(&r, Sign::Clear), Working);
    assert_eq!(sign(&r, Sign::Clear), Working);
    // The next question while that tool still runs, and one shown right after another.
    r.send("PreToolUse", bash("b"));
    assert_eq!(r.after("PermissionRequest", with(bash("b"), json!({"tool_use_id": null}))), NeedsPerson);
    assert_eq!(sign(&r, Sign::Perhaps), NeedsPerson);
    assert_eq!(sign(&r, Sign::Clear), Working);
    assert_eq!(sign(&r, Sign::Perhaps), NeedsPerson);
    r.send("Interrupt", json!({}));
    assert_eq!(sign(&r, Sign::Clear), Done);
    assert_eq!(r.heard(), [Working, NeedsPerson, Working, NeedsPerson, Working, NeedsPerson, Done]);
    // A question that no event told of. What only looks like one is none by itself.
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    assert_eq!(sign(&r, Sign::Perhaps), Working);
    assert_eq!(sign(&r, Sign::Asks), NeedsPerson);
    assert_eq!(sign(&r, Sign::Perhaps), Working);
}

/// While the question is shown, the person may type into it for as long as they like.
#[test]
fn drawing_ends_only_a_question_that_is_not_shown() {
    let begin = Instant::now();
    let at = |s: u64| begin + Duration::from_secs(s);
    let mut t = Tracker::new(CliKind::Codex);
    t.arrived(HookEventKind::PreTool, &Seen::result_of("Bash", Some("c1")), at(0));
    t.arrived(HookEventKind::PermissionRequest, &Seen { tool_name: Some("Bash".into()), ..Seen::default() }, at(0));
    t.sign(Sign::Perhaps);
    t.terminal(Duration::ZERO, true, at(20));
    assert_eq!(t.state(), NeedsPerson);
    // The output is not known any more, or there is no such title: as before.
    t.sign(Sign::Unknown);
    assert_eq!(t.state(), Working);
}

#[test]
fn a_permission_of_antigravity_is_seen_on_its_screen() {
    let r = Run::of(CliKind::Antigravity);
    let sign = |s: Sign| {
        r.host.note_sign(&r.conversation, s);
        r.state()
    };
    assert_eq!(sign(Sign::Asks), NeedsPerson, "whether the folder is trusted, before the first prompt");
    assert_eq!(sign(Sign::Unknown), Nothing);
    let of = |id: &str, v: Value| with(json!({"conversationId": id, "rootConversationId": "m"}), v);
    let call = json!({"toolCall": {"id": "f1", "name": "run_command"}});
    r.send("PreInvocation", of("m", json!({})));
    r.send("PreToolUse", of("m", call.clone()));
    assert_eq!(sign(Sign::Asks), NeedsPerson);
    r.host.note_terminal(&r.conversation, QUIET * 10, false);
    assert_eq!(r.state(), NeedsPerson);
    assert_eq!(sign(Sign::Unknown), Working);
    r.send("PostToolUse", of("m", call.clone()));
    // A sub-agent asks after the end of the turn.
    r.send("PreInvocation", of("sub", json!({})));
    r.send("PreToolUse", of("sub", call));
    assert_eq!(sign(Sign::Asks), NeedsPerson);
    assert_eq!(r.after("Stop", of("m", json!({"fullyIdle": false}))), NeedsPerson);
    assert_eq!(sign(Sign::Unknown), Working);
    assert_eq!(r.after("Stop", of("sub", json!({}))), Done);
    // Its question for the person has events, which end it.
    let ask = json!({"toolCall": {"id": "f2", "name": "ask_question"}});
    assert_eq!(r.after("PreToolUse", of("m", ask.clone())), NeedsPerson);
    sign(Sign::Asks);
    assert_eq!(sign(Sign::Unknown), NeedsPerson);
    assert_eq!(r.after("PostToolUse", of("m", ask)), Working);
}

#[test]
fn an_ended_launch_and_one_without_events_do_nothing() {
    let r = Run::of(CliKind::Claude);
    r.host.note_terminal(&r.conversation, Duration::ZERO, true);
    assert_eq!(r.state(), Nothing);
    r.send("UserPromptSubmit", json!({"prompt": "FAKE"}));
    r.host.end_launch(&r.conversation);
    assert_eq!(r.host.activity(&r.conversation), Activity::default());
}
