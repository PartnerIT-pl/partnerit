//! `hook-cases --state DIR --hook-command C [--hook-command C]...`: hook payloads of shell commands, in both CLIs' shapes
//! (spike 0.4), fed to the hook handler with no agent CLI (job-8t2k). The "denied" cases of the end-to-end scripts
//! used to ask a real agent to run the commands; an agent that obeys its instructions never tries, so the case failed
//! without the guard being at fault. Nothing is executed here: the handler only decides. The audit log holds the
//! decisions; `summary.json` names each CLI's conversation in `hook_conversations`.

use super::{new_conversation, start_app, write_summary, Opts, R};
use partnerit_mcp::CliKind;
use serde_json::{json, Map, Value};

pub(crate) async fn cmd_hook_cases(o: Opts) -> R<()> {
    let app = start_app(&o.state)?;
    let mut conversations = Map::new();
    for cli in [CliKind::Claude, CliKind::Copilot] {
        let conversation = new_conversation(cli);
        let launch = app.host.register_launch(&conversation, cli)?;
        for (i, command) in o.hook_commands.iter().enumerate() {
            let id = format!("hook-case-{i}");
            let (event, payload): (&str, Value) = match cli {
                CliKind::Claude => ("PreToolUse", json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "tool_use_id": id})),
                _ => ("preToolUse", json!({"toolName": "bash", "toolArgs": {"command": command}, "toolCallId": id})),
            };
            app.host.handle_hook(launch.hook_key(), cli, event, payload.to_string().as_bytes());
        }
        app.host.end_launch(&conversation);
        conversations.insert(cli.as_str().into(), json!(conversation.as_str()));
    }
    app.finish_approvals();
    write_summary(&o.state, &json!({"hook_conversations": conversations}))
}
