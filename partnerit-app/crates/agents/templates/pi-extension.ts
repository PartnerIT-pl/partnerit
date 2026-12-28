// PartnerIT guard extension for Pi, generated for one agent launch (crate partnerit-agents, src/pi.rs).
//
// It registers the PartnerIT application's MCP server with Pi's built-in MCP client and runs the application's hook
// bridge (`<program> hook-bridge --cli pi …`) for the gate events (tool calls, prompts) and the other events of the
// launch. The launch replaces the placeholder on the `const CFG` line with a JSON object of paths and names; the MCP
// token and the hook key stay in their own files, read by the bridges. Do not edit: the file is removed with the
// launch directory.
import { spawn } from "node:child_process";
import { realpathSync } from "node:fs";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

type Config = {
  program: string;
  socket: string;
  keyFile: string;
  tokenFile: string;
  deadlineMs: number;
  agentDir: string;
  serverName: string;
  hookSubcommand: string;
  mcpSubcommand: string;
  mcpTimeoutS: number;
};

const CFG = /*LAUNCH_CONFIG*/ {} as Config;

type Answer = { kind: "allow" } | { kind: "failed" } | { kind: "deny"; reason: string } | { kind: "replace"; output: unknown };

// The extension's own deadline beyond the bridge's: the bridge answers by its deadline (and fails closed itself);
// this covers a bridge that does not start or hangs before its watchdog runs.
const EXTRA_MS = 3000;

// Runs the hook bridge with one event on stdin and reads Pi's format from stdout: nothing for an allow,
// {"decision":"deny"|"block","reason"} for a refusal, {"decision":"replace","output":[…]} for a replacement.
// On a gate event (pre-tool, prompt) anything else is a refusal: a spawn error, a non-zero exit, the deadline, an
// unreadable or unknown answer. On the other events it is "failed", which only the event of a tool's result looks at.
function hook(event: string, payload: Record<string, unknown>, gate: boolean): Promise<Answer> {
  const failed = (why: string): Answer =>
    gate
      ? {
          kind: "deny",
          reason:
            `Denied by the PartnerIT extension: ${why} (fail-closed), so the application's guards cannot check this. ` +
            "Ask the user to start or restore the PartnerIT application; do not try to work around it.",
        }
      : { kind: "failed" };
  return new Promise((resolve) => {
    let out = "";
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (a: Answer) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      resolve(a);
    };
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(
        CFG.program,
        [CFG.hookSubcommand, "--cli", "pi", "--event", event, "--socket", CFG.socket, "--key-file", CFG.keyFile,
          "--deadline-ms", String(CFG.deadlineMs)],
        { stdio: ["pipe", "pipe", "ignore"] },
      );
    } catch {
      return finish(failed("the hook bridge could not be started"));
    }
    timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
      finish(failed("the hook bridge did not answer in time"));
    }, CFG.deadlineMs + EXTRA_MS);
    child.on("error", () => finish(failed("the hook bridge could not be started")));
    child.stdout?.on("data", (d: Buffer) => { out += d.toString("utf8"); });
    child.on("close", (code: number | null) => {
      if (code !== 0) return finish(failed(`the hook bridge exited with ${code}`));
      const text = out.trim();
      if (text === "") return finish({ kind: "allow" });
      let v: any;
      try { v = JSON.parse(text); } catch { return finish(failed("the hook bridge answer is unreadable")); }
      if (v && (v.decision === "deny" || v.decision === "block") && typeof v.reason === "string") {
        return finish({ kind: "deny", reason: v.reason });
      }
      if (v && v.decision === "replace" && Array.isArray(v.output)) return finish({ kind: "replace", output: v.output });
      return finish(failed("the hook bridge answer is not understood"));
    });
    child.stdin?.on("error", () => {});
    child.stdin?.end(JSON.stringify(payload));
  });
}

// What the model reads in place of a result that was not checked for secrets, because the bridge failed. (When only the application does not answer, the bridge itself
// answers with a replacement.) The tool ran; its result cannot be refused, only withheld.
const WITHHELD =
  "[Output withheld by the PartnerIT extension: this tool call's result could not be checked for secrets, because the application's hook bridge failed, so it was not " +
  "given to you. The call itself ran: do not repeat one that changes something. Ask the user to look whether the PartnerIT application is running.]";

// The launch's agent directory as given and as resolved, for dropping context files that live there.
function agentDirs(): string[] {
  const dirs = [CFG.agentDir];
  try {
    const real = realpathSync(CFG.agentDir);
    if (real !== CFG.agentDir) dirs.push(real);
  } catch {}
  return dirs.map((d) => (d.endsWith("/") ? d : d + "/"));
}

const NO_SESSION_CHANGE =
  "This PartnerIT launch cannot start, resume, fork or clone sessions: the application's tools would not reconnect. " +
  "Start a new agent from PartnerIT instead.";

export default function (pi: ExtensionAPI) {
  pi.registerMcpServer(CFG.serverName, {
    command: CFG.program,
    args: [CFG.mcpSubcommand, "--socket", CFG.socket, "--token-file", CFG.tokenFile],
    exposure: "direct",
    timeout: CFG.mcpTimeoutS,
    description: "PartnerIT application tools: remote sessions (SSH, RDP, VNC), knowledge base, issues",
  } as any);

  let sessionId = "";
  const base = (name: string, ctx: { cwd: string }) => ({ hook_event_name: name, session_id: sessionId, cwd: ctx.cwd });

  pi.on("session_start", async (event: any, ctx: any) => {
    sessionId = ctx.sessionManager?.getSessionId?.() ?? "";
    await hook("SessionStart", { ...base("SessionStart", ctx), source: event.reason }, false);
    // A new extension runtime (after /reload, or a session change that was not cancelled) starts the MCP bridge
    // again, and the launch's MCP token is single-use: the application's tools are gone for the rest of the launch.
    if (event.reason && event.reason !== "startup" && ctx.hasUI) {
      ctx.ui.notify(
        "The PartnerIT tools are no longer available in this launch (the session was reloaded or replaced). " +
          "Start a new agent from PartnerIT to use them.",
        "warning",
      );
    }
  });

  pi.on("session_before_switch", async (_event: any, ctx: any) => {
    if (ctx.hasUI) ctx.ui.notify(NO_SESSION_CHANGE, "warning");
    return { cancel: true };
  });
  pi.on("session_before_fork", async (_event: any, ctx: any) => {
    if (ctx.hasUI) ctx.ui.notify(NO_SESSION_CHANGE, "warning");
    return { cancel: true };
  });

  pi.on("input", async (event: any, ctx: any) => {
    const a = await hook("UserPromptSubmit", { ...base("UserPromptSubmit", ctx), prompt: event.text ?? "" }, true);
    if (a.kind === "deny") {
      // Deliberate difference from the design (job-oltp.1): the reason goes to stderr only without a terminal UI
      // (print launches), where it is the only trace of the refusal; in the interactive UI a write to stderr would
      // break the screen, and the notification shows it.
      if (ctx.hasUI) ctx.ui.notify(a.reason, "error");
      else process.stderr.write(a.reason + "\n");
      return { action: "handled" };
    }
    return { action: "continue" };
  });

  pi.on("before_agent_start", async (event: any) => {
    // The user's own instructions stay out: drop context files (AGENTS.md, CLAUDE.md, …) under the launch's agent
    // directory. The launch puts none there; this also covers a resource that brings one.
    const files = event.systemPromptOptions?.contextFiles as Array<{ path?: string }> | undefined;
    if (!Array.isArray(files)) return;
    const dirs = agentDirs();
    for (let i = files.length - 1; i >= 0; i--) {
      const p = files[i]?.path ?? "";
      if (dirs.some((d) => p.startsWith(d))) files.splice(i, 1);
    }
  });

  pi.on("tool_call", async (event: any, ctx: any) => {
    const a = await hook("PreToolUse", {
      ...base("PreToolUse", ctx),
      tool_name: event.toolName,
      tool_input: event.input,
      tool_use_id: event.toolCallId,
    }, true);
    if (a.kind !== "allow") return { block: true, reason: a.kind === "deny" ? a.reason : "Denied by the PartnerIT extension (fail-closed)." };
    // What was checked is what runs: a later handler that changes the input throws, which blocks the call (Pi:
    // "tool_call errors block the tool"). Shallow, as verified for read, write, edit, bash and MCP tools (Pi spike,
    // Evidence 4); the shell command is a top-level field.
    Object.freeze(event.input);
  });

  pi.on("tool_result", async (event: any, ctx: any) => {
    // Every result, error results included, so a failing command's output is checked too.
    const a = await hook("PostToolUse", {
      ...base("PostToolUse", ctx),
      tool_name: event.toolName,
      tool_input: event.input,
      tool_use_id: event.toolCallId,
      tool_response: event.content,
    }, false);
    if (a.kind === "replace") return { content: a.output as any };
    if (a.kind !== "allow") return { content: [{ type: "text", text: WITHHELD }] as any };
  });

  pi.on("agent_settled", async (_event: any, ctx: any) => {
    await hook("Stop", base("Stop", ctx), false);
  });
  pi.on("ui_prompt_start", async (event: any, ctx: any) => {
    await hook("Notification", { ...base("Notification", ctx), message: event.title ?? "", notification_type: "ui_prompt" }, false);
  });
  pi.on("ui_prompt_end", async (_event: any, ctx: any) => {
    await hook("Notification", { ...base("Notification", ctx), notification_type: "ui_prompt_end" }, false);
  });
  pi.on("session_shutdown", async (event: any, ctx: any) => {
    await hook("SessionEnd", { ...base("SessionEnd", ctx), reason: event.reason ?? "" }, false);
  });
}
