// PartnerIT guard plugin for OpenCode (server plugin, V2 API: `id` + `setup(ctx)`).
//
// The application writes this file into each launch directory and names it in the launch's inline configuration
// (`OPENCODE_CONFIG_CONTENT`), with its options there: no PARTNERIT_* variable reaches the agent. It runs inside the
// launch's private OpenCode server (`--standalone`) and hands every event to the core's hook bridge
// (`<program> hook-bridge --cli opencode`), which asks the application and prints one line of JSON (hook protocol 4).
//
// Design: docs/design/agent-clis-opencode.md, "The guard plugin". Every gate fails closed: a call or a prompt goes
// through only on an explicit `{"decision":"allow"}` line from the bridge.
//
// Plain ES module without dependencies: `node:child_process` is available in OpenCode's runtime (spike case B).

import { spawn } from "node:child_process"

// Largest bridge answer read. A replacement output can be large (the bridge withholds oversized outputs itself), but
// a misbehaving bridge must not fill the server's memory.
const MAX_ANSWER = 64 * 1024 * 1024

const FAIL_CLOSED =
  "Denied by the PartnerIT guard plugin: the application's guards could not check this call (fail-closed). Ask the " +
  "user to start or restore the PartnerIT application; do not try to work around it."

// What the model reads in place of a result that was not checked for secrets. The tool ran; its result cannot be refused, only withheld.
const WITHHELD =
  "[Output withheld by the PartnerIT guard plugin: this tool call's result could not be checked for secrets, because the application's hook bridge failed, so it was " +
  "not given to you. The call itself ran: do not repeat one that changes something. Ask the user to look whether the PartnerIT application is running.]"

// The withheld form of a result. A shell's `output` has a structure of its own; no field of the original is kept.
function withheld(result) {
  const o = result?.output
  const output = o !== null && typeof o === "object" ? { exitCode: null, wallTimeSeconds: 0, output: WITHHELD } : WITHHELD
  return { output, content: [{ type: "text", text: WITHHELD }] }
}

export default {
  id: "partnerit",
  async setup(ctx) {
    const o = ctx.options ?? {}
    const program = o.program
    const socket = o.socket
    const keyFile = o.keyFile
    // Without these the plugin cannot reach the application. Throwing makes OpenCode skip the plugin; no session-start
    // event is then sent, so the application shows the launch as not guarded from the start.
    if (typeof program !== "string" || typeof socket !== "string" || typeof keyFile !== "string") {
      throw new Error("PartnerIT guard plugin: options program, socket and keyFile are required")
    }
    const deadlineMs = Number.isFinite(o.deadlineMs) ? o.deadlineMs : 15000
    const waitMs = Number.isFinite(o.waitMs) ? o.waitMs : 18000
    const printMode = o.printMode === true
    const launchEnv = Array.isArray(o.launchEnv) ? o.launchEnv.filter((k) => typeof k === "string") : []
    const tmpdir = typeof o.tmpdir === "string" && o.tmpdir !== "" ? o.tmpdir : null
    // The session's location directory. Deliberately not a shell call's `workdir`: the application records a change of
    // directory whenever `cwd` changes, and a per-command directory would give spurious records; `workdir` stays in
    // `tool_input`, where the application reads the directory that an approval is bound to.
    const cwd = ctx.location?.directory ?? process.cwd()

    // One bridge run: the payload on stdin, one line of JSON on stdout. Resolves the parsed line, or null when the
    // bridge printed nothing (events that cannot be refused). Rejects on a spawn error, a non-zero exit, an
    // unreadable line or no exit within `waitMs`: OpenCode puts no time limit on a hook, so a hanging bridge would
    // stall the call, and the bridge's own watchdog (`deadlineMs`) should have answered well before.
    function run(event, payload) {
      return new Promise((resolve, reject) => {
        let child
        try {
          child = spawn(
            program,
            ["hook-bridge", "--cli", "opencode", "--event", event, "--socket", socket, "--key-file", keyFile, "--deadline-ms", String(deadlineMs)],
            { stdio: ["pipe", "pipe", "ignore"] },
          )
        } catch (e) {
          reject(e)
          return
        }
        let out = ""
        let settled = false
        const settle = (f, v) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          f(v)
        }
        const timer = setTimeout(() => {
          try {
            child.kill("SIGKILL")
          } catch {}
          settle(reject, new Error("the hook bridge did not answer in time"))
        }, waitMs)
        child.stdout.setEncoding("utf8")
        child.stdout.on("data", (d) => {
          out += d
          if (out.length > MAX_ANSWER) {
            try {
              child.kill("SIGKILL")
            } catch {}
            settle(reject, new Error("the hook bridge's answer is too large"))
          }
        })
        child.on("error", (e) => settle(reject, e))
        child.on("close", (code, signal) => {
          if (code !== 0) {
            settle(reject, new Error(`the hook bridge exited with ${code ?? signal}`))
            return
          }
          const line = out.split("\n").find((l) => l.trim() !== "")
          if (line === undefined) {
            settle(resolve, null)
            return
          }
          let v
          try {
            v = JSON.parse(line)
          } catch {
            settle(reject, new Error("the hook bridge's answer is not JSON"))
            return
          }
          if (v === null || typeof v !== "object" || Array.isArray(v)) {
            settle(reject, new Error("the hook bridge's answer is not a JSON object"))
            return
          }
          settle(resolve, v)
        })
        // A bridge that exits before reading everything closes the pipe; that is reported by its exit, not here.
        child.stdin.on("error", () => {})
        child.stdin.end(JSON.stringify(payload))
      })
    }

    // Events are sent one after another, so the application sees them in the order they happened.
    let chain = Promise.resolve()
    function send(event, payload) {
      const p = chain.then(() => run(event, { hook_event_name: event, cwd, ...payload }))
      chain = p.catch(() => {})
      return p
    }

    // A gate (pre-tool, prompt): only an explicit allow lets the call through. A refusal throws its reason; anything
    // else (no line, another decision, any failure) throws the fail-closed reason, because silence must never count
    // as consent: the guard would be off without anyone seeing it.
    async function gate(event, payload, refusal) {
      let a
      try {
        a = await send(event, payload)
      } catch {
        throw new Error(FAIL_CLOSED)
      }
      if (a && a.decision === "allow") return
      if (a && a.decision === refusal && typeof a.reason === "string" && a.reason !== "") throw new Error(a.reason)
      throw new Error(FAIL_CLOSED)
    }

    // The sessions of sub-agents. Their events carry `agent_id`, so that the application tells them from the agent the person
    // writes to.
    const children = new Set()
    const from = (id) => (typeof id === "string" ? { session_id: id, ...(children.has(id) ? { agent_id: id } : {}) } : {})
    // The sessions whose turn began with a prompt that the application has seen.
    const prompted = new Set()
    // The questions that wait for the person, with the call each is about.
    const asked = new Map()

    await ctx.tool.hook("execute.before", async (e) => {
      // Automations run later in a server that may not have this plugin, and their shell action does not ask again
      // (spike probe P2). The launch turns them off (`"automations": false`); a tool that still appears is refused
      // without asking the bridge.
      if (typeof e.tool === "string" && /^automation[._]/.test(e.tool)) {
        throw new Error("Denied by the PartnerIT guard plugin: automations are not available in this launch.")
      }
      await gate(
        "PreToolUse",
        { ...from(e.sessionID), tool_name: e.tool, tool_input: e.input, tool_use_id: e.id, agent: e.agent, codemode: e.codemode },
        "deny",
      )
    })

    await ctx.tool.hook("execute.after", async (e) => {
      const base = { ...from(e.sessionID), tool_name: e.tool, tool_input: e.input, tool_use_id: e.id, agent: e.agent, codemode: e.codemode }
      if (e.status === "completed") {
        let a
        try {
          a = await send("PostToolUse", { ...base, tool_response: e.result })
        } catch {
          // The bridge prints a withheld result itself when the application does not answer; this is for a bridge that failed.
          e.result = withheld(e.result)
          return
        }
        if (a && a.decision === "replace" && Object.prototype.hasOwnProperty.call(a, "output")) e.result = a.output
      } else if (e.status === "error") {
        // OpenCode gives the model the error that this hook leaves behind (`packages/core/src/tool.ts`, `fail`), so a
        // redacted one takes its place. Its other fields (`error`, the cause) are not checked and are then left out.
        const err = e.error
        const error = { message: typeof err?.message === "string" ? err.message : String(err) }
        if (err?.metadata !== null && typeof err?.metadata === "object") error.metadata = err.metadata
        let a
        try {
          a = await send("PostToolUseFailure", { ...base, error })
        } catch {
          e.error = { message: WITHHELD }
          return
        }
        if (a && a.decision === "replace" && typeof a.output?.message === "string") e.error = a.output
      }
    })

    await ctx.session.hook("prompt", async (e) => {
      const text = typeof e.prompt?.text === "string" ? e.prompt.text : ""
      // The prompt of a sub-agent comes before the event of its new session (seen in 2.6.7), so its parent is asked for. Without an
      // answer the prompt only counts as the agent's own; the guard sees it either way.
      try {
        const s = await ctx.session.get({ sessionID: e.sessionID })
        if (typeof s?.parentID === "string") children.add(e.sessionID)
      } catch {}
      await gate("UserPromptSubmit", { ...from(e.sessionID), prompt: text }, "block")
      prompted.add(e.sessionID)
    })

    // Shells the agent starts must not carry the launch's configuration: an `opencode` started from such a shell would
    // load this plugin and the launch's MCP server again. TMPDIR goes back to the core's own value.
    await ctx.shell.hook("create.before", (e) => {
      if (!e || typeof e.env !== "object" || e.env === null) return
      for (const k of launchEnv) delete e.env[k]
      if (tmpdir === null) delete e.env.TMPDIR
      else e.env.TMPDIR = tmpdir
    })

    const controller = new AbortController()
    const events = ctx.event.subscribe({ signal: controller.signal })
    ;(async () => {
      for await (const ev of events) {
        // The V2 events have their fields in `data` (seen in 2.6.7), the earlier ones in `properties`.
        const p = ev?.data ?? ev?.properties ?? {}
        if (ev?.type === "session.created" && typeof p.parentID === "string") children.add(p.sessionID)
        const sid = from(p.sessionID)
        const notify = (type, call) => send("Notification", { ...sid, notification_type: type, ...(call ? { tool_use_id: call } : {}) }).catch(() => {})
        switch (ev?.type) {
          case "session.execution.started":
            // The result of a sub-agent wakes the agent without a prompt.
            if (!children.has(p.sessionID) && !prompted.has(p.sessionID)) notify("turn_started")
            break
          case "session.execution.succeeded":
          case "session.execution.failed":
          case "session.execution.interrupted":
          case "session.execution.cancelled":
          case "session.idle":
            prompted.delete(p.sessionID)
            send("Stop", sid).catch(() => {})
            break
          case "permission.asked":
          case "question.asked":
            asked.set(p.id, p.source?.type === "tool" ? p.source.id : undefined)
            notify("permission_prompt", asked.get(p.id))
            break
          case "permission.replied":
          case "question.replied":
          case "question.rejected":
            notify("permission_replied", asked.get(p.requestID))
            asked.delete(p.requestID)
            break
          case "session.error":
            send("ErrorOccurred", { ...sid, error_type: ev.type }).catch(() => {})
            break
        }
      }
    })().catch(() => {})

    // Print mode: the agent `partnerit`, a copy of `build`, exists only with this plugin, and the launch runs
    // `opencode run --agent partnerit`; without the plugin `run` stops before any model call ("Agent not found",
    // spike case E). The TUI has no `--agent`, so this covers print mode only.
    if (printMode) {
      await ctx.agent.transform((editor) => {
        const build = editor.get("build")
        editor.update("partnerit", (a) => {
          if (build) {
            const copy = JSON.parse(JSON.stringify(build))
            for (const [k, v] of Object.entries(copy)) a[k] = v
          }
          a.name = "PartnerIT"
          a.mode = "primary"
          a.hidden = false
        })
      })
    }

    // Only now, with every hook in place, the session-start event: a plugin that failed half-way never reports itself
    // as guarded. Its failure is not thrown: OpenCode would then skip the plugin and its hooks with it.
    await send("SessionStart", {}).catch(() => {})

    return async () => {
      controller.abort()
      await send("SessionEnd", {}).catch(() => {})
    }
  },
}
