// The OpenCode guard plugin (templates/opencode-plugin.js) with a fake OpenCode context and a fake hook bridge
// (job-oltp). Run by tests/opencode_plugin.rs (`node --test`), or directly:
//   node --test crates/agents/tests/opencode_plugin.test.mjs
import { test } from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import plugin from "../templates/opencode-plugin.js"

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "partnerit-ocplugin-"))
process.on("exit", () => fs.rmSync(dir, { recursive: true, force: true }))
const LOG = path.join(dir, "bridge.log")
const BRIDGE = path.join(dir, "fake-bridge")

// The fake bridge logs its arguments and payload, then answers by FAKE_MODE (read from its environment, which the
// plugin's spawn inherits from this process).
fs.writeFileSync(
  BRIDGE,
  `#!/bin/sh
payload=$(cat)
event="$5"
printf '%s\\t%s\\n' "$*" "$payload" >> "${LOG}"
case "$FAKE_MODE" in
  allow)
    case "$event" in
      PreToolUse|UserPromptSubmit) echo '{"decision":"allow"}' ;;
      PostToolUse|PostToolUseFailure) [ -n "$FAKE_REPLACE" ] && echo "{\\"decision\\":\\"replace\\",\\"output\\":$FAKE_REPLACE}" ;;
    esac ;;
  deny)
    case "$event" in
      PreToolUse) echo '{"decision":"deny","reason":"Denied by the fake bridge"}' ;;
      UserPromptSubmit) echo '{"decision":"block","reason":"Blocked by the fake bridge"}' ;;
    esac ;;
  crash) exit 3 ;;
  silent) exit 0 ;;
  garbage) echo 'this is not json' ;;
  other) echo '{"decision":"maybe"}' ;;
  hang) sleep 5 ;;
esac
exit 0
`,
)
fs.chmodSync(BRIDGE, 0o755)

const lines = () => (fs.existsSync(LOG) ? fs.readFileSync(LOG, "utf8").split("\n").filter((l) => l !== "") : [])
const entries = () =>
  lines().map((l) => {
    const [args, payload] = l.split("\t")
    return { args: args.split(" "), payload: JSON.parse(payload) }
  })
const events = () => entries().map((e) => e.args[4])

function options(extra = {}) {
  return {
    program: BRIDGE,
    socket: "/run/fake/app.sock",
    keyFile: "/run/fake/launch/hook.key",
    deadlineMs: 5000,
    waitMs: 1500,
    printMode: true,
    tmpdir: "/tmp/core-tmp",
    launchEnv: ["OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG_DIR", "OPENCODE_DB", "OPENCODE_DISABLE_AUTOUPDATE"],
    ...extra,
  }
}

// A fake OpenCode context: records each registration with the number of bridge calls made before it, and offers an
// event stream the test pushes into.
function fakeCtx(opts) {
  const hooks = {}
  const registered = []
  const queue = []
  let wake = null
  const reg = (name) => async (hookName, cb) => {
    registered.push({ name: `${name}.${hookName}`, callsBefore: lines().length })
    hooks[`${name}.${hookName}`] = cb
    return { dispose: async () => {} }
  }
  const agents = new Map([["build", { id: "build", name: "Build", mode: "primary", hidden: false, permissions: [{ action: "*", resource: "*", effect: "allow" }] }]])
  const ctx = {
    options: opts,
    location: { directory: "/srv/project" },
    tool: { hook: reg("tool") },
    session: { hook: reg("session"), get: async ({ sessionID }) => ({ id: sessionID, ...(sessionID === "ses_child" ? { parentID: "ses_main" } : {}) }) },
    shell: { hook: reg("shell") },
    agent: {
      transform: async (cb) => {
        registered.push({ name: "agent.transform", callsBefore: lines().length })
        cb({
          get: (id) => agents.get(id),
          update: (id, fn) => {
            const a = agents.get(id) ?? { id, permissions: [] }
            agents.set(id, a)
            fn(a)
            a.id = id
          },
        })
        return { dispose: async () => {} }
      },
    },
    event: {
      subscribe: ({ signal } = {}) => ({
        async *[Symbol.asyncIterator]() {
          while (!signal?.aborted) {
            if (queue.length) {
              yield queue.shift()
              continue
            }
            await new Promise((r) => {
              wake = r
              signal?.addEventListener("abort", r, { once: true })
            })
          }
        },
      }),
    },
  }
  const push = (ev) => {
    queue.push(ev)
    wake?.()
  }
  return { ctx, hooks, registered, agents, push }
}

async function start(mode = "allow", extra = {}) {
  fs.rmSync(LOG, { force: true })
  process.env.FAKE_MODE = mode
  delete process.env.FAKE_REPLACE
  const f = fakeCtx(options(extra))
  f.cleanup = await plugin.setup(f.ctx)
  return f
}

const preTool = (tool = "shell", input = { command: "ssh -V", workdir: "/srv/project/sub" }) => ({
  tool,
  input,
  codemode: false,
  sessionID: "ses_fake1",
  agent: "partnerit",
  messageID: "msg_fake1",
  id: "call_fake1",
})

const waitFor = async (pred) => {
  for (let i = 0; i < 200 && !pred(); i++) await new Promise((r) => setTimeout(r, 10))
}

test("every hook is registered before the session-start event, which goes to the bridge with the launch's options", async () => {
  const f = await start("allow")
  assert.equal(plugin.id, "partnerit")
  const names = f.registered.map((r) => r.name)
  for (const n of ["tool.execute.before", "tool.execute.after", "session.prompt", "shell.create.before", "agent.transform"]) {
    assert.ok(names.includes(n), n)
  }
  assert.ok(f.registered.every((r) => r.callsBefore === 0), "no bridge call before a registration")
  assert.equal(names.at(-1), "agent.transform", "the print-mode agent comes after the hooks")
  const e = entries()
  assert.equal(e.length, 1)
  assert.deepEqual(e[0].args, ["hook-bridge", "--cli", "opencode", "--event", "SessionStart", "--socket", "/run/fake/app.sock", "--key-file", "/run/fake/launch/hook.key", "--deadline-ms", "5000"])
  assert.deepEqual(e[0].payload, { hook_event_name: "SessionStart", cwd: "/srv/project" })
  await f.cleanup()
  assert.deepEqual(events(), ["SessionStart", "SessionEnd"])
})

test("print mode defines the agent partnerit as a copy of build; the TUI does not", async () => {
  let f = await start("allow")
  const a = f.agents.get("partnerit")
  assert.equal(a.id, "partnerit")
  assert.equal(a.mode, "primary")
  assert.deepEqual(a.permissions, f.agents.get("build").permissions)
  assert.notEqual(a.permissions, f.agents.get("build").permissions, "a copy, not the same object")
  await f.cleanup()
  f = await start("allow", { printMode: false })
  assert.ok(!f.registered.some((r) => r.name === "agent.transform"))
  assert.ok(!f.agents.has("partnerit"))
  await f.cleanup()
})

test("an explicit allow lets the call through, with a Claude-shaped payload", async () => {
  const f = await start("allow")
  await f.hooks["tool.execute.before"](preTool())
  const pre = entries().find((e) => e.args[4] === "PreToolUse")
  assert.deepEqual(pre.payload, {
    hook_event_name: "PreToolUse",
    cwd: "/srv/project",
    session_id: "ses_fake1",
    tool_name: "shell",
    tool_input: { command: "ssh -V", workdir: "/srv/project/sub" },
    tool_use_id: "call_fake1",
    agent: "partnerit",
    codemode: false,
  })
  await f.cleanup()
})

test("a denial throws its reason", async () => {
  const f = await start("deny")
  await assert.rejects(f.hooks["tool.execute.before"](preTool()), /Denied by the fake bridge/)
  await f.cleanup()
})

for (const mode of ["crash", "silent", "garbage", "other", "hang"]) {
  test(`a bridge that answers ${mode} fails closed`, async () => {
    const f = await start(mode)
    const t0 = Date.now()
    await assert.rejects(f.hooks["tool.execute.before"](preTool()), /fail-closed/)
    await assert.rejects(f.hooks["session.prompt"]({ sessionID: "ses_fake1", prompt: { text: "hello" } }), /fail-closed/)
    if (mode === "hang") assert.ok(Date.now() - t0 < 4500, "bounded by waitMs")
    await f.cleanup()
  })
}

test("a bridge that cannot be started fails closed", async () => {
  const f = await start("allow", { program: path.join(dir, "no-such-bridge") })
  await assert.rejects(f.hooks["tool.execute.before"](preTool()), /fail-closed/)
  await f.cleanup()
})

test("automation tools are refused without asking the bridge", async () => {
  const f = await start("allow")
  const before = lines().length
  await assert.rejects(f.hooks["tool.execute.before"](preTool("automation_create", {})), /automations are not available/)
  assert.equal(lines().length, before)
  await f.cleanup()
})

test("a replacement sets the result; one that nobody checked is withheld", async () => {
  const f = await start("allow")
  process.env.FAKE_REPLACE = '{"output":"pong [HIDDEN]","content":[{"type":"text","text":"pong [HIDDEN]"}]}'
  const ev = { ...preTool("partnerit_partnerit_ping", { text: "hi" }), status: "completed", result: { output: "pong FAKE-SECRET-12345", content: [] } }
  await f.hooks["tool.execute.after"](ev)
  assert.equal(ev.result.output, "pong [HIDDEN]")
  const post = entries().find((e) => e.args[4] === "PostToolUse")
  assert.deepEqual(post.payload.tool_response, { output: "pong FAKE-SECRET-12345", content: [] })

  process.env.FAKE_MODE = "crash"
  const text = { ...ev, result: { output: "FAKE-SECRET-12345", content: [], metadata: { FAKE: 1 } } }
  await f.hooks["tool.execute.after"](text)
  assert.match(text.result.output, /^\[Output withheld/)
  assert.match(text.result.content[0].text, /^\[Output withheld/)
  const shell = { ...preTool(), status: "completed", result: { output: { exitCode: 0, wallTimeSeconds: 1, output: "FAKE-SECRET-12345" }, content: [] } }
  await f.hooks["tool.execute.after"](shell)
  assert.match(shell.result.output.output, /^\[Output withheld/)
  const error = { ...preTool(), status: "error", error: { message: "FAKE-SECRET-12345" } }
  await f.hooks["tool.execute.after"](error)
  assert.match(error.error.message, /^\[Output withheld/)
  assert.ok(!JSON.stringify([text.result, shell.result, error.error]).includes("FAKE"))

  process.env.FAKE_MODE = "allow"
  await f.hooks["tool.execute.after"]({ ...preTool(), status: "error", error: { message: "exit 1" } })
  const failure = entries().findLast((e) => e.args[4] === "PostToolUseFailure")
  assert.deepEqual(failure.payload.error, { message: "exit 1" })

  // The error text is what the model gets, so it can be replaced too.
  process.env.FAKE_REPLACE = '{"message":"exit 1 [HIDDEN]"}'
  const failed = { ...preTool(), status: "error", error: { message: "exit 1 FAKE-SECRET-12345", metadata: { n: 1 } } }
  await f.hooks["tool.execute.after"](failed)
  assert.equal(failed.error.message, "exit 1 [HIDDEN]")
  await f.cleanup()
})

test("a prompt passes on allow and is blocked otherwise", async () => {
  let f = await start("allow")
  await f.hooks["session.prompt"]({ sessionID: "ses_fake1", prompt: { text: "hello" } })
  const p = entries().find((e) => e.args[4] === "UserPromptSubmit")
  assert.deepEqual(p.payload, { hook_event_name: "UserPromptSubmit", cwd: "/srv/project", session_id: "ses_fake1", prompt: "hello" })
  await f.cleanup()
  f = await start("deny")
  await assert.rejects(f.hooks["session.prompt"]({ sessionID: "ses_fake1", prompt: { text: "BLOCKME" } }), /Blocked by the fake bridge/)
  await f.cleanup()
})

test("the agent's shells lose the launch's variables and get the core's TMPDIR back", async () => {
  let f = await start("allow")
  const env = { PATH: "/usr/bin", OPENCODE_CONFIG_CONTENT: "{}", OPENCODE_CONFIG_DIR: "/l/c", OPENCODE_DB: "/l/db", OPENCODE_DISABLE_AUTOUPDATE: "1", OPENCODE_OTHER: "kept", TMPDIR: "/l/tmp" }
  await f.hooks["shell.create.before"]({ command: "ls", cwd: "/srv/project", timeout: 0, shell: "/bin/sh", env })
  assert.deepEqual(env, { PATH: "/usr/bin", OPENCODE_OTHER: "kept", TMPDIR: "/tmp/core-tmp" })
  await f.cleanup()
  f = await start("allow", { tmpdir: null })
  const env2 = { TMPDIR: "/l/tmp" }
  await f.hooks["shell.create.before"]({ command: "ls", env: env2 })
  assert.deepEqual(env2, {})
  await f.cleanup()
})

test("the events of a sub-agent are told apart, and a question is told with its answer", async () => {
  let f = await start("allow")
  // As in 2.6.7: the prompt of a sub-agent comes before the event of its session.
  await f.hooks["session.prompt"]({ sessionID: "ses_child", prompt: { text: "hello" } })
  assert.equal(entries().at(-1).payload.agent_id, "ses_child")
  await f.cleanup()

  f = await start("allow")
  const ev = (type, data) => f.push({ type, data })
  await f.hooks["session.prompt"]({ sessionID: "ses_main", prompt: { text: "hello" } })
  ev("session.created", { sessionID: "ses_main" })
  ev("session.execution.started", { sessionID: "ses_main" })
  ev("session.created", { sessionID: "ses_child", parentID: "ses_main" })
  ev("permission.asked", { id: "per_1", sessionID: "ses_main", source: { type: "tool", id: "call_1" } })
  ev("permission.replied", { requestID: "per_1", sessionID: "ses_main", reply: "once" })
  ev("session.execution.succeeded", { sessionID: "ses_main" })
  ev("session.execution.succeeded", { sessionID: "ses_child" })
  ev("session.execution.started", { sessionID: "ses_main" })
  await waitFor(() => events().length === 7)
  const seen = entries().slice(2).map((e) => [e.args[4], e.payload.session_id, e.payload.agent_id, e.payload.notification_type, e.payload.tool_use_id])
  assert.deepEqual(seen, [
    ["Notification", "ses_main", undefined, "permission_prompt", "call_1"],
    ["Notification", "ses_main", undefined, "permission_replied", "call_1"],
    ["Stop", "ses_main", undefined, undefined, undefined],
    ["Stop", "ses_child", "ses_child", undefined, undefined],
    ["Notification", "ses_main", undefined, "turn_started", undefined],
  ])
  await f.hooks["tool.execute.before"]({ ...preTool(), sessionID: "ses_child" })
  assert.equal(entries().at(-1).payload.agent_id, "ses_child")
  await f.cleanup()
})

test("lifecycle events reach the bridge in order", async () => {
  const f = await start("allow")
  f.push({ type: "permission.asked", properties: { sessionID: "ses_fake1" } })
  f.push({ type: "session.error", properties: { sessionID: "ses_fake1", error: { message: "provider text" } } })
  f.push({ type: "session.idle", properties: { sessionID: "ses_fake1" } })
  f.push({ type: "session.step.started", properties: {} })
  await waitFor(() => events().includes("Stop"))
  assert.deepEqual(events(), ["SessionStart", "Notification", "ErrorOccurred", "Stop"])
  const n = entries()[1].payload
  assert.equal(n.notification_type, "permission_prompt")
  assert.ok(!JSON.stringify(entries()[2].payload).includes("provider text"), "no error text is passed on")
  await f.cleanup()
})

test("without its options the plugin throws in setup and never reports itself as guarded", async () => {
  fs.rmSync(LOG, { force: true })
  const f = fakeCtx({})
  await assert.rejects(plugin.setup(f.ctx), /options program, socket and keyFile are required/)
  assert.deepEqual(lines(), [])
})
