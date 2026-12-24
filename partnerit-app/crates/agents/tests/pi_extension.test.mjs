// The Pi guard extension (templates/pi-extension.ts) with a fake Pi and a fake hook bridge. Run by tests/opencode_plugin.rs (`node --test`), or directly:
//   node --test crates/agents/tests/pi_extension.test.mjs
import { test } from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "partnerit-pi-"))
process.on("exit", () => fs.rmSync(dir, { recursive: true, force: true }))

// The extension as a launch writes it, with a bridge that runs `script`.
async function handlers(name, script) {
  const program = path.join(dir, name)
  fs.writeFileSync(program, `#!/bin/sh\ncat >/dev/null\n${script}\n`, { mode: 0o755 })
  const config = { program, socket: "/run/fake/app.sock", keyFile: "/run/fake/hook.key", tokenFile: "/run/fake/token", deadlineMs: 200, agentDir: dir, serverName: "partnerit", hookSubcommand: "hook-bridge", mcpSubcommand: "mcp-bridge", mcpTimeoutS: 1 }
  const text = fs.readFileSync(new URL("../templates/pi-extension.ts", import.meta.url), "utf8")
  assert.ok(text.includes("/*LAUNCH_CONFIG*/ {}"))
  const file = path.join(dir, `${name}.ts`)
  fs.writeFileSync(file, text.replace("/*LAUNCH_CONFIG*/ {}", JSON.stringify(config)))
  const on = {}
  ;(await import(file)).default({ registerMcpServer() {}, on: (event, f) => (on[event] = f) })
  return on
}

const result = { toolName: "bash", input: { command: "ls" }, toolCallId: "c1", content: [{ type: "text", text: "FAKE-SECRET-12345" }] }

test("a result that the bridge did not check is withheld", async () => {
  for (const [name, script] of [["crash", "exit 3"], ["garbage", "echo 'not json'"], ["unknown", `echo '{"decision":"maybe"}'`], ["hang", "exec sleep 5"]]) {
    const r = await (await handlers(name, script)).tool_result(result, { cwd: "/w" })
    assert.match(r?.content?.[0]?.text ?? "", /^\[Output withheld/, name)
    assert.ok(!JSON.stringify(r).includes("FAKE"), name)
  }
})

test("a checked result stays, or is what the bridge made of it", async () => {
  assert.equal(await (await handlers("allow", "exit 0")).tool_result(result, { cwd: "/w" }), undefined)
  const output = [{ type: "text", text: "[HIDDEN]" }]
  const f = await handlers("replace", `echo '${JSON.stringify({ decision: "replace", output })}'`)
  assert.deepEqual(await f.tool_result(result, { cwd: "/w" }), { content: output })
})
