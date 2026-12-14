#!/usr/bin/env python3
# A stand-in for Claude Code on the jumphost of tests/e2e-jumphost.sh: it makes no model call and needs no credential.
# The core starts it as an agent launch (`test_agent_start`, cli claude) when it is found first on the account's PATH, so
# it is an agent of the core with a real launch: the launch's SessionStart hook (the real `partnerit-core hook-bridge`), the
# MCP server of the launch (the real `partnerit-core mcp-bridge` with the one-time token) and the launch's conversation.
#
# Its "model" is the test script: tool calls are asked through a spool directory (~/standin), so a test can have an
# agent that works while no window is attached:
#   ~/standin/<n>.req   {"tool": "<MCP tool>", "arguments": {...}}   written by the script (atomically, by rename)
#   ~/standin/<n>.res   {"is_error": bool, "text": "<the tool's text>"}   written here when the call is answered
#   ~/standin/stop      the stand-in ends (a SessionEnd hook, the bridge closed)
# Every line it prints starts with "PARTNERIT-" so a terminal's history shows what it did; it never prints a credential.
import json
import os
import subprocess
import sys
import time


def say(text):
    sys.stdout.write(text + "\r\n")
    sys.stdout.flush()


def option(name):
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
    return None


def run_hook(settings_path, name, event):
    with open(settings_path) as f:
        settings = json.load(f)
    command = settings["hooks"][name][0]["hooks"][0]["command"]
    event = {"session_id": "partnerit-stand-in", "hook_event_name": name, "cwd": os.getcwd(), **event}
    return subprocess.run(["sh", "-c", command], input=json.dumps(event).encode(), capture_output=True, timeout=20)


def rpc(proc, message):
    proc.stdin.write((json.dumps(message) + "\n").encode())
    proc.stdin.flush()


def answer(proc, wanted_id, deadline):
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            return None
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("id") == wanted_id:
            return m
    return None


def main():
    settings, mcp = option("--settings"), option("--mcp-config")
    if not settings or not mcp:
        say("PARTNERIT-STAND-IN: error: --settings and --mcp-config are required")
        return 2
    spool = os.path.join(os.path.expanduser("~"), "standin")
    os.makedirs(spool, exist_ok=True)
    r = run_hook(settings, "SessionStart", {"source": "startup"})
    say(f"PARTNERIT-HOOK: SessionStart exit={r.returncode}")
    with open(mcp) as f:
        server = json.load(f)["mcpServers"]["partnerit"]
    proc = subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    deadline = time.time() + 20
    rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "partnerit-stand-in", "version": "0"}}})
    init = answer(proc, 1, deadline)
    if not init or "result" not in init:
        say(f"PARTNERIT-STAND-IN: error: initialize failed: {json.dumps(init)[:200]}")
        return 1
    rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    say(f"PARTNERIT-STAND-IN: pid={os.getpid()} ready")
    n = 0
    while not os.path.exists(os.path.join(spool, "stop")):
        pending = sorted(f for f in os.listdir(spool) if f.endswith(".req"))
        if not pending:
            time.sleep(0.2)
            continue
        name = pending[0][:-4]
        path = os.path.join(spool, pending[0])
        with open(path) as f:
            request = json.load(f)
        os.unlink(path)
        n += 1
        if request["tool"] == "__say":
            # Not a tool: prints lines in the terminal, so a test can make the earlier ones scroll off the screen.
            for i in range(int(request["arguments"].get("lines", 1))):
                say(f"PARTNERIT-SAY: {i}")
            with open(os.path.join(spool, name + ".tmp"), "w") as f:
                json.dump({"is_error": False, "text": "{}"}, f)
            os.rename(os.path.join(spool, name + ".tmp"), os.path.join(spool, name + ".res"))
            continue
        rpc(proc, {"jsonrpc": "2.0", "id": 100 + n, "method": "tools/call", "params": {"name": request["tool"], "arguments": request.get("arguments", {})}})
        reply = answer(proc, 100 + n, time.time() + 120)
        if reply is None:
            result = {"is_error": True, "text": "the MCP bridge gave no answer"}
        elif "error" in reply:
            result = {"is_error": True, "text": json.dumps(reply["error"])}
        else:
            r = reply.get("result", {})
            result = {"is_error": bool(r.get("isError")), "text": "".join(c.get("text", "") for c in r.get("content", []))}
        say(f"PARTNERIT-CALL: {request['tool']} is_error={str(result['is_error']).lower()}")
        tmp = os.path.join(spool, name + ".tmp")
        with open(tmp, "w") as f:
            json.dump(result, f)
        os.rename(tmp, os.path.join(spool, name + ".res"))
    run_hook(settings, "SessionEnd", {"reason": "prompt_input_exit"})
    proc.terminate()
    say("PARTNERIT-STAND-IN: exit 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
