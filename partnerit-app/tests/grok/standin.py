"""A stand-in model for the grok cases of tests/e2e-agents.sh: an OpenAI-compatible endpoint on 127.0.0.1 that plays a script.

The script is the lines `TOOL <tool name> <JSON arguments>` of the prompt: each answer calls the next one, then the last
answer ends the turn. `APPROVAL_ID` in the arguments becomes the id the application named last in a tool result; a line `DELAY <s>` waits before the first call; a line `KILL_BRIDGE`
ends the application's MCP bridge before the call of the next `TOOL` line, so that grok has to start another (each end is a line of `bridge-kills.txt`
next to the log). Every
request is written to the log, so a test sees exactly what a model would have received.
Usage: standin.py <port> <log file>
"""
import http.server
import json
import os
import pathlib
import re
import signal
import sys
import time

PORT, LOG = int(sys.argv[1]), sys.argv[2]


def text(content):
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") for b in content or [] if isinstance(b, dict))


def kill_bridges():
    for p in pathlib.Path("/proc").glob("[0-9]*"):
        try:
            if (p / "cmdline").read_bytes().split(b"\0")[1:2] == [b"mcp-bridge"]:
                os.kill(int(p.name), signal.SIGKILL)
                with open(pathlib.Path(LOG).with_name("bridge-kills.txt"), "a") as f:
                    f.write(p.name + "\n")
        except OSError:
            pass  # it ended meanwhile


def answer(request):
    messages = request.get("messages") or []
    start = max((i for i, m in enumerate(messages) if m["role"] == "user" and "TOOL " in text(m.get("content"))), default=None)
    if start is None or not request.get("tools"):
        return {"role": "assistant", "content": "ok"}, "stop"
    lines = [l.strip() for l in text(messages[start]["content"]).splitlines()]
    script = [l[5:] for l in lines if l.startswith("TOOL ")]
    kills = [sum(b.startswith("TOOL ") for b in lines[:i]) for i, l in enumerate(lines) if l == "KILL_BRIDGE"]
    results = [text(m.get("content")) for m in messages[start + 1:] if m["role"] == "tool"]
    if len(results) >= len(script):
        return {"role": "assistant", "content": "DONE"}, "stop"
    ids = re.findall(r"\bap-[0-9a-zA-Z-]+", "\n".join(results))
    name, arguments = script[len(results)].replace("APPROVAL_ID", ids[-1] if ids else "none").split(" ", 1)
    if not results:
        time.sleep(sum(int(n) for n in re.findall(r"^DELAY (\d+)$", text(messages[start]["content"]), re.M)))
    if len(results) in kills:
        kill_bridges()
    call = {"index": 0, "id": f"call_fake_{len(results)}", "type": "function", "function": {"name": name, "arguments": arguments}}
    return {"role": "assistant", "content": None, "tool_calls": [call]}, "tool_calls"


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def send(self, body, kind="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.send(json.dumps({"object": "list", "data": [{"id": "standin", "object": "model", "owned_by": "test"}]}).encode())

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        with open(LOG, "a") as log:
            log.write(json.dumps({"path": self.path, "messages": request.get("messages")}) + "\n")
        message, finish = answer(request)
        base = {"id": "fake", "created": 1, "model": "standin"}
        usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        if not request.get("stream"):
            done = {**base, "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": finish}], "usage": usage}
            return self.send(json.dumps(done).encode())
        chunks = [{"choices": [{"index": 0, "delta": message, "finish_reason": None}]},
                  {"choices": [{"index": 0, "delta": {}, "finish_reason": finish}], "usage": usage}]
        lines = [json.dumps({**base, "object": "chat.completion.chunk", **c}) for c in chunks] + ["[DONE]"]
        self.send("".join(f"data: {l}\n\n" for l in lines).encode(), "text/event-stream")


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
