"""A stand-in for a model on the person's own computer: an OpenAI-compatible endpoint on 127.0.0.1 with the chat completions and the responses
protocol. It plays the lines `TOOL <tool name> <JSON arguments>` of the prompt, one call an answer, then says DONE. `a/b` as a tool name is the
tool b of the namespace a (Codex CLI). Every request is written to the log.
Usage: standin.py <port> <log file>
"""
import http.server
import json
import sys

PORT, LOG = int(sys.argv[1]), sys.argv[2]


def text(content):
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") for b in content or [] if isinstance(b, dict))


def answer(request):
    messages = request.get("messages") or []
    start = max((i for i, m in enumerate(messages) if m["role"] == "user" and "TOOL " in text(m.get("content"))), default=None)
    if start is None or not request.get("tools"):
        return {"role": "assistant", "content": "ok"}, "stop"
    script = [l.strip()[5:] for l in text(messages[start]["content"]).splitlines() if l.strip().startswith("TOOL ")]
    results = [text(m.get("content")) for m in messages[start + 1:] if m["role"] == "tool"]
    if len(results) >= len(script):
        return {"role": "assistant", "content": "DONE"}, "stop"
    name, arguments = script[len(results)].split(" ", 1)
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

    def answer_responses(self, request):
        msgs, items = [], request.get("input") or []
        for i in items if isinstance(items, list) else [{"type": "message", "role": "user", "content": items}]:
            if i.get("type", "message") == "message":
                msgs.append({"role": i["role"], "content": i["content"] if isinstance(i["content"], str) else [{"text": c.get("text", "")} for c in i["content"]]})
            elif i["type"] in ("function_call_output", "custom_tool_call_output"):
                o = i.get("output")
                msgs.append({"role": "tool", "content": o if isinstance(o, str) else json.dumps(o)})
        m, _ = answer({"messages": msgs, "tools": request.get("tools")})
        if m.get("tool_calls"):
            c = m["tool_calls"][0]
            name = c["function"]["name"]
            item = {"type": "function_call", "id": "fc_" + c["id"], "call_id": c["id"], "name": name, "arguments": c["function"]["arguments"], "status": "completed"}
            if "/" in name:
                item["namespace"], item["name"] = name.split("/")
        else:
            item = {"type": "message", "id": "msg_1", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": m["content"], "annotations": []}]}
        r = {"id": "resp_1", "object": "response", "created_at": 1, "status": "completed", "model": "standin", "output": [item], "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}
        ev = [{"type": "response.created", "response": {**r, "status": "in_progress", "output": []}},
              {"type": "response.output_item.added", "output_index": 0, "item": item},
              {"type": "response.output_item.done", "output_index": 0, "item": item}, {"type": "response.completed", "response": r}]
        self.send("".join(f"event: {e['type']}\ndata: {json.dumps({**e, 'sequence_number': n})}\n\n" for n, e in enumerate(ev)).encode(), "text/event-stream")

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        with open(LOG, "a") as log:
            log.write(json.dumps({"path": self.path, "tools": [t.get("name") or t.get("function", {}).get("name") for t in request.get("tools") or []], "messages": request.get("messages") or request.get("input")}) + "\n")
        if self.path.endswith("/responses"):
            return self.answer_responses(request)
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
