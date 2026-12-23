"""A stand-in model for the antigravity cases of tests/e2e-agents.sh: the Gemini streaming endpoint on 127.0.0.1 that plays a script.

The script is the lines `TOOL <tool name> <JSON arguments>` of the newest user message that has any: each answer calls the next one,
then the last answer is DONE. `TASK_ID` in the arguments becomes the background task id named last in a tool result and `APPROVAL_ID`
the id that the application named last in one; a line `DELAY <s>` waits before the first call. Every request is written to the log (headers without the key).
Usage: standin.py <port> <log file>
"""
import http.server, json, re, sys, time
PORT, LOG = int(sys.argv[1]), sys.argv[2]

def answer(req):
    cs = req.get("contents") or []
    texts = lambda c: "\n".join(p.get("text", "") for p in c.get("parts", []))
    start = max((i for i, c in enumerate(cs) if c.get("role") == "user" and re.search(r"^TOOL ", texts(c), re.M)), default=None)
    if start is None or not req.get("tools"):
        return [{"text": "ok"}]
    script = re.findall(r"^TOOL (.*)$", texts(cs[start]), re.M)
    res = [p["functionResponse"] for c in cs[start:] for p in c.get("parts", []) if "functionResponse" in p]
    if len(res) >= len(script):
        return [{"text": "DONE"}]
    if not res:
        time.sleep(sum(int(n) for n in re.findall(r"^DELAY (\d+)$", texts(cs[start]), re.M)))
    ids = re.findall(r"[0-9a-f-]{36}/task-\d+|\btask-\d+", json.dumps(res))
    approvals = re.findall(r"\bap-[0-9a-zA-Z-]+", json.dumps(res))
    name, args = script[len(res)].replace("TASK_ID", ids[-1] if ids else "none").replace("APPROVAL_ID", approvals[-1] if approvals else "none").split(" ", 1)
    return [{"functionCall": {"name": name, "args": json.loads(args), "id": f"fake{len(res)}"}, "thoughtSignature": "c2ln"}]

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *_): pass
    def body(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            b = b""
            while (n := int(self.rfile.readline().strip(), 16)):
                b += self.rfile.read(n); self.rfile.readline()
            self.rfile.readline(); return b
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))
    def do(self):
        raw = self.body()
        try: req = json.loads(raw or b"{}")
        except ValueError: req = {}
        with open(LOG, "a") as f:
            f.write(json.dumps({"method": self.command, "path": self.path, "auth": sorted(k for k in self.headers if k.lower() in ("x-goog-api-key", "authorization")), "body": req}) + "\n")
        r = {"candidates": [{"content": {"role": "model", "parts": answer(req)}, "finishReason": "STOP", "index": 0}],
             "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}, "modelVersion": "standin"}
        sse = "alt=sse" in self.path
        out = (f"data: {json.dumps(r)}\r\n\r\n" if sse else json.dumps(r)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if sse else "application/json")
        self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    do_GET = do_POST = do
http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
