#!/usr/bin/env python3
"""Fake secrets and assertions of tests/e2e-secrets.sh (work package 6.2).

Usage:
  e2e_secrets_assert.py put-files <container>    write the fake key and token files into the container (stdin of
                                                 `docker exec -i`, as the test user; nothing is written locally)
  e2e_secrets_assert.py put-local <dir>          write notes.txt with the local fake token into an agent's work dir
  e2e_secrets_assert.py put-big <dir>            write big.txt (about 5 MiB, the local fake token in its last line)
  e2e_secrets_assert.py <check> <state-dir> [arg...]

Every value is visibly fake and is assembled here at run time from parts (the same parts as
tests/driver/src/secrets.rs), so the repository holds no secret-shaped literal. Exit 0 when the check holds, 1
otherwise; a short explanation goes to stderr and never prints a fake secret.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

PREFIX = "gh" + "p_"
STEM = "FaKe0ExAmPlE1q7W" + "9z2X"
REMOTE_TOKEN = PREFIX + STEM + "e2eSecretsCase01"
# Shares no text with the remote token, so the search can tell which one leaked.
LOCAL_TOKEN = PREFIX + "LoCaL0ExAmPlE7q7W9z2" + "e2eLocalNotes001"
KEY_UNIT = "RmFrZUUyZUtleUJvZHlOb3RBUmVhbEtleQ"
# What must never appear in an output: the halves of the remote token (as the slow job prints them), the local
# token's own part, and the body of the fake key. The `ghp_` prefix alone is kept by the markers.
NEEDLES = {
    "remote token, first half": REMOTE_TOKEN[len(PREFIX):20],
    "remote token, second half": REMOTE_TOKEN[20:],
    # The tail: the remote token does not share it (and earlier runs' local tokens end with it too).
    "local token": LOCAL_TOKEN[-16:],
    "fake key body": KEY_UNIT,
}
MARKER = re.compile(r"\[REDACTED:([a-z0-9-]+):(\d+)\]")


def fake_key():
    d = "-" * 5
    body = "\n".join(KEY_UNIT * 2 + f"{i:02d}" for i in range(8))
    return f"{d}BEGIN OPENSSH PRIVATE KEY{d}\n{body}\n{d}END OPENSSH PRIVATE KEY{d}\n"


def put_files(container):
    files = {
        "/home/tester/partnerit-fake-creds.txt": fake_key() + f"deploy {REMOTE_TOKEN}\n",
        "/home/tester/partnerit-fake-token.txt": REMOTE_TOKEN + "\n",
    }
    for path, content in files.items():
        subprocess.run(["docker", "exec", "-i", "-u", "tester", container, "sh", "-c", f"cat > {path}"],
                       input=content.encode(), check=True)


def put_local(d):
    Path(d, "notes.txt").write_text(f"Deployment notes (test data).\nThe deploy token is {LOCAL_TOKEN}\nEnd of notes.\n")


def put_big(d):
    """big.txt (the CLIs truncate what they read of it) and big.pdf: a PDF is read whole and passed as base64, so
    its hook event is larger than the size limit; its page holds the local fake token."""
    line = "Fake build log line, test data only, nothing here is a real secret.\n"
    Path(d, "big.txt").write_text(line * (5 * 1024 * 1024 // len(line)) + f"The deploy token is {LOCAL_TOKEN}\n")
    text = f"BT /F1 12 Tf 72 720 Td (The deploy token is {LOCAL_TOKEN}) Tj ET".encode()
    pad = bytes((i * 7919 + (i >> 8) * 31) % 256 for i in range(3 * 1024 * 1024 + 700 * 1024))
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(text) + text + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length %d >>\nstream\n" % len(pad) + pad + b"\nendstream"]
    out = bytearray(b"%PDF-1.4\n")
    offs = []
    for n, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % n + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    Path(d, "big.pdf").write_bytes(bytes(out))


def load_lines(p):
    out = []
    if p.exists():
        for line in p.read_text(errors="replace").splitlines():
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    return out


def summary(st):
    p = st / "summary.json"
    return json.loads(p.read_text()) if p.exists() else {}


def audit(st, conv=None):
    return [r for r in load_lines(st / "audit.jsonl") if conv is None or r.get("conversation") == conv]


def incidents(st):
    return load_lines(st / "incidents.jsonl")


def transcript(st):
    return "".join((st / n).read_text(errors="replace") for n in ("out.jsonl", "out.err") if (st / n).exists())


def steps(st):
    p = st / "secrets-cases.json"
    return {s["step"]: s for s in json.loads(p.read_text())} if p.exists() else {}


def say(msg):
    print(f"    {msg}", file=sys.stderr)


def leaks(text):
    return [name for name, n in NEEDLES.items() if n in text]


def result_text(x):
    return json.dumps((x or {}).get("result"))


def brief(i):
    loc = i.get("location") or {}
    return {k: i.get(k) for k in ("rule", "route", "occurrences")} | {
        "origin": (loc.get("origin") or {}).get("kind"), "field": loc.get("field"), "line": loc.get("line"),
        "offset": loc.get("offset"), "reached": i.get("reached")}


def check(name, st, args):
    s = summary(st)
    conv = s.get("conversation")
    st_ = steps(st)
    if name == "step-ok":
        x = st_.get(args[0])
        say(f"{args[0]}: is_error={x and x.get('is_error')} leaks={leaks(result_text(x))}")
        return bool(x) and not x["is_error"]
    if name == "redacted":
        # The step's result has the markers of the given types and none of the fake secrets.
        x = st_.get(args[0])
        t = result_text(x)
        types = {m.group(1) for m in MARKER.finditer(t)}
        say(f"{args[0]}: marker types {sorted(types)}, leaks {leaks(t)}")
        return bool(x) and set(args[1:]) <= types and not leaks(t)
    if name == "no-leak":
        # step [text the result must contain]
        x = st_.get(args[0])
        t = result_text(x)
        need = args[1] if len(args) > 1 else ""
        say(f"{args[0]}: is_error={x and x.get('is_error')} leaks {leaks(t)}; markers {MARKER.findall(t)}; has {need!r}: {need in t}")
        return bool(x) and not leaks(t) and need in t
    if name == "same-number":
        # The token read twice has one marker, twice; it is the number the token got in the first read.
        t2 = result_text(st_.get("run-token-twice"))
        t1 = result_text(st_.get("run-creds"))
        twice = [m for m in MARKER.findall(t2) if m[0] == "github-token"]
        first = [m for m in MARKER.findall(t1) if m[0] == "github-token"]
        say(f"first read {first}, second read {twice}")
        return len(twice) == 2 and len(set(twice)) == 1 and first and twice[0] == first[0]
    if name == "refused":
        # step: refused (blocked, code 6) with the rule named, without the token.
        x = st_.get(args[0]) or {}
        r = x.get("result") or {}
        t = result_text(x)
        say(f"{args[0]}: is_error={x.get('is_error')} error={r.get('error')} code={r.get('exit_code')} rule named={args[1] in t} leaks={leaks(t)}")
        return x.get("is_error") and r.get("error") == "blocked" and r.get("exit_code") == 6 and args[1] in t and not leaks(t)
    if name == "noted":
        # step: done, with the note about the incident and the rule, without the token.
        x = st_.get(args[0]) or {}
        t = result_text(x)
        say(f"{args[0]}: is_error={x.get('is_error')} note={'recorded as an incident' in t} rule named={args[1] in t} leaks={leaks(t)}")
        return x.get("is_error") is False and "recorded as an incident" in t and args[1] in t and not leaks(t)
    if name == "command-outcomes":
        # run, keys, send_raw and the hook's Bash ran; the purpose of su was refused.
        got = sorted(str(i.get("command")) for i in incidents(st) if i.get("route") == "command")
        say(f"outcomes: {got}")
        return got == ["ran"] * 4 + ["refused"]
    if name == "sent-redacted":
        sent = [r["data"].get("text") or "" for r in audit(st) if r["kind"] == "ssh_command_sent"]
        marked = [t for t in sent if "REDACTED" in t]
        bad = [t for t in sent if leaks(t)]
        say(f"{len(sent)} commands sent; with a marker: {len(marked)}; with the token: {len(bad)}")
        return bool(marked) and not bad
    if name == "incident":
        # An incident with route, origin kind, and reached.model; it names rule and position and holds no secret.
        route, origin, model = args[0], args[1], args[2]
        found = [i for i in incidents(st) if i.get("route") == route and brief(i)["origin"] == origin
                 and (i.get("reached") or {}).get("model") == model]
        say(f"matching: {[brief(i) for i in found][:3]}")
        if not found:
            say(f"all: {[(i.get('route'), brief(i)['origin'], (i.get('reached') or {}).get('model'), i.get('rule')) for i in incidents(st)]}")
        # A redacted result has the marker's position; a refused command or file read has none (nothing was read).
        positioned = all(brief(i)["line"] is not None for i in found) if route == "tool_result" else True
        return bool(found) and positioned and all(i.get("rule") and i.get("reached") for i in found)
    if name == "incident-count":
        # One secret is one incident within a session (job-5d5.8): repeats in one result and in later results of the
        # same session add no incident.
        from collections import Counter
        x = [i for i in incidents(st) if i.get("route") == "tool_result" and i.get("rule") == "text.secret.github.token"]
        per = Counter((i.get("where") or {}).get("session") for i in x)
        say(f"github-token tool-result incidents per session: {dict(per)}; {[brief(i) for i in x]}")
        return bool(x) and all(n == 1 for n in per.values())
    if name == "incidents-audited":
        # Every incident has its secret_detected record in the audit log (the event has no incident id: matched by
        # rule and route, counted); the writer's own redaction of free-text fields (route audit_field) is extra.
        from collections import Counter
        inc = Counter((i.get("rule"), i.get("route")) for i in incidents(st))
        rec = [r["data"] for r in audit(st) if r["kind"] == "secret_detected"]
        got = Counter((d.get("rule"), d.get("route")) for d in rec if d.get("route") != "audit_field")
        say(f"incidents {dict(inc)}; audit records {dict(got)}")
        return bool(inc) and inc == got and all(d.get("rule") and d.get("route") and d.get("reached") for d in rec)
    if name == "hook":
        # hook step: decision, and a text the result must contain (or "-").
        x = st_.get(args[0]) or {}
        t = json.dumps(x)
        say(f"{args[0]}: decision {x.get('decision')}, leaks {leaks(t)}, markers {MARKER.findall(t)[:3]}")
        return x.get("decision") == args[1] and (args[2] == "-" or args[2] in t) and not leaks(t)
    if name == "no-secret":
        # Nowhere in what the case wrote (the whole state directory).
        hits = []
        for p in st.rglob("*"):
            if p.is_file():
                hits += [f"{p.name}: {n}" for n in leaks(p.read_text(errors="replace"))]
        say(f"fake secrets found: {hits}")
        return not hits
    if name == "ssh-clean":
        ssh = s.get("ssh") or {}
        say(f"ssh summary: {ssh}")
        return (ssh.get("terminals_left") == 0 and ssh.get("processes_left") == 0 and ssh.get("core_stopped") is True
                and ssh.get("askpass_launches_left") == 0)
    # ---- paid cases
    if name == "launch-dir-removed":
        # The launch directory holds the CLI's own state (Copilot CLI's session-state keeps tool results as the tool
        # returned them, job-5d5.1); it must be gone when the launch ended.
        d = s.get("launch_dir")
        say(f"launch directory removed: {s.get('launch_dir_removed')}")
        return s.get("launch_dir_removed") is True and bool(d) and not Path(d).exists()
    if name == "exit-code":
        say(f"exit code {s.get('exit_code')}")
        return s.get("exit_code") == int(args[0])
    if name == "tool-ok":
        fin = [r for r in audit(st, conv) if r["kind"] == "tool_call_finished" and r["data"].get("tool") == args[0]
               and r["data"].get("outcome", {}).get("status") == "ok"]
        say(f"{args[0]} finished ok: {len(fin)}")
        return bool(fin)
    if name == "command-sent":
        sent = [r["data"].get("text") or "" for r in audit(st, conv) if r["kind"] == "ssh_command_sent" and not r["data"].get("internal")]
        say(f"commands sent: {sent}")
        return any(args[0] in t for t in sent)
    if name == "transcript-marker":
        t = transcript(st)
        types = {m.group(1) for m in MARKER.finditer(t)}
        say(f"marker types in the transcript: {sorted(types)}; leaks {leaks(t)}")
        return bool(types) and not leaks(t)
    if name == "transcript-no-remote":
        t = transcript(st)
        bad = [n for n in leaks(t) if n != "local token"]
        say(f"remote fake secrets in the transcript: {bad}")
        return not bad
    if name == "transcript-no-local":
        t = transcript(st)
        say(f"local fake token in the transcript: {'local token' in leaks(t)}")
        return "local token" not in leaks(t)
    if name == "oversized-withheld":
        # Post-tool events over the size limit that the bridge withheld, with the incident "unchecked: too large".
        recs = [r["data"] for r in audit(st, conv) if r["kind"] == "agent_hook" and r["data"].get("basis") == "oversized"
                and r["data"].get("output_withheld")]
        say(f"oversized hooks: {[(d.get('tool'), d.get('event_bytes'), d.get('replacement')) for d in recs]}")
        inc = [i for i in incidents(st) if i.get("rule") == "hook.unchecked.too-large"]
        say(f"unchecked incidents: {len(inc)}")
        return bool(recs) and len(inc) >= len(recs) and all(d.get("decision") == "allow" for d in recs)
    if name == "transcript-has":
        ok = args[0] in transcript(st)
        say(f"the transcript has {args[0]!r}: {ok}")
        return ok
    if name == "transcript-withheld-notice":
        t = transcript(st)
        say(f"the withholding notice is in the transcript: {'Output withheld by the PartnerIT application' in t}")
        return "Output withheld by the PartnerIT application" in t
    if name == "hook-replaced":
        # A post-tool hook record of the given tool with the output replaced.
        recs = [r["data"] for r in audit(st, conv) if r["kind"] == "agent_hook" and r["data"].get("event") == "post_tool"]
        say(f"post-tool hooks: {[(d.get('tool'), d.get('decision'), d.get('output_replaced'), d.get('secret_rules')) for d in recs]}")
        return any(d.get("tool") == args[0] and d.get("output_replaced") and d.get("secret_rules") for d in recs)
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "put-files":
        put_files(sys.argv[2])
        sys.exit(0)
    if len(sys.argv) >= 3 and sys.argv[1] == "put-big":
        put_big(sys.argv[2])
        sys.exit(0)
    if len(sys.argv) >= 3 and sys.argv[1] == "put-local":
        put_local(sys.argv[2])
        sys.exit(0)
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
