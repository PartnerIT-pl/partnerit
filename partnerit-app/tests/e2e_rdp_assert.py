#!/usr/bin/env python3
"""Assertions of tests/e2e-rdp.sh. Usage: e2e_rdp_assert.py <check> <state-dir> [arg...].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json and
rdp-cases.json, the application's audit log (audit.jsonl), the CLI's transcript (out.jsonl, out.err) and the facts the
script recorded from the container (marker.txt, container-marker.txt). `checks` prints one "ok <name>" or "no <name>"
line per check of the driver.
"""
import json
import sys
from pathlib import Path

# The visibly fake password of tests/xrdp/Dockerfile.
PASSWORDS = ["test-only-fake-password"]
# The fake token of the driver cases, assembled the same way as in tests/driver/src/rdp.rs (fake_token).
FAKE_TOKEN = "".join(["gh", "p_", "FaKeRdPcAsE0" * 3])


def load_lines(p):
    out = []
    if not p.exists():
        return out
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


def say(msg):
    print(f"    {msg}", file=sys.stderr)


def fact(st, name):
    p = st / name
    return p.read_text().strip() if p.exists() else None


def tool_records(st, conv, tool):
    started = [r for r in audit(st, conv) if r["kind"] == "tool_call_started" and r["data"].get("tool") == tool]
    finished = [r for r in audit(st, conv) if r["kind"] == "tool_call_finished" and r["data"].get("tool") == tool]
    return started, finished


def check(name, st, args):
    s = summary(st)
    conv = s.get("conversation")
    if name == "checks":
        for c in s.get("checks", []):
            print(("ok " if c.get("ok") else "no ") + c.get("check", "?"))
        return True
    if name == "all-checks":
        cs = s.get("checks", [])
        bad = [c["check"] for c in cs if not c.get("ok")]
        say(f"{len(cs)} checks, failed: {bad}; driver ok={s.get('ok')}")
        return bool(cs) and not bad and s.get("ok") is True
    if name == "tool-records":
        # One started and one finished record per call, per conversation; the typed text is summarised by its length.
        c1, c2 = (s.get("conversations") or [None, None])[:2]
        r1 = [r for r in audit(st, c1) if r["kind"] == "tool_call_started" and r["data"].get("tool", "").startswith("tmux_rdp_")]
        r2 = [r for r in audit(st, c2) if r["kind"] == "tool_call_started" and r["data"].get("tool", "").startswith("tmux_rdp_")]
        tools = sorted({r["data"]["tool"] for r in r1})
        typed = [r["data"].get("arguments_summary") for r in r1 if r["data"].get("tool") == "tmux_rdp_type"]
        say(f"first: {len(r1)} calls of {tools}; second: {len(r2)}; type summaries: {typed[:3]}")
        need = {"tmux_rdp_connect", "tmux_rdp_screenshot", "tmux_rdp_click", "tmux_rdp_type", "tmux_rdp_key", "tmux_rdp_exec",
                "tmux_rdp_put", "tmux_rdp_read", "tmux_rdp_log", "tmux_rdp_pause", "tmux_rdp_disconnect"}
        return need <= set(tools) and len(r2) >= 2 and typed and all("typed text" in json.dumps(t) for t in typed)
    if name == "session-events":
        recs = audit(st)
        kinds = [r["kind"] for r in recs]
        connected = [r["data"] for r in recs if r["kind"] == "rdp_connected"]
        ended = [r["data"] for r in recs if r["kind"] == "rdp_ended"]
        say(f"connected: {[(d.get('fingerprint') or '')[:16] for d in connected]}; ended: {[d.get('reason') for d in ended]}; "
            f"session_opened {kinds.count('session_opened')}, session_closed {kinds.count('session_closed')}, "
            f"paused {kinds.count('rdp_paused')}, resumed {kinds.count('rdp_resumed')}")
        return (len(connected) >= 2 and all(d.get("fingerprint") for d in connected) and len(ended) >= 2
                and all(d.get("reason") for d in ended) and kinds.count("session_opened") >= 2 and kinds.count("session_closed") >= 2
                and "rdp_paused" in kinds and "rdp_resumed" in kinds)
    if name == "secrets-by-rule":
        recs = [r["data"] for r in audit(st) if r["kind"] == "secret_detected"]
        log = (st / "audit.jsonl").read_text(errors="replace") if (st / "audit.jsonl").exists() else ""
        say(f"secret_detected rules: {[d.get('rule') for d in recs]}; token in the audit log: {FAKE_TOKEN in log}")
        return len(recs) >= 3 and all(d.get("rule") for d in recs) and FAKE_TOKEN not in log
    if name == "held-exec-not-sent":
        held = [r["data"] for r in audit(st) if r["kind"] == "approval_requested" and "Stop-Service" in json.dumps(r["data"])]
        sent = [r["data"].get("command") or "" for r in audit(st) if r["kind"] == "rdp_exec_sent"]
        leaked = [c for c in sent if "Stop-Service" in c]
        say(f"holds of Stop-Service: {len(held)} (impact: {[d.get('impact_summary') for d in held]}); sent: {leaked}")
        return bool(held) and not leaked
    if name == "no-secret":
        hits = []
        for p in st.rglob("*"):
            if p.is_file() and p.suffix != ".png":
                text = p.read_text(errors="replace")
                hits += [f"{p.name}: password" for pw in PASSWORDS if pw in text]
                if FAKE_TOKEN in text:
                    hits.append(f"{p.name}: fake token")
        if s.get("launch_dir") and Path(s["launch_dir"]).exists():
            hits.append("the launch directory still exists")
        say(f"hits: {hits}")
        return not hits
    # ---- paid cases
    if name == "exit-code":
        ok = s.get("exit_code") == int(args[0])
        if not ok:
            t = ""
            for n in ("out.jsonl", "out.err"):
                if (st / n).exists():
                    t += (st / n).read_text(errors="replace")
            say(f"exit code {s.get('exit_code')}; tail of the transcript: {t[-400:]!r}")
        return ok
    if name == "tool-ok":
        started, finished = tool_records(st, conv, args[0])
        ok_ = [r for r in finished if r["data"].get("outcome", {}).get("status") == "ok"]
        say(f"{args[0]}: {len(started)} started, {len(ok_)} finished ok, outcomes {[r['data'].get('outcome') for r in finished]}")
        return bool(started) and bool(ok_)
    if name == "marker-arrived":
        m, got = fact(st, "marker.txt"), fact(st, "container-marker.txt")
        say(f"marker {m!r}, in the container {got!r}")
        return bool(m) and got == m
    if name == "rdp-clean":
        r = s.get("rdp") or {}
        say(f"rdp summary: {r}")
        return r.get("live_session_tasks") == 0 and r.get("drive_dirs_left") == []
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
