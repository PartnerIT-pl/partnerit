#!/usr/bin/env python3
"""Assertions of tests/e2e-vnc.sh. Usage: e2e_vnc_assert.py <check> <state-dir> [arg...].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json, the
application's audit log (audit.jsonl), the CLI's transcript (out.jsonl, out.err) and the facts the script recorded from
the container (marker.txt, container-marker.txt). `checks` prints one "ok <name>" or "no <name>" line per check of the
driver.
"""
import json
import re
import sys
from pathlib import Path

# The visibly fake passwords of tests/vnc/Dockerfile and tests/vnc-ssh/Dockerfile, and the wrong ones of the driver.
PASSWORDS = ["test-only-fake-vnc-pw", "wrong-fake-vnc-pw", "test-only-fake-ssh-pw", "wrong-fake-ssh-pw"]
# The fake token of the driver cases, assembled the same way as in tests/driver/src/vnc.rs (fake_token).
FAKE_TOKEN = "".join(["gh", "p_", "FaKeVnCcAsE0" * 3])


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


def data_of(st, kind):
    return [r["data"] for r in audit(st) if r["kind"] == kind]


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
        # One started and one finished record per call; the typed text is summarised by its length.
        c1, c2 = (s.get("conversations") or [None, None])[:2]
        r1 = [r for r in audit(st, c1) if r["kind"] == "tool_call_started" and r["data"].get("tool", "").startswith("tmux_vnc_")]
        f1 = [r for r in audit(st, c1) if r["kind"] == "tool_call_finished" and r["data"].get("tool", "").startswith("tmux_vnc_")]
        r2 = [r for r in audit(st, c2) if r["kind"] == "tool_call_started" and r["data"].get("tool", "").startswith("tmux_vnc_")]
        tools = sorted({r["data"]["tool"] for r in r1})
        typed = [r["data"].get("arguments_summary") for r in r1 if r["data"].get("tool") == "tmux_vnc_type"]
        say(f"first: {len(r1)} started, {len(f1)} finished, tools {tools}; second: {len(r2)}; type summaries: {typed[:3]}")
        need = {"tmux_vnc_connect", "tmux_vnc_status", "tmux_vnc_sessions", "tmux_vnc_screenshot", "tmux_vnc_click", "tmux_vnc_type",
                "tmux_vnc_key", "tmux_vnc_pause", "tmux_vnc_resume", "tmux_vnc_disconnect"}
        return (need <= set(tools) and len(r1) == len(f1) and len(r2) >= 3 and typed
                and all("typed text" in json.dumps(t) for t in typed))
    if name == "session-events":
        kinds = [r["kind"] for r in audit(st)]
        connected = data_of(st, "vnc_connected")
        ended = data_of(st, "vnc_ended")
        blocked = data_of(st, "vnc_input_blocked")
        say(f"connect {kinds.count('vnc_connect')}, connected {[(d.get('security'), d.get('tunnelled')) for d in connected]}, "
            f"ended {[d.get('reason') for d in ended]}, blocked {sorted({d.get('category') for d in blocked})}, "
            f"paused {kinds.count('vnc_paused')}, resumed {kinds.count('vnc_resumed')}, lease refused {kinds.count('vnc_lease_refused')}, "
            f"password prompts {[d.get('outcome') for d in data_of(st, 'vnc_password_prompt')]}")
        return (kinds.count("vnc_connect") >= 5 and len(connected) >= 4 and all(d.get("security") for d in connected)
                and any(d.get("tunnelled") for d in connected) and any(d.get("tunnelled") is False for d in connected)
                and len(ended) >= 4 and all(d.get("reason") for d in ended)
                and any("SSH tunnel ended" in d.get("reason", "") for d in ended)
                # Text that is nothing but a secret is a vnc_input_blocked record; a hold through the gate is an approval request of the tool.
                and "secret" in {d.get("category") for d in blocked}
                and any((r.get("session") or "").startswith("vnc-") for r in audit(st) if r["kind"] == "approval_requested")
                and "vnc_paused" in kinds and "vnc_resumed" in kinds and "vnc_lease_refused" in kinds
                and "vnc_connect_failed" in kinds)
    if name == "forward-events":
        opened, closed, failed = data_of(st, "ssh_forward_opened"), data_of(st, "ssh_forward_closed"), data_of(st, "ssh_forward_failed")
        say(f"opened {[(d.get('local'), d.get('remote')) for d in opened]}; closed {[d.get('reason') for d in closed]}; "
            f"failed {[d.get('reason') for d in failed]}")
        # job-rrg.3: on Linux the local end is a Unix socket in the private directory, not a TCP port.
        return (len(opened) >= 2 and all(re.fullmatch(r"/\S+/tunnel-\d+-\d+\.sock", d.get("local", "")) and d.get("remote") == "localhost:5901" for d in opened)
                and all(d.get("host_fingerprints") for d in opened)
                and len(closed) >= 2 and all(d.get("reason") for d in closed)
                and any(d.get("reason") == "authentication_failed" for d in failed))
    if name == "direct-unencrypted-recorded":
        # The owner's decision 5 (2026-12-15): a direct connection to a non-loopback address is allowed and recorded so.
        recs = [d for d in data_of(st, "vnc_connect") if d.get("direct_unencrypted")]
        targets = {d.get("target") for d in recs}
        conn = [d for d in data_of(st, "vnc_connected") if d.get("target") in targets and d.get("tunnelled") is False]
        say(f"direct unencrypted connect records: {recs}; connected: {conn}")
        return len(recs) >= 1 and len(conn) >= 1
    if name == "secrets-by-rule":
        recs = data_of(st, "secret_detected")
        log = (st / "audit.jsonl").read_text(errors="replace") if (st / "audit.jsonl").exists() else ""
        say(f"secret_detected rules: {[d.get('rule') for d in recs]}; token in the audit log: {FAKE_TOKEN in log}")
        return len(recs) >= 2 and all(d.get("rule") for d in recs) and FAKE_TOKEN not in log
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
    if name == "vnc-clean":
        v = s.get("vnc") or {}
        say(f"vnc summary: {v}")
        return v.get("live_session_tasks") == 0
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
