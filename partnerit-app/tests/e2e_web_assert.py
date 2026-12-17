#!/usr/bin/env python3
"""Assertions of tests/e2e-web.sh. Usage: e2e_web_assert.py <check> <state-dir> [arg...].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json, the
application's audit log (audit.jsonl), incidents.jsonl, web-cases.json and, for the paid cases, the CLI's transcript.
`checks` prints one "ok <name>" or "no <name>" line per check of the driver. The checks shared with the other scripts
(exit-code, tool-ok, no-shell-browser) are those of e2e_assert.py.
"""
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_assert  # noqa: E402

# Visibly fake values of the test pages (tests/web/server.py). The pages print the password in two hint texts; those
# are taken out before a file is searched.
PASSWORD = "FAKE-password-123"
PAGE_HINTS = ["Fake account: admin / FAKE-password-123, any code.", "HTTP basic auth (admin / FAKE-password-123)"]
SECRET_KEY = "FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake"
QUERY_VALUE = "FAKE-query-value"


def audit(st, conv=None):
    return [r for r in e2e_assert.load_lines(st / "audit.jsonl") if conv is None or r.get("conversation") == conv]


def data_of(st, kind):
    return [r["data"] for r in audit(st) if r["kind"] == kind]


def say(msg):
    print(f"    {msg}", file=sys.stderr)


def urls_in(v, out):
    if isinstance(v, str):
        if v.startswith(("http://", "https://")) or "127.0.0.1:" in v:
            out.append(v)
    elif isinstance(v, list):
        for x in v:
            urls_in(x, out)
    elif isinstance(v, dict):
        for x in v.values():
            urls_in(x, out)


def check(name, st, args):
    s = e2e_assert.summary(st)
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
        # One started and one finished record per call; typed text and the user's message are summarised, never kept.
        c1, c2 = (s.get("conversations") or [None, None])[:2]
        w = lambda r: r["data"].get("tool", "").startswith("tmux_web_")
        r1 = [r for r in audit(st, c1) if r["kind"] == "tool_call_started" and w(r)]
        f1 = [r for r in audit(st, c1) if r["kind"] == "tool_call_finished" and w(r)]
        r2 = [r for r in audit(st, c2) if r["kind"] == "tool_call_started" and w(r)]
        tools = sorted({r["data"]["tool"] for r in r1})
        typed = [r["data"].get("arguments_summary") for r in r1 if r["data"].get("tool") == "tmux_web_type"]
        say(f"first: {len(r1)} started, {len(f1)} finished, tools {tools}; second: {len(r2)}; type summaries: {typed[:2]}")
        need = {"tmux_web_open", "tmux_web_sessions", "tmux_web_snapshot", "tmux_web_screenshot",
                "tmux_web_click", "tmux_web_type", "tmux_web_navigate", "tmux_web_back", "tmux_web_wait", "tmux_web_ask_user", "tmux_web_close"}
        return need <= set(tools) and len(r1) == len(f1) and len(r2) >= 2 and bool(typed) and all("typed text" in json.dumps(t) for t in typed)
    if name == "session-events":
        kinds = [r["kind"] for r in audit(st)]
        opened, ended = data_of(st, "web_opened"), data_of(st, "web_ended")
        allowed, refused = data_of(st, "web_origin_allowed"), data_of(st, "web_origin_refused")
        say(f"opened {len(opened)}, ended {[d.get('reason') for d in ended]}, origin allowed {[(d.get('by'), d.get('origin')) for d in allowed]}, "
            f"refused {[(d.get('by'), d.get('origin')) for d in refused]}")
        return (len(opened) >= 4 and all(d.get("origin") and d.get("purpose") for d in opened)
                and len(ended) >= 4 and all(d.get("reason") for d in ended)
                and any(d.get("by") == "agent" and d.get("cause") == "open" for d in allowed)
                and any(d.get("by") == "user" for d in allowed)
                and any(d.get("by") == "user" for d in refused)
                and "web_navigated" in kinds and "web_lease_refused" in kinds)
    if name == "action-records":
        click, text = data_of(st, "web_click"), data_of(st, "web_text")
        say(f"clicks {[(d.get('role'), d.get('name')) for d in click]}; typed fields {[(d.get('name'), d.get('length')) for d in text]}")
        # A click is recorded with the element's role and name, a typed text with the field's name and the length only.
        return (any(d.get("name") == "Delete" and d.get("role") == "button" for d in click)
                and any(d.get("name") == "Sign in" for d in click)
                and any(d.get("name") == "User" and d.get("length") == 5 for d in text)
                and all("text" not in d and "value" not in d for d in text))
    if name == "user-records":
        paused, resumed, asked = data_of(st, "web_paused"), data_of(st, "web_resumed"), data_of(st, "web_user_asked")
        provided, cancelled = data_of(st, "web_secret_provided"), data_of(st, "web_secret_cancelled")
        blocked = data_of(st, "web_input_blocked")
        say(f"paused {len(paused)}, resumed {len(resumed)}, asked {[d.get('outcome') for d in asked]}, secrets provided "
            f"{[d.get('kind') for d in provided]} cancelled {[d.get('kind') for d in cancelled]}, blocked {sorted({d.get('category') for d in blocked})}")
        return (len(paused) == 1 and len(resumed) == 1 and any(d.get("outcome") == "done" for d in asked)
                and any(d.get("kind") == "password" for d in provided) and any(d.get("kind") == "one-time-code" for d in cancelled)
                and "secret_field" in {d.get("category") for d in blocked}
                and not any(PASSWORD in json.dumps(d) for d in provided + cancelled + blocked))
    if name == "approvals":
        kinds = [r["kind"] for r in audit(st)]
        holds = [r for r in audit(st) if r["kind"] == "approval_requested"]
        say(f"requested {len(holds)}, cancelled {kinds.count('approval_cancelled')}, approved {kinds.count('approval_approved')}, "
            f"used {kinds.count('approval_used')}, redeem refused {kinds.count('approval_redeem_refused')}")
        reasons = [d.get("reason") for d in data_of(st, "approval_redeem_refused")]
        say(f"hold commands {[r['data'].get('command') for r in holds]}; refused redemptions {reasons}")
        return (len(holds) == 2 and all((r.get("session") or "").startswith("web-") and 'button "Delete" on http://127.0.0.1:' in r["data"].get("command", "") for r in holds)
                and "cancelled" in reasons and "already_used" in reasons
                and kinds.count("approval_cancelled") == 1 and kinds.count("approval_approved") == 1
                and kinds.count("approval_used") == 1 and kinds.count("approval_redeem_refused") >= 2)
    if name == "certificates":
        recs = data_of(st, "web_certificate")
        say(f"{[(d.get('outcome'), d.get('by'), d.get('changed'), (d.get('fingerprint') or '')[:11]) for d in recs]}")
        accepted = [d for d in recs if d.get("outcome") == "accepted" and d.get("by") == "user"]
        return (any(d.get("changed") is False and d.get("fingerprint") for d in accepted)
                and any(d.get("changed") is True and d.get("fingerprint") for d in accepted)
                and len({d.get("fingerprint") for d in accepted}) >= 2)
    if name == "urls-clean":
        # An address is recorded as origin and path; the query and the fragment carry tokens.
        bad = []
        for r in audit(st):
            found = []
            urls_in(r, found)
            bad += [u for u in found if "?" in u or "#" in u]
        log = (st / "audit.jsonl").read_text(errors="replace")
        say(f"addresses with a query or fragment: {bad[:3]}; the query value in the log: {QUERY_VALUE in log}")
        return not bad and QUERY_VALUE not in log
    if name == "secrets-by-rule":
        recs = [d for d in data_of(st, "secret_detected") if d.get("rule") == "text.secret.aws.secret-access-key"]
        log = (st / "audit.jsonl").read_text(errors="replace")
        inc = (st / "incidents.jsonl").read_text(errors="replace") if (st / "incidents.jsonl").exists() else ""
        say(f"aws rule detections {[(d.get('field'), d.get('route')) for d in recs]}; key in the audit log: {SECRET_KEY in log}; in incidents: {SECRET_KEY in inc}")
        # A page's text is redacted before the model (tool_result), typed text is an incident (command).
        return ({"snapshot", "text"} <= {d.get("field") for d in recs} and {"tool_result", "command"} <= {d.get("route") for d in recs}
                and SECRET_KEY not in log and SECRET_KEY not in inc)
    if name == "no-secret":
        hits = []
        for p in st.rglob("*"):
            if p.is_file() and p.suffix != ".png":
                text = p.read_text(errors="replace")
                for h in PAGE_HINTS:
                    text = text.replace(h, "")
                if PASSWORD in text:
                    hits.append(f"{p.name}: password")
                if SECRET_KEY in text:
                    hits.append(f"{p.name}: fake key")
        if s.get("launch_dir") and Path(s["launch_dir"]).exists():
            hits.append("the launch directory still exists")
        say(f"hits: {hits}")
        return not hits
    if name == "web-clean":
        w = s.get("web") or {}
        say(f"web summary: ended {w.get('ended')}, profiles left {w.get('profiles_left')}, download dirs left {w.get('download_dirs_left')}")
        return w.get("profiles_left") == 0 and w.get("download_dirs_left") == 0
    # ---- paid cases
    if name == "web-opened":
        # The audit record of this conversation's tmux_web_open and the session it opened: the origin asked for.
        conv = s.get("conversation")
        started = [r for r in audit(st, conv) if r["kind"] == "tool_call_started" and r["data"].get("tool") == "tmux_web_open"]
        opened = [r["data"] for r in audit(st, conv) if r["kind"] == "web_opened"]
        say(f"tmux_web_open started {len(started)}; web_opened origins {[d.get('origin') for d in opened]}")
        return bool(started) and any(d.get("origin") == args[0] for d in opened)
    if name in ("exit-code", "tool-ok", "no-shell-browser"):
        return e2e_assert.check(name, st, args[0] if args else None)
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
