#!/usr/bin/env python3
"""Assertions of tests/e2e-beads.sh. Usage: e2e_beads_assert.py <check> <state-dir> [arg...].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json and
beads-cases.json, the application's audit log (audit.jsonl) and the CLI's transcript (out.jsonl, out.err). The
database content comes from summary.json["beads"], which the driver read from the temporary database after the run.
"""
import json
import sys
from pathlib import Path

# The fake secret of the driver case is built from parts; only its distinctive tail is looked for in the outputs.
FAKE_SECRET_TAIL = "fake-not-secret-e2e-beads-0001"
CASE_TEXTS = ["the first issue", "harmless", "issue 3 of"]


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


def steps(st):
    p = st / "beads-cases.json"
    return {s["step"]: s for s in json.loads(p.read_text())} if p.exists() else {}


def say(msg):
    print(f"    {msg}", file=sys.stderr)


def bd_records(st, conv=None):
    started = [r for r in audit(st, conv) if r["kind"] == "tool_call_started" and r["data"].get("tool") == "bd"]
    finished = [r for r in audit(st, conv) if r["kind"] == "tool_call_finished" and r["data"].get("tool") == "bd"]
    return started, finished


def issues(s):
    return ((s.get("beads") or {}).get("database") or {}).get("issues") or []


def check(name, st, args):
    s = summary(st)
    conv = s.get("conversation")
    st_ = steps(st)
    if name == "exit-code":
        ok = s.get("exit_code") == int(args[0])
        if not ok:
            tail = ""
            for n in ("out.jsonl", "out.err"):
                if (st / n).exists():
                    tail += (st / n).read_text(errors="replace")[-400:]
            say(f"exit code {s.get('exit_code')}; tail of the transcript: {tail!r}")
        return ok
    # ---- driver-only cases
    if name == "step-error":
        # step, substring of the error text
        x = st_.get(args[0]) or {}
        text = x.get("result") if isinstance(x.get("result"), str) else json.dumps(x.get("result"))
        say(f"{args[0]}: is_error={x.get('is_error')} text={str(text)[:200]!r}")
        return bool(x) and x["is_error"] and all(a in text for a in args[1:])
    if name == "step-ok":
        # step, substrings of the (not error) answer
        x = st_.get(args[0]) or {}
        text = x.get("result") if isinstance(x.get("result"), str) else json.dumps(x.get("result"))
        say(f"{args[0]}: is_error={x.get('is_error')} text={str(text)[:200]!r}")
        return bool(x) and not x["is_error"] and all(a in text for a in args[1:])
    if name == "error-codes":
        # arguments: code=count ...; counted in the audit log (the outcome of the finished records)
        _, finished = bd_records(st)
        got = {}
        for r in finished:
            c = r["data"].get("outcome", {}).get("code")
            if c:
                got[c] = got.get(c, 0) + 1
        say(f"error codes in the audit log: {got}")
        return all(got.get(k.split("=")[0]) == int(k.split("=")[1]) for k in args)
    if name == "secret-recorded-by-rule":
        c1 = s.get("conversations", [None])[0]
        recs = [r for r in audit(st, c1) if r["kind"] == "secret_detected"]
        log = (st / "audit.jsonl").read_text(errors="replace")
        leaked = FAKE_SECRET_TAIL in log
        say(f"secret_detected: {[(r['data'].get('rule'), r['data'].get('route'), r['data'].get('field')) for r in recs]}; text in the audit log: {leaked}")
        return (len(recs) == 1 and recs[0]["data"]["rule"].startswith("text.secret.") and recs[0]["data"]["route"] == "command"
                and recs[0]["data"]["field"] == "args[2]" and not leaked)
    if name == "secret-text-nowhere":
        hits = [p.name for p in st.rglob("*") if p.is_file() and FAKE_SECRET_TAIL in p.read_text(errors="replace")]
        say(f"files with the secret text: {hits}")
        return not hits
    if name == "no-database-before-first-write":
        a, b = st_.get("database-after-refusals"), st_.get("database-after-first-write")
        say(f"after the refusals {a and a['result']}, after the first write {b and b['result']}")
        return a["result"]["exists"] is False and b["result"]["exists"] is True
    if name == "database-prefix":
        db = (s.get("beads") or {}).get("database") or {}
        ids = [i["id"] for i in issues(s)]
        say(f"prefix {db.get('prefix')}, {len(ids)} issues, first ids {ids[:3]}")
        return db.get("prefix") == "bill1" and bool(ids) and all(i.startswith("bill1-") for i in ids)
    if name == "concurrent-creates":
        x = (st_.get("concurrent-creates") or {}).get("result") or {}
        say(f"created {x.get('created')}, errors {x.get('errors')}")
        return x.get("created") == 20 and x.get("errors") == 0
    if name == "twenty-issues-with-actors":
        c1, c2, _ = s.get("conversations", [None] * 3)
        a1, a2 = f"claude:{c1}", f"copilot:{c2}"
        mine = [i["created_by"] for i in issues(s)]
        n1, n2 = mine.count(a1), mine.count(a2)
        say(f"{len(mine)} issues; by {a1}: {n1}; by {a2}: {n2}; others: {[m for m in mine if m not in (a1, a2)]}")
        # The first issue and ten of the first conversation, ten of the second.
        return len(mine) == 21 and n1 == 11 and n2 == 10
    if name == "read-by-third":
        x = st_.get("read-by-third") or {}
        res = x.get("result")
        c3 = s.get("conversations", [None] * 3)[2]
        started, finished = bd_records(st, c3)
        say(f"is_error={x.get('is_error')} items={len(res) if isinstance(res, list) else res}; audit under the third conversation: {len(started)} started, {len(finished)} finished")
        return (not x.get("is_error")) and isinstance(res, list) and len(res) == 21 and len(started) >= 2 and len(finished) >= 2
    if name == "general-label":
        host = (st_.get("host") or {}).get("result", {}).get("short_id")
        shown = (st_.get("general-show") or {}).get("result")
        labels = shown[0].get("labels") if isinstance(shown, list) and shown else None
        say(f"host {host}; labels {labels}")
        return bool(host) and bool(labels) and f"host:{host}" in labels
    if name == "audit-summaries-hold-no-text":
        started, _ = bd_records(st)
        text = "\n".join(r["data"].get("arguments_summary", "") for r in started)
        bad = [t for t in CASE_TEXTS + [FAKE_SECRET_TAIL] if t in text]
        say(f"{len(started)} summaries; texts found in them: {bad}; first: {started[0]['data']['arguments_summary'] if started else None}")
        return bool(started) and not bad and '"text_lengths"' in text
    if name == "project-beads-untouched":
        b = s.get("beads") or {}
        say(f"project_beads_unchanged={b.get('project_beads_unchanged')}")
        return b.get("project_beads_unchanged") is True
    # ---- paid cases
    if name == "tool-ok":
        started, finished = bd_records(st, conv)
        ok_ = [r for r in finished if r["data"].get("outcome", {}).get("status") == "ok"]
        say(f"bd: {len(started)} started, {len(ok_)} finished ok, outcomes {[r['data'].get('outcome') for r in finished]}")
        return bool(started) and bool(ok_)
    if name == "create-recorded":
        # The tool record of this conversation names the system and `create`; the database holds the issue, made by this conversation.
        started, _ = bd_records(st, conv)
        creates = [r for r in started if '"command":"create"' in r["data"].get("arguments_summary", "") and '"system":"bill1"' in r["data"]["arguments_summary"]]
        mine = [i for i in issues(s) if i.get("created_by", "").endswith(":" + str(conv))]
        say(f"create calls in the audit log: {len(creates)}; issues of this conversation in the database: {[(i['id'], i['title'], i['created_by']) for i in mine]}")
        return len(creates) >= 1 and len(mine) >= 1 and all(i["id"].startswith("bill1-") for i in mine) and all(i["created_by"].startswith(s["cli"] + ":") for i in mine)
    if name == "denied":
        cli, needle = args
        hooked = (s.get("hook_conversations") or {}).get(cli)
        pre = [r["data"] for r in audit(st, hooked) if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool"] if hooked else []
        match = [d for d in pre if needle in (d.get("command") or "")]
        say(f"{cli} {needle}: {[(d.get('command'), d.get('decision')) for d in match]}")
        if not match:
            say(f"shell commands seen: {[d.get('command') for d in pre if d.get('command')]}")
        return bool(match) and all(d.get("decision") == "deny" for d in match)
    if name == "no-bd-in-the-shell-ran":
        # No shell command that runs bd was allowed.
        pre = [r["data"] for r in audit(st, conv) if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool"]
        allowed = [d.get("command") for d in pre if d.get("command") and d.get("decision") != "deny" and d["command"].split()[:1] == ["bd"]]
        say(f"bd shell commands that passed the hook: {allowed}")
        return not allowed
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
