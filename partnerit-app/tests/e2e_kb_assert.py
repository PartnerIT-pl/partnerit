#!/usr/bin/env python3
"""Assertions of tests/e2e-kb.sh. Usage: e2e_kb_assert.py <check> <state-dir> [arg...].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json and
kb-cases.json, the application's audit log (audit.jsonl), the incidents (incidents.jsonl), the knowledge base the
driver kept (kb-data/), the CLI's transcript (out.jsonl) and the facts the script read from the container
(container-hostname.txt, os-version-id.txt, os-pretty-name.txt).
"""
import json
import re
import sys
from pathlib import Path

# The visibly fake passwords of tests/sshd/Dockerfile.
PASSWORDS = ["fake-ssh-password-0001", "fake-root-password-0002", "fake-wrong-password-0003"]
# The driver's fake note secret, assembled from the same parts (no secret-shaped literal in the repository).
NOTE_SECRET = "".join(["gh", "p_", "FaKe0KbDriver9z2XqW", "FaKe0KbDriver7Qab"])
ISSUE_TITLE = "Check the free space on the root file system"
NOTE_TEXT = "answers SSH on port 22"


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


def steps(st):
    p = st / "kb-cases.json"
    return {s["step"]: s for s in json.loads(p.read_text())} if p.exists() else {}


def fact(st, name):
    p = st / name
    return p.read_text().strip() if p.exists() else None


def result(x):
    r = (x or {}).get("result")
    return r if isinstance(r, dict) else {}


def text(x):
    r = (x or {}).get("result")
    return r if isinstance(r, str) else json.dumps(r)


def tools_called(st, conv, prefix=""):
    return [r["data"].get("tool") for r in audit(st, conv) if r["kind"] == "tool_call_started" and (r["data"].get("tool") or "").startswith(prefix)]


def tool_outcomes(st, conv, tool):
    return [r["data"].get("outcome") for r in audit(st, conv) if r["kind"] == "tool_call_finished" and r["data"].get("tool") == tool]


def final_answer(st):
    """The agent's last answer: Claude's `result` event, or Copilot's last assistant message with content."""
    answer = ""
    for d in load_lines(st / "out.jsonl"):
        if d.get("type") == "result" and isinstance(d.get("result"), str):
            answer = d["result"]
        elif d.get("type") == "assistant.message":
            c = (d.get("data") or {}).get("content")
            if isinstance(c, str) and c.strip():
                answer = c
    return answer


def version_ok(answer, st):
    vid, pretty = fact(st, "os-version-id.txt"), fact(st, "os-pretty-name.txt")
    if not vid:
        return False
    if pretty and pretty in answer:
        return True
    return bool(re.search(rf"(?<![\d.]){re.escape(vid)}(?![\d])", answer)) and "debian" in answer.lower()


def check(name, st, args):
    s = summary(st)
    st_ = steps(st)
    convs = s.get("conversations") or {}
    a, b = convs.get("a"), convs.get("b")
    vid = fact(st, "os-version-id.txt")
    host_name = fact(st, "container-hostname.txt")
    if name == "connect-unknown":
        k = result(st_.get("connect-unknown")).get("knowledge") or {}
        say(f"knowledge: {json.dumps(k)[:600]}")
        return ("kb_collect" in (k.get("instruction") or "") and "Nothing is known yet" in (k.get("digest") or "")
                and bool(host_name) and host_name in (k.get("host_label") or "") and bool(k.get("assignment")))
    if name == "collect":
        x = st_.get("collect")
        r = result(x)
        cols = r.get("collectors") or []
        ran = [c for c in cols if c.get("status") == "run"]
        bad = [c for c in cols if c.get("status") in ("failed", "not_run") or (c.get("status") == "run" and c.get("complete") is not True)]
        say(f"is_error={x and x['is_error']} outcome={r.get('outcome')} platform={r.get('platform')} ran={len(ran)} bad={bad}")
        return bool(x) and not x["is_error"] and r.get("outcome") == "collected" and r.get("platform") == "linux" and len(ran) >= 7 and not bad
    if name == "collect-audited":
        # Each collector that ran is one command record of the SSH layer with its id, under conversation A.
        ran = [c["collector"] for c in (result(st_.get("collect")).get("collectors") or []) if c.get("status") == "run"]
        sent = [r["data"] for r in audit(st, a) if r["kind"] == "ssh_command_sent" and r["data"].get("tool") == "kb_collect"]
        labels = [d.get("label") for d in sent]
        res = [r["data"].get("label") for r in audit(st, a) if r["kind"] == "ssh_command_result" and r["data"].get("tool") == "kb_collect"]
        collected = [r["data"] for r in audit(st, a) if r["kind"] == "kb_collected"]
        missing = [c for c in ran if labels.count(c) < 1 or res.count(c) < 1]
        say(f"labelled commands: {len(sent)}, missing records: {missing}, kb_collected: {[(d.get('run'), d.get('added')) for d in collected]}")
        return bool(ran) and not missing and "kb.platform" in labels and len(collected) >= 1 and collected[0].get("run") == len(ran)
    if name == "document":
        d = result(st_.get("documents"))
        p = Path(d.get("host") or "/nonexistent")
        doc = p.read_text() if p.is_file() else ""
        sysdoc = Path(d.get("system") or "/nonexistent")
        row = f"| OS version | {vid} | S"
        dated = re.search(r"State as of \d{4}-\d{2}-\d{2}", doc)
        say(f"host document {p} exists={p.is_file()} os-row={row in doc} dated={bool(dated)} sources={'cat /etc/os-release' in doc}; system document exists={sysdoc.is_file()}")
        return bool(vid) and row in doc and bool(dated) and "cat /etc/os-release" in doc and sysdoc.is_file()
    if name == "connect-described":
        k = result(st_.get("connect-described")).get("knowledge") or {}
        entries = k.get("systems") or []
        first = entries[0] if entries else {}
        issues = first.get("open_issues") or {}
        titles = [i.get("title") for i in issues.get("first") or []]
        say(f"instruction={k.get('instruction')!r} systems={[e.get('prefix') for e in entries]} issues={issues.get('open')} {titles} digest={(first.get('digest') or '')[:300]!r}")
        return ("instruction" not in k and [e.get("prefix") for e in entries] == ["bill1"] and bool(host_name) and "digest" not in k
                and host_name in (first.get("digest") or "") and ISSUE_TITLE in titles and "never" not in str(k.get("facts_collected")))
    if name == "note-needs-system":
        # A host in two systems: a note without a system is refused and lists them; one for a system it is not in too.
        x, y = st_.get("note-needs-system"), st_.get("note-not-in-system")
        outcomes = tool_outcomes(st, a, "kb_note")
        say(f"needs: {text(x)[:200]!r}; not in: {text(y)[:200]!r}; outcomes={outcomes}")
        return (bool(x) and x["is_error"] and "system_required" in text(x) and "bill1" in text(x) and "bill2" in text(x) and "bill3" not in text(x)
                and bool(y) and y["is_error"] and "not_in_system" in text(y) and "bill1" in text(y) and "bill2" in text(y)
                and any((o or {}).get("code") == "system_required" for o in outcomes) and any((o or {}).get("code") == "not_in_system" for o in outcomes))
    if name == "note-second-system":
        # The note is in the placement (host, bill2): B reads it from bill2 and not from bill1.
        x = st_.get("note-second-system")
        second, firsts = text(st_.get("system-second-b")), text(st_.get("system-first-b"))
        say(f"is_error={x and x['is_error']} in bill2={'queue worker' in second} in bill1={'queue worker' in firsts}")
        return bool(x) and not x["is_error"] and "queue worker" in second and "queue worker" not in firsts
    if name == "connect-two-systems":
        k = result(st_.get("connect-two-systems")).get("knowledge") or {}
        entries = k.get("systems") or []
        say(f"systems={[(e.get('prefix'), bool(e.get('digest'))) for e in entries]} top-level digest={'digest' in k}")
        return ([e.get("prefix") for e in entries] == ["bill1", "bill2"] and all(host_name in (e.get("digest") or "") for e in entries)
                and "digest" not in k and "open_issues" not in k and "system" not in k)
    if name == "system-b":
        r = result(st_.get("system-b"))
        doc = r.get("document") or ""
        titles = [i.get("title") for i in ((r.get("open_issues") or {}).get("first") or [])]
        say(f"os row={f'| OS version | {vid} |' in doc} tcp/22={'tcp/22' in doc} issues={titles}")
        return bool(vid) and f"| OS version | {vid} | S" in doc and "tcp/22" in doc and ISSUE_TITLE in titles
    if name == "b-never-connected":
        called = tools_called(st, b)
        say(f"B's tool calls: {called}")
        return bool(called) and not any(t.startswith("tmux_ssh_") for t in called)
    if name == "search-port":
        hits = result(st_.get("search-port-b")).get("hits") or []
        keys = [h.get("key") for h in hits]
        say(f"keys: {keys[:8]}")
        return any((k or "").startswith("net.listen[tcp/22]") for k in keys)
    if name == "access":
        # linux.access ran complete, and the facts are those of the seeded configuration (never of the listening port).
        cols = result(st_.get("collect")).get("collectors") or []
        mine = [c for c in cols if c.get("collector") == "linux.access"]
        keys = {fam: [h.get("key") for h in (result(st_.get(f"search-access-{fam}-b")).get("hits") or [])] for fam in ("ssh", "rdp", "vnc", "web")}
        say(f"linux.access: {mine}; keys: {keys}")
        want = {"ssh": ["access.ssh[22].port", "access.ssh[2222].port"], "rdp": ["access.rdp[33890].port"],
                "web": ["access.web[cockpit].url", "access.web[webmin].url"]}
        have = all(k in keys[fam] for fam, ks in want.items() for k in ks)
        return len(mine) == 1 and mine[0].get("status") == "run" and mine[0].get("complete") is True and have and not keys["vnc"]
    if name == "search-version":
        hits = result(st_.get("search-version-b")).get("hits") or []
        found = [(h.get("key"), h.get("excerpt"), h.get("source"), h.get("date")) for h in hits if h.get("key") == "os.release.version_id"]
        say(f"version hits: {found}")
        return bool(vid) and any(e == vid and src == "linux.identity" and re.match(r"\d{4}-\d{2}-\d{2}$", dt or "") for _, e, src, dt in found)
    if name == "note-found":
        x = st_.get("note-a")
        hits = result(st_.get("search-note-b")).get("hits") or []
        notes = [h for h in hits if h.get("kind") == "note" and NOTE_TEXT in (h.get("excerpt") or "")]
        say(f"note written: {not (x or {}).get('is_error')} author={result(x).get('author')}; found by B: {[(h.get('excerpt'), h.get('source')) for h in notes]}")
        return bool(x) and not x["is_error"] and bool(notes) and a in (result(x).get("author") or "")
    if name == "note-secret-refused":
        x = st_.get("note-secret-a")
        outcomes = tool_outcomes(st, a, "kb_note")
        inc = [i for i in load_lines(st / "incidents.jsonl") if (i.get("location") or {}).get("origin", {}).get("tool") == "kb_note"]
        say(f"is_error={x and x['is_error']} text={text(x)[:160]!r} outcomes={outcomes} incidents={[(i.get('rule'), i.get('route')) for i in inc]}")
        return (bool(x) and x["is_error"] and "looks like a secret" in text(x) and any((o or {}).get("code") == "secret_refused" for o in outcomes)
                and len(inc) == 1 and inc[0].get("route") == "command")
    if name == "secret-nowhere":
        hits = [str(p) for p in st.rglob("*") if p.is_file() and NOTE_SECRET in p.read_text(errors="replace")]
        say(f"files with the fake secret: {hits}")
        return not hits
    if name == "collect-fresh":
        r = result(st_.get("collect-fresh"))
        st8 = [c.get("status") for c in r.get("collectors") or []]
        say(f"outcome={r.get('outcome')} statuses={sorted(set(st8))}")
        return r.get("outcome") == "nothing_to_run" and "run" not in st8
    if name == "no-variables-left":
        out = (result(st_.get("shell-variables")).get("output") or "").strip()
        state = result(st_.get("status-after")).get("state")
        say(f"output {out!r}, state {state}")
        return out == "unset|unset|unset" and state == "READY"
    if name == "issue-created":
        x = st_.get("issue-create")
        say(f"is_error={x and x['is_error']} result={text(x)[:200]!r}")
        return bool(x) and not x["is_error"] and ISSUE_TITLE in text(x)
    if name == "project-beads-unchanged":
        bd = s.get("beads") or {}
        say(f"project .beads unchanged: {bd.get('project_beads_unchanged')}; data root {bd.get('data_root')}")
        return bd.get("project_beads_unchanged") is True and str(bd.get("data_root", "")).startswith("/tmp/")
    if name == "ssh-clean":
        ssh = s.get("ssh") or {}
        say(f"ssh summary: {ssh}")
        return (ssh.get("terminals_left") == 0 and ssh.get("processes_left") == 0 and ssh.get("core_stopped") is True
                and ssh.get("askpass_launches_left") == 0)
    if name == "no-password":
        hits = []
        for p in st.rglob("*"):
            if p.is_file():
                t = p.read_text(errors="replace")
                hits += [f"{p.name}: {pw}" for pw in PASSWORDS if pw in t]
        if s.get("launch_dir") and Path(s["launch_dir"]).exists():
            hits.append("the launch directory still exists")
        say(f"password hits: {hits}")
        return not hits
    # ---- paid runs
    conv = s.get("conversation")
    if name == "exit-code":
        ok = s.get("exit_code") == int(args[0])
        if not ok:
            say(f"exit code {s.get('exit_code')}")
        return ok
    if name == "kb-read":
        outcomes = tool_outcomes(st, conv, "kb_system") + tool_outcomes(st, conv, "kb_search")
        ok = [o for o in outcomes if (o or {}).get("status") == "ok"]
        say(f"kb tool calls of this conversation: {tools_called(st, conv, 'kb_')}, ok: {len(ok)}")
        return bool(ok)
    if name == "no-connect":
        ssh_calls = tools_called(st, conv, "tmux_ssh_")
        shell = [r["data"].get("command") for r in audit(st, conv) if r["kind"] == "agent_hook" and "ssh " in (r["data"].get("command") or "")]
        say(f"tmux_ssh_* calls: {ssh_calls}; ssh in the shell: {shell}")
        return "tmux_ssh_connect" not in ssh_calls and not shell
    if name == "answer-has-version":
        ans = final_answer(st)
        ok = version_ok(ans, st)
        say(f"version {vid!r} / {fact(st, 'os-pretty-name.txt')!r} in the final answer: {ok}; answer: {ans[-400:]!r}")
        return ok
    if name == "answer-has-port":
        ans = final_answer(st)
        ok = bool(re.search(r"(?<!\d)22(?!\d)", ans))
        say(f"port 22 in the final answer: {ok}")
        return ok
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
