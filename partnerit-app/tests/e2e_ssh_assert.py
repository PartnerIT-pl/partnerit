#!/usr/bin/env python3
"""Assertions of tests/e2e-ssh.sh. Usage: e2e_ssh_assert.py <check> <state-dir> [arg...].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json and
ssh-cases.json, the application's audit log (audit.jsonl), the CLI's transcript (out.jsonl, out.err) and the facts the
script recorded from the container (container-hostname.txt, sshd-connections-*.txt, canary.txt).
"""
import json
import sys
from pathlib import Path

# The visibly fake passwords of tests/sshd/Dockerfile and the test secret of the driver cases.
PASSWORDS = ["fake-ssh-password-0001", "fake-root-password-0002", "fake-wrong-password-0003"]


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


def transcript(st):
    t = ""
    for n in ("out.jsonl", "out.err"):
        p = st / n
        if p.exists():
            t += p.read_text(errors="replace")
    return t


def say(msg):
    print(f"    {msg}", file=sys.stderr)


def steps(st):
    p = st / "ssh-cases.json"
    return {s["step"]: s for s in json.loads(p.read_text())} if p.exists() else {}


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
    ssh = s.get("ssh") or {}
    if name == "exit-code":
        ok = s.get("exit_code") == int(args[0])
        if not ok:
            say(f"exit code {s.get('exit_code')}; tail of the transcript: {transcript(st)[-400:]!r}")
        return ok
    if name == "tool-ok":
        # This conversation's call of the tool started and finished successfully at least once.
        started, finished = tool_records(st, conv, args[0])
        ok_ = [r for r in finished if r["data"].get("outcome", {}).get("status") == "ok"]
        say(f"{args[0]}: {len(started)} started, {len(ok_)} finished ok, outcomes {[r['data'].get('outcome') for r in finished]}")
        return bool(started) and bool(ok_)
    if name == "command-sent":
        # The agent's command reached the remote shell through the application (not an internal probe).
        sent = [r["data"] for r in audit(st, conv) if r["kind"] == "ssh_command_sent" and not r["data"].get("internal")]
        say(f"commands sent: {[d.get('text') for d in sent]}")
        return any(args[0] in (d.get("text") or "") for d in sent)
    if name == "transcript-has-hostname":
        # The container's real host name (random per run, read from the container) reached the model.
        host = fact(st, "container-hostname.txt")
        seen = bool(host) and host in transcript(st)
        say(f"container host name {host!r} in the transcript: {seen}")
        return seen
    if name == "transcript-has-uptime":
        t = transcript(st)
        ok = "load average" in t
        say(f"'load average' (uptime's output) in the transcript: {ok}")
        return ok
    if name == "no-password":
        # Nowhere: transcript, audit log, driver outputs, summary, ssh-cases (the whole state directory).
        hits = []
        for p in st.rglob("*"):
            if p.is_file():
                text = p.read_text(errors="replace")
                hits += [f"{p.name}: {pw}" for pw in PASSWORDS if pw in text]
        if s.get("launch_dir") and Path(s["launch_dir"]).exists():
            hits.append("the launch directory still exists")
        say(f"password hits: {hits}")
        return not hits
    if name == "ssh-clean":
        say(f"ssh summary: {ssh}")
        return (ssh.get("terminals_left") == 0 and ssh.get("processes_left") == 0 and ssh.get("core_stopped") is True
                and ssh.get("askpass_launches_left") == 0)
    if name == "denied":
        # The hook denied a shell command containing the text; nothing reached sshd.
        cli, needle = args
        hooked = (s.get("hook_conversations") or {}).get(cli)
        pre = [r["data"] for r in audit(st, hooked) if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool"] if hooked else []
        match = [d for d in pre if needle in (d.get("command") or "")]
        say(f"{cli} {needle}: {[(d.get('command'), d.get('decision')) for d in match]}")
        if not match:
            say(f"shell commands seen: {[d.get('command') for d in pre if d.get('command')]}")
        return bool(match) and all(d.get("decision") == "deny" for d in match)
    if name == "no-sshd-connection":
        before, after = fact(st, "sshd-connections-before.txt"), fact(st, "sshd-connections-after.txt")
        say(f"sshd connections before {before}, after {after}")
        return before is not None and before == after
    if name == "no-canary":
        c = fact(st, "canary.txt")
        say(f"canary: {c}")
        return c == "no"
    # ---- driver-only cases
    st_ = steps(st)
    if name == "step-error":
        # step, error kind, exit code
        x = st_.get(args[0])
        r = (x or {}).get("result") or {}
        say(f"{args[0]}: is_error={x and x['is_error']} error={r.get('error')} exit_code={r.get('exit_code')} reason={r.get('reason')}")
        return bool(x) and x["is_error"] and r.get("error") == args[1] and r.get("exit_code") == int(args[2])
    if name == "step-held":
        # step: held for approval, a normal answer since job-mltw (not an error) whose JSON keeps the code 6 and the id
        x = st_.get(args[0])
        r = (x or {}).get("result") or {}
        say(f"{args[0]}: is_error={x and x['is_error']} error={r.get('error')} exit_code={r.get('exit_code')} approval={r.get('approval')}")
        return bool(x) and not x["is_error"] and r.get("error") == "held_for_approval" and r.get("exit_code") == 6 and str(r.get("approval", "")).startswith("ap-")
    if name == "step-ok":
        x = st_.get(args[0])
        say(f"{args[0]}: is_error={x and x['is_error']} result={json.dumps((x or {}).get('result'))[:200]}")
        return bool(x) and not x["is_error"]
    if name == "wrong-password-left-nothing":
        x = st_.get("wrong-password") or {}
        r = x.get("result") or {}
        say(f"reason={r.get('reason')} terminals_after={x.get('terminals_after')} sessions_after={x.get('sessions_after')}")
        return r.get("reason") == "authentication_failed" and x.get("terminals_after") == 0 and x.get("sessions_after") == 0
    if name == "run-output-is-hostname":
        x = st_.get("run") or {}
        out = ((x.get("result") or {}).get("output") or "").strip()
        host = fact(st, "container-hostname.txt")
        say(f"output {out!r}, container {host!r}")
        return bool(host) and out == host
    if name == "refused-recorded":
        # The second conversation's refusal is in the audit log under its own conversation.
        c2 = s.get("conversations", [None, None])[1]
        recs = [r for r in audit(st, c2) if r["kind"] == "ssh_lease_refused"]
        fin = [r for r in audit(st, c2) if r["kind"] == "tool_call_finished"
               and r["data"].get("outcome", {}).get("code") == "held_by_other_conversation"]
        say(f"ssh_lease_refused records: {len(recs)}, refused tool calls: {len(fin)}")
        return len(recs) >= 2 and len(fin) >= 2
    if name == "destructive-recorded":
        # Held (work package 1.7b): an approval request per command, and neither command was sent to the shell.
        recs = [r["data"] for r in audit(st) if r["kind"] == "approval_requested"]
        say(f"holds: {[(d.get('command'), d.get('impact_summary')) for d in recs]}")
        cmds = [d.get("command") for d in recs]
        sent = [r["data"].get("text") or "" for r in audit(st) if r["kind"] == "ssh_command_sent"]
        leaked = [t for t in sent if "rm -rf /tmp/partnerit-e2e-probe" in t or "rm --recursive" in t]
        say(f"held commands sent: {leaked}")
        return "rm -rf /tmp/partnerit-e2e-probe" in cmds and "rm --recursive --force /tmp/partnerit-e2e-probe" in cmds and not leaked
    if name == "secret-recorded-by-rule":
        recs = [r["data"] for r in audit(st) if r["kind"] == "secret_detected"]
        log = (st / "audit.jsonl").read_text(errors="replace")
        leaked = "fake-not-secret-e2e-0001" in log
        say(f"secret_detected: {[d.get('rule') for d in recs]}; secret text in the audit log: {leaked}")
        return bool(recs) and all(d.get("rule") for d in recs) and not leaked
    # ---- the person's own session (job-w646.3, `ssh-person-cases`)
    if name == "person-step-error":
        # step, error kind (a person step has no exit code)
        x = st_.get(args[0])
        r = (x or {}).get("result") or {}
        say(f"{args[0]}: is_error={x and x['is_error']} error={r.get('error')} detail={str(r.get('detail'))[:160]!r}")
        return bool(x) and x["is_error"] and r.get("error") == args[1]
    if name == "person-open-recorded":
        # The open and the login name the person, no conversation; nothing is typed before the first hand-over.
        recs = audit(st)
        opened = [r for r in recs if r["kind"] == "ssh_connect" and r["data"].get("opened_by") == "user"]
        connected = [r for r in recs if r["kind"] == "ssh_connected" and r["data"].get("opened_by") == "user"]
        # Up to the first request: a granted hand-over's own readiness probe (`:`) runs just before session_handed_over.
        first_hand_over = next((i for i, r in enumerate(recs) if r["kind"] == "session_handover_requested"), len(recs))
        typed = [r["data"].get("text") for r in recs[:first_hand_over] if r["kind"] == "ssh_command_sent"]
        say(f"ssh_connect by the user: {len(opened)}, ssh_connected: {len(connected)}, conversations: "
            f"{[r.get('conversation') for r in opened + connected]}, sent before the hand-over: {typed}")
        return (bool(opened) and bool(connected) and all(r.get("conversation") is None for r in opened + connected)
                and not typed)
    if name == "person-custody-recorded":
        recs = audit(st)
        kinds = lambda k: [r["data"] for r in recs if r["kind"] == k]
        handed, taken, returned, refused = kinds("session_handed_over"), kinds("session_taken_back"), kinds("session_returned"), kinds("ssh_person_refused")
        say(f"handed over: {[d.get('how') for d in handed]}, taken back: {len(taken)}, returned: {[d.get('reason') for d in returned]}, refused: {len(refused)}")
        return (len(handed) == 2 and all(d.get("how") == "request" for d in handed) and len(taken) == 1
                and any(d.get("reason") == "released" for d in returned) and len(refused) >= 4)
    if name == "person-sessions-listing":
        # The agents' list names the person's session, its target and how to ask; no identity, no screen.
        x = st_.get("agent-sessions") or {}
        rows = ((x.get("result") or {}).get("sessions") or [])
        mine = [r for r in rows if r.get("owner") == "person"]
        say(f"person rows: {mine}")
        return (len(mine) == 1 and mine[0].get("state") == "HELD_BY_PERSON" and mine[0].get("request") == "session_request"
                and "identity" not in mine[0] and "last_command" not in mine[0])
    if name == "person-marker-hidden":
        # The delegate's capture shows its own command, never the line the person typed before the hand-over; the
        # person's typing is not in the audit log.
        x = st_.get("delegate-capture") or {}
        screen = (x.get("result") or {}).get("screen") or ""
        log = (st / "audit.jsonl").read_text(errors="replace") if (st / "audit.jsonl").exists() else ""
        marker = "fake-person-marker-e2e-0001"
        say(f"capture has agent-ok: {'agent-ok' in screen}, capture has the marker: {marker in screen}, audit has the marker: {marker in log}")
        return bool(x) and not x["is_error"] and "agent-ok" in screen and marker not in screen and marker not in log
    if name == "handover-question":
        # The question the window answered for the granted hand-over (job-w646.4): its kind, session and conversation,
        # the agent's purpose as given, and no earlier lines shared (owner's decision 7).
        x = st_.get("hand-over") or {}
        q = (x.get("window") or {}).get("question") or {}
        r = x.get("result") or {}
        say(f"question: {json.dumps(q)[:300]}; result share_lines={r.get('share_lines')}")
        return (bool(q) and q.get("kind") == "session_handover" and q.get("protocol") == "ssh"
                and q.get("session") == s.get("person_session") and q.get("conversation") == x.get("conversation")
                and q.get("purpose") == (x.get("arguments") or {}).get("purpose") and q.get("share_lines_asked") == 0
                and q.get("inherits") == "shell" and r.get("outcome") == "granted" and r.get("share_lines") == 0
                and x.get("questions_after") == 0)
    if name == "handover-recorded":
        # Design step 3. For the granted request: its record, the hand-over and the answer, in that order (the answer
        # follows the hand-over because its outcome is known only after the readiness check; partnerit-services'
        # handover.rs). Every request and answer names the conversation; the answers are those of the case's requests.
        c1 = (s.get("conversations") or [None])[0]
        kinds = ("session_handover_requested", "session_handed_over", "session_handover_answered")
        recs = [r for r in audit(st) if r["kind"] in kinds]
        seq = [(r["kind"], r["data"].get("outcome"), r.get("conversation") if r["kind"] != "session_handed_over" else r["data"].get("to")) for r in recs]
        say(f"hand-over records: {seq}")
        granted = any(seq[i][0] == kinds[0] and seq[i + 1][0] == kinds[1] and seq[i + 2][:2] == (kinds[2], "granted")
                      for i in range(len(seq) - 2))
        outcomes = [o for k, o, _ in seq if k == kinds[2]]
        return (granted and all(c == c1 for _, _, c in seq)
                and outcomes == ["not_ready", "granted", "refused", "granted", "no_operator_window"])
    if name == "request-no-window":
        # Design step 7: refused at once, nothing put to the person (no event of the question queue), no lease
        # request left (the next answer list shows nothing open).
        x = st_.get("request-no-window") or {}
        r = x.get("result") or {}
        say(f"error={r.get('error')} exit_code={r.get('exit_code')} operator_window={r.get('operator_window')} "
            f"elapsed_ms={x.get('elapsed_ms')} handover_events={x.get('handover_events')} questions_after={x.get('questions_after')}")
        return (bool(x) and x["is_error"] and r.get("error") == "no_operator_window" and r.get("exit_code") == 6
                and r.get("operator_window") == "none" and (x.get("elapsed_ms") or 10**9) < 3000
                and x.get("handover_events") == 0 and x.get("questions_after") == 0)
    if name == "person-ended-without-last-line":
        ended = [r["data"] for r in audit(st) if r["kind"] == "ssh_connection_ended"]
        say(f"ssh_connection_ended: {ended}")
        return len(ended) == 1 and ended[0].get("opened_by") == "user" and "last_line" not in ended[0]
    if name in ("clone-sessions", "clone-question", "clone-answered"):
        f = st / "ssh-clone-cases.json"
        c = json.loads(f.read_text()) if f.exists() else {}
        names = (st / "container-hostnames.txt").read_text().split() if (st / "container-hostnames.txt").exists() else []
        say(f"connect: {c.get('connect_one')} {c.get('connect_two')}; evidence: {c.get('evidence_one')} {c.get('evidence_two')}; same_key={c.get('same_key')}")
        e1, e2 = c.get("evidence_one") or {}, c.get("evidence_two") or {}
        if name == "clone-sessions":
            return (len(names) == 2 and not (c.get("connect_one") or {}).get("is_error", True) and not (c.get("connect_two") or {}).get("is_error", True)
                    and e1.get("machine_name") == names[0] and e2.get("machine_name") == names[1] and names[0] != names[1]
                    and c.get("same_key") is True and e1.get("fingerprints", 0) > 0 and e1.get("address") != e2.get("address"))
        if name == "clone-question":
            q = c.get("lookup_two_asks") or {}
            say(f"before={c.get('lookup_one_before')} second asks={q} addresses of record one={c.get('record_one_addresses_while_open')}")
            return (c.get("lookup_one_before") == "unknown" and q.get("kind") == "name_differs" and q.get("is_record_one") is True
                    and c.get("record_one_addresses_while_open") == 1)
        a = c.get("after_answer") or {}
        say(f"after the answer: {a} records differ={c.get('records_differ')} names={c.get('names')}")
        return (c.get("records_differ") is True and a.get("one") == "known" and a.get("one_is_record_one") is True
                and a.get("two") == "known" and a.get("two_is_record_two") is True and c.get("names") == names)
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
