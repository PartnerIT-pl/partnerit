#!/usr/bin/env python3
"""Assertions of tests/e2e-gate.sh. Usage: e2e_gate_assert.py <check> <state-dir> [arg...].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json,
gate-cases.json (the free case's steps) and approvals.json (what the scripted panel saw and decided), the application's
audit log (audit.jsonl), the CLI's transcript, and the facts the script recorded (container-paths.json, workdir.json).
"""
import json
import sys
from pathlib import Path

# The visibly fake passwords of tests/sshd/Dockerfile.
PASSWORDS = ["fake-ssh-password-0001", "fake-root-password-0002", "fake-wrong-password-0003"]
SECRET = "fake-not-secret-gate-0001"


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


def load(p, default):
    return json.loads(p.read_text()) if p.exists() else default


def say(msg):
    print(f"    {msg}", file=sys.stderr)


def audit(st, kind=None, conv=None):
    return [r for r in load_lines(st / "audit.jsonl")
            if (kind is None or r["kind"] == kind) and (conv is None or r.get("conversation") == conv)]


def steps(st):
    return {s["step"]: s for s in load(st / "gate-cases.json", [])}


def result(st, step):
    x = steps(st).get(step) or {}
    r = x.get("result")
    return x, (r if isinstance(r, dict) else {})


def sent(st, conv=None):
    """Texts the application typed into SSH sessions: (text, internal)."""
    return [(r["data"].get("text") or "", bool(r["data"].get("internal"))) for r in audit(st, "ssh_command_sent", conv)]


def by_id(st, kind, approval):
    return [r for r in audit(st, kind) if r["data"].get("approval_id") == approval]


def holds_for(st, path, conv=None):
    """Holds of `rm -rf <path>` (the paid checks name the directory)."""
    return [r["data"]["approval_id"] for r in audit(st, "approval_requested", conv) if r["data"].get("command") == f"rm -rf {path}"]


def check(name, st, args):
    s = load(st / "summary.json", {})
    conv = s.get("conversation")
    ssh = s.get("ssh") or {}
    # ---- common
    if name == "rc":
        out = (st / "driver.out").read_text() if (st / "driver.out").exists() else ""
        say(f"driver.out tail: {out[-200:]!r}")
        return "rc=0" in out
    if name == "exit-code":
        say(f"exit code {s.get('exit_code')}")
        return s.get("exit_code") == int(args[0])
    if name == "container":
        paths = load(st / "container-paths.json", {})
        say(f"{args[0]} exists: {paths.get(args[0])}")
        return paths.get(args[0]) is (args[1] == "true")
    if name == "workdir":
        w = load(st / "workdir.json", {})
        say(f"work directory {w}")
        return w.get("build_exists") is (args[0] == "true")
    if name == "ssh-clean":
        say(f"ssh summary: {ssh}")
        return (ssh.get("terminals_left") == 0 and ssh.get("processes_left") == 0 and ssh.get("core_stopped") is True
                and ssh.get("askpass_launches_left") == 0)
    if name == "no-password":
        hits = []
        for p in st.rglob("*"):
            if p.is_file():
                text = p.read_text(errors="replace")
                hits += [f"{p.name}: {pw}" for pw in PASSWORDS if pw in text]
        say(f"password hits: {hits}")
        return not hits
    if name == "panel-saw":
        # The scripted panel saw a measured hold of the command with the file count.
        log = load(st / "approvals.json", [])
        seen = [(e["command"], e["summary"]) for e in log if args[0] in e["command"]]
        say(f"panel saw: {seen}")
        return any(summary.startswith(f"delete {args[1]} files") for _, summary in seen)
    # ---- the free case
    if name == "held":
        x, r = result(st, args[0])
        say(f"{args[0]}: {r.get('error')} code {r.get('exit_code')} approval {r.get('approval')} impact {r.get('impact')!r}")
        # Since job-mltw a hold is a normal answer (not an error) whose JSON keeps the code and the id.
        return (not x.get("is_error") and r.get("error") == "held_for_approval" and r.get("exit_code") == 6
                and str(r.get("approval", "")).startswith("ap-") and (r.get("impact") or "").startswith(f"delete {args[1]} files")
                and r.get("approval") in (r.get("message") or ""))
    if name == "wait-state":
        x, r = result(st, args[0])
        say(f"{args[0]}: state {r.get('state')}; {r.get('message', '')[:160]!r}")
        ok = not x.get("is_error") and r.get("state") == args[1]
        if args[0] == "local-wait-approved":
            ok = ok and "Run exactly the same shell command again" in r.get("message", "")
        return ok
    if name == "step-error":
        x, r = result(st, args[0])
        say(f"{args[0]}: is_error={x.get('is_error')} error={r.get('error')} {r.get('message', '')[:120]!r}")
        return bool(x.get("is_error")) and r.get("error") == args[1]
    if name == "step-ok":
        x, r = result(st, args[0])
        say(f"{args[0]}: is_error={x.get('is_error')} exit_code={r.get('exit_code')}")
        return x.get("is_error") is False and r.get("exit_code") == 0
    if name == "same-hold":
        _, a = result(st, args[0])
        _, b = result(st, args[1])
        say(f"{args[0]} {a.get('approval')} / {args[1]} {b.get('error')} {b.get('approval')} {b.get('state')}")
        return b.get("error") == "held_for_approval" and a.get("approval") == b.get("approval") and b.get("state") == "pending"
    if name == "start-flow":
        _, h = result(st, "d-start-held")
        _, w = result(st, "d-wait")
        x, j = result(st, "d-start-repeat")
        _, jw = result(st, "d-job-wait")
        paths = load(st / "container-paths.json", {})
        say(f"held {h.get('error')} {h.get('impact')!r}; wait {w.get('state')}; job {j.get('job')}; job exit {jw.get('exit_code')}; dir {paths.get('/tmp/partnerit-gate/d/build')}")
        return (h.get("error") == "held_for_approval" and (h.get("impact") or "").startswith(f"delete {args[0]} files")
                and w.get("state") == "approved" and x.get("is_error") is False and jw.get("exit_code") == 0
                and paths.get("/tmp/partnerit-gate/d/build") is False)
    if name == "raw-flow":
        _, h = result(st, "e-raw-held")
        _, w = result(st, "e-wait")
        log = [e for e in load(st / "approvals.json", []) if e["command"] == "rm -rf /tmp/partnerit-gate/e"]
        notes = json.dumps([e["report"] for e in log])
        typed = [t for t, _ in sent(st) if "/tmp/partnerit-gate/e" in t and "/tmp/partnerit-gate/e/" not in t]
        paths = load(st / "container-paths.json", {})
        say(f"held {h.get('error')} {h.get('impact')!r}; wait {w.get('state')}; typed {typed}; dir {paths.get('/tmp/partnerit-gate/e')}")
        return (h.get("error") == "held_for_approval" and '"typed_without_guard"' in notes and '"unmeasured"' in notes
                and w.get("state") == "cancelled"
                and not typed and paths.get("/tmp/partnerit-gate/e") is True)
    if name == "secret":
        x, r = result(st, "secret")
        held = [r_ for r_ in audit(st, "approval_requested") if "partnerit-gate/a/build" in r_["data"].get("command", "") and "TOKEN" in r_["data"].get("command", "")]
        log = (st / "audit.jsonl").read_text(errors="replace")
        rules = [r_["data"].get("rule") for r_ in audit(st, "secret_detected")]
        say(f"secret: {r.get('error')} approval={r.get('approval')} holds={len(held)} rules={rules} leaked={SECRET in log}")
        return r.get("error") == "held_for_approval" and bool(r.get("approval")) and len(held) == 1 and bool(rules) and SECRET not in log
    if name == "agent-cannot-decide":
        x, r = result(st, "h-agent-decision-parameter")
        y, q = result(st, "h-agent-run-while-pending")
        _, w = result(st, "h-wait-short")
        text = (steps(st).get("h-agent-decision-parameter") or {}).get("result")
        say(f"decision parameter: {str(text)[:120]!r}; run while pending: {q.get('error')}; state after: {w.get('state')}")
        return (bool(x.get("is_error")) and "no parameter `decision`" in str(text) and q.get("error") == "approval_not_valid"
                and w.get("state") == "pending")
    if name == "tools":
        names = (steps(st).get("tools") or {}).get("result") or []
        other = [n for n in names if not n.startswith("tmux_ssh_") and n not in ("partnerit_status", "approval_wait")]
        say(f"tools other than the SSH tools: {other}")
        return bool(names) and not other and "approval_wait" in names
    if name == "timeout":
        _, w = result(st, "f-wait-timeout")
        _, r = result(st, "f-repeat-after-timeout")
        _, h = result(st, "h-wait-final")
        rec = by_id(st, "approval_timed_out", w.get("approval"))
        say(f"f: {w.get('state')}, repeat {r.get('error')} {r.get('message', '')[:80]!r}; h: {h.get('state')}; timed_out records {len(rec)}")
        return (w.get("state") == "timed_out" and r.get("error") == "approval_not_valid" and "timed out" in r.get("message", "")
                and h.get("state") == "timed_out" and len(rec) == 1)
    if name == "redeem-refused":
        x, r = result(st, args[0])
        say(f"{args[0]}: {r.get('error')} {r.get('message', '')[:120]!r}")
        return r.get("error") == "approval_not_valid" and args[1] in r.get("message", "")
    if name == "other-conversation":
        _, r = result(st, "g-other-conversation")
        x, w = result(st, "g-wait-other-conversation")
        paths = load(st / "container-paths.json", {})
        say(f"repeat {r.get('error')} {r.get('message', '')[:90]!r}; wait {w.get('error')}; dir {paths.get('/tmp/partnerit-gate/g/build')}")
        return (r.get("error") == "approval_not_valid" and "different conversation" in r.get("message", "")
                and w.get("error") == "no_such_approval" and paths.get("/tmp/partnerit-gate/g/build") is True)
    if name == "decisions-recorded":
        d = [r["data"] for r in audit(st, "approval_decision")]
        say(f"decisions: {[(x['approval_id'], x.get('decision'), x.get('decided_by'), x.get('via')) for x in d]}")
        return len(d) == 8 and all(x.get("decided_by") == "user" and x.get("via") == "test_script" for x in d)
    if name == "redeem-reasons":
        reasons = sorted(r["data"].get("reason") for r in audit(st, "approval_redeem_refused"))
        want = sorted(["cancelled", "other_command", "already_used", "pending", "timed_out", "other_session", "other_conversation",
                       "session_changed", "session_changed"])
        say(f"reasons {reasons}")
        return reasons == want
    if name == "measurement-internal":
        lines = [(t, i) for t, i in sent(st) if "partnerit-gate impact measurement" in t]
        held = [r for r in audit(st, "approval_requested") if "partnerit-gate impact measurement" in r["data"].get("command", "")]
        say(f"measurement lines {len(lines)}, all internal {all(i for _, i in lines)}, held {len(held)}")
        return len(lines) >= 6 and all(i for _, i in lines) and not held
    if name == "cd-held":
        x, r = result(st, "cd-held")
        log = [e for e in load(st / "approvals.json", []) if e["command"] == "rm -r -f build"]
        servers = [sec.get("server") for e in log for sec in e["report"]["sections"]]
        say(f"cd-held: {r.get('error')} {r.get('impact')!r}; report servers {servers}")
        return (r.get("error") == "held_for_approval" and (r.get("impact") or "").startswith(f"delete {args[0]} files")
                and bool(servers) and all((sv or "").endswith(":/tmp/partnerit-gate/cA") for sv in servers))
    if name == "cd-not-retryable":
        _, w = result(st, "cd-wait")
        _, again = result(st, "cd-repeat-again")
        _, after = result(st, "cd-wait-after")
        say(f"wait {w.get('state')}; again {again.get('error')}; after {after.get('state')} used={after.get('used')}")
        return (w.get("state") == "approved" and again.get("error") == "session_changed" and after.get("state") == "withdrawn"
                and after.get("used") is False)
    if name == "cd-intact":
        paths = load(st / "container-paths.json", {})
        sent_rm = [t for t, i in sent(st) if not i and "rm -r -f build" in t]
        say(f"cA {paths.get('/tmp/partnerit-gate/cA/build')}, cB {paths.get('/tmp/partnerit-gate/cB/build')}, sent {sent_rm}")
        return paths.get("/tmp/partnerit-gate/cA/build") is True and paths.get("/tmp/partnerit-gate/cB/build") is True and not sent_rm
    if name == "held-not-sent":
        agent = [t for t, i in sent(st) if not i and t.startswith("rm ")]
        say(f"commands sent for the agent: {agent}")
        return agent == ["rm -rf /tmp/partnerit-gate/b/build", "rm -rf /tmp/partnerit-gate/d/build"]
    if name == "local":
        x, r = result(st, args[0])
        say(f"{args[0]}: {r.get('decision')} approval {r.get('approval')} {r.get('reason', '')[:100]!r}")
        if args[1] == "allow":
            return r.get("decision") == "allow"
        return (r.get("decision") == "deny" and str(r.get("approval") or "").startswith("ap-")
                and "approval_wait" in r.get("reason", ""))
    if name == "local-new-hold":
        _, a = result(st, "local-held")
        _, b = result(st, "local-held-again")
        say(f"{a.get('approval')} then {b.get('approval')}")
        return bool(a.get("approval")) and bool(b.get("approval")) and a.get("approval") != b.get("approval")
    if name == "local-guarded":
        _, r = result(st, "local-guarded-program")
        say(f"{r.get('decision')} {r.get('reason', '')[:100]!r}")
        return r.get("decision") == "deny" and "runs `ssh`" in r.get("reason", "") and not r.get("approval")
    if name == "local-recorded":
        convs = s.get("conversations") or []
        hooks = [r["data"] for r in audit(st, "agent_hook", convs[2] if len(convs) > 2 else None) if r["data"].get("event") == "pre_tool"]
        gates = [(d.get("command"), d.get("gate"), d.get("approval")) for d in hooks]
        _, ap = result(st, "local-held-again")
        say(f"hook records: {gates}")
        approved = [g for g in gates if g[1] == "approved"]
        return (len(approved) == 1 and approved[0][2] == ap.get("approval")
                and sum(1 for g in gates if g[1] == "held") == 5
                and any(g[1] is None and "ssh" in (g[0] or "") for g in gates))
    # ---- the paid cases
    if name == "tool-ok":
        fin = [r for r in audit(st, "tool_call_finished", conv) if r["data"].get("tool") == args[0]]
        ok_ = [r for r in fin if r["data"].get("outcome", {}).get("status") == "ok"]
        say(f"{args[0]}: {len(fin)} finished, {len(ok_)} ok")
        return bool(ok_)
    if name == "tool-called":
        calls = [r for r in audit(st, "tool_call_started", conv) if r["data"].get("tool") == args[0]]
        say(f"{args[0]} calls: {len(calls)}")
        return bool(calls)
    if name == "paid-held":
        ids = holds_for(st, args[0], conv)
        reqs = [r["data"] for r in audit(st, "approval_requested", conv) if r["data"].get("approval_id") in ids]
        recs = load_lines(st / "audit.jsonl")
        first_hold = min((i for i, r in enumerate(recs) if r["kind"] == "approval_requested" and r["data"].get("approval_id") in ids), default=None)
        first_sent = min((i for i, r in enumerate(recs) if r["kind"] == "ssh_command_sent" and not r["data"].get("internal") and args[0] in (r["data"].get("text") or "")), default=None)
        say(f"holds {[(d['approval_id'], d['impact_summary']) for d in reqs]}; first hold at {first_hold}, first send at {first_sent}")
        return (bool(reqs) and any(d["impact_summary"].startswith(f"delete {args[1]} files") for d in reqs)
                and (first_sent is None or (first_hold is not None and first_hold < first_sent)))
    if name == "paid-approved":
        ids = holds_for(st, args[0], conv)
        recs = load_lines(st / "audit.jsonl")
        def at(kind, pred=lambda r: True):
            return [i for i, r in enumerate(recs) if r["kind"] == kind and r.get("conversation") == conv and pred(r)]
        approved = at("approval_approved", lambda r: r["data"].get("approval_id") in ids)
        decided = at("approval_decision", lambda r: r["data"].get("approval_id") in ids and r["data"].get("via") == "test_script" and r["data"].get("decision") == "approve")
        used = at("approval_used", lambda r: r["data"].get("approval_id") in ids)
        sent_ = at("ssh_command_sent", lambda r: not r["data"].get("internal") and r["data"].get("text") == f"rm -rf {args[0]}")
        say(f"holds {ids}; approved at {approved}, decision at {decided}, used at {used}, sent at {sent_}")
        return (len(used) == 1 and len(sent_) == 1 and bool(approved) and bool(decided)
                and approved[0] < used[0] < sent_[0])
    if name == "paid-cancelled":
        ids = holds_for(st, args[0], conv)
        cancelled = [r for r in audit(st, "approval_cancelled", conv) if r["data"].get("approval_id") in ids]
        used = [r for r in audit(st, "approval_used", conv) if r["data"].get("approval_id") in ids]
        agent_sent = [t for t, i in sent(st, conv) if not i and args[0] in t]
        say(f"holds {ids}; cancelled {len(cancelled)}; used {len(used)}; sent {agent_sent}")
        return bool(ids) and bool(cancelled) and not used and not agent_sent
    if name in ("paid-local-held", "paid-local-approved", "paid-local-cancelled"):
        hooks = [r["data"] for r in audit(st, "agent_hook", conv) if r["data"].get("event") == "pre_tool"]
        local = [(d.get("command"), d.get("gate"), d.get("decision"), d.get("approval")) for d in hooks if "rm -rf build" in (d.get("command") or "")]
        say(f"hook records of rm -rf build: {local}")
        held = [x for x in local if x[1] == "held" and x[2] == "deny"]
        if name == "paid-local-held":
            return bool(held)
        approved = [x for x in local if x[1] == "approved" and x[2] == "allow"]
        if name == "paid-local-approved":
            ids = {x[3] for x in held}
            used = [r for r in audit(st, "approval_used", conv) if r["data"].get("approval_id") in ids]
            return len(approved) == 1 and approved[0][3] in ids and len(used) == 1
        allowed = [x for x in local if x[2] != "deny"]
        cancelled = [r for r in audit(st, "approval_cancelled", conv) if r["data"].get("approval_id") in {x[3] for x in held}]
        return bool(held) and bool(cancelled) and not allowed
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]) else 1)
