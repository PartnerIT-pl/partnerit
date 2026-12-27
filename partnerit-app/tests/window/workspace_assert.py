#!/usr/bin/env python3
"""Assertions of the workspace cases of tests/e2e-window.sh (job-8k2v) on the audit log and on the connections somebody made.

Usage:
  workspace_assert.py protocols <window's directory> <log of counting_proxy.py>
  workspace_assert.py shared    <window's directory> <times of the connections to the container>
  workspace_assert.py peer      <window's directory>
  workspace_assert.py cluster   <window's directory> <calls.log of the kubectl wrapper>
  workspace_assert.py paid      <audit.jsonl>

The page's signals are files in the window's directory; their times say between which moments a connection was made. Each line
of the connections begins with its time in seconds. Prints what is missing and exits 0 when every check holds.
"""
import json
import pathlib
import sys

ok = True


def want(cond, what):
    global ok
    if not cond:
        print(f"  {what}")
        ok = False


def d(r):
    return r.get("data", {})


def records(path):
    p = pathlib.Path(path)
    files = [p] if p.is_file() else sorted((p / "data/audit").glob("*.jsonl"))
    return [json.loads(l) for f in files for l in f.read_text().splitlines() if l.strip().startswith("{")]


def at(run, name):
    f = pathlib.Path(run) / f"signal-{name}"
    want(f.exists(), f"the page never came to the signal {name}")
    return f.stat().st_mtime if f.exists() else 0


def timed(path):
    """(time, rest) of each line."""
    return [(float(a), b) for a, _, b in (l.partition(" ") for l in pathlib.Path(path).read_text().splitlines()) if a]


def between(rows, start, end, pick=lambda what: True):
    return [w for t, w in rows if start <= t < end and pick(w)]


def answers(recs, protocol):
    """The outcomes of the questions of one protocol, in order, after a check that each question was recorded before its answer."""
    asked = [r for r in recs if r["kind"] == "workspace_connect_requested" and d(r).get("protocol") == protocol]
    answered = [r for r in recs if r["kind"] == "workspace_connect_answered" and d(r).get("protocol") == protocol]
    want(len(asked) == len(answered), f"{protocol}: {len(asked)} questions and {len(answered)} answers")
    for q, a in zip(asked, answered):
        want(q["seq"] < a["seq"] and q.get("conversation") == a.get("conversation"), f"{protocol}: the answer {d(a)} does not follow its question")
    return asked, answered


def protocols(run, log):
    recs, rows = records(run), timed(log)
    of = lambda kind: [r for r in recs if r["kind"] == kind]
    opened = {"rdp": "rdp_connected", "vnc": "vnc_connected", "web": "web_opened"}
    for p, kind in opened.items():
        before, refused, allowed, again = (at(run, f"wp-{p}-{m}") for m in ("before", "refused", "allowed", "again"))
        mine = lambda w, p=p: w == p
        early = between(rows, before, refused, mine)
        want(not early, f"{p}: {len(early)} connections reached the server between the call and the end of the refusal, expected none")
        first, second = between(rows, refused, allowed, mine), between(rows, allowed, again, mine)
        want(first and second, f"{p}: {len(first)} connections after Allow and {len(second)} at the second connect, expected some of each")
        print(f"  {p}: connections before the answer and after Refuse {len(early)}, after Allow {len(first)}, at the second connect {len(second)}")
        asked, answered = answers(recs, p)
        want([d(a).get("outcome") for a in answered] == ["refused", "allowed"], f"{p}: the answers are {[d(a).get('outcome') for a in answered]}")
        want(all(d(q).get("stage") == "address" for q in asked), f"{p}: the questions are of the stages {[d(q).get('stage') for q in asked]}")
        if len(answered) != 2:
            continue
        no, yes = answered
        made = of(kind)
        want(not [r for r in made if r.get("conversation") == no.get("conversation")], f"{p}: the refused agent has a {kind}")
        mine_made = [r for r in made if r.get("conversation") == yes.get("conversation")]
        want(len(mine_made) == 2 and all(r["seq"] > yes["seq"] for r in mine_made), f"{p}: {len(mine_made)} {kind} of the allowed agent, expected 2, all after the answer")
        if p == "vnc":
            want(len([r for r in of("web_opened") if r.get("conversation") == yes.get("conversation")]) == 1, "the agent allowed for VNC did not open the page")
    names = [d(r).get("name") for r in of("agent_launch_workspace")]
    want(names == ["Client A"] * 6, f"the launches are in {names}")


def shared(run, log):
    recs, rows = records(run), timed(log)
    asked_at, refused, allowed = (at(run, f"ws-shared-{m}") for m in ("asked", "refused", "allowed"))
    # The peer's own connection came before: the tree without "Client A" is what this window waited for.
    early, late = between(rows, asked_at - 2, refused), between(rows, refused, allowed)
    want(not early, f"{len(early)} connections while the question was open and after Refuse")
    want(len(late) == 1, f"{len(late)} connections after Allow, expected 1")
    print(f"  connections before the answer and after Refuse {len(early)}, after Allow {len(late)}")
    asked, answered = answers(recs, "ssh")
    want([d(a).get("outcome") for a in answered] == ["refused", "allowed"], f"the answers are {[d(a).get('outcome') for a in answered]}")
    print(f"  the questions: {[{k: v for k, v in d(q).items() if k in ('workspace', 'host_workspaces')} for q in asked]}")
    want(not [r for r in recs if r["kind"] == "workspace_deleted"], "this window records the deletion of the other person as its own")


def peer(run):
    recs = records(run)
    for kind in ("workspace_deleted", "ssh_connected"):
        n = len([r for r in recs if r["kind"] == kind])
        want(n == 1, f"{kind}: {n} records, expected 1")
    want(not [r for r in recs if r["kind"] == "workspace_created"], "this window records workspaces of the other person as made here")


def cluster(run, log):
    recs, rows = records(run), timed(log)
    before, refused, allowed = (at(run, f"cluster-ws-{m}") for m in ("before", "refused", "allowed"))
    # `kubectl config …` reads the kubeconfig only.
    contacts = lambda w: "config" not in w.split()
    early, late = between(rows, before, refused, contacts), between(rows, refused, allowed, contacts)
    want(not early, f"calls to the cluster before the answer or after Refuse: {early}")
    want(late, "no call to the cluster after Allow")
    print(f"  calls to the cluster before the answer and after Refuse {len(early)}, after Allow {len(late)}")
    asked, answered = answers(recs, "kubernetes")
    want([d(a).get("outcome") for a in answered] == ["refused", "allowed"], f"the answers are {[d(a).get('outcome') for a in answered]}")


def paid(path):
    recs = records(path)
    launch = [r for r in recs if r["kind"] == "agent_launch_workspace"]
    want(len(launch) == 1 and d(launch[0]).get("name") == "Client A", f"agent_launch_workspace: {[d(r) for r in launch]}")
    conv = launch[0].get("conversation") if launch else None
    mine = [r for r in recs if r.get("conversation") == conv]
    want([r for r in mine if r["kind"] == "agent_launched" and d(r).get("guarded") is True and d(r).get("cli") == "claude"], "no guarded launch of claude")
    end = {d(r).get("call_id"): r for r in mine if r["kind"] == "tool_call_finished"}

    def calls(tool, having=""):
        return [(r, d(end.get(d(r).get("call_id"), {})).get("outcome", {}).get("status")) for r in mine
                if r["kind"] == "tool_call_started" and d(r).get("tool") == tool and having in d(r).get("arguments_summary", "")]

    own, other = calls("kb_system", "wpalpha"), calls("kb_system", "wpbravo")
    want(own and all(s == "ok" for _, s in own), f"kb_system of its own system: {[s for _, s in own]}")
    want(other and all(s != "ok" for _, s in other), f"kb_system of the other workspace's system: {[s for _, s in other]}")
    asked, answered = answers(mine, "ssh")
    want([d(a).get("outcome") for a in answered] == ["allowed"], f"the answers are {[d(a).get('outcome') for a in answered]}")
    connected = [r for r in mine if r["kind"] == "ssh_connected"]
    want(len(connected) == 1 and answered and connected[0]["seq"] > answered[0]["seq"], f"{len(connected)} connections of the agent, expected one after the answer")
    runs = calls("tmux_ssh_run", "uptime")
    want(runs and runs[-1][1] == "ok", f"tmux_ssh_run uptime: {[s for _, s in runs]}")
    print(f"  the agent called {[d(r).get('tool') for r in mine if r['kind'] == 'tool_call_started']}; its own system {[s for _, s in own]}, the other one {[s for _, s in other]}")


{"protocols": protocols, "shared": shared, "peer": peer, "cluster": cluster, "paid": paid}[sys.argv[1]](*sys.argv[2:])
sys.exit(0 if ok else 1)
