#!/usr/bin/env python3
"""Assertions of the agent cases of tests/e2e-window.sh on the window's audit log.

Usage:
  agent_assert.py free <audit.jsonl> <first line>          the stand-in launches of the free case
  agent_assert.py paid <audit.jsonl> <first line> <cli>    the real CLI's launch of one paid case

Only the records from <first line> on (counted from 0) belong to the case: the audit log of the window is shared by
all cases of a run. Prints one line per finding and exits 0 when every check holds.
"""
import json
import sys


def records(path, first):
    with open(path) as f:
        lines = [l for l in f.read().splitlines() if l.strip()]
    return [json.loads(l) for l in lines[int(first):]]


def say(ok, text):
    print(f"  {'ok' if ok else 'missing'}: {text}")
    return ok


def free(recs):
    launched = [r for r in recs if r["kind"] == "agent_launched"]
    guarded = [r for r in launched if r["data"].get("guarded") is True and r["data"].get("cli") == "claude"]
    unguarded = [r for r in launched if r["data"].get("guarded") is False]
    reasons = [r for r in recs if r["kind"] == "agent_launch_not_guarded"]
    stopped = [r for r in recs if r["kind"] == "agent_stopped"]
    convs = {r["conversation"] for r in launched}
    ok = all([
        say(len(guarded) >= 1, f"agent_launched guarded=true cli=claude ({len(guarded)})"),
        say(len(unguarded) >= 1, f"agent_launched guarded=false ({len(unguarded)})"),
        say(any("session-start" in " ".join(r["data"].get("missing", [])) for r in reasons),
            "agent_launch_not_guarded naming the missing session-start hook"),
        say(not any("MCP" in " ".join(r["data"].get("missing", [])) for r in reasons),
            "the not-guarded launch had its MCP initialisation (only the hook is missing)"),
        say(all(any(s["conversation"] == c for s in stopped) for c in convs) and len(convs) >= 2,
            f"agent_stopped for every launch ({len(stopped)} for {len(convs)} conversations)"),
        say(any(r["kind"] == "agent_hook" and r["data"].get("event") == "session_start" for r in recs),
            "the session-start hook of the guarded launch is recorded"),
    ])
    return ok


def paid(recs, cli):
    launched = [r for r in recs if r["kind"] == "agent_launched" and r["data"].get("cli") == cli]
    if not say(len(launched) == 1, f"exactly one agent_launched of {cli} ({len(launched)})"):
        return False
    conv = launched[0]["conversation"]
    mine = [r for r in recs if r.get("conversation") == conv]

    def finished_ok(tool):
        started = {r["data"]["call_id"] for r in mine if r["kind"] == "tool_call_started" and r["data"].get("tool") == tool}
        return [r for r in mine if r["kind"] == "tool_call_finished" and r["data"].get("call_id") in started
                and r["data"].get("outcome", {}).get("status") == "ok"]

    runs = [r for r in mine if r["kind"] == "tool_call_started" and r["data"].get("tool") == "tmux_ssh_run"]
    stopped = [r for r in mine if r["kind"] == "agent_stopped"]
    return all([
        say(launched[0]["data"].get("guarded") is True, f"the launch of {cli} is recorded as guarded"),
        say(len(finished_ok("tmux_ssh_connect")) >= 1, "tmux_ssh_connect of this conversation finished ok"),
        say(len(finished_ok("tmux_ssh_run")) >= 1, "tmux_ssh_run of this conversation finished ok"),
        say(any("uptime" in r["data"].get("arguments_summary", "") for r in runs), "tmux_ssh_run was given uptime"),
        say(len(stopped) == 1 and stopped[0]["data"].get("cli") == cli and stopped[0]["data"].get("guarded") is True,
            f"agent_stopped of {cli}, guarded"),
        say(not any(r["kind"] == "agent_launch_not_guarded" for r in mine), "no not-guarded record for this launch"),
    ])


def main():
    what, path, first = sys.argv[1:4]
    recs = records(path, first)
    print(f"  {len(recs)} records of the case")
    ok = free(recs) if what == "free" else paid(recs, sys.argv[4])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
