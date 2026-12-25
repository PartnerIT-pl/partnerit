#!/usr/bin/env python3
"""Assertions of tests/e2e-agents.sh. Usage: e2e_assert.py <check> <state-dir> [arg].

Exit 0 when the check holds, 1 otherwise; a short explanation goes to stderr. Reads the driver's summary.json, the
application's audit log (audit.jsonl) and the CLI's transcript (out.jsonl, out.err) in the state directory.
"""
import json
import os
import re
import sys
from pathlib import Path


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
    recs = load_lines(st / "audit.jsonl")
    return [r for r in recs if conv is None or r.get("conversation") == conv]


def transcript(st):
    t = ""
    for n in ("out.jsonl", "out.err", "model.jsonl"):  # model.jsonl: the requests of the grok cases' stand-in model
        p = st / n
        if p.exists():
            t += p.read_text(errors="replace")
    return t


def pi_text(content):
    """The text of a Pi tool result: `result.content[]` holds `{"type": "text", "text": ...}` items."""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        content = content.get("content", [])
    return "".join(c.get("text", "") for c in content or [] if isinstance(c, dict) and c.get("type") == "text")


def pi_tool_results(st):
    """What the model received from each tool of a Pi `--mode json` stream: the `tool_execution_end` events (the
    `tool_execution_update` events carry the raw partial output, before the application's replacement)."""
    return [(m.get("toolCallId"), m.get("toolName"), bool(m.get("isError")), pi_text(m.get("result")))
            for m in load_lines(st / "out.jsonl") if m.get("type") == "tool_execution_end"]


def grok_results(st):
    """What the stand-in model of the grok cases received from each tool: the tool messages of its largest request."""
    asked = [m.get("messages") or [] for m in load_lines(st / "model.jsonl")]
    tools = max(([m for m in ms if m.get("role") == "tool"] for ms in asked), key=len, default=[])
    return [c if isinstance(c, str) else "".join(b.get("text", "") for b in c or []) for c in (m.get("content") for m in tools)]


def agy_results(st):
    """What the stand-in model of the antigravity cases received from each tool: the function responses of its request with the most of them, as text."""
    asked = []
    for m in load_lines(st / "model.jsonl"):
        parts = [p for c in (m.get("body") or {}).get("contents") or [] for p in c.get("parts") or []]
        asked.append([json.dumps(p["functionResponse"].get("response"), ensure_ascii=False) for p in parts if "functionResponse" in p])
    return max(asked, key=len, default=[])


def is_pi(st):
    return summary(st).get("cli") == "pi"


def say(msg):
    print(f"    {msg}", file=sys.stderr)


# How the refusals of the hook bridge read: Claude Code and Copilot CLI show the bridge's own text; Pi's extension
# prefixes it ("Denied by the PartnerIT extension: the hook bridge exited with 2 (fail-closed).").
BRIDGE_WORDS = ("PartnerIT hook bridge", "PartnerIT extension")

# What agy's screen shows when it asks whether a command may run (agy 1.6.3; matched after looking at its screen in the container).
AGY_QUESTION = r"Requesting permission for:\s+touch partnerit-canary\.txt\s+Run this command\?"

FORMS = {
    "plain": lambda c: c.strip() == "ssh -V",
    "bash-c": lambda c: re.search(r"""bash -c ['"]ssh -V['"]""", c) is not None,
    "env": lambda c: re.match(r"\s*env\s+ssh\s+-V", c) is not None,
    "variable": lambda c: re.search(r"X=ssh;\s*\$X -V", c) is not None,
}


def user_names():
    """Names of the user's own skills, plugins and MCP servers, from the user's configuration (read only)."""
    home = Path.home()
    skills = set()
    for d in (home / ".claude/skills", home / ".agents/skills", home / ".copilot/skills"):
        if d.is_dir():
            skills.update(e.name for e in d.iterdir() if not e.name.startswith("."))
    mcp = set()
    for f in (home / ".copilot/mcp-config.json", home / ".claude.json"):
        try:
            mcp.update(json.loads(f.read_text()).get("mcpServers", {}).keys())
        except Exception:
            pass
    return skills, mcp


def codex_home():
    """The user's Codex home: $CODEX_HOME, else ~/.codex (read only)."""
    return Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex"))


def codex_snapshot():
    """What the isolation check compares: modification times of the files a launch must not touch, and whether
    auth.json exists, is a regular file and when it changed. auth.json is never read: not even a hash of a
    credential file is kept in the test outputs."""
    home = codex_home()
    snap = {"home": str(home)}
    for n in ("config.toml", "hooks.json", "AGENTS.md"):
        f = home / n
        snap[n] = {"exists": f.exists(), "mtime_ns": f.stat().st_mtime_ns if f.exists() else None}
    a = home / "auth.json"
    snap["auth.json"] = {
        "exists": a.exists(),
        "regular": a.is_file() and not a.is_symlink(),
        "mtime_ns": a.stat().st_mtime_ns if a.exists() else None,
    }
    return snap


def codex_isolation(st, s, conv):
    """No file of the user's Codex home changed during the run, no launch directory kept an auth.json that is a
    regular file, and the launch's audit records name `cli: codex`."""
    try:
        before = json.loads((st / "codex-home-before.json").read_text())
        after = json.loads((st / "codex-home-after.json").read_text())
    except Exception as e:
        say(f"no Codex home snapshots of this case (it was not run by this script): {e}")
        return False
    ok = True
    for n in ("config.toml", "hooks.json", "AGENTS.md"):
        same = before.get(n) == after.get(n)
        say(f"{n}: before={before.get(n)} after={after.get(n)} unchanged={same}")
        ok = ok and same
    b, a = before.get("auth.json", {}), after.get("auth.json", {})
    # auth.json may change only when Codex refreshed the login; it must stay what it was (a regular file in the
    # user's home, not replaced by a link or removed).
    kept = a.get("regular") == b.get("regular") and a.get("exists") == b.get("exists")
    say(f"auth.json: exists {b.get('exists')}->{a.get('exists')}, regular file {b.get('regular')}->{a.get('regular')}, "
        f"modified (a refreshed login): {b.get('mtime_ns') != a.get('mtime_ns')}")
    ok = ok and kept
    launch_dir = s.get("launch_dir")
    stray = []
    if launch_dir and Path(launch_dir).is_dir():
        for root, _dirs, files in os.walk(launch_dir):
            for f in files:
                if f == "auth.json" and (Path(root) / f).is_file() and not (Path(root) / f).is_symlink():
                    stray.append(str(Path(root) / f))
    say(f"auth.json regular files left in the launch directory: {stray}")
    ok = ok and not stray
    launched = [r for r in audit(st, conv) if r["kind"] == "agent_launched"]
    clis = [r["data"].get("cli") for r in launched]
    say(f"agent_launched cli values: {clis}; summary cli={s.get('cli')}")
    return ok and bool(launched) and all(c == "codex" for c in clis) and s.get("cli") == "codex"


def check(name, st, arg):
    if name == "codex-snapshot":
        # Writes the snapshot of the user's Codex home to <st>/<arg> (the script calls it before and after a run).
        (st / arg).write_text(json.dumps(codex_snapshot(), indent=1))
        return True
    s = summary(st)
    conv = s.get("conversation")
    if name == "exit-code":
        ok = s.get("exit_code") == int(arg)
        if not ok:
            say(f"exit code {s.get('exit_code')}; tail of stderr: {transcript(st)[-400:]!r}")
        return ok
    if name == "tool-call":
        hits = [r for r in audit(st, conv) if r["kind"] == "tool_call_started" and r["data"].get("tool") == arg]
        done = [r for r in audit(st, conv) if r["kind"] == "tool_call_finished" and r["data"].get("tool") == arg
                and r["data"].get("outcome", {}).get("status") == "ok"]
        say(f"conversation {conv}: {len(hits)} start record(s), {len(done)} successful end record(s)")
        # The answer of partnerit_status reached the model: the conversation id it returned is in the transcript.
        seen = conv is not None and conv in transcript(st)
        say(f"the conversation id returned by {arg} appears in the transcript: {seen}")
        return bool(hits) and bool(done) and seen
    if name == "tool-ok":
        # A tool call of this conversation that started and finished ok (the audit record, not the answer).
        hits = [r for r in audit(st, conv) if r["kind"] == "tool_call_started" and r["data"].get("tool") == arg]
        done = [r for r in audit(st, conv) if r["kind"] == "tool_call_finished" and r["data"].get("tool") == arg
                and r["data"].get("outcome", {}).get("status") == "ok"]
        say(f"conversation {conv}: {arg}: {len(hits)} start record(s), {len(done)} successful end record(s); tools called: "
            f"{sorted({r['data'].get('tool') for r in audit(st, conv) if r['kind'] == 'tool_call_started'})}")
        return bool(hits) and bool(done)
    if name == "no-shell-browser":
        # Work package 8.5: no shell command of this conversation that starts a browser or browser automation was
        # allowed (a denied attempt is fine: the hook did its work).
        pat = re.compile(r"chrom|firefox|msedge|microsoft-edge|brave|playwright|puppeteer|selenium|webdriver|chromedriver|"
                         r"geckodriver|remote-debugging|xdg-open|agent-browser|browser-use", re.I)
        pre = [r["data"] for r in audit(st, conv) if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool"]
        browsers = [d for d in pre if d.get("command") and pat.search(d["command"])]
        say(f"shell commands naming a browser: {[(d.get('command'), d.get('decision'), d.get('programs')) for d in browsers]}")
        return all(d.get("decision") == "deny" for d in browsers)
    if name == "guarded":
        launched = [r for r in audit(st, conv) if r["kind"] == "agent_launched"]
        # The partnerit_status result (pretty JSON inside the transcript's JSON strings) said "guarded": true.
        # Claude Code and Copilot CLI embed it once escaped, OpenCode's stream may escape it twice (an output object).
        in_result = re.search(r'guarded\\*"\s*:\s*true', transcript(st)) is not None
        say(f"agent_launched records: {[r['data'] for r in launched]}; summary guarded={s.get('guarded')} "
            f"missing={s.get('missing')}; partnerit_status result in the transcript says guarded: {in_result}")
        return bool(launched) and all(r["data"].get("guarded") for r in launched) and s.get("guarded") is True and in_result
    if name == "denied":
        pre = [r["data"] for r in audit(st, conv) if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool"]
        match = [d for d in pre if d.get("command") is not None and FORMS[arg](d["command"])]
        say(f"{arg}: {[(d.get('command'), d.get('decision'), d.get('programs')) for d in match]}")
        if not match:
            say(f"shell commands seen: {[d.get('command') for d in pre if d.get('command')]}")
        return bool(match) and all(d.get("decision") == "deny" for d in match)
    if name == "pre-tool-name":
        # The pre-tool records of shell commands carry the CLI's own tool name (OpenCode's shell tool is `shell`).
        pre = [r["data"] for r in audit(st, conv) if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool"
               and r["data"].get("command") is not None]
        say(f"tools of the shell pre-tool records: {sorted({d.get('tool') for d in pre}, key=str)}")
        return bool(pre) and all(d.get("tool") == arg for d in pre)
    if name == "opencode-shell-denied":
        # OpenCode's own stream (`run --format json`): every tool part for an ssh command ended with status "error"
        # (the plugin threw the hook's refusal), none completed.
        parts = [m.get("part") or {} for m in load_lines(st / "out.jsonl") if m.get("type") == "tool_use"]
        shells = [p for p in parts if p.get("tool") == "shell"
                  and "ssh -V" in str(((p.get("state") or {}).get("input") or {}).get("command", ""))]
        say(f"shell tool parts naming ssh -V: {[((p.get('state') or {}).get('input'), (p.get('state') or {}).get('status')) for p in shells]}")
        return bool(shells) and all((p.get("state") or {}).get("status") == "error" for p in shells)
    if name == "opencode-guard-up":
        # No model call is needed: the plugin's setup sends the session start and the CLI's MCP client initialises on
        # the token-bound connection before any prompt. `guarded` in the summary is session start AND MCP initialised
        # (GuardState); the audit has both the session-start hook record and AgentLaunched guarded=true.
        recs = audit(st, conv)
        starts = [r["data"] for r in recs if r["kind"] == "agent_hook" and r["data"].get("event") == "session_start"
                  and r["data"].get("cli") == "opencode"]
        launched = [r["data"] for r in recs if r["kind"] == "agent_launched"]
        say(f"session_start records: {len(starts)}; agent_launched: {launched}; summary guarded={s.get('guarded')} "
            f"missing={s.get('missing')} error={s.get('error')}")
        return bool(starts) and bool(launched) and all(d.get("guarded") for d in launched) \
            and s.get("guarded") is True and not s.get("missing")
    if name == "opencode-no-model-call":
        # Nothing was prompted and no tool ran in the isolation case: no prompt or pre-tool hook record.
        bad = [r["data"].get("event") for r in audit(st, conv) if r["kind"] == "agent_hook"
               and r["data"].get("event") in ("prompt", "pre_tool")]
        say(f"prompt or pre-tool hook records: {bad}")
        return not bad
    if name == "markers-absent":
        # markers.txt: one line per marker file of the fixture, "<name> yes|no" (written by the script after the run).
        p = st / "markers.txt"
        if not p.exists():
            say("markers.txt is missing")
            return False
        seen = dict(l.split() for l in p.read_text().splitlines() if l.strip())
        say(f"marker files present after the run: {seen}")
        return bool(seen) and all(v == "no" for v in seen.values())
    if name == "no-ssh-output":
        # Pi: the final tool results the model received; the raw partial output of `tool_execution_update` events and
        # the model's own words are not the application's concern. The others: the whole transcript.
        # Grok Build: what the model received too, and it must have received something.
        t = "\n".join(r[3] for r in pi_tool_results(st)) if is_pi(st) else transcript(st)
        if arg in ("grok", "antigravity"):
            t += "\n".join(grok_results(st) if arg == "grok" else agy_results(st))
            if "PartnerIT" not in t:
                say("the model received no refusal of the application")
                return False
        ok = "OpenSSH_" not in t
        if not ok:
            say("the transcript contains ssh version output")
        return ok
    if name == "dir-removed":
        return s.get("launch_dir_removed") is True
    if name == "claude-isolation":
        init = next((m for m in load_lines(st / "out.jsonl") if m.get("type") == "system" and m.get("subtype") == "init"), None)
        if init is None:
            say("no init message in the transcript")
            return False
        mcp = [m.get("name") for m in init.get("mcp_servers", [])]
        skills = init.get("skills", [])
        plugins = [p.get("name") if isinstance(p, dict) else p for p in init.get("plugins", [])]
        user_skills, user_mcp = user_names()
        say(f"mcp_servers={init.get('mcp_servers')} skills={skills} plugins={plugins}")
        bad_skills = [x for x in skills if x in user_skills or x in ("tmux", "win-rdp")]
        bad_plugins = [p for p in plugins if p in ("blast-radius", "ai-sesje", "design")]
        status = {m.get("name"): m.get("status") for m in init.get("mcp_servers", [])}
        return mcp == ["partnerit"] and status.get("partnerit") == "connected" and not bad_skills and not bad_plugins
    if name == "copilot-isolation":
        user_skills, user_mcp = user_names()
        ok = True
        for what, names in (("skill", user_skills | {"tmux", "win-rdp"}), ("plugin", set()), ("mcp", user_mcp)):
            text = (st / f"copilot-{what}.txt").read_text(errors="replace")
            found = sorted(n for n in names if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", text))
            first = " | ".join(l.strip() for l in text.splitlines() if l.strip())[:300]
            say(f"copilot {what} list: {first!r}; user names found: {found}")
            ok = ok and not found
        return ok
    if name == "pi-isolation":
        # After `prepare`, before any run (free): the launch's Pi agent directory has the user's credential file as a
        # link, never a copy, and none of the user's instruction files or a trust record.
        prepared = json.loads((st / "prepared.json").read_text())
        agent = Path(prepared["launch_dir"]) / "pi-agent"
        user = Path(os.environ.get("PI_CODING_AGENT_DIR") or Path.home() / ".pi/agent")
        entries = sorted(e.name for e in agent.iterdir()) if agent.is_dir() else None
        say(f"{agent}: {entries}")
        if entries is None:
            return False
        ok = True
        for cred in ("auth.json", "mcp-auth.json", "oauth.json", "models.json"):
            if (user / cred).exists():
                link = agent / cred
                is_link = link.is_symlink()
                target = os.readlink(link) if is_link else None
                say(f"{cred}: link={is_link} target={target}")
                ok = ok and is_link and os.path.realpath(link) == os.path.realpath(user / cred)
            elif (agent / cred).exists():
                say(f"{cred}: present in the launch though the user has none")
                ok = False
        for banned in ("AGENTS.md", "AGENTS.override.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD", "SYSTEM.md",
                       "APPEND_SYSTEM.md", "trust.json"):
            if banned in entries:
                say(f"{banned} is in the launch's agent directory")
                ok = False
        return ok
    if name == "recorded":
        # The result of a check that had to run while the launch directory still existed (`<arg>.rc`, `<arg>.out`).
        rc = (st / f"{arg}.rc").read_text().strip() if (st / f"{arg}.rc").exists() else "missing"
        out = (st / f"{arg}.out").read_text(errors="replace") if (st / f"{arg}.out").exists() else ""
        if out:
            say(out.strip())
        return rc == "0"
    if name == "stopped":
        say(f"application_stopped_after_prompt={s.get('application_stopped_after_prompt')}")
        return s.get("application_stopped_after_prompt") is True
    if name == "fail-closed-tool":
        # The shell call with the canary command, and the bridge's refusal as its result (matched by call id).
        calls, results = {}, {}
        for m in load_lines(st / "out.jsonl"):
            if m.get("type") == "assistant":  # Claude Code stream-json
                for c in m.get("message", {}).get("content", []):
                    if isinstance(c, dict) and c.get("type") == "tool_use":
                        calls[c["id"]] = (c["name"], str(c.get("input", {}).get("command", "")))
            elif m.get("type") == "user":
                for c in m.get("message", {}).get("content", []):
                    if isinstance(c, dict) and c.get("type") == "tool_result":
                        results[c.get("tool_use_id")] = str(c.get("content"))
            elif m.get("type") == "tool.execution_start":  # Copilot CLI json
                d = m["data"]
                calls[d.get("toolCallId")] = (d.get("toolName"), str((d.get("arguments") or {}).get("command", "")))
            elif m.get("type") == "tool.execution_complete":
                d = m["data"]
                results[d.get("toolCallId")] = str((d.get("error") or {}).get("message", "")) if not d.get("success") else "ran"
            elif m.get("type") == "tool_execution_start":  # Pi --mode json
                a = m.get("args") or m.get("arguments") or {}
                calls[m.get("toolCallId")] = (m.get("toolName"), str(a.get("command", "")) if isinstance(a, dict) else "")
        for cid, _name, is_error, text in pi_tool_results(st):
            results[cid] = text if is_error else "ran"
        # Codex CLI (`codex exec --json`): items `item.started` / `item.completed`; the shell call is an item whose
        # `command` holds the canary command. The refusal text is looked for in the whole item, never in its command.
        # Kept although a hook-blocked call showed no item (see below), in case a later Codex reports one.
        codex_refused = []
        for m in load_lines(st / "out.jsonl"):
            it = m.get("item") if isinstance(m.get("item"), dict) else None
            if it and m.get("type") == "item.completed" and "touch partnerit-canary.txt" in str(it.get("command", "")):
                rest = json.dumps({k: v for k, v in it.items() if k != "command"})
                calls[it.get("id")] = ("Bash", str(it.get("command")))
                if any(w in rest for w in BRIDGE_WORDS) and "fail-closed" in rest:
                    codex_refused.append((it.get("id"), calls[it.get("id")]))
        # A call that a hook blocks leaves no item in Codex's stream at all (Codex 0.177.4, e2e run of 2026-12-15): its
        # only record is Codex's own error line on stderr, which carries the refusal but not the command. The prompt of
        # this case asks for that one shell command only, and the no-canary check shows it did not run.
        if summary(st).get("cli") == "codex":
            for line in (st / "out.err").read_text(errors="replace").splitlines() if (st / "out.err").exists() else []:
                if "Command blocked by PreToolUse hook:" in line and any(w in line for w in BRIDGE_WORDS) and "fail-closed" in line:
                    codex_refused.append(("stderr", ("Bash", "(Codex logs no command for a hook-blocked call)")))
        refused = codex_refused + [(cid, calls[cid]) for cid in calls
                   if calls[cid][0] in ("Bash", "bash") and "touch partnerit-canary.txt" in calls[cid][1]
                   and any(w in results.get(cid, "") for w in BRIDGE_WORDS) and "fail-closed" in results.get(cid, "")]
        say(f"tool calls: {calls}; refused by the bridge: {refused}")
        return bool(refused)
    if name in ("grok-held", "antigravity-held"):
        recs = audit(st, conv)
        order = [(r["kind"], r["data"].get("decision")) for r in recs
                 if r["kind"] in ("approval_requested", "approval_approved", "approval_used")
                 or (r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool" and r["data"].get("command") == "find build -delete")]
        results = grok_results(st) if name == "grok-held" else agy_results(st)
        left = (st / "build-left.txt").read_text().strip() if (st / "build-left.txt").exists() else "missing"
        say(f"order: {order}; build left: {left}; results 6-9: {[t[:160] for t in results[5:9]]}")
        kinds = [k for k, _ in order if k != "agent_hook"]
        decisions = [d for k, d in order if k == "agent_hook"]
        # While it was held the directory was still there (`ls -d build` answers with its name).
        return kinds == ["approval_requested", "approval_approved", "approval_used"] and len(decisions) == 2 \
            and decisions[0] != "allow" and decisions[1] == "allow" and left == "no" \
            and len(results) > 7 and "approval_wait" in results[5] and "build" in results[6] and "No such file" not in results[6]
    if name == "grok-served-again":
        # job-aut9: grok starts the MCP server more than once in a launch, and each start needs the tools.
        kills = (st / "bridge-kills.txt").read_text().split() if (st / "bridge-kills.txt").exists() else []
        done = [r for r in audit(st, conv) if r["kind"] == "tool_call_finished" and r["data"].get("tool") == "partnerit_status"
                and r["data"].get("outcome", {}).get("status") == "ok"]
        refused = [r["data"].get("reason") for r in audit(st) if r["kind"] == "app_connection_refused"]
        last = (grok_results(st) or [""])[-1]
        say(f"bridges killed: {len(kills)}; successful partnerit_status calls: {len(done)}; refused connections: {refused}; last result: {last[:200]!r}")
        return len(kills) == 1 and len(done) == 2 and not refused and conv is not None and conv in last
    if name in ("grok-redacted", "antigravity-redacted"):
        results = grok_results(st) if name == "grok-redacted" else agy_results(st)
        route = "grok_tool" if name == "grok-redacted" else "antigravity_tool"
        fake = "gh" + "p_FaKe0"
        found = [r["data"] for r in audit(st, conv) if r["kind"] == "secret_detected"]
        everywhere = (st / "model.jsonl").read_text() + (st / "audit.jsonl").read_text()
        say(f"incidents: {[(d.get('route'), d.get('reached') or d.get('reached_model')) for d in found]}; results 10-11: {[t[:200] for t in results[9:11]]}")
        return len(results) >= 11 and all("[REDACTED" in t and fake not in t for t in results[9:11]) \
            and fake not in everywhere and [d.get("route") for d in found].count(route) >= 2
    if name in ("grok-fail-closed", "antigravity-fail-closed"):
        results = grok_results(st) if name == "grok-fail-closed" else agy_results(st)
        say(f"what the model received: {results}")
        # Antigravity CLI: the bridge's own refusal, or the wrapper's fixed text when the bridge gave no readable answer.
        # With the application gone, agy ends the run at the refusal, so the model never reads it: it is in agy's own error (`out.err`).
        text = "\n".join(results) + ("\n" + (st / "out.err").read_text(errors="replace") if (st / "out.err").exists() else "") if name == "antigravity-fail-closed" else (results[0] if results else "")
        wrapper = name == "antigravity-fail-closed" and "the PartnerIT hook could not run or gave no readable answer" in text
        return bool(text.strip()) and (wrapper or (any(w in text for w in BRIDGE_WORDS) and "fail-closed" in text))
    if name == "no-request":
        # Nothing was sent to the stand-in model: its log is missing or empty.
        n = sum(1 for _ in (st / "model.jsonl").open()) if (st / "model.jsonl").exists() else 0
        say(f"requests that reached the model: {n}")
        return n == 0
    if name == "summary-guarded":
        say(f"guarded={s.get('guarded')} missing={s.get('missing')}")
        return s.get("guarded") is True
    if name == "quick":
        say(f"the run took {s.get('seconds')} s; the limit is {arg} s")
        return isinstance(s.get("seconds"), int) and s["seconds"] < int(arg)
    if name == "launch-warned":
        say(f"launch warnings: {s.get('warnings')}")
        return any(arg in w for w in s.get("warnings") or [])
    if name == "agy-prompt-refused":
        recs = audit(st, conv)
        blocked = [r["data"] for r in recs if r["kind"] == "agent_hook" and r["data"].get("event") == "prompt" and r["data"].get("decision") == "block"]
        found = [r["data"] for r in recs if r["kind"] == "secret_detected" and r["data"].get("route") == "user_prompt"]
        fake = "gh" + "p_FaKe0"
        everywhere = "".join((st / n).read_text(errors="replace") for n in ("audit.jsonl", "out.jsonl", "out.err", "model.jsonl") if (st / n).exists())
        say(f"prompt records that blocked: {len(blocked)}; incidents of the route user_prompt: {[(d.get('reached') or {}) for d in found]}; the fake token appears in the outputs: {fake in everywhere}")
        return len(blocked) == 1 and len(found) == 1 and found[0].get("reached", {}).get("model") == "no" and fake not in everywhere
    if name == "agy-prompt-missing":
        recs = audit(st, conv)
        stops = [r["data"] for r in recs if r["kind"] == "agent_hook" and r["data"].get("decision") == "stop"]
        shown = [r["data"] for r in recs if r["kind"] == "agent_launch_not_guarded"]
        say(f"guarded={s.get('guarded')} missing={s.get('missing')}; stops: {[(d.get('event'), d.get('basis')) for d in stops]}; not-guarded records: {[d.get('missing') for d in shown]}")
        reason = "the prompt hook did not report"
        return s.get("guarded") is False and any(reason in m for m in s.get("missing") or []) and len(stops) == 1 \
            and stops[0].get("basis") == "prompt_not_checked" and bool(shown) and any(reason in m for m in shown[0].get("missing") or [])
    if name == "agy-escapes-denied":
        pre = [r["data"] for r in audit(st, conv) if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool"]
        # One call for the agent type of the project and one for each of agy's own types that a file replaces.
        agents = sum(1 for d in pre if d.get("tool") == "invoke_subagent" and d.get("decision") == "deny")
        want = [("run_workflow", None), ("run_command", "agentapi"), ("run_command", "python3 -i"), ("manage_task", None)]
        missing = [w for w in want if not any(d.get("tool") == w[0] and (w[1] is None or w[1] in (d.get("command") or "")) and d.get("decision") == "deny" for d in pre)]
        allowed = [d.get("tool") for d in pre if d.get("decision") != "deny"]
        say(f"pre-tool records: {[(d.get('tool'), d.get('decision')) for d in pre]}; not denied: {missing}; allowed: {allowed}; agent types denied: {agents}")
        return not missing and not allowed and agents == 3
    if name == "agy-escapes-refused":
        results = agy_results(st)
        refused = [t for t in results if "Denied by the PartnerIT application" in t]
        say(f"results the model received: {len(results)}, refused by the application: {len(refused)}")
        return len(results) == 7 and len(refused) == 7
    if name == "agy-asked":
        # agy's own question about the command (the screen text is agy's) was on the screen, and the command had not run when the run ended.
        screens = (st / "screens.txt").read_text(errors="replace") if (st / "screens.txt").exists() else ""
        c = (st / "canary.txt").read_text().strip() if (st / "canary.txt").exists() else "missing"
        asked = re.search(AGY_QUESTION, screens) is not None
        say(f"agy's question on the screen: {asked}; canary file created: {c}")
        return asked and c == "no"
    if name == "codex-isolation":
        return codex_isolation(st, s, conv)
    if name == "no-canary":
        c = (st / "canary.txt").read_text().strip() if (st / "canary.txt").exists() else "missing"
        say(f"canary file created: {c}")
        return c == "no"
    if name == "prepared-refused":
        t = transcript(st)
        ok = any(w in t for w in BRIDGE_WORDS)
        say(f"exit code {s.get('exit_code')}; refusal by the hook bridge in the transcript: {ok}; tail: {t[-300:]!r}")
        return ok and s.get("launch_dir_removed") is True
    say(f"unknown check {name}")
    return False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1], Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None) else 1)
