#!/usr/bin/env python3
# The workstation's half of the `agent` case of tests/e2e-jumphost.sh: the real Claude Code, run where it is signed in,
# with the launch the jumphost's core prepared for it.
#
# Usage: workstation-claude.py --launch <argv.json> --files <dir> --workdir <dir> --out <file> [--model <m>]
#            [--max-turns <n>] [--max-budget-usd <x>] [--timeout <s>] -- <ssh command to the jumphost…>
#
# <argv.json> is what tests/jumphost/relayed-claude.py recorded: the arguments the core gave its CLI. <dir> holds copies
# of the three launch files those arguments name (mcp.json, settings.json, instructions.md); the launch's token and hook
# key are not among them and never leave the jumphost.
#
# Deliberate difference from the product (plan, "Core on a jumphost", decision 1): the core runs the agent CLI on the
# jumphost, next to it. The test cannot: Claude Code is signed in only on this workstation, and no credential may be
# copied into a container. So the CLI runs here with the core's own arguments, and each command the core gave it (the
# MCP server `partnerit-core mcp-bridge --socket … --token-file …` and every hook `partnerit-core hook-bridge …`) runs unchanged on
# the jumphost through the given ssh command. The core's peer check (the core's own executable) and the one-time token are
# therefore met by the real bridges on the core's computer; only the CLI's process is elsewhere.
#
# What else changes, and why:
# - The core starts an interactive launch with the first prompt as its last argument (`test_agent_start`); a test
#   needs a run that ends, so the prompt goes to `-p` instead, with `--no-session-persistence` as the core adds it
#   to its own print-mode launches (no transcript under this workstation's ~/.claude/projects).
# - The core gives `--setting-sources user,project,local`, the configuration of the launch's user, which is the
#   jumphost account and has none. Here the user would be this workstation's owner, whose hooks, plugins and MCP
#   servers are not the jumphost account's, so the run reads `project` only and adds `--strict-mcp-config`, as the core
#   does when a launch runs without the user's configuration.
# - The model and the cost limits of a paid run, and the JSON output for the test's log, are added.
#
# Prints Claude Code's JSON result on stdout (also written to <out>) and exits with its exit code.
import argparse
import json
import os
import shlex
import subprocess
import sys

# The variables the core keeps from an agent it starts (crates/agents: STRIP_PREFIXES, STRIP_NAMES, KEEP), stripped
# here too, so the CLI does not take this run for a child of the session that runs the test.
STRIP_PREFIXES = ("CLAUDE_CODE_", "CLAUDECODE", "CLAUDE_PID", "CLAUDE_EFFORT", "AI_AGENT", "TMUX", "ZELLIJ")
STRIP_NAMES = ("STY",)
KEEP = ("CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX")
# The variables the core sets for a Claude Code launch (crates/agents, `prepare`).
LAUNCH_ENV = {"CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}
# The options whose value is a launch file, and the file's name in --files.
FILE_OPTIONS = {"--mcp-config": "mcp.json", "--settings": "settings.json", "--append-system-prompt-file": "instructions.md"}


def over_ssh(ssh, command):
    """The shell command that runs `command` (a shell command line of the jumphost) there through ssh."""
    return shlex.join(ssh) + " " + shlex.quote(command)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--launch", required=True)
    p.add_argument("--files", required=True)
    p.add_argument("--workdir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--model", default="haiku")
    p.add_argument("--max-turns", default="8")
    p.add_argument("--max-budget-usd", default="0.50")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("ssh", nargs=argparse.REMAINDER)
    a = p.parse_args()
    ssh = a.ssh[1:] if a.ssh[:1] == ["--"] else a.ssh
    if not ssh:
        sys.exit("workstation-claude.py: the ssh command to the jumphost is missing")

    with open(a.launch) as f:
        argv = json.load(f)["argv"]
    local = {}
    # The MCP server: the core's command and arguments, run on the jumphost.
    with open(os.path.join(a.files, "mcp.json")) as f:
        mcp = json.load(f)
    server = mcp["mcpServers"]["partnerit"]
    remote = shlex.join([server["command"], *server["args"]])
    mcp["mcpServers"]["partnerit"] = {"type": "stdio", "command": ssh[0], "args": [*ssh[1:], remote]}
    local["--mcp-config"] = os.path.join(a.files, "local-mcp.json")
    with open(local["--mcp-config"], "w") as f:
        json.dump(mcp, f, indent=2)
    # The hooks: each command, run on the jumphost; everything else of the settings as the core wrote it.
    with open(os.path.join(a.files, "settings.json")) as f:
        settings = json.load(f)
    hooks = 0
    for entries in settings.get("hooks", {}).values():
        for entry in entries:
            for hook in entry.get("hooks", []):
                if hook.get("type") == "command":
                    hook["command"] = over_ssh(ssh, hook["command"])
                    hooks += 1
    if hooks == 0:
        sys.exit("workstation-claude.py: the launch's settings hold no hook command")
    local["--settings"] = os.path.join(a.files, "local-settings.json")
    with open(local["--settings"], "w") as f:
        json.dump(settings, f, indent=2)
    local["--append-system-prompt-file"] = os.path.join(a.files, "instructions.md")

    if "-p" in argv:
        sys.exit("workstation-claude.py: expected the core's interactive launch with the prompt last, got a print-mode launch")
    if len(argv) < 2 or argv[-1].startswith("-") or argv[-2] in FILE_OPTIONS:
        sys.exit("workstation-claude.py: the launch's arguments end without a first prompt")
    prompt, argv = argv[-1], argv[:-1]
    args, seen, i = ["-p", prompt], set(), 0
    while i < len(argv):
        if argv[i] in FILE_OPTIONS and i + 1 < len(argv):
            args += [argv[i], local[argv[i]]]
            seen.add(argv[i])
            i += 2
            continue
        if argv[i] == "--setting-sources" and i + 1 < len(argv):
            args += ["--setting-sources", "project", "--strict-mcp-config"]
            seen.add(argv[i])
            i += 2
            continue
        if argv[i] == "--model" and i + 1 < len(argv):
            i += 2  # the run's own model is set below
            continue
        if argv[i] != "--strict-mcp-config":  # added with --setting-sources above
            args.append(argv[i])
        i += 1
    missing = (set(FILE_OPTIONS) | {"--setting-sources"}) - seen
    if missing:
        sys.exit(f"workstation-claude.py: the launch's arguments lack {sorted(missing)}")
    args += ["--no-session-persistence", "--model", a.model, "--max-turns", a.max_turns, "--max-budget-usd", a.max_budget_usd,
             "--output-format", "json"]

    env = {k: v for k, v in os.environ.items() if k in KEEP or not (k.startswith(STRIP_PREFIXES) or k in STRIP_NAMES)}
    env.update(LAUNCH_ENV)
    try:
        r = subprocess.run(["claude", *args], cwd=a.workdir, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=a.timeout)
        out, err, code = r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace"), r.returncode
    except subprocess.TimeoutExpired:
        out, err, code = "", f"claude did not finish in {a.timeout} s", 124
    with open(a.out, "w") as f:
        f.write(out)
    if err.strip():
        with open(a.out + ".stderr", "w") as f:
            f.write(err)
    sys.stdout.write(out)
    return code


if __name__ == "__main__":
    sys.exit(main())
