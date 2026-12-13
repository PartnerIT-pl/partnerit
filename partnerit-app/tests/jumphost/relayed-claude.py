#!/usr/bin/env python3
# The jumphost's end of the `agent` case of tests/e2e-jumphost.sh: the core starts it as its `claude` (first on the
# account's PATH) for a real agent launch, and the real Claude Code runs on the workstation instead
# (tests/jumphost/workstation-claude.py), because no Claude Code login may be put in the container.
#
# It does not touch the launch's credentials: it records the arguments the core gave the CLI in ~/relay/argv.json
# (the paths of the launch's MCP configuration, settings and instructions, never the token or the hook key, which stay
# in the launch directory for the real bridges that the workstation's agent runs here over SSH), and then keeps the
# launch alive until ~/relay/stop appears, as a running CLI would. It makes no model call and no tool call.
import json
import os
import sys
import time


def say(text):
    sys.stdout.write(text + "\r\n")
    sys.stdout.flush()


def main():
    if sys.argv[1:4] == ["auth", "status", "--json"]:
        # The core asks the CLI whether it is signed in before a launch (crates/agents, cli_state). The agent that
        # will run is the workstation's Claude Code, which is; the method names this arrangement.
        print(json.dumps({"loggedIn": True, "authMethod": "relayed-to-workstation"}))
        return 0
    relay = os.path.join(os.path.expanduser("~"), "relay")
    os.makedirs(relay, exist_ok=True)
    tmp = os.path.join(relay, "argv.tmp")
    with open(tmp, "w") as f:
        json.dump({"argv": sys.argv[1:], "cwd": os.getcwd(), "pid": os.getpid()}, f)
    os.rename(tmp, os.path.join(relay, "argv.json"))
    say(f"PARTNERIT-RELAY: pid={os.getpid()} waiting for the workstation's agent")
    deadline = time.time() + 900
    while not os.path.exists(os.path.join(relay, "stop")) and time.time() < deadline:
        time.sleep(0.2)
    say("PARTNERIT-RELAY: exit 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
