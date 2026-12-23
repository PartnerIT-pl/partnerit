#!/usr/bin/env python3
"""A stand-in for `agy` 1.6.3 in the answers a launch asks for, as the real program gave them: `--version`, `login --status`, and `-p /hooks` and
`-p /permissions` in JSON. The lists come from the files and the settings that the launch names. The working directory can hold: `version` and `scopes`
(another answer), `hang` (no answer), `edit` (Python that changes the list `hooks`). Each call is noted in `asked`: its arguments and
the names of its environment."""
import json, os, sys, time

def read(name, default=""):
    try:
        return open(name, encoding="utf-8").read()
    except OSError:
        return default

args = sys.argv[1:]
with open("asked", "a", encoding="utf-8") as f:
    f.write(json.dumps({"args": args, "env": sorted(os.environ)}) + "\n")
if args == ["--version"]:
    print(read("version", "1.6.3").strip())
    sys.exit()
if args == ["login", "--status"]:
    print("Signed in via Gemini API key (GEMINI_API_KEY).")
    sys.exit()
if os.path.exists("hang"):
    time.sleep(60)

value = lambda option: args[args.index(option) + 1]
if value("--output-format") != "json" or "--no-server" not in args or "--disable-slash-commands" in args:
    sys.exit(9)
folder, settings, command = os.path.join(value("--add-dir"), ".agents"), json.loads(value("--settings")), value("-p")

def group(name, events, source, plugin=False):
    if events.get("enabled") is False:
        return {"name": name, "enabled": False, "source": source}
    actions = []
    for event, entries in events.items():
        for e in entries:
            for h in e.get("hooks", [e]):
                line = " ".join([h["command"], *h.get("args", [])])
                a = {"event": event, **({"matcher": e["matcher"]} if "matcher" in e else {}), "type": "command", "command": line}
                actions.append({**a, "timeout_seconds": 30 if plugin else h["timeout"]})
    return {"name": name, "enabled": True, "source": source, **({"read_only": True} if plugin else {}), "actions": actions}

if command == "/hooks":
    file = os.path.join(folder, "hooks.json")
    # A group that the file only switches off is listed where it is defined, not here.
    hooks = [group(n, g, file) for n, g in json.load(open(file, encoding="utf-8")).items() if g != {"enabled": False}]
    for p in sorted(os.listdir(os.path.join(folder, "plugins"))):
        file = os.path.join(folder, "plugins", p, "hooks.json")
        name = json.load(open(os.path.join(folder, "plugins", p, "plugin.json")))["name"]
        hooks.append(group(name, json.load(open(file, encoding="utf-8"))["hooks"], file, True))
    exec(read("edit"))
    data = {"hooks": sorted(hooks, key=lambda g: g["name"].encode())}
elif command == "/permissions":
    data = {"permissions": json.loads(read("scopes", "null")) or [{"scope": "project"}, {"scope": "shared"}, {"scope": "global", "allow": settings["permissions"]["allow"]}]}
else:
    sys.exit(9)
print(json.dumps({"conversation_id": "", "status": "SUCCESS", "response": "", "command": {"name": command[1:], "data": data}}, ensure_ascii=False))
