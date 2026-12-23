"""A stand-in for the `aws` CLI and its Session Manager plugin in the tests of job-m9st. Nothing is contacted: no AWS
account, no real `aws`.

Usage: fake_aws.py <state dir> <backend host:port> <aws arguments...>

- `sts get-caller-identity` and `iam list-account-aliases` answer as the account 111122223333 (alias shop-prod), so a
  profile can be linked as a person links one.
- `ssm start-session --target <id> --document-name <doc> --parameters <json> ...` behaves as the CLI with
  `session-manager-plugin` does for port forwarding: it listens on 127.0.0.1 on `localPortNumber`, prints
  `Starting session with SessionId: ...`, `Port <n> opened for sessionId ...` and `Waiting for connections...`, and relays
  every connection to the backend, which plays the panel on the private host. On SIGTERM it ends as the plugin does
  after terminating its session, and leaves `ssm-terminated`.

The state directory gets `log` (every command), `ssm-log` (the arguments of every start-session), `ssm-pid` (the
process of the current one) and `ssm-params` (its parameters as JSON). A file `mode` there changes what happens:
`expired` fails every command as an expired SSO login does, `plugin-missing` fails start-session as the CLI does without
the plugin, `not-connected` as for an instance that is not a connected managed node, `silent` never prints the ready line, `taken` waits until another program has the local port and
says that it is ready all the same.
"""
import json
import os
import signal
import socket
import sys
import threading
import time

state, backend = sys.argv[1], sys.argv[2]
args = sys.argv[3:]
with open(os.path.join(state, "log"), "a") as f:
    f.write(" ".join(args) + "\n")
mode_file = os.path.join(state, "mode")
mode = open(mode_file).read().strip() if os.path.exists(mode_file) else ""


def opt(name):
    return args[args.index(name) + 1] if name in args else None


if mode == "expired":
    sys.stderr.write("Error loading SSO Token: Token for https://corp.example.test/start does not exist\n")
    sys.exit(255)

if args[:2] == ["sts", "get-caller-identity"]:
    print('{"UserId":"AROAFAKEFAKE:alice@example.test","Account":"111122223333","Arn":"arn:aws:sts::111122223333:assumed-role/ShopReadOnly/alice@example.test"}')
    sys.exit(0)
if args[:2] == ["iam", "list-account-aliases"]:
    print('{"AccountAliases":["shop-prod"]}')
    sys.exit(0)
if args[:2] != ["ssm", "start-session"]:
    sys.stderr.write("aws: error: unknown command\n")
    sys.exit(252)

with open(os.path.join(state, "ssm-log"), "a") as f:
    f.write(" ".join(args[2:]) + "\n")
with open(os.path.join(state, "ssm-pid"), "w") as f:
    f.write(str(os.getpid()))
if mode == "plugin-missing":
    sys.stderr.write("\nSessionManagerPlugin is not found. Please refer to SessionManager Documentation here: http://docs.aws.amazon.com/console/systems-manager/session-manager-plugin-not-found\n")
    sys.exit(255)
target = opt("--target")
if mode == "not-connected":
    sys.stderr.write("\nAn error occurred (TargetNotConnected) when calling the StartSession operation: %s is not connected.\n" % target)
    sys.exit(254)
params = json.loads(opt("--parameters"))
with open(os.path.join(state, "ssm-params"), "w") as f:
    json.dump({"document": opt("--document-name"), "parameters": params}, f)
session = "alice-0123456789abcdef0"
print("\nStarting session with SessionId: %s" % session, flush=True)
if mode == "silent":
    threading.Event().wait()

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
wanted = int(params["localPortNumber"][0])
if mode == "taken":
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", wanted))
            except OSError:
                break
        time.sleep(0.02)
    wanted = 0
listener.bind(("127.0.0.1", wanted))
listener.listen(16)


def terminated(*_):
    with open(os.path.join(state, "ssm-terminated"), "a") as f:
        f.write("%s\n" % os.getpid())
    print("\n\nExiting session with sessionId: %s.\n" % session, flush=True)
    os._exit(0)


signal.signal(signal.SIGTERM, terminated)
print("Port %d opened for sessionId %s." % (listener.getsockname()[1], session), flush=True)
print("Waiting for connections...\n", flush=True)
bhost, bport = backend.rsplit(":", 1)


def pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


while True:
    conn, _ = listener.accept()
    print("\nConnection accepted for session [%s]" % session, flush=True)
    try:
        up = socket.create_connection((bhost, int(bport)))
    except OSError:
        conn.close()
        continue
    threading.Thread(target=pipe, args=(conn, up), daemon=True).start()
    threading.Thread(target=pipe, args=(up, conn), daemon=True).start()
