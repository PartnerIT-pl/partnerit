"""A stand-in for the `az` CLI in the tests of job-jh8v (Azure Bastion native-client tunnels). Nothing is contacted: no
Azure subscription, no real `az`.

Usage: fake_az.py <state dir> <backend host:port> <az arguments...>

- `account show ... --subscription <id>` answers as the profile file would, and `group list --query length(@)` with a
  count, so a subscription can be linked as a person links one (job-n7uc's check).
- `network bastion tunnel --name <b> --resource-group <g> --target-resource-id <id> --resource-port <p> --port <n>
  --subscription <id>` behaves as the bastion extension does: it binds 127.0.0.1:<n>, logs `Opening tunnel on port: <n>`,
  `Tunnel is ready, connect on port <n>` and `Ctrl + C to close` as warnings on standard error (knack's console handler;
  the wording of the extension's custom.py), and relays every connection to the backend, which plays the panel on the
  private VM. It refuses to log anything when `AZURE_CORE_ONLY_SHOW_ERRORS` is `true`, as knack does, so a core that
  hides warnings never sees the ready line. On SIGTERM it ends and leaves `bastion-terminated`.

The state directory gets `log` (every command), `bastion-log` (the arguments of every tunnel) and `bastion-pid` (the
process of the current one). A file `mode` there changes what happens: `expired` fails every Azure call as an expired
login does, `noext` answers as az without the bastion extension does (the text seen in the azure-cli 2.94.1 container),
`basic` refuses the tunnel as the extension does for a Basic or Developer SKU or without native client support,
`notfound` as for an unknown Bastion host, `silent` never logs the ready line, `taken` waits until another program has the local port and
says that it is ready all the same.
"""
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
    return args[args.index(name) + 1] if name in args else ""


sub = opt("--subscription")

if args[:2] == ["account", "show"]:
    print('{"id":"%s","name":"Shop Production","tenant":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","state":"Enabled","cloud":"AzureCloud","login":"user"}' % sub)
    sys.exit(0)
if mode == "expired":
    sys.stderr.write("ERROR: AADSTS70043: The refresh token has expired or is invalid due to sign-in frequency checks by conditional access. The token was issued on 2026-11-01 for alice@example.test. Trace ID: FAKE-TRACE\n")
    sys.exit(1)
if args[:2] == ["group", "list"]:
    print("2")
    sys.exit(0)
if args[:3] != ["network", "bastion", "tunnel"]:
    sys.stderr.write("ERROR: unknown command\n")
    sys.exit(2)
if mode == "noext":
    sys.stderr.write("ERROR: 'bastion' is misspelled or not recognized by the system.\n\nhttps://aka.ms/cli_ref\nRead more about the command in reference docs\n")
    sys.exit(2)

with open(os.path.join(state, "bastion-log"), "a") as f:
    f.write(" ".join(args[3:]) + "\n")
with open(os.path.join(state, "bastion-pid"), "w") as f:
    f.write(str(os.getpid()))
if mode == "notfound":
    sys.stderr.write("ERROR: (ResourceNotFound) The Resource 'Microsoft.Network/bastionHosts/%s' under resource group '%s' was not found.\n" % (opt("--name"), opt("--resource-group")))
    sys.exit(1)
if mode == "basic":
    sys.stderr.write("ERROR: Bastion Host SKU must be Standard or Premium and Native Client must be enabled.\n")
    sys.exit(1)

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
wanted = int(opt("--port"))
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
    with open(os.path.join(state, "bastion-terminated"), "a") as f:
        f.write("%s\n" % os.getpid())
    sys.stderr.write("Ctrl + C received. Clean up and then exit.\n")
    os._exit(0)


signal.signal(signal.SIGTERM, terminated)
if mode != "silent" and os.environ.get("AZURE_CORE_ONLY_SHOW_ERRORS", "").lower() != "true":
    port = listener.getsockname()[1]
    sys.stderr.write("WARNING: Opening tunnel on port: %d\nWARNING: Tunnel is ready, connect on port %d\nWARNING: Ctrl + C to close\n" % (port, port))
    sys.stderr.flush()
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
    try:
        up = socket.create_connection((bhost, int(bport)))
    except OSError:
        conn.close()
        continue
    threading.Thread(target=pipe, args=(conn, up), daemon=True).start()
    threading.Thread(target=pipe, args=(up, conn), daemon=True).start()
