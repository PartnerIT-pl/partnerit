"""A stand-in for the `gcloud` CLI in the tests of job-3ie8 (IAP TCP forwarding). Nothing is contacted: no Google Cloud
project, no real `gcloud`.

Usage: fake_gcloud.py <state dir> <backend host:port> <gcloud arguments...>

- `projects describe <id>` answers as the project with the number 123456789012, so a project can be linked as a person
  links one.
- `compute start-iap-tunnel <instance> <port> --local-host-port=127.0.0.1:<n> --zone <zone> --project <id>` behaves as
  gcloud does: it prints `Testing if tunnel connection works.` on standard error, listens on 127.0.0.1:<n>, prints
  `Listening on port [<n>].` on standard output (the wording and the stream of gcloud's `iap_tunnel.py`), and relays every
  connection to the backend, which plays the panel on the private instance. On SIGTERM it ends and leaves
  `iap-terminated`.

The state directory gets `log` (every command), `iap-log` (the arguments of every start-iap-tunnel) and `iap-pid` (the
process of the current one). A file `mode` there changes what happens: `expired` fails every command as an expired login
does, `denied` fails start-iap-tunnel as IAP does without roles/iap.tunnelResourceAccessor (4033), `firewall` as IAP
does when no firewall rule lets its range reach the port (4003), `silent` never prints the ready line, `taken` waits until another program has the local port and
says that it is ready all the same. The error lines
are the ones Google's troubleshooting pages quote.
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

if mode == "expired":
    sys.stderr.write("ERROR: (gcloud.compute.start-iap-tunnel) There was a problem refreshing your current auth tokens: Reauthentication failed. cannot prompt during non-interactive execution.\nPlease run:\n\n  $ gcloud auth login\n\nto obtain new credentials for alice@example.test.\n")
    sys.exit(1)

if args[:2] == ["projects", "describe"]:
    print('{"projectId":"%s","projectNumber":"123456789012","name":"Shop Production","lifecycleState":"ACTIVE"}' % args[2])
    sys.exit(0)
if args[:2] != ["compute", "start-iap-tunnel"]:
    sys.stderr.write("ERROR: (gcloud) Invalid choice\n")
    sys.exit(2)

with open(os.path.join(state, "iap-log"), "a") as f:
    f.write(" ".join(args[2:]) + "\n")
with open(os.path.join(state, "iap-pid"), "w") as f:
    f.write(str(os.getpid()))
local = [a for a in args if a.startswith("--local-host-port=")][0].split("=", 1)[1]
lhost, lport = local.rsplit(":", 1)
sys.stderr.write("Testing if tunnel connection works.\n")
sys.stderr.flush()
if mode == "denied":
    sys.stderr.write("ERROR: (gcloud.compute.start-iap-tunnel) Error while connecting [4033: 'not authorized'].\n")
    sys.exit(1)
if mode == "firewall":
    sys.stderr.write("ERROR: (gcloud.compute.start-iap-tunnel) Error while connecting [4003: 'failed to connect to backend']. (Failed to connect to port %s)\n" % args[3])
    sys.exit(1)
if mode == "silent":
    threading.Event().wait()

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
wanted = int(lport)
if mode == "taken":
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind((lhost, wanted))
            except OSError:
                break
        time.sleep(0.02)
    wanted = 0
listener.bind((lhost, wanted))
listener.listen(16)


def terminated(*_):
    with open(os.path.join(state, "iap-terminated"), "a") as f:
        f.write("%s\n" % os.getpid())
    sys.stderr.write("Server shutdown complete.\n")
    os._exit(0)


signal.signal(signal.SIGTERM, terminated)
print("Listening on port [%d]." % listener.getsockname()[1], flush=True)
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
