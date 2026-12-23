"""A stand-in for `kubectl port-forward` in the tests of job-kps7: it listens on 127.0.0.1 as kubectl does, prints the
same `Forwarding from` line and relays every connection to a local test server, which plays the service in the cluster.

Usage: fake_port_forward.py <state dir> <backend host:port> <kubectl arguments...>
The state directory gets `pf-log` (the arguments of every start) and `pf-pid` (the process of the current start). A file
`pf-mode` there changes what it does: `notfound` fails as kubectl does for a missing service, `expired` for a login the API server
refuses, `silent` never prints the
ready line, `taken` (a restart) waits until another program has the local port and says that it is ready all the same. Everything is fake: no cluster is contacted.
"""
import os
import socket
import sys
import threading
import time

state, backend = sys.argv[1], sys.argv[2]
args = sys.argv[3:]
with open(os.path.join(state, "pf-log"), "a") as f:
    f.write(" ".join(args) + "\n")
with open(os.path.join(state, "pf-pid"), "w") as f:
    f.write(str(os.getpid()))
mode_file = os.path.join(state, "pf-mode")
mode = open(mode_file).read().strip() if os.path.exists(mode_file) else ""
if mode == "notfound":
    sys.stderr.write('Error from server (NotFound): services "%s" not found\n' % args[-2].split("/")[-1])
    sys.exit(1)
if mode == "expired":
    sys.stderr.write("error: You must be logged in to the server (Unauthorized)\n")
    sys.exit(1)
if mode == "silent":
    threading.Event().wait()

local, remote = args[-1].rsplit(":", 1)
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
wanted = int(local) if local else 0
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
print("Forwarding from 127.0.0.1:%d -> %s" % (int(local) if local else listener.getsockname()[1], remote), flush=True)
print("Forwarding from [::1]:%d -> %s" % (listener.getsockname()[1], remote), flush=True)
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
    print("Handling connection for %s" % local, flush=True)
    try:
        up = socket.create_connection((bhost, int(bport)))
    except OSError:
        conn.close()
        continue
    threading.Thread(target=pipe, args=(conn, up), daemon=True).start()
    threading.Thread(target=pipe, args=(up, conn), daemon=True).start()
