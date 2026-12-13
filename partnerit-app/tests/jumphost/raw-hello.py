#!/usr/bin/env python3
# A window that speaks only the first step of the link handshake (partnerit-app/crates/link/PROTOCOL.md, sections 2
# and 3), for the negative cases of tests/e2e-jumphost.sh: it runs `partnerit-core stdio` the way a process in an agent's
# shell on the jumphost can, sends a hello with the version given on the command line and prints the core's answer
# as one JSON line: the first message that is not the accepting side's statement of the transport.
#
# Usage: raw-hello.py <version>
import json
import struct
import subprocess
import sys

# The public half of a window key (Ed25519, the encoding of the curve's base point): a well-formed key nobody holds the
# secret of. The core never gets as far as asking for a proof when the version differs.
KEY = "WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY"


def frame(payload):
    return struct.pack("<IBI", 0, 0, len(payload)) + payload


def read_frame(stream):
    head = stream.read(9)
    if len(head) < 9:
        return None
    _, kind, length = struct.unpack("<IBI", head)
    return kind, stream.read(length)


def main():
    version = sys.argv[1]
    proc = subprocess.Popen(["partnerit-core", "stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    hello = {"type": "hello", "version": version, "window": {"id": "raw-hello", "key": KEY}}
    proc.stdin.write(frame(json.dumps(hello).encode()))
    proc.stdin.flush()
    seen = []
    for _ in range(6):
        got = read_frame(proc.stdout)
        if got is None:
            break
        kind, payload = got
        if kind != 0:
            continue
        try:
            message = json.loads(payload)
        except ValueError:
            continue
        seen.append(message.get("type"))
        if message.get("type") != "transport":
            print(json.dumps({"seen": seen, "message": message}))
            break
    else:
        print(json.dumps({"seen": seen, "message": None}))
    proc.kill()
    proc.wait()


if __name__ == "__main__":
    main()
