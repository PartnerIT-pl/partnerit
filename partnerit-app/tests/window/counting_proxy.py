#!/usr/bin/env python3
"""Stands before test containers and notes every connection somebody opens to them.

Usage: counting_proxy.py <log file> <ports file> <name>=<port> [...]

For each pair it listens on a free port of 127.0.0.1 and passes what comes to 127.0.0.1:<port>. The ports it listens on are
written to <ports file> as "<name> <port>" lines, once all listen; each accepted connection adds
the line "<seconds since the epoch> <name>" to the log.
A server's own log says only what the server noticed; this one also holds a connection that was opened and closed at once.
"""
import asyncio
import os
import sys
import time


async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def main():
    log_path, ports_path, *pairs = sys.argv[1:]
    log = open(log_path, "a", buffering=1)
    servers, lines = [], []
    for pair in pairs:
        name, port = pair.split("=")

        async def accepted(reader, writer, name=name, port=int(port)):
            log.write(f"{time.time():.3f} {name}\n")
            try:
                far_reader, far_writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                writer.close()
                return
            await asyncio.gather(pump(reader, far_writer), pump(far_reader, writer))

        server = await asyncio.start_server(accepted, "127.0.0.1", 0)
        servers.append(server)
        lines.append(f"{name} {server.sockets[0].getsockname()[1]}\n")
    with open(ports_path + ".new", "w") as f:
        f.writelines(lines)
    os.replace(ports_path + ".new", ports_path)
    await asyncio.gather(*(s.serve_forever() for s in servers))


asyncio.run(main())
