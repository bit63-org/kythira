#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record cluster bus frames between Redis Cluster nodes.

Runs inside the network namespace of the container that holds the nodes
(capture_cluster_bus.py starts it as a sidecar). Each node announces its
bus port as LISTEN; this listens there, forwards to the node's real bus
port and writes every whole frame it sees, both directions, to
OUT/frames-<listen port>.bin as

    <direction byte: 0 = to the node, 1 = from it> <frame>

A frame is delimited by its own length (bytes 4-7, big-endian), which
both the full header and Valkey's light header carry.

    bus_proxy.py OUT LISTEN:TARGET [LISTEN:TARGET ...]
"""

import asyncio
import os
import struct
import sys


async def pump(reader, writer, out, direction):
    buf = b""
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
            buf += chunk
            while len(buf) >= 8:
                total = struct.unpack(">I", buf[4:8])[0]
                if total < 8 or total > (1 << 24):
                    buf = b""
                    break
                if len(buf) < total:
                    break
                out.write(bytes([direction]) + buf[:total])
                out.flush()
                buf = buf[total:]
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def serve(out_dir, listen, target):
    out = open(os.path.join(out_dir, "frames-%d.bin" % listen), "ab")

    async def handle(r1, w1):
        try:
            r2, w2 = await asyncio.open_connection("127.0.0.1", target)
        except OSError:
            w1.close()
            return
        await asyncio.gather(pump(r1, w2, out, 0), pump(r2, w1, out, 1))

    server = await asyncio.start_server(handle, "127.0.0.1", listen)
    async with server:
        await server.serve_forever()


async def main():
    out_dir = sys.argv[1]
    pairs = [tuple(int(x) for x in a.split(":")) for a in sys.argv[2:]]
    await asyncio.gather(*(serve(out_dir, l, t) for l, t in pairs))


if __name__ == "__main__":
    asyncio.run(main())
