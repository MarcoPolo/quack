#!/usr/bin/env python3
"""Loopback UDP relay for wire observations and a small simulated RTT."""
import heapq
import itertools
import random
import selectors
import socket
import sys
import time


def varint(data, offset):
    length = 1 << (data[offset] >> 6)
    if offset + length > len(data):
        raise IndexError
    return int.from_bytes(data[offset:offset + length], "big") & ((1 << (8 * length - 2)) - 1), offset + length


class Observations:
    def __init__(self):
        self.initials = set()
        self.server_ids = set()
        self.server_versions = set()

    def observe(self, data, from_server):
        while data and data[0] & 0x80:
            version = int.from_bytes(data[1:5], "big")
            if len(data) < 7 or version not in (1, 0x6b3343cf):
                if from_server and version == 0:
                    print("server Version Negotiation", flush=True)
                return
            try:
                source_length = 6 + data[5]
                offset = source_length + 1 + data[source_length]
                dst, src = data[6:source_length], data[source_length + 1:offset]
                kind = (data[0] >> 4) & 3
                if version == 0x6b3343cf:
                    kind = (kind - 1) & 3
                if kind == 3:
                    if from_server:
                        print("server Retry", flush=True)
                    return
                if kind == 1 and not from_server:
                    print("client 0-RTT", flush=True)
                if kind == 0:
                    length, offset = varint(data, offset)
                    offset += length
                    if from_server:
                        if (src, version) not in self.server_versions:
                            print(f"server Initial {version:#x}", flush=True)
                        self.server_ids.add(src)
                        self.server_versions.add((src, version))
                    elif length == 0 and dst not in self.server_ids and (dst, src) not in self.initials:
                        self.initials.add((dst, src))
                        print(f"client first Initial {version:#x}", flush=True)
                length, offset = varint(data, offset)
                data = data[offset + length:]
            except IndexError:
                return


def main():
    port, upstream_port, delay_ms, loss_percent = map(int, sys.argv[1:])
    rng = random.Random(9010)

    def drop(data):
        if loss_percent and data and not (data[0] & 0x80) and rng.randrange(100) < loss_percent:
            print("dropped short-header packet", flush=True)
            return True
        return False
    upstream = ("127.0.0.1", upstream_port)
    delay = delay_ms / 1000
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("127.0.0.1", port))
    selector = selectors.DefaultSelector()
    selector.register(listener, selectors.EVENT_READ)
    flows = {}
    observations = {}
    pending = []
    order = itertools.count()
    while True:
        now = time.monotonic()
        while pending and pending[0][0] <= now:
            _, _, addr, data = heapq.heappop(pending)
            listener.sendto(data, addr)
        timeout = max(0, pending[0][0] - now) if pending else None
        for key, _ in selector.select(timeout):
            sock = key.fileobj
            if sock is listener:
                data, addr = sock.recvfrom(65535)
                if addr not in observations:
                    observations[addr] = Observations()
                observations[addr].observe(data, False)
                if drop(data):
                    continue
                if addr not in flows:
                    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    peer.bind(("127.0.0.1", 0))
                    selector.register(peer, selectors.EVENT_READ, addr)
                    flows[addr] = peer
                flows[addr].sendto(data, upstream)
            else:
                data, addr = sock.recvfrom(65535)
                if addr == upstream and not drop(data):
                    observations[key.data].observe(data, True)
                    heapq.heappush(pending, (time.monotonic() + delay, next(order), key.data, data))


if __name__ == "__main__":
    main()
