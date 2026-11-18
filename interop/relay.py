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


def observe(data, from_server):
    while data and data[0] & 0x80:
        if len(data) < 7 or data[1:5] != b"\0\0\0\1":
            return
        try:
            source_length = 6 + data[5]
            offset = source_length + 1 + data[source_length]
            kind = data[0] & 0x30
            if kind == 0x30:
                if from_server:
                    print("server Retry", flush=True)
                return
            if kind == 0x10 and not from_server:
                print("client 0-RTT", flush=True)
            if kind == 0:
                length, offset = varint(data, offset)
                offset += length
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
                observe(data, False)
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
                    observe(data, True)
                    heapq.heappush(pending, (time.monotonic() + delay, next(order), key.data, data))


if __name__ == "__main__":
    main()
