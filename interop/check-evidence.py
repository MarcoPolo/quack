"""Require protocol observations in addition to byte-for-byte downloads."""
import json
from pathlib import Path
import re
import sys


def require(condition, description):
    if not condition:
        raise SystemExit(f"{client} -> {server} {test}: {description}")


def trace(role):
    connections = {}
    for line in (directory / f"{role}.log").read_text().splitlines():
        if " connection id=" in line:
            fields = dict(token.split("=", 1) for token in line.split(" connection ", 1)[1].split())
            previous = connections.get(fields["id"])
            if previous and previous.get("key-update") == "true":
                fields["key-update"] = "true"
            connections[fields["id"]] = fields
    return list(connections.values())


def require_tls(connections, role):
    require(connections and all(c["confirmed"] == "true" for c in connections),
            f"{role} missing confirmed connection evidence")
    if test in ("handshake", "transfer", "multiplexing", "v2", "http3"):
        require(len(connections) == 1 and int(connections[0]["streams"]) == streams,
                f"{role} expected one connection with {streams} completed streams")
    if test in ("resumption", "zerortt"):
        require([c["resumed"] for c in connections] == ["false", "true"],
                f"{role} expected one full handshake followed by one resumed handshake")
        require([int(c["streams"]) for c in connections] == [1, streams - 1],
                f"{role} expected one priming stream and {streams - 1} resumed streams")
        require(connections[0]["early"] == "false" and
                (connections[1]["early"] == "true") == (test == "zerortt"),
                f"{role} unexpected early-data status")
    feature = {
        "chacha20": ("cipher", "0x1303"),
        "keyupdate": ("key-update", "true"),
        "v2": ("version", "0x6b3343cf"),
    }.get(test)
    if feature:
        field, value = feature
        require(len(connections) == 1 and connections[0][field] == value,
                f"{role} missing {field}={value}")
    if test == "retry" and role == "server":
        require(len(connections) == 1 and connections[0]["retry"] == "true",
                "server did not validate a Retry token")
    if role == "client" and test in ("handshake", "retry", "keyupdate"):
        field, value = {
            "handshake": ("retry", "false"),
            "retry": ("retry", "true"),
            "keyupdate": ("key-update-initiated", "true"),
        }[test]
        require(len(connections) == 1 and connections[0][field] == value,
                f"{role} missing {field}={value}")


def quicly_events(file):
    with (directory / file).open() as log:
        return [json.loads(line) for line in log]


def quicly_hello(events):
    # quicly logs decoded Initial CRYPTO at internal stream ID -1.
    matches = [bytes.fromhex(e["data"]) for e in events if e["type"] == "stream_receive"
               and e["stream_id"] == -1 and e["off"] == 0 and e["data"].startswith("02")]
    require(matches, "quicly missing decoded ServerHello")
    hello = matches[0]
    offset = 39 + hello[38]
    suite = int.from_bytes(hello[offset:offset + 2], "big")
    offset += 5  # suite, legacy compression method and extensions length
    extensions = set()
    while offset + 4 <= 4 + int.from_bytes(hello[1:4], "big"):
        require(offset + 4 <= len(hello), "fragmented quicly ServerHello")
        extensions.add(int.from_bytes(hello[offset:offset + 2], "big"))
        offset += 4 + int.from_bytes(hello[offset + 2:offset + 4], "big")
    return suite, extensions


def check_foreign_client():
    log = (directory / "client.log").read_text()
    if client == "quicly" and test in ("chacha20", "retry", "resumption", "zerortt", "keyupdate"):
        events = quicly_events("client.events")
        if test == "chacha20":
            require(quicly_hello(events)[0] == 0x1303, "quicly did not select ChaCha20")
        elif test in ("resumption", "zerortt"):
            require(41 not in quicly_hello(quicly_events("priming.events"))[1] and
                    41 in quicly_hello(events)[1], "quicly did not report PSK selection on the second connection")
            if test == "zerortt":
                require(any(e["type"] == "packet_sent" and e["packet_type"] == 1 for e in events),
                        "quicly did not send early data")
        elif test == "retry":
            require(any(e["type"] == "receive" and len(e["bytes"]) >= 10 and
                        (int(e["bytes"][:2], 16) & 0xf0) == 0xf0 and e["bytes"][2:10] == "00000001"
                        for e in events), "quicly missing Retry receipt")
        elif test == "keyupdate":
            for name in ("crypto_send_key_update", "crypto_receive_key_update"):
                require(any(e["type"] == name and e["phase"] > 0 for e in events),
                        f"quicly missing {name}")
    elif client == "quinn":
        expected = {
            "chacha20": "Using ciphersuite.*CHACHA20",
            "retry": "retrying with CID",
            "resumption": "Resuming using PSK",
            "zerortt": "Resuming using PSK",
            "keyupdate": "executing key update",
        }.get(test)
        if expected:
            require(re.search(expected, log), f"Quinn missing {expected}")
        if test == "zerortt":
            require("0-RTT enabled" in log and "0-RTT rejected" not in log,
                    "Quinn did not report successful 0-RTT use")
    elif client == "quic-go":
        if test == "chacha20":
            require("TLS cipher=0x1303" in log, "quic-go missing ChaCha20")
        if test in ("resumption", "zerortt"):
            states = re.findall(r"TLS cipher=\S+ resumed=(\w+) early=(\w+)", log)
            require(states == [("false", "false"), ("true", str(test == "zerortt").lower())],
                    "quic-go unexpected resumption or early-data status")
        if test in ("retry", "keyupdate"):
            records = [json.loads(line.lstrip("\x1e")) for path in (directory / "qlog").glob("*.sqlog")
                       for line in path.read_text().split("\n") if line.strip()]
            if test == "retry":
                require(any(e.get("name") == "transport:packet_received" and
                            e.get("data", {}).get("header", {}).get("packet_type") == "retry" for e in records),
                        "quic-go missing Retry receipt")
            else:
                require(any(e.get("name") == "security:key_updated" and
                            e["data"].get("trigger") == "local_update" for e in records),
                        "quic-go missing locally initiated key update")


directory, client, server, test, streams = sys.argv[1:]
directory, streams = Path(directory), int(streams)
if client == "ours":
    require_tls(trace("client"), "client")
if server == "ours" and test != "close":
    require_tls(trace("server"), "server")
    if client != "ours":
        check_foreign_client()
if test in ("handshake", "resumption", "zerortt", "v2"):
    wire = (directory / "relay.log").read_text().splitlines()
    expected = ["client first Initial 0x1"] * (2 if test in ("resumption", "zerortt") else 1)
    if test == "v2" and client != server:
        expected = ["client first Initial 0x6b3343cf"]
    require([line for line in wire if line.startswith("client first Initial ")] == expected
            and all(line not in wire for line in ("server Retry", "server Version Negotiation")),
            f"wire shows unexpected connection attempts, expected {expected} without Retry or Version Negotiation")
    if test == "v2":
        require("server Initial 0x6b3343cf" in wire, "missing server v2 Initial")
