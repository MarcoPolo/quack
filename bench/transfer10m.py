"""Run localhost benchmark workers and summarize native and Callgrind results."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import statistics
import subprocess
import tempfile

SIZE = 10 * 1024 * 1024
PAIRS = (("m-quic", "m-quic"), ("quic-go", "quic-go"),
         ("m-quic", "quic-go"), ("quic-go", "m-quic"))
ROLES = ("client", "server")


def run(binary, fixture, pair, *, diagnostics=False, profile=None):
    def command(side):
        args = [binary, "-impl", pair[side], "-dir", str(fixture)]
        if diagnostics:
            args += ["-packets"] + ([] if side else ["-verify"])
        if profile is not None and side == profile[0]:
            # Valgrind serializes Go's threads. Disable asynchronous
            # preemption and use one P for the instrumented endpoint.
            debug = os.getenv("GODEBUG", "").split(",")
            debug = ",".join([*(flag for flag in debug if flag), "asyncpreemptoff=1"])
            args = ["env", "GOMAXPROCS=1", f"GODEBUG={debug}",
                    "valgrind", "--quiet", "--tool=callgrind",
                    f"--callgrind-out-file={profile[1]}", *args, "-profile"]
        return args

    with subprocess.Popen([*command(1), "-server"], stdout=subprocess.PIPE,
                          text=True) as server:
        try:
            if not select.select([server.stdout], [], [], 135)[0]:
                raise TimeoutError("waiting for server socket")
            addr = server.stdout.readline().strip()
            if not addr.startswith("127.0.0.1:"):
                raise RuntimeError(f"server did not report a loopback address: {addr!r}")
            client = subprocess.run([*command(0), "-peer", addr], text=True,
                                    capture_output=True, timeout=135)
            if client.stderr:
                print(client.stderr, end="", flush=True)
            client.check_returncode()
            server_out, _ = server.communicate(timeout=135)
            if server.returncode:
                raise subprocess.CalledProcessError(server.returncode, server.args)
        finally:
            if server.poll() is None:
                server.kill()
    client_result = json.loads(client.stdout)
    if client_result["bytes"] != SIZE:
        raise RuntimeError(f"incorrect response size: {client_result['bytes']}")
    return client_result, json.loads(server_out)


def instructions(path):
    with path.open() as profile:
        for line in profile:
            if line.startswith("totals: "):
                return int(line.split()[1])
    raise ValueError(f"no Ir total in {path}")


def table(title, columns, rows):
    print(f"\n{title} (TSV)")
    for row in (columns, *rows):
        print("\t".join(row))
    print(f"\n{title} (human)")
    widths = [max(map(len, column)) for column in zip(columns, *rows)]
    for row in (columns, *rows):
        print("  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip())


def environment(binary):
    for label, cmd in (
        ("date", ["date", "--iso-8601=seconds"]),
        ("commit", ["git", "rev-parse", "HEAD"]),
        ("Go", ["go", "version"]),
        ("quic-go", ["go", "list", "-m", "github.com/quic-go/quic-go"]),
        ("kernel", ["uname", "-sr"]),
        ("nproc", ["nproc"]),
        ("Valgrind", ["valgrind", "--version"]),
    ):
        print(f"{label}: {subprocess.check_output(cmd, text=True).strip()}")
    for line in subprocess.check_output(["lscpu"], text=True).splitlines():
        if line.startswith(("Model name:", "Hypervisor vendor:")):
            print(line)
    print(f"loopback MTU: {Path('/sys/class/net/lo/mtu').read_text().strip()}")
    print(f"CGO_ENABLED={os.environ['CGO_ENABLED']} GOMAXPROCS={os.getenv('GOMAXPROCS', '(default)')} "
          f"GODEBUG={os.getenv('GODEBUG', '(default)')}")
    print(subprocess.check_output([binary, "-check-pmu"], text=True).strip())
    for key in ("rmem_default", "rmem_max", "wmem_default", "wmem_max"):
        print(f"net.core.{key}={Path('/proc/sys/net/core', key).read_text().strip()}")


def load(label):
    print(f"{label}: {subprocess.check_output(['uptime'], text=True).strip()}", flush=True)


def triplet(values):
    return tuple(f"{value:.3f}" for value in (statistics.median(values), min(values), max(values)))


def benchmark(args, fixture, profiles):
    payload = (bytes(range(256)) * (SIZE // 256))
    (fixture / "file").write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    native, resources, packets, profiles_rows = [], [], [], []
    print(f"payload_bytes={SIZE} replicas={args.runs} warmups=2 "
          f"fixture_fs={subprocess.check_output(['stat', '-f', '-c', '%T', fixture], text=True).strip()} "
          f"sha256={digest}", flush=True)
    for pair in PAIRS:
        label = "->".join(pair)
        load(f"{label} native start")
        for _ in range(2):
            run(args.binary, fixture, pair)
        samples = [run(args.binary, fixture, pair) for _ in range(args.runs)]
        load(f"{label} native end")
        wall = [sample[0]["wall_ns"] / 1e9 for sample in samples]
        window = [sample[0]["transfer_ns"] / 1e9 for sample in samples]
        native.append((label, *triplet([t * 1e3 for t in wall]),
                       *triplet([t * 1e3 for t in window]),
                       *triplet([SIZE / 2**20 / t for t in wall]),
                       *triplet([SIZE * 8 / 1e6 / t for t in wall])))
        for side, role in enumerate(ROLES):
            median = lambda key: statistics.median(s[side][key] for s in samples)
            resources.append((label, role, f"{median('cpu_ns') / 1e6:.3f}",
                              f"{median('mallocs'):.1f}", f"{median('allocated_bytes'):.1f}"))
        diagnostic = run(args.binary, fixture, pair, diagnostics=True)
        if diagnostic[0]["sha256"] != digest:
            raise RuntimeError(f"{label} SHA-256 verification failed")
        print(f"{label} SHA-256 verified", flush=True)
        for role, impl, result in zip(ROLES, pair, diagnostic):
            gso = str(result["gso_datagrams"]) if impl == "quic-go" else "-"
            packets.append((label, role, str(result["udp_mode"]), str(result["udp_max"]), gso))

    if not args.native_only:
        print("Callgrind workers: GOMAXPROCS=1 GODEBUG appends asyncpreemptoff=1", flush=True)
        for pair in PAIRS:
            label = "->".join(pair)
            for side, role in enumerate(ROLES):
                load(f"{label} Callgrind {role} start")
                path = profiles / f"{label}-{role}"
                run(args.binary, fixture, pair, profile=(side, path))
                setup = instructions(path.with_suffix(".1"))
                window = instructions(path.with_suffix(".2"))
                total = setup + window + instructions(path)
                profiles_rows.append((label, role, str(total), f"{total / SIZE:.3f}",
                                      str(window), f"{window / SIZE:.3f}"))
                load(f"{label} Callgrind {role} end")

    table("Native timings and wall goodput",
          ("pair", *(f"{metric}_{stat}" for metric in ("wall_ms", "transfer_ms", "MiB/s", "Mbit/s")
                     for stat in ("median", "min", "max"))), native)
    table("Native resource medians",
          ("pair", "side", "cpu_ms", "mallocs", "allocated_bytes"), resources)
    table("UDP diagnostic",
          ("pair", "side", "mode_payload_B", "max_payload_B", "quic_go_gso_datagrams"), packets)
    if profiles_rows:
        table("Callgrind", ("pair", "side", "whole_Ir", "whole_Ir/B", "window_Ir", "window_Ir/B"),
              profiles_rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("-n", "--runs", type=int, default=15)
    parser.add_argument("--native-only", action="store_true")
    args = parser.parse_args()
    if args.runs < 10:
        parser.error("at least 10 measured runs are required")
    environment(args.binary)
    tmpfs = "/dev/shm" if os.access("/dev/shm", os.W_OK) else None
    with tempfile.TemporaryDirectory(prefix="quicbench10-fixture-", dir=tmpfs) as fixture, \
         tempfile.TemporaryDirectory(prefix="quicbench10-profiles-") as profiles:
        benchmark(args, Path(fixture), Path(profiles))


if __name__ == "__main__":
    main()
