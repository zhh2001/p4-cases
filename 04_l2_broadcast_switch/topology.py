#!/usr/bin/env python3
"""Validate complete unicast and flooding without returning frames to ingress."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack
import importlib
import json
from math import ceil
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

from p4net import Network
from p4net.network import RunningHost
from p4net.topo import Topology

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common.p4net_runtime import P4NetRuntime, start_host_probe  # noqa: E402
from common.runtime import Controller, info  # noqa: E402

packets = importlib.import_module("04_l2_broadcast_switch.packets")


def host_ip(number: int) -> str:
    return packets.host_ip(number) + "/24"


def host_mac(number: int) -> str:
    return packets.host_mac(number)


def build_topology(n_hosts: int = 4) -> Topology:
    packets.validate_host_count(n_hosts)
    topo = Topology()
    sw = topo.add_switch("s1", device_id=1, grpc_port=9559, thrift_port=9090)
    for number in range(1, n_hosts + 1):
        host = topo.add_host(f"h{number}", ip=host_ip(number), mac=host_mac(number))
        topo.add_link(host, sw, port_b=number)
    return topo


def run_controller(
    runtime: P4NetRuntime, controller_bin: str, p4info: str, config: str, hosts: int
) -> Controller:
    info("*** Launching Go controller\n")
    return runtime.start_controller(
        [
            controller_bin,
            "-addr",
            runtime.net.switch("s1").bmv2.grpc_address,
            "-p4info",
            p4info,
            "-config",
            config,
            "-hosts",
            str(hosts),
        ]
    )


def wait_controller_ready(proc: Controller, timeout: float = 15.0) -> bool:
    return proc.wait_ready("broadcast-switch ready", timeout)


def read_probe(proc: subprocess.Popen, timeout: float = 4) -> dict:
    output, error = proc.communicate(timeout=timeout)
    if proc.returncode:
        raise RuntimeError(f"packet probe failed: {output.strip()} {error.strip()}")
    try:
        reply = json.loads(output)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("packet probe returned invalid JSON") from exc
    if not isinstance(reply, dict):
        raise RuntimeError("packet probe reply must be an object")
    return reply


def frame_list(reply: dict) -> list[bytes]:
    frames = reply.get("frames")
    if not isinstance(frames, list) or any(
        not isinstance(frame, str) for frame in frames
    ):
        raise RuntimeError("capture reply must contain frame hex strings")
    try:
        return [bytes.fromhex(frame) for frame in frames]
    except ValueError as exc:
        raise RuntimeError("capture reply contains invalid frame bytes") from exc


def check_delivery(
    probes: list[dict], received: dict[str, list[bytes]], n_hosts: int = 4
) -> None:
    if set(received) != {f"h{number}" for number in range(1, n_hosts + 1)}:
        raise RuntimeError("capture replies must include every host")
    for name, frames in received.items():
        expected = [item["frame"] for item in probes if name in item["receivers"]]
        if not isinstance(frames, list) or any(
            not isinstance(frame, bytes) for frame in frames
        ):
            raise RuntimeError(f"{name} capture must contain complete frames")
        actual_counts, expected_counts = Counter(frames), Counter(expected)
        if actual_counts != expected_counts:
            missing = (expected_counts - actual_counts).total()
            unexpected = (actual_counts - expected_counts).total()
            raise RuntimeError(
                f"{name} did not receive exactly the expected complete frames"
                f" (missing={missing}, unexpected={unexpected})"
            )


def stop_probe(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()


def run_probes(
    net: Network, ctrl: Controller, prefix: bytes, probes: list[dict], n_hosts: int = 4
) -> None:
    if ctrl.proc.poll() is not None:
        raise RuntimeError("controller exited before the L2 broadcast test")
    packets.validate_host_count(n_hosts)
    names = [f"h{number}" for number in range(1, n_hosts + 1)]
    frames_by_sender = {name: [] for name in names}
    for item in probes:
        frames_by_sender[item["sender"]].append(item["frame"])
    # Limit concurrent bursts and pace sends for the worst-case PRE fanout.
    batch_size = max(1, min(4, 32 // n_hosts))
    send_interval = max(0.001, batch_size * (n_hosts - 1) / 32_000)
    send_time = (
        ceil(n_hosts / batch_size)
        * max(map(len, frames_by_sender.values()))
        * send_interval
    )
    duration = 2 + 0.2 * max(0, n_hosts - 4) + send_time
    with tempfile.TemporaryDirectory(prefix="p4-broadcast-l2-") as directory:
        with ExitStack() as receiver_procs:
            receivers = {}
            for name in names:
                host = net.host(name)
                ready = Path(directory) / f"{name}-ready"
                proc = start_host_probe(
                    host,
                    [
                        sys.executable,
                        f"{HERE}/probe.py",
                        "receive",
                        "--iface",
                        next(iter(host.interfaces)),
                        "--prefix",
                        prefix.hex(),
                        "--seconds",
                        str(duration),
                        "--ready",
                        str(ready),
                    ],
                )
                receiver_procs.callback(stop_probe, proc)
                receivers[name] = (proc, ready)
            deadline = time.monotonic() + 2 + 0.05 * max(0, n_hosts - 4)
            while not all(
                ready.exists() and ready.read_text() == "ready\n"
                for _, ready in receivers.values()
            ):
                if time.monotonic() >= deadline or any(
                    proc.poll() is not None for proc, _ in receivers.values()
                ):
                    raise RuntimeError("packet receivers did not become ready")
                time.sleep(0.02)
            # Keep all receivers open to detect unexpected copies while
            # limiting the number of active senders and their pipes.
            for offset in range(0, n_hosts, batch_size):
                with ExitStack() as sender_procs:
                    senders = []
                    for name in names[offset : offset + batch_size]:
                        frames = frames_by_sender[name]
                        if not frames:
                            continue
                        manifest = Path(directory) / f"{name}.json"
                        manifest.write_text(
                            json.dumps([frame.hex() for frame in frames])
                        )
                        host = net.host(name)
                        proc = start_host_probe(
                            host,
                            [
                                sys.executable,
                                f"{HERE}/probe.py",
                                "send",
                                "--iface",
                                next(iter(host.interfaces)),
                                "--frames",
                                str(manifest),
                                "--interval",
                                str(send_interval),
                            ],
                        )
                        sender_procs.callback(stop_probe, proc)
                        senders.append((proc, len(frames)))
                    for proc, count in senders:
                        reply = read_probe(proc)
                        if type(reply.get("sent")) is not int or reply["sent"] != count:
                            raise RuntimeError("sender did not confirm all test frames")
            captured = {
                name: frame_list(read_probe(proc, timeout=duration + 5))
                for name, (proc, _) in receivers.items()
            }
    check_delivery(probes, captured, n_hosts)
    if ctrl.proc.poll() is not None:
        raise RuntimeError("controller exited during the L2 broadcast test")


def arp_command(host: RunningHost, command: list[str], action: str) -> bytes:
    result = host.exec(command, check=False, capture_output=True)
    if result.returncode:
        output = result.stdout.decode(errors="replace").strip()
        error = result.stderr.decode(errors="replace").strip()
        raise RuntimeError(f"ARP {action} failed on {host.name}: {output} {error}")
    return result.stdout


def check_arp(host: RunningHost, number: int, n_hosts: int) -> None:
    iface = next(iter(host.interfaces))
    output = arp_command(host, ["ip", "-j", "neigh", "show"], "read")
    try:
        entries = json.loads(output)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("ARP read returned invalid JSON") from exc
    if not isinstance(entries, list) or any(
        not isinstance(item, dict) for item in entries
    ):
        raise RuntimeError("ARP read must contain neighbour records")
    expected = {
        packets.host_ip(peer): host_mac(peer)
        for peer in range(1, n_hosts + 1)
        if peer != number
    }
    observed = {}
    for item in entries:
        if not isinstance(item.get("dst"), str):
            raise RuntimeError("ARP read contains an invalid destination address")
        if item.get("dst") not in expected:
            continue
        if item["dst"] in observed:
            raise RuntimeError("ARP read contains duplicate neighbour records")
        states = item.get("state")
        mac = item.get("lladdr")
        if (
            item.get("dev") != iface
            or not isinstance(mac, str)
            or not isinstance(states, list)
            or not states
            or any(
                state not in ("REACHABLE", "STALE", "DELAY", "PROBE")
                for state in states
            )
        ):
            raise RuntimeError("ARP neighbour is missing, invalid or not dynamic")
        observed[item["dst"]] = mac.lower()
    if observed != expected:
        raise RuntimeError(
            f"{host.name} did not resolve every peer to its configured MAC"
        )


def check_connectivity(net: Network, n_hosts: int) -> None:
    for number in range(1, n_hosts + 1):
        source = f"h{number}"
        for peer in range(1, n_hosts + 1):
            if (
                peer != number
                and net.ping(source, f"h{peer}", count=1, timeout=3) is not True
            ):
                raise RuntimeError(f"IPv4 ping failed: {source} -> h{peer}")
        # Read each source's neighbours before early entries can age out
        # during the remaining pings in a large topology.
        check_arp(net.host(source), number, n_hosts)


def run_test(net: Network, ctrl: Controller, n_hosts: int = 4) -> int:
    try:
        packets.validate_host_count(n_hosts)
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited before the L2 broadcast test")
        for number in range(1, n_hosts + 1):
            host = net.host(f"h{number}")
            iface = next(iter(host.interfaces))
            arp_command(host, ["ip", "neigh", "flush", "dev", iface], "flush")
        if n_hosts > 1:
            check_connectivity(net, n_hosts)
            pairs = n_hosts * (n_hosts - 1)
            print(f"*** Results: 0% dropped ({pairs}/{pairs} received)")
            print("ping drop ratio: 0.0%")
        else:
            print("pingall skipped: single-host topology")
        prefix = b"\x02" + uuid.uuid4().bytes[:3]
        probes = packets.make_probes(prefix, n_hosts)
        run_probes(net, ctrl, prefix, probes, n_hosts)
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited during the L2 broadcast test")
    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"FAILURE: {exc}")
        return 1
    copies = sum(len(item["receivers"]) for item in probes)
    dropped = sum(not item["receivers"] for item in probes)
    print(f"L2 probes: sent={len(probes)} delivered={copies} dropped={dropped}")
    print("SUCCESS: L2 unicast, flooding and dynamic ARP validated")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--p4info", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--controller", required=True)
    parser.add_argument("--n-hosts", type=int, default=4)
    parser.add_argument("--run-test", action="store_true")
    args = parser.parse_args()
    try:
        topo = build_topology(args.n_hosts)
    except ValueError as exc:
        parser.error(str(exc))

    with P4NetRuntime(topo, log_dir=HERE / "build" / "p4net") as runtime:
        ctrl = run_controller(
            runtime, args.controller, args.p4info, args.config, args.n_hosts
        )
        if not wait_controller_ready(ctrl):
            print("!!! controller did not reach ready state")
            sys.exit(2)
        rc = 0
        if args.run_test:
            rc = run_test(runtime.net, ctrl, args.n_hosts)
        else:
            runtime.run_cli()
    sys.exit(rc)


if __name__ == "__main__":
    main()
