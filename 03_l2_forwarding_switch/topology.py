#!/usr/bin/env python3
"""Validate static L2 forwarding, complete frames and explicit drops."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

from p4net import Network
from p4net.topo import Topology

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common.p4net_runtime import (
    P4NetRuntime,
    check_pingall,
    start_host_probe,
)  # noqa: E402
from common.runtime import Controller, info  # noqa: E402

packets = importlib.import_module("03_l2_forwarding_switch.packets")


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


def populate_arp(net: Network, n_hosts: int) -> None:
    """Install checked permanent neighbours with one batch per host."""
    packets.validate_host_count(n_hosts)
    if n_hosts == 1:
        return
    info("*** Populating static ARP tables\n")
    for number in range(1, n_hosts + 1):
        host = net.host(f"h{number}")
        iface = next(iter(host.interfaces))
        commands = "".join(
            f"neigh replace {packets.host_ip(peer)} lladdr {host_mac(peer)} nud permanent dev {iface}\n"
            for peer in range(1, n_hosts + 1)
            if peer != number
        )
        proc = start_host_probe(host, ["ip", "-batch", "-"], stdin=subprocess.PIPE)
        try:
            output, error = proc.communicate(input=commands, timeout=5)
            if proc.returncode:
                raise RuntimeError(
                    f"static ARP batch failed: {output.strip()} {error.strip()}"
                )
        finally:
            stop_probe(proc)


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
    return proc.wait_ready("l2-forward ready", timeout)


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
        expected = [
            item["frame"]
            for item in probes
            if item["allowed"] and item["receiver"] == name
        ]
        if (
            not isinstance(frames, list)
            or any(not isinstance(frame, bytes) for frame in frames)
            or Counter(frames) != Counter(expected)
        ):
            raise RuntimeError(
                f"{name} did not receive exactly the expected complete frames"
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
        raise RuntimeError("controller exited before the L2 forwarding test")
    packets.validate_host_count(n_hosts)
    duration = 2 + 0.2 * max(0, n_hosts - 4)
    names = [f"h{number}" for number in range(1, n_hosts + 1)]
    batch_size = 4
    with tempfile.TemporaryDirectory(prefix="p4-static-l2-") as directory:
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
            # Keep all receivers open to detect unexpected copies without
            # keeping a pipe open for every sender throughout the test.
            for offset in range(0, n_hosts, batch_size):
                with ExitStack() as sender_procs:
                    senders = []
                    for name in names[offset : offset + batch_size]:
                        frames = [
                            item["frame"] for item in probes if item["sender"] == name
                        ]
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
        raise RuntimeError("controller exited during the L2 forwarding test")


def run_test(net: Network, ctrl: Controller, n_hosts: int = 4) -> int:
    try:
        packets.validate_host_count(n_hosts)
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited before the L2 forwarding test")
        prefix = b"\x02" + uuid.uuid4().bytes[:3]
        probes = packets.make_probes(prefix, n_hosts)
        run_probes(net, ctrl, prefix, probes, n_hosts)
        if n_hosts > 1:
            pairs = check_pingall(
                net, (f"h{number}" for number in range(1, n_hosts + 1)), timeout=2
            )
            print(f"*** Results: 0% dropped ({pairs}/{pairs} received)")
            print("ping drop ratio: 0.0%")
        else:
            print("pingall skipped: single-host topology")
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited during the L2 forwarding test")
    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"FAILURE: {exc}")
        return 1
    forwarded = sum(item["allowed"] for item in probes)
    print(
        f"L2 probes: sent={len(probes)} forwarded={forwarded} dropped={len(probes)-forwarded}"
    )
    print("SUCCESS: static L2 forwarding and complete frames validated")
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
        net = runtime.net
        populate_arp(net, args.n_hosts)
        ctrl = run_controller(
            runtime, args.controller, args.p4info, args.config, args.n_hosts
        )
        if not wait_controller_ready(ctrl):
            print("!!! controller did not reach ready state")
            sys.exit(2)
        rc = 0
        if args.run_test:
            rc = run_test(net, ctrl, args.n_hosts)
        else:
            runtime.run_cli()
    sys.exit(rc)


if __name__ == "__main__":
    main()
