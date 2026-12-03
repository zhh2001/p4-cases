#!/usr/bin/env python3
"""Validate IPv6 LPM routing, complete frames and drops on P4Net."""

from __future__ import annotations

import argparse
from collections import Counter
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
from common.p4net_runtime import P4NetRuntime, start_host_probe  # noqa: E402
from common.runtime import Controller, info  # noqa: E402

packets = importlib.import_module("14_ipv6_lpm.packets")


def build_topology(*, interactive: bool = False) -> Topology:
    topo = Topology()
    switch = topo.add_switch("s1", device_id=1, grpc_port=9559, thrift_port=9090)
    for number, mac in packets.HOST_MACS.items():
        ip6 = f"{packets.HOST_ADDRESSES[number]}/64" if interactive else None
        host = topo.add_host(f"h{number}", mac=mac.hex(":"), ip6=ip6)
        topo.add_link(host, switch, port_b=number)
    return topo


def run_controller(
    runtime: P4NetRuntime, controller_bin: str, p4info: str, config: str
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
        ]
    )


def wait_ready(proc: Controller, timeout: float = 15.0) -> bool:
    return proc.wait_ready("ipv6 router ready", timeout)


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


def check_delivery(probes: list[dict], received: dict[str, list[bytes]]) -> None:
    if set(received) != {"h1", "h2", "h3"}:
        raise RuntimeError("capture replies must include all three hosts")
    for name, frames in received.items():
        expected = [
            packets.expected_frame(item["frame"], name)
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
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()


def run_probes(
    net: Network, ctrl: Controller, prefix: bytes, probes: list[dict]
) -> None:
    if ctrl.proc.poll() is not None:
        raise RuntimeError("controller exited before the IPv6 routing test")
    procs = []
    try:
        with tempfile.TemporaryDirectory(prefix="p4-ipv6-") as directory:
            receivers = {}
            for name in ("h1", "h2", "h3"):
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
                        "--ready",
                        str(ready),
                    ],
                )
                procs.append(proc)
                receivers[name] = (proc, ready)
            deadline = time.monotonic() + 2
            while not all(
                ready.exists() and ready.read_text() == "ready\n"
                for _, ready in receivers.values()
            ):
                if time.monotonic() >= deadline or any(
                    proc.poll() is not None for proc, _ in receivers.values()
                ):
                    raise RuntimeError("packet receivers did not become ready")
                time.sleep(0.02)
            senders = []
            for name in ("h1", "h2", "h3"):
                frames = [item["frame"] for item in probes if item["sender"] == name]
                if not frames:
                    continue
                manifest = Path(directory) / f"{name}.json"
                manifest.write_text(json.dumps([frame.hex() for frame in frames]))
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
                procs.append(proc)
                senders.append((proc, len(frames)))
            for proc, count in senders:
                reply = read_probe(proc)
                if type(reply.get("sent")) is not int or reply["sent"] != count:
                    raise RuntimeError("sender did not confirm all test frames")
            captured = {
                name: frame_list(read_probe(proc))
                for name, (proc, _) in receivers.items()
            }
        check_delivery(probes, captured)
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited during the IPv6 routing test")
    finally:
        for proc in procs:
            stop_probe(proc)


def run_test(net: Network, ctrl: Controller) -> int:
    try:
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited before the IPv6 routing test")
        prefix = b"\x02" + uuid.uuid4().bytes[:3]
        probes = packets.make_probes(prefix)
        run_probes(net, ctrl, prefix, probes)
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
        f"IPv6 probes: sent={len(probes)} forwarded={forwarded} dropped={len(probes)-forwarded}"
    )
    print("SUCCESS: IPv6 longest-prefix routing and complete frames validated")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--p4info", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--controller", required=True)
    parser.add_argument("--run-test", action="store_true")
    args = parser.parse_args()

    topology = build_topology(interactive=not args.run_test)
    with P4NetRuntime(topology, log_dir=HERE / "build" / "p4net") as runtime:
        ctrl = run_controller(runtime, args.controller, args.p4info, args.config)
        if not wait_ready(ctrl):
            print("!!! controller did not reach ready state")
            sys.exit(2)
        rc = 0
        if args.run_test:
            rc = run_test(runtime.net, ctrl)
        else:
            runtime.run_cli()
    sys.exit(rc)


if __name__ == "__main__":
    main()
