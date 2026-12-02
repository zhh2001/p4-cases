#!/usr/bin/env python3
"""Validate two-port forwarding, complete frames and probe lifecycles."""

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

packets = importlib.import_module("02_repeater.packets")


def build_topology() -> Topology:
    topo = Topology()
    sw = topo.add_switch("s1", device_id=1, grpc_port=9559, thrift_port=9090)
    h1 = topo.add_host("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
    h2 = topo.add_host("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
    topo.add_link(h1, sw, port_b=1)
    topo.add_link(h2, sw, port_b=2)
    return topo


def run_controller(
    runtime: P4NetRuntime, controller_bin: str, p4info: str, config: str
) -> Controller:
    info("*** Launching Go controller to push pipeline\n")
    return runtime.start_controller(
        [
            controller_bin,
            "-addr",
            runtime.net.switch("s1").bmv2.grpc_address,
            "-p4info",
            p4info,
            "-config",
            config,
        ],
    )


def wait_controller_ready(proc: Controller, timeout: float = 10.0) -> bool:
    return proc.wait_ready("repeater ready", timeout)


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
    if set(received) != {"h1", "h2"}:
        raise RuntimeError("capture replies must include every host")
    for name, frames in received.items():
        expected = [item["frame"] for item in probes if item["receiver"] == name]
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
    net: Network, ctrl: Controller, prefix: bytes, probes: list[dict]
) -> None:
    if ctrl.proc.poll() is not None:
        raise RuntimeError("controller exited before the repeater test")
    duration = 2
    names = ("h1", "h2")
    procs = []
    try:
        with tempfile.TemporaryDirectory(prefix="p4-repeater-") as directory:
            receivers = {}
            for name in names:
                host = net.host(name)
                ready = Path(directory) / f"{name}-ready"
                proc = start_host_probe(
                    host,
                    [
                        sys.executable,
                        f"{HERE}/test.py",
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
            for name in names:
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
                        f"{HERE}/test.py",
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
                name: frame_list(read_probe(proc, timeout=duration + 5))
                for name, (proc, _) in receivers.items()
            }
        check_delivery(probes, captured)
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited during the repeater test")
    finally:
        for proc in procs:
            stop_probe(proc)


def run_test(net: Network, ctrl: Controller) -> int:
    try:
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited before the repeater test")
        prefix = b"\x02" + uuid.uuid4().bytes[:3]
        probes = packets.make_probes(prefix)
        run_probes(net, ctrl, prefix, probes)
        results = net.pingall(count=1, timeout=2)
        if (
            not isinstance(results, dict)
            or set(results) != {("h1", "h2"), ("h2", "h1")}
            or any(reply is not True for reply in results.values())
        ):
            raise RuntimeError(
                f"pingall failed bidirectional IPv4 connectivity: {results}"
            )
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited during the repeater test")
    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"FAILURE: {exc}")
        return 1
    print(f"Repeater probes: sent={len(probes)} received={len(probes)}")
    print("ping drop ratio: 0.0%")
    print("SUCCESS: bidirectional repeater forwarding and complete frames validated")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--p4info", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--controller", required=True)
    parser.add_argument("--run-test", action="store_true")
    args = parser.parse_args()

    with P4NetRuntime(build_topology(), log_dir=HERE / "build" / "p4net") as runtime:
        ctrl = run_controller(runtime, args.controller, args.p4info, args.config)
        if not wait_controller_ready(ctrl):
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
