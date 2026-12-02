#!/usr/bin/env python3
"""Run three P4Net switches and verify per-hop INT records."""

from __future__ import annotations

import argparse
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

packets = importlib.import_module("06_int.packets")


HOSTS = [
    ("h1", "10.0.1.1/24", "00:00:0a:00:01:01"),
    ("h2", "10.0.2.2/24", "00:00:0a:00:02:02"),
    ("h3", "10.0.3.3/24", "00:00:0a:00:03:03"),
    ("h4", "10.0.3.4/24", "00:00:0a:00:03:04"),
]


def build_topology() -> Topology:
    topo = Topology()
    s1 = topo.add_switch("s1", device_id=1, grpc_port=9559, thrift_port=9090)
    s2 = topo.add_switch("s2", device_id=2, grpc_port=9560, thrift_port=9091)
    s3 = topo.add_switch("s3", device_id=3, grpc_port=9561, thrift_port=9092)
    for name, ip, mac in HOSTS:
        topo.add_host(name, ip=ip, mac=mac)
    topo.add_link("h1", s1, port_b=1)
    topo.add_link("h2", s2, port_b=1)
    topo.add_link("h3", s3, port_b=1)
    topo.add_link("h4", s3, port_b=2)
    topo.add_link(s1, s2, port_a=2, port_b=2)
    topo.add_link(s1, s3, port_a=3, port_b=3)
    return topo


def start_controllers(
    runtime: P4NetRuntime, ctrl_bin: str, p4info: str, config: str
) -> list[Controller]:
    """Spawn one controller per switch."""
    procs: list[Controller] = []
    for name, switch in runtime.net.switches.items():
        bmv2 = switch.bmv2
        info(
            f"*** Launching controller for {name} @ {bmv2.grpc_address} "
            f"(switch-id={bmv2.device_id})\n"
        )
        p = runtime.start_controller(
            [
                ctrl_bin,
                "-addr",
                bmv2.grpc_address,
                "-p4info",
                p4info,
                "-config",
                config,
                "-switch-id",
                str(bmv2.device_id),
            ],
            label=name,
        )
        procs.append(p)
    return procs


def wait_all_ready(procs: list[Controller], timeout: float = 20.0) -> bool:
    """Wait for all controllers within one shared deadline."""
    deadline = time.monotonic() + timeout
    return all(
        proc.wait_ready(f"{proc.label} ready", max(0, deadline - time.monotonic()))
        for proc in procs
    )


def populate_arp(net: Network) -> None:
    """Configure routes and static neighbours in each host namespace."""
    info("*** Configuring host routes and static ARP\n")
    for name, _ip, _mac in HOSTS:
        host = net.host(name)
        iface = next(iter(host.interfaces))
        commands = [["ip", "route", "replace", "default", "dev", iface]]
        for other, other_ip, other_mac in HOSTS:
            if other == name:
                continue
            target_ip = other_ip.split("/")[0]
            commands.append(
                [
                    "ip",
                    "neigh",
                    "replace",
                    target_ip,
                    "lladdr",
                    other_mac,
                    "nud",
                    "permanent",
                    "dev",
                    iface,
                ]
            )
        for command in commands:
            result = host.exec(command, check=False, capture_output=True)
            if result.returncode:
                output = result.stdout.decode(errors="replace").strip()
                error = result.stderr.decode(errors="replace").strip()
                raise RuntimeError(f"cannot configure {name}: {output} {error}")


def read_probe(proc: subprocess.Popen, timeout: float = 6) -> dict:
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


def check_delivery(probes: list[dict], received: dict[str, list[bytes]]) -> None:
    if set(received) != {"h1", "h2", "h3", "h4"}:
        raise RuntimeError("capture replies must include all four hosts")
    identities = {item["frame"][26:30]: item for item in probes}
    if len(identities) != len(probes):
        raise RuntimeError("test packets must have unique IPv4 sources")
    arrivals = {key: [] for key in identities}
    for host, frames in received.items():
        if not isinstance(frames, list):
            raise RuntimeError("capture replies must contain frame lists")
        for frame in frames:
            if (
                not isinstance(frame, bytes)
                or len(frame) < 30
                or frame[26:30] not in identities
            ):
                raise RuntimeError(
                    "capture contains an unrecognised or incomplete frame"
                )
            arrivals[frame[26:30]].append((host, frame))
    for identity, item in identities.items():
        actual = arrivals[identity]
        expected = 1 if item["allowed"] else 0
        if len(actual) != expected:
            raise RuntimeError(
                f"{item['name']} received {len(actual)} frames, expected {expected}"
            )
        if actual:
            host, frame = actual[0]
            if host != item["receiver"]:
                raise RuntimeError(f"{item['name']} arrived at the wrong host")
            packets.check_forwarded(item["frame"], frame, item["path"])
        print(f"{item['name']}: received={len(actual)}, expected={expected}")


def run_test(net: Network, controllers: list[Controller]) -> int:
    procs = []
    try:
        if any(ctrl.proc.poll() is not None for ctrl in controllers):
            raise RuntimeError("controller exited before the INT test")
        prefix = bytes((198, 18)) + uuid.uuid4().bytes[:1]
        probes = packets.make_probes(prefix)
        with tempfile.TemporaryDirectory(prefix="p4-int-") as directory:
            receivers = {}
            for name, _, _ in HOSTS:
                host = net.host(name)
                ready = Path(directory) / f"{name}-ready"
                proc = start_host_probe(
                    host,
                    [
                        sys.executable,
                        f"{HERE}/test_receive.py",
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
            deadline = time.monotonic() + 3
            while not all(
                ready.exists() and ready.read_text() == "ready\n"
                for _, ready in receivers.values()
            ):
                if time.monotonic() >= deadline or any(
                    proc.poll() is not None for proc, _ in receivers.values()
                ):
                    raise RuntimeError("packet receivers did not become ready")
                time.sleep(0.02)
            for name, _, _ in HOSTS:
                sent = [item["frame"] for item in probes if item["sender"] == name]
                manifest = Path(directory) / f"{name}.json"
                manifest.write_text(json.dumps([frame.hex() for frame in sent]))
                host = net.host(name)
                proc = start_host_probe(
                    host,
                    [
                        sys.executable,
                        f"{HERE}/test_send.py",
                        "--iface",
                        next(iter(host.interfaces)),
                        "--frames",
                        str(manifest),
                    ],
                )
                procs.append(proc)
                reply = read_probe(proc)
                if type(reply.get("sent")) is not int or reply["sent"] != len(sent):
                    raise RuntimeError("sender did not confirm all test frames")
            captured = {
                name: frame_list(read_probe(proc))
                for name, (proc, _) in receivers.items()
            }
        check_delivery(probes, captured)
        if any(ctrl.proc.poll() is not None for ctrl in controllers):
            raise RuntimeError("controller exited during the INT test")
    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"FAILURE: {exc}")
        return 1
    finally:
        for proc in procs:
            stop_probe(proc)
    print(
        f"SUCCESS: {len(probes)} INT and IPv4 cases preserve complete packets and expected paths"
    )
    return 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--p4info", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--controller", required=True)
    parser.add_argument("--run-test", action="store_true")
    args = parser.parse_args()

    with P4NetRuntime(build_topology(), log_dir=HERE / "build" / "p4net") as runtime:
        net = runtime.net
        populate_arp(net)

        controllers = start_controllers(
            runtime,
            args.controller,
            args.p4info,
            args.config,
        )
        if not wait_all_ready(controllers):
            print("!!! at least one controller failed to become ready")
            sys.exit(2)

        rc = run_test(net, controllers) if args.run_test else 0
        if not args.run_test:
            runtime.run_cli()

    sys.exit(rc)


if __name__ == "__main__":
    main()
