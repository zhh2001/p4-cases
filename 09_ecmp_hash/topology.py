#!/usr/bin/env python3
"""P4Net topology for Case 09: ECMP hash.

One switch, three hosts. Validate TCP and UDP flow affinity, direct
routes, fragment affinity, IPv4 options, full packet contents and drops.
"""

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

packets = importlib.import_module("09_ecmp_hash.packets")


def host_ip(n: int) -> str:
    return f"10.0.0.{n}/24"


def host_mac(n: int) -> str:
    return f"00:00:00:00:00:{n:02d}"


def build_topology() -> Topology:
    topo = Topology()
    switch = topo.add_switch("s1", device_id=1, grpc_port=9559, thrift_port=9090)
    for i in range(1, 4):
        host = topo.add_host(f"h{i}", ip=host_ip(i), mac=host_mac(i))
        topo.add_link(host, switch, port_b=i)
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
        ],
    )


def wait_ready(proc: Controller, timeout: float = 15.0) -> bool:
    return proc.wait_ready("ecmp ready", timeout)


def populate_arp(net: Network) -> None:
    for i in range(1, 4):
        host = net.host(f"h{i}")
        iface = next(iter(host.interfaces))
        for j in range(1, 4):
            if j == i:
                continue
            result = host.exec(
                [
                    "ip",
                    "neigh",
                    "replace",
                    host_ip(j).split("/", 1)[0],
                    "lladdr",
                    host_mac(j),
                    "nud",
                    "permanent",
                    "dev",
                    iface,
                ],
                check=False,
                capture_output=True,
            )
            if result.returncode:
                output = result.stdout.decode(errors="replace").strip()
                error = result.stderr.decode(errors="replace").strip()
                raise RuntimeError(f"cannot configure h{i}: {output} {error}")


def read_probe(proc: subprocess.Popen, timeout: float = 7) -> dict:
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
    if set(received) != {"h1", "h2", "h3"}:
        raise RuntimeError("capture replies must include all three hosts")
    identities = {packets.identity(item["frame"]): item for item in probes}
    if len(identities) != len(probes):
        raise RuntimeError("test packets must have unique identities")
    arrivals = {key: [] for key in identities}
    for host, frames in received.items():
        if not isinstance(frames, list):
            raise RuntimeError("capture replies must contain frame lists")
        for frame in frames:
            key = packets.identity(frame)
            if key not in identities:
                raise RuntimeError("capture contains an unrecognised frame")
            arrivals[key].append((host, frame))
    distribution = {protocol: {"h2": 0, "h3": 0} for protocol in (17, 6)}
    for key, item in identities.items():
        actual = arrivals[key]
        expected = 1 if item["allowed"] else 0
        if len(actual) != expected:
            raise RuntimeError(
                f"{item['name']} received {len(actual)} frames, expected {expected}"
            )
        if actual:
            host, frame = actual[0]
            if host != item["receiver"]:
                raise RuntimeError(
                    f"{item['name']} arrived at the wrong ECMP or direct host"
                )
            packets.check_forwarded(item["frame"], frame, host)
            for protocol, counts in distribution.items():
                if item["name"].startswith(f"ecmp-{protocol}-"):
                    counts[host] += 1
    for protocol, counts in distribution.items():
        if sum(counts.values()):
            if not all(counts.values()):
                raise RuntimeError(f"protocol {protocol} did not use both ECMP members")
            print(f"protocol={protocol}: h2={counts['h2']} h3={counts['h3']}")


def run_test(net: Network, controller: Controller, n_flows: int = 20) -> int:
    procs = []
    try:
        if controller.proc.poll() is not None:
            raise RuntimeError("controller exited before the ECMP test")
        prefix = bytes((198, 18)) + uuid.uuid4().bytes[:1]
        probes = packets.make_probes(prefix, n_flows)
        with tempfile.TemporaryDirectory(prefix="p4-ecmp-") as directory:
            receivers = {}
            for number in (1, 2, 3):
                name = f"h{number}"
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
            for number in (1, 2, 3):
                name = f"h{number}"
                sent = [item["frame"] for item in probes if item["sender"] == name]
                manifest = Path(directory) / f"{name}.json"
                manifest.write_text(json.dumps([frame.hex() for frame in sent]))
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
                reply = read_probe(proc)
                if type(reply.get("sent")) is not int or reply["sent"] != len(sent):
                    raise RuntimeError("sender did not confirm all test frames")
            captured = {
                name: frame_list(read_probe(proc))
                for name, (proc, _) in receivers.items()
            }
        check_delivery(probes, captured)
        if controller.proc.poll() is not None:
            raise RuntimeError("controller exited during the ECMP test")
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
        f"SUCCESS: {len(probes)} ECMP and IPv4 packets follow expected paths and contents"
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

        ctrl = run_controller(runtime, args.controller, args.p4info, args.config)
        if not wait_ready(ctrl):
            print("!!! controller did not reach ready state")
            sys.exit(2)

        rc = 0
        if args.run_test:
            rc = run_test(net, ctrl)
        else:
            runtime.run_cli()

    sys.exit(rc)


if __name__ == "__main__":
    main()
