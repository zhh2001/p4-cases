#!/usr/bin/env python3
"""P4Net topology for the L2 learning switch with Digest.

The test checks unknown-destination flooding, reads back learned MAC
entries and observes learned unicast delivery on every host port.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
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


def host_ip(n: int) -> str:
    return f"10.0.0.{n}/24"


def host_mac(n: int) -> str:
    return f"00:00:00:00:00:{n:02x}"


def build_topology(n_hosts: int = 4) -> Topology:
    if type(n_hosts) is not int or not 2 <= n_hosts <= 254:
        raise ValueError("--n-hosts must be between 2 and 254")
    topo = Topology()
    switch = topo.add_switch("s1", device_id=1, grpc_port=9559, thrift_port=9090)
    for port in range(1, n_hosts + 1):
        host = topo.add_host(f"h{port}", ip=host_ip(port), mac=host_mac(port))
        topo.add_link(host, switch, port_b=port)
    return topo


def run_controller(
    runtime: P4NetRuntime, controller_bin: str, p4info: str, config: str, ports: int
) -> Controller:
    info("*** Launching Go controller (digest learner)\n")
    return runtime.start_controller(
        [
            controller_bin,
            "-addr",
            runtime.net.switch("s1").bmv2.grpc_address,
            "-p4info",
            p4info,
            "-config",
            config,
            "-ports",
            str(ports),
        ],
    )


def wait_controller_ready(proc: Controller, timeout: float = 15.0) -> bool:
    return proc.wait_ready("learning-switch ready", timeout)


def drain_controller(proc: Controller, seconds: float) -> None:
    """Allow a bounded grace window for controller output."""
    for _line in proc.lines_for(seconds):
        pass


def parse_learning_table(output: str, source: bool) -> dict[str, int | None]:
    """Read explicit entries and reject unsuccessful or malformed CLI output."""
    if "TABLE ENTRIES" not in output or "Dumping default entry" not in output:
        raise RuntimeError("incomplete learning-table dump")
    if re.search(r"\b(?:Error|Exception|Traceback)\b", output):
        raise RuntimeError(f"learning-table read failed: {output.strip()}")
    entries: dict[str, int | None] = {}
    field = "srcAddr" if source else "dstAddr"
    for block in re.findall(
        r"Dumping entry .*?(?=Dumping entry |Dumping default entry)", output, re.S
    ):
        key = re.search(
            rf"(?:hdr\.)?ethernet\.{field}\s*:\s*EXACT\s+([0-9a-fA-F]+)", block
        )
        action = re.search(r"Action entry:[ \t]*(\S+)[ \t]*-[ \t]*([^\n]*)", block)
        if key is None or len(key[1]) != 12 or action is None:
            raise RuntimeError("malformed learning-table entry")
        mac = bytes.fromhex(key[1]).hex(":")
        if mac in entries:
            raise RuntimeError(f"duplicate learning-table entry for {mac}")
        if source:
            if action[1] != "NoAction" or action[2].strip():
                raise RuntimeError(f"unexpected smac action for {mac}")
            entries[mac] = None
        else:
            if action[1] != "MyIngress.forward" or not re.fullmatch(
                r"(?:[0-9a-fA-F]{2}|[0-9a-fA-F]{4})", action[2].strip()
            ):
                raise RuntimeError(f"unexpected dmac action for {mac}")
            port = int(action[2], 16)
            if not 1 <= port <= 511:
                raise RuntimeError(f"invalid dmac port for {mac}")
            entries[mac] = port
    return entries


def read_learning_tables(thrift_port: int, timeout: float = 3) -> tuple[dict, dict]:
    tables = []
    deadline = time.monotonic() + timeout
    for table in ("smac", "dmac"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("learning-table read timed out")
        result = subprocess.run(
            ["simple_switch_CLI", "--thrift-port", str(thrift_port)],
            input=f"table_dump MyIngress.{table}\n",
            capture_output=True,
            text=True,
            timeout=remaining,
        )
        if result.returncode:
            raise RuntimeError(f"{table} read failed: {result.stdout}{result.stderr}")
        tables.append(parse_learning_table(result.stdout, source=table == "smac"))
    return tables[0], tables[1]


def wait_learning(net: Network, timeout: float = 5.0) -> None:
    expected = {host_mac(port): port for port in range(1, len(net.hosts) + 1)}
    thrift_port = net.switch("s1").bmv2.thrift_port
    deadline = time.monotonic() + timeout
    smac, dmac = {}, {}
    while (remaining := deadline - time.monotonic()) > 0:
        smac, dmac = read_learning_tables(thrift_port, min(3, remaining))
        if all(mac in smac and dmac.get(mac) == port for mac, port in expected.items()):
            print(
                f"Learned tables: {len(expected)} host MACs mapped to their ingress ports"
            )
            return
        time.sleep(min(0.05, max(0, deadline - time.monotonic())))
    missing = {
        mac: port
        for mac, port in expected.items()
        if mac not in smac or dmac.get(mac) != port
    }
    raise RuntimeError(f"host MAC learning did not complete: {missing}")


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


def read_probe(proc: subprocess.Popen, timeout: float = 5) -> dict:
    output, error = proc.communicate(timeout=timeout)
    if proc.returncode:
        raise RuntimeError(f"packet probe failed: {output.strip()} {error.strip()}")
    try:
        data = json.loads(output)
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f"packet probe returned invalid JSON: {output!r}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("packet probe reply must be an object")
    return data


def check_delivery(
    packets: dict[str, list], src: str, dst: str, expected: set[str], count: int
) -> None:
    if not expected.issubset(packets):
        raise RuntimeError("missing capture results for a destination host")
    for host, received in packets.items():
        if not isinstance(received, list):
            raise RuntimeError(f"invalid packet list from {host}")
        wanted = list(range(count)) if host in expected else []
        for packet in received:
            if (
                not isinstance(packet, dict)
                or packet.get("src") != src
                or packet.get("dst") != dst
            ):
                raise RuntimeError(f"unexpected Ethernet header received by {host}")
            if type(packet.get("sequence")) is not int:
                raise RuntimeError(f"invalid packet sequence received by {host}")
        if sorted(packet.get("sequence") for packet in received) != wanted:
            raise RuntimeError(f"unexpected delivery to {host}: {received}")


def probe_forwarding(
    net: Network, sender_name: str, dst: str, expected: set[str]
) -> None:
    """Require successful capture on every host, including zero-packet ports."""
    sender = net.host(sender_name)
    src = sender.descriptor.mac
    if src is None:
        raise RuntimeError(f"{sender_name} has no configured MAC address")
    token = uuid.uuid4().hex
    count = 3
    startup_slack = 0.05 * max(0, len(net.hosts) - 4)
    capture_seconds = 3 + 2 * startup_slack
    procs = []
    with tempfile.TemporaryDirectory(prefix="p4-learning-") as directory:
        captures = {}
        try:
            for host in net.hosts.values():
                ready = Path(directory) / host.name
                proc = start_host_probe(
                    host,
                    [
                        sys.executable,
                        f"{HERE}/test.py",
                        "receive",
                        "--iface",
                        next(iter(host.interfaces)),
                        "--token",
                        token,
                        "--ready",
                        str(ready),
                        "--seconds",
                        str(capture_seconds),
                    ],
                )
                procs.append(proc)
                captures[host.name] = (proc, ready)
            deadline = time.monotonic() + 3 + startup_slack
            while not all(
                ready.exists() and ready.read_text() == "ready\n"
                for _, ready in captures.values()
            ):
                if time.monotonic() >= deadline or any(
                    proc.poll() is not None for proc, _ in captures.values()
                ):
                    raise RuntimeError("packet receivers did not become ready")
                time.sleep(0.02)
            tx = start_host_probe(
                sender,
                [
                    sys.executable,
                    f"{HERE}/test.py",
                    "send",
                    "--iface",
                    next(iter(sender.interfaces)),
                    "--src",
                    src,
                    "--dst",
                    dst,
                    "--token",
                    token,
                    "--count",
                    str(count),
                ],
            )
            procs.append(tx)
            sent = read_probe(tx).get("sent")
            if type(sent) is not int or sent != count:
                raise RuntimeError("packet sender did not confirm all frames")
            packets = {
                name: read_probe(proc, timeout=capture_seconds + 2).get("packets")
                for name, (proc, _) in captures.items()
            }
            check_delivery(packets, src.lower(), dst.lower(), expected, count)
            print(
                f"Delivery {sender_name} -> {dst}: "
                + ", ".join(f"{name}={len(frames)}" for name, frames in packets.items())
            )
        finally:
            for proc in procs:
                stop_probe(proc)


def check_connectivity(net: Network) -> None:
    pairs = check_pingall(net, net.hosts, timeout=3)
    print(f"*** Results: 0% dropped ({pairs}/{pairs} received)")


def run_test(net: Network, ctrl: Controller) -> int:
    try:
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited before the learning test")
        info("*** Checking unknown-destination flooding\n")
        probe_forwarding(
            net,
            "h1",
            "02:ff:ff:ff:ff:fe",
            set(net.hosts) - {"h1"},
        )
        info("*** Running pingall to learn host MACs\n")
        check_connectivity(net)
        wait_learning(net)
        info("*** Running pingall with learned destinations\n")
        check_connectivity(net)
        info("*** Checking learned unicast without flooding\n")
        probe_forwarding(net, "h1", host_mac(2), {"h2"})
        probe_forwarding(net, "h2", host_mac(1), {"h1"})
        drain_controller(ctrl, 0.1)
        if ctrl.proc.poll() is not None:
            raise RuntimeError("controller exited during the learning test")
    except (
        RuntimeError,
        OSError,
        subprocess.TimeoutExpired,
        ValueError,
        TypeError,
    ) as exc:
        print(f"FAILURE: {exc}")
        return 1
    print("SUCCESS: host MACs learned and unicast delivered without flooding")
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
            rc = run_test(runtime.net, ctrl)
        else:
            runtime.run_cli()

    sys.exit(rc)


if __name__ == "__main__":
    main()
