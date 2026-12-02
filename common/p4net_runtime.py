"""Run P4Net topologies with the cases' external Go controllers."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import permutations
import os
from pathlib import Path
import signal
import subprocess
from tempfile import TemporaryDirectory

from p4net import Network
from p4net.network import NetworkError, RunningHost
from p4net.topo import Topology

from common.runtime import NetworkLifecycle, warn


@contextmanager
def _switch_path() -> Iterator[None]:
    override = os.environ.get("P4_SWITCH_PATH")
    if not override:
        yield
        return

    binary = Path(override).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError(f"P4_SWITCH_PATH is not an executable file: {binary}")
    # P4Net locates simple_switch_grpc on PATH. The override may have any name.
    original = os.environ.get("PATH")
    with TemporaryDirectory(prefix="p4-cases-switch-") as directory:
        (Path(directory) / "simple_switch_grpc").symlink_to(binary)
        os.environ["PATH"] = os.pathsep.join([directory, *os.get_exec_path()])
        try:
            yield
        finally:
            if original is None:
                del os.environ["PATH"]
            else:
                os.environ["PATH"] = original


class P4NetRuntime(NetworkLifecycle[Network]):
    def __init__(self, topo: Topology, *, log_dir: Path) -> None:
        super().__init__(Network(topo, external_controller=True, log_dir=log_dir))
        self._startup_signum: int | None = None

    def _startup_signal(self, signum, _frame) -> None:
        # Defer cleanup until startup finishes or rolls back.
        if self._startup_signum is None:
            self._startup_signum = signum

    def _start_network(self) -> None:
        try:
            # P4Net installs its signal handlers when starting on the main
            # thread. Start in a worker so the case keeps its own handlers.
            with _switch_path(), ThreadPoolExecutor(max_workers=1) as worker:
                worker.submit(super()._start_network).result()
        except BaseException:
            if self._startup_signum is None:
                raise
        finally:
            for signum in self._handlers:
                signal.signal(signum, self._interrupt)
        if self._startup_signum is not None:
            raise SystemExit(128 + self._startup_signum)

    def _stop_network(self) -> None:
        try:
            super()._stop_network()
        except NetworkError as exc:
            # BMv2 may still be exiting when P4Net removes the links.
            warn(f"!!! Retrying P4Net cleanup: {exc}\n")
            super()._stop_network()

    def run_cli(self) -> None:
        from p4net.cli.shell import P4NetShell

        P4NetShell(self.net, history_file=self.net.log_dir / "history").run()


def start_host_probe(
    host: RunningHost, argv: Sequence[str], *, stdin: int | None = None
) -> subprocess.Popen[str]:
    """Capture command output and exit status from a P4Net host namespace."""
    return subprocess.Popen(
        ["ip", "netns", "exec", host.namespace.name, *argv],
        stdin=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )


def check_pingall(net: Network, hosts: Iterable[str], *, timeout: float) -> int:
    """Require a successful IPv4 ping for every ordered pair of hosts."""
    expected = set(permutations(hosts, 2))
    replies = net.pingall(count=1, timeout=timeout)
    if not isinstance(replies, dict):
        raise RuntimeError(f"pingall returned invalid results: {replies!r}")
    reachable = sum(replies.get(pair) is True for pair in expected)
    if replies.keys() != expected or reachable != len(expected):
        raise RuntimeError(
            f"pingall reached {reachable}/{len(expected)} expected host pairs"
            f" and returned {len(replies)} results"
        )
    return reachable
