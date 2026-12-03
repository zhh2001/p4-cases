"""Exercise the case launch scripts without compiling P4 or creating a network."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "common/run_helpers.sh"


class RunHelpersTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.repo = self.directory / "repo"
        (self.repo / "common").mkdir(parents=True)
        # The isolated fixture needs no real network or elevated privileges.
        (self.repo / "common/run_helpers.sh").write_text(
            HELPERS.read_text() + "\nrequire_root() { :; }\n"
        )
        python = self.repo / "venv/bin/python"
        python.parent.mkdir(parents=True)
        python.symlink_to(sys.executable)
        commands = self.directory / "commands"
        commands.mkdir()
        compiler = commands / "p4c"
        compiler.write_text(
            f"#!{sys.executable}\n"
            "from pathlib import Path\nimport sys\n"
            "args = sys.argv[1:]\n"
            "source = Path(args[-1])\n"
            "info = Path(args[args.index('--p4runtime-files') + 1])\n"
            "config = Path(args[args.index('-o') + 1]) / (source.stem + '.json')\n"
            "info.write_text(source.read_text())\n"
            "config.write_text(source.read_text())\n"
        )
        compiler.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{commands}:{os.environ['PATH']}")
        self.env.pop("BUILD_DIR", None)
        self.env.pop("P4NET_PYTHON", None)

    def write_case(self, code, name="07_meter", stem="indirect_meter"):
        directory = self.repo / name
        directory.mkdir(exist_ok=True)
        (directory / "run.sh").write_text((ROOT / name / "run.sh").read_text())
        (directory / f"{stem}.p4").write_text("pipeline")
        (directory / "topology.py").write_text(code)
        return directory

    def command(self, directory, *options):
        return [
            "bash",
            "-c",
            'go() { : > "$3"; }; export -f go; exec bash "$@"',
            "test",
            str(directory / "run.sh"),
            *options,
        ]

    def test_topology_exit_code_is_preserved(self):
        for status in (0, 7):
            with self.subTest(status=status):
                case = self.write_case(f"raise SystemExit({status})\n")
                result = subprocess.run(
                    self.command(case), env=self.env, capture_output=True, timeout=5
                )
                self.assertEqual(result.returncode, status)

    def test_cli_stdin_reaches_topology(self):
        case = self.write_case("print(input())\n")
        result = subprocess.run(
            self.command(case, "cli"),
            env=self.env,
            input="nodes\n",
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "nodes")

    def test_meter_and_counter_runs_use_fresh_matching_artifacts(self):
        code = (
            "from pathlib import Path\nimport sys\n"
            "args = sys.argv[1:]\n"
            "info = Path(args[args.index('--p4info') + 1])\n"
            "config = Path(args[args.index('--config') + 1])\n"
            "assert info.read_text() == config.read_text()\n"
            "print(config.name + ':' + config.read_text())\n"
        )
        for name, stem, options in (
            ("07_meter", "indirect_meter", []),
            ("08_counter", "indirect_counter", []),
            ("08_counter", "direct_counter", ["test", "direct"]),
        ):
            with self.subTest(case=name, stem=stem):
                case = self.write_case(code, name, stem)
                (case / "build").mkdir(exist_ok=True)
                stale = case / "build/main.json"
                stale.write_text("stale pipeline")
                for content in ("first pipeline", "second pipeline"):
                    (case / f"{stem}.p4").write_text(content)
                    result = subprocess.run(
                        self.command(case, *options),
                        env=self.env,
                        text=True,
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), f"{stem}.json:{content}")
                    self.assertEqual(stale.read_text(), "stale pipeline")

    def test_shutdown_signals_stop_only_owned_topology(self):
        sentinel = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)", "simple_switch_grpc"]
        )
        self.addCleanup(sentinel.wait)
        self.addCleanup(sentinel.terminate)
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(signum=signum):
                ready = self.directory / f"ready-{signum}"
                cleaned = self.directory / f"cleaned-{signum}"
                code = textwrap.dedent(
                    f"""\
                    import os, signal, sys, time
                    from pathlib import Path

                    sys.path.insert(0, {str(ROOT)!r})
                    from common.runtime import NetworkLifecycle

                    class Network:
                        def start(self):
                            pass

                        def stop(self):
                            Path({str(cleaned)!r}).write_text('stopped')

                    signal.signal(signal.SIGHUP, signal.SIG_DFL)
                    with NetworkLifecycle(Network()) as runtime:
                        controller = runtime.start_controller([
                            sys.executable, '-c', 'import time; time.sleep(60)',
                        ])
                        Path({str(ready)!r}).write_text(
                            str(os.getpid()) + ' ' + str(controller.proc.pid)
                        )
                        time.sleep(60)
                    """
                )
                case = self.write_case(code)
                process = subprocess.Popen(
                    self.command(case),
                    env=self.env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                controller_pid = None
                try:
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and (
                        not ready.exists() or not ready.stat().st_size
                    ):
                        time.sleep(0.02)
                    self.assertTrue(ready.exists() and ready.stat().st_size)
                    topology_pid, controller_pid = map(int, ready.read_text().split())
                    self.assertEqual(topology_pid, process.pid)
                    process.send_signal(signum)
                    self.assertEqual(process.wait(timeout=5), 128 + signum)
                    self.assertTrue(cleaned.exists())
                    with self.assertRaises(ProcessLookupError):
                        os.kill(controller_pid, 0)
                    self.assertIsNone(sentinel.poll())
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                    if controller_pid is not None:
                        try:
                            os.killpg(controller_pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass


if __name__ == "__main__":
    unittest.main()
