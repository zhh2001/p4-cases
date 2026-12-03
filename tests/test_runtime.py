"""Exercise controller deadlines and cleanup using real subprocesses."""

import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from p4net.network import NetworkError

from common.p4net_runtime import P4NetRuntime
from common.runtime import Controller, NetworkLifecycle, stop_process


class ControllerTests(unittest.TestCase):
    def setUp(self):
        quiet = patch("common.runtime.info")
        quiet.start()
        self.addCleanup(quiet.stop)

    def controller(self, script, **kwargs):
        controller = Controller([sys.executable, "-u", "-c", script], **kwargs)
        self.addCleanup(controller.close)
        return controller

    def test_silent_controller_obeys_deadline(self):
        controller = self.controller("import time; time.sleep(60)")
        started = time.monotonic()
        self.assertFalse(controller.wait_ready("ready", timeout=0.1))
        self.assertLess(time.monotonic() - started, 0.6)
        self.assertIsNone(controller.proc.poll())

    def test_partial_line_does_not_block_deadline(self):
        controller = self.controller(
            "import time; print('ready', end='', flush=True); time.sleep(60)"
        )
        started = time.monotonic()
        self.assertFalse(controller.wait_ready("ready", timeout=0.1))
        self.assertLess(time.monotonic() - started, 0.6)

    def test_stderr_blank_lines_and_final_unterminated_line(self):
        controller = self.controller(
            "import sys; print(); print('ready', file=sys.stderr); "
            "print('last', end='', flush=True)"
        )
        self.assertEqual(controller.readline(2), "")
        self.assertTrue(controller.wait_ready("ready", timeout=2))
        self.assertEqual(list(controller.lines_for(2)), ["last"])

    def test_early_exit_returns_without_waiting_for_timeout(self):
        controller = self.controller("raise SystemExit(7)")
        started = time.monotonic()
        self.assertFalse(controller.wait_ready("ready", timeout=5))
        self.assertEqual(controller.proc.wait(timeout=2), 7)
        self.assertLess(time.monotonic() - started, 1)

    def test_output_is_consumed_after_readiness(self):
        controller = self.controller(
            "import time; print('ready', flush=True); time.sleep(0.2); "
            "[print('x'*100) for _ in range(10000)]"
        )
        self.assertTrue(controller.wait_ready("ready", timeout=2))
        # More than a pipe's capacity must not stall a controller in CLI mode.
        self.assertEqual(controller.proc.wait(timeout=3), 0)
        controller._reader.join(timeout=1)
        with self.assertRaisesRegex(RuntimeError, "unread output exceeded"):
            controller.readline(0.1)

    def test_interactive_commands_and_close_are_supported(self):
        controller = self.controller(
            "import sys; print('ready', flush=True); "
            "\nfor line in sys.stdin:\n"
            " if line.strip() == 'quit': break\n"
            " print(line.strip() + '-done', flush=True)\n",
            interactive=True,
        )
        self.assertTrue(controller.wait_ready("ready", timeout=2))
        controller.send("dump")
        self.assertEqual(controller.readline(2), "dump-done")
        controller.close()
        controller.close()
        self.assertIsNotNone(controller.proc.returncode)
        self.assertFalse(controller._reader.is_alive())
        self.assertTrue(controller.proc.stdout.closed)
        self.assertTrue(controller.proc.stdin.closed)

    def test_close_after_child_closed_stdin(self):
        controller = self.controller("raise SystemExit(0)", interactive=True)
        controller.proc.wait(timeout=2)
        controller.close()
        self.assertTrue(controller.proc.stdout.closed)

    def test_force_stop_reaps_a_process_ignoring_term(self):
        controller = self.controller(
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "print('ready', flush=True); time.sleep(60)"
        )
        self.assertTrue(controller.wait_ready("ready", timeout=2))
        with patch("common.runtime.warn"):
            stop_process(controller.proc, timeout=0.1)
        self.assertEqual(controller.proc.returncode, -signal.SIGKILL)

    def test_thread_start_failure_stops_child(self):
        children = []

        real_spawn = subprocess.Popen

        def tracked_spawn(*args, **kwargs):
            child = real_spawn(*args, **kwargs)
            children.append(child)
            return child

        with patch("common.runtime.threading.Thread.start", side_effect=RuntimeError):
            with patch("common.runtime.subprocess.Popen", side_effect=tracked_spawn):
                with self.assertRaises(RuntimeError):
                    Controller([sys.executable, "-c", "import time; time.sleep(60)"])
                self.assertIsNotNone(children[0].returncode)


class NetworkLifecycleTests(unittest.TestCase):
    def setUp(self):
        previous = signal.signal(signal.SIGHUP, signal.SIG_DFL)
        self.addCleanup(signal.signal, signal.SIGHUP, previous)
        self.handlers = {
            signum: signal.getsignal(signum)
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        }
        self.network = Mock(spec_set=["start", "stop"])
        self.addCleanup(self.assert_handlers_restored)

    def assert_handlers_restored(self):
        for signum, handler in self.handlers.items():
            self.assertEqual(signal.getsignal(signum), handler)

    def test_start_error_stops_network(self):
        self.network.start.side_effect = RuntimeError("start")
        with self.assertRaisesRegex(RuntimeError, "start"):
            with NetworkLifecycle(self.network):
                self.fail("startup should fail")
        self.network.stop.assert_called_once()

    def test_later_controller_launch_error_stops_previous_controller(self):
        first = Mock(label="first")
        with patch("common.runtime.Controller", side_effect=[first, OSError("launch")]):
            with self.assertRaisesRegex(OSError, "launch"):
                with NetworkLifecycle(self.network) as runtime:
                    runtime.start_controller(["first"])
                    runtime.start_controller(["second"])
        first.close.assert_called_once()
        self.network.stop.assert_called_once()

    def test_body_error_stops_all_controllers_even_if_one_close_fails(self):
        first, second = Mock(label="first"), Mock(label="second")
        second.close.side_effect = RuntimeError("close")
        with patch("common.runtime.Controller", side_effect=[first, second]):
            with patch("common.runtime.warn"):
                with self.assertRaisesRegex(ValueError, "test"):
                    with NetworkLifecycle(self.network) as runtime:
                        runtime.start_controller(["first"])
                        runtime.start_controller(["second"])
                        raise ValueError("test")
        first.close.assert_called_once()
        second.close.assert_called_once()
        self.network.stop.assert_called_once()

    def test_signal_exits_through_cleanup(self):
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signum=signum):
                self.network.reset_mock()
                with patch(
                    "common.runtime.Controller"
                ) as controller, self.assertRaises(SystemExit) as caught:
                    with NetworkLifecycle(self.network) as runtime:
                        runtime.start_controller(["controller"])
                        self.assertTrue(callable(signal.getsignal(signum)))
                        os.kill(os.getpid(), signum)
                self.assertEqual(caught.exception.code, 128 + signum)
                controller.return_value.close.assert_called_once()
                self.network.stop.assert_called_once()
                self.assert_handlers_restored()

    def test_existing_hangup_handlers_are_preserved(self):
        def custom_handler(_signum, _frame):
            pass

        for handler in (signal.SIG_IGN, custom_handler):
            with self.subTest(handler=handler):
                previous = signal.signal(signal.SIGHUP, handler)
                try:
                    with NetworkLifecycle(self.network):
                        self.assertEqual(signal.getsignal(signal.SIGHUP), handler)
                    self.assertEqual(signal.getsignal(signal.SIGHUP), handler)
                finally:
                    signal.signal(signal.SIGHUP, previous)

    def test_stop_error_still_restores_signal_handlers(self):
        self.network.stop.side_effect = RuntimeError("stop")
        with self.assertRaisesRegex(RuntimeError, "stop"):
            with NetworkLifecycle(self.network):
                pass


class P4NetRuntimeTests(unittest.TestCase):
    def setUp(self):
        previous = signal.signal(signal.SIGHUP, signal.SIG_DFL)
        self.addCleanup(signal.signal, signal.SIGHUP, previous)
        switch_path = patch.dict(os.environ, {"P4_SWITCH_PATH": ""})
        switch_path.start()
        self.addCleanup(switch_path.stop)

    def test_interrupted_start_preserves_signal_exit_status(self):
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signum=signum):
                previous = signal.getsignal(signum)

                def interrupted_start():
                    self.assertIsNot(
                        threading.current_thread(), threading.main_thread()
                    )
                    self.assertTrue(callable(signal.getsignal(signum)))
                    os.kill(os.getpid(), signum)
                    raise NetworkError("startup interrupted")

                with patch("common.p4net_runtime.Network") as network:
                    network.return_value.start.side_effect = interrupted_start
                    with self.assertRaises(SystemExit) as caught:
                        with P4NetRuntime(object(), log_dir=Path("build")):
                            self.fail("startup was interrupted")
                self.assertEqual(caught.exception.code, 128 + signum)
                network.return_value.stop.assert_called_once()
                self.assertEqual(signal.getsignal(signum), previous)

    def test_failed_cleanup_retries_once(self):
        with patch("common.p4net_runtime.Network") as network, patch(
            "common.p4net_runtime.warn"
        ):
            network.return_value.stop.side_effect = [NetworkError("stop"), None]
            with P4NetRuntime(object(), log_dir=Path("build")):
                pass
        self.assertEqual(network.return_value.stop.call_count, 2)

    def test_switch_path_override_applies_only_during_startup(self):
        original_path = os.environ.get("PATH")
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "custom-switch"
            binary.touch()
            binary.chmod(0o755)
            with patch.dict(os.environ, {"P4_SWITCH_PATH": str(binary)}), patch(
                "common.p4net_runtime.Network"
            ) as network:

                def check_binary():
                    chosen = shutil.which("simple_switch_grpc")
                    self.assertIsNotNone(chosen)
                    self.assertEqual(Path(chosen).resolve(), binary.resolve())

                network.return_value.start.side_effect = check_binary
                with P4NetRuntime(object(), log_dir=Path("build")):
                    self.assertEqual(os.environ.get("PATH"), original_path)
        network.return_value.start.assert_called_once()

    def test_bad_switch_path_fails_before_network_start(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "non-executable"
            binary.touch(mode=0o600)
            for path in (binary, binary.with_name("missing")):
                with self.subTest(path=path), patch.dict(
                    os.environ, {"P4_SWITCH_PATH": str(path)}
                ), patch("common.p4net_runtime.Network") as network:
                    with self.assertRaisesRegex(RuntimeError, "P4_SWITCH_PATH"):
                        with P4NetRuntime(object(), log_dir=Path("build")):
                            self.fail("startup should fail")
                    network.return_value.start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
