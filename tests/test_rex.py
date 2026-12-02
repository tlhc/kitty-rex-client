import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import rex
import rex_list


KITTEN = Path(__file__).resolve().parents[1] / "kittens" / "rex.py"


class RelayCheckTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.pidFile = Path(directory.name) / "pid"
        # Stands in for a relay interpreter whose dependency check never finishes.
        self.python = Path(directory.name) / "python"
        self.python.write_text(f"#!/bin/sh\necho $$ > {self.pidFile}\nexec /bin/sleep 20\n")
        self.python.chmod(0o755)
        environ = patch.dict(os.environ, {"REX_KITTEN_PYTHON": str(self.python), "KITTY_WINDOW_ID": "1"})
        environ.start()
        self.addCleanup(environ.stop)

    def CheckPid(self):
        deadline = time.monotonic() + 5
        while not self.pidFile.exists() or not self.pidFile.read_text().strip():
            if time.monotonic() > deadline:
                self.fail("the interpreter check never started")
            time.sleep(0.01)
        return int(self.pidFile.read_text())

    def Gone(self, pid):
        # A killed but unreaped child is a zombie and still answers signal 0.
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        return False

    def test_picker_exit_stops_the_background_check(self):
        for case in ("cancel", "picker error"):
            with self.subTest(case=case):
                self.pidFile.unlink(missing_ok=True)

                def Pick():
                    self.pid = self.CheckPid()
                    if case == "picker error":
                        raise rex_list.RexError("boom")
                    return None

                with patch.object(rex_list, "Pick", side_effect=Pick), patch.object(rex_list, "Pause"):
                    if case == "cancel":
                        rex.main([str(KITTEN), "list"])
                    else:
                        with self.assertRaises(SystemExit):
                            rex.main([str(KITTEN), "list"])
                self.assertTrue(self.Gone(self.pid), case)

    def test_interrupted_manual_attach_stops_the_check(self):
        code = (f"import rex; rex.ExecRelay(rex.Path({str(KITTEN.parent)!r}), ['attach', 'work'], "
                f"{str(self.python)!r})")
        parent = subprocess.Popen([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(KITTEN.parent)},
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            pid = self.CheckPid()
            self.addCleanup(self.Kill, pid)
            parent.send_signal(signal.SIGINT)
            parent.wait(5)
            self.assertTrue(self.Gone(pid))
        finally:
            if parent.poll() is None:
                parent.kill()
                parent.wait()

    def Kill(self, pid):
        if not self.Gone(pid):
            os.kill(pid, signal.SIGKILL)

    def test_check_timeout_kills_and_reaps(self):
        python, check, _ = rex.StartRelayCheck(KITTEN.parent)
        pid = self.CheckPid()
        with self.assertRaises(SystemExit):
            rex.RelayReady(python, check, time.monotonic())
        self.assertIsNotNone(check.returncode)
        self.assertTrue(self.Gone(pid))

    def test_open_window_is_focused_without_waiting_for_a_slow_check(self):
        relay = rex.StartRelayCheck(KITTEN.parent)
        self.addCleanup(rex.StopCheck, relay[1])
        row = {"session_id": "session:s", "label": "s", "id": "s", "block": {"block_id": "block:b", "id": "b"}}
        calls = []

        def Remote(*args):
            calls.append(args[0])
            return subprocess.CompletedProcess(args, 0, "", "")

        start = time.monotonic()
        with patch.object(rex, "Remote", side_effect=Remote):
            self.assertIsNone(rex.AttachWindow(KITTEN, row, relay))
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(calls, ["focus-window"])
        self.assertIsNone(relay[1].poll())


if __name__ == "__main__":
    unittest.main()
