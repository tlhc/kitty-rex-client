import json
import os
import re
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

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

        def Remote(*args, kitten=None):
            calls.append(args[0])
            return subprocess.CompletedProcess(args, 0, "", "")

        start = time.monotonic()
        with patch.object(rex, "Remote", side_effect=Remote):
            self.assertIsNone(rex.AttachWindow(KITTEN, row, relay))
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(calls, ["focus-window"])
        self.assertIsNone(relay[1].poll())


class PickerCommandTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.kitty = self.Script("kitty", f"echo fallback \"$@\" > {self.root / 'fallback'}")
        tool = patch.object(rex, "KittyTool", return_value=str(self.kitty))
        tool.start()
        self.addCleanup(tool.stop)

    def Script(self, name, body):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)
        return path

    def Venv(self, name, config, body="exit 0"):
        python = self.Script(f"{name}/bin/python", body)
        if config is not None:
            (self.root / name / "pyvenv.cfg").write_text(config)
        return python

    def Command(self, python):
        with patch.dict(os.environ, {"REX_KITTEN_PYTHON": str(python)}):
            return rex.PickerCommand(KITTEN)

    def test_only_a_venv_that_declares_python_3_11_is_tried(self):
        embedded = [str(self.kitty), "+kitten", str(KITTEN), "list"]
        cases = (("uv", "home = /x\nversion_info = 3.12.8\n", True), ("venv", "version = 3.11.4\n", True),
                 ("old", "version_info = 3.10.9\n", False), ("unversioned", "home = /x\n", False),
                 ("bare", None, False))
        for name, config, direct in cases:
            with self.subTest(case=name):
                python = self.Venv(name, config)
                command = self.Command(python)
                if direct:
                    self.assertEqual(command[:2] + command[3:], ["/bin/sh", "-c", "rex-picker", str(python),
                                                                 str(self.kitty), str(KITTEN)])
                else:
                    self.assertEqual(command, embedded)
        with self.subTest(case="not executable"):
            python = self.Venv("locked", "version_info = 3.12.8\n")
            python.chmod(0o644)
            self.assertEqual(self.Command(python), embedded)
        for kind in ("fifo nobody writes to", "fifo that claims a version", "directory"):
            # kitty's own process asks, so a config that is not a plain file must be turned down without waiting,
            # whatever it would say.
            with self.subTest(case=kind):
                python = self.Venv(kind, None)
                config = self.root / kind / "pyvenv.cfg"
                if kind == "directory":
                    config.mkdir()
                else:
                    os.mkfifo(config)
                if kind == "fifo that claims a version":
                    writer = os.open(config, os.O_RDWR | os.O_NONBLOCK)
                    self.addCleanup(os.close, writer)
                    os.write(writer, b"version_info = 3.12.8\n")
                answer = []
                thread = threading.Thread(target=lambda: answer.append(self.Command(python)), daemon=True)
                thread.start()
                thread.join(2)
                self.assertEqual(answer, [embedded])
        with self.subTest(case="no interpreter"):
            with patch.dict(os.environ, {"REX_KITTEN_PYTHON": "", "XDG_DATA_HOME": str(self.root / "none")}), \
                    patch.object(rex, "RelayCandidate", return_value=None):
                self.assertEqual(rex.PickerCommand(KITTEN), embedded)

    def test_kitty_takes_over_when_the_venv_python_cannot_run_the_picker(self):
        # status 1 is an interpreter that dies before the picker, 126/127 one that cannot be executed at all.
        cases = ((0, False), (rex.PICKER_REPORTED, False), (1, True), (126, True), (127, True))
        for status, fallback in cases:
            with self.subTest(status=status):
                (self.root / "fallback").unlink(missing_ok=True)
                python = self.Venv(f"exit{status}", "version_info = 3.12.8\n",
                                   f'[ "$1" = -Es ] && [ "$3" = list ] || exit 99\nexit {status}')
                subprocess.run(self.Command(python), check=False, timeout=10)
                self.assertEqual((self.root / "fallback").exists(), fallback)
                if fallback:
                    self.assertEqual((self.root / "fallback").read_text().split(), ["fallback", "+kitten", str(KITTEN), "list"])


class RemoteControlTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.address = directory.name + "/kitty"
        self.requests = []
        environ = patch.dict(os.environ, {"KITTY_LISTEN_ON": "unix:" + self.address, "REX_OVERLAY_KITTY": "0.51.1",
                                          "REX_OVERLAY_KITTEN": "/bundle/kitten"})
        environ.start()
        self.addCleanup(environ.stop)

    def Serve(self, reply):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(self.address)
        listener.listen(1)

        def Run():
            with listener:
                connection, _ = listener.accept()
                with connection:
                    data = b""
                    while not data.endswith(b"\x1b\\"):
                        data += connection.recv(65536)
                    self.requests.append(json.loads(data[len(rex.REMOTE_PREFIX):-2]))
                    if reply is not None:
                        body = rex.REMOTE_PREFIX + json.dumps(reply).encode() + b"\x1b\\"
                        connection.sendall(body[:9])
                        connection.sendall(body[9:])

        thread = threading.Thread(target=Run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)

    def test_socket_reply_and_request_shape(self):
        self.Serve({"ok": True, "data": "7"})
        self.assertEqual(rex.SocketRemote("launch", {"args": ["cat"], "type": "window"}),
                         (True, {"ok": True, "data": "7"}))
        self.assertEqual(self.requests, [{"cmd": "launch", "version": [0, 51, 1],
                                          "payload": {"args": ["cat"], "type": "window"}}])

    def test_socket_is_not_used_without_kittys_say_so(self):
        # Something is listening, so a request that gets through would count as sent.
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(self.address)
        listener.listen(8)
        cases = ({"REX_OVERLAY_KITTY": ""}, {"REX_OVERLAY_KITTY": "0.50.9"}, {"REX_OVERLAY_KITTY": "nightly"},
                 {"KITTY_LISTEN_ON": ""}, {"KITTY_LISTEN_ON": "tcp:localhost:1"},
                 {"KITTY_LISTEN_ON": "unix:" + self.address + "-missing"})
        for change in cases:
            with self.subTest(change=change), patch.dict(os.environ, change):
                self.assertEqual(rex.SocketRemote("launch", {}, timeout=0.3), (False, None))
        self.assertEqual(rex.SocketRemote("launch", {}, timeout=0.3), (True, None))

    def test_silent_kitty_counts_as_sent_without_a_reply(self):
        self.Serve(None)
        self.assertEqual(rex.SocketRemote("launch", {}, timeout=2), (True, None))

    def test_reply_needs_a_boolean_ok(self):
        self.Serve({"ok": "yes", "data": "7"})
        self.assertEqual(rex.SocketRemote("launch", {}, timeout=2), (True, None))

    def test_a_failed_send_and_an_expired_deadline_count_as_sent(self):
        clock = [100.0]

        class Socket:
            calls = []

            def __init__(self, *args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, value):
                self.calls.append("settimeout")

            def connect(self, address):
                self.calls.append("connect")

            def sendall(self, data):
                self.calls.append("sendall")
                if case == "send fails":
                    raise OSError(32, "Broken pipe")
                clock[0] += 1.1

            def recv(self, size):
                self.calls.append("recv")
                return b""

        for case in ("send fails", "deadline passes during the send"):
            with self.subTest(case=case), patch.object(rex.socket, "socket", Socket), \
                    patch.object(rex.time, "monotonic", side_effect=lambda: clock[0]):
                Socket.calls = []
                self.assertEqual(rex.SocketRemote("launch", {}, timeout=0.5), (True, None))
                self.assertEqual(Socket.calls.count("sendall"), 1)
                self.assertNotIn("recv", Socket.calls)

    def test_window_command_outcomes(self):
        launch = {"type": "window", "match": "window_id:3", "focus_existing": "var:rex_l2=^1$", "window_title": "rex a b",
                  "var": ["rex_l2=1", "rex_session=s"], "args": ["/venv/python", "-Es", "rex_relay.py", "attach"]}
        cli = ["launch", "--type", "window", "--match", "window_id:3", "--focus-existing", "var:rex_l2=^1$",
               "--window-title", "rex a b", "--var", "rex_l2=1", "--var", "rex_session=s",
               "/venv/python", "-Es", "rex_relay.py", "attach"]
        done = subprocess.CompletedProcess([], 0, "", "")
        failed = subprocess.CompletedProcess([], 1, "", "no window\n")
        # (what the socket said, what kitten @ answers, expected result, expected kitten @ calls)
        cases = (
            ("answered ok", (True, {"ok": True}), done, None, []),
            ("answered with an error", (True, {"ok": False, "error": "bad tab"}), done, "bad tab", []),
            ("not sent", (False, None), done, None, [cli]),
            ("not sent, kitten fails", (False, None), failed, "no window", [cli]),
            ("launch sent, no answer, window exists", (True, None), done, None,
             [["focus-window", "--match", "var:rex_l2=^1$"]]),
            ("launch sent, no answer, no window", (True, None), failed, "kitty did not confirm the new window",
             [["focus-window", "--match", "var:rex_l2=^1$"]]),
        )
        for name, direct, answer, expected, calls in cases:
            with self.subTest(case=name), patch.object(rex, "SocketRemote", return_value=direct), \
                    patch.object(rex, "Remote", return_value=answer) as remote:
                self.assertEqual(rex.WindowCommand("launch", launch), expected)
                self.assertEqual([list(call.args) for call in remote.call_args_list], calls)
                self.assertTrue(all(call.kwargs == {"kitten": "/bundle/kitten"} for call in remote.call_args_list))
        with self.subTest(case="focus sent, no answer"), patch.object(rex, "SocketRemote", return_value=(True, None)), \
                patch.object(rex, "Remote", return_value=done) as remote:
            self.assertIsNone(rex.WindowCommand("focus-window", {"match": "m"}))
            self.assertEqual([list(call.args) for call in remote.call_args_list], [["focus-window", "--match", "m"]])

    COLORS = {name: SimpleNamespace(as_sharp=color) for name, color in (
        ("background", "#000000"), ("color5", "#feacd0"), ("color6", "#00d3d0"))}

    def test_overlay_only_talks_to_the_socket_under_an_open_policy(self):
        constants = ModuleType("kitty.constants")
        constants.str_version = "0.51.1"
        constants.kitten_exe = lambda: "/bundle/kitten"
        cases = (("yes", {}, True), ("y", {}, True), ("true", {}, True), ("socket", {}, True), ("socket-only", {}, True),
                 ("password", {}, False), ("no", {}, False), ("n", {}, False), ("yes", {"secret": ("launch",)}, False))
        for policy, passwords, direct in cases:
            options = SimpleNamespace(allow_remote_control=policy, remote_control_password=passwords, **self.COLORS)
            fast = ModuleType("kitty.fast_data_types")
            fast.get_options = lambda options=options: options
            package = ModuleType("kitty")
            package.constants = constants
            modules = {"kitty": package, "kitty.constants": constants, "kitty.fast_data_types": fast}
            with self.subTest(policy=policy, passwords=bool(passwords)), patch.dict(sys.modules, modules):
                # The marker is always set, so one inherited from kitty's own environment cannot survive.
                expected = ["--env", "REX_OVERLAY_KITTEN=/bundle/kitten",
                            "--env", "REX_OVERLAY_KITTY=" + ("0.51.1" if direct else ""),
                            "--env", "REX_OVERLAY_COLORS=#000000 #feacd0 #00d3d0"]
                with patch.dict(os.environ, {"REX_OVERLAY_KITTY": "0.51.1"}):
                    self.assertEqual(rex.OverlayEnvironment(), expected)
                # A kitty without one of the colours keeps the socket route, and an inherited value is cleared.
                del options.color6
                with patch.dict(os.environ, {"REX_OVERLAY_COLORS": "#111111 #222222 #333333"}):
                    self.assertEqual(rex.OverlayEnvironment(), [*expected[:-1], "REX_OVERLAY_COLORS="])


class OverlayLaunchTest(unittest.TestCase):
    def test_the_picker_starts_in_the_directory_of_the_window_it_covers(self):
        for cwd, expected in (("/work/a b", ["--cwd", "/work/a b"]), (None, []), ("", [])):
            with self.subTest(cwd=cwd):
                window = SimpleNamespace(cwd_of_child=cwd, overlay_type=None, user_vars={})
                window.tabref = lambda window=window: SimpleNamespace(windows=[window])
                boss = Mock(window_id_map={5: window})
                with patch.object(rex, "OverlayEnvironment", return_value=["--env", "E=1"]), \
                        patch.object(rex, "PickerCommand", return_value=["picker"]):
                    rex.handle_result([str(KITTEN)], "", 5, boss)
                self.assertEqual(list(boss.launch.call_args.args),
                                 ["--type=overlay", "--next-to", "id:5", "--source-window", "id:5", "--var",
                                  "rex_list=1", *expected, "--env", "E=1", "picker"])


class FakeKitty:
    # Windows by id with their tab and user vars, answering the way kitty 0.51.1 did in a private instance: launch
    # answers with the new window's id, a tab match by var finds a tab through any of its windows or fails with
    # "No matching tabs", ls answers with a JSON string of OS windows.
    def __init__(self, existing=(), refuse=(), silent=(), lost=(), close=(), close_before=None, unlisted=False,
                 no_tab="No matching tabs for expression: {match}", refuse_join=()):
        self.windows = {7: (1, {"rex_list": "1"})}
        self.titles = {1: "picker tab"}
        self.calls = []
        self.refuse, self.silent, self.lost, self.close = set(refuse), set(silent), set(lost), set(close)
        self.close_before, self.unlisted, self.no_tab = close_before or {}, unlisted, no_tab
        self.refuse_join = set(refuse_join)
        for sessionId, blockId in existing:
            self.Open(1, {"rex_l2": "1", "rex_session": sessionId, "rex_block": blockId})

    def Open(self, tab, names):
        windowId = max(self.windows) + 1
        self.windows[windowId] = (tab, names)
        return windowId

    def Close(self, blockId):
        for windowId, (tab, names) in list(self.windows.items()):
            if names.get("rex_block") == blockId:
                del self.windows[windowId]

    def __call__(self, command, payload):
        self.calls.append((command, payload))
        if command == "ls":
            if self.unlisted:
                return "remote control is off", None
            # Only the two shapes OpenRows asks for: every attach window, or one marker's windows; both with id:7.
            marker = re.fullmatch(r"\(var:rex_tab=\^(.+)\$\) or id:7", payload["match"])
            tabs = [{"id": tab, "title": title, "windows": [{"id": windowId, "user_vars": names}
                                                            for windowId, (owner, names) in self.windows.items()
                                                            if owner == tab and (not marker or windowId == 7
                                                                                 or names.get("rex_tab") == marker[1])]}
                    for tab, title in self.titles.items()]
            return None, json.dumps([{"id": 1, "tabs": tabs}])
        if command == "focus-window":
            return None, None
        names = dict(item.split("=", 1) for item in payload["var"])
        block = names["rex_block"]
        if block in self.close_before:
            self.Close(self.close_before[block])
        if block in self.refuse or (block in self.refuse_join and payload["match"].startswith("var:")):
            return "launch refused", None
        if block in self.lost:
            return None, None
        match = payload["match"]
        if payload["type"] == "tab":
            tab = max(self.titles) + 1
            self.titles[tab] = payload["tab_title"]
        elif match.startswith("window_id:"):
            tab = self.windows[int(match.removeprefix("window_id:"))][0]
        else:
            marker = match.removeprefix("var:rex_tab=^").removesuffix("$")
            tabs = [owner for owner, other in self.windows.values() if other.get("rex_tab") == marker]
            if not tabs:
                return self.no_tab.format(match=match), None
            tab = tabs[0]
        windowId = self.Open(tab, names)
        if block in self.close:
            self.Close(block)
        return None, None if block in self.silent else f"{windowId}\n"

    def Layout(self):
        # [(tab title, [block ids])] for tabs holding attach windows, by tab, in opening order.
        tabs = {}
        for tab, names in self.windows.values():
            if names.get("rex_l2") == "1":
                tabs.setdefault(tab, []).append(names["rex_block"])
        return [(self.titles[tab], blocks) for tab, blocks in tabs.items()]

    def Launches(self):
        return [payload for command, payload in self.calls if command == "launch"]


def Row(sessionId, label, blockId):
    return {"session_id": sessionId, "label": label, "id": sessionId, "block": {"block_id": blockId, "id": blockId}}


class BatchOpenTest(unittest.TestCase):
    rows = [Row("s1", "work", "b1"), Row("s1", "work", "b2"), Row("s2", "docs", "b3")]

    def setUp(self):
        environ = patch.dict(os.environ, {"KITTY_WINDOW_ID": "7"})
        environ.start()
        self.addCleanup(environ.stop)

    def Open(self, kitty, mode="tabs", ready=lambda *args: "/venv/python", rows=None):
        with patch.object(rex, "RemoteCommand", side_effect=kitty), patch.object(rex, "RelayReady", side_effect=ready), \
                patch.object(rex, "StartRelayCheck", return_value=("/venv/python", None, 0)):
            return rex.OpenRows(KITTEN, rows or self.rows, mode)

    def test_one_tab_per_session_with_its_blocks_inside(self):
        kitty = FakeKitty()
        self.assertEqual(self.Open(kitty), [])
        self.assertEqual(kitty.Layout(), [("rex work", ["b1", "b2"]), ("rex docs", ["b3"])])
        first, second, third = kitty.Launches()
        marker = dict(item.split("=", 1) for item in first["var"])["rex_tab"]
        self.assertEqual((first["type"], first["match"]), ("tab", "window_id:7"), "the new tab goes to the picker's OS window")
        self.assertNotIn("focus_existing", first)
        self.assertEqual((second["type"], second["match"], second["focus_existing"]),
                         ("window", f"var:rex_tab=^{marker}$", rex.BlockMatch(self.rows[1])))
        self.assertEqual(third["type"], "tab")
        self.assertNotIn(f"rex_tab={marker}", third["var"])
        self.assertEqual(first["args"][-3:], ["attach", "s1", "b1"])

    def test_here_opens_every_block_in_the_picker_tab(self):
        kitty = FakeKitty()
        self.assertEqual(self.Open(kitty, "here"), [])
        self.assertEqual(kitty.Layout(), [("picker tab", ["b1", "b2", "b3"])])
        self.assertEqual({payload["match"] for payload in kitty.Launches()}, {"window_id:7"})

    def test_open_blocks_are_left_alone(self):
        kitty = FakeKitty(existing=[("s1", "b2")])
        self.assertEqual(self.Open(kitty), [])
        self.assertEqual(kitty.Layout(), [("picker tab", ["b2"]), ("rex work", ["b1"]), ("rex docs", ["b3"])])
        self.assertEqual(kitty.calls[0][1]["match"], "(var:rex_l2=^1$) or id:7")

    def test_all_open_focuses_the_first_without_an_interpreter(self):
        kitty = FakeKitty(existing=[("s1", "b1"), ("s1", "b2"), ("s2", "b3")])

        def NoPython(*args):
            raise SystemExit("rex attach: no python")

        self.assertEqual(self.Open(kitty, ready=NoPython), [])
        self.assertEqual(kitty.calls[-1], ("focus-window", {"match": rex.BlockMatch(self.rows[0])}))
        self.assertEqual(kitty.Launches(), [])

    def test_a_failure_does_not_stop_the_rest(self):
        kitty = FakeKitty(refuse={"b1"})
        self.assertEqual(self.Open(kitty), ["work b1: launch refused"])
        self.assertEqual(kitty.Layout(), [("rex work", ["b2"]), ("rex docs", ["b3"])], "the next row of the session opens the tab")

    def test_an_unanswered_start_still_gathers_the_session(self):
        kitty = FakeKitty(silent={"b1"})
        self.assertEqual(self.Open(kitty), [])
        self.assertEqual(kitty.Layout(), [("rex work", ["b1", "b2"]), ("rex docs", ["b3"])])

    def test_a_lost_start_is_reported_and_the_session_still_opens(self):
        kitty = FakeKitty(lost={"b1"})
        self.assertEqual(self.Open(kitty), ["work b1: kitty did not confirm the new window"])
        self.assertEqual(kitty.Layout(), [("rex work", ["b2"]), ("rex docs", ["b3"])])

    def test_a_closed_first_window_does_not_strand_the_session(self):
        rows = [Row("s1", "work", "b1"), Row("s1", "work", "b2"), Row("s1", "work", "b4")]
        for name, kitty, layout in (
                ("the only marked window is gone", FakeKitty(close={"b1"}), [("rex work", ["b2", "b4"])]),
                ("another marked window is left", FakeKitty(close_before={"b4": "b1"}), [("rex work", ["b2", "b4"])])):
            with self.subTest(case=name):
                self.assertEqual(self.Open(kitty, rows=rows), [])
                self.assertEqual(kitty.Layout(), layout)

    def test_a_missing_tab_is_found_by_listing_whatever_kitty_says(self):
        kitty = FakeKitty(close={"b1"}, no_tab="Error: nothing here")
        rows = [Row("s1", "work", "b1"), Row("s1", "work", "b2")]
        self.assertEqual(self.Open(kitty, rows=rows), [])
        self.assertEqual(kitty.Layout(), [("rex work", ["b2"])])

    def test_a_refused_join_into_a_live_tab_is_reported(self):
        kitty = FakeKitty(refuse_join={"b2"})
        self.assertEqual(self.Open(kitty), ["work b2: launch refused"])
        self.assertEqual(kitty.Layout(), [("rex work", ["b1"]), ("rex docs", ["b3"])], "no second tab for the session")

    def test_sessions_with_one_label_get_their_own_tabs(self):
        kitty = FakeKitty()
        self.assertEqual(self.Open(kitty, rows=[Row("s1", "work", "b1"), Row("s5", "work", "b5")]), [])
        self.assertEqual(kitty.Layout(), [("rex work", ["b1"]), ("rex work", ["b5"])])

    def test_no_listing_means_no_launch(self):
        def Listing(text):
            return lambda command, payload: (None, text)

        cases = (("refused", FakeKitty(unlisted=True)), ("not json", Listing("{")), ("an object", Listing("{}")),
                 ("empty", Listing("[]")), ("no picker", Listing(json.dumps([{"tabs": [{"windows": [{"id": 9}]}]}]))),
                 ("tabs not a list", Listing(json.dumps([{"tabs": "x"}]))))
        for name, kitty in cases:
            with self.subTest(case=name):
                self.assertEqual(self.Open(kitty), ["kitty did not list its windows"])

    def test_interpreter_failure_is_one_error(self):
        kitty = FakeKitty()

        def NoPython(*args):
            raise SystemExit("rex attach: no python")

        self.assertEqual(self.Open(kitty, ready=NoPython), ["rex attach: no python"])
        self.assertEqual(kitty.Launches(), [])

    def test_remote_command_hands_back_kittys_data(self):
        done = subprocess.CompletedProcess([], 0, "12\n", "")
        with patch.object(rex, "SocketRemote", return_value=(True, {"ok": True, "data": "9"})):
            self.assertEqual(rex.RemoteCommand("launch", {"type": "tab"}), (None, "9"))
        with patch.object(rex, "SocketRemote", return_value=(False, None)), patch.object(rex, "Remote", return_value=done):
            self.assertEqual(rex.RemoteCommand("launch", {"type": "tab", "tab_title": "rex work"}), (None, "12\n"))
        with patch.object(rex, "SocketRemote", return_value=(True, None)), patch.object(rex, "Remote") as remote:
            self.assertEqual(rex.RemoteCommand("launch", {"type": "tab"}), (None, None))
            remote.assert_not_called()

    def test_main_dispatches_on_the_mode(self):
        row = self.rows[0]
        for picked, attach, opened in (((self.rows, "tabs", []), 0, 1), (([row], "attach", []), 1, 0), (None, 0, 0)):
            with self.subTest(picked=picked and picked[1]), patch.object(rex_list, "Pick", return_value=picked), \
                    patch.object(rex, "StartRelayCheck", side_effect=SystemExit), \
                    patch.object(rex, "AttachWindow", return_value=None) as attachWindow, \
                    patch.object(rex, "OpenRows", return_value=[]) as openRows:
                rex.main([str(KITTEN), "list"])
                self.assertEqual((attachWindow.call_count, openRows.call_count), (attach, opened))
        with patch.object(rex_list, "Pick", return_value=(self.rows, "here", ["work b9: block is gone"])), \
                patch.object(rex, "StartRelayCheck", side_effect=SystemExit), \
                patch.object(rex, "OpenRows", return_value=["bad\x1b]52;c;x\x07 b1: refused"]), \
                patch.object(rex, "WindowCommand", return_value=None) as windowCommand, \
                patch.object(rex_list, "Pause") as pause:
            order = Mock()
            order.attach_mock(windowCommand, "window")
            order.attach_mock(pause, "pause")
            with self.assertRaises(SystemExit):
                rex.main([str(KITTEN), "list"])
            self.assertEqual(pause.call_args.args[0],
                             "rex: could not open every block:\r\nwork b9: block is gone\r\nbad?]52;c;x? b1: refused")
            self.assertEqual([entry[0] for entry in order.mock_calls], ["window", "pause"])
            self.assertEqual(windowCommand.call_args.args, ("focus-window", {"match": "id:7"}),
                             "the picker takes focus back before it waits for the key")


if __name__ == "__main__":
    unittest.main()
