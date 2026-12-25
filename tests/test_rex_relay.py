import asyncio
import base64
from contextlib import contextmanager, redirect_stderr
import fcntl
import io
import json
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from websockets.asyncio.server import unix_serve
from websockets.exceptions import ConnectionClosed

import rex_relay
from test_rex_protocol import Snapshot
from rex_relay import MAX_INPUT, WRITE_DATA_LIMIT, SendInput, WriteChunks


CLI = Path(__file__).resolve().parents[1] / "kittens" / "rex.py"
TOKEN = b"r" * 16
TICKET = b"t" * 16
WELCOME = b"\x81" + TOKEN + b"\0" * 3 + struct.pack("<IQ", 60000, 42)
INITIAL = Snapshot() + b"start\x1b_rex"
# The real SIGTERM callback also releases an input failure, so both finish in one loop iteration.
SHUTDOWN_RACE = r"""
import asyncio
import signal

import rex_relay

release = asyncio.Event()


async def NeverConnect(*args, **kwargs):
    await asyncio.Event().wait()


async def FailingInput(*args, **kwargs):
    print("armed", flush=True)
    await release.wait()
    raise OSError(5, "probe input failure")


addSignalHandler = asyncio.unix_events._UnixSelectorEventLoop.add_signal_handler


def AddSignalHandler(loop, signum, callback, *args):
    if signum == signal.SIGTERM:
        stop = callback

        def callback():
            stop()
            release.set()
    return addSignalHandler(loop, signum, callback, *args)


asyncio.unix_events._UnixSelectorEventLoop.add_signal_handler = AddSignalHandler
rex_relay.Connect = NeverConnect
rex_relay.SendInput = FailingInput
raise SystemExit(rex_relay.Main(["attach", "work", "--socket", "/nonexistent/s"]))
"""


def ReadUntil(master, until, timeout=5):
    output = b""
    deadline = time.monotonic() + timeout
    while until not in output and time.monotonic() < deadline:
        if select.select([master], [], [], 0.05)[0]:
            try:
                output += os.read(master, 4096)
            except OSError:
                break
    return output


class RelayTest(unittest.IsolatedAsyncioTestCase):
    async def test_first_paint_reads_all_blob_pages_using_utf8_byte_offsets(self):
        control = SimpleNamespace(Call=AsyncMock(side_effect=[
            {"id": 30, "total": 10, "content": "\x1b[雪", "eof": False},
            {"id": 30, "total": 10, "data": "é", "eof": False},
            {"id": 30, "total": 10, "data": "end", "eof": True},
        ]))
        target = {"session_id": "session:id", "block_id": "block:id"}
        result = await rex_relay.ReadFirstPaint(control, target)
        self.assertEqual(result, "\x1b[雪éend".encode())
        formatArgs = control.Call.await_args_list[0].args[1]["args"]
        for flag in ("extra_scrolling_region", "extra_style", "extra_charsets", "extra_keyboard"):
            with self.subTest(flag=flag):
                self.assertIs(formatArgs.get(flag), True)
        blobCalls = control.Call.await_args_list[1:]
        self.assertEqual(len(blobCalls), 2)
        for blobCall, offset in zip(blobCalls, (5, 7)):
            method, payload = blobCall.args
            self.assertEqual(method, "com.superlogical.terminal.blob_read")
            self.assertEqual(payload, {**target, "args": {"id": 30, "offset": offset, "max_bytes": 262144}})

    async def test_owner_release_resubmits_unchanged_size_once(self):
        with tempfile.TemporaryFile() as output:
            display = rex_relay.Display(output, None, False)
            with patch("rex_relay.sys.stderr"):
                self.assertFalse(display.Event({"type": "resize", "owner": "phone"}, "kitty"))
                self.assertFalse(display.Event({"type": "resize", "owner": "phone"}, "kitty"))
                self.assertTrue(display.Event({"type": "resize", "owner": None}, "kitty"))
                self.assertFalse(display.Event({"type": "resize", "owner": None}, "kitty"))

        control = SimpleNamespace(Call=AsyncMock())
        live, changed, resizeAgain = asyncio.Event(), asyncio.Event(), asyncio.Event()
        finished = asyncio.Event()

        async def Call(method, payload):
            self.assertEqual(method, rex_relay.RESIZE)
            self.assertEqual(payload, {"args": {"columns": 80, "rows": 24, "cell_width_px": 10, "cell_height_px": 20}})
            finished.set()

        control.Call.side_effect = Call
        size = (24, 80, 800, 480)
        with patch("rex_relay.fcntl.ioctl", return_value=struct.pack("HHHH", *size)):
            resize = asyncio.create_task(rex_relay.SendResize(control, {}, 0, live, changed, resizeAgain, size))
            try:
                live.set()
                changed.set()
                await asyncio.sleep(0)
                control.Call.assert_not_awaited()
                resizeAgain.set()
                changed.set()
                await asyncio.wait_for(finished.wait(), 1)
                changed.set()
                await asyncio.sleep(0)
                control.Call.assert_awaited_once()
            finally:
                resize.cancel()
                await asyncio.gather(resize, return_exceptions=True)

    def test_write_chunks_limit_json_escape_expansion(self):
        text = ("\U0001f642\0" * 100_000) + "tail"
        parts = list(WriteChunks(text))
        self.assertGreater(len(parts), 1)
        self.assertEqual("".join(parts), text)
        for part in parts:
            self.assertLessEqual(len(json.dumps(part)) - 2, WRITE_DATA_LIMIT)

    async def test_input_drains_past_old_queue_capacity_with_first_write_blocked(self):
        firstWrite = asyncio.Event()
        releaseWrite = asyncio.Event()
        allRead = asyncio.Event()
        writes = []
        received = 0
        payload = "start" + "0123456789" * (8 * MAX_INPUT)
        readFd, writeFd = os.pipe()
        os.set_blocking(writeFd, False)
        live = asyncio.Event()
        live.set()

        def Read(fd, size):
            nonlocal received
            chunk = os.read(fd, size)
            received += len(chunk)
            if received == len(payload):
                allRead.set()
            return chunk

        async def Call(method, body):
            writes.append(body["args"]["data"])
            firstWrite.set()
            if not releaseWrite.is_set():
                await releaseWrite.wait()

        async def Feed():
            remaining = memoryview(payload[5:].encode())
            while remaining:
                try:
                    remaining = remaining[os.write(writeFd, remaining):]
                except BlockingIOError:
                    await asyncio.sleep(0.001)

        with patch("rex_relay.os", SimpleNamespace(read=Read)):
            writer = asyncio.create_task(SendInput(SimpleNamespace(Call=Call), {}, readFd, live,
                                                   SimpleNamespace(writeStarted=None), None))
            feeder = None
            try:
                os.write(writeFd, b"start")
                await asyncio.wait_for(firstWrite.wait(), 2)
                feeder = asyncio.create_task(Feed())
                try:
                    await asyncio.wait_for(allRead.wait(), 2)
                except TimeoutError:
                    self.fail(f"read {received}/{len(payload)} bytes while the first write was blocked")
                self.assertEqual(writes, ["start"])
                await feeder
                os.close(writeFd)
                writeFd = None
                releaseWrite.set()
                await asyncio.wait_for(writer, 2)
                self.assertEqual("".join(writes), payload)
            finally:
                writer.cancel()
                if feeder is not None:
                    feeder.cancel()
                await asyncio.gather(*(task for task in (writer, feeder) if task is not None),
                                     return_exceptions=True)
                os.close(readFd)
                if writeFd is not None:
                    os.close(writeFd)

    async def test_input_read_error_ends_input_like_eof(self):
        failure = OSError(5, "Input/output error")
        cases = (
            ("drained after text", [b"a", b"b", failure], [], ["ab"]),
            ("drained after an escape", [b"a\x1b", failure], [], ["a\x1b"]),
            ("drained after partial utf-8", [b"a\xc3", failure], [], ["a\ufffd"]),
            ("first after a held escape", [b"a\x1b"], [failure], ["a", "\x1b"]),
            ("first after partial utf-8", [b"a\xc3"], [failure], ["a", "\ufffd"]),
        )
        for case, queued, afterFirstWrite, expected in cases:
            with self.subTest(case=case):
                writes = []
                pending = asyncio.Queue()
                for item in queued:
                    pending.put_nowait(item)

                async def Call(method, body):
                    writes.append(body["args"]["data"])
                    if len(writes) == 1:
                        for item in afterFirstWrite:
                            pending.put_nowait(item)

                @contextmanager
                def Queued(fd):
                    yield pending

                live = asyncio.Event()
                live.set()
                with patch("rex_relay.WatchInput", Queued), self.assertRaises(OSError):
                    await SendInput(SimpleNamespace(Call=Call), {}, 0, live, SimpleNamespace(writeStarted=None), None)
                self.assertEqual(writes, expected)

    def test_shutdown_signal_takes_precedence_over_the_error_hold(self):
        master, slave = pty.openpty()
        child = subprocess.Popen([sys.executable, "-c", SHUTDOWN_RACE], stdin=slave, stdout=slave, stderr=slave,
                                 start_new_session=True, env={**os.environ, "PYTHONPATH": str(CLI.parent)})
        os.close(slave)
        try:
            self.assertIn(b"armed", ReadUntil(master, b"armed"))
            child.send_signal(signal.SIGTERM)
            output = ReadUntil(master, b"probe input failure")
            self.assertIn(b"probe input failure", output)
            self.assertEqual(child.wait(5), 1)
            self.assertNotIn(b"Press any key", output + ReadUntil(master, b"Press any key", 0.3))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            os.close(master)

    def test_startup_error_holds_the_window_until_a_key_or_close(self):
        for case in ("key", "closed", "hangup", "not-leader"):
            with self.subTest(case=case):
                master, slave = pty.openpty()
                child = subprocess.Popen(
                    [sys.executable, str(CLI.parent / "rex_relay.py"), "attach", "work", "--socket", "/nonexistent/s"],
                    stdin=slave, stdout=slave, stderr=slave, start_new_session=case != "not-leader")
                os.close(slave)
                try:
                    output = ReadUntil(master, b"Press any key")
                    self.assertIn(b"could not attach to Rex", output)
                    if case == "not-leader":
                        self.assertNotIn(b"Press any key", output)
                        self.assertEqual(child.wait(5), 1)
                        continue
                    self.assertIn(b"Press any key", output)
                    with self.assertRaises(subprocess.TimeoutExpired):
                        child.wait(0.5)
                    if case == "key":
                        os.write(master, b"x")
                    elif case == "closed":
                        os.close(master)
                        master = None
                    else:
                        child.send_signal(signal.SIGHUP)
                    self.assertEqual(child.wait(5), -signal.SIGHUP if case == "hangup" else 1)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
                    if master is not None:
                        os.close(master)

    async def Start(self, socketPath, stdout=asyncio.subprocess.PIPE):
        child = await asyncio.create_subprocess_exec(
            sys.executable, str(CLI), "attach", "work", "--socket", socketPath,
            stdin=asyncio.subprocess.PIPE,
            stdout=stdout, stderr=asyncio.subprocess.PIPE,
        )
        self.addAsyncCleanup(self.Stop, child)
        return child

    async def Stop(self, child):
        if child.returncode is None:
            child.kill()
            await child.wait()

    async def test_negotiates_revisions_24_through_31(self):
        for revision in (31, 27, 24):
            with self.subTest(revision=revision):
                ws = AsyncMock()
                ws.recv.return_value = json.dumps({"type": "welcome", "protocol": "rex.control.v1",
                                                   "api_revision": revision})
                await rex_relay.Control(ws, rex_relay.API_REVISION, False).Hello(None)
                hello = json.loads(ws.send.call_args.args[0])
                self.assertEqual((hello["api_min_revision"], hello["api_revision"]), (24, 31))

    async def test_wrong_revision_exits_before_any_rpc(self):
        requests = []

        async def Handler(ws):
            requests.append(json.loads(await ws.recv())["type"])
            await ws.send(json.dumps({"type": "welcome", "protocol": "rex.control.v1", "api_revision": 23}))
            try:
                async for message in ws:
                    request = json.loads(message)
                    requests.append(request["method"])
                    await ws.send(json.dumps({"type": "response", "id": request["id"], "error": {"code": "unexpected"}}))
            except ConnectionClosed:
                pass

        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            socketPath = directory + "/s"
            async with unix_serve(Handler, socketPath, subprotocols=["rex.control.v1"]):
                child = await self.Start(socketPath)
                output, errors = await asyncio.wait_for(child.communicate(), 5)
                self.assertEqual(child.returncode, 1)
                self.assertEqual(output, b"")
                self.assertEqual(requests, ["hello"])
                self.assertIn(b"API revision 24-31", errors)

    def test_old_python_fails_before_parsing_or_opening_transport(self):
        error = io.StringIO()
        with patch("rex_relay.sys.version_info", (3, 10, 0)), redirect_stderr(error):
            try:
                code = rex_relay.Main(["--help"])
            except SystemExit as exit:
                code = exit.code
        self.assertEqual(code, 1)
        self.assertIn("Python 3.11", error.getvalue())

    async def test_data_resume_preserves_parser_state_and_exact_offset(self):
        handshakes, methods, output, errors = await self.ReconnectProbe("resume")
        self.assertEqual(handshakes, [b"\x01" + TICKET, b"\x02" + TOKEN + struct.pack("<Q", len(INITIAL))])
        self.assertEqual(methods.count("data.connect"), 1)
        self.assertEqual(output, b"startafter")
        self.assertEqual(errors, b"")

    async def test_rejected_resume_gets_fresh_ticket_and_snapshot(self):
        handshakes, methods, output, errors = await self.ReconnectProbe("reject")
        self.assertEqual([h[0] for h in handshakes], [1, 2, 1])
        self.assertEqual(handshakes[-1], b"\x01" + b"u" * 16)
        self.assertEqual(methods.count("data.connect"), 2)
        self.assertEqual(output, b"startfresh")
        self.assertIn(b"output may be missing", errors)

    async def test_control_drop_reattaches_without_closing_healthy_data(self):
        handshakes, methods, output, errors = await self.ReconnectProbe("control")
        self.assertEqual(handshakes, [b"\x01" + TICKET])
        self.assertEqual(methods, ["hello", "target.resolve", "session.attach", "target.resolve",
                                   "data.connect", "hello", "session.attach"])
        self.assertEqual(output, b"startafter")
        self.assertEqual(errors, b"")

    async def test_first_paint_is_written_before_live_vt_and_owner_release_resizes(self):
        _, methods, output, errors = await self.ReconnectProbe("paint_owner")
        self.assertTrue(output.startswith(b"\x1b[>0upaintlive"), output)
        self.assertEqual(output.count(b"\x1b[>0u"), 1)
        self.assertEqual(output.count(b"\x1b[<u"), 1)
        self.assertNotIn(b"GHOSTSNP", output)
        self.assertEqual(methods.count(rex_relay.FORMAT), 1)
        self.assertEqual(methods.count(rex_relay.RESIZE), 2)
        self.assertEqual(errors, b"")

    async def test_tty_claims_only_its_block_once_across_reconnect(self):
        for scenario in ("resume_owner", "replace_owner", "lost_take"):
            with self.subTest(scenario=scenario):
                claims = []
                _, methods, _, errors = await self.ReconnectProbe(scenario, claims)
                target = {"session_id": "session:id", "block_ids": ["block:id"]}
                expected = [dict(target, mode="take")]
                if scenario != "resume_owner":
                    expected.append(dict(target, mode="request"))
                self.assertEqual(claims, expected)
                self.assertLess(methods.index("session.attach"), methods.index("session.own_block"))
                self.assertLess(methods.index("session.own_block"), methods.index(rex_relay.RESIZE))
                self.assertEqual(methods.count("session.attach"), 2)
                self.assertEqual(errors, b"")

    async def test_voluntary_stop_closes_data_with_1000(self):
        _, methods, output, errors = await self.ReconnectProbe("stop")
        self.assertIn("data.close:1000", methods)
        self.assertEqual(output, b"voluntary")
        self.assertEqual(errors, b"")

    async def ReconnectProbe(self, scenario, claims=None):
        handshakes = []
        methods = []
        control = None
        attached = asyncio.Event()
        resizedAgain = asyncio.Event()
        welcomes = 0

        async def Handler(ws):
            try:
                await Serve(ws)
            except ConnectionClosed:
                pass

        async def Serve(ws):
            nonlocal control, welcomes
            if ws.request.path == "/api/data":
                start = await ws.recv()
                handshakes.append(start)
                if scenario == "reject" and len(handshakes) == 2:
                    await ws.send(b"\x82\x02")
                    return
                await ws.send(WELCOME)
                if scenario == "paint_owner" or claims is not None:
                    await ws.send(Snapshot() + b"live")
                    if claims is not None:
                        if len(handshakes) == 1 and scenario != "lost_take":
                            control.transport.abort()
                        if scenario != "lost_take":
                            await asyncio.wait_for(resizedAgain.wait(), 3)
                        await ws.close(4000, "block closed")
                        return
                    await control.send(json.dumps({"type": "event", "payload": {
                        "type": "session_event", "payload": {"session_id": "session:id", "event": {
                            "type": "block_owner_changed", "payload": {
                                "block_id": "block:id", "previous": "client:phone", "owner": None,
                            },
                        }},
                    }}))
                    try:
                        await asyncio.wait_for(resizedAgain.wait(), 2)
                    except TimeoutError:
                        pass
                    await ws.close(4000, "block closed")
                    return
                if scenario == "stop":
                    await ws.send(Snapshot() + b"voluntary")
                    await ws.wait_closed()
                    methods.append(f"data.close:{ws.close_code}")
                    return
                if len(handshakes) == 1:
                    await ws.send(INITIAL)
                    await asyncio.sleep(0.05)
                    if scenario == "control":
                        control.transport.abort()
                        await asyncio.wait_for(attached.wait(), 2)
                        try:
                            await ws.send(b"1;42;{}\x1b\\after")
                        except ConnectionClosed:
                            return
                        await ws.close(4000, "block closed")
                    else:
                        ws.transport.abort()
                else:
                    chunk = b"1;42;{}\x1b\\after" if scenario == "resume" else Snapshot() + b"fresh"
                    await ws.send(chunk)
                    await ws.close(4000, "block closed")
                return
            control = ws
            request = json.loads(await ws.recv())
            methods.append(request["type"])
            welcomes += 1
            if welcomes == 2:
                self.assertEqual(request.get("reconnect_token"), "reconnect-control")
            replaced = scenario == "replace_owner" and welcomes > 1
            await ws.send(json.dumps({"type": "welcome", "protocol": "rex.control.v1", "api_revision": 31,
                                      "client": {"id": "client:new" if replaced else "client:stable",
                                                 "reconnect_token": "reconnect-control",
                                                 "resumed": welcomes > 1 and not replaced}}))
            async for message in ws:
                request = json.loads(message)
                method = request["method"]
                methods.append(method)
                if method == "session.own_block" and claims is not None:
                    claims.append(request["payload"])
                    if scenario == "lost_take" and welcomes == 1:
                        ws.transport.abort()
                        return
                if method == "target.resolve":
                    kind = request["payload"]["kinds"][0]
                    result = {"results": [{"status": "resolved", "target": {kind + "_id": kind + ":id"}}]}
                elif method == "data.connect":
                    ticket = TICKET if methods.count(method) == 1 else b"u" * 16
                    result = {"ticket": base64.urlsafe_b64encode(ticket).decode().rstrip("=")}
                elif method == rex_relay.FORMAT:
                    result = {"content": "paint"}
                else:
                    result = {}
                if method == rex_relay.RESIZE and methods.count(method) == 2 and claims is None:
                    self.assertEqual(request["payload"]["args"],
                                     {"columns": 80, "rows": 24, "cell_width_px": 10, "cell_height_px": 20})
                    resizedAgain.set()
                await ws.send(json.dumps({"type": "response", "id": request["id"], "payload": result}))
                if welcomes == 2 and method == rex_relay.RESIZE:
                    resizedAgain.set()
                if welcomes == 2 and method == "session.attach":
                    attached.set()

        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            socketPath = directory + "/s"
            async with unix_serve(Handler, socketPath, subprotocols=["rex.control.v1", "rex.data.terminal.v1"]):
                if scenario == "paint_owner" or claims is not None:
                    readFd, writeFd = pty.openpty()
                    try:
                        fcntl.ioctl(writeFd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 800, 480))
                        child = await self.Start(socketPath, stdout=writeFd)
                        await asyncio.wait_for(child.wait(), 5)
                        os.set_blocking(readFd, False)
                        try:
                            output = os.read(readFd, 4096)
                        except BlockingIOError:
                            output = b""
                    finally:
                        os.close(writeFd)
                        os.close(readFd)
                else:
                    child = await self.Start(socketPath)
                    prefix = b""
                    if scenario == "stop":
                        prefix = await asyncio.wait_for(child.stdout.readexactly(len(b"voluntary")), 5)
                        child.terminate()
                    await asyncio.wait_for(child.wait(), 5)
                    output = prefix + await child.stdout.read()
                self.assertEqual(child.returncode, 0)
                return handshakes, methods, output, await child.stderr.read()

    async def test_control_drop_retains_queued_input_and_partial_decoders(self):
        cases = ((b"\xe9", b"\x9b\xaa", "雪"), (b"\x1b[2;", b"3R", ""))
        for first, rest, expected in cases:
            with self.subTest(partial=first):
                writes, _, dataCount = await self.InputReconnectProbe(first, rest)
                self.assertEqual(writes[0], "in-flight")
                self.assertEqual("".join(writes[1:]), expected + "queued-after-drain")
                self.assertEqual(dataCount, 1)

    async def test_rpc_timeout_aborts_control_without_closing_data(self):
        writes, closes, dataCount = await self.InputReconnectProbe(b"", b"", timeout=True)
        self.assertEqual(writes, ["in-flight", "queued-after-drain"])
        self.assertEqual(closes, [1006])
        self.assertEqual(dataCount, 1)

    async def InputReconnectProbe(self, first, rest, timeout=False):
        writes = []
        closes = []
        dataCount = 0
        pending = None
        blocked, completed = asyncio.Event(), asyncio.Event()
        release = asyncio.Event()
        readFd, writeFd = os.pipe()
        original = rex_relay.WatchInput

        @contextmanager
        def Track(fd):
            nonlocal pending
            with original(fd) as queue:
                pending = queue
                yield queue

        async def Handler(ws):
            nonlocal dataCount
            if ws.request.path == "/api/data":
                dataCount += 1
                await ws.recv()
                await ws.send(WELCOME)
                await ws.send(Snapshot())
                await ws.wait_closed()
                return
            await ws.recv()
            await ws.send(json.dumps({"type": "welcome", "protocol": "rex.control.v1", "api_revision": 24,
                                      "client": {"id": "client:stable", "reconnect_token": "reconnect-control"}}))
            try:
                async for raw in ws:
                    request = json.loads(raw)
                    method, payload = request["method"], request["payload"]
                    result = {}
                    if method == "target.resolve":
                        kind = payload["kinds"][0]
                        result = {"results": [{"status": "resolved", "target": {kind + "_id": kind + ":id"}}]}
                    if method == "data.connect":
                        result = {"ticket": base64.urlsafe_b64encode(TICKET).decode().rstrip("=")}
                    if method == rex_relay.WRITE:
                        writes.append(payload["args"]["data"])
                        if len(writes) == 1:
                            blocked.set()
                            await release.wait()
                            if timeout:
                                await ws.wait_closed()
                                closes.append(ws.close_code)
                            else:
                                ws.transport.abort()
                            return
                        completed.set()
                    await ws.send(json.dumps({"type": "response", "id": request["id"], "payload": result}))
            except ConnectionClosed:
                return

        try:
            with tempfile.TemporaryDirectory(dir="/tmp") as directory, tempfile.TemporaryFile() as output:
                socketPath = directory + "/s"
                async with unix_serve(Handler, socketPath, subprotocols=["rex.control.v1", "rex.data.terminal.v1"]):
                    display = rex_relay.Display(output, None, False)
                    requestTimeout = 0.3 if timeout else rex_relay.REQUEST_TIMEOUT
                    with patch("rex_relay.WatchInput", Track), patch("rex_relay.REQUEST_TIMEOUT", requestTimeout):
                        relay = asyncio.create_task(rex_relay.RunRelay(socketPath, "work", None, readFd,
                                                                      display, 24, None))
                        try:
                            os.write(writeFd, b"in-flight" + first)
                            await asyncio.wait_for(blocked.wait(), 1)
                            os.write(writeFd, rest + b"queued-after-drain")
                            async with asyncio.timeout(1):
                                while not pending.qsize():
                                    await asyncio.sleep(.001)
                            release.set()
                            try:
                                await asyncio.wait_for(completed.wait(), 1.5)
                            except TimeoutError:
                                pass
                        finally:
                            release.set()
                            relay.cancel()
                            await asyncio.gather(relay, return_exceptions=True)
        finally:
            os.close(readFd)
            os.close(writeFd)
        return writes, closes, dataCount
