import argparse
import asyncio
import codecs
from collections import deque
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import struct
import sys
import termios
import time
import tty

from rex_protocol import (
    API_MIN_REVISION, API_REVISION, CONTROL_PROTOCOL, DATA_PROTOCOL, DataHello, DataResume,
    DataWelcome, DisplayReplies, ProtocolError, TerminalDemux,
)

PYTHON_FLOOR = "rex attach: Python 3.11 or newer is required"


def Fail(message, hold=True):
    # kitty closes the window when its session leader exits, so hold the message there until a key press.
    try:
        print(message, file=sys.stderr)
        if hold and os.isatty(0) and os.getsid(0) == os.getpid():
            print("Press any key to close.", file=sys.stderr)
            saved = termios.tcgetattr(0)
            try:
                tty.setcbreak(0)
                os.read(0, 1)
            finally:
                termios.tcsetattr(0, termios.TCSANOW, saved)
    except (OSError, termios.error, KeyboardInterrupt):
        pass
    return 1


if __name__ == "__main__" and sys.version_info < (3, 11):
    raise SystemExit(Fail(PYTHON_FLOOR))

try:
    from websockets.asyncio.client import unix_connect
    from websockets.exceptions import ConnectionClosed, WebSocketException
    from websockets.protocol import State
except ImportError as error:
    if __name__ != "__main__" or (error.name or "").partition(".")[0] != "websockets":
        raise
    raise SystemExit(Fail(f"rex attach: {error}; install requirements.txt in the relay Python environment")) from None

WRITE = "com.superlogical.terminal.write"
RESIZE = "com.superlogical.terminal.resize"
FORMAT = "com.superlogical.terminal.format"
BLOB_READ = "com.superlogical.terminal.blob_read"
FORMAT_PAGE_BYTES = 262144
PARTIAL_INPUT_TIMEOUT = 0.050
REQUEST_TIMEOUT = 5
MAX_INPUT = 4096
CONTROL_MAX_MESSAGE = 1048576
WRITE_DATA_LIMIT = CONTROL_MAX_MESSAGE - 1024


class RelayExit(Exception):
    def __init__(self, code):
        self.code = code


def Connect(socketPath, path, protocol, maxSize):
    return unix_connect(
        socketPath, uri="ws://localhost" + path, subprotocols=[protocol],
        compression=None, open_timeout=3, close_timeout=1, max_size=maxSize,
    )


def DecodeObject(message):
    try:
        value = json.loads(message) if isinstance(message, str) else None
    except ValueError as error:
        raise ProtocolError("invalid Rex control JSON") from error
    if not isinstance(value, dict):
        raise ProtocolError("expected a Rex control JSON object")
    return value


class Control:
    def __init__(self, socket, revision, debug):
        self.socket = socket
        self.revision = revision
        self.debug = debug
        self.pending = {}
        self.requestId = 0

    async def Hello(self, token):
        minimum = API_MIN_REVISION if self.revision == API_REVISION else self.revision
        hello = {
            "type": "hello", "api_revision": self.revision, "api_min_revision": minimum,
            "client": {"kind": "cli", "name": "kitty-rex-relay"},
        }
        if token:
            hello["reconnect_token"] = token
        await self.socket.send(json.dumps(hello, separators=(",", ":")))
        try:
            welcome = DecodeObject(await asyncio.wait_for(self.socket.recv(), REQUEST_TIMEOUT))
        except ConnectionClosed as error:
            if error.rcvd and error.rcvd.code == 1008:
                raise ProtocolError(f"Rex API revision {self.revision}: {error.rcvd.reason}") from error
            raise
        revision = welcome.get("api_revision")
        if (
            welcome.get("type") != "welcome" or welcome.get("protocol") != CONTROL_PROTOCOL
            or type(revision) is not int or not API_MIN_REVISION <= revision <= API_REVISION
            or not minimum <= revision <= self.revision
        ):
            raise ProtocolError(f"Rex API revision {API_MIN_REVISION}-{API_REVISION} required (received {revision!r})")
        identity = welcome.get("client") or {}
        if self.debug:
            print(f"rex attach: welcome.api_revision={revision} resumed={str(identity.get('resumed', False)).lower()}",
                  file=sys.stderr)
        self.clientId = identity.get("id")
        return identity.get("reconnect_token")

    async def Read(self, onEvent=None):
        while True:
            message = DecodeObject(await self.socket.recv())
            if message.get("type") == "response":
                future = self.pending.get(message.get("id"))
                if future is not None and not future.done():
                    future.set_result(message)
            elif onEvent is not None and message.get("type") == "event":
                onEvent(message.get("payload"))

    async def Call(self, method, payload):
        self.requestId += 1
        requestId = str(self.requestId)
        future = asyncio.get_running_loop().create_future()
        self.pending[requestId] = future
        try:
            message = json.dumps({
                "type": "request", "id": requestId, "method": method, "payload": payload,
            }, separators=(",", ":"))
            if len(message) > CONTROL_MAX_MESSAGE:
                raise ProtocolError(f"{method} exceeds the Rex control message limit")
            await self.socket.send(message)
            response = await asyncio.wait_for(future, REQUEST_TIMEOUT)
        finally:
            self.pending.pop(requestId)
        if response is None:
            raise ConnectionError("Rex control connection ended before the response")
        error = response.get("error")
        if isinstance(error, dict):
            raise ProtocolError(f"{method} failed ({error.get('code', 'unknown')})")
        result = response.get("payload")
        if not isinstance(result, dict):
            raise ProtocolError(f"invalid result for {method}")
        return result

    async def Resolve(self, kind, query, sessionId=None):
        request = {"queries": [query], "kinds": [kind]}
        if sessionId is not None:
            request["scope"] = {"session": sessionId}
        result = await self.Call("target.resolve", request)
        entry = result["results"][0]
        if entry["status"] != "resolved":
            raise ProtocolError(f"{kind} {query or '(focused)'}: {entry['status']}")
        return entry["target"][kind + "_id"]


class ControlLink:
    def __init__(self):
        self.ready = asyncio.Event()
        self.current = None
        self.clientId = None

    def Attach(self, control):
        self.current = control
        self.clientId = control.clientId
        self.ready.set()

    def Detach(self, control):
        if self.current is control:
            self.ready.clear()
            self.current = None
        for future in control.pending.values():
            if not future.done():
                future.set_result(None)

    def Abort(self, control):
        self.Detach(control)
        control.socket.transport.abort()

    async def Call(self, method, payload):
        while True:
            await self.ready.wait()
            control = self.current
            if control is None:
                continue
            if control.socket.state is not State.OPEN:
                self.Abort(control)
                continue
            try:
                return await control.Call(method, payload)
            except (ConnectionClosed, OSError, TimeoutError):
                self.Abort(control)
                if method == WRITE:
                    # A submitted write can already have reached the PTY.
                    return {}


async def UntilOne(*operations):
    tasks = [asyncio.create_task(operation) for operation in operations]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            if task in done:
                task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@contextmanager
def WatchInput(fd):
    loop = asyncio.get_running_loop()
    pending = asyncio.Queue()

    def Ready():
        try:
            chunk = os.read(fd, MAX_INPUT)
        except BlockingIOError:
            return
        except OSError as error:
            pending.put_nowait(error)
            loop.remove_reader(fd)
        else:
            pending.put_nowait(chunk)
            if not chunk:
                loop.remove_reader(fd)

    loop.add_reader(fd, Ready)
    try:
        yield pending
    finally:
        loop.remove_reader(fd)


async def InputBatch(pending, deadline=None):
    async with asyncio.timeout_at(deadline):
        chunk = await pending.get()
    if isinstance(chunk, OSError):
        raise chunk
    return chunk


def WriteChunks(text):
    # Each JSON-escaped code point can use up to two six-byte surrogate escapes.
    safeLength = WRITE_DATA_LIMIT // 12
    if len(text) <= safeLength or len(json.dumps(text)) - 2 <= WRITE_DATA_LIMIT:
        yield text
    else:
        for offset in range(0, len(text), safeLength):
            yield text[offset:offset + safeLength]


async def SendInput(control, target, fd, live, display, disabled):
    replies = DisplayReplies()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    loop = asyncio.get_running_loop()
    inFlight = deque()
    with WatchInput(fd) as pending:
        await live.wait()
        try:
            eof = False
            failure = None
            while not eof and failure is None:
                try:
                    deadline = loop.time() + PARTIAL_INPUT_TIMEOUT if replies.pending else None
                    first = await InputBatch(pending, deadline)
                except TimeoutError:
                    text = decoder.decode(replies.Flush())
                except OSError as error:
                    failure = error
                    text = decoder.decode(replies.Flush(), final=True)
                else:
                    batch = bytearray(first)
                    eof = not first
                    # Input that queued up during the previous write goes out as one batch. A read error ends
                    # input like EOF does, so the bytes read before it are still sent.
                    while not eof and len(batch) < WRITE_DATA_LIMIT and not pending.empty():
                        chunk = pending.get_nowait()
                        if isinstance(chunk, OSError):
                            failure = chunk
                            break
                        batch.extend(chunk)
                        eof = not chunk
                    end = eof or failure is not None
                    filtered = replies.Feed(bytes(batch)) if disabled != "replies" else bytes(batch)
                    if end:
                        filtered += replies.Flush()
                    text = decoder.decode(filtered, final=end)
                if not text:
                    continue
                await live.wait()
                for item in WriteChunks(text):
                    display.writeStarted = time.monotonic()
                    write = control.Call(WRITE, {**target, "args": {"data": item}})
                    if disabled == "order":
                        inFlight.append(asyncio.create_task(write))
                        if len(inFlight) >= 4:
                            await inFlight.popleft()
                    else:
                        await write
            while inFlight:
                await inFlight.popleft()
            if failure is not None:
                raise failure
        finally:
            for task in inFlight:
                task.cancel()
            await asyncio.gather(*inFlight, return_exceptions=True)


async def Resize(control, target, fd, previous):
    rows, columns, width, height = struct.unpack("HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, bytes(8)))
    size = (rows, columns, width, height)
    if size != previous and columns and rows:
        args = {"columns": columns, "rows": rows}
        if width and height:
            args.update(cell_width_px=width // columns, cell_height_px=height // rows)
        await control.Call(RESIZE, {**target, "args": args})
    return size


async def SendResize(control, target, fd, live, changed, resizeAgain, lastSize):
    while True:
        await changed.wait()
        await live.wait()
        changed.clear()
        previous = None if resizeAgain.is_set() else lastSize
        resizeAgain.clear()
        lastSize = await Resize(control, target, fd, previous)


class Display:
    def __init__(self, output, tee, stats):
        self.output = output
        self.tee = tee
        self.isTty = os.isatty(output.fileno())
        self.writeStarted = None
        self.samples = deque(maxlen=10000) if stats else None
        self.paintStarted = False
        self.themed = False
        self.foreignOwner = False
        self.closing = False

    def Write(self, data):
        try:
            self.output.write(data)
            self.output.flush()
            if self.tee:
                self.tee.write(data)
                self.tee.flush()
        except OSError as error:
            raise ProtocolError("could not write terminal output") from error
        self.paintStarted = True

    def Live(self, vt):
        if self.samples is not None and self.writeStarted is not None:
            self.samples.append((time.monotonic() - self.writeStarted) * 1000)
        self.writeStarted = None
        self.Write(vt)

    def Event(self, event, clientId):
        kind = event.get("type")
        if kind == "resize" and "owner" in event:
            owner = event["owner"]
            foreign = isinstance(owner, str) and bool(owner) and owner != clientId
            released = self.foreignOwner and (owner is None or owner == clientId)
            self.foreignOwner = foreign
            return released
        elif kind == "theme" and self.isTty:
            commands = []
            for number, component in ((10, "foreground"), (11, "background"), (12, "cursor")):
                value = event.get(component)
                if isinstance(value, str) and re.fullmatch(r"#?[0-9a-fA-F]{6}", value):
                    commands.append(f"\x1b]{number};#{value.lstrip('#')}\x1b\\")
                elif self.themed:
                    commands.append(f"\x1b]{100 + number}\x1b\\")
            palette = event.get("palette")
            if isinstance(palette, list):
                commands.append("\x1b]104\x1b\\")
                for entry in palette:
                    if isinstance(entry, str) and (match := re.fullmatch(r"([0-9]{1,3})=#?([0-9a-fA-F]{6})", entry)):
                        if int(match[1]) < 256:
                            commands.append(f"\x1b]4;{match[1]};#{match[2]}\x1b\\")
            if commands:
                self.Write("".join(commands).encode("ascii"))
                self.themed = True
        return False

    def Finish(self):
        if self.isTty and self.paintStarted:
            self.Write(b"\x1b[?1000;1002;1003;1004;1005;1006;1015;1016;2004;1049l\x1b[<u\x1b[0m\x1b[?25h")
            if self.themed:
                self.Write(b"\x1b]104\x1b\\\x1b]110\x1b\\\x1b]111\x1b\\\x1b]112\x1b\\")
        if self.samples is not None:
            samples = sorted(self.samples)
            if samples:
                print(f"rex attach: write→VT ms n={len(samples)} p50={samples[len(samples)//2]:.3f} "
                      f"p99={samples[(99*len(samples)-1)//100]:.3f} max={samples[-1]:.3f}", file=sys.stderr)
            else:
                print("rex attach: write→VT sample count 0", file=sys.stderr)


async def ReadFirstPaint(control, target):
    result = await control.Call(FORMAT, {**target, "args": {
        "format": "vt", "extra_cursor": True, "extra_modes": True,
        "extra_kitty_keyboard": True, "extra_scrolling_region": True, "extra_style": True,
        "extra_charsets": True, "extra_keyboard": True, "max_bytes": FORMAT_PAGE_BYTES,
    }})
    content = result.get("content")
    if not isinstance(content, str):
        raise ProtocolError("invalid Rex terminal format content")
    if "id" not in result:
        return content.encode("utf-8")

    blobId = result["id"]
    if type(blobId) is not int or blobId <= 0:
        raise ProtocolError("invalid Rex terminal format blob ID")
    output = bytearray(content.encode("utf-8"))
    while True:
        page = await control.Call(BLOB_READ, {**target, "args": {
            "id": blobId, "offset": len(output), "max_bytes": FORMAT_PAGE_BYTES,
        }})
        data = page.get("data")
        eof = page.get("eof")
        if page.get("id") != blobId or not isinstance(data, str) or type(eof) is not bool or not (data or eof):
            raise ProtocolError("invalid Rex terminal format blob page")
        output.extend(data.encode("utf-8"))
        if eof:
            return bytes(output)


async def ReceiveTerminal(control, target, socketPath, display, live, changed, resizeAgain, disabled, abort, stop):
    await control.ready.wait()
    token = None
    offset = 0
    demux = None
    paint = display.isTty and disabled != "modes"
    delay = 0.1
    while True:
        resuming = token is not None
        if resuming:
            start = DataResume(token, offset)
        else:
            if live.is_set():
                print("rex attach: terminal stream could not resume; output may be missing", file=sys.stderr)
            live.clear()
            if paint:
                firstPaint = await ReadFirstPaint(control, target)
            result = await control.Call("data.connect", {
                **target, "data_ref_id": "terminal", "subprotocol": DATA_PROTOCOL,
            })
            start = DataHello(result.get("ticket"))
        welcomed = False
        data = None
        try:
            data = await Connect(socketPath, "/api/data", DATA_PROTOCOL, 65536)
            abort["data"] = data.transport.abort
            if data.subprotocol != DATA_PROTOCOL:
                raise ProtocolError("Rex did not negotiate the terminal data subprotocol")
            await data.send(start)
            response = await asyncio.wait_for(data.recv(), REQUEST_TIMEOUT)
            if isinstance(response, bytes) and len(response) == 2 and response[0] == 0x82:
                if resuming:
                    token = None
                    continue
                raise ProtocolError(f"Rex rejected the data ticket (0x{response[1]:02x})")
            token, nonce = DataWelcome(response)
            welcomed = True
            if resuming and demux.nonce != nonce:
                token = None
                continue
            if not resuming:
                demux = TerminalDemux(nonce, disabled != "nonce")
                offset = 0
            while True:
                chunk = await data.recv()
                if not isinstance(chunk, bytes) or not chunk:
                    raise ProtocolError("expected bytes on the Rex terminal stream")
                vt = demux.Feed(chunk)
                offset += len(chunk)
                if demux.live and not live.is_set():
                    if paint:
                        # shortcut: the format response has no data-stream offset, so live writes during the handoff can be missed.
                        # Rex omits default keyboard flags. Isolate the host mode before replaying the remote one.
                        display.Write(b"\x1b[>0u")
                        display.Write(firstPaint)
                        paint = False
                    live.set()
                    changed.set()
                if vt:
                    display.Live(vt)
                for event in demux.events:
                    if display.Event(event, control.clientId) and display.isTty:
                        resizeAgain.set()
                        changed.set()
                    if event.get("type") == "child_exited" and type(code := event.get("exit_code")) is int:
                        raise RelayExit(code)
                delay = 0.1
        except asyncio.CancelledError:
            if data is not None and stop.is_set():
                await data.close()
            raise
        except ConnectionClosed as error:
            code = error.rcvd.code if error.rcvd else None
            if code == 4000 or (welcomed and code == 1000):
                return
            if code == 1013 or disabled == "resume":
                token = None
            elif code not in (None, 1001):
                raise ProtocolError(f"Rex terminal stream closed ({code})") from error
        except (OSError, TimeoutError):
            pass
        finally:
            abort.pop("data", None)
            if data is not None:
                data.transport.abort()
        await asyncio.sleep(delay)
        delay = min(delay * 2, 2)


@contextmanager
def RawInput(fd):
    if not os.isatty(fd):
        yield
        return
    original = termios.tcgetattr(fd)
    tty.setraw(fd)
    try:
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, original)


async def RunRelay(socketPath, session, block, inputFd, display, revision, disabled):
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    changed = asyncio.Event()
    resizeAgain = asyncio.Event()
    abort = {}

    def Drop(plane):
        if disconnect := abort.get(plane):
            disconnect()

    def Close():
        display.closing = True
        stop.set()

    signals = {
        signal.SIGWINCH: changed.set, signal.SIGTERM: Close, signal.SIGHUP: Close,
        signal.SIGUSR1: lambda: Drop("data"), signal.SIGUSR2: lambda: Drop("control"),
    }
    target = {}
    controlToken = None
    link = ControlLink()
    live = asyncio.Event()
    fd = display.output.fileno()
    initialSize = None
    attached = False

    async def Attached(control):
        nonlocal initialSize, attached
        sessionId = target.get("session_id") or await control.Resolve("session", session)
        try:
            await control.Call("session.attach", {"session_id": sessionId})
        except ProtocolError as error:
            if target and "not_found" in str(error):
                raise RelayExit(0) from error
            raise
        firstAttach = not target
        if firstAttach:
            blockId = await control.Resolve("block", block or "", sessionId)
            target.update(session_id=sessionId, block_id=blockId)
        if display.isTty:
            # A lost take reply must not make a reconnect steal the block back.
            if firstAttach or link.clientId != control.clientId:
                await control.Call("session.own_block", {
                    "session_id": sessionId, "block_ids": [target["block_id"]],
                    "mode": "take" if firstAttach else "request",
                })
            if not attached:
                initialSize = await Resize(control, target, fd, None)
            else:
                resizeAgain.set()
                changed.set()
        if attached and link.clientId != control.clientId:
            Drop("data")
        link.Attach(control)
        attached = True
        await control.socket.wait_closed()

    async def RunConnections():
        nonlocal controlToken
        while True:
            control = None
            try:
                socket = await Connect(socketPath, "/api/control", CONTROL_PROTOCOL, CONTROL_MAX_MESSAGE)
                control = Control(socket, revision, display.samples is not None or display.tee is not None)
                abort["control"] = lambda: link.Abort(control)
                if socket.subprotocol != CONTROL_PROTOCOL:
                    raise ProtocolError("Rex did not negotiate the control subprotocol")
                controlToken = await control.Hello(controlToken)

                def OwnerChanged(message):
                    if not display.isTty or not target or not isinstance(message, dict) or message.get("type") != "session_event":
                        return
                    sessionEvent = message.get("payload") or {}
                    if sessionEvent.get("session_id") != target["session_id"]:
                        return
                    event = sessionEvent.get("event") or {}
                    if event.get("type") != "block_owner_changed":
                        return
                    change = event.get("payload") or {}
                    if (change.get("block_id") == target["block_id"]
                            and change.get("previous") not in (None, control.clientId)
                            and change.get("owner") in (None, control.clientId)):
                        display.foreignOwner = False
                        resizeAgain.set()
                        changed.set()

                async def ReadControl():
                    try:
                        await control.Read(OwnerChanged)
                    finally:
                        link.Detach(control)

                await UntilOne(ReadControl(), Attached(control))
            except asyncio.CancelledError:
                if control is not None and stop.is_set():
                    await control.socket.close()
                raise
            except (ConnectionClosed, OSError, TimeoutError) as error:
                if not target:
                    raise ProtocolError(f"could not attach to Rex at {socketPath}") from error
            finally:
                abort.pop("control", None)
                if control is not None:
                    link.Abort(control)
            await asyncio.sleep(0.25)

    async def RelayInput():
        await SendInput(link, target, inputFd, live, display, disabled)
        stop.set()

    async def RelayResize():
        await link.ready.wait()
        await SendResize(link, target, fd, live, changed, resizeAgain, initialSize)

    for signum, callback in signals.items():
        loop.add_signal_handler(signum, callback)
    try:
        with RawInput(inputFd):
            operations = [
                RunConnections(), RelayInput(), stop.wait(),
                ReceiveTerminal(link, target, socketPath, display, live, changed, resizeAgain, disabled, abort, stop),
            ]
            if display.isTty:
                operations.append(RelayResize())
            await UntilOne(*operations)
    finally:
        for signum in signals:
            loop.remove_signal_handler(signum)
        display.Finish()


def Main(args=None):
    if sys.version_info < (3, 11):
        print(PYTHON_FLOOR, file=sys.stderr)
        return 1
    defaultSocket = Path.home() / "Library/Application Support/rex/server.sock"
    parser = argparse.ArgumentParser(prog="rex.py", description="Attach one Rex terminal to this window")
    commands = parser.add_subparsers(dest="command", required=True)
    attach = commands.add_parser("attach", help="attach one terminal block")
    attach.add_argument("session")
    attach.add_argument("block", nargs="?")
    attach.add_argument("--socket", default=str(defaultSocket), help="Rex primary Unix socket path")
    options = parser.parse_args(args)
    display = None
    try:
        if os.environ.get("REX_SERVER", "").startswith(("http:", "https:", "ws:", "wss:")):
            raise ProtocolError("Rex relay requires a Unix socket")
        revision = int(os.environ.get("REX_RELAY_API_REVISION", str(API_REVISION)))
        disabled = os.environ.get("REX_RELAY_DISABLE") or None
        if disabled not in {None, "order", "nonce", "replies", "resume", "modes"}:
            raise ProtocolError("unknown REX_RELAY_DISABLE test hook")
        teePath = os.environ.get("REX_RELAY_TEE")
        tee = open(teePath, "ab") if teePath else None
        try:
            display = Display(sys.stdout.buffer, tee, os.environ.get("REX_RELAY_STATS") == "1")
            asyncio.run(RunRelay(os.path.expanduser(options.socket), options.session, options.block,
                                 sys.stdin.fileno(), display, revision, disabled))
        finally:
            if tee:
                tee.close()
    except RelayExit as error:
        if error.code:
            print(f"rex attach: terminal program exited ({error.code})", file=sys.stderr)
        return error.code if 0 <= error.code <= 255 else 1
    except (OSError, ProtocolError, WebSocketException, KeyError, TypeError, IndexError, ValueError) as error:
        # After SIGTERM or SIGHUP the window is closing, so an error raised during shutdown is not held.
        return Fail(f"rex attach: {error}", hold=display is None or not display.closing)
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
