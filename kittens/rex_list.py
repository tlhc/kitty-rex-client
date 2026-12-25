"""Rex session snapshot and terminal picker for kittens/rex.py.

Stdlib only: it runs in kitty's embedded Python (no websockets) and in any python3.
"""

import base64
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import termios
import time
import tty
import unicodedata

from rex_protocol import API_MIN_REVISION, API_REVISION, CONTROL_PROTOCOL

TERMINAL = "com.superlogical.terminal"
DEFAULT_REX = (Path.home() / "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current"
               / "Rex Server.app/Contents/MacOS/rex")
# What the footer offers, most useful first: hints that do not fit are left out from the end.
HINTS = (("enter", "attach"), ("space", "select"), ("n", "new"), ("q", "quit"), ("ctrl+/", "preview"),
         ("1-9 A-Z", "attach row"), ("j/k", "move"))
EMPTY_HINTS = (("n", "new"), ("q", "quit"))
NEW_HINTS = (("r", "right"), ("b", "below"), ("w", "window"), ("s", "session"), ("esc", "cancel"))
CHECKED_HINTS = (("enter", "open in tabs"), ("shift+enter", "open here"), ("space", "select"))
PREVIEW_HINTS = (("ctrl+/", "hide"),)
# The list box beside a preview is at least this wide: room for four HINTS, or two CHECKED_HINTS.
LIST_COLUMNS = 47
LOADING = "rex \u2026"
EMPTY = "no terminals"
RESET = "\x1b[22;27;39m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
RULE = "\u2500"
VERTICAL = "\u2502"
TOP_CORNERS = "\u256d\u256e"
BOTTOM_CORNERS = "\u2570\u256f"
# A session's further blocks hang off its first row; the last one closes the branch.
BRANCH, LAST_BRANCH = "\u251c\u2500", "\u2570\u2500"
# The cursor bar on the left edge of the box and the scroll thumb on the right one.
HALF_BLOCK = "\u258c"
# kitty draws these rounded ends itself, whatever the font.
BADGE_ENDS = "\ue0b6\ue0b4"
ROW_KEYS = "123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
FOCUSED_MARK = "\u25cf"
CHECK_MARK = "\u2713"
# The preview box shows the cursor row's last screen when the picker is at least this wide; ctrl+/ toggles it.
PREVIEW_COLUMNS = 100
PREVIEW_BUDGET = 0.25
# Raw bytes read from the end of a block's output, whatever size the block reports, and pages allowed for them.
PREVIEW_BYTES = 262144
PREVIEW_PAGES = 16
BLOB_PAGE_BYTES = 262144
# Block output is written into a kitty window that has remote control on, so only SGR survives: any other escape
# sequence, such as DCS @kitty-cmd, would be acted on by kitty. String sequences (OSC, DCS, APC, PM, SOS) are taken
# whole, up to BEL, ST or the end of the line, so their bodies are not drawn as text.
PREVIEW_TOKEN = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[\]P_^X][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[ -/]*[0-~]|.", re.S)
SGR = re.compile(r"\x1b\[[0-9;:]*m")
# Rex's vt format writes skipped cells as cursor-forward, and erased cells as ECH followed by cursor-forward.
CURSOR_FORWARD = re.compile(r"\x1b\[([0-9]*)C")
RPC_TIMEOUT = 10
# The picker first asks the local Rex server directly over its control WebSocket, the socket and API revision the
# relay uses. Each loader gets a slice of RPC_TIMEOUT; when one fails the next takes over: the `rex do` script, then
# the parallel CLI loader.
CONTROL_SOCKET = Path.home() / "Library/Application Support/rex/server.sock"
CONTROL_BUDGET = 1
# Requests in flight at once. Sixteen of them fit the 8 KiB Unix socket buffers, so writes never wait on reads.
CONTROL_BATCH = 16
MAX_CONTROL_MESSAGE = 1048576
MAX_CONTROL_HEADER = 16384
WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SCRIPT_BUDGET = 4
SCRIPT_CALL_TIMEOUT = "1s"
# One `rex do` process and connection replaces a CLI spawn per request. Every reply is tagged
# {ok = result} or {err = message}, so one failed request only marks its own row.
SNAPSHOT_SCRIPT = """
local terminal = "com.superlogical.terminal"
local function Call(method, payload)
  local result, err = rex.call(method, payload)
  if result == nil then return {err = tostring(err)} end
  return {ok = result}
end
local listed = Call("session.list", {})
if listed.err then error(listed.err, 0) end
local out, owned = {sessions = {}}, false
for _, session in ipairs(listed.ok.sessions or {}) do
  local id = session.session_id
  local attached = Call("session.attach", {session_id = id})
  local view = attached.err and attached or {ok = attached.ok.view or {}}
  local entry = {session = session, view = view, inventory = Call("session.list_blocks", {session_id = id}),
                 blocks = {}}
  local function Add(block)
    local blockId = block.block_id
    if block.creator_name == terminal and blockId and not entry.blocks[blockId] then
      local target = {session_id = id, block_id = blockId, args = {}}
      local size = Call(terminal .. ".size", target)
      owned = owned or (size.ok ~= nil and size.ok.owner ~= nil)
      local resume = Call(terminal .. ".program_resume_records", target)
      -- Never serialize restart commands or their environment into the snapshot.
      if resume.ok then
        for i, record in ipairs(resume.ok.records or {}) do
          resume.ok.records[i] = {chosen = record.chosen or false, trusted = record.trusted or false}
        end
      end
      entry.blocks[blockId] = {size = size, resume = resume, status = Call(terminal .. ".program_status", target),
                               process = Call(terminal .. ".process", target)}
    end
  end
  for _, window in ipairs((view.ok or {}).windows or {}) do
    for _, layer in ipairs(window.layers or {}) do
      for _, block in ipairs(layer.blocks or {}) do Add(block) end
    end
  end
  for _, block in ipairs((entry.inventory.ok or {}).blocks or {}) do Add(block) end
  out.sessions[#out.sessions + 1] = entry
end
if owned then out.clients = Call("client.list", {}) end
return out
"""
STATE_MARKS = {
    "working": ("\u25b8", GREEN),
    "blocked": ("!", RED),
    "idle": ("\u25cb", "\x1b[2;36m"),
    "done": ("\u00b7", DIM),
    "error": ("x", RED),
}
KEYS = {
    b"\x1b[A": "up", b"\x1bOA": "up", b"k": "up", b"\x10": "up",
    b"\x1b[B": "down", b"\x1bOB": "down", b"j": "down", b"\x0e": "down",
    b"\r": "enter", b"\n": "enter", b"\x1b": "quit", b"q": "quit", b"\x03": "quit", b"\x1f": "preview",
    b" ": "check", b"n": "new", b"r": "right", b"b": "below", b"w": "window", b"s": "session",
}
# kitty keyboard protocol flag 1 (disambiguate): Escape arrives as CSI 27 u, so a lone ESC byte is always the start of
# a sequence and the picker never has to guess. Terminals without the protocol ignore it and keep legacy bytes.
KEYBOARD_PUSH = "\x1b[>1u"
KEYBOARD_POP = "\x1b[<u"
# Under flag 1 kitty reports Caps Lock (64) and Num Lock (128) in the modifier field, sends keypad keys as their own
# code points, and separates Ctrl+[ / Ctrl+J / Ctrl+M from Escape and Enter. Codes and modifiers are kitty's.
CSI_KEY = re.compile(rb"\x1b\[(\d*)(?:;(\d+))?([ABu])")
LOCK_MODIFIERS = 64 | 128
SHIFT = 1
CTRL = 4
CSI_U_ACTIONS = {
    (27, 0): "quit", (99, CTRL): "quit", (91, CTRL): "quit",
    (110, CTRL): "down", (112, CTRL): "up", (106, CTRL): "enter", (109, CTRL): "enter",
    (57414, 0): "enter", (57419, 0): "up", (57420, 0): "down", (47, CTRL): "preview", (13, SHIFT): "open-here",
}
KEYPAD_ZERO, KEYPAD_NINE = 57399, 57408


def Theme(value):
    colors = [tuple(bytes.fromhex(color)) for color in re.findall(r"#([0-9a-f]{6})\b", value)]
    return colors if len(colors) == 3 else None


# kitty's background and the two ends of the frame gradient, which handle_result hands to the overlay. Without them, as
# when `list` runs in a terminal, the frame is dim and the cursor row reversed.
THEME = Theme(os.environ.get("REX_OVERLAY_COLORS", ""))


class RexError(Exception):
    pass


class ControlUnavailable(RexError):
    pass


class Control:
    # One short-lived Rex control connection: the part of RFC 6455 that JSON text messages over the Unix socket need.
    def __init__(self, deadline):
        # The CLI honours these two; the direct socket is only the same server when neither is set.
        if os.environ.get("REX_SERVER") or os.environ.get("REX_BIN"):
            raise ControlUnavailable("REX_SERVER or REX_BIN selects how Rex is reached")
        import hashlib

        self.deadline = deadline
        self.buffer = bytearray()
        self.requestId = 0
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.Limit()
            self.sock.connect(str(CONTROL_SOCKET))
            key = base64.b64encode(os.urandom(16)).decode()
            self.Limit()
            self.sock.sendall((
                "GET /api/control HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Protocol: {CONTROL_PROTOCOL}\r\n\r\n").encode())
            while b"\r\n\r\n" not in self.buffer and len(self.buffer) <= MAX_CONTROL_HEADER:
                self.Fill()
            head, terminator, rest = bytes(self.buffer).partition(b"\r\n\r\n")
            if not terminator or len(head) > MAX_CONTROL_HEADER:
                raise ControlUnavailable("Rex control handshake is too long")
            lines = head.decode("latin-1").split("\r\n")
            headers = {}
            for name, _, value in (line.partition(":") for line in lines[1:]):
                headers.setdefault(name.strip().lower(), []).append(value.strip())
            accept = base64.b64encode(hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()).decode()
            # Each of these may appear once; Connection may be split over several lines.
            if (lines[0].split(" ")[:2] != ["HTTP/1.1", "101"]
                    or [value.lower() for value in headers.get("upgrade", [])] != ["websocket"]
                    or "upgrade" not in [token.strip().lower() for value in headers.get("connection", [])
                                         for token in value.split(",")]
                    or headers.get("sec-websocket-accept") != [accept]
                    or headers.get("sec-websocket-protocol") != [CONTROL_PROTOCOL]
                    or "sec-websocket-extensions" in headers):
                raise ControlUnavailable(f"Rex refused the control connection ({lines[0]})")
            self.buffer = bytearray(rest)
            self.Frame(1, json.dumps({
                "type": "hello", "api_revision": API_REVISION, "api_min_revision": API_MIN_REVISION,
                "client": {"kind": "cli", "name": "kitty-rex-picker"}}).encode())
            welcome = self.Receive()
            revision = welcome.get("api_revision")
            if (welcome.get("type"), welcome.get("protocol")) != ("welcome", CONTROL_PROTOCOL) \
                    or type(revision) is not int or not API_MIN_REVISION <= revision <= API_REVISION:
                raise ControlUnavailable(f"Rex API revision {API_MIN_REVISION}-{API_REVISION} required")
            self.revision = revision
        except BaseException:
            self.sock.close()
            raise

    def Limit(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ControlUnavailable("Rex control deadline exceeded")
        self.sock.settimeout(remaining)

    def Fill(self):
        self.Limit()
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ControlUnavailable("Rex closed the control connection")
        self.buffer += chunk

    def Need(self, size):
        while len(self.buffer) < size:
            self.Fill()

    def Frame(self, opcode, payload):
        size = len(payload)
        head = bytes([0x80 | opcode])
        head += bytes([0x80 | size]) if size < 126 else b"\xfe" + struct.pack(">H", size) if size < 65536 \
            else b"\xff" + struct.pack(">Q", size)
        mask = os.urandom(4)
        masked = int.from_bytes(payload, "big") ^ int.from_bytes((mask * (size // 4 + 1))[:size], "big")
        self.Limit()
        self.sock.sendall(head + mask + masked.to_bytes(size, "big"))

    def Receive(self):
        message = None
        while True:
            self.Need(2)
            first, second = self.buffer[0], self.buffer[1]
            final, opcode, size, offset = first & 0x80, first & 0x0f, second & 0x7f, 2
            if size > 125:
                offset = 4 if size == 126 else 10
                self.Need(offset)
                size = int.from_bytes(self.buffer[2:offset], "big")
                if size < (126 if offset == 4 else 65536):
                    raise ControlUnavailable("unexpected Rex control frame length")
            control = opcode >= 8
            # Reserved bits, a masked server frame, an opcode outside text/continuation/close/ping/pong, a fragmented
            # or long control frame, continuation out of order, or a message beyond the limit. A ping between two
            # fragments is not part of the message it interrupts.
            if (first & 0x70 or second & 0x80 or opcode not in (0, 1, 8, 9, 10) or (control and (not final or offset > 2))
                    or (not control and ((opcode == 0) == (message is None)
                                         or size + len(message or b"") > MAX_CONTROL_MESSAGE))):
                raise ControlUnavailable("unexpected Rex control frame")
            self.Need(offset + size)
            payload = bytes(self.buffer[offset:offset + size])
            del self.buffer[:offset + size]
            if opcode == 8:
                self.Close()
                raise ControlUnavailable("Rex closed the control connection")
            if opcode == 9:
                self.Frame(10, payload)
            elif not control:
                message = (message or bytearray()) + payload
                if final:
                    # json.loads would also accept UTF-16 and UTF-32 bytes; a text message is UTF-8.
                    value = json.loads(message.decode("utf-8"))
                    if not isinstance(value, dict):
                        raise ControlUnavailable("unexpected Rex control message")
                    return value

    def Call(self, requests):
        replies = []
        for start in range(0, len(requests), CONTROL_BATCH):
            pending = {}
            for method, payload in requests[start:start + CONTROL_BATCH]:
                self.requestId += 1
                pending[str(self.requestId)] = None
                self.Frame(1, json.dumps({"type": "request", "id": str(self.requestId), "method": method,
                                          "payload": payload}, separators=(",", ":")).encode())
            while None in pending.values():
                message = self.Receive()
                if message.get("type") != "response" or message.get("id") not in pending:
                    continue
                error, payload = message.get("error"), message.get("payload")
                if isinstance(error, dict):
                    pending[message["id"]] = {"err": str(error.get("message") or error.get("code") or "failed"),
                                              "code": error.get("code"), "status": error.get("status")}
                elif isinstance(payload, dict):
                    pending[message["id"]] = {"ok": payload}
                else:
                    raise ControlUnavailable("unexpected Rex control response")
            replies.extend(pending.values())
        return replies

    def Close(self):
        try:
            self.Frame(8, struct.pack(">H", 1000))
        except (OSError, RexError):
            pass
        self.sock.close()


def RexBinary():
    candidate = os.environ.get("REX_BIN") or shutil.which("rex") or str(DEFAULT_REX)
    if not os.access(candidate, os.X_OK):
        raise RexError(f"rex CLI not found at {candidate}; set REX_BIN")
    return candidate


def RunJson(rex, *args, deadline=None, script=None, env=None):
    timeout = RPC_TIMEOUT if deadline is None else deadline - time.monotonic()
    if timeout <= 0:
        raise RexError("Rex snapshot deadline exceeded")
    try:
        done = subprocess.run([rex, "--autostart=false", *args], input=script, env=env, capture_output=True,
                              text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError) as error:
        raise RexError(f"rex {' '.join(args[:3])}: {error}") from None
    if done.returncode:
        detail = done.stderr.strip().splitlines()
        raise RexError(detail[-1] if detail else f"rex {' '.join(args[:3])} exited {done.returncode}")
    try:
        return json.loads(done.stdout)
    except ValueError:
        raise RexError(f"rex {' '.join(args[:3])}: invalid JSON") from None


def ListBlocks(view, listed=()):
    entries = []
    seen = set()

    def Add(block, windowId=None, focusedId=None):
        blockId = block.get("block_id")
        if block.get("creator_name") == TERMINAL and blockId and blockId not in seen:
            seen.add(blockId)
            entries.append({"label": block.get("label"), "id": ShortId(blockId), "block_id": blockId,
                            "window_id": windowId, "focused": blockId == focusedId})

    for window in view.get("windows") or []:
        for layer in window.get("layers") or []:
            for block in layer.get("blocks") or []:
                Add(block, window.get("window_id"), window.get("focused_block_id"))
    for block in listed:
        Add(block)
    return entries


def PickBlock(view):
    active = view.get("active_window_id")
    windows = sorted(view.get("windows") or [], key=lambda window: window.get("window_id") != active)
    blocks = ListBlocks({"windows": windows})
    for block in blocks:
        if block["window_id"] == active and block["focused"]:
            return block
    return {**blocks[0], "focused": False} if blocks else None


def SessionFields(session):
    return {"label": session.get("label"), "id": ShortId(session.get("session_id")),
            "session_id": session.get("session_id")}


def BlockDetails(block, clients, size, error=None):
    row = {"block": block, "size": None, "owner": None}
    if isinstance(size, dict):
        row["size"] = {key: size.get(key) for key in ("columns", "rows", "cell_width_px", "cell_height_px")}
        if owner := size.get("owner"):
            info = (clients.get(owner) or {}).get("info") or {}
            row["owner"] = {"client_id": owner, **{key: info.get(key) for key in ("name", "label", "platform", "kind")}}
    if error is not None:
        row["error"] = str(error)
    elif block is None:
        row["error"] = "no terminal block"
    return row


def Row(session, block, size, clients, error=None):
    return {**SessionFields(session), **BlockDetails(block, clients, size, error)}


def TerminalCall(rex, method, sessionId, blockId, deadline=None):
    target = json.dumps({"session_id": sessionId, "block_id": blockId, "args": {}})
    return RunJson(rex, "api", "call", "-s", sessionId, f"{TERMINAL}.{method}", target, deadline=deadline)


def TerminalSize(rex, sessionId, blockId, deadline=None):
    return TerminalCall(rex, "size", sessionId, blockId, deadline)


def ClientMap(payload):
    return {client.get("client_id"): client for client in payload.get("clients") or []}


def Clients(rex, deadline=None):
    return ClientMap(RunJson(rex, "api", "call", "client.list", deadline=deadline))


def AgentName(value):
    return value.strip() if isinstance(value, str) else ""


def ReportedAgent(payload):
    records = payload.get("records") if isinstance(payload, dict) else None
    if not isinstance(records, list) or not all(isinstance(record, dict) and isinstance(record.get("id", ""), str)
                                                for record in records):
        return None, False
    named = [(record, app) for record in records
             if (app := AgentName(record.get("effective_app")) or AgentName(record.get("app")))]
    if not named:
        return None, True
    root = next((item for item in named if "id" not in item[0]), None)
    if root is None and len({app for _, app in named}) > 1:
        return None, False
    record, app = root or min(named, key=lambda item: item[0]["id"].count("/"))
    return {"app": app, "state": AgentName(record.get("state")) or None, "source": "program_status"}, False


def ForegroundAgent(payload):
    foreground = payload.get("foreground") if isinstance(payload, dict) else None
    if isinstance(foreground, dict) and (app := AgentName(foreground.get("name"))):
        return {"app": app, "state": None, "source": "foreground"}
    return None


def Snapshot(rex):
    deadline = time.monotonic() + RPC_TIMEOUT
    try:
        return ControlSnapshot(min(deadline, time.monotonic() + CONTROL_BUDGET))
    except RexError:
        pass
    try:
        return ScriptSnapshot(rex, min(deadline, time.monotonic() + SCRIPT_BUDGET))
    except RexError:
        return SpawnSnapshot(rex, deadline)


@contextmanager
def ControlSession(deadline):
    # Anything unexpected on the wire becomes ControlUnavailable, so callers fall back to the rex CLI.
    try:
        control = Control(deadline)
        try:
            yield control
        finally:
            control.Close()
    except (OSError, ValueError, LookupError, TypeError, AttributeError, struct.error) as error:
        raise ControlUnavailable(f"Rex control connection: {error!r}") from None


def ControlSnapshot(deadline):
    with ControlSession(deadline) as control:
        sessions = Reply(control.Call([("session.list", {})])[0])[0]["sessions"]
        # A session-scoped call only works once session.attach has answered, so each step is its own round trip, and
        # a session that could not be attached reports that error for its inventory too.
        attached = control.Call([("session.attach", {"session_id": session["session_id"]}) for session in sessions])
        listed = iter(control.Call([("session.list_blocks", {"session_id": session["session_id"]})
                                    for session, attach in zip(sessions, attached) if "ok" in attach]))
        entries, targets = [], []
        for session, attach in zip(sessions, attached):
            view = {"ok": attach["ok"].get("view")} if "ok" in attach else attach
            inventory = next(listed) if "ok" in attach else attach
            entry = {"session": session, "view": view, "inventory": inventory, "blocks": {}}
            entries.append(entry)
            for block in ListBlocks(view.get("ok") or {}, (inventory.get("ok") or {}).get("blocks") or []):
                targets.append((entry["blocks"], block["block_id"],
                                {"session_id": session["session_id"], "block_id": block["block_id"], "args": {}}))
        replies = iter(control.Call([(f"{TERMINAL}.{method}", target) for _, _, target in targets
                                     for method in ("size", "program_status", "process", "program_resume_records")]))
        owned = False
        for blocks, blockId, _ in targets:
            blocks[blockId] = {"size": next(replies), "status": next(replies),
                               "process": next(replies), "resume": next(replies)}
            owned = owned or bool((blocks[blockId]["size"].get("ok") or {}).get("owner"))
        data = {"sessions": entries}
        if owned:
            data["clients"] = control.Call([("client.list", {})])[0]
        return FromEnvelopes(data)


def Reply(value):
    if "ok" in value:
        return value["ok"], None
    return None, RexError(value["err"])


def ScriptSnapshot(rex, deadline):
    # rex do resolves a default target from these, and fails when it names a session or block this server lacks.
    env = {key: value for key, value in os.environ.items() if key not in ("REX_SESSION", "REX_BLOCK")}
    return FromEnvelopes(RunJson(rex, "do", "-", "--json", "--timeout", SCRIPT_CALL_TIMEOUT, deadline=deadline,
                                 script=SNAPSHOT_SCRIPT, env=env))


def ResumeState(payload):
    records = payload.get("records") if isinstance(payload, dict) else None
    if not isinstance(records, list):
        return "?"
    for record in records:
        if not isinstance(record, dict):
            return "?"
        if record.get("chosen") is True:
            return "ready" if record.get("trusted") is True else "check"
    return "none"


def FromEnvelopes(data):
    # data is what SNAPSHOT_SCRIPT returns; ControlSnapshot builds the same shape from its own replies.
    sessions, inspected, measured, agents, resumes = [], [], {}, {}, {}
    try:
        # Lua prints an empty array as {}; anything else that is not a list is a broken result.
        entries = [] if data["sessions"] == {} else data["sessions"]
        if not isinstance(entries, list):
            raise TypeError(f"sessions is {type(entries).__name__}")
        for entry in entries:
            session = entry["session"]
            if not isinstance(session["session_id"], str):
                raise TypeError("session_id is not a string")
            view, viewError = Reply(entry["view"])
            inventory, inventoryError = Reply(entry["inventory"])
            blocks = ListBlocks(view or {}, (inventory or {}).get("blocks") or [])
            for block in blocks:
                calls = entry["blocks"][block["block_id"]]
                target = session["session_id"], block["block_id"]
                measured[target] = Reply(calls["size"])
                resume = calls.get("resume", {}).get("ok")
                if isinstance(resume, dict) and resume.get("records") == {}:
                    resume = {"records": []}
                resumes[target] = ResumeState(resume)
                status = Reply(calls["status"])[0]
                if isinstance(status, dict) and status.get("records") == {}:
                    # Lua prints an empty array as {}.
                    status = {**status, "records": []}
                agent, needsProcess = ReportedAgent(status)
                agents[target] = ForegroundAgent(Reply(calls["process"])[0]) if needsProcess else agent
            sessions.append(session)
            inspected.append((PickBlock(view or {}), viewError, inventoryError, blocks))
        clients = ClientMap(Reply(data["clients"])[0] or {}) if "clients" in data else {}
        return Assemble(sessions, inspected, measured, agents, clients, resumes)
    except (KeyError, TypeError, AttributeError) as error:
        raise RexError(f"unexpected Rex snapshot result ({error!r})") from None


def SpawnSnapshot(rex, deadline):
    sessions = RunJson(rex, "ls", "--json", deadline=deadline).get("sessions") or []
    sessionIds = [session["session_id"] for session in sessions]

    def Inspect(request):
        sessionId, method = request
        try:
            return RunJson(rex, "api", "call", "-s", sessionId, method, deadline=deadline), None
        except RexError as error:
            return {}, error

    def Measure(target):
        try:
            return TerminalSize(rex, *target, deadline=deadline), None
        except RexError as error:
            return None, error

    def Enrich(method, target):
        try:
            return TerminalCall(rex, method, *target, deadline=deadline)
        except RexError:
            return None

    def Status(target):
        return ReportedAgent(Enrich("program_status", target))

    def Foreground(target):
        return ForegroundAgent(Enrich("process", target))

    from concurrent.futures import ThreadPoolExecutor

    inspected = []
    targets = {}
    clients = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        structure = pool.map(Inspect, ((sessionId, method) for sessionId in sessionIds
                                       for method in ("session.view", "session.list_blocks")))
        for sessionId in sessionIds:
            view, viewError = next(structure)
            inventory, inventoryError = next(structure)
            blocks = ListBlocks(view, inventory.get("blocks") or [])
            inspected.append((PickBlock(view), viewError, inventoryError, blocks))
            targets.update(dict.fromkeys((sessionId, block["block_id"]) for block in blocks))
        measured = dict(zip(targets, pool.map(Measure, targets)))
        if any(size and size.get("owner") for size, _ in measured.values()):
            try:
                clients = Clients(rex, deadline=deadline)
            except RexError:
                pass
        agents = {}
        fallback = []
        for target, (agent, needsProcess) in zip(targets, pool.map(Status, targets)):
            agents[target] = agent
            if needsProcess:
                fallback.append(target)
        agents.update(zip(fallback, pool.map(Foreground, fallback)))
        resumes = dict(zip(targets, pool.map(lambda t: ResumeState(Enrich("program_resume_records", t)), targets)))
    return Assemble(sessions, inspected, measured, agents, clients, resumes)


def Assemble(sessions, inspected, measured, agents, clients, resumes):
    result = []
    for session, (default, viewError, inventoryError, blocks) in zip(sessions, inspected):
        sessionId = session["session_id"]
        if default is None:
            legacy = Row(session, None, None, clients, viewError or (inventoryError if not blocks else None))
        else:
            size, error = measured[sessionId, default["block_id"]]
            legacy = Row(session, default if error is None else None, size, clients, error)
        legacy["blocks"] = [{**BlockDetails(block, clients, *measured[sessionId, block["block_id"]]),
                             "agent": agents[sessionId, block["block_id"]],
                             "resume": resumes[sessionId, block["block_id"]]} for block in blocks]
        result.append(legacy)
    return {"sessions": result}


def Rows(snapshot):
    rows = []
    for session in snapshot["sessions"]:
        if session["blocks"]:
            for block in session["blocks"]:
                row = {**SessionFields(session), **block}
                if session.get("error") and not row.get("error"):
                    row["error"] = session["error"]
                rows.append(row)
        else:
            rows.append({key: value for key, value in session.items() if key != "blocks"})
    return rows


def SelectedCursor(rows, selected):
    return next((index for index, item in enumerate(rows)
                 if (item.get("session_id"), (item.get("block") or {}).get("block_id")) == selected), 0)


def Refresh(rex, row, deadline=None):
    deadline = deadline or time.monotonic() + RPC_TIMEOUT
    try:
        size, clients = ControlRefresh(row, min(deadline, time.monotonic() + CONTROL_BUDGET))
    except ControlUnavailable:
        size = TerminalSize(rex, row["session_id"], row["block"]["block_id"], deadline)
        clients = {}
        if size.get("owner"):
            try:
                clients = Clients(rex, deadline=deadline)
            except RexError:
                pass
    return {**Row(row, row["block"], size, clients), "agent": row.get("agent"), "resume": row.get("resume")}


def ControlCreate(row, place, cwd):
    layout = {"block": {"flavor": TERMINAL + ".shell", "options": {"cwd": cwd}}}
    if place == "session":
        method, payload = "session.create", {"initial_windows": [{"layout": layout}]}
    else:
        method = "session.new_window" if place == "window" else "session.new_split"
        payload = {"session_id": row["session_id"], "layout": layout, "focus": False}
        if place != "window":
            payload.update(anchor_id=row["block"]["block_id"], side="after",
                           direction="horizontal" if place == "right" else "vertical")
    payload["idempotency_key"] = os.urandom(16).hex()
    instance = None
    deadline = time.monotonic() + RPC_TIMEOUT
    for attempt in range(2):
        try:
            with ControlSession(deadline if attempt else deadline - RPC_TIMEOUT / 2) as control:
                if control.revision < 26:
                    raise ControlUnavailable("Rex API revision 26 required for safe retries")
                status, = control.Call([("server.status", {})])
                current = status.get("ok", {}).get("instance_id")
                if not isinstance(current, str) or not current or (instance and current != instance):
                    raise ControlUnavailable("cannot verify the original Rex server")
                if place != "session":
                    attached, = control.Call([("session.attach", {"session_id": row["session_id"]})])
                    if "err" in attached:
                        raise RexError(attached["err"])
                instance = current
                reply, = control.Call([(method, payload)])
                if "err" in reply:
                    raise RexError(reply["err"])
                return reply["ok"]
        except ControlUnavailable:
            # Only fall back before sending. The CLI cannot replay our idempotency key.
            if instance is None:
                return None
            if attempt:
                raise RexError("creation unconfirmed, reopen the picker before retrying") from None


def NewTerminal(rex, row, place):
    # A login shell in a pane "right" of or "below" the row's block, in a new Rex "window" of the row's session, or in a
    # new "session". Rex keeps its focus, so other clients keep their view. The shell starts in the picker's
    # directory, which handle_result sets to the directory of the kitty window under the picker.
    anchor = (row.get("block") or {}).get("block_id")
    if place in ("right", "below") and not anchor:
        raise RexError("no terminal block to split")
    try:
        cwd = os.getcwd()
    except OSError as error:
        raise RexError(f"no working directory: {error}") from None
    try:
        made = ControlCreate(row, place, cwd)
        if made is None:
            if place == "session":
                made = RunJson(rex, "new", "--json", "-c", cwd)
            elif place == "window":
                made = RunJson(rex, "window", "new", "-s", row["session_id"], "--focus=false", "--json", "-c", cwd)
            else:
                made = RunJson(rex, "split", "-s", row["session_id"], "-b", anchor, "--split", place, "--focus=false",
                               "--json", "-c", cwd)
        if place == "session":
            row = {"session_id": made["session_id"]}
            made = made["initial_windows"][0]
        blockId = made["block_ids"][0]
    except (TypeError, KeyError, IndexError):
        blockId = None
    if not (isinstance(blockId, str) and isinstance(row.get("session_id"), str)):
        raise RexError("Rex did not report the new terminal block")
    return Row(row, {"label": None, "id": ShortId(blockId), "block_id": blockId}, None, {})


def ControlRefresh(row, deadline):
    target = {"session_id": row["session_id"], "block_id": row["block"]["block_id"], "args": {}}
    with ControlSession(deadline) as control:
        # A failed request is Rex's answer about this block, the same RexError the CLI would report; only trouble
        # with the connection itself sends Refresh to the CLI.
        for method, payload in (("session.attach", {"session_id": row["session_id"]}), (f"{TERMINAL}.size", target)):
            reply, = control.Call([(method, payload)])
            if "err" in reply:
                raise RexError(reply["err"])
        size = reply["ok"]
        # A size the row cannot be built from is a compatibility problem, which the CLI gets to answer.
        if type(size.get("columns")) is not int or type(size.get("rows")) is not int \
                or not isinstance(size.get("owner"), (str, type(None))):
            raise ControlUnavailable("unexpected terminal size")
        clients = control.Call([("client.list", {})])[0] if size.get("owner") else {}
        return size, ClientMap(clients.get("ok") or {})


def Preview(row, deadline):
    target = {"session_id": row["session_id"], "block_id": row["block"]["block_id"]}
    with ControlSession(deadline) as control:
        def Call(method, payload):
            reply, = control.Call([(method, payload)])
            if "err" in reply:
                raise RexError(reply["err"])
            return reply["ok"]

        def Page(offset, size):
            page = Call(f"{TERMINAL}.blob_read", {**target, "args": {"id": blobId, "offset": offset, "max_bytes": size}})
            data, eof = page.get("data"), page.get("eof")
            if page.get("id") != blobId or page.get("total", total) != total or not isinstance(data, str) \
                    or type(eof) is not bool or not (data or eof):
                raise ControlUnavailable("unexpected terminal blob page")
            return data, eof

        Call("session.attach", {"session_id": row["session_id"]})
        head = Call(f"{TERMINAL}.format", {**target, "args": {"format": "vt", "trim": True, "max_bytes": 1024}})
        text, total, blobId = head.get("content"), head.get("total"), head.get("id")
        if not isinstance(text, str) or (blobId is None and total not in (None, len(text.encode()))):
            raise ControlUnavailable("unexpected terminal format reply")
        partial = False
        if blobId is not None:
            known = len(text.encode())
            if type(blobId) is not int or blobId <= 0 or type(total) is not int or total < known:
                raise ControlUnavailable("unexpected terminal format reply")
            offset = max(known, total - PREVIEW_BYTES)
            partial = offset > known
            if partial:
                # Rex answers a read that starts on a continuation byte with U+FFFD, the same character a real U+FFFD
                # reads as. A read that starts with any other character proves a character boundary. Eight bytes
                # cover three continuation bytes and one real U+FFFD.
                for _ in range(8):
                    if not Page(offset, 64)[0].startswith("\ufffd"):
                        break
                    offset += 1
                else:
                    raise ControlUnavailable("no character boundary near the end of the output")
            chunks = [] if partial else [text]
            for _ in range(PREVIEW_PAGES):
                data, eof = Page(offset, BLOB_PAGE_BYTES)
                offset += len(data.encode())
                if eof and offset != total:
                    raise ControlUnavailable("terminal blob does not match its total")
                chunks.append(data)
                if eof:
                    break
            else:
                raise ControlUnavailable("terminal blob has too many pages")
            text = "".join(chunks)
    # A tail that starts mid-output starts mid-line.
    lines = text.split("\r\n")[1 if partial else 0:]
    while lines and not SGR.sub("", lines[-1]).strip():
        lines.pop()
    return lines


def PreviewBody(row):
    try:
        return {"lines": Preview(row, time.monotonic() + PREVIEW_BUDGET)}
    except ControlUnavailable as error:
        return {"message": f"no preview: {error}", "style": DIM}
    except RexError as error:
        return {"message": str(error), "style": RED}


def PreviewKey(row):
    return row.get("session_id"), (row.get("block") or {}).get("block_id")


def PreviewFor(row, body):
    size = row.get("size") or {}
    dims = f"{size.get('columns')}x{size.get('rows')}" if size else ""
    glyph, style = StateMark(row)
    app = f"{glyph} {(row.get('agent') or {}).get('app') or 'terminal'}".lstrip()
    details = "".join(f"  {part}" for part in (BlockShort(row), dims) if part)
    title = [(app, CellWidth(app), BOLD + style), (details, CellWidth(details), DIM)]
    if not row.get("block"):
        body = {"message": row.get("error") or "no terminal", "style": RED}
    return {"title": title, **(body or {"message": "\u2026", "style": DIM})}


def ShortId(value):
    return (value or "").rsplit("-", 1)[-1][-6:] or "-"


def OwnerText(owner):
    name = " ".join(part for part in (owner.get("name"), owner.get("label")) if part)
    return f"{name or 'client'} ({ShortId(owner.get('client_id'))})"


def TargetLabel(row):
    return f"{row.get('label') or row['id']} {(row.get('block') or {}).get('id', '-')}"


def WarningLine(row):
    size = row.get("size") or {}
    return (f"{TargetLabel(row)} owned by {OwnerText(row['owner'])} at {size.get('columns')}x{size.get('rows')}; "
            "new attachments take size control")


def Plain(text):
    return "".join("?" if unicodedata.category(char) in ("Cc", "Cf", "Cs", "Zl", "Zp") else char
                   for char in text)


def Describe(row, showSession=True, compact=False):
    block = row.get("block") or {}
    size = row.get("size") or {}
    label = block.get("label")
    if label == "shell":
        label = None
    if compact and label:
        label = Fit(label, 12).rstrip()
    where = f"{label} " if label else ""
    where += block.get("id") or ShortId(block.get("block_id"))
    dims = f"{size.get('columns')}x{size.get('rows')}" if size else "-"
    note = row.get("error") or (OwnerText(row["owner"]) if row.get("owner") else "")
    session = row.get("label") or "?"
    sessionId = row.get("id") or "-"
    if not showSession:
        session = sessionId = ""
    if compact:
        return f"{Fit(session, 16)} {sessionId:<6}  {Fit(where, 19)} {dims:<7} {Plain(note)}".rstrip()
    return Plain(f"{session:<16} {sessionId:<6}  {where:<13} {dims:<7} {note}".rstrip())


def CharCells(char):
    if unicodedata.category(char) in ("Mn", "Me"):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("F", "W") else 1


def CellWidth(text):
    return sum(CharCells(char) for char in Plain(text))


def Fit(text, width):
    columns = 0
    fitted = []
    for char in Plain(text):
        if char in "\ufe0e\ufe0f":
            continue
        cells = CharCells(char)
        if columns + cells > width:
            break
        fitted.append(char)
        columns += cells
    return "".join(fitted) + " " * (width - columns)


def Paint(text, width, style=""):
    return Join([(Fit(text, width), width, style)], width)


def Mix(low, high, share):
    return tuple(round(a + (b - a) * share) for a, b in zip(low, high))


def Rgb(color, layer=38):
    return "\x1b[{};2;{};{};{}m".format(layer, *color)


def Border(glyphs, column, total, share=0.75):
    # Frame glyphs starting at a 0-based screen column. One gradient spans the picker, so both boxes share it.
    if not THEME:
        return f"{DIM}{glyphs}\x1b[0m"
    background, left, right = THEME
    return "".join(Rgb(Mix(background, Mix(left, right, (column + index) / max(1, total - 1)), share)) + glyph
                   for index, glyph in enumerate(glyphs)) + "\x1b[0m"


def Tint():
    return Rgb(Mix(THEME[0], THEME[1], 0.22), 48)


def Join(parts, width, cursor=False):
    chunks = []
    used = 0
    for text, cells, style in parts:
        if cells <= 0:
            continue
        take = min(cells, width - used)
        if take <= 0:
            break
        chunks.append((Fit(text, take), style))
        used += take
    if used < width:
        chunks.append((" " * (width - used), ""))
    if cursor and not THEME:
        # Reversed, a colored glyph would be a colored block, so the row is one plain span.
        return "\x1b[7m" + "".join(chunk for chunk, _ in chunks) + "\x1b[0m"
    # RESET leaves the background alone, so the tint runs on under every chunk.
    tint = Tint() if cursor else ""
    return tint + "".join(f"{style}{chunk}{RESET}" if style else chunk for chunk, style in chunks) + "\x1b[0m"


def Cells(parts):
    return sum(cells for _, cells, _ in parts)


def Badge(text):
    if not THEME:
        return [(f" {text} ", len(text) + 2, f"\x1b[1;7m{YELLOW}")]
    return [(BADGE_ENDS[0], 1, YELLOW), (text, len(text), f"\x1b[1;7m{YELLOW}"), (BADGE_ENDS[1], 1, YELLOW)]


def Hints(hints, width, style=""):
    parts = []
    for key, action in hints:
        hint = [("  ", 2 * bool(parts), ""), (key, len(key), style), (f" {action}", len(action) + 1, DIM)]
        if Cells(parts + hint) > width:
            break
        parts += hint
    return parts


def StateMark(row):
    state = (row.get("agent") or {}).get("state")
    return STATE_MARKS.get(state, STATE_MARKS["idle"]) if state else ("", "")


def StateCounts(rows):
    counts = Counter(StateMark(row) for row in rows)
    parts = []
    for glyph, style in STATE_MARKS.values():
        if count := counts[glyph, style]:
            parts += [("  ", 2 * bool(parts), ""), (f"{glyph} {count}", 2 + len(str(count)), style)]
    return parts


def BlockShort(row):
    block = row.get("block") or {}
    return block.get("id") or ShortId(block.get("block_id"))


def BlockWhere(row, width=19):
    blockId = BlockShort(row)
    label = (row.get("block") or {}).get("label")
    space = min(12, width - CellWidth(blockId) - 1)
    prefix = Fit(label, space).rstrip() if label and label != "shell" and space > 0 else ""
    return f"{prefix} {blockId}" if prefix else blockId


def ColumnWidths(rows, width):
    agents = [row.get("agent") or {} for row in rows]
    sessionWidth = min(16, max((CellWidth(row.get("label") or "?") for row in rows), default=0))
    blockWidth = min(19, max((CellWidth(BlockWhere(row)) for row in rows), default=0))
    idWidth = min(blockWidth, max((CellWidth(BlockShort(row)) for row in rows), default=0))
    appWidth = min(11, max((CellWidth(agent.get("app") or "") for agent in agents), default=0))
    stateWidth = int(any(agent.get("state") for agent in agents))
    widths = [sessionWidth, blockWidth, stateWidth, appWidth]
    resumeWidth = len("resume:ready") if any(row.get("resume") for row in rows) else 0
    noteWidth = max((CellWidth(Note(row)) for row in rows), default=0)
    if sum(widths) + sum(bool(w) for w in widths) + 4 + resumeWidth + 1 + noteWidth > width:
        resumeWidth = 0
    # Under width pressure, shorten labels before sacrificing the id or app name.
    for index, floor in ((1, idWidth), (0, min(1, sessionWidth)), (2, 0), (3, 0)):
        excess = sum(widths) + max(0, sum(cells > 0 for cells in widths) - 1) + 4 - width
        if excess <= 0:
            break
        widths[index] = max(floor, widths[index] - excess)
    return [*widths, resumeWidth]


def SessionHeads(rows, width):
    sessions = {row["session_id"]: row for row in rows}
    heads = {sessionId: Fit(row.get("label") or "?", width) for sessionId, row in sessions.items()}
    counts = Counter(heads.values())
    for sessionId, head in heads.items():
        if width and counts[head] > 1:
            short = (sessions[sessionId].get("id") or ShortId(sessionId))[-width:]
            prefix = width - CellWidth(short) - 1
            heads[sessionId] = Fit(head, prefix) + " " + short if prefix > 0 else short
    return heads


def RowLine(row, key, session, group, widths, width, cursor, checked=False):
    # session is the session's name on the first row of a group and a branch on the others.
    sessionWidth, blockWidth, stateWidth, appWidth, resumeWidth = widths
    glyph, stateStyle = StateMark(row)
    blockId = BlockShort(row)
    labelWidth = CellWidth(BlockWhere(row, blockWidth).removesuffix(blockId))
    parts = [
        (key, 1, DIM),
        (CHECK_MARK if checked else " ", 1, GREEN if checked else ""),
        (FOCUSED_MARK if (row.get("block") or {}).get("focused") else " ", 1, YELLOW),
        (" ", 1, ""),
    ]
    for text, cells, style in (
        (session, sessionWidth, BOLD if group else DIM),
        (BlockWhere(row, blockWidth), labelWidth - 1, ""),
        (blockId, blockWidth - labelWidth, DIM),
        (glyph, stateWidth, stateStyle),
        ((row.get("agent") or {}).get("app") or "", appWidth, stateStyle),
        ("resume:" + row["resume"] if row.get("resume") else "", resumeWidth,
         YELLOW if row.get("resume") == "check" else DIM),
        (Note(row), width, RED if row.get("error") else "\x1b[2;33m"),
    ):
        if cells > 0:
            parts.extend(((text, cells, style), (" ", 1, "")))
    return Join(parts, width, cursor)


def FrameLine(title, tail, width, corners, column, total):
    # Corner, title, rule, tail, corner, starting at a 0-based screen column. A title that is too long is cut, a tail
    # that does not fit is left out.
    lead, end = (corners[0] + RULE + " ", RULE + corners[1]) if corners else ("", "")
    room = width - len(lead) - len(end) - 1
    used = min(room, Cells(title))
    side = Cells(tail) + 2 if tail else 0
    if used + side > room:
        side = 0
    rule = Border(RULE * (room - used - side), column + len(lead) + used + 1, total)
    return (Border(lead, column, total) + Join(title, used) + " " + rule + (f" {Join(tail, side - 2)} " if side else "")
            + Border(end, column + width - len(end), total))


def ScrollThumb(first, capacity, count):
    # The visible rows whose right edge is the scroll thumb: none when every row fits.
    if count <= capacity:
        return range(0)
    size = max(1, capacity * capacity // count)
    start = first + first * (capacity - size) // (count - capacity)
    return range(start, start + size)


def Note(row):
    return row.get("error") or (OwnerText(row["owner"]) if row.get("owner") else "")


def ListWidth(rows):
    note = max((CellWidth(Note(row)) for row in rows), default=0)
    # RowLine already adds a separator after the last fixed column.
    return 6 + sum(cells + 1 for cells in ColumnWidths(rows, sys.maxsize) if cells) + note


def PreviewLayout(rows, terminalSize):
    # The list box's width when a preview box of at least 24 columns fits beside it, else None.
    width, height = terminalSize
    needed = ListWidth(rows)
    if needed + 25 > width or not any(row.get("resume") for row in rows):
        needed = min(needed, width // 2)
    listWidth = max(LIST_COLUMNS, needed)
    return listWidth if height >= 3 and width - listWidth - 1 >= 24 else None


def PreviewLine(text, width):
    kept, used = [], 0
    for token in PREVIEW_TOKEN.findall(text):
        if len(token) > 1:
            if SGR.fullmatch(token):
                kept.append(token)
            elif forward := CURSOR_FORWARD.fullmatch(token):
                # Four digits already pass any line's width, and int() refuses very long digit strings.
                cells = min(int(forward[1].lstrip("0")[:4] or 1), width - used)
                kept.append(" " * cells)
                used += cells
            continue
        if unicodedata.category(token) in ("Cc", "Cf", "Cs", "Zl", "Zp") or token in "\ufe0e\ufe0f":
            continue
        cells = CharCells(token)
        if used + cells > width:
            break
        # A zero-width mark before any character would combine with the box edge.
        if cells or used:
            kept.append(token)
            used += cells
    return "".join(kept) + "\x1b[0m"


def PreviewBox(preview, left, right, height):
    # left and right are the screen columns of the box edges. Each line moves the cursor there itself, so text whose
    # width kitty counts differently from CharCells cannot shift the right edge.
    inner = right - left - 1
    if "lines" in preview:
        body = [PreviewLine(line, inner) for line in preview["lines"][-(height - 2):]] or [Paint("empty", inner, DIM)]
    else:
        body = [Paint(preview["message"], inner, preview["style"])]
    body += [""] * (height - 2 - len(body))
    start, near, far = f"\x1b[{left}G", Border(VERTICAL, left - 1, right), Border(VERTICAL, right - 1, right)
    return ([start + FrameLine(preview["title"], [], inner + 2, TOP_CORNERS, left - 1, right)]
            + [f"{start}{near}{line}\x1b[{right}G{far}" for line in body]
            + [start + FrameLine(Hints(PREVIEW_HINTS, inner - 4), [], inner + 2, BOTTOM_CORNERS, left - 1, right)])


def PickerLayout(rows, terminalSize, preview):
    total, height = terminalSize
    split = PreviewLayout(rows, terminalSize) if preview else None
    width = split or total
    boxed = height >= 3 and width >= 24
    widths = ColumnWidths(rows, width - 2 * boxed)
    return split, boxed, widths, SessionHeads(rows, widths[0])


def Render(rows, cursor, terminalSize, status, preview=None, checked=frozenset(), layout=None, choosing=False):
    total, height = terminalSize
    if height < 1 or total < 1:
        return ""
    split, boxed, widths, heads = layout or PickerLayout(rows, terminalSize, preview)
    width = split or total
    showStatus = bool(status) and height >= 4
    showHeader = height >= 2
    showFooter = height >= 3
    capacity = height - showHeader - showFooter - showStatus
    first = max(0, cursor - capacity + 1)
    # A badge names the mode and the footer lists its keys, so a mode change never moves the rows.
    mode, hints = (("new", NEW_HINTS) if choosing else (f"{len(checked)} selected", CHECKED_HINTS) if checked
                   else ("", HINTS if rows else EMPTY_HINTS))
    lines = []
    if showHeader:
        count = str(len(rows))
        title = [(count, len(count), DIM), *([("  ", 2, ""), *Badge(mode)] if mode else [])]
        lines.append(FrameLine(title, StateCounts(rows), width, TOP_CORNERS if boxed else "", 0, total))
    innerWidth = width - 2 * boxed
    near, far = (Border(VERTICAL, 0, total), Border(VERTICAL, width - 1, total)) if boxed else ("", "")
    thumb = ScrollThumb(first, capacity, len(rows)) if boxed else ()
    if not rows:
        lines.append(near + Paint(" " + EMPTY, innerWidth, DIM) + far)
    for index in range(first, min(first + capacity, len(rows))):
        row = rows[index]
        group = index == first or row["session_id"] != rows[index - 1]["session_id"]
        last = index + 1 == len(rows) or row["session_id"] != rows[index + 1]["session_id"]
        head = heads[row["session_id"]] if group else LAST_BRANCH if last else BRANCH
        key = ROW_KEYS[index:index + 1] or " "
        line = RowLine(row, key, head, group, widths, innerWidth, index == cursor, PreviewKey(row) in checked)
        # The tint starts right at the bar, which leaves the row key half a cell of room.
        bar = Tint() + Border(HALF_BLOCK, 0, total, 1) if boxed and THEME and index == cursor else near
        lines.append(bar + line + (Border(HALF_BLOCK, width - 1, total, 1) if index in thumb else far))
    if split:
        # Beside a preview the list box is as tall as the preview box.
        lines += [near + " " * innerWidth + far] * (showHeader + capacity - len(lines))
    if showStatus:
        lines.append(near + Paint(" " + status, innerWidth, YELLOW) + far)
    if showFooter:
        keys = Hints(hints, width - 6 if boxed else width, YELLOW if mode else "")
        lines.append(FrameLine(keys, [], width, BOTTOM_CORNERS, 0, total) if boxed else Join(keys, width))
    if not split:
        return "\r\n".join(lines)
    return "\r\n".join(line + side for line, side in zip(lines, PreviewBox(preview, width + 2, total, height)))


def Action(chunk):
    if chunk in KEYS:
        return KEYS[chunk]
    if len(chunk) == 1 and (index := ROW_KEYS.find(chr(chunk[0]))) >= 0:
        return index + 1
    if not (match := CSI_KEY.fullmatch(chunk)):
        return None
    code, modifiers = int(match[1] or 1), (int(match[2] or 1) - 1) & ~LOCK_MODIFIERS
    if match[3] != b"u":
        return {b"A": "up", b"B": "down"}[match[3]] if code == 1 and not modifiers else None
    if KEYPAD_ZERO <= code <= KEYPAD_NINE and not modifiers:
        return Action(str(code - KEYPAD_ZERO).encode())
    return CSI_U_ACTIONS.get((code, modifiers))


@contextmanager
def Screen(fd, out):
    saved = termios.tcgetattr(fd)
    tty.setcbreak(fd)
    # kitty keeps one keyboard mode stack per screen, so push after entering the alternate screen and pop before leaving.
    out.write("\x1b[?1049h" + KEYBOARD_PUSH + "\x1b[?25l")
    try:
        yield
    finally:
        out.write(KEYBOARD_POP + "\x1b[?7h\x1b[?25h\x1b[?1049l")
        out.flush()
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def Draw(out, text):
    # Synchronized output: kitty shows the frame whole instead of the cleared screen first.
    out.write("\x1b[?2026h\x1b[H\x1b[2J" + text + "\x1b[?2026l")
    out.flush()


def ReadKey(fd):
    try:
        return os.read(fd, 64)
    except KeyboardInterrupt:
        return b"\x03"


def KeyLength(pending):
    if pending[0] != 0x1b:
        return 1
    if len(pending) == 1:
        return 0
    if pending[1] not in b"[O":
        return 1
    for length, value in enumerate(pending[2:], 3):
        if 0x40 <= value <= 0x7e:
            return length
        if not 0x20 <= value <= 0x3f:
            return length - 1
    return 0


def KeyActions(fd, unread=None):
    # unread, when given, holds the bytes read but not yet turned into actions, which select() on fd cannot see.
    pending = b""
    while pending or (pending := ReadKey(fd)):
        length = KeyLength(pending)
        if not length:
            # A bare Escape also begins the arrow-key sequences.
            try:
                ready, _, _ = select.select([fd], [], [], 0.2)
            except KeyboardInterrupt:
                yield "quit"
                return
            if ready and (more := ReadKey(fd)):
                pending += more
                continue
            length = len(pending)
        action, pending = Action(pending[:length]), pending[length:]
        if unread is not None:
            unread[:] = pending
        yield action


def Pause(text, fd=None, out=None):
    fd = sys.stdin.fileno() if fd is None else fd
    out = out or sys.stdout
    if not os.isatty(fd):
        print(text, file=sys.stderr)
        return
    with Screen(fd, out):
        Draw(out, f"{text}\r\n\r\nPress any key to close.")
        ReadKey(fd)


def Pick(fd=None, out=None):
    fd = sys.stdin.fileno() if fd is None else fd
    out = out or sys.stdout
    if not os.isatty(fd):
        for row in Rows(Snapshot(RexBinary())):
            print(Describe(row), file=out)
        return None
    with Screen(fd, out):
        # No autowrap: a character kitty draws wider than CharCells counts is clipped instead of pushing rows down.
        Draw(out, "\x1b[?7l" + LOADING)
        rex = RexBinary()
        rows = Rows(Snapshot(rex))
        unread = bytearray()
        actions = KeyActions(fd, unread)
        layoutRows = layoutSize = layoutPreview = None
        cursor, status, show, previews, checked, choosing = 0, "", None, {}, set(), False
        while True:
            size = os.get_terminal_size(fd)
            row = rows[cursor] if rows else {}
            wanted = bool(rows) and (size.columns >= PREVIEW_COLUMNS if show is None else show)
            if rows is not layoutRows:
                checked &= {PreviewKey(item) for item in rows if item.get("block")}
            if rows is not layoutRows or size != layoutSize or wanted != layoutPreview:
                layout = PickerLayout(rows, size, wanted)
                layoutRows, layoutSize, layoutPreview = rows, size, wanted
            visible = layout[0] is not None
            preview = PreviewFor(row, previews.get(PreviewKey(row))) if visible else None
            Draw(out, Render(rows, cursor, size, status, preview, checked, layout, choosing))
            # One fetch per block and picker run, started only while no key is waiting. A key that arrives during
            # a fetch waits for it: 2 ms typically, 24 ms at 100k lines, PREVIEW_BUDGET at most.
            if visible and row.get("block") and PreviewKey(row) not in previews \
                    and not (unread or select.select([fd], [], [], 0)[0]):
                previews[PreviewKey(row)] = PreviewBody(row)
                continue
            action = next(actions, "quit")
            if action == "new" and rows:
                choosing, status = True, ""
                continue
            if choosing or action == "new":
                # The key after n says where the terminal goes; any other key closes the menu. With no rows, n makes a
                # session.
                place = action if choosing else "session"
                choosing, status = False, ""
                if place in ("right", "below", "window", "session"):
                    try:
                        return [NewTerminal(rex, row, place)], "attach", []
                    except RexError as error:
                        where = f" in {row.get('label') or row.get('id')}" if row else ""
                        status = f"cannot create a terminal{where}: {error}"
                continue
            if action == "quit" or not rows:
                return None
            if action == "preview":
                show = not wanted
                continue
            if action == "check":
                if not os.environ.get("KITTY_WINDOW_ID"):
                    status = "opening several blocks needs kitty"
                elif row.get("block"):
                    checked ^= {PreviewKey(row)}
                    status = ""
                else:
                    status = f"cannot select {TargetLabel(row)}: {row.get('error')}"
                continue
            if action in ("enter", "open-here") and checked:
                deadline, picked, failed = time.monotonic() + RPC_TIMEOUT, [], []
                for item in rows:
                    if PreviewKey(item) in checked:
                        try:
                            picked.append(Refresh(rex, item, deadline))
                        except RexError as error:
                            failed.append(f"{TargetLabel(item)}: {error}")
                # The rows that refreshed open; the others are reported with what opening says. With none left the
                # picker stays open, as it does for one row.
                if not picked:
                    status = "cannot open " + "; ".join(failed)
                    rows = Rows(Snapshot(rex))
                    cursor = SelectedCursor(rows, PreviewKey(row))
                    continue
                if owned := [item for item in picked if item.get("owner")]:
                    warning = WarningLine(owned[0]) if len(owned) == 1 else \
                        f"{len(owned)} blocks are held by other clients; new attachments take size control"
                    Draw(out, Render(rows, cursor, os.get_terminal_size(fd), "warning: " + warning, preview, checked))
                    time.sleep(1.0)
                return picked, "here" if action == "open-here" else "tabs", failed
            if action in ("up", "down"):
                cursor = (cursor + (1 if action == "down" else -1)) % len(rows)
                status = ""
                continue
            if isinstance(action, int):
                if action > len(rows):
                    continue
                cursor = action - 1
            elif action not in ("enter", "open-here"):
                continue
            row = rows[cursor]
            if not row.get("block"):
                status = f"cannot attach {TargetLabel(row)}: {row.get('error')}"
                continue
            try:
                row = Refresh(rex, row)
            except RexError as error:
                status = f"cannot attach {TargetLabel(row)}: {error}"
                selected = row["session_id"], row["block"]["block_id"]
                rows = Rows(Snapshot(rex))
                cursor = SelectedCursor(rows, selected)
                continue
            rows[cursor] = row
            if row.get("owner"):
                # A row picked by its key may differ from the one the last frame previewed; it gets its own cached
                # preview or none, and no fetch delays the attach.
                body = previews.get(PreviewKey(row))
                Draw(out, Render(rows, cursor, os.get_terminal_size(fd), "warning: " + WarningLine(row),
                                 PreviewFor(row, body) if preview and body else None, checked))
                time.sleep(1.0)
            return [row], "attach", []


def AgentFixtures():
    cases = ("root", "subtree", "ambiguous", "empty", "status-fail", "process-fail", "unnamed", "invalid-encoding")
    records = {
        "root": [{"app": "ignored", "effective_app": "claude-code", "state": "working"},
                 {"id": "test", "app": "other", "state": "blocked"}],
        "subtree": [{"id": "a/test", "app": "pi", "state": "blocked"},
                    {"id": "b", "effective_app": "pi", "state": "done"},
                    {"id": "c", "app": "pi", "state": "idle"}],
        "ambiguous": [{"id": "a", "app": "pi"}, {"id": "b", "app": "codex"}],
        "unnamed": [{"state": "idle", "app": " "}],
    }
    reported = {"app": "claude-code", "state": "working", "source": "program_status"}
    foreground = {"app": "zsh", "state": None, "source": "foreground"}
    expected = (reported, {"app": "pi", "state": "done", "source": "program_status"},
                None, foreground, None, None, foreground, None)
    return cases, records, reported, foreground, expected


def CheckAgentSnapshot():
    from collections import Counter
    from unittest.mock import patch

    sessionId = "session:fixture"
    cases, records, reported, foreground, expected = AgentFixtures()
    inventory = [{"creator_name": TERMINAL, "block_id": case, "label": "shell"} for case in cases]
    calls = []
    scripts = []
    clock = 100
    expire = False
    scriptResult = None

    def Fixture(argv, *, input=None, env=None, capture_output, text, timeout):
        nonlocal clock
        assert argv[:2] == ["fixture-rex", "--autostart=false"]
        if argv[2] == "do":
            assert argv[3:] == ["-", "--json", "--timeout", SCRIPT_CALL_TIMEOUT] and input == SNAPSHOT_SCRIPT
            assert env["REX_SERVER"] == "unix:/fixture" and not {"REX_SESSION", "REX_BLOCK"} & set(env), \
                "rex do keeps the server and drops inherited default targets"
            scripts.append(timeout)
            if scriptResult is None:
                return subprocess.CompletedProcess(argv, 1, "", 'Error: unknown command "do" for "rex"')
            return subprocess.CompletedProcess(argv, 0, json.dumps(scriptResult), "")
        method = argv[6] if len(argv) >= 7 else argv[-1] if argv[2] == "api" else "ls"
        target = json.loads(argv[7])["block_id"] if len(argv) >= 8 else None
        stage = method.removeprefix(TERMINAL + ".")
        calls.append((stage, target, timeout))
        if stage == "ls":
            payload = {"sessions": [{"session_id": sessionId, "label": "fixture"}]}
        elif stage == "session.view":
            payload = {"active_window_id": "w", "windows": [{"window_id": "w", "focused_block_id": "root",
                       "layers": [{"blocks": inventory}]}]}
        elif stage == "session.list_blocks":
            payload = {"blocks": inventory}
        elif stage == "size":
            payload = {"columns": 46, "rows": 33, "owner": "client:fixture"}
        elif stage == "client.list":
            clock = 110 if expire else 104
            payload = {"clients": [{"client_id": "client:fixture", "info": {"name": "Rex"}}]}
        elif stage == "program_resume_records":
            payload = {"records": []}
        elif stage == "program_status":
            if target == "status-fail":
                raise subprocess.TimeoutExpired(argv, timeout)
            if target == "invalid-encoding":
                raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
            payload = {"records": records.get(target, [])}
        elif stage == "process":
            if target == "process-fail":
                return subprocess.CompletedProcess(argv, 1, "", "process failed")
            payload = {"foreground": {"name": "zsh"}}
        else:
            raise AssertionError(stage)
        return subprocess.CompletedProcess(argv, 0, json.dumps(payload), "")

    stale = {"REX_SESSION": "session:stale", "REX_BLOCK": "block:stale", "REX_SERVER": "unix:/fixture"}
    with (patch.object(subprocess, "run", side_effect=Fixture),
          patch.object(time, "monotonic", side_effect=lambda: clock),
          patch.dict(os.environ, stale),
          patch(f"{__name__}.Control", side_effect=ControlUnavailable("the CLI loaders are under test")),
          patch(f"{__name__}.RunJson", wraps=RunJson) as rpc):
        session, = Snapshot("fixture-rex")["sessions"]
        assert "agent" not in session and session["block"]["block_id"] == "root"
        assert len(session["blocks"]) == len(cases)
        for case, block, agent in zip(cases, session["blocks"], expected):
            assert block["block"]["block_id"] == case and block.get("agent") == agent, case
        assert all("agent" in block and "error" not in block and block["size"]["columns"] == 46
                   and block["block"]["label"] == "shell" for block in session["blocks"]), "failure isolation"
        assert Counter((stage, target) for stage, target, _ in calls) == Counter(
            [(stage, None) for stage in ("ls", "session.view", "session.list_blocks", "client.list")]
            + [(stage, target) for stage in ("size", "program_status", "program_resume_records") for target in cases]
            + [("process", target) for target in ("empty", "process-fail", "unnamed")]), "RPC count"
        stages = [stage for stage, _, _ in calls]
        assert stages.index("client.list") < stages.index("program_status")
        assert stages.index("process") > len(stages) - 1 - stages[::-1].index("program_status")
        assert scripts == [SCRIPT_BUDGET], "script budget comes out of the snapshot deadline"
        assert all(call.kwargs["deadline"] == 110 for call in rpc.call_args_list if call.args[1] != "do"), \
            "fallback keeps the single absolute deadline"
        assert all(timeout == (6 if stage in ("program_status", "process", "program_resume_records") else 10)
                   for stage, _, timeout in calls), "remaining subprocess budget"

        calls.clear()
        row = Rows({"sessions": [session]})[0]
        refreshed = Refresh("fixture-rex", {**row, "agent": reported})
        assert refreshed.get("agent") == reported, "refresh preserves agent"
        assert [stage for stage, _, _ in calls] == ["size", "client.list"]

        calls.clear()
        clock, expire = 100, True
        session, = Snapshot("fixture-rex")["sessions"]
        assert all(block.get("agent") is None and block.get("size") and "error" not in block
                   for block in session["blocks"]), "expired enrichment keeps base data"
        assert not any(stage in ("program_status", "process", "program_resume_records") for stage, _, _ in calls), "expired requests never spawn"

        def Tagged(payload=None, error=None):
            return {"err": error} if error else {"ok": payload}

        view = {"active_window_id": "w", "windows": [{"window_id": "w", "focused_block_id": "root",
                                                      "layers": [{"blocks": inventory}]}]}
        replies = {case: {
            "size": Tagged({"columns": 46, "rows": 33, "owner": "client:fixture"}),
            # Lua prints an empty array as {}.
            "status": Tagged(error="timeout") if case == "status-fail" else Tagged(error="invalid UTF-8")
            if case == "invalid-encoding" else Tagged({"records": records.get(case) or {}}),
            "process": Tagged(error="process failed") if case == "process-fail"
            else Tagged({"foreground": {"name": "zsh"}}),
        } for case in cases}
        script = {"sessions": [{"session": {"session_id": sessionId, "label": "fixture"}, "view": Tagged(view),
                                "inventory": Tagged({"blocks": inventory}), "blocks": replies}],
                  "clients": Tagged({"clients": [{"client_id": "client:fixture", "info": {"name": "Rex"}}]})}
        clock, expire, scriptResult = 100, False, script
        calls.clear()
        scripts.clear()
        session, = Snapshot("fixture-rex")["sessions"]
        assert not calls and scripts == [SCRIPT_BUDGET], "one rex do process"
        assert "agent" not in session and session["block"]["block_id"] == "root"
        for case, block, agent in zip(cases, session["blocks"], expected):
            assert block["block"]["block_id"] == case and block.get("agent") == agent, ("script", case)
        assert all("error" not in block and block["size"]["columns"] == 46 and block["owner"]["name"] == "Rex"
                   for block in session["blocks"]), "script failure isolation"

        scriptResult = json.loads(json.dumps(script))
        scriptResult["sessions"][0]["blocks"]["root"]["size"] = Tagged(error="size failed")
        session, = Snapshot("fixture-rex")["sessions"]
        assert session["block"] is None and session["error"] == "size failed" and not calls
        assert session["blocks"][0]["error"] == "size failed" and "error" not in session["blocks"][1]

        for empty in ({}, []):
            scriptResult = {"sessions": empty}
            assert Snapshot("fixture-rex") == {"sessions": []} and not calls, ("empty session list", empty)

        for broken in ({"sessions": [{"session": {"session_id": sessionId}}]},
                       {"sessions": [{"session": {}, "view": Tagged({}), "inventory": Tagged({}), "blocks": {}}]},
                       {"sessions": False}, {"sessions": None}, {"sessions": "x"}, [], {}):
            calls.clear()
            scriptResult = broken
            session, = Snapshot("fixture-rex")["sessions"]
            assert calls and len(session["blocks"]) == len(cases), ("broken script result falls back", broken)


def CheckControl():
    import hashlib
    import tempfile
    import threading
    from unittest.mock import patch

    sessionId = "session:fixture"
    cases, records, _, _, expected = AgentFixtures()
    inventory = [{"creator_name": TERMINAL, "block_id": case, "label": "shell"} for case in cases]
    # The last block is detached: only session.list_blocks knows it.
    view = {"active_window_id": "w", "windows": [{"window_id": "w", "focused_block_id": "root",
                                                  "layers": [{"blocks": inventory[:-1]}]}]}
    welcome = {"type": "welcome", "protocol": CONTROL_PROTOCOL, "api_revision": API_REVISION}
    switching = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
                 "Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: " + CONTROL_PROTOCOL + "\r\n\r\n")

    def Rex(method, payload, state):
        state["methods"].append(method)
        target = payload.get("block_id")
        if method == "session.list":
            return {"sessions": [{"session_id": sessionId, "label": "fixture"}]}
        if method == "session.attach":
            # Like Rex, a scoped request that was already on the wire when attach arrived does not see it.
            state["attached"] = "late" if state["pipelined"] else True
            return {"client_id": "client:me", "view": view}
        if state.get("attached") is not True:
            return {"code": "conflict", "message": "stream is not attached", "status": 409}
        if method == "session.list_blocks":
            return {"blocks": inventory}
        if method == "client.list":
            return {"clients": [{"client_id": "client:fixture", "info": {"name": "Rex"}}]}
        if method.endswith(".size"):
            return state.get("size", {"columns": 46, "rows": 33, "owner": state.get("owner", "client:fixture")})
        if method.endswith(".program_resume_records"):
            return {"records": [{"chosen": True, "trusted": True}]}
        if method.endswith(".program_status"):
            if target in ("status-fail", "invalid-encoding"):
                return {"code": "unavailable", "message": "status failed", "status": 503}
            return {"records": records.get(target, [])}
        if target == "process-fail":
            return {"code": "unavailable", "message": "process failed", "status": 503}
        return {"foreground": {"name": "zsh"}}

    def Frame(opcode, payload, final=True, mask=False):
        size = len(payload)
        head = bytes([(0x80 if final else 0) | opcode])
        head += bytes([(0x80 if mask else 0) | size]) if size < 126 else bytes([126]) + struct.pack(">H", size) \
            if size < 65536 else bytes([127]) + struct.pack(">Q", size)
        return head + (b"\0\0\0\0" if mask else b"") + payload

    def Serve(listener, state, handshake, greeting, respond, handler):
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        with connection:
            request = b""
            while b"\r\n\r\n" not in request:
                request += connection.recv(4096)
            key = re.search(rb"Sec-WebSocket-Key: (\S+)", request)[1].decode()
            accept = base64.b64encode(hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()).decode()
            connection.sendall(handshake.format(accept=accept).encode())
            buffer = bytearray()
            while True:
                while len(buffer) < 2 or len(buffer) < 6 + (buffer[1] & 0x7f) + (2 if buffer[1] & 0x7f == 126 else 0):
                    if state.get("attached") == "late":
                        state["attached"] = True
                    chunk = connection.recv(65536)
                    if not chunk:
                        return
                    buffer += chunk
                opcode, size, offset = buffer[0] & 0x0f, buffer[1] & 0x7f, 2
                assert buffer[0] & 0x80 and buffer[1] & 0x80, "client frames are final and masked"
                if size == 126:
                    size, offset = struct.unpack(">H", buffer[2:4])[0], 4
                    while len(buffer) < offset + 4 + size:
                        buffer += connection.recv(65536)
                mask, body = buffer[offset:offset + 4], buffer[offset + 4:offset + 4 + size]
                payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(body))
                del buffer[:offset + 4 + size]
                state["pipelined"] = bool(buffer)
                if opcode == 8:
                    state["closed"] = payload
                    return
                if opcode == 10:
                    state["pongs"] = state.get("pongs", 0) + 1
                    continue
                message = json.loads(payload)
                if message["type"] == "hello":
                    state["hello"] = message
                    reply = greeting
                else:
                    result = handler(message["method"], message["payload"], state)
                    reply = {"type": "response", "id": message["id"], "seq": 0,
                             **({"error": result} if "code" in result else {"payload": result})}
                data = respond(json.dumps(reply).encode(), message["type"] == "hello")
                try:
                    for start in range(0, len(data), state["drip"]):
                        connection.sendall(data[start:start + state["drip"]])
                except OSError:
                    return

    def Plain(body, isHello):
        return Frame(1, body)

    def Fragmented(body, isHello):
        # The reply in two fragments with a ping between them, after an unrelated event once the welcome is out.
        event = b"" if isHello else Frame(1, json.dumps({"type": "event", "payload": {"type": "session_event"}}).encode())
        return event + Frame(1, body[:5], final=False) + Frame(9, b"hi") + Frame(0, body[5:])

    def Broken(damage):
        # Only the first reply is damaged and its body stays well formed, so the one rule it breaks is all that
        # stands between the client and a complete snapshot.
        replies = []

        def Respond(body, isHello):
            replies.append(body)
            return damage(body) if len(replies) == 2 else Frame(1, body)
        return Respond

    def Long(body):
        body += b" " * (MAX_CONTROL_MESSAGE + 1 - len(body))
        return bytes([0x81, 127]) + struct.pack(">Q", len(body)) + body

    def Largest(body):
        # A message of exactly the limit with a ping between its two fragments: the ping does not count towards it.
        body = body[:1] + b" " * (MAX_CONTROL_MESSAGE - len(body)) + body[1:]
        return Frame(1, body[:-1], final=False) + Frame(9, b"hi") + Frame(0, body[-1:])

    def Session(handshake=switching, greeting=welcome, respond=Plain, handler=Rex, drip=65536, budget=5):
        state = {"methods": [], "drip": drip}
        with tempfile.TemporaryDirectory(dir="/tmp") as directory, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(directory + "/s")
            listener.listen(1)
            server = threading.Thread(target=Serve, args=(listener, state, handshake, greeting, respond, handler),
                                      daemon=True)
            server.start()
            try:
                with patch(f"{__name__}.CONTROL_SOCKET", directory + "/s"), \
                        patch.dict(os.environ, {"REX_SERVER": "", "REX_BIN": ""}):
                    yield state, time.monotonic() + budget
            finally:
                listener.close()
                server.join(5)

    Session = contextmanager(Session)

    accepted = (
        ("plain", {}),
        ("legacy server", {"greeting": {**welcome, "api_revision": 24}}),
        ("fragments, ping, event, 7-byte reads", {"respond": Fragmented, "drip": 7}),
        ("ping inside a message of exactly the limit", {"respond": Broken(Largest)}),
        ("connection tokens on two lines", {"handshake": switching.replace(
            "Connection: keep-alive, Upgrade", "Connection: keep-alive\r\nConnection: Upgrade")}),
    )
    for name, options in accepted:
        with Session(**options) as (state, deadline):
            session, = ControlSnapshot(deadline)["sessions"]
        assert (state["hello"]["api_min_revision"], state["hello"]["api_revision"]) == (24, 31), name
        assert state["closed"] == struct.pack(">H", 1000), (name, "client closes the connection")
        assert state["methods"].index("session.attach") < state["methods"].index("session.list_blocks"), name
        assert state["methods"].count("client.list") == 1 and bool(state.get("pongs")) == ("respond" in options), name
        assert "agent" not in session and session["block"]["block_id"] == "root", name
        for case, block, agent in zip(cases, session["blocks"], expected):
            assert block["block"]["block_id"] == case and block.get("agent") == agent, (name, case)
        assert all("error" not in block and block["size"]["columns"] == 46 and block["owner"]["name"] == "Rex"
                   and block["resume"] == "ready" for block in session["blocks"]) and len(session["blocks"]) == len(cases), (name, "isolation")

    def Vanished(method, payload, state):
        if method == "session.attach":
            state["methods"].append(method)
            return {"code": "session_not_found", "message": "session not found", "status": 404}
        return Rex(method, payload, state)

    with Session(handler=Vanished) as (state, deadline):
        session, = ControlSnapshot(deadline)["sessions"]
    assert session["error"] == "session not found" and session["blocks"] == [], "attach failure is a session error"
    assert "session.list_blocks" not in state["methods"], "no scoped request without a successful attach"

    def Unlisted(method, payload, state):
        return {"code": "unavailable", "message": "no", "status": 503} if method == "session.list" \
            else Rex(method, payload, state)

    refused = {
        "wrong accept": {"handshake": switching.replace("{accept}", "AAAA")},
        "extension": {"handshake": switching.replace("\r\n\r\n", "\r\nSec-WebSocket-Extensions: x\r\n\r\n")},
        "not switching": {"handshake": switching.replace("101", "200")},
        "not an upgrade": {"handshake": switching.replace("Upgrade: websocket", "Upgrade: h2c")},
        "connection stays": {"handshake": switching.replace("keep-alive, Upgrade", "keep-alive")},
        "other protocol": {"handshake": switching.replace(CONTROL_PROTOCOL, "rex.control.v2")},
        "long header in one write": {"handshake": switching.replace(
            "\r\n\r\n", "\r\nX-Padding: " + "x" * (MAX_CONTROL_HEADER + 1600) + "\r\n\r\n")},
        "repeated accept": {"handshake": switching.replace(
            "Sec-WebSocket-Accept: {accept}", "Sec-WebSocket-Accept: AAAA\r\nSec-WebSocket-Accept: {accept}")},
        "repeated protocol": {"handshake": switching.replace(
            "Sec-WebSocket-Protocol: ", "Sec-WebSocket-Protocol: other\r\nSec-WebSocket-Protocol: ")},
        "revision": {"greeting": {**welcome, "api_revision": API_REVISION + 1}},
        "below minimum": {"greeting": {**welcome, "api_revision": 23}},
        "revision as a float": {"greeting": {**welcome, "api_revision": float(API_REVISION)}},
        "utf-16 welcome": {"respond": lambda body, isHello: Frame(1, body.decode().encode("utf-16") if isHello else body)},
        "masked frame": {"respond": Broken(lambda body: bytes([0x81, 0x80 | len(body)]) + body)},
        "reserved bit": {"respond": Broken(lambda body: bytes([0xc1, len(body)]) + body)},
        "padded length": {"respond": Broken(lambda body: bytes([0x81, 126]) + struct.pack(">H", len(body)) + body)},
        "oversize": {"respond": Broken(Long)},
        "continuation first": {"respond": Broken(lambda body: Frame(0, body))},
        "text inside a message": {"respond": Broken(lambda body: Frame(1, body[:5], final=False) + Frame(1, body[5:]))},
        "binary": {"respond": Broken(lambda body: Frame(2, body))},
        "reserved opcode": {"respond": Broken(lambda body: Frame(3, body))},
        "fragmented ping": {"respond": Broken(lambda body: Frame(9, b"", final=False) + Frame(1, body))},
        "close": {"respond": Broken(lambda body: Frame(8, struct.pack(">H", 1001)) + Frame(1, body))},
        "not an object": {"respond": Broken(lambda body: Frame(1, b"[" + body + b"]"))},
        "invalid utf-8": {"respond": Broken(lambda body: Frame(1, body.replace(b"fixture", b"fix\xffure")))},
        "response without payload": {"respond": Broken(lambda body: Frame(1, body.replace(b'"payload"', b'"other"')))},
        "silence": {"respond": Broken(lambda body: b""), "budget": 0.3},
        "session.list fails": {"handler": Unlisted},
    }
    for name, options in refused.items():
        with Session(**options) as (state, deadline):
            try:
                ControlSnapshot(deadline)
            except ControlUnavailable:
                pass
            else:
                raise AssertionError(("control accepted", name))

    for variable in ("REX_SERVER", "REX_BIN"):
        with Session() as (state, deadline), patch.dict(os.environ, {variable: "x"}):
            try:
                ControlSnapshot(deadline)
            except ControlUnavailable:
                assert "hello" not in state, (variable, "no connection when the CLI is told how to reach Rex")
            else:
                raise AssertionError(variable)

    row = {"session_id": sessionId, "label": "fixture", "id": "fixture", "agent": {"app": "pi"},
           "block": {"block_id": "root", "id": "root", "label": "shell"}}
    with Session() as (state, deadline):
        refreshed = Refresh("unused-rex", row)
    assert refreshed["owner"]["name"] == "Rex" and refreshed["agent"] == {"app": "pi"}, "refresh over control"
    assert state["methods"] == ["session.attach", TERMINAL + ".size", "client.list"]
    with Session() as (state, deadline):
        state["owner"] = None
        assert Refresh("unused-rex", row)["owner"] is None
    assert state["methods"] == ["session.attach", TERMINAL + ".size"], "no client lookup without an owner"
    with Session() as (state, deadline):
        state["owner"] = None
        session, = ControlSnapshot(deadline)["sessions"]
    assert "client.list" not in state["methods"] and all(block["owner"] is None for block in session["blocks"])

    def Gone(method, payload, state):
        return {"code": "not_found", "message": "block is gone", "status": 404} if method.endswith(".size") \
            else Rex(method, payload, state)

    with Session(handler=Gone) as (state, deadline), patch(f"{__name__}.TerminalSize") as cli:
        try:
            Refresh("unused-rex", row)
        except ControlUnavailable:
            raise AssertionError("a failed size request is not a transport failure") from None
        except RexError as error:
            assert str(error) == "block is gone" and not cli.called, "a failed size request is Rex's answer"
        else:
            raise AssertionError("refresh ignored a failed size request")

    # Trouble with the connection or a size the row cannot be built from: the CLI answers, within the same deadline.
    for name, options, size in (("revision", {"greeting": {**welcome, "api_revision": 1}}, None),
                                ("empty size", {}, {}), ("owner is not a client id", {}, {"columns": 1, "rows": 1,
                                                                                          "owner": ["x"]})):
        with Session(**options) as (state, deadline), \
                patch(f"{__name__}.TerminalSize", return_value={"columns": 80, "rows": 24, "owner": None}) as cli:
            if size is not None:
                state["size"] = size
            before = time.monotonic()
            assert Refresh("fixture-rex", row)["size"]["columns"] == 80 and cli.call_count == 1, ("refresh falls back", name)
            assert before < cli.call_args.args[3] <= time.monotonic() + RPC_TIMEOUT, ("one refresh deadline", name)

    with patch(f"{__name__}.ControlSnapshot", side_effect=ControlUnavailable("down")) as control, \
            patch(f"{__name__}.ScriptSnapshot", return_value="script") as script, \
            patch(f"{__name__}.SpawnSnapshot", return_value="spawn") as spawn:
        assert Snapshot("fixture-rex") == "script" and control.call_count == 1 and not spawn.called
        script.side_effect = RexError("no do")
        assert Snapshot("fixture-rex") == "spawn", "control, then the script, then the CLI loader"

    def Output(raw, page=None, damage=None):
        # format and blob_read the way Rex 0.1.0-preview.25 answers: max_bytes counts JSON-encoded bytes, a read never
        # ends inside a character, and each continuation byte before the first whole character comes back as U+FFFD.
        def Slice(offset, limit):
            chars, size = [], 0
            while offset < len(raw) and 0x80 <= raw[offset] < 0xc0:
                chars.append("\ufffd")
                offset += 1
            while offset < len(raw):
                length = 1 if raw[offset] < 0xc0 else 2 if raw[offset] < 0xe0 else 3 if raw[offset] < 0xf0 else 4
                char = raw[offset:offset + length].decode()
                if size + len(json.dumps(char)) - 2 > limit:
                    break
                chars.append(char)
                size += len(json.dumps(char)) - 2
                offset += length
            return "".join(chars), offset >= len(raw)

        def Handler(method, payload, state):
            args = payload.get("args") or {}
            if method not in (f"{TERMINAL}.format", f"{TERMINAL}.blob_read"):
                return Rex(method, payload, state)
            state["methods"].append(method)
            if state.get("attached") is not True:
                return {"code": "conflict", "message": "stream is not attached", "status": 409}
            if method.endswith(".format"):
                content, whole = Slice(0, args["max_bytes"])
                reply = {"content": content, "total": len(raw), **({} if whole else {"id": 7})}
            else:
                state.setdefault("offsets", []).append(args["offset"])
                data, eof = Slice(args["offset"], min(args["max_bytes"], page or args["max_bytes"]))
                reply = {"id": 7, "total": len(raw), "data": data, "eof": eof}
            return damage(method, reply) if damage else reply
        return Handler

    target = {"session_id": sessionId, "block": {"block_id": "root", "id": "root"}, "size": None}
    with Session(handler=Output(b"\x1b[0mone\r\n\x1b[0mtwo  \r\n\x1b[0m\r\n\x1b[0m\r\n")) as (state, deadline):
        assert Preview(target, deadline) == ["\x1b[0mone", "\x1b[0mtwo  "], "short output, blank tail dropped"
    assert state["methods"] == ["session.attach", f"{TERMINAL}.format"], "one reply holds a short output"

    lines = [f"\x1b[0m{index:05d} " + "\u4e2d" * 40 for index in range(2100)]
    medium = "\r\n".join(lines[:40]).encode() + b"\r\n"
    with Session(handler=Output(medium, page=2048)) as (state, deadline):
        assert Preview(target, deadline) == lines[:40], "output under PREVIEW_BYTES is read whole"
    assert 0 < state["offsets"][0] <= 1024 and medium[:state["offsets"][0]].decode(), "read on from the content"
    def Tail(raw):
        with Session(handler=Output(raw, page=65536)) as (state, deadline):
            return Preview(target, deadline), state["offsets"]

    def Expected(raw, count):
        # The last count lines the block holds, blank tail dropped.
        whole = raw.decode().split("\r\n")
        while whole and not SGR.sub("", whole[-1]).strip():
            whole.pop()
        return whole[-count:]

    def Letters(count):
        # Output whose tail starts on count ASCII letters, so they can be swapped for whole U+FFFD characters.
        base = "\r\n".join(f"\x1b[0m{index:05d} " + "abcdefgh" * 15 for index in range(2100)).encode() + b"\r\n"
        for extra in range(200):
            raw = bytearray(base + b"y" * extra + b"\r\n")
            start = len(raw) - PREVIEW_BYTES
            if all(byte in b"abcdefgh" for byte in raw[start:start + count]):
                return raw, start
        raise AssertionError("no letters at the tail start")

    for extra in range(1, 4):
        raw = "\r\n".join(lines).encode() + b"\r\n" + b"x" * extra + b"\r\n\x1b[0m\r\n"
        start = len(raw) - PREVIEW_BYTES
        if 0x80 <= raw[start] < 0xc0:
            break
    assert 0x80 <= raw[start] < 0xc0, "the tail starts inside a character"
    aligned = next(offset for offset in range(start, start + 4) if not 0x80 <= raw[offset] < 0xc0)
    tail, offsets = Tail(raw)
    assert offsets[:aligned - start + 2] == [*range(start, aligned + 1), aligned], ("probe to the boundary", offsets[:6])
    assert len(offsets) > aligned - start + 3 and len(tail) > 1000 and tail == Expected(raw, len(tail)), \
        "pages after a mid-character start stay aligned"
    raw, start = Letters(3)
    raw[start:start + 3] = "\ufffd".encode()
    tail, offsets = Tail(bytes(raw))
    assert offsets[:5] == [start, start + 1, start + 2, start + 3, start + 3], ("a real U+FFFD is skipped whole", offsets[:5])
    assert len(tail) > 1000 and tail == Expected(bytes(raw), len(tail)), "a real U+FFFD at the start reads nothing twice"
    raw, start = Letters(9)
    raw[start:start + 9] = ("\ufffd" * 3).encode()
    with Session(handler=Output(bytes(raw))) as (state, deadline):
        body = PreviewBody(target)
    assert body == {"message": "no preview: no character boundary near the end of the output", "style": DIM}, body
    assert state["offsets"] == list(range(start, start + 8)), "eight probes, then no guess"

    def Damaged(change):
        return lambda method, reply: (change(method, reply), reply)[1]

    reply, page, total = ("unexpected terminal format reply", "unexpected terminal blob page",
                          "terminal blob does not match its total")
    malformed = {
        "content is not text": (reply, lambda method, reply: method.endswith(".format") and reply.update(content=5)),
        "id without total": (reply, lambda method, reply: method.endswith(".format") and reply.pop("total", None)),
        "page of another result": (page, lambda method, reply: method.endswith(".blob_read") and reply.update(id=8)),
        "page data is not text": (page, lambda method, reply: method.endswith(".blob_read") and reply.update(data=1)),
        "eof is not a boolean": (page, lambda method, reply: method.endswith(".blob_read") and reply.update(eof=1)),
        "page that does not advance": (page, lambda method, reply: method.endswith(".blob_read")
                                       and reply.update(data="", eof=False)),
        "page past the end": (total, lambda method, reply: method.endswith(".blob_read")
                              and reply.update(data=reply["data"] * 3)),
        "eof before the total": (total, lambda method, reply: method.endswith(".blob_read")
                                 and reply.update(eof=True)),
        "page of another length": (page, lambda method, reply: method.endswith(".blob_read")
                                   and reply.update(total=reply["total"] + 1)),
    }
    for name, (message, change) in malformed.items():
        with Session(handler=Output(medium, page=2048, damage=Damaged(change))) as (state, deadline):
            assert PreviewBody(target) == {"message": "no preview: " + message, "style": DIM}, name
    wrong = Damaged(lambda method, reply: reply.update(total=reply["total"] + 5))
    with Session(handler=Output(b"\x1b[0mone\r\n", damage=wrong)) as (state, deadline):
        assert PreviewBody(target) == {"message": "no preview: " + reply, "style": DIM}, "a whole reply of another length"
    with Session(handler=Output(medium, page=64)) as (state, deadline):
        assert PreviewBody(target) == {"message": "no preview: terminal blob has too many pages", "style": DIM}
    assert len(state["offsets"]) == PREVIEW_PAGES, "the page cap stops tiny pages"
    for method in ("session.attach", f"{TERMINAL}.format", f"{TERMINAL}.blob_read"):
        def Refused(name, payload, state, method=method):
            if name == method:
                state["methods"].append(name)
                return {"code": "not_found", "message": f"{name} failed", "status": 404}
            return Output(medium)(name, payload, state)
        with Session(handler=Refused) as (state, deadline):
            assert PreviewBody(target) == {"message": f"{method} failed", "style": RED}, method
    with Session(handler=Output(medium)) as (state, deadline), patch.dict(os.environ, {"REX_BIN": "/bin/rex"}):
        body = PreviewBody(target)
    assert body == {"message": "no preview: REX_SERVER or REX_BIN selects how Rex is reached", "style": DIM}
    assert "hello" not in state, "no control connection when the CLI is told how to reach Rex"


def CheckPreview():
    import fcntl
    import io
    import pty
    import threading
    from unittest.mock import patch

    # kitty 0.51.1 encodes ctrl+/ as CSI 47;5u under keyboard protocol flag 1 (69 and 133 add Caps and Num Lock),
    # and as 0x1f without it.
    for key in (b"\x1b[47;5u", b"\x1b[47;69u", b"\x1b[47;133u", b"\x1f"):
        assert Action(key) == "preview", key
    assert PreviewLine("ab\u4e2d", 3) == "ab\x1b[0m", "a wide character that would cross the edge ends the line"
    assert PreviewLine("\u0301x\u0301", 5) == "x\u0301\x1b[0m", "no zero-width mark before the first character"
    assert PreviewLine("\x1b[1;38:2::1:2:3mz\x1b[2J", 5) == "\x1b[1;38:2::1:2:3mz\x1b[0m", "SGR kept, other CSI dropped"
    assert PreviewLine("a\x1b[5Gb\x1b[31", 9) == "ab31\x1b[0m", "a cursor move from the block and a cut CSI dropped"
    assert PreviewLine("a\x1b[5Cb\x1b[C\x1b[0Cc", 20) == "a     b  c\x1b[0m", "cursor-forward gaps become spaces"
    assert PreviewLine("ab\x1b[99999C", 6) == "ab    \x1b[0m", "a gap stops at the edge"
    assert PreviewLine("x\x1b[" + "9" * 5000 + "C", 4) == "x   \x1b[0m", "a count too long for int() fills the line"
    assert PreviewLine("z\x1b[48;5;2m\x1b[2X\x1b[2Cy", 9) == "z\x1b[48;5;2m  y\x1b[0m", "erased cells keep their color"
    assert PreviewLine("To \x1b]8;id=7;https://e.com/a\x1b\\link\x1b]8;;\x1b\\ \x1b]0;t\x07end\x1b]8;;cut", 20) == \
        "To link end\x1b[0m", "OSC dropped whole up to ST, BEL or the end of the line"
    assert PreviewLine("\x1bP@kitty-cmd{\"cmd\":\"close-window\"}\x1b\\dcs", 9) == "dcs\x1b[0m", "DCS dropped whole"
    assert PreviewLine("\x1b(Bplain\x1b7", 9) == "plain\x1b[0m", "two-byte escapes dropped whole"

    def Cells(frame, width):
        # What a frame paints, column by column. Only SGR and cursor-to-column sequences may appear in it.
        screen = []
        for line in frame.split("\r\n"):
            cells, column = {}, 1
            for token in re.findall(r"\x1b\[[0-9;:]*[mG]|\x1b|.", line, re.S):
                if token[0] == "\x1b":
                    assert len(token) > 2, ("escape outside SGR and CHA", line)
                    if token[-1] == "G":
                        column = int(token[2:-1])
                    continue
                assert unicodedata.category(token) not in ("Cc", "Cf", "Cs", "Zl", "Zp"), (token, line)
                if CharCells(token):
                    assert column + CharCells(token) - 1 <= width, ("past the right edge", line)
                    cells[column] = token
                    if CharCells(token) == 2:
                        cells[column + 1] = ""
                    column += CharCells(token)
            screen.append(cells)
        return screen

    def Text(cells, first, last):
        return "".join(cells.get(column, " ") for column in range(first, last + 1))

    rows = [{"session_id": "s", "id": "s0000", "label": "work", "block": {"id": f"b{index}", "block_id": f"b{index}"},
             "agent": {"app": "claude-code", "state": "working"}, "size": {"columns": 120, "rows": 40}}
            for index in range(6)]
    hostile = ["\x1b[0m\x1b[31mred\x1b[0m plain", "\x1b[2Jclear", "\x1b]52;c;aGk=\x07osc",
               "\x1bP@kitty-cmd{\"cmd\":\"close-window\"}\x1b\\dcs", "\x9b2Jc1", "bell\x07", "\ud800surrogate",
               "line\u2028sep", "\x1b[>4;2mprivate", "\u0301lead", "wide \u4e2d\u6587 \U0001f44d\U0001f3fd end",
               "cut \x1b[31"]
    bodies = ({"lines": hostile}, {"lines": [f"line {index}" for index in range(50)]}, {"lines": ["only"]},
              {"lines": []}, {"message": "refused \x1b]0;x\x07", "style": RED}, None)
    for size in ((100, 20), (160, 40), (72, 8), (71, 8), (60, 8), (100, 2), (24, 10)):
        for body in bodies:
            preview = PreviewFor(rows[0], body)
            frame = Render(rows, 0, size, "", preview)
            layout = PreviewLayout(rows, size)
            if layout is None:
                assert frame == Render(rows, 0, size, ""), (size, "no room for a preview: the plain picker")
                continue
            assert layout == max(LIST_COLUMNS, min(ListWidth(rows), size[0] // 2)), size
            screen = Cells(frame, size[0])
            height = size[1]
            assert len(screen) == height, size
            assert [line.get(layout + 2) for line in screen] == ["\u256d"] + ["\u2502"] * (height - 2) + ["\u2570"]
            assert [line.get(size[0]) for line in screen] == ["\u256e"] + ["\u2502"] * (height - 2) + ["\u256f"]
            assert all(layout + 1 not in line for line in screen) and screen[0].get(layout) == "\u256e", size
            assert [line.get(1) for line in screen] == ["\u256d"] + ["\u2502"] * (height - 2) + ["\u2570"], \
                (size, "both boxes fill the height")
            footer = Text(screen[-1], 1, layout)
            assert "enter attach  space select  n new  q quit" in footer and footer.endswith("\u256f"), (size, footer)
            title = "\u25b8 claude-code  b0  120x40"[:size[0] - layout - 7]
            assert Text(screen[0], layout + 2, size[0]).startswith(f"\u256d\u2500 {title} "), size
            assert Text(screen[-1], layout + 2, size[0]).startswith("\u2570\u2500 ctrl+/ hide \u2500"), size
            inside = [Text(line, layout + 3, size[0] - 1).rstrip() for line in screen[1:-1]]
            if body is None:
                assert inside[0] == "\u2026", "not fetched yet"
            elif "message" in body:
                assert inside[0] == "refused ?]0;x?", inside[0]
            elif body["lines"] == ["only"]:
                assert inside == ["only"] + [""] * (height - 3), "short output starts at the top"
            elif not body["lines"]:
                assert inside[0] == "empty"
            elif body["lines"][0] == "line 0":
                assert inside == [f"line {index}" for index in range(52 - height, 50)], "the last lines"
            else:
                assert "\ud800" not in frame and (height - 2 < len(hostile) or "\x1b[31mred" in frame), size
    assert PreviewFor({"session_id": "s", "error": "view failed"}, None)["message"] == "view failed"
    wide = Cells(Render(rows, 0, (100, 20), "", {"title": [("\u5de5\u5177  b0", 8, "")], "lines": []}), 100)
    assert Text(wide[0], PreviewLayout(rows, (100, 20)) + 2, 100).startswith("\u256d\u2500 \u5de5\u5177  b0 \u2500"), \
        "a wide title keeps its cells"

    # The pick loop over a real pty. Each key goes in only once the picker blocks reading the next one, so every check
    # it makes for the previous key has already happened.
    picked = [{"session_id": "s", "id": "s0000", "label": "work", "block": {"id": f"b{index}", "block_id": f"b{index}"},
               "agent": {"app": "pi", "state": "idle"}, "size": {"columns": 80, "rows": 24}} for index in range(3)]

    def Drive(columns, keys, refresh=lambda rex, row, deadline=None: row, during=b"", listings=None, kitty="7"):
        listings = list(listings or [picked])

        def Listing(snapshot):
            return [dict(row) for row in (listings.pop(0) if len(listings) > 1 else listings[0])]

        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))
        fetched, reading, result, painted = [], threading.Semaphore(0), [], io.StringIO()
        realReadKey = ReadKey

        def Body(row):
            fetched.append(row["block"]["block_id"])
            if during and len(fetched) == 1:
                os.write(master, during)
            return {"lines": [f"shows {row['block']['block_id']}"]}

        def Reading(fd):
            reading.release()
            return realReadKey(fd)

        try:
            with patch(f"{__name__}.RexBinary", return_value="rex"), patch(f"{__name__}.Snapshot"), \
                    patch(f"{__name__}.Rows", side_effect=Listing), patch.dict(os.environ, {"REX_BIN": "fixture"}), \
                    patch(f"{__name__}.PreviewBody", side_effect=Body), \
                    patch(f"{__name__}.ReadKey", side_effect=Reading), \
                    patch(f"{__name__}.Refresh", side_effect=refresh), patch.object(time, "sleep"):
                os.environ.pop("KITTY_WINDOW_ID", None)
                if kitty:
                    os.environ["KITTY_WINDOW_ID"] = kitty
                thread = threading.Thread(target=lambda: result.append(Pick(slave, painted)), daemon=True)
                thread.start()
                for key in keys:
                    assert reading.acquire(timeout=5), "the picker reads keys"
                    if isinstance(key, tuple):
                        columns, key = key
                        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))
                    os.write(master, key)
                thread.join(5)
                assert not thread.is_alive() and len(result) == 1, "the picker returned"
        finally:
            os.close(master)
            os.close(slave)
        return fetched, result[0], painted.getvalue()

    with patch(f"{__name__}.SessionHeads", wraps=SessionHeads) as heads:
        fetched, result, painted = Drive(100, [b"j", b"k", b"q"])
        assert heads.call_count == 1, ("navigation reuses layout", heads.call_count)
    assert fetched == ["b0", "b1"] and result is None, ("on at 100 columns, once per block", fetched)
    frames = painted.split("\x1b[2J")
    assert "shows b1" in frames[-2] and "shows b0" in frames[-1], "the preview follows the cursor, from the cache"
    assert all(frame.endswith("\x1b[?2026h\x1b[H") for frame in frames[:-1]) \
        and all("\x1b[?2026l" in frame for frame in frames[1:]), "kitty shows each frame whole"
    fetched, _, painted = Drive(99, [b"\x1f", (60, b"j"), (99, b"j"), b"q"])
    assert fetched == ["b0", "b2"] and "shows b2" in painted.split("\x1b[2J")[-1], \
        "resizing invalidates the layout in both directions"
    assert Drive(99, [b"j", b"q"])[0] == [], "off below 100 columns"
    assert Drive(99, [b"\x1b[47;5u", b"q"])[0] == ["b0"], "ctrl+/ shows it"
    assert Drive(100, [b"\x1f", b"j", b"q"])[0] == ["b0"], "ctrl+/ hides it"
    assert Drive(50, [b"\x1b[47;5u", b"q"])[0] == [], "no fetch for a preview that does not fit"
    # One read brings three keys: the generator holds two of them, where select() cannot see them.
    fetched, result, painted = Drive(100, [b"jj\r"])
    assert fetched == ["b0"] and result[0][0]["block"]["block_id"] == "b2" and result[1] == "attach", \
        ("queued keys first, no fetch on the way", fetched)
    assert "\x1b[?7l" in painted and painted.rindex("\x1b[?7h") > painted.rindex("\x1b[?7l"), "autowrap off, then on"
    fetched, result, painted = Drive(100, [], during=b"q")
    assert fetched == ["b0"] and result is None, "a key that arrives during a fetch is read after it"
    phone = {"client_id": "client:phone", "name": "Rex", "label": "iPhone"}
    owned = lambda rex, row, deadline=None: {**row, "owner": phone if row["block"]["block_id"] == "b1" else None}
    for keys, shown in (([b"2"], None), ([b"j", b"k", b"2"], "pi  b1  80x24")):
        fetched, result, painted = Drive(100, keys, refresh=owned)
        warning = SGR.sub("", painted.split("\x1b[2J")[-1])
        assert "warning: work b1 owned by Rex iPhone" in warning and result[0][0]["owner"] == phone, keys
        assert "pi  b0" not in warning and (shown in warning if shown else "pi  b1" not in warning), \
            ("a row picked by its key shows its own cached preview or none", keys)


    # Multi-select. kitty 0.51.1 sends Space as " " in both modes and shift+Enter as CSI 13;2u under flag 1
    # (66 and 130 add Caps and Num Lock); without the protocol shift+Enter is a plain Enter.
    for key, action in ((b" ", "check"), (b"\x1b[13;2u", "open-here"), (b"\x1b[13;66u", "open-here"),
                        (b"\x1b[13;130u", "open-here")):
        assert Action(key) == action, key

    def Ids(result):
        return [row["block"]["block_id"] for row in result[0]], result[1]

    fetched, result, painted = Drive(99, [b" ", b"j", b"j", b" ", b"\r"])
    assert Ids(result) == (["b0", "b2"], "tabs"), ("enter opens checked rows in picker order", result)
    frame = painted.split("\x1b[2J")[-1]
    hint = SGR.sub("", Drive(100, [b" ", b"j", b" ", b"q"])[2].split("\x1b[2J")[-1])
    assert " 2 selected " in hint and "enter open in tabs  shift+enter open here" in hint \
        and "\u256d\u2500 \u25cb pi" in hint, "the selection's keys fit the list box beside a preview"
    assert frame.count("\u2713") == 2 and "\x1b[32m\u2713" in frame, "a green check after each checked row key"
    assert Ids(Drive(99, [b"j", b" ", b"k", b" ", b"\x1b[13;2u"])[1]) == (["b0", "b1"], "here"), "shift+enter: this tab"
    assert Ids(Drive(99, [b" ", b" ", b"\r"])[1]) == (["b0"], "attach"), "unchecked again: enter attaches the row"
    assert Ids(Drive(99, [b"j", b"\x1b[13;2u"])[1]) == (["b1"], "attach"), "nothing checked: shift+enter attaches"
    assert Ids(Drive(99, [b" ", b"j", b" ", b"3"])[1]) == (["b2"], "attach"), "a row key attaches its row alone"
    fetched, result, painted = Drive(99, [b" ", b"\r"], kitty="")
    assert Ids(result) == (["b0"], "attach") and "opening several blocks needs kitty" in painted, "no batch outside kitty"
    blockless = picked + [{"session_id": "s2", "id": "s2000", "label": "gone", "error": "view failed"}]
    fetched, result, painted = Drive(99, [b"k", b" ", b"q"], listings=[blockless])
    assert result is None and "cannot select gone -: view failed" in painted, "a row without a block is not checked"

    def Gone(rex, row, deadline=None):
        if row["block"]["block_id"] == "b1":
            raise RexError("block is gone")
        return row

    fetched, result, painted = Drive(99, [b" ", b"j", b" ", b"\r"], refresh=Gone)
    assert Ids(result) == (["b0"], "tabs") and result[2] == ["work b1: block is gone"], \
        ("the rows that refresh open, the others are reported", result)
    fetched, result, painted = Drive(99, [b"j", b" ", b"\r", b"q"], refresh=Gone)
    assert result is None and "cannot open work b1: block is gone" in painted, "with no row left the picker stays"
    fetched, result, painted = Drive(99, [b" ", b"j", b" ", b"\r"], refresh=owned)
    assert Ids(result) == (["b0", "b1"], "tabs") and result[0][1]["owner"] == phone, "batch rows come refreshed"
    assert "warning: work b1 owned by Rex iPhone" in painted.split("\x1b[2J")[-1], "one owner warning for the batch"
    everyone = lambda rex, row, deadline=None: {**row, "owner": phone}
    fetched, result, painted = Drive(99, [b" ", b"j", b" ", b"\r"], refresh=everyone)
    assert "warning: 2 blocks are held by other clients" in painted.split("\x1b[2J")[-1], "owners summed up"
    refreshes = []

    def FailOnce(rex, row, deadline=None):
        refreshes.append(row["block"]["block_id"])
        if len(refreshes) == 1:
            raise RexError("busy")
        return row

    fetched, result, painted = Drive(99, [b"j", b" ", b"3", b"\r"], refresh=FailOnce, listings=[picked, [picked[0], picked[2]]])
    assert Ids(result) == (["b2"], "attach") and refreshes == ["b2", "b2"], ("a dropped block leaves the selection", result)

    assert [Action(key) for key in (b"n", b"r", b"b", b"w", b"s", b"\x0e", b"\x1b[110;5u")] == \
        ["new", "right", "below", "window", "session", "down", "down"], "n, its menu keys and ctrl+n"
    menu, here, calls = "r right  b below  w window  s session", os.getcwd(), []

    def Last(painted):
        return SGR.sub("", painted.split("\x1b[2J")[-1])

    def Made(rex, *args, deadline=None, script=None, env=None):
        calls.append(args)
        if args[0] == "new":
            return {"session_id": "session:fresh-0a1b2c", "initial_windows": [
                {"window_id": "window:w-000001", "block_ids": ["block:n-00000a"], "revision": 1}]}
        return {"block_ids": ["block:n-00000b"], "revision": 2}

    with patch(f"{__name__}.RunJson", side_effect=Made):
        for key, call in ((b"r", ("split", "-s", "s", "-b", "b1", "--split", "right")),
                          (b"b", ("split", "-s", "s", "-b", "b1", "--split", "below")),
                          (b"w", ("window", "new", "-s", "s"))):
            calls.clear()
            fetched, result, painted = Drive(99, [b"j", b" ", b"n", key])
            made = result[0][0]
            assert menu in Last(painted) and " new " in Last(painted) \
                and calls == [(*call, "--focus=false", "--json", "-c", here)] \
                and result[1:] == ("attach", []) and len(result[0]) == 1 \
                and (made["session_id"], made["label"], made["block"]["block_id"], made["block"]["id"]) \
                == ("s", "work", "block:n-00000b", "00000b"), ("n then a place", key, calls, result)
        for keys, listing in (([b"n", b"s"], picked), ([b"n"], [])):
            calls.clear()
            made = Drive(99, keys, listings=[listing])[1][0][0]
            assert calls == [("new", "--json", "-c", here)] \
                and (made["session_id"], made["id"], made["block"]["block_id"]) \
                == ("session:fresh-0a1b2c", "0a1b2c", "block:n-00000a"), ("a new session", keys, calls)
        calls.clear()
        made = Drive(99, [b"k", b"n", b"w"], listings=[blockless])[1][0][0]
        assert calls == [("window", "new", "-s", "s2", "--focus=false", "--json", "-c", here)] \
            and made["label"] == "gone", ("a window in a session without a terminal block", calls)
        calls.clear()
        fetched, result, painted = Drive(99, [b"k", b"n", b"r", b"q"], listings=[blockless])
        assert result is None and calls == [] \
            and "cannot create a terminal in gone: no terminal block to split" in painted.split("\x1b[2J")[-1], \
            "a pane needs a block to split"
        fetched, result, painted = Drive(99, [b"n", b"j", b"\r"])
        assert Ids(result) == (["b0"], "attach") and calls == [] and menu not in Last(painted), \
            "another key closes the menu and does nothing else"
        assert Drive(99, [b"r", b"b", b"w", b"s", b"q"])[1] is None and calls == [], "menu keys alone do nothing"
        assert Drive(99, [b"j"], listings=[[]])[1] is None and calls == [], "other keys still close an empty picker"
    for reply, message in ((RexError("server is draining"), "server is draining"),
                           ({"window_id": "w"}, "Rex did not report the new terminal block"),
                           (["block:x"], "Rex did not report the new terminal block"),
                           ({"block_ids": [5]}, "Rex did not report the new terminal block")):
        with patch(f"{__name__}.RunJson", side_effect=[reply]):
            fetched, result, painted = Drive(99, [b"n", b"r", b"q"])
        assert result is None and f"cannot create a terminal in work: {message}" in painted.split("\x1b[2J")[-1], \
            ("a failed n stays in the picker", reply)


def CheckChrome():
    from unittest.mock import patch

    colors = [(0, 0, 0), (200, 100, 0), (0, 100, 200)]
    assert Theme("#000000 #c86400 #0064c8") == colors, "background and two accents"
    assert [Theme(value) for value in ("", "#000000 #c86400", "#000000 #c86400 blue", "#000 #111 #222")] == [None] * 4
    tint = Rgb(Mix(colors[0], colors[1], 0.22), 48)

    def Strip(line):
        # The badge has round ends in a themed frame and blank ones in a plain frame.
        return SGR.sub("", line).translate(dict.fromkeys(map(ord, BADGE_ENDS), " "))

    for count, theme in ((8, None), (16, None), (8, colors), (16, colors)):
        rows = []
        for index in range(count):
            group = "abcd"[index * 4 // count]
            label = "shell" if index % 2 else "long terminal label"
            rows.append({"session_id": group, "id": f"{group}00000", "label": group + "-workspace123",
                         "block": {"id": f"{index:06d}", "label": label},
                         "agent": {"app": "claude-code", "state": "working", "source": "program_status"},
                         "size": {"columns": 120, "rows": 40}})
        byBlock = {row["block"]["id"]: index for index, row in enumerate(rows)}
        for height in (3, 4, 5, 10, 12):
            for width in (24, 46, 80, 100):
                for status in ("", "warning 000000"):
                    for cursor in range(count):
                        case = count, bool(theme), height, width, status, cursor
                        with patch(f"{__name__}.THEME", theme):
                            styled = Render(rows, cursor, (width, height), status).split("\r\n")
                        plain = [Strip(line) for line in styled]
                        showStatus = bool(status and height >= 4)
                        assert len(plain) <= height and all(CellWidth(line) <= width for line in plain), case
                        assert plain[0].startswith(f"\u256d\u2500 {count} \u2500") and plain[0].endswith("\u256e"), case
                        assert plain[-1].startswith("\u2570\u2500 enter attach ") and plain[-1].endswith("\u256f"), case
                        assert any("warning" in line for line in plain) == showStatus, case
                        cursorLine, = [line for line in styled if (tint if theme else "\x1b[7m") in line]
                        assert [line[0] for line in plain[1:-1]] == \
                            ["\u258c" if theme and line == cursorLine else "\u2502" for line in styled[1:-1]], case
                        assert all(line[-1] in "\u2502\u258c" for line in plain[1:-1]), case
                        span = cursorLine.rsplit(tint if theme else "\x1b[7m", 1)[1].split("\x1b[0m", 1)[0]
                        assert rows[cursor]["block"]["id"] in span, case
                        if theme:
                            assert not re.search(r"\x1b\[(?:[0-9;]*;)?(?:7|4[0-9])[;m]", span), ("one tint", case)
                            assert span.count(GREEN) >= (width >= 46), ("the state keeps its color", case)
                        else:
                            assert "\x1b[" not in span and cursorLine.endswith(
                                f"\x1b[0m\x1b[2m{plain[styled.index(cursorLine)][-1]}\x1b[0m"), case
                        assert CellWidth(Strip(span)) == width - 2, case
                        data = plain[1:-1 - showStatus]
                        assert len(data) == min(count, height - 2 - showStatus), case
                        for offset, line in enumerate(data):
                            blockId, = (token for token in line[1:-1].split() if token in byBlock)
                            index = byBlock[blockId]
                            assert line[1] == ROW_KEYS[index] and "shell" not in line, case
                            group = rows[index]["session_id"]
                            newGroup = offset == 0 or group != rows[index - 1]["session_id"]
                            if newGroup:
                                assert line[5] == group, case
                            else:
                                last = index + 1 == count or group != rows[index + 1]["session_id"]
                                assert line[5] == ("\u2570" if last else "\u251c"), case
                            if width == 46:
                                assert "claude-code" in line, case
                                if newGroup:
                                    assert line[5:].startswith(rows[index]["label"] + " "), ("session width", case)
                            assert "120x40" not in line.split(blockId, 1)[1], ("size in data row", case)

    for width, height in ((23, 4), (23, 3), (46, 2)):
        for status in ("", "warning"):
            lines = Render(rows, 0, (width, height), status).split("\r\n")
            assert Strip(lines[0]).startswith(f"{len(rows)} \u2500"), (width, height, status)
            assert not any(Strip(line).startswith("\u2502") for line in lines)
            cursorLine, = [line for line in lines if line.startswith("\x1b[7m")]
            assert CellWidth(Strip(cursorLine)) == width
            assert any("warning" in line for line in lines) == bool(status and height >= 4)
    for width in range(1, 24):
        for theme in (None, colors):
            with patch(f"{__name__}.THEME", theme):
                lines = Render(rows, 0, (width, 5), "x").split("\r\n")
            assert [CellWidth(Strip(line)) for line in lines] == [width] * 5, (width, theme)

    collisions = [{**rows[index], "label": "same rendered session label", "id": f"id{suffix}00"}
                  for index, suffix in ((0, 1), (4, 2))]
    frame = Strip(Render(collisions, 0, (80, 5), ""))
    assert "id100" in frame and "id200" in frame, "fitted session label collision"

    foreign = {**rows[1], "agent": {"app": "\x1b\u5de5\u5177", "state": "unrecognized"}}
    line = Render([rows[0], foreign], 0, (80, 5), "").split("\r\n")[2]
    assert "\x1b[2;36m?\u5de5\u5177" in line and "\u25cb ?\u5de5\u5177" in Strip(line)
    assert CellWidth(Strip(line)) == 80
    CheckStateCells(rows[:2], Strip)

    mixed = [rows[0], {**rows[1], "label": "b", "session_id": "b", "agent": {"app": "pi"}}]
    frames = [Render(mixed, cursor, (80, 3), "").split("\r\n")[1] for cursor in range(2)]
    assert Strip(frames[0]).index("claude-code") == Strip(frames[1]).index(" pi ") + 1, "snapshot column alignment"
    CheckFrame(rows, colors, Strip)


def CheckFrame(rows, colors, strip):
    from unittest.mock import patch

    states = ["working", "working", "blocked", "unrecognized", "idle", None, "done", "error"]
    rows = [{**row, "block": {**row["block"], "block_id": row["block"]["id"]}, "agent": {"app": "pi", "state": state}}
            for row, state in zip(rows, states)]

    def Lines(size, cursor=0, status="", **options):
        return [strip(line) for line in Render(rows, cursor, size, status, **options).split("\r\n")]

    counts = "\u25b8 2  ! 1  \u25cb 2  \u00b7 1  x 1"
    assert Lines((47, 12))[0].endswith(f"\u2500 {counts} \u2500\u256e"), "agents per state: unknown is idle, none is left out"
    assert Lines((31, 12))[0] == "\u256d\u2500 8 " + "\u2500" * 25 + "\u256e", "counts need room"
    assert f"{GREEN}\u25b8 2{RESET}" in Render(rows, 0, (47, 12), ""), "a count wears its state's color"

    resumed = Render([{**rows[0], "resume": "ready"}, {**rows[1], "resume": "check"}], 0, (60, 4), "")
    assert f"{YELLOW}resume:check{RESET}" in resumed and f"{YELLOW}resume:ready" not in resumed, "check stands out"
    for width, hints in ((47, "enter attach  space select  n new  q quit"), (46, "enter attach  space select  n new"),
                         (63, "enter attach  space select  n new  q quit  ctrl+/ preview"), (24, "enter attach")):
        assert Lines((width, 12))[-1].strip("\u2570\u256f\u2500 ") == hints, ("whole hints only", width)
    assert Lines((47, 12), choosing=True)[-1].strip("\u2570\u256f\u2500 ") == "r right  b below  w window  s session"
    empty = [strip(line) for line in Render([], 0, (47, 12), "").split("\r\n")]
    assert "no terminals" in empty[1] and empty[-1].startswith("\u2570\u2500 n new  q quit \u2500"), "an empty picker"

    checked = {PreviewKey(rows[1]), PreviewKey(rows[2])}
    plain, choosing, selected = Lines((47, 6), 3), Lines((47, 6), 3, choosing=True), Lines((47, 6), 3, checked=checked)
    assert [line[0][:20].rstrip("\u2500 ") for line in (plain, choosing, selected)] == \
        ["\u256d\u2500 8", "\u256d\u2500 8   new", "\u256d\u2500 8   2 selected"], "only a mode has a badge, after the count"
    assert plain[1:-1] == choosing[1:-1] == [line.replace("\u2713", " ") for line in selected[1:-1]], "no row moves"
    assert "".join(line[2] for line in selected[1:-1]) == " \u2713\u2713 ", "checks stand after the row keys"

    def Thumb(height, cursor):
        return "".join(line[-1] for line in Lines((47, height), cursor)[1:-1])

    assert Thumb(10, 0) == "\u2502" * 8, "no scroll thumb while every row fits"
    top, middle, bottom = ("\u258c\u258c\u2502\u2502", "\u2502\u258c\u258c\u2502", "\u2502\u2502\u258c\u258c")
    assert [Thumb(6, cursor) for cursor in (0, 3, 5, 7)] == [top, top, middle, bottom], "the thumb follows the view"

    # One gradient over both boxes: each frame cell takes the color of its screen column.
    preview = PreviewFor(rows[0], {"lines": ["x"]})
    with patch(f"{__name__}.THEME", colors):
        frame = Render(rows, 0, (100, 10), "", preview)
        ends = [re.escape(Rgb(Mix(colors[0], accent, 0.75))) for accent in colors[1:]]
        for line in frame.split("\r\n")[:1] + frame.split("\r\n")[-1:]:
            assert re.match(ends[0] + "[\u256d\u2570]", line), line
            assert re.search(ends[1] + "[\u256e\u256f]\x1b\\[0m$", line), line
        seen = {}
        for line in frame.split("\r\n"):
            column, style = 0, ""
            for token in re.findall(r"\x1b\[[0-9;]*[mG]|.", line):
                if token[-1] == "G" and len(token) > 1:
                    column = int(token[2:-1]) - 1
                elif len(token) > 1:
                    style = token
                else:
                    if token in "\u2500\u2502" + TOP_CORNERS + BOTTOM_CORNERS and style.startswith("\x1b[38;2"):
                        assert seen.setdefault(column, style) == style, ("one color per column", column)
                    column += 1
        assert len(set(seen.values())) > 50 and {0, 46, 48, 99} <= set(seen), "a gradient, on all four edges"
        tint = Rgb(Mix(colors[0], colors[1], 0.22), 48)
        assert f"{tint}{Rgb(colors[1])}\u258c\x1b[0m{tint}" in frame, "the plain accent, with the tint up to it"
        for badge, key, options in (("new", "r", {"choosing": True}), ("2 selected", "enter", {"checked": checked})):
            shown = Render(rows, 0, (100, 10), "", **options)
            assert f"{YELLOW}\ue0b6{RESET}\x1b[1;7m{YELLOW}{badge}{RESET}{YELLOW}\ue0b4{RESET}" in shown \
                and f"{YELLOW}{key}{RESET}" in shown, badge


def CheckStateCells(rows, strip):
    cases = (("working", "\u25b8", "32"), ("blocked", "!", "31"), ("idle", "\u25cb", "2;36"),
             ("done", "\u00b7", "2"), ("error", "x", "31"), ("unrecognized", "\u25cb", "2;36"),
             ("foreground", " ", ""), ("null", " ", ""))
    for state, glyph, style in cases:
        agent = {"app": "claude-code", "state": state, "source": "program_status"}
        if state == "foreground":
            agent = {"app": "zsh", "state": None, "source": "foreground"}
        elif state == "null":
            agent = None
        first, line = Render([rows[0], {**rows[1], "agent": agent}], 0, (80, 5), "").split("\r\n")[1:3]
        appAt = strip(first).index("claude-code")
        plain = strip(line)
        app = Fit(agent["app"] if agent else "", 11)
        assert CellWidth(glyph) == 1 and plain[appAt - 2:appAt] == glyph + " ", state
        assert plain[appAt:appAt + 11] == app, state
        if style:
            sgr = f"\x1b[{style}m"
            assert f"{sgr}{glyph}{RESET} {sgr}{app}{RESET}" in line, state


def SelfCheck():
    if sys.flags.optimize:
        raise SystemExit("rex_list self-check needs assert statements; run it with python3 -Es, not kitty's -OO Python")
    view = {"active_window_id": "w2", "windows": [
        {"window_id": "w1", "focused_block_id": "b1",
         "layers": [{"blocks": [{"block_id": "b1", "creator_name": TERMINAL, "label": "one"}]}]},
        {"window_id": "w2", "focused_block_id": "f2", "layers": [{"blocks": [
            {"block_id": "f2", "creator_name": "com.superlogical.fs", "label": "files"},
            {"block_id": "t2", "creator_name": TERMINAL, "label": "two"}]}]}]}
    picked = PickBlock(view)
    assert picked == {"label": "two", "id": "t2", "block_id": "t2", "window_id": "w2", "focused": False}
    assert list(picked)[:3] == ["label", "id", "block_id"]
    view["windows"][1]["focused_block_id"] = "t2"
    assert PickBlock(view)["focused"] is True
    view["windows"][1]["layers"][0]["blocks"].pop()
    assert PickBlock(view) == {"label": "one", "id": "b1", "block_id": "b1", "window_id": "w1", "focused": False}
    assert PickBlock({"windows": []}) is None
    tree = {"active_window_id": "w2", "windows": [
        {"window_id": "w1", "focused_block_id": "b1",
         "layers": [
             {"blocks": [{"block_id": "b1", "creator_name": TERMINAL, "label": "one"}]},
             {"state": "minimized", "blocks": [{"block_id": "b3", "creator_name": TERMINAL, "label": "three"}]}]},
        {"window_id": "w2", "focused_block_id": "f2", "layers": [{"blocks": [
            {"block_id": "f2", "creator_name": "com.superlogical.fs", "label": "files"},
            {"block_id": "t2", "creator_name": TERMINAL, "label": "two"}]}]}]}
    listed = ListBlocks(tree)
    assert [block["block_id"] for block in listed] == ["b1", "b3", "t2"]
    assert [block["focused"] for block in listed] == [True, False, False]
    tree["windows"][1]["focused_block_id"] = "t2"
    listed = ListBlocks(tree)
    assert [block["focused"] for block in listed] == [True, False, True]
    assert listed[2]["label"] == "two" and listed[2]["id"] == "t2"
    detached = ListBlocks(tree, [
        {"block_id": "b1", "creator_name": TERMINAL},
        {"block_id": "b4", "creator_name": TERMINAL, "placement": "placed"},
        {"block_id": "b5", "creator_name": TERMINAL, "placement": "detached", "label": "saved"},
        {"block_id": None, "creator_name": TERMINAL, "placement": "detached"},
        {"block_id": "b6", "creator_name": "com.superlogical.fs", "placement": "detached"},
    ])
    assert [block["block_id"] for block in detached] == ["b1", "b3", "t2", "b4", "b5"]
    assert detached[-1] == {"label": "saved", "id": "b5", "block_id": "b5",
                            "window_id": None, "focused": False}
    vanished = ListBlocks({"windows": []}, [
        {"block_id": "p1", "creator_name": TERMINAL, "placement": "placed", "label": "live"},
        {"block_id": "d1", "creator_name": TERMINAL, "placement": "detached", "label": "saved"},
    ])
    assert [block["block_id"] for block in vanished] == ["p1", "d1"]
    assert all(block["window_id"] is None and block["focused"] is False for block in vanished)
    assert ListBlocks({"windows": []}) == []
    assert ShortId("session:01a222c5-2408-7bb8-aed8-83c9eb05bf29") == "05bf29"
    assert ShortId("block:01a22d55-de17-7db3-a512-507db7e0f806") == "e0f806"

    clients = {"client:01a2-0e26ce": {"info": {"name": "Rex", "label": "iPhone", "platform": "ios", "kind": "app"}}}
    size = {"columns": 46, "rows": 33, "cell_width_px": 24, "cell_height_px": 60, "owner": "client:01a2-0e26ce"}
    owned = Row({"session_id": "session:01a222c5-2408-7bb8-aed8-83c9eb05bf29", "label": "work"},
                {"label": "shell", "id": "a93a9c", "block_id": "block:b-a93a9c"}, size, clients)
    assert list(owned)[:3] == ["label", "id", "session_id"] and owned["id"] == "05bf29"
    assert owned["session_id"] == "session:01a222c5-2408-7bb8-aed8-83c9eb05bf29"
    assert owned["owner"] == {"client_id": "client:01a2-0e26ce", "name": "Rex", "label": "iPhone",
                              "platform": "ios", "kind": "app"}
    assert owned["size"] == {"columns": 46, "rows": 33, "cell_width_px": 24, "cell_height_px": 60}
    assert WarningLine(owned) == "work a93a9c owned by Rex iPhone (0e26ce) at 46x33; new attachments take size control"
    free = Row({"session_id": "session:t", "label": "free"}, {"block_id": "block:c", "label": "shell"},
               {**size, "owner": None}, clients)
    assert free["owner"] is None and "error" not in free
    assert Row({"label": "x"}, None, None, {})["error"] == "no terminal block"
    assert Row({"label": "x"}, None, None, {}, RexError("boom"))["error"] == "boom"
    empty = {**Row({"session_id": "session:empty", "label": "empty"}, None, None, {}), "blocks": []}
    rows = Rows({"sessions": [{**owned, "blocks": [
        {key: owned[key] for key in ("block", "size", "owner")},
        {"block": {**free["block"], "id": "c"}, "size": None, "owner": None, "error": "timeout"},
    ]}, empty]})
    assert [row["block"]["block_id"] if row["block"] else None for row in rows] == ["block:b-a93a9c", "block:c", None]
    assert [row.get("error") for row in rows] == [None, "timeout", "no terminal block"]
    assert all(row["session_id"] == owned["session_id"] for row in rows[:2])
    partial = {**Row({"session_id": "session:x", "label": "gone"}, None, None, {}, RexError("view failed")),
               "blocks": [{"block": {"label": "saved", "id": "d1", "block_id": "d1"}, "size": None, "owner": None}]}
    recovered = Rows({"sessions": [partial, {**owned, "blocks": [{key: owned[key] for key in ("block", "size", "owner")}]}]})
    assert [row["block"]["block_id"] for row in recovered] == ["d1", "block:b-a93a9c"]
    assert recovered[0]["error"] == "view failed" and "error" not in recovered[1]

    assert [Action(key) for key in (b"\x1b[A", b"k", b"\x1bOB", b"j", b"\r", b"\x1b", b"q",
                                    b"1", b"9", b"A", b"Z", b"a", b"0")] == \
        ["up", "up", "down", "down", "enter", "quit", "quit", 1, 9, 10, 35, None, None]
    assert KeyLength(b"\x1b[") == 0 and KeyLength(b"\x1b[B\r") == 3
    reader, writer = os.pipe()
    try:
        os.write(writer, b"\x1b[B\r\x1b[1;5B2")
    finally:
        os.close(writer)
    with os.fdopen(reader, "rb") as stream:
        assert list(KeyActions(stream.fileno())) == ["down", "enter", None, 2]
    import io
    import pty
    import threading
    from unittest.mock import patch
    # Bytes from kitty 0.51.1 encode_key_for_tty with key_encoding_flags=1, plain and with Caps Lock or Num Lock.
    kittyKeys = {
        b"\x1b[27u": "quit", b"\x1b[27;65u": "quit", b"\x1b[27;129u": "quit", b"\x1b[91;5u": "quit",
        b"\x1b[99;5u": "quit", b"\x1b[99;69u": "quit", b"\x1b[110;5u": "down", b"\x1b[110;133u": "down",
        b"\x1b[112;5u": "up", b"\x1b[112;69u": "up", b"\x1b[106;5u": "enter", b"\x1b[109;5u": "enter",
        b"\x1b[1;65A": "up", b"\x1b[1;129A": "up", b"\x1b[1;65B": "down", b"\x1b[57414u": "enter",
        b"\x1b[57414;65u": "enter", b"\x1b[57414;129u": "enter", b"\x1b[57419u": "up", b"\x1b[57419;129u": "up",
        b"\x1b[57420u": "down", b"\x1b[57408u": 9, b"\x1b[57408;129u": 9, b"\x1b[57400u": 1,
        b"\x1b[57399u": None, b"\x1b[1;2A": None, b"\x1b[99;6u": None, b"\x1b[57414;5u": None,
    }
    assert {key: Action(key) for key in kittyKeys} == kittyKeys, "kitty keyboard protocol keys"
    assert all(KeyLength(key) == len(key) for key in kittyKeys), "kitty keys are complete sequences"
    realSelect = select.select
    # Escape in disambiguate mode needs no wait; a sequence split right after its ESC still joins within 0.2 s.
    for first, late, action, waits in ((b"\x1b[27u", b"", "quit", []), (b"\x1b", b"[A", "up", [0.2]),
                                       (b"\x1b[", b"A", "up", [0.2])):
        reader, writer = os.pipe()
        timer = threading.Timer(0.03, os.write, (writer, late))
        seen = []
        try:
            os.write(writer, first)
            timer.start()
            with patch.object(select, "select", side_effect=lambda *args: seen.append(args[3]) or realSelect(*args)):
                assert next(KeyActions(reader)) == action, first
            assert seen == waits, (first, seen)
        finally:
            timer.join()
            os.close(reader)
            os.close(writer)
    master, slave = pty.openpty()
    try:
        painted = io.StringIO()
        with Screen(slave, painted):
            pass
        text = painted.getvalue()
        assert text.index("\x1b[?1049h") < text.index(KEYBOARD_PUSH) < text.index(KEYBOARD_POP) \
            < text.index("\x1b[?1049l"), "keyboard mode lives on the alternate screen"
    finally:
        os.close(master)
        os.close(slave)
    import re
    rows = [{**owned, "block": {**owned["block"], "id": f"{index:06x}", "focused": index == 9}}
            for index in range(40)]
    for status in ("", "status"):
        lines = Render(rows, 9, os.terminal_size((68, 12)), status).split("\r\n")
        assert len(lines) <= 12
        plainLines = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines]
        cursorIndex = next(i for i, line in enumerate(lines) if "\x1b[7m" in line)
        highlighted = lines[cursorIndex].split("\x1b[7m", 1)[1].split("\x1b[0m", 1)[0]
        assert "\x1b[" not in highlighted
        assert "work" in plainLines[1] and "05bf29" not in plainLines[1]
        assert plainLines[cursorIndex].strip("\u2502\u258c ").startswith("A \u25cf")
        assert "000009" in plainLines[cursorIndex]
        assert all(len(line) <= 68 for line in plainLines)
    last = Render(rows, 39, os.terminal_size((68, 12)), "")
    assert "000027" in last and "work" in last
    mixed = [
        {**owned, "block": {**owned["block"], "id": "aaaaaa", "focused": True}},
        {**owned, "block": {**owned["block"], "id": "bbbbbb", "focused": False}},
        {**free, "label": "other", "id": "ffffff", "session_id": "session:ffffff",
         "block": {**free["block"], "id": "cccccc", "block_id": "block:c", "focused": False}},
    ]
    grouped = [re.sub(r"\x1b\[[0-9;]*m", "", line)
               for line in Render(mixed, 1, os.terminal_size((72, 8)), "").split("\r\n")]
    data = [line for line in grouped if "aaaaaa" in line or "bbbbbb" in line or "cccccc" in line]
    assert "work" in data[0] and "work" not in data[1] and "other" in data[2]
    painted = Render(mixed, 1, os.terminal_size((72, 8)), "")
    cursorLine = next(line for line in painted.split("\r\n") if "\x1b[7m" in line)
    assert len(re.sub(r"\x1b\[[0-9;]*m", "", cursorLine)) == 72
    groupLine = next(line for line in painted.split("\r\n")
                     if "aaaaaa" in re.sub(r"\x1b\[[0-9;]*m", "", line))
    assert "\x1b[1m" in groupLine and "\x1b[2m" in groupLine and "\x1b[7m" not in groupLine
    inner = cursorLine.split("\x1b[7m", 1)[1].split("\x1b[0m", 1)[0]
    assert "\x1b[0m" not in inner and "\x1b[2m" not in inner
    shuffled = [{"session_id": "s1", "block": {"block_id": "b2"}},
                {"session_id": "s2", "block": {"block_id": "c1"}},
                {"session_id": "s1", "block": {"block_id": "b1"}}]
    assert SelectedCursor(shuffled, ("s1", "b1")) == 2
    assert SelectedCursor(shuffled, ("s1", "gone")) == 0
    assert Describe(owned).split()[:4] == ["work", "05bf29", "a93a9c", "46x33"]
    assert "46x33" in Describe(owned, compact=True)
    warning = Render([owned], 0, (100, 5), "warning: " + WarningLine(owned)).split("\r\n")[-2]
    assert "46x33" in warning
    CheckAgentSnapshot()
    CheckControl()
    CheckChrome()
    CheckPreview()
    print("rex_list self-check ok")


if __name__ == "__main__":
    SelfCheck()
