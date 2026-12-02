"""Rex session snapshot and terminal picker for kittens/rex.py.

Stdlib only: it runs in kitty's embedded Python (no websockets) and in any python3.
"""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import termios
import time
import tty
import unicodedata

TERMINAL = "com.superlogical.terminal"
DEFAULT_REX = (Path.home() / "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current"
               / "Rex Server.app/Contents/MacOS/rex")
HEADER = "rex"
FOOTER = "enter  j/k  1-9 A-Z  q"
LOADING = "rex \u2026"
EMPTY = "no terminals"
RESET = "\x1b[22;39m"
DIM = "\x1b[2m"
RULE = "\u2500"
VERTICAL = "\u2502"
TOP_CORNERS = "\u256d\u256e"
BOTTOM_CORNERS = "\u2570\u256f"
ROW_KEYS = "123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
FOCUSED_MARK = "\u25cf"
RPC_TIMEOUT = 10
# The snapshot script gets this much of RPC_TIMEOUT; the parallel CLI loader gets the rest if it fails.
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
      entry.blocks[blockId] = {size = size, status = Call(terminal .. ".program_status", target),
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
    "working": ("\u25b8", "\x1b[32m"),
    "blocked": ("!", "\x1b[31m"),
    "idle": ("\u25cb", "\x1b[2;36m"),
    "done": ("\u00b7", DIM),
    "error": ("x", "\x1b[31m"),
}
KEYS = {
    b"\x1b[A": "up", b"\x1bOA": "up", b"k": "up", b"\x10": "up",
    b"\x1b[B": "down", b"\x1bOB": "down", b"j": "down", b"\x0e": "down",
    b"\r": "enter", b"\n": "enter", b"\x1b": "quit", b"q": "quit", b"\x03": "quit",
}
# kitty keyboard protocol flag 1 (disambiguate): Escape arrives as CSI 27 u, so a lone ESC byte is always the start of
# a sequence and the picker never has to guess. Terminals without the protocol ignore it and keep legacy bytes.
KEYBOARD_PUSH = "\x1b[>1u"
KEYBOARD_POP = "\x1b[<u"
# Under flag 1 kitty reports Caps Lock (64) and Num Lock (128) in the modifier field, sends keypad keys as their own
# code points, and separates Ctrl+[ / Ctrl+J / Ctrl+M from Escape and Enter. Codes and modifiers are kitty's.
CSI_KEY = re.compile(rb"\x1b\[(\d*)(?:;(\d+))?([ABu])")
LOCK_MODIFIERS = 64 | 128
CTRL = 4
CSI_U_ACTIONS = {
    (27, 0): "quit", (99, CTRL): "quit", (91, CTRL): "quit",
    (110, CTRL): "down", (112, CTRL): "up", (106, CTRL): "enter", (109, CTRL): "enter",
    (57414, 0): "enter", (57419, 0): "up", (57420, 0): "down",
}
KEYPAD_ZERO, KEYPAD_NINE = 57399, 57408


class RexError(Exception):
    pass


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
        return ScriptSnapshot(rex, min(deadline, time.monotonic() + SCRIPT_BUDGET))
    except RexError:
        return SpawnSnapshot(rex, deadline)


def Reply(value):
    if "ok" in value:
        return value["ok"], None
    return None, RexError(value["err"])


def ScriptSnapshot(rex, deadline):
    # rex do resolves a default target from these, and fails when it names a session or block this server lacks.
    env = {key: value for key, value in os.environ.items() if key not in ("REX_SESSION", "REX_BLOCK")}
    data = RunJson(rex, "do", "-", "--json", "--timeout", SCRIPT_CALL_TIMEOUT, deadline=deadline,
                   script=SNAPSHOT_SCRIPT, env=env)
    sessions, inspected, measured, agents = [], [], {}, {}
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
                status = Reply(calls["status"])[0]
                if isinstance(status, dict) and status.get("records") == {}:
                    # Lua prints an empty array as {}.
                    status = {**status, "records": []}
                agent, needsProcess = ReportedAgent(status)
                agents[target] = ForegroundAgent(Reply(calls["process"])[0]) if needsProcess else agent
            sessions.append(session)
            inspected.append((PickBlock(view or {}), viewError, inventoryError, blocks))
        clients = ClientMap(Reply(data["clients"])[0] or {}) if "clients" in data else {}
        return Assemble(sessions, inspected, measured, agents, clients)
    except (KeyError, TypeError, AttributeError) as error:
        raise RexError(f"rex do: unexpected snapshot result ({error!r})") from None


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
    return Assemble(sessions, inspected, measured, agents, clients)


def Assemble(sessions, inspected, measured, agents, clients):
    result = []
    for session, (default, viewError, inventoryError, blocks) in zip(sessions, inspected):
        sessionId = session["session_id"]
        if default is None:
            legacy = Row(session, None, None, clients, viewError or (inventoryError if not blocks else None))
        else:
            size, error = measured[sessionId, default["block_id"]]
            legacy = Row(session, default if error is None else None, size, clients, error)
        legacy["blocks"] = [{**BlockDetails(block, clients, *measured[sessionId, block["block_id"]]),
                             "agent": agents[sessionId, block["block_id"]]} for block in blocks]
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


def Refresh(rex, row):
    size = TerminalSize(rex, row["session_id"], row["block"]["block_id"])
    clients = {}
    if size.get("owner"):
        try:
            clients = Clients(rex)
        except RexError:
            pass
    return {**Row(row, row["block"], size, clients), "agent": row.get("agent")}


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
            "kitty shows the owner's layout")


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


def Join(parts, width, reverse=False):
    chunks = []
    used = 0
    for text, cells, style in parts:
        if cells <= 0:
            continue
        take = min(cells, width - used)
        if take <= 0:
            break
        chunks.append((Fit(text, take), "" if reverse else style))
        used += take
    if used < width:
        chunks.append((" " * (width - used), ""))
    if reverse:
        return "\x1b[7m" + "".join(chunk for chunk, _ in chunks) + "\x1b[0m"
    return "".join(f"{style}{chunk}{RESET}" if style else chunk for chunk, style in chunks) + "\x1b[0m"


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
    # Under width pressure, shorten labels before sacrificing the id or app name.
    for index, floor in ((1, idWidth), (0, min(1, sessionWidth)), (2, 0), (3, 0)):
        excess = sum(widths) + max(0, sum(cells > 0 for cells in widths) - 1) + 4 - width
        if excess <= 0:
            break
        widths[index] = max(floor, widths[index] - excess)
    return widths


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


def RowLine(row, key, session, group, widths, width, reverse):
    sessionWidth, blockWidth, stateWidth, appWidth = widths
    agent = row.get("agent") or {}
    state = agent.get("state")
    glyph, stateStyle = STATE_MARKS.get(state, STATE_MARKS["idle"]) if state else ("", "")
    mark = FOCUSED_MARK if (row.get("block") or {}).get("focused") else " "
    note = row.get("error") or (OwnerText(row["owner"]) if row.get("owner") else "")
    noteStyle = "\x1b[31m" if row.get("error") else "\x1b[2;33m" if row.get("owner") else ""
    parts = [
        (key, 1, DIM),
        (" ", 1, ""),
        (mark, 1, "\x1b[33m" if mark == FOCUSED_MARK else ""),
        (" ", 1, ""),
    ]
    for text, cells, style in (
        (session if group else VERTICAL, sessionWidth, "\x1b[1m" if group else DIM),
        (BlockWhere(row, blockWidth), blockWidth, ""),
        (glyph, stateWidth, stateStyle),
        (agent.get("app") or "", appWidth, stateStyle),
        (note, width, noteStyle),
    ):
        if cells:
            parts.extend(((text, cells, style), (" ", 1, "")))
    return Join(parts, width, reverse)


def DimGlyph(glyph):
    return f"{DIM}{glyph}\x1b[0m"


def FrameLine(parts, width, corners=""):
    cells = width - bool(corners)
    if corners:
        parts = [(corners[0] + RULE + " ", 3, DIM), *parts]
    line = Join([*parts, (" " + RULE * cells, cells, DIM)], cells)
    return line + DimGlyph(corners[1]) if corners else line


def Render(rows, cursor, terminalSize, status):
    width, height = terminalSize
    if height < 1 or width < 1:
        return ""
    boxed = height >= 3 and width >= 24
    showStatus = bool(status) and height >= 4
    showHeader = height >= 2
    showFooter = height >= 3
    capacity = height - showHeader - showFooter - showStatus
    first = max(0, cursor - capacity + 1)
    tally = f"  {len(rows)}"
    lines = []
    if showHeader:
        lines.append(FrameLine([(HEADER, len(HEADER), "\x1b[1m"), (tally, len(tally), DIM)],
                               width, TOP_CORNERS if boxed else ""))
    innerWidth = width - 2 * boxed
    edge = DimGlyph(VERTICAL) if boxed else ""
    if not rows:
        lines.append(edge + Paint(EMPTY, innerWidth, DIM) + edge)
    widths = ColumnWidths(rows, innerWidth)
    heads = SessionHeads(rows, widths[0])
    for index in range(first, min(first + capacity, len(rows))):
        row = rows[index]
        group = index == first or row["session_id"] != rows[index - 1]["session_id"]
        key = ROW_KEYS[index:index + 1] or " "
        line = RowLine(row, key, heads[row["session_id"]], group, widths, innerWidth, index == cursor)
        lines.append(edge + line + edge)
    if showStatus:
        lines.append(edge + Paint(status, innerWidth, "\x1b[33m") + edge)
    if showFooter:
        lines.append(FrameLine([(FOOTER, len(FOOTER), DIM)], width, BOTTOM_CORNERS) if boxed
                     else Paint(FOOTER, width, DIM))
    return "\r\n".join(lines)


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
        out.write(KEYBOARD_POP + "\x1b[?25h\x1b[?1049l")
        out.flush()
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def Draw(out, text):
    out.write("\x1b[H\x1b[2J" + text)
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


def KeyActions(fd):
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
        yield Action(pending[:length])
        pending = pending[length:]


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
        Draw(out, LOADING)
        rex = RexBinary()
        rows = Rows(Snapshot(rex))
        actions = KeyActions(fd)
        cursor, status = 0, ""
        while True:
            Draw(out, Render(rows, cursor, os.get_terminal_size(fd), status))
            action = next(actions, "quit")
            if action == "quit" or not rows:
                return None
            if action in ("up", "down"):
                cursor = (cursor + (1 if action == "down" else -1)) % len(rows)
                status = ""
                continue
            if isinstance(action, int):
                if action > len(rows):
                    continue
                cursor = action - 1
            elif action != "enter":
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
                Draw(out, Render(rows, cursor, os.get_terminal_size(fd), "warning: " + WarningLine(row)))
                time.sleep(1.0)
            return row


def CheckAgentSnapshot():
    from collections import Counter
    from unittest.mock import patch

    sessionId = "session:fixture"
    cases = ("root", "subtree", "ambiguous", "empty", "status-fail", "process-fail", "unnamed", "invalid-encoding")
    inventory = [{"creator_name": TERMINAL, "block_id": case, "label": "shell"} for case in cases]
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
            + [(stage, target) for stage in ("size", "program_status") for target in cases]
            + [("process", target) for target in ("empty", "process-fail", "unnamed")]), "RPC count"
        stages = [stage for stage, _, _ in calls]
        assert stages.index("client.list") < stages.index("program_status")
        assert stages.index("process") > len(stages) - 1 - stages[::-1].index("program_status")
        assert scripts == [SCRIPT_BUDGET], "script budget comes out of the snapshot deadline"
        assert all(call.kwargs["deadline"] == 110 for call in rpc.call_args_list if call.args[1] != "do"), \
            "fallback keeps the single absolute deadline"
        assert all(timeout == (6 if stage in ("program_status", "process") else 10)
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
        assert not any(stage in ("program_status", "process") for stage, _, _ in calls), "expired requests never spawn"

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


def CheckChrome():
    import re

    def Strip(line):
        return re.sub(r"\x1b\[[0-9;]*m", "", line)

    for count in (8, 16):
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
                        case = count, height, width, status, cursor
                        styled = Render(rows, cursor, (width, height), status).split("\r\n")
                        plain = [Strip(line) for line in styled]
                        showStatus = bool(status and height >= 4)
                        assert len(plain) <= height and all(CellWidth(line) <= width for line in plain), case
                        assert plain[0].startswith("\u256d\u2500 rex") and plain[0].endswith("\u256e"), case
                        assert plain[-1].startswith("\u2570\u2500 enter") and plain[-1].endswith("\u256f"), case
                        assert any("warning" in line for line in plain) == showStatus, case
                        assert all(line.startswith("\u2502") and line.endswith("\u2502") for line in plain[1:-1]), case
                        cursorLine, = [line for line in styled if "\x1b[7m" in line]
                        span = cursorLine.split("\x1b[7m", 1)[1].split("\x1b[0m", 1)[0]
                        assert rows[cursor]["block"]["id"] in span and "\x1b[" not in span, case
                        assert CellWidth(span) == width - 2 and cursorLine.endswith("\x1b[0m\x1b[2m\u2502\x1b[0m"), case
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
                                assert line[5] == "\u2502", case
                            if width == 46:
                                assert "claude-code" in line, case
                                if newGroup:
                                    assert line[5:].startswith(rows[index]["label"] + " "), ("session width", case)
                            assert "120x40" not in line.split(blockId, 1)[1], ("size in data row", case)

    for width, height in ((23, 4), (23, 3), (46, 2)):
        for status in ("", "warning"):
            lines = Render(rows, 0, (width, height), status).split("\r\n")
            assert Strip(lines[0]).startswith("rex") and "\u2500" in lines[0], (width, height, status)
            assert not any(Strip(line).startswith("\u2502") for line in lines)
            cursorLine, = [line for line in lines if line.startswith("\x1b[7m")]
            assert CellWidth(Strip(cursorLine)) == width
            assert any("warning" in line for line in lines) == bool(status and height >= 4)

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
        raise SystemExit("rex_list self-check needs assert statements; run it with python3 -I, not kitty's -OO Python")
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
    assert WarningLine(owned) == "work a93a9c owned by Rex iPhone (0e26ce) at 46x33; kitty shows the owner's layout"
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
        assert plainLines[cursorIndex].strip("\u2502 ").startswith("A \u25cf")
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
    CheckChrome()
    print("rex_list self-check ok")


if __name__ == "__main__":
    SelfCheck()
