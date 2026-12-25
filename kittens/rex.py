"""Rex sessions in kitty; USAGE lists the commands.

Stdlib only, because kitty also imports this file in its own process to run handle_result. kitty's
Python runs with -OO (docstrings and asserts are stripped), so help text lives in USAGE, and there
kitty defines no __file__, so the kitten path comes from args[0].
"""

import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
import uuid


USAGE = """\
usage:
    kitty +kitten /path/to/kittens/rex.py                open or close the terminal block picker overlay
    kitty +kitten /path/to/kittens/rex.py list           terminal block picker in this terminal
    kitty +kitten /path/to/kittens/rex.py list --json    sessions with terminal blocks, sizes and owners
    kitty +kitten /path/to/kittens/rex.py attach LABEL|ID [BLOCK]

attach takes a session label or the short id that `rex ls` prints, for example
`attach calm-marsh` or `attach 05bf29`; a full session:... id also works. With no BLOCK, Rex resolves
the active window's focused block, which needs to be a terminal for this kitten.

Picking a terminal block opens or focuses its kitty window. Attach execs rex_relay.py with the first of
REX_KITTEN_PYTHON, the repository .venv, ${XDG_DATA_HOME:-~/.local/share}/kitty-rex-client/venv and
python3. The relay requires Python 3.11+ with requirements.txt installed."""

def KittenFile(hint):
    known = globals().get("__file__")
    if known:
        return Path(known).resolve()
    path = Path(hint).expanduser()
    if not path.is_absolute():
        from kitty.constants import config_dir
        path = Path(config_dir) / path
    return path.resolve()


# The picker ran and already told the user what went wrong; kitty's interpreter would only repeat it.
PICKER_REPORTED = 3
REMOTE_PREFIX = b"\x1bP@kitty-cmd"
MAX_REMOTE_REPLY = 65536
# focus_existing and this payload were checked against kitty 0.51.1; older versions go through kitten @.
REMOTE_FLOOR = (0, 51, 1)


def RelayCandidate(directory, python=None):
    python = python or os.environ.get("REX_KITTEN_PYTHON")
    if not python:
        dataHome = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
        venvs = (directory.parent / ".venv/bin/python", dataHome / "kitty-rex-client/venv/bin/python")
        python = next((str(path) for path in venvs if path.is_file()), None)
    return python


def VenvVersion(python):
    # Runs inside kitty's own process, so it must not wait: a FIFO or device in place of the file is not opened for
    # reading, and only the start of a regular file is looked at.
    try:
        config = os.open(Path(os.path.abspath(python)).parent.parent / "pyvenv.cfg", os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return ()
    try:
        if not stat.S_ISREG(os.fstat(config).st_mode):
            return ()
        head = os.read(config, 4096).decode("utf-8", "replace")
    except OSError:
        return ()
    finally:
        os.close(config)
    version = re.search(r"^version(?:_info)?\s*=\s*(\d+)\.(\d+)", head, re.M)
    return (int(version[1]), int(version[2])) if version else ()


def PickerCommand(kitten):
    # The picker starts faster on the relay's venv Python than on kitty's. pyvenv.cfg only suggests that the venv is
    # usable, so sh keeps kitty's own interpreter as the fallback: any exit other than success or PICKER_REPORTED
    # means the picker never got to run there.
    candidate = RelayCandidate(kitten.parent)
    python = candidate and shutil.which(os.path.expanduser(candidate))
    if not python or VenvVersion(python) < (3, 11):
        return [KittyTool("kitty"), "+kitten", str(kitten), "list"]
    script = (f'"$1" -Es "$3" list; status=$?; [ "$status" -eq 0 ] || [ "$status" -eq {PICKER_REPORTED} ] '
              '|| exec "$2" +kitten "$3" list')
    return ["/bin/sh", "-c", script, "rex-picker", os.path.abspath(python), KittyTool("kitty"), str(kitten)]


def StartRelayCheck(directory, python=None):
    python = RelayCandidate(directory, python) or shutil.which("python3")
    found = python and shutil.which(os.path.expanduser(python))
    if not found:
        raise SystemExit("rex attach: set REX_KITTEN_PYTHON to Python 3.11+ with requirements.txt installed")
    if not (directory / "rex_relay.py").is_file():
        raise SystemExit(f"rex attach: {directory / 'rex_relay.py'} is missing")
    # abspath keeps the venv's python symlink, which is what selects the venv's packages.
    python = os.path.abspath(found)
    check = "from asyncio import timeout_at; from websockets.asyncio.client import unix_connect"
    try:
        return python, subprocess.Popen([python, "-I", "-c", check], stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), time.monotonic() + 10
    except OSError as error:
        raise SystemExit(f"rex attach: could not check {python}: {error}") from None


def RelayReady(python, check, deadline):
    try:
        ready = check.wait(timeout=max(0, deadline - time.monotonic())) == 0
    except subprocess.TimeoutExpired:
        ready = False
    finally:
        StopCheck(check)
    if not ready:
        raise SystemExit(f"rex attach: {python} needs Python 3.11+ and websockets from requirements.txt")
    return python


def StopCheck(check):
    if check.poll() is None:
        check.kill()
    check.wait()


def RelayCommand(directory, python, args):
    return [python, "-Es", str(directory / "rex_relay.py"), *args]


def ExecRelay(directory, args, python=None):
    python = RelayReady(*StartRelayCheck(directory, python))
    try:
        os.execv(python, RelayCommand(directory, python, args))
    except OSError as error:
        raise SystemExit(f"rex attach: could not start {python}: {error}") from None


def KittyTool(name):
    try:
        from kitty import constants
    except ImportError:
        return shutil.which(name) or name
    return getattr(constants, f"{name}_exe")()


def Remote(*args, kitten=None):
    try:
        return subprocess.run([kitten or KittyTool("kitten"), "@", *args], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(args, 1, "", str(error))


def SocketRemote(command, payload, timeout=3):
    # kitty's remote-control protocol on its own listen socket, without a kitten process. handle_result names the
    # kitty version in REX_OVERLAY_KITTY only when kitty.conf already lets any local program use that socket.
    # Returns (sent, reply): sent is False when nothing reached kitty, reply is None when kitty did not answer.
    version = os.environ.get("REX_OVERLAY_KITTY", "")
    address = os.environ.get("KITTY_LISTEN_ON", "")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or not address.startswith("unix:/"):
        return False, None
    numbers = [int(part) for part in version.split(".")]
    if tuple(numbers) < REMOTE_FLOOR:
        return False, None
    request = REMOTE_PREFIX + json.dumps({"cmd": command, "version": numbers, "payload": payload}).encode() + b"\x1b\\"
    deadline = time.monotonic() + timeout
    sent = False

    def Limit(sock):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("kitty did not answer in time")
        sock.settimeout(remaining)

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            Limit(sock)
            sock.connect(address[5:])
            Limit(sock)
            # A send that fails may still have delivered the request, so from here on it counts as sent.
            sent = True
            sock.sendall(request)
            data = b""
            while len(data) <= MAX_REMOTE_REPLY:
                start = data.find(REMOTE_PREFIX)
                end = data.find(b"\x1b\\", start + len(REMOTE_PREFIX)) if start >= 0 else -1
                if end >= 0:
                    reply = json.loads(data[start + len(REMOTE_PREFIX):end])
                    return True, reply if isinstance(reply, dict) and type(reply.get("ok")) is bool else None
                Limit(sock)
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
    except (OSError, ValueError):
        pass
    return sent, None


def RemoteCommand(command, payload):
    # Returns (error, data); data is what kitty answered with, such as a launched window's id or ls output.
    kitten = os.environ.get("REX_OVERLAY_KITTEN")
    sent, reply = SocketRemote(command, payload)
    if reply is not None:
        if reply.get("ok"):
            return None, reply.get("data")
        return str(reply.get("error") or f"kitty {command} failed"), None
    if sent and command == "launch":
        # kitty may have opened the window without answering in time. A second launch could open another one, so
        # ask for the window instead. A launch without focus_existing counts as sent; OpenRows looks it up.
        if "focus_existing" not in payload:
            return None, None
        found = Remote("focus-window", "--match", payload["focus_existing"], kitten=kitten)
        return (None, None) if found.returncode == 0 else ("kitty did not confirm the new window", None)
    arguments = []
    for key, value in payload.items():
        if key != "args":
            for item in value if isinstance(value, list) else [value]:
                arguments += [f"--{key.replace('_', '-')}", item]
    done = Remote(command, *arguments, *payload.get("args", []), kitten=kitten)
    if done.returncode == 0:
        return None, done.stdout
    return done.stderr.strip() or f"kitten @ {command} failed", None


def WindowCommand(command, payload):
    return RemoteCommand(command, payload)[0]


def ToggleOverlay(kitten):
    windowId = os.environ.get("KITTY_WINDOW_ID")
    return bool(windowId) and Remote("kitten", "--match", f"id:{windowId}", str(kitten)).returncode == 0


def BlockMatch(row):
    return (f"var:rex_l2=^1$ and var:rex_session=^{re.escape(row['session_id'])}$"
            f" and var:rex_block=^{re.escape(row['block']['block_id'])}$")


def AttachPayload(kitten, row, python):
    sessionId, blockId = row["session_id"], row["block"]["block_id"]
    return {
        "window_title": f"rex {row.get('label') or row.get('id')} {row['block']['id']}",
        "var": ["rex_l2=1", f"rex_session={sessionId}", f"rex_block={blockId}"],
        "args": RelayCommand(kitten.parent, python, ["attach", sessionId, blockId]),
    }


def AttachWindow(kitten, row, relay=None):
    match = BlockMatch(row)
    if relay and relay[1].poll() is None and WindowCommand("focus-window", {"match": match}) is None:
        return None
    try:
        python = RelayReady(*(relay or StartRelayCheck(kitten.parent)))
    except SystemExit as error:
        # A window that already shows this block needs no interpreter.
        return None if WindowCommand("focus-window", {"match": match}) is None else str(error)
    return WindowCommand("launch", {"type": "window", "match": f"window_id:{os.environ['KITTY_WINDOW_ID']}",
                                    "focus_existing": match, **AttachPayload(kitten, row, python)})


def RexWindows(match):
    # {(session id, block id): window id} for the attach windows that match, or None when kitty cannot say. The
    # picker's own window joins the match, because kitty answers a match without windows with an error, and a
    # listing without the picker in it is not one to trust.
    windows, listed = {}, False
    try:
        picker = int(os.environ["KITTY_WINDOW_ID"])
        error, listing = RemoteCommand("ls", {"match": f"({match}) or id:{picker}"})
        if error:
            return None
        for osWindow in json.loads(listing):
            for tab in osWindow["tabs"]:
                for window in tab["windows"]:
                    names = window.get("user_vars") or {}
                    listed = listed or window["id"] == picker
                    if names.get("rex_l2") == "1" and type(window["id"]) is int and window["id"] > 0:
                        windows[names.get("rex_session"), names.get("rex_block")] = window["id"]
    except (TypeError, ValueError, KeyError, AttributeError):
        return None
    return windows if listed else None


def OpenRows(kitten, rows, mode, relay=None):
    # Opens checked rows "here", in the picker's tab, or as "tabs": one new tab per Rex session with that session's
    # blocks inside it. A block that already has a window is left alone. Returns one line per failure.
    picker = os.environ["KITTY_WINDOW_ID"]
    existing = RexWindows("var:rex_l2=^1$")
    if existing is None:
        return ["kitty did not list its windows"]
    fresh = [row for row in rows if (row["session_id"], row["block"]["block_id"]) not in existing]
    if not fresh:
        error = WindowCommand("focus-window", {"match": BlockMatch(rows[0])})
        return [error] if error else []
    try:
        python = RelayReady(*(relay or StartRelayCheck(kitten.parent)))
    except SystemExit as error:
        return [str(error)]
    # Every window of a session's new tab carries the same marker, so the rest of the session finds the tab through
    # any of them, whatever became of a launch reply or of the first window. A session without a marked window left
    # starts a new tab.
    batch, markers, errors, unconfirmed = uuid.uuid4().hex[:12], {}, [], []
    for row in fresh:
        payload = AttachPayload(kitten, row, python)
        if mode == "here":
            error, data = RemoteCommand("launch", {**payload, "type": "window", "match": f"window_id:{picker}",
                                                   "focus_existing": BlockMatch(row)})
        else:
            started = row["session_id"] in markers
            marker = markers.setdefault(row["session_id"], f"{batch}-{len(markers)}")
            payload["var"].append(f"rex_tab={marker}")
            error = None
            if started:
                error, data = RemoteCommand("launch", {**payload, "type": "window", "match": f"var:rex_tab=^{marker}$",
                                                       "focus_existing": BlockMatch(row)})
            # After a refused join a listing, not kitty's wording, tells whether the session still has a marked window;
            # with none left the row starts a new tab, otherwise the refusal stands.
            if not started or (error and RexWindows(f"var:rex_tab=^{marker}$") == {}):
                error, data = RemoteCommand("launch", {**payload, "type": "tab", "match": f"window_id:{picker}",
                                                       "tab_title": f"rex {row.get('label') or row.get('id')}"})
        if error:
            errors.append(f"{row.get('label') or row.get('id')} {row['block']['id']}: {error}")
        elif data is None:
            unconfirmed.append(row)
    if unconfirmed:
        # kitty did not answer these launches; the listing tells which of them it made.
        listed = RexWindows("var:rex_l2=^1$") or {}
        errors += [f"{row.get('label') or row.get('id')} {row['block']['id']}: kitty did not confirm the new window"
                   for row in unconfirmed if (row["session_id"], row["block"]["block_id"]) not in listed]
    return errors


def main(args, python=None):
    kitten = KittenFile(args[0])
    command = args[1:]
    if command[:1] == ["attach"]:
        ExecRelay(kitten.parent, command, python)
    if command in (["-h"], ["--help"]):
        print(USAGE)
        return
    if command not in ([], ["list"], ["list", "--json"]):
        raise SystemExit(USAGE)
    sys.path.insert(0, str(kitten.parent))
    import rex_list
    if command == ["list", "--json"]:
        try:
            print(json.dumps(rex_list.Snapshot(rex_list.RexBinary()), indent=2))
        except rex_list.RexError as error:
            raise SystemExit(f"rex list: {error}") from None
        return
    if not command and ToggleOverlay(kitten):
        return
    relay = None
    if os.environ.get("KITTY_WINDOW_ID"):
        # The interpreter check runs while the picker is open; AttachWindow reports a failure.
        try:
            relay = StartRelayCheck(kitten.parent)
        except SystemExit:
            pass
    try:
        try:
            picked = rex_list.Pick()
        except rex_list.RexError as error:
            rex_list.Pause(f"rex: {error}")
            raise SystemExit(PICKER_REPORTED) from None
        if picked is None:
            return
        rows, mode, failed = picked
        if not os.environ.get("KITTY_WINDOW_ID"):
            # The picker checks rows only inside kitty, so this is one row.
            ExecRelay(kitten.parent, ["attach", rows[0]["session_id"], rows[0]["block"]["block_id"]], python)
        if mode == "attach":
            if error := AttachWindow(kitten, rows[0], relay):
                rex_list.Pause(f"rex: could not open the attach window: {error}")
                raise SystemExit(PICKER_REPORTED)
        elif errors := failed + OpenRows(kitten, rows, mode, relay):
            # The new windows took focus. Without it back, the key that dismisses this would reach a relay window and
            # the Rex terminal behind it.
            WindowCommand("focus-window", {"match": f"id:{os.environ['KITTY_WINDOW_ID']}"})
            rex_list.Pause("rex: could not open every block:\r\n" + "\r\n".join(rex_list.Plain(line) for line in errors))
            raise SystemExit(PICKER_REPORTED)
    finally:
        if relay:
            StopCheck(relay[1])


def OverlayEnvironment():
    # The picker cannot ask kitty where kitten is once it runs on another Python. It may also talk to kitty's listen
    # socket itself, but only under settings that already let any local program do so without a password; in every
    # other case kitten @ keeps handling authentication.
    direct = colors = ""
    try:
        from kitty.constants import str_version
        from kitty.fast_data_types import get_options

        options = get_options()
        if options.allow_remote_control in ("yes", "y", "true", "socket", "socket-only") \
                and not options.remote_control_password:
            direct = str_version
        # The theme the overlay is drawn in: its background and the two ends of the picker's frame gradient.
        colors = " ".join(getattr(options, name).as_sharp for name in ("background", "color5", "color6"))
    except (ImportError, AttributeError):
        pass
    # Always set, so that a value inherited from kitty's own environment cannot switch the direct route on.
    return ["--env", f"REX_OVERLAY_KITTEN={KittyTool('kitten')}", "--env", f"REX_OVERLAY_KITTY={direct}",
            "--env", f"REX_OVERLAY_COLORS={colors}"]


def handle_result(args, answer, target_window_id, boss):
    window = boss.window_id_map.get(target_window_id)
    tab = window.tabref() if window else None
    if tab is None:
        return
    for candidate in tab.windows:
        if candidate.overlay_type is not None and candidate.user_vars.get("rex_list") == "1":
            candidate.close()
            return
    target = f"id:{target_window_id}"
    # n in the picker starts a Rex terminal in the picker's directory, so the picker starts in this window's. The path
    # is literal: kitty turns a --cwd=current launch from a window running kitten ssh into an ssh command.
    cwd = window.cwd_of_child
    boss.launch("--type=overlay", "--next-to", target, "--source-window", target, "--var", "rex_list=1",
                *(["--cwd", cwd] if cwd else []), *OverlayEnvironment(), *PickerCommand(KittenFile(args[0])))


handle_result.no_ui = True


if __name__ == "__main__":
    main(sys.argv, sys.executable)
