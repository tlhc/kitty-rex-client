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
import subprocess
import sys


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


def RelayPython(directory, python=None):
    python = python or os.environ.get("REX_KITTEN_PYTHON")
    if not python:
        dataHome = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
        venvs = (directory.parent / ".venv/bin/python", dataHome / "kitty-rex-client/venv/bin/python")
        python = next((str(path) for path in venvs if path.is_file()), None) or shutil.which("python3")
    if not python:
        raise SystemExit("rex attach: set REX_KITTEN_PYTHON to Python 3.11+ with requirements.txt installed")
    python = os.path.expanduser(python)
    check = "from asyncio import timeout_at; from websockets.asyncio.client import unix_connect"
    try:
        ready = subprocess.run([python, "-I", "-c", check], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"rex attach: could not check {python}: {error}") from None
    if not ready:
        raise SystemExit(f"rex attach: {python} needs Python 3.11+ and websockets from requirements.txt")
    return python


def ExecRelay(directory, args, python=None):
    python = RelayPython(directory, python)
    try:
        os.execv(python, [python, str(directory / "rex_relay.py"), *args])
    except OSError as error:
        raise SystemExit(f"rex attach: could not start {python}: {error}") from None


def KittyTool(name):
    try:
        from kitty import constants
    except ImportError:
        return shutil.which(name) or name
    return getattr(constants, f"{name}_exe")()


def Remote(*args):
    try:
        return subprocess.run([KittyTool("kitten"), "@", *args], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(args, 1, "", str(error))


def ToggleOverlay(kitten):
    windowId = os.environ.get("KITTY_WINDOW_ID")
    return bool(windowId) and Remote("kitten", "--match", f"id:{windowId}", str(kitten)).returncode == 0


def AttachWindow(kitten, row):
    sessionId, blockId = row["session_id"], row["block"]["block_id"]
    match = (f"var:rex_l2=^1$ and var:rex_session=^{re.escape(sessionId)}$"
             f" and var:rex_block=^{re.escape(blockId)}$")
    if Remote("focus-window", "--match", match).returncode == 0:
        return None
    try:
        python = RelayPython(kitten.parent)
    except SystemExit as error:
        return str(error)
    done = Remote(
        "launch", "--type=window", "--match", f"window_id:{os.environ['KITTY_WINDOW_ID']}",
        "--focus-existing", match,
        "--title", f"rex {row.get('label') or row.get('id')} {row['block']['id']}", "--env", f"REX_KITTEN_PYTHON={python}",
        "--var", "rex_l2=1", "--var", f"rex_session={sessionId}", "--var", f"rex_block={blockId}",
        KittyTool("kitty"), "+kitten", str(kitten), "attach", sessionId, blockId,
    )
    return None if done.returncode == 0 else (done.stderr.strip() or "kitten @ launch failed")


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
    try:
        row = rex_list.Pick()
    except rex_list.RexError as error:
        rex_list.Pause(f"rex: {error}")
        raise SystemExit(1) from None
    if row is None:
        return
    if not os.environ.get("KITTY_WINDOW_ID"):
        ExecRelay(kitten.parent, ["attach", row["session_id"], row["block"]["block_id"]], python)
    if error := AttachWindow(kitten, row):
        rex_list.Pause(f"rex: could not open the attach window: {error}")
        raise SystemExit(1)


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
    boss.launch("--type=overlay", "--next-to", target, "--source-window", target, "--var", "rex_list=1",
                KittyTool("kitty"), "+kitten", str(KittenFile(args[0])), "list")


handle_result.no_ui = True


if __name__ == "__main__":
    main(sys.argv, sys.executable)
