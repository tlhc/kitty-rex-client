# kitty-rex-client

English | [简体中文](README.zh-CN.md)

kitty-rex-client makes kitty a client of the local Rex server, so you can use it alongside the Rex app. Rex is a terminal multiplexer: sessions hold windows, windows hold blocks, and terminal blocks run shells, agents and other terminal programs.

Press a shortcut in kitty and a picker opens in the current tab, listing the terminal blocks of every session. Pick a block and kitty opens a new window attached to it.

![Open the picker, which previews the session under the cursor, attach to a working Claude Code session, reopen the picker to switch to a Codex session, then check two rows](assets/picker_demo.gif)

## Install

You need kitty, Rex, and Python 3.11 or newer for the attach relay.

1. Create a virtual environment in the clone and install the relay's dependency. `python3` must be 3.11 or newer:

   ```sh
   cd /path/to/kitty-rex-client
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```

   The kitten also finds a virtual environment at `${XDG_DATA_HOME:-~/.local/share}/kitty-rex-client/venv`, or the interpreter that `REX_KITTEN_PYTHON` names.

2. Add these lines to `kitty.conf`:

   ```conf
   allow_remote_control socket-only
   listen_on unix:/tmp/kitty
   map cmd+shift+r kitten /path/to/kitty-rex-client/kittens/rex.py
   ```

   The picker opens and focuses attach windows through kitty's remote-control socket. `socket-only` accepts requests only on that socket, so text printed in a kitty window, including Rex block output in attach windows, cannot control kitty. Without `listen_on`, the picker is slower and needs `allow_remote_control yes`, which also accepts these requests from any window's output. To map the kitten by a path relative to kitty's config directory, link the `kittens` directory there and map `kitten rex/rex.py`:

   ```sh
   ln -s /path/to/kitty-rex-client/kittens ~/.config/kitty/rex
   ```

3. Restart kitty. A config reload does not apply `listen_on`.

## Usage

Press `cmd+shift+r` to open the picker and press it again to close it. The picker groups terminal blocks by session, one block per row.

| Column | Meaning |
|---|---|
| `●` | The block has focus in its Rex window |
| State and program | Agent state and program name as reported to Rex; without a report, the foreground process name and no state mark |
| Resume | When space permits, `ready` means Rex chose a trusted restart record, `check` means the chosen record lacks trust, `none` means no record was chosen, and `?` means unavailable. This does not guarantee process recovery. |
| Note | The owner when another client holds the block, or the error when the block cannot be read |

State marks: `▸` working, `!` blocked, `○` idle, `·` done, `x` error. The top of the picker counts each state.

| Key | Action |
|---|---|
| `enter` | Attach the row under the cursor; with rows checked, open them all, one new tab per session |
| `shift+enter` | With rows checked, open them all in the current tab |
| `space` | Check or uncheck the row under the cursor |
| `j`, `k`, arrow keys, `ctrl+n`, `ctrl+p` | Move the cursor |
| `1`–`9`, `A`–`Z` | Attach that row directly |
| `n` | Create a terminal in the current kitty window's directory and attach it. The next key picks where: `r` a pane right of the cursor row's block, `b` a pane below it, `w` a new Rex window in its session, `s` a new session; other keys cancel. With no sessions, `n` creates a session |
| `ctrl+/` | Show or hide the preview |
| `q`, `esc`, `ctrl+c` | Close the picker |

On local Rex API revisions 26–31, the picker retries a lost creation response once using the same key and server instance. Older revisions and CLI overrides use a single CLI attempt. If creation is unconfirmed, reopen the picker to check before trying again.

When the picker is at least 100 columns wide, a box on the right shows the last screen of the block under the cursor. The box keeps colors and drops every other control sequence. Each block is read once per picker run, when the cursor first reaches its row. There is no preview when `REX_SERVER` or `REX_BIN` is set, or when the window is too narrow for both boxes.

When `enter` opens checked rows, each new tab is titled `rex <session>`, with that session's blocks split inside it. A block that already has a kitty window is not attached again; when every checked block is open, kitty focuses the first. If a block cannot be opened, the rest still open and the picker lists the failures.

Attaching opens a new kitty window in the current tab, titled `rex <session> <block ID>`, and closes the picker. When the block already has a kitty window, kitty focuses that window. If attaching fails, the new window shows the error and closes after you press a key.

When another client owns a block, the picker shows a one-second notice. A new interactive attachment takes control of that block's terminal size. Focusing an existing kitty window doesn't take control again.

Another client can take over, for example when you tap the pane in Rex on iPhone. Connecting alone doesn't guarantee a handoff. While that client owns the block, resizing kitty or reconnecting the relay doesn't force a takeover. When the owner leaves, Rex selects the next claimant. If kitty regains ownership, it reapplies its current size.
