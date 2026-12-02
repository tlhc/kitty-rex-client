# kitty-rex-client

English | [简体中文](README.zh-CN.md)

kitty-rex-client makes kitty a client of the local Rex server, so you can use it alongside the Rex app. Rex is a terminal multiplexer: sessions hold windows, windows hold blocks, and terminal blocks run shells, agents and other terminal programs.

Press a shortcut in kitty and a picker opens in the current tab, listing the terminal blocks of every session. Pick a block and kitty opens a new window attached to it.

## Usage

![Open the picker and attach to a working Claude Code session, then reopen the picker and switch to a Codex session](assets/picker_demo.gif)

Bind `kittens/rex.py` to a kitty shortcut:

```conf
map cmd+shift+r kitten /path/to/kitty-rex-client/kittens/rex.py
```

Press `cmd+shift+r` to open the picker and press it again to close it. The picker groups terminal blocks by session, one block per row.

| Column | Meaning |
|---|---|
| Row key | `1`–`9`, then `A`–`Z` |
| `●` | The block has focus in its Rex window |
| Session | Shown on the first row of each session; the other rows of the session show `│` |
| Block ID | Short ID of the block |
| State and program | Agent state and program name as reported to Rex; without a report, the foreground process name and no state mark |
| Note | The owner when another client holds the block, or the error when the block cannot be read |

State marks: `▸` working, `!` blocked, `○` idle, `·` done, `x` error. Any other state reported to Rex shows as idle.

| Key | Action |
|---|---|
| `enter` | Attach the row under the cursor |
| `j`, `k`, arrow keys, `ctrl+n`, `ctrl+p` | Move the cursor |
| `1`–`9`, `A`–`Z` | Attach that row directly |
| `q`, `esc`, `ctrl+c` | Close the picker |

Attaching opens a new kitty window in the current tab, titled `rex <session> <block ID>`, and closes the picker. When the block already has a kitty window, kitty focuses that window.

When another client holds the block, such as the Rex app on a phone, the picker shows a notice in its status line for one second. After attaching, kitty shows the block at the owner's size.
