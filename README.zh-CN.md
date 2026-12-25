# kitty-rex-client

[English](README.md) | 简体中文

kitty-rex-client 让 kitty 作为客户端使用本机的 Rex server，可以和 Rex app 同时使用。Rex 是终端多路复用器：会话里有窗口，窗口里有 block，terminal block 运行 shell、agent 等终端程序。

在 kitty 里按快捷键，当前 tab 弹出 picker，列出各个会话的 terminal block。选中一个 block 后，kitty 新开一个窗口接入它。

![打开 picker，右侧预览光标所在的会话，接入正在工作的 Claude Code 会话，再打开 picker 切换到 Codex 会话，最后勾选两行](assets/picker_demo.gif)

## 安装

需要 kitty、Rex，以及给接入 relay 用的 Python 3.11 或更新版本。

1. 在仓库目录里建虚拟环境，装上 relay 的依赖。这里的 `python3` 必须是 3.11 或更新版本：

   ```sh
   cd /path/to/kitty-rex-client
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```

   kitten 也会找 `${XDG_DATA_HOME:-~/.local/share}/kitty-rex-client/venv` 下的虚拟环境，或者用 `REX_KITTEN_PYTHON` 指定的解释器。

2. 在 `kitty.conf` 里加上：

   ```conf
   allow_remote_control socket-only
   listen_on unix:/tmp/kitty
   map cmd+shift+r kitten /path/to/kitty-rex-client/kittens/rex.py
   ```

   picker 通过 kitty 的远程控制 socket 打开和切换接入窗口。`socket-only` 只接受这个 socket 上的请求，kitty 窗口里显示的文字，包括接入窗口里 Rex block 的输出，都控制不了 kitty。不设 `listen_on` 时，picker 会慢一些，而且需要 `allow_remote_control yes`，这样任何窗口输出里出现的远程控制请求，kitty 也会执行。想用相对 kitty 配置目录的路径做映射，就把 `kittens` 目录软链过去，再映射 `kitten rex/rex.py`：

   ```sh
   ln -s /path/to/kitty-rex-client/kittens ~/.config/kitty/rex
   ```

3. 重启 kitty。重新加载配置不会让 `listen_on` 生效。

## 使用

按 `cmd+shift+r` 打开 picker，再按一次关闭。picker 按会话分组，每行是一个 terminal block。

| 列 | 含义 |
|---|---|
| `●` | 这一行的 block 是所在 Rex 窗口的焦点 block |
| 状态和程序名 | agent 上报给 Rex 的状态和程序名；没有上报时显示前台进程名，不带状态符号 |
| 恢复状态 | 空间足够时显示。 `ready` 表示 Rex 选中了可信的恢复记录，`check` 表示选中的记录未获信任，`none` 表示没有选中记录，`?` 表示无法读取。恢复记录不保证进程状态可恢复。 |
| 备注 | 其他客户端持有 block 时显示持有者，读取失败时显示错误 |

状态符号：`▸` working，`!` blocked，`○` idle，`·` done，`x` error。picker 顶部显示各状态的数量。

| 按键 | 动作 |
|---|---|
| `enter` | 接入光标所在行；有勾选时打开所有勾选的 block，每个会话一个新 tab |
| `shift+enter` | 有勾选时打开所有勾选的 block，都放在当前 tab |
| `space` | 勾选或取消光标所在行 |
| `j`、`k`、方向键、`ctrl+n`、`ctrl+p` | 移动光标 |
| `1`–`9`、`A`–`Z` | 直接接入对应行 |
| `n` | 新建 terminal 并接入，工作目录取当前 kitty 窗口的目录。接着按一个键选位置：`r` 在光标所在 block 右侧分 pane，`b` 在它下方分 pane，`w` 在该会话新建 Rex 窗口，`s` 新建会话；按其他键取消。没有会话时 `n` 直接新建会话 |
| `ctrl+/` | 显示或收起预览 |
| `q`、`esc`、`ctrl+c` | 关闭 picker |

本地 Rex API 26–31 创建终端时若丢失响应，选择器只向同一服务实例用原请求键重试一次。旧版本或指定 CLI 连接时只执行一次。若无法确认创建结果，请重新打开选择器核对后再操作。

窗口不少于 100 列时，picker 右侧显示光标所在 block 的最后一屏，保留颜色，其他控制序列都会去掉。一次 picker 里每个 block 只读取一次，就在光标第一次停在这一行的时候。设置了 `REX_SERVER` 或 `REX_BIN` 时没有预览；窗口窄到放不下两个框时，预览也不显示。

按 `enter` 打开勾选的 block 时，新 tab 的标题是 `rex <会话名>`，同一会话的 block 在这个 tab 里分屏。已经有 kitty 窗口的 block 不会重复接入；勾选的全都已经打开时，kitty 切到第一个。某个 block 打不开时，其余照常打开，最后在 picker 里列出失败的。

接入时，kitty 在当前 tab 新开窗口，标题是 `rex <会话名> <block ID>`，picker 随即关闭。这个 block 已经有 kitty 窗口时，kitty 切到那个窗口。接入失败时，新窗口显示错误信息，按任意键后关闭。

其他客户端持有 block 时，选择器先提示一秒。新建交互式连接时，kitty 只接管目标 block 的终端尺寸。切回已经打开的 kitty 窗口不会重新接管。

其他客户端仍可主动接管，例如在 iPhone 的 Rex 中点按对应分屏。仅连接服务器不保证切换尺寸。其他客户端持有期间，缩放 kitty 或中继自动重连都不会强制抢回。持有者离开后，Rex 按队列选择下一位持有者。如果轮到 kitty，它会重新应用当前窗口尺寸。
