# kitty-rex-client

[English](README.md) | 简体中文

kitty-rex-client 让 kitty 作为客户端使用本机的 Rex server，可以和 Rex app 同时使用。Rex 是终端多路复用器：会话里有窗口，窗口里有 block，terminal block 运行 shell、agent 等终端程序。

在 kitty 里按快捷键，当前 tab 弹出 picker，列出各个会话的 terminal block。选中一个 block 后，kitty 新开一个窗口接入它。

## 使用

![打开 picker 接入正在工作的 Claude Code 会话，再打开 picker 切换到 Codex 会话](assets/picker_demo.gif)

把 `kittens/rex.py` 绑定到 kitty 快捷键：

```conf
map cmd+shift+r kitten /path/to/kitty-rex-client/kittens/rex.py
```

按 `cmd+shift+r` 打开 picker，再按一次关闭。picker 按会话分组，每行是一个 terminal block。

| 列 | 含义 |
|---|---|
| 选择键 | `1`–`9`，之后是 `A`–`Z` |
| `●` | 这一行的 block 是所在 Rex 窗口的焦点 block |
| 会话名 | 显示在每组第一行，组内其余行显示 `│` |
| block ID | block 的短 ID |
| 状态和程序名 | agent 上报给 Rex 的状态和程序名；没有上报时显示前台进程名，不带状态符号 |
| 备注 | 其他客户端持有 block 时显示持有者，读取失败时显示错误 |

状态符号：`▸` working，`!` blocked，`○` idle，`·` done，`x` error。Rex 返回其他状态时按 idle 显示。

| 按键 | 动作 |
|---|---|
| `enter` | 接入光标所在行 |
| `j`、`k`、方向键、`ctrl+n`、`ctrl+p` | 移动光标 |
| `1`–`9`、`A`–`Z` | 直接接入对应行 |
| `q`、`esc`、`ctrl+c` | 关闭 picker |

接入时，kitty 在当前 tab 新开窗口，标题是 `rex <会话名> <block ID>`，picker 随即关闭。这个 block 已经有 kitty 窗口时，kitty 切到那个窗口。

其他客户端持有 block 时，例如手机上的 Rex app，picker 先在状态行提示一秒。接入后，kitty 按持有者的尺寸显示。
