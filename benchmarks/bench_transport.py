#!/usr/bin/env python3
"""Transport-layer baselines for the kitty-as-Rex-client relay chain.

Measures two numbers used in docs/04_performance.md:
  - unix socket ping-pong RTT (relay <-> rex server request cost floor)
  - local PTY raw throughput (relay stdout -> kitty emulator hop ceiling)

Run: python3 benchmarks/bench_transport.py
"""

import os
import pty
import socket
import termios
import time

SOCKET_PINGS = 5000
PTY_TOTAL = 200 * 1024 * 1024
PTY_CHUNK = 1024 * 1024


def SocketRTT():
    a, b = socket.socketpair()
    t0 = time.perf_counter()
    for _ in range(SOCKET_PINGS):
        a.sendall(b"x")
        b.recv(1)
        b.sendall(b"y")
        a.recv(1)
    el = (time.perf_counter() - t0) / SOCKET_PINGS
    a.close()
    b.close()
    return el


def PtyThroughput():
    m, s = pty.openpty()
    attrs = termios.tcgetattr(s)
    raw = [0, 0, attrs[2], 0, attrs[4], attrs[5], attrs[6]]
    termios.tcsetattr(s, termios.TCSANOW, raw)

    pid = os.fork()
    if pid == 0:
        os.close(m)
        buf = b"0123456789abcdef" * (PTY_CHUNK // 16)
        sent = 0
        while sent < PTY_TOTAL:
            sent += os.write(s, buf)
        os._exit(0)
    os.close(s)

    got = 0
    t0 = time.perf_counter()
    while True:
        data = os.read(m, 512 * 1024)
        if not data:
            break
        got += len(data)
    el = time.perf_counter() - t0
    os.waitpid(pid, 0)
    os.close(m)
    return got, el


def main():
    rtt = SocketRTT()
    print(f"unix socket ping-pong RTT : {rtt * 1e6:8.2f} us")

    got, el = PtyThroughput()
    print(f"local PTY raw throughput  : {got / el / 1e6:8.1f} MB/s  "
          f"({got / 1e6:.0f} MB in {el:.2f}s)")


if __name__ == "__main__":
    main()
