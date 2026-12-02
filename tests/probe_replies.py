import os
import select
import sys
import termios
import time
import tty


QUERIES = (
    ("DA1", b"\x1b[c"), ("CPR", b"\x1b[6n"), ("DSR", b"\x1b[5n"),
    ("OSC11", b"\x1b]11;?\x1b\\"), ("KKBD", b"\x1b[?u"), ("XTVERSION", b"\x1b[>q"),
)


def Main():
    inputFd = sys.stdin.fileno()
    outputFd = sys.stdout.fileno()
    saved = termios.tcgetattr(inputFd)
    tty.setraw(inputFd)
    replies = []
    try:
        for name, query in QUERIES:
            os.write(outputFd, query)
            buffer = b""
            deadline = time.monotonic() + 0.4
            while (remaining := deadline - time.monotonic()) > 0:
                if select.select([inputFd], [], [], remaining)[0]:
                    buffer += os.read(inputFd, 4096)
            count = sum(buffer.count(prefix) for prefix in (b"\x1b[", b"\x1b]", b"\x1bP"))
            replies.append(f"{name}={count} {buffer.hex()}")
    finally:
        termios.tcsetattr(inputFd, termios.TCSADRAIN, saved)
    print("\n".join(replies), flush=True)
    if "--hold" in sys.argv:
        time.sleep(15)


if __name__ == "__main__":
    Main()
