#!/usr/bin/env python3
"""Drive vaultshare in a real pseudo-terminal. Run by terminal_test.go.

Usage: terminal.py <program> <empty directory>
"""

import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time

PROGRAM, WORK_DIR = sys.argv[1:3]
SECRET = "s3cret \u2713 value"
CLEAR = "\x1b[H\x1b[2J"
SHOW, HIDE = "\x1b[?1049h", "\x1b[?1049l"
# The shell stays in charge of the terminal and reports its state afterwards.
WRAPPER = 'trap : INT; "$@"; echo "EXIT=$?."; stty -a; echo DONE'


def session(args, steps, timeout=10):
    """Answer each expected prompt; return (exit code, output, echo is on)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(WORK_DIR)
        os.execv("/bin/sh", ["sh", "-c", WRAPPER, "sh", PROGRAM, *args])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 100, 0, 0))
    output, position = b"", 0

    def wait_for(text):
        nonlocal output, position
        deadline = time.time() + timeout
        while text.encode() not in output[position:]:
            if time.time() > deadline:
                sys.exit(f"timeout waiting for {text!r}, got {output[position:]!r}")
            if select.select([fd], [], [], 0.1)[0]:
                output += os.read(fd, 65536)
        position = output.index(text.encode(), position) + len(text.encode())

    for prompt, answer in steps:
        wait_for(prompt)
        time.sleep(0.05)  # Let the program turn echo off first.
        os.write(fd, answer.encode())
    wait_for("DONE")
    os.close(fd)
    os.waitpid(pid, 0)
    text, status = output.decode(errors="replace").rsplit("EXIT=", 1)
    echo = re.search(r"(?<!-)\becho\b", status) is not None
    return int(status.split(".")[0]), text, echo


def check(name, *conditions):
    if not all(conditions):
        sys.exit(f"{name} failed: {conditions}")
    print("ok:", name)


signal.alarm(100)

code, out, echo = session(
    ["split"],
    [("option: ", "1"), ("shares [3]", "\r"), ("threshold [2]", "\r"), ("output]", "\r"), ("holder?", "no\r"), ("cards", "no\r"),
     ("hidden): ", SECRET + "\r"), ("Confirm secret: ", SECRET + "\r")],
)
check("typed secret is not echoed", code == 0, SECRET not in out, echo)

code, out, echo = session(["split", "-o", "x", "-n", "3", "-k", "2"], [("option: ", "1"), ("holder?", "\r"), ("cards", "\r"), ("hidden): ", "abc\x03")])
check("Ctrl+C at the password", code == 9, "Cancelled." in out, echo,
      not os.path.exists(os.path.join(WORK_DIR, "x")))

bundle = os.path.join(WORK_DIR, "vaultshare-output")
payload, share1, share2, share3 = (
    os.path.join(bundle, name) for name in ("payload.vsb", "share-1.vss", "share-2.vss", "share-3.vss"))
partial = bundle[:-3]
combine = ["combine", "-p", payload, "-s", share1]

code, out, echo = session(
    combine, [("Share 2 of 2", share3 + "\r"), ("[no]: ", "yes\r"), ("hide it. ", "\r")])
check("secret is shown on the alternate screen only", code == 0, echo, out.count(SECRET) == 1,
      -1 < out.find(SHOW) < out.find(SECRET) < out.find(HIDE))

code, out, echo = session([*combine, "-s", share2], [("[no]: ", "yes\r"), ("hide it. ", "\x03")])
check("Ctrl+C hides the secret", code == 9, echo, -1 < out.find(SECRET) < out.rfind(HIDE))

code, out, echo = session(
    [], [("Select option: ", "90x\r\x1b[3~\x1b[A3"), ("Payload file", payload + "\r"), ("Share 1", share1 + "\r"),
         ("Share 2", share2 + "\r"), ("Full check passed", ""), ("main menu. ", "\r"), ("Select option: ", "7")])
check("menu reacts to valid keys only", code == 0, echo, out.count(CLEAR) == 3, out.find(CLEAR) < out.find("VAULTSHARE"),
      out.count("VAULTSHARE") == 2, "Select option: 3\r\n" in out)

code, out, echo = session(["verify"], [("Folder with the files", partial + "\t\r"), ("Full check passed", "")])
check("a completed folder is searched", code == 0, echo, "Shares: 3 found, 2 needed." in out)

# The text of QR codes is pasted on one line and removed from the screen.
def compact(path):
    with open(path) as file:
        return json.dumps(json.load(file), separators=(",", ":"))


code, out, echo = session(
    ["verify"], [("Folder with", compact(payload) + "\r"), ("Share 1", compact(share1) + "\r"),
                 ("Share 2", compact(share3) + "\r"), ("Full check passed", "")])
check("pasted QR code text", code == 0, echo, out.count("(pasted text)") == 3, out.count("\r\x1b[J") == 3)

code, out, echo = session([], [("Select option: ", "\x03")])
check("Ctrl+C in the menu", code == 9, "Cancelled." in out, echo)

code, out, echo = session([], [("Select option: ", "\x04")])
check("Ctrl+D in the menu", code == 0, echo)

work = os.path.basename(bundle)
code, out, echo = session(
    ["inspect"], [("code text: ", work[:12] + "\t"), (work + "/", "sh\t"), ("share-", "\t"), ("share-3.vss", "2\t\r")])
check("Tab completes paths", code == 0, echo, "Share index:     2" in out)

code, out, echo = session(["inspect"], [("code text: ", "abc\x03")])
check("Ctrl+C at a path", code == 9, "Cancelled." in out, echo)

code, out, echo = session(["inspect"], [("code text: ", "\x04")])
check("Ctrl+D at a path", code == 9, echo)
