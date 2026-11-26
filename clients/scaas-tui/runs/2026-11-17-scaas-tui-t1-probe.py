#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The scaas-tui plan T1 terminal probes (clients/scaas-tui/runs/2026-11-17-scaas-tui-t1-verify.md): what tmux answers to a
DECRQM query of mode 1049, and whether an erase-display (or an overwrite with spaces) puts the visible lines into tmux's
history, with `alternate-screen` on and off and `scroll-on-clear` on and off. Runs a private tmux server on its own socket,
detached (no outer terminal needed), and kills it on every exit. Prints one line per probe. Usage: python3 -I <this file>"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

SOCK = f"scaas-tui-probe-{os.getpid()}"
DEADLINE = 10.0


def tmux(*args, check=True):
    return subprocess.run(["tmux", "-L", SOCK, "-f", os.devnull, *args], capture_output=True, text=True, check=check)


def wait_marker(target, marker):
    """capture-pane until the marker shows, with a deadline (a poll on the pane, never on a condition outside it)."""
    end = time.monotonic() + DEADLINE
    while time.monotonic() < end:
        out = tmux("capture-pane", "-p", "-t", target, check=False).stdout
        if marker in out:
            return True
        time.sleep(0.05)
    return False


def history(target):
    """The pane's history and visible lines: (history only, visible only)."""
    allx = tmux("capture-pane", "-p", "-S", "-", "-E", "-", "-t", target).stdout
    vis = tmux("capture-pane", "-p", "-t", target).stdout
    return allx, vis


def run_session(name, cmd):
    tmux("new-session", "-d", "-s", name, "-x", "80", "-y", "24", "sh", "-c", cmd)
    return name


def probe_query(tmp, label, query):
    """One query written in raw mode, the answer read for 1.5 s."""
    out = os.path.join(tmp, "answer")
    reader = (
        "import os,sys,termios,tty,select;fd=sys.stdin.fileno();o=termios.tcgetattr(fd);tty.setraw(fd);"
        f"os.write(1,{query!r});r=b''\n"
        "while select.select([fd],[],[],1.5)[0]:\n r+=os.read(fd,64)\n"
        "termios.tcsetattr(fd,termios.TCSANOW,o);open(sys.argv[1],'w').write(r.hex());print('DONE')"
    )
    script = os.path.join(tmp, "reader.py")
    with open(script, "w") as f:
        f.write(reader)
    if os.path.exists(out):
        os.unlink(out)
    run_session("q", f"python3 -I {script} {out}; exec cat")
    ok = wait_marker("q", "DONE")
    reply = open(out).read() if ok and os.path.exists(out) else None
    tmux("kill-session", "-t", "q", check=False)
    if reply is None:
        return f"{label} in tmux: no result (timeout)"
    if not reply:
        return f"{label} in tmux: no answer within 1.5 s"
    return f"{label} in tmux: answer {bytes.fromhex(reply)!r}"


def probe_clear(label, clear):
    # 30 numbered lines scroll the first 7 into history; then the alternate screen (honoured or ignored), a canary drawn,
    # the clear under test, then the marker
    lines = "".join(f"line-{i:02d}\\n" for i in range(30))
    cmd = (
        f"printf '{lines}'; printf '\\033[?1049h'; printf 'CANARY-a1\\nCANARY-b2\\n'; printf '{clear}'; "
        f"printf '\\033[?1049l'; printf 'DONE'; exec cat"
    )
    name = run_session("c", cmd)
    if not wait_marker(name, "DONE"):
        tmux("kill-session", "-t", name, check=False)
        return f"{label}: no result (timeout)"
    allx, vis = history(name)
    tmux("kill-session", "-t", name, check=False)
    hist = allx[: len(allx) - len(vis)] if allx.endswith(vis) else allx
    where = "in history" if "CANARY" in hist else ("on screen" if "CANARY" in vis else "gone")
    return f"{label}: canary {where}"


def main():
    if not shutil.which("tmux"):
        print("tmux absent: not run")
        return 0
    print(subprocess.run(["tmux", "-V"], capture_output=True, text=True).stdout.strip())
    tmp = tempfile.mkdtemp()
    try:
        # a keeper session holds the server while the global options change between probes
        run_session("keep", "exec cat")
        # DA1 first: the positive control of the reader (tmux answers it)
        print(probe_query(tmp, "control DA1", b"\x1b[c"))
        print(probe_query(tmp, "DECRQM 1049", b"\x1b[?1049$p"))
        print(probe_query(tmp, "DECRQM 2004", b"\x1b[?2004$p"))
        ed = "\\033[H\\033[2J"
        spaces = "\\033[H" + " " * (80 * 24 - 1) + "\\033[H"
        for alt in ("on", "off"):
            for soc in ("on", "off"):
                # window options, global: a pane started after this takes them
                tmux("set-option", "-wg", "alternate-screen", alt)
                tmux("set-option", "-wg", "scroll-on-clear", soc)
                for name, clear in (("erase-display", ed), ("overwrite with spaces + home", spaces)):
                    print(probe_clear(f"alternate-screen {alt}, scroll-on-clear {soc}, {name}", clear))
    finally:
        tmux("kill-server", check=False)
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
