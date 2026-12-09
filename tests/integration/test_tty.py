"""TTY preservation: colors/streaming pass through, Ctrl-C reaches the agent, window size is mirrored."""

from __future__ import annotations

import os
import pty
import select
import signal
import struct
import termios
import fcntl
import time

from conftest import PY

AGENT = r"""
import os, sys, signal, struct, fcntl, termios, time
rows, cols = struct.unpack("HHHH", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))[:2]
print(f"isatty={sys.stdin.isatty()} size={rows}x{cols}")
print("\x1b[31mRED\x1b[0m", flush=True)
try:
    for i in range(200):
        print(f"tick{i}", flush=True)
        time.sleep(0.05)
except KeyboardInterrupt:
    print("got-sigint", flush=True)
    sys.exit(42)
"""


def _read_until(fd, needle: bytes, timeout: float) -> bytes:
    buf = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and needle not in buf:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
    return buf


def _wait_pty_child(pid, fd, timeout: float = 30.0) -> tuple[int, bytes]:
    """waitpid() while draining the pty: macOS pty buffers are small, so a child writing its final
    output would otherwise block forever. SIGKILLs the child if it outlives ``timeout``."""
    buf = b""
    deadline = time.monotonic() + timeout
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return status, buf
        if time.monotonic() > deadline:
            os.kill(pid, signal.SIGKILL)
            deadline = float("inf")
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try:
                buf += os.read(fd, 4096)
            except OSError:
                pass


def test_pty_colors_winsize_and_ctrl_c(aw):
    pid, fd = pty.fork()
    if pid == 0:  # child: become `agentwall run` attached to a terminal
        os.chdir(aw.ws)
        os.execve(PY, [PY, "-m", "agentwall", "run", "--preset", "audit", "-q", "--", PY, "-c", AGENT], aw.env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 33, 101, 0, 0))
    out = _read_until(fd, b"tick3", 30)
    assert b"isatty=True" in out, out
    assert b"size=33x101" in out, out
    assert b"\x1b[31mRED\x1b[0m" in out  # escape sequences untouched
    os.write(fd, b"\x03")  # Ctrl-C typed by the user
    out += _read_until(fd, b"got-sigint", 15)
    assert b"got-sigint" in out, out
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 42
    os.close(fd)


def test_non_tty_sigint_forwarded_to_agent(aw):
    import signal
    import subprocess

    agent = ("import sys, time\nprint('ready', flush=True)\ntry:\n    time.sleep(60)\n"
             "except KeyboardInterrupt:\n    print('got-sigint', flush=True)\n    sys.exit(42)\n")
    p = aw.popen("run", "--no-tty", "--preset", "audit", "-q", "--", PY, "-c", agent,
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"
    time.sleep(0.3)
    p.send_signal(signal.SIGINT)
    out, err = p.communicate(timeout=20)
    assert "got-sigint" in out, err
    assert p.returncode == 42


import pytest  # noqa: E402


@pytest.mark.parametrize("kind", ["native", "python"])
def test_ctrl_c_interrupts_command_run_through_shim(aw, kind):
    """Regression: the shim ignores SIGINT itself but the real shell must not inherit that."""
    env = dict(aw.env, AGENTWALL_SHIM=kind)
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(aw.ws)
        os.execve(PY, [PY, "-m", "agentwall", "run", "--preset", "balanced", "-q", "--", PY, "-c",
                       "import signal, subprocess; signal.signal(signal.SIGINT, lambda *a: None); "
                       "print('ready', flush=True); "
                       "r = subprocess.run(['sh', '-c', 'sleep 30']); print('rc', r.returncode, flush=True)"], env)
    out = _read_until(fd, b"ready", 30)
    time.sleep(1.0)
    t0 = time.monotonic()
    os.write(fd, b"\x03")
    out += _read_until(fd, b"rc ", 10)
    os.waitpid(pid, 0)
    assert time.monotonic() - t0 < 8, out
    assert b"rc -2" in out or b"rc 130" in out, out  # sleep died from SIGINT; agent survived
