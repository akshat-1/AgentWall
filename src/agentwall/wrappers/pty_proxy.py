"""PTY proxy between the user's terminal and the wrapped agent.

* User terminal in raw mode; bytes are forwarded verbatim (colors, streaming,
  Ctrl-C as ``\\x03`` → the agent's line discipline raises SIGINT itself).
* Window-size changes are mirrored onto the agent's PTY.
* ``pause()`` / ``resume()`` let the approval UI take over the terminal:
  agent output is buffered while a prompt is shown, then flushed, and the
  agent receives SIGWINCH so full-screen TUIs redraw.
"""

from __future__ import annotations

import asyncio
import errno
import fcntl
import os
import select
import signal
import struct
import termios
import tty

MAX_BUFFER = 8 * 1024 * 1024


def get_winsize(fd: int) -> bytes | None:
    try:
        return fcntl.ioctl(fd, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
    except OSError:
        return None


def set_winsize(fd: int, ws: bytes | None) -> None:
    if ws:
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, ws)
        except OSError:
            pass


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        try:
            n = os.write(fd, view)
            view = view[n:]
        except BlockingIOError:
            select.select([], [fd], [], 1.0)
        except InterruptedError:
            continue


class PtyProxy:
    def __init__(self, master_fd: int, stdin_fd: int = 0, stdout_fd: int = 1):
        self.master = master_fd
        self.stdin = stdin_fd
        self.stdout = stdout_fd
        self.loop = asyncio.get_running_loop()
        self.closed = self.loop.create_future()
        self._saved: list | None = None
        self._paused = False
        self._buffer = bytearray()
        self._to_master = bytearray()
        self._input_handler = None  # set while a prompt owns the keyboard
        self.agent_pgid: int | None = None
        os.set_blocking(self.master, False)

    # ----------------------------------------------------------- lifecycle
    def start(self) -> None:
        try:
            self._saved = termios.tcgetattr(self.stdin)
            tty.setraw(self.stdin, termios.TCSANOW)
        except termios.error:
            self._saved = None
        set_winsize(self.master, get_winsize(self.stdin))
        self.loop.add_reader(self.master, self._on_master)
        self.loop.add_reader(self.stdin, self._on_stdin)
        try:
            self.loop.add_signal_handler(signal.SIGWINCH, self._on_winch)
        except (ValueError, RuntimeError):
            pass

    def stop(self) -> None:
        for fd in (self.master, self.stdin):
            try:
                self.loop.remove_reader(fd)
            except (ValueError, OSError):
                pass
        try:
            self.loop.remove_writer(self.master)
        except (ValueError, OSError):
            pass
        try:
            self.loop.remove_signal_handler(signal.SIGWINCH)
        except (ValueError, RuntimeError):
            pass
        if self._buffer:
            write_all(self.stdout, bytes(self._buffer))
            self._buffer.clear()
        self.restore_terminal()

    def restore_terminal(self) -> None:
        if self._saved is not None:
            try:
                termios.tcsetattr(self.stdin, termios.TCSAFLUSH, self._saved)
            except termios.error:
                pass

    # ------------------------------------------------------------ handlers
    def _on_master(self) -> None:
        try:
            data = os.read(self.master, 65536)
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno in (errno.EIO, errno.EBADF):
                data = b""
            else:
                raise
        if not data:
            try:
                self.loop.remove_reader(self.master)
            except (ValueError, OSError):
                pass
            if not self.closed.done():
                self.closed.set_result(True)
            return
        if self._paused:
            self._buffer += data
            if len(self._buffer) > MAX_BUFFER:
                del self._buffer[: len(self._buffer) - MAX_BUFFER]
        else:
            write_all(self.stdout, data)

    def _on_stdin(self) -> None:
        try:
            data = os.read(self.stdin, 65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            data = b""
        if not data:
            try:
                self.loop.remove_reader(self.stdin)
            except (ValueError, OSError):
                pass
            return
        if self._input_handler is not None:
            self._input_handler(data)
            return
        self.send_to_agent(data)

    def send_to_agent(self, data: bytes) -> None:
        self._to_master += data
        self._flush_master()

    def _flush_master(self) -> None:
        while self._to_master:
            try:
                n = os.write(self.master, self._to_master)
                del self._to_master[:n]
            except BlockingIOError:
                self.loop.add_writer(self.master, self._writable)
                return
            except OSError:
                self._to_master.clear()
                return
        try:
            self.loop.remove_writer(self.master)
        except (ValueError, OSError):
            pass

    def _writable(self) -> None:
        self._flush_master()

    def _on_winch(self) -> None:
        set_winsize(self.master, get_winsize(self.stdin))

    # --------------------------------------------------------- prompt API
    def pause(self, input_handler) -> None:
        self._paused = True
        self._input_handler = input_handler

    def resume(self) -> None:
        self._input_handler = None
        self._paused = False
        if self._buffer:
            write_all(self.stdout, bytes(self._buffer))
            self._buffer.clear()
        # Nudge full-screen TUIs to redraw: a real size change makes the kernel send
        # SIGWINCH to whichever process group owns the agent's terminal.
        ws = get_winsize(self.stdin)
        if ws:
            rows, cols, x, y = struct.unpack("HHHH", ws)
            set_winsize(self.master, struct.pack("HHHH", max(rows - 1, 1), cols, x, y))
            set_winsize(self.master, ws)

    def write_user(self, text: str) -> None:
        write_all(self.stdout, text.encode())
