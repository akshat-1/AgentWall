"""Process-group management, orphan capture and descendant teardown.

Linux: the supervisor becomes a *child subreaper* so orphaned / double-forked
descendants re-parent to it instead of init, and children get
``PR_SET_PDEATHSIG`` so they die if the supervisor crashes.
macOS: no subreaper; descendants are tracked by periodic ``ps`` scans.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import signal
import subprocess
import sys
import time
from typing import Iterable

IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"

PR_SET_PDEATHSIG = 1
PR_SET_CHILD_SUBREAPER = 36
PR_SET_NO_NEW_PRIVS = 38

_libc = None


def libc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
    return _libc


def prctl(option: int, arg2: int = 0) -> bool:
    if not IS_LINUX:
        return False
    return libc().prctl(option, ctypes.c_ulong(arg2), 0, 0, 0) == 0


def become_subreaper() -> bool:
    return prctl(PR_SET_CHILD_SUBREAPER, 1)


def make_preexec(ctty: bool, pdeathsig: bool = True, new_session: bool = True, extra=None):
    """Build a ``preexec_fn`` for agent/MCP children."""

    def _preexec() -> None:
        if new_session:
            os.setsid()
        if ctty:
            import fcntl
            import termios

            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        if pdeathsig:
            prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        # Restore default signal dispositions the parent may have changed.
        for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP, signal.SIGPIPE, signal.SIGTSTP):
            try:
                signal.signal(sig, signal.SIG_DFL)
            except (OSError, ValueError):
                pass
        if extra is not None:
            extra()

    return _preexec


# ---------------------------------------------------------------- discovery

def _proc_table_linux() -> dict[int, tuple[int, str]]:
    """pid -> (ppid, state)."""
    table: dict[int, tuple[int, str]] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as fh:
                data = fh.read().decode(errors="replace")
        except OSError:
            continue
        try:
            rest = data.rsplit(")", 1)[1].split()
            table[int(name)] = (int(rest[1]), rest[0])
        except (IndexError, ValueError):
            continue
    return table


def _proc_table_ps() -> dict[int, tuple[int, str]]:
    try:
        p = subprocess.Popen(["ps", "-axo", "pid=,ppid=,stat="], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True)
    except OSError:
        return {}
    ps_pid = p.pid
    try:
        out, _ = p.communicate(timeout=5)
    except subprocess.SubprocessError:
        p.kill()
        p.communicate()
        return {}
    table = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
            table[int(parts[0])] = (int(parts[1]), parts[2][0])
    # `ps` lists itself; as our own child it would look like a live descendant that never goes away,
    # making every teardown wait out its full grace period.
    table.pop(ps_pid, None)
    return table


def proc_table() -> dict[int, tuple[int, str]]:
    return _proc_table_linux() if os.path.isdir("/proc/self") else _proc_table_ps()


def descendants(root: int, table: dict[int, tuple[int, str]] | None = None) -> list[int]:
    """All live (non-zombie) descendants of ``root`` (excluding root), BFS order."""
    table = table if table is not None else proc_table()
    children: dict[int, list[int]] = {}
    for pid, (ppid, _state) in table.items():
        children.setdefault(ppid, []).append(pid)
    out: list[int] = []
    stack = list(children.get(root, []))
    seen = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        if table.get(pid, (0, "?"))[1] != "Z":
            out.append(pid)
        stack.extend(children.get(pid, []))
    return out


def env_tagged(name: str, value: str) -> list[int]:
    """Live processes (same user) whose environment has ``name=value`` (macOS only, via ``ps -E``).

    Without a child subreaper, a setsid + double-forked daemon is reparented to launchd and falls out
    of the descendant tree before any poll sees it; the session tag in its inherited env still finds it.
    Linux returns [] (the subreaper / pid namespace already keeps every descendant in the tree).
    """
    if not IS_MAC or not value:
        return []
    try:
        out = subprocess.run(["ps", "-E", "-axww", "-o", "pid=,stat=,command="], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    needle, me = f" {name}={value}", os.getpid()
    found = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and not parts[1].startswith("Z"):
            pid = int(parts[0])
            if pid != me and (parts[2].endswith(needle) or needle + " " in parts[2]):
                found.append(pid)
    return found


def zombie_children(root: int) -> list[int]:
    table = proc_table()
    return [pid for pid, (ppid, state) in table.items() if ppid == root and state == "Z"]


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    table = proc_table()
    st = table.get(pid)
    return st is not None and st[1] != "Z"


def _signal_all(pids: Iterable[int], sig: int) -> None:
    for pid in pids:
        try:
            os.kill(pid, sig)
        except (ProcessLookupError, PermissionError):
            pass


def reap_nohang() -> None:
    """Reap any exited children (only safe once the agent itself was waited on)."""
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def kill_tree(
    root: int,
    extra_pids: Iterable[int] = (),
    extra_pgids: Iterable[int] = (),
    grace: float = 2.0,
    emergency: bool = False,
) -> list[int]:
    """Terminate every descendant of ``root`` plus explicit pids/pgids.

    Emergency mode freezes everything with SIGSTOP first (so nothing can fork
    away mid-teardown) and then SIGKILLs. Graceful mode sends SIGTERM, waits up
    to ``grace`` seconds, then SIGKILLs survivors. Returns the pids signalled.
    """
    targeted: set[int] = set()
    extra_pids = [p for p in extra_pids if p and p != os.getpid()]
    extra_pgids = [g for g in extra_pgids if g and g > 1 and g != os.getpgrp()]

    protected = {0, 1, os.getpid(), os.getppid()}

    def snapshot() -> list[int]:
        table = proc_table()
        # Safety: never walk from pid 0/1 (that would be "every process on the machine").
        pids = set(descendants(root, table)) if root > 1 and root in table else set()
        for p in extra_pids:
            if p > 1 and p in table and table[p][1] != "Z":
                pids.add(p)
                pids.update(descendants(p, table))
        pids -= protected
        return sorted(pids)

    def killpgs(sig: int) -> None:
        for g in extra_pgids:
            try:
                os.killpg(g, sig)
            except (ProcessLookupError, PermissionError):
                pass

    if emergency:
        for _ in range(5):
            pids = snapshot()
            targeted.update(pids)
            killpgs(signal.SIGSTOP)
            _signal_all(pids, signal.SIGSTOP)
            if not [p for p in snapshot() if p not in targeted]:
                break
        killpgs(signal.SIGKILL)
        _signal_all(snapshot() or targeted, signal.SIGKILL)
    else:
        pids = snapshot()
        targeted.update(pids)
        killpgs(signal.SIGTERM)
        _signal_all(pids, signal.SIGTERM)
        killpgs(signal.SIGCONT)
        _signal_all(pids, signal.SIGCONT)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            reap_nohang()
            if not snapshot():
                break
            time.sleep(0.05)
        rest = snapshot()
        targeted.update(rest)
        killpgs(signal.SIGKILL)
        _signal_all(rest, signal.SIGKILL)

    # Final sweep for anything forked during teardown.
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        reap_nohang()
        rest = snapshot()
        if not rest:
            break
        targeted.update(rest)
        _signal_all(rest, signal.SIGKILL)
        time.sleep(0.05)
    reap_nohang()
    return sorted(targeted)
