"""Linux Landlock adapter: fallback when user namespaces / bwrap are unavailable.

Landlock is allow-list based and is applied in the child's ``preexec`` (it
then covers every descendant). Read-deny is implemented by granting read on
every *sibling* along the path to each denied location. Limits, documented
in the README:

* Protected paths *inside* the workspace (.git/hooks …) are enforced only by
  the wrapper-level guard (Landlock cannot subtract from an allowed subtree).
* No shell overlay: absolute ``/bin/sh`` calls bypass the PATH shim.
* Network (ABI ≥ 4) restricts TCP connect to the egress-proxy port; UDP is not covered.
"""

from __future__ import annotations

import ctypes
import os
import platform
import struct
import sys
from pathlib import Path
from typing import Callable

from agentwall.wrappers import procs
from agentwall.wrappers.sandbox.base import SandboxAdapter, SandboxSpec

SYS_CREATE_RULESET = 444
SYS_ADD_RULE = 445
SYS_RESTRICT_SELF = 446
CREATE_RULESET_VERSION = 1
RULE_PATH_BENEATH = 1
RULE_NET_PORT = 2

FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13  # ABI 2
FS_TRUNCATE = 1 << 14  # ABI 3
FS_IOCTL_DEV = 1 << 15  # ABI 5
NET_CONNECT_TCP = 1 << 1  # ABI 4
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0  # ABI 6: no connecting to abstract sockets created outside the sandbox
SCOPE_SIGNAL = 1 << 1  # ABI 6: no signals to processes outside the sandbox (e.g. the supervisor)

READ_ACCESS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR


def _all_fs(abi: int) -> int:
    acc = (1 << 13) - 1
    if abi >= 2:
        acc |= FS_REFER
    if abi >= 3:
        acc |= FS_TRUNCATE
    if abi >= 5:
        acc |= FS_IOCTL_DEV
    return acc


def abi_version() -> int:
    if not sys.platform.startswith("linux") or platform.machine() not in ("x86_64", "aarch64", "riscv64"):
        return 0
    libc = procs.libc()
    libc.syscall.restype = ctypes.c_long
    v = libc.syscall(ctypes.c_long(SYS_CREATE_RULESET), None, ctypes.c_size_t(0), ctypes.c_uint32(CREATE_RULESET_VERSION))
    return int(v) if v > 0 else 0


def _deny_tree(deny: list[Path], root: Path = Path("/")) -> dict:
    tree: dict = {}
    for p in deny:
        node = tree
        try:
            parts = list(Path(p).relative_to(root).parts)
        except ValueError:
            continue
        if not parts:
            continue
        for i, part in enumerate(parts):
            if i == len(parts) - 1:
                node[part] = None  # leaf: denied
            else:
                nxt = node.get(part, {})
                if nxt is None:
                    break  # an ancestor is already denied
                node[part] = nxt
                node = nxt
    return tree


def read_allow_paths(deny: list[Path], root: Path = Path("/")) -> list[Path]:
    """Paths whose subtrees get read access so that everything except ``deny`` is readable."""
    out: list[Path] = []

    def cover(d: Path, subtree: dict) -> None:
        try:
            entries = os.listdir(d)
        except OSError:
            return
        for name in entries:
            if name in subtree:
                child = subtree[name]
                if child is None:
                    continue  # denied leaf
                full = d / name
                if full.is_dir() and not full.is_symlink():
                    cover(full, child)
                continue
            out.append(d / name)

    tree = _deny_tree([p for p in deny if os.path.lexists(p)], root)
    if not tree:
        return [root]
    cover(root, tree)
    return out


class LandlockSandbox(SandboxAdapter):
    name = "landlock"
    enforces_fs = True
    overlays_shells = False
    enforces_protected = False  # Landlock rights are inherited by subdirectories: no read-only holes in the workspace

    @property
    def isolates_network(self) -> bool:  # type: ignore[override]
        """Partial: TCP connect is limited to the egress proxy (and opted-in local) ports on ABI >= 4."""
        return abi_version() >= 4

    def available(self) -> tuple[bool, str]:
        abi = abi_version()
        if abi <= 0:
            return False, (
                "Landlock unavailable. Enable it with the kernel boot parameter `lsm=landlock,...` "
                "(Linux ≥ 5.13) or use bubblewrap instead."
            )
        return True, f"Landlock ABI v{abi} available"

    def plan(self, spec: SandboxSpec) -> dict:
        """Compute rules (pure; unit-testable)."""
        abi = abi_version() or 1
        handled = _all_fs(abi)
        write_access = handled & ~READ_ACCESS & ~FS_IOCTL_DEV
        rules: list[tuple[str, int]] = []
        if spec.enforce:
            deny = list(spec.deny_read)
            if spec.hide_home:
                deny.append(spec.home)
            for p in read_allow_paths(deny):
                rules.append((str(p), READ_ACCESS))
            # Hidden home but required ro paths (python prefix, agent dirs).
            for p in spec.ro_paths:
                if os.path.exists(p):
                    rules.append((str(p), READ_ACCESS))
            writable = [spec.workspace, *spec.rw_paths, Path("/tmp"), Path("/var/tmp")]
            for p in writable:
                if not os.path.isdir(p):
                    continue
                # A denied path inside a writable tree (e.g. a home under /tmp): grant around it.
                inside = [d for d in deny if Path(d) != Path(p) and str(d).startswith(str(p).rstrip("/") + "/")]
                for piece in (read_allow_paths(inside, root=Path(p)) if inside else [p]):
                    rules.append((str(piece), READ_ACCESS | write_access))
            dev_access = FS_READ_FILE | FS_WRITE_FILE | FS_READ_DIR | (FS_IOCTL_DEV if abi >= 5 else 0)
            rules.append(("/dev", dev_access | (FS_TRUNCATE if abi >= 3 else 0)))
            rules.append(("/proc", READ_ACCESS | FS_WRITE_FILE))
        ports = []
        if spec.network == "proxy" and abi >= 4 and spec.bridge_port:
            ports = [spec.bridge_port, *spec.local_ports]
        scoped = (SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL) if spec.enforce and abi >= 6 else 0
        return {"abi": abi, "handled_fs": handled if spec.enforce else 0, "rules": rules, "ports": ports,
                "scoped": scoped}

    def preexec(self, spec: SandboxSpec) -> Callable[[], None] | None:
        plan = self.plan(spec)
        if not plan["handled_fs"] and not plan["ports"] and not plan.get("scoped"):
            return None

        # Open all rule fds *before* fork-time preexec to keep the child path minimal.
        def _apply() -> None:
            apply_plan(plan)

        return _apply


def apply_plan(plan: dict) -> None:
    libc = procs.libc()
    libc.syscall.restype = ctypes.c_long
    abi = plan["abi"]
    handled_net = NET_CONNECT_TCP if plan["ports"] else 0
    if abi >= 6:
        attr = struct.pack("QQQ", plan["handled_fs"], handled_net, plan.get("scoped", 0))
    elif abi >= 4:
        attr = struct.pack("QQ", plan["handled_fs"], handled_net)
    else:
        attr = struct.pack("Q", plan["handled_fs"])
    buf = ctypes.create_string_buffer(attr, len(attr))
    fd = libc.syscall(ctypes.c_long(SYS_CREATE_RULESET), buf, ctypes.c_size_t(len(attr)), ctypes.c_uint32(0))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
    try:
        handled = plan["handled_fs"]
        for path, access in plan["rules"]:
            try:
                pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                is_dir = os.path.isdir(path)
                acc = access & handled
                if not is_dir:
                    acc &= FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV
                rule = ctypes.create_string_buffer(struct.pack("=Qi", acc, pfd), 12)
                libc.syscall(ctypes.c_long(SYS_ADD_RULE), ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), rule, ctypes.c_uint32(0))
            finally:
                os.close(pfd)
        for port in plan["ports"]:
            rule = ctypes.create_string_buffer(struct.pack("QQ", NET_CONNECT_TCP, port), 16)
            libc.syscall(ctypes.c_long(SYS_ADD_RULE), ctypes.c_int(fd), ctypes.c_int(RULE_NET_PORT), rule, ctypes.c_uint32(0))
        if not procs.prctl(procs.PR_SET_NO_NEW_PRIVS, 1):
            raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
        if libc.syscall(ctypes.c_long(SYS_RESTRICT_SELF), ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
            raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
    finally:
        os.close(fd)
