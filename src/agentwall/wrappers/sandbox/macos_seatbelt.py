"""macOS Seatbelt adapter (``sandbox-exec`` with a generated SBPL profile).

NOTE: profile generation is unit-tested on Linux; runtime behaviour must be
verified manually on macOS (see PROGRESS.md).
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from agentwall.wrappers.sandbox.base import SandboxAdapter, SandboxSpec


def _q(p: Path | str) -> str:
    return '"' + str(p).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _real(p: Path | str) -> str:
    # /tmp -> /private/tmp etc.; Seatbelt matches on resolved paths.
    try:
        return os.path.realpath(p)
    except OSError:
        return str(p)


def build_profile(spec: SandboxSpec) -> str:
    lines = ["(version 1)", "(allow default)"]
    if spec.enforce:
        deny = [*spec.deny_read]
        if spec.hide_home:
            deny.append(spec.home)
        for p in deny:
            kind = "subpath" if os.path.isdir(p) else "literal"
            lines.append(f"(deny file-read* ({kind} {_q(_real(p))}))")
        if spec.hide_home:
            for p in spec.ro_paths:
                lines.append(f"(allow file-read* (subpath {_q(_real(p))}))")
        writable = [spec.workspace, *spec.rw_paths, "/private/tmp", "/private/var/folders", "/dev"]
        allow_w = " ".join(f"(subpath {_q(_real(p))})" for p in writable)
        lines.append(f"(deny file-write* (require-not (require-any {allow_w})))")
        for p in spec.protected:
            kind = "subpath" if os.path.isdir(p) else "literal"
            lines.append(f"(deny file-write* ({kind} {_q(_real(p))}))")
    lines.append(f"(deny file-write* (subpath {_q(_real(spec.runtime_dir))}))")
    if spec.network == "proxy":
        lines.append("(deny network-outbound)")
        lines.append(f'(allow network-outbound (remote ip "localhost:{spec.bridge_port}"))')
        for port in spec.local_ports:
            lines.append(f'(allow network-outbound (remote ip "localhost:{port}"))')
        lines.append(f"(allow network-outbound (literal {_q(_real(spec.runtime_dir / 'ctl.sock'))}))")
        lines.append("(allow network-outbound (remote unix-socket))")
    return "\n".join(lines) + "\n"


class SeatbeltSandbox(SandboxAdapter):
    name = "seatbelt"
    enforces_fs = True
    overlays_shells = False
    isolates_network = True
    enforces_protected = True

    def available(self) -> tuple[bool, str]:
        if sys.platform != "darwin":
            return False, "Seatbelt is macOS-only"
        if not shutil.which("sandbox-exec"):
            return False, "sandbox-exec not found (it ships with macOS at /usr/bin/sandbox-exec)"
        return True, "macOS Seatbelt (sandbox-exec) available"

    def wrap(self, argv: list[str], spec: SandboxSpec) -> list[str]:
        profile = spec.runtime_dir / "seatbelt.sb"
        profile.write_text(build_profile(spec))
        return ["sandbox-exec", "-f", str(profile), *argv]
