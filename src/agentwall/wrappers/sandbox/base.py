"""OS sandbox adapter interface.

Adapters translate one ``SandboxSpec`` (derived from policy) into an
OS-specific launch: a command prefix (bwrap, sandbox-exec) and/or a
``preexec`` hook (Landlock). Core policy code never touches OS primitives.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

DEFAULT_RW_CACHES = [
    "~/.cache",
    "~/.npm",
    "~/.yarn",
    "~/.pnpm-store",
    "~/.cargo/registry",
    "~/.cargo/git",
    "~/go/pkg",
    "~/.m2/repository",
    "~/.gradle/caches",
]


@dataclass
class SandboxSpec:
    workspace: Path
    runtime_dir: Path  # per-session dir (control socket, shims)
    cwd: Path
    enforce: bool = True  # False → observation only (audit preset)
    rw_paths: list[Path] = field(default_factory=list)
    ro_paths: list[Path] = field(default_factory=list)  # must stay visible (python prefix, agentwall pkg, agent homes)
    deny_read: list[Path] = field(default_factory=list)  # hidden entirely
    protected: list[Path] = field(default_factory=list)  # read-only even inside the workspace
    hide_home: bool = False
    shim_launcher: Path | None = None
    shell_overlays: dict[str, str] = field(default_factory=dict)  # host shell realpath -> in-sandbox real copy path
    network: str = "host"  # "host" | "proxy"
    proxy_socket: Path | None = None
    bridge_port: int = 0
    local_ports: list[int] = field(default_factory=list)
    home: Path = field(default_factory=Path.home)
    private_tmp: bool = True  # fresh /tmp + /var/tmp instead of the host's (bwrap)
    mask_sockets: list[Path] = field(default_factory=list)  # host daemon sockets to hide


# Host daemon sockets that hand out more privilege than the sandbox has (connect() works even on
# read-only mounts, so they must be masked explicitly).
HOST_DAEMON_SOCKETS = [
    "/run/docker.sock", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock",
    "/run/libvirt/libvirt-sock", "/var/run/libvirt/libvirt-sock", "/run/snapd.socket", "/run/snapd-snap.socket",
    "/run/buildkit/buildkitd.sock", "/run/k3s/containerd/containerd.sock", "/run/crio/crio.sock",
    "/run/lxd/unix.socket", "/var/snap/lxd/common/lxd/unix.socket", "/run/incus/unix.socket",
    # D-Bus system bus: logind (reboot/poweroff), NetworkManager, systemd units, polkit-mediated actions.
    "/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket",
    "/run/systemd/private", "/run/systemd/io.systemd.ManagedOOM", "/run/systemd/userdb/io.systemd.DynamicUser",
]


class SandboxAdapter:
    name = "base"
    #: does this backend enforce filesystem rules at the OS level?
    enforces_fs = False
    #: does it make protected paths (.git/hooks, .agentwall.yaml …) read-only at the OS level?
    enforces_protected = False
    #: can it overlay /bin/sh etc. with the shim (closes absolute-path bypass)?
    overlays_shells = False
    #: can it cut direct network access (so only the egress proxy works)?
    isolates_network = False

    def available(self) -> tuple[bool, str]:
        return False, "not implemented"

    def wrap(self, argv: list[str], spec: SandboxSpec) -> list[str]:
        return argv

    def preexec(self, spec: SandboxSpec) -> Callable[[], None] | None:
        return None


def expand(p: str | os.PathLike[str], home: Path | None = None) -> Path:
    s = str(p)
    if s.startswith("~"):
        s = str(home or Path.home()) + s[1:]
    return Path(os.path.abspath(s))


def python_ro_paths() -> list[Path]:
    """Paths the in-sandbox shim/bridge need to run this Python + package."""
    import agentwall

    out = {Path(sys.prefix), Path(sys.base_prefix), Path(sys.executable).resolve().parent,
           Path(agentwall.__file__).resolve().parent.parent}
    for p in sys.path:
        if p and os.path.isdir(p) and ("site-packages" in p or "dist-packages" in p):
            out.add(Path(p))
    return sorted(out)


def select_backend(name: str = "auto") -> SandboxAdapter:
    from agentwall.wrappers.sandbox.linux_bwrap import BwrapSandbox
    from agentwall.wrappers.sandbox.linux_landlock import LandlockSandbox
    from agentwall.wrappers.sandbox.macos_seatbelt import SeatbeltSandbox
    from agentwall.wrappers.sandbox.none import NoSandbox

    backends = {"bwrap": BwrapSandbox, "landlock": LandlockSandbox, "seatbelt": SeatbeltSandbox, "none": NoSandbox}
    if name != "auto":
        return backends[name]()
    order = ["seatbelt"] if sys.platform == "darwin" else ["bwrap", "landlock"]
    for n in order:
        b = backends[n]()
        if b.available()[0]:
            return b
    return NoSandbox()


def backend_status() -> list[tuple[str, bool, str]]:
    from agentwall.wrappers.sandbox.linux_bwrap import BwrapSandbox
    from agentwall.wrappers.sandbox.linux_landlock import LandlockSandbox
    from agentwall.wrappers.sandbox.macos_seatbelt import SeatbeltSandbox

    if sys.platform == "darwin":
        classes = [SeatbeltSandbox]
    else:
        classes = [BwrapSandbox, LandlockSandbox]
    out = []
    for cls in classes:
        ok, msg = cls().available()
        out.append((cls.name, ok, msg))
    return out
