"""Linux bubblewrap adapter (user namespaces, no root required).

Enforce mode builds this mount stack (later entries shadow earlier ones):

  --ro-bind / /                      whole host visible read-only
  --tmpfs $HOME                      (strict: hide_home) + ro re-binds of needed paths
  --bind /tmp, /var/tmp              scratch
  --tmpfs $XDG_RUNTIME_DIR           hide host agent sockets (ssh-agent, keyring, dbus)
  --bind <workspace> + rw caches     writable areas
  --tmpfs/--ro-bind /dev/null        read-deny paths (~/.ssh, ~/.aws, browser stores, …)
  --ro-bind <protected>              .git/hooks, .git/config, .github/workflows, .agentwall*
  --ro-bind <runtime_dir>            shims & control socket, tamper-proof
  --ro-bind shim → /usr/bin/bash …   shell overlay (real shells under <runtime_dir>/real)
  --unshare-net                      (proxy mode) only the egress bridge can reach out

Audit mode uses ``--bind / /`` (nothing denied) but keeps the shell overlay so
every shell invocation is still observed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from agentwall.wrappers.sandbox.base import SandboxAdapter, SandboxSpec

_AVAILABLE: tuple[bool, str] | None = None

REMEDIATION = (
    "Install bubblewrap (Arch: `sudo pacman -S bubblewrap`, Debian/Ubuntu: `sudo apt install bubblewrap`, "
    "Fedora: `sudo dnf install bubblewrap`) and allow unprivileged user namespaces "
    "(`sudo sysctl kernel.unprivileged_userns_clone=1`; Ubuntu 24.04+: "
    "`sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`)."
)


def bwrap_binary() -> str | None:
    override = os.environ.get("AGENTWALL_BWRAP")
    if override is not None:
        return override if os.path.isfile(override) and os.access(override, os.X_OK) else None
    return shutil.which("bwrap")


class BwrapSandbox(SandboxAdapter):
    name = "bwrap"
    enforces_fs = True
    overlays_shells = True
    isolates_network = True
    enforces_protected = True

    def available(self) -> tuple[bool, str]:
        global _AVAILABLE
        binary = bwrap_binary()
        if not binary:
            return False, "bwrap not found. " + REMEDIATION
        if _AVAILABLE is not None and os.environ.get("AGENTWALL_BWRAP") is None:
            return _AVAILABLE
        try:
            proc = subprocess.run(
                [binary, "--ro-bind", "/", "/", "--dev", "/dev", "--unshare-pid", "--unshare-net", "true"],
                capture_output=True, text=True, timeout=10,
            )
            ok = proc.returncode == 0
            msg = "bubblewrap user-namespace sandbox works" if ok else (
                f"bwrap failed: {proc.stderr.strip()[:200]}. " + REMEDIATION
            )
        except (OSError, subprocess.SubprocessError) as exc:
            ok, msg = False, f"bwrap failed to start ({exc}). " + REMEDIATION
        result = (ok, msg)
        if os.environ.get("AGENTWALL_BWRAP") is None:
            _AVAILABLE = result
        return result

    def wrap(self, argv: list[str], spec: SandboxSpec) -> list[str]:
        binary = bwrap_binary() or "bwrap"
        a: list[str] = [binary, "--die-with-parent", "--unshare-pid"]
        home = str(spec.home)

        def exists(p: Path | str) -> bool:
            return os.path.lexists(str(p))

        if spec.enforce:
            a += ["--ro-bind", "/", "/"]
        else:
            a += ["--bind", "/", "/"]
        a += ["--dev-bind", "/dev", "/dev", "--proc", "/proc"]

        if spec.enforce:
            for t in ("/tmp", "/var/tmp"):
                if os.path.isdir(t):
                    a += ["--tmpfs", t] if spec.private_tmp else ["--bind", t, t]
            xdg = os.environ.get("XDG_RUNTIME_DIR")
            if xdg and os.path.isdir(xdg):
                a += ["--tmpfs", xdg]
            if spec.hide_home:  # after the scratch binds, so a home under /tmp is still hidden
                a += ["--tmpfs", home]
                for p in spec.ro_paths:
                    if str(p).startswith(home + os.sep) and exists(p):
                        a += ["--ro-bind", str(p), str(p)]
            for p in [spec.workspace, *spec.rw_paths]:
                if exists(p):
                    a += ["--bind", str(p), str(p)]
            for p in spec.deny_read:
                if not exists(p):
                    continue
                if os.path.isdir(p) and not os.path.islink(p):
                    a += ["--tmpfs", str(p), "--remount-ro", str(p)]
                else:
                    a += ["--ro-bind", "/dev/null", str(p)]
            for p in spec.protected:
                if exists(p):
                    a += ["--ro-bind", str(p), str(p)]

        # Runtime dir (shims, real-shell copies, control + proxy sockets) is always read-only.
        a += ["--ro-bind", str(spec.runtime_dir), str(spec.runtime_dir)]

        if spec.shim_launcher is not None:
            for host_real, copy_path in spec.shell_overlays.items():
                a += ["--ro-bind", host_real, copy_path]
            for host_real in spec.shell_overlays:
                a += ["--ro-bind", str(spec.shim_launcher), host_real]

        if spec.enforce:  # last, so no later bind can re-expose a masked socket
            seen = set()
            for p in spec.mask_sockets:
                real = os.path.realpath(p)
                if real in seen or not os.path.exists(real):
                    continue
                seen.add(real)
                a += ["--ro-bind", "/dev/null", real]

        if spec.network == "proxy":
            a += ["--unshare-net"]

        a += ["--chdir", str(spec.cwd), "--"]
        return a + list(argv)
