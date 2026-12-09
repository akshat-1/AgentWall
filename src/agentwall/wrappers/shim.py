"""Shell shim installation: stands in for sh/bash/zsh inside a wrapped session.

Two implementations, same behaviour and wire format:

* **native** (``native/shim.c``): compiled once with the system C compiler and
  cached under the state dir; ~1 ms start-up. Session config is appended to
  the per-session copy as a trailer (read via ``/proc/self/exe``), with a
  ``shim.conf`` side file as fallback (macOS).
* **python** (``shim_rt.py``): lean fallback when no compiler is available;
  ``python -IS`` launcher with the session config baked in.

Either way the config lives in the read-only session runtime dir, so the agent
cannot redirect the shim by editing environment variables. Force one with
``AGENTWALL_SHIM=native|python``.

Flow: parse argv → ``evaluate`` → on allow spawn the real shell as a child
(scrubbed env, depth+1, default signal dispositions) → forward signals →
``complete`` with the exit code → exit with the child's status.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from agentwall.wrappers.shim_rt import parse_shell_argv, run

__all__ = ["parse_shell_argv", "run", "native_binary", "write_shim"]

NATIVE_SRC = Path(__file__).parent / "native" / "shim.c"
MAGIC = b"AWSHIM01"

LAUNCHER_TEMPLATE = """#!{python} -IS
import sys
sys.path.insert(0, {pkg_parent!r})
from agentwall.wrappers.shim_rt import run
sys.exit(run({sock!r}, {session!r}, {fail_mode!r}, {real_map!r}, {timeout!r}))
"""


def _compiler() -> str | None:
    for cc in (os.environ.get("CC"), "cc", "gcc", "clang"):
        if cc and shutil.which(cc):
            return shutil.which(cc)
    return None


def native_binary() -> Path | None:
    """Path of the cached native shim, building it if needed; ``None`` if unavailable."""
    if os.environ.get("AGENTWALL_SHIM") == "python":
        return None
    from agentwall import paths

    try:
        src = NATIVE_SRC.read_bytes()
    except OSError:
        return None
    tag = hashlib.sha256(src + sys.platform.encode() + os.uname().machine.encode()).hexdigest()[:16]
    cache = paths.state_dir() / "cache"
    out = cache / f"shim-{tag}"
    if out.exists():
        return out
    failed = cache / f"shim-{tag}.failed"
    if failed.exists():
        return None
    cc = _compiler()
    if not cc:
        return None
    paths.ensure_private_dir(paths.state_dir())
    cache.mkdir(mode=0o700, exist_ok=True)
    tmp = cache / f".shim-{tag}.{os.getpid()}"
    try:
        p = subprocess.run([cc, "-std=c99", "-O2", "-Wall", "-o", str(tmp), str(NATIVE_SRC)],
                           capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0 or not tmp.exists():
        failed.write_bytes(p.stderr[-4000:])  # don't retry every session; `doctor` reports it
        return None
    os.chmod(tmp, 0o755)
    os.replace(tmp, out)
    return out


def _conf_text(sock: str, session: str, fail_mode: str, real_map: dict[str, str], timeout: float | None) -> str:
    lines = [f"sock={sock}", f"session={session}", f"fail={fail_mode}", f"timeout={timeout or 0}"]
    lines += [f"real.{k}={v}" for k, v in sorted(real_map.items())]
    for line in lines:
        if "\n" in line:
            raise ValueError(f"newline in shim config value: {line!r}")
    return "\n".join(lines) + "\n"


def write_shim(
    bin_dir: Path,
    sock: str,
    session: str,
    fail_mode: str,
    real_map: dict[str, str],
    timeout: float | None,
    names: list[str],
    python: str | None = None,
) -> Path:
    """Write the session launcher plus ``sh``/``bash``/... symlinks into ``bin_dir``."""
    import agentwall

    bin_dir.mkdir(parents=True, exist_ok=True)
    launcher = bin_dir / "agentwall-shim"
    native = None if os.environ.get("AGENTWALL_SHIM") == "python" else native_binary()
    if native is not None:
        conf = _conf_text(sock, session, fail_mode, real_map, timeout).encode()
        data = native.read_bytes()
        if sys.platform == "darwin":
            (bin_dir / "shim.conf").write_bytes(conf)  # appending would break the code signature
        else:
            data += conf + struct.pack("<I", len(conf)) + MAGIC
        launcher.write_bytes(data)
        kind = "native"
    else:
        pkg_parent = str(Path(agentwall.__file__).resolve().parent.parent)
        launcher.write_text(LAUNCHER_TEMPLATE.format(
            python=python or sys.executable, pkg_parent=pkg_parent, sock=sock, session=session,
            fail_mode=fail_mode, real_map=real_map, timeout=timeout,
        ))
        kind = "python"
    os.chmod(launcher, 0o755)
    for n in names:
        link = bin_dir / n
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to("agentwall-shim")
    (bin_dir / "shim.json").write_text(json.dumps({"real_map": real_map, "sock": sock, "kind": kind}))
    return launcher
