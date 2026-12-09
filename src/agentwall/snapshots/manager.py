"""Shadow-git checkpoints of the workspace around mutating actions.

One bare-ish shadow repository per workspace lives under
``$STATE/snapshots/<hash>.git``. It is driven exclusively through
``GIT_DIR`` / ``GIT_WORK_TREE`` / ``GIT_INDEX_FILE`` so the user's own
``.git`` (index, refs, hooks, config) is never read or written. Works for
non-git directories too. ``.gitignore`` files are honoured, plus the
configured excludes and a size cap.

Refs: ``refs/agentwall/<session>/<step>/pre`` and ``.../post``. Steps are
numbered per session; ``u<k>`` steps are safety checkpoints taken by undo.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import subprocess
import time
from pathlib import Path

from agentwall import paths
from agentwall.policy.models import Action, ActionType
from agentwall.snapshots.classify import is_read_only

READ_ONLY_TOOL_PREFIXES = ("read", "get", "list", "search", "fetch", "find", "query", "describe", "show", "view")
GIT_CFG = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.autocrlf=false",
           "-c", "gc.auto=0", "-c", "core.quotepath=false", "-c", "core.untrackedCache=false",
           "-c", "commit.gpgsign=false", "-c", "core.safecrlf=false"]


class SnapshotError(RuntimeError):
    pass


def repo_for(workspace: Path) -> Path:
    ws = str(Path(workspace).resolve())
    return paths.snapshots_dir() / f"{hashlib.sha256(ws.encode()).hexdigest()[:16]}.git"


class ShadowRepo:
    """Synchronous git plumbing over the shadow repository."""

    def __init__(self, workspace: Path, excludes: list[str] | None = None, max_file_mb: int = 50):
        self.ws = Path(workspace).resolve()
        self.dir = repo_for(self.ws)
        self.excludes = list(excludes or [])
        self.max_bytes = max_file_mb * 1024 * 1024
        self._big: set[str] = set()

    # ------------------------------------------------------------------ git
    def env(self) -> dict[str, str]:
        base = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        base.update({
            "GIT_DIR": str(self.dir), "GIT_WORK_TREE": str(self.ws), "GIT_INDEX_FILE": str(self.dir / "aw-index"),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "agentwall", "GIT_AUTHOR_EMAIL": "agentwall@localhost",
            "GIT_COMMITTER_NAME": "agentwall", "GIT_COMMITTER_EMAIL": "agentwall@localhost",
            "LC_ALL": "C",
        })
        return base

    def git(self, *args: str, input: bytes | None = None, check: bool = True) -> str:
        p = subprocess.run(["git", *GIT_CFG, *args], cwd=self.ws, env=self.env(), input=input,
                           capture_output=True, timeout=300)
        if check and p.returncode != 0:
            raise SnapshotError(f"git {' '.join(args[:2])} failed: {p.stderr.decode(errors='replace').strip()}")
        return p.stdout.decode(errors="replace")

    def ensure(self) -> None:
        if not (self.dir / "HEAD").exists():
            paths.ensure_private_dir(self.dir.parent)
            subprocess.run(["git", "init", "-q", "--bare", str(self.dir)], check=True, capture_output=True,
                           env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})
            (self.dir / "aw-workspace").write_text(str(self.ws) + "\n")
        self._write_excludes()

    def _write_excludes(self) -> None:
        info = self.dir / "info"
        info.mkdir(exist_ok=True)
        lines = ["# managed by agentwall", *self.excludes, *sorted("/" + b for b in self._big)]
        text = "\n".join(lines) + "\n"
        f = info / "exclude"
        if not f.exists() or f.read_text() != text:
            f.write_text(text)

    def _exclude_large(self) -> None:
        out = self.git("ls-files", "-z", "--others", "--modified", "--exclude-standard")
        new = False
        for rel in filter(None, out.split("\0")):
            try:
                st = os.lstat(self.ws / rel)
            except OSError:
                continue
            if st.st_size > self.max_bytes and rel not in self._big:
                self._big.add(rel)
                new = True
        if new:
            self._write_excludes()
            self.git("rm", "-q", "--cached", "--ignore-unmatch", "--", *self._big, check=False)

    # ------------------------------------------------------------ snapshot
    def snapshot(self, ref: str, message: str) -> str:
        """Record the current workspace state under ``ref``; returns the commit id."""
        self.ensure()
        self._exclude_large()
        self.git("add", "-A", "--ignore-errors", "--", ".", check=False)
        tree = self.git("write-tree").strip()
        self.git("update-ref", "-m", message, ref, tree)  # refs point straight at trees: no commit objects needed
        return tree

    def resolve(self, ref: str) -> str | None:
        out = self.git("rev-parse", "--verify", "-q", ref + "^{tree}", check=False).strip()
        return out or None

    def diff(self, a: str, b: str, stat: bool = False) -> str:
        args = ["diff", "--no-color", "--find-renames"]
        if stat:
            args.append("--stat")
        return self.git(*args, a, b)

    def changed(self, a: str, b: str) -> list[tuple[str, str]]:
        out = self.git("diff", "--name-status", "--no-renames", "-z", a, b)
        parts = out.split("\0")
        return [(parts[i], parts[i + 1]) for i in range(0, len(parts) - 1, 2) if parts[i]]

    def restore(self, target: str, current: str) -> list[tuple[str, str]]:
        """Make the (non-excluded) workspace match ``target``; ``current`` is a fresh snapshot of now."""
        changes = self.changed(current, target)
        for status, rel in changes:
            if status == "D":  # exists now, did not exist at target → remove
                p = self.ws / rel
                try:
                    if p.is_symlink() or p.is_file():
                        p.unlink()
                except OSError as exc:
                    raise SnapshotError(f"cannot remove {rel}: {exc}") from exc
                self._prune_dirs(p.parent)
        self.git("read-tree", target)
        restore = [rel for status, rel in changes if status != "D"]
        if restore:
            for rel in restore:  # a directory may stand where a file must go (or vice versa)
                p = self.ws / rel
                if p.is_dir() and not p.is_symlink():
                    raise SnapshotError(f"cannot restore {rel}: a directory is in the way")
            self.git("checkout-index", "-f", "-z", "--stdin", input="\0".join(restore).encode())
        return changes

    def _prune_dirs(self, d: Path) -> None:
        while d != self.ws and self.ws in d.parents:
            try:
                d.rmdir()
            except OSError:
                return
            d = d.parent

    def refs(self, session_id: str) -> list[str]:
        out = self.git("for-each-ref", "--format=%(refname)", f"refs/agentwall/{session_id}/", check=False)
        return [r for r in out.splitlines() if r]


def _needs_snapshot(action: Action) -> bool:
    t = action.action_type
    if t == ActionType.FILE_WRITE:
        return True
    if t == ActionType.SHELL:
        return not is_read_only(action.target)
    if t == ActionType.MCP_CALL:
        if action.meta.get("protocol_only") or action.meta.get("inbound"):
            return False
        return not action.target.lower().startswith(READ_ONLY_TOOL_PREFIXES)
    return False


class SnapshotManager:
    """Async front-end used by :class:`agentwall.session.SessionCore`."""

    def __init__(self, workspace: Path, cfg):
        self.repo = ShadowRepo(workspace, cfg.snapshots.exclude, cfg.snapshots.max_file_mb)
        self._lock = asyncio.Lock()
        self._step = 0
        self._open_hook_steps: dict[str, float] = {}  # step -> opened (PreToolUse with tool_use_id)
        self._last_ro_hook = -1e9  # when a read-only hook-evaluated shell tool call last started
        self.stats = {"taken": 0, "skipped": 0, "reused": 0, "ms": 0.0}

    async def before(self, action: Action, session_id: str) -> str | None:
        hook_step = bool(action.meta.get("tool_use_id"))
        if not _needs_snapshot(action):
            if hook_step and action.action_type == ActionType.SHELL:
                self._last_ro_hook = time.monotonic()  # its inner shell needs no checkpoint either
            self.stats["skipped"] += 1
            return None
        if not hook_step and action.action_type == ActionType.SHELL:
            if time.monotonic() - self._last_ro_hook < 5 and not self._open_hook_steps:
                self.stats["skipped"] += 1
                return None
            # The agent is executing a tool call its hook already checkpointed (e.g. Claude's Bash tool
            # spawning its shell): share that step; its PostToolUse takes the post snapshot.
            now = time.monotonic()
            for s in [s for s, t in self._open_hook_steps.items() if now - t > 600]:
                del self._open_hook_steps[s]  # hook never completed (e.g. tool denied later)
            live = [s for s, t in self._open_hook_steps.items() if now - t < 30]
            if live:
                self.stats["reused"] += 1
                return live[-1]
        async with self._lock:
            self._step += 1
            step = str(self._step)
            t0 = time.perf_counter()
            await asyncio.to_thread(self.repo.snapshot, f"refs/agentwall/{session_id}/{step}/pre",
                                    f"step {step} pre: {action.action_type.value} {action.target[:200]}")
            self.stats["ms"] += (time.perf_counter() - t0) * 1000
            self.stats["taken"] += 1
            if hook_step:
                self._open_hook_steps[step] = time.monotonic()
        return step

    async def after(self, ref: str, session_id: str, action: Action | None = None) -> None:
        if ref in self._open_hook_steps:
            if action is None or not action.meta.get("tool_use_id"):
                return  # inner shell of a hook step: the hook's own completion snapshots
            del self._open_hook_steps[ref]
        async with self._lock:
            await asyncio.to_thread(self.repo.snapshot, f"refs/agentwall/{session_id}/{ref}/post", f"step {ref} post")
