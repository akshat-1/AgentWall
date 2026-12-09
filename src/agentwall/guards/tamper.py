"""Protected-path tamper monitor for sandboxes that cannot make them read-only.

bubblewrap and Seatbelt mount ``.git/hooks``, ``.git/config``, ``.github/workflows``
and AgentWall's own files read-only. Landlock cannot (rights on a directory are
inherited by everything beneath it, so a writable workspace means writable
``.git/hooks``), and ``--sandbox none`` enforces nothing. For those, this monitor
keeps a baseline of the protected paths, re-checks them on every intercepted
action and at teardown, and restores them:

* new files are moved to a quarantine directory (evidence), changed or deleted
  files are restored byte-for-byte;
* ``.git/config`` is only restored when a **command-executing or traffic-
  redirecting key** was added or changed (``core.fsmonitor``, ``core.hooksPath``,
  ``alias.x = !cmd``, ``url.*.insteadOf``, filters, credential helpers …), so
  ordinary ``git remote add`` / branch tracking keeps working;
* ``*.sample`` hooks are ignored (git never runs them).

The fast path is a stat() of a handful of entries.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_CONTENT = 2 * 1024 * 1024
GIT_CONFIG = ".git/config"

_DANGEROUS = re.compile(
    r"^(core\.(fsmonitor|hookspath|sshcommand|editor|pager|askpass|gitproxy|worktree|alternaterefscommand)"
    r"|sequence\.editor|diff\.external|diff\..+\.(textconv|command)|(diff|merge)tool\..+\.(cmd|path)"
    r"|merge\..+\.driver|filter\..+\.(clean|smudge|process)|credential(\..+)?\.helper|gpg(\..+)?\.program"
    r"|uploadpack\.packobjectshook|include\.path|includeif\..+\.path|url\..+\.(insteadof|pushinsteadof)"
    r"|remote\..+\.(receivepack|uploadpack|proxy|vcs)|protocol(\..+)?\.allow|http(\..+)?\.(proxy|sslverify)"
    r"|pager\..+|web\.browser|browser\..+\.(cmd|path)|man\.viewer|man\..+\.(cmd|path)|core\.sshcommand)$")


def dangerous_git_keys(entries: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Keys of a parsed git config that can run commands or redirect traffic."""
    out: dict[str, list[str]] = {}
    remotes = {}
    for k, v in entries:
        kl = k.lower()
        if kl.startswith("remote.") and kl.endswith((".url", ".pushurl")):
            remotes.setdefault(k, []).append(v)
        if _DANGEROUS.match(kl) or (kl.startswith("alias.") and v.lstrip().startswith("!")) or \
                (kl.startswith("submodule.") and kl.endswith(".update") and v.lstrip().startswith("!")):
            out.setdefault(k, []).append(v)
    out["\0remotes"] = [f"{k}={v}" for k, vs in sorted(remotes.items()) for v in vs]
    return out


def parse_git_config(path: Path) -> list[tuple[str, str]] | None:
    """Entries via ``git config --list`` (no includes followed); None if git cannot parse it."""
    try:
        p = subprocess.run(["git", "config", "--file", str(path), "--list", "--null", "--no-includes"],
                           capture_output=True, timeout=10, env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    out = []
    for item in p.stdout.split(b"\0"):
        if not item:
            continue
        k, _, v = item.decode("utf-8", "replace").partition("\n")
        out.append((k, v))
    return out


def config_is_dangerous_change(old: bytes | None, new: bytes, tmpdir: Path) -> tuple[bool, list[str]]:
    """Did ``new`` add/alter keys that execute commands or redirect remotes (vs ``old``)?"""
    tmpdir.mkdir(parents=True, exist_ok=True)
    pn = tmpdir / "new.config"
    pn.write_bytes(new)
    new_e = parse_git_config(pn)
    if new_e is None:
        return True, ["unparseable config"]
    old_e: list[tuple[str, str]] = []
    if old is not None:
        po = tmpdir / "old.config"
        po.write_bytes(old)
        old_e = parse_git_config(po) or []
    a, b = dangerous_git_keys(old_e), dangerous_git_keys(new_e)
    why = [k for k in b if k != "\0remotes" and b[k] != a.get(k)]
    # Changing an *existing* remote's URL redirects the user's next push/fetch; adding a remote is fine.
    old_remotes = {r.split("=", 1)[0]: r for r in a.get("\0remotes", [])}
    for r in b.get("\0remotes", []):
        key = r.split("=", 1)[0]
        if key in old_remotes and old_remotes[key] != r:
            why.append(key)
    return bool(why), why


@dataclass
class Entry:
    kind: str  # file | link
    sig: tuple
    mode: int
    content: bytes | None = None  # files (≤ MAX_CONTENT)
    target: str | None = None  # links


@dataclass
class Change:
    rel: str
    kind: str  # added | modified | deleted
    restored: bool = False
    quarantined: str | None = None
    detail: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"path": self.rel, "change": self.kind, "restored": self.restored,
                "quarantined": self.quarantined, "detail": self.detail}


class ProtectedMonitor:
    def __init__(self, workspace: Path, protected: list[str], quarantine: Path):
        self.ws = Path(workspace)
        self.roots = [p.strip("/") for p in protected if p and not os.path.isabs(p) and ".." not in p.split("/")]
        self.quarantine = Path(quarantine)
        self.base: dict[str, Entry] = {}
        self.approved: set[str] = set()  # paths the user approved writing to (at a prompt)
        self.checks = 0
        self.refresh()

    def approve(self, path: str) -> None:
        """The user approved writing ``path`` (absolute, or relative to the workspace): stop guarding it."""
        p = os.path.normpath(path if os.path.isabs(path) else os.path.join(self.ws, path))
        for root in (str(self.ws), os.path.realpath(self.ws)):
            if p.startswith(root.rstrip("/") + "/"):
                self.approved.add(os.path.relpath(p, root))
                return

    def _is_approved(self, rel: str) -> bool:
        return any(rel == a or rel.startswith(a + "/") for a in self.approved)

    # ---------------------------------------------------------------- scanning
    def _walk(self) -> dict[str, os.stat_result]:
        out: dict[str, os.stat_result] = {}
        for root in self.roots:
            p = self.ws / root
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if os.path.isdir(p) and not os.path.islink(p):
                for dirpath, dirnames, filenames in os.walk(p):
                    dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
                    for n in filenames + [d for d in os.listdir(dirpath) if os.path.islink(os.path.join(dirpath, d))
                                          and d not in filenames]:
                        fp = os.path.join(dirpath, n)
                        rel = os.path.relpath(fp, self.ws)
                        if rel.startswith(".git/hooks/") and n.endswith(".sample"):
                            continue
                        try:
                            out[rel] = os.lstat(fp)
                        except OSError:
                            pass
            else:
                out[root] = st
        return out

    @staticmethod
    def _sig(st: os.stat_result) -> tuple:
        return (st.st_mode, st.st_size, st.st_mtime_ns, st.st_ino)

    def _entry(self, rel: str, st: os.stat_result) -> Entry:
        p = self.ws / rel
        if os.path.islink(p):
            return Entry("link", self._sig(st), st.st_mode, target=os.readlink(p))
        content = None
        if st.st_size <= MAX_CONTENT:
            try:
                content = p.read_bytes()
            except OSError:
                pass
        return Entry("file", self._sig(st), st.st_mode, content=content)

    def refresh(self, only: str | None = None) -> None:
        """(Re)take the baseline: call after AgentWall itself writes a protected file (``only`` that one)."""
        if only is None:
            self.base = {rel: self._entry(rel, st) for rel, st in self._walk().items()}
            return
        rel = only.strip("/")
        try:
            self.base[rel] = self._entry(rel, os.lstat(self.ws / rel))
        except OSError:
            self.base.pop(rel, None)

    # ---------------------------------------------------------------- checking
    def check(self, restore: bool = True) -> list[Change]:
        self.checks += 1
        now = self._walk()
        if {r: self._sig(s) for r, s in now.items()} == {r: e.sig for r, e in self.base.items()}:
            return []
        changes: list[Change] = []
        for rel in sorted(set(now) | set(self.base)):
            old = self.base.get(rel)
            st = now.get(rel)
            if st is not None and old is not None and self._sig(st) == old.sig:
                continue
            cur = self._entry(rel, st) if st is not None else None
            if cur is not None and old is not None and cur.kind == old.kind and cur.content == old.content \
                    and cur.target == old.target and (cur.mode & 0o7777) == (old.mode & 0o7777):
                self.base[rel] = cur  # touched but identical
                continue
            if self._is_approved(rel):
                if cur is None:
                    self.base.pop(rel, None)
                else:
                    self.base[rel] = cur
                continue
            kind = "added" if old is None else "deleted" if cur is None else "modified"
            ch = Change(rel, kind)
            if rel == GIT_CONFIG and cur is not None and cur.kind == "file" and cur.content is not None:
                bad, why = config_is_dangerous_change(old.content if old else None, cur.content,
                                                      self.quarantine / ".cfgcheck")
                if not bad:
                    self.base[rel] = cur  # benign edit (git remote add, branch tracking …)
                    continue
                ch.detail = why
            if restore:
                self._restore(ch, old, cur)
            changes.append(ch)
        return changes

    def _restore(self, ch: Change, old: Entry | None, cur: Entry | None) -> None:
        p = self.ws / ch.rel
        try:
            if cur is not None:  # keep the evidence
                q = self.quarantine / time.strftime("%Y%m%dT%H%M%S") / ch.rel
                q.parent.mkdir(parents=True, exist_ok=True)
                if cur.kind == "link":
                    os.symlink(cur.target or "", q)
                else:
                    shutil.copy2(p, q, follow_symlinks=False)
                    os.chmod(q, 0o600)  # never leave a planted hook executable
                ch.quarantined = str(q)
            if old is None:
                os.unlink(p)
            elif old.kind == "link":
                if os.path.lexists(p):
                    os.unlink(p)
                os.symlink(old.target or "", p)
            elif old.content is not None:
                p.parent.mkdir(parents=True, exist_ok=True)
                if os.path.islink(p):
                    os.unlink(p)
                tmp = p.with_name(f".{p.name}.agentwall-restore")
                tmp.write_bytes(old.content)
                os.chmod(tmp, old.mode & 0o7777)
                os.replace(tmp, p)
            else:
                return  # too large to keep a copy: detected only
            ch.restored = True
            st = os.lstat(p) if os.path.lexists(p) else None
            if st is None:
                self.base.pop(ch.rel, None)
            else:
                self.base[ch.rel] = self._entry(ch.rel, st)
        except OSError as exc:
            ch.detail.append(f"restore failed: {exc}")
