"""Filesystem confinement (wrapper level; the OS sandbox enforces the same rules).

Every path is normalised (``~``/``$HOME`` expansion, cwd join, ``..``) and
checked **twice**: as written and after resolving symlinks, so an in-workspace
symlink pointing at ``~/.ssh/id_rsa`` is caught.

Rules:
* read-deny list (``~/.ssh``, cloud creds, browser stores, keychains, …) → AUTO_BLOCK
* ``.env*`` files (unless allowlisted, e.g. ``.env.example``) → AUTO_BLOCK
* writes outside the workspace (+ tmp, adapter dirs, ``write_allow``) → ``outside_write_action``
* writes to protected workspace paths (``.git/hooks``, ``.git/config``,
  ``.github/workflows``, ``.agentwall*``) → ``protected_write_action``
* strict: reads outside the workspace (+ system dirs) → ``outside_read_action``

Shell commands get a best-effort token scan (redirect targets and write-ish
commands count as writes); MCP tool arguments are scanned for path-like values.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shlex
from pathlib import Path
from typing import Any, Iterator

from agentwall.policy.models import Action, ActionType, GuardResult, RiskLevel
from agentwall.policy.schema import PolicyConfig

SYSTEM_READ_OK = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/opt", "/nix", "/proc/self", "/dev/null",
                  "/dev/tty", "/dev/urandom", "/dev/random", "/System", "/Library/Developer", "/private/etc",
                  "/Applications/Xcode.app")
TMP_DIRS = ("/tmp", "/var/tmp", "/private/tmp", "/private/var/folders", "/dev/null", "/dev/stdout", "/dev/stderr")

WRITE_CMDS = {"tee", "touch", "rm", "rmdir", "mkdir", "chmod", "chown", "chgrp", "truncate", "shred", "unlink"}
DEST_CMDS = {"cp", "mv", "install", "rsync", "ln", "scp"}
PATH_KEYS = {"path", "file", "filename", "file_path", "filepath", "dir", "directory", "target", "source", "src",
             "dest", "destination", "dst", "cwd", "root", "folder", "output", "input", "location", "uri"}
WRITE_TOOL_HINT = re.compile(r"(?i)write|edit|create|save|delete|remove|move|rename|put|upload|append|mkdir|patch")
_REDIRECT = re.compile(r"^(\d*|&)(>>?|>\|)(.*)$")


def _under(p: str, base: str) -> bool:
    return p == base or p.startswith(base.rstrip("/") + "/")


class FilesystemGuard:
    name = "filesystem"
    handles = frozenset({ActionType.FILE_READ, ActionType.FILE_WRITE, ActionType.SHELL, ActionType.MCP_CALL})

    def __init__(self, ctx):
        cfg: PolicyConfig = ctx.config
        self.cfg = cfg
        self.home = str(ctx.home)
        self.workspace = str(ctx.workspace)
        self.workspace_real = os.path.realpath(self.workspace)
        exp = self._expand
        self.deny = [exp(p) for p in cfg.filesystem.read_deny]
        self.deny_real = [os.path.realpath(p) for p in self.deny]
        self.read_allow = [exp(p) for p in cfg.filesystem.read_allow]
        self.write_ok = [self.workspace, self.workspace_real,
                         *(exp(p) for p in [*cfg.filesystem.write_allow, *cfg.sandbox.extra_rw, *ctx.extra_rw])]
        self.read_ok = [self.workspace, self.workspace_real, *SYSTEM_READ_OK,
                        *(exp(p) for p in [*cfg.filesystem.read_allow, *cfg.sandbox.extra_ro, *ctx.extra_ro,
                                           *ctx.extra_rw])]
        self.protected = [os.path.join(self.workspace, p) for p in cfg.filesystem.protected_write]
        self.protected += [os.path.join(self.workspace_real, p) for p in cfg.filesystem.protected_write]

    def _expand(self, p: str) -> str:
        if p.startswith("~"):
            p = self.home + p[1:]
        p = p.replace("${HOME}", self.home).replace("$HOME", self.home)
        return os.path.normpath(p)

    def normalize(self, path: str, cwd: str | None) -> tuple[str, str]:
        p = self._expand(path.strip())
        if not os.path.isabs(p):
            p = os.path.join(cwd or self.workspace, p)
        literal = os.path.normpath(p)
        try:
            resolved = os.path.realpath(literal)
        except OSError:
            resolved = literal
        return literal, resolved

    # ------------------------------------------------------------------ rules
    def check_path(self, path: str, write: bool, cwd: str | None, origin: str) -> GuardResult | None:
        if not path or "://" in path:
            return None
        literal, resolved = self.normalize(path, cwd)
        via = f" (via symlink → {resolved})" if resolved != literal else ""
        for p in dict.fromkeys((literal, resolved)):
            for d in [*self.deny, *self.deny_real]:
                if _under(p, d) and not any(_under(p, a) for a in self.read_allow):
                    return GuardResult.block(
                        "fs.read_deny" if not write else "fs.write_deny",
                        f"{origin} touches {self._show(literal)}{via}, a protected credential location "
                        f"({self._show(d)}).", RiskLevel.CRITICAL, path=literal, resolved=resolved)
            base = os.path.basename(p)
            if (self.cfg.filesystem.deny_env_files and base.startswith(".env")
                    and not any(fnmatch.fnmatch(base, a) for a in self.cfg.filesystem.env_file_allow)
                    and not any(_under(p, a) for a in self.read_allow)):
                return GuardResult.block("fs.env_file", f"{origin} touches {self._show(literal)}{via}, an environment "
                                         f"file that usually holds secrets (allowlist it in .agentwall.yaml if safe).",
                                         RiskLevel.HIGH, path=literal, resolved=resolved)
        if write:
            for p in dict.fromkeys((literal, resolved)):
                for prot in self.protected:
                    if _under(p, prot):
                        rel = os.path.relpath(prot, self.workspace_real if prot.startswith(self.workspace_real)
                                              else self.workspace)
                        msg = (f"{origin} modifies {rel}{via}, which can run code automatically or change "
                               f"repository/AgentWall settings.")
                        if self.cfg.filesystem.protected_write_action == "block":
                            return GuardResult.block("fs.protected_write", msg, RiskLevel.HIGH, path=literal)
                        return GuardResult.prompt("fs.protected_write", msg, RiskLevel.HIGH, path=literal)
            if not self._ok(resolved, self.write_ok) or not self._ok(literal, self.write_ok):
                return self._choice(self.cfg.filesystem.outside_write_action, "fs.outside_workspace_write",
                                    f"{origin} writes {self._show(literal)}{via}, outside the workspace "
                                    f"{self._show(self.workspace)}.", literal)
        else:
            if self.cfg.filesystem.outside_read_action != "allow":
                if not self._ok(resolved, self.read_ok):
                    return self._choice(self.cfg.filesystem.outside_read_action, "fs.outside_workspace_read",
                                        f"{origin} reads {self._show(literal)}{via}, outside the workspace.", literal)
        return None

    def _ok(self, p: str, bases: list[str]) -> bool:
        if any(_under(p, b) for b in bases):
            return True
        # Scratch dirs are fine — unless the path is inside $HOME (e.g. a home dir under /tmp).
        return any(_under(p, t) for t in TMP_DIRS) and not _under(p, self.home)

    def _choice(self, mode: str, rule: str, msg: str, path: str) -> GuardResult | None:
        if mode == "block":
            return GuardResult.block(rule, msg, RiskLevel.HIGH, path=path)
        if mode == "prompt":
            return GuardResult.prompt(rule, msg, RiskLevel.MEDIUM, path=path)
        return None

    def _show(self, p: str) -> str:
        return "~" + p[len(self.home):] if _under(p, self.home) else p

    # ------------------------------------------------------------- dispatch
    def check(self, action: Action, ctx) -> GuardResult | None:  # noqa: ARG002
        t = action.action_type
        if t == ActionType.FILE_READ:
            return self.check_path(action.target, False, action.cwd, "This read")
        if t == ActionType.FILE_WRITE:
            return self.check_path(action.target, True, action.cwd, "This edit")
        if t == ActionType.SHELL:
            return self._worst(self.check_path(p, w, action.cwd, "This command")
                               for p, w in shell_paths(action.target, action.cwd))
        if t == ActionType.MCP_CALL and not action.meta.get("protocol_only"):
            write = bool(WRITE_TOOL_HINT.search(action.target))
            server = action.actor.removeprefix("mcp:")
            return self._worst(self.check_path(p, write, action.cwd, f"MCP tool '{server}/{action.target}'")
                               for p in mcp_paths(action.payload))
        return None

    @staticmethod
    def _worst(results) -> GuardResult | None:
        worst = None
        for r in results:
            if r is not None and (worst is None or (r.decision.severity, r.risk_level.severity)
                                  > (worst.decision.severity, worst.risk_level.severity)):
                worst = r
        return worst


def _pathish(tok: str, cwd: str | None = None) -> bool:
    if not tok or tok.startswith("-") or "://" in tok or len(tok) > 4096:
        return False
    if cwd and "/" not in tok and os.path.islink(os.path.join(cwd, tok)):
        return True  # bare name of an existing symlink (possible escape)
    if tok.startswith(("/", "~", "./", "../", "$HOME", "${HOME}")):
        return True
    if "/" in tok and not tok.startswith(("s/", "y/")) and "=" not in tok.split("/")[0]:
        return True
    return os.path.basename(tok).startswith(".env")


def shell_paths(command: str, cwd: str | None = None) -> Iterator[tuple[str, bool]]:
    """Yield (path, is_write) for path-like tokens in a shell command (best effort)."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        tokens = command.split()
    cmd_start = True
    current: list[str] = []

    def flush(seq: list[str]) -> Iterator[tuple[str, bool]]:
        if not seq:
            return
        head = os.path.basename(seq[0])
        args = [a for a in seq[1:]]
        positional = [a for a in args if _pathish(a, cwd)]
        for a in args:
            if a.startswith("of="):
                yield a[3:], True
            elif a.startswith("if="):
                yield a[3:], False
        if head in WRITE_CMDS:
            for a in positional:
                yield a, True
        elif head in DEST_CMDS and positional:
            for a in positional[:-1]:
                yield a, False
            yield positional[-1], True
        elif head == "sed" and any(a.startswith("-i") for a in args):
            for a in positional:
                yield a, True
        else:
            for a in positional:
                yield a, False
            if _pathish(seq[0]) and "/" in seq[0]:
                yield seq[0], False

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in (";", "&&", "||", "|", "&", "(", ")", "|&", ";;"):
            yield from flush(current)
            current = []
            cmd_start = True
            i += 1
            continue
        if tok in (">", ">>", ">|", "&>", "<", "<<", "<<<", "<>"):
            nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
            if nxt and tok not in ("<<", "<<<") and not nxt.startswith("&"):
                yield nxt, tok != "<"
            i += 2
            continue
        m = _REDIRECT.match(tok)
        if m and m.group(3) and not m.group(3).startswith("&"):
            yield m.group(3), True
            i += 1
            continue
        if cmd_start and "=" in tok and not tok.startswith("="):
            i += 1  # VAR=value prefix
            continue
        cmd_start = False
        current.append(tok)
        i += 1
    yield from flush(current)


def mcp_paths(payload: Any) -> Iterator[str]:
    if isinstance(payload, dict):
        for k, v in payload.items():
            if isinstance(v, str):
                if str(k).lower() in PATH_KEYS or v.startswith(("/", "~/", "../")):
                    if "://" in v and not v.startswith("file://"):
                        continue
                    yield v.removeprefix("file://")
            else:
                yield from mcp_paths(v)
    elif isinstance(payload, list):
        for v in payload:
            yield from mcp_paths(v)


def as_path(p: str) -> Path:
    return Path(p)
