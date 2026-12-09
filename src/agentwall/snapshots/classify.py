"""Classify shell commands as read-only or mutating (best effort, conservative).

Used by the strict preset (approval for mutations) and by snapshots (skip
checkpoints for read-only commands). Anything not recognised as read-only is
treated as mutating.
"""

from __future__ import annotations

import os
import re
import shlex

READ_ONLY = {
    "ls", "ll", "la", "cat", "bat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ag", "ack",
    "wc", "echo", "printf", "pwd", "which", "whereis", "type", "whoami", "id", "env", "printenv", "date", "cal",
    "stat", "file", "du", "df", "tree", "diff", "cmp", "comm", "sort", "uniq", "cut", "tr", "column", "nl", "fold",
    "jq", "yq", "true", "false", "test", "[", "[[", "uname", "hostname", "ps", "pgrep", "realpath", "dirname",
    "basename", "readlink", "man", "help", "xxd", "od", "hexdump", "strings", "md5sum", "sha1sum", "sha256sum",
    "sha512sum", "shasum", "cksum", "nproc", "free", "uptime", "lscpu", "lsblk", "cd", "pushd", "popd", "sleep",
    "seq", "expr", "bc", "awk", "gawk", "sed", "find", "fd", "locate", "tac", "rev", "paste", "join", "look",
    "command", "hash", "set", "export", "unset", "alias", "exit", "return", "wait",
    "read", "local", "declare", "shopt", "trap", "time", "dirs", "history", "getconf", "locale", "tty",
}
GIT_READ = {"status", "log", "diff", "show", "rev-parse", "ls-files", "ls-tree", "blame", "describe", "shortlog",
            "cat-file", "grep", "reflog", "whatchanged", "show-ref", "for-each-ref", "merge-base", "name-rev",
            "rev-list", "count-objects", "version", "help", "check-ignore", "var"}
GIT_READ_WITH_LIST = {"branch", "tag", "remote", "stash", "config", "worktree"}
VERSION_FLAGS = {"--version", "-v", "-V", "--help", "-h", "version"}
_SEP = {";", "&&", "||", "|", "&", "(", ")", "|&", "{", "}", "!", "then", "do", "else", "fi", "done", "if",
        "while", "until", "for", "in", "elif", "esac", "case"}


def _tokens(command: str) -> list[str]:
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return command.split()


def _simple_commands(tokens: list[str]) -> list[list[str]]:
    out: list[list[str]] = []
    cur: list[str] = []
    for t in tokens:
        if t in _SEP:
            if cur:
                out.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        out.append(cur)
    return out


def _redirects_write(tokens: list[str]) -> bool:
    for i, t in enumerate(tokens):
        if t in (">", ">>", ">|", "&>"):
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            if target not in ("/dev/null", "/dev/stdout", "/dev/stderr") and not target.startswith("&"):
                return True
    return False


def is_read_only(command: str) -> bool:
    tokens = _tokens(command)
    if _redirects_write(tokens):
        return False
    if "$(" in command or "`" in command:
        # Command substitution: check the inner commands too (cheap heuristic).
        inner = re.findall(r"\$\(([^()]*)\)|`([^`]*)`", command)
        if any(not is_read_only(a or b) for a, b in inner):
            return False
    for cmd in _simple_commands(tokens):
        while cmd and "=" in cmd[0] and not cmd[0].startswith("="):
            cmd = cmd[1:]
        cmd = [c for c in cmd if not re.fullmatch(r"\d*[<>]+&?\d*|<<<?", c)]
        if not cmd:
            continue
        head = os.path.basename(cmd[0])
        args = cmd[1:]
        if args and args[0] in VERSION_FLAGS and len(args) == 1:
            continue
        if head == "eval":  # runs its arguments: classify them
            if not args or is_read_only(" ".join(args)):
                continue
            return False
        if head in ("source", "."):  # runs a file we have not inspected
            return False
        if head == "git":
            sub = next((a for a in args if not a.startswith("-")), "")
            if sub in GIT_READ:
                continue
            if sub in GIT_READ_WITH_LIST:
                rest = args[args.index(sub) + 1:] if sub in args else []
                if not [a for a in rest if not a.startswith("-") or a in ("-d", "-D", "--delete", "-m", "-M")] \
                        or (sub == "config" and ("--get" in rest or "--list" in rest or "-l" in rest)) \
                        or (sub == "remote" and rest in (["-v"], [])) or (sub == "stash" and rest[:1] == ["list"]):
                    continue
            return False
        if head == "sed" and any(a.startswith("-i") or a.startswith("--in-place") for a in args):
            return False
        if head == "find" and any(a in ("-delete", "-exec", "-execdir", "-ok", "-fprint") for a in args):
            return False
        if head == "sort" and any(a.startswith("-o") for a in args):
            return False
        if head in ("awk", "gawk") and any("system(" in a or "print >" in a for a in args):
            return False
        if head in READ_ONLY:
            continue
        return False
    return True
