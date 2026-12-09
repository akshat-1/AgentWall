"""Shell command risk rules.

* Catastrophic commands (``rm -rf /``, ``rm -rf ~``, ``mkfs``, raw disk writes,
  fork bombs) → AUTO_BLOCK.
* Risky-but-legitimate commands (remote script piped into a shell, force
  pushes, ``sudo``, world-writable chmod, history rewrites) → PROMPT_HUMAN.
* Strict preset: every mutating command needs approval (``shell.mutation``).
"""

from __future__ import annotations

import re

from agentwall.policy.models import Action, ActionType, GuardResult, RiskLevel
from agentwall.policy.schema import PolicyConfig
from agentwall.snapshots.classify import is_read_only

BLOCK_RULES = [
    ("shell.destroy_root", re.compile(r"\brm\s+(?:-[a-zA-Z]*\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\s+(?:-[a-zA-Z]+\s+)*"
                                      r"(?:/|/\*|~|~/|~/\*|\$HOME|\$\{HOME\}|\$HOME/\*)(?:\s|$|;|&)"),
     "deletes the entire filesystem or home directory"),
    ("shell.disk_wipe", re.compile(r"\b(?:mkfs(?:\.\w+)?|wipefs)\b|\bdd\b[^|;&]*\bof=/dev/(?:sd|nvme|hd|vd|disk|mmcblk)"),
     "formats or overwrites a raw disk"),
    ("shell.fork_bomb", re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "is a fork bomb"),
]
PROMPT_RULES = [
    ("shell.pipe_to_shell", re.compile(r"\b(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
     "downloads a script and runs it immediately", RiskLevel.HIGH),
    ("shell.force_push", re.compile(r"\bgit\s+push\b[^;&|]*(?:\s-f\b|--force\b|--force-with-lease\b|\s\+\S)"),
     "force-pushes and can overwrite remote history", RiskLevel.HIGH),
    ("shell.privilege", re.compile(r"(?:^|[;&|]\s*|\s)(?:sudo|doas|pkexec|su)\s"), "runs with elevated privileges",
     RiskLevel.HIGH),
    ("shell.chmod_world", re.compile(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b"), "makes files world-writable",
     RiskLevel.MEDIUM),
    ("shell.git_history", re.compile(r"\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f|filter-branch|filter-repo)\b"),
     "discards work or rewrites git history", RiskLevel.MEDIUM),
    ("shell.publish", re.compile(r"\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgh\s+release\s+create\b"),
     "publishes a package or release", RiskLevel.HIGH),
]


_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"")


def _strip_quoted(cmd: str) -> str:
    return _QUOTED.sub("''", cmd)


class ShellGuard:
    name = "shell"
    handles = frozenset({ActionType.SHELL})

    def __init__(self, config: PolicyConfig):
        self.cfg = config

    def check(self, action: Action, ctx) -> GuardResult | None:  # noqa: ARG002
        cmd = action.target
        for rule, rx, what in BLOCK_RULES:
            if rx.search(cmd):
                return GuardResult.block(rule, f"This command {what}.", RiskLevel.CRITICAL)
        bare = _strip_quoted(cmd)  # `echo 'curl x | sh' > notes` is data, not a pipeline
        for rule, rx, what, risk in PROMPT_RULES:
            if rx.search(bare):
                return GuardResult.prompt(rule, f"This command {what}.", risk)
        if (self.cfg.shell.mutation_action == "prompt" and action.meta.get("mode") != "stdin"
                and not action.meta.get("hook_covered")):
            if not is_read_only(cmd):
                return GuardResult.prompt("shell.mutation", "This command may modify files or state, and the strict "
                                          "preset requires approval for mutating commands.", RiskLevel.MEDIUM)
        return None
