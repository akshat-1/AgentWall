"""3-tier decision router: resolves PROMPT_HUMAN verdicts.

Order: session allow-cache → recently approved identical command → human
prompt (one at a time) → non-interactive fallback (``approvals.non_interactive``).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol

from agentwall.approvals.cache import AllowCache, describe_scope
from agentwall.policy.models import Action, Verdict
from agentwall.policy.schema import PolicyConfig


@dataclass
class Resolution:
    allow: bool
    how: str  # session_cache | recent_approval | allow_once | allow_session | user_block | timeout | non_interactive_*
    scope: str | None = None


class Prompter(Protocol):
    def available(self) -> bool: ...

    async def ask(self, action: Action, verdict: Verdict, scope: str, timeout: float) -> str:
        """Return one of: 'once', 'session', 'block', 'timeout'."""
        ...


class ApprovalRouter:
    def __init__(self, config: PolicyConfig, prompter: Prompter | None = None):
        self.config = config
        self.prompter = prompter
        self.cache = AllowCache()
        self._lock = asyncio.Lock()
        self.prompt_count = 0

    async def resolve(self, action: Action, verdict: Verdict) -> Resolution:
        if self.cache.allows(action):
            return Resolution(True, "session_cache", describe_scope(action))
        if self.cache.recent_covers(action):
            return Resolution(True, "recent_approval")
        if self.prompter is None or not self.prompter.available():
            allow = self.config.approvals.non_interactive == "allow"
            return Resolution(allow, "non_interactive_allow" if allow else "non_interactive_block")
        async with self._lock:
            # Re-check: an approval for the same scope may have landed while we waited.
            if self.cache.allows(action):
                return Resolution(True, "session_cache", describe_scope(action))
            scope = describe_scope(action)
            self.prompt_count += 1
            choice = await self.prompter.ask(action, verdict, scope, float(self.config.approvals.timeout_s))
        if choice == "session":
            self.cache.add_session(action)
            self.cache.add_recent(action)
            return Resolution(True, "allow_session", scope)
        if choice == "once":
            self.cache.add_recent(action)
            return Resolution(True, "allow_once")
        if choice == "timeout":
            return Resolution(False, "timeout")
        return Resolution(False, "user_block")
