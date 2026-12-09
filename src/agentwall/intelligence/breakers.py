"""Runaway & loop circuit breakers (OPT-05).

Trips (returns a :class:`Trip`) when, within one session:

* the same command fails ``repeat_failures`` times in a row (retry loops),
* more than ``burst_requests`` outbound requests (excluding the agent's own model
  API) happen within ``burst_window_s``,
* more than ``shell_rate`` shells start within ``shell_window_s`` (fork/exec storms),
* the agent's process tree exceeds ``max_processes`` live processes.

The session decides what a trip does: interactive → pause the agent's process
tree and ask; non-interactive → halt the session with a summary.
"""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from agentwall.policy.models import Action, ActionType


@dataclass
class Trip:
    rule_id: str
    summary: str
    detail: dict[str, Any] = field(default_factory=dict)


def _norm(cmd: str) -> str:
    return re.sub(r"\s+", " ", cmd.strip())[:2000]


class CircuitBreakers:
    def __init__(self, config, agent_hosts: list[str] | None = None, agent_local: list[str] | None = None,
                 clock=time.monotonic):
        self.cfg = config.breakers
        self.agent_hosts = list(agent_hosts or [])
        self.agent_local = list(agent_local or [])
        self.clock = clock
        self._fail_cmd: str | None = None
        self._fail_count = 0
        self._fail_codes: list[int] = []
        self._net: deque[float] = deque()
        self._shells: deque[float] = deque()
        self.disabled: set[str] = set()  # breakers the user chose to ignore for this session
        self.trips: list[Trip] = []

    def _on(self, rule: str) -> bool:
        return self.cfg.enabled and rule not in self.disabled

    @staticmethod
    def _window(q: deque, now: float, span: float) -> int:
        while q and now - q[0] > span:
            q.popleft()
        return len(q)

    def _trip(self, trip: Trip) -> Trip:
        self.trips.append(trip)
        return trip

    # ------------------------------------------------------------ events
    def on_evaluate(self, action: Action) -> Trip | None:
        now = self.clock()
        if action.action_type == ActionType.SHELL and self._on("breaker.shell_storm"):
            self._shells.append(now)
            n = self._window(self._shells, now, self.cfg.shell_window_s)
            if n > self.cfg.shell_rate:
                self._shells.clear()
                return self._trip(Trip("breaker.shell_storm",
                                       f"{n} shells started within {self.cfg.shell_window_s:g}s: the agent may be "
                                       "stuck in a loop or spawning processes out of control.", {"count": n}))
        if action.action_type == ActionType.NETWORK and self._on("breaker.request_burst"):
            from agentwall.guards.network import is_agent_endpoint

            if not is_agent_endpoint(action.target, self.agent_hosts, self.agent_local):
                self._net.append(now)
                n = self._window(self._net, now, self.cfg.burst_window_s)
                if n > self.cfg.burst_requests:
                    self._net.clear()
                    return self._trip(Trip("breaker.request_burst",
                                           f"{n} outbound requests within {self.cfg.burst_window_s:g}s "
                                           f"(latest: {action.target[:100]}).", {"count": n}))
        return None

    def on_complete(self, action: Action, exit_code: int | None) -> Trip | None:
        if action.action_type != ActionType.SHELL or exit_code is None or not self._on("breaker.repeat_failure"):
            return None
        if int(action.meta.get("depth") or 0) > 0:
            return None  # count the outer command only
        cmd = _norm(action.target)
        if exit_code == 0:
            if cmd == self._fail_cmd:
                self._fail_cmd, self._fail_count, self._fail_codes = None, 0, []
            return None
        if cmd == self._fail_cmd:
            self._fail_count += 1
            self._fail_codes.append(exit_code)
        else:
            self._fail_cmd, self._fail_count, self._fail_codes = cmd, 1, [exit_code]
        if self._fail_count >= self.cfg.repeat_failures:
            n, codes = self._fail_count, self._fail_codes[-5:]
            self._fail_cmd, self._fail_count, self._fail_codes = None, 0, []
            return self._trip(Trip("breaker.repeat_failure",
                                   f"The same command failed {n} times in a row (exit codes {codes}): "
                                   f"`{cmd[:120]}`. The agent appears to be stuck retrying.",
                                   {"command": cmd[:500], "failures": n, "exit_codes": codes}))
        return None

    def on_processes(self, count: int) -> Trip | None:
        if self._on("breaker.process_count") and count > self.cfg.max_processes:
            return self._trip(Trip("breaker.process_count",
                                   f"The agent's process tree has {count} live processes "
                                   f"(limit {self.cfg.max_processes}).", {"count": count}))
        return None
