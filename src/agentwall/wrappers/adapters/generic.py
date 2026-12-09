"""Generic adapter: any CLI agent. Relies on the shell shim, OS sandbox and egress proxy."""

from __future__ import annotations

from agentwall.wrappers.adapters.base import AgentAdapter, AgentPrep, SessionInfo


class GenericAdapter(AgentAdapter):
    name = "generic"

    def detect(self, argv: list[str]) -> bool:
        return True

    def prepare(self, argv: list[str], session: SessionInfo) -> AgentPrep:
        return AgentPrep(argv=list(argv), notes=["generic adapter: shell shim + OS sandbox + egress proxy"])
