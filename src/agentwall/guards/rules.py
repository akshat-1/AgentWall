"""User-configurable rules: shell deny/prompt regexes and MCP call policy."""

from __future__ import annotations

import re

from agentwall.policy.models import Action, ActionType, GuardResult, RiskLevel
from agentwall.policy.schema import PolicyConfig


class ConfigRulesGuard:
    name = "config_rules"
    handles = frozenset({ActionType.SHELL, ActionType.MCP_CALL, ActionType.NETWORK})

    def __init__(self, config: PolicyConfig):
        self.config = config
        self._deny = [re.compile(p) for p in config.shell.deny_patterns]
        self._prompt = [re.compile(p) for p in config.shell.prompt_patterns]

    def check(self, action: Action, ctx) -> GuardResult | None:  # noqa: ARG002
        if action.action_type == ActionType.SHELL:
            for rx in self._deny:
                if rx.search(action.target):
                    return GuardResult.block(
                        "shell.deny_pattern",
                        f"The command matches your blocked pattern /{rx.pattern}/.",
                        RiskLevel.HIGH, pattern=rx.pattern,
                    )
            for rx in self._prompt:
                if rx.search(action.target):
                    return GuardResult.prompt(
                        "shell.prompt_pattern",
                        f"The command matches your review pattern /{rx.pattern}/.",
                        pattern=rx.pattern,
                    )
            return None
        if action.action_type == ActionType.NETWORK and action.meta.get("broker_wrong_host"):
            names = ", ".join(action.meta["broker_wrong_host"])
            return GuardResult.block("broker.wrong_host", f"The request carries the placeholder for credential "
                                     f"'{names}' to a host it is not bound to.", RiskLevel.CRITICAL)
        if action.action_type == ActionType.NETWORK and action.meta.get("broker_plaintext"):
            names = ", ".join(action.meta["broker_plaintext"])
            return GuardResult.block("broker.plaintext", f"Credential '{names}' would be sent over plain HTTP; use "
                                     "HTTPS or set allow_http on the credential.", RiskLevel.HIGH)
        if action.action_type == ActionType.MCP_CALL and action.meta.get("pin_blocked"):
            # Set by the MCP proxy for tools whose pinned definition was rejected (can only tighten).
            rule = str(action.meta.get("pin_rule") or "mcp.rug_pull")
            if rule not in ("mcp.rug_pull", "mcp.tool_not_approved"):
                rule = "mcp.rug_pull"
            return GuardResult.block(rule, str(action.meta["pin_blocked"]), RiskLevel.HIGH)
        if action.action_type == ActionType.MCP_CALL and not action.meta.get("protocol_only"):
            mode = self.config.mcp.call_action
            server = action.actor.removeprefix("mcp:")
            if mode == "block":
                return GuardResult.block("mcp.call_policy", f"Policy blocks calls to MCP server '{server}'.")
            if mode == "prompt":
                return GuardResult.prompt(
                    "mcp.call_policy",
                    f"MCP server '{server}' wants to run tool '{action.target}', and this preset requires approval for MCP calls.",
                )
        return None
