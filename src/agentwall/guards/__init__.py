"""Guards: deterministic checks run by the policy engine on every action."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from agentwall.policy.engine import EvalContext, Guard
    from agentwall.session import SessionCore


def default_guards(ctx: "EvalContext") -> list["Guard"]:
    from agentwall.guards.filesystem import FilesystemGuard
    from agentwall.guards.network import NetworkGuard
    from agentwall.guards.rules import ConfigRulesGuard
    from agentwall.guards.secrets import SecretsGuard
    from agentwall.guards.shell import ShellGuard

    return [
        ConfigRulesGuard(ctx.config),
        ShellGuard(ctx.config),
        FilesystemGuard(ctx),
        SecretsGuard(ctx.config, ctx.known_secrets, ctx.agent_hosts, ctx.agent_local),
        NetworkGuard(ctx.config, ctx.agent_hosts, ctx.quiet_block_hosts),
    ]


def install_session_hooks(core: "SessionCore") -> None:
    """Attach inbound-content and MCP tools/list hooks to a session."""
    from agentwall.guards.injection import make_inbound_injection_hook
    from agentwall.guards.mcp_pinning import make_tools_hook
    from agentwall.guards.secrets import make_inbound_redactor

    core.inbound_hooks.append(make_inbound_injection_hook(core.config))
    core.inbound_hooks.append(make_inbound_redactor(core.config, core.ctx.known_secrets))
    core.mcp_tools_hook = make_tools_hook(core.config, core.ctx.workspace)
