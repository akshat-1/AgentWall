"""Standalone ``agentwall mcp wrap`` (no surrounding ``agentwall run`` session).

Loads policy in-process, records its own audit session (kind ``mcp``) and —
in enforcement presets — launches the MCP server inside the OS sandbox with a
scrubbed environment, so MCP servers configured directly in an agent's config
get the same walls as a wrapped agent.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import signal
import time

from agentwall.audit import sessions
from agentwall.audit.schema import now_iso
from agentwall.audit.store import AuditStore, AuditWriter
from agentwall.policy.engine import EvalContext, PolicyEngine
from agentwall.policy.loader import load_policy
from agentwall.session import SessionCore
from agentwall.wrappers import procs
from agentwall.wrappers.mcp_proxy import LocalBackend, McpProxy, StdioTransport


async def standalone_mcp(name: str, command: list[str], env: dict[str, str], preset: str | None = None,
                         sandbox: str | None = None, env_allow: list[str] | None = None) -> int:
    policy = load_policy(None, preset)
    cfg = policy.config
    sid = sessions.new_session_id()
    store = AuditStore()
    writer = AuditWriter(store)
    ctx = EvalContext(config=cfg, workspace=policy.workspace)
    core = SessionCore(sid, policy, ctx, writer, engine=PolicyEngine(ctx))

    launch_cmd = list(command)
    preexec = None
    cleanup = None
    try:
        from agentwall.wrappers.launch import prepare_standalone_launch

        launch_cmd, env, preexec, cleanup, note = await prepare_standalone_launch(
            core, ctx, cfg, policy.workspace, sid, command, env, sandbox, env_allow=env_allow, name=name
        )
    except ImportError:
        note = "no OS sandbox (launch helpers unavailable)"
    from agentwall.guards import install_session_hooks

    install_session_hooks(core)

    sessions.write(sid, {"session_id": sid, "status": "active", "supervisor_pid": os.getpid(),
                         "started_ts": time.time(), "workspace": str(policy.workspace), "preset": cfg.preset,
                         "command": ["mcp", "wrap", name, *command], "mcp_pids": []})
    writer.session(sid, started=now_iso(), preset=cfg.preset, workspace=str(policy.workspace),
                   command=f"mcp wrap --name {name} -- {shlex.join(command)}", kind="mcp", status="active")
    core.lifecycle("start", reason=f"Standalone MCP proxy for '{name}' started.",
                   detail={"server": name, "command": command, "sandbox": note}, actor=f"mcp:{name}")

    transport = StdioTransport(launch_cmd, env=env, preexec=preexec)
    proxy = McpProxy(name, command, transport, LocalBackend(core), fail_mode=cfg.fail_mode)
    loop = asyncio.get_running_loop()
    halted = False

    def halt() -> None:
        nonlocal halted
        halted = True
        core.lifecycle("halt", reason="Emergency halt requested (kill switch).", actor=f"mcp:{name}")
        procs.kill_tree(os.getpid(), emergency=True)

    loop.add_signal_handler(signal.SIGUSR2, halt)
    try:
        rc = await proxy.run()
    finally:
        loop.remove_signal_handler(signal.SIGUSR2)
        if cleanup:
            await cleanup()
    if halted:
        rc = 137
    status = "killed" if halted else "ended"
    core.lifecycle("end", reason=f"MCP proxy {status} (server exit {rc}).", detail=proxy.stats, actor=f"mcp:{name}")
    writer.session(sid, ended=now_iso(), status=status, exit_code=rc)
    writer.close()
    store.close()
    sessions.update(sid, status=status, exit_code=rc, ended_ts=time.time())
    return rc
