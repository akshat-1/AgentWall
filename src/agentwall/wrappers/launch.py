"""Launch plumbing shared by ``agentwall run`` and standalone ``agentwall mcp wrap``.

Builds, for one wrapped process tree: the scrubbed environment, the egress
proxy + proxy env vars, the shell shim / overlay, the ``SandboxSpec`` and the
final launch command (``_sandbox-init`` inside bwrap).
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from agentwall import paths
from agentwall.policy.engine import EvalContext
from agentwall.policy.schema import PolicyConfig
from agentwall.wrappers.adapters.base import AgentPrep
from agentwall.wrappers.sandbox.base import (DEFAULT_RW_CACHES, HOST_DAEMON_SOCKETS, SandboxAdapter, SandboxSpec,
                                             expand, python_ro_paths, select_backend)
from agentwall.wrappers.shim import write_shim

SHELL_NAMES = ("sh", "bash", "zsh", "dash", "ksh")
SHELL_CANDIDATES = [f"{d}/{n}" for d in ("/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin") for n in SHELL_NAMES]
INTERNAL_ENV = ("AGENTWALL_SOCK", "AGENTWALL_SESSION", "AGENTWALL_SHELL_DEPTH", "AGENTWALL_GRANT",
                "AGENTWALL_ACTOR", "AGENTWALL_FAIL_MODE", "AGENTWALL_PRESET", "AGENTWALL_EGRESS",
                "AGENTWALL_WRAPPED_MCP", "AGENTWALL_UNSAFE_TEST_RESOLVE")
BRIDGE_PORT = 18080


class LaunchError(RuntimeError):
    pass


@dataclass
class Launch:
    argv: list[str]
    env: dict[str, str]
    preexec: Callable[[], None] | None
    sandbox: SandboxAdapter
    spec: SandboxSpec
    net_mode: str
    egress: Any = None
    scrubbed: list[str] = field(default_factory=list)


def choose_sandbox(name: str | None, cfg: PolicyConfig, say: Callable[[str], None] = lambda m: None) -> SandboxAdapter:
    sandbox = select_backend(name or cfg.sandbox.backend)
    ok, why = sandbox.available()
    if not ok and sandbox.name != "none":
        if cfg.sandbox.required:
            raise LaunchError(f"sandbox backend '{sandbox.name}' unavailable: {why}")
        say(f"sandbox '{sandbox.name}' unavailable ({why}); continuing without OS isolation")
        sandbox = select_backend("none")
    if cfg.sandbox.required and sandbox.name == "none" and name != "none":
        raise LaunchError(
            "this preset requires OS isolation but no sandbox backend is available. Run `agentwall doctor` for "
            "remediation, or pass --sandbox none to accept wrapper-level enforcement only."
        )
    return sandbox


def build_env(base: dict[str, str], cfg: PolicyConfig, prep: AgentPrep, ctx: EvalContext, sock: str,
              session_id: str) -> tuple[dict[str, str], list[str]]:
    from agentwall.guards.secrets import scrub_environment

    env = {k: v for k, v in base.items() if k not in INTERNAL_ENV}
    kept, secrets = scrub_environment(env, cfg, extra_allow=prep.env_allow)
    ctx.known_secrets.update(secrets)
    removed = sorted(set(env) - set(kept))
    kept.update({
        "AGENTWALL_SOCK": sock,
        "AGENTWALL_SESSION": session_id,
        "AGENTWALL_FAIL_MODE": cfg.fail_mode,
        "AGENTWALL_PRESET": cfg.preset,
    })
    kept.update(prep.env)
    return kept, removed


def proxy_env(port: int) -> dict[str, str]:
    url = f"http://127.0.0.1:{port}"
    env = {k: url for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
    env.update({"NO_PROXY": "", "no_proxy": "", "NODE_USE_ENV_PROXY": "1", "AGENTWALL_EGRESS": url})
    return env


def shell_layout(rt: Path, sandbox: SandboxAdapter) -> tuple[dict[str, str], dict[str, str], list[str]]:
    real_map: dict[str, str] = {}
    overlays: dict[str, str] = {}
    if sandbox.overlays_shells:
        real_dir = rt / "real"
        real_dir.mkdir(exist_ok=True)
        for cand in SHELL_CANDIDATES:
            if not os.path.exists(cand):
                continue
            real = os.path.realpath(cand)
            if real not in overlays:
                copy = real_dir / os.path.basename(real)
                copy.touch()
                os.chmod(copy, 0o755)
                overlays[real] = str(copy)
            real_map.setdefault(os.path.basename(cand), overlays[real])
            real_map.setdefault(os.path.basename(real), overlays[real])
    else:
        for n in SHELL_NAMES:
            p = shutil.which(n)
            if p:
                real_map[n] = p
    if "bash" not in real_map and "sh" in real_map:
        real_map["bash"] = real_map["sh"]
    return real_map, overlays, sorted(real_map)


def sandbox_spec(cfg: PolicyConfig, workspace: Path, rt: Path, prep: AgentPrep, launcher: Path,
                 overlays: dict[str, str], net_mode: str, bridge_port: int, proxy_sock: Path | None,
                 cwd: Path | None = None) -> SandboxSpec:
    home = Path.home()
    rw = [expand(p, home) for p in [*DEFAULT_RW_CACHES, *cfg.filesystem.write_allow, *cfg.sandbox.extra_rw,
                                     *prep.rw_paths]]
    ro = [*python_ro_paths(), *(expand(p, home) for p in [*cfg.sandbox.extra_ro, *prep.ro_paths])]
    if prep.argv and os.path.isabs(prep.argv[0]):
        ro.append(Path(prep.argv[0]).resolve().parent)
        ro.append(Path(os.path.dirname(prep.argv[0])))
    allow = {str(expand(a, home)) for a in cfg.filesystem.read_allow}
    deny = [d for d in (expand(p, home) for p in cfg.filesystem.read_deny if p) if str(d) not in allow]
    deny += [paths.state_dir(), paths.config_dir()]  # never expose audit DB, snapshots, global policy
    protected = [workspace / p for p in cfg.filesystem.protected_write if p not in cfg.filesystem.monitor_only]
    local_ports = []
    for entry in cfg.network.allow_local:
        try:
            local_ports.append(int(str(entry).rsplit(":", 1)[-1]))
        except ValueError:
            pass
    return SandboxSpec(
        workspace=workspace, runtime_dir=rt, cwd=cwd or Path(os.getcwd()), enforce=cfg.enforce, rw_paths=rw,
        ro_paths=ro, deny_read=deny, protected=protected, hide_home=cfg.sandbox.hide_home, shim_launcher=launcher,
        shell_overlays=overlays, network=net_mode, proxy_socket=proxy_sock, bridge_port=bridge_port,
        local_ports=local_ports, home=home, private_tmp=not cfg.sandbox.share_tmp,
        mask_sockets=_masked_sockets(cfg, home),
    )


def _masked_sockets(cfg: PolicyConfig, home: Path) -> list[Path]:
    allowed = {os.path.realpath(expand(p, home)) for p in cfg.sandbox.allow_sockets}
    return [Path(s) for s in HOST_DAEMON_SOCKETS if os.path.realpath(s) not in allowed]


async def build_launch(core, ctx: EvalContext, cfg: PolicyConfig, workspace: Path, rt: Path, sock: str,
                       session_id: str, prep: AgentPrep, sandbox: SandboxAdapter, base_env: dict[str, str],
                       resolver: dict | None = None, actor: str = "agent", broker=None) -> Launch:
    env, removed = build_env(base_env, cfg, prep, ctx, sock, session_id)
    if broker is not None:
        env.update(broker.env())  # placeholders + CA bundle (after scrubbing: they replace any real value)
    # The engine was built before known secrets were collected: rebuild its guards now.
    core.engine.guards = _rebuild_guards(core, ctx)

    net_mode, bridge_port, proxy_sock, egress = "host", 0, None, None
    if cfg.network.enabled and cfg.enforce:
        from agentwall.wrappers.egress_proxy import EgressProxy

        egress = EgressProxy(core, ctx, resolver=resolver, actor=actor, broker=broker)
        proxy_sock = rt / "egress.sock"
        isolated = sandbox.name == "bwrap"
        await egress.start(unix_path=str(proxy_sock), tcp=not isolated)
        if isolated:
            net_mode, bridge_port = "proxy", BRIDGE_PORT
        else:
            net_mode, bridge_port = ("proxy" if sandbox.isolates_network else "host"), egress.tcp_port
        env.update(proxy_env(bridge_port))

    real_map, overlays, names = shell_layout(rt, sandbox)
    launcher = write_shim(rt / "bin", sock, session_id, cfg.fail_mode, real_map,
                          float(cfg.approvals.timeout_s) + 60.0, names)
    if not sandbox.overlays_shells:
        env["PATH"] = f"{rt / 'bin'}{os.pathsep}{env.get('PATH', '')}"
    shell_base = os.path.basename(env.get("SHELL", "") or "bash")
    if not sandbox.overlays_shells or shell_base not in names:
        env["SHELL"] = str(rt / "bin" / (shell_base if shell_base in names else "bash"))

    spec = sandbox_spec(cfg, workspace, rt, prep, launcher, overlays, net_mode, bridge_port, proxy_sock)
    cmd = list(prep.argv)
    if sandbox.name == "bwrap":
        init = [sys.executable, "-m", "agentwall", "_sandbox-init"]
        if net_mode == "proxy":
            init += ["--proxy-sock", str(proxy_sock), "--port", str(bridge_port),
                     *sum((["--local", str(p)] for p in spec.local_ports), [])]
        cmd = [*init, "--", *cmd]
    return Launch(argv=sandbox.wrap(cmd, spec), env=env, preexec=sandbox.preexec(spec), sandbox=sandbox,
                  spec=spec, net_mode=net_mode, egress=egress, scrubbed=removed)


def _rebuild_guards(core, ctx):
    from agentwall.guards import default_guards

    return default_guards(ctx)


async def prepare_standalone_launch(core, ctx, cfg, workspace, session_id, command, env, sandbox_name,
                                    env_allow: list[str] | None = None, name: str = "mcp"):
    """Sandbox + egress + shim for a standalone ``mcp wrap`` server. Returns (argv, env, preexec, cleanup, note)."""
    from agentwall.session import serve_control

    if not cfg.enforce and sandbox_name is None:
        sandbox_name = "none"  # audit: observe only
    sandbox = choose_sandbox(sandbox_name, cfg)
    rt = paths.ensure_private_dir(paths.ensure_private_dir(paths.runtime_dir()) / session_id)
    sock = str(rt / "ctl.sock")
    server = await serve_control(core, sock)
    exe = shutil.which(command[0]) or command[0]
    prep = AgentPrep(argv=[exe, *command[1:]], env={"AGENTWALL_ACTOR": f"mcp:{name}"},
                     env_allow=list(env_allow or []))
    from agentwall.wrappers.egress_proxy import resolver_from_env

    launch = await build_launch(core, ctx, cfg, workspace, rt, sock, session_id, prep, sandbox, env,
                                resolver=resolver_from_env(os.environ.get("AGENTWALL_UNSAFE_TEST_RESOLVE")),
                                actor=f"mcp:{name}")

    async def cleanup() -> None:
        if launch.egress is not None:
            await launch.egress.close()
        server.close()
        shutil.rmtree(rt, ignore_errors=True)

    note = f"sandbox={sandbox.name} network={launch.net_mode} scrubbed_env={len(launch.scrubbed)}"
    return launch.argv, launch.env, launch.preexec, cleanup, note
