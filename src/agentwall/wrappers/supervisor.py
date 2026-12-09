"""Session supervisor behind ``agentwall run``.

One asyncio process per session that owns: the control socket (SessionCore),
the agent process group (PTY or inherited stdio), the shell shim / overlay,
the OS sandbox launch, the egress proxy, orphan reaping and teardown.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from agentwall import paths
from agentwall.audit import sessions
from agentwall.audit.schema import now_iso
from agentwall.audit.store import AuditStore, AuditWriter
from agentwall.policy.engine import EvalContext, PolicyEngine
from agentwall.policy.loader import LoadedPolicy, load_policy
from agentwall.session import SessionCore, serve_control
from agentwall.wrappers import procs
from agentwall.wrappers.adapters.base import AgentPrep, SessionInfo, detect_adapter
from agentwall.wrappers.launch import LaunchError, build_launch, choose_sandbox

class SupervisorError(RuntimeError):
    pass


class Supervisor:
    def __init__(
        self,
        argv: list[str],
        preset: str | None = None,
        workspace: str | None = None,
        adapter: str | None = None,
        sandbox: str | None = None,
        interactive: bool | None = None,
        policy: LoadedPolicy | None = None,
        quiet: bool = False,
        egress_resolver: Any = None,
        goal: str | None = None,
        creds: list[str] | None = None,
    ):
        if not argv:
            raise SupervisorError("no agent command given (usage: agentwall run -- <agent-command>)")
        self.argv = list(argv)
        self.preset = preset
        self.workspace = workspace
        self.adapter_name = adapter
        self.sandbox_name = sandbox
        self.interactive = interactive
        self.policy = policy
        self.quiet = quiet
        if egress_resolver is None:
            from agentwall.wrappers.egress_proxy import resolver_from_env

            egress_resolver = resolver_from_env(os.environ.get("AGENTWALL_UNSAFE_TEST_RESOLVE"))
        self.egress_resolver = egress_resolver
        self.goal = goal
        self.creds = creds  # None = policy default; [] = none
        self.broker = None
        self.session_id = sessions.new_session_id()
        self.mcp_pids: list[int] = []
        self.init_pid: int | None = None
        self.tracked: set[int] = set()
        self.proc: subprocess.Popen | None = None
        self.halted = False
        self.core: SessionCore | None = None
        self.egress = None
        self.prompter = None

    # ------------------------------------------------------------------ util
    def _say(self, msg: str) -> None:
        if not self.quiet:
            sys.stderr.write(f"\r\x1b[2magentwall:\x1b[0m {msg}\r\n" if sys.stderr.isatty() else f"agentwall: {msg}\n")
            sys.stderr.flush()

    def run(self) -> int:
        return asyncio.run(self._main())

    # ------------------------------------------------------------ main flow
    async def _main(self) -> int:
        policy = self.policy or load_policy(self.workspace, self.preset)
        cfg = policy.config
        sid = self.session_id
        rt = paths.ensure_private_dir(paths.ensure_private_dir(paths.runtime_dir()) / sid)
        sock_path = rt / "ctl.sock"
        info = SessionInfo(sid, rt, policy.workspace, str(sock_path))

        exe = shutil.which(self.argv[0]) or self.argv[0]
        adapter = detect_adapter(self.argv, self.adapter_name)
        prep: AgentPrep = adapter.prepare([exe, *self.argv[1:]], info)
        if prep.local_endpoints:  # the agent's own local services (e.g. a model router)
            cfg.network.allow_local = [*cfg.network.allow_local,
                                       *(e for e in prep.local_endpoints if e not in cfg.network.allow_local)]

        try:
            sandbox = choose_sandbox(self.sandbox_name, cfg, self._say)
        except LaunchError as exc:
            raise SupervisorError(str(exc)) from exc

        store = AuditStore()
        writer = AuditWriter(store)
        ctx = EvalContext(
            config=cfg, workspace=policy.workspace, extra_rw=prep.rw_paths, extra_ro=prep.ro_paths,
            agent_hosts=prep.agent_hosts, quiet_block_hosts=prep.quiet_block_hosts, agent_local=prep.local_endpoints,
        )
        engine = PolicyEngine(ctx)
        interactive = self.interactive if self.interactive is not None else (os.isatty(0) and os.isatty(1))

        snapshots = self._make_snapshots(cfg, policy.workspace)
        core = SessionCore(sid, policy, ctx, writer, prompter=None, snapshots=snapshots,
                           shell_unset_env=prep.shell_unset_env, engine=engine)
        core.trusted_commands = set(prep.trusted_commands)
        from agentwall.intelligence.intent import goal_from_argv

        core.intent.set_goal(self.goal or goal_from_argv(adapter.name, self.argv))
        core.on_trip = self._on_trip
        if prep.argv and os.path.isabs(prep.argv[0]):
            core.agent_launchers = {prep.argv[0], os.path.realpath(prep.argv[0])}
        self.core = core

        def on_register(msg: dict[str, Any], pid: int | None = None) -> None:
            p = pid or int(msg.get("pid") or 0)
            if msg.get("kind") == "init":
                self.init_pid = p
                return
            if p and p not in self.mcp_pids:
                self.mcp_pids.append(p)
                if self.core is not None:
                    self.core.agent_pids.add(p)
                sessions.add_pid(sid, "mcp_pids", p)
                core.lifecycle("mcp_register", detail={"pid": p, "name": msg.get("name")}, actor=f"mcp:{msg.get('name')}")

        self.broker = self._make_broker(cfg, sid, rt, ctx)
        watched = list(cfg.filesystem.protected_write)
        if getattr(sandbox, "enforces_protected", False):
            # The sandbox mounts existing protected paths read-only; the monitor covers what it cannot: paths
            # created during the session (bubblewrap needs an existing path to mount) and `monitor_only` ones.
            # Leaving the rest alone means changes the *user* makes outside the session are never reverted.
            watched = [p for p in watched if p in cfg.filesystem.monitor_only
                       or not os.path.lexists(os.path.join(policy.workspace, p))]
        if watched:
            from agentwall.guards.tamper import ProtectedMonitor

            core.tamper = ProtectedMonitor(policy.workspace, watched, paths.state_dir() / "quarantine" / sid)
        server = await serve_control(core, str(sock_path), on_register=on_register)
        launch = await build_launch(core, ctx, cfg, policy.workspace, rt, str(sock_path), sid, prep, sandbox,
                                    dict(os.environ), resolver=self.egress_resolver, broker=self.broker)
        self.egress = launch.egress
        self._install_hooks(core)
        env, net_mode = launch.env, launch.net_mode
        sandbox_preexec = launch.preexec

        started_ts = time.time()
        sessions.write(sid, {
            "session_id": sid, "status": "active", "supervisor_pid": os.getpid(), "started_ts": started_ts,
            "workspace": str(policy.workspace), "preset": cfg.preset, "command": self.argv, "sock": str(sock_path),
            "runtime_dir": str(rt), "sandbox": sandbox.name, "adapter": adapter.name, "mcp_pids": [],
        })
        writer.session(sid, started=now_iso(), preset=cfg.preset, workspace=str(policy.workspace),
                       command=shlex.join(self.argv), kind="run", status="active")
        core.lifecycle("start", reason=f"Session started with preset '{cfg.preset}'.", detail={
            "command": self.argv, "adapter": adapter.name, "sandbox": sandbox.name, "network": net_mode,
            "wrapped_mcp": prep.wrapped_mcp, "notes": prep.notes, "config_sources": policy.sources,
            "interactive": interactive, "env_scrubbed": launch.scrubbed,
            "test_resolver": bool(self.egress_resolver),
            "broker": self.broker.describe() if self.broker else [],
            "policy_sha256": _policy_digest(cfg),
        })
        self._say(f"session {sid} · preset {cfg.preset} · sandbox {sandbox.name} · adapter {adapter.name}"
                  + (f" · mcp wrapped: {', '.join(prep.wrapped_mcp)}" if prep.wrapped_mcp else ""))

        procs.become_subreaper()
        rc = await self._spawn_and_wait(launch.argv, env, policy.workspace, interactive, sandbox_preexec, core)
        if core.tamper is not None:
            if core.check_tamper("at session end"):
                self._say("restored protected files the agent changed (see `agentwall audit --blocked`)")

        # ---------------------------------------------------------- teardown
        await core.drain()
        leftovers = await asyncio.get_running_loop().run_in_executor(
            None, lambda: procs.kill_tree(os.getpid(), extra_pids=self._session_pids(),
                                          grace=1.0, emergency=False)
        )
        if leftovers and not self.halted:
            core.lifecycle("cleanup", reason=f"Terminated {len(leftovers)} leftover background/MCP process(es).",
                           detail={"pids": leftovers})
        status = "killed" if self.halted else "ended"
        ev = sorted(core.stats.eval_ms)
        stats = {
            "exit_code": rc, "events": core.stats.events, "blocked": core.stats.blocked,
            "prompted": core.stats.prompted,
            "eval_p50_ms": round(ev[len(ev) // 2], 3) if ev else None,
            "eval_p95_ms": round(ev[min(len(ev) - 1, int(len(ev) * 0.95))], 3) if ev else None,
        }
        core.lifecycle("end", reason=f"Session {status} (exit code {rc}).", detail=stats)
        writer.session(sid, ended=now_iso(), status=status, exit_code=rc)
        if self.egress is not None:
            await self.egress.close()
        if self.broker is not None:
            self.broker.close()
        server.close()
        writer.close()
        receipt_path = self._write_receipt(cfg, store, sid)
        store.close()
        sessions.update(sid, status=status, exit_code=rc, ended_ts=time.time())
        shutil.rmtree(rt, ignore_errors=True)
        self._say(f"session {sid} {status} (exit {rc}) · {core.stats.events} actions · "
                  f"{core.stats.blocked} blocked · {core.stats.prompted} prompted · `agentwall audit {sid}`"
                  + (f" · signed receipt: {receipt_path}" if receipt_path else ""))
        return rc

    def _write_receipt(self, cfg, store, sid: str):
        if not cfg.receipts.auto:
            return None
        from agentwall.receipts import receipt

        try:
            return receipt.save(receipt.issue(store, sid, redact=cfg.receipts.redact), receipt.auto_path(sid))
        except Exception as exc:  # never fail the session over its receipt
            self._say(f"could not write the session receipt: {exc}")
            return None

    # ------------------------------------------------------------ helpers
    def _make_broker(self, cfg, sid: str, rt: Path, ctx):
        """Credential broker: placeholders in the agent env, real secrets only in the egress proxy."""
        from agentwall.secrets_broker.mediator import BrokerSession
        from agentwall.secrets_broker.store import BrokerError

        explicit = self.creds is not None
        select = self.creds if explicit else cfg.broker.credentials
        if select == [] or not cfg.broker.enabled and not explicit:
            return None
        if not (cfg.network.enabled and cfg.enforce):
            if explicit:
                raise SupervisorError("--cred needs the egress proxy (network enabled and not audit mode)")
            return None
        try:
            broker = BrokerSession.create(sid, rt, select)
        except BrokerError as exc:
            if explicit:
                raise SupervisorError(f"credential broker: {exc}") from exc
            self._say(f"credential broker disabled: {exc}")
            return None
        if broker is None:
            return None
        for w in broker.warnings:
            self._say(f"credential broker: {w}")
        ctx.known_secrets.update(broker.secret_values)  # DLP catches the real values anywhere
        ctx.broker_placeholders = broker.placeholders
        return broker

    def _make_snapshots(self, cfg, workspace: Path):
        if not cfg.snapshots.enabled:
            return None
        try:
            from agentwall.snapshots.manager import SnapshotManager
        except ImportError:
            return None
        return SnapshotManager(workspace, cfg)

    def _install_hooks(self, core: SessionCore) -> None:
        try:
            from agentwall.guards import install_session_hooks
        except ImportError:
            return
        install_session_hooks(core)

    # ----------------------------------------------------------- process
    async def _spawn_and_wait(self, launch: list[str], env: dict[str, str], workspace: Path, interactive: bool,
                              sandbox_preexec, core: SessionCore) -> int:
        loop = asyncio.get_running_loop()
        proxy = None
        cwd = os.getcwd()
        if interactive:
            from agentwall.wrappers.pty_proxy import PtyProxy, get_winsize, set_winsize

            master, slave = os.openpty()
            set_winsize(slave, get_winsize(0))
            self.proc = subprocess.Popen(
                launch, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=cwd, close_fds=True,
                preexec_fn=procs.make_preexec(ctty=True, extra=sandbox_preexec),
            )
            os.close(slave)
            proxy = PtyProxy(master)
            proxy.agent_pgid = self.proc.pid
            proxy.start()
            self._attach_prompter(core, proxy)
        else:
            self.proc = subprocess.Popen(
                launch, env=env, cwd=cwd, close_fds=True,
                preexec_fn=procs.make_preexec(ctty=False, extra=sandbox_preexec),
            )
        sessions.update(self.session_id, agent_pid=self.proc.pid, agent_pgid=self.proc.pid)

        def forward(sig: int) -> None:
            if not self.proc or self.proc.poll() is not None:
                return
            try:
                if self.init_pid:  # bwrap: the in-sandbox init relays to the agent's process group
                    os.kill(self.init_pid, sig)
                else:
                    os.killpg(self.proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                pass

        handlers = {
            signal.SIGINT: lambda: forward(signal.SIGINT),
            signal.SIGQUIT: lambda: forward(signal.SIGQUIT),
            signal.SIGTERM: lambda: forward(signal.SIGTERM),
            signal.SIGHUP: lambda: forward(signal.SIGHUP),
            signal.SIGUSR2: lambda: loop.create_task(self._halt("kill switch")),
        }
        for sig, h in handlers.items():
            loop.add_signal_handler(sig, h)

        reaper = loop.create_task(self._reaper())
        try:
            rc = await loop.run_in_executor(None, self.proc.wait)
            if proxy is not None:
                try:
                    await asyncio.wait_for(asyncio.shield(proxy.closed), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
                proxy.stop()
                try:
                    os.close(proxy.master)
                except OSError:
                    pass
        finally:
            reaper.cancel()
            for sig in handlers:
                try:
                    loop.remove_signal_handler(sig)
                except (ValueError, RuntimeError):
                    pass
        if rc < 0:
            rc = 128 + (-rc)
        if self.halted:
            rc = 137
        return rc

    def _attach_prompter(self, core: SessionCore, proxy) -> None:
        try:
            from agentwall.approvals.prompt import TerminalPrompter
        except ImportError:
            return
        self.prompter = TerminalPrompter(proxy)
        core.router.prompter = self.prompter

    def _session_pids(self) -> list[int]:
        """Everything to tear down besides our own descendants: MCP servers, tracked pids and (macOS)
        processes that escaped the tree but still carry this session's env tag."""
        return [*self.mcp_pids, *self.tracked, *procs.env_tagged("AGENTWALL_SESSION", self.session_id)]

    async def _reaper(self) -> None:
        me = os.getpid()
        while True:
            await asyncio.sleep(0.5)
            agent = self.proc.pid if self.proc else None
            try:
                for pid in procs.zombie_children(me):
                    if pid != agent:
                        try:
                            os.waitpid(pid, os.WNOHANG)
                        except ChildProcessError:
                            pass
                if not procs.IS_LINUX:
                    self.tracked.update(procs.descendants(me))
                ticks = getattr(self, "_ticks", 0) + 1
                self._ticks = ticks
                if ticks % 4 == 0 and self.core is not None and self.core.tamper is not None:
                    self.core.check_tamper("periodic check")
                if ticks % 4 == 0 and self.core is not None and not self.halted:  # every ~2 s
                    trip = self.core.breakers.on_processes(len(procs.descendants(me)))
                    if trip is not None:
                        asyncio.get_running_loop().create_task(self.core._handle_trip(trip))
            except Exception:
                pass

    def _set_stopped(self, stop: bool) -> None:
        """SIGSTOP / SIGCONT the agent's whole process tree (MCP servers included)."""
        sig = signal.SIGSTOP if stop else signal.SIGCONT
        me = os.getpid()
        for pid in [*procs.descendants(me), *self.mcp_pids]:
            if pid in (0, 1, me):
                continue
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                pass

    async def _on_trip(self, trip) -> bool:
        """Circuit breaker tripped: interactive → pause the agent and ask; otherwise halt the session."""
        from agentwall.policy.models import Action, ActionType, Decision, RiskLevel, Verdict

        if self.halted:
            return False
        if self.prompter is not None and self.prompter.available():
            self._set_stopped(True)
            try:
                act = Action("agentwall", ActionType.SHELL, f"circuit breaker: {trip.rule_id}", payload=trip.detail)
                v = Verdict(Decision.PROMPT_HUMAN, trip.rule_id, RiskLevel.HIGH,
                            f"{trip.summary} The agent is paused. [a] resume, [s] resume and ignore this check "
                            "for the session, [b] stop the session.", Decision.PROMPT_HUMAN)
                choice = await self.prompter.ask(act, v, f"ignore {trip.rule_id} for this session",
                                                 float(self.core.config.approvals.timeout_s) if self.core else 120.0)
            finally:
                self._set_stopped(False)
            if choice == "session" and self.core is not None:
                self.core.breakers.disabled.add(trip.rule_id)
            if choice in ("once", "session"):
                if self.core is not None:
                    self.core.lifecycle("breaker_resumed", reason=f"User resumed after {trip.rule_id}.")
                return True
        self._say(f"circuit breaker: {trip.summary} Stopping the session.")
        asyncio.get_running_loop().create_task(self._halt(f"circuit breaker {trip.rule_id}"))
        return False

    async def _halt(self, reason: str) -> None:
        if self.halted:
            return
        self.halted = True
        if self.core is not None:
            self.core.lifecycle("halt", reason=f"Emergency halt requested ({reason}).",
                                detail={"agent_pid": self.proc.pid if self.proc else None, "mcp_pids": self.mcp_pids})
            self.core.writer.flush()
        pgids = [self.proc.pid] if self.proc else []
        killed = await asyncio.get_running_loop().run_in_executor(
            None, lambda: procs.kill_tree(os.getpid(), extra_pids=self._session_pids(),
                                          extra_pgids=pgids, emergency=True)
        )
        if self.core is not None:
            self.core.lifecycle("halted", reason=f"Terminated {len(killed)} process(es).", detail={"pids": killed})


def _policy_digest(cfg) -> str:
    """SHA-256 of the effective policy, so a receipt names exactly which rules applied."""
    import hashlib
    import json

    from agentwall.policy.schema import to_dict

    return hashlib.sha256(json.dumps(to_dict(cfg), sort_keys=True, default=str).encode()).hexdigest()
