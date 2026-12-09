"""In-sandbox init (``agentwall _sandbox-init``) and network bridge.

Runs as the first process inside the bwrap sandbox and:

1. **Job control** — puts the agent in its own process group and makes it the
   terminal's foreground group, so terminal signals (Ctrl-C, Ctrl-\\) reach
   only the agent and never kill the sandbox plumbing. Signals forwarded by
   the supervisor (non-TTY mode) are relayed to the agent's group.
2. **Network bridge** (``--unshare-net`` sessions) — listens on
   ``127.0.0.1:<port>`` inside the empty network namespace and splices each
   connection to the egress proxy's unix socket (bind-mounted read-only).
   Opted-in local dev ports are bridged via ``CONNECT localhost:<port>``.
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys
import threading


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def _splice(a_r, a_w, b_r, b_w) -> None:
    await asyncio.gather(_pipe(a_r, b_w), _pipe(b_r, a_w))


async def _serve_bridge(proxy_sock: str, port: int, local_ports: list[int]) -> None:
    async def to_proxy(reader, writer):
        try:
            pr, pw = await asyncio.open_unix_connection(proxy_sock)
        except OSError:
            writer.close()
            return
        await _splice(reader, writer, pr, pw)

    def local_handler(lport: int):
        async def handle(reader, writer):
            try:
                pr, pw = await asyncio.open_unix_connection(proxy_sock)
                pw.write(f"CONNECT localhost:{lport} HTTP/1.1\r\nHost: localhost:{lport}\r\n\r\n".encode())
                await pw.drain()
                head = await pr.readuntil(b"\r\n\r\n")
                if b" 200 " not in head.split(b"\r\n", 1)[0]:
                    writer.close()
                    pw.close()
                    return
            except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                writer.close()
                return
            await _splice(reader, writer, pr, pw)

        return handle

    servers = [await asyncio.start_server(to_proxy, "127.0.0.1", port)]
    for lp in local_ports:
        if lp == port:
            continue
        try:
            servers.append(await asyncio.start_server(local_handler(lp), "127.0.0.1", lp))
        except OSError:
            pass
    await asyncio.gather(*(s.serve_forever() for s in servers))


def _register() -> None:
    sock = os.environ.get("AGENTWALL_SOCK")
    if not sock:
        return
    try:
        from agentwall.wrappers.protocol import SyncClient

        with SyncClient(sock, timeout=5) as c:
            c.request({"op": "register", "kind": "init", "pid": os.getpid()})
    except (OSError, ValueError, RuntimeError):
        pass


def sandbox_init_main(proxy_sock: str | None, port: int, local_ports: list[int], command: list[str]) -> int:
    tty = os.isatty(0)
    _register()
    pid = os.fork()
    if pid == 0:
        try:
            os.setpgid(0, 0)
            if tty:
                signal.signal(signal.SIGTTOU, signal.SIG_IGN)
                try:
                    os.tcsetpgrp(0, os.getpgrp())
                except OSError:
                    pass
            for sig in (signal.SIGTTOU, signal.SIGTTIN, signal.SIGTSTP, signal.SIGINT, signal.SIGQUIT,
                        signal.SIGTERM, signal.SIGHUP, signal.SIGPIPE):
                signal.signal(sig, signal.SIG_DFL)
            os.execvp(command[0], command)
        except OSError as exc:
            sys.stderr.write(f"agentwall: cannot start {command[0]}: {exc}\n")
        os._exit(127)

    try:
        os.setpgid(pid, pid)
    except OSError:
        pass
    if tty:
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        try:
            os.tcsetpgrp(0, pid)
        except OSError:
            pass

    def relay(signum, _frame):
        try:
            os.killpg(pid, signum)
        except ProcessLookupError:
            pass

    for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP, signal.SIGUSR1):
        signal.signal(sig, relay)

    if proxy_sock and port:
        t = threading.Thread(target=lambda: asyncio.run(_serve_bridge(proxy_sock, port, local_ports)),
                             name="agentwall-netbridge", daemon=True)
        t.start()

    while True:
        try:
            _, status = os.waitpid(pid, 0)
            break
        except ChildProcessError:
            return 0
    code = os.waitstatus_to_exitcode(status)
    return 128 - code if code < 0 else code
