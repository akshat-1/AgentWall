"""Inline terminal approval prompt drawn over the agent's PTY.

While a prompt is open the agent's output is buffered (not lost) and the
keyboard belongs to AgentWall. Keys: ``a`` allow once, ``s`` allow for the
session (scoped), ``b`` / Esc / Ctrl-C block, ``i`` inspect the full payload.
After the answer the buffered output is flushed and the agent is nudged to
redraw (SIGWINCH via a winsize toggle).
"""

from __future__ import annotations

import asyncio
import json
import shutil
import textwrap
from typing import Any

from agentwall.policy.models import Action, Verdict

RISK_COLOR = {"low": "32", "medium": "33", "high": "31", "critical": "1;31"}


def _fmt_payload(payload: Any, limit: int = 4000) -> str:
    if payload is None:
        return "(no payload)"
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + f"\n… ({len(text) - limit} more chars)"


def render_box(action: Action, verdict: Verdict, scope: str, timeout: float, width: int | None = None) -> str:
    cols = width or shutil.get_terminal_size((100, 30)).columns
    w = max(50, min(cols - 2, 100))
    inner = w - 4
    risk = verdict.risk_level.value
    color = RISK_COLOR.get(risk, "33")
    rows: list[tuple[str, str]] = [
        ("Actor", action.actor),
        ("Action", action.action_type.value),
        ("Target", action.target.replace("\n", " ⏎ ")),
        ("Reason", verdict.reason),
        ("Rule", f"{verdict.rule_id}  (risk: {risk})"),
        ("Scope", f"[s] allows: {scope}"),
    ]
    out = [f"\x1b[{color}m╭─ AgentWall: approval needed " + "─" * max(0, w - 31) + "╮\x1b[0m"]
    for label, value in rows:
        lines = textwrap.wrap(value, inner - 9) or [""]
        if label == "Target" and len(lines) > 4:
            lines = lines[:4] + ["…"]
        for i, line in enumerate(lines):
            head = f"{label:<7}: " if i == 0 else " " * 9
            out.append(f"\x1b[{color}m│\x1b[0m {head}{line.ljust(inner - 9)} \x1b[{color}m│\x1b[0m")
    keys = f"[a] allow once  [s] allow session  [b] block  [i] inspect   (auto-block in {int(timeout)}s)"
    out.append(f"\x1b[{color}m│\x1b[0m \x1b[1m{keys[:inner].ljust(inner)}\x1b[0m \x1b[{color}m│\x1b[0m")
    out.append(f"\x1b[{color}m╰" + "─" * (w - 2) + "╯\x1b[0m")
    return "\r\n" + "\r\n".join(out) + "\r\n"


class TerminalPrompter:
    def __init__(self, proxy):
        self.proxy = proxy

    def available(self) -> bool:
        closed = getattr(self.proxy, "closed", None)
        return self.proxy is not None and not (closed is not None and closed.done())

    async def ask(self, action: Action, verdict: Verdict, scope: str, timeout: float) -> str:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[str] = loop.create_future()
        proxy = self.proxy

        def done(choice: str) -> None:
            if not fut.done():
                fut.set_result(choice)

        def on_input(data: bytes) -> None:
            for ch in data.decode(errors="ignore"):
                c = ch.lower()
                if c == "a":
                    return loop.call_soon(done, "once")
                if c == "s":
                    return loop.call_soon(done, "session")
                if c in ("b", "n", "\x1b", "\x03", "\x04"):
                    return loop.call_soon(done, "block")
                if c == "i":
                    body = _fmt_payload(action.payload).replace("\n", "\r\n")
                    proxy.write_user(f"\r\n\x1b[2m── payload ──\x1b[0m\r\n{body}\r\n\x1b[2m── [a]/[s]/[b] ──\x1b[0m\r\n")

        proxy.pause(on_input)
        try:
            proxy.write_user(render_box(action, verdict, scope, timeout))
            try:
                choice = await asyncio.wait_for(fut, timeout)
            except asyncio.TimeoutError:
                choice = "timeout"
            label = {"once": "\x1b[32m✓ allowed once\x1b[0m", "session": f"\x1b[32m✓ allowed for session: {scope}\x1b[0m",
                     "block": "\x1b[31m✗ blocked\x1b[0m", "timeout": "\x1b[31m✗ blocked (timed out)\x1b[0m"}[choice]
            proxy.write_user(f"agentwall: {label}\r\n")
        finally:
            proxy.resume()
        return choice
