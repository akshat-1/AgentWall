"""No OS isolation: wrapper-level checks only (shim on PATH, proxy env vars)."""

from __future__ import annotations

from agentwall.wrappers.sandbox.base import SandboxAdapter


class NoSandbox(SandboxAdapter):
    name = "none"

    def available(self) -> tuple[bool, str]:
        return True, "wrapper-level enforcement only (no OS isolation)"
