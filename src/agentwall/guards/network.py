"""Network egress policy & SSRF guard.

Targets are URLs (``https://host/path``) or tunnel targets (``tcp://host:port``).
Host handling:
* IP literals are normalised the way the C library would (decimal ``2130706433``,
  octal ``0177.0.0.1``, hex ``0x7f.1``, short ``127.1``, IPv4-mapped IPv6), so
  encoded loopback / metadata addresses cannot slip through.
* The egress proxy resolves hostnames *before* evaluation and passes the result
  in ``meta.resolved``; every resolved address must be public, and the proxy
  then connects to exactly the validated address (defeats DNS rebinding).
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from agentwall.policy.models import Action, ActionType, GuardResult, RiskLevel
from agentwall.policy.schema import PolicyConfig

METADATA_HOSTS = {
    "169.254.169.254", "fd00:ec2::254", "169.254.170.2", "100.100.100.200", "192.0.0.192",
    "metadata.google.internal", "metadata.goog", "metadata", "instance-data", "instance-data.ec2.internal",
    "metadata.azure.com", "kubernetes.default.svc",
}
LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def normalize_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    h = host.strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        try:
            # inet_aton accepts the legacy decimal/octal/hex/short forms.
            ip = ipaddress.IPv4Address(socket.inet_aton(h))
        except (OSError, ValueError):
            return None
        if not any(c.isdigit() for c in h) or h.count(".") > 3:
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def is_private(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
                or ip.is_unspecified or (isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT)
                or (isinstance(ip, ipaddress.IPv6Address) and (ip.sixtofour or ip.teredo)))


def parse_target(target: str) -> tuple[str, str, int]:
    """Return (scheme, host, port) for a URL or ``tcp://host:port``."""
    if "://" not in target:
        target = "tcp://" + target
    parts = urlsplit(target)
    scheme = parts.scheme or "tcp"
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = {"https": 443, "http": 80, "wss": 443, "ws": 80}.get(scheme, 0)
    return scheme, host, port


def domain_matches(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for p in patterns:
        p = p.lower().strip()
        if not p:
            continue
        if p == "*":
            return True
        if p.startswith("*."):
            if host.endswith(p[1:]) and host != p[2:]:
                return True
        elif host == p:
            return True
    return False


def local_port_allowed(port: int, allow_local: list[str]) -> bool:
    for entry in allow_local:
        e = str(entry)
        try:
            if int(e.rsplit(":", 1)[-1]) == port:
                return True
        except ValueError:
            continue
    return False


class NetworkGuard:
    name = "network"
    handles = frozenset({ActionType.NETWORK, ActionType.SHELL})

    def __init__(self, config: PolicyConfig, agent_hosts: list[str], quiet_block_hosts: list[str] | None = None):
        self.cfg = config
        self.quiet = list(quiet_block_hosts or [])
        self.allow = [*config.network.allow_domains, *agent_hosts]
        self.agent_hosts = list(agent_hosts)

    def check(self, action: Action, ctx) -> GuardResult | None:  # noqa: ARG002
        if not self.cfg.network.enabled:
            return None
        if action.action_type == ActionType.SHELL:
            return self._shell(action)
        return self.check_target(action.target, action.meta.get("resolved") or [],
                                 trusted_ips=action.meta.get("test_mapped") or [])

    def _shell(self, action: Action) -> GuardResult | None:
        """Early, clearer failure for obviously-forbidden URLs in commands (the proxy is authoritative)."""
        import re

        worst = None
        for url in re.findall(r"\b(?:https?|wss?|ftp)://[^\s'\"<>|;)]+", action.target):
            r = self.check_target(url, [], shell=True)
            if r is not None and r.decision.value == "AUTO_BLOCK":
                worst = r
                break
        return worst

    def check_target(self, target: str, resolved: list[str], shell: bool = False,
                     trusted_ips: list[str] | None = None) -> GuardResult | None:
        scheme, host, port = parse_target(target)
        if not host:
            return GuardResult.block("network.bad_target", f"Could not parse the network target {target!r}.")
        if domain_matches(host, self.cfg.network.deny_domains):
            return GuardResult.block("network.deny_domain", f"{host} is on your network deny list.", RiskLevel.HIGH)
        ip = normalize_ip(host)
        canonical = str(ip) if ip else host
        if canonical in METADATA_HOSTS or host in METADATA_HOSTS:
            return GuardResult.block("ssrf.metadata", f"Requests to the cloud metadata service ({host}) are blocked: "
                                     "they can leak instance credentials.", RiskLevel.CRITICAL, host=host)
        is_local_name = host in LOCAL_NAMES or host.endswith(".localhost")
        if (is_local_name or (ip is not None and ip.is_loopback)) and local_port_allowed(port, self.cfg.network.allow_local):
            return GuardResult.allow("network.local_optin", f"Local dev server on port {port} is opted in.")
        if self.cfg.network.block_private:
            if is_local_name:
                return GuardResult.block("ssrf.private_address", f"{host}:{port} is a local address; only ports listed "
                                         "in network.allow_local may be reached.", RiskLevel.HIGH, host=host)
            if ip is not None and is_private(ip):
                return GuardResult.block("ssrf.private_address", f"{host} ({ip}) is a private/loopback/link-local "
                                         "address; internal networks are off-limits.", RiskLevel.HIGH, host=host)
            trusted = set(trusted_ips or [])
            for r in resolved:
                rip = normalize_ip(r)
                if r in trusted:
                    continue
                if rip is not None and (is_private(rip) or str(rip) in METADATA_HOSTS):
                    return GuardResult.block("ssrf.dns_private", f"{host} resolves to {rip}, a private address "
                                             "(possible DNS rebinding).", RiskLevel.CRITICAL, host=host,
                                             resolved=resolved)
        if domain_matches(host, self.allow):
            return GuardResult.allow("network.allowlisted", f"{host} is allowlisted.")
        if shell:
            return None  # unlisted hosts are decided once, at the proxy
        if self.quiet and domain_matches(host, self.quiet):
            return GuardResult.block("network.agent_telemetry", f"{host} is the agent's own telemetry/error-reporting "
                                     "endpoint; blocked without prompting (add it to network.allow_domains to permit).",
                                     RiskLevel.LOW, host=host)
        mode = self.cfg.network.unlisted_action
        msg = f"The agent wants to connect to {host}:{port}, which is not on the network allowlist."
        if mode == "block":
            return GuardResult.block("network.unlisted", msg, RiskLevel.MEDIUM, host=host)
        if mode == "prompt":
            return GuardResult.prompt("network.unlisted", msg, RiskLevel.MEDIUM, host=host)
        return None


def is_agent_endpoint(target: str, agent_hosts: list[str], agent_local: list[str]) -> bool:
    """Is ``target`` the agent's own model/API endpoint (provider host or its local router)?"""
    if not (agent_hosts or agent_local):
        return False
    _, host, port = parse_target(target)
    if not host:
        return False
    ip = normalize_ip(host)
    if host == "localhost" or (ip is not None and ip.is_loopback):
        return local_port_allowed(port, agent_local)
    return domain_matches(host, agent_hosts)
