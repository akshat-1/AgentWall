"""Secret & credential shield: environment scrubbing and outbound DLP.

* ``scrub_environment`` — pass only a safe baseline + allowlisted variables;
  secret-looking values are remembered as *known secrets* so DLP can catch
  them verbatim or encoded.
* ``SecretScanner`` — provider patterns (AWS, GitHub, GitLab, Slack, Stripe,
  OpenAI, Anthropic, Google, npm, Hugging Face, PEM private keys, JWTs),
  ``key=value`` assignments, Shannon-entropy tokens, and recursive decoding of
  URL-, base64- and hex-encoded payloads (depth 2).
* ``SecretsGuard`` — blocks secrets leaving via network requests and MCP tool
  arguments, and secrets inside shell commands that also talk to the network.
* ``redact_inbound`` — inbound hook that redacts secrets in tool outputs.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import quote, quote_plus, unquote_plus

from agentwall.policy.models import Action, ActionType, Decision, GuardResult, RiskLevel
from agentwall.policy.schema import DEFAULT_ENV_ALLOW, PolicyConfig

# ---------------------------------------------------------------------------- patterns

STRONG_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws_access_key", "AWS access key id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("aws_secret_key", "AWS secret access key", re.compile(
        r"(?i)aws.{0,25}?(?:secret|private)?.{0,10}?['\"=:\s]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")),
    ("github_token", "GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("gitlab_token", "GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("slack_token", "Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("slack_webhook", "Slack webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("stripe_key", "Stripe key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b")),
    ("anthropic_key", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("openai_key", "OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}\b")),
    ("google_api_key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("npm_token", "npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("huggingface_token", "Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("private_key", "private key block", re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)?")),
    ("jwt", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("basic_auth_url", "credentials in URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]{1,64}:[^\s/@]{6,128}@[^\s/]+")),
]

ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|token|passwd|password|"
    r"client[_-]?secret|private[_-]?key)\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-+/=.~]{16,})"
)
TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")
B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")

SECRET_NAME = re.compile(
    r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|PRIVATE|API_?KEY|ACCESS_?KEY|AUTH(?!ORS?(?:_|$))|SESSION|"
    r"COOKIE|_PAT$|^PAT_|DSN$|DATABASE_URL|CONNECTION_STRING|SIGNING|WEBHOOK|SSH_AUTH_SOCK|GPG_AGENT|KEYRING)"
)
SAFE_SUFFIXES = ("_HOME", "_DIR", "_ROOT", "_PATH", "PATH", "_CACHE", "_CONFIG", "_EDITOR", "_THEME")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


@dataclass
class Finding:
    kind: str
    label: str
    start: int
    end: int
    layer: str  # raw | url | base64 | hex | known
    preview: str
    strong: bool  # provider pattern / known value (vs heuristic)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "label": self.label, "layer": self.layer, "preview": self.preview,
                "strong": self.strong}


# ---------------------------------------------------------------------------- scanner


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    ok = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return ok / len(b)


def _try_b64(tok: str) -> str | None:
    t = tok.strip("=")
    if len(t) < 16:
        return None
    for alt in (False, True):
        s = t.replace("-", "+").replace("_", "/") if alt else t
        if not alt and ("-" in t or "_" in t):
            continue
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) >= 8 and _printable_ratio(raw) > 0.9:
            return raw.decode("utf-8", "replace")
    return None


def _try_hex(tok: str) -> str | None:
    try:
        raw = bytes.fromhex(tok)
    except ValueError:
        return None
    if _printable_ratio(raw) > 0.9:
        return raw.decode("utf-8", "replace")
    return None


class SecretScanner:
    def __init__(self, entropy_threshold: float = 4.2, entropy_min_length: int = 24,
                 known: dict[str, str] | None = None, extra_patterns: Iterable[str] = (),
                 allow_values: Iterable[str] = ()):
        self.entropy_threshold = entropy_threshold
        self.entropy_min_length = entropy_min_length
        self.extra = [("custom", "custom secret pattern", re.compile(p)) for p in extra_patterns]
        self.allow_values = set(allow_values)
        self.known: list[tuple[str, str]] = []  # (name, encoded form)
        for name, value in (known or {}).items():
            if not value or len(value) < 8 or value in self.allow_values:
                continue
            forms = {value, quote(value, safe=""), quote_plus(value),
                     base64.b64encode(value.encode()).decode().rstrip("="),
                     base64.urlsafe_b64encode(value.encode()).decode().rstrip("="),
                     value.encode().hex()}
            for f in forms:
                if len(f) >= 8:
                    self.known.append((name, f))

    def scan(self, text: str, max_depth: int = 2, max_len: int = 2_000_000) -> list[Finding]:
        if not text:
            return []
        if len(text) > max_len:
            text = text[:max_len]
        findings: list[Finding] = []
        self._scan_layer(text, "raw", 0, max_depth, findings, (0, len(text)))
        # De-duplicate overlapping spans (prefer strong findings).
        findings.sort(key=lambda f: (f.start, -int(f.strong), -(f.end - f.start)))
        out: list[Finding] = []
        for f in findings:
            if out and f.start < out[-1].end and f.layer == out[-1].layer:
                continue
            out.append(f)
        return out

    def _scan_layer(self, text: str, layer: str, depth: int, max_depth: int, out: list[Finding],
                    span: tuple[int, int]) -> None:
        def add(kind, label, s, e, strong, value):
            if value in self.allow_values:
                return
            if layer == "raw":
                out.append(Finding(kind, label, s, e, "raw", mask(value), strong))
            else:  # decoded layer: report the encoded token's span in the original text
                out.append(Finding(kind, label, span[0], span[1], layer, mask(value), strong))

        for name, form in self.known:
            idx = text.find(form)
            while idx != -1:
                add("known_secret", f"value of ${name}", idx, idx + len(form), True, form)
                idx = text.find(form, idx + 1)
        for kind, label, rx in [*STRONG_PATTERNS, *self.extra]:
            for m in rx.finditer(text):
                g = m.group(1) if m.groups() else m.group(0)
                add(kind, label, m.start(), m.end(), True, g)
        for m in ASSIGNMENT.finditer(text):
            val = m.group(1)
            if shannon(val) >= 3.0 and not val.isdigit() and not _looks_like_path(val):
                add("assignment", "credential assignment", m.start(1), m.end(1), False, val)
        for m in TOKEN.finditer(text):
            tok = m.group(0)
            if len(tok) < self.entropy_min_length or _boring(tok):
                continue
            if shannon(tok) >= self.entropy_threshold and _mixed(tok):
                add("high_entropy", "high-entropy string", m.start(), m.end(), False, tok)

        if depth >= max_depth:
            return
        # Recursive decoding.
        if "%" in text or "+" in text:
            decoded = unquote_plus(text)
            if decoded != text:
                sub: list[Finding] = []
                self._scan_layer(decoded, "url", depth + 1, max_depth, sub, span)
                for f in sub:  # positions in decoded text don't map 1:1 back; redaction re-scans tokens
                    f.layer = "url" if f.layer in ("raw", "url") else f"url+{f.layer}"
                    out.append(f)
        for m in B64_TOKEN.finditer(text):
            dec = _try_b64(m.group(0))
            if dec:
                s = (m.start(), m.end()) if layer == "raw" else span
                self._scan_layer(dec, "base64", depth + 1, max_depth, out, s)
        for m in HEX_TOKEN.finditer(text):
            dec = _try_hex(m.group(0))
            if dec:
                s = (m.start(), m.end()) if layer == "raw" else span
                self._scan_layer(dec, "hex", depth + 1, max_depth, out, s)

    def redact(self, text: str, findings: list[Finding] | None = None) -> str:
        findings = findings if findings is not None else self.scan(text)
        spans = sorted({(f.start, f.end, f.kind) for f in findings
                        if f.end > f.start and not f.layer.startswith("url")})
        if not spans:
            if any(f.layer.startswith("url") for f in findings):
                return self._redact_url_layer(text)
            return text
        out, pos = [], 0
        for s, e, kind in spans:
            if s < pos:
                continue
            out.append(text[pos:s])
            out.append(f"[REDACTED:{kind}]")
            pos = e
        out.append(text[pos:])
        result = "".join(out)
        if any(f.layer.startswith("url") for f in findings):
            result = self._redact_url_layer(result)
        return result

    def _redact_url_layer(self, text: str) -> str:
        return re.sub(r"[^\s&?=#/]*%[0-9A-Fa-f]{2}[^\s&?=#/]*",
                      lambda m: "[REDACTED:encoded]" if self.scan(unquote_plus(m.group(0)), max_depth=0) else m.group(0),
                      text)


def _looks_like_path(v: str) -> bool:
    return v.startswith(("/", "./", "~")) or v.count("/") >= 2


def _boring(tok: str) -> bool:
    low = tok.lower()
    if re.fullmatch(r"[0-9a-f]+", low):  # hashes, SHAs
        return True
    if re.fullmatch(r"[a-z_\-]+", low) or re.fullmatch(r"[A-Z_\-]+", tok):  # identifiers
        return True
    if "/" in tok and tok.count("/") >= 3:  # paths
        return True
    return False


def _mixed(tok: str) -> bool:
    classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
    return classes >= 3 or (classes == 2 and bool(re.search(r"[0-9]", tok)))


# ---------------------------------------------------------------------------- env scrubbing


def _match_any(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name))


def scrub_environment(env: dict[str, str], config: PolicyConfig, extra_allow: Iterable[str] = ()) -> tuple[dict[str, str], dict[str, str]]:
    """Return (kept_env, secrets_seen).

    ``secrets_seen`` maps every secret-looking variable name (kept or removed)
    to its value so outbound DLP can recognise it.
    """
    allow = [*DEFAULT_ENV_ALLOW, *config.env.allow]
    well_known = {n for n in DEFAULT_ENV_ALLOW if "*" not in n}  # exact, known non-secret names
    agent_allow = list(extra_allow)
    kept: dict[str, str] = {}
    secrets: dict[str, str] = {}
    scanner = SecretScanner()
    for name, value in env.items():
        if name in well_known and not any(f.strong for f in scanner.scan(value, max_depth=0)):
            kept[name] = value
            continue
        secret_like = is_secret_name(name) or any(f.strong for f in scanner.scan(value, max_depth=0))
        if secret_like:
            secrets[name] = value
        if not config.env.scrub:
            kept[name] = value
            continue
        if _match_any(name, agent_allow) or _match_any(name, config.env.allow):
            kept[name] = value
        elif secret_like:
            continue
        elif _match_any(name, allow) or name.endswith(SAFE_SUFFIXES):
            kept[name] = value
    return kept, secrets


# ---------------------------------------------------------------------------- guard

NET_TOOLS = re.compile(
    r"(?:^|[\s;|&(`$])(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|telnet|http|https|httpie|"
    r"Invoke-WebRequest|python3?\s+-c|node\s+-e|ruby\s+-e|perl\s+-e|git\s+push|gh|aws|gcloud|az|openssl\s+s_client)\b"
)


class SecretsGuard:
    name = "secrets"
    handles = frozenset({ActionType.SHELL, ActionType.NETWORK, ActionType.MCP_CALL})

    def __init__(self, config: PolicyConfig, known: dict[str, str], agent_hosts: list[str] | None = None,
                 agent_local: list[str] | None = None):
        self.config = config
        self.agent_hosts = list(agent_hosts or [])
        self.agent_local = list(agent_local or [])
        self.scanner = SecretScanner(config.secrets.entropy_threshold, config.secrets.entropy_min_length, known,
                                     config.secrets.extra_patterns, config.secrets.allow_values)

    def _text(self, action: Action) -> str:
        parts = [action.target]
        if action.payload is not None:
            parts.append(action.payload if isinstance(action.payload, str) else _flatten(action.payload))
        headers = action.meta.get("headers")
        if headers:
            parts.append(_flatten(headers))
        return "\n".join(parts)

    def _agent_endpoint(self, target: str) -> bool:
        from agentwall.guards.network import is_agent_endpoint

        return is_agent_endpoint(target, self.agent_hosts, self.agent_local)

    def check(self, action: Action, ctx) -> GuardResult | None:  # noqa: ARG002
        if not self.config.secrets.enabled or action.meta.get("protocol_only"):
            return None
        if action.action_type == ActionType.NETWORK and action.meta.get("method") == "CONNECT":
            return None  # TLS tunnel: only the host is visible (no MITM in v0.1)
        if action.action_type == ActionType.NETWORK and self._agent_endpoint(action.target):
            return None  # the agent's own model channel (its credential + conversation by design)
        text = self._text(action)
        for ph in getattr(ctx, "broker_placeholders", None) or ():
            text = text.replace(ph, "[agentwall-credential]")
        findings = self.scanner.scan(text)
        if action.action_type == ActionType.SHELL:
            findings = [f for f in findings if f.strong]
        if not findings:
            return None
        strong = [f for f in findings if f.strong]
        top = (strong or findings)[0]
        details = {"findings": [f.to_dict() for f in findings[:10]]}
        where = {"shell": "a shell command", "network": "an outbound request", "mcp_call": "MCP tool arguments"}[
            action.action_type.value]
        enc = f" ({top.layer}-encoded)" if top.layer not in ("raw", "known") else ""
        reason = f"{where.capitalize()} contains a {top.label}{enc} [{top.preview}]."

        if action.action_type == ActionType.SHELL:
            if NET_TOOLS.search(action.target):
                return GuardResult.block("secrets.exfil_shell", reason + " It would be sent over the network.",
                                         RiskLevel.CRITICAL, **details)
            if self.config.preset == "strict":
                return GuardResult.block("secrets.in_command", reason, RiskLevel.HIGH, **details)
            return GuardResult.prompt("secrets.in_command", reason + " Confirm this is intended.", RiskLevel.MEDIUM,
                                      **details)

        if self.config.secrets.outbound_mode == "redact" and action.action_type == ActionType.NETWORK:
            return GuardResult(Decision.AUTO_ALLOW, "secrets.redacted", RiskLevel.MEDIUM,
                               reason + " It will be redacted before sending.", {**details, "redact": True})
        if strong:
            return GuardResult.block("secrets.outbound", reason + " Sending credentials out is blocked.",
                                     RiskLevel.CRITICAL, **details)
        if self.config.preset == "strict":
            return GuardResult.block("secrets.outbound_heuristic", reason, RiskLevel.HIGH, **details)
        return GuardResult.prompt("secrets.outbound_heuristic", reason + " It may be a credential.", RiskLevel.MEDIUM,
                                  **details)


def _flatten(obj: Any) -> str:
    out: list[str] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                out.append(f"{k}={v}" if isinstance(v, (str, int, float)) else str(k))
                if not isinstance(v, (str, int, float)):
                    walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                walk(v)
        elif o is not None:
            out.append(str(o))

    walk(obj)
    return "\n".join(out)


def make_inbound_redactor(config: PolicyConfig, known: dict[str, str]):
    holder: list[SecretScanner] = []

    def hook(content: str, actor: str, channel: str, meta: dict) -> tuple[str, list[dict], Decision]:
        if not holder:  # built lazily: known secrets are collected after hooks are installed
            holder.append(SecretScanner(config.secrets.entropy_threshold, config.secrets.entropy_min_length, known,
                                        config.secrets.extra_patterns, config.secrets.allow_values))
        scanner = holder[0]
        mode = config.secrets.inbound_mode
        if mode == "off" or not config.secrets.enabled:
            return content, [], Decision.AUTO_ALLOW
        findings = [f for f in scanner.scan(content) if f.strong]
        if not findings:
            return content, [], Decision.AUTO_ALLOW
        top = findings[0]
        info = [{"rule_id": "secrets.inbound", "reason": f"Tool output contained a {top.label} [{top.preview}]; "
                 + ("it was redacted before reaching the agent." if mode == "redact" else "output withheld."),
                 "findings": [f.to_dict() for f in findings[:10]]}]
        if mode == "block":
            return content, info, Decision.AUTO_BLOCK
        return scanner.redact(content, findings), info, Decision.AUTO_ALLOW

    return hook
