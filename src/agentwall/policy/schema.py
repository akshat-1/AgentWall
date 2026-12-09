"""Strict, dependency-free config schema for ``.agentwall.yaml``.

Config is described with dataclasses; ``build(cls, data, source)`` validates a
plain dict against it, rejecting unknown keys and wrong types with errors of
the form ``<source>:<dotted.key>: <message>``.

List-merge convention used by the loader: a key written as ``name+`` appends
to the inherited list instead of replacing it.
"""

from __future__ import annotations

import dataclasses
import difflib
import types
import typing
from dataclasses import dataclass, field
from typing import Any, Literal


class ConfigError(ValueError):
    """Raised for invalid configuration; message is user-facing."""


# --------------------------------------------------------------------------
# Default lists (kept here so presets and guards share one source of truth)
# --------------------------------------------------------------------------

DEFAULT_READ_DENY: list[str] = [
    "~/.ssh",
    "~/.aws",
    "~/.gcp",
    "~/.config/gcloud",
    "~/.azure",
    "~/.kube",
    "~/.gnupg",
    "~/.docker/config.json",
    "~/.netrc",
    "~/.npmrc",
    "~/.pypirc",
    "~/.git-credentials",
    "~/.config/gh",
    "~/.config/hub",
    "~/.password-store",
    "~/.local/share/keyrings",
    "~/.vault-token",
    "~/.terraform.d/credentials.tfrc.json",
    # Browser credential stores (Linux)
    "~/.config/google-chrome",
    "~/.config/chromium",
    "~/.config/BraveSoftware",
    "~/.config/microsoft-edge",
    "~/.mozilla/firefox",
    # macOS keychains & browser profiles
    "~/Library/Keychains",
    "~/Library/Application Support/Google/Chrome",
    "~/Library/Application Support/BraveSoftware",
    "~/Library/Application Support/Firefox",
    "~/Library/Cookies",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
    "/Library/Keychains",
]

DEFAULT_ENV_FILE_ALLOW: list[str] = [".env.example", ".env.sample", ".env.template", ".env.dist"]

DEFAULT_PROTECTED_WRITE: list[str] = [
    ".git/hooks",
    ".git/config",
    ".github/workflows",
    ".agentwall.yaml",
    ".agentwall",
]

BALANCED_DOMAINS: list[str] = [
    # Package registries
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "rubygems.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
    # Source hosting
    "github.com",
    "*.github.com",
    "*.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
]

DEFAULT_ENV_ALLOW: list[str] = [
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "LC_*", "TERM",
    "TERMINFO", "COLORTERM", "COLUMNS", "LINES", "TMPDIR", "TMP", "TEMP", "PWD", "OLDPWD",
    "EDITOR", "VISUAL", "PAGER", "TZ", "XDG_*", "DISPLAY", "WAYLAND_DISPLAY",
    "NO_COLOR", "FORCE_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "SHLVL", "HOSTNAME",
    "VIRTUAL_ENV", "CONDA_PREFIX", "PYTHONPATH", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
    "NODE_ENV", "NODE_OPTIONS", "GOPATH", "GOROOT", "CARGO_HOME", "RUSTUP_HOME",
    "JAVA_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_EDITOR",
    "GIT_PAGER", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT", "CI", "DEBIAN_FRONTEND", "MAKEFLAGS",
    "CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS", "PKG_CONFIG_PATH", "LD_LIBRARY_PATH", "MANPATH",
    "AGENTWALL_*",
]

DEFAULT_SNAPSHOT_EXCLUDE: list[str] = [
    "node_modules/", ".venv/", "venv/", "__pycache__/", ".mypy_cache/", ".pytest_cache/",
    ".tox/", "target/", "dist/", "build/", ".next/", ".cache/",
]


# --------------------------------------------------------------------------
# Config dataclasses (defaults == "balanced")
# --------------------------------------------------------------------------

ActionChoice = Literal["allow", "prompt", "block"]


@dataclass
class FilesystemConfig:
    read_deny: list[str] = field(default_factory=lambda: list(DEFAULT_READ_DENY))
    read_allow: list[str] = field(default_factory=list)
    write_allow: list[str] = field(default_factory=list)
    protected_write: list[str] = field(default_factory=lambda: list(DEFAULT_PROTECTED_WRITE))
    # Protected paths guarded by the content-aware tamper monitor instead of a read-only mount, so ordinary
    # changes keep working (`git remote add`, `git push -u`) while command-running keys are reverted.
    monitor_only: list[str] = field(default_factory=lambda: [".git/config"])
    protected_write_action: Literal["prompt", "block"] = "prompt"
    outside_write_action: ActionChoice = "prompt"
    outside_read_action: ActionChoice = "allow"
    deny_env_files: bool = True
    env_file_allow: list[str] = field(default_factory=lambda: list(DEFAULT_ENV_FILE_ALLOW))


@dataclass
class EnvConfig:
    scrub: bool = True
    allow: list[str] = field(default_factory=list)


@dataclass
class SecretsConfig:
    enabled: bool = True
    outbound_mode: Literal["block", "redact"] = "block"
    inbound_mode: Literal["redact", "block", "off"] = "redact"
    entropy_threshold: float = 4.2
    entropy_min_length: int = 24
    extra_patterns: list[str] = field(default_factory=list)
    allow_values: list[str] = field(default_factory=list)


@dataclass
class NetworkConfig:
    enabled: bool = True
    allow_domains: list[str] = field(default_factory=lambda: list(BALANCED_DOMAINS))
    deny_domains: list[str] = field(default_factory=list)
    unlisted_action: ActionChoice = "prompt"
    allow_local: list[str] = field(default_factory=list)
    block_private: bool = True


@dataclass
class ShellConfig:
    mutation_action: Literal["allow", "prompt"] = "allow"
    deny_patterns: list[str] = field(default_factory=list)
    prompt_patterns: list[str] = field(default_factory=list)


@dataclass
class McpConfig:
    pinning: bool = True
    first_use: Literal["auto", "prompt"] = "auto"
    on_change: Literal["prompt", "block"] = "prompt"
    call_action: ActionChoice = "allow"
    lockfile: str = ".agentwall/mcp.lock.json"


@dataclass
class InjectionConfig:
    enabled: bool = True
    action: Literal["log", "sanitize", "prompt"] = "sanitize"
    threshold: int = 3


@dataclass
class ApprovalsConfig:
    timeout_s: int = 120
    non_interactive: Literal["block", "allow"] = "block"


@dataclass
class SandboxConfig:
    backend: Literal["auto", "bwrap", "landlock", "seatbelt", "none"] = "auto"
    required: bool = False
    hide_home: bool = False
    extra_ro: list[str] = field(default_factory=list)
    extra_rw: list[str] = field(default_factory=list)
    # Private /tmp and /var/tmp per session: host daemon sockets there (tmux, kitty, other agents'
    # servers) would let commands run outside the sandbox. Set true to share the host's.
    share_tmp: bool = False
    # Host daemon sockets reachable from the sandbox would also bypass it (docker = root). Masked
    # by default; list the ones the agent may use here.
    allow_sockets: list[str] = field(default_factory=list)


@dataclass
class SnapshotsConfig:
    enabled: bool = True
    max_file_mb: int = 50
    exclude: list[str] = field(default_factory=lambda: list(DEFAULT_SNAPSHOT_EXCLUDE))


@dataclass
class AuditConfig:
    store_payloads: bool = True
    max_payload_chars: int = 4000


DEFAULT_TAINT_SENSITIVE_WRITES: list[str] = [
    "package.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements*.txt", "Makefile", "Dockerfile",
    "docker-compose*.yml", "*.sh", ".npmrc", ".pypirc", ".envrc", ".bashrc", ".zshrc", ".profile",
    ".vscode/*", ".idea/*", ".claude/*", ".cursor/*", ".gemini/*", ".codex/*", ".jcode/*", "*.service",
]


@dataclass
class TaintConfig:
    enabled: bool = True
    # What happens to privileged actions while the session is tainted.
    action: Literal["prompt", "block"] = "prompt"
    trusted_mcp: list[str] = field(default_factory=list)  # MCP servers whose output does not taint
    trusted_hosts: list[str] = field(default_factory=list)  # hosts whose plain-HTTP responses do not taint
    sensitive_writes: list[str] = field(default_factory=lambda: list(DEFAULT_TAINT_SENSITIVE_WRITES))


@dataclass
class IntentConfig:
    # auto: use a local Ollama / OpenAI-compatible server on loopback if one is running, else off.
    backend: Literal["auto", "ollama", "openai", "lexical", "off"] = "auto"
    url: str = ""  # default: http://127.0.0.1:11434 (ollama) / http://127.0.0.1:8080 (openai)
    model: str = ""  # default: smallest installed model
    timeout_s: float = 4.0
    goal: str = ""  # fixed task description (otherwise taken from the agent's prompt)


@dataclass
class BreakersConfig:
    enabled: bool = True
    repeat_failures: int = 5  # identical failing command N times in a row
    burst_requests: int = 60  # outbound requests (excluding the agent's own model API) …
    burst_window_s: float = 10.0  # … within this window
    shell_rate: int = 120  # shell invocations …
    shell_window_s: float = 10.0  # … within this window
    max_processes: int = 400  # live processes in the agent's tree


@dataclass
class BrokerConfig:
    enabled: bool = True
    credentials: list[str] | None = None  # None = every stored credential; [] = none
    backend: Literal["auto", "file", "keyring", "keychain"] = "auto"  # where `agentwall secrets add` stores values


@dataclass
class ReceiptsConfig:
    auto: bool = True  # sign a receipt for every session when it ends (state dir/receipts/<sid>.json)
    redact: bool = False  # auto receipts carry digests of targets/reasons instead of the text
    trusted_keys: list[str] = field(default_factory=list)  # public keys `verify-receipt` accepts (team members)


@dataclass
class PolicyConfig:
    preset: Literal["audit", "balanced", "strict"] = "balanced"
    enforce: bool = True
    fail_mode: Literal["closed", "open"] = "closed"
    filesystem: FilesystemConfig = field(default_factory=FilesystemConfig)
    env: EnvConfig = field(default_factory=EnvConfig)
    secrets: SecretsConfig = field(default_factory=SecretsConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    shell: ShellConfig = field(default_factory=ShellConfig)
    mcp: McpConfig = field(default_factory=McpConfig)
    injection: InjectionConfig = field(default_factory=InjectionConfig)
    approvals: ApprovalsConfig = field(default_factory=ApprovalsConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    snapshots: SnapshotsConfig = field(default_factory=SnapshotsConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    taint: TaintConfig = field(default_factory=TaintConfig)
    intent: IntentConfig = field(default_factory=IntentConfig)
    breakers: BreakersConfig = field(default_factory=BreakersConfig)
    broker: BrokerConfig = field(default_factory=BrokerConfig)
    receipts: ReceiptsConfig = field(default_factory=ReceiptsConfig)


# --------------------------------------------------------------------------
# Generic validation
# --------------------------------------------------------------------------


def _type_name(tp: Any) -> str:
    origin = typing.get_origin(tp)
    if origin is Literal:
        return " | ".join(repr(a) for a in typing.get_args(tp))
    if origin in (list,):
        return f"list of {_type_name(typing.get_args(tp)[0])}"
    if dataclasses.is_dataclass(tp):
        return "mapping"
    return getattr(tp, "__name__", str(tp))


def _validate_value(tp: Any, value: Any, where: str) -> Any:
    origin = typing.get_origin(tp)
    if origin is Literal:
        allowed = typing.get_args(tp)
        if value not in allowed:
            raise ConfigError(f"{where}: must be one of {', '.join(repr(a) for a in allowed)} (got {value!r})")
        return value
    if origin in (typing.Union, types.UnionType):
        errors = []
        for arg in typing.get_args(tp):
            if arg is type(None) and value is None:
                return None
            try:
                return _validate_value(arg, value, where)
            except ConfigError as exc:
                errors.append(str(exc))
        raise ConfigError(f"{where}: expected {_type_name(tp)} (got {value!r})")
    if origin is list:
        (inner,) = typing.get_args(tp)
        if not isinstance(value, list):
            raise ConfigError(f"{where}: expected a list (got {type(value).__name__})")
        return [_validate_value(inner, v, f"{where}[{i}]") for i, v in enumerate(value)]
    if dataclasses.is_dataclass(tp):
        if not isinstance(value, dict):
            raise ConfigError(f"{where}: expected a mapping (got {type(value).__name__})")
        return build(tp, value, where)
    if tp is bool:
        if not isinstance(value, bool):
            raise ConfigError(f"{where}: expected true/false (got {value!r})")
        return value
    if tp is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{where}: expected an integer (got {value!r})")
        return value
    if tp is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"{where}: expected a number (got {value!r})")
        return float(value)
    if tp is str:
        if not isinstance(value, str):
            raise ConfigError(f"{where}: expected a string (got {value!r})")
        return value
    raise ConfigError(f"{where}: unsupported schema type {tp!r}")  # pragma: no cover


def join_path(where: str, key: str) -> str:
    return f"{where}{key}" if where.endswith(":") else f"{where}.{key}"


def build(cls: type, data: dict[str, Any], where: str = "config") -> Any:
    """Validate ``data`` against dataclass ``cls`` and return an instance."""
    hints = typing.get_type_hints(cls)
    names = {f.name for f in dataclasses.fields(cls)}
    kwargs: dict[str, Any] = {}
    for key, value in data.items():
        if not isinstance(key, str):
            raise ConfigError(f"{where}: keys must be strings (got {key!r})")
        if key not in names:
            close = difflib.get_close_matches(key.replace("-", "_"), sorted(names), n=1, cutoff=0.75)
            hint = f" (did you mean {close[0]!r}?)" if close else f" (allowed: {', '.join(sorted(names))})"
            raise ConfigError(f"{join_path(where, key)}: unknown key{hint}")
        kwargs[key] = _validate_value(hints[key], value, join_path(where, key))
    return cls(**kwargs)


def to_dict(obj: Any) -> dict[str, Any]:
    return dataclasses.asdict(obj)
