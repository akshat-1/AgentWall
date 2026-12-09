"""``agentwall ci-check``: lint a repository's AgentWall policy in CI.

Checks, in order:

1. every config layer (``.agentwall.yaml`` and the packs it extends) parses and validates;
2. risky settings the repo introduces (disabling enforcement, wildcard egress, exposing credential
   paths, auto-approving headless runs …), reported against the file and line that set them;
3. credentials committed in policy files;
4. the MCP pin lockfile is well-formed;
5. ``--require PACK``: the repo extends the team pack;
6. ``--baseline PACK``: the effective policy is not looser than the team baseline.

Repo configs are untrusted input in CI: a pull request can weaken the policy for every developer
who later runs an agent in that repo. That is what this command is for.
"""

from __future__ import annotations

import fnmatch
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agentwall.policy import loader
from agentwall.policy.schema import DEFAULT_PROTECTED_WRITE, DEFAULT_READ_DENY, ConfigError

RANK = {"audit": 0, "balanced": 1, "strict": 2}
ACTION_RANK = {"allow": 0, "prompt": 1, "block": 2}


@dataclass
class Finding:
    level: str  # error | warning | info
    code: str
    message: str
    file: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


# --------------------------------------------------------------------- line numbers
def line_of(text: str, path: list[Any]) -> int | None:
    """1-based line of the key/item at ``path`` (``key+`` spellings match too)."""
    try:
        node = yaml.compose(text)
    except yaml.YAMLError:
        return None
    line = None
    for part in path:
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                if k.value in (part, f"{part}+"):
                    line, node = k.start_mark.line + 1, v
                    break
            else:
                return line
        elif isinstance(node, yaml.SequenceNode) and isinstance(part, int) and part < len(node.value):
            node = node.value[part]
            line = node.start_mark.line + 1
        else:
            return line
    return line


# --------------------------------------------------------------------- per-layer rules
def _get(d: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k, d.get(f"{k}+")) if k not in d else d[k]
    return d


def _broad_domain(d: str) -> bool:
    d = d.strip().lower()
    if d in ("*", "*.*", "**"):
        return True
    if d.startswith("*."):
        rest = d[2:]
        return "." not in rest or rest in ("co.uk", "com.au", "co.jp", "github.io", "herokuapp.com", "vercel.app",
                                           "pages.dev", "workers.dev", "ngrok.io", "ngrok-free.app")
    return False


def _expand(p: str) -> str:
    return os.path.normpath(os.path.expanduser(p))


def lint_layer(source: str, data: dict[str, Any]) -> list[tuple[str, str, str, list[Any]]]:
    """(level, code, message, key path) for risky settings in one layer."""
    out: list[tuple[str, str, str, list[Any]]] = []

    def add(level: str, code: str, msg: str, *path: Any) -> None:
        out.append((level, code, msg, list(path)))

    if data.get("preset") == "audit":
        add("error", "preset-audit", "preset: audit turns enforcement off for everyone using this repo", "preset")
    if data.get("enforce") is False:
        add("error", "enforce-off", "enforce: false turns every block and prompt into a log line", "enforce")
    if data.get("fail_mode") == "open":
        add("warning", "fail-open", "fail_mode: open allows actions when a guard errors", "fail_mode")
    net = data.get("network") or {}
    if net.get("enabled") is False:
        add("error", "network-off", "network.enabled: false disables egress control", "network", "enabled")
    for i, d in enumerate(_get(data, "network", "allow_domains") or []):
        if isinstance(d, str) and _broad_domain(d):
            add("error", "broad-domain", f"network.allow_domains entry {d!r} allows (almost) any host",
                "network", "allow_domains", i)
    if net.get("unlisted_action") == "allow":
        add("warning", "unlisted-allow", "network.unlisted_action: allow lets the agent reach any host",
            "network", "unlisted_action")
    if net.get("block_private") is False:
        add("error", "private-allowed", "network.block_private: false exposes internal networks and cloud metadata",
            "network", "block_private")
    for i, d in enumerate(_get(data, "network", "allow_local") or []):
        if isinstance(d, str) and (d.startswith("*") or d.endswith(":*") or "169.254." in d or d.startswith("0.0.0.0")):
            add("error", "broad-local", f"network.allow_local entry {d!r} is too broad", "network", "allow_local", i)

    fs = data.get("filesystem") or {}
    deny = [_expand(p) for p in DEFAULT_READ_DENY]
    for key in ("read_allow", "write_allow"):
        for i, p in enumerate(_get(data, "filesystem", key) or []):
            if not isinstance(p, str):
                continue
            e = _expand(p)
            if e in ("/", os.path.expanduser("~")) or p.strip() in ("~", "~/", "/"):
                add("error", "fs-root", f"filesystem.{key} entry {p!r} opens your whole home/root", "filesystem", key, i)
            elif any(e == d or e.startswith(d + "/") or d.startswith(e + "/") for d in deny):
                add("error", "credential-exposed", f"filesystem.{key} entry {p!r} exposes a credential location",
                    "filesystem", key, i)
    if "protected_write" in fs:
        removed = [p for p in DEFAULT_PROTECTED_WRITE if p not in (fs.get("protected_write") or [])]
        if removed:
            add("error", "unprotected", f"filesystem.protected_write drops {', '.join(removed)} "
                                        "(hooks/CI/policy files can then be rewritten by the agent)",
                "filesystem", "protected_write")
    for key in ("outside_write_action",):
        if fs.get(key) == "allow":
            add("warning", "outside-write", f"filesystem.{key}: allow lets the agent write anywhere it can reach",
                "filesystem", key)
    if fs.get("deny_env_files") is False:
        add("warning", "env-files", "filesystem.deny_env_files: false exposes .env files", "filesystem", "deny_env_files")
    for i, p in enumerate(_get(data, "filesystem", "env_file_allow") or []):
        if p in (".env", ".env*", "*"):
            add("warning", "env-files", f"filesystem.env_file_allow entry {p!r} exposes real .env files",
                "filesystem", "env_file_allow", i)

    env = data.get("env") or {}
    if env.get("scrub") is False:
        add("error", "env-unscrubbed", "env.scrub: false passes every secret in your environment to the agent",
            "env", "scrub")
    from agentwall.guards.secrets import is_secret_name

    for i, n in enumerate(_get(data, "env", "allow") or []):
        if isinstance(n, str) and (n.strip() == "*" or is_secret_name(n.replace("*", "X"))):
            add("warning", "env-secret", f"env.allow entry {n!r} passes secret-looking variables to the agent "
                                         "(use the credential broker instead)", "env", "allow", i)
    sec = data.get("secrets") or {}
    if sec.get("enabled") is False:
        add("error", "dlp-off", "secrets.enabled: false disables secret-leak detection", "secrets", "enabled")
    if sec.get("allow_values"):
        add("warning", "allow-values", "secrets.allow_values whitelists exact values; make sure none are real "
                                       "credentials", "secrets", "allow_values")
    if (data.get("mcp") or {}).get("pinning") is False:
        add("error", "pinning-off", "mcp.pinning: false disables MCP rug-pull detection", "mcp", "pinning")
    inj = data.get("injection") or {}
    if inj.get("enabled") is False:
        add("warning", "injection-off", "injection.enabled: false stops flagging prompt injection", "injection", "enabled")
    if (data.get("approvals") or {}).get("non_interactive") == "allow":
        add("error", "headless-allow", "approvals.non_interactive: allow auto-approves every prompt in headless runs",
            "approvals", "non_interactive")
    sb = data.get("sandbox") or {}
    if sb.get("backend") == "none":
        add("error", "no-sandbox", "sandbox.backend: none removes the OS-level wall", "sandbox", "backend")
    for i, p in enumerate(_get(data, "sandbox", "extra_rw") or []):
        e = _expand(p) if isinstance(p, str) else ""
        if e in ("/", os.path.expanduser("~")) or any(e == d or d.startswith(e + "/") or e.startswith(d + "/")
                                                      for d in deny):
            add("error", "sandbox-rw", f"sandbox.extra_rw entry {p!r} makes home/credentials writable",
                "sandbox", "extra_rw", i)
    for i, p in enumerate(_get(data, "sandbox", "allow_sockets") or []):
        if isinstance(p, str) and ("docker" in p or "podman" in p or "libvirt" in p):
            add("warning", "daemon-socket", f"sandbox.allow_sockets entry {p!r} gives the agent a root-equivalent "
                                            "daemon", "sandbox", "allow_sockets", i)
    if (data.get("taint") or {}).get("enabled") is False:
        add("warning", "taint-off", "taint.enabled: false stops escalating actions after untrusted input",
            "taint", "enabled")
    if (data.get("breakers") or {}).get("enabled") is False:
        add("warning", "breakers-off", "breakers.enabled: false removes runaway-loop protection", "breakers", "enabled")
    return out


# --------------------------------------------------------------------- baseline comparison
ALLOW_LISTS = ["network.allow_domains", "network.allow_local", "filesystem.read_allow", "filesystem.write_allow",
               "filesystem.env_file_allow", "filesystem.monitor_only", "env.allow", "secrets.allow_values",
               "sandbox.extra_rw", "sandbox.extra_ro", "sandbox.allow_sockets", "taint.trusted_mcp",
               "taint.trusted_hosts"]
DENY_LISTS = ["filesystem.read_deny", "filesystem.protected_write", "network.deny_domains", "shell.deny_patterns",
              "shell.prompt_patterns", "taint.sensitive_writes"]
MUST_STAY_TRUE = ["enforce", "network.enabled", "network.block_private", "filesystem.deny_env_files", "env.scrub",
                  "secrets.enabled", "mcp.pinning", "injection.enabled", "taint.enabled", "breakers.enabled",
                  "sandbox.required", "receipts.auto"]
ACTIONS = ["network.unlisted_action", "filesystem.protected_write_action", "filesystem.outside_write_action",
           "filesystem.outside_read_action", "mcp.call_action", "taint.action", "mcp.on_change"]
ORDERED = {"approvals.non_interactive": ["allow", "block"], "mcp.first_use": ["auto", "prompt"],
           "injection.action": ["log", "sanitize", "prompt"], "shell.mutation_action": ["allow", "prompt"],
           "fail_mode": ["open", "closed"]}
LOWER_IS_STRICTER = ["breakers.repeat_failures", "breakers.burst_requests", "breakers.shell_rate",
                     "breakers.max_processes"]


def _covered(item: str, allowed: list[str]) -> bool:
    return any(item == a or fnmatch.fnmatch(item, a) for a in allowed)


def compare(base: dict[str, Any], cur: dict[str, Any]) -> list[str]:
    """Ways ``cur`` (effective policy) is looser than ``base``."""
    g = loader._get
    out = []
    if RANK.get(cur.get("preset"), 1) < RANK.get(base.get("preset"), 1):
        out.append(f"preset {cur.get('preset')} is weaker than the baseline's {base.get('preset')}")
    from agentwall.guards.secrets import is_secret_name

    for k in ALLOW_LISTS:
        extra = [x for x in g(cur, k) or [] if not _covered(x, g(base, k) or [])]
        if k == "env.allow":  # passing VIRTUAL_ENV is harmless; passing *_TOKEN is not
            extra = [x for x in extra if x.strip() == "*" or is_secret_name(str(x).replace("*", "X"))]
        if k == "secrets.allow_values" and extra:
            out.append(f"{k} adds {len(extra)} value(s)")  # never echo a possible secret
            continue
        if extra:
            out.append(f"{k} adds {', '.join(map(str, extra[:6]))}{' …' if len(extra) > 6 else ''}")
    for k in DENY_LISTS:
        missing = [x for x in g(base, k) or [] if x not in (g(cur, k) or [])]
        if missing:
            out.append(f"{k} drops {', '.join(map(str, missing[:6]))}{' …' if len(missing) > 6 else ''}")
    for k in MUST_STAY_TRUE:
        if g(base, k) is True and g(cur, k) is False:
            out.append(f"{k} is turned off")
    for k in ACTIONS:
        if ACTION_RANK.get(g(cur, k), 1) < ACTION_RANK.get(g(base, k), 1):
            out.append(f"{k} is {g(cur, k)} (baseline: {g(base, k)})")
    for k, order in ORDERED.items():
        b, c = g(base, k), g(cur, k)
        if b in order and c in order and order.index(c) < order.index(b):
            out.append(f"{k} is {c} (baseline: {b})")
    for k in LOWER_IS_STRICTER:
        b, c = g(base, k), g(cur, k)
        if isinstance(b, (int, float)) and isinstance(c, (int, float)) and c > b:
            out.append(f"{k} raised to {c} (baseline: {b})")
    sb, sc = g(base, "sandbox.backend"), g(cur, "sandbox.backend")
    if sc == "none" and sb != "none":
        out.append("sandbox.backend is none")
    return out


def effective_of(ref: str, workspace: Path) -> dict[str, Any]:
    """Effective policy of a pack (as if a repo's config were exactly ``extends: [ref]``)."""
    label, data, base_dir = loader._pack(ref, workspace, "--baseline")
    layers = loader.expand_layers(data, label, base_dir)
    chosen = next((layer["preset"] for _, layer in reversed(layers) if "preset" in layer), "balanced")
    defaults = loader._dataclass_defaults()
    merged = loader.deep_merge(defaults, loader._defaults_with_appends(loader.preset_data(chosen), defaults))
    for _, layer in layers:
        merged = loader.deep_merge(merged, loader._strip(layer))
    merged["preset"] = chosen
    return merged


# --------------------------------------------------------------------- driver
def check(workspace: Path, require: list[str] = (), baselines: list[str] = (),
          with_global: bool = False) -> tuple[list[Finding], Any]:
    findings: list[Finding] = []
    ws = workspace.resolve()
    cfg_file = ws / loader.REPO_CONFIG_NAME
    try:
        lp = loader.load_policy(ws, use_global=with_global)
    except ConfigError as exc:
        msg = str(exc)
        file, _, rest = msg.partition(":")
        file = file if os.path.isfile(file) else str(cfg_file) if cfg_file.exists() else None
        line = None
        if file:
            m = rest.strip().split(":", 1)[0]
            line = line_of(Path(file).read_text(errors="replace"),
                           [int(p) if p.isdigit() else p for p in m.replace("[", ".").replace("]", "").split(".") if p])
        if file and msg.startswith(file + ":"):
            msg = msg[len(file) + 1:]
        findings.append(Finding("error", "invalid-config", msg, file, line))
        return findings, None
    if not cfg_file.exists():
        findings.append(Finding("info", "no-config", f"no {loader.REPO_CONFIG_NAME}: the user's preset applies "
                                                     "(balanced by default)"))

    from agentwall.guards.secrets import SecretScanner

    scanner = SecretScanner()
    for source, data in lp.layers:
        if source.startswith("<") or not os.path.isfile(source):
            continue  # shipped presets / packs
        text = Path(source).read_text(errors="replace")
        for level, code, msg, path in lint_layer(source, data):
            findings.append(Finding(level, code, msg, source, line_of(text, path)))
        seen = set()
        for f in scanner.scan(text):
            line = text.count("\n", 0, f.start) + 1 if f.layer == "raw" else None
            if f.strong and (f.label, f.preview) not in seen:
                seen.add((f.label, f.preview))
                findings.append(Finding("error", "committed-secret", f"possible {f.label} committed in a policy file "
                                                                     f"({f.preview})", source, line))
    for msg in lp.overridden:
        findings.append(Finding("info", "locked", msg))

    lock = ws / lp.config.mcp.lockfile
    if lock.exists():
        try:
            doc = json.loads(lock.read_text())
            if not isinstance(doc, dict):
                raise ValueError("top level must be an object")
        except ValueError as exc:
            findings.append(Finding("error", "bad-lockfile", f"MCP pin lockfile is not valid: {exc}", str(lock)))

    labels = [src for src, _ in lp.layers]
    for req in require:
        try:
            want, _, _ = loader._pack(req, ws, "--require")
        except ConfigError as exc:
            findings.append(Finding("error", "bad-require", str(exc)))
            continue
        if want not in labels:
            findings.append(Finding("error", "missing-pack", f"{loader.REPO_CONFIG_NAME} must extend {req}",
                                    str(cfg_file) if cfg_file.exists() else None))
    for b in baselines:
        try:
            base = effective_of(b, ws)
        except ConfigError as exc:
            findings.append(Finding("error", "bad-baseline", str(exc)))
            continue
        for msg in compare(base, lp.raw):
            findings.append(Finding("error", "looser-than-baseline", f"looser than {b}: {msg}",
                                    str(cfg_file) if cfg_file.exists() else None))
    return findings, lp
