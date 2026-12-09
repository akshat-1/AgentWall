"""Load and merge policy configuration.

Merge order (later wins):  preset YAML  →  global config  →  repo ``.agentwall.yaml``

Any layer may say ``extends: [pack, ...]``: each pack is applied as its own layer just before
the layer that extends it (packs can extend packs). A pack is a built-in name (``hardened``,
``offline`` … from ``policy/packs/``) or a path to a YAML file, relative to the file that names
it. The global config may also list ``locked:`` keys (``preset``, ``network.allow_domains``,
``filesystem`` …) that repo configs cannot change: a team or machine policy floor.

The preset is chosen by: ``--preset`` CLI flag > repo ``preset:`` > global
``preset:`` > ``balanced``. When the preset comes from the CLI, its
``enforce`` / ``fail_mode`` are re-applied after merging so that
``--preset audit`` really means observe-only.
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from agentwall import paths
from agentwall.policy.schema import ConfigError, PolicyConfig, build

PRESETS = ("audit", "balanced", "strict")
REPO_CONFIG_NAME = ".agentwall.yaml"


@dataclass
class LoadedPolicy:
    config: PolicyConfig
    workspace: Path
    sources: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    layers: list[tuple[str, dict[str, Any]]] = field(default_factory=list)  # (source, data) in merge order
    locked: list[str] = field(default_factory=list)
    overridden: list[str] = field(default_factory=list)  # repo settings ignored because they are locked

    @property
    def preset(self) -> str:
        return self.config.preset


def find_workspace(start: str | os.PathLike[str] | None = None) -> Path:
    """Walk upward from ``start`` to the nearest dir with ``.git`` or ``.agentwall.yaml``.

    Falls back to ``start`` itself. Never climbs to ``$HOME`` or ``/``.
    """
    here = Path(start or os.getcwd()).resolve()
    home = Path.home().resolve()
    cur = here
    while True:
        if (cur / ".git").exists() or (cur / REPO_CONFIG_NAME).is_file():
            return cur
        if cur.parent == cur or cur.parent == home or cur == home:
            break
        cur = cur.parent
    return here


def _read_yaml(path: Path, source: str) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"{source}: cannot read file ({exc.strerror})") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        loc = f"line {mark.line + 1}, column {mark.column + 1}: " if mark else ""
        problem = getattr(exc, "problem", None) or str(exc)
        raise ConfigError(f"{source}: invalid YAML: {loc}{problem}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: top level must be a mapping (got {type(data).__name__})")
    return data


def _normalize_append_keys(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy where ``key+`` is renamed to ``key`` (for type validation only)."""
    out: dict[str, Any] = {}
    for k, v in data.items():
        key = k[:-1] if isinstance(k, str) and k.endswith("+") else k
        if isinstance(v, dict):
            v = _normalize_append_keys(v)
        if key in out and isinstance(out[key], list) and isinstance(v, list):
            out[key] = out[key] + v
        else:
            out[key] = v
    return out


def validate_layer(data: dict[str, Any], source: str) -> None:
    """Type/key-check one config layer in isolation so errors name the right file."""
    build(PolicyConfig, _normalize_append_keys(data), f"{source}:")


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(k, str) and k.endswith("+"):
            key = k[:-1]
            existing = out.get(key, [])
            if not isinstance(existing, list):
                existing = []
            out[key] = existing + list(v or [])
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _defaults_with_appends(layer: dict[str, Any], defaults: dict[str, Any]) -> dict[str, Any]:
    """Resolve ``key+`` against dataclass defaults when no earlier layer set the key."""
    out: dict[str, Any] = {}
    for k, v in layer.items():
        if isinstance(k, str) and k.endswith("+"):
            key = k[:-1]
            if key not in out:
                base = defaults.get(key, [])
                out[key] = list(base if isinstance(base, list) else []) + list(v or [])
            else:
                out[key] = list(out[key]) + list(v or [])
        elif isinstance(v, dict):
            out[k] = _defaults_with_appends(v, defaults.get(k, {}) if isinstance(defaults.get(k), dict) else {})
        else:
            out[k] = v
    return out


MAX_EXTENDS_DEPTH = 8
LAYER_ONLY_KEYS = ("extends", "locked")


def builtin_packs() -> list[str]:
    d = resources.files("agentwall.policy").joinpath("packs")
    return sorted(p.name[:-5] for p in d.iterdir() if p.name.endswith(".yaml"))


def _pack(ref: str, base_dir: Path | None, source: str) -> tuple[str, dict[str, Any], Path | None]:
    """Load one ``extends`` entry: (source label, data, directory relative refs resolve against)."""
    if not isinstance(ref, str) or not ref.strip():
        raise ConfigError(f"{source}:extends: entries must be pack names or file paths (got {ref!r})")
    name = ref.removeprefix("agentwall:")
    if "/" not in name and not name.endswith((".yaml", ".yml")) and not name.startswith("~"):
        if name not in builtin_packs():
            raise ConfigError(f"{source}:extends: unknown pack {ref!r} (built-in packs: {', '.join(builtin_packs())};"
                              " use a path like ./policy/team.yaml for your own)")
        text = resources.files("agentwall.policy").joinpath("packs", f"{name}.yaml").read_text(encoding="utf-8")
        label = f"<pack:{name}>"
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:  # pragma: no cover - shipped packs are tested
            raise ConfigError(f"{label}: invalid YAML ({exc})") from exc
        return label, data, None
    p = Path(os.path.expanduser(name))
    if not p.is_absolute():
        if base_dir is None:
            raise ConfigError(f"{source}:extends: built-in packs can only extend other built-in packs ({ref!r})")
        p = base_dir / p
    p = p.resolve()
    if not p.is_file():
        raise ConfigError(f"{source}:extends: pack file not found: {p}")
    return str(p), _read_yaml(p, str(p)), p.parent


def expand_layers(data: dict[str, Any], source: str, base_dir: Path | None,
                  _stack: tuple[str, ...] = ()) -> list[tuple[str, dict[str, Any]]]:
    """``data`` and everything it extends, as validated layers in merge order (bases first)."""
    ext = data.get("extends")
    refs = [] if ext is None else [ext] if isinstance(ext, str) else ext
    if not isinstance(refs, list):
        raise ConfigError(f"{source}:extends: expected a pack name/path or a list of them")
    layers: list[tuple[str, dict[str, Any]]] = []
    for ref in refs:
        label, pdata, pdir = _pack(ref, base_dir, source)
        if label in _stack or label == source:
            raise ConfigError(f"{source}:extends: cycle: {' → '.join([*_stack, source, label])}")
        if len(_stack) >= MAX_EXTENDS_DEPTH:
            raise ConfigError(f"{source}:extends: nested more than {MAX_EXTENDS_DEPTH} levels deep")
        layers += expand_layers(pdata, label, pdir, (*_stack, source))
    locked = data.get("locked")
    if locked is not None and (not isinstance(locked, list) or not all(isinstance(k, str) for k in locked)):
        raise ConfigError(f"{source}:locked: expected a list of setting names (e.g. preset, network.allow_domains)")
    for k in locked or []:
        _check_path(k, f"{source}:locked")
    own = {k: v for k, v in data.items() if k not in LAYER_ONLY_KEYS}
    validate_layer(own, source)
    layers.append((source, data))
    return layers


def _check_path(dotted: str, where: str) -> None:
    node: Any = _dataclass_defaults()
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            raise ConfigError(f"{where}: unknown setting {dotted!r}")
        node = node[part]


def _get(d: dict[str, Any], dotted: str) -> Any:
    for part in dotted.split("."):
        d = d.get(part) if isinstance(d, dict) else None
    return copy.deepcopy(d)


def _set(d: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    for part in parts[:-1]:
        d = d.setdefault(part, {})
    d[parts[-1]] = value


def _strip(layer: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in layer.items() if k not in LAYER_ONLY_KEYS}


def preset_data(name: str) -> dict[str, Any]:
    if name not in PRESETS:
        raise ConfigError(f"unknown preset {name!r} (choose one of: {', '.join(PRESETS)})")
    text = resources.files("agentwall.policy").joinpath("presets", f"{name}.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    validate_layer(data, f"<preset:{name}>")
    return data


def load_policy(
    workspace: str | os.PathLike[str] | None = None,
    preset: str | None = None,
    global_path: str | os.PathLike[str] | None = None,
    repo_path: str | os.PathLike[str] | None = None,
    use_global: bool = True,
) -> LoadedPolicy:
    ws = Path(workspace).resolve() if workspace is not None else find_workspace()

    gpath = Path(global_path) if global_path else paths.global_config_path()
    global_layers: list[tuple[str, dict[str, Any]]] = []
    if use_global and gpath.is_file():
        global_layers = expand_layers(_read_yaml(gpath, str(gpath)), str(gpath), gpath.parent)

    rpath = Path(repo_path) if repo_path else ws / REPO_CONFIG_NAME
    repo_layers: list[tuple[str, dict[str, Any]]] = []
    if rpath.is_file():
        repo_layers = expand_layers(_read_yaml(rpath, str(rpath)), str(rpath), rpath.parent)

    locked = list(dict.fromkeys(k for _, layer in global_layers for k in layer.get("locked") or []))
    ignored_locked = [src for src, layer in repo_layers if layer.get("locked")]

    def last(layers, key):
        return next((layer[key] for _, layer in reversed(layers) if key in layer), None)

    repo_preset = None if "preset" in locked else last(repo_layers, "preset")
    chosen = preset or repo_preset or last(global_layers, "preset") or "balanced"
    if chosen not in PRESETS:
        raise ConfigError(f"preset: unknown preset {chosen!r} (choose one of: {', '.join(PRESETS)})")
    pdata = preset_data(chosen)

    defaults = _dataclass_defaults()
    merged = deep_merge(defaults, _defaults_with_appends(pdata, defaults))
    for _, layer in global_layers:
        merged = deep_merge(merged, _strip(layer))
    floor = {k: _get(merged, k) for k in locked}
    for _, layer in repo_layers:
        merged = deep_merge(merged, _strip(layer))
    overridden = []
    for k, v in floor.items():
        if k == "preset":
            continue
        if _get(merged, k) != v:
            src = next((s_ for s_, layer in reversed(repo_layers) if _get(_normalize_append_keys(layer), k) is not None),
                       "repo config")
            overridden.append(f"{src}: {k} is locked by the global config; the repo's value is ignored")
            _set(merged, k, v)
    if "preset" in locked and not preset and last(repo_layers, "preset") not in (None, chosen):
        overridden.append(f"{rpath}: preset is locked by the global config ({chosen}); the repo's value is ignored")
    overridden += [f"{src}: 'locked' only applies in the global config; ignored here" for src in ignored_locked]
    merged["preset"] = chosen
    if preset:  # CLI preset is authoritative for enforcement semantics
        for key in ("enforce", "fail_mode"):
            if key in pdata:
                merged[key] = pdata[key]

    config = build(PolicyConfig, merged, "config:")
    layers = [(f"<preset:{chosen}>", pdata), *global_layers, *repo_layers]
    sources = [src for src, _ in layers]
    return LoadedPolicy(config=config, workspace=ws, sources=sources, raw=merged, layers=layers, locked=locked,
                        overridden=overridden)


def _dataclass_defaults() -> dict[str, Any]:
    from agentwall.policy.schema import to_dict

    return to_dict(PolicyConfig())
