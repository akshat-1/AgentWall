"""Named credentials bound to hostnames (OPT-03).

Metadata (name, hosts, env var, options) lives in
``<config_dir>/broker/credentials.json``; secret values live in a backend:

* ``keychain``  – macOS Keychain via ``security`` (default on macOS)
* ``keyring``   – freedesktop Secret Service via ``secret-tool`` (opt-in on Linux:
  it can block on an unlock prompt)
* ``file``      – ``<state_dir>/broker/vault.json``, encrypted with a 256-bit key in
  ``<config_dir>/broker/master.key`` (encrypt-then-MAC: HMAC-SHA256 keystream +
  HMAC-SHA256 tag). Both directories are hidden from every sandboxed agent.

Nothing here ever prints a secret value.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from agentwall import paths

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
HOST_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
RESERVED_ENV = {"PATH", "HOME", "USER", "SHELL", "TERM", "PWD", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH",
                "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"}
SERVICE = "agentwall-broker"


class BrokerError(Exception):
    pass


@dataclass
class Credential:
    name: str
    hosts: list[str]
    env: str
    prefix: str = ""  # placeholder prefix so client-side format checks pass (e.g. "ghp_", "sk-ant-")
    inject_body: bool = False  # also substitute inside request bodies (default: headers + URL only)
    allow_http: bool = False  # allow use over plain HTTP (the secret would cross the network unencrypted)
    created: float = field(default_factory=time.time)

    def matches(self, host: str) -> bool:
        from agentwall.guards.network import domain_matches

        return domain_matches(host.lower().rstrip("."), self.hosts)


def validate(cred: Credential) -> None:
    if not NAME_RE.match(cred.name):
        raise BrokerError("name must be 1-40 chars of a-z, 0-9, '-' or '_'")
    if not cred.hosts:
        raise BrokerError("bind the credential to at least one --host")
    for h in cred.hosts:
        if not HOST_RE.match(h) or h.startswith("*.") and h.count(".") < 2:
            raise BrokerError(f"invalid host {h!r} (use a hostname such as api.github.com or *.example.com)")
    if not ENV_RE.match(cred.env) or cred.env.upper() in RESERVED_ENV or cred.env.startswith("AGENTWALL_"):
        raise BrokerError(f"invalid or reserved environment variable name {cred.env!r}")
    if not re.match(r"^[A-Za-z0-9_.-]{0,20}$", cred.prefix):
        raise BrokerError("prefix may contain at most 20 of A-Z a-z 0-9 . _ -")


# ----------------------------------------------------------------------------- backends
class FileBackend:
    name = "file"

    def __init__(self, key_path: Path | None = None, vault_path: Path | None = None):
        self.key_path = key_path or paths.config_dir() / "broker" / "master.key"
        self.vault_path = vault_path or paths.state_dir() / "broker" / "vault.json"

    def _key(self, create: bool) -> bytes | None:
        try:
            data = self.key_path.read_bytes()
            if len(data) == 32:
                return data
            raise BrokerError(f"{self.key_path} is corrupt (expected 32 bytes)")
        except FileNotFoundError:
            if not create:
                return None
        paths.ensure_private_dir(self.key_path.parent)
        key = os.urandom(32)
        fd = os.open(self.key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        return key

    @staticmethod
    def _keys(master: bytes) -> tuple[bytes, bytes]:
        return (hmac.new(master, b"agentwall-broker enc v1", hashlib.sha256).digest(),
                hmac.new(master, b"agentwall-broker mac v1", hashlib.sha256).digest())

    @staticmethod
    def _stream(key: bytes, nonce: bytes, n: int) -> bytes:
        out = bytearray()
        ctr = 0
        while len(out) < n:
            out += hmac.new(key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
            ctr += 1
        return bytes(out[:n])

    def encrypt(self, master: bytes, name: str, value: str) -> dict[str, str]:
        enc, mac = self._keys(master)
        nonce = os.urandom(16)
        pt = value.encode()
        ct = bytes(a ^ b for a, b in zip(pt, self._stream(enc, nonce, len(pt))))
        tag = hmac.new(mac, name.encode() + b"\0" + nonce + ct, hashlib.sha256).digest()
        b64 = base64.b64encode
        return {"n": b64(nonce).decode(), "c": b64(ct).decode(), "t": b64(tag).decode()}

    def decrypt(self, master: bytes, name: str, rec: dict[str, str]) -> str:
        enc, mac = self._keys(master)
        nonce, ct, tag = (base64.b64decode(rec[k]) for k in ("n", "c", "t"))
        want = hmac.new(mac, name.encode() + b"\0" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(want, tag):
            raise BrokerError(f"credential {name!r}: vault integrity check failed")
        return bytes(a ^ b for a, b in zip(ct, self._stream(enc, nonce, len(ct)))).decode()

    def _load(self) -> dict[str, Any]:
        try:
            return json.loads(self.vault_path.read_text())
        except FileNotFoundError:
            return {}
        except ValueError as exc:
            raise BrokerError(f"{self.vault_path} is corrupt: {exc}")

    def _save(self, data: dict[str, Any]) -> None:
        _write_private(self.vault_path, json.dumps(data, indent=1))

    def set(self, name: str, value: str) -> None:
        master = self._key(create=True)
        data = self._load()
        data[name] = self.encrypt(master, name, value)
        self._save(data)

    def get(self, name: str) -> str | None:
        master = self._key(create=False)
        rec = self._load().get(name)
        if master is None or rec is None:
            return None
        return self.decrypt(master, name, rec)

    def delete(self, name: str) -> None:
        data = self._load()
        if data.pop(name, None) is not None:
            self._save(data)


class _CliBackend:
    name = "cli"
    exe = ""

    def available(self) -> bool:
        return shutil.which(self.exe) is not None

    def _run(self, args: list[str], input: str | None = None) -> subprocess.CompletedProcess:
        try:
            return subprocess.run([self.exe, *args], input=input, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BrokerError(f"{self.exe} failed: {exc}")


class SecretToolBackend(_CliBackend):
    name = "keyring"
    exe = "secret-tool"

    def set(self, name: str, value: str) -> None:
        p = self._run(["store", f"--label=AgentWall credential {name}", "service", SERVICE, "name", name], value)
        if p.returncode != 0:
            raise BrokerError(f"secret-tool store failed: {p.stderr.strip()}")

    def get(self, name: str) -> str | None:
        p = self._run(["lookup", "service", SERVICE, "name", name])
        return p.stdout if p.returncode == 0 and p.stdout else None

    def delete(self, name: str) -> None:
        self._run(["clear", "service", SERVICE, "name", name])


class KeychainBackend(_CliBackend):
    name = "keychain"
    exe = "security"

    def set(self, name: str, value: str) -> None:
        # -U updates an existing item; the value is passed as an argument (briefly visible to the same user's ps).
        p = self._run(["add-generic-password", "-U", "-s", SERVICE, "-a", name, "-w", value])
        if p.returncode != 0:
            raise BrokerError(f"security add-generic-password failed: {p.stderr.strip()}")

    def get(self, name: str) -> str | None:
        p = self._run(["find-generic-password", "-s", SERVICE, "-a", name, "-w"])
        return p.stdout.rstrip("\n") if p.returncode == 0 else None

    def delete(self, name: str) -> None:
        self._run(["delete-generic-password", "-s", SERVICE, "-a", name])


def backend_for(name: str):
    if name == "file":
        return FileBackend()
    if name == "keyring":
        b = SecretToolBackend()
        if not b.available():
            raise BrokerError("backend 'keyring' needs secret-tool (libsecret) on PATH")
        return b
    if name == "keychain":
        b = KeychainBackend()
        if not b.available():
            raise BrokerError("backend 'keychain' needs the macOS 'security' tool")
        return b
    if name == "auto":
        return backend_for("keychain" if sys.platform == "darwin" and KeychainBackend().available() else "file")
    raise BrokerError(f"unknown backend {name!r}")


# ----------------------------------------------------------------------------- store
def _write_private(path: Path, text: str) -> None:
    paths.ensure_private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


class CredentialStore:
    def __init__(self, meta_path: Path | None = None):
        self.meta_path = meta_path or paths.config_dir() / "broker" / "credentials.json"

    def _load(self) -> dict[str, Any]:
        try:
            return json.loads(self.meta_path.read_text())
        except FileNotFoundError:
            return {"version": 1, "credentials": {}}
        except ValueError as exc:
            raise BrokerError(f"{self.meta_path} is corrupt: {exc}")

    def _save(self, data: dict[str, Any]) -> None:
        _write_private(self.meta_path, json.dumps(data, indent=2, sort_keys=True))

    def list(self) -> list[tuple[Credential, str]]:
        out = []
        for name, rec in sorted(self._load()["credentials"].items()):
            backend = rec.pop("backend", "file")
            fields = {k: v for k, v in rec.items() if k in Credential.__dataclass_fields__}
            out.append((Credential(name=name, **{k: v for k, v in fields.items() if k != "name"}), backend))
        return out

    def get(self, name: str) -> tuple[Credential, str] | None:
        return next(((c, b) for c, b in self.list() if c.name == name), None)

    def add(self, cred: Credential, value: str, backend: str = "auto") -> str:
        validate(cred)
        if not value or len(value) < 4:
            raise BrokerError("the secret value is empty or too short")
        if "\n" in value.strip("\n"):
            raise BrokerError("the secret value must be a single line")
        value = value.strip("\n")
        data = self._load()
        clash = [n for n, r in data["credentials"].items() if r.get("env") == cred.env and n != cred.name]
        if clash:
            raise BrokerError(f"environment variable {cred.env} is already used by credential {clash[0]!r}")
        b = backend_for(backend)
        old = data["credentials"].get(cred.name)
        if old and old.get("backend") not in (None, b.name):
            backend_for(old["backend"]).delete(cred.name)
        b.set(cred.name, value)
        rec = asdict(cred)
        rec.pop("name")
        rec["backend"] = b.name
        data["credentials"][cred.name] = rec
        self._save(data)
        return b.name

    def remove(self, name: str) -> bool:
        data = self._load()
        rec = data["credentials"].pop(name, None)
        if rec is None:
            return False
        try:
            backend_for(rec.get("backend", "file")).delete(name)
        finally:
            self._save(data)
        return True

    def secret(self, name: str) -> str:
        got = self.get(name)
        if got is None:
            raise BrokerError(f"no credential named {name!r}")
        cred, backend = got
        value = backend_for(backend).get(name)
        if not value:
            raise BrokerError(f"credential {name!r} has no value in the {backend} backend")
        return value
