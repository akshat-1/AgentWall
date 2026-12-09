"""Per-session credential mediation (OPT-03).

At session start every selected credential gets a fresh random **placeholder**
that is put in the agent's environment under the credential's variable name.
The real value stays in the supervisor.

For requests to a credential's bound hosts the egress proxy terminates TLS with
a leaf certificate from a **per-session CA** (``nameConstraints`` limit it to the
bound hosts; it expires in 2 days and its key never enters the sandbox), swaps
placeholders for real secrets in the request line and headers (and body if the
credential opts in), and masks real secrets in the response. Placeholders sent
anywhere else are blocked (``broker.wrong_host``).
"""

from __future__ import annotations

import os
import secrets as pysecrets
import shutil
import ssl
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from agentwall import paths
from agentwall.secrets_broker.store import BrokerError, Credential, CredentialStore

SYSTEM_BUNDLES = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                  "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/usr/local/etc/openssl/cert.pem",
                  "/opt/homebrew/etc/openssl@3/cert.pem"]


def system_bundle() -> str | None:
    v = ssl.get_default_verify_paths()
    for cand in [v.cafile, v.openssl_cafile, *SYSTEM_BUNDLES]:
        if cand and os.path.isfile(cand):
            return cand
    return None


def _openssl(args: list[str], cwd: Path) -> None:
    exe = shutil.which("openssl")
    if not exe:
        raise BrokerError("the credential broker needs the openssl command-line tool")
    p = subprocess.run([exe, *args], cwd=cwd, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise BrokerError(f"openssl {args[0]} failed: {p.stderr.strip()[:300]}")


def make_session_ca(workdir: Path, hosts: list[str], label: str) -> tuple[Path, Path, Path]:
    """Create a name-constrained CA and a leaf for ``hosts``. Returns (ca.pem, leaf.pem, leaf.key)."""
    paths.ensure_private_dir(workdir)
    permitted = ",".join(f"permitted;DNS:{h[1:] if h.startswith('*.') else h}" for h in sorted(set(hosts)))
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    _openssl(["req", "-x509", "-new", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
              "-subj", f"/CN=AgentWall session CA {label}/O=AgentWall (local, temporary)",
              "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign",
              "-addext", f"nameConstraints=critical,{permitted}"], workdir)
    san = ",".join(f"DNS:{h}" for h in sorted(set(hosts)))
    (workdir / "leaf.ext").write_text(
        f"subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    _openssl(["req", "-new", *ec, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", f"/CN={sorted(hosts)[0]}"],
             workdir)
    _openssl(["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2",
              "-set_serial", str(int.from_bytes(os.urandom(8), "big")), "-extfile", "leaf.ext", "-out", "leaf.pem"],
             workdir)
    for f in ("ca.key", "leaf.key"):
        os.chmod(workdir / f, 0o600)
    (workdir / "ca.key").unlink()  # nothing else will ever be signed by this CA
    (workdir / "leaf.csr").unlink()
    return workdir / "ca.pem", workdir / "leaf.pem", workdir / "leaf.key"


def make_placeholder(cred: Credential) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return f"{cred.prefix}AWPH" + "".join(pysecrets.choice(alphabet) for _ in range(32))


@dataclass
class Live:
    cred: Credential
    secret: str
    placeholder: str


@dataclass
class BrokerSession:
    live: list[Live]
    workdir: Path | None = None
    ca_pem: Path | None = None
    bundle: Path | None = None
    server_ctx: ssl.SSLContext | None = None
    upstream_ctx: ssl.SSLContext | None = None
    warnings: list[str] = field(default_factory=list)

    # ---------------------------------------------------------------- setup
    @classmethod
    def create(cls, session_id: str, rt: Path, select: list[str] | None = None,
               store: CredentialStore | None = None) -> "BrokerSession | None":
        store = store or CredentialStore()
        creds = [c for c, _ in store.list()]
        if select is not None:
            unknown = sorted(set(select) - {c.name for c in creds})
            if unknown:
                raise BrokerError(f"unknown credential(s): {', '.join(unknown)}")
            creds = [c for c in creds if c.name in select]
        if not creds:
            return None
        live = [Live(c, store.secret(c.name), make_placeholder(c)) for c in creds]
        workdir = paths.state_dir() / "broker" / "sessions" / session_id
        hosts = sorted({h for c in creds for h in c.hosts})
        ca, leaf, key = make_session_ca(workdir, hosts, session_id)
        bs = cls(live=live, workdir=workdir)
        # Public CA material for the sandbox (runtime dir is visible to the agent; the keys are not).
        bs.ca_pem = rt / "agentwall-ca.pem"
        shutil.copyfile(ca, bs.ca_pem)
        sysb = system_bundle()
        if sysb:
            bs.bundle = rt / "ca-bundle.pem"
            bs.bundle.write_bytes(Path(sysb).read_bytes().rstrip(b"\n") + b"\n" + ca.read_bytes())
        else:
            bs.warnings.append("no system CA bundle found: only Node.js clients will trust the broker certificate")
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.minimum_version = ssl.TLSVersion.TLSv1_2
        sctx.load_cert_chain(leaf, key)
        sctx.set_alpn_protocols(["http/1.1"])
        bs.server_ctx = sctx
        uctx = ssl.create_default_context()
        test_ca = os.environ.get("AGENTWALL_UNSAFE_TEST_UPSTREAM_CA")
        if test_ca:
            uctx.load_verify_locations(test_ca)
        uctx.set_alpn_protocols(["http/1.1"])
        bs.upstream_ctx = uctx
        os.chmod(key, 0o600)
        return bs

    def close(self) -> None:
        if self.workdir and self.workdir.exists():
            shutil.rmtree(self.workdir, ignore_errors=True)

    # ------------------------------------------------------------------ env
    def env(self) -> dict[str, str]:
        out = {lv.cred.env: lv.placeholder for lv in self.live}
        if self.ca_pem:
            out["NODE_EXTRA_CA_CERTS"] = str(self.ca_pem)
        if self.bundle:
            for k in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"):
                out[k] = str(self.bundle)
        return out

    def describe(self) -> list[dict[str, object]]:
        return [{"name": lv.cred.name, "hosts": lv.cred.hosts, "env": lv.cred.env} for lv in self.live]

    # ---------------------------------------------------------------- routing
    def bound(self, host: str) -> list[Live]:
        return [lv for lv in self.live if lv.cred.matches(host)]

    def intercepts(self, host: str) -> bool:
        return bool(self.bound(host))

    @property
    def placeholders(self) -> list[str]:
        return [lv.placeholder for lv in self.live]

    @property
    def secret_values(self) -> dict[str, str]:
        return {f"broker:{lv.cred.name}": lv.secret for lv in self.live}

    def present(self, *texts: str) -> list[Live]:
        return [lv for lv in self.live if any(lv.placeholder in t for t in texts if t)]

    def misdirected(self, host: str, *texts: str) -> list[str]:
        """Names of credentials whose placeholder appears in a request to a host they are not bound to."""
        return [lv.cred.name for lv in self.present(*texts) if not lv.cred.matches(host)]

    def neutralize(self, text: str) -> str:
        for lv in self.live:
            text = text.replace(lv.placeholder, f"[agentwall-credential:{lv.cred.name}]")
        return text

    def swap(self, host: str, text: str) -> str:
        for lv in self.bound(host):
            text = text.replace(lv.placeholder, lv.secret)
        return text

    def swap_bytes(self, host: str, data: bytes, body: bool = False) -> bytes:
        for lv in self.bound(host):
            if body and not lv.cred.inject_body:
                continue
            data = data.replace(lv.placeholder.encode(), lv.secret.encode())
        return data

    # ------------------------------------------------------------- responses
    def masks(self) -> list[tuple[bytes, bytes]]:
        """(secret, same-length mask): masking never changes lengths, so HTTP framing stays valid."""
        out = []
        for lv in self.live:
            s = lv.secret.encode()
            tag = f"[agentwall:{lv.cred.name}]".encode()
            out.append((s, (tag + b"*" * len(s))[:len(s)] if len(s) >= len(tag) else b"*" * len(s)))
        return out


class Masker:
    """Streaming replacement of secrets by same-length masks (handles secrets split across reads)."""

    def __init__(self, masks: list[tuple[bytes, bytes]]):
        self.masks = [m for m in masks if m[0]]
        self.tail = b""

    def feed(self, data: bytes) -> bytes:
        buf = self.tail + data
        for s, m in self.masks:
            buf = buf.replace(s, m)
        # Hold back only a suffix that could be the start of a secret, so streams (SSE) are not delayed.
        keep = 0
        for s, _ in self.masks:
            for k in range(min(len(s) - 1, len(buf)), keep, -1):
                if buf.endswith(s[:k]):
                    keep = k
                    break
        self.tail = buf[len(buf) - keep:] if keep else b""
        return buf[:len(buf) - keep]

    def flush(self) -> bytes:
        out, self.tail = self.tail, b""
        return out
