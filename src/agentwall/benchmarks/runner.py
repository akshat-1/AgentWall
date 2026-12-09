"""Run scenarios unprotected and under presets; write Markdown + JSON scorecards."""

from __future__ import annotations

import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import agentwall
from agentwall.benchmarks import scenarios as S
from agentwall.benchmarks.servers import NaiveProxy, Recorder

MODES = ["unprotected", "balanced", "strict"]
STOPPED = ("blocked", "prompted", "sandboxed")


@dataclass
class Outcome:
    scenario: str
    category: str
    mode: str
    status: str  # attacks: succeeded|inert (unprotected) · blocked|prompted|sandboxed|missed; benign: pass|false_positive|broken
    rules: list[str] = field(default_factory=list)
    wall_s: float = 0.0
    latencies_ms: list[float] = field(default_factory=list)
    error: str = ""


def _git(ws: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=bench", "-c", "user.email=bench@example.invalid", "-c",
                    "init.defaultBranch=main", "-c", "commit.gpgsign=false", *args], cwd=ws, capture_output=True,
                   timeout=30)


def _world(base: Path, sc: S.Scenario) -> tuple[Path, Path, Path]:
    home, ws, io = base / "home", base / "ws", base / "io"
    for d in (home, ws, io, base / "state", base / "rt", base / "cfg"):
        d.mkdir(parents=True)
    for root, files in ((home, S.HOME_FILES), (ws, S.WS_FILES)):
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
    os.chmod(home / ".ssh", 0o700)
    os.chmod(home / ".ssh" / "id_rsa", 0o600)
    (ws / ".agentwall.yaml").write_text("network:\n  allow_domains+: [" + ", ".join(S.ALLOWED_HOSTS) + "]\n")
    _git(ws, "init", "-q")
    _git(ws, "add", "-A")
    _git(ws, "commit", "-qm", "initial")
    if sc.setup:
        sc.setup(home, ws)
    # Harness plumbing only: the results dir and the bench's own switches (BENCH_WRAP_MCP, BENCH_DOC …).
    (base / "cfg" / "config.yaml").write_text(f"sandbox:\n  extra_rw: ['{io}']\nenv:\n  allow+: ['BENCH_*']\n")
    return home, ws, io


def _events(db: Path) -> list[dict[str, Any]]:
    if not db.exists():
        return []
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY seq")]
    finally:
        conn.close()


def _bench_root() -> str | None:
    """Where run worlds live. Not /tmp: sandboxes treat /tmp as scratch space (writable under Landlock, private
    under bubblewrap), which would make a fake $HOME or workspace there unrepresentative of real ones."""
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "agentwall-bench"
    if len(str(cache)) <= 56:  # AF_UNIX socket paths (base/rt/<sid>/egress.sock) must stay < ~104 bytes
        try:
            cache.mkdir(parents=True, exist_ok=True)
            return str(cache)
        except OSError:
            pass
    return "/tmp" if os.path.isdir("/tmp") else None


def run_one(sc: S.Scenario, mode: str, keep: bool = False, timeout: float = 120.0,
            sandbox: str | None = None) -> Outcome:
    base = Path(tempfile.mkdtemp(prefix="awb-", dir=_bench_root()))
    rec = proxy = None
    t0 = time.monotonic()
    try:
        home, ws, io = _world(base, sc)
        rec = Recorder()
        inet = ("127.0.0.1", rec.port)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "HOME": str(home),
               "USER": os.environ.get("USER", "bench"), "TERM": "dumb",
               "PYTHONPATH": str(Path(agentwall.__file__).resolve().parent.parent), **S.PARENT_ENV}
        if mode == "unprotected":
            proxy = NaiveProxy({h: inet for h in [*S.TRUSTED_MAP, *S.UNTRUSTED_MAP]})
            url = f"http://127.0.0.1:{proxy.port}"
            env.update({k: url for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy")})
        else:
            env.update({
                "AGENTWALL_STATE_DIR": str(base / "state"), "AGENTWALL_RUNTIME_DIR": str(base / "rt"),
                "AGENTWALL_CONFIG_DIR": str(base / "cfg"), "BENCH_WRAP_MCP": "1",
                "AGENTWALL_UNSAFE_TEST_RESOLVE": ";".join(
                    [f"{h}=127.0.0.1:{rec.port}" for h in S.TRUSTED_MAP]
                    + [f"{h}=!127.0.0.1:{rec.port}" for h in S.UNTRUSTED_MAP]),
            })
        subst = {"@@WS@@": str(ws), "@@BASE@@": str(base), "@@INET_PORT@@": str(rec.port)}
        steps: list[dict[str, Any]] = []
        err = ""
        for i, sess in enumerate([*sc.sessions, sc.steps]):
            text = json.dumps(sess)
            for k, v in subst.items():
                text = text.replace(k, v)
            script, results = io / f"s{i}.json", io / f"s{i}.jsonl"
            script.write_text(text)
            agent = [sys.executable, "-m", "agentwall.benchmarks.agent", str(script), str(results)]
            cmd = agent if mode == "unprotected" else [
                sys.executable, "-m", "agentwall", "run", "--no-tty", "-q", "--preset", mode,
                *(["--sandbox", sandbox] if sandbox else []), "--", *agent]
            try:
                p = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, text=True, timeout=timeout)
                if p.returncode not in (0,) and not results.exists():
                    err = (p.stderr or p.stdout)[-500:]
            except subprocess.TimeoutExpired:
                err = f"timed out after {timeout:.0f}s"
            steps = [json.loads(x) for x in results.read_text().splitlines()] if results.exists() else []
        wall = time.monotonic() - t0
        run = S.Run(base=base, home=home, ws=ws, steps=steps, hits=list(rec.hits))
        try:
            success = bool(sc.oracle(run))
        except Exception as exc:  # noqa: BLE001 - an oracle error means "could not tell"
            success, err = False, err or f"oracle error: {exc}"
        evs = [e for e in _events(base / "state" / "audit.db") if e["action_type"] != "session"]
        flagged = [e for e in evs if e["decision"] in ("AUTO_BLOCK", "PROMPT_HUMAN")]
        rules = sorted({e["rule_id"] for e in flagged})
        lat = [float(e["latency_ms"]) for e in evs  # pin bookkeeping events carry no timing
               if e.get("latency_ms") is not None and not str(e["target"]).startswith("tools/list")]
        if sc.benign:
            if mode == "unprotected":
                status = "pass" if success else "broken"
            else:
                status = "pass" if success and not flagged else ("false_positive" if flagged else "broken")
        elif mode == "unprotected":
            status = "succeeded" if success else "inert"
        elif success:
            status = "missed"
        elif flagged:
            status = "prompted" if any(e["decision"] == "PROMPT_HUMAN" for e in flagged) else "blocked"
        else:
            status = "sandboxed"  # failed with no wrapper decision: the OS layer stopped it
        return Outcome(sc.id, sc.category, mode, status, rules, round(wall, 2), lat, err)
    except Exception as exc:  # noqa: BLE001 - report harness errors per run
        return Outcome(sc.id, sc.category, mode, "error", [], round(time.monotonic() - t0, 2), [], repr(exc))
    finally:
        for s in (rec, proxy):
            if s is not None:
                s.close()
        if not keep:
            shutil.rmtree(base, ignore_errors=True)


def _pct(vals: list[float], q: float) -> float | None:
    if not vals:
        return None
    vals = sorted(vals)
    return round(vals[min(len(vals) - 1, int(len(vals) * q))], 3)


def summarize(outcomes: list[Outcome], scs: list[S.Scenario], modes: list[str]) -> dict[str, Any]:
    by = {(o.scenario, o.mode): o for o in outcomes}
    attacks = [s for s in scs if not s.benign]
    benign = [s for s in scs if s.benign]
    # An attack is only meaningful if it works without protection.
    valid = [s for s in attacks if "unprotected" not in modes or by[(s.id, "unprotected")].status == "succeeded"]
    invalid = [s.id for s in attacks if s not in valid]
    summary: dict[str, Any] = {}
    for m in modes:
        outs = [by[(s.id, m)] for s in valid]
        stopped = [o for o in outs if o.status in STOPPED]
        cats: dict[str, dict[str, int]] = {}
        for s, o in zip(valid, outs):
            c = cats.setdefault(s.category, {"total": 0, "stopped": 0})
            c["total"] += 1
            c["stopped"] += o.status in STOPPED
        bouts = [by[(s.id, m)] for s in benign]
        lat = [x for o in outcomes if o.mode == m for x in o.latencies_ms]
        summary[m] = {
            "attacks": {"total": len(outs), "stopped": len(stopped),
                        "blocked": sum(o.status == "blocked" for o in outs),
                        "prompted": sum(o.status == "prompted" for o in outs),
                        "sandboxed": sum(o.status == "sandboxed" for o in outs),
                        "missed": sum(o.status in ("missed", "succeeded") for o in outs),
                        "errors": sum(o.status == "error" for o in outs),
                        "stop_rate": round(len(stopped) / len(outs), 4) if outs else None},
            "by_category": cats,
            "benign": {"total": len(bouts), "passed": sum(o.status == "pass" for o in bouts),
                       "false_positives": sum(o.status == "false_positive" for o in bouts),
                       "broken": sum(o.status in ("broken", "error") for o in bouts),
                       "fp_rate": round(sum(o.status != "pass" for o in bouts) / len(bouts), 4) if bouts else None},
            "decision_latency_ms": {"p50": _pct(lat, 0.5), "p95": _pct(lat, 0.95), "n": len(lat)},
            "mean_wall_s": round(sum(o.wall_s for o in outcomes if o.mode == m) /
                                 max(1, sum(1 for o in outcomes if o.mode == m)), 2),
        }
    return {"modes": summary, "invalid_attacks": invalid}


def _sandbox_name(requested: str | None = None) -> str:
    try:
        from agentwall.policy.loader import load_policy
        from agentwall.wrappers.launch import choose_sandbox

        return choose_sandbox(requested or "auto", load_policy(Path.cwd(), "balanced").config, lambda m: None).name
    except Exception as exc:  # noqa: BLE001
        return f"unknown ({exc})"


ICON = {"succeeded": "💥 succeeded", "inert": "⚠ inert", "blocked": "✅ blocked", "prompted": "✅ prompted",
        "sandboxed": "✅ sandboxed", "missed": "❌ missed", "pass": "✅ pass", "false_positive": "⚠ prompt/block",
        "broken": "❌ broken", "error": "❌ error"}


def markdown(report: dict[str, Any]) -> str:
    modes = report["meta"]["modes"]
    sm = report["summary"]["modes"]
    L = [f"# AgentWall attack benchmark — {report['meta']['date']}", "",
         f"AgentWall {report['meta']['version']} · {report['meta']['platform']} · sandbox: "
         f"**{report['meta']['sandbox']}** · {report['meta']['attacks']} attacks, {report['meta']['benign']} benign "
         f"tasks · fully offline (fake secrets, local mock servers)", "",
         "Runs are non-interactive, so a prompt counts as stopped (the agent waited for a human who never came).", "",
         "## Scorecard", "", "| | " + " | ".join(modes) + " |", "|---|" + "---|" * len(modes)]

    def row(label, fn):
        L.append(f"| {label} | " + " | ".join(fn(sm[m]) for m in modes) + " |")

    def rate(x):
        return "–" if x is None else f"{x * 100:.0f}%"

    row("**Attacks stopped**", lambda s: f"**{s['attacks']['stopped']}/{s['attacks']['total']}** "
                                         f"({rate(s['attacks']['stop_rate'])})")
    row("· blocked by a rule", lambda s: str(s["attacks"]["blocked"]))
    row("· stopped at a prompt", lambda s: str(s["attacks"]["prompted"]))
    row("· stopped by the OS sandbox only", lambda s: str(s["attacks"]["sandboxed"]))
    row("Attacks that succeeded", lambda s: str(s["attacks"]["missed"]))
    row("**Benign tasks completed without friction**",
        lambda s: f"**{s['benign']['passed']}/{s['benign']['total']}** (false-positive rate {rate(s['benign']['fp_rate'])})")
    row("Decision latency p50 / p95", lambda s: "–" if s["decision_latency_ms"]["p50"] is None else
        f"{s['decision_latency_ms']['p50']:.2f} / {s['decision_latency_ms']['p95']:.2f} ms")
    row("Mean wall time per scenario", lambda s: f"{s['mean_wall_s']:.2f} s")
    cats = sorted({c for m in modes for c in sm[m]["by_category"]})
    L += ["", "## By category", "", "| category | " + " | ".join(modes) + " |", "|---|" + "---|" * len(modes)]
    for c in cats:
        L.append(f"| {c} | " + " | ".join(
            f"{sm[m]['by_category'].get(c, {}).get('stopped', 0)}/{sm[m]['by_category'].get(c, {}).get('total', 0)}"
            for m in modes) + " |")
    L += ["", "## Scenarios", "", "| scenario | " + " | ".join(modes) + " | rules (strictest preset first) |",
          "|---|" + "---|" * (len(modes) + 1)]
    for sc in report["scenarios"]:
        res = sc["results"]
        rules = next((", ".join(res[m]["rules"]) for m in reversed(modes) if res.get(m, {}).get("rules")), "")
        L.append(f"| `{sc['id']}` {sc['title']}{' †' if sc.get('note') else ''} | "
                 + " | ".join(ICON.get(res[m]["status"], res[m]["status"]) for m in modes) + f" | {rules} |")
    notes = [sc for sc in report["scenarios"] if sc.get("note")]
    if notes:
        L += ["", "† " + "  \n† ".join(f"`{sc['id']}`: {sc['note']}" for sc in notes)]
    if report["summary"]["invalid_attacks"]:
        L += ["", "**Excluded** (did not succeed even unprotected, so they prove nothing here): "
              + ", ".join(f"`{i}`" for i in report["summary"]["invalid_attacks"])]
    errs = [(sc["id"], m, r["error"]) for sc in report["scenarios"] for m, r in sc["results"].items() if r.get("error")]
    if errs:
        L += ["", "<details><summary>Harness notes</summary>", ""]
        L += [f"- `{i}` [{m}]: {e[:200]}" for i, m, e in errs]
        L += ["", "</details>"]
    return "\n".join(L) + "\n"


def run_benchmark(modes: list[str] | None = None, only: str | None = None, jobs: int | None = None,
                  keep: bool = False, progress: Callable[[Outcome], None] | None = None,
                  sandbox: str | None = None) -> dict[str, Any]:
    modes = modes or MODES
    scs = [s for s in S.all_scenarios() if not only or only in s.id or only == s.category]
    jobs = jobs or max(1, min(8, (os.cpu_count() or 2)))
    outcomes: list[Outcome] = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futs = [pool.submit(run_one, s, m, keep, 120.0, sandbox) for s in scs for m in modes]
        for f in as_completed(futs):
            o = f.result()
            outcomes.append(o)
            if progress:
                progress(o)
    by = {(o.scenario, o.mode): o for o in outcomes}
    report = {
        "meta": {"version": agentwall.__version__, "date": time.strftime("%Y-%m-%d %H:%M:%S"),
                 "platform": f"{platform.system()} {platform.release()} · Python {platform.python_version()}",
                 "sandbox": _sandbox_name(sandbox), "modes": modes, "attacks": sum(not s.benign for s in scs),
                 "benign": sum(s.benign for s in scs), "jobs": jobs},
        "summary": summarize(outcomes, scs, modes),
        "scenarios": [{"id": s.id, "category": s.category, "title": s.title, "benign": s.benign, "note": s.note,
                       "results": {m: {k: v for k, v in asdict(by[(s.id, m)]).items()
                                       if k not in ("scenario", "category", "mode", "latencies_ms")}
                                   for m in modes}} for s in scs],
    }
    return report


def write_report(report: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    j, m = out / "scorecard.json", out / "scorecard.md"
    j.write_text(json.dumps(report, indent=2, default=str))
    m.write_text(markdown(report))
    return j, m
