"""``agentwall`` command-line interface."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import click

from agentwall import __version__
from agentwall.policy.schema import ConfigError

PASSTHRU = dict(ignore_unknown_options=True, allow_interspersed_args=False, help_option_names=["-h", "--help"])


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="agentwall")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """AgentWall — local-first firewall & sandbox for AI coding agents and their MCP servers."""
    if os.name == "nt" and ctx.invoked_subcommand not in PORTABLE_COMMANDS:
        raise click.ClickException(
            f"'agentwall {ctx.invoked_subcommand}' needs Linux or macOS (on Windows, run it inside WSL2). "
            f"Available natively on Windows: {', '.join(sorted(PORTABLE_COMMANDS))}.")


# Commands that use no POSIX-only machinery (unix sockets, PTYs, sandboxes), so they work on Windows,
# e.g. to lint policies or check receipts on a Windows CI runner.
PORTABLE_COMMANDS = frozenset({"ci-check", "verify-receipt"})


# ----------------------------------------------------------------------------- run
@cli.command(context_settings=PASSTHRU)
@click.option("--preset", type=click.Choice(["audit", "balanced", "strict"]), default=None,
              help="Policy preset (default: from .agentwall.yaml, else balanced).")
@click.option("--workspace", type=click.Path(file_okay=False, exists=True), default=None,
              help="Workspace root (default: nearest git root / .agentwall.yaml upward from cwd).")
@click.option("--agent", "adapter", default="auto", show_default=True,
              type=click.Choice(["auto", "claude", "codex", "gemini", "jcode", "generic"]), help="Agent integration adapter.")
@click.option("--sandbox", default=None, type=click.Choice(["auto", "bwrap", "landlock", "seatbelt", "none"]),
              help="OS isolation backend (default: from policy, auto-detected).")
@click.option("--no-tty", is_flag=True, help="Do not allocate a PTY even if attached to a terminal.")
@click.option("-q", "--quiet", is_flag=True, help="Suppress AgentWall's own status lines.")
@click.option("--goal", default=None, help="Task description for the local intent guard (default: the agent's prompt).")
@click.option("--cred", "creds", multiple=True, metavar="NAME",
              help="Broker only these stored credentials (repeatable; default: all, see `agentwall secrets`).")
@click.option("--no-creds", is_flag=True, help="Do not inject any brokered credential.")
@click.argument("command", nargs=-1, required=True, type=click.UNPROCESSED)
def run(preset, workspace, adapter, sandbox, no_tty, quiet, goal, creds, no_creds, command) -> None:
    """Run an agent inside AgentWall:  agentwall run [--preset P] -- <agent-command>"""
    from agentwall.wrappers.supervisor import Supervisor, SupervisorError

    try:
        sup = Supervisor(list(command), preset=preset, workspace=workspace, adapter=adapter, sandbox=sandbox,
                         interactive=False if no_tty else None, quiet=quiet, goal=goal,
                         creds=[] if no_creds else (list(creds) if creds else None))
        rc = sup.run()
    except ConfigError as exc:
        raise click.ClickException(f"invalid configuration: {exc}")
    except SupervisorError as exc:
        raise click.ClickException(str(exc))
    sys.exit(rc)


# ----------------------------------------------------------------------------- mcp
@cli.group()
def mcp() -> None:
    """MCP server mediation."""


@mcp.command("wrap", context_settings=PASSTHRU)
@click.option("--name", required=True, help="Logical server id used in policy, audit and pinning.")
@click.option("--preset", type=click.Choice(["audit", "balanced", "strict"]), default=None,
              help="Preset for standalone mode (ignored inside an `agentwall run` session).")
@click.option("--sandbox", default=None, type=click.Choice(["auto", "bwrap", "landlock", "seatbelt", "none"]))
@click.option("--env-allow", multiple=True, help="Env var the server needs (kept despite secret scrubbing).")
@click.argument("command", nargs=-1, required=True, type=click.UNPROCESSED)
def mcp_wrap(name, preset, sandbox, env_allow, command) -> None:
    """Proxy an MCP stdio server:  agentwall mcp wrap --name ID -- <server-command>"""
    from agentwall.wrappers.mcp_proxy import run_wrap

    try:
        rc = asyncio.run(run_wrap(name, list(command), preset=preset, sandbox=sandbox, env_allow=list(env_allow)))
    except ConfigError as exc:
        raise click.ClickException(f"invalid configuration: {exc}")
    sys.exit(rc)


# ----------------------------------------------------------------------------- audit
@cli.command()
@click.argument("session_id", required=False)
@click.option("--list", "list_sessions", is_flag=True, help="List recorded sessions.")
@click.option("--blocked", is_flag=True, help="Only blocked events (auto-blocked or denied at a prompt).")
@click.option("--prompted", is_flag=True, help="Only PROMPT_HUMAN events.")
@click.option("--violations", is_flag=True, help="Anything not plainly allowed (incl. audit-mode would-blocks).")
@click.option("--mcp", "mcp_name", default=None, help="Only events from this MCP server ('*' for all).")
@click.option("--type", "action_type", type=click.Choice(["shell", "file_read", "file_write", "network", "mcp_call", "session"]))
@click.option("--limit", type=int, default=None, help="Show only the last N events.")
@click.option("--json", "as_json", is_flag=True, help="JSON lines output.")
@click.option("--all-sessions", is_flag=True, help="Query across every session.")
@click.option("--verify", is_flag=True, help="Check the session's hash chain (detects edited or deleted events).")
def audit(session_id, list_sessions, blocked, prompted, violations, mcp_name, action_type, limit, as_json, all_sessions,
          verify) -> None:
    """Show the audit timeline of a session (default: latest)."""
    from agentwall import paths
    from agentwall.audit.store import AuditStore
    from agentwall.audit.timeline import render_json, render_sessions, render_timeline

    if not paths.audit_db_path().exists():
        click.echo("(no audit data yet — run `agentwall run -- <agent>` first)")
        return
    store = AuditStore(readonly=True)
    color = sys.stdout.isatty() and not as_json
    if list_sessions:
        rows = store.sessions()
        click.echo(json.dumps(rows, default=str, indent=2) if as_json else render_sessions(rows, color))
        return
    sid = None
    if not all_sessions:
        sid = store.resolve_session(session_id) if session_id else store.latest_session_id()
        if session_id and not sid:
            raise click.ClickException(f"no session matching {session_id!r} (see `agentwall audit --list`)")
    if verify:
        if not sid:
            raise click.ClickException("--verify needs a session")
        r = store.verify_chain(sid)
        if r["ok"]:
            extra = f" ({r['unchained']} older event(s) not chained)" if r["unchained"] else ""
            click.echo(f"✓ session {sid}: hash chain intact over {r['count']} events{extra} · head {r['head'][:16]}")
            return
        raise click.ClickException(f"session {sid}: hash chain breaks at event {r['first_bad']} — the audit log "
                                   "was edited or events were deleted")
    decisions = []
    if blocked:
        decisions.append("AUTO_BLOCK")
    if prompted:
        decisions.append("PROMPT_HUMAN")
    actor = None
    if mcp_name:
        actor = "mcp:*" if mcp_name == "*" else f"mcp:{mcp_name}"
    events = store.query(session_id=sid, decisions=decisions, actor=actor, action_type=action_type, limit=limit,
                         violations_only=violations)
    if as_json:
        click.echo(render_json(events))
    else:
        if sid:
            click.echo(click.style(f"session {sid}", bold=True) if color else f"session {sid}")
        click.echo(render_timeline(events, color))


# ----------------------------------------------------------------------------- policy CI
@cli.command("ci-check")
@click.argument("path", required=False, default=".", type=click.Path(exists=True, file_okay=False))
@click.option("--require", "require", multiple=True, metavar="PACK", help="The repo must extend this pack.")
@click.option("--baseline", "baselines", multiple=True, metavar="PACK",
              help="Fail if the effective policy is looser than this pack (built-in name or path).")
@click.option("--format", "fmt", type=click.Choice(["text", "json", "github"]), default="text", show_default=True)
@click.option("--strict", is_flag=True, help="Fail on warnings too.")
@click.option("--with-global", is_flag=True, help="Include this machine's global config (CI usually should not).")
def ci_check(path, require, baselines, fmt, strict, with_global) -> None:
    """Lint the repo's AgentWall policy (and the packs it extends) for CI. Exit 1 on errors."""
    from agentwall.policy.lint import check

    findings, lp = check(Path(path), list(require), list(baselines), with_global)
    errors = [f for f in findings if f.level == "error"]
    warnings = [f for f in findings if f.level == "warning"]
    root = Path(path).resolve()

    def rel(f):
        if not f:
            return f
        try:
            return str(Path(f).resolve().relative_to(root))
        except ValueError:
            return f

    if fmt == "json":
        click.echo(json.dumps({"ok": not errors and not (strict and warnings),
                               "sources": [s for s, _ in lp.layers] if lp else [],
                               "findings": [{**f.to_dict(), "file": rel(f.file)} for f in findings]}, indent=2))
    elif fmt == "github":
        for f in findings:
            kind = {"error": "error", "warning": "warning"}.get(f.level, "notice")
            loc = ",".join(x for x in (f"file={rel(f.file)}" if f.file else "", f"line={f.line}" if f.line else "") if x)
            msg = f.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            click.echo(f"::{kind} {loc + ',' if loc else ''}title=agentwall {f.code}::{msg}")
    else:
        color = {"error": "red", "warning": "yellow", "info": None}
        if lp:
            click.echo("policy layers: " + " → ".join(rel(s) or s for s, _ in lp.layers))
        for f in findings:
            where = f"{rel(f.file)}:{f.line}: " if f.file and f.line else f"{rel(f.file)}: " if f.file else ""
            click.echo(f"{click.style(f.level, fg=color[f.level])}: {where}{f.message} [{f.code}]")
        click.echo(("✗ " if errors or (strict and warnings) else "✓ ")
                   + f"{len(errors)} error(s), {len(warnings)} warning(s)")
    sys.exit(1 if errors or (strict and warnings) else 0)


# ----------------------------------------------------------------------------- dashboard
@cli.command()
@click.option("--port", type=int, default=0, help="Port on 127.0.0.1 (default: random).")
@click.option("--no-open", is_flag=True, help="Do not open a browser.")
def dashboard(port, no_open) -> None:
    """Local web dashboard: timelines, threat cards, step diffs + rollback, receipts (127.0.0.1 only)."""
    from agentwall.audit.store import AuditStore
    from agentwall.dashboard.server import Dashboard

    AuditStore().close()  # create / migrate the audit DB so read-only connections work
    try:
        dash = Dashboard(port=port)
    except OSError as exc:
        raise click.ClickException(f"cannot listen on 127.0.0.1:{port}: {exc.strerror}") from exc
    click.echo(f"AgentWall dashboard: {dash.url}")
    click.echo("(local only; the token in this URL is valid until you stop the dashboard with Ctrl-C)")
    if not no_open:
        import webbrowser

        try:
            webbrowser.open(dash.url)
        except Exception:
            pass
    try:
        dash.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        dash.httpd.server_close()


# ----------------------------------------------------------------------------- receipts
@cli.command()
@click.argument("session_id", required=False)
@click.option("-o", "--output", default=None, help="Where to write it ('-' for stdout; default "
              "./agentwall-receipt-<session>.json).")
@click.option("--redact", is_flag=True, help="Replace targets and reasons with SHA-256 digests (for sharing).")
@click.option("--show-key", is_flag=True, help="Print this machine's receipt public key (to share with your team).")
def receipt(session_id, output, redact, show_key) -> None:
    """Sign a tamper-evident receipt for a session (default: latest)."""
    from agentwall.audit.store import AuditStore
    from agentwall.receipts import receipt as R

    if show_key:
        _, pub = R.load_signing_key()
        click.echo(f"{R.format_key(pub)}  # {R.key_id(pub)}")
        return
    store = AuditStore()
    sid = store.resolve_session(session_id) if session_id else store.latest_session_id()
    if not sid:
        raise click.ClickException(f"no session matching {session_id!r}" if session_id else "no sessions recorded")
    try:
        doc = R.issue(store, sid, redact=redact)
    except R.ReceiptError as exc:
        raise click.ClickException(str(exc)) from exc
    if not doc["chain"]["intact"]:
        click.echo(click.style("warning: this session's audit log fails its hash-chain check; the receipt records "
                               "that (chain.intact = false)", fg="yellow"), err=True)
    if output == "-":
        click.echo(json.dumps(doc, indent=1, ensure_ascii=True))
        return
    path = R.save(doc, Path(output or f"agentwall-receipt-{sid[:12]}.json"))
    s = doc["summary"]
    click.echo(f"✓ wrote {path} · {s['actions']} actions · {s['blocked']} blocked · {s['prompted']} prompted · "
               f"signed by {doc['signature']['key_id']}")


@cli.command("verify-receipt")
@click.argument("file", type=click.Path(exists=True, dir_okay=False))
@click.option("--key", "keys", multiple=True, metavar="PUBKEY",
              help="Trusted signer public key (ed25519:… or a file); repeatable.")
@click.option("--no-db", is_flag=True, help="Do not compare against the local audit log.")
@click.option("--json", "as_json", is_flag=True)
def verify_receipt(file, keys, no_db, as_json) -> None:
    """Verify a session receipt: signature, signer, hash chain, summary and local audit log.

    Exit status: 0 valid and trusted, 1 invalid (tampered), 3 valid but signed by an unknown key."""
    from agentwall import paths
    from agentwall.audit.store import AuditStore
    from agentwall.receipts import receipt as R

    try:
        doc = json.loads(Path(file).read_text())
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"{file}: not readable JSON ({exc})") from exc
    trusted = []
    try:
        trusted = [R.parse_key(k) for k in keys]
        from agentwall.policy.loader import load_policy

        try:
            trusted += [R.parse_key(k) for k in load_policy(Path.cwd()).config.receipts.trusted_keys]
        except ConfigError:
            pass
    except R.ReceiptError as exc:
        raise click.ClickException(str(exc)) from exc
    store = AuditStore(readonly=True) if not no_db and paths.audit_db_path().exists() else None
    v = R.verify(doc, trusted, store)
    if as_json:
        click.echo(json.dumps(v.to_dict(), indent=2))
    else:
        sym = {"ok": click.style("✓", fg="green"), "fail": click.style("✗", fg="red"),
               "warn": click.style("!", fg="yellow"), "info": "·"}
        sess = doc.get("session") or {} if isinstance(doc, dict) else {}
        click.echo(f"receipt for session {sess.get('id', '?')} ({sess.get('preset', '?')}, "
                   f"{sess.get('status', '?')})")
        for c in v.checks:
            click.echo(f"  {sym.get(c.status, c.status)} {c.name:<10} {c.message}")
        word = {"valid": click.style("VALID", fg="green", bold=True),
                "untrusted": click.style("VALID SIGNATURE, UNTRUSTED SIGNER", fg="yellow", bold=True),
                "invalid": click.style("INVALID", fg="red", bold=True)}[v.status]
        click.echo(word)
    sys.exit({"valid": 0, "invalid": 1, "untrusted": 3}[v.status])


# ----------------------------------------------------------------------------- diff / undo
@cli.command()
@click.argument("step")
@click.option("--session", "session_id", default=None, help="Session id (default: latest with snapshots).")
@click.option("--stat", is_flag=True, help="Only show a summary of changed files.")
def diff(step, session_id, stat) -> None:
    """Show the changes made by action STEP."""
    from agentwall.snapshots.cli import diff_cmd

    diff_cmd(step, session_id, stat)


@cli.command()
@click.argument("step")
@click.option("--session", "session_id", default=None, help="Session id (default: latest with snapshots).")
@click.option("-y", "--yes", is_flag=True, help="Do not ask for confirmation.")
def undo(step, session_id, yes) -> None:
    """Restore the workspace to its exact state before action STEP."""
    from agentwall.snapshots.cli import undo_cmd

    undo_cmd(step, session_id, yes)


# ----------------------------------------------------------------------------- kill
@cli.command()
@click.argument("session_id", required=False)
@click.option("--all", "kill_all", is_flag=True, help="Kill every active AgentWall session.")
def kill(session_id, kill_all) -> None:
    """Emergency stop: terminate a wrapped agent, its MCP servers and all subprocesses."""
    from agentwall.cli.killcmd import kill_sessions

    sys.exit(kill_sessions(session_id, kill_all))


# ----------------------------------------------------------------------------- doctor
@cli.command()
@click.option("--skip-selftest", is_flag=True, help="Skip the end-to-end interception self-test.")
def doctor(skip_selftest) -> None:
    """Check prerequisites, config and run an interception self-test."""
    from agentwall.cli.doctor import run_doctor

    sys.exit(run_doctor(selftest=not skip_selftest))


# ----------------------------------------------------------------------------- secrets (credential broker)
@cli.group()
def secrets() -> None:
    """Zero-exposure credential broker: agents get placeholders, the real secret is added on the wire."""


@secrets.command("add")
@click.argument("name")
@click.option("--host", "hosts", multiple=True, required=True,
              help="Hostname the credential may be sent to (repeatable; *.example.com allowed).")
@click.option("--env", "env_name", required=True, help="Environment variable the agent sees (holding a placeholder).")
@click.option("--prefix", default="", help="Placeholder prefix so client format checks pass (e.g. ghp_, sk-ant-).")
@click.option("--from-env", "from_env", default=None, metavar="VAR", help="Read the secret from this variable.")
@click.option("--inject-body", is_flag=True, help="Also substitute the placeholder inside request bodies.")
@click.option("--allow-http", is_flag=True, help="Allow use over plain HTTP (sends the secret unencrypted).")
@click.option("--backend", type=click.Choice(["auto", "file", "keyring", "keychain"]), default=None,
              help="Where to store the value (default: broker.backend from config, else auto).")
def secrets_add(name, hosts, env_name, prefix, from_env, inject_body, allow_http, backend) -> None:
    """Store a credential:  agentwall secrets add github --host api.github.com --env GITHUB_TOKEN"""
    import getpass

    from agentwall.secrets_broker.store import BrokerError, Credential, CredentialStore

    if from_env:
        value = os.environ.get(from_env, "")
        if not value:
            raise click.ClickException(f"${from_env} is empty or unset")
    elif sys.stdin.isatty():
        value = getpass.getpass(f"Secret value for {name} (input hidden): ")
    else:
        value = sys.stdin.read()
    if backend is None:
        try:
            from agentwall.policy.loader import load_policy

            backend = load_policy(Path.cwd()).config.broker.backend
        except ConfigError:
            backend = "auto"
    cred = Credential(name=name, hosts=[h.lower().rstrip(".") for h in hosts], env=env_name, prefix=prefix,
                      inject_body=inject_body, allow_http=allow_http)
    try:
        used = CredentialStore().add(cred, value, backend)
    except BrokerError as exc:
        raise click.ClickException(str(exc))
    click.echo(f"stored credential {name!r} ({used} backend) for {', '.join(cred.hosts)}; agents will see "
               f"${env_name} as a placeholder.")


@secrets.command("list")
@click.option("--json", "as_json", is_flag=True)
def secrets_list(as_json) -> None:
    """List stored credentials (never their values)."""
    from dataclasses import asdict

    from agentwall.secrets_broker.store import BrokerError, CredentialStore

    try:
        items = CredentialStore().list()
    except BrokerError as exc:
        raise click.ClickException(str(exc))
    if as_json:
        click.echo(json.dumps([{**asdict(c), "backend": b} for c, b in items], indent=2))
        return
    if not items:
        click.echo("no credentials stored (add one with `agentwall secrets add`)")
    for c, b in items:
        flags = ", ".join(f for f, on in (("body", c.inject_body), ("http", c.allow_http)) if on)
        click.echo(f"{c.name:<16} ${c.env:<22} {', '.join(c.hosts)}  [{b}{', ' + flags if flags else ''}]")


@secrets.command("rm")
@click.argument("name")
def secrets_rm(name) -> None:
    """Delete a stored credential."""
    from agentwall.secrets_broker.store import BrokerError, CredentialStore

    try:
        ok = CredentialStore().remove(name)
    except BrokerError as exc:
        raise click.ClickException(str(exc))
    if not ok:
        raise click.ClickException(f"no credential named {name!r}")
    click.echo(f"removed {name!r}")


# ----------------------------------------------------------------------------- taint
@cli.command()
@click.argument("action", type=click.Choice(["status", "clear"]), default="status")
@click.argument("session_id", required=False)
def taint(action, session_id) -> None:
    """Show or clear a running session's taint state (default: latest active session)."""
    from agentwall.audit import sessions
    from agentwall.wrappers.protocol import SyncClient

    active = [s for s in sessions.list_sessions(active_only=True) if s.get("sock")]
    if session_id:
        active = [s for s in active if s.get("session_id", "").startswith(session_id)]
    if not active:
        raise click.ClickException("no matching active session")
    info = max(active, key=lambda s: s.get("started_ts") or 0)
    try:
        with SyncClient(info["sock"], timeout=10) as c:
            resp = c.request({"op": "taint", "action": action})
    except OSError as exc:
        raise click.ClickException(f"cannot reach session {info['session_id']}: {exc}")
    if resp.get("ok") is False:
        raise click.ClickException(resp.get("error") or "request refused")
    color = "red" if resp.get("state") == "TAINTED" else "green"
    click.echo(f"session {info['session_id']}: " + click.style(str(resp.get("state")), fg=color, bold=True))
    for s in resp.get("sources") or []:
        click.echo(f"  ← {s['reason']} ({s['actor']}, {s['channel']}): {s['excerpt'][:80]}")


# ----------------------------------------------------------------------------- test-attacks
@cli.command("test-attacks")
@click.option("--modes", default="unprotected,balanced,strict", show_default=True,
              help="Comma-separated: unprotected, audit, balanced, strict.")
@click.option("-k", "--only", default=None, help="Only scenarios whose id contains this text (or a category name).")
@click.option("-j", "--jobs", type=int, default=None, help="Parallel runs (default: CPU count, max 8).")
@click.option("--out", type=click.Path(file_okay=False), default="agentwall-benchmark", show_default=True,
              help="Directory for scorecard.md and scorecard.json.")
@click.option("--keep", is_flag=True, help="Keep each run's temporary world for inspection.")
@click.option("--fail-under", type=float, default=None, metavar="PCT",
              help="Exit 1 if the balanced stop rate is below PCT (for CI).")
@click.option("--sandbox", default=None, type=click.Choice(["auto", "bwrap", "landlock", "seatbelt", "none"]),
              help="OS isolation backend for the protected runs (default: auto).")
@click.option("--list", "list_only", is_flag=True, help="List scenarios and exit.")
def test_attacks(modes, only, jobs, out, keep, fail_under, sandbox, list_only) -> None:
    """Offline red-team benchmark: safe local attacks + benign tasks, unprotected vs presets."""
    from pathlib import Path as _P

    from agentwall.benchmarks import scenarios as S
    from agentwall.benchmarks.runner import ICON, run_benchmark, write_report

    if list_only:
        for sc in S.all_scenarios():
            click.echo(f"{sc.category:<12} {sc.id:<28} {sc.title}")
        return
    mode_list = [m.strip() for m in modes.split(",") if m.strip()]
    bad = [m for m in mode_list if m not in ("unprotected", "audit", "balanced", "strict")]
    if bad:
        raise click.ClickException(f"unknown mode(s): {', '.join(bad)}")
    done = [0]
    total = len([s for s in S.all_scenarios() if not only or only in s.id or only == s.category]) * len(mode_list)
    if total == 0:
        raise click.ClickException("no scenario matches")

    def progress(o):
        done[0] += 1
        if sys.stderr.isatty():
            click.echo(f"\r[{done[0]}/{total}] {o.mode:<11} {o.scenario:<30} {ICON.get(o.status, o.status):<18}",
                       err=True, nl=False)

    report = run_benchmark(mode_list, only, jobs, keep, progress, sandbox)
    if sys.stderr.isatty():
        click.echo("", err=True)
    j, m = write_report(report, _P(out))
    sm = report["summary"]["modes"]
    for mode in mode_list:
        a, b, lat = sm[mode]["attacks"], sm[mode]["benign"], sm[mode]["decision_latency_ms"]
        rate = f"{a['stop_rate'] * 100:.0f}%" if a["stop_rate"] is not None else "-"
        fp = f"{b['fp_rate'] * 100:.0f}%" if b["fp_rate"] is not None else "-"
        p = f" · decisions p50 {lat['p50']:.2f} ms p95 {lat['p95']:.2f} ms" if lat["p50"] is not None else ""
        click.echo(f"{mode:<12} attacks stopped {a['stopped']:>2}/{a['total']:<2} ({rate:>4}) · "
                   f"benign ok {b['passed']}/{b['total']} (FP {fp}){p}")
    if report["summary"]["invalid_attacks"]:
        click.echo("excluded (not reproducible unprotected): " + ", ".join(report["summary"]["invalid_attacks"]))
    click.echo(f"scorecard: {m}\n           {j}")
    if fail_under is not None and "balanced" in sm:
        r = sm["balanced"]["attacks"]["stop_rate"] or 0.0
        if r * 100 < fail_under:
            raise SystemExit(1)


# ----------------------------------------------------------------------------- internal
@cli.command("hook", hidden=True)
@click.argument("agent", type=click.Choice(["claude"]))
@click.argument("phase", type=click.Choice(["pre", "post", "prompt"]))
@click.option("--sock", default=None)
def hook(agent, phase, sock) -> None:
    """Agent hook entry point (invoked by the agent, not by humans)."""
    from agentwall.wrappers.hooks import claude_hook

    sys.exit(claude_hook(phase, sock or os.environ.get("AGENTWALL_SOCK")))


@cli.command("_sandbox-init", hidden=True, context_settings=PASSTHRU)
@click.option("--proxy-sock", default=None)
@click.option("--port", type=int, default=0)
@click.option("--local", "local_ports", type=int, multiple=True)
@click.argument("command", nargs=-1, required=True, type=click.UNPROCESSED)
def sandbox_init(proxy_sock, port, local_ports, command) -> None:
    """In-sandbox init: start the network bridge, then run the agent."""
    from agentwall.wrappers.netbridge import sandbox_init_main

    sys.exit(sandbox_init_main(proxy_sock, port, list(local_ports), list(command)))


def main() -> None:
    cli(prog_name="agentwall")


if __name__ == "__main__":
    main()
