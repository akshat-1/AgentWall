"""``agentwall diff <step>`` and ``agentwall undo <step>``."""

from __future__ import annotations

import sys

import click

from agentwall.audit.store import AuditStore
from agentwall.snapshots import ops


def _locate(step: str, session_id: str | None) -> ops.Step:
    store = AuditStore()
    try:
        return ops.locate(store, step, session_id)
    except ops.StepError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


def diff_cmd(step: str, session_id: str | None, stat: bool) -> None:
    st = _locate(step, session_id)
    try:
        d = ops.diff(st, stat=stat)
    except ops.StepError as exc:
        raise click.ClickException(str(exc)) from exc
    ev = st.event
    if ev:
        click.echo(click.style(f"step {st.step} · {ev['actor']} · {ev['action_type']}: {ev['target'][:120]}", bold=True))
    if d.live:
        click.echo("(no post-step snapshot: the action did not report completion; diffing against now)", err=True)
    out = d.text
    click.echo(out if out.strip() else "(no changes)", nl=not out.endswith("\n"))


def undo_cmd(step: str, session_id: str | None, yes: bool) -> None:
    st = _locate(step, session_id)
    try:
        plan = ops.plan_undo(st)
    except ops.StepError as exc:
        raise click.ClickException(str(exc)) from exc
    changes, ev = plan.changes, st.event
    if not changes:
        click.echo(f"Workspace already matches the state before step {st.step}; nothing to undo.")
        return
    what = f"step {st.step}" + (f" ({ev['action_type']}: {ev['target'][:80]})" if ev else "")
    click.echo(f"Undo {what} in {st.repo.ws}: {len(changes)} path(s) will change:")
    sym = {"A": click.style("restore", fg="green"), "D": click.style("remove ", fg="red"),
           "M": click.style("revert ", fg="yellow"), "T": click.style("retype ", fg="yellow")}
    for status, rel in changes[:40]:
        click.echo(f"  {sym.get(status, status)} {rel}")
    if len(changes) > 40:
        click.echo(f"  … and {len(changes) - 40} more")
    if not yes:
        if not sys.stdin.isatty():
            raise click.ClickException("refusing to undo without confirmation in a non-interactive shell (pass --yes)")
        click.confirm("Proceed?", abort=True)
    try:
        ops.apply_undo(plan)
    except ops.StepError as exc:
        raise click.ClickException(str(exc)) from exc
    log_undo(st, plan, via="cli")
    click.echo(click.style(f"✓ Restored workspace to its state before step {st.step}.", fg="green")
               + f" To revert this undo: agentwall undo {plan.safety} --session {st.session_id[:12]}")


def log_undo(st: ops.Step, plan: ops.UndoPlan, via: str) -> None:
    """Record the rollback in the session's (hash-chained) audit trail."""
    from agentwall.audit.schema import AuditEvent

    store = AuditStore()
    try:
        store.insert([AuditEvent(
            session_id=st.session_id, actor="user", action_type="session", target=f"undo step {st.step}",
            decision="AUTO_ALLOW", rule_id="session.undo", snapshot_ref=plan.safety,
            reason=f"User rolled back step {st.step} via {via}: {len(plan.changes)} path(s) restored. "
                   f"Revert with: agentwall undo {plan.safety} --session {st.session_id[:12]}",
            detail={"step": st.step, "revert_step": plan.safety, "via": via,
                    "changes": [{"status": s, "path": p} for s, p in plan.changes[:200]]},
        )])
    finally:
        store.close()
