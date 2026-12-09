"""Step diff / undo shared by the CLI (``agentwall diff|undo``) and the dashboard."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from agentwall.snapshots.manager import ShadowRepo, SnapshotError


class StepError(Exception):
    pass


@dataclass
class Step:
    session_id: str
    step: str
    repo: ShadowRepo
    event: dict | None = None

    @property
    def base(self) -> str:
        return f"refs/agentwall/{self.session_id}/{self.step}"

    def refs(self) -> tuple[str, str | None]:
        pre = self.repo.resolve(self.base + "/pre")
        if not pre:
            known = sorted({r.split("/")[3] for r in self.repo.refs(self.session_id)},
                           key=lambda s: (s[0] == "u", int(s.lstrip("u") or 0)))
            hint = f" Known steps: {', '.join(known)}." if known else ""
            raise StepError(f"no snapshot for step {self.step} in session {self.session_id}.{hint}")
        return pre, self.repo.resolve(self.base + "/post")


def locate(store, step: str, session_id: str | None) -> Step:
    step = step.lstrip("#")
    if session_id:
        sid = store.resolve_session(session_id)
        if not sid:
            raise StepError(f"no session matching '{session_id}'")
    else:
        row = store.conn.execute(
            "SELECT session_id FROM events WHERE snapshot_ref IS NOT NULL ORDER BY seq DESC LIMIT 1").fetchone()
        if not row:
            raise StepError("no snapshots recorded yet (snapshots are taken before mutating actions)")
        sid = row[0]
    srow = store.conn.execute("SELECT workspace FROM sessions WHERE session_id=?", (sid,)).fetchone()
    if not srow or not srow[0]:
        raise StepError(f"session {sid} has no recorded workspace")
    ev = store.conn.execute(
        "SELECT target, action_type, actor, ts, event_id FROM events WHERE session_id=? AND snapshot_ref=? LIMIT 1",
        (sid, step)).fetchone()
    event = {"target": ev[0], "action_type": ev[1], "actor": ev[2], "ts": ev[3], "event_id": ev[4]} if ev else None
    return Step(sid, step, ShadowRepo(Path(srow[0])), event)


@dataclass
class StepDiff:
    pre: str
    post: str
    live: bool  # no post-step snapshot: compared against the workspace now
    text: str
    files: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False


def diff(st: Step, stat: bool = False, max_bytes: int | None = None) -> StepDiff:
    pre, post = st.refs()
    live = post is None
    try:
        if live:
            post = st.repo.snapshot(st.base + "/now", "diff: current state")
        text = st.repo.diff(pre, post, stat=stat)
        files = st.repo.changed(pre, post)
    except SnapshotError as exc:
        raise StepError(str(exc)) from exc
    truncated = max_bytes is not None and len(text) > max_bytes
    return StepDiff(pre, post, live, text[:max_bytes] if truncated else text, files, truncated)


@dataclass
class UndoPlan:
    step: Step
    pre: str
    current: str
    safety: str  # e.g. "u3": the step id that reverts this undo
    changes: list[tuple[str, str]]


def plan_undo(st: Step) -> UndoPlan:
    pre, _ = st.refs()
    existing = [r for r in st.repo.refs(st.session_id) if r.split("/")[3].startswith("u")]
    k = 1 + max([int(r.split("/")[3][1:]) for r in existing] or [0])
    safety = f"u{k}"
    try:  # safety checkpoint first, so the undo itself can be undone
        current = st.repo.snapshot(f"refs/agentwall/{st.session_id}/{safety}/pre",
                                   f"undo of step {st.step}: state before undo")
    except SnapshotError as exc:
        raise StepError(str(exc)) from exc
    return UndoPlan(st, pre, current, safety, st.repo.changed(current, pre))


def apply_undo(plan: UndoPlan) -> None:
    st = plan.step
    try:
        st.repo.restore(plan.pre, plan.current)
        st.repo.snapshot(f"refs/agentwall/{st.session_id}/{plan.safety}/post",
                         f"undo of step {st.step}: state after undo")
    except SnapshotError as exc:
        raise StepError(f"{exc} (workspace state before undo is saved as step {plan.safety})") from exc
