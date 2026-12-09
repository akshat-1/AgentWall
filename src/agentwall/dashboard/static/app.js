"use strict";
// AgentWall dashboard. Audit data is attacker-influenced (commands, URLs, tool output): it is only
// ever rendered with textContent / DOM nodes, never parsed as HTML.
const CSRF = document.querySelector('meta[name="csrf"]').content;
const S = { sid: null, events: [], lastSeq: 0, filter: "notable", timer: null, session: null };

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : String(k));
  return n;
}
async function api(path, opts) {
  const r = await fetch(path, Object.assign({ credentials: "same-origin" }, opts || {}));
  const j = await r.json().catch(() => ({ error: r.statusText }));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
const pill = (text, cls) => el("span", { class: "pill " + (cls || text) }, text);
const short = (s, n) => (s && s.length > n ? s.slice(0, n) + "…" : s || "");
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");

function modal(...content) {
  const body = document.getElementById("modal-body");
  body.replaceChildren(...content);
  const d = document.getElementById("modal");
  if (!d.open) d.showModal();
}

async function loadSessions() {
  const list = await api("/api/sessions");
  const nav = document.getElementById("sessions");
  nav.replaceChildren(...list.map((s) => el("button", {
      class: s.session_id === S.sid ? "sel" : "", "data-sid": s.session_id,
      onclick: () => openSession(s.session_id) },
    el("div", {}, el("strong", {}, s.session_id.slice(0, 12)), " ",
       s.running ? pill("live") : pill(s.status || "?", "muted"),
       s.blocked ? pill(s.blocked + " blocked", "blocked") : null,
       s.prompted ? pill(s.prompted + " prompted", "prompted") : null),
    el("div", { class: "cmd" }, s.command || ""),
    el("div", { class: "muted" }, when(s.started), " · ", s.preset || ""))));
  if (!S.sid && list.length) openSession(list[0].session_id);
  if (!list.length) document.getElementById("view").replaceChildren(
    el("p", { class: "muted" }, "No sessions yet. Run an agent with `agentwall run -- <agent>`."));
}

async function openSession(sid) {
  S.sid = sid; S.events = []; S.lastSeq = 0;
  for (const b of document.querySelectorAll("nav button")) b.classList.toggle("sel", b.dataset.sid === sid);
  const [s, threats, ver] = await Promise.all([api(`/api/sessions/${sid}`), api(`/api/sessions/${sid}/threats`),
                                               api(`/api/sessions/${sid}/verify`)]);
  S.session = s;
  const view = document.getElementById("view");
  const chainOk = s.chain && s.chain.ok;
  const rec = ver.receipt;
  view.replaceChildren(
    el("h2", {}, "Session ", s.session_id, " ", s.running ? pill("live") : pill(s.status || "", "muted")),
    el("dl", {},
      el("dt", {}, "Command"), el("dd", {}, s.command || ""),
      el("dt", {}, "Workspace"), el("dd", {}, s.workspace || ""),
      el("dt", {}, "Preset / sandbox"), el("dd", {}, `${s.preset || "?"} · ${s.sandbox || "?"} · ${s.adapter || "?"}`),
      el("dt", {}, "Started / ended"), el("dd", {}, when(s.started), " → ", s.ended ? when(s.ended) : "running"),
      el("dt", {}, "Integrity"), el("dd", {},
        chainOk ? pill(`hash chain intact (${s.chain.count} events)`, "ok") : pill(`hash chain broken at event ${s.chain.first_bad}`, "blocked"),
        rec ? pill(`receipt ${rec.status}`, rec.status === "valid" ? "ok" : "blocked") : pill("no receipt yet", "muted"),
        " ", el("a", { href: `/api/sessions/${sid}/receipt`, download: "" }, "download signed receipt"),
        " · ", el("a", { href: `/api/sessions/${sid}/receipt?redact=1`, download: "" }, "redacted"))),
    el("h3", {}, `Threats (${threats.length})`),
    threats.length ? el("div", { class: "cards" }, threats.map(card)) : el("p", { class: "muted" }, "Nothing blocked, prompted or high-risk in this session."),
    el("h3", {}, "Timeline"),
    el("div", { class: "filters" },
      ["notable", "all", "blocked", "prompted", "steps"].map((f) => el("label", {},
        el("input", Object.assign({ type: "radio", name: "f", value: f, onchange: () => { S.filter = f; renderTimeline(); } },
                                  f === S.filter ? { checked: "" } : {})), " ", f)),
      el("input", { type: "search", id: "q", placeholder: "search target / rule", oninput: renderTimeline })),
    el("table", {}, el("thead", {}, el("tr", {}, ["#", "time", "actor", "type", "target", "rule", "outcome", "step"].map((h) => el("th", {}, h)))),
      el("tbody", { id: "tl" })));
  await pollEvents();
  clearInterval(S.timer);
  if (s.running) S.timer = setInterval(pollEvents, 2000);
}

function card(c) {
  return el("div", { class: "card sev-" + c.severity },
    el("div", {}, pill(c.severity), el("strong", {}, c.title), " ", el("span", { class: "muted" }, `×${c.count} · ${c.rule_id}`)),
    el("p", {}, c.why),
    el("p", {}, Object.entries(c.outcomes).map(([k, v]) => pill(`${v} ${k}`, k))),
    c.examples.map((x) => el("p", {}, el("button", { class: "linkish", onclick: () => showEvent(x.event_id) }, short(x.target, 140)))),
    el("p", { class: "muted" }, c.todo));
}

async function pollEvents() {
  if (!S.sid) return;
  const sid = S.sid;
  const evs = await api(`/api/sessions/${sid}/events?after=${S.lastSeq}`);
  if (sid !== S.sid) return;
  if (evs.length) { S.events.push(...evs); S.lastSeq = evs[evs.length - 1].seq; renderTimeline(); }
}

function renderTimeline() {
  const tb = document.getElementById("tl");
  if (!tb) return;
  const q = (document.getElementById("q").value || "").toLowerCase();
  const keep = (e) => {
    if (S.filter === "notable" && !e.notable) return false;
    if (S.filter === "blocked" && !["blocked", "denied"].includes(e.outcome)) return false;
    if (S.filter === "prompted" && e.decision !== "PROMPT_HUMAN") return false;
    if (S.filter === "steps" && !e.snapshot_ref) return false;
    return !q || (e.target + " " + e.rule_id + " " + e.actor).toLowerCase().includes(q);
  };
  tb.replaceChildren(...S.events.filter(keep).slice(-1500).map((e) => el("tr", { class: "ev", onclick: () => showEvent(e.event_id) },
    el("td", {}, e.seq), el("td", {}, new Date(e.timestamp).toLocaleTimeString()), el("td", {}, e.actor),
    el("td", {}, e.action_type), el("td", { class: "target" }, short(e.target, 160)), el("td", {}, e.rule_id),
    el("td", {}, pill(e.outcome)),
    el("td", {}, e.snapshot_ref ? el("button", { class: "linkish", onclick: (ev) => { ev.stopPropagation(); showDiff(e.snapshot_ref); } }, "#" + e.snapshot_ref) : ""))));
}

async function showEvent(id) {
  const e = await api(`/api/events/${id}`);
  const d = e.detail || {};
  modal(
    el("h2", {}, e.explain.title, " ", pill(e.outcome), pill(e.risk_level)),
    el("dl", {},
      el("dt", {}, "Actor"), el("dd", {}, e.actor),
      el("dt", {}, "Action"), el("dd", {}, e.action_type),
      el("dt", {}, "Target"), el("dd", {}, el("code", {}, e.target)),
      el("dt", {}, "Rule"), el("dd", {}, e.rule_id),
      el("dt", {}, "Reason"), el("dd", {}, e.reason),
      el("dt", {}, "Why it matters"), el("dd", {}, e.explain.why),
      el("dt", {}, "Resolution"), el("dd", {}, d.resolution || "—"),
      el("dt", {}, "Taint"), el("dd", {}, e.taint_state),
      el("dt", {}, "Time"), el("dd", {}, when(e.timestamp), ` · decided in ${e.latency_ms} ms`)),
    e.snapshot_ref ? el("p", {}, el("button", { class: "act", onclick: () => showDiff(e.snapshot_ref) }, `Show diff of step #${e.snapshot_ref}`)) : null,
    e.suggestions.length ? el("div", {}, el("h3", {}, "Make this permanent (.agentwall.yaml)"),
      e.suggestions.map((s) => el("div", { class: "banner" }, el("strong", {}, s.title), s.note ? el("p", { class: "muted" }, s.note) : null,
        s.yaml ? [el("pre", {}, s.yaml), el("button", { class: "act", onclick: (ev) => copy(s.yaml, ev.target) }, "Copy snippet")] : null))) : null,
    el("details", {}, el("summary", {}, "Raw event"), el("pre", {}, JSON.stringify(e, null, 2))));
}

async function copy(text, btn) {
  try { await navigator.clipboard.writeText(text); btn.textContent = "Copied"; }
  catch { btn.textContent = "Select the text above and copy it"; }
}

function diffPre(text) {
  return el("pre", {}, text.split("\n").map((ln) => el("span", {
    class: ln.startsWith("+") && !ln.startsWith("+++") ? "add" : ln.startsWith("-") && !ln.startsWith("---") ? "del" : ln.startsWith("@@") ? "hunk" : "" }, ln + "\n")));
}

async function showDiff(step) {
  const sid = S.sid;
  let d;
  try { d = await api(`/api/sessions/${sid}/steps/${step}/diff`); }
  catch (err) { modal(el("p", {}, String(err.message))); return; }
  const status = el("p", {});
  modal(
    el("h2", {}, `Step #${d.step}`, d.event ? ` · ${d.event.action_type}` : ""),
    d.event ? el("p", {}, el("code", {}, d.event.target)) : null,
    d.live ? el("p", { class: "muted" }, "No post-step snapshot (the action did not report completion): compared with the workspace now.") : null,
    el("p", {}, `${d.files.length} file(s) changed`, d.truncated ? " (diff truncated)" : ""),
    d.files.length ? diffPre(d.diff || "(binary or mode-only changes)") : el("p", { class: "muted" }, "No changes."),
    el("p", {}, el("button", { class: "act danger", onclick: () => undo(sid, d.step, status) }, `Roll back to before step #${d.step}`)),
    status);
}

async function undo(sid, step, status) {
  const warn = S.session && S.session.running ? "\n\nThe session is still running: the agent may be editing the same files." : "";
  if (!confirm(`Restore the workspace to its state before step #${step}? Later changes to the same files are reverted too. A safety snapshot is taken first, so this can be undone.${warn}`)) return;
  status.textContent = "Rolling back…";
  try {
    const r = await api(`/api/sessions/${sid}/steps/${step}/undo`, { method: "POST",
      headers: { "Content-Type": "application/json", "X-AgentWall-CSRF": CSRF }, body: JSON.stringify({ confirm: true }) });
    status.replaceChildren(r.noop ? "Nothing to undo: the workspace already matches." :
      el("span", { class: "ok" }, `Restored ${r.changed.length} path(s). To revert this rollback, use step #${r.revert_step} (agentwall undo ${r.revert_step} --session ${sid.slice(0, 12)}).`));
    S.lastSeq = 0; S.events = []; await pollEvents();
  } catch (err) { status.textContent = "Rollback failed: " + err.message; }
}

loadSessions().catch((e) => document.getElementById("view").replaceChildren(el("p", {}, String(e.message))));
setInterval(() => loadSessions().catch(() => {}), 10000);
