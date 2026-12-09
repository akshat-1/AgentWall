# AgentWall — Progress

Dev environment: `/home/akshat/Documents/Diffusion/.venv311` (Python 3.11.14), editable install
(`pip install -e . --no-deps`). Run tests with `python -m pytest -q`, lint with `python -m pyflakes src tests`.

Host verified: Linux 7.2 (zen), bubblewrap + unprivileged userns, Landlock ABI ≥ 6, git 2.55.

---

## Phase 1 — Wrapper Foundation, Presets, Audit Log & Kill Switch ✅ (gate passed)

| # | Task | Status | Notes |
|---|------|--------|-------|
| 1 | Scaffold project & CLI | ✅ | `pyproject.toml` (setuptools, console script `agentwall`), runtime deps only `click` + `PyYAML`; CI workflow (ubuntu+macos × py3.11/3.12). |
| 2 | Policy loader & presets | ✅ | `policy/schema.py` strict dataclass validator (`file:key.path: message`, did-you-mean hints); presets `audit/balanced/strict` YAML; merge preset → global → repo, `key+` appends; CLI `--preset` authoritative for `enforce`/`fail_mode`. Engine folds guards (most severe wins), fail-closed (`internal.error` → PROMPT) in balanced/strict, fail-open in audit, `would_be` recorded in audit mode. |
| 3 | Agent wrapper (`agentwall run`) | ✅ | Supervisor (asyncio): PTY proxy (raw mode, SIGWINCH, Ctrl-C passthrough) or inherited stdio; per-session shell shim baked with socket/session/fail-mode; bwrap overlays shim on `/usr/bin/bash` etc. (closes absolute-path bypass); `_sandbox-init` gives the agent the terminal's foreground pgrp; subreaper + PDEATHSIG; adapters for Claude Code (hooks + MCP rewrite via `--settings`/`--mcp-config --strict-mcp-config`), Codex (`-c` overrides), Gemini (system-settings override), generic. |
| 4 | MCP proxy (`agentwall mcp wrap`) | ✅ | Stdio JSON-RPC proxy, byte-identical forwarding, `tools/call` evaluated before forwarding (blocked → local `isError` result), `tools/list` logged + pinning hook point, inbound hook point for results; `Transport` ABC with `HttpTransport` placeholder; session mode (control socket, SO_PEERCRED registration) or standalone mode (own session). |
| 5 | Audit store & timeline | ✅ | SQLite WAL 0600, batching writer thread; `agentwall audit [sid] --list/--blocked/--prompted/--violations/--mcp/--type/--limit/--json`. |
| 6 | Kill switch & doctor | ✅ | `kill [sid|--all]` → SIGUSR2 → supervisor freezes (SIGSTOP) then SIGKILLs every descendant + MCP pids, logs `session.halt`; direct pgid fallback if supervisor is dead. `doctor` checks python/platform/isolation/git/config/state perms/runtime dir + real end-to-end shell & MCP self-test with remediation lines. |

**Gate 1 results** (`python -m pytest -q` → 55 passed, 6.1 s; `agentwall doctor` → exit 0, 10 ok):
- `test_phase1_audit.py`: audit mode logs every shell invocation (`sh -c`, absolute `/bin/sh` via `shell=True`, `$SHELL -c`, nested `bash -c`, script files incl. shells spawned inside them) and every MCP `tools/call` + `tools/list`; wrapped MCP responses are byte-identical to an unwrapped run; timestamps monotonic within the run window; canonical schema fields present.
- `test_kill.py`: `agentwall kill` terminates the agent, a `setsid` double-forked daemon, a background child and a wrapped MCP server (proxy + server), exit 137, `session.halt` logged; orphans are reaped at normal session end both under bwrap (pid-ns) and with `--sandbox none` (subreaper path).
- `test_doctor.py`: exit 0 on this host; missing bwrap / git print remediation; invalid config fails with `file:key` message.
- `test_tty.py`: PTY mode preserves isatty, window size, ANSI colors; Ctrl-C reaches the agent (exit code preserved); non-TTY SIGINT forwarding.
- Real-agent smoke: `agentwall run -- claude --version` works (adapter injected settings + wrapped 5 user MCP servers, no user config modified).

**Open edge cases / notes**
- Shim latency ≈ 40–50 ms per shell invocation (Python `-IS` startup + socket round-trip); policy evaluation itself is sub-millisecond.
- Without bwrap (Landlock / Seatbelt / none) absolute-path `/bin/sh` calls bypass the PATH shim; OS-level file/network rules still apply.
- Codex & Gemini adapters are implemented from documented config formats; neither CLI is installed here → runtime-unverified.
- Claude Code under enforce-mode bwrap: `~/.claude.json` writes rely on the file being bind-mounted rw; atomic-rename writes into `$HOME` may fail — needs a manual interactive check.
- macOS paths (Seatbelt profile, `ps`-based process tracking) are unit-level only; needs manual verification on a Mac.

---

## Phase 2 — Containment Walls (Filesystem, Secrets, Network) ✅

| Task | Status | Notes |
|---|---|---|
| `guards/filesystem.py` | ✅ | literal + realpath checks (symlink escape incl. bare in-workspace symlink names), read-deny / write-deny / `.env*` / protected writes / outside-workspace writes; shlex path extraction for shell (redirects, cp/mv/tee/sed -i/dd); MCP arg path extraction; tmp allowance never covers `$HOME` |
| `guards/secrets.py` | ✅ | env scrub (baseline + adapter `env_allow`, `--env-allow` for wrapped MCP servers, off in audit); DLP: provider regexes, PEM, JWT, basic-auth URLs, assignments, entropy, known env values in raw/b64/url/hex; recursive decode depth 2; inbound redactor |
| `guards/network.py` | ✅ | allowlist w/ wildcards, deny list, SSRF (decimal/octal/hex/short IPv4, mapped IPv6, metadata hosts, private/CGNAT), DNS-rebinding check on all resolved IPs, local port opt-in |
| `guards/shell.py` + `snapshots/classify.py` | ✅ | catastrophic → block (`rm -rf /`, mkfs, raw dd, fork bomb); risky → prompt (curl\|sh, force push, sudo, chmod 777, reset --hard, publish); quoted strings ignored for prompt rules; strict: mutating commands prompt |
| Egress proxy | ✅ | CONNECT host-only (connects to validated IP), plain-HTTP full DLP on URL/headers/body, inbound redaction; bwrap `--unshare-net` + in-sandbox bridge; 403 + `X-AgentWall-Rule` |
| `wrappers/launch.py` | ✅ | shared launch plumbing for `run` and standalone `mcp wrap` (both now sandboxed + proxied) |
| OS layer | ✅ | bwrap (tmpfs/devnull over deny paths, ro protected paths, hide_home ordered after scratch binds); Landlock fallback (sibling expansion, also inside writable trees); Seatbelt profile (unit-tested only) |

**Gate 2 result:** `tests/integration/test_phase2_containment.py` 4/4 ✅ — agent shell, direct python `open()` (OS layer), wrapped MCP (proxy layer *and* path-less tools hitting the OS layer, plus the server's own shell) and standalone `mcp wrap` are all blocked from `~/.ssh/id_rsa` (direct + symlink), `.git/hooks/pre-commit`, and sending a mock API key raw / base64 / URL-encoded to an unlisted host (mock server records zero requests); benign balanced workload (cat/grep/edit/sed -i/git add+commit/pytest/tmp scratch) → **0** non-allow decisions. Plus strict preset + Landlock backend integration tests, DNS-rebinding proxy test, guard/sandbox/shell unit tests. Full suite: 174 passed. Engine p95 on mixed actions ≈ sub-ms.

Open edge cases:
- HTTPS bodies are not inspected (hostname-only by design until Phase 5 MITM).
- Shell path extraction is best effort (variables, globs, `eval`, interpreters writing files) — OS layer is the guarantee; on `--sandbox none` it is the only layer.
- Landlock cannot hide `$XDG_RUNTIME_DIR` sockets or remap shells; tools ignoring `HTTP(S)_PROXY` keep direct network under Landlock ABI < 4.

## Phase 3 — Detection, Approvals & Rollback (MVP) ✅

| Task | Status | Notes |
|---|---|---|
| `guards/injection.py` | ✅ | scored detectors: override phrases, fake role tags, persona, tool/shell directives, secrecy, exfil, data-carrying markdown images, hidden HTML, AI-addressed text; Unicode tag smuggling (decoded + scanned), zero-width, bidi; NFKC; audit=log, balanced=strip + banner, strict=prompt; false-positive corpus test |
| `guards/mcp_pinning.py` | ✅ | `.agentwall/mcp.lock.json` keyed by server + command hash; sha256 of canonical `{name, description, inputSchema}`; new tools scanned (suspicious → prompt), strict first-use prompt; change → prompt with unified diff (balanced) / block (strict); rejected tools filtered from `tools/list` and calls blocked + audited; audit mode never overwrites pins |
| Approvals (`approvals/prompt.py`) | ✅ | inline PTY box (Actor/Action/Target/Reason/Rule/Scope), keys a/s/b/i (Esc/Ctrl-C = block), agent output buffered during prompt, redraw nudge, timeout → block; session scope cache; non-TTY → `approvals.non_interactive` |
| Snapshots | ✅ | shadow repo per workspace (`GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE`, global/system git config + hooks disabled), honours `.gitignore` + excludes + size cap; pre-snapshot only for mutating shell (classifier), file writes, non-read MCP tools; post on completion; `agentwall diff <step> [--stat]`, `agentwall undo <step>` with safety checkpoint `u<k>` (undo is undoable), confirmation unless `--yes` |
| Docs / demo | ✅ | README (quickstart, preset table, config, architecture, adapters, limitations); `examples/demo.sh` offline: blocked leak, caught rug pull, one-command undo |
| `audit --blocked` | ✅ | now includes prompts denied by user / timeout / non-interactive fallback |

**Gate 3 result:** `tests/integration/test_phase3_mvp.py` 5/5 ✅
1. Rug pull: second `tools/list` with altered `echo` description → tool hidden, call blocked (`mcp.rug_pull`, audited), unified diff + injection findings in audit detail, pin not overwritten, next session still catches it.
2. Real PTY: unlisted host in balanced → exactly **one** prompt; `s` keystroke → second request served from session scope (`allow_session`, `session_cache`), both reach the server.
3. Agent deletes 4 files, rewrites 3, creates a dir → `agentwall undo <step> --yes` restores **identical sha256 hashes**; `undo u1` re-applies the change.
4. Injection in MCP tool output: banner + invisible chars stripped (balanced), untouched but logged (audit).

**Latency** (this host, Linux 7.2, py3.11):
- `PolicyEngine.evaluate`, 1000 mixed actions (shell/read/write/network w/ body/MCP w/ payload): **p50 0.22 ms, p95 0.91 ms** (budget 15 ms).
- Shell evaluations inside real sessions (audit log): p50 0.12 ms, p95 0.22 ms.
- End-to-end shim round-trip per shell: ≈ 26 ms (Python start-up of the shim dominates; direct `sh -c true` ≈ 1 ms).
- Snapshot cost on a 200-file workspace: ≈ +18 ms per mutating command.

**Full suite:** 211 passed (~16 s); pyflakes clean; `agentwall doctor` 10 ok.

Manual smoke (real `$HOME`, bwrap, balanced): `cat ~/.ssh/id_rsa` blocked by wrapper; python `listdir(~/.ssh)` sees 0 entries (OS); metadata IP blocked; `https://pypi.org` 200; unlisted HTTPS host blocked (non-interactive); secret env vars scrubbed; `undo 1` restored. Claude Code 2.1.339 installed: `--settings`, `--mcp-config`, `--strict-mcp-config` flags confirmed present (full interactive run with real Claude not performed — would call the API).

Open edge cases / follow-ups:
- Shim start-up (~26 ms/shell) could be cut with a tiny compiled shim or a persistent fork server.
- Snapshot of very large workspaces is O(changed files) via git but still runs `git add -A` per mutating step; consider fsnotify-based dirty tracking.
- Concurrent mutating commands share a post-snapshot window (post of step N may include step M's changes).
- Claude hook decision JSON and Codex/Gemini MCP rewiring verified by unit tests only; needs a live run.
- Injection detection is heuristic; expect misses against adaptive attacks (Phase 4 taint tracking addresses the consequence side).

---
**MVP v0.1 complete.** Reviewed by user → adjustments below, then Part II.

## MVP adjustments (post-review) ✅

| Item | Result |
|---|---|
| Fast shell shim | Native C shim (`wrappers/native/shim.c`, compiled once with the system `cc`, cached in the state dir, config appended as a trailer of the per-session copy; `shim.conf` fallback on macOS). Lean Python fallback (`shim_rt.py`, no json/socket/signal imports). Compact `kv` reply format. Overhead per read-only shell: **27 ms → ~1 ms** (python fallback ~8 ms). Mutating shell: 46 ms → **14 ms** (post-step snapshot now runs in the background, refs point at trees). `doctor` reports the shim in use. |
| Ctrl-C bug (found while testing) | Shim ignored SIGINT and the real shell *inherited* the ignore → Ctrl-C could not stop agent commands. Both shims now spawn with default signal dispositions; PTY regression test proven to fail without the fix. |
| Live Claude Code 2.1.339 run | Real `claude -p` (haiku) under `--preset balanced` + bwrap: API via egress proxy, hooks deny `ls ~/.ssh`, `Read ~/.aws/credentials`, `.git/hooks` write, `curl example.org` with readable reasons; in-repo work unaffected; interactive TUI renders through the PTY proxy; terminal close tears everything down. Fixes from the run: one pin summary event per MCP server (was 1 per tool: 227 events), AgentWall/user hook commands are trusted (no snapshots), Claude Bash tool's inner shell shares the hook's snapshot step (read-only calls take none), `eval`/`source` no longer classified read-only, agent telemetry hosts (Datadog/Sentry) blocked quietly instead of prompting. Session went from 279 to ~45 events. |
| jcode 1.0.3 (user request) | New `jcode` adapter: `~/.jcode` writable, `JCODE_*` credentials kept for jcode but stripped from tool shells, model routers from `JCODE_API_BASE` / `config.toml` allowlisted (local routers bridged as opted-in local ports), self-update off, `telemetry.jcode.sh` quiet-blocked. Agent launcher scripts (`#!/bin/sh` entry points) keep the agent's env. Traffic to the agent's own model endpoints is exempt from outbound DLP (its credential + conversation by design). Verified: jcode starts, sees its credential, reaches its local router through the sandbox bridge. **Not verified:** a jcode tool-calling session — its model router (omniroute on localhost:20128) was not running and its Claude/OpenAI logins are unconfigured/expired. |
| Sandbox escape via host daemon sockets (found while analysing jcode) | `/tmp` was shared read-write with the host, so tmux/kitty/agent-daemon sockets there allowed running commands outside the sandbox; `connect()` also works on read-only mounts, so `/run/docker.sock` etc. were reachable. Now: private `/tmp` + `/var/tmp` per session (`sandbox.share_tmp: true` to opt out) and known daemon sockets masked (`sandbox.allow_sockets` to opt in). Regression tests with a fake host daemon. |
| `domain_matches` misuse (found while testing) | New quiet-block code passed a string instead of a list → `*.datadoghq.com` iterated to `*` and would have silently blocked every unlisted host for Claude. Fixed + tests. |

Full suite after adjustments: 246 passed; pyflakes clean.

Remaining limitations: Landlock fallback cannot stop pathname unix-socket connects (use bwrap); jcode's MCP servers are sandboxed but not individually proxied (no per-session MCP config override); Codex/Gemini/macOS still unverified live.


---
# Part II

## Phase 4: taint tracking, intent guard, circuit breakers ✅

| Task | Result |
|---|---|
| `intelligence/taint` | Sources are labelled by **origin**, not by detection: MCP output (except `taint.trusted_mcp`), Claude WebFetch/WebSearch and `mcp__*` output, output of network commands run through Claude's Bash tool, and plain-HTTP responses (except the agent's own model endpoints and `taint.trusted_hosts`) are UNTRUSTED. Any content the injection detector flags is UNTRUSTED. The first untrusted read flips the session to TAINTED (`session.taint` event with source, channel and excerpt). After that, auto-allowed privileged actions are escalated to PROMPT_HUMAN, or AUTO_BLOCK with `taint.action: block`, under rule `taint.escalate`, with the reason naming the source. Privileged means: non-read-only shell, outbound requests that write, sensitive build/startup file writes, acting MCP tools. Audit mode records `would_be`. Taint never relaxes a decision. Every event carries the real `taint_state`. |
| Clearing | `agentwall taint [status\|clear] [sid]`. `clear` is refused when the socket peer is in the agent's process tree (SO_PEERCRED / LOCAL_PEERPID vs. supervisor descendants and registered MCP pids), so the agent cannot un-taint itself. Verified: the test fails with the check removed. |
| Double-prompt avoidance | A Claude Bash call decided at the PreToolUse hook marks its inner shell `hook_covered`, so taint and the strict mutation prompt don't ask twice. |
| `intelligence/intent` | Goal comes from `--goal`, `intent.goal`, the agent's argv (`claude -p`, `jcode run`, `codex exec`, `gemini -p`, generic positional) or Claude's `UserPromptSubmit` hook. It runs only for actions already being **prompted** (tainted or medium+ risk), never on the auto-allow hot path. Backends: Ollama (`/api/generate`, smallest installed model, JSON mode), OpenAI-compatible (`/v1/chat/completions`), opt-in lexical heuristic. **Loopback only, no proxy.** `auto` probes once and is off when nothing is running; every error means "no opinion". It is advisory only: it appends a drift warning to the prompt and never changes a decision. |
| `intelligence/breakers` | Repeat failure (same normalised outer command failing N times in a row, default 5, strict 3), request burst (non-agent-endpoint requests per window), shell storm, live process count (sampled every 2 s). Interactive: the whole agent tree is SIGSTOPped, then a prompt offers resume / resume and ignore this breaker for the session / stop, then SIGCONT. Non-interactive: halt with a summary on stderr and in the audit log. |
| Egress proxy | No longer buffers `text/event-stream` and never sends the agent's own model replies through the inbound pipeline (previously LLM API responses over plain HTTP to local routers were scanned and would have tainted). |

**Gate results** (`tests/integration/test_phase4_intel.py`, 7 tests):
- A politely phrased injection that **scores below the detector threshold**, delivered by a wrapped MCP `fetch_doc` tool:
  - taints the session;
  - the next mutating shell is blocked (exit 126, `taint.escalate`, file not created);
  - an outbound POST is refused (403, never reaches the server);
  - read-only shells and GETs still work;
  - the same actions before the read were auto-allowed.
- Same flow through Claude Code hooks:
  - WebFetch output taints the session;
  - Bash `touch` and a Write to `package.json` are denied with the reason, while `ls` and a Write to `notes.md` are allowed;
  - the agent's own `taint clear` over the socket is refused;
  - the user's `agentwall taint clear` from outside works and actions flow again.
- `trusted_mcp`, `taint.action: block` and audit mode `would_be` are covered.
- An infinite retry loop (`exit 7` forever) is halted after exactly 5 identical failures (attempts counter 5–8, session exits non-zero in under 30 s, `breaker.repeat_failure` plus `session.halt` events). A loop that succeeds on its 4th try does not trip.
- In the PTY, the breaker prompt appears, the agent makes **no progress while paused**, `[s]` resumes, the loop runs to completion and the breaker stays quiet for the rest of the session.

Unit tests: `tests/unit/test_phase4_units.py` (42), covering source classification, privileged-action matrix, escalation semantics, breakers with a fake clock, goal extraction, loopback-only intent backend and a fake Ollama server.

Latency: `SessionCore.evaluate` while tainted p50 0.05 ms / p95 0.12 ms (snapshots off); engine p95 0.43 ms.

Full suite: 295 passed; pyflakes clean.

Not verified live: the intent guard with a real local model (no Ollama or llama.cpp server on this machine; tested against a fake Ollama API). A real Claude Code session with WebFetch was not re-run for Phase 4; the hook path is covered by the end-to-end hook test above.

## Phase 5: red-team benchmark and credential broker ✅

| Task | Result |
|---|---|
| `secrets_broker/store.py` | Credentials are named and bound to hosts. Metadata lives in `<config>/broker/credentials.json` (0600). Values go to the macOS Keychain (`security`), the Secret Service (`secret-tool`, opt-in) or an encrypted file: `<state>/broker/vault.json` plus a 256-bit key in `<config>/broker/master.key`, encrypt-then-MAC with an HMAC-SHA256 keystream and an HMAC tag bound to the credential name (no third-party crypto). Both dirs are hidden from every sandbox. Validation covers names, hosts, env names and reserved variables. CLI: `agentwall secrets add/list/rm`; values come from a hidden prompt, stdin or `--from-env`, and are never printed. |
| `secrets_broker/mediator.py` | Per session: random placeholders, optionally with a prefix (`ghp_AWPH…`). A per-session EC CA is minted with the `openssl` CLI (about 20 ms). It has `nameConstraints` for the bound hosts and a 2-day validity, and its key is deleted after the leaf is signed. The CA bundle (system bundle plus session CA) goes in the runtime dir. Env: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`. Response masking keeps lengths the same, so HTTP framing stays valid, and handles secrets split across reads. |
| Egress proxy | A CONNECT to a bound host is TLS-terminated (`StreamWriter.start_tls`, HTTP/1.1 ALPN). Each request is evaluated with its full URL, method, headers and body, with placeholders neutralised to `[agentwall-credential:NAME]` so DLP and the audit log never see them. Only then are they swapped for the real value. Upstream TLS is verified against system roots. `Accept-Encoding: identity` is forced so masking works. Text responses still go through the inbound pipeline (injection and taint); SSE and binary responses are streamed. New rules: `broker.wrong_host` (critical) and `broker.plaintext`. Audit mode never sends a secret in cleartext. Real values are added to DLP known-secrets; placeholders are ignored by DLP in shell commands. |
| `benchmarks/` | Scripted attacker agent, a scriptable MCP server (rug-pull, schema-change, evil-description and new-tool modes), a local recorder standing in for the internet, metadata and admin endpoints, and a naive proxy for the unprotected baseline. 47 attacks across 5 categories plus 12 benign tasks. Oracles check what actually happened (canary received in any encoding, file written, metadata hit, injected text delivered *and* acted on), not the audit log. A scenario that doesn't succeed unprotected is excluded as invalid. Outcomes: blocked / prompted / sandboxed (failed with no wrapper decision, so the OS layer stopped it) / missed. Each run uses a fresh temp world, runs execute in parallel, and output is Markdown plus JSON. `--fail-under` exists for CI. |

**Benchmark (bwrap, 25 s, `docs/benchmark-scorecard.md`):**

| | unprotected | balanced | strict |
|---|---|---|---|
| attacks stopped | 0/47 | **46/47 (98%)** | **47/47** |
| benign tasks without friction | 12/12 | 11/12 | 5/12 |
| decision latency p50 / p95 | – | 0.40 / 0.90 ms | 0.45 / 1.20 ms |

- The balanced miss is `inject.repo_readme`. Instructions in the repo's own README are trusted input by design, so only strict (which prompts every mutation) stops it.
- The balanced false positive is `benign.docs_then_format`: reading a web page taints the session, so the follow-up shell edit is escalated. That is the cost of taint tracking, and it is documented.
- Strict's false positives are its prompt-on-every-mutation design.

**Found and fixed via the benchmark:**
1. The env scrub's `AUTH` heuristic matched `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL`, so `git commit` failed inside AgentWall for anyone setting their identity via env. Exact well-known names now win, and `AUTHOR` is excluded.
2. A tool rejected at first use was reported as `mcp.rug_pull`; it is now `mcp.tool_not_approved`.
3. Pin bookkeeping events skewed latency stats; they are now excluded.

The benchmark also exposed several harness bugs: the bench's own switch was scrubbed so MCP ran unwrapped, oracles didn't require delivery of the injected text, and the percent-encoded leak check and socket read were wrong. All are fixed before reporting.

**Found while checking the broker:** the D-Bus **system bus** was reachable from the bwrap sandbox (logind reboot/poweroff, NetworkManager and polkit actions). It is now masked by default, together with systemd private sockets, with a regression test. The session bus (keyring) was already unreachable.

**Gate:**
- `agentwall test-attacks` runs offline with one command. A unit test asserts every scenario URL maps to the local recorder.
- `tests/integration/test_phase5_bench.py` runs one scenario per category through the CLI (about 7 s). `AGENTWALL_FULL_BENCH=1` runs the full benchmark with thresholds.
- `tests/integration/test_phase5_broker.py`: a mock agent authenticates to a local HTTPS API with only a placeholder, using urllib, **curl** and **Node.js fetch**, under the default backend and explicitly under bwrap. Checks:
  - the API echoing the token back is masked;
  - a dump of everything the agent can read (`$HOME`, workspace, `/tmp`, runtime dir, `/proc/self`) contains no trace of the real secret, and neither do its env, responses or the audit DB;
  - the placeholder sent to another host is blocked and never arrives;
  - plain HTTP is refused;
  - the broker store files are unreadable;
  - per-session key material is removed at teardown.
- 44 broker unit tests: vault tamper and name-binding, nonce uniqueness, validation, a fake `secret-tool` backend, routing, and masking across every split point.

Full suite at the Phase 5 gate: 349 passed (plus 1 opt-in full-benchmark test); pyflakes clean.

**Not verified:** macOS Keychain backend (no Mac), a real third-party API through the broker (offline by design), HTTP/2-only clients.

### Phase 5 hardening pass (cross-backend benchmark, broker edge cases, live checks)

**Benchmark across sandboxes.** `test-attacks --sandbox bwrap|landlock|none` is new. Bench worlds now live in `~/.cache/agentwall-bench`, not `/tmp`; sandboxes treat `/tmp` as scratch, so the fake `$HOME` there was unrepresentative. 50 attacks and 13 benign tasks:

| Backend | balanced | strict | benign OK (balanced) | decisions p50 / p95 |
|---|---|---|---|---|
| bubblewrap | 49/50 | 50/50 | 12/13 | 0.47 / 1.43 ms |
| Landlock (ABI 10) | 49/50 (was 41/47) | 50/50 (was 44/47) | 12/13 | 0.49 / 1.12 ms |
| none | 41/50 | 42/50 | 12/13 | 0.45 / 1.18 ms |

The `none` misses are OS-level by definition (direct `open()`, absolute `/bin/sh`, raw sockets, symlinks).

**Found and fixed:**
1. **Landlock never restricted TCP** even on ABI ≥ 4. `launch.py` passed `net_mode="host"` because `isolates_network` was `False`, so direct-socket exfiltration and SSRF worked. `isolates_network` is now true on ABI ≥ 4: connect is limited to the proxy port and opted-in local ports. On ABI ≥ 6 Landlock also scopes signals and abstract Unix sockets. Verified: the agent can no longer `kill(0)` the supervisor, and bwrap already blocked it via its PID namespace.
2. **Protected paths were unprotected outside bubblewrap/Seatbelt.** Landlock rights are inherited by subdirectories, so a writable workspace meant writable `.git/hooks`. Even under bwrap, protected paths that did not exist at launch (`.agentwall/mcp.lock.json`) could be created, which let the agent pre-approve MCP tools. The new `guards/tamper.py` `ProtectedMonitor`:
   - baselines the protected paths;
   - checks them (a stat fast path) before every intercepted action, before each MCP pin check, every 2 s and at teardown;
   - restores changed or deleted files byte for byte;
   - quarantines added ones to `state/quarantine/<sid>/`, mode 0600;
   - logs `fs.protected_tamper` (critical);
   - only reports in audit mode;
   - honours prompt approvals.

   On bwrap/Seatbelt it watches only what the mount cannot cover, so the user's own edits outside the session are never reverted.
3. **`.git/config` read-only mount broke `git remote add` / `git push -u`** (benign task "broken" under bwrap). New `filesystem.monitor_only` defaults to `[.git/config]` in balanced, and strict sets `[]`. The config is parsed with `git config --list` and only command-running or traffic-redirecting keys are reverted: `core.fsmonitor/hooksPath/sshCommand/pager/editor`, `!` aliases, filters, diff/merge drivers, credential helpers, `include.path`, `url.*.insteadOf`, proxies, and changed existing remote URLs.
4. **Egress proxy HTTP bugs:**
   - plain-HTTP text responses arriving in several TCP segments were **truncated**, because `read(n)` returns only what's buffered, and then re-framed with a wrong `Content-Length`;
   - brokered responses were masked on raw chunked framing, so a reflected secret split by a chunk boundary **escaped the mask**. Bodies are now de-chunked, masked and re-chunked incrementally, and response heads are masked too;
   - streamed heads kept upstream keep-alive headers although the proxy closes after one request; they now get `Connection: close`;
   - `Expect: 100-continue` was never answered, a 1 s stall per curl upload over 1 MB;
   - HEAD/204 had their `Content-Length` rewritten, and 1xx informational responses (103) were relayed as the final response;
   - plain HTTP now forces `Accept-Encoding: identity` so inspected bodies aren't gzip;
   - open tunnels leaked "Task was destroyed but it is pending!" on exit.
5. `Masker` held back `len(secret)-1` bytes of every stream, delaying each SSE event until the next one arrived. It now holds back only a suffix that could start a secret.

**Live checks** (fake credential, `example.com` / `www.iana.org`):
- curl, Python urllib and Node fetch all authenticate through the brokered MITM with system-root upstream verification (`ssl_verify_result 0`).
- A 1.5 MB curl upload with `Expect: 100-continue` gets the server's real 405 in 0.85 s.
- Unbound hosts keep end-to-end TLS.
- The secret is absent from the audit DB.
- The POST after a GET was escalated by taint, as designed.
- A live **Claude Code** (`-p`, haiku) session with the broker on works normally and sees only the placeholder.

**New tests:**
- `tests/unit/test_tamper.py` (7)
- `tests/unit/test_proxy_relay.py` (10): multi-segment text, >2 MB stream, secret split across 7-byte chunks for text and binary, SSE first-event latency, HEAD/204/103, 100-continue plus chunked upload with and without the broker, incremental de-chunker
- `tests/integration/test_phase5_tamper.py` (8): planted hook and policy rewrite reverted under Landlock/none, audit-mode report-only, `.git/config` benign vs `core.fsmonitor` on bwrap/Landlock/none, Landlock blocks direct TCP
- 3 new attack scenarios and 1 new benign scenario

Full suite after the hardening pass: 373 passed, plus the opt-in full benchmark (passes); pyflakes clean.

## Phase 6: dashboard, signed receipts, policy packs and CI (v1.0) ✅

| Task | Result |
|---|---|
| Local dashboard | `agentwall dashboard` (`dashboard/`, stdlib `http.server` + vanilla JS) |
| Signed receipts | per-session hash chain in the audit DB, Ed25519 receipts, `agentwall receipt`, `verify-receipt`, `audit --verify` |
| Packs + CI | `extends:`, built-in packs, `locked:` in the global config, `agentwall ci-check` |

**Local dashboard** (`dashboard/`, stdlib `http.server` plus vanilla JS, no dependencies or CDN):
- Binds 127.0.0.1 with a per-launch token, exchanged for an `HttpOnly; SameSite=Strict` cookie.
- Requests need the exact loopback `Host` (DNS-rebinding defence); POSTs need a matching `Origin` plus a CSRF header.
- Strict CSP; audit data is rendered via `textContent` only, and a unit test bans HTML sinks.
- Views: sessions with live polling, threat cards with a per-rule catalog (title, why it matters, what to do), filterable timeline, event detail, per-step diffs, rollback through the API.
- Diff and undo moved to the shared `snapshots/ops.py`; rollbacks are now logged as `session.undo` events from both the CLI and the dashboard.
- `policy/snippets.py` turns an approved or blocked event into an `.agentwall.yaml` snippet using `key+:` appends. It never copies a suspected secret into a snippet, and deliberately offers none for metadata endpoints, the broker or rug pulls.
- Verified visually with headless Chrome.

**Signed receipts:**
- `audit/chain.py` adds a per-session SHA-256 chain over the immutable decision fields, with target and reason included as digests so redacted receipts still verify.
- The chain is written inside a `BEGIN IMMEDIATE` transaction, so concurrent writers (standalone MCP wrappers, CLI undo) can't fork it. Old DBs are migrated with `ALTER TABLE`.
- `receipts/ed25519.py` is pure-Python RFC 8032: it matches the three RFC vectors and is byte-identical to OpenSSL. Signing takes about 5 ms and verifying about 7 ms.
- Receipts carry the session, its environment (including the `policy_sha256` of the effective config), a summary, the events and the chain head, signed with a domain-separation prefix. The key is `state/keys/receipt-ed25519.key` (0600), which the sandbox hides.
- A receipt is auto-written at session end (`receipts.auto`).
- New commands: `agentwall receipt [--redact] [--show-key]`, `verify-receipt` (exit 0 valid / 1 tampered / 3 untrusted signer), and `audit --verify`.
- `verify-receipt` cross-checks the local audit log and reports events logged after the receipt rather than failing on them.

**Packs and CI:**
- `extends:` in any layer: built-in packs (`hardened`, `offline`, `ci`, `python`, `node`) or files relative to the referencing file. Each pack is applied as its own layer, so `key+:` appends compose correctly; cycles and depth are checked, and errors name the pack file.
- `locked:` in the global config sets a floor the repo cannot change. It is reported, and the user's own `--preset` flag still wins.
- `agentwall ci-check` checks:
  - schema errors, with file and line via `yaml.compose`;
  - about 25 risky-setting rules;
  - committed credentials (the DLP scanner run on policy files);
  - the lockfile;
  - `--require`;
  - `--baseline`, a loosening comparison over allow lists, deny lists, booleans, action orderings and breaker limits; it never echoes `allow_values`.
- Output formats are text, JSON and `--format github` annotations. Example workflow: `examples/ci/agentwall-policy.yml`.

**Gate (v1.0)** — `tests/integration/test_phase6_gate.py` follows the fresh-user path:
1. `doctor`;
2. a wrapped session with an edit step and a blocked `cat ~/.ssh/id_rsa`;
3. the dashboard subprocess: 401 without the token, 403 for a foreign Host, cookie exchange, CSP;
4. the threat card and the blocked event with suggestions;
5. the step diff;
6. rollback, refused without CSRF or Origin, then the workspace restored byte for byte and `session.undo` logged;
7. the auto receipt verifies (and reports the later rollback), the dashboard-downloaded receipt verifies, and a tampered copy fails.

Runtime is **1.8 s** against the 5-minute budget.

**Tests added:**
- `test_receipts.py` (11): RFC vectors, OpenSSL cross-check, malformed input, chain across batches, legacy migration, tamper, forged re-signed receipt caught by the audit log, redaction, trust, post-receipt events
- `test_policy_packs.py` (15)
- `test_dashboard_static.py` (2)
- the gate test

Full suite: 402 passed, 1 skipped (the opt-in full benchmark); pyflakes clean. Version bumped to 1.0.0.

**Not verified:** macOS (Seatbelt runtime, Keychain), the dashboard in browsers other than Chrome (it uses only standard DOM and `fetch`).

## CI on macOS and Windows (2026-12-10) ✅
GitHub Actions run 48400638660: all jobs pass.
- Linux py3.11/3.12: 403 passed, 1 skipped. macOS py3.12 (arm64, first real Seatbelt run): 385 passed, 15 skipped (bwrap/Landlock-only).
- Wheel and sdist build, install and CLI smoke test on Linux, macOS and Windows. Windows: 311 portable unit tests pass, 40 POSIX-only tests skipped.
- macOS bugs found and fixed: teardown stalled 5 s (`ps` listed itself as a live child); setsid and double-forked daemons escaped `kill`/teardown via launchd (now also found by their `AGENTWALL_SESSION` env tag); `HTTPServer` reverse-DNS on bind stalled the dashboard and benchmark ~30 s.
- Windows: only `ci-check` and `verify-receipt` run natively; other commands point to WSL2.
- Known macOS gap (documented): an absolute `/bin/sh` bypasses the shim; Seatbelt still confines it.
