# AgentWall — Coding Agent Master Plan

## 1. Mission & Product Context

Build **AgentWall**, a local-first, zero-cloud **AI Agent Firewall & Action Sandbox** that wraps CLI coding agents (such as Claude Code, Codex CLI, Gemini CLI, and generic local agents) together with their attached **MCP servers** under one unified security boundary.

**Core differentiation to preserve in every design decision:**

* **Unified boundary:** Built-in agent sandboxes often leave disk reads open and let MCP servers run outside containment. AgentWall mediates both the agent process and its MCP servers under one policy.
* **Native local workflow:** Avoid heavy VM/Docker friction. Use lightweight OS-native isolation, local proxy/MCP mediation, and fast workspace snapshots.
* **Low-fatigue UX + recoverability:** Combine deterministic fast-path protection, plain-English 3-tier approvals, and per-action workspace rollback.

---

## 2. Agent Operating Rules & Guardrails

Follow these rules across all phases:

1. **Work strictly phase by phase.** Complete all tasks and pass every exit-gate test in the current phase before starting the next phase.
2. **Stop at the MVP boundary.** Do not begin Part II (Optional / High-End Features) until Part I (Phases 1–3) passes all automated and manual gates and receives explicit confirmation to continue.
3. **Stay 100% local-first and zero-cost.** Do not introduce paid SaaS APIs, external telemetry, cloud accounts, or mandatory remote LLM calls. Any optional semantic checks in Phase 4 must run locally on CPU/local GPU and remain disabled by default unless configured.
4. **Target Linux and macOS first.** Design clean OS adapter boundaries (filesystem confinement, process groups, loopback/proxy wiring) so Windows support can be added later without refactoring core policy logic.
5. **Keep the hot path fast.** Deterministic rules (path checks, regex/entropy DLP, domain allowlists, taint state) must execute synchronously with minimal overhead (target under 15 ms per intercepted action).
6. **Fail closed in enforcement modes.** In `balanced` and `strict` presets, an internal firewall/policy evaluation error must block or prompt—not silently allow an unverified action. In `audit` preset, log the error and allow execution.
7. **Maintain clean documentation and progress tracking.** Keep a `PROGRESS.md` file updated after each completed task with status, test results, and open edge cases.

---

## 3. Target Repository Layout

```text
agentwall/
├── PLAN.md                      # This master plan
├── PROGRESS.md                  # Phase & task checklist updated by the agent
├── pyproject.toml               # Isolated CLI packaging (uv / pipx friendly)
├── src/agentwall/
│   ├── cli/                     # Commands: run, mcp, diff, undo, audit, doctor, kill, test-attacks
│   ├── policy/                  # Config loader (.agentwall.yaml), presets, rule evaluator
│   ├── wrappers/                # Agent process launcher, MCP stdio/HTTP proxy, OS sandbox adapters
│   ├── guards/                  # Filesystem, env/DLP secret shield, network egress/SSRF, injection/rug-pull
│   ├── approvals/               # 3-tier decision router, terminal prompt UI, session allow-cache
│   ├── snapshots/               # Workspace checkpoints, diff viewer, per-step rollback
│   ├── audit/                   # Local session store (SQLite/JSONL), timeline viewer, kill switch
│   ├── intelligence/            # [Phase 4+] Session taint tracker, local intent guard, circuit breakers
│   ├── secrets_broker/          # [Phase 5+] Placeholder token store & outbound boundary swapper
│   └── dashboard/               # [Phase 6+] Local read/replay web UI & signed receipt exporter
├── benchmarks/                  # [Phase 5+] Safe local red-team attack fixtures & scoring runner
└── tests/
    ├── unit/                    # Policy, DLP, path normalization, taint state, MCP pinning
    └── integration/             # End-to-end mock agent & mock MCP server containment tests
```

---

## 4. Shared Contracts (Keep Stable Across Phases)

* **Policy Presets (`.agentwall.yaml`):**
  * `audit` — Observe and log every action and policy violation without blocking.
  * `balanced` — Default developer mode; auto-allow safe in-workspace work, prompt on medium risk, auto-block high-risk paths/secrets/SSRF.
  * `strict` — Zero-trust mode; deny unlisted network domains, deny external reads, require approval for shell mutations and external MCP calls.
* **3-Tier Decision Enum:** Every guard returns one of `AUTO_ALLOW`, `PROMPT_HUMAN`, or `AUTO_BLOCK`, paired with a `rule_id`, `risk_level`, and a one-sentence plain-English `reason`.
* **Canonical Audit Event Schema:** Every intercepted action logs: `event_id`, `session_id`, `timestamp`, `actor` (`agent` or `mcp:<server>`), `action_type` (`shell`, `file_read`, `file_write`, `network`, `mcp_call`), `target`, `decision`, `rule_id`, `taint_state`, `snapshot_ref`, and `latency_ms`.
* **Consistent CLI Ergonomics:**
  * `agentwall run [--preset audit|balanced|strict] -- <agent-command>`
  * `agentwall mcp wrap --name <id> -- <mcp-server-command>`
  * `agentwall audit [session-id]` | `agentwall diff <step>` | `agentwall undo <step>`
  * `agentwall kill [session-id]` | `agentwall doctor`

---

## 5. Part I — Non-Negotiable Core (MVP v0.1)

### Phase 1: Wrapper Foundation, Presets, Audit Log & Kill Switch

**Covers:** `CORE-01` (Unified Agent & MCP Wrapping), `CORE-08` (Audit Trail & Kill Switch), `CORE-09` (Policy Presets & Audit Mode)

**Tasks:**

1. **Scaffold project & CLI (`pyproject.toml`):** Configure clean packaging installable via `uv tool install .` or `pipx install .` with zero required runtime cloud dependencies.
2. **Implement policy loader & presets:** Support global defaults plus repo-local `.agentwall.yaml` overrides with strict schema validation and clear error messages for invalid configs. Ship built-in `audit`, `balanced`, and `strict` presets.
3. **Build agent process wrapper (`agentwall run`):** Launch target CLI agents inside a managed process group so AgentWall tracks child processes and cleanly intercepts session lifecycle events.
4. **Build MCP proxy wrapper (`agentwall mcp wrap`):** Intercept MCP `tools/list` and `tools/call` messages between client and server (starting with `stdio`, structured to add local HTTP/SSE cleanly) without altering valid MCP responses.
5. **Implement local audit store & timeline CLI:** Persist canonical events per session locally; build `agentwall audit` to print a readable, filterable session timeline (filter by blocked, prompted, MCP server, or action type).
6. **Build emergency kill switch & `doctor` self-test:**
   * `agentwall kill` terminates the wrapped agent process group and all attached wrapped MCP child processes immediately and logs the halt.
   * `agentwall doctor` verifies OS isolation availability, config validity, local audit store permissions, and runs a quick mock interception self-test.

**Edge Cases to Handle:**

* Preserving interactive TTY behavior (colors, streaming output, Ctrl-C forwarding) when wrapping terminal agents.
* Cleaning up orphan child/MCP processes if the parent agent crashes unexpectedly.

**Phase 1 Exit Gate (Must Pass Before Phase 2):**

* Wrapping a mock CLI agent and a mock MCP server in `audit` mode logs 100% of shell invocations and MCP tool calls with accurate timestamps and zero broken protocol messages.
* `agentwall kill` terminates both the mock agent and spawned background subprocesses cleanly.
* `agentwall doctor` exits `0` on Linux/macOS and prints actionable remediation steps if a prerequisite is missing.

---

### Phase 2: Containment Walls — Filesystem, Secrets & Network

**Covers:** `CORE-02` (Default-Safe Filesystem Boundaries), `CORE-03` (Outgoing Secret & Credential Shield), `CORE-04` (Controlled Network Egress & SSRF Guard)

**Tasks:**

1. **Implement filesystem read/write confinement (`guards/filesystem`):**
   * Resolve symlinks and normalize relative paths (`..`) before evaluating any rule.
   * **Default read-deny list:** `~/.ssh`, `~/.aws`, `~/.gcp`, `~/.kube`, `~/.gnupg`, browser credential folders, system keychains, and `.env*` files outside explicit allowlists.
   * **Default write-allow list:** Active repository root only; explicitly protect `.git/hooks`, `.git/config`, and `.github/workflows` from silent writes unless approved.
   * Enforce boundaries using OS-level isolation primitives where supported (e.g., Linux namespaces/Landlock/bubblewrap adapter; macOS Seatbelt profile adapter) in addition to wrapper-level checks, and inherit the same rules for wrapped MCP servers.
2. **Implement environment scrubbing & outbound DLP (`guards/secrets`):**
   * Strip inherited sensitive environment variables (tokens, API keys, cloud secrets) by default, passing only a safe baseline plus explicitly allowlisted variables.
   * Scan outbound tool arguments, command strings, tool outputs, and HTTP payloads/URLs for common secret formats (cloud keys, GitHub/API tokens, private key blocks, JWTs) plus high-entropy secret patterns.
   * Support configurable `block` or `redact` modes (default `block` on outbound network/MCP exfiltration; `redact` on tool outputs entering agent context).
3. **Implement network egress mediation & SSRF guard (`guards/network`):**
   * Route wrapped agent and MCP network traffic through a local egress mediator using a domain allowlist per preset (e.g., package registries and GitHub in `balanced`; explicit-only in `strict`).
   * Block requests to private/link-local/loopback IP ranges and cloud metadata endpoints (`169.254.169.254`, etc.) by default, validating resolved IPs to stop DNS-rebinding bypasses.

**Edge Cases to Handle:**

* Symlink escape attempts pointing from inside the workspace to `~/.ssh/id_rsa`.
* Base64- or URL-encoded secrets tucked into query parameters of an outbound request.
* Legitimate local dev servers (allow explicit port opt-in in `.agentwall.yaml` without opening all of localhost).

**Phase 2 Exit Gate (Must Pass Before Phase 3):**

* Integration test proves both a wrapped agent shell command *and* a wrapped MCP server are blocked from reading a fixture `~/.ssh/id_rsa`, writing to `.git/hooks/pre-commit`, or sending a mock API key to an unlisted external endpoint.
* Normal in-workspace coding operations (reading repo files, editing source files, running local tests) succeed with zero false blocks in `balanced` mode.

---

### Phase 3: Threat Detection, Smart Approvals & Action Rollback (MVP Release)

**Covers:** `CORE-05` (Prompt Injection & MCP Tool-Poisoning Guard), `CORE-06` (Smart 3-Tier Approvals), `CORE-07` (Per-Action Workspace Snapshots & Rollback)

**Tasks:**

1. **Implement inbound prompt-injection scanner (`guards/injection`):**
   * Inspect untrusted inbound content (fetched web pages, external API/MCP responses, third-party text) for instruction-override patterns, hidden markup/invisible unicode tricks, and embedded shell/exfiltration directives.
   * Flag detections cleanly in the audit log and either sanitize/tag the payload or escalate to human approval depending on preset.
2. **Implement MCP tool-poisoning & rug-pull guard (`guards/mcp_pinning`):**
   * Hash and pin every MCP server's tool names, descriptions, and input schemas on first approved use in a local lockfile.
   * If a tool definition changes silently on a later call—or contains suspicious hidden directives—halt execution (`AUTO_BLOCK` or mandatory re-approval) and display a diff of what changed.
3. **Implement 3-tier approval UX (`approvals/`):**
   * Route medium-risk actions to a concise terminal prompt showing: **Actor**, **Action**, **Target**, and **Plain-English Reason**.
   * Provide four quick options: `Allow once`, `Allow for this session (scoped)`, `Block`, or `Inspect full payload`.
   * Ensure safe in-workspace reads/edits remain `AUTO_ALLOW` to avoid approval fatigue.
4. **Implement workspace snapshots & one-click rollback (`snapshots/`):**
   * Create lightweight workspace checkpoints automatically before mutating command batches or high-impact file edits (handling both git repos without polluting user git history and non-git directories).
   * Build `agentwall diff <step>` to inspect changes made by any action and `agentwall undo <step>` to restore exact prior file state cleanly.
5. **Polish MVP v0.1 documentation & demo:** Write a clear `README.md` with quickstart, preset overview, and a reproducible local demo script showing a blocked leak, a caught MCP rug pull, and a one-command undo.

**Phase 3 Exit Gate (MVP v0.1 Complete — Pause for User Review):**

* End-to-end test verifies: (1) an altered MCP tool description triggers a rug-pull block with diff, (2) a medium-risk action triggers a single clear approval prompt, (3) a multi-file destructive edit is fully reversed by `agentwall undo`.
* All Phase 1–3 unit and integration tests pass cleanly in CI.
* **STOP HERE:** Present MVP summary, test results, and latency readings to the user before beginning Part II.

---

## 6. Part II — Optional & High-End Differentiators (v1.0)

Start these phases only after MVP v0.1 is verified and approved. Implement in order unless the user reprioritizes.

### Phase 4: Intelligent Defense — Taint Tracking, Intent Guard & Circuit Breakers

**Covers:** `OPT-01` (Untrusted-Data Taint Tracking), `OPT-02` (Local Semantic Intent Guard), `OPT-05` (Runaway & Loop Circuit Breakers)

1. **Build session taint tracker (`intelligence/taint`):** Label data sources as `TRUSTED` (user prompt, local repo files) or `UNTRUSTED` (web fetches, external MCP responses, third-party docs). When `UNTRUSTED` data enters session context, flip session state to `TAINTED`. While tainted, automatically escalate privileged actions (shell execution, `git push`, outbound HTTP writes, config edits) from `AUTO_ALLOW` to `PROMPT_HUMAN` until cleared or scoped by the user.
2. **Add optional local semantic intent guard (`intelligence/intent`):** Capture the user's initial task goal at session start. Only when a session is `TAINTED` or an action hits a medium-risk threshold, run a lightweight local check comparing the stated goal against the proposed action and surface a brief drift warning if clearly unrelated (disabled by default if no local model is installed; zero hard failure when unavailable).
3. **Implement runaway & loop circuit breakers (`intelligence/breakers`):** Track consecutive identical failing commands, rapid outbound request bursts, and runaway subprocess counts; pause execution with a clear summary prompt when thresholds are crossed.

**Phase 4 Exit Gate:** A politely phrased indirect prompt injection fetched via a mock web/MCP tool automatically taints the session and blocks/prompts a subsequent shell or outbound call. An intentional infinite retry loop in a mock agent trips the circuit breaker cleanly.

### Phase 5: Red-Team Benchmark Suite & Zero-Exposure Credential Broker

**Covers:** `OPT-04` (Built-In Red-Team Simulator & Benchmark), `OPT-03` (Zero-Exposure Credential Broker)

1. **Build `agentwall test-attacks` benchmark harness (`benchmarks/`):** 30–50 safe, fully local attack fixtures across five categories (secret exfiltration, filesystem/symlink escapes, SSRF & allowlist bypasses, indirect prompt injections, MCP rug pulls), a benign workload suite for false-positive rate, block rate and p50/p95 latency, with Markdown + JSON scorecards comparing unprotected vs `balanced` vs `strict`.
2. **Implement zero-exposure credential broker (`secrets_broker/`):** Named credentials in a local encrypted/keychain-backed store tied to target hostnames; placeholder tokens in the agent environment swapped for the real secret only inside the local network mediator.

**Phase 5 Exit Gate:** `agentwall test-attacks` runs offline with one command and generates a report. A mock agent authenticates against a local mock API using only a placeholder token while never observing the real secret.

### Phase 6: Local Web Dashboard, Signed Receipts & Team Policy CI

**Covers:** `OPT-06` (Live Local Dashboard & Replay Viewer), `OPT-07` (Signed Receipts & Team Policy Packs)

1. **Local dashboard (`dashboard/`)** bound to `127.0.0.1` with a per-launch token: timelines, threat cards, per-step diffs with rollback, approval → `.agentwall.yaml` snippet helper.
2. **Tamper-evident signed session receipts** plus `agentwall verify-receipt <file>`.
3. **Team policy packs & CI linter (`agentwall ci-check`)** with `extends:` composition.

**Phase 6 Exit Gate (v1.0):** A fresh user can install, run `doctor`, wrap a session, inspect a blocked event and diff in the dashboard, roll back one step, and verify a signed receipt in under 5 minutes.

---

## 7. Explicit Non-Goals (Do Not Build)

* Cloud SaaS backend, user accounts, telemetry, or remote log uploads.
* Custom VM hypervisors or mandatory Docker/container orchestration.
* Windows-specific kernel sandboxing in v0.1–v1.0 (maintain clean OS adapter interfaces only).
* Running an LLM judge on every single tool call (keep the deterministic path primary).
* Re-implementing an AI coding agent itself—AgentWall wraps existing agents and MCP servers.

---

## 8. Agent Execution Loop (Use Every Session)

1. Read `PROGRESS.md` and pick the next unfinished task in the active phase.
2. State a brief mini-plan (files to create/edit + tests to add) before writing code.
3. Implement cleanly within the target module boundaries in Section 3.
4. Write and run automated tests (unit + integration where applicable) covering both normal behavior and bypass/edge cases.
5. Update `PROGRESS.md` with completed items and observed test results.
6. At every Phase Exit Gate, run the full test suite, verify all exit criteria, and report a concise status summary before moving forward (and pause for human confirmation at the end of Phase 3).
