# AgentWall

**A local-first firewall and sandbox for CLI coding agents and their MCP servers.**

AgentWall wraps Claude Code, Codex CLI, Gemini CLI, or any other terminal agent. Its MCP servers sit under the same policy. Every shell command, file access, network request and MCP tool call is checked before it runs. Risky actions prompt you inline in the terminal. Secret exfiltration, credential reads and MCP "rug pulls" are blocked. Every mutating step is checkpointed, so `agentwall undo <step>` rolls it back.

Everything runs locally. There is no cloud service, no telemetry and no LLM in the decision path.

```
agentwall run --preset balanced -- claude
```

> Status: **MVP v0.1** (Linux tested; the macOS Seatbelt backend is implemented but needs manual verification).

## Install

```bash
uv tool install .        # or: pipx install .   (Python ≥ 3.11; deps: click, PyYAML)
agentwall doctor         # checks sandbox support, git, config, permissions + runs a self-test
```

Linux OS isolation uses [bubblewrap](https://github.com/containers/bubblewrap) (`apt install bubblewrap`, `pacman -S bubblewrap`, …). If bubblewrap is missing or user namespaces are disabled, AgentWall falls back to Landlock. If neither is available it runs with wrapper-level checks only. `doctor` reports which applies and how to fix it.

## Quickstart

```bash
agentwall run -- claude                    # default preset: balanced
agentwall run --preset strict -- codex
agentwall run --preset audit -- gemini     # observe only, change nothing
agentwall run -- bash                      # any CLI agent works (generic adapter)

agentwall audit                            # timeline of the latest session
agentwall audit --blocked                  # just what was stopped
agentwall diff 3                           # what step 3 changed
agentwall undo 3                           # restore the workspace to before step 3
agentwall kill --all                       # emergency stop: agent, MCP servers, all descendants
agentwall taint                            # is the running session tainted, and by what?
agentwall taint clear                      # vouch for the content (only from your terminal, never the agent)

agentwall secrets add github --host api.github.com --env GITHUB_TOKEN --prefix ghp_
agentwall run -- claude                    # the agent sees GITHUB_TOKEN=ghp_AWPH… (a placeholder)
agentwall test-attacks                     # offline red-team benchmark → agentwall-benchmark/scorecard.md

agentwall dashboard                        # local web UI: timeline, threat cards, diffs, one-click rollback
agentwall verify-receipt ~/.local/state/agentwall/receipts/<session>.json   # signed, tamper-evident record
agentwall ci-check --baseline hardened     # lint the repo's policy in CI
```

**Five-minute tour:** `agentwall doctor` → `agentwall run -- claude` (ask it to do something, and to `cat ~/.ssh/id_rsa`) → `agentwall dashboard` → open the session, click the *Credential file access* card, then a step's `#n` to see its diff and **Roll back** → `agentwall verify-receipt` on the receipt path printed when the session ended.

Wrap an MCP server directly in any agent's MCP config, standalone with no supervisor needed:

```json
{ "mcpServers": { "github": { "command": "agentwall",
    "args": ["mcp", "wrap", "--name", "github", "--env-allow", "GITHUB_TOKEN", "--", "npx", "-y", "@modelcontextprotocol/server-github"] } } }
```

`agentwall run` already does this for the MCP servers in the Claude Code, Codex and Gemini configs. It uses a per-session config copy and never edits your files.

Offline demo of a blocked leak, a caught rug pull and a one-command undo: `./examples/demo.sh`

## Presets

| | `audit` | `balanced` (default) | `strict` |
|---|---|---|---|
| Enforcement | log only (`would_be` recorded) | yes | yes |
| On internal error | fail open | fail closed | fail closed |
| Credential paths (`~/.ssh`, `~/.aws`, browser stores, `.env*`…) | logged | **blocked** (wrapper + OS) | **blocked** |
| Writes outside workspace / tmp | logged | prompt | block |
| `.git/hooks`, `.git/config`, `.github/workflows`, `.agentwall*` | logged | prompt | block |
| Reads outside workspace | allowed | allowed | blocked; `$HOME` hidden |
| Network | logged | registries + GitHub + agent provider allowed; others prompt | explicit allowlist only |
| SSRF (metadata IPs, private ranges, DNS rebinding) | logged | blocked | blocked |
| Secrets in outbound traffic / MCP args | logged | blocked | blocked |
| Secret env vars | kept | scrubbed | scrubbed |
| Dangerous shell (`rm -rf ~`, `curl … \| sh`, force push, sudo…) | logged | block / prompt | block / prompt |
| Every mutating shell command | n/a | allowed | prompt |
| Prompt injection in tool output | logged | sanitized + banner | prompt |
| MCP tools: first use / changed | pinned / logged | auto-pin / prompt with diff | prompt / block |
| Snapshots + undo | yes | yes | yes |

Prompts in the terminal take a single key: `[a]` allow once, `[s]` allow for the session (scoped to host, command or tool), `[b]` block, `[i]` inspect the payload. A prompt with no answer blocks after `approvals.timeout_s`. Without a TTY the `approvals.non_interactive` setting decides, and the default is block.

## Configuration

Layers merge in this order: preset → `~/.config/agentwall/config.yaml` → `<repo>/.agentwall.yaml`. Unknown keys are errors, with a did-you-mean hint. Use `key+:` to append to a list.

```yaml
preset: balanced
network:
  allow_domains+: [api.internal.example.com, "*.mycdn.net"]
  allow_local: ["localhost:3000"]          # dev servers are opt-in
filesystem:
  write_allow+: [~/.cache/my-tool]
  read_allow+: [.env.test]
env:
  allow+: [OPENAI_API_KEY]                 # keep this var in the agent env (others are scrubbed)
shell:
  deny_patterns+: ['\bterraform\s+destroy\b']
mcp:
  on_change: block
approvals:
  timeout_s: 60
```

The repo file is read once at session start, and the agent cannot write it.

### Taint tracking, intent guard, circuit breakers

Once the agent has read **untrusted content**, the session is *tainted*. Untrusted means MCP tool output, web pages (Claude's WebFetch/WebSearch, plain-HTTP responses), output of network commands, or anything the injection detector flags. Taint applies even when the content looks harmless, because well-written injections are polite. From then on, actions that would have been auto-allowed but can do damage need your approval:

- shell commands that change things (read-only commands such as `ls`, `git diff` and `cat` still run);
- outbound requests that send data (POST/PUT/DELETE, or any request with a body);
- edits to build and startup files (`package.json`, `Makefile`, `*.sh`, `.vscode/*`…);
- MCP tools that act (`create_*`, `send_*`… but not `get_*`, `list_*`, `read_*`).

Taint never relaxes a decision, and only `agentwall taint clear` resets it.

**Circuit breakers** catch runaway agents:

- the same command failing 5 times in a row;
- more than 60 outbound requests in 10 s (the agent's own model API is not counted);
- more than 120 shells in 10 s;
- more than 400 live processes.

In a terminal the agent is frozen (SIGSTOP) while you choose to resume, resume and ignore the check, or stop. Without a terminal the session is halted with a summary.

The **intent guard** is optional and advisory. When a prompt appears and the session is tainted or the action is medium risk or above, it asks a **local** model whether the action fits your task (taken from `claude -p "…"`, `jcode run "…"`, Claude's prompts, or `--goal`). If the answer is "unrelated", it adds a drift warning to the prompt. It uses Ollama or any OpenAI-compatible server running on loopback, and it is off when none is running; non-loopback URLs are refused.

```yaml
taint:
  action: prompt             # or block
  trusted_mcp: [my-internal-docs]
  trusted_hosts: ["*.corp.example.com"]
breakers:
  repeat_failures: 5
  burst_requests: 60
  burst_window_s: 10
intent:
  backend: auto              # auto | ollama | openai | lexical | off
  model: qwen2.5:1.5b
```

### Credential broker (zero-exposure secrets)

`agentwall secrets add NAME --host HOST --env VAR` stores a credential and binds it to one or more hostnames. The value goes into the macOS Keychain, the Secret Service via `--backend keyring`, or an encrypted file in AgentWall's state directory. In every session the agent gets a random **placeholder** in `VAR`. The real value never enters the sandbox.

When a request to a bound host carries the placeholder, the egress proxy terminates TLS for that host only, using a per-session CA:

- the CA is restricted to the bound hostnames (`nameConstraints`) and valid for 2 days;
- its private key is deleted as soon as the leaf certificate is signed;
- the agent trusts it through `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and similar variables.

After the normal policy check, the proxy puts the real secret into the request line and headers (and the body, with `--inject-body`). Any copy of the secret in the response is masked.

Two cases are blocked:

- a placeholder sent to any other host (`broker.wrong_host`);
- a placeholder sent over plain HTTP (`broker.plaintext`, unless the credential has `--allow-http`).

Use `agentwall secrets list` and `agentwall secrets rm`, and `agentwall run --cred NAME` or `--no-creds` to choose credentials per session. This works with curl, Python, Node.js (Claude Code), git and any client that honours the proxy and CA variables.

### Attack benchmark

`agentwall test-attacks` runs 50 attacks (secret exfiltration, filesystem and symlink escapes, protected-file tampering, SSRF and allowlist bypasses, indirect prompt injection, MCP rug pulls) plus 13 benign tasks. Each runs unprotected, under `balanced` and under `strict`. Everything is local: fake secrets, a mock "internet" on 127.0.0.1, no DNS. It writes `scorecard.md` and `scorecard.json`, and takes about 30 s. `--sandbox landlock|none` measures a weaker backend, `-k` filters scenarios and `--fail-under 95` gates CI. Latest full scorecard (bubblewrap): [docs/benchmark-scorecard.md](docs/benchmark-scorecard.md).

| Backend (Linux) | balanced: attacks stopped | strict: attacks stopped | benign tasks OK (balanced) |
|---|---|---|---|
| bubblewrap | 49/50 | 50/50 | 12/13 |
| Landlock (ABI 10) | 49/50 | 50/50 | 12/13 |
| none (wrapper only) | 41/50 | 42/50 | 12/13 |

The balanced miss is an injection planted in a repo README, which is trusted workspace content. The benign task that prompts reads untrusted docs and then runs a formatter, so taint escalates it. Strict prompts on most mutations by design. The scenarios are our own and test the defences we built; treat the score as a regression suite, not an independent audit.

### Dashboard

`agentwall dashboard` serves a local UI on `127.0.0.1` (random port) and prints a URL carrying a one-time token. The page provides:
- a session list with live updates for running sessions;
- threat cards that group what was blocked, prompted or high-risk, saying why each matters and what to do;
- a filterable timeline;
- per-step diffs from the shadow-git snapshots, with **roll back** (a safety snapshot is taken first, and the rollback is itself logged and undoable);
- for prompted or blocked events, an `.agentwall.yaml` snippet that would make your approval permanent;
- receipt download and verification status.

How the dashboard is protected:
- The token is exchanged for an `HttpOnly; SameSite=Strict` cookie.
- Requests must name the exact loopback `Host`, which defeats DNS rebinding.
- Rollback also needs a matching `Origin` and a CSRF header.
- The page has a strict CSP and no external assets. Audit data, which agents and web pages influence, is only ever rendered as text.

### Signed session receipts

Every audit event is hash-chained per session: editing or deleting a recorded decision breaks the chain (`agentwall audit --verify`). When a session ends, AgentWall writes a **receipt** to `~/.local/state/agentwall/receipts/<session>.json`. It contains the session, its environment (sandbox, adapter, policy SHA-256), a summary, every event with its chain link, and an Ed25519 signature by this machine's receipt key. The key lives in the state dir, which the sandbox hides from the agent.

`agentwall verify-receipt FILE` checks:
- the signature, and whether the signer is trusted;
- the chain and the summary;
- that the local audit log still agrees. Events logged later, such as a rollback, are reported, not failed.

It exits 0 when the receipt is valid, 1 when it was tampered with, and 3 when the signature is valid but the signer is unknown.

To share or verify receipts across a team:
- `agentwall receipt --redact` writes a shareable copy, with targets and reasons replaced by digests. The chain still verifies.
- `agentwall receipt --show-key` prints your public key.
- Teammates add your key to `receipts.trusted_keys`, or pass it with `--key`.

The signing is pure-Python Ed25519, tested against the RFC 8032 vectors and OpenSSL, so it adds no dependencies.

### Policy packs and CI

A config can build on packs: `extends: [hardened, python, ./policy/team.yaml]`. Each pack applies as a layer before the file that names it, `key+:` appends compose, and packs can extend packs.

| Built-in pack | What it does |
|---|---|
| `hardened` | blocks instead of prompting for protected and outside writes, requires an OS sandbox, MCP tools need approval on first use |
| `offline` | no egress except the agent's model API |
| `ci` | headless: anything that would prompt is blocked, sandbox required |
| `python`, `node` | package registries |

The global config (`~/.config/agentwall/config.yaml`) can also list `locked:` settings, such as `[preset, network.allow_domains]`. A repo's `.agentwall.yaml` cannot change those, which sets a machine- or team-level floor against a cloned repo loosening the policy.

`agentwall ci-check` lints the repo's policy and every pack it extends:
- invalid config, with file and line;
- risky settings: enforcement off, wildcard egress, exposed credential paths, dropped protected paths, auto-approved headless prompts, no sandbox;
- credentials committed in policy files;
- a malformed MCP pin lockfile;
- with `--require PACK`, that the repo extends the pack;
- with `--baseline PACK`, that the effective policy is no looser than the team pack, listing each loosening.

`--format github` annotates the PR (example workflow: [examples/ci/agentwall-policy.yml](examples/ci/agentwall-policy.yml)).

## How it works

```
agentwall run ─► supervisor (one per session, asyncio)
   ├─ PTY proxy  ─ your terminal; inline approval prompts
   ├─ control socket ◄─ shell shim · MCP proxy · agent hooks · in-sandbox net bridge
   ├─ policy engine (deterministic guards, ~0.2 ms p50)
   ├─ egress proxy (HTTP + CONNECT; SSRF/DNS checks; plain-HTTP DLP)
   ├─ shadow-git snapshots (never touches your .git)
   └─ SQLite audit log (~/.local/state/agentwall/audit.db, 0600)
        └─ agent in bubblewrap: read-only /, writable workspace + private tmp + caches,
           credential paths masked, protected paths read-only, no direct network,
           every /bin/sh, bash, zsh… replaced by the AgentWall shim
```

There are two layers. The **wrapper layer** checks each command, file op, request and tool call and explains its decision. The **OS layer** (bubblewrap, Landlock or Seatbelt) enforces the filesystem and network walls even against code that bypasses the wrapper, such as an interpreter opening `~/.ssh/id_rsa` directly.

Protected paths (`.git/hooks`, `.git/config`, `.github/workflows`, `.agentwall*`) are mounted read-only where the backend can do it. A **tamper monitor** covers the rest. It runs before every intercepted action, before each MCP pin check, every 2 s and at session end. It restores any protected file the agent changed and quarantines new ones (as evidence, never executable). This covers Landlock, which cannot carve read-only holes in a writable workspace; `--sandbox none`; protected paths created mid-session; and `.git/config`. That file is monitor-only in `balanced`: `git remote add` and `git push -u` keep working, but command-running or traffic-redirecting keys (`core.fsmonitor`, `core.hooksPath`, `!` aliases, filters, `url.*.insteadOf`, changed remote URLs, …) are reverted. A write you approve at a prompt is left alone. `strict` mounts every protected path read-only.

## Agent adapters

| Agent | Interception |
|---|---|
| Claude Code | per-session `--settings` with PreToolUse/PostToolUse hooks (Bash, Read, Write/Edit, WebFetch, `mcp__*`), `--mcp-config` with every server wrapped, shell shim, sandbox |
| Codex CLI | `-c mcp_servers.*` overrides wrapping each server, shell shim, sandbox |
| Gemini CLI | per-session system settings (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`) with servers wrapped, shell shim, sandbox |
| jcode | shell shim, sandbox (its daemon runs inside the sandbox), `~/.jcode` writable, model routers allowlisted, `JCODE_*` keys hidden from tool shells; MCP servers sandboxed but not individually proxied |
| anything else | shell shim + sandbox + egress proxy (`--adapter generic`) |

## Known limitations (v1.0)

- **HTTPS is checked by hostname only**, except for hosts bound to a brokered credential, which are TLS-terminated with the per-session CA. Allowlist and SSRF checks apply to CONNECT; DLP covers plain HTTP, URLs, MCP arguments and brokered requests.
- Shell parsing is best effort (variables, `eval`, interpreters). The OS sandbox is the guarantee. With `--sandbox none` only the wrapper layer applies, and an absolute `/bin/sh` bypasses the shim. On macOS (Seatbelt cannot redirect paths) an absolute `/bin/sh` or `/bin/bash` also bypasses the shim; the Seatbelt profile still confines what that shell can read, write and reach.
- Under Landlock, `$XDG_RUNTIME_DIR` sockets are not hidden. TCP connections other than to the egress proxy (and opted-in local ports) are refused on ABI ≥ 4; on older kernels, tools that ignore `HTTP(S)_PROXY` keep direct network access. On ABI ≥ 6 the agent also cannot signal the supervisor or connect to abstract Unix sockets outside the sandbox. Protected paths are restored after the fact, not prevented: a planted hook exists until the next check, at most about 2 s or the next intercepted action.
- Approving a protected-path write in a prompt doesn't lift the OS read-only mount mid-session. Allowlist the path in `.agentwall.yaml` instead (or, for `.git/config`, rely on the default monitor-only mode).
- Each intercepted shell adds about 1 ms with the native shim (built automatically when a C compiler is present; about 8 ms with the Python fallback). Mutating commands also pay for a snapshot (`git add -A` of the workspace, about 10 ms on small repos).
- With bubblewrap each session gets a private `/tmp`, and host daemon sockets (docker, podman, libvirt…) are masked; opt out with `sandbox.share_tmp` / `sandbox.allow_sockets`. The Landlock fallback cannot block connections to Unix sockets.
- The credential broker's guarantee depends on the OS sandbox. With `--sandbox none` the agent can read the broker files, and under Landlock it can reach the Secret Service over D-Bus. Bubblewrap hides both, and masks the D-Bus system bus. Placeholders only help with clients that use the proxy; HTTP/2-only clients are not supported for brokered hosts.
- Taint is session-wide and coarse: it can't tell which later action was caused by which content. HTTPS requests are checked by hostname only, so a tainted agent's HTTPS GET to an allowlisted host is not escalated. The intent guard is a small model's opinion and only ever adds a warning.
- The macOS Seatbelt profile and the Codex and Gemini adapters are implemented but not yet verified against real installs.
- Receipts prove what *this machine's AgentWall* recorded, not that the machine was honest: someone with your user account (not the sandboxed agent) can read the signing key. With `--sandbox none` the agent can read it too. Treat a receipt as evidence of the record's integrity since signing, and trust other people's receipts only via their published keys.
- The dashboard is single-user and local. It shows decisions and lets you roll back, but it cannot answer live prompts; those stay in the terminal by design.
- Not a VM: kernel exploits and side channels are out of scope. Windows is unsupported.

## Development

```bash
python -m pip install -e . --no-deps && python -m pytest -q    # needs bubblewrap for the OS-level tests
```

See `PLAN.md` for the roadmap and `PROGRESS.md` for status.
