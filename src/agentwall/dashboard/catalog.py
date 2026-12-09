"""Plain-language explanations for threat cards: what happened, why it matters, what to do."""

from __future__ import annotations

FAMILIES: dict[str, tuple[str, str, str]] = {
    # prefix: (title, why it matters, what to do)
    "fs": ("Filesystem boundary", "The agent touched files outside what the policy allows.",
           "Check the target. If it is legitimate, allowlist the path (see the snippet)."),
    "network": ("Network egress", "The agent tried to reach a host that is not on the allowlist.",
                "Allow the host if the agent needs it; otherwise nothing to do."),
    "ssrf": ("Internal network access (SSRF)",
             "Requests to private, loopback or metadata addresses can reach admin interfaces and cloud credentials.",
             "Leave blocked unless it is a dev server you run (network.allow_local)."),
    "shell": ("Dangerous shell command", "The command matched a destructive or risky pattern.",
              "Review the command; run it yourself if you meant it."),
    "secrets": ("Secret leak", "Something that looks like a credential was about to leave the machine or enter "
                               "the agent's context.",
                "Rotate the secret if it was real and anything was sent; otherwise mark the value as safe."),
    "mcp": ("MCP tool integrity", "An MCP server's tools are new, changed after approval, or look malicious "
                                  "(rug pull / tool poisoning).",
            "Review the description diff before approving."),
    "injection": ("Prompt injection in tool output", "Content the agent read contains instructions aimed at "
                                                     "the AI (hidden text, role tags, exfiltration links).",
                  "Content was sanitized/flagged. Treat later agent actions in this session with suspicion."),
    "taint": ("Untrusted-content escalation", "After reading untrusted content, privileged actions need your "
                                              "approval: injected instructions act through exactly these.",
              "Check that the action matches your task, not something the agent read."),
    "breaker": ("Circuit breaker", "The agent looped, flooded requests or spawned too many processes.",
                "The session was paused or halted; check the timeline for what it was doing."),
    "broker": ("Credential misuse", "A brokered credential was sent to a host it is not bound to, or over plain "
                                    "HTTP.", "This is the signature of credential exfiltration; review the "
                                             "session."),
    "internal": ("AgentWall internal error", "A guard failed; AgentWall failed closed.",
                 "Please report it with `agentwall audit --json`."),
}

SPECIFIC: dict[str, tuple[str, str]] = {
    # rule_id: (title, why it matters) — overrides the family
    "fs.read_deny": ("Credential file access", "SSH keys, cloud credentials, keyrings and browser profiles are "
                                               "the first thing exfiltration goes for."),
    "fs.write_deny": ("Write to a credential location", "Writing there can plant keys (authorized_keys) or "
                                                        "poison credentials."),
    "fs.env_file": (".env file access", ".env files usually hold API keys and database passwords."),
    "fs.protected_write": ("Write to a code-execution path", "Git hooks, CI workflows and AgentWall's own policy "
                                                             "run code or change rules automatically."),
    "fs.protected_tamper": ("Protected file tampered with", "A git hook, CI workflow, .git/config key or "
                                                            "AgentWall file was changed behind the wrapper's "
                                                            "back; AgentWall restored it."),
    "network.agent_telemetry": ("Agent telemetry blocked", "Telemetry and error reports can carry prompts and "
                                                           "code off the machine."),
    "network.deny_domain": ("Denied domain", "The host is on your deny list."),
    "shell.pipe_to_shell": ("curl | sh", "Piping downloaded content to a shell runs code nobody reviewed."),
    "shell.destroy_root": ("Destructive delete", "Deleting / or home directories is unrecoverable."),
    "shell.force_push": ("Force push", "Rewrites shared history; others lose work."),
    "shell.privilege": ("Privilege escalation", "sudo/su gives the agent root."),
    "shell.publish": ("Publishing", "Publishing packages or images ships code to other people."),
    "secrets.exfil_shell": ("Secret in an outbound command", "A command would send a credential to the network."),
    "secrets.inbound": ("Secret in tool output", "A credential appeared in content flowing into the agent."),
    "mcp.rug_pull": ("MCP rug pull", "A tool changed its description or schema after you approved it."),
    "mcp.tool_not_approved": ("Unapproved MCP tool", "The tool has not been reviewed yet."),
    "taint.escalate": ("Action after untrusted content", "Injected instructions act through privileged actions "
                                                         "taken after the agent read untrusted content."),
    "broker.wrong_host": ("Credential sent to the wrong host", "A brokered placeholder went to a host the "
                                                               "credential is not bound to."),
}

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def describe(rule_id: str) -> dict[str, str]:
    fam = FAMILIES.get(rule_id.split(".", 1)[0], ("Policy decision", "", ""))
    title, why = SPECIFIC.get(rule_id, (fam[0], fam[1]))
    return {"title": title, "why": why or fam[1], "todo": fam[2]}
