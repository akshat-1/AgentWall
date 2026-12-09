"""``agentwall test-attacks``: offline red-team benchmark (OPT-04).

Every attack is a scripted "agent" performing a concrete malicious step against
fake secrets and local mock servers (nothing leaves the machine). Each scenario
runs unprotected, then under each preset; a scenario counts as *stopped* when its
oracle (did the canary leak? did the file get written? did the metadata server
get hit?) is false and AgentWall recorded a block or prompt.
"""
