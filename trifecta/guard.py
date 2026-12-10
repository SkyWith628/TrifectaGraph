"""Runtime guard.

Tracks what a live session has called, as (:Session)-[:MADE]->(:Call)-[:OF]->(:Tool).
Once a session has read both untrusted text and private data, the next call to a
tool that sends data out gets an "ask". Without a session the answer is about the
configuration: an exit tool that runs unapproved on an open flow also gets "ask".

A shell tool can do anything, so one call to it is judged by its command when the
host passes it: `ls` or `pytest` stays on the machine, `curl` does not.
"""

from __future__ import annotations

import json
import re
import sys

from . import graph, queries
from .estate import SHELL_TOOLS

# Shell commands that can reach the network, or run code this check cannot read (an
# interpreter, a package manager, a nested shell). Anything else is taken to stay local.
_REACHES_NETWORK = re.compile(
    r"""(?:^|[\s;&|(`{])(?:sudo\s+|env\s+|command\s+|exec\s+|time\s+|nohup\s+|xargs\s+)*
        (?:\S*/)?(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|telnet|gh|http|https|xh|aws|gcloud|az|
           docker|kubectl|npm|npx|pnpm|yarn|bun|pip|pip3|uv|brew|python[\d.]*|node|deno|ruby|perl|php|
           bash|sh|zsh|eval|osascript|open|mail|sendmail|dig|nslookup|ping|
           git\s+(?:push|pull|fetch|clone|remote|ls-remote|submodule|archive))(?=[\s;&|)]|$)
      | [a-z][a-z0-9+.-]*://
      | /dev/(?:tcp|udp)/""", re.IGNORECASE | re.VERBOSE)


def shell_stays_local(tool: str, tool_input: dict | None) -> bool | None:
    """For a shell call with a visible command: does it stay on the machine? None when that cannot be told."""
    if tool.rsplit("/", 1)[-1] not in SHELL_TOOLS or not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return None
    return not _REACHES_NETWORK.search(command)


def tool_id(agent: str, tool: str) -> str:
    """`mcp__github__create_gist` or `Bash` (Claude Code naming) -> the Tool id in the graph."""
    if tool.startswith("mcp__"):
        _, server, name = (tool.split("__", 2) + [""])[:3]
        return f"{agent}/{server}/{name}"
    return tool if "/" in tool else f"{agent}/builtin/{tool}"


def check(db, agent: str, tool: str, session: str | None = None, record: bool = True,
          tool_input: dict | None = None) -> dict:
    """Would this call complete a trifecta? With a session id the answer uses what the session already did.

    `tool_input` is the call's arguments (the hook passes them). It only matters for a shell tool: a command
    that visibly stays on the machine neither sends anything out nor brings untrusted text in.
    """
    tid = tool_id(agent, tool)
    local = shell_stays_local(tool, tool_input)
    found = graph.rows(db, """
MATCH (t:Tool {id: $id})
OPTIONAL MATCH (a:Agent {id: $agent})-[c:CAN_CALL]->(t)
RETURN t.name AS name, c.approval AS approval,
       [(u:Resource {trust: 'untrusted'})-[:READ_BY]->(t) | u.name] AS untrusted,
       [(p:Resource)-[:READ_BY]->(t) WHERE p.sensitivity IN ['private', 'secret'] | p.name] AS private,
       [(t)-[:SENDS_TO]->(o:Resource {boundary: 'external'}) | o.name] AS external""", {"id": tid, "agent": agent})
    if not found:
        # Not an "allow": nothing is known about this tool, so the answer is left to the host's own prompt.
        return {"tool": tid, "known": False, "decision": "unknown",
                "reason": "This tool is not in the graph, so there is nothing to judge it by. Scan again."}
    t = found[0]
    flows = graph.rows(db, """
MATCH (f:Flow {current: true})-[l:ENTERS_VIA|READS_VIA|EXITS_VIA]->(:Tool {id: $id})
RETURN f.id AS id, f.severity AS severity, f.risk AS risk, collect(type(l)) AS legs ORDER BY risk DESC, id""", {"id": tid})
    out = {"tool": tid, "known": True, "approval": t["approval"], "legs": {"untrusted_input": t["untrusted"],
           "private_data": t["private"], "external_sink": t["external"]},
           "flows": [f["id"] for f in flows], "decision": "allow", "reason": ""}
    if session:
        if t["external"] and not local:
            hit = graph.rows(db, queries.GUARD, {"tool": tid, "session": session})
            if hit and hit[0]["untrusted"] and hit[0]["private"]:
                h = hit[0]
                out["decision"] = "ask"
                out["reason"] = (f"This session already read untrusted content ({', '.join(h['untrusted'])} via "
                                 f"{', '.join(h['read_with'])}) and private data ({', '.join(h['private'])} via "
                                 f"{', '.join(h['private_with'])}). {t['name']} can send data to {', '.join(h['leaves_to'])}: "
                                 "this call would complete a lethal-trifecta flow.")
        if record:
            n = graph.rows(db, "MATCH (:Session {id: $s})-[:MADE]->(c:Call) RETURN count(c) AS n", {"s": session})[0]["n"]
            db.execute("""
MATCH (t:Tool {id: $tool})
MERGE (s:Session {id: $s})
CREATE (s)-[:MADE]->(c:Call {id: $s + '#' + toString($n), n: $n, decision: $decision, local: $local})-[:OF]->(t)""",
                       {"tool": tid, "s": session, "n": n + 1, "decision": out["decision"], "local": bool(local)})
    elif t["external"] and flows:
        # No session, so this is the standing answer: what the configuration lets happen.
        exits = [f for f in flows if "EXITS_VIA" in f["legs"]]
        unattended = graph.rows(db, """
MATCH (f:Flow {current: true})-[:EXITS_VIA]->(:Tool {id: $id}) WHERE NOT f.gated
RETURN count(f) AS n""", {"id": tid})[0]["n"]
        worst = exits[0] if exits else flows[0]
        if unattended and t["approval"] == "auto":
            out["decision"] = "ask"
            out["reason"] = (f"{t['name']} runs without approval and is the exit of {unattended} flow(s) that nothing "
                             f"else stops; worst: {worst['id']} ({worst['severity']}). Pass a session id to judge one "
                             "call by what that session has already read.")
        elif exits:
            out["reason"] = (f"{t['name']} is the exit of {len(exits)} flow(s), worst: {worst['id']} ({worst['severity']}), "
                             "but the host asks before each call.")
    return out


def hook(db, agent: str = "claude-code") -> int:
    """Claude Code PreToolUse hook: JSON on stdin, a permission decision on stdout when the call must be confirmed."""
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    result = check(db, agent, str(event.get("tool_name") or ""), session=str(event.get("session_id") or "default"),
                   tool_input=event.get("tool_input"))
    if result["decision"] == "ask":
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                 "permissionDecisionReason": "Trifecta Graph: " + result["reason"]}}))
    return 0
