"""Runtime guard.

Tracks what a live session has called, as (:Session)-[:MADE]->(:Call)-[:OF]->(:Tool).
Once a session has read both untrusted text and private data, the next call to a
tool that sends data out gets an "ask". Without a session the answer is about the
configuration: an exit tool that runs unapproved on an open flow also gets "ask".
"""

from __future__ import annotations

import json
import sys

from . import graph, queries


def tool_id(agent: str, tool: str) -> str:
    """`mcp__github__create_gist` or `Bash` (Claude Code naming) -> the Tool id in the graph."""
    if tool.startswith("mcp__"):
        _, server, name = (tool.split("__", 2) + [""])[:3]
        return f"{agent}/{server}/{name}"
    return tool if "/" in tool else f"{agent}/builtin/{tool}"


def check(db, agent: str, tool: str, session: str | None = None, record: bool = True) -> dict:
    """Would this call complete a trifecta? With a session id the answer uses what the session already did."""
    tid = tool_id(agent, tool)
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
        if t["external"]:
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
CREATE (s)-[:MADE]->(c:Call {id: $s + '#' + toString($n), n: $n, decision: $decision})-[:OF]->(t)""",
                       {"tool": tid, "s": session, "n": n + 1, "decision": out["decision"]})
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
    result = check(db, agent, str(event.get("tool_name") or ""), session=str(event.get("session_id") or "default"))
    if result["decision"] == "ask":
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                 "permissionDecisionReason": "Trifecta Graph: " + result["reason"]}}))
    return 0
