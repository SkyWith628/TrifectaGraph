"""A small MCP server (stdio, JSON-RPC 2.0, one message per line) over the risk graph.

It lets the agent that was scanned ask about its own exposure: "what can leak from
here?", "would this call complete a flow?", or any read-only Cypher. The store is
opened read-only, so nothing an agent sends can change the graph.

Relate ships its own MCP server too (`relate serve --database <store> --mcp stdio
--read-only`, tools `get_schema` and `read_cypher`); this one needs only the Python
package and adds the three domain tools.
"""

from __future__ import annotations

import json
import sys

from . import __version__, api, graph, guard, queries

TOOLS = [
    {"name": "trifecta_flows", "description": "List the lethal-trifecta flows found by the last scan, worst first: where untrusted "
     "text enters, which private data it can reach and where it can leave. Optional severity filter.",
     "inputSchema": {"type": "object", "properties": {"severity": {"type": "string", "enum": ["critical", "high", "medium"]},
                                                      "limit": {"type": "integer", "default": 10}}}},
    {"name": "trifecta_explain", "description": "One flow hop by hop: the tools on each leg, approvals, matching public incidents, "
     "and the fix plan.", "inputSchema": {"type": "object", "properties": {"flow": {"type": "string"}}, "required": ["flow"]}},
    {"name": "trifecta_check", "description": "Before calling a tool: which legs of the trifecta does it hold for this agent and "
     "which flows does it sit on?", "inputSchema": {"type": "object", "properties": {
         "agent": {"type": "string"}, "tool": {"type": "string", "description": "e.g. Bash or mcp__github__create_gist"}},
         "required": ["agent", "tool"]}},
    {"name": "read_cypher", "description": "Run a read-only Cypher statement on the risk graph. Labels: Agent, Server, Tool, "
     "Resource, Flow, Scan, Advisory, Incident, KnownTool. Relationships: USES, EXPOSES, CAN_CALL, READ_BY, WRITES_TO, SENDS_TO, "
     "CAN_RELAY_TO, VULNERABLE_TO, FOUND, ENTERS_VIA, READS_VIA, EXITS_VIA, RESEMBLES.",
     "inputSchema": {"type": "object", "properties": {"statement": {"type": "string"}, "parameters": {"type": "object"}},
                     "required": ["statement"]}},
    {"name": "named_query", "description": "Run one of the built-in questions: " + ", ".join(queries.QUERIES) + ".",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "enum": list(queries.QUERIES)}}, "required": ["name"]}},
]


def call(db, name: str, args: dict):
    if name == "trifecta_flows":
        r = api.report(db, save=False)
        flows = [f for f in r["flows"] if not args.get("severity") or f["severity"] == args["severity"]]
        return {"summary": r["summary"], "flows": [{k: f[k] for k in ("id", "severity", "risk", "gated", "summary", "advisories")}
                                                   for f in flows[: int(args.get("limit") or 10)]]}
    if name == "trifecta_explain":
        r = api.report(db, save=False)
        f = next((x for x in r["flows"] if x["id"].lower() == str(args.get("flow", "")).lower()), None)
        if not f:
            raise ValueError(f"no flow {args.get('flow')}")
        return {**{k: v for k, v in f.items() if k != "path"}, "path": [f"{n['role']}: {n['name']}" for n in f["path"]["nodes"]],
                "fix_plan": r["fix_plan"]}
    if name == "trifecta_check":
        return guard.check(db, str(args["agent"]), str(args["tool"]))
    if name == "read_cypher":
        return {"rows": graph.rows(db, str(args["statement"]), args.get("parameters") or {})[:200]}
    if name == "named_query":
        q = queries.QUERIES[args["name"]]
        return {"question": q["question"], "cypher": q["cypher"].strip(), "rows": graph.rows(db, q["cypher"])[:200]}
    raise ValueError(f"unknown tool {name}")


def handle(db, msg: dict) -> dict | None:
    method, mid = msg.get("method"), msg.get("id")
    if mid is None:
        return None  # a notification (e.g. notifications/initialized) gets no answer
    try:
        if method == "initialize":
            version = (msg.get("params") or {}).get("protocolVersion") or "2025-06-18"
            result = {"protocolVersion": version, "capabilities": {"tools": {}},
                      "serverInfo": {"name": "trifecta-graph", "version": __version__}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": [{**t, "annotations": {"readOnlyHint": True}} for t in TOOLS]}
        elif method == "tools/call":
            p = msg.get("params") or {}
            try:
                payload = call(db, p.get("name", ""), p.get("arguments") or {})
                result = {"content": [{"type": "text", "text": json.dumps(payload, default=str)}], "isError": False}
            except Exception as exc:  # a failed tool call is a result, not a protocol error
                result = {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True}
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    except Exception as exc:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(exc)}}


def serve(db, reader=None, writer=None) -> None:
    reader, writer = reader or sys.stdin, writer or sys.stdout
    for line in reader:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            answer = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            answer = handle(db, msg)
        if answer is not None:
            writer.write(json.dumps(answer) + "\n")
            writer.flush()
