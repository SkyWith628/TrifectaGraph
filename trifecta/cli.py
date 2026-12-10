"""Command line: python -m trifecta <command>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, api, graph, guard, mcp, queries, web

SEV = {"critical": "CRITICAL", "high": "HIGH    ", "medium": "MEDIUM  "}


def _db_path(args, for_write: bool = False) -> Path:
    if getattr(args, "db", None):
        return Path(args.db)
    if for_write or api.USER_DB.exists():
        return api.USER_DB
    return api.DEMO_DB


def _open(args, write: bool = False):
    path = _db_path(args, for_write=False)
    if not path.exists():
        sys.exit(f"No graph at {path}. Run `python -m trifecta scan` (or `python -m trifecta load` for the demo) first.")
    return graph.connect(path, read_only=not write), path


def _table(rows: list[dict], limit: int = 40) -> str:
    if not rows:
        return "(no rows)"
    cols = list(rows[0].keys())
    cells = [[_cell(r[c]) for c in cols] for r in rows[:limit]]
    widths = [min(64, max(len(c), *(len(row[i]) for row in cells))) for i, c in enumerate(cols)]
    line = lambda row: "  ".join(v[:w].ljust(w) for v, w in zip(row, widths)).rstrip()  # noqa: E731
    out = [line(cols), line(["-" * w for w in widths])] + [line(row) for row in cells]
    if len(rows) > limit:
        out.append(f"... {len(rows) - limit} more rows")
    return "\n".join(out)


def _cell(v) -> str:
    if isinstance(v, (list, tuple)):
        return ", ".join(_cell(x) for x in v)
    if isinstance(v, float):
        return f"{v:.2f}"
    return "" if v is None else str(v)


def _print_report(r: dict, top: int = 8) -> None:
    s = r["summary"]
    by = s["by_severity"]
    print(f"Scanned {s['agents']} agents, {s['servers']} servers, {s['tools']} tools, {s['resources']} resources.")
    print(f"Lethal-trifecta flows: {s['flows']}  ({by['critical']} critical, {by['high']} high through another agent, "
          f"{by['medium']} held back only by an approval prompt)  = {s['tool_paths']} tool-level paths")
    print()
    for f in r["flows"][:top]:
        print(f"{SEV[f['severity']]} {f['id']}  risk {f['risk']:>2}  {f['summary']}")
        for i in f["resembles"][:1]:
            print(f"{'':9}same shape as: {i['title']}  {i['url']}")
        if f["advisories"]:
            print(f"{'':9}on the path: {', '.join(f['advisories'])}")
    if len(r["flows"]) > top:
        print(f"... {len(r['flows']) - top} more: python -m trifecta flows")
    if r["fix_plan"]:
        print("\nSmallest fix that leaves no flow without a human in the loop:")
        for p in r["fix_plan"]:
            ok = " (verified by re-running the detection)" if p.get("verified") and p["remaining"] == 0 else ""
            print(f"  {p['step']}. [{p['agent']}] {p['detail']}: closes {p['breaks']}, {p['remaining']} left{ok}")
        _print_fix_notes(r)
    if r["advisories"]:
        print("\nKnown advisories on configured servers:")
        for a in r["advisories"]:
            print(f"  {a['advisory']} ({a['severity']}) {a['server']}: {a['package']} {a['version']} < {a['fixed_in']}")
    new = r["new_since_last_scan"]
    if new["servers"] or new["flows"] or new.get("closed_flows") or new.get("gate_lost"):
        print(f"\nSince the previous scan: {len(new['servers'])} server(s) added {new['servers']}, "
              f"{len(new['flows'])} flow(s) opened, {len(new.get('gate_lost', []))} lost their approval gate, "
              f"{len(new.get('closed_flows', []))} closed.")


def cmd_scan(args) -> int:
    estate = api.discover(args.home, args.project or ".")
    if not estate["agents"]:
        print("No agent configuration found. Try: python -m trifecta scan --home examples/demo-home "
              "--project examples/demo-home/projects/shop", file=sys.stderr)
        return 1
    db = graph.connect(_db_path(args, for_write=True))
    r = api.analyze(estate, db=db, label=args.label or "")
    db.close()
    if args.json:
        print(json.dumps(r, indent=2, default=str))
    else:
        _print_report(r)
        print(f"\nGraph saved to {_db_path(args, for_write=True)} (Relate single-file store). "
              "Next: python -m trifecta explain <flow id> | fix | web")
    return 0


def cmd_analyze(args) -> int:
    estate = json.loads(Path(args.file).read_text(encoding="utf-8"))
    estate = estate.get("estate", estate)
    r = api.analyze(estate, exclude=args.exclude or [], ask=args.ask or [])
    print(json.dumps(r, indent=2, default=str)) if args.json else _print_report(r)
    return 0


def cmd_flows(args) -> int:
    db, _ = _open(args)
    r = api.report(db, save=False)
    print(json.dumps(r["flows"], indent=2)) if args.json else _print_report(r, top=200)
    return 0


def cmd_explain(args) -> int:
    db, _ = _open(args)
    r = api.report(db, save=False)
    f = next((x for x in r["flows"] if x["id"].lower() == args.flow.lower()), None)
    if not f:
        sys.exit(f"No flow {args.flow}. Known: {', '.join(x['id'] for x in r['flows'][:20])}")
    print(f"{f['id']}  {f['severity'].upper()}  risk {f['risk']}\n{f['summary']}\n")
    role_text = {"untrusted": "attacker-controlled text lives here", "source_tool": "reads it into the context",
                 "agent": "agent", "relay_resource": "shared resource: written by one agent, read by the next",
                 "private": "private data", "private_tool": "reads the private data", "sink_tool": "sends data out",
                 "external": "outside your control"}
    for i, n in enumerate(f["path"]["nodes"], 1):
        print(f"  {i}. {n['label']:<8} {n['name']:<44} {role_text[n['role']]}")
    calls = graph.rows(db, """MATCH (a:Agent)-[c:CAN_CALL]->(t:Tool) WHERE t.id IN $ids
                              RETURN t.name AS tool, a.name AS agent, c.approval AS approval, c.why AS because""",
                       {"ids": [n["id"] for n in f["path"]["nodes"] if n["label"] == "Tool"]})
    print("\nApprovals on this path:\n" + _table(calls))
    print(f"\nThis one line stands for {f['tool_paths']} tool-level paths "
          f"(source tools: {', '.join(f['source']['tools'][:6])}; exits: {', '.join(f['sink']['tools'][:6])}).")
    if f["resembles"]:
        print("\nPublished incidents with the same shape:")
        for i in f["resembles"]:
            print(f"  - {i['title']}\n    {i['url']}")
    p = {n["role"]: n["id"] for n in f["path"]["nodes"] if n["role"] != "agent"}
    cy = (f"MATCH (u:Resource {{id: '{p['untrusted']}'}})-[:READ_BY]->(src:Tool {{id: '{p['source_tool']}'}})"
          f"<-[:CAN_CALL]-(entry:Agent {{id: '{f['entry_agent']['id']}'}})\n"
          f"MATCH hops = (entry) (()-[:CAN_RELAY_TO]->()){{0,2}} (a:Agent {{id: '{f['agent']['id']}'}})\n"
          f"MATCH (p:Resource {{id: '{p['private']}'}})-[:READ_BY]->(priv:Tool {{id: '{p['private_tool']}'}})<-[:CAN_CALL]-(a)\n"
          f"MATCH carry = (a) (()-[:CAN_RELAY_TO]->()){{0,1}} (b:Agent {{id: '{f['sink_agent']['id']}'}})\n"
          f"MATCH (b)-[call:CAN_CALL]->(sink:Tool {{id: '{p['sink_tool']}'}})-[:SENDS_TO]->(out:Resource {{boundary: 'external'}})\n"
          "RETURN u.name AS untrusted, [n IN nodes(hops) + tail(nodes(carry)) | n.name] AS agents, p.name AS private, sink.name AS exit,\n"
          "       out.name AS leaves_to, call.approval AS approval LIMIT 1")
    print("\nCypher that reproduces it on this graph:\n" + cy + "\n")
    print(_table(graph.rows(db, cy)))
    return 0


def _print_fix_notes(r: dict) -> None:
    plan, effect = r["fix_plan"], r.get("fix_effect")
    if plan and plan[0].get("minimal") and len(plan) > 1:
        print(f"  No plan with fewer than {len(plan)} changes closes them all (every smaller combination was tried).")
    elif plan and not plan[0].get("minimal"):
        print("  Too many options to try every combination, so this plan is greedy and may not be the shortest.")
    if effect and effect["note"]:
        print(f"  After the plan: {effect['flows_after']} flows, all behind an approval. {effect['note']}")


def cmd_fix(args) -> int:
    db, _ = _open(args)
    r = api.report(db, save=False)
    if args.json:
        print(json.dumps({"fix_plan": r["fix_plan"], "fix_effect": r.get("fix_effect"), "chokepoints": r["chokepoints"]}, indent=2))
        return 0
    open_flows = sum(not f["gated"] for f in r["flows"])
    print(f"{open_flows} of {len(r['flows'])} flows run without any human approval.\n")
    if not r["fix_plan"]:
        print("Nothing to fix: every flow already needs an approval.")
    for p in r["fix_plan"]:
        print(f"  {p['step']}. [{p['agent']}] {p['detail']}\n     closes {p['breaks']} flow(s), {p['remaining']} left")
    if r["fix_plan"] and all(p.get("verified") for p in r["fix_plan"]):
        print("\nVerified: the detection was run again on a copy of the estate with these changes; no open flow is left.")
    _print_fix_notes(r)
    print("\nChokepoints (what one removal would break, gated flows included):")
    print(_table([{"kind": c["kind"], "id": c["id"], "action": c["action"], "breaks": f"{c['breaks']} of {c['of']}"}
                  for c in r["chokepoints"]]))
    return 0


def cmd_diff(args) -> int:
    db, _ = _open(args)
    print(_table(graph.rows(db, queries.QUERIES["scans"]["cypher"])))
    print()
    rows = graph.rows(db, queries.QUERIES["diff"]["cypher"])
    print(_table(rows, limit=100) if rows else "Only one scan so far, or nothing changed.")
    return 0


def cmd_check(args) -> int:
    path = _db_path(args)
    if not path.exists():
        sys.exit(f"No graph at {path}.")
    db = graph.connect(path, read_only=not args.session)
    result = guard.check(db, args.agent, args.tool, session=args.session)
    db.close()
    print(json.dumps(result, indent=2))
    return 2 if result["decision"] == "ask" else 0


def cmd_hook(args) -> int:
    path = _db_path(args)
    if not path.exists():
        return 0
    db = graph.connect(path)
    try:
        return guard.hook(db, args.agent)
    finally:
        db.close()


def cmd_cypher(args) -> int:
    if not args.name:
        for name, q in queries.QUERIES.items():
            print(f"{name:<18} {q['question']}")
        print("\nRules that derive relationships after loading:")
        for name, why, _ in queries.RULES:
            print(f"{name:<18} {why}")
        print("\npython -m trifecta cypher <name>   prints the Cypher and runs it")
        return 0
    rule = next((r for r in queries.RULES if r[0] == args.name), None)
    if rule:
        print(f"-- {rule[1]}\n{rule[2].strip()}")
        return 0
    if args.name == "detect":
        print(queries.FLOWS.strip())
        return 0
    q = queries.QUERIES.get(args.name)
    if not q:
        sys.exit(f"No query named {args.name}.")
    db, path = _open(args)
    print(f"-- {q['question']}\n{q['cypher'].strip()}\n\n-- on {path}")
    print(_table(graph.rows(db, q["cypher"])))
    return 0


def cmd_classify(args) -> int:
    db = graph.connect()
    graph.load_kb(db)
    result = graph.classify(db, " ".join(args.text))
    print(json.dumps({"effects": result["effects"], "confidence": result["confidence"],
                      "most_like": [{"tool": n["id"], "effects": n["effects"], "rrf": round(n["rrf"], 4),
                                     "cosine": round(n["cosine"] or 0, 3)} for n in result["neighbours"]]}, indent=2))
    return 0


def cmd_web(args) -> int:
    db, path = _open(args)
    print(f"Graph: {path}")
    web.serve(db, args.host, args.port)
    return 0


def cmd_mcp(args) -> int:
    path = _db_path(args)
    if not path.exists():
        sys.exit(f"No graph at {path}.")
    db = graph.connect(path, read_only=True)
    try:
        mcp.serve(db)
    finally:
        db.close()
    return 0


def cmd_load(args) -> int:
    from . import demo

    path = Path(args.db) if args.db else api.DEMO_DB
    r = demo.build(path)
    _print_report(r)
    print(f"\nDemo graph written to {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trifecta", description="Find lethal-trifecta flows across your AI agents' tools (Relate graph).")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_):
        p = sub.add_parser(name, help=help_)
        p.set_defaults(fn=fn)
        p.add_argument("--db", help="Relate store to use (default: .trifecta/graph.rl if present, else data/trifecta.rl)")
        return p

    p = add("scan", cmd_scan, "read agent config files (read-only) and analyze them")
    p.add_argument("--home", help="home directory to scan (default: yours)")
    p.add_argument("--project", help="project folder (default: current folder)")
    p.add_argument("--label", help="a note stored on the scan")
    p.add_argument("--json", action="store_true")
    p = add("analyze", cmd_analyze, "analyze an estate JSON file (no config files involved)")
    p.add_argument("file")
    p.add_argument("--exclude", action="append", help="what-if: drop this agent / server / tool id")
    p.add_argument("--ask", action="append", help="what-if: require approval for this server / tool id")
    p.add_argument("--json", action="store_true")
    p = add("flows", cmd_flows, "findings of the last scan")
    p.add_argument("--json", action="store_true")
    p = add("explain", cmd_explain, "one flow, hop by hop, with the Cypher that reproduces it")
    p.add_argument("flow")
    p = add("fix", cmd_fix, "smallest set of changes that leaves no unattended flow")
    p.add_argument("--json", action="store_true")
    add("diff", cmd_diff, "what the last scan opened or closed")
    p = add("check", cmd_check, "would this tool call complete a flow?")
    p.add_argument("agent")
    p.add_argument("tool")
    p.add_argument("--session", help="live session id: remember this call and judge it against earlier ones")
    p = add("hook", cmd_hook, "Claude Code PreToolUse hook (reads the event JSON on stdin)")
    p.add_argument("--agent", default="claude-code")
    p = add("cypher", cmd_cypher, "list the named queries, or print and run one")
    p.add_argument("name", nargs="?")
    p = add("classify", cmd_classify, "what an unknown tool is most like (vector + full-text search)")
    p.add_argument("text", nargs="+")
    p = add("web", cmd_web, "serve the UI and API on http://127.0.0.1:8770")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8770)
    add("mcp", cmd_mcp, "MCP server on stdio: lets an agent query its own risk graph (read-only)")
    add("load", cmd_load, "rebuild data/trifecta.rl from the demo home")

    args = ap.parse_args(argv)
    try:
        return args.fn(args) or 0
    except BrokenPipeError:  # output piped into `head`
        import os

        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
