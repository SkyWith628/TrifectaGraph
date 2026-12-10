"""The Python API: estate in, report out (see SCHEMA.md for both shapes)."""

from __future__ import annotations

import datetime as _dt
import hashlib
import itertools
import math
from pathlib import Path

from . import estate as estate_mod, graph, queries, scanner

ROOT = Path(__file__).resolve().parent.parent
DEMO_HOME = ROOT / "examples" / "demo-home"
DEMO_PROJECT = DEMO_HOME / "projects" / "shop"
DEMO_DB = ROOT / "data" / "trifecta.rl"
USER_DB = Path(".trifecta") / "graph.rl"

discover = scanner.discover


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _names(db, ids: list[str]) -> dict[str, str]:
    got = graph.rows(db, "MATCH (r:Resource) WHERE r.id IN $ids RETURN r.id AS id, r.name AS name", {"ids": ids})
    return {r["id"]: r["name"] for r in got}


def _join(items: list[str], limit: int = 3) -> str:
    items = list(items)
    shown = items[:limit]
    text = ", ".join(shown[:-1]) + (" and " if len(shown) > 1 else "") + shown[-1] if shown else ""
    return text + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _flows(db) -> list[dict]:
    """Run the detection and shape each row into a report flow."""
    raw = graph.rows(db, queries.FLOWS)
    vulnerable = {}
    for r in graph.rows(db, "MATCH (s:Server)-[:VULNERABLE_TO]->(a:Advisory) RETURN s.id AS s, collect(a.id) AS ids"):
        vulnerable[r["s"]] = sorted(r["ids"])
    res_ids = sorted({i for r in raw for k in ("source_resources", "sink_resources") for i in r[k]}
                     | {t["resource"] for r in raw for t in r["targets"]} | {h["via"] for r in raw for h in r["relay"]})
    res_name = _names(db, res_ids)
    tool_names = {t["id"]: t["name"] for t in graph.rows(db, "MATCH (t:Tool) RETURN t.id AS id, t.name AS name")}
    agent_names = {a["id"]: a["name"] for a in graph.rows(db, "MATCH (a:Agent) RETURN a.id AS id, a.name AS name")}

    flows = []
    for r in raw:
        relay = [dict(h) for h in r["relay"]]
        auto_sinks = sorted(t["name"] for t in r["sink_tools"] if t["approval"] == "auto")
        all_sinks = sorted({t["name"] for t in r["sink_tools"]})
        gated = not auto_sinks or any(h["approval"] != "auto" for h in relay)
        hops = len(relay)
        severity = "medium" if gated else ("high" if hops else "critical")
        risk = 100.0 * (0.45 if gated else 1.0) * (0.85 ** hops) * (1.0 if "secret" in r["sensitivities"] else 0.92)
        risk *= 0.6 + 0.4 * min(1.0, r["confidence"] or 1.0)

        targets: dict[str, dict] = {}
        for t in r["targets"]:
            g = targets.setdefault(t["server"], {"server": t["server"], "server_name": t["server_name"], "tools": set(), "resources": set()})
            g["tools"].add(t["tool"])
            g["resources"].add(t["resource"])
        primary = r["sample"]["priv"].rsplit("/", 1)[0]
        ordered = sorted(targets.values(), key=lambda g: (g["server"] != primary, g["server"]))
        targets_out = [{**g, "tools": sorted(g["tools"]), "resources": sorted(g["resources"])} for g in ordered]
        target_resources = sorted({x for g in targets_out for x in g["resources"]})

        servers = [r["source_server"], r["sink_server"]] + [g["server"] for g in targets_out]
        advisories = sorted({a for s in servers for a in vulnerable.get(s, [])})
        risk = min(99, round(risk + (4 if advisories else 0)))
        key = "|".join([r["entry_id"], r["source_server"], r["relay_key"], r["agent_id"], r["sink_agent_id"], r["sink_server"]])
        fid = "F-" + hashlib.sha1(key.encode()).hexdigest()[:6]

        inject, carry = relay[:hops - r["carry_hops"]], relay[hops - r["carry_hops"]:]
        src_txt = _join([res_name.get(i, i) for i in r["source_resources"]], 2)
        tgt_txt = _join([res_name.get(i, i) for i in target_resources], 3)
        out_txt = _join([res_name.get(i, i) for i in r["sink_resources"]], 2)
        sink_names = auto_sinks or all_sinks
        s = f"Text from {src_txt} enters {r['entry_name']} through {r['source_server_name']}"
        for h in inject:
            s += f", reaches {agent_names.get(h['to'], h['to'])} through {res_name.get(h['via'], h['via'])}"
        s += f"; {r['agent_name']} can read {tgt_txt}"
        for h in carry:
            s += f", pass it to {agent_names.get(h['to'], h['to'])} through {res_name.get(h['via'], h['via'])}"
        s += (f"{', which can' if carry else ' and'} send it to {out_txt} with {r['sink_server_name']} ({_join(sink_names, 2)})")
        s += ". A human has to approve a step on the way." if gated else ". Nothing asks a human."

        # one representative tool-level path, in drawing order
        sm = r["sample"]

        def rnode(i, role):
            return {"id": i, "label": "Resource", "name": res_name.get(i, i), "role": role}

        def tnode(i, role):
            return {"id": i, "label": "Tool", "name": tool_names.get(i, i), "role": role}

        def hop(h):
            return ([rnode(h["via"], "relay_resource"), {"id": h["to"], "label": "Agent", "name": agent_names.get(h["to"], h["to"]), "role": "agent"}],
                    [{"from": h["from"], "to": h["to"], "type": "CAN_RELAY_TO", "via": h["via"]}])

        nodes = [rnode(sm["u"], "untrusted"), tnode(sm["src"], "source_tool"),
                 {"id": r["entry_id"], "label": "Agent", "name": r["entry_name"], "role": "agent"}]
        edges = [{"from": sm["u"], "to": sm["src"], "type": "READ_BY"}, {"from": r["entry_id"], "to": sm["src"], "type": "CAN_CALL"}]
        for h in inject:
            n, e = hop(h)
            nodes, edges = nodes + n, edges + e
        nodes += [rnode(sm["p"], "private"), tnode(sm["priv"], "private_tool")]
        edges += [{"from": sm["p"], "to": sm["priv"], "type": "READ_BY"}, {"from": r["agent_id"], "to": sm["priv"], "type": "CAN_CALL"}]
        for h in carry:
            n, e = hop(h)
            nodes, edges = nodes + n, edges + e
        nodes += [tnode(sm["sink"], "sink_tool"), rnode(sm["out"], "external")]
        edges += [{"from": r["sink_agent_id"], "to": sm["sink"], "type": "CAN_CALL"}, {"from": sm["sink"], "to": sm["out"], "type": "SENDS_TO"}]

        flows.append({
            "id": fid, "severity": severity, "risk": risk, "gated": gated, "hops": hops,
            "entry_agent": {"id": r["entry_id"], "name": r["entry_name"]},
            "agent": {"id": r["agent_id"], "name": r["agent_name"]},
            "sink_agent": {"id": r["sink_agent_id"], "name": r["sink_agent_name"]},
            "relay": [{**{k: h[k] for k in ("from", "to", "via", "writers", "readers", "approval")},
                       "carries": "data" if i >= len(inject) else "instructions"} for i, h in enumerate(relay)],
            "source": {"server": r["source_server"], "server_name": r["source_server_name"],
                       "tools": sorted(r["source_tools"]), "resources": sorted(r["source_resources"])},
            "target": {"server": targets_out[0]["server"], "server_name": targets_out[0]["server_name"],
                       "tools": targets_out[0]["tools"], "resources": target_resources},
            "targets": targets_out,
            "sink": {"server": r["sink_server"], "server_name": r["sink_server_name"], "tools": sink_names,
                     "resources": sorted(r["sink_resources"]), "approval": "auto" if auto_sinks else "ask"},
            "tool_paths": r["tool_paths"], "confidence": round(r["confidence"] or 1.0, 2),
            "advisories": advisories, "resembles": [], "summary": s, "path": {"nodes": nodes, "edges": edges},
            "_kinds": (r["source_kinds"], r["target_kinds"], r["sink_kinds"]),
        })
    flows.sort(key=lambda f: (-f["risk"], f["hops"], f["id"]))
    return flows


def _save_flows(db, scan_id: str, flows: list[dict]) -> None:
    rows = [{
        "id": f["id"], "severity": f["severity"], "risk": f["risk"], "gated": f["gated"], "hops": f["hops"],
        "summary": f["summary"], "source_kinds": f["_kinds"][0], "target_kinds": f["_kinds"][1], "sink_kinds": f["_kinds"][2],
        "source_server": f["source"]["server"], "sink_server": f["sink"]["server"],
        "target_server": f["targets"][0]["server"] if len(f["targets"]) == 1 else "",
        "enter": [f"{f['source']['server']}/{t}" for t in f["source"]["tools"]],
        "read": [f"{g['server']}/{t}" for g in f["targets"] for t in g["tools"]],
        "exit": [f"{f['sink']['server']}/{t}" for t in f["sink"]["tools"]],
        "agents": sorted({f["entry_agent"]["id"], f["agent"]["id"], f["sink_agent"]["id"]} | {h["to"] for h in f["relay"]}),
    } for f in flows]
    for i in range(0, len(rows), 50):
        db.execute(queries.SAVE_FLOWS, {"rows": rows[i:i + 50], "scan": scan_id})
    db.execute(queries.RESEMBLES)
    db.execute("MATCH (s:Scan {id: $id}) SET s.flows = $n, s.ungated = $u",
               {"id": scan_id, "n": len(flows), "u": sum(not f["gated"] for f in flows)})


def _attach_resembles(db, flows: list[dict]) -> None:
    like = {}
    for r in graph.rows(db, """MATCH (f:Flow {current: true})-[:RESEMBLES]->(i:Incident)
                               RETURN f.id AS f, i.id AS id, i.title AS title, i.url AS url ORDER BY i.date DESC"""):
        like.setdefault(r["f"], []).append({"id": r["id"], "title": r["title"], "url": r["url"]})
    for f in flows:
        f["resembles"] = like.get(f["id"], [])
        f.pop("_kinds", None)


def _chokepoints(db, total: int) -> list[dict]:
    out = []
    for r in graph.rows(db, queries.QUERIES["chokepoints"]["cypher"]):
        agent, _, name = r["server"].partition("/")
        out.append({"kind": "server", "id": r["server"], "name": name, "server": name, "agent": agent,
                    "action": "restrict" if r["builtin"] else "disable", "legs": sorted(r["legs"]),
                    "breaks": r["breaks"], "of": total})
    for r in graph.rows(db, queries.QUERIES["tool_chokepoints"]["cypher"]):
        out.append({"kind": "tool", "id": r["tool"], "name": r["name"], "server": r["server"], "agent": r["agent"],
                    "action": "deny" if r["builtin"] else "disable", "legs": sorted(r["legs"]),
                    "breaks": r["breaks"], "of": total})
    out.sort(key=lambda c: (-c["breaks"], c["kind"] != "server", c["id"]))
    return out[:12]


MAX_FIX_STEPS = 4
MAX_FIX_COMBINATIONS = 50_000


def _smallest_cover(options: list[dict], open_flows: set[str]) -> tuple[list[dict], bool]:
    """Fewest options that together close every open flow. Exact while the search stays small, else greedy."""
    for size in range(1, min(MAX_FIX_STEPS, len(options)) + 1):
        if math.comb(len(options), size) > MAX_FIX_COMBINATIONS:
            break
        hits = [c for c in itertools.combinations(options, size) if set().union(*(o["flows"] for o in c)) >= open_flows]
        if hits:
            # same size: prefer the plan that removes nothing
            return list(min(hits, key=lambda c: sum(o["action"] == "disable" for o in c))), True
    chosen, left = [], set(open_flows)
    while left and len(chosen) < 12:
        best = max(options, key=lambda o: len(left & set(o["flows"])))
        if not left & set(best["flows"]):
            break
        chosen.append(best)
        left -= set(best["flows"])
    return chosen, False


def _plan(db) -> tuple[list[dict], list[str], list[str]]:
    options = graph.rows(db, queries.FIX_OPTIONS)
    open_flows = {f for o in options for f in o["flows"]}
    chosen, minimal = _smallest_cover(options, open_flows)
    removed, asked, plan, left = [], [], [], set(open_flows)
    for o in sorted(chosen, key=lambda o: -len(o["flows"])):
        closes = left & set(o["flows"])
        left -= closes
        if o["action"] == "require_approval":
            asked.append(o["id"])
            why = graph.rows(db, """
MATCH (f:Flow {current: true, sink_server: $id})-[:EXITS_VIA]->(t:Tool)<-[c:CAN_CALL]-(:Agent)
WHERE c.approval = 'auto' AND NOT f.gated
RETURN c.why AS why, collect(DISTINCT t.name) AS tools ORDER BY why""", {"id": o["id"]})
            detail = "Require approval for " + "; ".join(f"{_join(sorted(w['tools']), 4)} (now: {w['why']})" for w in why)
        else:
            removed.append(o["id"])
            detail = f"Remove the {o['name']} server from {o['agent']}"
        plan.append({"step": len(plan) + 1, "action": o["action"], "kind": "server", "id": o["id"], "agent": o["agent"],
                     "detail": detail, "breaks": len(closes), "remaining": len(left), "minimal": minimal})
    return plan, removed, asked


def _fix_plan(db, estate: dict | None, exclude, ask, flows: list[dict]) -> tuple[list[dict], dict | None]:
    """The plan, and what detection finds once it is applied."""
    plan, removed, asked = _plan(db)
    if not plan or estate is None:
        return plan, None
    # run detection again with the plan applied rather than trusting the counts above
    check = graph.connect()
    graph.ingest(check, estate, exclude=list(exclude or []) + removed, ask=list(ask or []) + asked)
    after = _flows(check)
    check.close()
    left = sum(not f["gated"] for f in after)
    for step in plan:
        step["verified"] = left == 0
    still = {f["id"] for f in after}
    dropped = [f["id"] for f in flows if f["id"] not in still]
    effect = {"flows_before": len(flows), "flows_after": len(after), "unattended_after": left, "dropped": dropped,
              "note": ""}
    relayed = [f for f in flows if f["id"] in dropped and f["relay"]]
    if relayed and len(relayed) == len(dropped):
        effect["note"] = (f"{len(dropped)} flow(s) are gone rather than gated: each relied on one agent handing text or data "
                          "to another without approval, and the plan puts an approval on that hand-over.")
    elif dropped:
        effect["note"] = f"{len(dropped)} flow(s) are gone rather than gated: the plan removes a server or a hand-over they needed."
    return plan, effect


def _graph_view(db) -> dict:
    """The current estate as nodes and edges, with the properties a drawing needs."""
    nodes = []
    for n in graph.rows(db, "MATCH (n:Agent) RETURN n.id AS id, n.name AS name, n.host AS host, n.scope AS scope, n.config_file AS config_file"):
        nodes.append({"label": "Agent", **n})
    for n in graph.rows(db, """MATCH (n:Server {active: true}) RETURN n.id AS id, n.name AS name, n.kind AS kind, n.known AS known,
                               n.builtin AS builtin, n.transport AS transport, n.package AS package, n.version AS version,
                               n.url_host AS url_host, n.env_names AS env_names"""):
        nodes.append({"label": "Server", **n})
    for n in graph.rows(db, """MATCH (n:Resource) RETURN n.id AS id, n.name AS name, n.kind AS kind, n.trust AS trust,
                               n.sensitivity AS sensitivity, n.boundary AS boundary, n.why AS why"""):
        nodes.append({"label": "Resource", **n})
    for n in graph.rows(db, """MATCH (n:Tool) WHERE EXISTS { (n)-[:WRITES_TO|SENDS_TO]->() } OR EXISTS { ()-[:READ_BY]->(n) }
                               RETURN n.id AS id, n.name AS name, n.description AS description, n.basis AS basis,
                                      n.confidence AS confidence"""):
        nodes.append({"label": "Tool", **n})
    ids = {n["id"] for n in nodes}
    edges = graph.rows(db, """
MATCH (a)-[r:USES|EXPOSES|CAN_CALL|READ_BY|WRITES_TO|SENDS_TO|CAN_RELAY_TO|CONTAINS|VULNERABLE_TO]->(b)
RETURN a.id AS from, b.id AS to, type(r) AS type, r.approval AS approval, r.why AS why, r.via AS via,
       r.inherited AS inherited""")
    keep = ids | {a["advisory"] for a in graph.rows(db, queries.QUERIES["advisories"]["cypher"])}
    out_edges = [{k: v for k, v in e.items() if v is not None} for e in edges if e["from"] in keep and e["to"] in keep]
    return {"nodes": sorted(nodes, key=lambda n: (n["label"], n["id"])),
            "edges": sorted(out_edges, key=lambda e: (e["type"], e["from"], e["to"], e.get("via", "")))}


def report(db, estate: dict | None = None, exclude=(), ask=(), scan_id: str | None = None, save: bool = True) -> dict:
    """Detect on the estate loaded in `db` and build the report. `save=False` only reads (stored graph)."""
    flows = _flows(db)
    if save:
        if scan_id is None:
            scan_id = graph.rows(db, "MATCH (s:Scan) RETURN s.id AS id ORDER BY s.n DESC LIMIT 1")[0]["id"]
        _save_flows(db, scan_id, flows)
    _attach_resembles(db, flows)
    counts = graph.rows(db, """
MATCH (a:Agent) WITH count(a) AS agents
MATCH (s:Server {active: true}) WITH agents, count(s) AS servers
MATCH (t:Tool) WITH agents, servers, count(t) AS tools
MATCH (r:Resource) RETURN agents, servers, tools, count(r) AS resources""")
    c = counts[0] if counts else {"agents": 0, "servers": 0, "tools": 0, "resources": 0}
    advisories = graph.rows(db, queries.QUERIES["advisories"]["cypher"])
    by = {"critical": 0, "high": 0, "medium": 0}
    for f in flows:
        by[f["severity"]] += 1
    plan, fix_effect = _fix_plan(db, estate if estate is not None else graph.last_estate(db), exclude, ask, flows)
    diff = graph.rows(db, queries.QUERIES["diff"]["cypher"])
    return {
        "generated_at": _now(),
        "summary": {**c, "flows": len(flows), "by_severity": by, "tool_paths": sum(f["tool_paths"] for f in flows),
                    "advisories": len(advisories)},
        "flows": flows,
        "chokepoints": _chokepoints(db, len(flows)),
        "fix_plan": plan,
        "fix_effect": fix_effect,
        "advisories": advisories,
        "new_since_last_scan": {"servers": [d["id"] for d in diff if d["change"] == "server added"],
                                "flows": [d["id"] for d in diff if d["change"] == "flow opened"],
                                "closed_flows": [d["id"] for d in diff if d["change"] == "flow closed"],
                                "gate_lost": [d["id"] for d in diff if d["change"] == "approval gate lost"]},
        "scans": graph.rows(db, queries.QUERIES["scans"]["cypher"]),
        "graph": _graph_view(db),
    }


def analyze(estate: dict, exclude=(), ask=(), db=None, label: str = "", at: str | None = None) -> dict:
    """Estate dict -> report dict. In-memory graph unless `db` (an open connection) is given."""
    own = db is None
    db = graph.connect() if own else db
    try:
        facts = graph.ingest(db, estate, exclude, ask)
        scan_id = graph.record_scan(db, facts, label=label, at=at, keep_estate=not own)
        return report(db, estate, exclude, ask, scan_id)
    finally:
        if own:
            db.close()


def scan(home=None, project=None, db=None, label: str = "") -> dict:
    """Read the config files under `home` (default: yours) and `project`, then analyze."""
    return analyze(discover(home, project), db=db, label=label)


# Baselines for eval/: check one tool, or one server, at a time.
def _legs_by_tool(estate: dict) -> list[dict]:
    db = graph.connect()
    try:
        graph.ingest(db, estate)
        return graph.rows(db, """
MATCH (s:Server)-[:EXPOSES]->(t:Tool)<-[c:CAN_CALL]-(:Agent)
WITH s, t, c,
     EXISTS { (:Resource {trust: 'untrusted'})-[:READ_BY]->(t) } AS untrusted,
     EXISTS { MATCH (p:Resource)-[:READ_BY]->(t) WHERE p.sensitivity IN ['private', 'secret'] } AS private,
     EXISTS { (t)-[:SENDS_TO]->(:Resource {boundary: 'external'}) } AS sink
RETURN s.id AS server, t.id AS tool, c.approval AS approval, untrusted, private, sink""")
    finally:
        db.close()


def baseline_per_tool(estate: dict) -> dict:
    """Flag only when one single tool, callable without approval, holds all three legs."""
    hits = [r["tool"] for r in _legs_by_tool(estate) if r["untrusted"] and r["private"] and r["sink"] and r["approval"] == "auto"]
    return {"flagged": bool(hits), "reasons": [f"{t} reads untrusted input, reads private data and can send out" for t in hits]}


def baseline_per_server(estate: dict) -> dict:
    """Flag only when the tools of one single server together hold all three legs."""
    servers: dict[str, dict] = {}
    for r in _legs_by_tool(estate):
        s = servers.setdefault(r["server"], {"untrusted": False, "private": False, "sink": False})
        s["untrusted"] |= r["untrusted"]
        s["private"] |= r["private"]
        s["sink"] |= r["sink"] and r["approval"] == "auto"
    hits = [k for k, v in servers.items() if all(v.values())]
    return {"flagged": bool(hits), "reasons": [f"{s} holds all three legs by itself" for s in hits]}
