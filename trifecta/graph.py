"""Load the knowledge base and an estate into Relate and derive what follows from them."""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

import relate

from . import embed, estate as estate_mod, kb, queries

KB_VERSION = "2026-12-10.1"
DIM = embed.DIM


def connect(path: str | Path | None = None, read_only: bool = False):
    """Open a Relate database. No path = in-memory; a path ending in .rl = one single-file store."""
    if path is None:
        return relate.connect()
    path = Path(path)
    if not read_only:
        path.parent.mkdir(parents=True, exist_ok=True)
    return relate.connect(str(path), read_only=read_only)


def rows(db, cypher: str, params: dict | None = None) -> list[dict]:
    return [dict(r) for r in db.execute(cypher, params or {})]


# ---------------------------------------------------------------------------
# Knowledge base
# ---------------------------------------------------------------------------
def known_tools() -> list[dict]:
    out = []
    groups = [(s["key"], s["tools"]) for s in kb.SERVERS] + [(f"builtin:{h}", b["tools"]) for h, b in kb.BUILTINS.items()]
    for key, tools in groups:
        for name, tool in tools.items():
            text = f"{name} {tool['description']}"
            out.append({"id": f"{key}/{name}", "server": key, "name": name, "description": tool["description"],
                        "effects": [f"{v}:{k}" for v, k in tool["effects"]],
                        "text": " ".join(embed.tokens(text)), "emb": embed.embed(text)})
    return out


def load_kb(db) -> None:
    """Reference data: labelled tools (with vector + full-text index), advisories, incidents."""
    have = rows(db, "MATCH (m:Meta {id: 'kb'}) RETURN m.version AS v")
    if have and have[0]["v"] == KB_VERSION:
        return
    db.execute("MATCH (n) WHERE n:KnownTool OR n:Advisory OR n:Incident DETACH DELETE n")
    db.execute("""
UNWIND $rows AS r
MERGE (k:KnownTool {id: r.id})
SET k.server = r.server, k.name = r.name, k.description = r.description, k.effects = r.effects, k.text = r.text,
    k.embedding = vector(r.emb, 256, FLOAT32)
""", {"rows": known_tools()})
    db.execute("CREATE VECTOR INDEX known_tool_vec IF NOT EXISTS FOR (k:KnownTool) ON k.embedding")
    db.execute("CREATE FULLTEXT INDEX known_tool_text IF NOT EXISTS FOR (k:KnownTool) ON EACH [k.text]")
    db.execute("""
UNWIND $rows AS r
MERGE (a:Advisory {id: r.id})
SET a.title = r.title, a.severity = r.severity, a.published = r.published, a.url = r.url
MERGE (p:Package {name: r.package})
MERGE (a)-[x:AFFECTS]->(p) SET x.fixed_in = r.fixed_in
""", {"rows": kb.ADVISORIES})
    db.execute("""
UNWIND $rows AS r
MERGE (i:Incident {id: r.id})
SET i.title = r.title, i.date = r.date, i.reported_by = r.reported_by, i.url = r.url,
    i.source = r.source, i.target = r.target, i.sink = r.sink
""", {"rows": kb.INCIDENTS})
    db.execute("MERGE (m:Meta {id: 'kb'}) SET m.version = $v", {"v": KB_VERSION})


# ---------------------------------------------------------------------------
# Classifying a tool nobody has labelled: hybrid search over the labelled ones
# ---------------------------------------------------------------------------
def neighbours(db, text: str, skip_server: str = "", mode: str = "hybrid") -> list[dict]:
    query = embed.fulltext_query(text)
    return rows(db, queries.CLASSIFY, {
        "vec": embed.embed(text), "text": query or "zzzzzz", "skip": skip_server,
        "use_vector": mode in ("hybrid", "vector"), "use_text": mode in ("hybrid", "text") and bool(query),
    })


def classify(db, text: str, skip_server: str = "", mode: str = "hybrid") -> dict:
    """Effects voted by the nearest labelled tools. Returns {effects, confidence, neighbours}."""
    near = neighbours(db, text, skip_server, mode)
    need = 2 if mode == "hybrid" else 1
    strong = [n for n in near if n["lists"] >= need or (n["cosine"] or 0) >= 0.80]
    if not strong:
        return {"effects": [], "confidence": 0.0, "neighbours": near[:3]}
    # The single best-fused neighbour decides (k=1 beat k=3 and k=5 on the leave-one-server-out test);
    # the next two are kept as evidence.
    top = strong[0]
    confidence = round(min(0.95, max(0.5, ((top["cosine"] or 0.8) - 0.5) * 2)), 2)
    return {"effects": sorted(top["effects"]), "confidence": confidence, "neighbours": strong[:3]}


def legs_of(effects: list[str]) -> tuple[bool, bool, bool]:
    """(reads untrusted input, reads private data, sends outside) for a list of 'verb:kind' effects."""
    u = p = x = False
    for e in effects:
        verb, kind = e.split(":", 1)
        k = kb.RESOURCE_KINDS.get(kind.split(":", 1)[0], {})
        u |= verb == "read" and k.get("trust") == "untrusted"
        p |= verb == "read" and k.get("sensitivity") in ("private", "secret")
        x |= verb == "send" and k.get("boundary") == "external"
    return u, p, x


def classifier_eval(db=None) -> dict:
    """Leave-one-server-out: hide every tool of a server, classify each from the others, compare the three legs."""
    own = db is None
    db = connect() if own else db
    load_kb(db)
    tools = known_tools()
    out = {}
    for mode in ("text", "vector", "hybrid"):
        exact = tp = fp = fn = legs_ok = 0
        for t in tools:
            got = classify(db, f"{t['name']} {t['description']}", skip_server=t["server"], mode=mode)
            truth, pred = legs_of(t["effects"]), legs_of(got["effects"])
            exact += truth == pred
            for a, b in zip(truth, pred):
                tp += a and b
                fp += b and not a
                fn += a and not b
                legs_ok += a == b
        n = len(tools)
        out[mode] = {"tools": n, "all_three_legs_right": round(exact / n, 3), "leg_accuracy": round(legs_ok / (3 * n), 3),
                     "leg_precision": round(tp / max(1, tp + fp), 3), "leg_recall": round(tp / max(1, tp + fn), 3)}
    if own:
        db.close()
    return out


# ---------------------------------------------------------------------------
# Estate
# ---------------------------------------------------------------------------
def clear_estate(db) -> None:
    db.execute("MATCH (n) WHERE n:Agent OR n:Tool OR n:Resource DETACH DELETE n")
    db.execute("MATCH (s:Server)-[r:VULNERABLE_TO|RUNS]->() DELETE r")
    db.execute("MATCH (s:Server) SET s.active = false")
    db.execute("MATCH (f:Flow) SET f.current = false")


def ingest(db, estate: dict, exclude=(), ask=()) -> estate_mod.Facts:
    """Replace the estate in `db` with this one and run the rules."""
    load_kb(db)
    clear_estate(db)
    f = estate_mod.build(estate, exclude, ask)

    # Tools without declared effects: ask the labelled tools.
    similar = []
    for item in f.to_classify:
        result = classify(db, item["text"])
        tool = next(t for t in f.tools if t["id"] == item["tool"])
        tool["confidence"] = result["confidence"] if result["effects"] else 0.5
        tool["inferred_effects"] = result["effects"]
        for e in result["effects"]:
            verb, kind = e.split(":", 1)
            rid = f"tooldesc:{item['server']}" if kind == "tooldesc" else kind
            if kind != "subagent":
                f.effect(item["tool"], verb, rid, result["confidence"])
        similar += [{"tool": item["tool"], "known": n["id"], "score": round(n["rrf"], 4), "cosine": n["cosine"]}
                    for n in result["neighbours"]]

    db.execute("UNWIND $rows AS r MERGE (a:Agent {id: r.id}) SET a += r", {"rows": f.agents})
    db.execute("UNWIND $rows AS r MERGE (x:Resource {id: r.id}) SET x += r", {"rows": list(f.resources.values())})
    db.execute("""
UNWIND $rows AS r
MERGE (s:Server {id: r.id}) SET s += r, s.active = true
WITH s, r
MATCH (a:Agent {id: r.agent})
MERGE (a)-[:USES]->(s)
""", {"rows": f.servers})
    db.execute("""
UNWIND $rows AS r
MATCH (s:Server {id: r.id})
MERGE (p:Package {name: r.package})
MERGE (s)-[:RUNS]->(p)
""", {"rows": [s for s in f.servers if s["package"]]})
    db.execute("""
UNWIND $rows AS r
MATCH (s:Server {id: r.server})
MERGE (t:Tool {id: r.id})
SET t.name = r.name, t.description = r.description, t.basis = r.basis, t.confidence = r.confidence,
    t.inferred_effects = r.inferred_effects, t.embedding = vector(r.emb, 256, FLOAT32)
MERGE (s)-[:EXPOSES]->(t)
""", {"rows": [{**t, "inferred_effects": t.get("inferred_effects") or [],
                "emb": embed.embed(f"{t['name']} {t['description']}")} for t in f.tools]})
    db.execute("""
UNWIND $rows AS r
MATCH (a:Agent {id: r.agent}), (t:Tool {id: r.tool})
MERGE (a)-[c:CAN_CALL]->(t) SET c.approval = r.approval, c.why = r.why
""", {"rows": f.calls})
    by_verb = {"read": [], "write": [], "send": []}
    for e in f.effects:
        by_verb[e["verb"]].append(e)
    db.execute("""
UNWIND $rows AS r MATCH (t:Tool {id: r.tool}), (x:Resource {id: r.resource})
MERGE (x)-[e:READ_BY]->(t) SET e.confidence = r.confidence""", {"rows": by_verb["read"]})
    db.execute("""
UNWIND $rows AS r MATCH (t:Tool {id: r.tool}), (x:Resource {id: r.resource})
MERGE (t)-[e:WRITES_TO]->(x) SET e.confidence = r.confidence""", {"rows": by_verb["write"]})
    db.execute("""
UNWIND $rows AS r MATCH (t:Tool {id: r.tool}), (x:Resource {id: r.resource})
MERGE (t)-[e:SENDS_TO]->(x) SET e.confidence = r.confidence""", {"rows": by_verb["send"]})
    db.execute("""
UNWIND $rows AS r MATCH (t:Tool {id: r.tool}), (k:KnownTool {id: r.known})
MERGE (t)-[s:SIMILAR_TO]->(k) SET s.score = r.score, s.cosine = r.cosine""", {"rows": similar})

    for _name, _why, cypher in queries.RULES:
        db.execute(cypher)
    return f


def record_scan(db, f: estate_mod.Facts, label: str = "", at: str | None = None, keep_estate: bool = True) -> str:
    """A Scan node that remembers what this scan saw. Flows are attached by `api`."""
    at = at or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    n = (rows(db, "MATCH (s:Scan) RETURN max(s.n) AS n")[0]["n"] or 0) + 1
    scan_id = f"scan-{n:03d}"
    db.execute("""
CREATE (s:Scan {id: $id, n: $n, at: $at, label: $label, agents: $agents, servers: $servers, tools: $tools,
                flows: 0, ungated: 0, estate: $estate})
WITH s
MATCH (x:Server {active: true})
MERGE (s)-[:SAW]->(x)
""", {"id": scan_id, "n": n, "at": at, "label": label, "agents": len(f.agents), "servers": len(f.servers),
      "tools": len(f.tools), "estate": json.dumps(f.estate) if keep_estate else ""})
    return scan_id


def last_estate(db) -> dict | None:
    got = rows(db, "MATCH (s:Scan) WHERE s.estate <> '' RETURN s.estate AS e ORDER BY s.n DESC LIMIT 1")
    return json.loads(got[0]["e"]) if got else None
