"""Every Cypher statement Trifecta Graph runs, by name.

`RULES` derive new relationships from what was loaded (they are the "reasoning").
`QUERIES` answer questions. `python -m trifecta cypher` lists the questions and
`python -m trifecta cypher <name>` prints one and runs it on the open graph.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Rules: run in this order after an estate is loaded.
# ---------------------------------------------------------------------------
RULES: list[tuple[str, str, str]] = [
    ("contains", "A folder contains its sub-folders; 'all local files' contains every folder.", """
MATCH (p:Resource), (c:Resource)
WHERE p.kind = c.kind AND p.kind IN ['fs', 'db', 'memory'] AND p.id <> c.id
  AND (c.id STARTS WITH p.id + '/' OR (p.id = p.kind AND c.id STARTS WITH p.kind + ':') OR p.id = 'fs:/')
MERGE (p)-[:CONTAINS]->(c)
"""),
    ("inherit_read", "A tool that reads a folder reads everything inside it.", """
MATCH (p:Resource)-[:CONTAINS]->(c:Resource), (p)-[e:READ_BY]->(t:Tool)
MERGE (c)-[i:READ_BY]->(t)
  ON CREATE SET i.inherited = true, i.confidence = e.confidence
"""),
    ("inherit_write", "A tool that writes a folder can write everything inside it.", """
MATCH (p:Resource)-[:CONTAINS]->(c:Resource), (t:Tool)-[e:WRITES_TO]->(p)
MERGE (t)-[i:WRITES_TO]->(c)
  ON CREATE SET i.inherited = true, i.confidence = e.confidence
"""),
    ("relay", "One agent writes a trusted place that another agent reads: text can hop between them.", """
MATCH (w:Agent)-[wc:CAN_CALL]->(wt:Tool)-[:WRITES_TO]->(r:Resource)-[:READ_BY]->(rt:Tool)<-[:CAN_CALL]-(rd:Agent)
WHERE w.id <> rd.id AND r.trust = 'trusted' AND NOT r.id IN ['fs', 'secrets', 'cloud']
WITH w, rd, r, collect(DISTINCT wt.name) AS writers, collect(DISTINCT rt.name) AS readers,
     collect(DISTINCT wc.approval) AS approvals
MERGE (w)-[c:CAN_RELAY_TO {via: r.id}]->(rd)
SET c.writers = writers, c.readers = readers,
    c.approval = CASE WHEN 'auto' IN approvals THEN 'auto' ELSE 'ask' END
"""),
    ("delegate", "An agent that can hand a task to another agent writes straight into its context.", """
MATCH (w:Agent)-[wc:CAN_CALL]->(wt:Tool)-[:WRITES_TO]->(r:Resource {kind: 'subagent'}), (rd:Agent)
WHERE r.id = 'subagent:' + rd.id AND w.id <> rd.id
WITH w, rd, r, collect(DISTINCT wt.name) AS writers, collect(DISTINCT wc.approval) AS approvals
MERGE (w)-[c:CAN_RELAY_TO {via: r.id}]->(rd)
SET c.writers = writers, c.readers = ['(task prompt)'],
    c.approval = CASE WHEN 'auto' IN approvals THEN 'auto' ELSE 'ask' END
"""),
    ("vulnerable", "A server pinned to a version older than the fix is exposed to that advisory.", """
MATCH (s:Server {active: true})-[:RUNS]->(:Package)<-[a:AFFECTS]-(adv:Advisory)
WHERE s.version <> ''
  AND [x IN split(s.version, '.') | toInteger(x)] < [x IN split(a.fixed_in, '.') | toInteger(x)]
MERGE (s)-[:VULNERABLE_TO]->(adv)
"""),
]

# ---------------------------------------------------------------------------
# The detection: three legs joined through agents, with up to two relay hops.
# ---------------------------------------------------------------------------
FLOWS = """
MATCH (u:Resource {trust: 'untrusted'})-[ur:READ_BY]->(src:Tool)<-[:CAN_CALL]-(entry:Agent)
MATCH hops = (entry) (()-[:CAN_RELAY_TO]->()){0,2} (a:Agent)
WHERE length(hops) = 0
   OR (entry <> a
       // the hand-over itself must need no approval,
       AND all(r IN relationships(hops) WHERE r.approval = 'auto')
       // a relay only counts when it brings text the next agent could not read by itself,
       AND NOT EXISTS { (u)-[:READ_BY]->(:Tool)<-[:CAN_CALL]-(a) }
       // and two hops only when one hop does not already connect the two agents
       AND (length(hops) = 1 OR NOT EXISTS { (entry)-[:CAN_RELAY_TO]->(a) }))
MATCH (p:Resource)-[pr:READ_BY]->(priv:Tool)<-[:CAN_CALL]-(a)
WHERE p.sensitivity IN ['private', 'secret']
// the agent that reads the private data sends it out itself, or hands it to one more agent that can
MATCH carry = (a) (()-[:CAN_RELAY_TO]->()){0,1} (b:Agent)
WHERE length(carry) = 0
   OR (NOT b IN nodes(hops) AND all(r IN relationships(carry) WHERE r.approval = 'auto')
       AND NOT EXISTS { (p)-[:READ_BY]->(:Tool)<-[:CAN_CALL]-(b) })
MATCH (b)-[call:CAN_CALL]->(sink:Tool)-[sr:SENDS_TO]->(out:Resource {boundary: 'external'})
WHERE length(carry) = 0 OR call.approval = 'auto'
// three separate MATCH clauses: one tool may hold two legs, and a relationship is matched once per clause
MATCH (ss:Server)-[:EXPOSES]->(src)
MATCH (ps:Server)-[:EXPOSES]->(priv)
MATCH (ks:Server)-[:EXPOSES]->(sink)
WITH entry, a, b, ss, ps, ks, u, src, p, priv, sink, out, call,
     [r IN relationships(hops) + relationships(carry) |
        {from: startNode(r).id, to: endNode(r).id, via: r.via, writers: r.writers, readers: r.readers,
         approval: r.approval}] AS relay,
     reduce(k = '', r IN relationships(hops) + relationships(carry) |
        k + startNode(r).id + '>' + r.via + '>' + endNode(r).id + '|') AS relay_key,
     length(carry) AS carry_hops,
     ur.confidence * pr.confidence * sr.confidence AS confidence
ORDER BY call.approval DESC, p.sensitivity DESC, confidence DESC, ps.builtin, src.id, priv.id, sink.id
WITH entry, a, b, ss, ks, relay_key, carry_hops,
     collect(relay)[0] AS relay,
     collect(DISTINCT src.name) AS source_tools, collect(DISTINCT u.id) AS source_resources,
     collect(DISTINCT {server: ps.id, server_name: ps.name, tool: priv.name, resource: p.id}) AS targets,
     collect(DISTINCT {name: sink.name, approval: call.approval}) AS sink_tools,
     collect(DISTINCT out.id) AS sink_resources,
     collect(DISTINCT u.kind) AS source_kinds, collect(DISTINCT p.kind) AS target_kinds,
     collect(DISTINCT out.kind) AS sink_kinds,
     collect(DISTINCT p.sensitivity) AS sensitivities,
     max(confidence) AS confidence, count(*) AS tool_paths,
     collect({u: u.id, src: src.id, p: p.id, priv: priv.id, sink: sink.id, out: out.id})[0] AS sample
RETURN entry.id AS entry_id, entry.name AS entry_name, a.id AS agent_id, a.name AS agent_name,
       b.id AS sink_agent_id, b.name AS sink_agent_name,
       ss.id AS source_server, ss.name AS source_server_name, ks.id AS sink_server, ks.name AS sink_server_name,
       relay, relay_key, carry_hops, source_tools, source_resources, targets, sink_tools, sink_resources,
       source_kinds, target_kinds, sink_kinds, sensitivities, confidence, tool_paths, sample
"""

# The same pattern at tool level, as documented in SCHEMA.md; `explain` and the docs show it.
TOOL_PATHS = """
MATCH inject = (u:Resource {trust: 'untrusted'})-[:READ_BY]->(src:Tool)<-[:CAN_CALL]-(entry:Agent)
               (()-[:CAN_RELAY_TO]->()){0,2} (a:Agent)
MATCH leak = (p:Resource)-[:READ_BY]->(priv:Tool)<-[:CAN_CALL]-(a)-[call:CAN_CALL]->(sink:Tool)
             -[:SENDS_TO]->(out:Resource {boundary: 'external'})
WHERE p.sensitivity IN ['private', 'secret']
RETURN u.name AS untrusted_input, src.id AS read_by, entry.name AS entry_agent, length(inject) - 2 AS relay_hops,
       a.name AS agent, p.name AS private_data, priv.id AS read_with, sink.id AS sent_with, out.name AS leaves_to,
       call.approval AS approval
ORDER BY approval DESC, relay_hops
LIMIT 25
"""

SAVE_FLOWS = """
UNWIND $rows AS r
MERGE (f:Flow {id: r.id})
SET f.severity = r.severity, f.risk = r.risk, f.gated = r.gated, f.hops = r.hops, f.summary = r.summary,
    f.source_kinds = r.source_kinds, f.target_kinds = r.target_kinds, f.sink_kinds = r.sink_kinds,
    f.source_server = r.source_server, f.target_server = r.target_server, f.sink_server = r.sink_server,
    f.current = true
WITH f, r
MATCH (scan:Scan {id: $scan})
MERGE (scan)-[found:FOUND]->(f)
SET found.severity = r.severity, found.gated = r.gated
WITH f, r
CALL (f, r) { UNWIND r.enter AS id MATCH (t:Tool {id: id}) MERGE (f)-[:ENTERS_VIA]->(t) }
CALL (f, r) { UNWIND r.read AS id MATCH (t:Tool {id: id}) MERGE (f)-[:READS_VIA]->(t) }
CALL (f, r) { UNWIND r.exit AS id MATCH (t:Tool {id: id}) MERGE (f)-[:EXITS_VIA]->(t) }
CALL (f, r) { UNWIND r.agents AS id MATCH (a:Agent {id: id}) MERGE (f)-[:THROUGH]->(a) }
"""

RESEMBLES = """
MATCH (f:Flow {current: true}), (i:Incident)
WHERE i.source IN f.source_kinds AND i.target IN f.target_kinds AND i.sink IN f.sink_kinds
MERGE (f)-[:RESEMBLES]->(i)
"""

FIX_STEP = """
MATCH (f:Flow {current: true}) WHERE NOT f.gated
  AND NOT f.source_server IN $removed AND NOT f.target_server IN $removed AND NOT f.sink_server IN $removed
  AND NOT f.sink_server IN $asked
UNWIND [{id: f.source_server, action: 'disable'}, {id: f.target_server, action: 'disable'},
        {id: f.sink_server, action: 'disable'}, {id: f.sink_server, action: 'require_approval'}] AS c
MATCH (s:Server {id: c.id})
WHERE c.id <> '' AND (c.action = 'require_approval' OR ($allow_disable AND NOT s.builtin))
WITH s, c.action AS action, count(DISTINCT f) AS breaks
RETURN s.id AS id, s.name AS name, s.agent AS agent, s.builtin AS builtin, action, breaks
ORDER BY breaks DESC, action DESC, id
LIMIT 1
"""

FIX_REMAINING = """
MATCH (f:Flow {current: true}) WHERE NOT f.gated
  AND NOT f.source_server IN $removed AND NOT f.target_server IN $removed AND NOT f.sink_server IN $removed
  AND NOT f.sink_server IN $asked
RETURN count(f) AS remaining
"""

CLASSIFY = """
CALL () {
  MATCH (k:KnownTool)
  SEARCH k IN (VECTOR INDEX known_tool_vec FOR vector($vec, 256, FLOAT32) LIMIT 30) SCORE AS s
  WITH k, s WHERE k.server <> $skip AND $use_vector
  WITH k, s ORDER BY s DESC LIMIT 10
  RETURN collect(k.id) AS vec_hits, collect(s) AS vec_scores
}
CALL () {
  MATCH (k:KnownTool)
  SEARCH k IN (FULLTEXT INDEX known_tool_text FOR $text LIMIT 30) SCORE AS s
  WITH k, s WHERE k.server <> $skip AND $use_text
  WITH k, s ORDER BY s DESC LIMIT 10
  RETURN collect(k.id) AS text_hits
}
UNWIND range(0, size(vec_hits) + size(text_hits) - 1) AS i
WITH CASE WHEN i < size(vec_hits) THEN vec_hits[i] ELSE text_hits[i - size(vec_hits)] END AS id,
     CASE WHEN i < size(vec_hits) THEN i ELSE i - size(vec_hits) END AS rank,
     CASE WHEN i < size(vec_hits) THEN vec_scores[i] ELSE null END AS cos
WITH id, sum(1.0 / (60 + rank + 1)) AS rrf, max(cos) AS cosine, count(*) AS lists
MATCH (k:KnownTool {id: id})
RETURN k.id AS id, k.name AS name, k.server AS server, k.effects AS effects, rrf, cosine, lists
ORDER BY rrf DESC, id
LIMIT 5
"""

GUARD = """
MATCH (sink:Tool {id: $tool})-[:SENDS_TO]->(out:Resource {boundary: 'external'})
MATCH (s:Session {id: $session})-[:MADE]->(:Call)-[:OF]->(t1:Tool)<-[:READ_BY]-(u:Resource {trust: 'untrusted'})
MATCH (s)-[:MADE]->(:Call)-[:OF]->(t2:Tool)<-[:READ_BY]-(p:Resource)
WHERE p.sensitivity IN ['private', 'secret']
RETURN collect(DISTINCT u.name) AS untrusted, collect(DISTINCT t1.name) AS read_with,
       collect(DISTINCT p.name) AS private, collect(DISTINCT t2.name) AS private_with,
       collect(DISTINCT out.name) AS leaves_to
"""

# ---------------------------------------------------------------------------
# Named questions (shown by `python -m trifecta cypher` and in the web UI).
# ---------------------------------------------------------------------------
QUERIES: dict[str, dict] = {
    "tool_paths": {
        "question": "Which tool-level paths lead from attacker-controlled text to private data and out?",
        "cypher": TOOL_PATHS,
    },
    "flows": {
        "question": "What did the last scan find, worst first?",
        "cypher": """
MATCH (f:Flow {current: true})
OPTIONAL MATCH (f)-[:RESEMBLES]->(i:Incident)
RETURN f.id AS flow, f.severity AS severity, f.risk AS risk, f.hops AS relay_hops, f.summary AS summary,
       collect(i.id) AS resembles
ORDER BY f.risk DESC, f.id
""",
    },
    "legs": {
        "question": "Which tools hold each leg of the trifecta, per agent?",
        "cypher": """
MATCH (a:Agent)-[c:CAN_CALL]->(t:Tool)
OPTIONAL MATCH (u:Resource {trust: 'untrusted'})-[:READ_BY]->(t)
OPTIONAL MATCH (p:Resource)-[:READ_BY]->(t) WHERE p.sensitivity IN ['private', 'secret']
OPTIONAL MATCH (t)-[:SENDS_TO]->(o:Resource {boundary: 'external'})
WITH a, t, c, count(DISTINCT u) > 0 AS untrusted_input, count(DISTINCT p) > 0 AS private_data,
     count(DISTINCT o) > 0 AS external_sink
WHERE untrusted_input OR private_data OR external_sink
RETURN a.name AS agent, t.id AS tool, c.approval AS approval, untrusted_input, private_data, external_sink
ORDER BY agent, tool
""",
    },
    "relays": {
        "question": "Which agents can pass text to another agent, and through what?",
        "cypher": """
MATCH (w:Agent)-[c:CAN_RELAY_TO]->(r:Agent)
RETURN w.name AS writer, c.writers AS writes_with, c.via AS shared_resource, c.readers AS read_with,
       r.name AS reader, c.approval AS approval
ORDER BY writer, reader
""",
    },
    "chokepoints": {
        "question": "Which single server sits on the most flows?",
        "cypher": """
MATCH (f:Flow {current: true})-[l:ENTERS_VIA|READS_VIA|EXITS_VIA]->(t:Tool)<-[:EXPOSES]-(s:Server)
WITH f, type(l) AS leg, s, count(t) AS mine
WHERE mine = COUNT { MATCH (f)-[l2:ENTERS_VIA|READS_VIA|EXITS_VIA]->(:Tool) WHERE type(l2) = leg }
WITH s, count(DISTINCT f) AS breaks, collect(DISTINCT leg) AS legs
MATCH (every:Flow {current: true})
WITH s, breaks, legs, count(every) AS total
RETURN s.id AS server, s.builtin AS builtin, legs, breaks, total
ORDER BY breaks DESC, server
""",
    },
    "tool_chokepoints": {
        "question": "Which single tool is the only way through one leg of a flow?",
        "cypher": """
MATCH (f:Flow {current: true})-[l:ENTERS_VIA|READS_VIA|EXITS_VIA]->(t:Tool)
WHERE COUNT { MATCH (f)-[l2:ENTERS_VIA|READS_VIA|EXITS_VIA]->(:Tool) WHERE type(l2) = type(l) } = 1
MATCH (s:Server)-[:EXPOSES]->(t)
RETURN t.id AS tool, t.name AS name, s.name AS server, s.agent AS agent, s.builtin AS builtin,
       count(DISTINCT f) AS breaks, collect(DISTINCT type(l)) AS legs
ORDER BY breaks DESC, tool
""",
    },
    "advisories": {
        "question": "Which configured servers run a version with a known advisory?",
        "cypher": """
MATCH (a:Agent)-[:USES]->(s:Server)-[:VULNERABLE_TO]->(adv:Advisory)-[x:AFFECTS]->(p:Package)<-[:RUNS]-(s)
RETURN adv.id AS advisory, adv.severity AS severity, adv.title AS title, adv.url AS url, s.id AS server,
       a.id AS agent, p.name AS package, s.version AS version, x.fixed_in AS fixed_in
ORDER BY adv.severity, advisory, server
""",
    },
    "incidents": {
        "question": "Which published incidents have the same shape as a flow found here?",
        "cypher": """
MATCH (f:Flow {current: true})-[:RESEMBLES]->(i:Incident)
RETURN i.id AS incident, i.date AS date, i.reported_by AS reported_by, i.title AS title, i.url AS url,
       count(f) AS flows_like_it, collect(f.id)[0..5] AS examples
ORDER BY flows_like_it DESC, incident
""",
    },
    "diff": {
        "question": "What did the latest scan open or close compared with the one before?",
        "cypher": """
MATCH (now:Scan) WITH now ORDER BY now.n DESC LIMIT 1
MATCH (before:Scan {n: now.n - 1})
CALL (now, before) {
  MATCH (now)-[:FOUND]->(f:Flow) WHERE NOT EXISTS { (before)-[:FOUND]->(f) }
  RETURN 'flow opened' AS change, f.id AS id, f.severity + ': ' + f.summary AS detail
  UNION
  MATCH (before)-[was:FOUND]->(f:Flow)<-[is:FOUND]-(now) WHERE was.gated AND NOT is.gated
  RETURN 'approval gate lost' AS change, f.id AS id, was.severity + ' -> ' + is.severity + ': ' + f.summary AS detail
  UNION
  MATCH (before)-[was:FOUND]->(f:Flow)<-[is:FOUND]-(now) WHERE NOT was.gated AND is.gated
  RETURN 'approval gate added' AS change, f.id AS id, was.severity + ' -> ' + is.severity + ': ' + f.summary AS detail
  UNION
  MATCH (before)-[:FOUND]->(f:Flow) WHERE NOT EXISTS { (now)-[:FOUND]->(f) }
  RETURN 'flow closed' AS change, f.id AS id, f.severity + ': ' + f.summary AS detail
  UNION
  MATCH (now)-[:SAW]->(s:Server) WHERE NOT EXISTS { (before)-[:SAW]->(s) }
  RETURN 'server added' AS change, s.id AS id, s.kind AS detail
  UNION
  MATCH (before)-[:SAW]->(s:Server) WHERE NOT EXISTS { (now)-[:SAW]->(s) }
  RETURN 'server removed' AS change, s.id AS id, s.kind AS detail
}
RETURN change, id, detail
ORDER BY change, id
""",
    },
    "scans": {
        "question": "How has the number of findings moved across scans?",
        "cypher": """
MATCH (s:Scan)
RETURN s.n AS scan, s.at AS at, s.label AS label, s.agents AS agents, s.servers AS servers, s.tools AS tools,
       s.flows AS flows, s.ungated AS not_gated
ORDER BY s.n
""",
    },
    "unverified": {
        "question": "Which tools were classified by similarity search, and what are they most like?",
        "cypher": """
MATCH (s:Server)-[:EXPOSES]->(t:Tool {basis: 'inferred'})
OPTIONAL MATCH (t)-[sim:SIMILAR_TO]->(k:KnownTool)
WITH s, t, sim, k ORDER BY sim.score DESC
RETURN s.id AS server, t.name AS tool, t.confidence AS confidence,
       collect(k.id)[0..3] AS most_like, t.inferred_effects AS inferred_effects
ORDER BY server, tool
""",
    },
}
